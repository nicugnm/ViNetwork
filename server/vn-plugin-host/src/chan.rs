// SPDX-License-Identifier: MIT OR Apache-2.0
//! The byte channel between the plugin host and a worker child: a Unix stream socket carrying the length-prefixed
//! frames of [`vn_plugin::ipc`], plus sealed image descriptors in `SCM_RIGHTS` attached to the first byte of a
//! `Load` frame.
//!
//! Every write uses `MSG_NOSIGNAL` (a dead peer is an `EPIPE`, never a `SIGPIPE`). The receiver accepts descriptors
//! only where the protocol expects them (the worker side), refuses them from a worker, and bounds both its byte
//! buffer (one frame, [`vn_plugin::ipc::MAX_FRAME`]) and its descriptor queue.
#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

use vn_plugin::ipc::{FrameBuf, FrameError, MAX_DEPS};

/// Descriptors one message may carry: the dependencies and the library of one `Load`.
pub const MAX_FDS: usize = MAX_DEPS + 1;

/// The control buffer of one `SCM_RIGHTS` message: `cmsghdr` followed by the descriptors. `repr(C)` places `fds` at
/// `CMSG_ALIGN(sizeof(cmsghdr))` on every Linux ABI (the header is a multiple of the descriptor alignment).
#[repr(C)]
struct Cmsg {
    hdr: libc::cmsghdr,
    fds: [RawFd; MAX_FDS],
}

const HDR_LEN: usize = core::mem::offset_of!(Cmsg, fds);

fn cmsg_space(n: usize) -> usize {
    let align = core::mem::size_of::<usize>();
    let data = n.saturating_mul(core::mem::size_of::<RawFd>());
    let padded = data.saturating_add(align.saturating_sub(1)) & !(align.saturating_sub(1));
    HDR_LEN
        .saturating_add(padded)
        .min(core::mem::size_of::<Cmsg>())
}

fn zeroed_cmsg() -> Cmsg {
    // SAFETY: `Cmsg` is plain C integers (and padding); the all-zero bit pattern is a valid value.
    unsafe { core::mem::zeroed() }
}

/// Stores `v` into a C length field whose type differs between libcs (`size_t` on glibc, `socklen_t`/`int` on musl).
fn set_len<T: TryFrom<usize>>(slot: &mut T, v: usize) {
    if let Ok(x) = T::try_from(v) {
        *slot = x;
    }
}

/// Reads such a field.
fn get_len<T: TryInto<usize>>(v: T) -> usize {
    v.try_into().unwrap_or(0)
}

fn zeroed_msghdr() -> libc::msghdr {
    // SAFETY: `msghdr` is plain integers and pointers; all-zero (null pointers, zero lengths) is a valid value.
    unsafe { core::mem::zeroed() }
}

/// A connected socket pair (both ends close-on-exec).
pub fn pair() -> io::Result<(UnixStream, UnixStream)> {
    UnixStream::pair()
}

fn send_raw(fd: RawFd, bytes: &[u8]) -> io::Result<usize> {
    loop {
        // SAFETY: `bytes` is valid for reads of its length during the call.
        let n = unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
        if n >= 0 {
            return Ok(usize::try_from(n).unwrap_or(0));
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

fn send_all(fd: RawFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let n = send_raw(fd, bytes)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "peer closed"));
        }
        bytes = bytes.get(n..).unwrap_or_default();
    }
    Ok(())
}

/// Sends one whole frame with `fds` attached to its first byte. Callers serialise writers (one frame at a time).
pub fn send(sock: &UnixStream, frame: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let raw = sock.as_raw_fd();
    if fds.is_empty() {
        return send_all(raw, frame);
    }
    if fds.len() > MAX_FDS || frame.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad descriptor message",
        ));
    }
    let mut cm = zeroed_cmsg();
    let data_len = fds.len().saturating_mul(core::mem::size_of::<RawFd>());
    set_len(&mut cm.hdr.cmsg_len, HDR_LEN.saturating_add(data_len));
    cm.hdr.cmsg_level = libc::SOL_SOCKET;
    cm.hdr.cmsg_type = libc::SCM_RIGHTS;
    for (slot, fd) in cm.fds.iter_mut().zip(fds) {
        *slot = fd.as_raw_fd();
    }
    let mut iov = libc::iovec {
        iov_base: frame.as_ptr().cast_mut().cast(),
        iov_len: frame.len(),
    };
    let mut msg = zeroed_msghdr();
    msg.msg_iov = &raw mut iov;
    set_len(&mut msg.msg_iovlen, 1);
    msg.msg_control = (&raw mut cm).cast();
    set_len(&mut msg.msg_controllen, cmsg_space(fds.len()));
    let sent = loop {
        // SAFETY: `msg` points at `iov` (the frame, valid for reads) and `cm` (a well-formed SCM_RIGHTS message of
        // open descriptors); all outlive the call, and sendmsg does not write through the frame pointer.
        let n = unsafe { libc::sendmsg(raw, &raw const msg, libc::MSG_NOSIGNAL) };
        if n >= 0 {
            break usize::try_from(n).unwrap_or(0);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    if sent == 0 {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "peer closed"));
    }
    // The descriptors went with the first byte; the rest is plain bytes.
    send_all(raw, frame.get(sent..).unwrap_or_default())
}

/// Why a receive failed (the channel is unusable afterwards).
#[derive(Debug)]
pub enum RecvError {
    /// The socket failed.
    Io(io::Error),
    /// A bad frame length.
    Frame(FrameError),
    /// Descriptors where none are allowed, too many, or a truncated control message.
    Fds(&'static str),
}

impl core::fmt::Display for RecvError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RecvError::Io(e) => write!(f, "i/o: {e}"),
            RecvError::Frame(e) => write!(f, "{e}"),
            RecvError::Fds(w) => write!(f, "descriptor protocol: {w}"),
        }
    }
}

impl std::error::Error for RecvError {}

/// The receiving half: whole frames out, bounded.
#[derive(Debug)]
pub struct Receiver {
    sock: UnixStream,
    frames: FrameBuf,
    fds: VecDeque<OwnedFd>,
    accept_fds: bool,
    buf: Vec<u8>,
}

impl Receiver {
    /// Reads from `sock`; `accept_fds` is true only on the worker side.
    pub fn new(sock: UnixStream, accept_fds: bool) -> Receiver {
        Receiver {
            sock,
            frames: FrameBuf::new(),
            fds: VecDeque::new(),
            accept_fds,
            buf: vec![0u8; 64 * 1024],
        }
    }

    /// The next whole frame body, or `Ok(None)` at end of stream.
    pub fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, RecvError> {
        loop {
            match self.frames.next_frame() {
                Ok(Some(f)) => return Ok(Some(f)),
                Ok(None) => {}
                Err(e) => return Err(RecvError::Frame(e)),
            }
            if self.recv_some()? == 0 {
                return Ok(None);
            }
        }
    }

    /// Sets (or clears) the receive timeout; a timed-out [`Receiver::recv_frame`] fails with `WouldBlock`/`TimedOut`.
    pub fn set_timeout(&self, t: Option<std::time::Duration>) -> io::Result<()> {
        self.sock.set_read_timeout(t)
    }

    /// Takes the `n` oldest received descriptors (for a `Load` frame), or `None` if fewer arrived.
    pub fn take_fds(&mut self, n: usize) -> Option<Vec<OwnedFd>> {
        if self.fds.len() < n {
            return None;
        }
        Some(self.fds.drain(..n).collect())
    }

    fn recv_some(&mut self) -> Result<usize, RecvError> {
        let mut cm = zeroed_cmsg();
        let mut iov = libc::iovec {
            iov_base: self.buf.as_mut_ptr().cast(),
            iov_len: self.buf.len(),
        };
        let mut msg = zeroed_msghdr();
        msg.msg_iov = &raw mut iov;
        set_len(&mut msg.msg_iovlen, 1);
        msg.msg_control = (&raw mut cm).cast();
        set_len(&mut msg.msg_controllen, core::mem::size_of::<Cmsg>());
        let n = loop {
            // SAFETY: `iov` points at `self.buf` (writable, its full length) and `msg_control` at `cm` (writable,
            // `size_of::<Cmsg>()` bytes); both outlive the call.
            let n = unsafe {
                libc::recvmsg(self.sock.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC)
            };
            if n >= 0 {
                break usize::try_from(n).unwrap_or(0);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(RecvError::Io(e));
            }
        };
        let got = self.adopt_fds(&msg, &cm)?;
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(RecvError::Fds("control message truncated"));
        }
        if got > 0 && !self.accept_fds {
            return Err(RecvError::Fds("descriptors from a worker"));
        }
        if self.fds.len() > MAX_FDS {
            return Err(RecvError::Fds("too many queued descriptors"));
        }
        self.frames.push(self.buf.get(..n).unwrap_or_default());
        Ok(n)
    }

    /// Takes ownership of every descriptor in the control message (so none leaks, even when refused).
    fn adopt_fds(&mut self, msg: &libc::msghdr, cm: &Cmsg) -> Result<usize, RecvError> {
        let clen = get_len(msg.msg_controllen);
        if clen < HDR_LEN {
            return Ok(0);
        }
        let len = get_len(cm.hdr.cmsg_len);
        if cm.hdr.cmsg_level != libc::SOL_SOCKET || cm.hdr.cmsg_type != libc::SCM_RIGHTS {
            return Err(RecvError::Fds("unexpected control message"));
        }
        let n = len.saturating_sub(HDR_LEN) / core::mem::size_of::<RawFd>();
        let mut got = 0usize;
        for raw in cm.fds.iter().take(n.min(MAX_FDS)) {
            if *raw < 0 {
                continue;
            }
            // SAFETY: the kernel installed this descriptor in our table for this message; we take sole ownership.
            self.fds.push_back(unsafe { OwnedFd::from_raw_fd(*raw) });
            got = got.saturating_add(1);
        }
        Ok(got)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Seek as _, Write as _};
    use std::os::fd::AsFd;

    #[test]
    fn frames_and_descriptors_cross_the_socket() {
        let (a, b) = pair().unwrap();
        let mut tmp = tempfile::tempfile().unwrap();
        tmp.write_all(b"payload").unwrap();
        let frame = vn_plugin::ipc::ToWorker::Ping { nonce: 7 }
            .encode()
            .unwrap();
        send(&a, &frame, &[tmp.as_fd()]).unwrap();
        send(&a, &frame, &[]).unwrap();
        let mut r = Receiver::new(b, true);
        assert!(r.recv_frame().unwrap().is_some());
        let mut fds = r.take_fds(1).unwrap();
        assert!(r.take_fds(1).is_none());
        assert!(r.recv_frame().unwrap().is_some());
        let mut f = std::fs::File::from(fds.remove(0));
        f.rewind().unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "payload");
        drop(a);
        assert!(r.recv_frame().unwrap().is_none());
    }

    #[test]
    fn a_host_side_receiver_refuses_descriptors() {
        let (a, b) = pair().unwrap();
        let tmp = tempfile::tempfile().unwrap();
        let frame = vn_plugin::ipc::FromWorker::Pong { nonce: 1 }
            .encode()
            .unwrap();
        send(&a, &frame, &[tmp.as_fd()]).unwrap();
        let mut r = Receiver::new(b, false);
        assert!(matches!(r.recv_frame(), Err(RecvError::Fds(_))));
    }

    #[test]
    fn oversized_length_prefixes_end_the_stream() {
        let (a, b) = pair().unwrap();
        send(&a, &[0xFF, 0xFF, 0xFF, 0xFF, 0], &[]).unwrap();
        let mut r = Receiver::new(b, false);
        assert!(matches!(r.recv_frame(), Err(RecvError::Frame(_))));
    }
}
