// SPDX-License-Identifier: MIT OR Apache-2.0
//! Datagram transports behind the session state machine.
//!
//! [`Transport`] is the seam where `vn-net` plugs in (ADR-0002 §D1 "behind `trait Transport`"). Wave 1 ships two
//! stand-ins, both non-blocking and polled from `pump` (no core thread is needed while I/O is this cheap):
//! - [`UdpTransport`]: plaintext UDP, **loopback only** (the dev wire has no encryption, so it refuses any
//!   non-loopback peer; ADR-0002 requires AEAD from the first packet for anything real);
//! - [`MemTransport`]: an in-memory, bounded, deterministic pair for tests and in-process bots.
//!
//! TODO(M1-integration): a `vn-net` netcode 1.03 client transport replaces `UdpTransport` (ADR-0002 §D1, §D4);
//! when it needs its own I/O thread, cross-thread data uses bounded SPSC rings (ADR-0001 rev 4 §3).

use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};

use crate::wire::MAX_DATAGRAM;

/// A connected, non-blocking datagram pipe.
pub trait Transport: Send {
    /// Send one datagram (≤ [`MAX_DATAGRAM`]). `WouldBlock` drops it (datagram semantics).
    fn send(&mut self, datagram: &[u8]) -> io::Result<()>;
    /// Receive one datagram into `buf` if one is waiting.
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>>;
}

/// Plaintext UDP to a loopback peer.
#[derive(Debug)]
pub struct UdpTransport {
    sock: UdpSocket,
    peer: SocketAddr,
}

impl UdpTransport {
    /// Resolve `address` (`host:port`) and connect. Only loopback peers are accepted.
    pub fn connect(address: &str) -> io::Result<UdpTransport> {
        let peer = address
            .to_socket_addrs()?
            .find(|a| a.ip().is_loopback())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the dev transport is loopback-only until vn-net (netcode 1.03, AEAD) lands",
                )
            })?;
        let bind: SocketAddr = if peer.is_ipv4() {
            SocketAddr::from(([127, 0, 0, 1], 0))
        } else {
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))
        };
        let sock = UdpSocket::bind(bind)?;
        sock.connect(peer)?;
        sock.set_nonblocking(true)?;
        Ok(UdpTransport { sock, peer })
    }

    /// The peer address.
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }
}

impl Transport for UdpTransport {
    fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        if datagram.len() > MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram too long",
            ));
        }
        match self.sock.send(datagram) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            // A previous datagram to a closed port surfaces as ConnectionRefused on some platforms; datagram
            // semantics: report it so the session can time out, but it is not fatal by itself.
            Err(e) => Err(e),
        }
    }

    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self.sock.recv(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// Datagrams queued per direction before new ones are dropped [INVENTED].
pub const MEM_QUEUE_CAPACITY: usize = 4096;

type Queue = Arc<Mutex<VecDeque<Vec<u8>>>>;

/// One end of an in-memory datagram pair.
#[derive(Debug, Clone)]
pub struct MemTransport {
    tx: Queue,
    rx: Queue,
}

/// A connected pair `(a, b)`: what `a` sends, `b` receives, and vice versa.
pub fn mem_pair() -> (MemTransport, MemTransport) {
    let ab: Queue = Arc::default();
    let ba: Queue = Arc::default();
    (
        MemTransport {
            tx: ab.clone(),
            rx: ba.clone(),
        },
        MemTransport { tx: ba, rx: ab },
    )
}

impl Transport for MemTransport {
    fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        if datagram.len() > MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram too long",
            ));
        }
        let mut q = self
            .tx
            .lock()
            .map_err(|_| io::Error::other("mem transport poisoned"))?;
        if q.len() < MEM_QUEUE_CAPACITY {
            q.push_back(datagram.to_vec());
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let mut q = self
            .rx
            .lock()
            .map_err(|_| io::Error::other("mem transport poisoned"))?;
        match q.pop_front() {
            None => Ok(None),
            Some(d) => {
                let n = d.len().min(buf.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..n), d.get(..n)) {
                    dst.copy_from_slice(src);
                }
                Ok(Some(n))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_pair_delivers_in_order_and_is_bounded() {
        let (mut a, mut b) = mem_pair();
        a.send(b"one").unwrap();
        a.send(b"two").unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(b.recv(&mut buf).unwrap(), Some(3));
        assert_eq!(&buf[..3], b"one");
        assert_eq!(b.recv(&mut buf).unwrap(), Some(3));
        assert_eq!(&buf[..3], b"two");
        assert_eq!(b.recv(&mut buf).unwrap(), None);
        for _ in 0..MEM_QUEUE_CAPACITY + 10 {
            a.send(b"x").unwrap();
        }
        let mut n = 0;
        while b.recv(&mut buf).unwrap().is_some() {
            n += 1;
        }
        assert_eq!(n, MEM_QUEUE_CAPACITY);
        assert!(a.send(&[0u8; MAX_DATAGRAM + 1]).is_err());
    }

    #[test]
    fn udp_refuses_non_loopback() {
        let e = UdpTransport::connect("192.0.2.1:9").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn udp_loopback_roundtrip() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let mut t = UdpTransport::connect(&addr.to_string()).unwrap();
        t.send(b"ping").unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
        server.send_to(b"pong", from).unwrap();
        let mut got = None;
        for _ in 0..200 {
            if let Some(n) = t.recv(&mut buf).unwrap() {
                got = Some(n);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(got, Some(4));
    }
}
