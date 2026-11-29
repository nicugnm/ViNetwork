// SPDX-License-Identifier: MIT OR Apache-2.0
//! UDP plumbing for the harness servers (`serve-echo`, `serve-dev`).
//!
//! Wave 1 measured 9.0% upstream loss at 2,000 bots against `serve-echo`: one socket with the default receive
//! buffer (212,992 B on this Linux box, about 270 small datagrams of kernel truesize) while the single loop spent
//! milliseconds sending each snapshot tick at ≈46 kpps inbound. Two fixes, both here:
//! - [`bind_udp`] asks for a large `SO_RCVBUF` (the kernel caps it at `net.core.rmem_max`; the effective size is
//!   reported so a run can say what it got);
//! - [`RxThread`] drains the socket on its own thread into a bounded queue, so receiving never waits for the send
//!   phase. Datagrams dropped because the queue is full are counted, not hidden.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

/// Receive buffer the harness servers ask for (4 MiB) [INVENTED; capped by `net.core.rmem_max`].
pub const DEFAULT_RCVBUF: usize = 4 * 1024 * 1024;
/// Send buffer the harness servers ask for (4 MiB) [INVENTED; capped by `net.core.wmem_max`]: one snapshot tick for
/// thousands of sessions is a burst of thousands of datagrams.
pub const DEFAULT_SNDBUF: usize = 4 * 1024 * 1024;
/// Datagrams the receive thread may queue ahead of the server loop [INVENTED].
pub const RX_QUEUE: usize = 65_536;

/// Binds a UDP socket at `addr` with a receive buffer of (up to) `rcvbuf` bytes. Returns the socket and the
/// effective buffer size the kernel reports (Linux reports twice the requested value, bookkeeping included).
pub fn bind_udp(addr: SocketAddr, rcvbuf: usize) -> io::Result<(UdpSocket, usize)> {
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    // Best effort: an unprivileged process gets at most rmem_max / wmem_max; a refusal leaves the default.
    let _ = s.set_recv_buffer_size(rcvbuf);
    let _ = s.set_send_buffer_size(DEFAULT_SNDBUF);
    s.bind(&addr.into())?;
    let effective = s.recv_buffer_size().unwrap_or(0);
    Ok((s.into(), effective))
}

/// System-wide UDP counters from `/proc/net/snmp` (Linux). A run reports the difference between two snapshots, so
/// datagrams the kernel dropped (full receive or send buffers) are visible instead of looking like protocol loss.
/// On a busy host other processes contribute too: the numbers are an upper bound for this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct KernelUdp {
    /// `InErrors`.
    pub in_errors: u64,
    /// `RcvbufErrors`.
    pub rcvbuf_errors: u64,
    /// `SndbufErrors`.
    pub sndbuf_errors: u64,
}

impl KernelUdp {
    /// Reads the counters; `None` off Linux or if the file has an unexpected shape.
    pub fn read() -> Option<KernelUdp> {
        let text = std::fs::read_to_string("/proc/net/snmp").ok()?;
        KernelUdp::parse(&text)
    }

    /// Parses the two `Udp:` lines (header, values) of `/proc/net/snmp`.
    pub fn parse(text: &str) -> Option<KernelUdp> {
        let mut udp = text.lines().filter(|l| l.starts_with("Udp:"));
        let names: Vec<&str> = udp.next()?.split_whitespace().skip(1).collect();
        let values: Vec<&str> = udp.next()?.split_whitespace().skip(1).collect();
        let get = |n: &str| -> Option<u64> {
            let i = names.iter().position(|x| *x == n)?;
            values.get(i)?.parse().ok()
        };
        Some(KernelUdp {
            in_errors: get("InErrors")?,
            rcvbuf_errors: get("RcvbufErrors")?,
            sndbuf_errors: get("SndbufErrors")?,
        })
    }

    /// `self - before`, saturating.
    pub fn since(self, before: KernelUdp) -> KernelUdp {
        KernelUdp {
            in_errors: self.in_errors.saturating_sub(before.in_errors),
            rcvbuf_errors: self.rcvbuf_errors.saturating_sub(before.rcvbuf_errors),
            sndbuf_errors: self.sndbuf_errors.saturating_sub(before.sndbuf_errors),
        }
    }
}

/// One received datagram.
#[derive(Debug, Clone)]
pub struct Rx {
    /// Arrival time.
    pub at: Instant,
    /// Sender.
    pub from: SocketAddr,
    /// Payload.
    pub data: Vec<u8>,
}

/// A thread draining a UDP socket into a bounded queue.
#[derive(Debug)]
pub struct RxThread {
    rx: Receiver<Rx>,
    stop: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    received: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl RxThread {
    /// Starts draining a clone of `sock` (datagrams up to `max_len` bytes; longer ones are truncated and dropped
    /// by the protocol decoders).
    pub fn spawn(sock: &UdpSocket, max_len: usize) -> io::Result<RxThread> {
        let s = sock.try_clone()?;
        s.set_nonblocking(false)?;
        // Wake up periodically to see the stop flag.
        s.set_read_timeout(Some(Duration::from_millis(50)))?;
        let (tx, rx) = sync_channel(RX_QUEUE);
        let stop = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicU64::new(0));
        let received = Arc::new(AtomicU64::new(0));
        let (stop2, dropped2, received2) = (stop.clone(), dropped.clone(), received.clone());
        let thread = std::thread::Builder::new()
            .name("vn-bot-rx".into())
            .spawn(move || rx_loop(&s, max_len, &tx, &stop2, &dropped2, &received2))?;
        Ok(RxThread {
            rx,
            stop,
            dropped,
            received,
            thread: Some(thread),
        })
    }

    /// The next queued datagram, if any.
    pub fn try_recv(&self) -> Option<Rx> {
        self.rx.try_recv().ok()
    }

    /// Waits up to `timeout` for a datagram.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<Rx> {
        self.rx.recv_timeout(timeout).ok()
    }

    /// Datagrams dropped because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Datagrams received by the thread.
    pub fn received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }
}

impl Drop for RxThread {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn rx_loop(
    s: &UdpSocket,
    max_len: usize,
    tx: &SyncSender<Rx>,
    stop: &AtomicBool,
    dropped: &AtomicU64,
    received: &AtomicU64,
) {
    let mut buf = vec![0u8; max_len.max(1)];
    while !stop.load(Ordering::Relaxed) {
        // Timeouts (WouldBlock/TimedOut) re-check the stop flag; other errors (ICMP reports) are transient.
        if let Ok((n, from)) = s.recv_from(&mut buf) {
            received.fetch_add(1, Ordering::Relaxed);
            let data = buf.get(..n).unwrap_or(&[]).to_vec();
            match tx.try_send(Rx {
                at: Instant::now(),
                from,
                data,
            }) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_udp_counters_parse() {
        let t = "Ip: Forwarding DefaultTTL\nIp: 1 64\nUdp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors \
                 SndbufErrors InCsumErrors IgnoredMulti MemErrors\nUdp: 100 2 7 90 5 1 0 0 0\n\
                 UdpLite: InDatagrams\nUdpLite: 0\n";
        let k = KernelUdp::parse(t).unwrap();
        assert_eq!(
            k,
            KernelUdp {
                in_errors: 7,
                rcvbuf_errors: 5,
                sndbuf_errors: 1
            }
        );
        assert_eq!(
            k.since(KernelUdp {
                in_errors: 10,
                rcvbuf_errors: 2,
                sndbuf_errors: 0
            })
            .rcvbuf_errors,
            3
        );
        assert_eq!(KernelUdp::parse("garbage"), None);
        assert_eq!(KernelUdp::parse("Udp: InErrors\nUdp: x\n"), None);
    }

    #[test]
    fn large_receive_buffer_and_rx_thread_deliver() {
        let (sock, eff) = bind_udp("127.0.0.1:0".parse().unwrap(), DEFAULT_RCVBUF).unwrap();
        assert!(eff > 0);
        let addr = sock.local_addr().unwrap();
        let rx = RxThread::spawn(&sock, 2048).unwrap();
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        for i in 0..100u8 {
            c.send_to(&[i; 8], addr).unwrap();
        }
        let mut got = 0;
        let deadline = Instant::now() + Duration::from_secs(5);
        while got < 100 && Instant::now() < deadline {
            if rx.recv_timeout(Duration::from_millis(100)).is_some() {
                got += 1;
            }
        }
        assert_eq!(got, 100);
        assert_eq!(rx.dropped(), 0);
        assert_eq!(rx.received(), 100);
    }
}
