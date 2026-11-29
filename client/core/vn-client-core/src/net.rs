// SPDX-License-Identifier: MIT OR Apache-2.0
//! Datagram I/O under the `vn-net` client endpoint.
//!
//! The session drives [`vn_net::Client`] (netcode 1.03 handshake, ChaCha20-Poly1305 from the first packet, VNP
//! channels; ADR-0002 rev 4.1 §D1-§D7). That endpoint is sans-IO, so the core moves its datagrams through a
//! [`DatagramIo`], polled from `vn_core_pump` (no core thread is needed while I/O is this cheap):
//! - [`UdpIo`]: a non-blocking std UDP socket; any address family, any peer (the packets are authenticated and
//!   encrypted by vn-net, so the wave-1 loopback-only restriction is gone);
//! - [`MemNet`] / [`MemIo`]: an in-memory, bounded, deterministic datagram network for tests and in-process bots.
//!
//! Connect tokens come from `auth`'s `/join` (contracts §5.7 T1). Tests, bots and the dev-server double mint
//! loopback-only tokens with `vn_net::DevTokenMint` (in-memory networks therefore use `127.x.y.z` addresses).
//!
//! TODO(M1-integration, ADR-0001 rev 4 §3): a core-owned I/O thread with bounded SPSC rings and receive-time
//! timestamps; today arrival times are quantised to the pump.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};

/// Largest datagram read: larger than any valid netcode datagram (≤ 1,225 B), so oversized ones are seen as such.
pub const RECV_BUF: usize = 2048;

/// A non-blocking, unconnected datagram socket (`vn-net` addresses every datagram).
pub trait DatagramIo: Send {
    /// Sends one datagram; `WouldBlock` drops it (datagram semantics) and is not an error.
    fn send_to(&mut self, to: SocketAddr, datagram: &[u8]) -> io::Result<()>;
    /// Receives one datagram into `buf` if one is waiting.
    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>>;
    /// The local address (diagnostics).
    fn local_addr(&self) -> Option<SocketAddr>;
}

/// A non-blocking UDP socket.
#[derive(Debug)]
pub struct UdpIo {
    sock: UdpSocket,
}

impl UdpIo {
    /// Binds an ephemeral port on the wildcard address of `peer`'s family (loopback peers bind loopback).
    pub fn for_peer(peer: SocketAddr) -> io::Result<UdpIo> {
        let bind = match (peer, peer.ip().is_loopback()) {
            (SocketAddr::V4(_), true) => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            (SocketAddr::V4(_), false) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            (SocketAddr::V6(_), true) => SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            (SocketAddr::V6(_), false) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        UdpIo::bind(bind)
    }

    /// Binds `addr` (port 0 for ephemeral). Load tools bind distinct loopback sources (`127.x.y.z`) this way.
    pub fn bind(addr: SocketAddr) -> io::Result<UdpIo> {
        let sock = UdpSocket::bind(addr)?;
        sock.set_nonblocking(true)?;
        Ok(UdpIo { sock })
    }

    /// Wraps an already bound socket (switched to non-blocking).
    pub fn from_socket(sock: UdpSocket) -> io::Result<UdpIo> {
        sock.set_nonblocking(true)?;
        Ok(UdpIo { sock })
    }
}

impl DatagramIo for UdpIo {
    fn send_to(&mut self, to: SocketAddr, datagram: &[u8]) -> io::Result<()> {
        match self.sock.send_to(datagram, to) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        loop {
            match self.sock.recv_from(buf) {
                Ok((n, from)) => return Ok(Some((n, from))),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                // ICMP port-unreachable for an earlier datagram (Linux, Windows) and interrupted calls are not
                // fatal for an unconnected datagram socket: keep reading; vn-net times the session out.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.sock.local_addr().ok()
    }
}

/// Datagrams queued per endpoint before new ones are dropped [INVENTED].
pub const MEM_QUEUE_CAPACITY: usize = 8192;

type Inbox = VecDeque<(SocketAddr, Vec<u8>)>;

#[derive(Debug)]
struct Hub {
    inboxes: HashMap<SocketAddr, Inbox>,
    capacity: usize,
    dropped: u64,
}

impl Default for Hub {
    fn default() -> Self {
        Self {
            inboxes: HashMap::new(),
            capacity: MEM_QUEUE_CAPACITY,
            dropped: 0,
        }
    }
}

/// An in-memory datagram network: every [`MemIo`] endpoint has an address and a bounded inbox. Delivery is
/// immediate and in order, so a run driven by a virtual clock is deterministic. Datagrams to unknown addresses
/// are dropped (as on a real network).
#[derive(Debug, Clone, Default)]
pub struct MemNet {
    hub: Arc<Mutex<Hub>>,
}

impl MemNet {
    /// An empty network ([`MEM_QUEUE_CAPACITY`] datagrams per inbox).
    pub fn new() -> MemNet {
        MemNet::default()
    }

    /// An empty network holding up to `capacity` datagrams per inbox (a server inbox serving many in-process bots
    /// needs more than the default).
    pub fn with_capacity(capacity: usize) -> MemNet {
        let hub = Hub {
            capacity: capacity.max(1),
            ..Hub::default()
        };
        MemNet {
            hub: Arc::new(Mutex::new(hub)),
        }
    }

    /// Opens the endpoint `addr` (an existing inbox for `addr` is emptied).
    pub fn endpoint(&self, addr: SocketAddr) -> MemIo {
        if let Ok(mut h) = self.hub.lock() {
            h.inboxes.insert(addr, VecDeque::new());
        }
        MemIo {
            hub: self.hub.clone(),
            addr,
        }
    }

    /// Datagrams dropped (unknown destination or full inbox).
    pub fn dropped(&self) -> u64 {
        self.hub.lock().map_or(0, |h| h.dropped)
    }
}

/// One endpoint of a [`MemNet`].
#[derive(Debug, Clone)]
pub struct MemIo {
    hub: Arc<Mutex<Hub>>,
    addr: SocketAddr,
}

impl MemIo {
    /// The endpoint's address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Drops everything waiting in this endpoint's inbox; returns how many datagrams were discarded.
    pub fn discard_inbox(&self) -> usize {
        self.hub
            .lock()
            .ok()
            .and_then(|mut h| h.inboxes.get_mut(&self.addr).map(|q| q.drain(..).count()))
            .unwrap_or(0)
    }
}

impl DatagramIo for MemIo {
    fn send_to(&mut self, to: SocketAddr, datagram: &[u8]) -> io::Result<()> {
        if datagram.len() > RECV_BUF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram too long",
            ));
        }
        let mut h = self
            .hub
            .lock()
            .map_err(|_| io::Error::other("mem network poisoned"))?;
        let from = self.addr;
        let cap = h.capacity;
        let delivered = match h.inboxes.get_mut(&to) {
            Some(q) if q.len() < cap => {
                q.push_back((from, datagram.to_vec()));
                true
            }
            _ => false,
        };
        if !delivered {
            h.dropped = h.dropped.saturating_add(1);
        }
        Ok(())
    }

    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        let mut h = self
            .hub
            .lock()
            .map_err(|_| io::Error::other("mem network poisoned"))?;
        let Some((from, d)) = h.inboxes.get_mut(&self.addr).and_then(VecDeque::pop_front) else {
            return Ok(None);
        };
        let n = d.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), d.get(..n)) {
            dst.copy_from_slice(src);
        }
        Ok(Some((n, from)))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn mem_net_routes_by_address_in_order_and_is_bounded() {
        let net = MemNet::new();
        let mut x = net.endpoint(a(1));
        let mut y = net.endpoint(a(2));
        x.send_to(a(2), b"one").unwrap();
        x.send_to(a(2), b"two").unwrap();
        x.send_to(a(3), b"nowhere").unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(y.recv_from(&mut buf).unwrap(), Some((3, a(1))));
        assert_eq!(&buf[..3], b"one");
        assert_eq!(y.recv_from(&mut buf).unwrap(), Some((3, a(1))));
        assert_eq!(y.recv_from(&mut buf).unwrap(), None);
        assert_eq!(net.dropped(), 1);
        for _ in 0..MEM_QUEUE_CAPACITY + 10 {
            x.send_to(a(2), b"x").unwrap();
        }
        assert_eq!(y.discard_inbox(), MEM_QUEUE_CAPACITY);
        assert_eq!(net.dropped(), 11);
        assert!(x.send_to(a(2), &[0u8; RECV_BUF + 1]).is_err());
    }

    #[test]
    fn udp_io_roundtrip_on_loopback() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let saddr = server.local_addr().unwrap();
        let mut io = UdpIo::for_peer(saddr).unwrap();
        io.send_to(saddr, b"ping").unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
        server.send_to(b"pong", from).unwrap();
        let mut got = None;
        for _ in 0..400 {
            if let Some(r) = io.recv_from(&mut buf).unwrap() {
                got = Some(r);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(got, Some((4, saddr)));
    }
}
