// SPDX-License-Identifier: MIT OR Apache-2.0
//! Plain tokio UDP drivers (ADR-0002 rev 4 §D1 M1 cut: "VNP over plain tokio sockets"). One `recv_from` per
//! datagram; batched I/O (`recvmmsg`/GSO) is an M3 accelerator (`TODO(M3)`: `vn-net::sys`, §D10 item 5).

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tracing::{debug, trace};

use crate::client::{Client, ClientConfig};
use crate::server::{ConfigError, Server, ServerConfig};

/// Receive buffer: larger than any valid datagram, so oversized datagrams are seen as such and dropped.
const RECV_BUF: usize = 2048;

/// A [`Server`] on a tokio UDP socket.
#[derive(Debug)]
pub struct UdpServer {
    socket: UdpSocket,
    server: Server,
    buf: Box<[u8; RECV_BUF]>,
}

/// Errors starting a UDP endpoint.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UdpError {
    /// Socket error.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// Server configuration refused.
    #[error(transparent)]
    Config(#[from] ConfigError),
}

impl UdpServer {
    /// Binds `addr` and starts a server whose wall clock read `unix_now_secs` at start (the netcode restart rule's
    /// anchor; token expiry is checked against `cfg.wall_clock` at every request, [`crate::wallclock`]).
    pub async fn bind(
        addr: SocketAddr,
        cfg: ServerConfig,
        unix_now_secs: u64,
    ) -> Result<Self, UdpError> {
        let socket = UdpSocket::bind(addr).await?;
        let server = Server::new(cfg, Instant::now(), unix_now_secs)?;
        Ok(Self {
            socket,
            server,
            buf: Box::new([0u8; RECV_BUF]),
        })
    }

    /// Bound address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// The sans-IO server (events, sends).
    pub fn server(&mut self) -> &mut Server {
        &mut self.server
    }

    /// Receives for up to `tick`, then updates and flushes all queued datagrams.
    pub async fn step(&mut self, tick: Duration) -> io::Result<()> {
        let start = tokio::time::Instant::now();
        let deadline = start.checked_add(tick).unwrap_or(start);
        loop {
            match tokio::time::timeout_at(deadline, self.socket.recv_from(&mut self.buf[..])).await
            {
                Ok(Ok((n, from))) => {
                    let data = self.buf.get(..n).unwrap_or(&[]);
                    trace!(%from, n, "udp rx");
                    self.server.handle_datagram(Instant::now(), from, data);
                }
                Ok(Err(e)) => {
                    // ICMP port unreachable and similar surface here on some platforms; keep serving.
                    debug!(error = %e, "udp recv error");
                }
                Err(_) => break,
            }
        }
        self.server.update(Instant::now());
        self.flush().await
    }

    async fn flush(&mut self) -> io::Result<()> {
        while let Some(t) = self.server.poll_transmit() {
            if let Err(e) = self.socket.send_to(&t.data, t.to).await {
                debug!(to = %t.to, error = %e, "udp send error");
            }
        }
        Ok(())
    }
}

/// A [`Client`] on a tokio UDP socket.
#[derive(Debug)]
pub struct UdpClient {
    socket: UdpSocket,
    client: Client,
    buf: Box<[u8; RECV_BUF]>,
}

impl UdpClient {
    /// Binds `addr` (use port 0).
    pub async fn bind(addr: SocketAddr, cfg: ClientConfig) -> io::Result<Self> {
        Ok(Self {
            socket: UdpSocket::bind(addr).await?,
            client: Client::new(cfg),
            buf: Box::new([0u8; RECV_BUF]),
        })
    }

    /// Bound address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// The sans-IO client.
    pub fn client(&mut self) -> &mut Client {
        &mut self.client
    }

    /// Receives for up to `tick`, then updates and flushes.
    pub async fn step(&mut self, tick: Duration) -> io::Result<()> {
        let start = tokio::time::Instant::now();
        let deadline = start.checked_add(tick).unwrap_or(start);
        loop {
            match tokio::time::timeout_at(deadline, self.socket.recv_from(&mut self.buf[..])).await
            {
                Ok(Ok((n, from))) => {
                    let data = self.buf.get(..n).unwrap_or(&[]);
                    self.client.handle_datagram(Instant::now(), from, data);
                }
                Ok(Err(e)) => debug!(error = %e, "udp recv error"),
                Err(_) => break,
            }
        }
        self.client.update(Instant::now());
        while let Some(t) = self.client.poll_transmit() {
            if let Err(e) = self.socket.send_to(&t.data, t.to).await {
                debug!(to = %t.to, error = %e, "udp send error");
            }
        }
        Ok(())
    }
}
