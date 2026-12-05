// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cross-host TCP + mTLS bus links (contracts §3.2 "Distributed", B6; ADR-0002 §D9; ADR-0014 §D4).
//!
//! Uses `TransportKind::Stream` through the identical [`crate::tls::establish`] pipeline as UDS links, with
//! `TCP_NODELAY`, 4 MiB socket buffers (ADR-0002 §D9) and TCP keepalive enabled. On Unix, accepted or dialled TCP
//! descriptors passed from the host agent through the supervisor (`SCM_RIGHTS`) enter via [`stream_from_fd`] and
//! [`connect_std`].

use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;

use crate::identity::ExpectedPeer;
use crate::link::{Bus, Link};
use crate::preamble::{Preamble, write_preamble};
use crate::tls::{BusTls, LinkError, TlsSide, establish};
use crate::transport::TransportKind;

/// Requested TCP send/receive socket buffer size (4 MiB; ADR-0002 §D9).
pub const TCP_SOCKET_BUFFER: usize = 4 * 1024 * 1024;
/// TCP keepalive idle probe time `[INVENTED]`.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(15);
/// TCP keepalive retry interval `[INVENTED]`.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Applies `TCP_NODELAY`, 4 MiB buffers (best effort) and TCP keepalive to `stream`.
pub fn tune_tcp(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let sock = SockRef::from(stream);
    let _ = sock.set_send_buffer_size(TCP_SOCKET_BUFFER);
    let _ = sock.set_recv_buffer_size(TCP_SOCKET_BUFFER);
    let ka = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    let _ = sock.set_tcp_keepalive(&ka);
    Ok(())
}

/// Wraps an inherited or `SCM_RIGHTS`-received connected TCP descriptor (ADR-0014 §D4 H1).
#[cfg(unix)]
pub fn stream_from_fd(fd: OwnedFd) -> std::net::TcpStream {
    std::net::TcpStream::from(fd)
}

/// Runs mTLS over a connected tokio TCP stream and attaches the link.
pub async fn connect(
    bus: &Bus,
    tls: &BusTls,
    stream: TcpStream,
    side: TlsSide,
    expected: ExpectedPeer,
) -> Result<Link, LinkError> {
    tune_tcp(&stream)?;
    establish(bus, tls, stream, side, expected, TransportKind::Stream).await
}

/// Runs mTLS over a connected std TCP stream (e.g. from [`stream_from_fd`]) and attaches the link.
pub async fn connect_std(
    bus: &Bus,
    tls: &BusTls,
    stream: std::net::TcpStream,
    side: TlsSide,
    expected: ExpectedPeer,
) -> Result<Link, LinkError> {
    stream.set_nonblocking(true)?;
    let stream = TcpStream::from_std(stream)?;
    connect(bus, tls, stream, side, expected).await
}

/// Connects to `addr`, writes the 32-byte routing `preamble`, runs mTLS as client and attaches the link.
///
/// Used by `--no-supervisor` nodes and cross-host tests; supervised children receive connected descriptors from
/// their host agent via the supervisor (`connect_std`).
pub async fn dial_with_preamble(
    addr: SocketAddr,
    preamble: &Preamble,
    bus: &Bus,
    tls: &BusTls,
    expected: ExpectedPeer,
) -> Result<Link, LinkError> {
    let mut stream = TcpStream::connect(addr).await?;
    tune_tcp(&stream)?;
    write_preamble(&mut stream, preamble).await?;
    establish(
        bus,
        tls,
        stream,
        TlsSide::Client,
        expected,
        TransportKind::Stream,
    )
    .await
}
