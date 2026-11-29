// SPDX-License-Identifier: MIT OR Apache-2.0
//! Unix-domain-socket links (cluster of one: children talk over UDS descriptors the supervisor creates and passes
//! down; contracts §3.2, §3.3 B6, TD3; ADR-0001 rev 4 §4 I5).
//!
//! The supervisor creates a connected socket pair per (child, child) link, decides which end runs the TLS client and
//! passes each end to its child as an inherited descriptor. The child turns the descriptor into an
//! [`std::os::unix::net::UnixStream`] (with `OwnedFd`, which the child mode obtains from its allow-listed inherited
//! descriptors) and calls [`connect_std`]. There is no listener: resource executors never create sockets (TD3).
// TODO(M2): Windows children use inherited pipe handles instead (ADR-0001 rev 4 §4 I5 Windows; RES-7 spike).
// TODO(M3): cross-host TCP links reuse `tls::establish` with `TransportKind::Stream` (ADR-0002 §D9, M3 multi-host bus).

use std::os::fd::OwnedFd;

use tokio::net::UnixStream;

use crate::identity::ExpectedPeer;
use crate::link::{Bus, Link};
use crate::tls::{BusTls, LinkError, TlsSide, establish};
use crate::transport::TransportKind;

/// Wraps an inherited, connected UDS descriptor.
pub fn stream_from_fd(fd: OwnedFd) -> std::os::unix::net::UnixStream {
    std::os::unix::net::UnixStream::from(fd)
}

/// Runs mTLS over a connected tokio UDS stream and attaches the link.
pub async fn connect(
    bus: &Bus,
    tls: &BusTls,
    stream: UnixStream,
    side: TlsSide,
    expected: ExpectedPeer,
) -> Result<Link, LinkError> {
    establish(bus, tls, stream, side, expected, TransportKind::Uds).await
}

/// Runs mTLS over a connected std UDS stream (e.g. from [`stream_from_fd`]) and attaches the link.
pub async fn connect_std(
    bus: &Bus,
    tls: &BusTls,
    stream: std::os::unix::net::UnixStream,
    side: TlsSide,
    expected: ExpectedPeer,
) -> Result<Link, LinkError> {
    stream.set_nonblocking(true)?;
    let stream = UnixStream::from_std(stream)?;
    connect(bus, tls, stream, side, expected).await
}
