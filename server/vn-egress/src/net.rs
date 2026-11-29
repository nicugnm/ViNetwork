// SPDX-License-Identifier: MIT OR Apache-2.0
//! Resolver and connector seams.
//!
//! `egress` resolves a name **once per hop**, checks the whole answer ([`crate::addr::AddressRule::check_answer`])
//! and hands the connector only addresses it checked; the connector never sees a name, so a second, rebinding DNS
//! answer can never be what it connects to. Both seams are traits so tests can script DNS answers (rebinding,
//! mapped forms) and route checked public addresses to a local test server.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;

use tokio::net::TcpStream;

/// Most addresses taken from one DNS answer `[INVENTED]`.
pub const MAX_ANSWER: usize = 16;

/// A boxed, sendable future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Resolves DNS names. Implementations return the raw answer; `egress` checks it.
pub trait Resolver: Send + Sync + 'static {
    /// Resolves `host` (a validated lower-case DNS name, never an IP literal).
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>;
}

/// The host resolver (`getaddrinfo` through tokio's blocking pool).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, port)).await?;
            Ok(addrs.take(MAX_ANSWER).map(|a| a.ip()).collect())
        })
    }
}

/// Opens TCP connections to checked addresses.
pub trait Connector: Send + Sync + 'static {
    /// Connects to `addr` (already checked by the address rule).
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>>;
}

/// Plain TCP connections, `TCP_NODELAY` on.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpConnector;

impl Connector for TcpConnector {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move {
            let s = TcpStream::connect(addr).await?;
            // Pinning check: the kernel connected where we asked (defence in depth).
            if s.peer_addr()? != addr {
                return Err(io::Error::other(
                    "connected peer differs from the checked address",
                ));
            }
            s.set_nodelay(true)?;
            Ok(s)
        })
    }
}
