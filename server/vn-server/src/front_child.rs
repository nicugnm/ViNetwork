// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `front` child of the production layout (ADR-0001 rev 4 §4 I5: edge domain, `secrets/front/`, public TCP):
//! `vn_front::Front` over HTTPS, forwarding every request to `auth` over its auth lane ([`crate::front::LaneUpstream`],
//! [`crate::lane`]). It is not on the bus and holds no key but its TLS certificate.
//!
//! **Listener.** Landlock refuses TCP binds to edge-domain children, so the child binds its socket before the
//! sandbox ([`bind`], in `crate::child::main`). A loopback front listens at once and reports `Listening` before
//! `Ready`; a public front stays bound but not listening until the supervisor's `GoPublic` (TD4: no public listener
//! before every self-test passed), then reports `Listening`.
//!
//! **Lanes.** The supervisor passes a lane to the current `auth` (`Msg::Lane`) after both are ready, and a new one
//! when `auth` restarts; requests in flight on a closed lane fail (HTTP 503 at the front) and clients retry.

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;

use tokio::sync::watch;

use crate::child::{Backlog, CtlRx};
use crate::control::{Msg, Sender};
use crate::plan::ChildKind;

/// TCP listen backlog `[INVENTED]` (the front caps connections itself).
const BACKLOG: i32 = 1024;

/// The front's TCP socket, bound before the sandbox.
#[derive(Debug)]
pub struct BoundSocket {
    fd: OwnedFd,
    listening: bool,
    public: bool,
}

impl BoundSocket {
    /// True if the bind address is not loopback (the socket listens only after `GoPublic`).
    pub fn public(&self) -> bool {
        self.public
    }

    fn listen(&mut self) -> std::io::Result<()> {
        if !self.listening {
            rustix::net::listen(&self.fd, BACKLOG)?;
            self.listening = true;
        }
        Ok(())
    }

    fn into_tokio(self) -> std::io::Result<tokio::net::TcpListener> {
        let l = std::net::TcpListener::from(self.fd);
        l.set_nonblocking(true)?;
        tokio::net::TcpListener::from_std(l)
    }
}

/// Binds `bind` (TCP, `SO_REUSEADDR`, close-on-exec); listens at once unless the address is public.
pub fn bind(bind: &str) -> std::io::Result<BoundSocket> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    let addr: SocketAddr = bind
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{e}")))?;
    let family = if addr.is_ipv4() {
        AddressFamily::INET
    } else {
        AddressFamily::INET6
    };
    #[cfg(target_os = "linux")]
    let fd = rustix::net::socket_with(family, SocketType::STREAM, SocketFlags::CLOEXEC, None)?;
    #[cfg(not(target_os = "linux"))]
    let fd = {
        let fd = rustix::net::socket_with(family, SocketType::STREAM, SocketFlags::empty(), None)?;
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
        fd
    };
    rustix::net::sockopt::set_socket_reuseaddr(&fd, true)?;
    rustix::net::bind(&fd, &addr)?;
    let public = !addr.ip().is_loopback();
    let mut s = BoundSocket {
        fd,
        listening: false,
        public,
    };
    if !public {
        s.listen()?;
    }
    Ok(s)
}

/// What [`run`] needs from the child.
pub struct FrontChild<'a> {
    /// The world directory.
    pub world_dir: &'a Path,
    /// Dev profile (a per-run dev certificate when `secrets/front/` has none).
    pub dev: bool,
    /// The socket from [`bind`].
    pub socket: BoundSocket,
    /// The control channel.
    pub ctl: &'a Sender,
    /// The `Ready` message to send.
    pub ready: Msg,
}

fn send(ctl: &Sender, m: &Msg) {
    if let Err(e) = ctl.send(m, &[]) {
        tracing::warn!(error = %e, "control send failed");
    }
}

/// Runs `front` until `Stop`.
pub async fn run(
    c: FrontChild<'_>,
    rx: &mut CtlRx,
    mut backlog: Backlog,
    stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let upstream = crate::front::LaneUpstream::new();
    let mut socket = Some(c.socket);
    let mut served: Option<crate::front::ServedFront> = None;
    let start = |s: BoundSocket| -> anyhow::Result<crate::front::ServedFront> {
        let listener = s.into_tokio()?;
        let f = crate::front::serve(
            c.world_dir,
            c.dev,
            listener,
            Arc::new(upstream.clone()),
            stop.clone(),
        )?;
        tracing::info!(origin = %f.origin, "front serving /join and /resume (HTTPS)");
        Ok(f)
    };
    if socket.as_ref().is_some_and(|s| !s.public()) {
        let s = socket.take().ok_or_else(|| anyhow::anyhow!("no socket"))?;
        match start(s) {
            Ok(f) => {
                send(c.ctl, &Msg::Listening { ok: true });
                served = Some(f);
            }
            Err(e) => {
                send(c.ctl, &Msg::Listening { ok: false });
                return Err(e);
            }
        }
    }
    send(c.ctl, &c.ready);
    while let Some((m, fds)) = crate::child::next(rx, &mut backlog).await {
        match m {
            Msg::Stop => break,
            Msg::GoPublic => {
                let Some(mut s) = socket.take() else {
                    continue;
                };
                let r = s
                    .listen()
                    .map_err(anyhow::Error::from)
                    .and_then(|()| start(s));
                match r {
                    Ok(f) => {
                        send(c.ctl, &Msg::Listening { ok: true });
                        served = Some(f);
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "front: public listener failed");
                        send(c.ctl, &Msg::Listening { ok: false });
                        return Err(e);
                    }
                }
            }
            Msg::Lane { peer_kind, .. } if peer_kind == ChildKind::Auth.code() => {
                let Some(fd) = fds.into_iter().next() else {
                    continue;
                };
                match crate::lane::from_fd(fd, "front-auth") {
                    Ok(l) => {
                        tracing::info!("front: auth lane up");
                        upstream.attach(l);
                    }
                    Err(e) => tracing::error!(error = %e, "front: lane reader not started"),
                }
            }
            other => tracing::debug!(msg = ?other, "front: control message ignored"),
        }
    }
    if let Some(f) = served {
        tracing::info!(
            requests = f
                .front
                .stats()
                .requests
                .load(std::sync::atomic::Ordering::Relaxed),
            "front stopped"
        );
    }
    Ok(())
}
