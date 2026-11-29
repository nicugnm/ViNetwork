// SPDX-License-Identifier: MIT OR Apache-2.0
//! Relay I/O: client UDP listeners plus one of two gateway ports (ADR-0002 rev 4 §D2.2, §D2.7).
//!
//! - **In-process** ([`ChannelPort`]): the cluster of one, where relay and gateway share the edge child and no link
//!   exists. Upstream datagrams go to the gateway over a bounded channel; the gateway sends downstream datagrams
//!   back through [`RelayHandle::send_down`]. Same admission and REBIND code as a standalone relay.
//! - **Standalone** ([`LinkPort`]): authenticated UDP link frames to each gateway's link endpoint; keys come from
//!   the mTLS control session ([`crate::control`]). A link receive task authenticates downstream frames.
//!
//! Every queue is bounded and every send is non-blocking: when a channel or socket buffer is full the datagram is
//! dropped and counted (UDP semantics), so a slow gateway never blocks the listener tasks.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use vn_types::NodeId;

use crate::classify::MAX_CLIENT_DATAGRAM;
use crate::flow::ListenerSlot;
use crate::link::{
    Direction, FLAG_CLOSE, FLAG_VALIDATED, LinkError, LinkKey, LinkKind, LinkOpener, LinkSealer,
    MAX_LINK_DATAGRAM, RebindInner, RelayId,
};
use crate::relay::{Downstream, DropReason, Relay, Upstream, UpstreamKind, Verdict};

/// Wall clock in Unix milliseconds.
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Owned upstream datagram (for channels).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamPacket {
    /// The relay it came through.
    pub relay: RelayId,
    /// Destination gateway.
    pub gateway: NodeId,
    /// Listener slot.
    pub listener: ListenerSlot,
    /// Client address.
    pub src: SocketAddr,
    /// Data or REBIND.
    pub kind: UpstreamKind,
    /// The client datagram.
    pub datagram: Vec<u8>,
}

/// A gateway → client datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownstreamPacket {
    /// The sending gateway.
    pub gateway: NodeId,
    /// Client address.
    pub dst: SocketAddr,
    /// The gateway vouches for the address.
    pub validated: bool,
    /// The session on this address closed.
    pub close: bool,
    /// The datagram.
    pub datagram: Vec<u8>,
}

/// Where upstream datagrams go. Implementations must not block.
pub trait GatewayPort: Send + Sync + 'static {
    /// Hands one datagram to its gateway; false if it was dropped (queue full, no link).
    fn send_up(&self, relay: RelayId, up: &Upstream<'_>) -> bool;
}

/// In-process port: a bounded channel to the co-hosted gateway.
#[derive(Debug, Clone)]
pub struct ChannelPort {
    tx: mpsc::Sender<UpstreamPacket>,
}

impl ChannelPort {
    /// A port and its receiving end, holding at most `capacity` datagrams.
    pub fn new(capacity: usize) -> (Self, mpsc::Receiver<UpstreamPacket>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (Self { tx }, rx)
    }
}

impl GatewayPort for ChannelPort {
    fn send_up(&self, relay: RelayId, up: &Upstream<'_>) -> bool {
        self.tx
            .try_send(UpstreamPacket {
                relay,
                gateway: up.gateway,
                listener: up.listener,
                src: up.src,
                kind: up.kind,
                datagram: up.datagram.to_vec(),
            })
            .is_ok()
    }
}

struct LinkTx {
    sealer: LinkSealer,
    opener: LinkOpener,
    /// Configured endpoint until an authenticated frame moves it.
    endpoint: SocketAddr,
}

/// Standalone port: authenticated UDP link frames to each gateway.
pub struct LinkPort {
    socket: Arc<UdpSocket>,
    relay: RelayId,
    links: Mutex<HashMap<NodeId, LinkTx>>,
    dropped: AtomicU64,
}

impl core::fmt::Debug for LinkPort {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkPort")
            .field("relay", &self.relay)
            .finish_non_exhaustive()
    }
}

impl LinkPort {
    /// A port sending from `socket` (the relay's link port).
    pub fn new(socket: Arc<UdpSocket>, relay: RelayId) -> Self {
        Self {
            socket,
            relay,
            links: Mutex::new(HashMap::new()),
            dropped: AtomicU64::new(0),
        }
    }

    /// Registers (or re-keys) the link to `gateway` after its control session, with the gateway's link endpoint.
    pub fn add_link(&self, gateway: NodeId, key: &LinkKey, endpoint: SocketAddr) {
        let tx = LinkTx {
            sealer: LinkSealer::new(key, Direction::RelayToGateway, self.relay),
            opener: LinkOpener::new(key, Direction::GatewayToRelay, self.relay),
            endpoint,
        };
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(gateway, tx);
    }

    /// Drops the link to `gateway` (control session closed).
    pub fn remove_link(&self, gateway: NodeId) {
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&gateway);
    }

    /// Datagrams dropped by this port.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Authenticates a frame received on the link socket from `src`: tries the link whose peer is `src` first,
    /// then (address moved) every link. Returns the gateway and an owned downstream packet for `DataDown`.
    pub fn open_down(
        &self,
        frame: &[u8],
        src: SocketAddr,
    ) -> Result<Option<DownstreamPacket>, LinkError> {
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        let mut order: Vec<NodeId> = Vec::with_capacity(links.len());
        for (g, l) in links.iter() {
            if l.opener.peer().unwrap_or(l.endpoint) == src {
                order.insert(0, *g);
            } else {
                order.push(*g);
            }
        }
        let mut last = LinkError::Forged;
        for g in order {
            let Some(l) = links.get_mut(&g) else { continue };
            match l.opener.open(frame, src) {
                Ok(f) => {
                    if let Some(peer) = l.opener.peer() {
                        l.endpoint = peer;
                    }
                    return Ok(match (f.header.kind, f.header.addr) {
                        (LinkKind::DataDown, Some(dst)) => Some(DownstreamPacket {
                            gateway: g,
                            dst,
                            validated: f.header.flags & FLAG_VALIDATED != 0,
                            close: f.header.flags & FLAG_CLOSE != 0,
                            datagram: f.inner.to_vec(),
                        }),
                        _ => None,
                    });
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

impl GatewayPort for LinkPort {
    fn send_up(&self, _relay: RelayId, up: &Upstream<'_>) -> bool {
        let mut frame = Vec::with_capacity(MAX_LINK_DATAGRAM);
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(link) = links.get_mut(&up.gateway) else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let sealed = match up.kind {
            UpstreamKind::Data => link.sealer.seal(
                LinkKind::DataUp,
                up.listener,
                0,
                Some(up.src),
                up.datagram,
                &mut frame,
            ),
            UpstreamKind::Rebind {
                ticket,
                keepalive_seq,
                rebind_id,
                ..
            } => {
                let mut inner = Vec::with_capacity(256);
                RebindInner {
                    ticket,
                    keepalive_seq,
                    rebind_id,
                    datagram: up.datagram,
                }
                .encode(&mut inner);
                link.sealer.seal(
                    LinkKind::Rebind,
                    up.listener,
                    0,
                    Some(up.src),
                    &inner,
                    &mut frame,
                )
            }
        };
        let endpoint = link.opener.peer().unwrap_or(link.endpoint);
        drop(links);
        if sealed.is_err() || self.socket.try_send_to(&frame, endpoint).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }
}

/// Shared state of a running relay.
struct Shared {
    core: Mutex<Relay>,
    sockets: Vec<Arc<UdpSocket>>,
    relay: RelayId,
    port: Arc<dyn GatewayPort>,
    port_drops: AtomicU64,
    send_errors: AtomicU64,
}

/// Handle to a running relay.
#[derive(Clone)]
pub struct RelayHandle {
    shared: Arc<Shared>,
}

impl core::fmt::Debug for RelayHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RelayHandle")
            .field("relay", &self.shared.relay)
            .finish_non_exhaustive()
    }
}

/// Why a downstream send failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendDownError {
    /// The relay refused it.
    Refused(DropReason),
    /// No socket for the flow's listener slot.
    NoListener,
    /// The socket buffer was full or the send failed.
    Io,
}

impl RelayHandle {
    /// Runs `f` on the relay core (configuration, snapshots, attack mode, inspection).
    pub fn with_core<R>(&self, f: impl FnOnce(&mut Relay) -> R) -> R {
        let mut core = self
            .shared
            .core
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        f(&mut core)
    }

    /// The local address of listener slot `slot`.
    pub fn listener_addr(&self, slot: usize) -> Option<SocketAddr> {
        self.shared
            .sockets
            .get(slot)
            .and_then(|s| s.local_addr().ok())
    }

    /// Datagrams the gateway port refused (queue full or no link).
    pub fn port_drops(&self) -> u64 {
        self.shared.port_drops.load(Ordering::Relaxed)
    }

    /// Sends one gateway → client datagram after the relay's checks (flow, gateway, 3× bound).
    pub fn send_down(&self, p: &DownstreamPacket) -> Result<(), SendDownError> {
        if p.datagram.len() > MAX_CLIENT_DATAGRAM.saturating_add(48) {
            return Err(SendDownError::Io);
        }
        let slot = {
            let mut core = self
                .shared
                .core
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            core.on_downstream(
                &Downstream {
                    gateway: p.gateway,
                    dst: p.dst,
                    validated: p.validated,
                    close: p.close,
                    len: p.datagram.len(),
                },
                Instant::now(),
            )
            .map_err(SendDownError::Refused)?
        };
        let socket = self
            .shared
            .sockets
            .get(usize::from(slot.0))
            .ok_or(SendDownError::NoListener)?;
        socket.try_send_to(&p.datagram, p.dst).map_err(|_| {
            self.shared.send_errors.fetch_add(1, Ordering::Relaxed);
            SendDownError::Io
        })?;
        Ok(())
    }
}

/// A running relay: its handle and its tasks (aborted on drop).
#[derive(Debug)]
pub struct RelayServer {
    handle: RelayHandle,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl RelayServer {
    /// Starts listener tasks for `listeners` (slot *i* = `listeners[i]`) forwarding to `port`, plus a 1 s sweep.
    /// Must be called inside a tokio runtime.
    pub fn start(core: Relay, listeners: Vec<UdpSocket>, port: Arc<dyn GatewayPort>) -> Self {
        let relay = core.config().relay_id;
        let sockets: Vec<Arc<UdpSocket>> = listeners.into_iter().map(Arc::new).collect();
        let shared = Arc::new(Shared {
            core: Mutex::new(core),
            sockets: sockets.clone(),
            relay,
            port,
            port_drops: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
        });
        let mut tasks = Vec::new();
        for (i, sock) in sockets.into_iter().enumerate() {
            let shared = shared.clone();
            let slot = ListenerSlot(u8::try_from(i).unwrap_or(u8::MAX));
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                loop {
                    let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                        continue;
                    };
                    let Some(datagram) = buf.get(..n) else {
                        continue;
                    };
                    let mut core = shared.core.lock().unwrap_or_else(PoisonError::into_inner);
                    let verdict =
                        core.on_client_datagram(slot, src, datagram, Instant::now(), unix_now_ms());
                    if let Verdict::Forward(up) = verdict
                        && !shared.port.send_up(shared.relay, &up)
                    {
                        shared.port_drops.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
        let sweep = shared.clone();
        tasks.push(tokio::spawn(async move {
            let mut every = tokio::time::interval(Duration::from_secs(1));
            loop {
                every.tick().await;
                sweep
                    .core
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .sweep(Instant::now());
            }
        }));
        Self {
            handle: RelayHandle { shared },
            tasks,
        }
    }

    /// The handle.
    pub fn handle(&self) -> RelayHandle {
        self.handle.clone()
    }

    /// Starts the link receive task: authenticated `DataDown` frames on `link_socket` go to their clients.
    pub fn start_link_receiver(&mut self, link_socket: Arc<UdpSocket>, port: Arc<LinkPort>) {
        let handle = self.handle.clone();
        self.tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_LINK_DATAGRAM.saturating_add(64)];
            loop {
                let Ok((n, src)) = link_socket.recv_from(&mut buf).await else {
                    continue;
                };
                let Some(frame) = buf.get(..n) else { continue };
                match port.open_down(frame, src) {
                    Ok(Some(p)) => {
                        let _ = handle.send_down(&p);
                    }
                    Ok(None) => {}
                    Err(e) => tracing::debug!(target: "vn::relay", ?e, "link frame refused"),
                }
            }
        }));
    }
}

/// The gateway end of one relay link (used by the edge child of a distributed gateway node and by tests; the
/// gateway role itself never depends on this crate, contracts B2).
pub struct GatewayLinkEnd {
    sealer: LinkSealer,
    opener: LinkOpener,
}

impl core::fmt::Debug for GatewayLinkEnd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GatewayLinkEnd").finish_non_exhaustive()
    }
}

/// An upstream frame as the gateway sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpFrame {
    /// A client datagram.
    Data {
        /// Listener slot.
        listener: ListenerSlot,
        /// Client address.
        src: SocketAddr,
        /// Datagram.
        datagram: Vec<u8>,
    },
    /// A REBIND with the relay's opened ticket fields.
    Rebind {
        /// Listener slot.
        listener: ListenerSlot,
        /// Candidate address.
        src: SocketAddr,
        /// Opened ticket.
        ticket: crate::ticket::RouteTicket,
        /// Keep-alive sequence.
        keepalive_seq: u64,
        /// Rebind id.
        rebind_id: u64,
        /// The 160 B REBIND.
        datagram: Vec<u8>,
    },
    /// Keep-alive.
    KeepAlive,
}

impl GatewayLinkEnd {
    /// The gateway end of the link with `relay` under `key`.
    pub fn new(key: &LinkKey, relay: RelayId) -> Self {
        Self {
            sealer: LinkSealer::new(key, Direction::GatewayToRelay, relay),
            opener: LinkOpener::new(key, Direction::RelayToGateway, relay),
        }
    }

    /// Authenticates an upstream frame from the relay.
    pub fn open_up(&mut self, frame: &[u8], src: SocketAddr) -> Result<UpFrame, LinkError> {
        let f = self.opener.open(frame, src)?;
        let listener = f.header.listener;
        let addr = f.header.addr;
        match (f.header.kind, addr) {
            (LinkKind::DataUp, Some(src)) => Ok(UpFrame::Data {
                listener,
                src,
                datagram: f.inner.to_vec(),
            }),
            (LinkKind::Rebind, Some(src)) => {
                let r = RebindInner::decode(f.inner)?;
                Ok(UpFrame::Rebind {
                    listener,
                    src,
                    ticket: r.ticket,
                    keepalive_seq: r.keepalive_seq,
                    rebind_id: r.rebind_id,
                    datagram: r.datagram.to_vec(),
                })
            }
            (LinkKind::KeepAlive, _) => Ok(UpFrame::KeepAlive),
            _ => Err(LinkError::WrongPeer),
        }
    }

    /// Seals a downstream datagram for `dst`.
    pub fn seal_down(
        &mut self,
        dst: SocketAddr,
        validated: bool,
        close: bool,
        datagram: &[u8],
    ) -> Result<Vec<u8>, LinkError> {
        let mut flags = 0u8;
        if validated {
            flags |= FLAG_VALIDATED;
        }
        if close {
            flags |= FLAG_CLOSE;
        }
        let mut out = Vec::new();
        self.sealer.seal(
            LinkKind::DataDown,
            ListenerSlot(0),
            flags,
            Some(dst),
            datagram,
            &mut out,
        )?;
        Ok(out)
    }

    /// Seals a keep-alive (sent every 5 s; moves the relay's return address).
    pub fn seal_keepalive(&mut self) -> Result<Vec<u8>, LinkError> {
        let mut out = Vec::new();
        self.sealer
            .seal(LinkKind::KeepAlive, ListenerSlot(0), 0, None, &[], &mut out)?;
        Ok(out)
    }
}
