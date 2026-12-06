// SPDX-License-Identifier: MIT OR Apache-2.0
//! The bus runtime: a node-local [`Bus`] with one [`Link`] per peer connection.
//!
//! Both transports share everything in this module; only [`crate::transport`] differs.
//!
//! # Delivery semantics (contracts §3.3 B3, §5.2)
//!
//! - **Per-link FIFO** per plane: control frames (leases, map, fencing, sessions) use a separate send lane that is
//!   served first, so a data backlog never delays a heartbeat. Within a lane and on the receive side, order is FIFO.
//! - **At-most-once on link failure:** frames still queued when a link closes are dropped and counted, never
//!   replayed; pending requests fail with [`RpcError::LinkClosed`].
//! - **Bounded queues with backpressure:** every lane is capped in frames and bytes. [`Link::try_send`] fails with
//!   [`SendError::Backpressure`]; [`Link::send`] waits for room. A full inbox stops the link's reader, which stops
//!   the peer's writer (socket or channel buffer), which fills the peer's queue: backpressure reaches the sender.
//! - **RESYNC:** for tick-stream types ([`crate::msg::CellDelta`]) a subscriber whose oldest queued delta of a Cell
//!   is more than [`BusConfig::resync_lag_ticks`] (3) ticks behind, or whose queue is full, loses that Cell's queued
//!   deltas; the publisher gets [`SendError::ResyncRequired`] and every further delta of that Cell is refused until it
//!   sends a [`crate::msg::Resync`] keyframe (ADR-0002 §D9).
//! - **Requests** carry a deadline; the caller gets [`RpcError::DeadlineExceeded`] when it passes and a late answer is
//!   dropped. [`Bus::call_at_least_once`] retries one request (one CallId inside its body) until an overall deadline
//!   (resource service calls: 20 s, contracts §5.2).
//!
//! # Receive pipeline (B4, FZ-6)
//!
//! deny list → frame header → catalogue rule → kind → sender role/domain → receiver role → lease (wait ≤1 s for a
//! newer map) → body decode → body bindings → monotonic version → (deny-list side effect) → response matching or
//! inbox. Every refusal is dropped and counted; refusals with a security meaning emit a [`SecurityEvent`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::Instrument as _;
use vn_types::{BoundedString, CellId, CellLeaseToken, MessageType, NodeId, Tick};

use crate::authz::{
    AuthzViews, Denial, LeaseRule, LeaseStatus, Plane, Rule, StreamClass, check_addressed,
    check_kind, check_lease, check_receiver, check_sender,
};
use crate::frame::{
    DEFAULT_MAX_FRAME_LEN, FrameHeader, MAX_DEADLINE_MS, RpcMeta, SendMeta, decode_frame,
    encode_message,
};
use crate::identity::{DenyList, PeerIdentity};
use crate::msg::{BodyCtx, BusError, BusErrorCode, BusMessage, Message, Request, rule_for};
use crate::security::{SecurityEvent, SecurityEventKind, SecuritySink};
use crate::transport::{Sink, Source, SourceError, TransportKind};

// ---------------------------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------------------------

/// Bus limits. Every number is `[INVENTED]` unless noted; all are config defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusConfig {
    /// Largest frame accepted or sent (default 8 MiB + 64 KiB: one checkpoint batch, ADR-0008 §D4).
    pub max_frame_len: usize,
    /// Data-lane send queue cap in frames, per link.
    pub data_queue_frames: usize,
    /// Data-lane send queue cap in bytes, per link.
    pub data_queue_bytes: usize,
    /// Control-lane send queue cap in frames, per link.
    pub control_queue_frames: usize,
    /// Control-lane send queue cap in bytes, per link (≥ one maximum frame: `RtjReturn` is 8 MiB).
    pub control_queue_bytes: usize,
    /// Inbox capacity (inbound messages awaiting the role), per bus.
    pub inbox_capacity: usize,
    /// In-process wire capacity in frames (models socket buffers).
    pub wire_frames: usize,
    /// A subscriber more than this many ticks behind gets RESYNC (ADR-0002 §D9: 3).
    pub resync_lag_ticks: u64,
    /// Outstanding requests per link.
    pub max_pending_requests: usize,
    /// How long a frame whose lease is newer than the map waits for the map delta (ADR-0002 §D9: ≤1 s).
    pub lease_wait: Duration,
    /// Frames held per link while waiting for a lease (FIFO is kept by holding everything behind them).
    pub lease_wait_frames: usize,
    /// Malformed frames tolerated per window before the link closes.
    pub malformed_limit: u32,
    /// The malformed-frame window.
    pub malformed_window: Duration,
    /// TLS handshake timeout.
    pub handshake_timeout: Duration,
    /// Bytes the writer moves per wake-up before flushing.
    pub write_batch_bytes: usize,
}

impl Default for BusConfig {
    fn default() -> Self {
        Self {
            max_frame_len: DEFAULT_MAX_FRAME_LEN,
            data_queue_frames: 4096,
            data_queue_bytes: 16 * 1024 * 1024,
            control_queue_frames: 1024,
            control_queue_bytes: DEFAULT_MAX_FRAME_LEN.saturating_add(1024 * 1024),
            inbox_capacity: 4096,
            wire_frames: 64,
            resync_lag_ticks: 3,
            max_pending_requests: 1024,
            lease_wait: Duration::from_secs(1),
            lease_wait_frames: 1024,
            malformed_limit: 16,
            malformed_window: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(5),
            write_batch_bytes: 256 * 1024,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------------------------

/// A send was refused locally.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SendError {
    /// The link is closed.
    #[error("link closed")]
    Closed,
    /// The lane is full (frames or bytes).
    #[error("send queue full")]
    Backpressure,
    /// The subscriber lags: queued deltas of `cell` were dropped; send a `Resync` keyframe first.
    #[error("subscriber lagging: RESYNC required for {cell:?}")]
    ResyncRequired {
        /// The Cell whose stream needs a keyframe.
        cell: CellId,
    },
    /// The frame is larger than the lane can ever hold or than the maximum frame.
    #[error("frame of {len} bytes exceeds the limit {max}")]
    TooLarge {
        /// Frame size.
        len: usize,
        /// Limit.
        max: usize,
    },
    /// Encoding failed (a value exceeded its declared bound).
    #[error("encode: {0}")]
    Encode(#[from] vn_types::EncodeError),
    /// The receiver would refuse this frame (sender-side sanity check of the same rules).
    #[error("the receiver would refuse this message: {0}")]
    WouldBeDenied(Denial),
    /// The response type does not match the request.
    #[error("response type {got:?} does not answer this request (expected {expected:?})")]
    WrongResponseType {
        /// Expected type.
        expected: MessageType,
        /// Offered type.
        got: MessageType,
    },
    /// No responder (not a request, or already answered).
    #[error("no responder")]
    NoResponder,
    /// The request's deadline passed; the answer is dropped.
    #[error("request deadline passed")]
    DeadlinePassed,
}

/// A request failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RpcError {
    /// The request could not be sent.
    #[error(transparent)]
    Send(SendError),
    /// The deadline passed.
    #[error("deadline exceeded")]
    DeadlineExceeded,
    /// The link closed before an answer arrived (at-most-once: the request may or may not have run).
    #[error("link closed")]
    LinkClosed,
    /// Too many outstanding requests on this link.
    #[error("too many pending requests")]
    TooManyPending,
    /// The peer answered with a type that does not answer this request.
    #[error("bad response type {0:?}")]
    BadResponse(MessageType),
    /// The peer answered with a [`BusError`].
    #[error("remote error {code:?}: {detail}")]
    Remote {
        /// Code.
        code: BusErrorCode,
        /// Detail.
        detail: String,
    },
    /// No open link to the peer.
    #[error("no link to the peer")]
    NoLink,
}

impl From<SendError> for RpcError {
    fn from(e: SendError) -> Self {
        match e {
            SendError::Closed => RpcError::LinkClosed,
            other => RpcError::Send(other),
        }
    }
}

/// Why a link closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// Closed locally.
    Local,
    /// The peer closed or the channel ended.
    PeerClosed,
    /// I/O error.
    Io,
    /// The byte stream lost frame sync (bad `len`).
    Framing,
    /// Too many malformed frames.
    TooManyMalformed,
    /// The peer's certificate was deny-listed (B11).
    DenyListed,
    /// The bus was dropped.
    BusDropped,
}

// ---------------------------------------------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------------------------------------------

macro_rules! stats {
    ($( $(#[$m:meta])* $f:ident ),* $(,)?) => {
        #[derive(Debug, Default)]
        pub(crate) struct Stats { $( $f: AtomicU64, )* }

        /// A snapshot of link or bus counters.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub struct StatsSnapshot { $( $(#[$m])* pub $f: u64, )* }

        impl Stats {
            pub(crate) fn snapshot(&self) -> StatsSnapshot {
                StatsSnapshot { $( $f: self.$f.load(Ordering::Relaxed), )* }
            }
        }
    };
}

stats! {
    /// Frames handed to the transport.
    frames_sent,
    /// Bytes handed to the transport.
    bytes_sent,
    /// Frames read from the transport.
    frames_received,
    /// Bytes read from the transport.
    bytes_received,
    /// Messages delivered to the inbox.
    delivered,
    /// Responses matched to a pending request.
    responses,
    /// Responses with no pending request (late or unsolicited).
    late_responses,
    /// Frames refused as malformed (header, unknown type, body decode).
    malformed,
    /// Frames refused by authorization.
    denied,
    /// Frames that waited for a lease.
    lease_deferred,
    /// Frames dropped after waiting for a lease in vain.
    lease_expired,
    /// Sends refused for backpressure.
    backpressure,
    /// RESYNC events (a Cell's queued deltas dropped).
    resyncs,
    /// Queued deltas dropped by RESYNC.
    deltas_dropped,
    /// Queued frames dropped when the link closed.
    dropped_on_close,
    /// Requests answered after their deadline (dropped).
    late_answers,
}

impl Stats {
    fn add(&self, field: fn(&Stats) -> &AtomicU64, n: u64) {
        field(self).fetch_add(n, Ordering::Relaxed);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------------------------------------------
// Bus
// ---------------------------------------------------------------------------------------------------------------

/// Opaque per-bus link id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LinkId(u64);

/// A node's bus endpoint. Cheap to clone. Must be used inside a tokio runtime (links spawn tasks).
#[derive(Clone)]
pub struct Bus {
    inner: Arc<BusInner>,
}

pub(crate) struct BusInner {
    local: PeerIdentity,
    config: BusConfig,
    views: AuthzViews,
    security: Arc<dyn SecuritySink>,
    deny: DenyList,
    floors: Mutex<HashMap<MessageType, u64>>,
    inbox_tx: mpsc::Sender<Inbound>,
    inbox_rx: Mutex<Option<mpsc::Receiver<Inbound>>>,
    links: Mutex<HashMap<LinkId, Link>>,
    next_link: AtomicU64,
    lease_changed: Arc<Notify>,
    stats: Stats,
    keys: crate::identity::PeerKeys,
    local_key: std::sync::OnceLock<[u8; 32]>,
}

impl core::fmt::Debug for Bus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bus")
            .field("local", &self.inner.local)
            .finish_non_exhaustive()
    }
}

impl Bus {
    /// A bus for `local` (the identity its certificate carries, or the one the in-process bus attaches).
    pub fn new(
        local: PeerIdentity,
        config: BusConfig,
        views: AuthzViews,
        security: Arc<dyn SecuritySink>,
    ) -> Self {
        let (inbox_tx, inbox_rx) = mpsc::channel(config.inbox_capacity.max(1));
        Self {
            inner: Arc::new(BusInner {
                local,
                config,
                views,
                security,
                deny: DenyList::new(),
                floors: Mutex::new(HashMap::new()),
                inbox_tx,
                inbox_rx: Mutex::new(Some(inbox_rx)),
                links: Mutex::new(HashMap::new()),
                next_link: AtomicU64::new(1),
                lease_changed: Arc::new(Notify::new()),
                stats: Stats::default(),
                keys: crate::identity::PeerKeys::new(),
                local_key: std::sync::OnceLock::new(),
            }),
        }
    }

    /// This node's identity.
    pub fn local(&self) -> &PeerIdentity {
        &self.inner.local
    }
    /// The configuration.
    pub fn config(&self) -> &BusConfig {
        &self.inner.config
    }
    /// The deny list (shared with every link of this bus).
    pub fn deny_list(&self) -> &DenyList {
        &self.inner.deny
    }
    /// Takes the inbox (once).
    pub fn take_inbox(&self) -> Option<Inbox> {
        lock(&self.inner.inbox_rx).take().map(|rx| Inbox { rx })
    }
    /// Open links.
    pub fn links(&self) -> Vec<Link> {
        lock(&self.inner.links).values().cloned().collect()
    }
    /// The newest open link to `node`.
    pub fn link_to(&self, node: NodeId) -> Option<Link> {
        lock(&self.inner.links)
            .values()
            .filter(|l| l.peer().node() == node && !l.is_closed())
            .max_by_key(|l| l.id())
            .cloned()
    }
    /// Bus-wide counters.
    pub fn stats(&self) -> StatsSnapshot {
        self.inner.stats.snapshot()
    }

    /// The Ed25519 keys of authenticated peers (learned from their certificates when links come up).
    pub fn peer_keys(&self) -> &crate::identity::PeerKeys {
        &self.inner.keys
    }

    /// Sets this node's own Ed25519 public key (from its certificate; the in-process bus hands it to peers as mTLS
    /// would). The first value wins.
    pub fn set_local_key(&self, key: [u8; 32]) {
        let _ = self.inner.local_key.set(key);
        // A node trusts its own key for its own Offers (its Cells verify their own lineage).
        let _ = self.inner.keys.insert(self.inner.local.node(), key);
    }

    /// This node's own Ed25519 public key, if set.
    pub fn local_key(&self) -> Option<[u8; 32]> {
        self.inner.local_key.get().copied()
    }

    /// Emits a security event through the bus's sink.
    pub(crate) fn emit(&self, event: SecurityEvent) {
        self.inner.emit(event);
    }

    /// Tells waiting links that the lease view changed (call after applying a `PartitionMapDelta` or a grant).
    pub fn lease_view_changed(&self) {
        self.inner.lease_changed.notify_waiters();
    }

    /// Deny-lists nodes and closes every link to them (B11).
    pub fn deny_nodes(&self, nodes: impl IntoIterator<Item = NodeId>) {
        self.inner.deny_nodes(nodes);
    }

    /// True if `node` is currently on this bus's deny list (B11 / ADR-0014 §D5).
    pub fn is_denied(&self, node: NodeId) -> bool {
        self.inner.deny.contains(node)
    }

    /// True if this bus's own [`NodeId`] has been placed on its deny list (ADR-0014 §D5 self-exit check).
    pub fn is_self_denied(&self) -> bool {
        self.inner.deny.contains(self.inner.local.node())
    }

    /// One at-least-once call (contracts §5.2): the same request (and so the same CallId in its body) is re-sent on
    /// the current link to `peer` after an attempt timeout, a link failure or a `Busy`/`NoHandler` answer, until
    /// `deadline`. Receivers dedupe on the CallId (P3).
    pub async fn call_at_least_once<R: Request>(
        &self,
        peer: NodeId,
        req: &R,
        meta: SendMeta,
        deadline: Duration,
        attempt: Duration,
    ) -> Result<R::Response, RpcError> {
        let end = Instant::now()
            .checked_add(deadline)
            .ok_or(RpcError::DeadlineExceeded)?;
        let mut backoff = Duration::from_millis(50);
        loop {
            let now = Instant::now();
            if now >= end {
                return Err(RpcError::DeadlineExceeded);
            }
            let remaining = end.saturating_duration_since(now);
            if let Some(link) = self.link_to(peer) {
                match link.request(req, meta, remaining.min(attempt)).await {
                    Ok(r) => return Ok(r),
                    Err(
                        RpcError::DeadlineExceeded
                        | RpcError::LinkClosed
                        | RpcError::TooManyPending
                        | RpcError::NoLink
                        | RpcError::Send(SendError::Backpressure),
                    ) => {}
                    Err(RpcError::Remote {
                        code: BusErrorCode::Busy | BusErrorCode::NoHandler,
                        ..
                    }) => {}
                    Err(other) => return Err(other),
                }
            }
            let now = Instant::now();
            if now >= end {
                return Err(RpcError::DeadlineExceeded);
            }
            tokio::time::sleep(backoff.min(end.saturating_duration_since(now))).await;
            backoff = backoff.saturating_mul(2).min(Duration::from_secs(1));
        }
    }

    /// Attaches a connected transport as a link and starts its tasks.
    pub(crate) fn attach(
        &self,
        peer: PeerIdentity,
        transport: TransportKind,
        sink: Sink,
        source: Source,
    ) -> Link {
        let id = LinkId(self.inner.next_link.fetch_add(1, Ordering::Relaxed));
        let (closed_tx, _) = watch::channel(false);
        let link = Link {
            inner: Arc::new(LinkInner {
                id,
                bus: Arc::downgrade(&self.inner),
                peer,
                transport,
                limits: Limits::from(&self.inner.config),
                state: Mutex::new(LinkState::default()),
                writer_wake: Notify::new(),
                space: Notify::new(),
                lease_changed: self.inner.lease_changed.clone(),
                closed_tx,
                next_corr: AtomicU64::new(1),
                stats: Stats::default(),
            }),
        };
        lock(&self.inner.links).insert(id, link.clone());
        let span = tracing::info_span!(
            "bus.link",
            link = id.0,
            peer = %peer,
            transport = ?transport
        );
        tokio::spawn(writer_loop(link.inner.clone(), sink).instrument(span.clone()));
        tokio::spawn(reader_loop(link.inner.clone(), source).instrument(span));
        tracing::debug!(link = id.0, peer = %peer, ?transport, "bus link attached");
        link
    }
}

impl BusInner {
    fn emit(&self, event: SecurityEvent) {
        self.security.emit(&event);
    }

    fn deny_nodes(&self, nodes: impl IntoIterator<Item = NodeId>) {
        let added = self.deny.extend(nodes);
        if added.is_empty() {
            return;
        }
        let set: HashSet<NodeId> = added.into_iter().collect();
        // Retain historical Ed25519 keys in `self.keys` after deny-listing: NodeIds are never reused, new links and
        // handshakes are already blocked by `self.deny`, and live links are closed below (ADR-0014 §D5). Keeping the
        // dead node's public key is required by ADR-0003 (A3, A4, C6, H6-9) so crash-recovery sweeps, store lineage
        // checks, and gateways can verify legitimate pre-crash Offer/Commit proofs signed before exit.
        let victims: Vec<Link> = lock(&self.links)
            .values()
            .filter(|l| set.contains(&l.peer().node()))
            .cloned()
            .collect();
        for l in victims {
            self.emit(SecurityEvent::new(
                SecurityEventKind::CertRevoked,
                "B11",
                Some(l.peer().node()),
                l.peer().roles(),
                None,
                "certificate deny-listed; link closed",
            ));
            l.inner.close(CloseReason::DenyListed);
        }
    }

    /// Strictly increasing per (type) at this receiver; raises the floor on success.
    fn admit_version(&self, ty: MessageType, version: u64) -> Result<(), u64> {
        let mut floors = lock(&self.floors);
        match floors.get(&ty) {
            Some(&floor) if version <= floor => Err(floor),
            _ => {
                floors.insert(ty, version);
                Ok(())
            }
        }
    }
}

/// The receiving end of a bus: every authorized, decoded inbound message that is not a response.
#[derive(Debug)]
pub struct Inbox {
    rx: mpsc::Receiver<Inbound>,
}

impl Inbox {
    /// The next message (`None` once the bus is gone).
    pub async fn recv(&mut self) -> Option<Inbound> {
        self.rx.recv().await
    }
    /// The next message if one is ready.
    pub fn try_recv(&mut self) -> Option<Inbound> {
        self.rx.try_recv().ok()
    }
}

/// One inbound message.
#[derive(Debug)]
pub struct Inbound {
    /// The link it arrived on (reply or send further on it).
    pub link: Link,
    /// The frame header (tick, lease token, trace).
    pub header: FrameHeader,
    /// The decoded message.
    pub message: BusMessage,
    reply: Option<ReplyTo>,
}

#[derive(Debug)]
struct ReplyTo {
    link: Link,
    corr: u64,
    response: MessageType,
    deadline: Instant,
    done: bool,
}

impl Drop for ReplyTo {
    fn drop(&mut self) {
        if self.done || Instant::now() >= self.deadline {
            return;
        }
        // Fail fast instead of letting the caller wait for its deadline.
        let err = BusError {
            code: BusErrorCode::NoHandler,
            detail: BoundedString::empty(),
        };
        let _ = self
            .link
            .send_response_frame(&err, &SendMeta::default(), self.corr);
    }
}

impl Inbound {
    /// The sender's identity (certificate, or the identity the in-process bus attached).
    pub fn peer(&self) -> &PeerIdentity {
        self.link.peer()
    }
    /// True if this is a request awaiting an answer.
    pub fn is_request(&self) -> bool {
        self.reply.is_some()
    }
    /// The request's deadline on this node's clock.
    pub fn deadline(&self) -> Option<Instant> {
        self.reply.as_ref().map(|r| r.deadline)
    }

    /// Answers the request (non-blocking). Fails if the deadline passed (the answer is dropped, contracts §5.2) or
    /// the type does not answer this request.
    pub fn respond<M: Message>(&mut self, msg: &M, meta: SendMeta) -> Result<(), SendError> {
        let reply = self.reply.as_mut().ok_or(SendError::NoResponder)?;
        if M::TYPE != reply.response && M::TYPE != <BusError as vn_types::Versioned>::TYPE {
            return Err(SendError::WrongResponseType {
                expected: reply.response,
                got: M::TYPE,
            });
        }
        if Instant::now() >= reply.deadline {
            reply.done = true;
            self.link.inner.bus_stats(|s| &s.late_answers, 1);
            self.reply = None;
            return Err(SendError::DeadlinePassed);
        }
        let out = self.link.send_response_frame(msg, &meta, reply.corr);
        if !matches!(out, Err(SendError::Backpressure)) {
            reply.done = true;
            self.reply = None;
        }
        out
    }

    /// Answers with a [`BusError`].
    pub fn respond_error(&mut self, code: BusErrorCode, detail: &str) -> Result<(), SendError> {
        let detail = BoundedString::try_from(detail.get(..detail.len().min(256)).unwrap_or(""))
            .unwrap_or_default();
        self.respond(&BusError { code, detail }, SendMeta::default())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Link
// ---------------------------------------------------------------------------------------------------------------

/// One connection to a peer. Cheap to clone; all clones share the link.
#[derive(Clone)]
pub struct Link {
    inner: Arc<LinkInner>,
}

impl core::fmt::Debug for Link {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Link")
            .field("id", &self.inner.id)
            .field("peer", &self.inner.peer)
            .field("transport", &self.inner.transport)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy)]
struct Limits {
    max_frame_len: usize,
    lane_frames: [usize; 2],
    lane_bytes: [usize; 2],
    resync_lag_ticks: u64,
    max_pending: usize,
    lease_wait: Duration,
    lease_wait_frames: usize,
    malformed_limit: u32,
    malformed_window: Duration,
    write_batch_bytes: usize,
}

impl From<&BusConfig> for Limits {
    fn from(c: &BusConfig) -> Self {
        Self {
            max_frame_len: c.max_frame_len,
            lane_frames: [c.data_queue_frames, c.control_queue_frames],
            lane_bytes: [c.data_queue_bytes, c.control_queue_bytes],
            resync_lag_ticks: c.resync_lag_ticks,
            max_pending: c.max_pending_requests,
            lease_wait: c.lease_wait,
            lease_wait_frames: c.lease_wait_frames.max(1),
            malformed_limit: c.malformed_limit,
            malformed_window: c.malformed_window,
            write_batch_bytes: c.write_batch_bytes.max(1),
        }
    }
}

pub(crate) struct LinkInner {
    id: LinkId,
    bus: Weak<BusInner>,
    peer: PeerIdentity,
    transport: TransportKind,
    limits: Limits,
    state: Mutex<LinkState>,
    writer_wake: Notify,
    space: Notify,
    lease_changed: Arc<Notify>,
    closed_tx: watch::Sender<bool>,
    next_corr: AtomicU64,
    stats: Stats,
}

#[derive(Default)]
struct LinkState {
    queue: OutQueue,
    pending: HashMap<u64, Pending>,
    closed: Option<CloseReason>,
}

struct Pending {
    expect: MessageType,
    /// The response and the `(cell, lease_epoch)` of its frame header (checked by the receive pipeline).
    tx: oneshot::Sender<Result<(BusMessage, Option<CellLeaseToken>), RpcError>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamTag {
    None,
    Delta { cell: CellId, tick: Tick },
    Keyframe { cell: CellId, tick: Tick },
}

impl StreamTag {
    const fn cell_tick(self) -> Option<(CellId, Tick)> {
        match self {
            StreamTag::None => None,
            StreamTag::Delta { cell, tick } | StreamTag::Keyframe { cell, tick } => {
                Some((cell, tick))
            }
        }
    }
}

struct OutFrame {
    bytes: Bytes,
    tag: StreamTag,
}

#[derive(Default)]
struct OutQueue {
    /// `[data, control]`.
    lanes: [VecDeque<OutFrame>; 2],
    bytes: [usize; 2],
    /// Ticks of queued stream frames per Cell, in queue order.
    streams: HashMap<CellId, VecDeque<Tick>>,
    resync_pending: HashSet<CellId>,
}

const fn lane(plane: Plane) -> usize {
    match plane {
        Plane::Data => 0,
        Plane::Control => 1,
    }
}

impl OutQueue {
    fn has_room(&self, lane: usize, len: usize, limits: &Limits) -> bool {
        let frames = self.lanes.get(lane).map_or(usize::MAX, VecDeque::len);
        let bytes = self.bytes.get(lane).copied().unwrap_or(usize::MAX);
        let max_frames = limits.lane_frames.get(lane).copied().unwrap_or(0);
        let max_bytes = limits.lane_bytes.get(lane).copied().unwrap_or(0);
        frames < max_frames && bytes.saturating_add(len) <= max_bytes
    }

    fn push(&mut self, lane: usize, frame: OutFrame) {
        if let Some((cell, tick)) = frame.tag.cell_tick() {
            self.streams.entry(cell).or_default().push_back(tick);
        }
        if let Some(b) = self.bytes.get_mut(lane) {
            *b = b.saturating_add(frame.bytes.len());
        }
        if let Some(q) = self.lanes.get_mut(lane) {
            q.push_back(frame);
        }
    }

    /// Drops every queued stream frame of `cell`; returns how many.
    fn drop_stream(&mut self, cell: CellId) -> u64 {
        let mut dropped = 0u64;
        let mut freed = 0usize;
        if let Some(q) = self.lanes.get_mut(lane(Plane::Data)) {
            q.retain(|f| {
                let hit = f.tag.cell_tick().is_some_and(|(c, _)| c == cell);
                if hit {
                    dropped = dropped.saturating_add(1);
                    freed = freed.saturating_add(f.bytes.len());
                }
                !hit
            });
        }
        if let Some(b) = self.bytes.get_mut(lane(Plane::Data)) {
            *b = b.saturating_sub(freed);
        }
        self.streams.remove(&cell);
        dropped
    }

    /// Pops up to `max_bytes` (at least one frame), control lane first.
    fn pop_batch(&mut self, max_bytes: usize) -> Vec<Bytes> {
        let mut out = Vec::new();
        let mut taken = 0usize;
        for lane in [lane(Plane::Control), lane(Plane::Data)] {
            while let Some(q) = self.lanes.get_mut(lane) {
                let Some(next_len) = q.front().map(|f| f.bytes.len()) else {
                    break;
                };
                if !out.is_empty() && taken.saturating_add(next_len) > max_bytes {
                    return out;
                }
                let Some(f) = q.pop_front() else {
                    break;
                };
                if let Some(b) = self.bytes.get_mut(lane) {
                    *b = b.saturating_sub(f.bytes.len());
                }
                if let Some((cell, _)) = f.tag.cell_tick()
                    && let Some(ticks) = self.streams.get_mut(&cell)
                {
                    ticks.pop_front();
                    if ticks.is_empty() {
                        self.streams.remove(&cell);
                    }
                }
                taken = taken.saturating_add(f.bytes.len());
                out.push(f.bytes);
            }
        }
        out
    }

    fn clear(&mut self) -> u64 {
        let n = self
            .lanes
            .iter()
            .map(|q| u64::try_from(q.len()).unwrap_or(u64::MAX))
            .fold(0u64, u64::saturating_add);
        *self = OutQueue::default();
        n
    }
}

impl Link {
    /// The link id (unique per bus).
    pub fn id(&self) -> LinkId {
        self.inner.id
    }
    /// The peer's identity.
    pub fn peer(&self) -> &PeerIdentity {
        &self.inner.peer
    }
    /// The transport.
    pub fn transport(&self) -> TransportKind {
        self.inner.transport
    }
    /// True once closed.
    pub fn is_closed(&self) -> bool {
        lock(&self.inner.state).closed.is_some()
    }
    /// Why it closed.
    pub fn close_reason(&self) -> Option<CloseReason> {
        lock(&self.inner.state).closed
    }
    /// Closes the link: queued frames are dropped (at-most-once), pending requests fail.
    pub fn close(&self) {
        self.inner.close(CloseReason::Local);
    }
    /// Waits until the link is closed.
    pub async fn closed(&self) {
        let mut rx = self.inner.closed_tx.subscribe();
        wait_closed(&mut rx).await;
    }
    /// Link counters.
    pub fn stats(&self) -> StatsSnapshot {
        self.inner.stats.snapshot()
    }
    /// Frames currently queued for sending (both lanes).
    pub fn queued_frames(&self) -> usize {
        let st = lock(&self.inner.state);
        st.queue.lanes.iter().map(VecDeque::len).sum()
    }

    /// Sends a one-way message without waiting. Tick-stream types follow the RESYNC rule.
    pub fn try_send<M: Message>(&self, msg: &M, meta: SendMeta) -> Result<(), SendError> {
        let (frame, plane, tag) = self.prepare(msg, &meta, RpcMeta::None)?;
        self.inner.try_enqueue(frame, plane, tag)
    }

    /// Sends a one-way message, waiting for queue room (backpressure). Tick-stream types never wait: a lagging
    /// subscriber returns [`SendError::ResyncRequired`] at once.
    pub async fn send<M: Message>(&self, msg: &M, meta: SendMeta) -> Result<(), SendError> {
        let (frame, plane, tag) = self.prepare(msg, &meta, RpcMeta::None)?;
        self.inner.enqueue_wait(frame, plane, tag).await
    }

    /// Sends a request and waits for its answer until `timeout` (which is also sent to the receiver).
    pub async fn request<R: Request>(
        &self,
        req: &R,
        meta: SendMeta,
        timeout: Duration,
    ) -> Result<R::Response, RpcError> {
        self.request_leased(req, meta, timeout)
            .await
            .map(|(r, _)| r)
    }

    /// Like [`Link::request`], also returning the `(cell, lease_epoch)` the response frame carried. For responses
    /// whose rule requires a lease (e.g. `AuthorityAnswer`), the receive pipeline has checked it is the responder's
    /// current lease (B4), so the caller learns **which** Cell answered.
    pub async fn request_leased<R: Request>(
        &self,
        req: &R,
        meta: SendMeta,
        timeout: Duration,
    ) -> Result<(R::Response, Option<CellLeaseToken>), RpcError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(RpcError::DeadlineExceeded)?;
        let deadline_ms = u32::try_from(timeout.as_millis())
            .unwrap_or(u32::MAX)
            .clamp(1, MAX_DEADLINE_MS);
        let corr = self.inner.next_corr.fetch_add(1, Ordering::Relaxed).max(1);
        let (frame, plane, tag) = self
            .prepare(req, &meta, RpcMeta::Request { corr, deadline_ms })
            .map_err(RpcError::from)?;
        let (tx, rx) = oneshot::channel();
        {
            let mut st = lock(&self.inner.state);
            if st.closed.is_some() {
                return Err(RpcError::LinkClosed);
            }
            if st.pending.len() >= self.inner.limits.max_pending {
                return Err(RpcError::TooManyPending);
            }
            st.pending.insert(
                corr,
                Pending {
                    expect: <R::Response as vn_types::Versioned>::TYPE,
                    tx,
                },
            );
        }
        let _guard = PendingGuard {
            link: &self.inner,
            corr,
        };
        let exchange = async {
            self.inner.enqueue_wait(frame, plane, tag).await?;
            rx.await.map_err(|_| RpcError::LinkClosed)?
        };
        let (msg, lease) = match tokio::time::timeout_at(deadline, exchange).await {
            Err(_) => return Err(RpcError::DeadlineExceeded),
            Ok(r) => r?,
        };
        match msg {
            BusMessage::BusError(e) => Err(RpcError::Remote {
                code: e.code,
                detail: e.detail.as_str().to_owned(),
            }),
            other => R::Response::try_from(other)
                .map(|r| (r, lease))
                .map_err(|m| RpcError::BadResponse(m.message_type())),
        }
    }

    /// Queues an already built frame on the data lane, bypassing every sender-side check. A conformance and fuzzing
    /// hook: receivers apply all their checks, so this grants nothing a hostile peer does not already have.
    pub fn send_raw_frame(&self, frame: Bytes) -> Result<(), SendError> {
        self.inner.try_enqueue(frame, Plane::Data, StreamTag::None)
    }

    fn send_response_frame<M: Message>(
        &self,
        msg: &M,
        meta: &SendMeta,
        corr: u64,
    ) -> Result<(), SendError> {
        let (frame, plane, _) = self.prepare(msg, meta, RpcMeta::Response { corr })?;
        self.inner.try_enqueue(frame, plane, StreamTag::None)
    }

    /// Builds the frame after the same kind/role checks the receiver applies (sender-side sanity only).
    fn prepare<M: Message>(
        &self,
        msg: &M,
        meta: &SendMeta,
        rpc: RpcMeta,
    ) -> Result<(Bytes, Plane, StreamTag), SendError> {
        let rule: &Rule = &M::RULE;
        check_kind(rule, &rpc, meta.lease.is_some()).map_err(SendError::WouldBeDenied)?;
        check_addressed(rule, meta.to.is_some()).map_err(SendError::WouldBeDenied)?;
        if let Some(bus) = self.inner.bus.upgrade() {
            check_sender(rule, &bus.local).map_err(SendError::WouldBeDenied)?;
        }
        check_receiver(rule, &self.inner.peer).map_err(SendError::WouldBeDenied)?;
        let frame = encode_message(msg, meta, rpc, self.inner.limits.max_frame_len).map_err(
            |e| match e {
                vn_types::EncodeError::CapacityExceeded { needed, max } => {
                    SendError::TooLarge { len: needed, max }
                }
                other => SendError::Encode(other),
            },
        )?;
        let tag = match (rule.stream, meta.lease) {
            (StreamClass::TickDelta, Some(t)) => StreamTag::Delta {
                cell: t.cell,
                tick: meta.tick,
            },
            (StreamClass::Keyframe, Some(t)) => StreamTag::Keyframe {
                cell: t.cell,
                tick: meta.tick,
            },
            _ => StreamTag::None,
        };
        Ok((frame, rule.plane, tag))
    }
}

struct PendingGuard<'a> {
    link: &'a LinkInner,
    corr: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        lock(&self.link.state).pending.remove(&self.corr);
    }
}

impl LinkInner {
    fn bus_stats(&self, field: fn(&Stats) -> &AtomicU64, n: u64) {
        self.stats.add(field, n);
        if let Some(bus) = self.bus.upgrade() {
            bus.stats.add(field, n);
        }
    }

    fn try_enqueue(&self, frame: Bytes, plane: Plane, tag: StreamTag) -> Result<(), SendError> {
        let len = frame.len();
        let ln = lane(plane);
        let lane_max = self.limits.lane_bytes.get(ln).copied().unwrap_or(0);
        if len > self.limits.max_frame_len || len > lane_max {
            return Err(SendError::TooLarge {
                len,
                max: self.limits.max_frame_len.min(lane_max),
            });
        }
        {
            let mut st = lock(&self.state);
            if st.closed.is_some() {
                return Err(SendError::Closed);
            }
            let room = st.queue.has_room(ln, len, &self.limits);
            match tag {
                StreamTag::None => {
                    if !room {
                        drop(st);
                        self.bus_stats(|s| &s.backpressure, 1);
                        return Err(SendError::Backpressure);
                    }
                }
                StreamTag::Delta { cell, tick } => {
                    if st.queue.resync_pending.contains(&cell) {
                        return Err(SendError::ResyncRequired { cell });
                    }
                    let lag = self.limits.resync_lag_ticks;
                    let lagging = st
                        .queue
                        .streams
                        .get(&cell)
                        .and_then(VecDeque::front)
                        .and_then(|oldest| tick.checked_since(*oldest))
                        .is_some_and(|behind| behind.get() > lag);
                    if lagging || !room {
                        let dropped = st.queue.drop_stream(cell);
                        st.queue.resync_pending.insert(cell);
                        drop(st);
                        self.bus_stats(|s| &s.resyncs, 1);
                        self.bus_stats(|s| &s.deltas_dropped, dropped);
                        tracing::debug!(?cell, dropped, "subscriber lagging: RESYNC required");
                        return Err(SendError::ResyncRequired { cell });
                    }
                }
                StreamTag::Keyframe { cell, .. } => {
                    // The keyframe supersedes every queued frame of the Cell's stream.
                    let dropped = st.queue.drop_stream(cell);
                    if dropped > 0 {
                        self.stats.add(|s| &s.deltas_dropped, dropped);
                    }
                    if !st.queue.has_room(ln, len, &self.limits) {
                        st.queue.resync_pending.insert(cell);
                        drop(st);
                        self.bus_stats(|s| &s.backpressure, 1);
                        return Err(SendError::Backpressure);
                    }
                    st.queue.resync_pending.remove(&cell);
                }
            }
            st.queue.push(ln, OutFrame { bytes: frame, tag });
        }
        self.writer_wake.notify_one();
        Ok(())
    }

    async fn enqueue_wait(
        &self,
        frame: Bytes,
        plane: Plane,
        tag: StreamTag,
    ) -> Result<(), SendError> {
        let mut closed = self.closed_tx.subscribe();
        loop {
            let space = self.space.notified();
            tokio::pin!(space);
            space.as_mut().enable();
            match self.try_enqueue(frame.clone(), plane, tag) {
                Err(SendError::Backpressure) => {}
                other => return other,
            }
            tokio::select! {
                _ = &mut space => {}
                _ = wait_closed(&mut closed) => return Err(SendError::Closed),
            }
        }
    }

    fn close(&self, reason: CloseReason) {
        let (pending, dropped) = {
            let mut st = lock(&self.state);
            if st.closed.is_some() {
                return;
            }
            st.closed = Some(reason);
            let dropped = st.queue.clear();
            (core::mem::take(&mut st.pending), dropped)
        };
        if dropped > 0 {
            self.bus_stats(|s| &s.dropped_on_close, dropped);
        }
        for (_, p) in pending {
            let _ = p.tx.send(Err(RpcError::LinkClosed));
        }
        self.closed_tx.send_replace(true);
        self.space.notify_waiters();
        self.writer_wake.notify_one();
        if let Some(bus) = self.bus.upgrade() {
            lock(&bus.links).remove(&self.id);
        }
        tracing::debug!(link = self.id.0, peer = %self.peer, ?reason, dropped, "bus link closed");
    }

    fn complete(&self, bus: &BusInner, corr: u64, msg: BusMessage, lease: Option<CellLeaseToken>) {
        let pending = lock(&self.state).pending.remove(&corr);
        let Some(p) = pending else {
            self.bus_stats(|s| &s.late_responses, 1);
            tracing::debug!(corr, ty = ?msg.message_type(), "response without a pending request dropped");
            return;
        };
        let ty = msg.message_type();
        if ty == p.expect || matches!(msg, BusMessage::BusError(_)) {
            self.bus_stats(|s| &s.responses, 1);
            let _ = p.tx.send(Ok((msg, lease)));
        } else {
            bus.emit(SecurityEvent::new(
                SecurityEventKind::BadResponse,
                "B4",
                Some(self.peer.node()),
                self.peer.roles(),
                Some(ty),
                format!("expected {:?}", p.expect),
            ));
            let _ = p.tx.send(Err(RpcError::BadResponse(ty)));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tasks
// ---------------------------------------------------------------------------------------------------------------

async fn writer_loop(link: Arc<LinkInner>, mut sink: Sink) {
    let mut closed = link.closed_tx.subscribe();
    'outer: loop {
        let wake = link.writer_wake.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        let batch = {
            let mut st = lock(&link.state);
            if st.closed.is_some() {
                break;
            }
            st.queue.pop_batch(link.limits.write_batch_bytes)
        };
        if batch.is_empty() {
            tokio::select! {
                _ = &mut wake => continue,
                _ = wait_closed(&mut closed) => break,
            }
        }
        link.space.notify_waiters();
        let total = batch.len();
        for (i, frame) in batch.iter().enumerate() {
            // Frames of the batch not yet written when the link closes are dropped (at-most-once) and counted.
            let unsent = u64::try_from(total.saturating_sub(i)).unwrap_or(u64::MAX);
            let res = tokio::select! {
                r = sink.write(frame) => r,
                _ = wait_closed(&mut closed) => {
                    link.bus_stats(|s| &s.dropped_on_close, unsent);
                    break 'outer;
                }
            };
            if res.is_err() {
                link.close(CloseReason::Io);
                link.bus_stats(|s| &s.dropped_on_close, unsent);
                break 'outer;
            }
            link.bus_stats(|s| &s.frames_sent, 1);
            link.bus_stats(
                |s| &s.bytes_sent,
                u64::try_from(frame.len()).unwrap_or(u64::MAX),
            );
        }
        if sink.flush().await.is_err() {
            link.close(CloseReason::Io);
            break;
        }
    }
    sink.shutdown().await;
}

struct Deferred {
    frame: Bytes,
    /// Set when the frame first needed a lease at the head of the queue.
    deadline: Option<Instant>,
}

enum Step {
    Done,
    NeedsLease,
    Fatal(CloseReason),
}

struct MalformedWindow {
    start: Instant,
    count: u32,
}

async fn reader_loop(link: Arc<LinkInner>, mut source: Source) {
    // One receiver for the select below, one for the pipeline's inbox wait.
    let mut closed_sel = link.closed_tx.subscribe();
    let mut closed = link.closed_tx.subscribe();
    let mut deferred: VecDeque<Deferred> = VecDeque::new();
    let mut malformed = MalformedWindow {
        start: Instant::now(),
        count: 0,
    };
    let lease_notify = link.lease_changed.clone();
    loop {
        let Some(bus) = link.bus.upgrade() else {
            link.close(CloseReason::BusDropped);
            return;
        };
        let lease_changed = lease_notify.notified();
        tokio::pin!(lease_changed);
        lease_changed.as_mut().enable();

        // Retry frames waiting for a lease, strictly in arrival order.
        while let Some(front) = deferred.front_mut() {
            match process(&link, &bus, &front.frame, &mut malformed, &mut closed).await {
                Step::Done => {
                    deferred.pop_front();
                }
                Step::NeedsLease => {
                    let now = Instant::now();
                    let deadline = *front.deadline.get_or_insert_with(|| {
                        now.checked_add(link.limits.lease_wait).unwrap_or(now)
                    });
                    if now >= deadline {
                        deferred.pop_front();
                        link.bus_stats(|s| &s.lease_expired, 1);
                        tracing::debug!("frame dropped: lease still unknown after the wait");
                    } else {
                        break;
                    }
                }
                Step::Fatal(reason) => {
                    link.close(reason);
                    return;
                }
            }
        }
        let head_deadline = deferred.front().and_then(|d| d.deadline);
        let can_read = deferred.len() < link.limits.lease_wait_frames;
        drop(bus);

        tokio::select! {
            biased;
            _ = wait_closed(&mut closed_sel) => return,
            r = source.next_frame(), if can_read => match r {
                Ok(frame) => {
                    link.bus_stats(|s| &s.frames_received, 1);
                    link.bus_stats(|s| &s.bytes_received, u64::try_from(frame.len()).unwrap_or(u64::MAX));
                    if !deferred.is_empty() {
                        deferred.push_back(Deferred { frame, deadline: None });
                        continue;
                    }
                    let Some(bus) = link.bus.upgrade() else {
                        link.close(CloseReason::BusDropped);
                        return;
                    };
                    match process(&link, &bus, &frame, &mut malformed, &mut closed).await {
                        Step::Done => {}
                        Step::NeedsLease => {
                            link.bus_stats(|s| &s.lease_deferred, 1);
                            let deadline = Instant::now().checked_add(link.limits.lease_wait);
                            deferred.push_back(Deferred { frame, deadline });
                        }
                        Step::Fatal(reason) => {
                            link.close(reason);
                            return;
                        }
                    }
                }
                Err(SourceError::Eof) => {
                    link.close(CloseReason::PeerClosed);
                    return;
                }
                Err(SourceError::Io(e)) => {
                    tracing::debug!(error = %e, "bus link read error");
                    link.close(CloseReason::Io);
                    return;
                }
                Err(SourceError::Framing(e)) => {
                    if let Some(bus) = link.bus.upgrade() {
                        bus.emit(SecurityEvent::new(
                            SecurityEventKind::DecodeError,
                            "I0",
                            Some(link.peer.node()),
                            link.peer.roles(),
                            None,
                            e.to_string(),
                        ));
                    }
                    link.bus_stats(|s| &s.malformed, 1);
                    link.close(CloseReason::Framing);
                    return;
                }
            },
            _ = &mut lease_changed, if !deferred.is_empty() => {}
            _ = sleep_until_opt(head_deadline), if head_deadline.is_some() => {}
        }
    }
}

/// Resolves once the link is closed. `Send`, unlike `watch::Receiver::wait_for` (whose guard is not).
async fn wait_closed(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => core::future::pending().await,
    }
}

/// Runs the receive pipeline on one frame.
async fn process(
    link: &Arc<LinkInner>,
    bus: &Arc<BusInner>,
    frame: &Bytes,
    malformed: &mut MalformedWindow,
    closed: &mut watch::Receiver<bool>,
) -> Step {
    let peer = &link.peer;
    // B11 first: nothing from a deny-listed certificate is looked at, not even its header.
    if bus.deny.contains(peer.node()) {
        bus.emit(SecurityEvent::new(
            SecurityEventKind::CertRevoked,
            "B11",
            Some(peer.node()),
            peer.roles(),
            None,
            "frame from a deny-listed certificate",
        ));
        return Step::Fatal(CloseReason::DenyListed);
    }
    let decoded = match decode_frame(frame, link.limits.max_frame_len) {
        Ok(f) => f,
        Err(e) => {
            let fatal = e.is_fatal();
            return refuse_malformed(link, bus, malformed, None, e.to_string(), fatal);
        }
    };
    let header = decoded.header;
    let Some(rule) = rule_for(header.ty) else {
        return refuse_malformed(
            link,
            bus,
            malformed,
            Some(header.ty),
            "unknown message type".into(),
            false,
        );
    };
    if let Err(d) = check_kind(rule, &header.rpc, header.lease.is_some()) {
        deny(link, bus, Some(header.ty), &d);
        return Step::Done;
    }
    if let Err(d) = check_addressed(rule, header.to.is_some()) {
        deny(link, bus, Some(header.ty), &d);
        return Step::Done;
    }
    if let Err(d) = check_sender(rule, peer).and_then(|()| check_receiver(rule, &bus.local)) {
        deny(link, bus, Some(header.ty), &d);
        return Step::Done;
    }
    if rule.lease == LeaseRule::Required
        && let Some(token) = header.lease
    {
        match check_lease(bus.views.leases.as_ref(), token, peer.node()) {
            LeaseStatus::Current => {}
            LeaseStatus::Unknown => return Step::NeedsLease,
            LeaseStatus::Denied(d) => {
                deny(link, bus, Some(header.ty), &d.into_denial(token));
                return Step::Done;
            }
        }
    }
    let message = match BusMessage::decode(header.ty, header.ver, decoded.body) {
        Ok(m) => m,
        Err(e) => {
            return refuse_malformed(link, bus, malformed, Some(header.ty), e.to_string(), false);
        }
    };
    let ctx = BodyCtx {
        local: &bus.local,
        sender: peer,
        header: &header,
        views: &bus.views,
    };
    if let Err(d) = message.check_body(&ctx) {
        deny(link, bus, Some(header.ty), &d);
        return Step::Done;
    }
    if rule.monotonic
        && let Some(v) = message.monotonic_version()
        && let Err(floor) = bus.admit_version(header.ty, v)
    {
        deny(
            link,
            bus,
            Some(header.ty),
            &Denial::VersionRegression {
                ty: rule.name,
                got: v,
                floor,
            },
        );
        return Step::Done;
    }
    if let BusMessage::CertDenyList(m) = &message {
        bus.deny_nodes(m.nodes.iter().copied());
    }
    let reply = match header.rpc {
        RpcMeta::Response { corr } => {
            link.complete(bus, corr, message, header.lease);
            return Step::Done;
        }
        RpcMeta::Request { corr, deadline_ms } => {
            let now = Instant::now();
            let deadline = now
                .checked_add(Duration::from_millis(u64::from(deadline_ms)))
                .unwrap_or(now);
            let response = match rule.kind {
                crate::authz::Kind::Request { response } => response,
                _ => return Step::Done,
            };
            Some(ReplyTo {
                link: Link {
                    inner: link.clone(),
                },
                corr,
                response,
                deadline,
                done: false,
            })
        }
        RpcMeta::None => None,
    };
    let inbound = Inbound {
        link: Link {
            inner: link.clone(),
        },
        header,
        message,
        reply,
    };
    tokio::select! {
        r = bus.inbox_tx.send(inbound) => {
            if r.is_ok() {
                link.bus_stats(|s| &s.delivered, 1);
            }
            Step::Done
        }
        _ = wait_closed(closed) => Step::Fatal(CloseReason::Local),
    }
}

fn refuse_malformed(
    link: &LinkInner,
    bus: &BusInner,
    window: &mut MalformedWindow,
    ty: Option<MessageType>,
    detail: String,
    fatal: bool,
) -> Step {
    link.bus_stats(|s| &s.malformed, 1);
    bus.emit(SecurityEvent::new(
        SecurityEventKind::DecodeError,
        "I0",
        Some(link.peer.node()),
        link.peer.roles(),
        ty,
        detail,
    ));
    if fatal {
        return Step::Fatal(CloseReason::Framing);
    }
    let now = Instant::now();
    if now.saturating_duration_since(window.start) > link.limits.malformed_window {
        window.start = now;
        window.count = 0;
    }
    window.count = window.count.saturating_add(1);
    if window.count > link.limits.malformed_limit {
        return Step::Fatal(CloseReason::TooManyMalformed);
    }
    Step::Done
}

fn deny(link: &LinkInner, bus: &BusInner, ty: Option<MessageType>, d: &Denial) {
    link.bus_stats(|s| &s.denied, 1);
    tracing::debug!(peer = %link.peer, ?ty, denial = %d, "bus frame refused");
    if let Some(kind) = d.event_kind() {
        bus.emit(SecurityEvent::new(
            kind,
            d.clause(),
            Some(link.peer.node()),
            link.peer.roles(),
            ty,
            d.to_string(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(n: u8, len: usize, tag: StreamTag) -> OutFrame {
        OutFrame {
            bytes: Bytes::from(vec![n; len]),
            tag,
        }
    }

    fn delta(cell: u32, tick: u64) -> StreamTag {
        StreamTag::Delta {
            cell: CellId::new(cell),
            tick: Tick::new(tick),
        }
    }

    #[test]
    fn control_lane_first_and_fifo_within_each_lane() {
        let mut q = OutQueue::default();
        let data = lane(Plane::Data);
        let control = lane(Plane::Control);
        q.push(data, frame(1, 10, StreamTag::None));
        q.push(data, frame(2, 10, StreamTag::None));
        q.push(control, frame(3, 10, StreamTag::None));
        q.push(data, frame(4, 10, StreamTag::None));
        q.push(control, frame(5, 10, StreamTag::None));
        let order: Vec<u8> = q.pop_batch(usize::MAX).iter().map(|b| b[0]).collect();
        assert_eq!(order, vec![3, 5, 1, 2, 4]);
        assert_eq!(q.bytes, [0, 0]);
    }

    #[test]
    fn pop_batch_respects_the_byte_budget_but_always_makes_progress() {
        let mut q = OutQueue::default();
        q.push(0, frame(1, 100, StreamTag::None));
        q.push(0, frame(2, 100, StreamTag::None));
        assert_eq!(
            q.pop_batch(10).len(),
            1,
            "an oversized frame still goes out alone"
        );
        assert_eq!(q.pop_batch(150).len(), 1);
        assert!(q.pop_batch(150).is_empty());
    }

    #[test]
    fn stream_bookkeeping_tracks_and_drops_per_cell() {
        let mut q = OutQueue::default();
        q.push(0, frame(1, 10, delta(1, 1)));
        q.push(0, frame(2, 10, delta(2, 1)));
        q.push(0, frame(3, 10, delta(1, 2)));
        q.push(0, frame(4, 10, StreamTag::None));
        assert_eq!(q.streams.get(&CellId::new(1)).map(VecDeque::len), Some(2));
        assert_eq!(q.drop_stream(CellId::new(1)), 2);
        assert!(!q.streams.contains_key(&CellId::new(1)));
        assert_eq!(q.bytes[0], 20);
        let rest: Vec<u8> = q.pop_batch(usize::MAX).iter().map(|b| b[0]).collect();
        assert_eq!(rest, vec![2, 4]);
        assert!(
            q.streams.is_empty(),
            "popping clears the per-cell tick queues"
        );
    }

    #[test]
    fn room_is_checked_per_lane_in_frames_and_bytes() {
        let limits = Limits::from(&BusConfig {
            data_queue_frames: 2,
            data_queue_bytes: 25,
            control_queue_frames: 1,
            control_queue_bytes: 1000,
            ..BusConfig::default()
        });
        let mut q = OutQueue::default();
        assert!(q.has_room(0, 10, &limits));
        q.push(0, frame(1, 10, StreamTag::None));
        assert!(q.has_room(0, 15, &limits));
        assert!(!q.has_room(0, 16, &limits), "bytes");
        q.push(0, frame(2, 10, StreamTag::None));
        assert!(!q.has_room(0, 1, &limits), "frames");
        assert!(
            q.has_room(1, 500, &limits),
            "the control lane is independent"
        );
        assert_eq!(q.clear(), 2);
    }
}
