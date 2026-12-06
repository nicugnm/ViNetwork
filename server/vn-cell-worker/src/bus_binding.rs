// SPDX-License-Identifier: MIT OR Apache-2.0
//! The cluster seam of the cell worker: its sans-IO [`Envelope`]s on the real `vn-bus` (contracts §3.3; ADR-0002
//! §D9; ADR-0003 §D7; ADR-0008 §D4).
//!
//! [`WorkerBinding`] maps every worker message onto a catalogue type, sends it on the link to the node that holds
//! the destination (the [`MapMirror`] says who holds a Cell), runs the request/response exchanges (checkpoints,
//! heartbeats, fetches, id blocks) as tasks whose answers come back as envelopes, and turns inbound frames into
//! envelopes for [`CellWorker::deliver`]. It also answers the cell manager's `AuthorityQuery` (the cm chain walk).
//!
//! | Worker message | Bus type | Peer |
//! |---|---|---|
//! | `Offer`, `Accept`, `Have`, `Refused`, `Query` | same names | the target/source Cell's holder |
//! | `Forwarded`, `Ghost`, `GhostDrop`, `ArrivalCheckpointed` | `ForwardedOwner`, `Ghost`, `GhostDrop`, `ArrivalCheckpointed` | Cell holder |
//! | `Delta`, `Keyframe` | `CellDelta`, `Resync` | subscribing gateway |
//! | `Heartbeat` → `HeartbeatAck` | `NodeHeartbeat` → `HeartbeatAck` (request) | cell manager |
//! | `Fetch` → `Record` | `AuthorityFetch` → `AuthorityRecord` (request) | cell manager |
//! | `IdBlockRequest` → `IdBlock` | `EntityIdBlockRequest` → `EntityIdBlockGrant` (request); `EntityIdBlockNotice` | cell manager |
//! | `Escalate`, `RtjReport`, `LeaseSurrender` | `AuthorityEscalate`, `RtjReturn`, `CellLeaseRelease` | cell manager |
//! | `LeaseGrant`, `LeaseInfo`, `LeaseRevoke`, `CellFenced`, `Sweep` | `CellLeaseGrant`, `PartitionMapDelta`, `CellLeaseRevoke`, `CellFenced`, `SweepResult` | from the cell manager |
//! | `CheckpointWrite` → `CheckpointWritten`/`Refused` | `CheckpointWrite` → `CheckpointWriteResult` (request) | store |
//! | `CheckpointRecover` → `CheckpointRecovered` | `CheckpointRecover` → `CheckpointRecovered` (request) | store |
//! | `Owner`, `Subscribe`, `Unsubscribe` | `ClientBatch`, `CellSubscribe`, `CellUnsubscribe` | from gateways |
//! | `Correction`, `OwnershipGrant`, `OwnershipRevoke`, `Kick` | same names (`0x1203..=0x1206`, with the Cell's lease) | the session's gateway |
//!
//! Messages between two Cells of this node loop back locally (no frame). `Quarantine` has no catalogue type yet: it
//! is counted in [`BindingStats::unmapped`] and traced (`TODO(M2)`: Q2 enforcement through the cell manager).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use vn_bus::msg::{
    Accept, AnswerKind, ArrivalCheckpointed, AuthorityAnswer, AuthorityEscalate, AuthorityQuery,
    BusErrorCode, CellFenced, CellLeaseRelease, CellLeaseRevoke, CheckpointRecover,
    CheckpointWrite, ClientBatch, ClientItem, Correction as BusCorrection, EntityIdBlockRequest,
    ForwardedOwner, GhostDrop, Have, Kick as BusKick, MapChange,
    OwnershipGrant as BusOwnershipGrant, OwnershipRevoke as BusOwnershipRevoke, Query,
    RefuseReason, Refused, ReleaseReason, SessionRecord, SessionState, SweepAck, SweepResult,
    WriteOutcome,
};
use vn_bus::{
    Bus, BusMessage, Inbound, Inbox, Link, MapMirror, Message as BusMsg, PeerKeys, Request,
    SendError, SendMeta,
};
use vn_repl::{Digest32, ReplEventKind, Signature64};
use vn_spatial::CellLease;
use vn_types::{
    BoundedString, BoundedVec, CellId, CellLeaseToken, LeaseEpoch, NodeId, PlayerId, Role,
    SessionId, Tick, UnixMillis,
};

use crate::ctx::KeyRing;
use crate::driver::TickClock;
use crate::msg::{Endpoint, Envelope, LeaseGrant, Message, OwnerUpdate, StoreRefusal};
use crate::worker::CellWorker;

/// Binding parameters (`[INVENTED]` defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingConfig {
    /// The cell manager's node.
    pub cell_manager: NodeId,
    /// The store's node.
    pub store: NodeId,
    /// Deadline of checkpoint, fetch and id-block requests.
    pub rpc_timeout: Duration,
    /// Deadline of heartbeats (shorter than the 4 s self-fence).
    pub heartbeat_timeout: Duration,
    /// Answers of finished requests waiting for the next poll.
    pub max_results: usize,
    /// Inbound frames handled per poll (the rest stay in the bus inbox, which applies backpressure).
    pub max_inbound_per_poll: usize,
}

impl BindingConfig {
    /// Defaults for a cluster whose cell manager and store are the given nodes.
    pub const fn new(cell_manager: NodeId, store: NodeId) -> Self {
        Self {
            cell_manager,
            store,
            rpc_timeout: Duration::from_secs(5),
            heartbeat_timeout: Duration::from_millis(900),
            max_results: 4096,
            max_inbound_per_poll: 8192,
        }
    }
}

/// Resolves a session to its player (Q2 per-player quarantine). The edge integration feeds it from `auth`'s
/// session records; owner updates of an unknown session are dropped (counted).
pub trait PlayerDirectory: Send + Sync {
    /// The session's player.
    fn player_of(&self, session: SessionId) -> Option<PlayerId>;
}

/// Sessions as `auth` announces them in `SessionRecord`s: the worker bus's T12 [`vn_bus::SessionView`] (a
/// `ClientBatch` is accepted only from the session's bound gateway) and the [`PlayerDirectory`] for Q2. Bounded:
/// at most `max` live sessions; closed sessions are removed. Records apply only with a version above the kept one.
#[derive(Debug)]
pub struct SessionTable {
    inner: std::sync::RwLock<std::collections::HashMap<SessionId, (PlayerId, NodeId, u64)>>,
    max: usize,
}

impl SessionTable {
    /// An empty table holding at most `max` live sessions.
    pub fn new(max: usize) -> Self {
        Self {
            inner: std::sync::RwLock::new(std::collections::HashMap::new()),
            max,
        }
    }

    /// Applies one record; true if the table changed.
    pub fn apply(&self, r: &SessionRecord) -> bool {
        let mut m = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, _, v)) = m.get(&r.session)
            && *v >= r.version
        {
            return false;
        }
        match r.state {
            SessionState::Closed => m.remove(&r.session).is_some(),
            SessionState::Active | SessionState::Linger => {
                if !m.contains_key(&r.session) && m.len() >= self.max {
                    tracing::warn!(session = %r.session, "session table full; record dropped");
                    return false;
                }
                m.insert(r.session, (r.player, r.gateway, r.version));
                true
            }
        }
    }

    /// Live sessions.
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// True if no session is live.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl vn_bus::SessionView for SessionTable {
    fn bound_gateway(&self, session: SessionId) -> Option<NodeId> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session)
            .map(|(_, g, _)| *g)
    }
}

impl PlayerDirectory for SessionTable {
    fn player_of(&self, session: SessionId) -> Option<PlayerId> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session)
            .map(|(p, _, _)| *p)
    }
}

/// Most session records kept for [`WorkerBinding::take_session_records`] between polls `[INVENTED]`.
const MAX_SESSION_EVENTS: usize = 8192;

/// Counters of the binding (for `vn admin top` and tests).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BindingStats {
    /// Frames sent.
    pub sent: u64,
    /// Envelopes delivered locally (Cell to Cell on this node).
    pub looped_back: u64,
    /// Envelopes received and delivered to the worker.
    pub delivered: u64,
    /// Envelopes with no route (no lease holder, no link).
    pub unroutable: u64,
    /// Frames addressed to another lease of a Cell held here, dropped (ADR-0003 rev 4.2 H6-6, `bus.stale_addressed`).
    pub stale_addressed: u64,
    /// Envelopes with no catalogue type yet.
    pub unmapped: u64,
    /// Sends refused locally (backpressure, closed link, encode error).
    pub send_errors: u64,
    /// Requests that failed (deadline, closed link, remote error).
    pub rpc_failures: u64,
    /// Inbound frames dropped (worker inbox full, unknown session, foreign target).
    pub inbound_dropped: u64,
    /// Authority queries answered.
    pub queries_answered: u64,
    /// Client script events queued for the sim executor.
    pub client_events: u64,
    /// `CellLeaseRelease` frames sent again because the map still showed this node holding the surrendered lease
    /// (W6code-2 residual: a lost surrender).
    pub surrenders_resent: u64,
}

/// How often a surrender is sent again while the map still shows the surrendered lease held here `[INVENTED]` 1 s.
pub const SURRENDER_RESEND_EVERY: vn_types::TickSpan = vn_types::TickSpan::from_secs(1);
/// Most surrenders remembered for re-sending (one per Cell; a worker hosts far fewer Cells) `[INVENTED]`.
pub const MAX_PENDING_SURRENDERS: usize = 4096;

/// Lease surrenders sent to the cell manager and not yet visible in the partition map (W6code-2 residual). The
/// surrender is a one-way frame: when it is lost the cell manager keeps the Cell granted to a worker that dropped
/// it. The worker sends the same `CellLeaseRelease` again every [`SURRENDER_RESEND_EVERY`] while its map mirror still
/// shows **this node** holding **that** lease epoch, and forgets it as soon as the mirror shows anything else (a
/// re-send after the release committed would fail the bus lease check: a `StaleLease` event). The cell manager
/// treats repeats as duplicates.
#[derive(Debug, Default)]
pub struct PendingSurrenders {
    by_cell: BTreeMap<CellId, (CellLeaseRelease, Tick)>,
}

impl PendingSurrenders {
    /// Remembers a surrender sent at `now` (replacing an older one of the same Cell).
    pub fn sent(&mut self, release: CellLeaseRelease, now: Tick) {
        if self.by_cell.len() >= MAX_PENDING_SURRENDERS && !self.by_cell.contains_key(&release.cell)
        {
            return;
        }
        self.by_cell.insert(release.cell, (release, now));
    }

    /// Surrenders to send again at `now`: forgets every one whose lease `held(cell, lease_epoch)` no longer shows
    /// held by this node, and returns those whose last send is [`SURRENDER_RESEND_EVERY`] old (marked sent now).
    pub fn due(
        &mut self,
        now: Tick,
        held: impl Fn(CellId, LeaseEpoch) -> bool,
    ) -> Vec<CellLeaseRelease> {
        self.by_cell.retain(|_, (r, _)| held(r.cell, r.lease_epoch));
        let mut out = Vec::new();
        for (r, at) in self.by_cell.values_mut() {
            if now
                .checked_since(*at)
                .is_some_and(|d| d >= SURRENDER_RESEND_EVERY)
            {
                *at = now;
                out.push(r.clone());
            }
        }
        out
    }

    /// Surrenders remembered.
    pub fn len(&self) -> usize {
        self.by_cell.len()
    }

    /// True if none is remembered.
    pub fn is_empty(&self) -> bool {
        self.by_cell.is_empty()
    }
}

/// Client script events queued for the host between two polls `[INVENTED]`.
pub const MAX_CLIENT_EVENTS: usize = 8192;

/// One client → server script event for the sim executor (from a `ClientBatch` of the session's bound gateway).
#[derive(Debug, Clone, PartialEq)]
pub struct ClientScriptEvent {
    /// The session (bound to `gateway`, checked by the bus, T12).
    pub session: SessionId,
    /// The session's player.
    pub player: PlayerId,
    /// The relaying gateway.
    pub gateway: NodeId,
    /// The gateway tick it was accepted at.
    pub tick: Tick,
    /// The declaring resource.
    pub resource: vn_types::ResourceId,
    /// The event (its schema id).
    pub event: String,
    /// The payload as the gateway encoded it (`vn_runtime_core::wire::encode_value`).
    pub payload: Vec<u8>,
    /// The gateway's receipt for `@vn attest` events (P6).
    pub receipt: Option<vn_bus::msg::Receipt>,
}

/// The production [`KeyRing`]: node keys are the Ed25519 keys of the certificates peers authenticated with
/// ([`PeerKeys`], filled by the bus at link setup), and the cell manager's decision key is its certificate key.
#[derive(Debug, Clone)]
pub struct CertKeyRing {
    keys: PeerKeys,
    cell_manager: NodeId,
}

impl CertKeyRing {
    /// A key ring over the bus's peer keys; `cell_manager` signs Resolves and AuthorityRecords.
    pub fn new(keys: PeerKeys, cell_manager: NodeId) -> Self {
        Self { keys, cell_manager }
    }
}

impl KeyRing for CertKeyRing {
    fn verify_node(&self, node: NodeId, digest: &Digest32, sig: &Signature64) -> bool {
        self.keys
            .get(node)
            .is_some_and(|k| vn_repl::authority::ed25519::verify(&k, digest, sig))
    }
    fn verify_cm(&self, digest: &Digest32, sig: &Signature64) -> bool {
        self.keys
            .get(self.cell_manager)
            .is_some_and(|k| vn_repl::authority::ed25519::verify(&k, digest, sig))
    }
}

/// The cell worker's bus endpoint.
pub struct WorkerBinding {
    bus: Bus,
    inbox: Inbox,
    mirror: Arc<MapMirror>,
    cfg: BindingConfig,
    node: NodeId,
    results_tx: mpsc::Sender<Envelope>,
    results_rx: mpsc::Receiver<Envelope>,
    loopback: VecDeque<Envelope>,
    heartbeat_seq: u64,
    /// When the last `NodeHeartbeat` went out (local monotonic time; HELD probes, ADR-0012 D5).
    last_heartbeat_sent: Option<std::time::Instant>,
    clock: Option<TickClock>,
    players: Option<Arc<dyn PlayerDirectory>>,
    sessions: Option<Arc<SessionTable>>,
    session_events: VecDeque<SessionRecord>,
    client_events: VecDeque<ClientScriptEvent>,
    /// Surrenders not yet visible in the map (re-sent, W6code-2 residual).
    surrenders: PendingSurrenders,
    stats: BindingStats,
}

impl core::fmt::Debug for WorkerBinding {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WorkerBinding")
            .field("node", &self.node)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// The bus inbox was already taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the bus inbox was already taken")]
pub struct InboxTaken;

/// The B8 clock sample a heartbeat carries: the clock's tick at `at` and the time since that tick started, from one
/// reading. Without a clock (tests), the simulation tick and phase 0.
///
/// Before, the tick was the envelope's (the simulation tick the worker had reached when it queued the heartbeat) and
/// the phase came from the clock: a worker whose simulation lagged its clock (start-up, Recover, catch-up after a
/// stall) reported a clock offset that was a simulation backlog (observed: `offset_us=-516539` right after a
/// restarted worker's start, W3code-1 binary run).
fn b8_sample(clock: Option<&TickClock>, sim_tick: Tick, at: std::time::Instant) -> (Tick, i32) {
    match clock {
        Some(c) => {
            let tick = c.tick_at(at);
            let phase = at.saturating_duration_since(c.start_of(tick));
            (tick, i32::try_from(phase.as_micros()).unwrap_or(i32::MAX))
        }
        None => (sim_tick, 0),
    }
}

/// How often a HELD worker asks the cell manager for a higher horizon `[INVENTED]` (the heartbeat cadence, §5.4).
pub const HELD_PROBE_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// Feeds one heartbeat answer's horizon to the worker's clock (ADR-0012 D5) and logs a release from HELD.
fn observe_cm_horizon(clock: &TickClock, node: NodeId, horizon: Tick) {
    let held = clock.held();
    if clock.observe_horizon(horizon) && held && !clock.held() {
        tracing::info!(%node, horizon = horizon.get(), "clock released: the cell manager committed a higher horizon");
    }
}

/// Feeds one heartbeat answer to the worker's clock (W3code-1) and logs what it changed.
fn observe_cm_tick(
    clock: &TickClock,
    node: NodeId,
    cm_tick: Tick,
    sent: std::time::Instant,
    received: std::time::Instant,
) {
    match clock.observe_reference(cm_tick, sent, received) {
        vn_types::time::Steer::Kept => {}
        vn_types::time::Steer::Stepped(ns) => tracing::warn!(
            %node,
            behind_ms = ns / 1_000_000,
            "B8: clock behind the cell manager's; stepped forward"
        ),
        vn_types::time::Steer::Slewing(ns) if ns.unsigned_abs() >= 1_000_000_000 => tracing::warn!(
            %node,
            offset_ms = ns / 1_000_000,
            "B8: clock disagrees with the cell manager's by a second or more; slewing"
        ),
        vn_types::time::Steer::Slewing(ns) => tracing::debug!(
            %node,
            offset_us = ns / 1_000,
            "B8: clock disagrees with the cell manager's; slewing"
        ),
    }
}

fn cell_token(cell: CellId, lease_epoch: vn_types::LeaseEpoch) -> CellLeaseToken {
    CellLeaseToken { cell, lease_epoch }
}

impl WorkerBinding {
    /// Binds `bus` (whose lease view must be `mirror`) for the worker node the bus identity names.
    pub fn new(bus: Bus, mirror: Arc<MapMirror>, cfg: BindingConfig) -> Result<Self, InboxTaken> {
        let inbox = bus.take_inbox().ok_or(InboxTaken)?;
        let (results_tx, results_rx) = mpsc::channel(cfg.max_results.max(1));
        Ok(Self {
            node: bus.local().node(),
            bus,
            inbox,
            mirror,
            cfg,
            results_tx,
            results_rx,
            loopback: VecDeque::new(),
            heartbeat_seq: 0,
            last_heartbeat_sent: None,
            clock: None,
            players: None,
            sessions: None,
            session_events: VecDeque::new(),
            client_events: VecDeque::new(),
            surrenders: PendingSurrenders::default(),
            stats: BindingStats::default(),
        })
    }

    /// Uses `clock` for the B8 sub-tick phase in heartbeats.
    pub fn set_clock(&mut self, clock: TickClock) {
        self.clock = Some(clock);
    }

    /// Runtime peer update (F1 NEEDS: a store death need not restart the workers): checkpoints and recovers go to
    /// `store` from now on (a restarted store child is enrolled under a new NodeId). Requests in flight to the old
    /// store fail and are retried (C3: the Cells keep their Offer copies meanwhile).
    pub fn set_store(&mut self, store: NodeId) {
        if self.cfg.store != store {
            tracing::info!(node = %self.node, store = %store, old = %self.cfg.store, "worker: store peer updated");
            self.cfg.store = store;
        }
    }

    /// Runtime peer update: heartbeats, id-block requests and fetches go to the cell manager `cell_manager` from
    /// now on, and only its messages count as the cell manager's (a restarted cm child has a new NodeId).
    pub fn set_cell_manager(&mut self, cell_manager: NodeId) {
        if self.cfg.cell_manager != cell_manager {
            tracing::info!(node = %self.node, cm = %cell_manager, old = %self.cfg.cell_manager, "worker: cell manager peer updated");
            self.cfg.cell_manager = cell_manager;
        }
    }

    /// The peers this binding talks to now: `(cell manager, store)`.
    pub fn peers(&self) -> (NodeId, NodeId) {
        (self.cfg.cell_manager, self.cfg.store)
    }

    /// Installs the session → player directory for gateway owner updates.
    pub fn set_players(&mut self, players: Arc<dyn PlayerDirectory>) {
        self.players = Some(players);
    }

    /// Installs the session table `auth`'s `SessionRecord`s update; it also becomes the player directory. The bus
    /// of this binding should use the same table as its [`vn_bus::SessionView`] (T12).
    pub fn set_sessions(&mut self, sessions: Arc<SessionTable>) {
        self.players = Some(sessions.clone());
        self.sessions = Some(sessions);
    }

    /// Session records received since the last call (the host's session hooks, e.g. avatar placement).
    pub fn take_session_records(&mut self) -> Vec<SessionRecord> {
        self.session_events.drain(..).collect()
    }

    /// Client → server script events (`ClientItem::Event`) the session's bound gateway relayed since the last call,
    /// for the sim executor (contracts §5.2: at-most-once; the executor validates them against the resource's
    /// declared schema again before a handler runs). Bounded by [`MAX_CLIENT_EVENTS`].
    pub fn take_client_events(&mut self) -> Vec<ClientScriptEvent> {
        self.client_events.drain(..).collect()
    }

    /// The bus.
    pub fn bus(&self) -> &Bus {
        &self.bus
    }
    /// The partition-map mirror.
    pub fn mirror(&self) -> &Arc<MapMirror> {
        &self.mirror
    }
    /// Counters.
    pub fn stats(&self) -> BindingStats {
        self.stats
    }

    /// One tick: deliver inbound frames and finished requests, run the worker at `now`, send its output.
    pub fn step(&mut self, worker: &mut CellWorker, now: Tick) {
        self.poll(worker, now);
        let out = worker.tick(now);
        self.send_all(out, now);
    }

    /// Delivers everything that arrived (frames, request answers, loopback) to `worker`.
    pub fn poll(&mut self, worker: &mut CellWorker, now: Tick) {
        self.probe_if_held(now);
        self.resend_surrenders(now);
        let mut ready: Vec<Envelope> = self.loopback.drain(..).collect();
        while let Ok(env) = self.results_rx.try_recv() {
            ready.push(env);
        }
        for _ in 0..self.cfg.max_inbound_per_poll {
            let Some(inbound) = self.inbox.try_recv() else {
                break;
            };
            self.on_inbound(inbound, worker, now, &mut ready);
        }
        for env in ready {
            if worker.deliver(env).is_err() {
                self.stats.inbound_dropped = self.stats.inbound_dropped.saturating_add(1);
                tracing::warn!(node = %self.node, "cell-worker inbox full; dropping inbound envelope");
            } else {
                self.stats.delivered = self.stats.delivered.saturating_add(1);
            }
        }
    }

    /// Sends the worker's output.
    pub fn send_all(&mut self, out: Vec<Envelope>, now: Tick) {
        for env in out {
            self.send(env, now);
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // Inbound
    // ---------------------------------------------------------------------------------------------------------

    fn on_inbound(
        &mut self,
        mut inbound: Inbound,
        worker: &CellWorker,
        now: Tick,
        ready: &mut Vec<Envelope>,
    ) {
        let peer = *inbound.peer();
        let from_cm = peer.has_role(Role::CellManager) && peer.node() == self.cfg.cell_manager;
        // ADR-0003 rev 4.2 (H6-6): a frame addressed to another lease of a Cell this worker holds is dropped silently
        // and counted (a replacement never answers for its predecessor; no security event).
        let to_tok = inbound.header.to;
        if let Some(t) = to_tok
            && worker.cell(t.cell).is_some_and(|c| {
                !vn_repl::same_continuity(self.mirror.continuity(t.cell), t, c.token())
            })
        {
            self.stats.stale_addressed = self.stats.stale_addressed.saturating_add(1);
            tracing::debug!(node = %self.node, to = ?t, ty = ?inbound.header.ty, "frame addressed to another lease of a held Cell: dropped");
            return;
        }
        let lease = inbound.header.lease;
        let from_cell = lease.map(|t| Endpoint::Cell(t.cell));
        let cm = |body: Message| Envelope {
            from: Endpoint::CellManager,
            to: Endpoint::Worker(self.node),
            lease: None,
            body,
        };
        let mut push_cell = |to: CellId, body: Message| {
            if let Some(from) = from_cell {
                ready.push(Envelope {
                    from,
                    to: Endpoint::Cell(to),
                    lease,
                    body,
                });
            }
        };
        match inbound.message {
            // --- from the cell manager (the bus checked the sender's role) -------------------------------------
            BusMessage::CellLeaseGrant(g) if from_cm => {
                self.mirror.grant(&g);
                self.bus.lease_view_changed();
                if let Ok(bounds) = vn_spatial::Aabb::new(
                    vn_spatial::Vec2::new(f64::from(g.bounds.min().x), f64::from(g.bounds.min().y)),
                    vn_spatial::Vec2::new(f64::from(g.bounds.max().x), f64::from(g.bounds.max().y)),
                ) {
                    ready.push(cm(Message::CellDefined {
                        cell: g.cell,
                        auth_space: g.auth_space,
                        bounds,
                    }));
                }
                ready.push(cm(Message::LeaseInfo {
                    cell: g.cell,
                    lease: Some(CellLease {
                        holder: g.holder,
                        lease_epoch: g.lease_epoch,
                    }),
                    continuity: Some(g.continuity_epoch),
                }));
                ready.push(cm(Message::LeaseGrant(LeaseGrant {
                    cell: g.cell,
                    lease_epoch: g.lease_epoch,
                    holder: g.holder,
                    continuity_epoch: g.continuity_epoch,
                    mode: g.mode,
                })));
            }
            BusMessage::PartitionMapDelta(d) if from_cm => match self.mirror.apply(&d) {
                Ok(changes) => {
                    ready.push(cm(Message::MapMirrorGap { open: false }));
                    self.bus.lease_view_changed();
                    for c in changes {
                        match c {
                            MapChange::CellLease {
                                cell,
                                auth_space,
                                bounds,
                                holder,
                                lease_epoch,
                                continuity_epoch,
                                ..
                            } => {
                                if let Ok(b) = vn_spatial::Aabb::new(
                                    vn_spatial::Vec2::new(
                                        f64::from(bounds.min().x),
                                        f64::from(bounds.min().y),
                                    ),
                                    vn_spatial::Vec2::new(
                                        f64::from(bounds.max().x),
                                        f64::from(bounds.max().y),
                                    ),
                                ) {
                                    ready.push(cm(Message::CellDefined {
                                        cell,
                                        auth_space,
                                        bounds: b,
                                    }));
                                }
                                ready.push(cm(Message::LeaseInfo {
                                    cell,
                                    lease: Some(CellLease {
                                        holder,
                                        lease_epoch,
                                    }),
                                    continuity: Some(continuity_epoch),
                                }));
                            }
                            MapChange::CellRemoved { cell } => ready.push(cm(Message::LeaseInfo {
                                cell,
                                lease: None,
                                continuity: self.mirror.continuity(cell),
                            })),
                            MapChange::Partition { .. } => {}
                        }
                    }
                }
                Err(gap) => {
                    ready.push(cm(Message::MapMirrorGap { open: true }));
                    tracing::debug!(node = %self.node, %gap, "partition-map delta not applied")
                }
            },
            BusMessage::CellLeaseRevoke(CellLeaseRevoke {
                cell,
                lease_epoch,
                reason,
            }) if from_cm => ready.push(cm(Message::LeaseRevoke {
                cell,
                lease_epoch,
                drain: !matches!(reason, vn_bus::msg::RevokeReason::Fenced),
            })),
            BusMessage::CellFenced(CellFenced {
                cell,
                lease_epoch,
                named,
            }) if from_cm => {
                self.mirror.remove(cell, lease_epoch);
                self.bus.lease_view_changed();
                ready.push(cm(Message::LeaseInfo {
                    cell,
                    lease: None,
                    continuity: self.mirror.continuity(cell),
                }));
                ready.push(cm(Message::CellFenced {
                    cell,
                    lease_epoch,
                    named: named.into_vec(),
                }));
            }
            BusMessage::EntityIdBlockNotice(n) if from_cm => {
                ready.push(cm(Message::IdBlock(n.block)))
            }
            BusMessage::AuthorityRelay(r) if from_cm => {
                // Only for a lease this node holds now (a superseded lease's relay is that lease's sweep's business).
                if worker.cell(r.cell.cell).map(crate::Cell::token) == Some(r.cell) {
                    ready.push(Envelope {
                        from: Endpoint::CellManager,
                        to: Endpoint::Cell(r.cell.cell),
                        lease: None,
                        body: Message::Relay {
                            cell: r.cell.cell,
                            entity: r.entity,
                            epoch: r.epoch,
                            attempt: r.attempt,
                            verdict: match r.verdict {
                                vn_bus::msg::RelayVerdict::Have => crate::msg::RelayVerdict::Have,
                                vn_bus::msg::RelayVerdict::Refused => {
                                    crate::msg::RelayVerdict::Refused
                                }
                                vn_bus::msg::RelayVerdict::Commit { commit } => {
                                    crate::msg::RelayVerdict::Commit(commit)
                                }
                                vn_bus::msg::RelayVerdict::Discard => {
                                    crate::msg::RelayVerdict::Discard
                                }
                            },
                        },
                    });
                } else {
                    self.stats.inbound_dropped = self.stats.inbound_dropped.saturating_add(1);
                }
            }
            BusMessage::SweepResult(SweepResult { cell, seq, actions }) if from_cm => {
                // The replacement's grant may be in this same poll (its Cell is created when the worker applies
                // the grant), so the lease the mirror records counts as well as a hosted Cell's token.
                let held_here = worker.cell(cell.cell).map(crate::Cell::token) == Some(cell)
                    || self.mirror.cell(cell.cell).is_some_and(|m| {
                        m.holder == self.node && m.lease_epoch == cell.lease_epoch
                    });
                if held_here {
                    ready.push(Envelope {
                        from: Endpoint::CellManager,
                        to: Endpoint::Cell(cell.cell),
                        lease: None,
                        body: Message::Sweep {
                            cell: cell.cell,
                            seq,
                            actions: actions.into_vec(),
                        },
                    });
                } else {
                    self.stats.inbound_dropped = self.stats.inbound_dropped.saturating_add(1);
                    tracing::warn!(node = %self.node, cell = %cell.cell, "sweep result for a lease this node does not hold");
                }
            }
            BusMessage::AuthorityQuery(AuthorityQuery { entity }) if from_cm => {
                let answer = match worker.answer_query(entity) {
                    Some((token, answer)) => inbound.respond(
                        &AuthorityAnswer { entity, answer },
                        SendMeta::at(now).with_lease(token),
                    ),
                    None => match worker.cells().next().map(crate::Cell::token) {
                        Some(token) => inbound.respond(
                            &AuthorityAnswer {
                                entity,
                                answer: AnswerKind::Unknown,
                            },
                            SendMeta::at(now).with_lease(token),
                        ),
                        None => inbound.respond_error(BusErrorCode::NoHandler, "no Cells"),
                    },
                };
                if answer.is_ok() {
                    self.stats.queries_answered = self.stats.queries_answered.saturating_add(1);
                }
            }
            // --- from Cells on other workers (lease, receiver token and body bindings checked by the bus) ----------
            // ADR-0003 rev 4.2 (H6-6): the frame header names the receiving Cell's lease (`to`); a frame for another
            // lease of a Cell held here was dropped above, and the Cell drops any transfer answer that no longer
            // names its token when it processes it.
            BusMessage::Offer(o) => {
                let to = o.offer.header.target.cell;
                push_cell(to, Message::Offer(Box::new(o)));
            }
            BusMessage::Accept(Accept {
                entity,
                epoch,
                attempt,
            }) => {
                if let Some(to) = to_tok {
                    push_cell(
                        to.cell,
                        Message::Accept {
                            entity,
                            epoch,
                            attempt,
                            to,
                        },
                    );
                }
            }
            BusMessage::Have(Have {
                entity,
                epoch,
                attempt,
            }) => {
                if let Some(to) = to_tok {
                    push_cell(
                        to.cell,
                        Message::Have {
                            entity,
                            epoch,
                            attempt,
                            to,
                        },
                    );
                }
            }
            BusMessage::Refused(Refused {
                entity,
                epoch,
                attempt,
                ..
            }) => {
                if let Some(to) = to_tok {
                    push_cell(
                        to.cell,
                        Message::Refused {
                            entity,
                            epoch,
                            attempt,
                            to,
                        },
                    );
                }
            }
            BusMessage::Query(Query {
                entity,
                epoch,
                attempt,
            }) => {
                if let Some(to) = to_tok {
                    push_cell(
                        to.cell,
                        Message::Query {
                            entity,
                            epoch,
                            attempt,
                            to,
                        },
                    );
                }
            }
            BusMessage::Commit(vn_bus::msg::Commit {
                entity,
                epoch,
                attempt,
                commit,
            }) => {
                if let Some(to) = to_tok {
                    push_cell(
                        to.cell,
                        Message::Commit {
                            entity,
                            epoch,
                            attempt,
                            commit,
                            to,
                        },
                    );
                }
            }
            BusMessage::Cancelled(vn_bus::msg::Cancelled {
                entity,
                epoch,
                attempt,
            }) => {
                if let Some(to) = to_tok {
                    push_cell(
                        to.cell,
                        Message::Cancelled {
                            entity,
                            epoch,
                            attempt,
                            to,
                        },
                    );
                }
            }
            BusMessage::ForwardedOwner(f) => {
                if let Some(to) = to_tok {
                    push_cell(
                        to.cell,
                        Message::Forwarded {
                            update: OwnerUpdate {
                                session: f.session,
                                player: f.player,
                                gateway: f.gateway,
                                entity: f.entity,
                                ownership_epoch: f.ownership_epoch,
                                owner_seq: f.owner_seq,
                                kin: f.kin,
                            },
                            received: f.received,
                        },
                    );
                }
            }
            BusMessage::Ghost(g) => {
                if let Some(to) = to_tok {
                    push_cell(to.cell, Message::Ghost(Box::new(g)));
                }
            }
            BusMessage::GhostDrop(GhostDrop { entity }) => {
                if let Some(to) = to_tok {
                    push_cell(to.cell, Message::GhostDrop { entity });
                }
            }
            BusMessage::ArrivalCheckpointed(ArrivalCheckpointed { entity, epoch }) => {
                if let Some(to) = to_tok {
                    push_cell(to.cell, Message::ArrivalCheckpointed { entity, epoch });
                }
            }
            // --- from gateways (session binding checked by the bus, T12) ---------------------------------------
            BusMessage::ClientBatch(b) if peer.has_role(Role::Gateway) => {
                self.on_client_batch(&b, peer.node(), worker, ready);
            }
            BusMessage::CellSubscribe(s) if peer.has_role(Role::Gateway) => {
                for c in s.cells.iter() {
                    ready.push(Envelope {
                        from: Endpoint::Gateway(peer.node()),
                        to: Endpoint::Cell(*c),
                        lease: None,
                        body: Message::Subscribe,
                    });
                }
            }
            BusMessage::CellUnsubscribe(s) if peer.has_role(Role::Gateway) => {
                for c in s.cells.iter() {
                    ready.push(Envelope {
                        from: Endpoint::Gateway(peer.node()),
                        to: Endpoint::Cell(*c),
                        lease: None,
                        body: Message::Unsubscribe,
                    });
                }
            }
            // --- from auth (T12 session bindings) -------------------------------------------------------------
            BusMessage::SessionRecord(r) if peer.has_role(Role::Auth) => {
                // Only records that changed the table reach the host (a re-sent record is not a new session).
                let changed = self.sessions.as_ref().is_none_or(|t| t.apply(&r));
                if !changed {
                    return;
                }
                if self.session_events.len() < MAX_SESSION_EVENTS {
                    self.session_events.push_back(r);
                } else {
                    self.stats.inbound_dropped = self.stats.inbound_dropped.saturating_add(1);
                }
            }
            other => {
                self.stats.inbound_dropped = self.stats.inbound_dropped.saturating_add(1);
                tracing::debug!(node = %self.node, ty = ?other.message_type(), "inbound message not handled by the cell worker");
            }
        }
    }

    fn on_client_batch(
        &mut self,
        b: &ClientBatch,
        gateway: NodeId,
        worker: &CellWorker,
        ready: &mut Vec<Envelope>,
    ) {
        let player = self.players.as_ref().and_then(|p| p.player_of(b.session));
        for item in b.items.iter() {
            if let ClientItem::Event {
                resource,
                event,
                payload,
                receipt,
            } = item
            {
                let Some(player) = player else {
                    self.stats.inbound_dropped = self.stats.inbound_dropped.saturating_add(1);
                    continue;
                };
                if self.client_events.len() >= MAX_CLIENT_EVENTS {
                    self.stats.inbound_dropped = self.stats.inbound_dropped.saturating_add(1);
                    continue;
                }
                self.stats.client_events = self.stats.client_events.saturating_add(1);
                self.client_events.push_back(ClientScriptEvent {
                    session: b.session,
                    player,
                    gateway,
                    tick: b.tick,
                    resource: resource.clone(),
                    event: event.as_str().to_owned(),
                    payload: payload.as_slice().to_vec(),
                    receipt: receipt.as_deref().cloned(),
                });
                continue;
            }
            let ClientItem::OwnerUpdate {
                entity,
                ownership_epoch,
                owner_seq,
                record,
            } = item
            else {
                // TODO(M2): claims and input slots go to their executors.
                continue;
            };
            let (Some(player), Some(cell), Ok(kin)) = (
                player,
                worker.cell_hosting(*entity),
                vn_types::codec::decode_exact::<vn_repl::Kinematics>(record.as_slice()),
            ) else {
                self.stats.inbound_dropped = self.stats.inbound_dropped.saturating_add(1);
                continue;
            };
            ready.push(Envelope {
                from: Endpoint::Gateway(gateway),
                to: Endpoint::Cell(cell),
                lease: None,
                body: Message::Owner(OwnerUpdate {
                    session: b.session,
                    player,
                    gateway,
                    entity: *entity,
                    ownership_epoch: *ownership_epoch,
                    owner_seq: *owner_seq,
                    kin,
                }),
            });
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // Outbound
    // ---------------------------------------------------------------------------------------------------------

    fn link(&self, node: NodeId) -> Option<Link> {
        self.bus.link_to(node)
    }

    fn holder(&self, cell: CellId) -> Option<NodeId> {
        self.mirror.cell(cell).map(|c| c.holder)
    }

    fn oneway<M: BusMsg>(&mut self, node: Option<NodeId>, msg: &M, meta: SendMeta) -> bool {
        let Some(link) = node.and_then(|n| self.link(n)) else {
            self.stats.unroutable = self.stats.unroutable.saturating_add(1);
            return false;
        };
        match link.try_send(msg, meta) {
            Ok(()) => {
                self.stats.sent = self.stats.sent.saturating_add(1);
                true
            }
            Err(e) => {
                self.stats.send_errors = self.stats.send_errors.saturating_add(1);
                tracing::debug!(node = %self.node, error = %e, "bus send refused");
                false
            }
        }
    }

    /// Runs a request on a task; `answer` maps the response (or `None` on failure) to the envelope to deliver.
    fn request<R, F>(&mut self, node: NodeId, req: R, meta: SendMeta, timeout: Duration, answer: F)
    where
        R: Request,
        F: FnOnce(Option<R::Response>) -> Option<Envelope> + Send + 'static,
    {
        let (Some(link), Ok(rt)) = (self.link(node), tokio::runtime::Handle::try_current()) else {
            self.stats.unroutable = self.stats.unroutable.saturating_add(1);
            if let Some(env) = answer(None) {
                self.loopback.push_back(env);
            }
            return;
        };
        self.stats.sent = self.stats.sent.saturating_add(1);
        let tx = self.results_tx.clone();
        let me = self.node;
        rt.spawn(async move {
            let res = link.request(&req, meta, timeout).await;
            if let Err(e) = &res {
                tracing::debug!(node = %me, error = %e, "bus request failed");
            }
            if let Some(env) = answer(res.ok()) {
                // A full results queue drops the answer: the worker retries (checkpoints, fetches) on its own.
                let _ = tx.try_send(env);
            }
        });
    }

    fn unmapped(&mut self, what: &'static str) {
        self.stats.unmapped = self.stats.unmapped.saturating_add(1);
        tracing::trace!(node = %self.node, what, "worker message without a bus type yet (edge integration)");
    }

    /// Sends one envelope.
    pub fn send(&mut self, env: Envelope, now: Tick) {
        let meta = match env.lease {
            Some(t) => SendMeta::at(now).with_lease(t),
            None => SendMeta::at(now),
        };
        match env.to {
            Endpoint::Cell(c) => self.send_to_cell(c, env, meta),
            Endpoint::Gateway(g) => match env.body {
                Message::Delta(d) => {
                    if let Err(SendError::ResyncRequired { .. }) =
                        self.try_send_stream(g, &*d, meta)
                    {
                        self.resync_request(g, d.cell);
                    }
                }
                Message::Keyframe(k) => {
                    let _ = self.try_send_stream(g, &*k, meta);
                }
                Message::Correction {
                    session,
                    entity,
                    ownership_epoch,
                    owner_seq,
                    kin,
                } => {
                    let m = BusCorrection {
                        session,
                        entity,
                        ownership_epoch,
                        owner_seq,
                        kin,
                    };
                    self.oneway(Some(g), &m, meta);
                }
                Message::OwnershipGrant {
                    session,
                    entity,
                    epoch,
                } => {
                    let m = BusOwnershipGrant {
                        session,
                        entity,
                        epoch,
                    };
                    self.oneway(Some(g), &m, meta);
                }
                Message::OwnershipRevoke {
                    session,
                    entity,
                    epoch,
                } => {
                    let m = BusOwnershipRevoke {
                        session,
                        entity,
                        epoch,
                    };
                    self.oneway(Some(g), &m, meta);
                }
                Message::Kick { session, reason } => {
                    let m = BusKick {
                        session,
                        reason: BoundedString::new(reason.to_owned()).unwrap_or_default(),
                    };
                    self.oneway(Some(g), &m, meta);
                }
                _ => self.unmapped("gateway message"),
            },
            Endpoint::CellManager => self.send_to_cm(env, meta),
            Endpoint::Store => self.send_to_store(env, meta),
            Endpoint::Worker(_) => self.unmapped("worker-to-worker"),
        }
    }

    fn try_send_stream<M: BusMsg>(
        &mut self,
        gateway: NodeId,
        msg: &M,
        meta: SendMeta,
    ) -> Result<(), SendError> {
        let Some(link) = self.link(gateway) else {
            self.stats.unroutable = self.stats.unroutable.saturating_add(1);
            return Err(SendError::Closed);
        };
        let r = link.try_send(msg, meta);
        match &r {
            Ok(()) => self.stats.sent = self.stats.sent.saturating_add(1),
            Err(_) => self.stats.send_errors = self.stats.send_errors.saturating_add(1),
        }
        r
    }

    /// The bus dropped a lagging subscriber's deltas: the Cell sends it a keyframe next (ADR-0002 §D9 RESYNC).
    fn resync_request(&mut self, gateway: NodeId, cell: CellId) {
        self.loopback.push_back(Envelope {
            from: Endpoint::Gateway(gateway),
            to: Endpoint::Cell(cell),
            lease: None,
            body: Message::ResyncRequest,
        });
    }

    fn send_to_cell(&mut self, to: CellId, env: Envelope, meta: SendMeta) {
        let holder = self.holder(to);
        if holder == Some(self.node) {
            self.stats.looped_back = self.stats.looped_back.saturating_add(1);
            self.loopback.push_back(env);
            return;
        }
        // ADR-0003 rev 4.2 (H6-6): every Cell-to-Cell type is addressed to the receiving Cell's lease in the frame
        // header. Transfer messages name it themselves (the Offer's target, the answered frame's sender); the others
        // go to the lease the map shows now.
        let current = self.mirror.cell(to).map(|c| CellLeaseToken {
            cell: to,
            lease_epoch: c.lease_epoch,
        });
        let addressed = |t: CellLeaseToken| meta.with_to(t);
        match env.body {
            Message::Offer(o) => {
                let m = addressed(o.offer.header.target);
                self.oneway(holder, &*o, m);
            }
            Message::Accept {
                entity,
                epoch,
                attempt,
                to: tok,
            } => {
                let m = Accept {
                    entity,
                    epoch,
                    attempt,
                };
                self.oneway(holder, &m, addressed(tok));
            }
            Message::Have {
                entity,
                epoch,
                attempt,
                to: tok,
            } => {
                let m = Have {
                    entity,
                    epoch,
                    attempt,
                };
                self.oneway(holder, &m, addressed(tok));
            }
            Message::Refused {
                entity,
                epoch,
                attempt,
                to: tok,
            } => {
                let m = Refused {
                    entity,
                    epoch,
                    attempt,
                    reason: RefuseReason::NotAdmissible,
                };
                self.oneway(holder, &m, addressed(tok));
            }
            Message::Query {
                entity,
                epoch,
                attempt,
                to: tok,
            } => {
                let m = Query {
                    entity,
                    epoch,
                    attempt,
                };
                self.oneway(holder, &m, addressed(tok));
            }
            Message::Commit {
                entity,
                epoch,
                attempt,
                commit,
                to: tok,
            } => {
                let m = vn_bus::msg::Commit {
                    entity,
                    epoch,
                    attempt,
                    commit,
                };
                self.oneway(holder, &m, addressed(tok));
            }
            Message::Cancelled {
                entity,
                epoch,
                attempt,
                to: tok,
            } => {
                let m = vn_bus::msg::Cancelled {
                    entity,
                    epoch,
                    attempt,
                };
                self.oneway(holder, &m, addressed(tok));
            }
            other => {
                let Some(tok) = current else {
                    self.stats.unroutable = self.stats.unroutable.saturating_add(1);
                    return;
                };
                let meta = addressed(tok);
                match other {
                    Message::Forwarded { update, received } => {
                        let m = ForwardedOwner {
                            session: update.session,
                            player: update.player,
                            gateway: update.gateway,
                            entity: update.entity,
                            ownership_epoch: update.ownership_epoch,
                            owner_seq: update.owner_seq,
                            kin: update.kin,
                            received,
                        };
                        self.oneway(holder, &m, meta);
                    }
                    Message::Ghost(g) => {
                        self.oneway(holder, &*g, meta);
                    }
                    Message::GhostDrop { entity } => {
                        self.oneway(holder, &GhostDrop { entity }, meta);
                    }
                    Message::ArrivalCheckpointed { entity, epoch } => {
                        self.oneway(holder, &ArrivalCheckpointed { entity, epoch }, meta);
                    }
                    Message::Delta(_) | Message::Keyframe(_) => {
                        self.unmapped("cell-to-cell stream")
                    }
                    _ => self.unmapped("cell message"),
                }
            }
        }
    }

    /// Sends one `NodeHeartbeat` (B8 sample from the clock) and maps its answer to `HeartbeatAck` for the worker. The
    /// answer also corrects this node's clock (B8 / W3code-1: the cell manager's tick, measured from the send and
    /// receive instants here, not from when the worker next polls) and raises its horizon (ADR-0012 D5: the
    /// committed clock mark; a HELD clock is released by a higher one).
    fn send_heartbeat(&mut self, sim_tick: Tick) {
        let cm = self.cfg.cell_manager;
        let me = self.node;
        self.heartbeat_seq = self.heartbeat_seq.saturating_add(1);
        self.last_heartbeat_sent = Some(std::time::Instant::now());
        let (tick, phase_us) = b8_sample(self.clock.as_ref(), sim_tick, std::time::Instant::now());
        let hb = vn_bus::msg::NodeHeartbeat {
            seq: self.heartbeat_seq,
            tick,
            wall: UnixMillis::new(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            ),
            tick_offset_us: phase_us,
        };
        let timeout = self.cfg.heartbeat_timeout;
        let clock = self.clock;
        let sent = std::time::Instant::now();
        self.request(cm, hb, SendMeta::at(tick), timeout, move |r| {
            r.map(|ack| {
                if let Some(c) = clock {
                    observe_cm_horizon(&c, me, ack.horizon);
                    observe_cm_tick(&c, me, ack.tick, sent, std::time::Instant::now());
                }
                Envelope {
                    from: Endpoint::CellManager,
                    to: Endpoint::Worker(me),
                    lease: None,
                    body: Message::HeartbeatAck { node: me },
                }
            })
        });
    }

    /// ADR-0012 D5: a HELD clock no longer advances the worker's tick-driven heartbeat cadence, so the binding asks
    /// for a higher horizon itself, once per [`HELD_PROBE_EVERY`] of local monotonic time.
    fn probe_if_held(&mut self, now: Tick) {
        let Some(clock) = self.clock else {
            return;
        };
        if !clock.held() {
            return;
        }
        let due = self
            .last_heartbeat_sent
            .is_none_or(|t| t.elapsed() >= HELD_PROBE_EVERY);
        if due {
            tracing::debug!(node = %self.node, tick = now.get(), horizon = ?clock.horizon(), "clock HELD at the horizon; asking the cell manager");
            self.send_heartbeat(now);
        }
    }

    /// Sends every remembered surrender again whose lease the map mirror still shows held by this node (W6code-2
    /// residual); forgets the others.
    fn resend_surrenders(&mut self, now: Tick) {
        if self.surrenders.is_empty() {
            return;
        }
        let (mirror, me) = (self.mirror.clone(), self.node);
        let due = self.surrenders.due(now, |cell, lease| {
            mirror
                .cell(cell)
                .is_some_and(|c| c.holder == me && c.lease_epoch == lease)
        });
        let cm = self.cfg.cell_manager;
        for m in due {
            let token = cell_token(m.cell, m.lease_epoch);
            tracing::info!(node = %me, cell = %m.cell, lease = %m.lease_epoch, reason = ?m.reason, "lease surrender not yet applied by the cell manager; sent again");
            self.stats.surrenders_resent = self.stats.surrenders_resent.saturating_add(1);
            self.oneway(Some(cm), &m, SendMeta::at(now).with_lease(token));
        }
    }

    fn send_to_cm(&mut self, env: Envelope, meta: SendMeta) {
        let cm = self.cfg.cell_manager;
        let me = self.node;
        let from = env.from;
        match env.body {
            Message::Heartbeat { .. } => self.send_heartbeat(meta.tick),
            Message::Fetch(f) => {
                let timeout = self.cfg.rpc_timeout;
                self.request(cm, f, SendMeta::at(meta.tick), timeout, move |r| {
                    r.map(|rec| Envelope {
                        from: Endpoint::CellManager,
                        to: from,
                        lease: None,
                        body: Message::Record(rec),
                    })
                });
            }
            Message::IdBlockRequest { .. } => {
                let timeout = self.cfg.rpc_timeout;
                self.request(
                    cm,
                    EntityIdBlockRequest {},
                    SendMeta::at(meta.tick),
                    timeout,
                    move |r| {
                        r.map(|g| Envelope {
                            from: Endpoint::CellManager,
                            to: Endpoint::Worker(me),
                            lease: None,
                            body: Message::IdBlock(g.block),
                        })
                    },
                );
            }
            Message::Escalate { offer, side } => {
                let side = match side {
                    crate::msg::EscalateSide::Source => vn_bus::msg::EscalateSide::Source,
                    crate::msg::EscalateSide::Target => vn_bus::msg::EscalateSide::Target,
                };
                self.oneway(Some(cm), &AuthorityEscalate { offer, side }, meta);
            }
            Message::SweepAck { cell, seq, nacks } => {
                let m = SweepAck {
                    cell,
                    seq,
                    nacks: BoundedVec::new(nacks).unwrap_or_default(),
                };
                self.oneway(Some(cm), &m, SendMeta::at(meta.tick).with_lease(cell));
            }
            Message::RtjReport {
                fenced,
                lease_epoch,
                reports,
            } => {
                let fenced = cell_token(fenced, lease_epoch);
                let mut chunks = reports
                    .chunks(vn_bus::msg::RTJ_RETURN_MAX_ENTRIES)
                    .map(|c| c.to_vec())
                    .collect::<Vec<_>>();
                if chunks.is_empty() {
                    chunks.push(Vec::new());
                }
                for chunk in chunks {
                    let m = vn_bus::msg::RtjReturn {
                        fenced,
                        reports: BoundedVec::new(chunk).unwrap_or_default(),
                    };
                    self.oneway(Some(cm), &m, SendMeta::at(meta.tick));
                }
            }
            Message::LeaseSurrender {
                cell,
                lease_epoch,
                planned,
                settled,
            } => {
                let m = CellLeaseRelease {
                    cell,
                    lease_epoch,
                    reason: match (planned, settled) {
                        (true, true) => ReleaseReason::Migrated,
                        (true, false) => ReleaseReason::Released,
                        (false, _) => ReleaseReason::Faulted,
                    },
                };
                // Remembered whether or not this send gets out: a one-way frame can be lost (W6code-2 residual).
                self.surrenders.sent(m.clone(), meta.tick);
                self.oneway(
                    Some(cm),
                    &m,
                    SendMeta::at(meta.tick).with_lease(cell_token(cell, lease_epoch)),
                );
            }
            Message::Quarantine(_) => self.unmapped("Quarantine"),
            _ => self.unmapped("cell-manager message"),
        }
    }

    fn send_to_store(&mut self, env: Envelope, meta: SendMeta) {
        let store = self.cfg.store;
        let timeout = self.cfg.rpc_timeout;
        match env.body {
            Message::CheckpointWrite(batch) => {
                let cell = batch.cell;
                let stamp = batch.stamp();
                let token = cell_token(batch.cell, batch.lease_epoch);
                let req = CheckpointWrite { batch: *batch };
                self.request(
                    store,
                    req,
                    SendMeta::at(meta.tick).with_lease(token),
                    timeout,
                    move |r| {
                        let body = match r.map(|r| r.outcome) {
                            Some(WriteOutcome::Applied { skipped }) => Message::CheckpointWritten {
                                cell,
                                stamp,
                                skipped: skipped.into_vec(),
                            },
                            // H6-12b: the lease is not open before its sweep result; retried next interval.
                            Some(WriteOutcome::Recovering) => Message::CheckpointRefused {
                                cell,
                                stamp,
                                reason: StoreRefusal::Recovering,
                            },
                            Some(WriteOutcome::Fenced { .. }) => Message::CheckpointRefused {
                                cell,
                                stamp,
                                reason: StoreRefusal::Fenced,
                            },
                            Some(WriteOutcome::Invalid { reason }) => Message::CheckpointRefused {
                                cell,
                                stamp,
                                reason: StoreRefusal::Invalid(
                                    ReplEventKind::from_type(reason.as_str())
                                        .unwrap_or(ReplEventKind::PairViolation),
                                ),
                            },
                            // Stale, unavailable or no answer: the Cell keeps its Offer copies and retries (C3).
                            Some(_) | None => Message::CheckpointRefused {
                                cell,
                                stamp,
                                reason: StoreRefusal::Stale,
                            },
                        };
                        Some(Envelope {
                            from: Endpoint::Store,
                            to: Endpoint::Cell(cell),
                            lease: None,
                            body,
                        })
                    },
                );
            }
            Message::CheckpointRecover { cell, lease_epoch } => {
                let req = CheckpointRecover { cell, lease_epoch };
                self.request(
                    store,
                    req,
                    SendMeta::at(meta.tick).with_lease(cell_token(cell, lease_epoch)),
                    timeout,
                    move |r| {
                        // No answer: the Cell stays RECOVERING; the cell manager re-grants after the next fence.
                        r.map(|r| Envelope {
                            from: Endpoint::Store,
                            to: Endpoint::Cell(cell),
                            lease: None,
                            body: Message::CheckpointRecovered {
                                cell,
                                lease_epoch,
                                batch: r.batch.map(Box::new),
                            },
                        })
                    },
                );
            }
            _ => self.unmapped("store message"),
        }
    }
}

/// Counters of [`run`].
pub use crate::driver::DriverStats;

/// Runs `worker` on `binding` at 30 Hz (ADR-0002 §D7) until `stop` turns true; a late loop skips ticks instead of
/// bursting. Returns the worker for inspection (tests) and the loop counters.
pub async fn run(
    mut worker: CellWorker,
    mut binding: WorkerBinding,
    clock: TickClock,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> (CellWorker, WorkerBinding, DriverStats) {
    binding.set_clock(clock);
    let mut stats = DriverStats::default();
    let mut interval = tokio::time::interval(Duration::from_nanos(1_000_000_000 / 30));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last: Option<Tick> = None;
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = stop.changed() => {}
        }
        if *stop.borrow() {
            break;
        }
        let now = clock.now();
        if last.is_some_and(|l| now <= l) {
            continue;
        }
        if let Some(l) = last
            && let Some(gap) = now.checked_since(l)
        {
            stats.skipped = stats.skipped.saturating_add(gap.get().saturating_sub(1));
        }
        let started = std::time::Instant::now();
        binding.step(&mut worker, now);
        stats.ticks = stats.ticks.saturating_add(1);
        stats.max_tick = stats.max_tick.max(started.elapsed());
        last = Some(now);
    }
    (worker, binding, stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_records_apply_by_version_and_close() {
        let t = SessionTable::new(2);
        let rec = |s: u64, v: u64, state| SessionRecord {
            session: SessionId::new(s).unwrap(),
            player: PlayerId::new(s).unwrap(),
            gateway: NodeId::new(4),
            state,
            version: v,
        };
        assert!(t.apply(&rec(1, 2, SessionState::Active)));
        assert!(
            !t.apply(&rec(1, 2, SessionState::Active)),
            "same version: no change"
        );
        assert!(
            !t.apply(&rec(1, 1, SessionState::Closed)),
            "older version ignored"
        );
        use vn_bus::SessionView;
        assert_eq!(
            t.bound_gateway(SessionId::new(1).unwrap()),
            Some(NodeId::new(4))
        );
        assert!(t.apply(&rec(2, 1, SessionState::Active)));
        assert!(!t.apply(&rec(3, 1, SessionState::Active)), "bounded");
        assert!(t.apply(&rec(1, 3, SessionState::Closed)));
        assert_eq!(t.bound_gateway(SessionId::new(1).unwrap()), None);
        assert_eq!(
            t.player_of(SessionId::new(2).unwrap()),
            PlayerId::new(2).ok()
        );
    }

    /// W6code-2 residual: a surrender is sent again every second while the map still shows this node holding the
    /// surrendered lease, and forgotten as soon as it shows anything else (a re-send then would be a stale lease).
    #[test]
    fn a_surrender_is_resent_until_the_map_shows_it() {
        let mut p = PendingSurrenders::default();
        let c = CellId::new(5);
        let release = CellLeaseRelease {
            cell: c,
            lease_epoch: LeaseEpoch::new(3),
            reason: ReleaseReason::Faulted,
        };
        p.sent(release.clone(), Tick::new(100));
        let held = |cell: CellId, lease: LeaseEpoch| cell == c && lease == LeaseEpoch::new(3);
        assert!(p.due(Tick::new(110), held).is_empty(), "not before 1 s");
        assert_eq!(p.due(Tick::new(130), held), vec![release.clone()]);
        assert!(p.due(Tick::new(140), held).is_empty(), "once per second");
        assert_eq!(p.due(Tick::new(160), held), vec![release]);
        // The map moved on (released, re-granted, fenced): forgotten, never sent again.
        assert!(p.due(Tick::new(400), |_, _| false).is_empty());
        assert!(p.is_empty());
    }

    #[test]
    fn defaults_fit_the_self_fence() {
        let c = BindingConfig::new(NodeId::new(1), NodeId::new(2));
        // A heartbeat answer must arrive well inside the 4 s self-fence window (contracts §5.4).
        assert!(c.heartbeat_timeout < Duration::from_secs(1));
        assert!(c.max_results > 0 && c.max_inbound_per_poll > 0);
    }

    #[test]
    fn cert_key_ring_verifies_with_certificate_keys() {
        use vn_repl::OfferSigner;
        let keys = PeerKeys::new();
        let node = NodeId::new(7);
        let signer = vn_repl::authority::ed25519::Ed25519Signer::from_secret(node, [3; 32]);
        assert!(keys.insert(node, signer.public()));
        let cm = vn_repl::authority::ed25519::Ed25519Signer::from_secret(NodeId::new(1), [4; 32]);
        assert!(keys.insert(NodeId::new(1), cm.public()));
        let ring = CertKeyRing::new(keys, NodeId::new(1));
        let d = Digest32([9; 32]);
        assert!(ring.verify_node(node, &d, &signer.sign(&d)));
        assert!(!ring.verify_node(NodeId::new(8), &d, &signer.sign(&d)));
        assert!(ring.verify_cm(&d, &cm.sign(&d)));
        assert!(!ring.verify_cm(&d, &signer.sign(&d)));
    }

    /// B8 samples come from one clock reading (W3code-1 binary run: a restarted worker's first heartbeat reported
    /// its lagging simulation tick with the clock's phase, and the cell manager logged a −516 ms clock offset). A
    /// simulation 15 ticks behind its clock does not move the sample; the phase lies inside the clock's tick.
    #[test]
    fn heartbeat_b8_samples_read_the_clock_not_the_simulation_tick() {
        use std::time::Instant;
        let t0 = Instant::now();
        let clock = TickClock::anchored(t0, Duration::from_secs(100));
        let at = t0 + Duration::from_millis(1_234);
        let clock_tick = clock.tick_at(at);
        let lagging_sim = Tick::new(clock_tick.get() - 15);
        let (tick, phase_us) = b8_sample(Some(&clock), lagging_sim, at);
        assert_eq!(tick, clock_tick);
        assert!((0..33_334).contains(&phase_us), "phase {phase_us} µs");
        // The cell manager's view of this sample: exactly the clock's position at `at`.
        let reported =
            tick.start_offset() + Duration::from_micros(u64::try_from(phase_us).unwrap());
        let truth = Duration::from_secs(100) + Duration::from_millis(1_234);
        assert!(
            reported.abs_diff(truth) < Duration::from_micros(2),
            "{reported:?} vs {truth:?}"
        );
        // Without a clock (tests and harnesses) the simulation tick is all there is.
        assert_eq!(b8_sample(None, lagging_sim, at), (lagging_sim, 0));
    }
}
