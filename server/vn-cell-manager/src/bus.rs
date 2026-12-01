// SPDX-License-Identifier: MIT OR Apache-2.0
//! The cell manager's bus endpoint (contracts §3.3 B4/B8/B11, §3.4 A3-A5, §3.5 C4, §5.4; ADR-0003 §D3, §D7;
//! ADR-0002 §D9).
//!
//! | Inbound | Handling |
//! |---|---|
//! | `NodeHeartbeat` (request) | renews the node's leases (§5.4), B8 clock sample ([`crate::clocks`]), `HeartbeatAck` |
//! | `EntityIdBlockRequest` (request) | grants a block (high-water mark durable first), answers it and broadcasts an `EntityIdBlockNotice` to every worker, gateway, store and services link (receivers need other nodes' grants for unseen-id checks, A3/C6) |
//! | `AuthorityFetch` (request) | the A3 gap answer: a chain walk with `AuthorityQuery` over `Holder`/`Moved`/`Offering` answers from the receiver's anchor (or the entity's creator), ≤8 hops, each `Moved`/`Offering` link's signature checked against the lease history; an OFFERING source's target is asked too, so a record never names the source at *k* when the target already holds *k* + 1 (T4code-9); answered with a cm-signed `AuthorityRecord` |
//! | `RtjReturn` | C4 reports of a pending sweep; every signed Offer and Resolve a report relies on is verified first (A4: never a bare report) |
//! | `CellLeaseRelease` | a FAULTED Cell surrendered its lease, or a drained one released it (planned migration): released at once and swept; the sweep's batches are fetched concurrently and, if the store does not answer, the Cells stay fenced and the sweep is retried (T4code-5) |
//! | `AuthorityEscalate` | counted and traced; the target's fate is settled by the sweep if it is fenced (`TODO(M2)`: live-target arbitration) |
//!
//! | Outbound | When |
//! |---|---|
//! | `PartitionMapDelta` (full map, `base_version = 0`) | on every published map change and to every new link |
//! | `CellLeaseGrant` | to the holder after each grant (placement: least-loaded live worker, once no worker joined for `place_settle`; a migrated Cell goes to its target) |
//! | `CellLeaseRevoke{Migration}` | rebalancing (T4code-12): when live workers' Cell counts differ by ≥ 2, one Cell of the most loaded is drained and re-granted to the least loaded, one migration at a time |
//! | `CellFenced{X, lease_epoch, named}` | when X's holder expired (nodes expiring together are fenced in **one** sweep, rule (d)) or X surrendered its lease; `named` = X's last committed batch (from the store) |
//! | `SweepResult` | the A4 sweep's Drop, ReleaseCopy and Activate (with a freshly logged and signed Resolve) per Cell; a fenced Cell's actions wait for its replacement's grant, and every replacement gets one (possibly empty), so it leaves RECOVERING |
//!
//! The service never trusts a body for identity: the sender is the link's certificate identity (B4), and the bus
//! already checked role, domain and (where the rule requires it) the sender's current lease against
//! [`CmLeaseView`], the committed lease table.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, watch};
use vn_bus::msg::{
    Aabb, AnswerKind, AuthorityEscalate, AuthorityQuery, BusErrorCode, CELL_FENCED_NAMED_MAX,
    CallId, CellFenced, CellLeaseGrant, CellLeaseRelease, CellLeaseRevoke, CheckpointBatch,
    CheckpointLatest, EntityIdBlockGrant, EntityIdBlockNotice, FenceCheckResult, FenceVerdict,
    GrantMode, HeartbeatAck, HolderVerdict, LeaseAnswer, LeaseHolderCheckResult,
    LeaseLookupOutcome, LeaseLookupResult, LeaseMutate, LeaseOutcome, MapChange, PartitionMapDelta,
    ReleaseReason, RevokeReason, SWEEP_RESULT_MAX_ACTIONS, SweepResult,
};
use vn_bus::{
    AssignmentView, Bus, BusMessage, Inbound, Inbox, LeaseHolder, LeaseView, Link, LinkId,
    Message as BusMsg,
};
use vn_repl::authority::ed25519;
use vn_repl::{
    AuthorityFetch, AuthorityRecordBody, DecisionId, EntityRecord, LiveReport, LiveState,
    SignedOffer, SweepAction, Winner,
};
use vn_storage::SmStore;
use vn_types::{
    AuthorityEpoch, BoundedVec, CellId, CellLeaseToken, EntityId, EntityIdBlock, LeaseEpoch,
    NodeId, ResourceId, Role, Tick,
};

use crate::fence::{FenceAuthority, FenceNow, FenceWrite};
use crate::manager::{CellManager, CmConfig, CmError};
use crate::partition_map::PartitionMap;
use crate::security;
use crate::state::{ConsensusState, LeaseState, MAX_FENCE_TRIM};

// ---------------------------------------------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------------------------------------------

/// The cell manager's receive-side lease view (B4): the committed lease table, held leases only (`GRANTED` or
/// `REVOKING`), so a fenced or released Cell's frames find no current lease.
#[derive(Clone)]
pub struct CmLeaseView {
    sm: SmStore<CmConfig, ConsensusState>,
}

impl core::fmt::Debug for CmLeaseView {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CmLeaseView").finish_non_exhaustive()
    }
}

impl CmLeaseView {
    pub(crate) fn new(sm: SmStore<CmConfig, ConsensusState>) -> Self {
        Self { sm }
    }
}

impl LeaseView for CmLeaseView {
    fn cell_lease(&self, cell: CellId) -> Option<LeaseHolder> {
        self.sm.read(|s| {
            s.cell(cell).filter(|l| l.state.is_held()).and_then(|l| {
                l.holder.map(|holder| LeaseHolder {
                    holder,
                    lease_epoch: l.lease_epoch,
                })
            })
        })
    }
}

/// Most `(node, resource)` assignments held `[INVENTED]`.
pub const MAX_ASSIGNMENTS: usize = 65_536;

/// The cell manager's assignment view (TD5). M1 has no script runtime on the cluster seam, so resource assignment
/// is an explicit table the supervisor and (from M2) the runtime fill; actor bindings fail closed.
#[derive(Debug, Default)]
pub struct Assignments {
    hosted: RwLock<HashSet<(NodeId, ResourceId)>>,
}

impl Assignments {
    /// An empty table (denies everything).
    pub fn new() -> Self {
        Self::default()
    }
    /// Records that `node` hosts `resource`; false if the table is full.
    pub fn host(&self, node: NodeId, resource: ResourceId) -> bool {
        let mut t = self.hosted.write().unwrap_or_else(PoisonError::into_inner);
        if t.len() >= MAX_ASSIGNMENTS && !t.contains(&(node, resource.clone())) {
            return false;
        }
        t.insert((node, resource));
        true
    }
    /// Forgets every assignment of `node` (child exit, deny list).
    pub fn forget_node(&self, node: NodeId) {
        self.hosted
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(n, _)| *n != node);
    }
}

impl AssignmentView for Assignments {
    fn hosts_resource(&self, node: NodeId, resource: &ResourceId) -> bool {
        self.hosted
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&(node, resource.clone()))
    }
    fn acts_for(&self, _node: NodeId, _actor: vn_bus::msg::Actor) -> bool {
        // TODO(M2): actor bindings (TD5) come with the runtime's attested caller contexts; fail closed until then.
        false
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Configuration and counters
// ---------------------------------------------------------------------------------------------------------------

/// Parameters of the bus endpoint (`[INVENTED]` defaults unless a contract is cited).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmBusConfig {
    /// The store's node (`CheckpointLatest` for `CellFenced.named` and the sweep's batches).
    pub store: Option<NodeId>,
    /// How long a sweep waits for C4 reports (ADR-0003 §D7: 500 ms).
    pub report_wait: Duration,
    /// Period of the session sweep, placement, re-grants and sweep completion.
    pub poll_interval: Duration,
    /// Deadline of requests to the store.
    pub rpc_timeout: Duration,
    /// Deadline of one `AuthorityQuery` hop.
    pub query_timeout: Duration,
    /// Most hops of a fetch chain walk (ADR-0003 §D7: 8).
    pub max_hops: usize,
    /// Concurrent fetches (the fetch budget; over it receivers get `Busy` and retry with backoff).
    pub max_fetches: usize,
    /// Concurrent request handlers needing the ConsensusLog (id blocks, releases).
    pub max_inflight: usize,
    /// Grant vacant Cells to live workers automatically (least loaded first). Fenced Cells are always re-granted
    /// (Recover) once their holder may no longer act (§5.4: ≥6 s after its last acknowledged heartbeat).
    pub auto_place: bool,
    /// Vacant Cells are placed only once no new worker has joined for this long (T4code-12: workers start one
    /// after another, and the first must not take every Cell). `[INVENTED]` 1 s.
    pub place_settle: Duration,
    /// Rebalance by planned migration when live workers' Cell counts differ by ≥ 2 (a worker joined later, or came
    /// back after a crash). One migration at a time (T4code-12).
    pub rebalance: bool,
    /// Smallest interval between two migrations. `[INVENTED]` 2 s.
    pub rebalance_every: Duration,
    /// A holder that has not surrendered a migrating Cell after this long keeps it. `[INVENTED]` 10 s.
    pub migration_timeout: Duration,
    /// Period of the fenced-lease authority's upkeep: `tick`, partition (re-)grants. `[INVENTED]` 1 s (H2: "about once
    /// per second").
    pub fence_upkeep: Duration,
    /// Period of fenced-lease journal compaction. `[INVENTED]` 10 s.
    pub fence_compact_every: Duration,
}

impl Default for CmBusConfig {
    fn default() -> Self {
        Self {
            store: None,
            report_wait: Duration::from_millis(500),
            poll_interval: Duration::from_millis(100),
            rpc_timeout: Duration::from_secs(2),
            query_timeout: Duration::from_millis(500),
            max_hops: 8,
            max_fetches: 256,
            max_inflight: 1024,
            auto_place: true,
            place_settle: Duration::from_secs(1),
            rebalance: true,
            rebalance_every: Duration::from_secs(2),
            migration_timeout: Duration::from_secs(10),
            fence_upkeep: Duration::from_secs(1),
            fence_compact_every: Duration::from_secs(10),
        }
    }
}

/// Counters of the bus endpoint.
#[derive(Debug, Default)]
pub struct CmBusStats {
    /// Heartbeats acknowledged.
    pub heartbeats: AtomicU64,
    /// Heartbeats refused.
    pub heartbeats_refused: AtomicU64,
    /// Heartbeats refused because the horizon was near (ADR-0012 D5: clock marks are not committing).
    pub renewals_withheld: AtomicU64,
    /// Id blocks granted.
    pub id_blocks: AtomicU64,
    /// Fetches answered with a record.
    pub records: AtomicU64,
    /// Fetches refused (chain broken, over budget).
    pub fetches_refused: AtomicU64,
    /// Sweeps started.
    pub sweeps_started: AtomicU64,
    /// Sweeps finished.
    pub sweeps_finished: AtomicU64,
    /// Live reports accepted as evidence.
    pub reports_accepted: AtomicU64,
    /// Live reports refused (unverifiable links, foreign Cells).
    pub reports_refused: AtomicU64,
    /// Contested sweep decisions (operator attention, A4).
    pub contested: AtomicU64,
    /// Resolves issued by sweeps.
    pub resolves: AtomicU64,
    /// Sweep results sent.
    pub sweep_results: AtomicU64,
    /// Cell lease grants sent.
    pub grants: AtomicU64,
    /// Escalations received.
    pub escalations: AtomicU64,
    /// Partition maps sent (all links).
    pub maps_sent: AtomicU64,
    /// Sweeps postponed because the store did not answer `CheckpointLatest` (retried; the Cells stay fenced).
    pub sweep_retries: AtomicU64,
    /// Planned migrations started (rebalancing, T4code-12).
    pub migrations: AtomicU64,
    /// Planned migrations completed at the same continuity (settled drain, `GrantMode::Migrate`, no sweep).
    pub migrations_continuous: AtomicU64,
    /// Fenced-operation admission checks answered (P4).
    pub fence_checks: AtomicU64,
    /// … of which admitted.
    pub fence_admitted: AtomicU64,
    /// Lease mutations received (acquire, renew, release; retries included).
    pub lease_mutations: AtomicU64,
    /// Lease mutations answered `Busy` because too many wait for the journal (the sender retries).
    pub lease_parked_full: AtomicU64,
    /// Fenced-lease journal appends committed.
    pub fence_appends: AtomicU64,
    /// Fenced-lease journal appends refused (the partition moved on, the journal is full, the log failed).
    pub fence_appends_refused: AtomicU64,
    /// Authority partitions granted (start) or re-granted (after a refused append).
    pub fence_grants: AtomicU64,
    /// Journal compactions committed.
    pub fence_compactions: AtomicU64,
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------

/// Lease epochs remembered per Cell to verify Offers signed under earlier leases (lineage, RTJ copies).
const LEASE_HISTORY: usize = 16;
/// Most entities whose newest Resolve the walk index keeps `[INVENTED]` (one per recently recovered entity; a
/// dropped hint only costs a walk from the anchor or the creator, never safety).
const MAX_RESOLVED: usize = 65_536;
/// Most pending sweeps `[INVENTED]` (fences are rare; a burst merges into fewer sweeps).
const MAX_SWEEPS: usize = 256;
/// Most reports one sweep keeps `[INVENTED]` (≥ the entities of the fenced Cells).
const MAX_SWEEP_REPORTS: usize = 1 << 20;
/// Most live workers asked to corroborate a broken fetch chain `[INVENTED]`.
const MAX_CORROBORATION: usize = 64;

/// Where a broken fetch chain is corroborated from (the holder's inbound Offer must chain from it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainFrom {
    /// The Cell the last verified `Moved` link named: the inbound Offer's source is that Cell.
    Cell(CellId),
    /// The creator node the walk started at: the inbound Offer was signed under a lease that node held.
    Node(NodeId),
}
/// Most EntityId block grants sent to one new link `[INVENTED]` (the store follows at most 4096; the newest go).
const MAX_ID_GRANTS_ON_LINK: usize = 4096;
/// Least time between two "clock mark not committed" errors `[INVENTED]`.
const MARK_WARN_EVERY: Duration = Duration::from_secs(5);
/// Delay before a sweep whose batches the store did not return is retried `[INVENTED]`.
const SWEEP_RETRY_AFTER: Duration = Duration::from_millis(500);
/// Most lease mutations waiting for their journal write `[INVENTED]`; over it the call is answered `Busy` and the
/// sender retries under the same CallId (the authority dedupes it, P3).
const MAX_PARKED_LEASE_CALLS: usize = 4096;
/// A partition's journal is compacted once it holds more records than this `[INVENTED]`…
const FENCE_COMPACT_RECORDS: usize = 256;
/// … or more bytes than this `[INVENTED]`.
const FENCE_COMPACT_BYTES: usize = 64 << 10;
/// Partitions compacted per pass `[INVENTED]`.
const FENCE_COMPACTIONS_PER_PASS: usize = 16;
/// Partitions re-granted per upkeep pass `[INVENTED]` (a start grants all P in one log entry).
const FENCE_REGRANTS_PER_PASS: usize = 64;

/// The hosted fenced-lease authority and the requests waiting for its journal.
struct FenceSlot {
    auth: Box<dyn FenceAuthority>,
    /// Lease mutations waiting for their journal write, by CallId (a retry waits beside the first attempt).
    parked: HashMap<[u8; 16], (CallId, Vec<Inbound>)>,
    parked_len: usize,
    last_upkeep: Option<Instant>,
    last_compact: Option<Instant>,
}

impl FenceSlot {
    /// Removes the waiting requests whose answers came, returning them with their outcome.
    fn answered(&mut self) -> Vec<(CallId, LeaseOutcome, Vec<Inbound>)> {
        let mut out = Vec::new();
        for (call, outcome) in self.auth.take_answers() {
            if let Some((id, waiting)) = self.parked.remove(&call) {
                self.parked_len = self.parked_len.saturating_sub(waiting.len());
                out.push((id, outcome, waiting));
            }
        }
        out
    }
    /// Forgets waiting requests whose deadline passed (nobody waits for their answer any more).
    fn expire_parked(&mut self, now: Instant) {
        let mut dropped = 0usize;
        self.parked.retain(|_, (_, waiting)| {
            let before = waiting.len();
            waiting.retain(|ib| {
                ib.deadline()
                    .is_some_and(|d| d > tokio::time::Instant::from_std(now))
            });
            dropped = dropped.saturating_add(before.saturating_sub(waiting.len()));
            !waiting.is_empty()
        });
        self.parked_len = self.parked_len.saturating_sub(dropped);
    }
}

#[derive(Debug)]
struct PendingSweep {
    fenced: BTreeMap<CellId, LeaseEpoch>,
    batches: Vec<CheckpointBatch>,
    started: Instant,
    awaiting: BTreeSet<NodeId>,
    reporters: BTreeSet<NodeId>,
    reports: Vec<LiveReport>,
}

/// An action owed to a Cell; Activate becomes a signed Resolve only when the winner's lease is known.
#[derive(Debug, Clone)]
enum Owed {
    Activate {
        record: Box<EntityRecord>,
        epoch: AuthorityEpoch,
        ack_to: Vec<CellId>,
    },
    Plain(SweepAction),
}

#[derive(Debug, Default)]
struct OwedCell {
    /// The lease epoch the receiving Cell must exceed (a fenced Cell's replacement), if any.
    after: Option<LeaseEpoch>,
    actions: Vec<Owed>,
}

#[derive(Debug, Default)]
struct State {
    history: BTreeMap<CellId, VecDeque<(LeaseEpoch, NodeId)>>,
    sent_map: BTreeMap<LinkId, u64>,
    sweeps: Vec<PendingSweep>,
    owed: BTreeMap<CellId, OwedCell>,
    /// Fenced Cells to re-grant (Recover mode).
    to_recover: BTreeSet<CellId>,
    /// Cells released by a settled planned drain, to re-grant at the same continuity (`GrantMode::Migrate`, no
    /// sweep; ADR-0003 §D3 rev 4.2).
    to_migrate: BTreeSet<CellId>,
    /// Cells being swept (not fenced again by the session sweep).
    sweeping: BTreeSet<(CellId, LeaseEpoch)>,
    max_seen: BTreeMap<EntityId, AuthorityEpoch>,
    /// Per entity, the newest Resolve this cell manager recorded: `(epoch, winner Cell)` (ADR-0003 §D7 rev 4.2, H6-4:
    /// the chain walk starts there when it is newer than the fetch's anchor). Bounded by [`MAX_RESOLVED`].
    resolved: BTreeMap<EntityId, (AuthorityEpoch, CellId)>,
    /// Sweeps waiting for the store (T4code-5): retried at the instant given.
    sweep_retry: Vec<(BTreeMap<CellId, LeaseEpoch>, Instant)>,
    /// Workers seen live, and when the last new one joined (placement settles after it).
    workers_seen: BTreeSet<NodeId>,
    last_join: Option<Instant>,
    /// Planned migrations: Cell → (target worker, the lease being drained, started).
    migrations: BTreeMap<CellId, (NodeId, LeaseEpoch, Instant)>,
    last_migration: Option<Instant>,
    /// Last warning that clock marks are not committing (rate-limited, ADR-0012 D5).
    last_mark_warn: Option<Instant>,
}

impl State {
    fn remember(&mut self, cell: CellId, lease_epoch: LeaseEpoch, holder: NodeId) {
        let h = self.history.entry(cell).or_default();
        if h.iter().any(|(e, _)| *e == lease_epoch) {
            return;
        }
        if h.len() >= LEASE_HISTORY {
            h.pop_front();
        }
        h.push_back((lease_epoch, holder));
    }
    fn holder_at(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<NodeId> {
        self.history
            .get(&cell)
            .and_then(|h| h.iter().find(|(e, _)| *e == lease_epoch).map(|(_, n)| *n))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------------------------------------------

/// The cell manager's bus endpoint.
pub struct CmBus {
    cm: Arc<CellManager>,
    bus: Bus,
    cfg: CmBusConfig,
    /// The store's node now (starts as `cfg.store`; [`CmBus::set_store`] follows a restarted store).
    store: RwLock<Option<NodeId>>,
    state: Mutex<State>,
    fetches: Arc<Semaphore>,
    inflight: Arc<Semaphore>,
    record_ids: AtomicU64,
    deny_versions: AtomicU64,
    stats: CmBusStats,
    /// The hosted fenced-lease authority (P4), once installed.
    fence: Mutex<Option<FenceSlot>>,
}

impl core::fmt::Debug for CmBus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CmBus")
            .field("node", &self.bus.local().node())
            .finish_non_exhaustive()
    }
}

/// Why a fetch got no record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// No anchor and no creator to start from, or the start Cell holds no lease.
    #[error("no starting point")]
    NoStart,
    /// A hop did not answer (deadline, closed link, no link).
    #[error("hop did not answer")]
    NoAnswer,
    /// A Cell on the chain has no record (`TODO(M2)`: pair corroboration of the claimant instead).
    #[error("chain broken")]
    Broken,
    /// A `Moved` link did not verify, or a holder answered behind the chain (security event).
    #[error("chain link refused")]
    BadLink,
    /// More than `max_hops` hops.
    #[error("too many hops")]
    TooLong,
}

impl CmBus {
    /// The endpoint of `cm` on `bus` (whose lease view must be [`CellManager::lease_view`]).
    pub fn new(cm: Arc<CellManager>, bus: Bus, cfg: CmBusConfig) -> Arc<Self> {
        // AuthorityRecord decision ids live in their own space (top bit set) so they never collide with the
        // logged decision ids of Resolves; seeded from t0 plus the cluster timeline so they increase across restarts
        // whatever the wall clock does (W3code-1) `[INVENTED]`.
        let monotonic_ms = cm.monotonic_ms();
        let seed = (1u64 << 63) | (monotonic_ms.saturating_mul(1024) & ((1u64 << 63) - 1));
        let me = Arc::new(Self {
            fetches: Arc::new(Semaphore::new(cfg.max_fetches.max(1))),
            inflight: Arc::new(Semaphore::new(cfg.max_inflight.max(1))),
            cm,
            bus,
            store: RwLock::new(cfg.store),
            cfg,
            state: Mutex::new(State::default()),
            record_ids: AtomicU64::new(seed),
            // CertDenyList versions are monotonic per sender (B11); seeded like the record ids across restarts.
            deny_versions: AtomicU64::new(monotonic_ms),
            stats: CmBusStats::default(),
            fence: Mutex::new(None),
        });
        me.learn_map(&me.cm.partition_map());
        me
    }

    fn st(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The bus.
    pub fn bus(&self) -> &Bus {
        &self.bus
    }
    /// The cell manager.
    pub fn cell_manager(&self) -> &Arc<CellManager> {
        &self.cm
    }
    /// Counters.
    pub fn stats(&self) -> &CmBusStats {
        &self.stats
    }
    /// Sweeps not finished yet.
    pub fn pending_sweeps(&self) -> usize {
        self.st().sweeps.len()
    }
    /// Cells with sweep actions not yet delivered (waiting for a replacement grant).
    pub fn owed_cells(&self) -> Vec<CellId> {
        self.st().owed.keys().copied().collect()
    }

    // ---- P4 fenced-lease authority ----------------------------------------------------------------------------

    /// Hosts the fenced-lease authority (contracts §5.4 "the single authority"; [`crate::fence`]). Call before
    /// [`CmBus::run`]: the first upkeep pass grants it every partition. Until then (or without one) every lease
    /// request is answered `Unavailable` (fail closed). Installing again replaces the authority (its partitions are
    /// re-granted at higher epochs, so the old one can never commit).
    pub fn install_fence(&self, authority: Box<dyn FenceAuthority>) {
        let old = self.fence_slot().replace(FenceSlot {
            auth: authority,
            parked: HashMap::new(),
            parked_len: 0,
            last_upkeep: None,
            last_compact: None,
        });
        if old.is_some() {
            tracing::warn!("fenced-lease authority replaced; its partitions are re-granted");
        }
    }

    /// True once an authority is installed and serves every one of its partitions.
    pub fn fence_ready(&self) -> bool {
        self.fence_slot()
            .as_ref()
            .is_some_and(|s| usize::from(s.auth.partition_count()) == s.auth.served().len())
    }

    /// The placer moved `entities` (a whole holder component, contracts P4) to `to`: every live lease whose whole
    /// holder is among them takes `to` as its active Space once the move is journaled. The M4 placer calls this in
    /// the same step as it moves the component; no placer exists before M4, so no Space moves yet.
    pub fn placer_moved(self: &Arc<Self>, entities: &[EntityId], to: vn_types::SpaceRef) {
        let now = self.fence_now();
        if let Some(slot) = self.fence_slot().as_mut() {
            slot.auth.placer_moved(entities, to, now);
        }
        self.pump_fence();
    }

    fn fence_slot(&self) -> MutexGuard<'_, Option<FenceSlot>> {
        self.fence.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The authority's "now": this cell manager's monotonic clock and the cluster timeline's tick-derived world
    /// time (never the wall clock).
    fn fence_now(&self) -> FenceNow {
        FenceNow {
            mono: self.cm.mono_now(),
            world_ms: u64::try_from(self.cm.now_tick().start_offset().as_millis())
                .unwrap_or(u64::MAX),
        }
    }

    fn on_lease_mutate(self: &Arc<Self>, inbound: Inbound, m: LeaseMutate) {
        bump(&self.stats.lease_mutations);
        let now = self.fence_now();
        let mut inbound = Some(inbound);
        let immediate = {
            let mut g = self.fence_slot();
            match g.as_mut() {
                None => Some(LeaseOutcome::Unavailable),
                Some(slot) => match slot.auth.submit(&m, now) {
                    Some(outcome) => Some(outcome),
                    None if slot.parked_len < MAX_PARKED_LEASE_CALLS => {
                        if let Some(ib) = inbound.take() {
                            slot.parked
                                .entry(*m.call.as_bytes())
                                .or_insert_with(|| (m.call, Vec::new()))
                                .1
                                .push(ib);
                            slot.parked_len = slot.parked_len.saturating_add(1);
                        }
                        None
                    }
                    // Submitted, but nobody may wait here: the sender retries the same CallId and gets the
                    // remembered answer.
                    None => {
                        bump(&self.stats.lease_parked_full);
                        if let Some(mut ib) = inbound.take() {
                            let _ = ib.respond_error(BusErrorCode::Busy, "lease authority busy");
                        }
                        None
                    }
                },
            }
        };
        if let (Some(outcome), Some(mut ib)) = (immediate, inbound) {
            let _ = ib.respond(
                &LeaseAnswer {
                    call: m.call,
                    outcome,
                },
                vn_bus::SendMeta::at(self.cm.now_tick()),
            );
        }
        self.pump_fence();
    }

    /// Answers mutations whose journal writes completed and starts the writes the authority queued.
    fn pump_fence(self: &Arc<Self>) {
        let (writes, answered) = {
            let mut g = self.fence_slot();
            let Some(slot) = g.as_mut() else {
                return;
            };
            let answered = slot.answered();
            (slot.auth.take_journal(), answered)
        };
        if !answered.is_empty() {
            let meta = vn_bus::SendMeta::at(self.cm.now_tick());
            for (call, outcome, waiting) in answered {
                for mut ib in waiting {
                    let _ = ib.respond(
                        &LeaseAnswer {
                            call,
                            outcome: outcome.clone(),
                        },
                        meta,
                    );
                }
            }
        }
        for w in writes {
            tokio::spawn(Arc::clone(self).journal_write(w));
        }
    }

    /// The authority's `JournalSink` over the ConsensusLog: a conditional append on (partition, partition lease
    /// epoch), durable before the authority learns it committed.
    async fn journal_write(self: Arc<Self>, w: FenceWrite) {
        let (ticket, partition) = (w.ticket, w.partition);
        let committed = match self
            .cm
            .fence_append(w.partition, w.partition_epoch, w.record)
            .await
        {
            Ok(_) => {
                bump(&self.stats.fence_appends);
                true
            }
            Err(e) => {
                bump(&self.stats.fence_appends_refused);
                tracing::warn!(
                    partition,
                    error = %e,
                    "fenced-lease journal append not committed; the authority drops the partition until it is re-granted"
                );
                false
            }
        };
        let now = self.fence_now();
        if let Some(slot) = self.fence_slot().as_mut() {
            slot.auth.journaled(ticket, committed, now);
        }
        self.pump_fence();
    }

    /// Authority upkeep (once per [`CmBusConfig::fence_upkeep`]): grants every partition at the first pass, re-grants the
    /// ones it stopped serving, calls `tick`, forgets requests nobody waits for and compacts large journals.
    async fn maintain_fence(self: &Arc<Self>) {
        let real = Instant::now();
        let (parts, served, compact) = {
            let mut g = self.fence_slot();
            let Some(slot) = g.as_mut() else {
                return;
            };
            if slot
                .last_upkeep
                .is_some_and(|t| real.saturating_duration_since(t) < self.cfg.fence_upkeep)
            {
                return;
            }
            slot.last_upkeep = Some(real);
            slot.expire_parked(Instant::now());
            let compact = slot
                .last_compact
                .is_none_or(|t| real.saturating_duration_since(t) >= self.cfg.fence_compact_every);
            if compact {
                slot.last_compact = Some(real);
            }
            (
                slot.auth.partition_count(),
                slot.auth
                    .served()
                    .into_iter()
                    .collect::<BTreeMap<u16, LeaseEpoch>>(),
                compact,
            )
        };
        let missing: Vec<u16> = (0..parts).filter(|p| !served.contains_key(p)).collect();
        if !missing.is_empty() {
            if missing.len() == usize::from(parts) {
                match self.cm.fence_grant_all(parts).await {
                    Ok(epochs) => {
                        for (p, e) in (0u16..).zip(epochs) {
                            self.fence_serve(p, e);
                        }
                        tracing::info!(
                            partitions = parts,
                            "fenced-lease authority serves every partition"
                        );
                    }
                    Err(e) => {
                        tracing::error!(error = %e, partitions = parts, "fenced-lease authority partitions not granted")
                    }
                }
            } else {
                for p in missing.into_iter().take(FENCE_REGRANTS_PER_PASS) {
                    match self.cm.fence_grant(parts, p).await {
                        Ok(e) => {
                            tracing::info!(
                                partition = p,
                                lease_epoch = e.get(),
                                "fenced-lease partition re-granted"
                            );
                            self.fence_serve(p, e);
                        }
                        Err(e) => {
                            tracing::error!(partition = p, error = %e, "fenced-lease partition not re-granted");
                        }
                    }
                }
            }
        }
        let now = self.fence_now();
        if let Some(slot) = self.fence_slot().as_mut() {
            slot.auth.tick(now);
        }
        if compact {
            self.compact_fence(&served).await;
        }
        self.pump_fence();
    }

    /// Hands partition `p`, granted at `epoch`, with its journal to the authority.
    fn fence_serve(&self, p: u16, epoch: LeaseEpoch) {
        bump(&self.stats.fence_grants);
        let records: Vec<Vec<u8>> = self
            .cm
            .fence_journal(p)
            .filter(|(e, _)| *e == epoch)
            .map(|(_, r)| r.into_iter().map(|(_, b)| b).collect())
            .unwrap_or_default();
        let now = self.fence_now();
        let ok = self
            .fence_slot()
            .as_mut()
            .is_some_and(|slot| slot.auth.on_partition_grant(p, epoch, &records, now));
        if !ok {
            tracing::error!(
                partition = p,
                lease_epoch = epoch.get(),
                "fenced-lease authority refused a partition grant; re-granted at the next pass"
            );
        }
    }

    /// Compacts the journals of served partitions past the soft size: the authority names the obsolete records, the
    /// log drops them under the partition's current epoch.
    async fn compact_fence(&self, served: &BTreeMap<u16, LeaseEpoch>) {
        let big: Vec<(u16, LeaseEpoch)> = self.cm.read(|s| {
            served
                .iter()
                .filter(|(p, e)| {
                    s.fence_partition(**p).is_some_and(|fp| {
                        fp.lease_epoch == **e
                            && (fp.len() > FENCE_COMPACT_RECORDS
                                || fp.bytes() > FENCE_COMPACT_BYTES)
                    })
                })
                .take(FENCE_COMPACTIONS_PER_PASS)
                .map(|(p, e)| (*p, *e))
                .collect()
        });
        for (p, epoch) in big {
            let Some((cur, records)) = self.cm.fence_journal(p) else {
                continue;
            };
            if cur != epoch {
                continue;
            }
            let bytes: Vec<Vec<u8>> = records.iter().map(|(_, r)| r.clone()).collect();
            let world_ms = self.fence_now().world_ms;
            let keep = match self.fence_slot().as_ref() {
                Some(slot) => slot.auth.compact(&bytes, world_ms),
                None => return,
            };
            if keep.len() != records.len() {
                tracing::error!(
                    partition = p,
                    "fenced-lease compaction answered a wrong-sized mask; skipped"
                );
                continue;
            }
            let drop: Vec<u64> = records
                .iter()
                .zip(keep)
                .filter(|(_, k)| !*k)
                .map(|((seq, _), _)| *seq)
                .collect();
            if drop.is_empty() {
                continue;
            }
            let mut ok = true;
            for chunk in drop.chunks(MAX_FENCE_TRIM) {
                if let Err(e) = self.cm.fence_trim(p, epoch, chunk.to_vec()).await {
                    tracing::debug!(partition = p, error = %e, "fenced-lease compaction not committed");
                    ok = false;
                    break;
                }
            }
            if ok {
                bump(&self.stats.fence_compactions);
                tracing::debug!(
                    partition = p,
                    dropped = drop.len(),
                    "fenced-lease journal compacted"
                );
            }
        }
    }

    /// Serves `inbox` until `stop` turns true: inbound messages, map publication and the periodic work.
    pub async fn run(self: Arc<Self>, mut inbox: Inbox, mut stop: watch::Receiver<bool>) {
        // A cold start or restart: every Cell that is neither vacant nor held is fenced and needs a sweep (A4,
        // ADR-0008 §D4 cold start; live workers report, batches decide).
        let leftover: BTreeMap<CellId, LeaseEpoch> = self.cm.read(|s| {
            s.cells()
                .filter(|(_, l)| {
                    matches!(
                        l.state,
                        LeaseState::Expired | LeaseState::Released | LeaseState::Migrated
                    )
                })
                .map(|(c, l)| (*c, l.lease_epoch))
                .collect()
        });
        // The walk index (H6-4) from the logged decision stream: a restarted cell manager still starts walks at the
        // newest Resolve of each entity.
        let resolves: Vec<(EntityId, AuthorityEpoch, CellId)> = self.cm.read(|s| {
            s.decisions()
                .map(|d| match d.kind {
                    crate::state::DecisionKind::Resolve {
                        entity,
                        epoch,
                        winner,
                        ..
                    } => (entity, epoch, winner),
                })
                .collect()
        });
        for (e, k, c) in resolves {
            self.note_resolved(e, k, c);
        }
        if !leftover.is_empty() {
            tracing::info!(
                cells = leftover.len(),
                "cell manager start: sweeping fenced Cells"
            );
            Arc::clone(&self).start_sweep(leftover);
        }
        // P4: the hosted authority serves every partition before the first request is read.
        self.maintain_fence().await;
        let mut map_rx = self.cm.subscribe_map();
        let mut poll = tokio::time::interval(self.cfg.poll_interval);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                m = inbox.recv() => match m {
                    Some(inbound) => Arc::clone(&self).on_inbound(inbound),
                    None => break,
                },
                r = map_rx.changed() => {
                    if r.is_err() {
                        break;
                    }
                    let map = Arc::clone(&map_rx.borrow_and_update());
                    self.learn_map(&map);
                    self.bus.lease_view_changed();
                    self.publish_map(&map, true);
                }
                _ = poll.tick() => self.periodic().await,
                _ = stop.changed() => {}
            }
            if *stop.borrow() {
                break;
            }
        }
    }

    // ---- map -----------------------------------------------------------------------------------------------

    fn learn_map(&self, map: &PartitionMap) {
        let mut st = self.st();
        for c in &map.cells {
            if let (Some(t), Some(h)) = (c.token(), c.holder) {
                st.remember(t.cell, t.lease_epoch, h);
            }
        }
    }

    fn map_delta(map: &PartitionMap) -> PartitionMapDelta {
        let mut changes = Vec::new();
        for c in &map.cells {
            let (Some(t), Some(holder)) = (c.token(), c.holder) else {
                continue;
            };
            let Some(bounds) = Aabb::new(c.bounds.min, c.bounds.max) else {
                continue;
            };
            changes.push(MapChange::CellLease {
                cell: t.cell,
                auth_space: c.auth_space,
                interior: None,
                bounds,
                holder,
                lease_epoch: t.lease_epoch,
                continuity_epoch: c.continuity_epoch.min(t.lease_epoch),
            });
        }
        for (p, e) in map.partitions.iter().enumerate() {
            let (Ok(partition), Some(holder)) = (u16::try_from(p), e.holder) else {
                continue;
            };
            if matches!(e.state, LeaseState::Granted | LeaseState::Revoking) {
                changes.push(MapChange::Partition {
                    partition,
                    holder,
                    lease_epoch: e.lease_epoch,
                });
            }
        }
        if changes.len() > vn_bus::msg::MAP_DELTA_MAX_CHANGES {
            // TODO(M3): versioned incremental deltas; a full M1 map stays far below the cap.
            tracing::error!(
                entries = changes.len(),
                "partition map exceeds one delta; truncated"
            );
            changes.truncate(vn_bus::msg::MAP_DELTA_MAX_CHANGES);
        }
        PartitionMapDelta {
            version: map.version,
            base_version: 0,
            changes: BoundedVec::new(changes).unwrap_or_default(),
        }
    }

    /// Sends the full map to every link that has not seen this version yet. `all` (a published change) and the
    /// new-link path both skip links that already have it: receivers refuse a repeated version as a regression (B11
    /// monotonic), so a duplicate would raise a false security event.
    fn publish_map(&self, map: &PartitionMap, all: bool) {
        let _ = all;
        if map.version == 0 {
            return;
        }
        let links = self.bus.links();
        let (todo, fresh): (Vec<Link>, Vec<Link>) = {
            let mut st = self.st();
            let live: BTreeSet<LinkId> = links.iter().map(Link::id).collect();
            st.sent_map.retain(|l, _| live.contains(l));
            let todo: Vec<Link> = links
                .into_iter()
                .filter(|l| !l.is_closed() && !l.peer().has_role(Role::Relay))
                .filter(|l| st.sent_map.get(&l.id()).is_none_or(|v| *v < map.version))
                .collect();
            let fresh = todo
                .iter()
                .filter(|l| !st.sent_map.contains_key(&l.id()))
                .cloned()
                .collect();
            for l in &todo {
                st.sent_map.insert(l.id(), map.version);
            }
            (todo, fresh)
        };
        if todo.is_empty() {
            return;
        }
        let delta = Self::map_delta(map);
        let meta = vn_bus::SendMeta::at(self.cm.now_tick());
        for l in todo {
            match l.try_send(&delta, meta) {
                Ok(()) => bump(&self.stats.maps_sent),
                Err(e) => tracing::debug!(peer = %l.peer(), error = %e, "partition map not sent"),
            }
        }
        self.send_id_grants(&fresh);
    }

    /// A new link (a restarted store, gateway or worker under a new NodeId) also gets every EntityId block grant
    /// still on record: ids issued from a block granted before it linked are validated against it (C6 `Fresh`
    /// links at the store, A3 at gateways and workers). Before, a restarted store knew no earlier grant and refused
    /// every batch with an entity created from one.
    fn send_id_grants(&self, links: &[Link]) {
        let roles = [Role::CellWorker, Role::Gateway, Role::Store, Role::Services];
        let links: Vec<&Link> = links
            .iter()
            .filter(|l| roles.iter().any(|r| l.peer().has_role(*r)))
            .collect();
        if links.is_empty() {
            return;
        }
        let grants: Vec<EntityIdBlock> = self.cm.read(|s| s.id_grants().copied().collect());
        let newest = grants
            .get(grants.len().saturating_sub(MAX_ID_GRANTS_ON_LINK)..)
            .unwrap_or(&[]);
        let meta = vn_bus::SendMeta::at(self.cm.now_tick());
        for l in links {
            for block in newest {
                if let Err(e) = l.try_send(&EntityIdBlockNotice { block: *block }, meta) {
                    tracing::debug!(peer = %l.peer(), error = %e, "id-block grant not sent to a new link");
                    break;
                }
            }
        }
    }

    fn broadcast<M: BusMsg>(&self, msg: &M, roles: &[Role], except: Option<NodeId>) {
        let meta = vn_bus::SendMeta::at(self.cm.now_tick());
        for l in self.bus.links() {
            let p = *l.peer();
            if Some(p.node()) == except || !roles.iter().any(|r| p.has_role(*r)) {
                continue;
            }
            if let Err(e) = l.try_send(msg, meta) {
                tracing::debug!(peer = %p, error = %e, "broadcast not delivered");
            }
        }
    }

    // ---- inbound -------------------------------------------------------------------------------------------

    fn on_inbound(self: Arc<Self>, mut inbound: Inbound) {
        let peer = *inbound.peer();
        let node = peer.node();
        let now = self.cm.now_tick();
        match &inbound.message {
            BusMessage::NodeHeartbeat(hb) => {
                let (seq, tick, phase) = (hb.seq, hb.tick, hb.tick_offset_us);
                let world_rx_us = self.cm.world_us(std::time::Instant::now());
                match self.cm.heartbeat(node, seq) {
                    Ok(ack) => {
                        bump(&self.stats.heartbeats);
                        // B8 measures lease holders (its drift rule refuses them new leases). Other nodes heartbeat
                        // only for the horizon (the store, ADR-0012 D5) and send no clock phase.
                        if peer.has_role(Role::CellWorker) || peer.has_role(Role::Services) {
                            self.cm.observe_clock(node, tick, phase);
                        }
                        // v2 (ADR-0012 D5, D6): the reference's world times and the horizon (the committed mark).
                        let msg = HeartbeatAck {
                            seq,
                            tick: now,
                            renewed: u32::try_from(ack.cells.len()).unwrap_or(u32::MAX),
                            world_rx_us,
                            world_tx_us: self.cm.world_us(std::time::Instant::now()),
                            horizon: self.cm.horizon(),
                        };
                        let _ = inbound.respond(&msg, vn_bus::SendMeta::at(now));
                    }
                    Err(e @ CmError::HorizonNear { .. }) => {
                        bump(&self.stats.heartbeats_refused);
                        bump(&self.stats.renewals_withheld);
                        tracing::debug!(node = node.get(), error = %e, "ADR-0012 D5: lease renewal withheld near the horizon");
                        let _ = inbound
                            .respond_error(BusErrorCode::Refused, "horizon near: not renewed");
                    }
                    Err(e) => {
                        bump(&self.stats.heartbeats_refused);
                        tracing::debug!(node = node.get(), error = %e, "heartbeat refused");
                        let _ = inbound.respond_error(BusErrorCode::Refused, "heartbeat refused");
                    }
                }
            }
            BusMessage::EntityIdBlockRequest(_) => {
                let Ok(permit) = Arc::clone(&self.inflight).try_acquire_owned() else {
                    let _ = inbound.respond_error(BusErrorCode::Busy, "cell manager busy");
                    return;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    match self.cm.grant_id_block(node).await {
                        Ok(block) => {
                            bump(&self.stats.id_blocks);
                            let _ = inbound
                                .respond(&EntityIdBlockGrant { block }, vn_bus::SendMeta::at(now));
                            self.broadcast(
                                &EntityIdBlockNotice { block },
                                &[Role::CellWorker, Role::Gateway, Role::Store, Role::Services],
                                Some(node),
                            );
                        }
                        Err(e) => {
                            tracing::debug!(node = node.get(), error = %e, "id block refused");
                            let _ =
                                inbound.respond_error(BusErrorCode::Refused, "id block refused");
                        }
                    }
                });
            }
            BusMessage::AuthorityFetch(f) => {
                let f = *f;
                let Ok(permit) = Arc::clone(&self.fetches).try_acquire_owned() else {
                    bump(&self.stats.fetches_refused);
                    let _ = inbound.respond_error(BusErrorCode::Busy, "fetch budget exhausted");
                    return;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    match self.walk(&f).await {
                        Ok(body) => {
                            bump(&self.stats.records);
                            let rec = self.cm.sign_record(body);
                            let _ = inbound.respond(&rec, vn_bus::SendMeta::at(now));
                        }
                        Err(e) => {
                            bump(&self.stats.fetches_refused);
                            if e == FetchError::BadLink {
                                security::event(
                                    "repl",
                                    "pair_violation",
                                    Some(node.get()),
                                    &format_args!("A3 fetch chain for {} refused", f.entity),
                                );
                            }
                            tracing::debug!(entity = %f.entity, error = %e, "authority fetch not answered");
                            let _ =
                                inbound.respond_error(BusErrorCode::Refused, "no verified record");
                        }
                    }
                });
            }
            BusMessage::RtjReturn(r) => {
                let (fenced, reports) = (r.fenced, r.reports.clone());
                self.on_reports(node, fenced, reports.into_vec());
            }
            BusMessage::CellLeaseRelease(CellLeaseRelease {
                cell,
                lease_epoch,
                reason,
            }) => {
                let token = CellLeaseToken {
                    cell: *cell,
                    lease_epoch: *lease_epoch,
                };
                let reason = *reason;
                let Ok(permit) = Arc::clone(&self.inflight).try_acquire_owned() else {
                    return;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    if reason == ReleaseReason::Migrated {
                        // ADR-0003 §D3 rev 4.2: a settled planned drain is no fence. Its final checkpoint is complete
                        // and continuous, so the Cell is granted on at the same continuity (`GrantMode::Migrate`):
                        // no `CellFenced`, no sweep, and every link and addressed frame naming this lease stays valid
                        // for its successor.
                        tracing::info!(cell = %token.cell, node = node.get(), lease = %token.lease_epoch, "cell lease released (drained, settled): migrating at the same continuity");
                        if self.cm.release_cell_migrated(token).await.is_ok() {
                            self.st().to_migrate.insert(token.cell);
                        }
                        return;
                    }
                    if reason == ReleaseReason::Released {
                        tracing::info!(cell = %token.cell, node = node.get(), "cell lease released (drained)");
                    } else {
                        tracing::warn!(cell = %token.cell, node = node.get(), ?reason, "cell lease surrendered");
                    }
                    if self.cm.release_cell(token).await.is_ok() {
                        Arc::clone(&self)
                            .start_sweep(BTreeMap::from([(token.cell, token.lease_epoch)]));
                    }
                });
            }
            BusMessage::AuthorityEscalate(AuthorityEscalate { offer }) => {
                bump(&self.stats.escalations);
                tracing::warn!(
                    entity = %offer.header.entity,
                    target = %offer.header.target.cell,
                    "offer escalated (A4): settled by the sweep if the target is fenced"
                );
            }
            // ---- P4 lease authority (the bus checked the sender's role, and for lease calls its resource) -------
            BusMessage::FenceCheck(c) => {
                let fnow = self.fence_now();
                let verdict = match self.fence_slot().as_mut() {
                    Some(slot) => slot.auth.admit(c, fnow),
                    None => FenceVerdict::Unavailable,
                };
                bump(&self.stats.fence_checks);
                if verdict == FenceVerdict::Admitted {
                    bump(&self.stats.fence_admitted);
                }
                let _ = inbound.respond(&FenceCheckResult { verdict }, vn_bus::SendMeta::at(now));
            }
            BusMessage::LeaseMutate(m) => {
                let m = m.clone();
                self.on_lease_mutate(inbound, m);
            }
            BusMessage::LeaseLookup(l) => {
                let fnow = self.fence_now();
                let outcome = match self.fence_slot().as_ref() {
                    Some(slot) => slot.auth.lookup(&l.key, fnow),
                    None => LeaseLookupOutcome::Unavailable,
                };
                let _ = inbound.respond(&LeaseLookupResult { outcome }, vn_bus::SendMeta::at(now));
            }
            BusMessage::LeaseHolderCheck(c) => {
                let fnow = self.fence_now();
                let (entity, space) = (c.entity, c.space);
                let verdict = match self.fence_slot().as_mut() {
                    Some(slot) => slot.auth.holder_check(entity, space, fnow),
                    None => HolderVerdict::Unavailable,
                };
                let _ = inbound.respond(
                    &LeaseHolderCheckResult { verdict },
                    vn_bus::SendMeta::at(now),
                );
            }
            other => {
                tracing::debug!(ty = ?other.message_type(), peer = %peer, "message not handled by the cell manager");
            }
        }
    }

    // ---- verification (A4: never a bare report) -------------------------------------------------------------

    fn verify_offer(&self, keys: &vn_bus::PeerKeys, st: &State, o: &SignedOffer) -> bool {
        let src = o.header.source;
        st.holder_at(src.cell, src.lease_epoch) == Some(o.signer)
            && keys
                .get(o.signer)
                .is_some_and(|k| ed25519::verify(&k, &o.header.digest(), &o.signature))
    }

    fn verify_resolve(&self, r: &vn_repl::Resolve) -> bool {
        ed25519::verify(
            &self.cm.signing_public_key(),
            &r.body.digest(),
            &r.signature,
        )
    }

    /// A report counts only if it is about a Cell the reporter holds now, is internally consistent and every
    /// signed Offer and Resolve it relies on verifies. `fenced` are the Cells the sweep the report answers covers: a
    /// `Passed` report carries the fenced Cell's own Offer naming the reporter (vn-repl `LiveState::Passed`), so its
    /// source must be one of them and its target the reporting Cell (T4code-8).
    fn report_ok(
        &self,
        node: NodeId,
        st: &State,
        fenced: &BTreeMap<CellId, LeaseEpoch>,
        r: &LiveReport,
    ) -> bool {
        let holds = self.cm.read(|s| {
            s.cell(r.cell)
                .is_some_and(|l| l.state.is_held() && l.holder == Some(node))
        });
        if !holds {
            return false;
        }
        let consistent = match &r.state {
            LiveState::Active { epoch, record, .. } => {
                record.id == r.entity && record.authority_epoch == *epoch
            }
            LiveState::Offering { offer, record, .. } => {
                offer.header.entity == r.entity
                    && offer.header.source.cell == r.cell
                    && record.id == r.entity
            }
            LiveState::AcceptedCopy(c) => {
                c.offer.header.entity == r.entity
                    && c.offer.header.source.cell == r.cell
                    && c.record.id == r.entity
            }
            LiveState::Passed { offer, .. } => {
                offer.header.entity == r.entity
                    && offer.header.target.cell == r.cell
                    && fenced.contains_key(&offer.header.source.cell)
            }
        };
        let keys = self.bus.peer_keys();
        consistent
            && r.offers()
                .into_iter()
                .all(|o| self.verify_offer(keys, st, o))
            && r.resolve().is_none_or(|res| self.verify_resolve(res))
    }

    fn on_reports(&self, node: NodeId, fenced: CellLeaseToken, reports: Vec<LiveReport>) {
        let mut st = self.st();
        let Some(i) = st.sweeps.iter().position(|s| {
            s.fenced.get(&fenced.cell) == Some(&fenced.lease_epoch)
                && (s.awaiting.contains(&node) || s.reporters.contains(&node))
        }) else {
            tracing::debug!(node = node.get(), cell = %fenced.cell, "RTJ return for no pending sweep");
            return;
        };
        let mut ok = Vec::with_capacity(reports.len());
        let fenced_cells = st
            .sweeps
            .get(i)
            .map(|s| s.fenced.clone())
            .unwrap_or_default();
        for r in reports {
            if self.report_ok(node, &st, &fenced_cells, &r) {
                ok.push(r);
            } else {
                bump(&self.stats.reports_refused);
                security::event(
                    "repl",
                    "pair_violation",
                    Some(node.get()),
                    &format_args!("A4 report for {} in {} refused", r.entity, r.cell),
                );
            }
        }
        if let Some(s) = st.sweeps.get_mut(i) {
            for _ in 0..ok.len() {
                bump(&self.stats.reports_accepted);
            }
            let room = MAX_SWEEP_REPORTS.saturating_sub(s.reports.len());
            s.reports.extend(ok.into_iter().take(room));
            s.awaiting.remove(&node);
            s.reporters.insert(node);
        }
    }

    // ---- the A4 sweep ----------------------------------------------------------------------------------------

    /// Fences `fenced` together in one sweep: reads each Cell's last committed batch, broadcasts `CellFenced`, and
    /// collects C4 reports for `report_wait`.
    fn start_sweep(self: Arc<Self>, fenced: BTreeMap<CellId, LeaseEpoch>) {
        {
            let mut st = self.st();
            let fresh: BTreeMap<CellId, LeaseEpoch> = fenced
                .into_iter()
                .filter(|(c, e)| st.sweeping.insert((*c, *e)))
                .collect();
            if fresh.is_empty() || st.sweeps.len() >= MAX_SWEEPS {
                return;
            }
            st.to_recover.extend(fresh.keys().copied());
            drop(st);
            bump(&self.stats.sweeps_started);
            tokio::spawn(async move { self.begin_sweep(fresh).await });
        }
    }

    /// The store's last committed batch of `cell`: `Ok(None)` only when the store **answered** that it has none.
    /// An unconfigured or unlinked store, a deadline or a refused request is `Err` (T4code-5: "did not answer" is
    /// not "has no batch"; sweeping without the batch would drop every checkpointed entity, C5/C6).
    async fn latest_batch(&self, cell: CellId) -> Result<Option<CheckpointBatch>, String> {
        let store = self
            .store()
            .ok_or_else(|| "no store configured".to_owned())?;
        let link = self
            .bus
            .link_to(store)
            .ok_or_else(|| format!("no link to the store {store}"))?;
        let r = link
            .request(
                &CheckpointLatest { cell },
                vn_bus::SendMeta::at(self.cm.now_tick()),
                self.cfg.rpc_timeout,
            )
            .await
            .map_err(|e| e.to_string())?;
        // An answer about another Cell is not "the store has no batch" (before, it was filtered to `None` and the
        // sweep restored nothing): it fails the fetch, so the Cells stay fenced and the sweep is retried.
        if r.cell != cell {
            return Err(format!(
                "the store answered for {} instead of {cell}",
                r.cell
            ));
        }
        // A batch below the floor is normal: a replacement raised the floor with `CheckpointRecover` and died before
        // its first write, so the Cell's last committed batch is still its predecessor's (the evidence to sweep).
        match r.batch {
            Some(b) if b.cell != cell => Err(format!(
                "the store answered for {cell} with a batch of {}",
                b.cell
            )),
            b => Ok(b),
        }
    }

    /// Every fenced Cell's last batch, fetched concurrently under one deadline (`rpc_timeout`), or the first
    /// failure (the sweep is retried and the Cells stay fenced).
    async fn latest_batches(
        &self,
        fenced: &BTreeMap<CellId, LeaseEpoch>,
    ) -> Result<Vec<CheckpointBatch>, (CellId, String)> {
        let fetches = fenced
            .keys()
            .map(|c| async move { (*c, self.latest_batch(*c).await) });
        let all = tokio::time::timeout(
            self.cfg.rpc_timeout,
            futures_util::future::join_all(fetches),
        )
        .await
        .map_err(|_| {
            (
                fenced.keys().next().copied().unwrap_or(CellId::new(0)),
                "deadline".to_owned(),
            )
        })?;
        let mut batches = Vec::with_capacity(all.len());
        for (cell, r) in all {
            match r {
                Ok(Some(b)) => batches.push(b),
                Ok(None) => {}
                Err(e) => return Err((cell, e)),
            }
        }
        Ok(batches)
    }

    async fn begin_sweep(self: Arc<Self>, fenced: BTreeMap<CellId, LeaseEpoch>) {
        let batches = match self.latest_batches(&fenced).await {
            Ok(b) => b,
            Err((cell, e)) => {
                // Fail closed: the Cells stay fenced (still in `sweeping`, so neither re-fenced nor re-granted) and
                // the sweep is retried from `periodic` until the store answers.
                bump(&self.stats.sweep_retries);
                tracing::warn!(cell = %cell, cells = fenced.len(), error = %e, "store did not return the last batches; the Cells stay fenced and the sweep is retried");
                let mut st = self.st();
                let now = Instant::now();
                st.sweep_retry
                    .push((fenced, now.checked_add(SWEEP_RETRY_AFTER).unwrap_or(now)));
                return;
            }
        };
        let workers: BTreeSet<NodeId> = self
            .bus
            .links()
            .iter()
            .filter(|l| !l.is_closed() && l.peer().has_role(Role::CellWorker))
            .map(|l| l.peer().node())
            .filter(|n| self.cm.is_live(*n))
            .collect();
        let named: BTreeMap<CellId, Vec<EntityId>> = fenced
            .keys()
            .map(|c| {
                let mut v: Vec<EntityId> = batches
                    .iter()
                    .filter(|b| b.cell == *c)
                    .flat_map(|b| {
                        b.entities
                            .iter()
                            .map(|e| e.record.id)
                            .chain(b.offer_copies.iter().map(|o| o.record.id))
                            .chain(b.tombstones.iter().map(|t| t.entity))
                    })
                    .collect();
                v.sort_unstable();
                v.dedup();
                v.truncate(CELL_FENCED_NAMED_MAX);
                (*c, v)
            })
            .collect();
        // Register first, then broadcast: reports may arrive before this task runs again.
        self.st().sweeps.push(PendingSweep {
            fenced: fenced.clone(),
            batches,
            started: Instant::now(),
            awaiting: workers,
            reporters: BTreeSet::new(),
            reports: Vec::new(),
        });
        for (cell, lease_epoch) in &fenced {
            tracing::warn!(cell = %cell, lease_epoch = %lease_epoch, "cell fenced: collecting RTJ reports (C4)");
            let msg = CellFenced {
                cell: *cell,
                lease_epoch: *lease_epoch,
                named: BoundedVec::new(named.get(cell).cloned().unwrap_or_default())
                    .unwrap_or_default(),
            };
            self.broadcast(&msg, &[Role::CellWorker, Role::Gateway, Role::Store], None);
        }
    }

    fn finish_sweeps(&self) {
        let ready: Vec<PendingSweep> = {
            let mut st = self.st();
            let wait = self.cfg.report_wait;
            let (done, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut st.sweeps)
                .into_iter()
                .partition(|s| s.awaiting.is_empty() || s.started.elapsed() >= wait);
            st.sweeps = keep;
            done
        };
        for s in ready {
            self.decide(s);
        }
    }

    fn decide(&self, s: PendingSweep) {
        let fenced: BTreeSet<CellId> = s.fenced.keys().copied().collect();
        let mut st = self.st();
        let decisions = {
            let max_seen = &st.max_seen;
            vn_repl::sweep(&fenced, &s.batches, &s.reports, |e| {
                max_seen.get(&e).copied()
            })
        };
        bump(&self.stats.sweeps_finished);
        for (c, e) in &s.fenced {
            st.sweeping.remove(&(*c, *e));
            // Every replacement gets a result (possibly empty) so it leaves RECOVERING.
            let o = st.owed.entry(*c).or_default();
            o.after = Some(o.after.map_or(*e, |a| a.max(*e)));
        }
        for d in decisions {
            if d.contested {
                bump(&self.stats.contested);
                tracing::warn!(entity = %d.entity, "contested sweep decision: operator attention (A4)");
            }
            for l in &d.losers {
                st.owed
                    .entry(*l)
                    .or_default()
                    .actions
                    .push(Owed::Plain(SweepAction::Drop {
                        entity: d.entity,
                        upto: d.max_verified,
                    }));
            }
            for r in &d.release_copies {
                st.owed.entry(*r).or_default().actions.push(Owed::Plain(
                    SweepAction::ReleaseCopy {
                        entity: d.entity,
                        upto: d.max_verified,
                    },
                ));
            }
            if let (Some(Winner::Restore { cell, record }), Some(epoch)) =
                (d.winner, d.resolve_epoch)
            {
                st.max_seen.insert(d.entity, epoch);
                st.owed
                    .entry(cell)
                    .or_default()
                    .actions
                    .push(Owed::Activate {
                        record: Box::new(record),
                        epoch,
                        ack_to: d.copy_source.into_iter().collect(),
                    });
            }
        }
        tracing::info!(cells = ?fenced, reports = s.reports.len(), "sweep decided");
    }

    /// Delivers owed actions to Cells whose (replacement) lease is held now.
    async fn deliver_owed(&self) {
        let ready: Vec<(CellId, CellLeaseToken, NodeId, OwedCell)> = {
            let mut st = self.st();
            let cells: Vec<CellId> = st.owed.keys().copied().collect();
            let mut out = Vec::new();
            for c in cells {
                let lease = self.cm.read(|s| s.cell(c).copied());
                let Some(l) = lease.filter(|l| l.state.is_held()) else {
                    continue;
                };
                let Some(holder) = l.holder else { continue };
                let after = st.owed.get(&c).and_then(|o| o.after);
                if after.is_some_and(|a| l.lease_epoch <= a) {
                    continue;
                }
                if let Some(o) = st.owed.remove(&c) {
                    out.push((
                        c,
                        CellLeaseToken {
                            cell: c,
                            lease_epoch: l.lease_epoch,
                        },
                        holder,
                        o,
                    ));
                }
            }
            out
        };
        for (cell, token, holder, owed) in ready {
            let mut actions = Vec::with_capacity(owed.actions.len());
            let mut retry = OwedCell {
                after: None,
                actions: Vec::new(),
            };
            for a in owed.actions {
                match a {
                    Owed::Plain(p) => actions.push(p),
                    Owed::Activate {
                        record,
                        epoch,
                        ack_to,
                    } => match self.cm.record_resolve(record.id, cell, epoch).await {
                        Ok(r) => {
                            bump(&self.stats.resolves);
                            self.note_resolved(record.id, epoch, cell);
                            actions.push(SweepAction::Activate {
                                record,
                                resolve: r.to_repl(),
                                ack_to: BoundedVec::new(ack_to).unwrap_or_default(),
                            });
                        }
                        Err(e) => {
                            tracing::warn!(cell = %cell, error = %e, "Resolve not recorded; retrying");
                            retry.actions.push(Owed::Activate {
                                record,
                                epoch,
                                ack_to,
                            });
                        }
                    },
                }
            }
            if !retry.actions.is_empty() {
                let mut st = self.st();
                let o = st.owed.entry(cell).or_default();
                o.actions.extend(retry.actions);
            }
            let Some(link) = self.bus.link_to(holder) else {
                // T4code-23: the replacement's link is not up yet. Keep every action (and the empty result that lets
                // the Cell leave RECOVERING) owed; the next pass delivers them.
                tracing::warn!(cell = %cell, holder = holder.get(), "no link to the sweep result's Cell; kept owed");
                self.requeue(cell, owed.after, actions);
                continue;
            };
            let meta = vn_bus::SendMeta::at(self.cm.now_tick());
            let mut chunks: Vec<Vec<SweepAction>> = actions
                .chunks(SWEEP_RESULT_MAX_ACTIONS)
                .map(<[SweepAction]>::to_vec)
                .collect();
            if chunks.is_empty() {
                chunks.push(Vec::new());
            }
            let mut unsent: Vec<SweepAction> = Vec::new();
            let mut failed = false;
            for chunk in chunks {
                if failed {
                    unsent.extend(chunk);
                    continue;
                }
                let msg = SweepResult {
                    cell: token,
                    actions: BoundedVec::new(chunk.clone()).unwrap_or_default(),
                };
                match link.send(&msg, meta).await {
                    Ok(()) => bump(&self.stats.sweep_results),
                    Err(e) => {
                        tracing::warn!(cell = %cell, error = %e, "sweep result not sent; kept owed");
                        failed = true;
                        unsent.extend(chunk);
                    }
                }
            }
            if failed {
                self.requeue(cell, owed.after, unsent);
            }
        }
    }

    /// Puts undelivered sweep actions back (ahead of newer ones). An `Activate` goes back unresolved, so its Resolve
    /// is re-issued for whichever lease holds the Cell at the next delivery (a Resolve names the winner's lease epoch).
    fn requeue(&self, cell: CellId, after: Option<LeaseEpoch>, actions: Vec<SweepAction>) {
        let back: Vec<Owed> = actions
            .into_iter()
            .map(|a| match a {
                SweepAction::Activate {
                    record,
                    resolve,
                    ack_to,
                } => Owed::Activate {
                    record,
                    epoch: resolve.body.epoch,
                    ack_to: ack_to.into_vec(),
                },
                other => Owed::Plain(other),
            })
            .collect();
        let mut st = self.st();
        let o = st.owed.entry(cell).or_default();
        o.after = match (o.after, after) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let newer = std::mem::take(&mut o.actions);
        o.actions = back;
        o.actions.extend(newer);
    }

    // ---- periodic: sessions, placement, grants --------------------------------------------------------------

    async fn periodic(self: &Arc<Self>) {
        self.publish_map(&self.cm.partition_map(), false);
        // Node sessions: everything that expired in this pass is fenced in one sweep (rule (d)).
        let held: BTreeMap<CellId, (NodeId, LeaseEpoch)> = self.cm.read(|s| {
            s.cells()
                .filter(|(_, l)| l.state.is_held())
                .filter_map(|(c, l)| l.holder.map(|h| (*c, (h, l.lease_epoch))))
                .collect()
        });
        match self.cm.sweep().await {
            Ok(expired) if !expired.is_empty() => {
                let fenced: BTreeMap<CellId, LeaseEpoch> = held
                    .iter()
                    .filter(|(_, (h, _))| expired.contains(h))
                    .map(|(c, (_, e))| (*c, *e))
                    .collect();
                for n in &expired {
                    tracing::warn!(node = n.get(), "node session expired");
                }
                if !fenced.is_empty() {
                    Arc::clone(self).start_sweep(fenced);
                }
            }
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "session sweep failed"),
        }
        // W3code-1: keep the logged clock mark ahead of the cluster timeline (one append per 30 s).
        // ADR-0012 D5: if marks stop committing, renewals stop MIN_HORIZON_LEAD before the horizon and every holder
        // self-fences; the warning says why (at most once per MARK_WARN_EVERY).
        if let Err(e) = self.cm.maintain_clock_mark().await {
            let now = Instant::now();
            let mut st = self.st();
            if st
                .last_mark_warn
                .is_none_or(|t| now.saturating_duration_since(t) >= MARK_WARN_EVERY)
            {
                st.last_mark_warn = Some(now);
                drop(st);
                tracing::error!(
                    error = %e,
                    horizon = self.cm.horizon().get(),
                    lead_ms = u64::try_from(self.cm.horizon_lead().as_millis()).unwrap_or(u64::MAX),
                    "cluster clock mark not committed: leases stop renewing 10 s before the horizon"
                );
            }
        }
        self.retry_sweeps();
        self.finish_sweeps();
        self.place().await;
        self.rebalance().await;
        self.deliver_owed().await;
        self.maintain_fence().await;
    }

    /// Planned migration to even out live workers' Cell counts (T4code-12: Cells are redistributed when workers
    /// join). When the most and the least loaded live workers differ by ≥ 2 Cells and nothing is being placed, swept
    /// or migrated, the most loaded one is asked to drain one Cell (`CellLeaseRevoke{Migration}`): it writes a final
    /// checkpoint and releases the lease; the sweep that follows re-grants the Cell (Recover) to the least loaded
    /// worker, which restores it from that checkpoint. One migration at a time, at most one per `rebalance_every`.
    async fn rebalance(&self) {
        // Part of automatic placement: a cm whose Cells are placed by hand never moves them.
        if !self.cfg.rebalance || !self.cfg.auto_place {
            return;
        }
        let now = Instant::now();
        let workers = self.live_workers();
        let pick = {
            let mut st = self.st();
            let timeout = self.cfg.migration_timeout;
            st.migrations.retain(|cell, (_, _, at)| {
                let keep = now.saturating_duration_since(*at) < timeout;
                if !keep {
                    tracing::warn!(cell = %cell, "migration not completed in time; the holder keeps the Cell");
                }
                keep
            });
            let busy = !st.migrations.is_empty()
                || !st.sweeps.is_empty()
                || !st.sweeping.is_empty()
                || !st.to_recover.is_empty()
                || !st.to_migrate.is_empty()
                || st
                    .last_migration
                    .is_some_and(|t| now.saturating_duration_since(t) < self.cfg.rebalance_every);
            let settled = st
                .last_join
                .is_some_and(|t| now.saturating_duration_since(t) >= self.cfg.place_settle);
            if busy || !settled || workers.len() < 2 {
                return;
            }
            let pick = self.cm.read(|s| {
                let mut held: BTreeMap<NodeId, Vec<(CellId, LeaseEpoch)>> =
                    workers.iter().map(|w| (*w, Vec::new())).collect();
                for (c, l) in s.cells() {
                    if l.state == LeaseState::Vacant {
                        // Placement first.
                        return None;
                    }
                    if l.state.is_held()
                        && let Some(h) = l.holder
                        && let Some(v) = held.get_mut(&h)
                    {
                        v.push((*c, l.lease_epoch));
                    }
                }
                let (from, cells) = held.iter().max_by_key(|(n, v)| (v.len(), **n))?;
                let (to, few) = held.iter().min_by_key(|(n, v)| (v.len(), **n))?;
                if cells.len() < few.len().saturating_add(2) {
                    return None;
                }
                cells.last().map(|(c, e)| (*from, *to, *c, *e))
            });
            if let Some((_, to, cell, epoch)) = pick {
                st.migrations.insert(cell, (to, epoch, now));
                st.last_migration = Some(now);
            }
            pick
        };
        let Some((from, to, cell, lease_epoch)) = pick else {
            return;
        };
        let revoke = CellLeaseRevoke {
            cell,
            lease_epoch,
            reason: RevokeReason::Migration,
        };
        let sent = match self.bus.link_to(from) {
            Some(l) => l
                .send(&revoke, vn_bus::SendMeta::at(self.cm.now_tick()))
                .await
                .is_ok(),
            None => false,
        };
        if sent {
            bump(&self.stats.migrations);
            tracing::info!(cell = %cell, from = from.get(), to = to.get(), lease = %lease_epoch, "rebalancing: migrating a Cell");
        } else {
            self.st().migrations.remove(&cell);
            tracing::warn!(cell = %cell, from = from.get(), "rebalancing: revoke not sent");
        }
    }

    /// Cells with a planned migration in flight and their targets.
    pub fn migrations(&self) -> Vec<(CellId, NodeId)> {
        self.st()
            .migrations
            .iter()
            .map(|(c, (n, _, _))| (*c, *n))
            .collect()
    }

    /// Re-runs sweeps whose batches the store did not return (their Cells are still in `sweeping`).
    fn retry_sweeps(self: &Arc<Self>) {
        let due: Vec<BTreeMap<CellId, LeaseEpoch>> = {
            let mut st = self.st();
            let now = Instant::now();
            let (due, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut st.sweep_retry)
                .into_iter()
                .partition(|(_, at)| *at <= now);
            st.sweep_retry = keep;
            due.into_iter().map(|(f, _)| f).collect()
        };
        for fenced in due {
            let me = Arc::clone(self);
            tokio::spawn(async move { me.begin_sweep(fenced).await });
        }
    }

    fn live_workers(&self) -> Vec<NodeId> {
        let mut v: Vec<NodeId> = self
            .bus
            .links()
            .iter()
            .filter(|l| !l.is_closed() && l.peer().has_role(Role::CellWorker))
            .map(|l| l.peer().node())
            .filter(|n| self.cm.is_live(*n) && !self.cm.is_drifting(*n))
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Grants fenced Cells whose sweep is owed (Recover) and, with `auto_place`, vacant Cells (Fresh) to the
    /// least-loaded live worker.
    async fn place(&self) {
        let workers = self.live_workers();
        if workers.is_empty() {
            return;
        }
        let now = Instant::now();
        let (settled, targets) = {
            let mut st = self.st();
            for w in &workers {
                if st.workers_seen.insert(*w) {
                    st.last_join = Some(now);
                }
            }
            let settled = st
                .last_join
                .is_some_and(|t| now.saturating_duration_since(t) >= self.cfg.place_settle);
            let targets: BTreeMap<CellId, NodeId> = st
                .migrations
                .iter()
                .map(|(c, (n, _, _))| (*c, *n))
                .collect();
            (settled, targets)
        };
        let (todo, mut load): (Vec<(CellId, GrantMode)>, BTreeMap<NodeId, usize>) = {
            let st = self.st();
            self.cm.read(|s| {
                let mut load: BTreeMap<NodeId, usize> = workers.iter().map(|w| (*w, 0)).collect();
                let mut todo = Vec::new();
                for (c, l) in s.cells() {
                    if l.state.is_held() {
                        if let Some(h) = l.holder
                            && let Some(n) = load.get_mut(&h)
                        {
                            *n = n.saturating_add(1);
                        }
                        continue;
                    }
                    if l.state == LeaseState::Vacant {
                        if self.cfg.auto_place && settled {
                            todo.push((*c, GrantMode::Fresh));
                        }
                    } else if l.state == LeaseState::Migrated && st.to_migrate.contains(c) {
                        todo.push((*c, GrantMode::Migrate));
                    } else if st.to_recover.contains(c) && !st.sweeping.iter().any(|(x, _)| x == c)
                    {
                        todo.push((*c, GrantMode::Recover));
                    }
                }
                (todo, load)
            })
        };
        for (cell, mode) in todo {
            // A migrated Cell goes to its target if that worker is still live; anything else to the least loaded.
            let target = targets.get(&cell).copied().filter(|t| {
                matches!(mode, GrantMode::Recover | GrantMode::Migrate) && load.contains_key(t)
            });
            let Some(node) =
                target.or_else(|| load.iter().min_by_key(|(n, l)| (**l, **n)).map(|(n, _)| *n))
            else {
                return;
            };
            match self.grant(cell, node, mode).await {
                Ok(_) => {
                    if let Some(l) = load.get_mut(&node) {
                        *l = l.saturating_add(1);
                    }
                    if matches!(mode, GrantMode::Recover | GrantMode::Migrate) {
                        self.st().migrations.remove(&cell);
                    }
                }
                Err(CmError::NotYetReassignable { .. }) => {}
                Err(e) => {
                    tracing::debug!(cell = %cell, node = node.get(), error = %e, "placement grant refused")
                }
            }
        }
    }

    /// Grants `cell` to `node` and sends the `CellLeaseGrant` (the map publication follows).
    pub async fn grant(
        &self,
        cell: CellId,
        node: NodeId,
        mode: GrantMode,
    ) -> Result<CellLeaseToken, CmError> {
        let token = if mode == GrantMode::Migrate {
            self.cm.grant_cell_migrated(cell, node).await?
        } else {
            self.cm.grant_cell(cell, node).await?
        };
        let (lease, version) = self.cm.read(|s| (s.cell(cell).copied(), s.map_version()));
        {
            let mut st = self.st();
            st.remember(cell, token.lease_epoch, node);
            match mode {
                GrantMode::Recover => {
                    st.to_recover.remove(&cell);
                }
                GrantMode::Migrate => {
                    st.to_migrate.remove(&cell);
                    bump(&self.stats.migrations_continuous);
                }
                _ => {}
            }
        }
        let Some(lease) = lease else { return Ok(token) };
        let Some(bounds) = Aabb::new(lease.def.bounds.min, lease.def.bounds.max) else {
            return Ok(token);
        };
        let grant = CellLeaseGrant {
            cell,
            auth_space: lease.def.auth_space,
            interior: None,
            bounds,
            holder: node,
            lease_epoch: token.lease_epoch,
            continuity_epoch: lease.continuity_epoch.min(token.lease_epoch),
            map_version: version,
            mode,
        };
        match self.bus.link_to(node) {
            Some(l) => match l
                .send(&grant, vn_bus::SendMeta::at(self.cm.now_tick()))
                .await
            {
                Ok(()) => bump(&self.stats.grants),
                Err(e) => tracing::warn!(cell = %cell, error = %e, "lease grant not sent"),
            },
            None => tracing::warn!(cell = %cell, node = node.get(), "no link to the grantee"),
        }
        tracing::info!(cell = %cell, node = node.get(), epoch = %token.lease_epoch, ?mode, "cell placed");
        Ok(token)
    }

    /// The store's node the sweeps read from now.
    pub fn store(&self) -> Option<NodeId> {
        *self.store.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runtime peer update (F1 NEEDS: a store death need not restart the cell manager): the store now runs as
    /// `store` (a restarted store child is enrolled under a new NodeId). Sweeps waiting for the old store are
    /// retried against it; Cells stay fenced until it answers.
    pub fn set_store(&self, store: NodeId) {
        let old = self
            .store
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(store);
        if old != Some(store) {
            tracing::info!(store = %store, old = ?old, "cell manager: store peer updated");
        }
    }

    /// The supervisor reported that `node` exited (B11): it is deny-listed (its NodeId never reused) and the Cells
    /// it held are fenced together in one sweep.
    pub async fn on_child_exit(self: &Arc<Self>, node: NodeId) -> Result<(), CmError> {
        let held: BTreeMap<CellId, LeaseEpoch> = self.cm.read(|s| {
            s.cells()
                .filter(|(_, l)| l.state.is_held() && l.holder == Some(node))
                .map(|(c, l)| (*c, l.lease_epoch))
                .collect()
        });
        self.cm.deny_node(node).await?;
        // Its process is gone: its Cells are reassignable at once, also right after a cm restart (no 6 s wait).
        self.cm.node_exited(node);
        self.bus.deny_nodes([node]);
        // B11 "the cell manager deny-lists the NodeId everywhere": every bus refuses it from now on.
        let mut denied: Vec<NodeId> = self.cm.read(|s| {
            s.nodes()
                .filter(|(_, r)| r.denied)
                .map(|(n, _)| *n)
                .collect()
        });
        denied.sort_unstable();
        // Newest denials matter most when the list is longer than one message.
        let skip = denied.len().saturating_sub(vn_bus::msg::DENY_LIST_MAX);
        let list = vn_bus::msg::CertDenyList {
            version: self.deny_versions.fetch_add(1, Ordering::Relaxed),
            nodes: BoundedVec::new(denied.into_iter().skip(skip).collect()).unwrap_or_default(),
        };
        self.broadcast(
            &list,
            &[
                Role::CellWorker,
                Role::Services,
                Role::PluginHost,
                Role::Gateway,
                Role::Front,
                Role::Egress,
                Role::Assets,
                Role::Voice,
                Role::Ca,
                Role::Auth,
                Role::Store,
                Role::Mgmt,
            ],
            Some(node),
        );
        if !held.is_empty() {
            Arc::clone(self).start_sweep(held);
        }
        Ok(())
    }

    // ---- the A3 fetch chain walk -------------------------------------------------------------------------------

    async fn query(
        &self,
        node: NodeId,
        entity: EntityId,
    ) -> Result<(AnswerKind, CellLeaseToken), FetchError> {
        let link = self.bus.link_to(node).ok_or(FetchError::NoAnswer)?;
        let (ans, lease) = link
            .request_leased(
                &AuthorityQuery { entity },
                vn_bus::SendMeta::at(self.cm.now_tick()),
                self.cfg.query_timeout,
            )
            .await
            .map_err(|_| FetchError::NoAnswer)?;
        if ans.entity != entity {
            return Err(FetchError::BadLink);
        }
        // The bus checked the answer's lease is the answering node's current one (rule `lease: required`).
        Ok((ans.answer, lease.ok_or(FetchError::BadLink)?))
    }

    /// Records the newest Resolve of `entity` for the walk (H6-4). Bounded: beyond [`MAX_RESOLVED`] the smallest
    /// entity id is forgotten (a lost hint only means a walk from the anchor or the creator).
    fn note_resolved(&self, entity: EntityId, epoch: AuthorityEpoch, winner: CellId) {
        let mut st = self.st();
        if st.resolved.get(&entity).is_some_and(|(k, _)| *k >= epoch) {
            return;
        }
        st.resolved.insert(entity, (epoch, winner));
        while st.resolved.len() > MAX_RESOLVED {
            st.resolved.pop_first();
        }
    }

    /// The walk's start (ADR-0003 §D7 rev 4.2, H6-4): the winner of this cell manager's own newest Resolve of the
    /// entity when that epoch is above the receiver's anchor (or the receiver has none), else the anchor, else the
    /// entity's creator. Before, an unanchored fetch always started at the creator: once the creator node had died and
    /// the entity lived on by a Resolve, nobody could certify it (the corroboration accepts only Offer-proven
    /// holders), and every receiver that had never seen it refused it for ever.
    fn walk_start(
        &self,
        f: &AuthorityFetch,
        creator: Option<NodeId>,
    ) -> Result<(NodeId, Option<AuthorityEpoch>, bool), FetchError> {
        let resolved = self.st().resolved.get(&f.entity).copied();
        if let Some((k, cell)) = resolved
            && f.anchor.is_none_or(|(ka, _)| k > ka)
            && let Some(node) = self.held_by(cell)
        {
            return Ok((node, Some(k), false));
        }
        match f.anchor {
            Some((k, c)) => Ok((self.held_by(c).ok_or(FetchError::NoStart)?, Some(k), false)),
            None => Ok((creator.ok_or(FetchError::NoStart)?, None, true)),
        }
    }

    fn held_by(&self, cell: CellId) -> Option<NodeId> {
        self.cm.read(|s| {
            s.cell(cell)
                .filter(|l| l.state.is_held())
                .and_then(|l| l.holder)
        })
    }

    /// The chain walk (ADR-0003 §D7): from the receiver's anchor (its last verified holder), or for an unseen
    /// entity from its creator (the node its id block was granted to), follow `Moved{k+1, Y, sig}` answers whose
    /// signed Offer verifies against the lease history, ≤ `max_hops`, until a `Holder` answers at an epoch not behind
    /// the chain. An `Offering{k, Y, sig}` answer (the source has not seen the Accept yet) is followed to Y as well:
    /// a `Holder` at ≥ *k* + 1 there (or a `Moved` onwards) wins, otherwise the source holds it at *k*. Without that
    /// the record would name the source at *k* while the target already announced *k* + 1, and an honest receiver
    /// would count the target's claim as refuted (T4code-9).
    pub async fn walk(&self, f: &AuthorityFetch) -> Result<AuthorityRecordBody, FetchError> {
        let e = f.entity;
        let creator = self.cm.read(|s| s.id_block_of(e)).map(|b| b.node);
        let (mut node, mut need, from_creator) = self.walk_start(f, creator)?;
        // The OFFERING source this hop follows, if any: the record falls back to it.
        let mut offering: Option<(AuthorityEpoch, CellLeaseToken)> = None;
        // Where a broken chain is corroborated from: the Cell the last verified `Moved` link named, or (before any
        // hop) the creator node when the walk started there.
        let mut moved_to: Option<ChainFrom> = if from_creator {
            creator.map(ChainFrom::Node)
        } else {
            None
        };
        for _ in 0..self.cfg.max_hops.max(1) {
            let answer = match self.query(node, e).await {
                Ok(a) => a,
                // The target of an Offer does not answer: the source still holds the entity.
                Err(_) if offering.is_some() => break,
                Err(FetchError::NoAnswer) if moved_to.is_some() => {
                    return self.corroborate(f, moved_to, need, Some(node)).await;
                }
                Err(err) => return Err(err),
            };
            let (answer, token) = answer;
            match answer {
                AnswerKind::Holder { epoch } | AnswerKind::HolderVia { epoch, .. } => {
                    if need.is_some_and(|k| epoch < k) {
                        if offering.is_some() {
                            break;
                        }
                        return Err(FetchError::BadLink);
                    }
                    return Ok(self.record_body(f, epoch, token));
                }
                AnswerKind::Moved { epoch, to, link } => {
                    let h = link.header;
                    let linked = h.entity == e
                        && h.source.cell == token.cell
                        && h.target.cell == to
                        && h.epoch.pair_successor().ok() == Some(epoch)
                        && need.is_none_or(|k| h.epoch >= k)
                        && self.offer_verifies(&link);
                    if !linked {
                        if offering.is_some() {
                            break;
                        }
                        return Err(FetchError::BadLink);
                    }
                    offering = None;
                    moved_to = Some(ChainFrom::Cell(to));
                    need = Some(epoch);
                    match self.held_by(to) {
                        Some(n) => node = n,
                        // The Cell it moved to is fenced or vacant: its forwarding entries are gone.
                        None => return self.corroborate(f, moved_to, need, None).await,
                    }
                }
                AnswerKind::Offering { epoch, to, link } => {
                    // (A target that is itself OFFERING onwards accepted first; its own Offer is followed the same
                    // way and must verify like any other link.)
                    let h = link.header;
                    let linked = h.entity == e
                        && h.source.cell == token.cell
                        && h.target.cell == to
                        && h.epoch == epoch
                        && need.is_none_or(|k| epoch >= k)
                        && self.offer_verifies(&link);
                    if !linked {
                        if offering.is_some() {
                            break;
                        }
                        return Err(FetchError::BadLink);
                    }
                    let next = epoch.pair_successor().map_err(|_| FetchError::BadLink)?;
                    offering = Some((epoch, token));
                    match self.held_by(to) {
                        Some(n) => {
                            node = n;
                            need = Some(next);
                        }
                        None => break,
                    }
                }
                AnswerKind::Unknown => {
                    if offering.is_some() {
                        break;
                    }
                    // A replacement of a fenced Cell does not know entities that left the old lease before its
                    // last checkpoint: corroborate the holder from the live Cells instead of refusing for ever.
                    return self.corroborate(f, moved_to, need, Some(node)).await;
                }
            }
        }
        match offering {
            Some((epoch, token)) => Ok(self.record_body(f, epoch, token)),
            None => Err(FetchError::TooLong),
        }
    }

    /// A chain broken at `from` (the Cell the last verified `Moved` link named, now fenced, vacant or a replacement
    /// that never knew the entity; or the creator node the walk started at, now dead): every live worker
    /// (≤ [`MAX_CORROBORATION`], except `skip`) is asked, and only a `HolderVia{k, link}` whose inbound Offer chains
    /// from `from` (its source is that Cell, or a lease that node held per the lease history; the signature verifies
    /// against the lease history; epoch ≥ the chain's) counts. Exactly one such holder answers the fetch; none, or two
    /// that disagree, is `Broken` (the receiver retries). No weaker than the walk itself, which trusts a hop's
    /// `Holder`; before this, an entity that left a Cell before that Cell's last checkpoint could never re-enter its
    /// replacement (every Offer refused for want of a verified record).
    async fn corroborate(
        &self,
        f: &AuthorityFetch,
        from: Option<ChainFrom>,
        need: Option<AuthorityEpoch>,
        skip: Option<NodeId>,
    ) -> Result<AuthorityRecordBody, FetchError> {
        let Some(from) = from else {
            return Err(FetchError::Broken);
        };
        let e = f.entity;
        let nodes: Vec<NodeId> = self
            .live_workers()
            .into_iter()
            .filter(|n| Some(*n) != skip)
            .take(MAX_CORROBORATION)
            .collect();
        let answers = futures_util::future::join_all(nodes.iter().map(|n| self.query(*n, e))).await;
        let mut found: Option<(AuthorityEpoch, CellLeaseToken)> = None;
        for (answer, token) in answers.into_iter().flatten() {
            let AnswerKind::HolderVia { epoch, link } = answer else {
                continue;
            };
            let h = link.header;
            let from_ok = match from {
                ChainFrom::Cell(c) => h.source.cell == c,
                ChainFrom::Node(n) => {
                    self.st().holder_at(h.source.cell, h.source.lease_epoch) == Some(n)
                }
            };
            let chained = h.entity == e
                && from_ok
                && h.target.cell == token.cell
                && h.epoch.pair_successor().ok() == Some(epoch)
                && need.is_none_or(|k| h.epoch >= k)
                && self.offer_verifies(&link);
            if !chained {
                continue;
            }
            if found.is_some_and(|x| x != (epoch, token)) {
                tracing::warn!(entity = %e, ?from, "two holders corroborate a broken chain; refused");
                return Err(FetchError::Broken);
            }
            found = Some((epoch, token));
        }
        let (epoch, token) = found.ok_or(FetchError::Broken)?;
        tracing::debug!(entity = %e, ?from, holder = %token.cell, epoch = %epoch, "broken chain corroborated by the holder's inbound link");
        Ok(self.record_body(f, epoch, token))
    }

    fn offer_verifies(&self, link: &SignedOffer) -> bool {
        let st = self.st();
        self.verify_offer(self.bus.peer_keys(), &st, link)
    }

    fn record_body(
        &self,
        f: &AuthorityFetch,
        epoch: AuthorityEpoch,
        holder: CellLeaseToken,
    ) -> AuthorityRecordBody {
        let decision = DecisionId(self.record_ids.fetch_add(1, Ordering::Relaxed));
        AuthorityRecordBody {
            entity: f.entity,
            epoch,
            holder,
            decision,
            request: f.request,
        }
    }
}

/// A node's world-timeline position for tests and tools: `tick` start plus the sub-tick phase in µs.
pub fn node_position_us(tick: Tick, phase_us: i32) -> i64 {
    i64::try_from(tick.start_offset().as_micros())
        .unwrap_or(i64::MAX)
        .saturating_add(i64::from(phase_us))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_history_is_bounded_and_exact() {
        let mut st = State::default();
        let c = CellId::new(1);
        for e in 1..=20u32 {
            st.remember(c, LeaseEpoch::new(e), NodeId::new(e));
        }
        assert_eq!(st.history.get(&c).map(VecDeque::len), Some(LEASE_HISTORY));
        assert_eq!(st.holder_at(c, LeaseEpoch::new(20)), Some(NodeId::new(20)));
        assert_eq!(st.holder_at(c, LeaseEpoch::new(1)), None);
        // A known epoch is never re-assigned to another holder.
        st.remember(c, LeaseEpoch::new(20), NodeId::new(99));
        assert_eq!(st.holder_at(c, LeaseEpoch::new(20)), Some(NodeId::new(20)));
    }

    #[test]
    fn assignments_fail_closed() {
        let a = Assignments::new();
        let r = ResourceId::new("res").unwrap();
        assert!(!a.hosts_resource(NodeId::new(1), &r));
        assert!(a.host(NodeId::new(1), r.clone()));
        assert!(a.hosts_resource(NodeId::new(1), &r));
        a.forget_node(NodeId::new(1));
        assert!(!a.hosts_resource(NodeId::new(1), &r));
        assert!(!a.acts_for(
            NodeId::new(1),
            vn_bus::msg::Actor::Entity(EntityId::new(5).unwrap())
        ));
    }

    mod a4 {
        use super::super::*;
        use crate::manager::CellManagerOptions;
        use crate::partition_map::Bounds;
        use crate::resolve::DecisionSigner;
        use crate::session::SystemClock;
        use crate::state::{CellDef, CellKey};
        use vn_bus::testing::RecordingSink;
        use vn_repl::OfferHeader;
        use vn_repl::authority::ed25519::Ed25519Signer;
        use vn_storage::{MemEngine, TagKey};
        use vn_types::{AuthSpaceId, LayerIndex, RegionId, RoleSet, Vec3, WorldId};

        const WORLD: WorldId = WorldId::new(0xa4);
        const A: CellId = CellId::new(1);
        const B: CellId = CellId::new(2);

        fn def(cell: CellId) -> CellDef {
            CellDef {
                key: CellKey {
                    region: RegionId::new(1),
                    layer: LayerIndex::BASE,
                    cell,
                },
                auth_space: AuthSpaceId::new(1),
                bounds: Bounds::new(Vec3::new(0.0, 0.0, -10.0), Vec3::new(64.0, 64.0, 10.0))
                    .unwrap(),
                dilation_m: 32.0,
            }
        }

        struct Fixture {
            cmb: Arc<CmBus>,
            node: NodeId,
            other: NodeId,
            token: CellLeaseToken,
            /// B's lease (held by `other`, the Cell the sweeps below fence).
            b_token: CellLeaseToken,
            signer: Ed25519Signer,
            /// `other`'s certificate key (B's holder: signs B's Offers).
            other_signer: Ed25519Signer,
            rogue: Ed25519Signer,
        }

        async fn fixture() -> Fixture {
            let cm = Arc::new(
                CellManager::open_engines(
                    Arc::new(MemEngine::new()),
                    Arc::new(MemEngine::new()),
                    TagKey::insecure_test_key(),
                    DecisionSigner::from_secret(&[9; 32], WORLD),
                    CellManagerOptions {
                        service_partitions: 4,
                        ..CellManagerOptions::new(WORLD)
                    },
                    Arc::new(SystemClock),
                )
                .await
                .unwrap(),
            );
            let me = cm
                .enroll_node(RoleSet::single(Role::CellManager))
                .await
                .unwrap();
            let node = cm
                .enroll_node(RoleSet::single(Role::CellWorker))
                .await
                .unwrap();
            let other = cm
                .enroll_node(RoleSet::single(Role::CellWorker))
                .await
                .unwrap();
            cm.define_cell(def(A)).await.unwrap();
            cm.define_cell(def(B)).await.unwrap();
            cm.heartbeat(node, 1).unwrap();
            cm.heartbeat(other, 1).unwrap();
            let bus = Bus::new(
                vn_bus::PeerIdentity::for_roles(WORLD, me, RoleSet::single(Role::CellManager))
                    .unwrap(),
                vn_bus::BusConfig::default(),
                vn_bus::AuthzViews::deny_all(),
                Arc::new(RecordingSink::new()),
            );
            let cmb = CmBus::new(cm, bus, CmBusConfig::default());
            let token = cmb.grant(A, node, GrantMode::Fresh).await.unwrap();
            let b_token = cmb.grant(B, other, GrantMode::Fresh).await.unwrap();
            let signer = Ed25519Signer::from_secret(node, [1; 32]);
            let other_signer = Ed25519Signer::from_secret(other, [3; 32]);
            let rogue = Ed25519Signer::from_secret(other, [2; 32]);
            assert!(cmb.bus.peer_keys().insert(node, signer.public()));
            assert!(cmb.bus.peer_keys().insert(other, other_signer.public()));
            Fixture {
                cmb,
                node,
                other,
                token,
                b_token,
                signer,
                other_signer,
                rogue,
            }
        }

        fn passed(cell: CellId, offer: SignedOffer) -> LiveReport {
            LiveReport {
                cell,
                entity: offer.header.entity,
                state: LiveState::Passed {
                    offer,
                    lineage: vn_repl::Lineage::empty(),
                },
            }
        }

        /// B (fenced) gave entity `e` to A at epoch `k`: B's Offer naming A, signed with B's holder key.
        fn b_offer(f: &Fixture, e: EntityId, k: u32, key: &Ed25519Signer) -> SignedOffer {
            OfferHeader {
                entity: e,
                epoch: AuthorityEpoch::new(k),
                source: f.b_token,
                target: CellLeaseToken {
                    cell: A,
                    lease_epoch: LeaseEpoch::new(1),
                },
                decision: None,
                attempt: 1,
            }
            .sign(key)
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn reports_need_verified_links_about_the_reporters_own_cells() {
            let f = fixture().await;
            let e = EntityId::new(77).unwrap();
            let fenced = BTreeMap::from([(B, f.b_token.lease_epoch)]);
            let st = f.cmb.st();
            // Honest Passed (vn-repl LiveState::Passed): the fenced Cell B's own Offer naming the reporter's Cell A,
            // signed with the key of B's holder's certificate under a lease B held.
            let honest = passed(A, b_offer(&f, e, 3, &f.other_signer));
            assert!(f.cmb.report_ok(f.node, &st, &fenced, &honest));
            // A forged signature (a key that is not B's holder's certificate key).
            assert!(!f.cmb.report_ok(
                f.node,
                &st,
                &fenced,
                &passed(A, b_offer(&f, e, 3, &f.rogue))
            ));
            // A report about a Cell the reporter does not hold.
            assert!(!f.cmb.report_ok(f.other, &st, &fenced, &honest));
            // The Offer's source is not one of the sweep's fenced Cells.
            assert!(!f.cmb.report_ok(f.node, &st, &BTreeMap::new(), &honest));
            // The reporter's own outgoing Offer (A → B) is not a Passed shape: a Passed Offer names the reporter.
            let own = OfferHeader {
                entity: e,
                epoch: AuthorityEpoch::new(3),
                source: f.token,
                target: f.b_token,
                decision: None,
                attempt: 1,
            }
            .sign(&f.signer);
            assert!(!f.cmb.report_ok(f.node, &st, &fenced, &passed(A, own)));
            // An Offer under a lease epoch the source never held.
            let mut unheld = b_offer(&f, e, 3, &f.other_signer).header;
            unheld.source.lease_epoch = LeaseEpoch::new(f.b_token.lease_epoch.get() + 5);
            assert!(!f.cmb.report_ok(
                f.node,
                &st,
                &fenced,
                &passed(A, unheld.sign(&f.other_signer))
            ));
            // Internally inconsistent: the report names another entity than its Offer.
            let mut wrong = honest.clone();
            wrong.entity = EntityId::new(78).unwrap();
            assert!(!f.cmb.report_ok(f.node, &st, &fenced, &wrong));
            // A Resolve the cell manager never signed.
            let bogus = vn_repl::Resolve {
                body: vn_repl::ResolveBody {
                    entity: e,
                    epoch: AuthorityEpoch::new(9),
                    winner: f.token,
                    decision: DecisionId(1),
                },
                signature: vn_repl::Signature64([5; 64]),
            };
            let record = EntityRecord::new(e, 1, vn_repl::Kinematics::default(), Tick::new(1));
            let mut record = record;
            record.authority_epoch = AuthorityEpoch::new(9);
            let active = LiveReport {
                cell: A,
                entity: e,
                state: LiveState::Active {
                    epoch: AuthorityEpoch::new(9),
                    inbound: vn_repl::InboundLink::Resolve(bogus),
                    record,
                    lineage: vn_repl::Lineage::empty(),
                },
            };
            assert!(!f.cmb.report_ok(f.node, &st, &fenced, &active));
        }

        fn pending_b_sweep(f: &Fixture) {
            f.cmb.st().sweeps.push(PendingSweep {
                fenced: BTreeMap::from([(B, f.b_token.lease_epoch)]),
                batches: Vec::new(),
                started: Instant::now(),
                awaiting: BTreeSet::from([f.node]),
                reporters: BTreeSet::new(),
                reports: Vec::new(),
            });
        }

        /// T4code-8 regression: honest Passed reports (the fenced Cell's Offer naming the reporter) are evidence;
        /// before the fix every one of them was refused and logged as `repl.pair_violation`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn honest_passed_reports_reach_the_sweep() {
            let f = fixture().await;
            pending_b_sweep(&f);
            let reports: Vec<LiveReport> = (1..=4u64)
                .map(|i| {
                    let e = EntityId::new(100 + i).unwrap();
                    passed(A, b_offer(&f, e, 2, &f.other_signer))
                })
                .collect();
            f.cmb.on_reports(f.node, f.b_token, reports);
            let st = f.cmb.st();
            assert_eq!(st.sweeps[0].reports.len(), 4, "all honest reports kept");
            assert_eq!(f.cmb.stats.reports_refused.load(Ordering::Relaxed), 0);
            assert_eq!(f.cmb.stats.reports_accepted.load(Ordering::Relaxed), 4);
        }

        /// T4code-5 regression: a store that does not answer `CheckpointLatest` (here: none configured or linked)
        /// must not lead to a sweep decided without the Cell's batch. The Cell stays fenced (still being swept, never
        /// re-granted empty) and the sweep is queued for a retry. Before the fix the sweep was registered and decided
        /// with zero batches, dropping every checkpointed entity.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_silent_store_keeps_the_cells_fenced_and_retries() {
            let f = fixture().await;
            let fenced = BTreeMap::from([(B, f.b_token.lease_epoch)]);
            f.cmb.st().sweeping.insert((B, f.b_token.lease_epoch));
            Arc::clone(&f.cmb).begin_sweep(fenced.clone()).await;
            assert_eq!(
                f.cmb.pending_sweeps(),
                0,
                "no sweep decided without the batch"
            );
            let st = f.cmb.st();
            assert_eq!(st.sweep_retry.len(), 1, "queued for a retry");
            assert_eq!(st.sweep_retry[0].0, fenced);
            assert!(
                st.sweeping.contains(&(B, f.b_token.lease_epoch)),
                "still being swept: place() does not re-grant it"
            );
            assert!(st.owed.is_empty(), "no (empty) sweep result owed");
            assert_eq!(f.cmb.stats.sweep_retries.load(Ordering::Relaxed), 1);
        }

        /// latest_batch error handling (wave-3 hand-off, cm-side open items): a store answer about another Cell, or
        /// carrying another Cell's batch, is a failed fetch (the sweep is retried and the Cells stay fenced). Before,
        /// such a batch was filtered to `None`, i.e. "the store has no batch", and the sweep restored nothing.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_store_answer_about_another_cell_is_not_an_empty_store() {
            let f = fixture().await;
            let store = f
                .cmb
                .cm
                .enroll_node(RoleSet::single(Role::Store))
                .await
                .unwrap();
            let store_bus = Bus::new(
                vn_bus::PeerIdentity::for_roles(WORLD, store, RoleSet::single(Role::Store))
                    .unwrap(),
                vn_bus::BusConfig::default(),
                vn_bus::AuthzViews::deny_all(),
                Arc::new(RecordingSink::new()),
            );
            vn_bus::inproc::connect(&f.cmb.bus, &store_bus).unwrap();
            let cmb = CmBus::new(
                f.cmb.cm.clone(),
                f.cmb.bus.clone(),
                CmBusConfig {
                    store: Some(store),
                    ..CmBusConfig::default()
                },
            );
            let mut inbox = store_bus.take_inbox().unwrap();
            // A store that answers every CheckpointLatest with the next Cell's batch (and for C 3, about Cell 4).
            // Cell 9 is answered honestly: its own batch at lease epoch 1 below the floor 2 (a replacement recovered
            // at epoch 2 and died before writing).
            let recovered = CellId::new(9);
            tokio::spawn(async move {
                while let Some(mut m) = inbox.recv().await {
                    let vn_bus::BusMessage::CheckpointLatest(CheckpointLatest { cell }) = m.message
                    else {
                        continue;
                    };
                    let honest = cell == recovered;
                    let next = CellId::new(cell.get() + 1);
                    let batch = CheckpointBatch {
                        cell: if honest { cell } else { next },
                        auth_space: AuthSpaceId::new(1),
                        lease_epoch: LeaseEpoch::new(1),
                        tick: Tick::new(30),
                        writer: NodeId::new(77),
                        entities: BoundedVec::empty(),
                        offer_copies: BoundedVec::empty(),
                        tombstones: BoundedVec::empty(),
                    };
                    let answer_cell = if cell == CellId::new(3) { next } else { cell };
                    let _ = m.respond(
                        &vn_bus::msg::CheckpointLatestResult {
                            cell: answer_cell,
                            floor: honest.then_some(LeaseEpoch::new(2)),
                            batch: Some(batch),
                        },
                        vn_bus::SendMeta::at(Tick::ZERO),
                    );
                }
            });
            assert!(cmb.latest_batch(B).await.is_err(), "another Cell's batch");
            assert!(
                cmb.latest_batch(CellId::new(3)).await.is_err(),
                "an answer about another Cell"
            );
            // The predecessor's batch below the raised floor is the sweep's evidence, not a failure: refusing it kept
            // the Cell fenced forever (its sweep retried without end) once a replacement died before its first write.
            let b = cmb
                .latest_batch(recovered)
                .await
                .expect("a batch below the floor is served");
            assert_eq!(
                b.map(|b| (b.cell, b.lease_epoch)),
                Some((recovered, LeaseEpoch::new(1)))
            );
            // The sweep of B fails closed: no decision, B stays fenced, a retry is queued.
            let fenced = BTreeMap::from([(B, f.b_token.lease_epoch)]);
            cmb.st().sweeping.insert((B, f.b_token.lease_epoch));
            Arc::clone(&cmb).begin_sweep(fenced).await;
            assert_eq!(cmb.pending_sweeps(), 0);
            assert_eq!(cmb.st().sweep_retry.len(), 1);
        }

        /// T4code-23 regression: a sweep result for a Cell whose holder has no link yet stays owed (with its
        /// actions) instead of being dropped with a warning; before the fix the entry was removed before sending.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn sweep_results_without_a_link_stay_owed() {
            let f = fixture().await;
            let e = EntityId::new(5).unwrap();
            f.cmb.st().owed.insert(
                A,
                OwedCell {
                    after: None,
                    actions: vec![Owed::Plain(SweepAction::Drop {
                        entity: e,
                        upto: AuthorityEpoch::new(3),
                    })],
                },
            );
            assert!(
                f.cmb.bus.link_to(f.node).is_none(),
                "no link in this fixture"
            );
            f.cmb.deliver_owed().await;
            assert_eq!(f.cmb.owed_cells(), vec![A], "kept owed");
            let st = f.cmb.st();
            let o = st.owed.get(&A).unwrap();
            assert_eq!(o.actions.len(), 1);
            assert!(matches!(
                o.actions[0],
                Owed::Plain(SweepAction::Drop { entity, .. }) if entity == e
            ));
            assert_eq!(f.cmb.stats.sweep_results.load(Ordering::Relaxed), 0);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn unverifiable_reports_never_reach_the_sweep() {
            let f = fixture().await;
            let e = EntityId::new(91).unwrap();
            // A pending sweep of B awaiting the reporter.
            pending_b_sweep(&f);
            let forged = b_offer(&f, e, 1, &f.rogue);
            f.cmb.on_reports(f.node, f.b_token, vec![passed(A, forged)]);
            let st = f.cmb.st();
            assert_eq!(
                st.sweeps[0].reports.len(),
                0,
                "a bare report is never evidence (A4)"
            );
            assert!(st.sweeps[0].awaiting.is_empty(), "the reporter answered");
            assert_eq!(f.cmb.stats.reports_refused.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn positions_add_the_phase() {
        assert_eq!(node_position_us(Tick::new(30), 250), 1_000_250);
    }
}
