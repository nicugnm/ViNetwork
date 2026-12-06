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
//! | `CellLeaseRelease` | a FAULTED Cell surrendered its lease, or a drained one released it (planned migration): recorded first ([`crate::surrender`], never dropped, W6code-2), released in the log and swept (a settled drain migrates without a sweep); a release the log does not take is retried until it does or the lease moved on; the sweep's batches are fetched concurrently and, if the store does not answer, the Cells stay fenced and the sweep is retried (T4code-5) |
//! | `AuthorityEscalate` | counted and traced; the target's fate is settled by the sweep if it is fenced (`TODO(M2)`: live-target arbitration) |
//!
//! | Outbound | When |
//! |---|---|
//! | `PartitionMapDelta` (full map, `base_version = 0`) | on every published map change and to every new link |
//! | `CellLeaseGrant` | to the holder after each grant (placement: least-loaded live worker, once no worker joined for `place_settle`; a migrated Cell goes to its target) |
//! | `CellLeaseRevoke{Migration}` | rebalancing (T4code-12): when live workers' Cell counts differ by ≥ 2, one Cell of the most loaded is drained and re-granted to the least loaded, one migration at a time; sent once more if the drained lease is still held after `migration_timeout`, and after a second timeout the lease is fenced and the Cell recovered (W6code-2: the revoke and the surrender are one-way frames, and a lost surrender must not leave the Cell with a worker that dropped it) |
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
    Aabb, AnswerKind, AuthorityEscalate, AuthorityQuery, AuthorityRelay, BusErrorCode,
    CELL_FENCED_NAMED_MAX, CallId, CellFenced, CellLeaseGrant, CellLeaseRelease, CellLeaseRevoke,
    CellLoadReport, CheckpointBatch, CheckpointLatest, CheckpointOpen, EntityIdBlockGrant,
    EntityIdBlockNotice, EscalateSide, FenceCheckResult, FenceVerdict, GrantMode, HeartbeatAck,
    HolderVerdict, LayerEntry, LayerGroupEntry, LayerState as BusLayerState, LayerTableDelta,
    LeaseAnswer, LeaseHolderCheckResult, LeaseLookupOutcome, LeaseLookupResult, LeaseMutate,
    LeaseOutcome, MapChange, PartitionMapDelta, RegionLayer, RelayVerdict, ReleaseReason,
    RevokeReason, SWEEP_RESULT_MAX_ACTIONS, SweepClosed, SweepResult,
};
use vn_bus::{
    AssignmentView, Bus, BusMessage, Inbound, Inbox, LeaseHolder, LeaseView, Link, LinkId,
    Message as BusMsg,
};
use vn_repl::authority::ed25519;
use vn_repl::{
    AuthorityFetch, AuthorityRecordBody, DecisionId, EntityRecord, LiveReport, LiveState,
    SignedOffer, SweepAction,
};
use vn_storage::SmStore;
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedVec, CellId, CellLeaseToken, EntityId, EntityIdBlock,
    LayerGroupId, LayerIndex, LeaseEpoch, NodeId, RegionId, ResourceId, Role, SpaceId, Tick,
};

use crate::autosplit::{AutoSplitController, CellLoadSample, CellTopologyAction, SplitMergePolicy};
use crate::fence::{FenceAuthority, FenceNow, FenceWrite};
use crate::layers::{LayerManager, LayerTransition, LayeringPolicy};
use crate::manager::{CellManager, CmConfig, CmError};
use crate::partition_map::{Bounds, PartitionMap};
use crate::security;
use crate::state::{CellDef, CellKey, ConsensusState, LeaseState, MAX_FENCE_TRIM};
use crate::surrender::{Offered, Surrender, Surrenders};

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
#[derive(Debug, Clone, PartialEq)]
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
    /// Entities whose newest Resolve the walk-start index keeps (rev 4.3 §9.6, Q-044); beyond it the oldest Resolve
    /// is evicted and later looked up in the decision log. Default [`DEFAULT_RESOLVE_INDEX_CAP`].
    pub resolve_index_cap: usize,
    /// Most hops of a fetch chain walk (ADR-0003 §D7: 8).
    pub max_hops: usize,
    /// Concurrent fetches (the fetch budget; over it receivers get `Busy` and retry with backoff).
    pub max_fetches: usize,
    /// Concurrent request handlers needing the ConsensusLog (id blocks). Lease surrenders take no slot: they are
    /// bounded by the Cells (one pending per Cell) and never dropped (W6code-2).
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
    /// A holder that has not surrendered a migrating Cell after this long is asked again (the drain revoke is sent
    /// once more); still held after a second period, the drained lease is fenced and the Cell recovered on a live
    /// worker (W6code-2: never left with a holder that may have dropped it). `[INVENTED]` 10 s.
    pub migration_timeout: Duration,
    /// Period of the fenced-lease authority's upkeep: `tick`, partition (re-)grants. `[INVENTED]` 1 s (H2: "about once
    /// per second").
    pub fence_upkeep: Duration,
    /// Period of fenced-lease journal compaction. `[INVENTED]` 10 s.
    pub fence_compact_every: Duration,
    /// From M3 on (workers no longer trusted) a Cell whose nacks re-decide one entity more than
    /// `vn_repl::SWEEP_REDECIDE_MAX` times is fenced into the sweep; until then the cell manager only warns
    /// (`repl.sweep_stalled`; ADR-0003 rev 4.3 §9.5 item 3). Default `false` (M1).
    pub sweep_redecide_fence: bool,
    /// How often unsettled sweep decisions are checked against the watched Cells' batches (ADR-0003 rev 4.3 §9.2
    /// item 3: every checkpoint interval). `[INVENTED]` 5 s = C.
    pub settle_every: Duration,
    /// Enable live M4 dynamic Cell auto-split/merge and pressure-driven Layer opening inside `CmBus` (default
    /// `false` for static-cell M1/M2 unit tests; enabled by `vn-server` in `roles/cm.rs`).
    pub dynamic_topology: bool,
    /// Auto-split / merge policy used when `dynamic_topology` is `true`.
    pub split_policy: SplitMergePolicy,
    /// Dynamic layering policy used when `dynamic_topology` is `true`.
    pub layering_policy: LayeringPolicy,
}

impl Default for CmBusConfig {
    fn default() -> Self {
        Self {
            store: None,
            report_wait: Duration::from_millis(500),
            poll_interval: Duration::from_millis(100),
            rpc_timeout: Duration::from_secs(2),
            query_timeout: Duration::from_millis(500),
            resolve_index_cap: DEFAULT_RESOLVE_INDEX_CAP,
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
            sweep_redecide_fence: false,
            settle_every: Duration::from_secs(5),
            dynamic_topology: false,
            split_policy: SplitMergePolicy::default(),
            layering_policy: LayeringPolicy::default(),
        }
    }
}

/// Live topology change committed to the OpenRaft `ConsensusLog` by `CmBus` (M4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveTopologyEvent {
    /// Overloaded Cell split into two disjoint half-cells.
    CellSplit {
        /// World uptime second.
        at_s: u64,
        /// Retired parent Cell.
        parent: CellId,
        /// First child Cell.
        left: CellId,
        /// Second child Cell.
        right: CellId,
    },
    /// Adjacent underloaded sibling Cells merged into one combined Cell.
    CellMerged {
        /// World uptime second.
        at_s: u64,
        /// First retired sibling.
        a: CellId,
        /// Second retired sibling.
        b: CellId,
        /// New combined Cell.
        merged: CellId,
    },
    /// New layer opened for a busy Region / LayerGroup.
    LayerOpened {
        /// World uptime second.
        at_s: u64,
        /// Layer group (region).
        group: LayerGroupId,
        /// Newly opened layer index.
        layer: LayerIndex,
        /// Number of Cells committed for the new layer.
        cells_created: usize,
    },
    /// Upper layer entered draining state.
    LayerDraining {
        /// World uptime second.
        at_s: u64,
        /// Layer group.
        group: LayerGroupId,
        /// Draining layer index.
        layer: LayerIndex,
    },
    /// Empty upper layer closed.
    LayerClosed {
        /// World uptime second.
        at_s: u64,
        /// Layer group.
        group: LayerGroupId,
        /// Closed layer index.
        layer: LayerIndex,
    },
}

fn build_layer_group_entry(mgr: &LayerManager, group: LayerGroupId) -> LayerGroupEntry {
    let mut entries = Vec::new();
    let region = RegionId::new(group.get());
    for idx in 0..mgr.policy().l_max {
        let li = LayerIndex::new(idx);
        let Some(state) = mgr.layer_state(group, li) else {
            continue;
        };
        let bus_state = match state {
            crate::layers::LayerState::Open => BusLayerState::Open,
            crate::layers::LayerState::Draining { .. } => BusLayerState::Draining,
            crate::layers::LayerState::Closed => continue,
        };
        let raw_space = u64::from(group.get())
            .saturating_mul(256)
            .saturating_add(u64::from(idx))
            .saturating_add(1);
        let space = SpaceId::new(raw_space).unwrap_or(SpaceId::MIN);
        let auth_space = AuthSpaceId::new((u64::from(idx) << 32) | u64::from(region.get()));
        if let Ok(regions) = BoundedVec::try_from(vec![RegionLayer { region, auth_space }]) {
            entries.push(LayerEntry {
                index: li,
                space,
                state: bus_state,
                regions,
            });
        }
    }
    LayerGroupEntry {
        group,
        layers: BoundedVec::try_from(entries).unwrap_or_default(),
    }
}

struct DynamicTopology {
    started: Instant,
    last_eval: Option<Instant>,
    cell_loads: HashMap<CellId, (u32, u32, Instant)>,
    autosplit: AutoSplitController,
    layers: LayerManager,
    retired_cells: BTreeSet<CellId>,
    /// Retired parents/siblings kept briefly alive after replacement children are granted so workers hand off
    /// live entities via RTJ Offer/Accept/Commit before the lease is revoked.
    draining_retired: BTreeMap<CellId, Instant>,
    layer_table_version: u64,
    events: VecDeque<LiveTopologyEvent>,
}

/// Reconstructs retired CellIds from a persisted [`PartitionMap`] on `cm` restart: within one
/// `(region, layer, auth_space)`, active Cells form a disjoint 2D tiling, so any Cell whose 2D interior overlaps
/// a strictly higher-id Cell was superseded by a prior split or merge.
fn reconstruct_retired_cells(map: &PartitionMap) -> BTreeSet<CellId> {
    let mut retired = BTreeSet::new();
    for a in &map.cells {
        for b in &map.cells {
            if b.key.cell.get() <= a.key.cell.get()
                || a.key.region != b.key.region
                || a.key.layer != b.key.layer
                || a.auth_space != b.auth_space
            {
                continue;
            }
            let ox = a.bounds.max.x.min(b.bounds.max.x) - a.bounds.min.x.max(b.bounds.min.x);
            let oy = a.bounds.max.y.min(b.bounds.max.y) - a.bounds.min.y.max(b.bounds.min.y);
            if ox > 1e-3 && oy > 1e-3 {
                retired.insert(a.key.cell);
                break;
            }
        }
    }
    retired
}

impl DynamicTopology {
    fn new(
        split_policy: SplitMergePolicy,
        layering_policy: LayeringPolicy,
        initial_map: &PartitionMap,
    ) -> Self {
        Self {
            started: Instant::now(),
            last_eval: None,
            cell_loads: HashMap::new(),
            autosplit: AutoSplitController::new(split_policy),
            layers: LayerManager::new(layering_policy),
            retired_cells: reconstruct_retired_cells(initial_map),
            draining_retired: BTreeMap::new(),
            layer_table_version: 0,
            events: VecDeque::new(),
        }
    }

    fn push_event(&mut self, ev: LiveTopologyEvent) {
        if self.events.len() >= 256 {
            self.events.pop_front();
        }
        self.events.push_back(ev);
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
    /// Walk answers refused with `repl.pair_violation` (ADR-0003 rev 4.2 §3.4, H6-4: a proof that does not prove the
    /// answered epoch, a link that does not verify).
    pub walk_refused: AtomicU64,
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
    /// Walk-start index entries evicted (oldest Resolve first; metric `repl.resolve_index_evicted`, rev 4.3 §9.6).
    pub resolve_index_evicted: AtomicU64,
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
    /// Drain revokes sent again because the drained lease was still held after `migration_timeout` (W6code-2).
    pub migration_revokes_resent: AtomicU64,
    /// Planned migrations whose drained lease was fenced (and the Cell recovered) because it was still held after the
    /// revoke was sent again (W6code-2: the surrender was lost, or the holder never drained).
    pub migrations_fenced: AtomicU64,
    /// Lease surrenders (`CellLeaseRelease`) applied to the log.
    pub surrenders: AtomicU64,
    /// Attempts to apply a surrender that the log did not take (each is retried, W6code-2).
    pub surrender_retries: AtomicU64,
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
    /// Sweep results acknowledged (`SweepAck`, rev 4.3 §9.5).
    pub sweep_acks: AtomicU64,
    /// Sweep actions nacked (compare-and-set mismatch) and decided again.
    pub sweep_nacks: AtomicU64,
    /// Sweep results re-sent because no acknowledgement arrived.
    pub sweep_resends: AtomicU64,
    /// `repl.sweep_stalled`: a Cell fenced for not acknowledging, or an entity re-decided above the cap.
    pub sweep_stalled: AtomicU64,
    /// Relay answers sent (rev 4.2 §3.9 item 3).
    pub relays: AtomicU64,
    /// Gauge `repl.sweep_unsettled`: decided, not yet settled entities (rev 4.3 §9.2 item 8).
    pub sweep_unsettled: AtomicU64,
    /// Gauge `repl.sweep_unsettled_age_max` in milliseconds.
    pub sweep_unsettled_age_max_ms: AtomicU64,
    /// Unsettled entries settled by a watched Cell's committed batch.
    pub sweep_settled: AtomicU64,
    /// `SweepClosed` acknowledged by the store.
    pub sweep_closed: AtomicU64,
    /// `CheckpointOpen` acknowledged by the store.
    pub leases_opened: AtomicU64,
    /// Decisions of an earlier sweep withdrawn because a later sweep decided the entity again (item 5).
    pub sweep_withdrawn: AtomicU64,
    /// Workers silent after `report_wait` and asked once more (rev 4.2 §3.9 item 6).
    pub reports_asked_again: AtomicU64,
    /// Workers fenced into a sweep for not reporting within 2 × `report_wait` (rev 4.2 §3.9 item 6).
    pub reporters_fenced: AtomicU64,
    /// Late reports (their sweep was decided) logged, not used.
    pub reports_late: AtomicU64,
    /// Equivocation proofs (`repl.equivocation`, P1-P3).
    pub equivocations: AtomicU64,
    /// Unprovable conflicting transfers (`repl.transfer_conflict`).
    pub transfer_conflicts: AtomicU64,
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------

/// Lease epochs remembered per Cell to verify Offers signed under earlier leases (lineage, RTJ copies).
const LEASE_HISTORY: usize = 16;
/// Default of `CmBusConfig::resolve_index_cap` `[INVENTED]` 2^20 (rev 4.3 §9.6: sized from the world's entity
/// capacity; a cold start gives every restored entity a Resolve).
pub const DEFAULT_RESOLVE_INDEX_CAP: usize = 1 << 20;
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

/// One hop's answer future of the chain walk.
pub(crate) type QueryFut<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<(AnswerKind, CellLeaseToken), FetchError>>
            + Send
            + 'a,
    >,
>;
/// The chain walk's hop query (the bus in production; scripted answers in tests).
pub(crate) type WalkQuery<'a> = dyn Fn(NodeId, EntityId) -> QueryFut<'a> + Sync + 'a;

/// What a walk answer's proof established (ADR-0003 rev 4.2 §3.4, H6-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// It proves the answered epoch for the answering lease.
    Yes,
    /// An uncommitted Offer whose Commit the walk could not obtain (the source has not committed).
    NotYet,
    /// A transfer proof signed under a fenced lease: only the sweep's Resolve re-certifies the holder.
    Dead,
    /// It proves nothing for that lease: a pair violation.
    Invalid,
}

/// Most verified Commits and Resolves one walk keeps as refuting evidence `[INVENTED]` (claim + ≤ `max_hops` hops,
/// each adding at most two, + the index's).
const WALK_EVIDENCE_MAX: usize = 32;

/// The verified links one walk saw (H6-5: the fetch's claim, `Moved` links, holder proofs, the equivocation index):
/// what can refute a stale `Holder` answer.
#[derive(Debug, Default)]
struct WalkEvidence {
    commits: Vec<vn_repl::CommittedLink>,
    resolves: Vec<vn_repl::ResolveBody>,
}

impl WalkEvidence {
    fn commit(&mut self, l: vn_repl::CommittedLink) {
        if self.commits.len() < WALK_EVIDENCE_MAX && !self.commits.contains(&l) {
            self.commits.push(l);
        }
    }
    fn resolve(&mut self, r: vn_repl::ResolveBody) {
        if self.resolves.len() < WALK_EVIDENCE_MAX && !self.resolves.contains(&r) {
            self.resolves.push(r);
        }
    }
    /// The newest verified Commit `holder` signed for `entity` at or above `epoch` ([`vn_repl::commit_refutes`]).
    fn refuting_commit(
        &self,
        continuity: Option<LeaseEpoch>,
        entity: EntityId,
        holder: CellLeaseToken,
        epoch: AuthorityEpoch,
    ) -> Option<vn_repl::CommittedLink> {
        self.commits
            .iter()
            .filter(|l| vn_repl::commit_refutes(continuity, entity, holder, epoch, l))
            .max_by_key(|l| l.header.epoch)
            .copied()
    }
    /// The newest verified Resolve above `epoch` for another winner ([`vn_repl::resolve_refutes`]).
    fn refuting_resolve(
        &self,
        entity: EntityId,
        holder: CellLeaseToken,
        epoch: AuthorityEpoch,
    ) -> Option<vn_repl::ResolveBody> {
        self.resolves
            .iter()
            .filter(|r| vn_repl::resolve_refutes(r, entity, holder, epoch))
            .max_by_key(|r| r.epoch)
            .copied()
    }
}

/// The cell manager's view for the walk rules ([`vn_repl::check_proof`]): its lease table and history, the peers'
/// certificate keys and its own key.
struct CmWalkCtx<'a> {
    bus: &'a CmBus,
}

impl vn_repl::AuthorityContext for CmWalkCtx<'_> {
    fn current_lease(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.bus.cm.read(|s| {
            s.cell(cell)
                .filter(|l| l.state.is_held())
                .map(|l| l.lease_epoch)
        })
    }
    fn lease_holder(&self, cell: CellId) -> Option<NodeId> {
        self.bus.held_by(cell)
    }
    fn in_bounds(&self, _cell: CellId, _pos: vn_types::Vec3, _margin: f32) -> bool {
        false
    }
    fn verify_offer(&self, offer: &SignedOffer) -> bool {
        self.bus.offer_verifies(offer)
    }
    fn verify_cm(&self, digest: &vn_repl::Digest32, signature: &vn_repl::Signature64) -> bool {
        ed25519::verify(&self.bus.cm.signing_public_key(), digest, signature)
    }
    fn verify_commit(&self, link: &vn_repl::CommittedLink) -> bool {
        self.bus.commit_verifies(link)
    }
    fn id_block_admits(&self, _entity: EntityId, _node: NodeId, _now: Tick) -> bool {
        false
    }
    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.bus.walk_continuity(cell)
    }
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
    /// Every batch read for the sweep with the fenced lease it was read for: the fenced Cells' and the batches the
    /// unsettled entries keep (rev 4.3 §9.2 item 5).
    read: Vec<(vn_repl::KeptLease, CheckpointBatch)>,
    /// Per unsettled entity, the Cells of its kept batches (fenced for that entity only).
    extra: BTreeMap<EntityId, BTreeSet<CellId>>,
    started: Instant,
    awaiting: BTreeSet<NodeId>,
    reporters: BTreeSet<NodeId>,
    reports: Vec<LiveReport>,
    /// The silent workers were asked once more (`CellFenced` re-sent) after `report_wait` (rev 4.2 §3.9 item 6).
    asked_again: bool,
}

/// An action owed to a Cell; Activate becomes a signed Resolve only when the winner's lease is known. Each names the
/// sweep run it belongs to (its acknowledgement feeds that run, rev 4.2 §3.9 item 7).
#[derive(Debug, Clone)]
enum Owed {
    Activate {
        run: u64,
        record: Box<EntityRecord>,
        epoch: AuthorityEpoch,
        ack_to: Vec<CellId>,
        was: vn_repl::ReportedState,
    },
    Plain {
        run: u64,
        action: SweepAction,
    },
}

/// A sweep result waiting for its `SweepAck` (rev 4.3 §9.5).
#[derive(Debug, Clone)]
struct SentResult {
    token: CellLeaseToken,
    holder: NodeId,
    items: Vec<(u64, SweepAction)>,
    first: Instant,
    last: Instant,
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
    /// Per entity, the newest Resolve this cell manager recorded: `(epoch, winner Cell, age stamp)` (ADR-0003 §D7 rev
    /// 4.2, H6-4: the chain walk starts there when it is newer than the fetch's anchor). A cache (rev 4.3 §9.6,
    /// Q-044): bounded by `CmBusConfig::resolve_index_cap`, the oldest Resolve evicted first; a miss after an eviction
    /// is answered from the decision log.
    resolved: BTreeMap<EntityId, (AuthorityEpoch, CellId, u64)>,
    /// `(age stamp, entity)` of every `resolved` entry, oldest first (eviction order).
    resolved_age: BTreeSet<(u64, EntityId)>,
    /// The next age stamp.
    resolved_next: u64,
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
    /// Lease surrenders not yet in the log (W6code-2; one per Cell).
    surrenders: Surrenders,
    /// Planned migrations whose drain revoke was sent a second time (W6code-2); fenced at their next timeout.
    revoke_resent: BTreeSet<CellId>,
    /// Decided sweeps in their compare-and-set lifecycle (rev 4.2 §3.9 item 7).
    runs: BTreeMap<u64, vn_repl::SweepRun>,
    next_run: u64,
    /// Sweep results not acknowledged yet: `(cell, seq)` → the result (rev 4.3 §9.5).
    outstanding: BTreeMap<(CellId, u32), SentResult>,
    /// The next result sequence number per (cell, lease epoch).
    next_seq: BTreeMap<(CellId, LeaseEpoch), u32>,
    /// Decided, not yet settled entities (ADR-0003 rev 4.3 §9.2).
    unsettled: vn_repl::Unsettled,
    /// Fenced leases whose `SweepClosed` the store has not acknowledged yet (rev 4.3 §9.2 item 4).
    unclosed: BTreeSet<(CellId, LeaseEpoch)>,
    /// ADR-0003 rev 4.4 (CA-rulings wave 8): fenced leases whose `CheckpointLatest { fenced: true }` (`Fence`
    /// command) the store has acknowledged; `grant(Recover)` checks this before granting a replacement.
    store_fenced: BTreeSet<(CellId, LeaseEpoch)>,
    /// Leases to open at the store (`CheckpointOpen`, rev 4.2 §2.3), retried until acknowledged.
    to_open: BTreeSet<(CellId, LeaseEpoch)>,
    /// Closes in flight (not sent twice).
    closing: BTreeSet<(CellId, LeaseEpoch)>,
    /// The last settling pass.
    last_settle: Option<Instant>,
    /// The last `repl.sweep_unsettled_age_max` warning.
    last_unsettled_warn: Option<Instant>,
    /// Equivocation proofs (ADR-0003 rev 4.2 §3.8): every verified link the cm sees.
    equivocation: vn_repl::EquivocationIndex,
    /// Nodes proven to equivocate (deny-listed; their reports are ignored).
    equivocators: BTreeSet<NodeId>,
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
    /// Live M4 dynamic Cell auto-split/merge & LayerManager controller.
    dynamic: Mutex<DynamicTopology>,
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
        let initial_map = cm.partition_map();
        let dynamic =
            DynamicTopology::new(cfg.split_policy, cfg.layering_policy.clone(), &initial_map);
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
            dynamic: Mutex::new(dynamic),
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

    /// Recent dynamic Cell split/merge and Layer lifecycle events committed to OpenRaft (M4).
    pub fn topology_events(&self) -> Vec<LiveTopologyEvent> {
        self.dynamic
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .events
            .iter()
            .cloned()
            .collect()
    }

    /// Records a worker's reported load for `cell` (verified against committed lease holder; B4).
    fn on_cell_load_report(&self, sender: NodeId, report: &CellLoadReport) {
        let map = self.cm.partition_map();
        let now = Instant::now();
        let mut dyn_st = self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
        for entry in report.entries.as_slice() {
            if map
                .cell(entry.cell)
                .is_some_and(|c| c.holder == Some(sender) && c.state.is_held())
            {
                dyn_st
                    .cell_loads
                    .insert(entry.cell, (entry.entities, entry.tick_p99_us, now));
            }
        }
    }

    /// Evaluates live `AutoSplitController` and `LayerManager` against real worker `CellLoadReport`s, committing
    /// Cell splits/merges and new dynamic Layers directly into the OpenRaft `ConsensusLog` (M4).
    async fn evaluate_dynamic_topology(&self) {
        if !self.cfg.dynamic_topology {
            return;
        }
        let now = Instant::now();
        let (now_s, samples, region_loads, retired_snapshot) = {
            let mut dyn_st = self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
            if dyn_st
                .last_eval
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1))
            {
                return;
            }
            dyn_st.last_eval = Some(now);
            let now_s = now.saturating_duration_since(dyn_st.started).as_secs();
            dyn_st.cell_loads.retain(|_, (_, _, ts)| {
                now.saturating_duration_since(*ts) <= Duration::from_secs(10)
            });

            let map = self.cm.partition_map();
            let mut samples = Vec::new();
            let mut region_loads: BTreeMap<RegionId, u32> = BTreeMap::new();
            for c in &map.cells {
                if !c.state.is_held() || dyn_st.retired_cells.contains(&c.key.cell) {
                    continue;
                }
                let Some(aabb) = Aabb::new(c.bounds.min, c.bounds.max) else {
                    continue;
                };
                let (entities, tick_p99_us) = dyn_st
                    .cell_loads
                    .get(&c.key.cell)
                    .map_or((0, 0), |&(e, p, _)| (e, p));
                samples.push(CellLoadSample {
                    cell: c.key.cell,
                    auth_space: c.auth_space,
                    bounds: aabb,
                    entities,
                    tick_p99_us,
                });
                let total = region_loads.entry(c.key.region).or_insert(0);
                *total = total.saturating_add(entities);
            }
            let retired = dyn_st.retired_cells.clone();
            (now_s, samples, region_loads, retired)
        };

        // 1. Evaluate AutoSplitController for Cell splits and sibling merges.
        let actions = {
            let mut dyn_st = self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
            dyn_st.autosplit.evaluate(&samples, now_s)
        };

        for act in actions {
            match act {
                CellTopologyAction::Split {
                    parent,
                    auth_space,
                    left,
                    right,
                } => {
                    if retired_snapshot.contains(&parent) {
                        continue;
                    }
                    let map = self.cm.partition_map();
                    let Some(parent_entry) = map.cell(parent).cloned() else {
                        continue;
                    };
                    let max_id = map
                        .cells
                        .iter()
                        .map(|c| c.key.cell.get())
                        .max()
                        .unwrap_or(0);
                    let left_id = CellId::new(max_id.saturating_add(1));
                    let right_id = CellId::new(max_id.saturating_add(2));
                    let Some(left_b) = Bounds::new(left.min(), left.max()) else {
                        continue;
                    };
                    let Some(right_b) = Bounds::new(right.min(), right.max()) else {
                        continue;
                    };
                    let ok_l = self
                        .cm
                        .define_cell(CellDef {
                            key: CellKey {
                                region: parent_entry.key.region,
                                layer: parent_entry.key.layer,
                                cell: left_id,
                            },
                            auth_space,
                            bounds: left_b,
                            dilation_m: parent_entry.dilation_m,
                        })
                        .await
                        .is_ok();
                    let ok_r = self
                        .cm
                        .define_cell(CellDef {
                            key: CellKey {
                                region: parent_entry.key.region,
                                layer: parent_entry.key.layer,
                                cell: right_id,
                            },
                            auth_space,
                            bounds: right_b,
                            dilation_m: parent_entry.dilation_m,
                        })
                        .await
                        .is_ok();
                    if ok_l && ok_r {
                        {
                            let mut dyn_st =
                                self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
                            dyn_st.retired_cells.insert(parent);
                            dyn_st.draining_retired.insert(parent, now);
                            dyn_st.push_event(LiveTopologyEvent::CellSplit {
                                at_s: now_s,
                                parent,
                                left: left_id,
                                right: right_id,
                            });
                        }
                        // Place replacement child Cells BEFORE revoking the parent so live workers grant
                        // them ACTIVE leases and hand off entities via RTJ Offer/Accept/Commit with 0 loss.
                        self.place().await;
                        tracing::info!(
                            parent = parent.get(),
                            left = left_id.get(),
                            right = right_id.get(),
                            "M4 live Cell split committed to ConsensusLog (children placed; parent draining)"
                        );
                    }
                }
                CellTopologyAction::Merge {
                    keep,
                    remove,
                    auth_space,
                    combined,
                } => {
                    if retired_snapshot.contains(&keep) || retired_snapshot.contains(&remove) {
                        continue;
                    }
                    let map = self.cm.partition_map();
                    let (Some(a_entry), Some(_b_entry)) =
                        (map.cell(keep).cloned(), map.cell(remove).cloned())
                    else {
                        continue;
                    };
                    let max_id = map
                        .cells
                        .iter()
                        .map(|c| c.key.cell.get())
                        .max()
                        .unwrap_or(0);
                    let merged_id = CellId::new(max_id.saturating_add(1));
                    let Some(merged_b) = Bounds::new(combined.min(), combined.max()) else {
                        continue;
                    };
                    if self
                        .cm
                        .define_cell(CellDef {
                            key: CellKey {
                                region: a_entry.key.region,
                                layer: a_entry.key.layer,
                                cell: merged_id,
                            },
                            auth_space,
                            bounds: merged_b,
                            dilation_m: a_entry.dilation_m,
                        })
                        .await
                        .is_ok()
                    {
                        {
                            let mut dyn_st =
                                self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
                            dyn_st.retired_cells.insert(keep);
                            dyn_st.retired_cells.insert(remove);
                            dyn_st.draining_retired.insert(keep, now);
                            dyn_st.draining_retired.insert(remove, now);
                            dyn_st.push_event(LiveTopologyEvent::CellMerged {
                                at_s: now_s,
                                a: keep,
                                b: remove,
                                merged: merged_id,
                            });
                        }
                        // Place merged Cell BEFORE revoking the two sibling Cells so entities drain via RTJ.
                        self.place().await;
                        tracing::info!(
                            a = keep.get(),
                            b = remove.get(),
                            merged = merged_id.get(),
                            "M4 live Cell merge committed to ConsensusLog (merged placed; siblings draining)"
                        );
                    }
                }
            }
        }

        // 2. Evaluate LayerManager L2 open / L7 drain triggers per active Region.
        let transitions = {
            let mut dyn_st = self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
            let mut out = Vec::new();
            for (&region, &total_entities) in &region_loads {
                let group = LayerGroupId::new(region.get());
                dyn_st.layers.register_group(group, now_s);
                let open_cnt =
                    u32::try_from(dyn_st.layers.open_layer_count(group).max(1)).unwrap_or(1);
                let per_layer = total_entities.checked_div(open_cnt).unwrap_or(0);
                let p75 = dyn_st.layers.policy().pressure(per_layer, 128);
                let merge_p = if open_cnt > 1 {
                    let denom = open_cnt.saturating_sub(1).max(1);
                    dyn_st
                        .layers
                        .policy()
                        .pressure(total_entities.checked_div(denom).unwrap_or(0), 128)
                } else {
                    p75
                };
                out.extend(dyn_st.layers.step_pressure(group, p75, merge_p, now_s));
            }
            out
        };

        for tr in transitions {
            match tr {
                LayerTransition::Opened { group, layer } => {
                    let region = RegionId::new(group.get());
                    let map = self.cm.partition_map();
                    let retired_now = {
                        let dyn_st = self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
                        dyn_st.retired_cells.clone()
                    };
                    let base_cells: Vec<_> = map
                        .cells
                        .iter()
                        .filter(|c| {
                            c.key.region == region
                                && c.key.layer == LayerIndex::BASE
                                && !retired_now.contains(&c.key.cell)
                        })
                        .cloned()
                        .collect();
                    let mut next_id = map
                        .cells
                        .iter()
                        .map(|c| c.key.cell.get())
                        .max()
                        .unwrap_or(0);
                    let mut created = 0_usize;
                    for bc in &base_cells {
                        next_id = next_id.saturating_add(1);
                        let new_auth = AuthSpaceId::new(
                            (u64::from(layer.get()) << 32) | (bc.auth_space.get() & 0xFFFF_FFFF),
                        );
                        if self
                            .cm
                            .define_cell(CellDef {
                                key: CellKey {
                                    region,
                                    layer,
                                    cell: CellId::new(next_id),
                                },
                                auth_space: new_auth,
                                bounds: bc.bounds,
                                dilation_m: bc.dilation_m,
                            })
                            .await
                            .is_ok()
                        {
                            created = created.saturating_add(1);
                        }
                    }
                    let (ver, group_entry) = {
                        let mut dyn_st =
                            self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
                        dyn_st.layer_table_version = dyn_st.layer_table_version.saturating_add(1);
                        dyn_st.push_event(LiveTopologyEvent::LayerOpened {
                            at_s: now_s,
                            group,
                            layer,
                            cells_created: created,
                        });
                        (
                            dyn_st.layer_table_version,
                            build_layer_group_entry(&dyn_st.layers, group),
                        )
                    };
                    if let Ok(groups) = BoundedVec::try_from(vec![group_entry]) {
                        self.broadcast(
                            &LayerTableDelta {
                                version: ver,
                                groups,
                            },
                            &[Role::CellWorker, Role::Gateway, Role::Services, Role::Mgmt],
                            None,
                        );
                    }
                    tracing::info!(
                        group = group.get(),
                        layer = layer.get(),
                        cells_created = created,
                        "M4 live dynamic Layer opened and committed to ConsensusLog"
                    );
                }
                LayerTransition::Draining { group, layer } => {
                    let (ver, group_entry) = {
                        let mut dyn_st =
                            self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
                        dyn_st.layer_table_version = dyn_st.layer_table_version.saturating_add(1);
                        dyn_st.push_event(LiveTopologyEvent::LayerDraining {
                            at_s: now_s,
                            group,
                            layer,
                        });
                        (
                            dyn_st.layer_table_version,
                            build_layer_group_entry(&dyn_st.layers, group),
                        )
                    };
                    if let Ok(groups) = BoundedVec::try_from(vec![group_entry]) {
                        self.broadcast(
                            &LayerTableDelta {
                                version: ver,
                                groups,
                            },
                            &[Role::CellWorker, Role::Gateway, Role::Services, Role::Mgmt],
                            None,
                        );
                    }
                }
                LayerTransition::Closed { group, layer } => {
                    let region = RegionId::new(group.get());
                    let map = self.cm.partition_map();
                    let closed_cells: Vec<CellId> = map
                        .cells
                        .iter()
                        .filter(|c| c.key.region == region && c.key.layer == layer)
                        .map(|c| c.key.cell)
                        .collect();
                    let (ver, group_entry) = {
                        let mut dyn_st =
                            self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
                        for cid in &closed_cells {
                            dyn_st.retired_cells.insert(*cid);
                            dyn_st.draining_retired.insert(*cid, now);
                        }
                        dyn_st.layer_table_version = dyn_st.layer_table_version.saturating_add(1);
                        dyn_st.push_event(LiveTopologyEvent::LayerClosed {
                            at_s: now_s,
                            group,
                            layer,
                        });
                        (
                            dyn_st.layer_table_version,
                            build_layer_group_entry(&dyn_st.layers, group),
                        )
                    };
                    if let Ok(groups) = BoundedVec::try_from(vec![group_entry]) {
                        self.broadcast(
                            &LayerTableDelta {
                                version: ver,
                                groups,
                            },
                            &[Role::CellWorker, Role::Gateway, Role::Services, Role::Mgmt],
                            None,
                        );
                    }
                }
            }
        }

        // 3. Finalize retired parents/siblings/closed-layer Cells once empty (fresh post-retirement load report of 0
        // entities, including Offering transfers) or unheld, with a 30 s safety fallback if a worker stops reporting.
        let map_snapshot = self.cm.partition_map();
        let ready_to_revoke: Vec<CellId> = {
            let mut dyn_st = self.dynamic.lock().unwrap_or_else(PoisonError::into_inner);
            let done: Vec<CellId> = dyn_st
                .draining_retired
                .iter()
                .filter(|&(cid, since)| {
                    let unheld = map_snapshot.cell(*cid).is_none_or(|e| e.holder.is_none());
                    let elapsed = now.saturating_duration_since(*since);
                    let empty = dyn_st.cell_loads.get(cid).is_some_and(|&(e, _, ts)| {
                        e == 0 && ts.saturating_duration_since(*since) >= Duration::from_millis(500)
                    });
                    if !unheld && !empty && elapsed >= Duration::from_secs(30) {
                        let reported = dyn_st.cell_loads.get(cid).map(|&(e, _, _)| e);
                        tracing::warn!(
                            cell = %cid,
                            ?reported,
                            elapsed_s = elapsed.as_secs(),
                            "cm: forcing revoke of draining retired cell after 30 s fallback"
                        );
                        true
                    } else {
                        unheld || empty
                    }
                })
                .map(|(&cid, _)| cid)
                .collect();
            for cid in &done {
                dyn_st.draining_retired.remove(cid);
                dyn_st.cell_loads.remove(cid);
            }
            done
        };
        if !ready_to_revoke.is_empty() {
            let map = self.cm.partition_map();
            for cid in ready_to_revoke {
                if let Some(entry) = map.cell(cid)
                    && let Some(tok) = entry.token()
                {
                    let _ = self.cm.revoke_cell(tok).await;
                    if let Some(holder) = entry.holder
                        && let Some(link) = self.bus.link_to(holder)
                    {
                        let _ = link.try_send(
                            &CellLeaseRevoke {
                                cell: cid,
                                lease_epoch: tok.lease_epoch,
                                reason: RevokeReason::Migration,
                            },
                            vn_bus::SendMeta::at(self.cm.now_tick()),
                        );
                    }
                }
            }
        }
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
        let FenceWrite {
            ticket,
            partition,
            partition_epoch,
            record,
        } = w;
        let mut appended = self
            .cm
            .fence_append(partition, partition_epoch, record.clone())
            .await;
        if matches!(
            appended,
            Err(CmError::Refused(crate::state::Refusal::Capacity))
        ) && self.compact_partition(partition, partition_epoch).await
        {
            // W6code-12: a full journal is not a lost partition. Compacted (ended, cooled-down keys dropped), the
            // append is retried once under the same partition epoch, so the condition still fences a stale authority.
            appended = self
                .cm
                .fence_append(partition, partition_epoch, record)
                .await;
        }
        let committed = match appended {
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
            self.compact_partition(p, epoch).await;
        }
    }

    /// Compacts partition `p`'s journal if it is still at `epoch`: the authority names the obsolete records, the log
    /// drops them under that epoch. True if records were dropped.
    async fn compact_partition(&self, p: u16, epoch: LeaseEpoch) -> bool {
        let Some((cur, records)) = self.cm.fence_journal(p) else {
            return false;
        };
        if cur != epoch {
            return false;
        }
        let bytes: Vec<Vec<u8>> = records.iter().map(|(_, r)| r.clone()).collect();
        let world_ms = self.fence_now().world_ms;
        let keep = match self.fence_slot().as_ref() {
            Some(slot) => slot.auth.compact(&bytes, world_ms),
            None => return false,
        };
        if keep.len() != records.len() {
            tracing::error!(
                partition = p,
                "fenced-lease compaction answered a wrong-sized mask; skipped"
            );
            return false;
        }
        let drop: Vec<u64> = records
            .iter()
            .zip(keep)
            .filter(|(_, k)| !*k)
            .map(|((seq, _), _)| *seq)
            .collect();
        if drop.is_empty() {
            return false;
        }
        let mut dropped = 0usize;
        for chunk in drop.chunks(MAX_FENCE_TRIM) {
            if let Err(e) = self.cm.fence_trim(p, epoch, chunk.to_vec()).await {
                tracing::debug!(partition = p, error = %e, "fenced-lease compaction not committed");
                break;
            }
            dropped = dropped.saturating_add(chunk.len());
        }
        if dropped == 0 {
            return false;
        }
        bump(&self.stats.fence_compactions);
        tracing::debug!(partition = p, dropped, "fenced-lease journal compacted");
        true
    }

    // ---- lease surrenders and unfinished migrations (W6code-2) ---------------------------------------------------

    /// Starts applying the pending surrender of `cell` on a task, unless one runs already or its retry is not due.
    fn start_surrender(self: &Arc<Self>, cell: CellId) {
        let Some(s) = self.st().surrenders.start(cell, Instant::now()) else {
            return;
        };
        tokio::spawn(Arc::clone(self).apply_surrender(s));
    }

    /// True if `node` holds `token` in the committed lease table now.
    fn holds(&self, node: NodeId, token: CellLeaseToken) -> bool {
        self.cm.read(|s| {
            s.cell(token.cell).is_some_and(|l| {
                l.state.is_held() && l.holder == Some(node) && l.lease_epoch == token.lease_epoch
            })
        })
    }

    /// Applies one surrender to the log: a settled drain is released as `Migrated` (granted on at the same continuity,
    /// no `CellFenced`, no sweep: every link and addressed frame naming this lease stays valid for its successor,
    /// ADR-0003 §D3 rev 4.2); an unsettled drain or a FAULTED Cell is released and swept. A release the log does not
    /// take is retried after a backoff while the surrendering node still holds the lease; once the lease moved on
    /// (fenced by the session sweep, the child exited, re-granted) the surrender is moot and forgotten.
    async fn apply_surrender(self: Arc<Self>, s: Surrender) {
        let token = s.token;
        if !self.holds(s.node, token) {
            self.st().surrenders.done(token);
            tracing::debug!(cell = %token.cell, node = s.node.get(), lease = %token.lease_epoch, "surrendered lease no longer held: nothing to release");
            return;
        }
        let migrated = s.reason == ReleaseReason::Migrated;
        let released = if migrated {
            self.cm.release_cell_migrated(token).await
        } else {
            self.cm.release_cell(token).await
        };
        match released {
            Ok(()) => {
                bump(&self.stats.surrenders);
                {
                    let mut st = self.st();
                    st.surrenders.done(token);
                    if migrated {
                        st.to_migrate.insert(token.cell);
                    }
                }
                if !migrated {
                    Arc::clone(&self)
                        .start_sweep(BTreeMap::from([(token.cell, token.lease_epoch)]));
                }
            }
            Err(e) if !self.holds(s.node, token) => {
                self.st().surrenders.done(token);
                tracing::debug!(cell = %token.cell, node = s.node.get(), error = %e, "lease surrender moot: the lease moved on");
            }
            Err(e) => {
                bump(&self.stats.surrender_retries);
                let retry = self.st().surrenders.failed(token, Instant::now());
                tracing::warn!(
                    cell = %token.cell,
                    node = s.node.get(),
                    lease = %token.lease_epoch,
                    error = %e,
                    attempts = s.attempts.saturating_add(1),
                    retry_ms = retry.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                    "lease surrender not applied to the log; retried"
                );
            }
        }
    }

    /// Retries the surrenders whose backoff ran out (called from `periodic`).
    fn retry_surrenders(self: &Arc<Self>) {
        let due = self.st().surrenders.due(Instant::now());
        for cell in due {
            self.start_surrender(cell);
        }
    }

    /// Planned migrations whose drained lease is still held after [`CmBusConfig::migration_timeout`]. The drain revoke
    /// and the surrender are both one-way frames, so either may have been lost, and only the holder knows which: a
    /// holder that still hosts the Cell drains when asked again, one that dropped it ignores the repeat. So the revoke
    /// is sent once more; if the lease is still held one more period later, the holder no longer answers for the
    /// Cell and the drained lease is fenced: released in the log, the holder told to drop the Cell
    /// (`CellLeaseRevoke{Fenced}`), and swept (`CellFenced`, C4 reports, A4 decisions), so the Cell is recovered on
    /// a live worker from its last checkpoint. It used to be left with that holder ("the holder keeps the Cell"),
    /// with no simulation and no checkpoint until the holder died (W6code-2).
    async fn escalate_migrations(self: &Arc<Self>) {
        let now = Instant::now();
        let timeout = self.cfg.migration_timeout;
        let due: Vec<(CellId, LeaseEpoch, bool)> = {
            let st = self.st();
            st.migrations
                .iter()
                .filter(|(_, (_, _, at))| now.saturating_duration_since(*at) >= timeout)
                .map(|(c, (_, e, _))| (*c, *e, st.revoke_resent.contains(c)))
                .collect()
        };
        for (cell, lease_epoch, resent) in due {
            let token = CellLeaseToken { cell, lease_epoch };
            let holder = self.cm.read(|s| {
                s.cell(cell)
                    .filter(|l| l.state.is_held() && l.lease_epoch == lease_epoch)
                    .and_then(|l| l.holder)
            });
            let Some(holder) = holder else {
                // The drained lease ended (released and waiting for its grant, or fenced): placement finishes it.
                let mut st = self.st();
                st.migrations.remove(&cell);
                st.revoke_resent.remove(&cell);
                tracing::debug!(cell = %cell, "migration timed out after its lease ended; placement finishes it");
                continue;
            };
            if self.st().surrenders.pending(token) {
                // The surrender arrived; it is applied (and retried) until the log takes it.
                continue;
            }
            let send = |reason| {
                let revoke = CellLeaseRevoke {
                    cell,
                    lease_epoch,
                    reason,
                };
                let link = self.bus.link_to(holder);
                let meta = vn_bus::SendMeta::at(self.cm.now_tick());
                async move {
                    match link {
                        Some(l) => l.send(&revoke, meta).await.is_ok(),
                        None => false,
                    }
                }
            };
            if !resent {
                {
                    let mut st = self.st();
                    st.revoke_resent.insert(cell);
                    if let Some(m) = st.migrations.get_mut(&cell) {
                        m.2 = now;
                    }
                }
                bump(&self.stats.migration_revokes_resent);
                let sent = send(RevokeReason::Migration).await;
                tracing::warn!(cell = %cell, holder = holder.get(), lease = %lease_epoch, sent, "migration not completed in time: drain revoke sent again");
                continue;
            }
            tracing::warn!(cell = %cell, holder = holder.get(), lease = %lease_epoch, "migration still not completed after the revoke was sent again: fencing the drained lease and recovering the Cell");
            match self.cm.fence_live_cell(token).await {
                Ok(()) => {
                    bump(&self.stats.migrations_fenced);
                    {
                        let mut st = self.st();
                        st.migrations.remove(&cell);
                        st.revoke_resent.remove(&cell);
                    }
                    let _ = send(RevokeReason::Fenced).await;
                    Arc::clone(self).start_sweep(BTreeMap::from([(cell, lease_epoch)]));
                }
                Err(e) => {
                    // Not taken by the log: tried again one period later (or forgotten once the lease moved on).
                    if let Some(m) = self.st().migrations.get_mut(&cell) {
                        m.2 = now;
                    }
                    tracing::warn!(cell = %cell, error = %e, "drained lease not fenced; retried");
                }
            }
        }
        let mut guard = self.st();
        let st = &mut *guard;
        st.revoke_resent.retain(|c| st.migrations.contains_key(c));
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
            Arc::clone(&self).start_sweep(leftover.clone());
        }
        // ADR-0003 rev 4.3 §9.2 item 7: every fenced lease without `SweepClosed` in the log is swept again (its kept
        // batch, fresh reports); intact holders answer with their Resolve proofs and nothing moves.
        let open = self.cm.open_sweeps();
        if !open.is_empty() {
            tracing::info!(
                leases = open.len(),
                "cell manager start: sweeping the unclosed fenced leases again"
            );
        }
        for (c, e) in open {
            self.st().unclosed.insert((c, e));
            if leftover.get(&c) == Some(&e) {
                continue;
            }
            let fresh = self.st().sweeping.insert((c, e));
            if fresh {
                let me = Arc::clone(&self);
                tokio::spawn(async move { me.begin_sweep(BTreeMap::from([(c, e)])).await });
            }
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
                    let mut links = Vec::new();
                    let walked = self
                        .walk_with(
                            &f,
                            &|n, e| -> QueryFut<'_> { Box::pin(self.query(n, e)) },
                            &mut links,
                        )
                        .await;
                    // ADR-0003 rev 4.2 §3.8: every verified Commit the walk saw (the claim's, `Moved` links, proofs) is
                    // evidence for the equivocation index (b6 (i): P1 from a fetch claim).
                    self.observe_links(links.into_iter().map(vn_repl::Artefact::Commit).collect());
                    match walked {
                        Ok(body) => {
                            bump(&self.stats.records);
                            let rec = self.cm.sign_record(body);
                            let _ = inbound.respond(&rec, vn_bus::SendMeta::at(now));
                        }
                        Err(e) => {
                            bump(&self.stats.fetches_refused);
                            // A refused answer was logged by the walk, naming the answering node (H6-4).
                            tracing::debug!(entity = %f.entity, error = %e, "authority fetch not answered");
                            let _ =
                                inbound.respond_error(BusErrorCode::Refused, "no verified record");
                        }
                    }
                });
            }
            BusMessage::CellLoadReport(r) => {
                self.on_cell_load_report(node, r);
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
                // W6code-2: the worker has already dropped the Cell, so a surrender is never dropped here (it used
                // to be, silently, when the request budget was exhausted, and a release the log refused was
                // ignored). The bus admitted it from the current holder at the current epoch; it is recorded first
                // (one per Cell, so repeats cost nothing) and applied, and retried from `periodic` until the log
                // takes it or the lease moved on.
                let offered = self
                    .st()
                    .surrenders
                    .offer(token, node, reason, Instant::now());
                match offered {
                    Offered::New | Offered::Replaced => {
                        match reason {
                            ReleaseReason::Migrated => {
                                tracing::info!(cell = %token.cell, node = node.get(), lease = %token.lease_epoch, "cell lease released (drained, settled): migrating at the same continuity")
                            }
                            ReleaseReason::Released => {
                                tracing::info!(cell = %token.cell, node = node.get(), "cell lease released (drained)")
                            }
                            _ => {
                                tracing::warn!(cell = %token.cell, node = node.get(), ?reason, "cell lease surrendered")
                            }
                        }
                        self.start_surrender(token.cell);
                    }
                    Offered::Duplicate | Offered::Older => {
                        tracing::debug!(cell = %token.cell, node = node.get(), lease = %token.lease_epoch, "repeated lease surrender: already being applied");
                    }
                }
            }
            BusMessage::AuthorityEscalate(AuthorityEscalate { offer, side }) => {
                bump(&self.stats.escalations);
                let (offer, side) = (*offer, *side);
                tracing::warn!(
                    entity = %offer.header.entity,
                    target = %offer.header.target.cell,
                    attempt = offer.header.attempt,
                    ?side,
                    "transfer escalated: relaying (ADR-0003 rev 4.2 §3.9 item 3)"
                );
                // ADR-0003 rev 4.2 §3.8: the escalated Offer is evidence once its signature verifies. A second target
                // of the same transfer without a proof is a `repl.transfer_conflict` (the relay settles it).
                if self.offer_verifies(&offer) {
                    let conflict = self.st().equivocation.conflicting(&offer.header);
                    self.observe_links(vec![vn_repl::Artefact::Offer(offer)]);
                    if conflict && !self.st().equivocators.contains(&offer.signer) {
                        bump(&self.stats.transfer_conflicts);
                        security::event(
                            "repl",
                            "transfer_conflict",
                            Some(node.get()),
                            &format_args!(
                                "{} at {} offered to a second target without a proof (attempt {})",
                                offer.header.entity, offer.header.epoch, offer.header.attempt
                            ),
                        );
                    }
                }
                // The bus checked that the sender holds the escalating end's lease.
                tokio::spawn(async move {
                    match side {
                        EscalateSide::Source => self.relay_source(offer).await,
                        EscalateSide::Target => self.relay_target(offer).await,
                    }
                });
            }
            BusMessage::SweepAck(a) => {
                let (token, seq, nacks) = (a.cell, a.seq, a.nacks.clone().into_vec());
                self.on_sweep_ack(node, token, seq, nacks);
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
                // A check after a lease's deadline queued its expiry record (W6code-12): write it now, so the
                // `Unavailable` it answered meanwhile lasts one log append, not until the next upkeep pass.
                self.pump_fence();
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
                self.pump_fence(); // as for `FenceCheck`: an expiry the check queued is written now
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
            LiveState::Passed { link, .. } => {
                link.header.entity == r.entity
                    && link.header.target.cell == r.cell
                    && fenced.contains_key(&link.header.source.cell)
            }
            // An arrival: the Offer names the reporting Cell as its target (rev 4.3 §9.3 item 1).
            LiveState::Arriving { offer, record, .. } => {
                offer.header.entity == r.entity
                    && offer.header.target.cell == r.cell
                    && record.id == r.entity
                    && offer.header.epoch.pair_successor().ok() == Some(record.authority_epoch)
            }
        };
        let keys = self.bus.peer_keys();
        // A4 / H6-9: every Offer signature, every Commit and every Resolve the report relies on verifies.
        consistent
            && r.offers()
                .into_iter()
                .all(|o| self.verify_offer(keys, st, o))
            && r.commits().iter().all(|l| {
                let src = l.header.source;
                st.holder_at(src.cell, src.lease_epoch) == Some(l.signer)
                    && keys
                        .get(l.signer)
                        .is_some_and(|k| ed25519::verify(&k, &l.header.commit_digest(), &l.commit))
            })
            && r.resolve().is_none_or(|res| self.verify_resolve(res))
    }

    fn on_reports(
        self: &Arc<Self>,
        node: NodeId,
        fenced: CellLeaseToken,
        reports: Vec<LiveReport>,
    ) {
        let mut st = self.st();
        let Some(i) = st.sweeps.iter().position(|s| {
            s.fenced.get(&fenced.cell) == Some(&fenced.lease_epoch)
                && (s.awaiting.contains(&node) || s.reporters.contains(&node))
        }) else {
            // Rev 4.2 §3.9 item 6: never dropped silently (the sweep was decided without it; its node was fenced).
            bump(&self.stats.reports_late);
            tracing::warn!(node = node.get(), cell = %fenced.cell, reports = reports.len(), "late C4 report: its sweep was decided (the reporter was fenced into it or reported twice)");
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
        // ADR-0003 rev 4.2 §3.8: a node proven to equivocate is no witness any more (its reports are ignored).
        if st.equivocators.contains(&node) {
            ok.clear();
        }
        let arts: Vec<vn_repl::Artefact> = ok
            .iter()
            .flat_map(|r| {
                r.offers()
                    .into_iter()
                    .map(|o| vn_repl::Artefact::Offer(*o))
                    .chain(r.commits().into_iter().map(vn_repl::Artefact::Commit))
                    .collect::<Vec<_>>()
            })
            .collect();
        if let Some(s) = st.sweeps.get_mut(i) {
            for _ in 0..ok.len() {
                bump(&self.stats.reports_accepted);
            }
            let room = MAX_SWEEP_REPORTS.saturating_sub(s.reports.len());
            s.reports.extend(ok.into_iter().take(room));
            s.awaiting.remove(&node);
            s.reporters.insert(node);
        }
        drop(st);
        self.observe_links(arts);
    }

    // ---- equivocation (ADR-0003 rev 4.2 §3.8) ---------------------------------------------------------------

    /// Feeds verified links into the equivocation index; a proof (P1-P3) raises `repl.equivocation` (critical, audit)
    /// with both artefacts, deny-lists the signer and fences every Cell it holds into a sweep (once per node).
    fn observe_links(self: &Arc<Self>, arts: Vec<vn_repl::Artefact>) {
        if arts.is_empty() {
            return;
        }
        let now = self.cm.now_tick();
        let proofs: Vec<vn_repl::Equivocation> = {
            let mut st = self.st();
            let mut out = Vec::new();
            for a in arts {
                if let Some(p) = st.equivocation.observe(a, now)
                    && st.equivocators.insert(p.signer)
                {
                    out.push(p);
                }
            }
            out
        };
        for p in proofs {
            bump(&self.stats.equivocations);
            security::event(
                "repl",
                "equivocation",
                Some(p.signer.get()),
                &format_args!(
                    "{:?} (ADR-0003 rev 4.2 §3.8): first {:?}; second {:?}",
                    p.kind, p.first, p.second
                ),
            );
            let me = Arc::clone(self);
            tokio::spawn(async move {
                if let Err(e) = me.deny_and_sweep(p.signer).await {
                    tracing::error!(node = p.signer.get(), error = %e, "equivocating node not deny-listed");
                }
            });
        }
    }

    /// The signed links of committed batches (validated at write time, C6): records' proofs and lineages, Offer copies
    /// with their Commits.
    fn batch_artefacts(
        batches: &[(vn_repl::KeptLease, CheckpointBatch)],
    ) -> Vec<vn_repl::Artefact> {
        let mut out = Vec::new();
        for (_, b) in batches {
            for e in b.entities.iter() {
                match e.inbound {
                    vn_repl::InboundLink::Offer(o) => out.push(vn_repl::Artefact::Offer(o)),
                    vn_repl::InboundLink::Committed(l) => out.push(vn_repl::Artefact::Commit(l)),
                    _ => {}
                }
            }
            for c in b.offer_copies.iter() {
                out.push(match c.commit {
                    Some(commit) => vn_repl::Artefact::Commit(vn_repl::CommittedLink {
                        header: c.offer.header,
                        signer: c.offer.signer,
                        commit,
                    }),
                    None => vn_repl::Artefact::Offer(c.offer),
                });
            }
        }
        out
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

    /// The store's newest committed batch of `cell` at a lease ≤ `lease_epoch` (`CheckpointLatest{cell, lease, fenced}`):
    /// `Ok(None)` only when the store **answered** that it has none. An unconfigured or unlinked store, a deadline or
    /// a refused request is `Err` (T4code-5: "did not answer" is not "has no batch"; sweeping without the batch would
    /// drop every checkpointed entity, C5/C6). With `fenced` the store first records the lease as fenced (its batch is
    /// kept until `SweepClosed`, later leases are gated until `CheckpointOpen`; ADR-0003 rev 4.2 §2.3, rev 4.3 §9.2).
    async fn latest_batch(
        &self,
        cell: CellId,
        lease_epoch: LeaseEpoch,
        fenced: bool,
    ) -> Result<Option<CheckpointBatch>, String> {
        let store = self
            .store()
            .ok_or_else(|| "no store configured".to_owned())?;
        let link = self
            .bus
            .link_to(store)
            .ok_or_else(|| format!("no link to the store {store}"))?;
        let r = link
            .request(
                &CheckpointLatest {
                    cell,
                    lease_epoch,
                    fenced,
                },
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
            Some(b) if b.lease_epoch > lease_epoch => Err(format!(
                "the store answered for {cell} at or below {lease_epoch} with a batch of lease {}",
                b.lease_epoch
            )),
            b => Ok(b),
        }
    }

    /// The batches a sweep reads, fetched concurrently under one deadline (`rpc_timeout`), or the first failure (the
    /// sweep is retried and the Cells stay fenced): each fenced lease's (`fenced`: recorded as fenced at the store),
    /// then every lease the unsettled entries keep (already recorded).
    async fn latest_batches(
        &self,
        fenced: &BTreeMap<CellId, LeaseEpoch>,
        kept: &BTreeSet<vn_repl::KeptLease>,
    ) -> Result<Vec<(vn_repl::KeptLease, CheckpointBatch)>, (CellId, String)> {
        let reads: Vec<(CellId, LeaseEpoch, bool)> = fenced
            .iter()
            .map(|(c, e)| (*c, *e, true))
            .chain(
                kept.iter()
                    .filter(|(c, e)| fenced.get(c) != Some(e))
                    .map(|(c, e)| (*c, *e, false)),
            )
            .collect();
        let fetches = reads
            .iter()
            .map(|(c, e, f)| async move { ((*c, *e), self.latest_batch(*c, *e, *f).await) });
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
        for (token, r) in all {
            match r {
                Ok(Some(b)) => batches.push((token, b)),
                Ok(None) => {}
                Err(e) => return Err((token.0, e)),
            }
        }
        Ok(batches)
    }

    async fn begin_sweep(self: Arc<Self>, fenced: BTreeMap<CellId, LeaseEpoch>) {
        self.begin_sweep_with(fenced, None).await;
    }

    /// Reads the batches, broadcasts `CellFenced` and registers the sweep. `prior` is a sweep that grew (rev 4.2 §3.9
    /// item 6: a silent worker's Cells joined it): its reports and reporters carry over.
    async fn begin_sweep_with(
        self: Arc<Self>,
        fenced: BTreeMap<CellId, LeaseEpoch>,
        prior: Option<PendingSweep>,
    ) {
        // Rev 4.3 §9.2 item 5: every unsettled entity is decided again, with the batches its entry keeps.
        let (kept, extra, unsettled): (
            BTreeSet<vn_repl::KeptLease>,
            BTreeMap<EntityId, BTreeSet<CellId>>,
            Vec<EntityId>,
        ) = {
            let st = self.st();
            let cells: BTreeSet<CellId> = fenced.keys().copied().collect();
            let extra = st.unsettled.due(&cells);
            let due: BTreeSet<EntityId> = extra.keys().copied().collect();
            (
                st.unsettled.kept_leases_of(&due),
                extra,
                due.into_iter().collect(),
            )
        };
        let read = match self.latest_batches(&fenced, &kept).await {
            Ok(b) => {
                // ADR-0003 rev 4.4: the store acknowledged `CheckpointLatest { fenced: true }` for every lease in
                // `fenced` (its gate and floor >= L + 1 are committed).
                let mut st = self.st();
                for (c, e) in &fenced {
                    st.store_fenced.insert((*c, *e));
                }
                b
            }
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
            .iter()
            .map(|(c, e)| {
                let mut v: Vec<EntityId> = read
                    .iter()
                    .filter(|((x, l), _)| x == c && l == e)
                    .flat_map(|(_, b)| {
                        b.entities
                            .iter()
                            .map(|e| e.record.id)
                            .chain(b.offer_copies.iter().map(|o| o.record.id))
                            .chain(b.tombstones.iter().map(|t| t.entity))
                    })
                    .chain(unsettled.iter().copied())
                    .collect();
                v.sort_unstable();
                v.dedup();
                v.truncate(CELL_FENCED_NAMED_MAX);
                (*c, v)
            })
            .collect();
        // Rev 4.3 §9.2 item 7: the fenced leases are in the log until closed (a restart sweeps them again).
        for (c, e) in &fenced {
            if let Err(err) = self.cm.log_sweep_fenced(*c, *e).await {
                tracing::warn!(cell = %c, lease = %e, error = %err, "open sweep lease not logged (a cm restart would not sweep it again)");
            }
        }
        // Register first, then broadcast: reports may arrive before this task runs again.
        {
            let mut st = self.st();
            st.unclosed.extend(fenced.iter().map(|(c, e)| (*c, *e)));
            let (reports, reporters, awaiting) = match prior {
                Some(p) => (
                    p.reports,
                    p.reporters.clone(),
                    // The silent workers were fenced into this sweep (their Cells are in `fenced`): not awaited again.
                    workers
                        .iter()
                        .copied()
                        .filter(|n| !p.reporters.contains(n) && !p.awaiting.contains(n))
                        .collect(),
                ),
                None => (Vec::new(), BTreeSet::new(), workers),
            };
            st.sweeps.push(PendingSweep {
                fenced: fenced.clone(),
                read,
                extra,
                started: Instant::now(),
                awaiting,
                reporters,
                reports,
                asked_again: false,
            });
        }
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

    /// Decides every sweep whose reports are complete (ADR-0003 rev 4.2 §3.9 item 6): a worker silent after
    /// `report_wait` is asked once more (its `CellFenced` re-sent); after 2 × `report_wait` its node's Cells are
    /// fenced and join this sweep (so a missing report never decides it).
    fn finish_sweeps(self: &Arc<Self>) {
        let wait = self.cfg.report_wait;
        let (ready, ask, grow) = {
            let mut st = self.st();
            let mut ready = Vec::new();
            let mut ask: Vec<(NodeId, Vec<CellFenced>)> = Vec::new();
            let mut grow = Vec::new();
            let mut keep = Vec::new();
            for mut s in std::mem::take(&mut st.sweeps) {
                // A worker that is no longer live is fenced by its session anyway: not awaited.
                s.awaiting.retain(|n| self.cm.is_live(*n));
                let elapsed = s.started.elapsed();
                if s.awaiting.is_empty() {
                    ready.push(s);
                } else if elapsed >= wait.saturating_mul(2) {
                    grow.push(s);
                } else {
                    if elapsed >= wait && !s.asked_again {
                        s.asked_again = true;
                        let again: Vec<CellFenced> = s
                            .fenced
                            .iter()
                            .map(|(c, e)| CellFenced {
                                cell: *c,
                                lease_epoch: *e,
                                named: BoundedVec::empty(),
                            })
                            .collect();
                        for n in &s.awaiting {
                            bump(&self.stats.reports_asked_again);
                            ask.push((*n, again.clone()));
                        }
                    }
                    keep.push(s);
                }
            }
            st.sweeps = keep;
            (ready, ask, grow)
        };
        for (node, msgs) in ask {
            tracing::warn!(
                node = node.get(),
                "no C4 report after report_wait: asking once more (rev 4.2 §3.9 item 6)"
            );
            if let Some(link) = self.bus.link_to(node) {
                let meta = vn_bus::SendMeta::at(self.cm.now_tick());
                tokio::spawn(async move {
                    for m in msgs {
                        let _ = link.send(&m, meta).await;
                    }
                });
            }
        }
        for s in grow {
            Arc::clone(self).grow_sweep(s);
        }
        for s in ready {
            self.decide(s);
        }
    }

    /// Rev 4.2 §3.9 item 6: the workers that did not report within 2 × `report_wait` are fenced; their Cells join the
    /// sweep (re-read and re-broadcast), the reports already taken carry over.
    fn grow_sweep(self: Arc<Self>, s: PendingSweep) {
        let silent: BTreeSet<NodeId> = s.awaiting.clone();
        let mut fenced = s.fenced.clone();
        let mut added = Vec::new();
        {
            let held: Vec<(CellId, LeaseEpoch, NodeId)> = self.cm.read(|x| {
                x.cells()
                    .filter(|(_, l)| l.state.is_held())
                    .filter_map(|(c, l)| l.holder.map(|h| (*c, l.lease_epoch, h)))
                    .filter(|(_, _, h)| silent.contains(h))
                    .collect()
            });
            let mut st = self.st();
            for (c, e, _) in held {
                if fenced.contains_key(&c) || !st.sweeping.insert((c, e)) {
                    continue;
                }
                st.to_recover.insert(c);
                fenced.insert(c, e);
                added.push((c, e));
            }
        }
        for n in &silent {
            bump(&self.stats.reporters_fenced);
            tracing::warn!(node = n.get(), cells = ?added, "repl.sweep_stalled: no C4 report within 2 x report_wait; the node's Cells are fenced into the sweep (rev 4.2 §3.9 item 6)");
        }
        let me = Arc::clone(&self);
        tokio::spawn(async move {
            // The silent node's leases go through the log first (a live-holder fence: 6 s re-grant floor).
            for (c, e) in &added {
                if let Err(err) = me
                    .cm
                    .fence_live_cell(CellLeaseToken {
                        cell: *c,
                        lease_epoch: *e,
                    })
                    .await
                {
                    tracing::warn!(cell = %c, error = %err, "silent reporter's Cell not fenced; it is swept as fenced anyway");
                }
            }
            me.begin_sweep_with(fenced, Some(s)).await;
        });
    }

    /// Decides a sweep (vn-repl `SweepRun`, ADR-0003 rev 4.2 §3.9 item 7): plain actions are owed at once, each
    /// entity's `Activate` once its live losers acknowledged; pending arrivals are relayed. Every decision writes its
    /// unsettled entry (rev 4.3 §9.2 item 2) and withdraws an earlier run's decision of the same entity (item 5).
    fn decide(self: &Arc<Self>, s: PendingSweep) {
        let fenced: BTreeSet<CellId> = s.fenced.keys().copied().collect();
        let now_tick = self.cm.now_tick();
        let arts;
        let relays = {
            let mut st = self.st();
            let max_seen = st.max_seen.clone();
            // A worker answers every `CellFenced` of the sweep (one per fenced Cell, again when the sweep grew, rev 4.2
            // §3.9 item 6): the same state of one entity in one Cell counts once (the latest), else an uncontested
            // live holder would look contested and get a needless Resolve.
            let mut seen = std::collections::HashSet::new();
            let mut reports: Vec<LiveReport> = Vec::with_capacity(s.reports.len());
            for r in s.reports.iter().rev() {
                if seen.insert((r.cell, r.entity, std::mem::discriminant(&r.state))) {
                    reports.push(r.clone());
                }
            }
            reports.reverse();
            let names = vn_repl::naming(&s.read);
            arts = Self::batch_artefacts(&s.read);
            let batches: Vec<CheckpointBatch> = s.read.into_iter().map(|(_, b)| b).collect();
            let (mut run, steps) =
                vn_repl::SweepRun::start(fenced.clone(), s.extra, batches, reports, |e| {
                    max_seen.get(&e).copied()
                });
            // An entity whose earlier Activate is out to a Cell this sweep does not fence stays with that run (it may
            // still apply there, its `was` can be ABSENT); this sweep only adds the leases whose batches name it to its
            // unsettled entry (rev 4.3 §9.2 item 5 withdraws only Activates that cannot apply any more).
            let busy: BTreeSet<EntityId> = run.kept_by_sent_activates(st.runs.values());
            for e in &busy {
                run.withdraw(*e);
                let kept = names.get(e).cloned().unwrap_or_default();
                st.unsettled.keep_more(*e, kept);
            }
            let steps: Vec<vn_repl::SweepStep> = steps
                .into_iter()
                .filter(|x| !busy.contains(&x.entity()))
                .collect();
            bump(&self.stats.sweeps_finished);
            for (c, e) in &s.fenced {
                st.sweeping.remove(&(*c, *e));
                // Every replacement gets a result (possibly empty) so it leaves RECOVERING.
                let o = st.owed.entry(*c).or_default();
                o.after = Some(o.after.map_or(*e, |a| a.max(*e)));
            }
            let decided: Vec<vn_repl::SweepDecision> = run.decisions().cloned().collect();
            for d in &decided {
                if d.contested {
                    bump(&self.stats.contested);
                }
                if d.alert {
                    tracing::warn!(entity = %d.entity, "contested sweep decision: operator attention (A4)");
                } else if d.contested {
                    tracing::info!(entity = %d.entity, "contest against kept batches only (rev 4.3 §9.2 item 6)");
                }
                // ADR-0003 rev 4.2 §3.8: two live arrivals of one entity without a proof: settled by the relay, logged.
                let arrivals = d
                    .was
                    .values()
                    .filter(|w| w.kind == vn_repl::ReportedKind::Arriving)
                    .count();
                if arrivals >= 2 {
                    bump(&self.stats.transfer_conflicts);
                    security::event(
                        "repl",
                        "transfer_conflict",
                        None,
                        &format_args!("{} live arrivals of {} in one sweep", arrivals, d.entity),
                    );
                }
                // An earlier run's decision of the entity (and its unacknowledged Activate) is withdrawn.
                let mut withdrawn = false;
                for r in st.runs.values_mut() {
                    withdrawn |= r.withdraw(d.entity);
                }
                if withdrawn {
                    bump(&self.stats.sweep_withdrawn);
                    for o in st.owed.values_mut() {
                        o.actions.retain(|a| {
                            !matches!(a, Owed::Activate { record, .. } if record.id == d.entity)
                        });
                    }
                }
                let kept = names.get(&d.entity).cloned().unwrap_or_default();
                if !st.unsettled.record(d, kept, now_tick) {
                    tracing::error!(entity = %d.entity, "unsettled table full: the decision's kept leases stay pinned (rev 4.3 §9.2)");
                }
            }
            let id = st.next_run;
            st.next_run = st.next_run.saturating_add(1);
            st.runs.insert(id, run);
            self.apply_steps(&mut st, id, steps)
        };
        tracing::info!(cells = ?fenced, reports = s.reports.len(), "sweep decided");
        self.observe_links(arts);
        self.spawn_relays(relays);
        let me = Arc::clone(self);
        tokio::spawn(async move { me.close_unneeded().await });
    }

    // ---- settled before closed (ADR-0003 rev 4.3 §9.2) ----------------------------------------------------------

    /// Item 3: once per `settle_every`, reads each watched Cell's batch under its current lease (one read per Cell)
    /// and removes the entries it settles; then closes what no entry keeps (item 4) and updates the gauges (item 8).
    async fn settle_open(self: &Arc<Self>) {
        let watched: Vec<CellId> = {
            let mut st = self.st();
            let now = Instant::now();
            if st
                .last_settle
                .is_some_and(|t| now.saturating_duration_since(t) < self.cfg.settle_every)
            {
                return;
            }
            st.last_settle = Some(now);
            st.unsettled.watched().into_iter().collect()
        };
        for w in watched {
            let Some(lease) = self
                .cm
                .read(|s| s.cell(w).copied())
                .filter(|l| l.state.is_held())
            else {
                continue;
            };
            match self.latest_batch(w, lease.lease_epoch, false).await {
                Ok(Some(b)) => {
                    let done = self.st().unsettled.settle(w, lease.lease_epoch, &b);
                    for e in &done {
                        bump(&self.stats.sweep_settled);
                        tracing::debug!(entity = %e, cell = %w, "sweep decision settled (rev 4.3 §9.2)");
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::debug!(cell = %w, error = %e, "settling read failed; retried next pass")
                }
            }
        }
        self.close_unneeded().await;
        let now_tick = self.cm.now_tick();
        self.st().equivocation.prune(now_tick);
        let (n, age) = {
            let st = self.st();
            (st.unsettled.len(), st.unsettled.age_max(now_tick))
        };
        self.stats
            .sweep_unsettled
            .store(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
        let age_ms = age.map_or(0, |a| {
            u64::try_from(a.as_duration().as_millis()).unwrap_or(u64::MAX)
        });
        self.stats
            .sweep_unsettled_age_max_ms
            .store(age_ms, Ordering::Relaxed);
        if age.is_some_and(|a| a >= vn_repl::settle::UNSETTLED_WARN_AGE) {
            let mut st = self.st();
            let now = Instant::now();
            if st
                .last_unsettled_warn
                .is_none_or(|t| now.saturating_duration_since(t) >= MARK_WARN_EVERY)
            {
                st.last_unsettled_warn = Some(now);
                tracing::warn!(
                    entries = n,
                    age_ms,
                    "repl.sweep_unsettled_age_max: a sweep decision has not settled for over 60 s (rev 4.3 §9.2 item 8)"
                );
            }
        }
    }

    /// Item 4: `SweepClosed{cell, lease}` for every fenced lease that no unsettled entry keeps and no pending sweep
    /// decides; the lease leaves `unclosed` once the store acknowledged it (retried otherwise).
    async fn close_unneeded(self: &Arc<Self>) {
        let closable: Vec<(CellId, LeaseEpoch)> = {
            let mut st = self.st();
            let st = &mut *st;
            let v: Vec<(CellId, LeaseEpoch)> = st
                .unclosed
                .iter()
                .filter(|k| {
                    !st.sweeping.contains(k)
                        && !st.unsettled.keeps(**k)
                        && !st.closing.contains(k)
                        && !st.sweeps.iter().any(|s| s.fenced.get(&k.0) == Some(&k.1))
                })
                .copied()
                .collect();
            st.closing.extend(v.iter().copied());
            v
        };
        for (cell, lease_epoch) in closable {
            let ok = self.store_control(true, cell, lease_epoch).await;
            {
                let mut st = self.st();
                st.closing.remove(&(cell, lease_epoch));
                if ok {
                    st.unclosed.remove(&(cell, lease_epoch));
                }
            }
            if ok {
                if let Err(err) = self.cm.log_sweep_closed(cell, lease_epoch).await {
                    tracing::warn!(cell = %cell, lease = %lease_epoch, error = %err, "closed sweep lease not logged (a restart sweeps it again; harmless)");
                }
                bump(&self.stats.sweep_closed);
                tracing::info!(cell = %cell, lease = %lease_epoch, "fenced lease closed: its kept batch may go (rev 4.3 §9.2)");
            }
        }
    }

    /// Sends `SweepClosed` (`close`) or `CheckpointOpen` to the store and waits for its acknowledgement.
    async fn store_control(&self, close: bool, cell: CellId, lease_epoch: LeaseEpoch) -> bool {
        let Some(link) = self.store().and_then(|s| self.bus.link_to(s)) else {
            return false;
        };
        let meta = vn_bus::SendMeta::at(self.cm.now_tick());
        let r = if close {
            link.request(
                &SweepClosed { cell, lease_epoch },
                meta,
                self.cfg.rpc_timeout,
            )
            .await
        } else {
            link.request(
                &CheckpointOpen { cell, lease_epoch },
                meta,
                self.cfg.rpc_timeout,
            )
            .await
        };
        match r {
            Ok(a) if a.cell == cell && a.lease_epoch == lease_epoch => true,
            Ok(_) => false,
            Err(e) => {
                tracing::debug!(cell = %cell, lease = %lease_epoch, close, error = %e, "store gate command not acknowledged; retried");
                false
            }
        }
    }

    /// Rev 4.2 §2.3: opens `(cell, lease)` at the store (with its sweep result); kept for a retry if not acknowledged.
    async fn open_lease(&self, cell: CellId, lease_epoch: LeaseEpoch) {
        if self.store_control(false, cell, lease_epoch).await {
            bump(&self.stats.leases_opened);
            self.st().to_open.remove(&(cell, lease_epoch));
        } else {
            self.st().to_open.insert((cell, lease_epoch));
        }
    }

    /// Retries the opens the store did not acknowledge (only for leases still held).
    async fn retry_opens(&self) {
        let todo: Vec<(CellId, LeaseEpoch)> = self.st().to_open.iter().copied().collect();
        for (c, e) in todo {
            let current = self
                .cm
                .read(|s| s.cell(c).copied())
                .is_some_and(|l| l.state.is_held() && l.lease_epoch == e);
            if current {
                self.open_lease(c, e).await;
            } else {
                self.st().to_open.remove(&(c, e));
            }
        }
    }

    /// Turns a run's steps into owed actions; returns the pending arrivals to relay. A `Stalled` step warns and, with
    /// `sweep_redecide_fence` (M3), fences the nacking Cell into a sweep.
    fn apply_steps(
        self: &Arc<Self>,
        st: &mut State,
        run: u64,
        steps: Vec<vn_repl::SweepStep>,
    ) -> Vec<SignedOffer> {
        let mut relays = Vec::new();
        for step in steps {
            match step {
                vn_repl::SweepStep::Plain { cell, action } => st
                    .owed
                    .entry(cell)
                    .or_default()
                    .actions
                    .push(Owed::Plain { run, action }),
                vn_repl::SweepStep::Activate {
                    cell,
                    entity,
                    record,
                    epoch,
                    ack_to,
                    was,
                } => {
                    let seen = st.max_seen.entry(entity).or_insert(epoch);
                    *seen = (*seen).max(epoch);
                    st.owed
                        .entry(cell)
                        .or_default()
                        .actions
                        .push(Owed::Activate {
                            run,
                            record,
                            epoch,
                            ack_to,
                            was,
                        });
                }
                vn_repl::SweepStep::Relay { offer, .. } => relays.push(offer),
                vn_repl::SweepStep::Stalled { entity, cell } => {
                    bump(&self.stats.sweep_stalled);
                    tracing::warn!(%entity, %cell, "repl.sweep_stalled: an entity was re-decided above the cap (rev 4.3 §9.5)");
                    if self.cfg.sweep_redecide_fence
                        && let Some(lease) = self.cm.read(|s| s.cell(cell).copied())
                        && lease.state.is_held()
                    {
                        let me = Arc::clone(self);
                        let token = CellLeaseToken {
                            cell,
                            lease_epoch: lease.lease_epoch,
                        };
                        let holder = lease.holder;
                        tokio::spawn(async move { me.fence_cell(token, holder).await });
                    }
                }
            }
        }
        relays
    }

    /// Delivers owed actions to Cells whose (replacement) lease is held now, each result with its `seq`; a result
    /// is kept until its `SweepAck` (rev 4.3 §9.5).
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
            let mut items: Vec<(u64, SweepAction)> = Vec::with_capacity(owed.actions.len());
            let mut retry = Vec::new();
            for a in owed.actions {
                match a {
                    Owed::Plain { run, action } => items.push((run, action)),
                    Owed::Activate {
                        run,
                        record,
                        epoch,
                        ack_to,
                        was,
                    } => match self.cm.record_resolve(record.id, cell, epoch).await {
                        Ok(r) => {
                            bump(&self.stats.resolves);
                            self.note_resolved(record.id, epoch, cell);
                            items.push((
                                run,
                                SweepAction::Activate {
                                    record,
                                    resolve: r.to_repl(),
                                    ack_to: BoundedVec::new(ack_to).unwrap_or_default(),
                                    was,
                                },
                            ));
                        }
                        Err(e) => {
                            tracing::warn!(cell = %cell, error = %e, "Resolve not recorded; retrying");
                            retry.push(Owed::Activate {
                                run,
                                record,
                                epoch,
                                ack_to,
                                was,
                            });
                        }
                    },
                }
            }
            if !retry.is_empty() {
                let mut st = self.st();
                let o = st.owed.entry(cell).or_default();
                o.actions.extend(retry);
            }
            // Rev 4.2 §2.3 (H6-12b): a fenced Cell's replacement lease opens at the store with its sweep result (retried
            // from `periodic` if the store does not acknowledge; until then its writes are refused `Recovering`).
            if owed.after.is_some() && !self.st().to_open.contains(&(cell, token.lease_epoch)) {
                self.open_lease(cell, token.lease_epoch).await;
            }
            let Some(link) = self.bus.link_to(holder) else {
                // T4code-23: the replacement's link is not up yet. Keep every action (and the empty result that lets
                // the Cell leave RECOVERING) owed; the next pass delivers them.
                tracing::warn!(cell = %cell, holder = holder.get(), "no link to the sweep result's Cell; kept owed");
                self.requeue(cell, owed.after, items);
                continue;
            };
            let meta = vn_bus::SendMeta::at(self.cm.now_tick());
            let mut chunks: Vec<Vec<(u64, SweepAction)>> = items
                .chunks(SWEEP_RESULT_MAX_ACTIONS)
                .map(<[(u64, SweepAction)]>::to_vec)
                .collect();
            if chunks.is_empty() {
                chunks.push(Vec::new());
            }
            let mut unsent: Vec<(u64, SweepAction)> = Vec::new();
            let mut failed = false;
            for chunk in chunks {
                if failed {
                    unsent.extend(chunk);
                    continue;
                }
                let seq = {
                    let mut st = self.st();
                    let s = st.next_seq.entry((cell, token.lease_epoch)).or_insert(0);
                    *s = s.saturating_add(1);
                    *s
                };
                let msg = SweepResult {
                    cell: token,
                    seq,
                    actions: BoundedVec::new(chunk.iter().map(|(_, a)| a.clone()).collect())
                        .unwrap_or_default(),
                };
                match link.send(&msg, meta).await {
                    Ok(()) => {
                        bump(&self.stats.sweep_results);
                        let now = Instant::now();
                        self.st().outstanding.insert(
                            (cell, seq),
                            SentResult {
                                token,
                                holder,
                                items: chunk,
                                first: now,
                                last: now,
                            },
                        );
                    }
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
    fn requeue(&self, cell: CellId, after: Option<LeaseEpoch>, items: Vec<(u64, SweepAction)>) {
        let back: Vec<Owed> = items
            .into_iter()
            .map(|(run, a)| match a {
                SweepAction::Activate {
                    record,
                    resolve,
                    ack_to,
                    was,
                } => Owed::Activate {
                    run,
                    record,
                    epoch: resolve.body.epoch,
                    ack_to: ack_to.into_vec(),
                    was,
                },
                other => Owed::Plain { run, action: other },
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

    /// A `SweepAck` (rev 4.3 §9.5): every action of that result the Cell did not nack was applied; a nacked entity
    /// is decided again on the Cell's fresh report (verified like any report, A4).
    fn on_sweep_ack(
        self: &Arc<Self>,
        node: NodeId,
        token: CellLeaseToken,
        seq: u32,
        nacks: Vec<LiveReport>,
    ) {
        let relays = {
            let mut st = self.st();
            let Some(sent) = st.outstanding.remove(&(token.cell, seq)) else {
                return;
            };
            if sent.token != token || sent.holder != node {
                st.outstanding.insert((token.cell, seq), sent);
                return;
            }
            bump(&self.stats.sweep_acks);
            let max_seen = st.max_seen.clone();
            let mut all = Vec::new();
            for (run, a) in &sent.items {
                let e = a.entity();
                let Some(fenced) = st.runs.get(run).map(|r| r.fenced().clone()) else {
                    continue;
                };
                let fenced_map: BTreeMap<CellId, LeaseEpoch> =
                    fenced.iter().map(|c| (*c, LeaseEpoch::new(0))).collect();
                let mine: Vec<LiveReport> = nacks
                    .iter()
                    .filter(|r| r.entity == e && r.cell == token.cell)
                    .filter(|r| self.report_ok(node, &st, &fenced_map, r))
                    .cloned()
                    .collect();
                let nacked = nacks.iter().any(|r| r.entity == e);
                let Some(r) = st.runs.get_mut(run) else {
                    continue;
                };
                let steps = if nacked {
                    bump(&self.stats.sweep_nacks);
                    r.on_nack(token.cell, e, mine, |x| max_seen.get(&x).copied())
                } else {
                    r.on_applied(token.cell, a)
                };
                all.push((*run, steps));
            }
            let mut relays = Vec::new();
            for (run, steps) in all {
                relays.extend(self.apply_steps(&mut st, run, steps));
            }
            self.prune_runs(&mut st);
            relays
        };
        self.spawn_relays(relays);
    }

    /// Drops sweep runs that are settled and have nothing owed or outstanding.
    fn prune_runs(&self, st: &mut State) {
        let busy: BTreeSet<u64> = st
            .outstanding
            .values()
            .flat_map(|o| o.items.iter().map(|(r, _)| *r))
            .chain(st.owed.values().flat_map(|o| {
                o.actions.iter().map(|a| match a {
                    Owed::Activate { run, .. } | Owed::Plain { run, .. } => *run,
                })
            }))
            .collect();
        st.runs.retain(|id, r| !r.is_settled() || busy.contains(id));
    }

    /// Rev 4.3 §9.5: an unacknowledged result is re-sent every `report_wait`; a Cell silent for 4 × `report_wait` is
    /// fenced into a sweep (`repl.sweep_stalled`, a warning, not a security event). Results for a lease that is no
    /// longer current are dropped (the new lease is that sweep's business).
    async fn retry_results(self: &Arc<Self>) {
        let wait = self.cfg.report_wait;
        let (resend, stalled) = {
            let mut st = self.st();
            let now = Instant::now();
            let mut resend = Vec::new();
            let mut stalled = Vec::new();
            let keys: Vec<(CellId, u32)> = st.outstanding.keys().copied().collect();
            for k in keys {
                let current = self.cm.read(|s| s.cell(k.0).copied());
                let Some(sent) = st.outstanding.get_mut(&k) else {
                    continue;
                };
                let live = current.is_some_and(|l| {
                    l.state.is_held()
                        && l.lease_epoch == sent.token.lease_epoch
                        && l.holder == Some(sent.holder)
                });
                if !live {
                    let runs: Vec<u64> = sent.items.iter().map(|(r, _)| *r).collect();
                    st.outstanding.remove(&k);
                    for r in runs {
                        if let Some(run) = st.runs.get_mut(&r) {
                            let _ = run.on_fenced(k.0);
                        }
                    }
                    continue;
                }
                if now.saturating_duration_since(sent.first) >= wait.saturating_mul(4) {
                    stalled.push((k, sent.token, Some(sent.holder)));
                } else if now.saturating_duration_since(sent.last) >= wait {
                    sent.last = now;
                    let actions: Vec<SweepAction> =
                        sent.items.iter().map(|(_, a)| a.clone()).collect();
                    resend.push((sent.holder, sent.token, k.1, actions));
                }
            }
            (resend, stalled)
        };
        for (holder, token, seq, actions) in resend {
            let Some(link) = self.bus.link_to(holder) else {
                continue;
            };
            let msg = SweepResult {
                cell: token,
                seq,
                actions: BoundedVec::new(actions).unwrap_or_default(),
            };
            if link
                .send(&msg, vn_bus::SendMeta::at(self.cm.now_tick()))
                .await
                .is_ok()
            {
                bump(&self.stats.sweep_resends);
            }
        }
        for ((cell, seq), token, holder) in stalled {
            bump(&self.stats.sweep_stalled);
            tracing::warn!(cell = %cell, lease = %token.lease_epoch, seq, "repl.sweep_stalled: no SweepAck after 4 x report_wait; fencing the Cell into a sweep");
            let relays = {
                let mut st = self.st();
                let Some(sent) = st.outstanding.remove(&(cell, seq)) else {
                    continue;
                };
                let mut relays = Vec::new();
                let runs: BTreeSet<u64> = sent.items.iter().map(|(r, _)| *r).collect();
                for r in runs {
                    let steps = st
                        .runs
                        .get_mut(&r)
                        .map(|run| run.on_fenced(cell))
                        .unwrap_or_default();
                    relays.extend(self.apply_steps(&mut st, r, steps));
                }
                relays
            };
            self.spawn_relays(relays);
            self.fence_cell(token, holder).await;
        }
    }

    /// Fences one Cell of a live node into a sweep (the stalled-result rule, rev 4.3 §9.5; as a migration that never
    /// completed, W6code-2): the lease is released in the log, the holder is told `CellLeaseRevoke{Fenced}`, and the
    /// Cell is swept and recovered elsewhere.
    async fn fence_cell(self: &Arc<Self>, token: CellLeaseToken, holder: Option<NodeId>) {
        match self.cm.fence_live_cell(token).await {
            Ok(()) => {
                if let Some(link) = holder.and_then(|h| self.bus.link_to(h)) {
                    let revoke = CellLeaseRevoke {
                        cell: token.cell,
                        lease_epoch: token.lease_epoch,
                        reason: RevokeReason::Fenced,
                    };
                    let _ = link
                        .send(&revoke, vn_bus::SendMeta::at(self.cm.now_tick()))
                        .await;
                }
                Arc::clone(self).start_sweep(BTreeMap::from([(token.cell, token.lease_epoch)]));
            }
            Err(e) => {
                tracing::warn!(cell = %token.cell, error = %e, "stalled Cell not fenced (the log refused); its result stays owed");
            }
        }
    }

    // ---- the relay (ADR-0003 rev 4.2 §3.9 item 3; rev 4.3 §9.4) ------------------------------------------------

    fn spawn_relays(self: &Arc<Self>, offers: Vec<SignedOffer>) {
        for offer in offers {
            let me = Arc::clone(self);
            tokio::spawn(async move { me.relay_target(offer).await });
        }
    }

    /// The node holding `token` now (exactly that lease), if any.
    fn holder_of_token(&self, token: CellLeaseToken) -> Option<NodeId> {
        self.cm
            .read(|s| s.cell(token.cell).copied())
            .filter(|l| l.state.is_held() && l.lease_epoch == token.lease_epoch)
            .and_then(|l| l.holder)
    }

    async fn send_relay(&self, to: CellLeaseToken, offer: &SignedOffer, verdict: RelayVerdict) {
        let Some(node) = self.holder_of_token(to) else {
            return;
        };
        let Some(link) = self.bus.link_to(node) else {
            return;
        };
        let h = offer.header;
        let msg = AuthorityRelay {
            cell: to,
            entity: h.entity,
            epoch: h.epoch,
            attempt: h.attempt,
            verdict,
        };
        if link
            .send(&msg, vn_bus::SendMeta::at(self.cm.now_tick()))
            .await
            .is_ok()
        {
            bump(&self.stats.relays);
            tracing::info!(entity = %h.entity, attempt = h.attempt, to = %to.cell, ?verdict, "relay answer sent");
        }
    }

    /// A source escalated (its Offer unanswered): ask the target; an arrival of that attempt → the source gets
    /// `Have`; otherwise the equivalent of `Refused` (valid whatever the Offer's age, N1-4). A target whose lease was
    /// superseded is left to that lease's sweep.
    async fn relay_source(&self, offer: SignedOffer) {
        let h = offer.header;
        let Some(node) = self.holder_of_token(h.target) else {
            return;
        };
        let verdict = match self.query(node, h.entity).await {
            // The target holds that very attempt: ARRIVING (its proof is the Offer) or ACTIVE with its Commit (H6-4).
            Ok((AnswerKind::Holder { proof, .. }, token))
                if token.cell == h.target.cell && proof.offer_header() == Some(&h) =>
            {
                RelayVerdict::Have
            }
            Ok(_) => RelayVerdict::Refused,
            Err(_) => return,
        };
        self.send_relay(h.source, &offer, verdict).await;
    }

    /// A target escalated (no Commit), or a sweep found an arrival pending: ask the source; its Commit of that
    /// attempt → the target gets it; still OFFERING that attempt → nothing (the repeated Accept reaches it); anything
    /// else → `Discard`. A source whose lease was superseded is left to that lease's sweep.
    async fn relay_target(self: &Arc<Self>, offer: SignedOffer) {
        let h = offer.header;
        let Some(node) = self.holder_of_token(h.source) else {
            return;
        };
        let verdict = match self.query(node, h.entity).await {
            Ok((AnswerKind::Offering { offer, .. }, _)) if offer.header == h => return,
            Ok((AnswerKind::Moved { link: committed }, token))
                if token.cell == h.source.cell && committed.header == h =>
            {
                let commit = committed.commit;
                if !self.commit_verifies(&committed) {
                    security::event(
                        "repl",
                        "pair_violation",
                        Some(node.get()),
                        &format_args!("relay: Commit of {} does not verify", h.entity),
                    );
                    return;
                }
                // ADR-0003 rev 4.2 §3.8: the source's Commit is evidence (P1/P2 with the escalated Offer).
                self.observe_links(vec![vn_repl::Artefact::Commit(committed)]);
                if self.st().equivocators.contains(&committed.signer) {
                    // Proven to equivocate: its Commit is not passed on; the sweep decides the entity.
                    return;
                }
                RelayVerdict::Commit { commit }
            }
            // The source committed another Offer of the entity: its Commit is evidence too (P1-P3 with the escalated
            // Offer, ADR-0003 rev 4.2 §3.8); the target discards.
            Ok((AnswerKind::Moved { link: committed }, token)) if token.cell == h.source.cell => {
                if self.commit_verifies(&committed) {
                    self.observe_links(vec![vn_repl::Artefact::Commit(committed)]);
                }
                RelayVerdict::Discard
            }
            Ok(_) => RelayVerdict::Discard,
            Err(_) => return,
        };
        self.send_relay(h.target, &offer, verdict).await;
    }

    /// Verifies a Commit against the lease history and the signer's certificate key (H6-2).
    fn commit_verifies(&self, link: &vn_repl::CommittedLink) -> bool {
        let st = self.st();
        let src = link.header.source;
        st.holder_at(src.cell, src.lease_epoch) == Some(link.signer)
            && self
                .bus
                .peer_keys()
                .get(link.signer)
                .is_some_and(|k| ed25519::verify(&k, &link.header.commit_digest(), &link.commit))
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
        self.retry_results().await;
        self.retry_opens().await;
        // Settling reads the store (one RPC per watched Cell): off the periodic path, so a slow store never stalls it.
        let me = Arc::clone(self);
        tokio::spawn(async move { me.settle_open().await });
        self.retry_surrenders();
        self.evaluate_dynamic_topology().await;
        self.place().await;
        self.escalate_migrations().await;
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
            // Unfinished migrations are escalated, not forgotten (`escalate_migrations`, W6code-2).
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
        let retired = self
            .dynamic
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retired_cells
            .clone();
        let (todo, mut load): (Vec<(CellId, GrantMode)>, BTreeMap<NodeId, usize>) = {
            let st = self.st();
            self.cm.read(|s| {
                let mut load: BTreeMap<NodeId, usize> = workers.iter().map(|w| (*w, 0)).collect();
                let mut todo = Vec::new();
                for (c, l) in s.cells() {
                    if retired.contains(c) {
                        continue;
                    }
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
        // ADR-0003 rev 4.4 (CA-rulings wave 8): a fenced Cell is re-granted (Recover) only after the store has
        // acknowledged `Fence` (`CheckpointLatest { fenced: true }`) for its fenced lease.
        if mode == GrantMode::Recover
            && self.store().is_some()
            && let Some(prev) = self.cm.read(|s| {
                s.cell(cell)
                    .filter(|l| matches!(l.state, LeaseState::Expired | LeaseState::Released))
                    .map(|l| l.lease_epoch)
            })
            && !self.st().store_fenced.contains(&(cell, prev))
        {
            return Err(CmError::Refused(crate::state::Refusal::Invalid));
        }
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
                    st.store_fenced
                        .retain(|(c, e)| *c != cell || *e >= token.lease_epoch);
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
        self.deny_and_sweep(node).await
    }

    /// Deny-lists `node` (B11: every bus refuses it, its NodeId is never reused) and fences every Cell it holds into one
    /// sweep: a child exit, or an equivocation proof against it (ADR-0003 rev 4.2 §3.8).
    async fn deny_and_sweep(self: &Arc<Self>, node: NodeId) -> Result<(), CmError> {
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

    /// Records the newest Resolve of `entity` for the walk (H6-4). A cache (rev 4.3 §9.6): beyond
    /// `resolve_index_cap` the **oldest** Resolve is evicted (counter `resolve_index_evicted`); a later miss for an
    /// evicted entity is looked up in the decision log ([`Self::resolved_hint`]), so eviction never changes what the
    /// walk certifies.
    fn note_resolved(&self, entity: EntityId, epoch: AuthorityEpoch, winner: CellId) {
        let cap = self.cfg.resolve_index_cap.max(1);
        let mut st = self.st();
        if st
            .resolved
            .get(&entity)
            .is_some_and(|(k, _, _)| *k >= epoch)
        {
            return;
        }
        let stamp = st.resolved_next;
        st.resolved_next = stamp.saturating_add(1);
        if let Some((_, _, old)) = st.resolved.insert(entity, (epoch, winner, stamp)) {
            st.resolved_age.remove(&(old, entity));
        }
        st.resolved_age.insert((stamp, entity));
        while st.resolved.len() > cap {
            let Some((_, e)) = st.resolved_age.pop_first() else {
                break;
            };
            st.resolved.remove(&e);
            bump(&self.stats.resolve_index_evicted);
        }
    }

    /// The newest Resolve of `entity` as a walk start: the index, or after an eviction the decision log (rev 4.3
    /// §9.6 item 1). The log scan runs only on a miss once the index has evicted something.
    fn resolved_hint(&self, entity: EntityId) -> Option<(AuthorityEpoch, CellId)> {
        if let Some((k, c, _)) = self.st().resolved.get(&entity).copied() {
            return Some((k, c));
        }
        if self.stats.resolve_index_evicted.load(Ordering::Relaxed) == 0 {
            return None;
        }
        self.cm.read(|s| {
            s.decisions()
                .map(|d| match d.kind {
                    crate::state::DecisionKind::Resolve {
                        entity: e,
                        epoch,
                        winner,
                        ..
                    } => (e, epoch, winner),
                })
                .filter(|(e, _, _)| *e == entity)
                .max_by_key(|(_, k, _)| *k)
                .map(|(_, k, c)| (k, c))
        })
    }

    /// The walk's start (ADR-0003 §D7 rev 4.2, H6-4): the winner of this cell manager's own newest Resolve of the
    /// entity when that epoch is above the receiver's anchor (or the receiver has none), else the anchor, else the
    /// entity's creator. Before, an unanchored fetch always started at the creator: once the creator node had died and
    /// the entity lived on by a Resolve, nobody could certify it, and every receiver that had never seen it refused it
    /// for ever. `resolved` is the newest Resolve this cell manager knows (its index, the decision log, or — rev 4.3
    /// §9.6 item 1 — a verified Resolve in the fetch's claim).
    ///
    /// Also returns where a chain broken at the start is corroborated from (W6code-3): the start Cell (the Resolve's
    /// winner or the anchor), or the creator node. Before, a start Cell that no longer knew the entity (its forwarding
    /// entry expired after `forwarding_ttl`) made every fetch `Broken` for ever.
    fn walk_start(
        &self,
        f: &AuthorityFetch,
        resolved: Option<(AuthorityEpoch, CellId)>,
        creator: Option<NodeId>,
    ) -> Result<(NodeId, Option<AuthorityEpoch>, Option<ChainFrom>), FetchError> {
        if let Some((k, cell)) = resolved
            && f.anchor.is_none_or(|(ka, _)| k > ka)
            && let Some(node) = self.held_by(cell)
        {
            return Ok((node, Some(k), Some(ChainFrom::Cell(cell))));
        }
        match f.anchor {
            Some((k, c)) => Ok((
                self.held_by(c).ok_or(FetchError::NoStart)?,
                Some(k),
                Some(ChainFrom::Cell(c)),
            )),
            None => {
                let node = creator.ok_or(FetchError::NoStart)?;
                Ok((node, None, Some(ChainFrom::Node(node))))
            }
        }
    }

    fn held_by(&self, cell: CellId) -> Option<NodeId> {
        self.cm.read(|s| {
            s.cell(cell)
                .filter(|l| l.state.is_held())
                .and_then(|l| l.holder)
        })
    }

    /// The `continuity_epoch` the walk applies to `cell` (H6-11): the lease's own while it is held or migrated; one
    /// above a fenced (released or expired) lease, whose signatures are dead from the fence on.
    fn walk_continuity(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.cm.read(|s| {
            s.cell(cell).map(|l| match l.state {
                LeaseState::Released | LeaseState::Expired => {
                    LeaseEpoch::new(l.lease_epoch.get().saturating_add(1))
                }
                _ => l.continuity_epoch,
            })
        })
    }

    /// A walk answer the cell manager refuses (H6-4: a proof that does not prove the answered epoch for that Cell, a
    /// `Moved` link that does not verify): `repl.pair_violation` naming the **answering** node, and `BadLink`.
    fn refuse_answer(&self, node: NodeId, entity: EntityId, why: &str) -> FetchError {
        bump(&self.stats.walk_refused);
        security::event(
            "repl",
            "pair_violation",
            Some(node.get()),
            &format_args!("A3 fetch walk for {entity}: {why}"),
        );
        FetchError::BadLink
    }

    /// The chain walk (ADR-0003 §D7; rev 4.2 §3.4-§3.5, H6-4/H6-5): from the newest Resolve, the receiver's anchor or
    /// the entity's creator, follow `Moved{link}` answers whose committed link verifies, ≤ `max_hops`, until a holder
    /// answers whose **proof** proves its epoch for its lease ([`vn_repl::check_proof`]) and that nothing the walk saw
    /// refutes. An `Offering{k, offer, proof}` answer is followed to the Offer's target as well: a proven holder at
    /// ≥ *k* + 1 there (or a `Moved` onwards) wins, otherwise the source holds it at *k* (T4code-9). An ARRIVING
    /// target's uncommitted Offer counts only with that Offer's Commit, from a `Moved` answer the walk holds or from
    /// the source, asked once. A holder is refuted by a verified Commit it signed at or above its epoch (the fetch's
    /// claim, a proof, a `Moved` link: the walk continues at that link's target) or by a Resolve above it for another
    /// winner. The record is never below this cell manager's own newest Resolve.
    pub async fn walk(&self, f: &AuthorityFetch) -> Result<AuthorityRecordBody, FetchError> {
        let mut links = Vec::new();
        self.walk_with(
            f,
            &|node, e| -> QueryFut<'_> { Box::pin(self.query(node, e)) },
            &mut links,
        )
        .await
    }

    /// [`Self::walk`] with the hop query injected (tests script Byzantine answers); the verified Commits the walk saw
    /// are appended to `links` (evidence for the equivocation index, rev 4.2 §3.8).
    pub(crate) async fn walk_with(
        &self,
        f: &AuthorityFetch,
        query: &WalkQuery<'_>,
        links: &mut Vec<vn_repl::CommittedLink>,
    ) -> Result<AuthorityRecordBody, FetchError> {
        let e = f.entity;
        let ctx = CmWalkCtx { bus: self };
        let creator = self.cm.read(|s| s.id_block_of(e)).map(|b| b.node);
        let mut ev = WalkEvidence::default();
        // H6-5: the handoffs of the entity this cell manager already verified (walks, reports, relays: the
        // equivocation index) refute a stale holder even without a claim ("once its proof is seen").
        let from = f.anchor.map_or(AuthorityEpoch::ZERO, |(k, _)| k);
        for l in self
            .st()
            .equivocation
            .commits_of(e, from, WALK_EVIDENCE_MAX / 2)
        {
            ev.commit(l);
        }
        // H6-5: a verified link in the fetch's claim is evidence (refuting a stale holder; never proof for the
        // claimant itself, which must answer with its own proof).
        let mut claim_resolve = None;
        if let Some(c) = f.claim.as_ref() {
            match &c.link {
                vn_repl::AuthorityLink::Committed(l)
                    if l.header.entity == e && self.commit_verifies(l) =>
                {
                    ev.commit(*l);
                }
                vn_repl::AuthorityLink::Resolve(r)
                    if r.body.entity == e && self.verify_resolve(r) =>
                {
                    ev.resolve(r.body);
                    claim_resolve = Some((r.body.epoch, r.body.winner.cell));
                }
                _ => {}
            }
        }
        // Never certify below this cell manager's own newest Resolve (rev 4.2 §3.4).
        let resolved = match (self.resolved_hint(e), claim_resolve) {
            (Some(a), Some(b)) => Some(if b.0 > a.0 { b } else { a }),
            (a, b) => a.or(b),
        };
        let floor = resolved.map(|(k, _)| k);
        let (node, need, start_from) = self.walk_start(f, resolved, creator)?;
        let result = self
            .walk_hops(
                f,
                &ctx,
                creator,
                floor,
                (node, need, start_from),
                &mut ev,
                query,
            )
            .await;
        links.extend(ev.commits);
        result
    }

    /// The hops of [`Self::walk_with`] from its start.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn walk_hops(
        &self,
        f: &AuthorityFetch,
        ctx: &CmWalkCtx<'_>,
        creator: Option<NodeId>,
        floor: Option<AuthorityEpoch>,
        start: (NodeId, Option<AuthorityEpoch>, Option<ChainFrom>),
        ev: &mut WalkEvidence,
        query: &WalkQuery<'_>,
    ) -> Result<AuthorityRecordBody, FetchError> {
        let e = f.entity;
        let (mut node, mut need, start_from) = start;
        // The OFFERING source this hop follows, if any: the record falls back to it.
        let mut offering: Option<(AuthorityEpoch, CellLeaseToken)> = None;
        // Where a broken chain is corroborated from: the Cell the last verified `Moved` link named, or (before any
        // hop) the start Cell or the creator node (W6code-3).
        let mut moved_to: Option<ChainFrom> = start_from;
        for _ in 0..self.cfg.max_hops.max(1) {
            let (answer, token) = match query(node, e).await {
                Ok(a) => a,
                // The target of an Offer does not answer: the source still holds the entity.
                Err(_) if offering.is_some() => break,
                Err(FetchError::NoAnswer) if moved_to.is_some() => {
                    return self.corroborate(f, moved_to, need, Some(node), query).await;
                }
                Err(err) => return Err(err),
            };
            match answer {
                AnswerKind::Holder { epoch, proof } => {
                    match self
                        .proven(ctx, e, epoch, token, &proof, creator, ev, query)
                        .await
                    {
                        Proof::Yes => {}
                        // An arrival without its Commit, or a proof that died with its source lease: not a holder of
                        // record (no event); the OFFERING source, if any, still holds it at k.
                        Proof::NotYet | Proof::Dead => {
                            if offering.is_some() {
                                break;
                            }
                            return Err(FetchError::Broken);
                        }
                        Proof::Invalid => {
                            return Err(self.refuse_answer(
                                node,
                                e,
                                "holder proof does not prove its epoch",
                            ));
                        }
                    }
                    if need.is_some_and(|k| epoch < k) {
                        if offering.is_some() {
                            break;
                        }
                        return Err(self.refuse_answer(node, e, "holder behind the chain"));
                    }
                    // H6-5 (a): a Commit this Cell signed at or above the epoch it claims: stale, follow that link.
                    if let Some(l) =
                        ev.refuting_commit(self.walk_continuity(token.cell), e, token, epoch)
                    {
                        let next = l
                            .header
                            .epoch
                            .pair_successor()
                            .map_err(|_| FetchError::BadLink)?;
                        tracing::debug!(entity = %e, stale = %token.cell, epoch = %epoch, to = %l.header.target.cell, "walk: holder refuted by its own Commit");
                        offering = None;
                        moved_to = Some(ChainFrom::Cell(l.header.target.cell));
                        need = Some(next);
                        match self.held_by(l.header.target.cell) {
                            Some(n) => {
                                node = n;
                                continue;
                            }
                            None => return self.corroborate(f, moved_to, need, None, query).await,
                        }
                    }
                    // H6-5 (b): a Resolve above it naming another winner.
                    if let Some(r) = ev.refuting_resolve(e, token, epoch) {
                        tracing::debug!(entity = %e, stale = %token.cell, epoch = %epoch, winner = %r.winner.cell, "walk: holder refuted by a Resolve");
                        offering = None;
                        moved_to = Some(ChainFrom::Cell(r.winner.cell));
                        need = Some(r.epoch);
                        match self.held_by(r.winner.cell) {
                            Some(n) => {
                                node = n;
                                continue;
                            }
                            None => return Err(FetchError::Broken),
                        }
                    }
                    if floor.is_some_and(|k| epoch < k) {
                        if offering.is_some() {
                            break;
                        }
                        return Err(FetchError::Broken);
                    }
                    return Ok(self.record_body(f, epoch, token));
                }
                AnswerKind::Moved { link } => {
                    let h = link.header;
                    let linked = h.entity == e
                        && vn_repl::same_continuity(
                            self.walk_continuity(token.cell),
                            h.source,
                            token,
                        )
                        && need.is_none_or(|k| h.epoch >= k)
                        && self.commit_verifies(&link);
                    if !linked {
                        if offering.is_some() {
                            break;
                        }
                        return Err(self.refuse_answer(node, e, "Moved link does not verify"));
                    }
                    let next = h.epoch.pair_successor().map_err(|_| FetchError::BadLink)?;
                    ev.commit(link);
                    offering = None;
                    moved_to = Some(ChainFrom::Cell(h.target.cell));
                    need = Some(next);
                    match self.held_by(h.target.cell) {
                        Some(n) => node = n,
                        // The Cell it moved to is fenced or vacant: its forwarding entries are gone.
                        None => return self.corroborate(f, moved_to, need, None, query).await,
                    }
                }
                AnswerKind::Offering {
                    epoch,
                    offer,
                    proof,
                } => {
                    // (A target that is itself OFFERING onwards accepted first; its own Offer is followed the same
                    // way and must verify like any other link.) Its proof must prove k for it (H6-4).
                    let h = offer.header;
                    let linked = h.entity == e
                        && vn_repl::same_continuity(
                            self.walk_continuity(token.cell),
                            h.source,
                            token,
                        )
                        && h.epoch == epoch
                        && need.is_none_or(|k| epoch >= k)
                        && self.offer_verifies(&offer);
                    if !linked {
                        if offering.is_some() {
                            break;
                        }
                        return Err(self.refuse_answer(node, e, "Offering link does not verify"));
                    }
                    match self
                        .proven(ctx, e, epoch, token, &proof, creator, ev, query)
                        .await
                    {
                        Proof::Yes => {}
                        Proof::NotYet | Proof::Dead => {
                            if offering.is_some() {
                                break;
                            }
                            return Err(FetchError::Broken);
                        }
                        Proof::Invalid => {
                            return Err(self.refuse_answer(
                                node,
                                e,
                                "Offering proof does not prove its epoch",
                            ));
                        }
                    }
                    let next = epoch.pair_successor().map_err(|_| FetchError::BadLink)?;
                    offering = Some((epoch, token));
                    match self.held_by(h.target.cell) {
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
                    // A replacement of a fenced Cell does not know entities that left the old lease before its last
                    // checkpoint: corroborate the holder from the live Cells instead of refusing for ever.
                    return self.corroborate(f, moved_to, need, Some(node), query).await;
                }
            }
        }
        match offering {
            Some((epoch, _)) if floor.is_some_and(|k| epoch < k) => Err(FetchError::Broken),
            Some((epoch, token)) => Ok(self.record_body(f, epoch, token)),
            None => Err(FetchError::TooLong),
        }
    }

    /// H6-4: does `proof` prove `epoch` for `token`? An uncommitted Offer proof is completed by the Commit of exactly
    /// that header: one the walk already holds, else the source's `Moved` answer (asked once).
    #[allow(clippy::too_many_arguments)]
    async fn proven(
        &self,
        ctx: &CmWalkCtx<'_>,
        entity: EntityId,
        epoch: AuthorityEpoch,
        token: CellLeaseToken,
        proof: &vn_repl::InboundLink,
        creator: Option<NodeId>,
        ev: &mut WalkEvidence,
        query: &WalkQuery<'_>,
    ) -> Proof {
        let fresh_ok = || {
            // Fresh (epoch 0): the entity's id block was granted to a node that held this Cell at a lease of its
            // present continuity (the creator, or a planned migration of its Cell since).
            let Some(creator) = creator else {
                return false;
            };
            let from = self
                .walk_continuity(token.cell)
                .unwrap_or(token.lease_epoch);
            let st = self.st();
            (from.get()..=token.lease_epoch.get())
                .rev()
                .take(LEASE_HISTORY)
                .any(|l| st.holder_at(token.cell, LeaseEpoch::new(l)) == Some(creator))
        };
        match vn_repl::check_proof(ctx, entity, epoch, token, proof, fresh_ok) {
            vn_repl::ProofCheck::Proven => {
                if let Some(l) = proof.committed() {
                    ev.commit(*l);
                }
                Proof::Yes
            }
            vn_repl::ProofCheck::Dead => Proof::Dead,
            vn_repl::ProofCheck::Invalid => Proof::Invalid,
            vn_repl::ProofCheck::NeedsCommit(h) => {
                if ev.commits.iter().any(|l| vn_repl::commit_completes(&h, l)) {
                    return Proof::Yes;
                }
                let Some(src) = self.held_by(h.source.cell) else {
                    return Proof::NotYet;
                };
                match query(src, entity).await {
                    Ok((AnswerKind::Moved { link }, at))
                        if at.cell == h.source.cell
                            && vn_repl::commit_completes(&h, &link)
                            && self.commit_verifies(&link) =>
                    {
                        ev.commit(link);
                        Proof::Yes
                    }
                    _ => Proof::NotYet,
                }
            }
        }
    }

    /// A chain broken at `from` (the Cell the last verified `Moved` link named, now fenced, vacant or a replacement
    /// that never knew the entity; or the creator node the walk started at, now dead): every live worker
    /// (≤ [`MAX_CORROBORATION`], except `skip`) is asked, and only a `Holder{k, proof}` whose proof is a committed link
    /// chaining from `from` (its source is that Cell, or a lease that node held per the lease history), that proves *k*
    /// for that holder (H6-4: never a link signed under a fenced lease — that holder waits for the sweep's Resolve) and
    /// is not behind the chain counts. Exactly one such holder answers the fetch; none, or two that disagree, is
    /// `Broken` (the receiver retries). Before, an entity that left a Cell before that Cell's last checkpoint could never
    /// re-enter its replacement (every Offer refused for want of a verified record).
    async fn corroborate(
        &self,
        f: &AuthorityFetch,
        from: Option<ChainFrom>,
        need: Option<AuthorityEpoch>,
        skip: Option<NodeId>,
        query: &WalkQuery<'_>,
    ) -> Result<AuthorityRecordBody, FetchError> {
        let Some(from) = from else {
            return Err(FetchError::Broken);
        };
        let e = f.entity;
        let ctx = CmWalkCtx { bus: self };
        let nodes: Vec<NodeId> = self
            .live_workers()
            .into_iter()
            .filter(|n| Some(*n) != skip)
            .take(MAX_CORROBORATION)
            .collect();
        let answers = futures_util::future::join_all(nodes.iter().map(|n| query(*n, e))).await;
        let mut found: Option<(AuthorityEpoch, CellLeaseToken)> = None;
        for (answer, token) in answers.into_iter().flatten() {
            let AnswerKind::Holder { epoch, proof } = answer else {
                continue;
            };
            let Some(l) = proof.committed() else {
                continue;
            };
            let h = l.header;
            let from_ok = match from {
                ChainFrom::Cell(c) => h.source.cell == c,
                ChainFrom::Node(n) => {
                    self.st().holder_at(h.source.cell, h.source.lease_epoch) == Some(n)
                }
            };
            let chained = from_ok
                && need.is_none_or(|k| h.epoch >= k)
                && vn_repl::check_proof(&ctx, e, epoch, token, &proof, || false)
                    == vn_repl::ProofCheck::Proven;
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
        tracing::debug!(entity = %e, ?from, holder = %token.cell, epoch = %epoch, "broken chain corroborated by the holder's committed link");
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

        /// A "passed on" report of `offer`, committed with `key` (rev 4.3 §9.2 item 10: the report carries the Commit).
        fn passed(cell: CellId, offer: SignedOffer, key: &Ed25519Signer) -> LiveReport {
            LiveReport {
                cell,
                entity: offer.header.entity,
                state: LiveState::Passed {
                    link: offer.header.commit(key),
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
            let honest = passed(A, b_offer(&f, e, 3, &f.other_signer), &f.other_signer);
            assert!(f.cmb.report_ok(f.node, &st, &fenced, &honest));
            // A forged signature (a key that is not B's holder's certificate key).
            assert!(!f.cmb.report_ok(
                f.node,
                &st,
                &fenced,
                &passed(A, b_offer(&f, e, 3, &f.rogue), &f.rogue)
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
            assert!(
                !f.cmb
                    .report_ok(f.node, &st, &fenced, &passed(A, own, &f.signer))
            );
            // An Offer under a lease epoch the source never held.
            let mut unheld = b_offer(&f, e, 3, &f.other_signer).header;
            unheld.source.lease_epoch = LeaseEpoch::new(f.b_token.lease_epoch.get() + 5);
            assert!(!f.cmb.report_ok(
                f.node,
                &st,
                &fenced,
                &passed(A, unheld.sign(&f.other_signer), &f.other_signer)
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

        /// ADR-0003 rev 4.2 §3.9 item 6 (TLA gap 4: deciding without a live report duplicates): a worker that has not
        /// reported after `report_wait` is asked once more; after 2 × `report_wait` its Cells are fenced into the sweep.
        /// The sweep is never decided on incomplete reports. Before the fix it was decided at `report_wait`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_sweep_waits_for_every_live_report_then_fences_the_silent_worker_into_it() {
            let f = fixture().await;
            pending_b_sweep(&f);
            f.cmb.finish_sweeps();
            assert_eq!(f.cmb.pending_sweeps(), 1);
            tokio::time::sleep(f.cmb.cfg.report_wait + Duration::from_millis(50)).await;
            f.cmb.finish_sweeps();
            assert_eq!(
                f.cmb.stats.sweeps_finished.load(Ordering::Relaxed),
                0,
                "not decided at report_wait while a live worker is silent"
            );
            assert_eq!(f.cmb.stats.reports_asked_again.load(Ordering::Relaxed), 1);
            assert_eq!(f.cmb.pending_sweeps(), 1);
            tokio::time::sleep(f.cmb.cfg.report_wait).await;
            f.cmb.finish_sweeps();
            assert_eq!(f.cmb.stats.reporters_fenced.load(Ordering::Relaxed), 1);
            assert_eq!(f.cmb.stats.sweeps_finished.load(Ordering::Relaxed), 0);
            assert!(
                f.cmb.st().sweeping.contains(&(A, f.token.lease_epoch)),
                "the silent worker's Cell joined the sweep"
            );
        }

        fn pending_b_sweep(f: &Fixture) {
            f.cmb.st().sweeps.push(PendingSweep {
                fenced: BTreeMap::from([(B, f.b_token.lease_epoch)]),
                read: Vec::new(),
                extra: BTreeMap::new(),
                started: Instant::now(),
                awaiting: BTreeSet::from([f.node]),
                reporters: BTreeSet::new(),
                reports: Vec::new(),
                asked_again: false,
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
                    passed(A, b_offer(&f, e, 2, &f.other_signer), &f.other_signer)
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
                    let vn_bus::BusMessage::CheckpointLatest(CheckpointLatest { cell, .. }) =
                        m.message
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
            assert!(
                cmb.latest_batch(B, LeaseEpoch::new(5), true).await.is_err(),
                "another Cell's batch"
            );
            assert!(
                cmb.latest_batch(CellId::new(3), LeaseEpoch::new(5), true)
                    .await
                    .is_err(),
                "an answer about another Cell"
            );
            // The predecessor's batch below the raised floor is the sweep's evidence, not a failure: refusing it kept
            // the Cell fenced forever (its sweep retried without end) once a replacement died before its first write.
            let b = cmb
                .latest_batch(recovered, LeaseEpoch::new(2), true)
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
                    actions: vec![Owed::Plain {
                        run: 0,
                        action: SweepAction::Drop {
                            entity: e,
                            upto: AuthorityEpoch::new(3),
                            cancel: false,
                            was: vn_repl::ReportedState::ABSENT,
                        },
                    }],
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
                Owed::Plain {
                    action: SweepAction::Drop { entity, .. },
                    ..
                } if entity == e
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
            f.cmb
                .on_reports(f.node, f.b_token, vec![passed(A, forged, &f.rogue)]);
            let st = f.cmb.st();
            assert_eq!(
                st.sweeps[0].reports.len(),
                0,
                "a bare report is never evidence (A4)"
            );
            assert!(st.sweeps[0].awaiting.is_empty(), "the reporter answered");
            assert_eq!(f.cmb.stats.reports_refused.load(Ordering::Relaxed), 1);
        }

        // ---- H6-4 / H6-5 (ADR-0003 rev 4.2 §3.4-§3.5): proofs in walk answers, the claim refutes stale holders ----

        type Answers = HashMap<NodeId, (AnswerKind, CellLeaseToken)>;

        /// The walk with every hop's answer scripted per node (a missing node does not answer).
        async fn walk_scripted(
            f: &Fixture,
            fetch: &AuthorityFetch,
            answers: Answers,
        ) -> (
            Result<AuthorityRecordBody, FetchError>,
            Vec<vn_repl::CommittedLink>,
        ) {
            let answers = Arc::new(answers);
            let q = move |n: NodeId, _e: EntityId| -> QueryFut<'static> {
                let a = answers.get(&n).cloned();
                Box::pin(async move { a.ok_or(FetchError::NoAnswer) })
            };
            let mut links = Vec::new();
            let r = f.cmb.walk_with(fetch, &q, &mut links).await;
            (r, links)
        }

        fn fetch_of(
            e: EntityId,
            anchor: Option<(u32, CellId)>,
            claim: Option<vn_repl::AuthorityClaim>,
        ) -> AuthorityFetch {
            AuthorityFetch {
                entity: e,
                anchor: anchor.map(|(k, c)| (AuthorityEpoch::new(k), c)),
                request: vn_repl::FetchId(1),
                claim,
            }
        }

        /// The committed handoff of `e` at `k` from `from` to `to`, Commit by `key` (the source lease's holder).
        fn handoff(
            e: EntityId,
            k: u32,
            from: CellLeaseToken,
            to: CellLeaseToken,
            key: &Ed25519Signer,
        ) -> vn_repl::CommittedLink {
            OfferHeader {
                entity: e,
                epoch: AuthorityEpoch::new(k),
                source: from,
                target: to,
                decision: None,
                attempt: 1,
            }
            .commit(key)
        }

        fn holder(epoch: u32, proof: vn_repl::InboundLink) -> AnswerKind {
            AnswerKind::Holder {
                epoch: AuthorityEpoch::new(epoch),
                proof,
            }
        }

        fn cm_resolve(e: EntityId, k: u32, winner: CellLeaseToken, id: u64) -> vn_repl::Resolve {
            DecisionSigner::from_secret(&[9; 32], WORLD)
                .sign_resolve(crate::resolve::Resolve {
                    entity: e,
                    epoch: AuthorityEpoch::new(k),
                    winner: winner.cell,
                    winner_lease_epoch: winner.lease_epoch,
                    decision_id: id,
                })
                .unwrap()
                .to_repl()
        }

        /// b4 (H6-4): Z (Cell B) legitimately holds e at k + 1 by A's committed link. A `Holder` answer counts only with
        /// the proof of the epoch it claims for that lease: a bare claim of k + 2 (no proof of it: `Fresh`), its real
        /// k + 1 proof presented for k + 2, and a Resolve naming another Cell are each refused with
        /// `repl.pair_violation` and no record; `Holder{k + 1}` with its real proof is certified as (k + 1, Z).
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn h6_4_bare_holder_not_certified() {
            let f = fixture().await;
            let e = EntityId::new(400).unwrap();
            let k = 3;
            let a_to_z = handoff(e, k, f.token, f.b_token, &f.signer);
            let real = vn_repl::InboundLink::Committed(a_to_z);
            let foreign = cm_resolve(e, k + 2, f.token, 5);
            let fetch = fetch_of(e, Some((k, A)), None);
            let bad = [
                (
                    "a bare claim of k + 2",
                    holder(k + 2, vn_repl::InboundLink::Fresh),
                ),
                ("its k + 1 proof for k + 2", holder(k + 2, real)),
                (
                    "a Resolve for another Cell",
                    holder(k + 2, vn_repl::InboundLink::Resolve(foreign)),
                ),
            ];
            for (i, (what, z_answers)) in bad.into_iter().enumerate() {
                let answers = HashMap::from([
                    (f.node, (AnswerKind::Moved { link: a_to_z }, f.token)),
                    (f.other, (z_answers, f.b_token)),
                ]);
                let (r, _) = walk_scripted(&f, &fetch, answers).await;
                assert_eq!(r, Err(FetchError::BadLink), "{what}: certified");
                assert_eq!(
                    f.cmb.stats.walk_refused.load(Ordering::Relaxed),
                    i as u64 + 1,
                    "{what}: no repl.pair_violation"
                );
            }
            let answers = HashMap::from([
                (f.node, (AnswerKind::Moved { link: a_to_z }, f.token)),
                (f.other, (holder(k + 1, real), f.b_token)),
            ]);
            let (r, links) = walk_scripted(&f, &fetch, answers).await;
            let body = r.expect("the proven holder is certified");
            assert_eq!(
                (body.epoch, body.holder),
                (AuthorityEpoch::new(k + 1), f.b_token)
            );
            assert!(
                links.contains(&a_to_z),
                "the verified Commit is evidence (§3.8)"
            );
            assert_eq!(f.cmb.stats.walk_refused.load(Ordering::Relaxed), 3);
        }

        /// H6-4: an ARRIVING target (its proof is the uncommitted Offer) is a holder only with that Offer's Commit: while
        /// the source is still OFFERING the record names the source at k; once the source answers `Moved` with the
        /// Commit, the target at k + 1.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn h6_4_an_arrival_counts_only_with_its_commit() {
            let f = fixture().await;
            let e = EntityId::new(401).unwrap();
            let k = 2;
            let offer = OfferHeader {
                entity: e,
                epoch: AuthorityEpoch::new(k),
                source: f.token,
                target: f.b_token,
                decision: None,
                attempt: 1,
            }
            .sign(&f.signer);
            let a_proof = vn_repl::InboundLink::Resolve(cm_resolve(e, k, f.token, 6));
            let fetch = fetch_of(e, Some((k, A)), None);
            let arriving = (holder(k + 1, vn_repl::InboundLink::Offer(offer)), f.b_token);
            let offering = AnswerKind::Offering {
                epoch: AuthorityEpoch::new(k),
                offer,
                proof: a_proof,
            };
            let (r, _) = walk_scripted(
                &f,
                &fetch,
                HashMap::from([(f.node, (offering, f.token)), (f.other, arriving.clone())]),
            )
            .await;
            let body = r.unwrap();
            assert_eq!(
                (body.epoch, body.holder),
                (AuthorityEpoch::new(k), f.token),
                "no Commit yet: the source"
            );
            // The source committed: the walk follows `Moved`, and the arrival's Offer proof is completed.
            let committed = offer.header.commit(&f.signer);
            let (r, _) = walk_scripted(
                &f,
                &fetch,
                HashMap::from([
                    (f.node, (AnswerKind::Moved { link: committed }, f.token)),
                    (f.other, arriving),
                ]),
            )
            .await;
            let body = r.unwrap();
            assert_eq!(
                (body.epoch, body.holder),
                (AuthorityEpoch::new(k + 1), f.b_token)
            );
            assert_eq!(f.cmb.stats.walk_refused.load(Ordering::Relaxed), 0);
        }

        /// b5 (H6-5): A hands e to Z (k + 1), Z hands it back (A at k + 2); A's announcement to the gateway was dropped
        /// and Z still answers `Holder{k + 1}` with its valid proof. A fetch whose claim is A's announcement gets
        /// (k + 2, A): Z's own Commit at k + 1 refutes it and the walk follows that link. Once the cell manager saw
        /// that Commit, a fetch without a claim gets no record for Z either. A Commit Z signed below the claimed epoch
        /// refutes nothing. Third case: A → Z → C with the claim from C. No answer here is a security event.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn h6_5_stale_holder_refuted() {
            let f = fixture().await;
            let e = EntityId::new(402).unwrap();
            let k = 4;
            let a_to_z = handoff(e, k, f.token, f.b_token, &f.signer);
            let z_to_a = handoff(e, k + 1, f.b_token, f.token, &f.other_signer);
            let stale = (
                holder(k + 1, vn_repl::InboundLink::Committed(a_to_z)),
                f.b_token,
            );
            let a_holds = (
                holder(k + 2, vn_repl::InboundLink::Committed(z_to_a)),
                f.token,
            );
            let answers = || HashMap::from([(f.other, stale.clone()), (f.node, a_holds.clone())]);
            let claim = vn_repl::AuthorityClaim {
                holder: f.token,
                epoch: AuthorityEpoch::new(k + 2),
                link: vn_repl::AuthorityLink::Committed(z_to_a),
            };
            let (r, links) =
                walk_scripted(&f, &fetch_of(e, Some((k + 1, B)), Some(claim)), answers()).await;
            let body = r.unwrap();
            assert_eq!(
                (body.epoch, body.holder),
                (AuthorityEpoch::new(k + 2), f.token)
            );
            // The handler feeds the walk's verified Commits to the index; then a claim-less fetch is not fooled.
            f.cmb
                .observe_links(links.into_iter().map(vn_repl::Artefact::Commit).collect());
            let (r, _) = walk_scripted(&f, &fetch_of(e, Some((k + 1, B)), None), answers()).await;
            let body = r.unwrap();
            assert_eq!(
                (body.epoch, body.holder),
                (AuthorityEpoch::new(k + 2), f.token),
                "the stale holder is not certified once its own Commit was seen"
            );
            // A Commit Z signed **below** the claimed epoch refutes nothing (Z got the entity back since).
            let e2 = EntityId::new(403).unwrap();
            let old = handoff(e2, k, f.b_token, f.token, &f.other_signer);
            let back = handoff(e2, k + 1, f.token, f.b_token, &f.signer);
            let claim2 = vn_repl::AuthorityClaim {
                holder: f.token,
                epoch: AuthorityEpoch::new(k + 1),
                link: vn_repl::AuthorityLink::Committed(old),
            };
            let (r, _) = walk_scripted(
                &f,
                &fetch_of(e2, Some((k + 1, A)), Some(claim2)),
                HashMap::from([
                    (f.node, (AnswerKind::Moved { link: back }, f.token)),
                    (
                        f.other,
                        (
                            holder(k + 2, vn_repl::InboundLink::Committed(back)),
                            f.b_token,
                        ),
                    ),
                ]),
            )
            .await;
            let body = r.unwrap();
            assert_eq!(
                (body.epoch, body.holder),
                (AuthorityEpoch::new(k + 2), f.b_token)
            );

            // Third case: Cell C on a third node; A → Z (k), Z → C (k + 1); Z answers a stale Holder{k + 1}; the claim
            // is C's announcement.
            const C: CellId = CellId::new(3);
            let third = f
                .cmb
                .cm
                .enroll_node(RoleSet::single(Role::CellWorker))
                .await
                .unwrap();
            f.cmb.cm.define_cell(def(C)).await.unwrap();
            f.cmb.cm.heartbeat(third, 1).unwrap();
            let c_token = f.cmb.grant(C, third, GrantMode::Fresh).await.unwrap();
            let third_signer = Ed25519Signer::from_secret(third, [4; 32]);
            assert!(f.cmb.bus.peer_keys().insert(third, third_signer.public()));
            let e3 = EntityId::new(404).unwrap();
            let a_to_z3 = handoff(e3, k, f.token, f.b_token, &f.signer);
            let z_to_c = handoff(e3, k + 1, f.b_token, c_token, &f.other_signer);
            let claim3 = vn_repl::AuthorityClaim {
                holder: c_token,
                epoch: AuthorityEpoch::new(k + 2),
                link: vn_repl::AuthorityLink::Committed(z_to_c),
            };
            let (r, _) = walk_scripted(
                &f,
                &fetch_of(e3, Some((k, A)), Some(claim3)),
                HashMap::from([
                    (f.node, (AnswerKind::Moved { link: a_to_z3 }, f.token)),
                    (
                        f.other,
                        (
                            holder(k + 1, vn_repl::InboundLink::Committed(a_to_z3)),
                            f.b_token,
                        ),
                    ),
                    (
                        third,
                        (
                            holder(k + 2, vn_repl::InboundLink::Committed(z_to_c)),
                            c_token,
                        ),
                    ),
                ]),
            )
            .await;
            let body = r.unwrap();
            assert_eq!(
                (body.epoch, body.holder),
                (AuthorityEpoch::new(k + 2), c_token)
            );
            assert_eq!(
                f.cmb.stats.walk_refused.load(Ordering::Relaxed),
                0,
                "a stale holder is no security event"
            );
        }

        /// ADR-0003 rev 4.4 (CA-rulings wave 8):
        /// (1) `grant(Recover)` refuses to re-grant a fenced Cell before the store acknowledged `Fence`
        ///     (`CheckpointLatest { fenced: true }`), and succeeds once it is acknowledged;
        /// (2) `fence_live_cell` enforces the ≥ 6 s (`REASSIGN_AFTER`) floor from the commit instant before
        ///     re-granting to another holder.
        #[tokio::test]
        async fn rev44_live_holder_fence_enforces_store_fence_ack_and_6s_regrant_floor() {
            let clock = Arc::new(crate::session::ManualClock::new(vn_types::UnixMillis::new(
                1_700_000_000_000,
            )));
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
                    clock.clone(),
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
            cmb.set_store(NodeId::new(99));

            // Fence live holder of Cell A via `fence_live_cell`.
            cmb.cm.fence_live_cell(token).await.unwrap();

            // (1) Without a store Fence ack, grant(Recover) is refused.
            assert!(
                matches!(
                    cmb.grant(A, other, GrantMode::Recover).await,
                    Err(CmError::Refused(crate::state::Refusal::Invalid))
                ),
                "grant(Recover) must fail before the store acknowledges Fence"
            );

            // (2) Once the store Fence ack is recorded, the 6 s live-holder floor still blocks immediate re-grant.
            cmb.st().store_fenced.insert((A, token.lease_epoch));
            assert!(
                matches!(
                    cmb.grant(A, other, GrantMode::Recover).await,
                    Err(CmError::NotYetReassignable { wait }) if wait > Duration::from_secs(4)
                ),
                "grant(Recover) must wait ≥ 6 s after a live-holder fence commits"
            );

            // Advance the cell manager's clock past REASSIGN_AFTER (6 s): grant now succeeds with raised continuity.
            clock.advance(crate::session::REASSIGN_AFTER);
            cmb.cm.heartbeat(other, 2).unwrap();
            let next = cmb.grant(A, other, GrantMode::Recover).await.unwrap();
            assert_eq!(next.lease_epoch.get(), token.lease_epoch.get() + 1);
            let lease = cmb.cm.read(|s| s.cell(A).copied()).unwrap();
            assert_eq!(lease.continuity_epoch, next.lease_epoch);
        }
    }

    #[test]
    fn positions_add_the_phase() {
        assert_eq!(node_position_us(Tick::new(30), 250), 1_000_250);
    }
}
