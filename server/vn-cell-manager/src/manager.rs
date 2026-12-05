// SPDX-License-Identifier: MIT OR Apache-2.0
//! The cell-manager runtime: a one-voter openraft ConsensusLog (contracts §3.2 "consensus from M1") and the API the
//! bus handlers call (heartbeats, lease grants and fences, id blocks, partition map, Resolve, cold start).
//!
//! **Restarts (ADR-0003 §D13 "`cm` loss").** With one voter, nodes self-fence 4 s after their last acknowledged
//! heartbeat; the supervisor restarts the cell manager; the log replays; every held lease is fenced
//! (`FenceAll`) and holders whose fenced Cell state is intact are re-granted at lease_epoch + 1 without
//! rehydration ([`CellManager::regrant_after_restart`], A4). Other holders get a Cell only ≥ 6 s after the
//! restart. Ids and epochs continue from the replayed high-water marks.
//!
//! **Growth (M3).** [`CellManager::add_learner`] and [`CellManager::change_membership`] are plumbed through to
//! openraft; with the M1 single-voter network a learner is never reached.
//! TODO(M3): bus-backed Raft network, `transfer_leader`, `vn cluster voters add|remove` (ADR-0003 §D3).
//! The bus side (A4 sweep, `AuthorityFetch` chain walk, map publication, heartbeats, id-block notices) is
//! [`crate::bus`]; the B8 clock checks are [`crate::clocks`] (fed by [`CellManager::observe_clock`]).
//! TODO(M2): fenced leases P4 (`leases.acquire`, active Space, linearizable checks; contracts §5.3, ADR-0003 §D5).
//! TODO(M4): layer placer, layer table and the PlaceDecision stream (contracts L3; ADR-0003 §D5).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use openraft::type_config::async_runtime::WatchReceiver;
use openraft::{BasicNode, Config, Raft, ReadPolicy, SnapshotPolicy};
use tokio::sync::watch;
use vn_types::{
    AuthorityEpoch, CellId, CellLeaseToken, EntityId, EntityIdBlock, LeaseEpoch, NodeId, Role,
    RoleSet, Tick, WorldId,
};

use vn_types::time::{ClusterClock, ClusterEpoch, EpochError, HostSample, Timeline};

use crate::clocks::{ClockBook, ClockVerdict};
use crate::cold_start::{self, Candidate, ColdStartPlan, EntityDecision};
use crate::partition_map::{PartitionMap, SharedMap};
use crate::resolve::{DecisionSigner, Resolve, SignedResolve, VerifiedClaim, arbitrate};
use crate::security;
use crate::session::{Clock, HeartbeatError, NodeSessions, REASSIGN_AFTER};
use crate::state::{
    CellDef, CellLease, CmCommand, CmMarks, CmResponse, ConsensusState, DecisionKind,
    DecisionRecord, Floors, LeaseState, Refusal, WorldInfo,
};
use crate::storage::network::SingleVoterNetwork;
use crate::storage::{
    DataLayout, DurablePolicy, Engine, EngineOptions, EngineReleaseGuard, GroupCommitConfig,
    LogStore, LogWriter, RedbEngine, SmStore, StorageError, TagKey,
};

openraft::declare_raft_types!(
    /// Raft types of the ConsensusLog.
    pub CmConfig: D = CmCommand, R = CmResponse, Node = BasicNode
);

/// Raft group id of the ConsensusLog in `data/raft/log.redb` ("CM").
pub const CONSENSUS_GROUP: u64 = 0x434d_0001;
/// Default keyed-service partition count P (contracts §5.4 `[INVENTED]` 1024).
pub const DEFAULT_SERVICE_PARTITIONS: u16 = 1024;
/// How far ahead of the cluster timeline the logged clock mark is kept `[INVENTED]` (W3code-1): a restarted world
/// resumes at the mark, so its ticks never repeat; one log append per [`CLOCK_MARK_LEAD`] / 2.
pub const CLOCK_MARK_LEAD: Duration = Duration::from_secs(60);
/// The logged mark is renewed once the timeline comes closer to it than this (half of [`CLOCK_MARK_LEAD`]).
pub const CLOCK_MARK_RENEW: Duration = Duration::from_secs(30);
/// Least lead of the committed clock mark (the horizon) over the timeline for a lease renewal (ADR-0012 D5)
/// `[INVENTED]`: a cell manager whose log stops committing marks stops renewing this long before the horizon, so
/// every holder self-fences (4 s + the 0.9 s answer timeout + one tick) before any process is HELD there.
pub const MIN_HORIZON_LEAD: Duration = Duration::from_secs(10);

/// Errors of the cell manager API.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CmError {
    /// Storage failed (fail-stop, ADR-0008 §D2).
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The Raft group failed or is shutting down.
    #[error("raft: {0}")]
    Raft(String),
    /// The state machine refused the command.
    #[error("refused: {0}")]
    Refused(Refusal),
    /// The heartbeat was refused.
    #[error("heartbeat refused: {0}")]
    Heartbeat(HeartbeatError),
    /// The node is not live (no acknowledged heartbeat within the TTL).
    #[error("node {0:?} has no live session")]
    NotLive(NodeId),
    /// The previous holder may still act; reassignment is allowed in `wait`.
    #[error("previous holder may still act; retry in {wait:?}")]
    NotYetReassignable {
        /// Time until reassignment is allowed.
        wait: Duration,
    },
    /// The fencing token is not current.
    #[error("fenced: {0:?} is not the current lease")]
    Fenced(CellLeaseToken),
    /// The data directory belongs to another world.
    #[error("data directory belongs to world {found:?}, not {expected:?}")]
    WorldMismatch {
        /// World in the log.
        found: WorldId,
        /// World requested.
        expected: WorldId,
    },
    /// The node's clock drifts beyond B8's bound: it is refused new leases.
    #[error("node {0:?} clock drifts beyond the B8 bound")]
    ClockDrift(NodeId),
    /// A cluster epoch cannot be published or adopted (W3code-1).
    #[error("cluster epoch: {0}")]
    Epoch(EpochError),
    /// The committed clock mark (the horizon) leads the timeline by less than [`MIN_HORIZON_LEAD`]: leases are not
    /// renewed (ADR-0012 D5; the ConsensusLog is not committing marks).
    #[error("horizon {lead_ms} ms ahead, below the renewal lead: leases not renewed")]
    HorizonNear {
        /// The horizon's lead over the timeline (0 at or beyond it).
        lead_ms: u64,
    },
    /// An unexpected response.
    #[error("unexpected consensus response {0:?}")]
    Unexpected(CmResponse),
}

fn raft_err(e: impl std::fmt::Display) -> CmError {
    CmError::Raft(e.to_string())
}

/// Options of a cell manager.
#[derive(Debug, Clone, Copy)]
pub struct CellManagerOptions {
    /// This voter's Raft node id.
    pub raft_node: u64,
    /// The world (checked against the log on every start).
    pub world: WorldId,
    /// Keyed-service partitions P (used at first start only).
    pub service_partitions: u16,
    /// Engine options.
    pub engine: EngineOptions,
    /// Durable-point policy of the state machine.
    pub durable: DurablePolicy,
    /// The supervisor's hand-back on a cell-manager restart (ADR-0012 D4, F2): the epoch the live children run on,
    /// with a host sample in this cell manager's [`Clock`] domain. Adopted inside [`CellManager::open`] before anything
    /// reads or logs a tick (so `FenceAll` is logged on the adopted timeline), unless it puts the timeline below the
    /// log's mark minus [`CLOCK_MARK_LEAD`] (another boot's or world's epoch).
    pub handback: Option<(ClusterEpoch, HostSample)>,
}

impl CellManagerOptions {
    /// Defaults for `world`: voter 1, P = 1024.
    pub fn new(world: WorldId) -> Self {
        Self {
            raft_node: 1,
            world,
            service_partitions: DEFAULT_SERVICE_PARTITIONS,
            engine: EngineOptions::default(),
            durable: DurablePolicy::default(),
            handback: None,
        }
    }
}

/// A heartbeat acknowledgement: renews every lease listed (§5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatAck {
    /// The node.
    pub node: NodeId,
    /// The acknowledged sequence number.
    pub seq: u64,
    /// Cell leases the node holds now (anything missing is fenced).
    pub cells: Vec<CellLeaseToken>,
    /// Partition leases the node holds now.
    pub partitions: Vec<(u16, LeaseEpoch)>,
    /// Partition map version.
    pub map_version: u64,
}

/// One authority partition's journal: `(sequence number, record bytes)` in log order ([`CellManager::fence_journal`]).
pub type FenceJournal = Vec<(u64, Vec<u8>)>;

/// The cell manager's part of a backup ([`CellManager::backup_image`]; ADR-0008 §D6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmImage {
    /// The consensus state's logical stream.
    pub state: Vec<u8>,
    /// The cluster tick it was taken at.
    pub tick: Tick,
    /// Its id high-water marks and epoch maxima.
    pub marks: CmMarks,
}

/// What [`CellManager::restore_image`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CmRestoreReport {
    /// Cells restored fenced (recovered from the store at the next start).
    pub fenced: usize,
    /// Cells restored vacant (never granted before the cut).
    pub vacant: usize,
    /// EntityId block grants re-recorded.
    pub id_grants: usize,
    /// Resolve decisions re-recorded.
    pub decisions: usize,
    /// Fenced-lease journal records re-recorded (P4: live leases and cooldowns survive a restore; every epoch minted
    /// after it exceeds the restored ones, because the floor lies above every authority partition epoch).
    pub fence_records: usize,
    /// The restore floors now in force.
    pub floors: Floors,
    /// The tick the cluster timeline resumes beyond.
    pub resume: Tick,
}

impl CmMarks {
    /// The restore floors strictly above these marks (each counter's next value): what [`CellManager::restore_image`]
    /// takes, built from the advanced marks of a restore.
    pub fn floors_above(self) -> Floors {
        Floors {
            entity_block: self.entity_id_block.saturating_add(1),
            decision: self.decision_id.saturating_add(1),
            node: self.node_id.saturating_add(1),
            lease_epoch: self.lease_epoch.saturating_add(1),
        }
    }
}

/// What [`CellManager::commit_cold_start`] produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColdStartOutcome {
    /// Signed Resolves, one per entity that needs one, to deliver to the winners.
    pub resolves: Vec<SignedResolve>,
    /// Entities whose winner holds no lease now (the plan must be redone after placement).
    pub unplaced: Vec<(EntityId, CellId)>,
}

fn raft_config() -> Result<Arc<Config>, CmError> {
    let cfg = Config {
        cluster_name: "vn-consensus".to_owned(),
        heartbeat_interval: 100,
        election_timeout_min: 300,
        election_timeout_max: 600,
        snapshot_policy: SnapshotPolicy::LogsSinceLast(4096),
        max_in_snapshot_log_to_keep: 256,
        ..Config::default()
    };
    cfg.validate().map(Arc::new).map_err(raft_err)
}

/// The cell manager.
pub struct CellManager {
    raft: Raft<CmConfig, SmStore<CmConfig, ConsensusState>>,
    sm: SmStore<CmConfig, ConsensusState>,
    sessions: Mutex<NodeSessions>,
    clock: Arc<dyn Clock>,
    signer: DecisionSigner,
    map_rx: watch::Receiver<SharedMap>,
    raft_node: u64,
    clocks: Mutex<ClockBook>,
    /// The cluster timeline (W3code-1): local monotonic time, resumed at the logged clock mark on a restart or the
    /// supervisor's hand-back adopted at open ([`CellManagerOptions::handback`]); clamped below the committed mark
    /// (ADR-0012 D5). Never the wall clock.
    timeline: ClusterClock,
    /// ADR-0003 §D3 rev 4.4 ("A fence of a live holder"): Cells whose lease ended as a forced fence of a live
    /// holder (`fence_live_cell`): `(fenced_lease_epoch, committed_at)`. Re-grant waits ≥ `REASSIGN_AFTER` (6 s)
    /// after the end commits.
    live_fenced: Mutex<BTreeMap<CellId, (LeaseEpoch, Instant)>>,
    /// Waits for our engine handles to close at shutdown.
    engines: EngineReleaseGuard,
}

impl std::fmt::Debug for CellManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CellManager")
            .field("raft_node", &self.raft_node)
            .finish_non_exhaustive()
    }
}

impl CellManager {
    /// Opens the cell manager in `layout` (`data/raft/log.redb`, `data/raft/sm.redb`).
    pub async fn open(
        layout: &DataLayout,
        tag_key: TagKey,
        signer: DecisionSigner,
        options: CellManagerOptions,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CmError> {
        layout
            .create_dirs()
            .map_err(|e| CmError::Storage(StorageError::Io(e)))?;
        let log: Arc<dyn Engine> = Arc::new(RedbEngine::open(&layout.raft_log(), options.engine)?);
        let sm: Arc<dyn Engine> = Arc::new(RedbEngine::open(&layout.raft_sm(), options.engine)?);
        Self::open_engines(log, sm, tag_key, signer, options, clock).await
    }

    /// Opens the cell manager over given engines using the bus-backed OpenRaft v2 transport (M3 WP-2 / M4 HA).
    #[allow(clippy::too_many_arguments)]
    pub async fn open_engines_on_bus(
        log_engine: Arc<dyn Engine>,
        sm_engine: Arc<dyn Engine>,
        tag_key: TagKey,
        signer: DecisionSigner,
        options: CellManagerOptions,
        clock: Arc<dyn Clock>,
        bus: vn_bus::Bus,
        bootstrap_single: bool,
    ) -> Result<Self, CmError> {
        let mut engines = EngineReleaseGuard::default();
        engines.track(&log_engine);
        engines.track(&sm_engine);
        let (tx, map_rx) = watch::channel(Arc::new(PartitionMap::default()));
        let sm = SmStore::open(
            sm_engine,
            CONSENSUS_GROUP,
            tag_key.clone(),
            ConsensusState::with_publisher(tx),
            options.durable,
        )?;
        let writer = LogWriter::spawn(log_engine, GroupCommitConfig::default());
        let log = LogStore::<CmConfig>::with_writer(writer, CONSENSUS_GROUP, tag_key);
        let net = crate::storage::BusRaftNetworkFactory::new(
            bus,
            vn_bus::msg::RaftGroupKind::ConsensusLog,
            0,
        );
        let raft = Raft::new(options.raft_node, raft_config()?, net, log, sm.clone())
            .await
            .map_err(raft_err)?;
        if bootstrap_single {
            if !raft.is_initialized().await.map_err(raft_err)? {
                let mut members = BTreeMap::new();
                members.insert(options.raft_node, BasicNode::new("cluster"));
                raft.initialize(members).await.map_err(raft_err)?;
            }
            let wait = raft.wait(Some(Duration::from_secs(10)));
            wait.current_leader(options.raft_node, "consensus leader")
                .await
                .map_err(raft_err)?;
            let last = raft.metrics().borrow_watched().last_log_index;
            wait.applied_index_at_least(last, "consensus replay")
                .await
                .map_err(raft_err)?;
        }
        let resume = sm.read(|s| match s.world() {
            None => Duration::ZERO,
            Some(_) if s.clock_mark() > Tick::ZERO => s.max_logged_tick().start_offset(),
            Some(w) => s
                .max_logged_tick()
                .start_offset()
                .max(clock.wall().saturating_since(w.t0)),
        });
        let timeline = ClusterClock::new(Timeline::new(clock.now(), resume));
        let committed_mark = sm.read(ConsensusState::clock_mark);
        timeline.observe_horizon(committed_mark);
        let cm = Self {
            raft,
            sm,
            sessions: Mutex::new(NodeSessions::new(clock.now())),
            clock,
            signer,
            map_rx,
            raft_node: options.raft_node,
            clocks: Mutex::new(ClockBook::new()),
            timeline,
            live_fenced: Mutex::new(BTreeMap::new()),
            engines,
        };
        if bootstrap_single {
            if cm.sm.read(ConsensusState::world).is_none() {
                let t0 = cm.clock.wall();
                cm.propose(CmCommand::InitWorld {
                    world: options.world,
                    t0,
                    service_partitions: options.service_partitions,
                })
                .await?;
                cm.timeline.rebase(cm.clock.now(), Duration::ZERO);
            }
            cm.maintain_clock_mark().await?;
        }
        Ok(cm)
    }

    /// Underlying OpenRaft handle for registering with [`crate::storage::RaftBusDispatcher`].
    pub fn raft_handle(&self) -> Raft<CmConfig, SmStore<CmConfig, ConsensusState>> {
        self.raft.clone()
    }

    /// Current ConsensusLog Raft leader, if elected.
    pub async fn current_leader(&self) -> Option<u64> {
        self.raft.current_leader().await
    }

    /// Opens the cell manager over given engines (tests, fault injection).
    pub async fn open_engines(
        log_engine: Arc<dyn Engine>,
        sm_engine: Arc<dyn Engine>,
        tag_key: TagKey,
        signer: DecisionSigner,
        options: CellManagerOptions,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CmError> {
        let mut engines = EngineReleaseGuard::default();
        engines.track(&log_engine);
        engines.track(&sm_engine);
        let (tx, map_rx) = watch::channel(Arc::new(PartitionMap::default()));
        let sm = SmStore::open(
            sm_engine,
            CONSENSUS_GROUP,
            tag_key.clone(),
            ConsensusState::with_publisher(tx),
            options.durable,
        )?;
        // The ConsensusLog's appends go through the group-commit writer like the store's (one code path, §D2).
        let writer = LogWriter::spawn(log_engine, GroupCommitConfig::default());
        let log = LogStore::<CmConfig>::with_writer(writer, CONSENSUS_GROUP, tag_key);
        let raft = Raft::new(
            options.raft_node,
            raft_config()?,
            SingleVoterNetwork,
            log,
            sm.clone(),
        )
        .await
        .map_err(raft_err)?;
        if !raft.is_initialized().await.map_err(raft_err)? {
            let mut members = BTreeMap::new();
            members.insert(options.raft_node, BasicNode::new("local"));
            raft.initialize(members).await.map_err(raft_err)?;
            tracing::info!(
                node = options.raft_node,
                "ConsensusLog initialized with one voter"
            );
        }
        let wait = raft.wait(Some(Duration::from_secs(10)));
        wait.current_leader(options.raft_node, "consensus leader")
            .await
            .map_err(raft_err)?;
        let last = raft.metrics().borrow_watched().last_log_index;
        wait.applied_index_at_least(last, "consensus replay")
            .await
            .map_err(raft_err)?;

        // The cluster timeline (W3code-1): a new world starts at 0; a restarted one resumes at its logged clock mark,
        // which lies beyond every tick any process issued before (never at `wall − t0`, which the wall clock's steps
        // move). A log from before clock marks resumes once at the largest logged tick or `wall − t0`.
        let resume = sm.read(|s| match s.world() {
            None => Duration::ZERO,
            // The mark, or a logged tick beyond it.
            Some(_) if s.clock_mark() > Tick::ZERO => s.max_logged_tick().start_offset(),
            Some(w) => s
                .max_logged_tick()
                .start_offset()
                .max(clock.wall().saturating_since(w.t0)),
        });
        let timeline = ClusterClock::new(Timeline::new(clock.now(), resume));
        let committed_mark = sm.read(ConsensusState::clock_mark);
        let adopt_floor = committed_mark
            .start_offset()
            .saturating_sub(CLOCK_MARK_LEAD);
        // F2 (ADR-0012 D4): the supervisor's hand-back is adopted here, before anything reads or logs a tick, so
        // `FenceAll` and every later record carry ticks on the timeline the live children run on.
        if let Some((epoch, sample)) = options.handback {
            let existing = sm.read(|s| s.world().map(|w| w.world));
            let world = epoch.world_at(sample.mono_ns);
            if existing != Some(options.world) {
                tracing::warn!(
                    ?epoch,
                    "cluster epoch hand-back ignored: no running world in this log"
                );
            } else if world < adopt_floor {
                tracing::warn!(
                    ?epoch,
                    handed_back_ms = u64::try_from(world.as_millis()).unwrap_or(u64::MAX),
                    floor_ms = u64::try_from(adopt_floor.as_millis()).unwrap_or(u64::MAX),
                    "cluster epoch hand-back refused (another boot or world); the timeline resumes from the log"
                );
            } else {
                timeline.rebase(sample.instant, world);
                tracing::info!(
                    ?epoch,
                    tick = Tick::from_elapsed(world).get(),
                    "cell manager adopted the running cluster's epoch"
                );
            }
        }
        // D5: no tick at or beyond the committed mark is ever read (HELD there until a later mark commits).
        timeline.observe_horizon(committed_mark);
        let cm = Self {
            raft,
            sm,
            sessions: Mutex::new(NodeSessions::new(clock.now())),
            clocks: Mutex::new(ClockBook::new()),
            timeline,
            live_fenced: Mutex::new(BTreeMap::new()),
            clock,
            signer,
            map_rx,
            raft_node: options.raft_node,
            engines,
        };
        let restarted = match cm.sm.read(ConsensusState::world) {
            None => {
                // t0 is the world's creation time, for display; ticks never derive from it.
                let t0 = cm.clock.wall();
                cm.propose(CmCommand::InitWorld {
                    world: options.world,
                    t0,
                    service_partitions: options.service_partitions,
                })
                .await?;
                // Tick 0 starts when t0 is logged (nothing ticked on this timeline yet), so a new world's ticks read
                // `(t − t0) × 30` until the wall clock first steps; from then on only the timeline counts.
                cm.timeline.rebase(cm.clock.now(), Duration::ZERO);
                tracing::info!(
                    world = options.world.get(),
                    t0 = t0.get(),
                    "world initialized in the ConsensusLog"
                );
                false
            }
            Some(w) if w.world != options.world => {
                return Err(CmError::WorldMismatch {
                    found: w.world,
                    expected: options.world,
                });
            }
            Some(_) => true,
        };
        // The mark is logged before anything ticks on this timeline (it also lifts the horizon above the resumed
        // timeline, which starts at the old mark).
        cm.maintain_clock_mark().await?;
        if restarted {
            tracing::info!(
                tick = cm.now_tick().get(),
                horizon = cm.horizon().get(),
                "cell manager restarted: the cluster timeline continues (hand-back) or resumes at the clock mark"
            );
        }
        // A restart: fence every lease still held (ADR-0003 §D13).
        if restarted
            && cm.sm.read(|s| {
                let parts = s.world().map_or(0, |w| w.service_partitions);
                s.cells().any(|(_, l)| l.state.is_held())
                    || (0..parts).any(|p| s.partition(p).is_some_and(|l| l.state.is_held()))
            })
        {
            let fenced = cm.fence_all().await?;
            tracing::warn!(
                cells = fenced.0,
                partitions = fenced.1,
                "cell manager restarted: held leases fenced"
            );
        }
        Ok(cm)
    }

    fn sessions(&self) -> MutexGuard<'_, NodeSessions> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn propose(&self, cmd: CmCommand) -> Result<CmResponse, CmError> {
        let resp = self.raft.client_write(cmd).await.map_err(raft_err)?;
        self.await_published().await;
        match resp.data {
            CmResponse::Refused(why) => Err(CmError::Refused(why)),
            other => Ok(other),
        }
    }

    /// Waits until the published partition map has caught up with the applied state: the state machine answers a
    /// command before it publishes (vn-storage calls `after_apply` after the responses), so without this a caller
    /// could read the map from before its own command (seen as a flake of `leases.rs::partition_map_is_published_and_
    /// its_version_never_goes_back` after a restart's `FenceAll`). Bounded: at most 1 s.
    async fn await_published(&self) {
        let want = self.sm.read(ConsensusState::map_version);
        let mut rx = self.map_rx.clone();
        let wait = async {
            while rx.borrow().version < want {
                if rx.changed().await.is_err() {
                    return;
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(1), wait).await;
    }

    /// The world clock origin and identity.
    pub fn world(&self) -> Option<WorldInfo> {
        self.sm.read(ConsensusState::world)
    }

    /// The current tick on the cluster timeline (W3code-1: local monotonic time from the logged clock mark or the
    /// adopted epoch; never the wall clock).
    pub fn now_tick(&self) -> Tick {
        self.timeline.tick_at(self.clock.now())
    }

    /// Local monotonic time on this cell manager's clock (lease TTLs of the fenced-lease authority, P4).
    pub fn mono_now(&self) -> Instant {
        self.clock.now()
    }

    /// The cell manager's position on the world timeline (`t − t0`, µs) at local instant `at` (B8 reference).
    pub fn world_us(&self, at: Instant) -> i64 {
        self.timeline.world_us(at)
    }

    /// The cluster clock (a `Copy` handle to this cell manager's timeline): the one-process layout runs every role on
    /// it, so they all read the same tick.
    pub fn cluster_clock(&self) -> ClusterClock {
        self.timeline
    }

    /// The epoch to publish to children (W3code-1), from one reading of the host's shared monotonic clock taken at
    /// `sample.instant` (in this cell manager's [`Clock`] domain). The cell manager re-bases itself on the published
    /// epoch (its origin is rounded to whole milliseconds, which moves this timeline forward by under 1 ms), so it
    /// reads exactly what its children read.
    pub fn publish_epoch(&self, sample: HostSample) -> Result<ClusterEpoch, CmError> {
        let epoch = self.timeline.epoch(sample).map_err(CmError::Epoch)?;
        self.timeline
            .rebase(sample.instant, epoch.world_at(sample.mono_ns));
        Ok(epoch)
    }

    /// Keeps the logged clock mark at least [`CLOCK_MARK_RENEW`] ahead of the timeline (W3code-1): proposes a new mark
    /// [`CLOCK_MARK_LEAD`] ahead of the raw timeline when the old one comes closer. Called at open and periodically by
    /// the bus endpoint (one log append per 30 s). The committed mark is this cell manager's horizon (ADR-0012 D5): its
    /// own tick reads are clamped below it, and heartbeat answers carry it to every node.
    pub async fn maintain_clock_mark(&self) -> Result<(), CmError> {
        let committed = self.sm.read(ConsensusState::clock_mark);
        self.timeline.observe_horizon(committed);
        // The raw timeline (not the clamped tick): a cell manager HELD at an old mark catches up in one append.
        let now = self.timeline.world_at(self.clock.now());
        if committed.start_offset() >= now.saturating_add(CLOCK_MARK_RENEW) {
            return Ok(());
        }
        let tick = Tick::from_elapsed(now.saturating_add(CLOCK_MARK_LEAD));
        self.propose(CmCommand::ClockMark { tick }).await?;
        let committed = self.sm.read(ConsensusState::clock_mark);
        if self.timeline.observe_horizon(committed) {
            tracing::debug!(
                mark = committed.get(),
                "cluster clock mark committed: horizon raised"
            );
        }
        Ok(())
    }

    /// The horizon (ADR-0012 D5): the committed clock mark. No process reads or stamps a tick at or beyond it.
    pub fn horizon(&self) -> Tick {
        self.sm.read(ConsensusState::clock_mark)
    }

    /// How far the horizon leads the raw timeline now (zero at or beyond it).
    pub fn horizon_lead(&self) -> Duration {
        let now = self.timeline.world_at(self.clock.now());
        self.horizon().start_offset().saturating_sub(now)
    }

    /// The cell manager's part of a backup (ADR-0008 §D6): the consensus state's logical stream, read under one read
    /// lock (an exact image), the cluster tick it was taken at (the cut skew against the store's image is measured on
    /// the cluster timeline) and its id high-water marks and epoch maxima.
    pub fn backup_image(&self) -> Result<CmImage, CmError> {
        use vn_storage::StateMachineCore;
        let tick = self.now_tick();
        let (state, marks) = self.sm.read(|s| {
            (
                <ConsensusState as StateMachineCore<CmConfig>>::encode_state(s),
                s.backup_marks(),
            )
        });
        Ok(CmImage {
            state: state?,
            tick,
            marks,
        })
    }

    /// Restores a backup's cell-manager image into this cell manager, which must be freshly initialised for the
    /// same world (`vn restore` into a new data directory; ADR-0008 §D6). `floors` are the advanced restore floors
    /// (the store's `advance_for_restore` marks): every id and lease epoch issued from now on is above anything
    /// issued before the restore, also after the cut. Every Cell of the image comes back fenced at its lease epoch
    /// (no holder), so the next start sweeps it and grants it in Recover mode from the restored checkpoints; Cells
    /// that were never granted come back vacant. EntityId block grants and Resolve decisions are re-recorded below the
    /// floors (restored checkpoints cite them); nodes and leases' holders are not restored (every node enrolls
    /// again above the NodeId floor). The cluster timeline resumes beyond `resume` (the larger of the image's and the
    /// store cut's ticks). The image is untrusted input: decoded with the bounded decoders and checked against this
    /// world.
    pub async fn restore_image(
        &self,
        image: &[u8],
        floors: Floors,
        resume: Tick,
    ) -> Result<CmRestoreReport, CmError> {
        use vn_storage::StateMachineCore;
        let mut restored = ConsensusState::new();
        <ConsensusState as StateMachineCore<CmConfig>>::restore_state(&mut restored, image)?;
        let (Some(info), Some(here)) = (restored.world(), self.world()) else {
            return Err(CmError::Refused(Refusal::NotInitialized));
        };
        if info.world != here.world {
            return Err(CmError::WorldMismatch {
                found: info.world,
                expected: here.world,
            });
        }
        let fresh = self.sm.read(|s| {
            s.cells().next().is_none() && s.id_grants().next().is_none() && s.last_decision() == 0
        });
        if !fresh {
            return Err(CmError::Refused(Refusal::AlreadyInitialized));
        }
        self.propose(CmCommand::AdvanceFloors { floors }).await?;
        let resume = resume.max(restored.max_logged_tick());
        self.propose(CmCommand::ClockMark { tick: resume }).await?;
        let tick = self.now_tick();
        let mut report = CmRestoreReport::default();
        let cells: Vec<CellLease> = restored.cells().map(|(_, l)| *l).collect();
        for l in cells {
            if l.state == LeaseState::Vacant && l.lease_epoch == LeaseEpoch::ZERO {
                self.propose(CmCommand::DefineCell { def: l.def }).await?;
                report.vacant = report.vacant.saturating_add(1);
            } else {
                self.propose(CmCommand::RestoreCell {
                    def: l.def,
                    lease_epoch: l.lease_epoch,
                    tick,
                })
                .await?;
                report.fenced = report.fenced.saturating_add(1);
            }
        }
        // Restored checkpoints cite the grants and decisions recorded before the cut (C6 `Fresh` links, Resolve
        // links, A3 chains): re-record them below the floors (they never issue again).
        let grants: Vec<EntityIdBlock> = restored.id_grants().copied().collect();
        for block in grants {
            self.propose(CmCommand::RestoreIdGrant { block }).await?;
            report.id_grants = report.id_grants.saturating_add(1);
        }
        let decisions: Vec<DecisionRecord> = restored.decisions().copied().collect();
        for d in decisions {
            let DecisionKind::Resolve {
                entity,
                epoch,
                winner,
                winner_lease_epoch,
            } = d.kind;
            self.propose(CmCommand::RestoreDecision {
                id: d.id,
                tick: d.tick,
                entity,
                epoch,
                winner,
                winner_lease_epoch,
            })
            .await?;
            report.decisions = report.decisions.saturating_add(1);
        }
        let parts = restored.fence_partition_count();
        let journal: Vec<(u16, Vec<u8>)> = restored
            .fence_partitions()
            .zip(0u16..)
            .flat_map(|(p, i)| p.records().map(move |(_, r)| (i, r.to_vec())))
            .collect();
        for (partition, record) in journal {
            self.propose(CmCommand::FenceRestore {
                partitions: parts,
                partition,
                record,
            })
            .await?;
            report.fence_records = report.fence_records.saturating_add(1);
        }
        report.floors = self.read(ConsensusState::floors);
        report.resume = resume;
        tracing::warn!(
            fenced = report.fenced,
            vacant = report.vacant,
            ?floors,
            resume = resume.get(),
            "cell manager restored from a backup image: floors advanced, every Cell fenced for recovery"
        );
        Ok(report)
    }

    /// Milliseconds on a counter that only grows across restarts of this world: t0 plus the cluster timeline (seeds
    /// for ids that must increase across cell-manager restarts; never the wall clock alone, W3code-1).
    pub fn monotonic_ms(&self) -> u64 {
        let t0 = self.world().map_or(0, |w| w.t0.get());
        let world =
            u64::try_from(self.timeline.world_at(self.clock.now()).as_millis()).unwrap_or(u64::MAX);
        t0.saturating_add(world)
    }

    /// B8: records a node's reported position (its tick and sub-tick phase in µs) against this cell manager's
    /// clock. Offsets above 5 ms warn; drift above 1,000 ppm refuses the node new leases until it recovers.
    pub fn observe_clock(&self, node: NodeId, tick: Tick, phase_us: i32) -> ClockVerdict {
        let at = self.clock.now();
        let node_us = i64::try_from(tick.start_offset().as_micros())
            .unwrap_or(i64::MAX)
            .saturating_add(i64::from(phase_us));
        let cm_us = self.world_us(at);
        let v = self
            .clocks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(node, node_us, cm_us, at);
        if v.warn_offset {
            tracing::warn!(
                node = node.get(),
                offset_us = v.offset_us,
                "B8: node tick offset above 5 ms"
            );
        }
        match v.drift_changed {
            Some(true) => {
                security::event(
                    "node",
                    "clock_drift",
                    Some(node.get()),
                    &format_args!(
                        "drift {:?} ppm above 1000 ppm: new leases refused",
                        v.drift_ppm
                    ),
                );
            }
            Some(false) => {
                tracing::info!(node = node.get(), drift_ppm = ?v.drift_ppm, "B8: node clock back within bounds")
            }
            None => {}
        }
        v
    }

    /// True while `node`'s clock drifts beyond B8's bound.
    pub fn is_drifting(&self, node: NodeId) -> bool {
        self.clocks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_drifting(node)
    }

    /// The receive-side lease view of this cell manager's bus (B4): the committed lease table.
    pub fn lease_view(&self) -> crate::bus::CmLeaseView {
        crate::bus::CmLeaseView::new(self.sm.clone())
    }

    /// The decision-signing public key as raw bytes (the cm certificate's key).
    pub fn signing_public_key(&self) -> [u8; 32] {
        self.signer.public_key()
    }

    /// Signs an `AuthorityRecord` body (A3 gap answer; not logged: records answer one fetch each).
    pub fn sign_record(&self, body: vn_repl::AuthorityRecordBody) -> vn_repl::AuthorityRecord {
        self.signer.sign_record(body)
    }

    /// Reads the replicated state (leader-local read).
    pub fn read<R>(&self, f: impl FnOnce(&ConsensusState) -> R) -> R {
        self.sm.read(f)
    }

    /// The cell manager's decision-signing public key (receivers pin it).
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signer.verifying_key()
    }

    // ---- membership (exercised in M3) ------------------------------------------------------------------------

    /// Adds a learner (non-blocking; with the M1 network it is never reached).
    pub async fn add_learner(&self, id: u64, addr: &str) -> Result<(), CmError> {
        self.raft
            .add_learner(id, BasicNode::new(addr), false)
            .await
            .map(|_| ())
            .map_err(raft_err)
    }

    /// Replaces the voter set (joint consensus inside openraft).
    pub async fn change_membership(
        &self,
        voters: BTreeSet<u64>,
        retain: bool,
    ) -> Result<(), CmError> {
        self.raft
            .change_membership(voters, retain)
            .await
            .map(|_| ())
            .map_err(raft_err)
    }

    /// Current voter ids.
    pub fn voters(&self) -> BTreeSet<u64> {
        self.raft.voter_ids().collect()
    }

    // ---- nodes and sessions --------------------------------------------------------------------------------------

    /// Enrolls a node with `roles` (one trust domain) and returns its NodeId (B11).
    pub async fn enroll_node(&self, roles: RoleSet) -> Result<NodeId, CmError> {
        match self
            .propose(CmCommand::EnrollNode {
                roles,
                tick: self.now_tick(),
            })
            .await?
        {
            CmResponse::Node(n) => Ok(n),
            other => Err(CmError::Unexpected(other)),
        }
    }

    /// Deny-lists a node (child exit or revocation): its leases are fenced, its NodeId never reused.
    pub async fn deny_node(&self, node: NodeId) -> Result<(), CmError> {
        self.propose(CmCommand::DenyNode {
            node,
            tick: self.now_tick(),
        })
        .await?;
        self.sessions().remove(node);
        self.clocks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(node);
        Ok(())
    }

    /// `node`'s process exited (the supervisor's report, B11): its leases are reassignable at once, also right after
    /// this cell manager restarted (it cannot act on them any more). Call after [`CellManager::deny_node`].
    pub fn node_exited(&self, node: NodeId) {
        self.sessions().exited(node);
    }

    /// A heartbeat from `node` with sequence `seq`: renews all its leases and lists what it holds (§5.4).
    pub fn heartbeat(&self, node: NodeId, seq: u64) -> Result<HeartbeatAck, CmError> {
        let rec = self.sm.read(|s| s.node(node).copied());
        match rec {
            None => {
                security::event(
                    "node",
                    "unknown_heartbeat",
                    Some(node.get()),
                    &"heartbeat from unknown node",
                );
                return Err(CmError::Refused(Refusal::UnknownNode));
            }
            Some(r) if r.denied => {
                security::event(
                    "node",
                    "denied_heartbeat",
                    Some(node.get()),
                    &"heartbeat from deny-listed node",
                );
                return Err(CmError::Refused(Refusal::NodeDenied));
            }
            Some(_) => {}
        }
        // ADR-0012 D5: leases are renewed only while the committed mark leads the timeline by MIN_HORIZON_LEAD, so a
        // cell manager whose log stops committing marks lets every holder self-fence before anyone reaches the mark.
        let lead = self.horizon_lead();
        if lead < MIN_HORIZON_LEAD {
            return Err(CmError::HorizonNear {
                lead_ms: u64::try_from(lead.as_millis()).unwrap_or(u64::MAX),
            });
        }
        self.sessions()
            .heartbeat(node, seq, self.clock.now())
            .map_err(CmError::Heartbeat)?;
        Ok(self.sm.read(|s| HeartbeatAck {
            node,
            seq,
            cells: s
                .cells()
                .filter(|(_, l)| l.state.is_held() && l.holder == Some(node))
                .map(|(c, l)| CellLeaseToken {
                    cell: *c,
                    lease_epoch: l.lease_epoch,
                })
                .collect(),
            partitions: (0..s.world().map_or(0, |w| w.service_partitions))
                .filter_map(|p| {
                    s.partition(p)
                        .filter(|l| l.state.is_held() && l.holder == Some(node))
                        .map(|l| (p, l.lease_epoch))
                })
                .collect(),
            map_version: s.map_version(),
        }))
    }

    /// True if `node` has a live session.
    pub fn is_live(&self, node: NodeId) -> bool {
        self.sessions().is_live(node, self.clock.now())
    }

    /// Expires every node whose TTL ran out: its leases are fenced in the log (`ExpireNode`). Returns the nodes.
    pub async fn sweep(&self) -> Result<Vec<NodeId>, CmError> {
        let holders: BTreeSet<NodeId> = self.sm.read(|s| {
            let mut h: BTreeSet<NodeId> = s
                .cells()
                .filter(|(_, l)| l.state.is_held())
                .filter_map(|(_, l)| l.holder)
                .collect();
            let parts = s.world().map_or(0, |w| w.service_partitions);
            h.extend((0..parts).filter_map(|p| {
                s.partition(p)
                    .filter(|l| l.state.is_held())
                    .and_then(|l| l.holder)
            }));
            h
        });
        let expired = self.sessions().expired(holders.iter(), self.clock.now());
        for node in &expired {
            let r = self
                .propose(CmCommand::ExpireNode {
                    node: *node,
                    tick: self.now_tick(),
                })
                .await?;
            tracing::warn!(node = node.get(), ?r, "node session expired: leases fenced");
        }
        Ok(expired)
    }

    // ---- cell leases ---------------------------------------------------------------------------------------------

    /// Defines a static Cell (M1-M3 static partition).
    pub async fn define_cell(&self, def: CellDef) -> Result<(), CmError> {
        self.propose(CmCommand::DefineCell { def })
            .await
            .map(|_| ())
    }

    fn reassign_wait(&self, prev: Option<NodeId>, node: NodeId) -> Option<Duration> {
        let prev = prev.filter(|p| *p != node)?;
        let sessions = self.sessions();
        let now = self.clock.now();
        if sessions.may_reassign(prev, now) {
            None
        } else {
            Some(
                REASSIGN_AFTER
                    .saturating_sub(now.saturating_duration_since(sessions.last_ack(prev))),
            )
        }
    }

    /// Leader-side pre-check of a grantee (the apply step checks the same, deterministically; B11 role table).
    fn check_grantee(&self, node: NodeId, role: Role) -> Result<(), CmError> {
        match self.sm.read(|s| s.node(node).copied()) {
            None => Err(CmError::Refused(Refusal::UnknownNode)),
            Some(r) if r.denied => Err(CmError::Refused(Refusal::NodeDenied)),
            Some(r) if !r.roles.contains(role) => Err(CmError::Refused(Refusal::WrongRole)),
            Some(_) => Ok(()),
        }
    }

    /// Grants `cell` to `node` at the next lease epoch. The node must be live; a Cell last held by another node is
    /// granted only ≥ 6 s after that node's last acknowledged heartbeat (§5.4).
    pub async fn grant_cell(&self, cell: CellId, node: NodeId) -> Result<CellLeaseToken, CmError> {
        self.check_grantee(node, Role::CellWorker)?;
        if !self.is_live(node) {
            return Err(CmError::NotLive(node));
        }
        if self.is_drifting(node) {
            return Err(CmError::ClockDrift(node));
        }
        let lease = self
            .sm
            .read(|s| s.cell(cell).copied())
            .ok_or(CmError::Refused(Refusal::UnknownCell))?;
        if lease.state.is_held() {
            return Err(CmError::Refused(Refusal::LeaseHeld));
        }
        // An expired lease waits until its holder certainly fenced itself; a live-holder forced fence
        // (ADR-0003 §D3 rev 4.4) waits ≥ 6 s (REASSIGN_AFTER) after the end committed.
        if lease.state == LeaseState::Expired
            && let Some(wait) = self.reassign_wait(lease.holder, node)
        {
            return Err(CmError::NotYetReassignable { wait });
        }
        if lease.state == LeaseState::Released
            && let Some(wait) = self.live_fence_wait(cell, lease.lease_epoch)
        {
            return Err(CmError::NotYetReassignable { wait });
        }
        let granted = self.grant_unchecked(cell, node, lease.lease_epoch).await?;
        self.live_fenced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&cell);
        Ok(granted)
    }

    fn live_fence_wait(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<Duration> {
        let map = self
            .live_fenced
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let &(fenced_epoch, committed_at) = map.get(&cell)?;
        if fenced_epoch != lease_epoch {
            return None;
        }
        let elapsed = self.clock.now().saturating_duration_since(committed_at);
        REASSIGN_AFTER.checked_sub(elapsed).filter(|w| !w.is_zero())
    }

    /// Grants a `Migrated` Cell (released by a settled planned drain) to `node` at the next lease epoch, **keeping its
    /// `continuity_epoch`** (ADR-0003 §D3 rev 4.2): the new holder restores the final checkpoint as it is, with no
    /// sweep. Refused unless the Cell is `Migrated`.
    pub async fn grant_cell_migrated(
        &self,
        cell: CellId,
        node: NodeId,
    ) -> Result<CellLeaseToken, CmError> {
        self.check_grantee(node, Role::CellWorker)?;
        if !self.is_live(node) {
            return Err(CmError::NotLive(node));
        }
        if self.is_drifting(node) {
            return Err(CmError::ClockDrift(node));
        }
        let lease = self
            .sm
            .read(|s| s.cell(cell).copied())
            .ok_or(CmError::Refused(Refusal::UnknownCell))?;
        if lease.state != LeaseState::Migrated {
            return Err(CmError::Refused(Refusal::Invalid));
        }
        match self
            .propose(CmCommand::GrantMigrated {
                cell,
                node,
                expect: lease.lease_epoch,
                tick: self.now_tick(),
            })
            .await?
        {
            CmResponse::Lease(t) => {
                tracing::info!(
                    cell = cell.get(),
                    node = node.get(),
                    epoch = t.lease_epoch.get(),
                    continuity = lease.continuity_epoch.get(),
                    "cell lease granted (planned migration, same continuity)"
                );
                Ok(t)
            }
            other => Err(CmError::Unexpected(other)),
        }
    }

    async fn grant_unchecked(
        &self,
        cell: CellId,
        node: NodeId,
        expect: LeaseEpoch,
    ) -> Result<CellLeaseToken, CmError> {
        match self
            .propose(CmCommand::GrantCell {
                cell,
                node,
                expect,
                tick: self.now_tick(),
            })
            .await?
        {
            CmResponse::Lease(t) => {
                tracing::info!(
                    cell = cell.get(),
                    node = node.get(),
                    epoch = t.lease_epoch.get(),
                    "cell lease granted"
                );
                Ok(t)
            }
            other => Err(CmError::Unexpected(other)),
        }
    }

    /// A4: after a cell-manager restart, re-grants `cell` to its previous holder `node`, whose fenced Cell state at
    /// `held` is intact, at `held + 1` without the reassignment wait and without rehydration.
    pub async fn regrant_after_restart(
        &self,
        cell: CellId,
        node: NodeId,
        held: LeaseEpoch,
    ) -> Result<CellLeaseToken, CmError> {
        if !self.is_live(node) {
            return Err(CmError::NotLive(node));
        }
        let lease = self
            .sm
            .read(|s| s.cell(cell).copied())
            .ok_or(CmError::Refused(Refusal::UnknownCell))?;
        if lease.holder != Some(node) || lease.lease_epoch != held || lease.state.is_held() {
            return Err(CmError::Refused(Refusal::EpochMismatch));
        }
        self.grant_unchecked(cell, node, held).await
    }

    /// Starts a planned revocation of `token` (migration).
    pub async fn revoke_cell(&self, token: CellLeaseToken) -> Result<(), CmError> {
        self.propose(CmCommand::RevokeCell {
            cell: token.cell,
            lease_epoch: token.lease_epoch,
            tick: self.now_tick(),
        })
        .await
        .map(|_| ())
    }

    /// The holder released `token` voluntarily (having already stopped the Cell locally).
    pub async fn release_cell(&self, token: CellLeaseToken) -> Result<(), CmError> {
        self.propose(CmCommand::ReleaseCell {
            cell: token.cell,
            lease_epoch: token.lease_epoch,
            tick: self.now_tick(),
        })
        .await
        .map(|_| ())
    }

    /// ADR-0003 §D3 rev 4.4 ("A fence of a live holder"): ends a live, heart-beating holder's lease as a fence
    /// (unfinished planned drain, silent sweep reporter, stalled sweep result) and enforces the ≥ 6 s re-grant floor
    /// (`REASSIGN_AFTER`) from the commit instant so the holder drops the Cell on its map mirror or self-fences
    /// before any successor starts.
    pub async fn fence_live_cell(&self, token: CellLeaseToken) -> Result<(), CmError> {
        self.release_cell(token).await?;
        self.live_fenced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token.cell, (token.lease_epoch, self.clock.now()));
        Ok(())
    }

    /// The holder released `token` after a **settled** planned drain: state `Migrated`, so the next
    /// [`CellManager::grant_cell_migrated`] keeps the continuity (ADR-0003 §D3 rev 4.2).
    pub async fn release_cell_migrated(&self, token: CellLeaseToken) -> Result<(), CmError> {
        self.propose(CmCommand::ReleaseMigrated {
            cell: token.cell,
            lease_epoch: token.lease_epoch,
            tick: self.now_tick(),
        })
        .await
        .map(|_| ())
    }

    /// The fence check (A3 "(cell, lease_epoch) is current"): the lease is held at that epoch by a live node.
    pub fn check_lease(&self, token: CellLeaseToken) -> Result<NodeId, CmError> {
        let lease = self
            .sm
            .read(|s| s.cell(token.cell).copied())
            .ok_or(CmError::Fenced(token))?;
        match lease.holder {
            Some(h)
                if lease.state.is_held()
                    && lease.lease_epoch == token.lease_epoch
                    && self.is_live(h) =>
            {
                Ok(h)
            }
            _ => Err(CmError::Fenced(token)),
        }
    }

    /// [`CellManager::check_lease`] as a linearizable read (ReadIndex; §5.4 "fenced checks … as linearizable reads").
    pub async fn check_lease_linearizable(&self, token: CellLeaseToken) -> Result<NodeId, CmError> {
        self.raft
            .ensure_linearizable(ReadPolicy::ReadIndex)
            .await
            .map_err(raft_err)?;
        self.check_lease(token)
    }

    /// Fences every held lease (restart, cold start). Returns (cells, partitions) fenced.
    pub async fn fence_all(&self) -> Result<(u32, u32), CmError> {
        match self
            .propose(CmCommand::FenceAll {
                tick: self.now_tick(),
            })
            .await?
        {
            CmResponse::Fenced { cells, partitions } => Ok((cells, partitions)),
            other => Err(CmError::Unexpected(other)),
        }
    }

    // ---- keyed-service partitions ----------------------------------------------------------------------------------

    /// Grants keyed-service partition `partition` to the `services` node `node`.
    pub async fn grant_partition(
        &self,
        partition: u16,
        node: NodeId,
    ) -> Result<LeaseEpoch, CmError> {
        self.check_grantee(node, Role::Services)?;
        if !self.is_live(node) {
            return Err(CmError::NotLive(node));
        }
        if self.is_drifting(node) {
            return Err(CmError::ClockDrift(node));
        }
        let lease = self
            .sm
            .read(|s| s.partition(partition).copied())
            .ok_or(CmError::Refused(Refusal::UnknownPartition))?;
        if lease.state.is_held() {
            return Err(CmError::Refused(Refusal::LeaseHeld));
        }
        if lease.state == LeaseState::Expired
            && let Some(wait) = self.reassign_wait(lease.holder, node)
        {
            return Err(CmError::NotYetReassignable { wait });
        }
        match self
            .propose(CmCommand::GrantPartition {
                partition,
                node,
                expect: lease.lease_epoch,
            })
            .await?
        {
            CmResponse::Partition { lease_epoch, .. } => Ok(lease_epoch),
            other => Err(CmError::Unexpected(other)),
        }
    }

    // ---- fenced-lease authority journal (P4) -----------------------------------------------------------------------

    /// Grants every partition of the fenced-lease authority (P = `partitions`, fixed by the first grant) to the
    /// authority in this process, each at a bumped lease epoch (contracts P4, §5.4). Returns the epochs, in partition
    /// order. Every append the authority made under an earlier epoch is refused from now on.
    pub async fn fence_grant_all(&self, partitions: u16) -> Result<Vec<LeaseEpoch>, CmError> {
        self.propose(CmCommand::FenceGrant {
            partitions,
            only: None,
        })
        .await?;
        Ok(self
            .sm
            .read(|s| s.fence_partitions().map(|p| p.lease_epoch).collect()))
    }

    /// Re-grants one authority partition at a bumped lease epoch (the authority lost it: a refused append).
    pub async fn fence_grant(
        &self,
        partitions: u16,
        partition: u16,
    ) -> Result<LeaseEpoch, CmError> {
        match self
            .propose(CmCommand::FenceGrant {
                partitions,
                only: Some(partition),
            })
            .await?
        {
            CmResponse::Partition { lease_epoch, .. } => Ok(lease_epoch),
            other => Err(CmError::Unexpected(other)),
        }
    }

    /// The conditional append of the authority's journal: committed (durable, one voter: fsynced) only if
    /// `partition` is still at `lease_epoch`. Returns the record's sequence number; `Refused(EpochMismatch)` if the
    /// partition moved on, `Refused(Capacity)` if its journal is full.
    pub async fn fence_append(
        &self,
        partition: u16,
        lease_epoch: LeaseEpoch,
        record: Vec<u8>,
    ) -> Result<u64, CmError> {
        match self
            .propose(CmCommand::FenceAppend {
                partition,
                lease_epoch,
                record,
            })
            .await?
        {
            CmResponse::FenceSeq(seq) => Ok(seq),
            other => Err(CmError::Unexpected(other)),
        }
    }

    /// Drops journal records the authority's compaction found obsolete (same condition as [`Self::fence_append`]).
    pub async fn fence_trim(
        &self,
        partition: u16,
        lease_epoch: LeaseEpoch,
        drop: Vec<u64>,
    ) -> Result<(), CmError> {
        self.propose(CmCommand::FenceTrim {
            partition,
            lease_epoch,
            drop,
        })
        .await
        .map(|_| ())
    }

    /// One authority partition's lease epoch and journal (records with their sequence numbers, in log order).
    pub fn fence_journal(&self, partition: u16) -> Option<(LeaseEpoch, FenceJournal)> {
        self.sm.read(|s| {
            s.fence_partition(partition).map(|p| {
                (
                    p.lease_epoch,
                    p.records().map(|(seq, r)| (seq, r.to_vec())).collect(),
                )
            })
        })
    }

    // ---- EntityId blocks -----------------------------------------------------------------------------------------

    /// Grants the next time-scoped EntityId block to the live node `node` (§2.5). The high-water mark is durable in
    /// the log before this returns.
    pub async fn grant_id_block(&self, node: NodeId) -> Result<EntityIdBlock, CmError> {
        if !self.is_live(node) {
            return Err(CmError::NotLive(node));
        }
        match self
            .propose(CmCommand::GrantIdBlock {
                node,
                tick: self.now_tick(),
            })
            .await?
        {
            CmResponse::Block(b) => {
                tracing::debug!(
                    node = node.get(),
                    index = b.index.get(),
                    tick = b.grant_tick.get(),
                    "EntityId block granted"
                );
                Ok(b)
            }
            other => Err(CmError::Unexpected(other)),
        }
    }

    /// Raises restore floors (S6; `vn restore` before the world starts).
    pub async fn advance_floors(&self, floors: Floors) -> Result<(), CmError> {
        self.propose(CmCommand::AdvanceFloors { floors })
            .await
            .map(|_| ())
    }

    /// Leader-proposed retention: drops id grants and decisions older than `before`.
    pub async fn prune(&self, before: Tick) -> Result<(), CmError> {
        self.propose(CmCommand::Prune { before }).await.map(|_| ())
    }

    // ---- partition map --------------------------------------------------------------------------------------------

    /// The latest published partition map.
    pub fn partition_map(&self) -> SharedMap {
        Arc::clone(&self.map_rx.borrow())
    }

    /// A subscription to partition-map publications.
    pub fn subscribe_map(&self) -> watch::Receiver<SharedMap> {
        self.map_rx.clone()
    }

    // ---- open sweep leases (ADR-0003 rev 4.3 §9.2 item 7) -----------------------------------------------------------

    /// Logs that a sweep fenced `(cell, lease_epoch)` and read its batch (the store keeps it until closed).
    pub async fn log_sweep_fenced(
        &self,
        cell: CellId,
        lease_epoch: LeaseEpoch,
    ) -> Result<(), CmError> {
        self.propose(CmCommand::SweepFenced { cell, lease_epoch })
            .await
            .map(|_| ())
    }

    /// Logs that the store acknowledged `SweepClosed{cell, lease_epoch}`.
    pub async fn log_sweep_closed(
        &self,
        cell: CellId,
        lease_epoch: LeaseEpoch,
    ) -> Result<(), CmError> {
        self.propose(CmCommand::SweepClosed { cell, lease_epoch })
            .await
            .map(|_| ())
    }

    /// The fenced leases whose sweep is not closed (after a restart the cm sweeps each again).
    pub fn open_sweeps(&self) -> Vec<(CellId, LeaseEpoch)> {
        self.sm.read(|s| s.sweep_open().copied().collect())
    }

    // ---- Resolve ---------------------------------------------------------------------------------------------------

    /// Records and signs `Resolve{entity, epoch, winner, winner's current lease epoch, decision id}`.
    pub async fn record_resolve(
        &self,
        entity: EntityId,
        winner: CellId,
        epoch: AuthorityEpoch,
    ) -> Result<SignedResolve, CmError> {
        let lease = self
            .sm
            .read(|s| s.cell(winner).copied())
            .ok_or(CmError::Refused(Refusal::UnknownCell))?;
        if !lease.state.is_held() {
            return Err(CmError::Refused(Refusal::EpochMismatch));
        }
        let id = match self
            .propose(CmCommand::RecordResolve {
                entity,
                epoch,
                winner,
                winner_lease_epoch: lease.lease_epoch,
                tick: self.now_tick(),
            })
            .await?
        {
            CmResponse::Decision(id) => id,
            other => return Err(CmError::Unexpected(other)),
        };
        let resolve = Resolve {
            entity,
            epoch,
            winner,
            winner_lease_epoch: lease.lease_epoch,
            decision_id: id,
        };
        tracing::info!(
            entity = entity.get(),
            winner = winner.get(),
            epoch = epoch.get(),
            decision = id,
            "Resolve recorded"
        );
        self.signer
            .sign_resolve(resolve)
            .map_err(|e| CmError::Raft(e.to_string()))
    }

    /// A4: arbitrates `claims` (verified evidence only) and records the Resolve for the winner at max verified + 2.
    pub async fn arbitrate(
        &self,
        entity: EntityId,
        claims: &[VerifiedClaim],
    ) -> Result<SignedResolve, CmError> {
        let (winner, epoch) = match arbitrate(claims) {
            Some(Ok(x)) => x,
            Some(Err(_)) => return Err(CmError::Refused(Refusal::Exhausted)),
            None => return Err(CmError::Refused(Refusal::Invalid)),
        };
        self.record_resolve(entity, winner.cell, epoch).await
    }

    // ---- cold start -----------------------------------------------------------------------------------------------

    /// Plans a cold start over the checkpoint candidates (ADR-0008 §D4): the committed lease table decides which
    /// batches count; pair evidence decides, else a Resolve; never highest epoch.
    pub fn plan_cold_start(&self, candidates: &[Candidate]) -> ColdStartPlan {
        self.sm.read(|s| {
            let leases: BTreeMap<CellId, LeaseEpoch> =
                s.cells().map(|(c, l)| (*c, l.lease_epoch)).collect();
            let lookup = |id: u64| {
                s.decision(id).map(|d| match d.kind {
                    DecisionKind::Resolve {
                        entity,
                        epoch,
                        winner,
                        ..
                    } => (entity, epoch, winner),
                })
            };
            cold_start::plan(&leases, candidates, &lookup)
        })
    }

    /// Records and signs the Resolves of `plan` for winners that hold their (re-granted) lease now.
    pub async fn commit_cold_start(
        &self,
        plan: &ColdStartPlan,
    ) -> Result<ColdStartOutcome, CmError> {
        let mut out = ColdStartOutcome::default();
        for (entity, decision) in &plan.decisions {
            if let EntityDecision::Resolve { cell, epoch, .. } = decision {
                match self.record_resolve(*entity, *cell, *epoch).await {
                    Ok(r) => out.resolves.push(r),
                    Err(CmError::Refused(_)) => out.unplaced.push((*entity, *cell)),
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(out)
    }

    // ---- lifecycle -------------------------------------------------------------------------------------------------

    /// Stops the Raft group **without** a durable point: what a crash leaves (tests, chaos).
    pub async fn kill(self) -> Result<(), CmError> {
        self.raft.shutdown().await.map_err(raft_err)?;
        self.release().await;
        Ok(())
    }

    /// Takes a durable point and stops the Raft group (planned stop).
    pub async fn shutdown(self) -> Result<(), CmError> {
        self.sm
            .persist_now()
            .await
            .map_err(|e| CmError::Storage(StorageError::Io(e)))?;
        self.raft.shutdown().await.map_err(raft_err)?;
        self.release().await;
        Ok(())
    }

    /// Drops every handle and waits (≤5 s) until openraft's tasks released the engines, so the files can be
    /// reopened (redb holds an exclusive file lock while open).
    async fn release(self) {
        let CellManager {
            raft, sm, engines, ..
        } = self;
        drop(raft);
        drop(sm);
        engines.wait(Duration::from_secs(5)).await;
    }
}
