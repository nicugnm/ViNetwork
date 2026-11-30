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
    RoleSet, Tick, UnixMillis, WorldId,
};

use crate::clocks::{ClockBook, ClockVerdict};
use crate::cold_start::{self, Candidate, ColdStartPlan, EntityDecision};
use crate::partition_map::{PartitionMap, SharedMap};
use crate::resolve::{DecisionSigner, Resolve, SignedResolve, VerifiedClaim, arbitrate};
use crate::security;
use crate::session::{Clock, HeartbeatError, NodeSessions, REASSIGN_AFTER};
use crate::state::{
    CellDef, CmCommand, CmResponse, ConsensusState, DecisionKind, Floors, LeaseState, Refusal,
    WorldInfo,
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
    /// Local monotonic anchor of the world timeline (B8): (instant, wall time) at open.
    mono0: (Instant, UnixMillis),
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

        // Provisional anchor; re-taken below once t0 is known (T4code-22).
        let mono0 = (clock.now(), clock.wall());
        let mut cm = Self {
            raft,
            sm,
            sessions: Mutex::new(NodeSessions::new(clock.now())),
            clocks: Mutex::new(ClockBook::new()),
            mono0,
            clock,
            signer,
            map_rx,
            raft_node: options.raft_node,
            engines,
        };
        match cm.sm.read(ConsensusState::world) {
            None => {
                let t0 = cm.clock.wall();
                cm.propose(CmCommand::InitWorld {
                    world: options.world,
                    t0,
                    service_partitions: options.service_partitions,
                })
                .await?;
                tracing::info!(
                    world = options.world.get(),
                    t0 = t0.get(),
                    "world initialized in the ConsensusLog"
                );
            }
            Some(w) if w.world != options.world => {
                return Err(CmError::WorldMismatch {
                    found: w.world,
                    expected: options.world,
                });
            }
            Some(_) => {
                // A restart: fence every lease still held (ADR-0003 §D13).
                if cm.sm.read(|s| {
                    let parts = s.world().map_or(0, |w| w.service_partitions);
                    s.cells().any(|(_, l)| l.state.is_held())
                        || (0..parts).any(|p| s.partition(p).is_some_and(|l| l.state.is_held()))
                }) {
                    let fenced = cm.fence_all().await?;
                    tracing::warn!(
                        cells = fenced.0,
                        partitions = fenced.1,
                        "cell manager restarted: held leases fenced"
                    );
                }
            }
        }
        // B8 anchor, taken now that t0 is logged (T4code-22): on a first boot the provisional anchor predates t0, so
        // `wall − t0` saturated to 0 and the cm's timeline ran ahead of every node by the InitWorld latency.
        let wall = cm.clock.wall();
        cm.mono0 = (cm.clock.now(), wall);
        Ok(cm)
    }

    fn sessions(&self) -> MutexGuard<'_, NodeSessions> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn propose(&self, cmd: CmCommand) -> Result<CmResponse, CmError> {
        let resp = self.raft.client_write(cmd).await.map_err(raft_err)?;
        match resp.data {
            CmResponse::Refused(why) => Err(CmError::Refused(why)),
            other => Ok(other),
        }
    }

    /// The world clock origin and identity.
    pub fn world(&self) -> Option<WorldInfo> {
        self.sm.read(ConsensusState::world)
    }

    /// The current tick, `floor((t − t0) × 30)` (contracts §2.5) from the wall clock and the logged t0.
    pub fn now_tick(&self) -> Tick {
        let t0 = self.world().map_or(UnixMillis::EPOCH, |w| w.t0);
        Tick::from_elapsed(self.clock.wall().saturating_since(t0))
    }

    /// The cell manager's position on the world timeline (`t − t0`, µs) at local instant `at`, from its monotonic
    /// clock anchored once to the logged t0 (B8: a wall-clock step on this host is not mistaken for node drift).
    pub fn world_us(&self, at: Instant) -> i64 {
        let t0 = self.world().map_or(UnixMillis::EPOCH, |w| w.t0);
        // Signed: the anchor's wall time may lie before t0 (a wall step backwards on this host).
        let anchor_us = i64::try_from(self.mono0.1.get())
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(t0.get()).unwrap_or(i64::MAX))
            .saturating_mul(1000);
        let since = match at.checked_duration_since(self.mono0.0) {
            Some(d) => i64::try_from(d.as_micros()).unwrap_or(i64::MAX),
            None => i64::try_from(self.mono0.0.saturating_duration_since(at).as_micros())
                .unwrap_or(i64::MAX)
                .saturating_neg(),
        };
        anchor_us.saturating_add(since)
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
        // A released lease needs no wait; an expired one waits until its holder certainly fenced itself.
        if lease.state == LeaseState::Expired
            && let Some(wait) = self.reassign_wait(lease.holder, node)
        {
            return Err(CmError::NotYetReassignable { wait });
        }
        self.grant_unchecked(cell, node, lease.lease_epoch).await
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

    /// The holder released `token`.
    pub async fn release_cell(&self, token: CellLeaseToken) -> Result<(), CmError> {
        self.propose(CmCommand::ReleaseCell {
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
