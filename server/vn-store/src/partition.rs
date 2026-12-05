// SPDX-License-Identifier: MIT OR Apache-2.0
//! Store partitions and the checkpoint service (ADR-0008 §D1, §D4, §D5).
//!
//! P_s partitions (default 16, a power of two from 4 to 256 `[INVENTED]`, fixed at `vn world init`), each one
//! openraft group with one redb state-machine file; every hosted group shares one log DB. A cluster of one runs all
//! groups with **one voter each** — the distributed code path (D2). A Cell's checkpoints live in partition
//! `stable_hash(CellId) mod P_s`.
//!
//! The leader validates each batch (C6, [`crate::checkpoint::validate`]) against the lease table and id-block
//! grants it follows ([`ControlView`], fed from the cell manager's partition map and grant stream; B4), then proposes
//! it; the apply step re-checks the fence floor and stamp order deterministically.
//! TODO(M3): `add_learner` → `change_membership` per partition, 3 voters on distinct hosts, `NotLeader{hint}`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use openraft::type_config::async_runtime::WatchReceiver;
use openraft::{BasicNode, Config, Raft, SnapshotPolicy};
use vn_types::{
    BoundedBytes, CellId, CheckpointStamp, ENTITY_ID_BLOCK_ACCEPT_GRACE, EntityIdBlock, LeaseEpoch,
    NodeId, Tick,
};

use crate::checkpoint::{
    CHECKPOINT_INTERVAL, CheckpointBatch, CheckpointCore, LeaseHistory, LeaseView, LinkVerifier,
    Rejection, StoreCommand, StoreResponse, StoredBatch, ValidationInput, decode_batch,
    encode_batch, validate_and_skip,
};
use crate::security;
use crate::storage::network::SingleVoterNetwork;
use crate::storage::raft_log::{load_replica_id, store_replica_id};
use crate::storage::{
    DataLayout, DurablePolicy, Engine, EngineOptions, EngineReleaseGuard, GroupCommitConfig,
    LogStore, LogWriter, RedbEngine, SmStore, StorageError, TagKey,
};

openraft::declare_raft_types!(
    /// Raft types of a store partition group.
    pub StoreConfig: D = StoreCommand, R = StoreResponse, Node = BasicNode
);

/// Raft group ids of store partitions in the shared log DB: `0x5354_0000 + p` ("ST").
pub const PARTITION_GROUP_BASE: u64 = 0x5354_0000;
/// Default partition count (ADR-0008 §D5 `[INVENTED]`).
pub const DEFAULT_PARTITIONS: u16 = 16;
/// Retries when the stored batch changed between validation and apply.
const CONFLICT_RETRIES: usize = 3;
/// Most id-block grants the view keeps `[INVENTED]`: 50 blocks/s cap × ≈17 s relevance, with headroom.
const MAX_FOLLOWED_BLOCKS: usize = 4096;
/// Lease epochs remembered per Cell for Offers signed under earlier leases (lineage, C6) `[INVENTED]`.
const LEASE_HISTORY: usize = 8;
/// Most Cells whose continuity the store follows `[INVENTED]` (the map's own cap).
const MAX_CONTINUITY_CELLS: usize = 1 << 20;

/// Errors of the store service.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// Storage failed (the child fail-stops and restarts, ADR-0008 §D2).
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The Raft group failed or is shutting down.
    #[error("raft: {0}")]
    Raft(String),
    /// The option set is invalid.
    #[error("invalid store option: {0}")]
    Options(&'static str),
}

/// Why a checkpoint write was not acknowledged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CheckpointError {
    /// Write-time validation refused the batch (a `repl` security event was raised).
    #[error("batch refused: {0}")]
    Rejected(Rejection),
    /// The batch does not decode (a `repl` security event was raised).
    #[error("batch does not decode")]
    Undecodable,
    /// The lease epoch is below the Cell's fence floor.
    #[error("fenced at floor {floor:?}")]
    Fenced {
        /// The floor.
        floor: LeaseEpoch,
    },
    /// The stamp does not exceed the stored one.
    #[error("stale stamp; stored {stored:?}")]
    Stale {
        /// The stored stamp.
        stored: CheckpointStamp,
    },
    /// Concurrent writes kept changing the stored batch.
    #[error("conflicting concurrent writes")]
    Conflict,
    /// The store is unavailable (Raft or storage failure); the writer keeps its Offer copies and retries (C3).
    #[error("store unavailable: {0}")]
    Unavailable(String),
    /// The lease is not open: a fenced Cell's replacement before its sweep result (ADR-0003 rev 4.2 §2.3, H6-12b),
    /// or the Cell keeps as many fenced batches as it may. Transient: the writer retries.
    #[error("lease not open (recovering)")]
    Recovering,
}

/// A durable write and the records and Offer copies it left out for a dead proof (ADR-0003 rev 4.3 §9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointWritten {
    /// The acknowledgement.
    pub ack: CheckpointAck,
    /// Entities whose record or Offer copy was skipped (ascending).
    pub skipped: Vec<vn_types::EntityId>,
}

/// A durable checkpoint acknowledgement (what C3 waits for before releasing Offer copies).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointAck {
    /// The stored stamp.
    pub stamp: CheckpointStamp,
    /// The partition's Raft log index of the write.
    pub index: u64,
}

/// The result of `CheckpointRecover`.
#[derive(Debug, Clone, PartialEq)]
pub struct Recovered {
    /// The Cell's fence floor after the recover.
    pub floor: LeaseEpoch,
    /// The last batch, if any.
    pub batch: Option<CheckpointBatch>,
}

/// One Cell's latest committed batch (cold-start input, ADR-0008 §D4).
#[derive(Debug, Clone, PartialEq)]
pub struct CommittedBatch {
    /// The partition.
    pub partition: u16,
    /// The Cell's fence floor.
    pub floor: Option<LeaseEpoch>,
    /// The batch and its commit position.
    pub stored: StoredBatch,
}

/// The lease table and id-block grants as the store follows them (B4). Not replicated: the leader validates.
#[derive(Debug, Default)]
pub struct ControlView {
    leases: RwLock<BTreeMap<CellId, LeaseView>>,
    history: RwLock<BTreeMap<CellId, std::collections::VecDeque<(LeaseEpoch, NodeId)>>>,
    blocks: RwLock<BTreeMap<u64, EntityIdBlock>>,
    /// Each Cell's `continuity_epoch` (ADR-0003 rev 4.2): from the map, raised at once by a fence (rev 4.3 §9.1).
    continuity: RwLock<BTreeMap<CellId, LeaseEpoch>>,
}

impl ControlView {
    /// Raises `cell`'s continuity to `epoch` (never lowers it: a lease below it is dead for good).
    pub fn raise_continuity(&self, cell: CellId, epoch: LeaseEpoch) {
        let mut m = self
            .continuity
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if m.len() >= MAX_CONTINUITY_CELLS && !m.contains_key(&cell) {
            return;
        }
        let c = m.entry(cell).or_insert(epoch);
        *c = (*c).max(epoch);
    }
    /// A fence of `(cell, lease_epoch)` (`CellFenced`, or the cell manager's fenced read): every link signed under
    /// that lease or earlier is dead from now on (H6-11).
    pub fn fenced(&self, cell: CellId, lease_epoch: LeaseEpoch) {
        self.raise_continuity(cell, LeaseEpoch::new(lease_epoch.get().saturating_add(1)));
    }
    /// Sets (or clears) the followed lease of `cell`; every lease ever set is remembered (bounded) as history.
    pub fn set_lease(&self, cell: CellId, lease: Option<LeaseView>) {
        if let Some(l) = &lease {
            let mut h = self.history.write().unwrap_or_else(PoisonError::into_inner);
            let e = h.entry(cell).or_default();
            if !e.iter().any(|(ep, _)| *ep == l.lease_epoch) {
                e.push_back((l.lease_epoch, l.holder));
                while e.len() > LEASE_HISTORY {
                    e.pop_front();
                }
            }
        }
        let mut m = self.leases.write().unwrap_or_else(PoisonError::into_inner);
        match lease {
            Some(l) => m.insert(cell, l),
            None => m.remove(&cell),
        };
    }
    /// The followed lease of `cell`.
    pub fn lease(&self, cell: CellId) -> Option<LeaseView> {
        self.leases
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&cell)
            .copied()
    }
    /// Records an id-block grant; keeps at most a bounded number, dropping the oldest grants.
    pub fn add_id_block(&self, block: EntityIdBlock) {
        let mut m = self.blocks.write().unwrap_or_else(PoisonError::into_inner);
        m.insert(block.index.get(), block);
        while m.len() > MAX_FOLLOWED_BLOCKS {
            let oldest = m.iter().min_by_key(|(_, b)| b.grant_tick).map(|(k, _)| *k);
            match oldest {
                Some(k) => m.remove(&k),
                None => break,
            };
        }
    }
    /// Drops grants whose fresh-id window closed before `now`.
    pub fn prune_id_blocks(&self, now: Tick) {
        let mut m = self.blocks.write().unwrap_or_else(PoisonError::into_inner);
        m.retain(|_, b| {
            now < b
                .issue_deadline()
                .saturating_add(CHECKPOINT_INTERVAL)
                .saturating_add(ENTITY_ID_BLOCK_ACCEPT_GRACE)
        });
    }
}

impl LeaseHistory for ControlView {
    fn holder_at(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<NodeId> {
        self.history
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&cell)
            .and_then(|h| h.iter().find(|(e, _)| *e == lease_epoch).map(|(_, n)| *n))
    }
    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.continuity
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&cell)
            .copied()
    }
}

impl crate::checkpoint::IdBlocks for ControlView {
    fn block_for(&self, entity: vn_types::EntityId) -> Option<EntityIdBlock> {
        let m = self.blocks.read().unwrap_or_else(PoisonError::into_inner);
        crate::checkpoint::IdBlocks::block_for(&*m, entity)
    }
}

/// One store partition: a one-voter openraft group over the checkpoint state.
pub struct Partition {
    id: u16,
    raft: Raft<StoreConfig, SmStore<StoreConfig, CheckpointCore>>,
    sm: SmStore<StoreConfig, CheckpointCore>,
}

impl std::fmt::Debug for Partition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Partition")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// openraft configuration for one-voter groups `[INVENTED]` timings: fast self-election after a restart (store
/// RTO ≤5 s), snapshots every 512 entries so a log of ≤8 MiB batches stays small.
pub fn raft_config(cluster: &'static str) -> Result<Arc<Config>, StoreError> {
    let cfg = Config {
        cluster_name: cluster.to_owned(),
        heartbeat_interval: 100,
        election_timeout_min: 300,
        election_timeout_max: 600,
        snapshot_policy: SnapshotPolicy::LogsSinceLast(512),
        max_in_snapshot_log_to_keep: 64,
        ..Config::default()
    };
    cfg.validate()
        .map(Arc::new)
        .map_err(|e| StoreError::Raft(e.to_string()))
}

fn raft_err(e: impl std::fmt::Display) -> StoreError {
    StoreError::Raft(e.to_string())
}

impl Partition {
    /// Opens partition `id` as the only voter `replica` (the store replica's persisted Raft voter id, never a
    /// per-spawn bus NodeId: [`Store::replica_id`]), initializing the group on first start, with a log writer of its
    /// own (prefer [`Partition::open_on`] with the process's shared writer).
    pub async fn open(
        id: u16,
        replica: u64,
        log_engine: Arc<dyn Engine>,
        sm_engine: Arc<dyn Engine>,
        tag_key: TagKey,
        config: Arc<Config>,
    ) -> Result<Self, StoreError> {
        let writer = LogWriter::spawn(log_engine, GroupCommitConfig::default());
        Self::open_on(id, replica, writer, sm_engine, tag_key, config).await
    }

    /// Opens partition `id` on the process's group-commit log `writer` (ADR-0008 §D2: one writer per process
    /// batches every partition's appends), as the only voter `replica`.
    pub async fn open_on(
        id: u16,
        replica: u64,
        writer: LogWriter,
        sm_engine: Arc<dyn Engine>,
        tag_key: TagKey,
        config: Arc<Config>,
    ) -> Result<Self, StoreError> {
        let group = PARTITION_GROUP_BASE.saturating_add(u64::from(id));
        let log = LogStore::<StoreConfig>::with_writer(writer, group, tag_key.clone());
        let sm = SmStore::open(
            sm_engine,
            group,
            tag_key,
            CheckpointCore::new(),
            DurablePolicy::default(),
        )?;
        let raft_id = replica;
        if raft_id == 0 {
            return Err(StoreError::Options("the replica id must be non-zero"));
        }
        let raft = Raft::new(raft_id, config, SingleVoterNetwork, log, sm.clone())
            .await
            .map_err(raft_err)?;
        if !raft.is_initialized().await.map_err(raft_err)? {
            let mut members = BTreeMap::new();
            members.insert(raft_id, BasicNode::new("local"));
            raft.initialize(members).await.map_err(raft_err)?;
            tracing::info!(
                partition = id,
                node = raft_id,
                "store partition initialized (one voter)"
            );
        }
        let wait = raft.wait(Some(Duration::from_secs(10)));
        wait.current_leader(raft_id, "store partition leader")
            .await
            .map_err(raft_err)?;
        // Durability after recovery: after a kill the state machine restarts from its last durable point and the
        // `committed` index is not durable (vn-storage defers it), so the entries after it are re-applied only once
        // the new term's leader commits. Serve nothing before every entry in the log is applied: the cell manager's
        // sweep reads `CheckpointLatest` right after a store restart, and a batch still being re-applied would read
        // as missing (the sweep then restores nothing).
        let last = raft.metrics().borrow_watched().last_log_index;
        wait.applied_index_at_least(last, "store partition replay")
            .await
            .map_err(raft_err)?;
        Ok(Self { id, raft, sm })
    }

    /// Opens partition `id` on `writer` using the bus-backed OpenRaft v2 transport (M3 WP-2).
    ///
    /// When `bootstrap_single` is `true`, initializes as a one-voter group if uninitialized and waits for leadership;
    /// when `false` (a learner/follower joining an existing 3-voter group), leaves initialization to the leader.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_on_bus(
        id: u16,
        replica: u64,
        writer: LogWriter,
        sm_engine: Arc<dyn Engine>,
        tag_key: TagKey,
        config: Arc<Config>,
        bus: vn_bus::Bus,
        bootstrap_single: bool,
    ) -> Result<Self, StoreError> {
        let group = PARTITION_GROUP_BASE.saturating_add(u64::from(id));
        let log = LogStore::<StoreConfig>::with_writer(writer, group, tag_key.clone());
        let sm = SmStore::open(
            sm_engine,
            group,
            tag_key,
            CheckpointCore::new(),
            DurablePolicy::default(),
        )?;
        let raft_id = replica;
        if raft_id == 0 {
            return Err(StoreError::Options("the replica id must be non-zero"));
        }
        let net = crate::storage::BusRaftNetworkFactory::new(
            bus,
            vn_bus::msg::RaftGroupKind::StorePartition,
            u32::from(id),
        );
        let raft = Raft::new(raft_id, config, net, log, sm.clone())
            .await
            .map_err(raft_err)?;
        if bootstrap_single {
            if !raft.is_initialized().await.map_err(raft_err)? {
                let mut members = BTreeMap::new();
                members.insert(raft_id, BasicNode::new("cluster"));
                raft.initialize(members).await.map_err(raft_err)?;
            }
            let wait = raft.wait(Some(Duration::from_secs(10)));
            wait.current_leader(raft_id, "store partition leader")
                .await
                .map_err(raft_err)?;
            let last = raft.metrics().borrow_watched().last_log_index;
            wait.applied_index_at_least(last, "store partition replay")
                .await
                .map_err(raft_err)?;
        }
        Ok(Self { id, raft, sm })
    }

    /// The partition id.
    pub fn id(&self) -> u16 {
        self.id
    }

    /// Underlying OpenRaft handle for registering with [`crate::storage::RaftBusDispatcher`].
    pub fn raft_handle(&self) -> Raft<StoreConfig, SmStore<StoreConfig, CheckpointCore>> {
        self.raft.clone()
    }

    /// Current known Raft leader id, if elected.
    pub async fn current_leader(&self) -> Option<u64> {
        self.raft.current_leader().await
    }

    /// Current Raft term.
    pub fn current_term(&self) -> u64 {
        self.raft.metrics().borrow_watched().current_term
    }

    /// Adds a non-voting learner replica to this partition (M3 WP-2).
    pub async fn add_learner(&self, node_id: u64, blocking: bool) -> Result<(), StoreError> {
        self.raft
            .add_learner(node_id, BasicNode::new("cluster"), blocking)
            .await
            .map(|_| ())
            .map_err(raft_err)
    }

    /// Changes the partition's voter set (e.g. `{n1, n2, n3}` across distinct failure domains).
    pub async fn change_membership(&self, voters: BTreeSet<u64>) -> Result<(), StoreError> {
        self.raft
            .change_membership(voters, false)
            .await
            .map(|_| ())
            .map_err(raft_err)
    }

    /// Triggers leadership transfer (used during planned host drain; M3 WP-2).
    pub async fn trigger_transfer_leader(&self) -> Result<(), StoreError> {
        self.raft.trigger().elect(true).await.map_err(raft_err)
    }

    /// Builds a [`vn_bus::msg::StoreRedirect`] hint pointing callers to the current leader.
    pub async fn redirect_hint(&self) -> vn_bus::msg::StoreRedirect {
        let leader = self
            .current_leader()
            .await
            .and_then(|id| u32::try_from(id).ok())
            .map(NodeId::new);
        vn_bus::msg::StoreRedirect {
            partition: self.id,
            leader,
            term: self.current_term(),
        }
    }

    /// Proposes `cmd` and returns its applied response.
    pub async fn propose(&self, cmd: StoreCommand) -> Result<StoreResponse, StoreError> {
        let resp = self.raft.client_write(cmd).await.map_err(raft_err)?;
        Ok(resp.data)
    }

    /// Reads the applied state.
    pub fn read<R>(&self, f: impl FnOnce(&CheckpointCore) -> R) -> R {
        self.sm.read(f)
    }

    /// Takes a durable point now (planned stop).
    pub async fn persist_now(&self) -> Result<(), StoreError> {
        self.sm
            .persist_now()
            .await
            .map_err(|e| StoreError::Storage(StorageError::Io(e)))
    }

    /// Stops the Raft group.
    pub async fn shutdown(&self) -> Result<(), StoreError> {
        self.raft.shutdown().await.map_err(raft_err)
    }
}

/// Thread-safe partition leader routing table updated by [`vn_bus::msg::StoreRedirect`] hints (M3 WP-2).
#[derive(Debug, Default, Clone)]
pub struct StoreLeaderRouter {
    leaders: Arc<RwLock<BTreeMap<u16, (NodeId, u64)>>>,
}

impl StoreLeaderRouter {
    /// Creates an empty router.
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies a [`vn_bus::msg::StoreRedirect`] hint if its term is at least the cached term.
    pub fn apply_redirect(&self, hint: &vn_bus::msg::StoreRedirect) {
        let mut g = self.leaders.write().unwrap_or_else(PoisonError::into_inner);
        match (hint.leader, g.get(&hint.partition).copied()) {
            (Some(leader), Some((_, cur_term))) if hint.term >= cur_term => {
                g.insert(hint.partition, (leader, hint.term));
            }
            (Some(leader), None) => {
                g.insert(hint.partition, (leader, hint.term));
            }
            (None, Some((_, cur_term))) if hint.term >= cur_term => {
                g.remove(&hint.partition);
            }
            _ => {}
        }
    }

    /// Known leader node for `partition`, if any.
    pub fn leader_for(&self, partition: u16) -> Option<NodeId> {
        self.leaders
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&partition)
            .map(|(n, _)| *n)
    }
}

/// Store options.
#[derive(Debug, Clone, Copy)]
pub struct StoreOptions {
    /// This store's bus node (per spawn; logs only). The Raft voter id of the hosted partitions is the replica id
    /// persisted in the shared log DB ([`Store::replica_id`]), never this NodeId (T4code-2).
    pub node: NodeId,
    /// Partition count P_s (power of two, 4..=256).
    pub partitions: u16,
    /// Engine options.
    pub engine: EngineOptions,
}

impl StoreOptions {
    /// Defaults for `node`: 16 partitions, default engine options.
    pub fn new(node: NodeId) -> Self {
        Self {
            node,
            partitions: DEFAULT_PARTITIONS,
            engine: EngineOptions::default(),
        }
    }
    fn validate(&self) -> Result<(), StoreError> {
        if !(4..=256).contains(&self.partitions) || !self.partitions.is_power_of_two() {
            return Err(StoreError::Options(
                "partitions must be a power of two in 4..=256",
            ));
        }
        Ok(())
    }
}

/// Domain of the store replica's identity record in the shared log DB: `PARTITION_GROUP_BASE + 0xFFFF`, a group id
/// no partition uses (P_s ≤ 256).
pub const REPLICA_DOMAIN: u64 = PARTITION_GROUP_BASE | 0xFFFF;

/// A fresh non-zero replica id (OS randomness; `[INVENTED]` 63-bit space so it never collides with the bus NodeIds
/// of older data directories, which are below 2^32).
fn fresh_replica_id() -> u64 {
    (rand::random::<u64>() >> 1) | (1 << 32)
}

/// The store replica's Raft voter id: the persisted one; else, for a data directory initialised before it was
/// persisted, the voter its partition groups already have (each one-voter group's vote names it); else a fresh one.
/// It is written durably before any group opens, so every partition of this log DB shares one voter id forever.
async fn replica_identity(
    log: &Arc<dyn Engine>,
    tag_key: &TagKey,
    partitions: u16,
) -> Result<u64, StoreError> {
    use openraft::storage::RaftLogReader;
    use openraft::vote::RaftLeaderId;
    if let Some(id) = load_replica_id(log.as_ref(), tag_key, REPLICA_DOMAIN)? {
        return Ok(id);
    }
    let mut legacy = None;
    for p in 0..partitions {
        let group = PARTITION_GROUP_BASE.saturating_add(u64::from(p));
        let mut store = LogStore::<StoreConfig>::new(Arc::clone(log), group, tag_key.clone());
        let vote = store.read_vote().await.map_err(|e| {
            StoreError::Storage(StorageError::Io(std::io::Error::new(
                e.kind(),
                e.to_string(),
            )))
        })?;
        if let Some(v) = vote {
            legacy = Some(*v.leader_id().node_id());
            break;
        }
    }
    let id = match legacy {
        Some(id) if id != 0 => {
            tracing::warn!(
                replica = id,
                "store replica id adopted from the existing partition votes (data directory from before T4code-2)"
            );
            id
        }
        _ => fresh_replica_id(),
    };
    store_replica_id(log.as_ref(), tag_key, REPLICA_DOMAIN, id)?;
    tracing::info!(replica = id, "store replica identity persisted");
    Ok(id)
}

/// The partition key of an identity link: its first 8 bytes (already a keyed hash).
fn identity_partition_key(key: &[u8; 32]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(key.get(..8).unwrap_or(&[0; 8]));
    u64::from_le_bytes(b)
}

/// splitmix64 finalizer: the stable hash for `key → partition` (changing it is a data migration).
pub const fn stable_hash(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The framework store's checkpoint service over P_s one-voter partitions.
#[derive(Debug)]
pub struct Store {
    node: NodeId,
    replica: u64,
    partitions: Vec<Partition>,
    view: ControlView,
    /// `store.checkpoint_dead_proof_skipped` (rev 4.3 §9.1).
    dead_proof_skipped: std::sync::atomic::AtomicU64,
    /// Waits for our engine handles to close at shutdown.
    engines: EngineReleaseGuard,
}

impl Store {
    /// Opens the store in `layout` (creating `data/store/`), one redb file per partition plus the shared log.
    pub async fn open(
        layout: &DataLayout,
        tag_key: TagKey,
        options: StoreOptions,
    ) -> Result<Self, StoreError> {
        options.validate()?;
        layout
            .create_dirs()
            .map_err(|e| StoreError::Storage(StorageError::Io(e)))?;
        let log: Arc<dyn Engine> = Arc::new(RedbEngine::open(&layout.store_log(), options.engine)?);
        let mut sms: Vec<Arc<dyn Engine>> = Vec::with_capacity(usize::from(options.partitions));
        for p in 0..options.partitions {
            sms.push(Arc::new(RedbEngine::open(
                &layout.store_partition(p),
                options.engine,
            )?));
        }
        Self::open_engines(log, sms, tag_key, options).await
    }

    /// Opens the store over given engines (tests, fault injection): one log engine, one engine per partition.
    pub async fn open_engines(
        log_engine: Arc<dyn Engine>,
        sm_engines: Vec<Arc<dyn Engine>>,
        tag_key: TagKey,
        options: StoreOptions,
    ) -> Result<Self, StoreError> {
        options.validate()?;
        if sm_engines.len() != usize::from(options.partitions) {
            return Err(StoreError::Options(
                "one state-machine engine per partition",
            ));
        }
        let config = raft_config("vn-store")?;
        let replica = replica_identity(&log_engine, &tag_key, options.partitions).await?;
        let mut engines = EngineReleaseGuard::default();
        engines.track(&log_engine);
        for sm in &sm_engines {
            engines.track(sm);
        }
        let mut partitions = Vec::with_capacity(sm_engines.len());
        // One group-commit writer for the shared log database (ADR-0008 §D2).
        let writer = LogWriter::spawn(Arc::clone(&log_engine), GroupCommitConfig::default());
        for (p, sm) in (0u16..).zip(sm_engines) {
            partitions.push(
                Partition::open_on(
                    p,
                    replica,
                    writer.clone(),
                    sm,
                    tag_key.clone(),
                    Arc::clone(&config),
                )
                .await?,
            );
        }
        tracing::info!(
            node = options.node.get(),
            replica,
            partitions = partitions.len(),
            "framework store open"
        );
        Ok(Self {
            node: options.node,
            replica,
            partitions,
            view: ControlView::default(),
            dead_proof_skipped: std::sync::atomic::AtomicU64::new(0),
            engines,
        })
    }

    /// This store's bus node (this spawn).
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The store replica's Raft voter id: persisted in the shared log DB at the first initialisation and stable
    /// across restarts, whatever NodeId the store is enrolled under (T4code-2).
    pub fn replica_id(&self) -> u64 {
        self.replica
    }

    /// The followed lease table and id-block grants.
    pub fn view(&self) -> &ControlView {
        &self.view
    }

    /// The partition holding `cell`'s checkpoints.
    pub fn partition_of(&self, cell: CellId) -> Option<&Partition> {
        let n = u64::try_from(self.partitions.len()).ok()?;
        let idx = stable_hash(u64::from(cell.get())).checked_rem(n)?;
        self.partitions.get(usize::try_from(idx).ok()?)
    }

    /// `CheckpointWrite` (ADR-0008 §D4): validates `bytes` from the authenticated `writer` and makes the batch
    /// durable. `now` is this leader's tick.
    pub async fn write_checkpoint(
        &self,
        writer: NodeId,
        bytes: &[u8],
        links: &dyn LinkVerifier,
        now: Tick,
    ) -> Result<CheckpointAck, CheckpointError> {
        self.write_checkpoint_skipping(writer, bytes, links, now)
            .await
            .map(|w| w.ack)
    }

    /// [`Store::write_checkpoint`] that also returns the records and Offer copies left out for a dead proof (ADR-0003
    /// rev 4.3 §9.1, N1-1): the leader validates (step 1: a failure is a refusal and a `repl` event), then strips the
    /// dead-proof entries (step 2: no event) and proposes the stripped batch, so every replica applies the same
    /// bytes. More than [`vn_repl::checkpoint::MAX_SKIPPED`] skips: `Unavailable`, nothing stored. A write under a
    /// lease the gate holds closed (rev 4.2 §2.3) is `Recovering`.
    pub async fn write_checkpoint_skipping(
        &self,
        writer: NodeId,
        bytes: &[u8],
        links: &dyn LinkVerifier,
        now: Tick,
    ) -> Result<CheckpointWritten, CheckpointError> {
        let Ok(batch) = decode_batch(bytes) else {
            security::repl(
                "pair_violation",
                CellId::new(0),
                writer,
                &"undecodable checkpoint batch",
            );
            return Err(CheckpointError::Undecodable);
        };
        let Ok(payload) = BoundedBytes::from_slice(bytes) else {
            return Err(CheckpointError::Undecodable);
        };
        let partition = self
            .partition_of(batch.cell)
            .ok_or_else(|| CheckpointError::Unavailable("no partitions".into()))?;
        let lease = self.view.lease(batch.cell);
        for _ in 0..CONFLICT_RETRIES {
            let (floor, prev, gate) = partition.read(|core| {
                let slot = core.cell(batch.cell);
                (
                    slot.and_then(|s| s.floor),
                    slot.and_then(|s| s.latest.as_ref().map(|l| Arc::clone(&l.batch))),
                    slot.and_then(|s| s.gate),
                )
            });
            // H6-12b: a fenced Cell's replacement writes nothing before its sweep result (no event: transient).
            if gate.is_some_and(|g| batch.lease_epoch > g) {
                tracing::debug!(cell = %batch.cell, lease = %batch.lease_epoch, "checkpoint refused: lease not open yet (rev 4.2 §2.3)");
                return Err(CheckpointError::Recovering);
            }
            let input = ValidationInput {
                writer,
                lease: lease.as_ref(),
                floor,
                prev: prev.as_deref(),
                ids: &self.view,
                history: &self.view,
                links,
                now,
            };
            let skipped = match validate_and_skip(&batch, &input) {
                Ok(s) => s,
                Err(rejection) => {
                    security::repl(rejection.event(), batch.cell, writer, &rejection);
                    return Err(CheckpointError::Rejected(rejection));
                }
            };
            let body = if skipped.is_empty() {
                payload.clone()
            } else {
                if skipped.len() > vn_repl::checkpoint::MAX_SKIPPED {
                    tracing::warn!(cell = %batch.cell, skipped = skipped.len(), "checkpoint: too many dead-proof records to skip; nothing stored (rev 4.3 §9.1 item 2)");
                    return Err(CheckpointError::Unavailable(
                        "too many dead-proof records".into(),
                    ));
                }
                let mut stripped = batch.clone();
                vn_repl::checkpoint::strip_skipped(&mut stripped, &skipped);
                encode_batch(&stripped)
                    .ok()
                    .and_then(|b| BoundedBytes::new(b).ok())
                    .ok_or(CheckpointError::Undecodable)?
            };
            let cmd = StoreCommand::Write {
                writer,
                prev: prev.as_ref().map(|b| b.stamp()),
                batch: body,
            };
            match partition.propose(cmd).await {
                Ok(StoreResponse::Ack { stamp, index }) => {
                    tracing::debug!(
                        cell = batch.cell.get(),
                        ?stamp,
                        index,
                        bytes = bytes.len(),
                        skipped = skipped.len(),
                        "checkpoint durable"
                    );
                    if !skipped.is_empty() {
                        self.dead_proof_skipped.fetch_add(
                            u64::try_from(skipped.len()).unwrap_or(u64::MAX),
                            std::sync::atomic::Ordering::Relaxed,
                        );
                        tracing::info!(cell = %batch.cell, lease = %batch.lease_epoch, skipped = ?skipped, "store.checkpoint_dead_proof_skipped: records with a dead proof left out (C6 liveness, rev 4.3 §9.1)");
                    }
                    return Ok(CheckpointWritten {
                        ack: CheckpointAck { stamp, index },
                        skipped,
                    });
                }
                Ok(StoreResponse::Recovering) => return Err(CheckpointError::Recovering),
                Ok(StoreResponse::Conflict) => continue,
                Ok(StoreResponse::Fenced { floor }) => {
                    return Err(CheckpointError::Fenced { floor });
                }
                Ok(StoreResponse::Stale { stored }) => {
                    return Err(CheckpointError::Stale { stored });
                }
                Ok(other) => {
                    return Err(CheckpointError::Unavailable(format!(
                        "unexpected response {other:?}"
                    )));
                }
                Err(e) => return Err(CheckpointError::Unavailable(e.to_string())),
            }
        }
        Err(CheckpointError::Conflict)
    }

    /// `CheckpointWrite` of a decoded batch (the bus already decoded it with the same bounded codec).
    pub async fn write_batch(
        &self,
        writer: NodeId,
        batch: &CheckpointBatch,
        links: &dyn LinkVerifier,
        now: Tick,
    ) -> Result<CheckpointAck, CheckpointError> {
        let bytes = encode_batch(batch).map_err(|_| CheckpointError::Undecodable)?;
        self.write_checkpoint(writer, &bytes, links, now).await
    }

    /// [`Store::write_batch`] returning the skipped entities too (ADR-0003 rev 4.3 §9.1).
    pub async fn write_batch_skipping(
        &self,
        writer: NodeId,
        batch: &CheckpointBatch,
        links: &dyn LinkVerifier,
        now: Tick,
    ) -> Result<CheckpointWritten, CheckpointError> {
        let bytes = encode_batch(batch).map_err(|_| CheckpointError::Undecodable)?;
        self.write_checkpoint_skipping(writer, &bytes, links, now)
            .await
    }

    /// Records written so far without their dead-proof records (`store.checkpoint_dead_proof_skipped`).
    pub fn dead_proof_skipped(&self) -> u64 {
        self.dead_proof_skipped
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The newest committed batch of `cell` at a lease ≤ `lease_epoch`, kept batches included (rev 4.3 §9.2), and
    /// the fence floor. With `fenced` the lease is first recorded as fenced (rev 4.2 §2.3; one replicated command):
    /// its batch is kept until [`Store::close_lease`] and later leases are gated until [`Store::open_lease`]; the
    /// store's continuity for the Cell rises above the lease at once.
    pub async fn latest_at(
        &self,
        cell: CellId,
        lease_epoch: LeaseEpoch,
        fenced: bool,
    ) -> Result<(Option<LeaseEpoch>, Option<Arc<CheckpointBatch>>), StoreError> {
        let partition = self
            .partition_of(cell)
            .ok_or(StoreError::Options("no partitions"))?;
        if fenced {
            self.view.fenced(cell, lease_epoch);
            match partition
                .propose(StoreCommand::Fence { cell, lease_epoch })
                .await?
            {
                StoreResponse::Ok => {}
                other => {
                    return Err(StoreError::Raft(format!(
                        "fence of {cell}@{lease_epoch} not applied: {other:?}"
                    )));
                }
            }
        }
        Ok(partition.read(|core| {
            let slot = core.cell(cell);
            (
                slot.and_then(|s| s.floor),
                slot.and_then(|s| s.latest_at(lease_epoch))
                    .map(|l| Arc::clone(&l.batch)),
            )
        }))
    }

    /// `CheckpointOpen{cell, lease_epoch}` (rev 4.2 §2.3): writes under that lease are accepted again.
    pub async fn open_lease(
        &self,
        cell: CellId,
        lease_epoch: LeaseEpoch,
    ) -> Result<(), StoreError> {
        self.control(StoreCommand::Open { cell, lease_epoch }, cell)
            .await
    }

    /// `SweepClosed{cell, lease_epoch}` (rev 4.3 §9.2 item 4): the fenced lease's kept batch may go.
    pub async fn close_lease(
        &self,
        cell: CellId,
        lease_epoch: LeaseEpoch,
    ) -> Result<(), StoreError> {
        self.control(StoreCommand::Close { cell, lease_epoch }, cell)
            .await
    }

    async fn control(&self, cmd: StoreCommand, cell: CellId) -> Result<(), StoreError> {
        let partition = self
            .partition_of(cell)
            .ok_or(StoreError::Options("no partitions"))?;
        match partition.propose(cmd).await? {
            StoreResponse::Ok => Ok(()),
            other => Err(StoreError::Raft(format!("unexpected response {other:?}"))),
        }
    }

    /// The latest committed batch and fence floor of `cell` (the cell manager's sweep evidence; no floor change).
    pub fn latest(&self, cell: CellId) -> (Option<LeaseEpoch>, Option<Arc<CheckpointBatch>>) {
        self.partition_of(cell).map_or((None, None), |p| {
            p.read(|core| {
                let slot = core.cell(cell);
                (
                    slot.and_then(|s| s.floor),
                    slot.and_then(|s| s.latest.as_ref().map(|l| Arc::clone(&l.batch))),
                )
            })
        })
    }

    /// `CheckpointRecover{cell, lease_epoch}`: raises the floor and returns the last batch, in one apply.
    pub async fn recover(
        &self,
        cell: CellId,
        lease_epoch: LeaseEpoch,
    ) -> Result<Recovered, StoreError> {
        let partition = self
            .partition_of(cell)
            .ok_or(StoreError::Options("no partitions"))?;
        match partition
            .propose(StoreCommand::Recover { cell, lease_epoch })
            .await?
        {
            StoreResponse::Recovered { floor, batch } => {
                let batch = match batch {
                    Some(b) => Some(decode_batch(b.as_slice()).map_err(|_| {
                        StoreError::Storage(StorageError::Decode(
                            "stored checkpoint does not decode".into(),
                        ))
                    })?),
                    None => None,
                };
                Ok(Recovered { floor, batch })
            }
            other => Err(StoreError::Raft(format!("unexpected response {other:?}"))),
        }
    }

    fn partition_by_key(&self, key: u64) -> Option<&Partition> {
        let n = u64::try_from(self.partitions.len()).ok()?;
        let idx = stable_hash(key).checked_rem(n)?;
        self.partitions.get(usize::try_from(idx).ok()?)
    }

    async fn record(
        &self,
        key: u64,
        cmd: crate::records::RecordCommand,
    ) -> Result<crate::records::RecordOutcome, StoreError> {
        let p = self
            .partition_by_key(key)
            .ok_or(StoreError::Options("no partitions"))?;
        match p.propose(StoreCommand::Record(cmd)).await? {
            StoreResponse::Record(o) => Ok(o),
            other => Err(StoreError::Raft(format!("unexpected response {other:?}"))),
        }
    }

    /// Persists `auth`'s session record (ADR-0008 §D3; partition key PlayerId). The highest version wins.
    pub async fn put_session(
        &self,
        r: &vn_bus::msg::SessionRecord,
    ) -> Result<crate::records::RecordOutcome, StoreError> {
        use vn_bus::msg::SessionState as Bus;
        let state = match r.state {
            Bus::Active => crate::records::SessionState::Active,
            Bus::Linger => crate::records::SessionState::Linger,
            Bus::Closed => crate::records::SessionState::Closed,
        };
        let updated = vn_types::UnixMillis::new(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        );
        let entry = crate::records::SessionEntry {
            session: r.session,
            player: r.player,
            gateway: r.gateway,
            state,
            version: r.version,
            updated,
        };
        self.record(
            r.player.get(),
            crate::records::RecordCommand::PutSession(entry),
        )
        .await
    }

    /// The session records of `player`.
    pub fn sessions_of(&self, player: vn_types::PlayerId) -> Vec<crate::records::SessionEntry> {
        self.partition_by_key(player.get())
            .map(|p| p.read(|c| c.records().sessions_of(player)))
            .unwrap_or_default()
    }

    /// Inserts an identity link once (`key` = `auth`'s keyed hash of (provider, subject)).
    pub async fn put_identity(
        &self,
        key: [u8; 32],
        link: crate::records::IdentityLink,
    ) -> Result<crate::records::RecordOutcome, StoreError> {
        self.record(
            identity_partition_key(&key),
            crate::records::RecordCommand::PutIdentity { key, link },
        )
        .await
    }

    /// The identity link for `key`.
    pub fn identity(&self, key: &[u8; 32]) -> Option<crate::records::IdentityLink> {
        self.partition_by_key(identity_partition_key(key))
            .and_then(|p| p.read(|c| c.records().identity(key).cloned()))
    }

    /// Sets `player`'s lock record (L11; the version must increase).
    pub async fn put_lock(
        &self,
        player: vn_types::PlayerId,
        lock: crate::records::LockRecord,
    ) -> Result<crate::records::RecordOutcome, StoreError> {
        self.record(
            player.get(),
            crate::records::RecordCommand::PutLock { player, lock },
        )
        .await
    }

    /// Clears `player`'s lock at `version`.
    pub async fn clear_lock(
        &self,
        player: vn_types::PlayerId,
        version: u64,
    ) -> Result<crate::records::RecordOutcome, StoreError> {
        self.record(
            player.get(),
            crate::records::RecordCommand::ClearLock { player, version },
        )
        .await
    }

    /// `player`'s lock record.
    pub fn lock(&self, player: vn_types::PlayerId) -> Option<crate::records::LockRecord> {
        self.partition_by_key(player.get())
            .and_then(|p| p.read(|c| c.records().lock(player).cloned()))
    }

    /// Drops session records last updated before `before` on every partition (30-day retention).
    pub async fn prune_sessions(&self, before: vn_types::UnixMillis) -> Result<(), StoreError> {
        for p in &self.partitions {
            p.propose(StoreCommand::Record(
                crate::records::RecordCommand::PruneSessions { before },
            ))
            .await?;
        }
        Ok(())
    }

    /// Drops a retired Cell's checkpoint state.
    pub async fn retire(&self, cell: CellId) -> Result<(), StoreError> {
        let partition = self
            .partition_of(cell)
            .ok_or(StoreError::Options("no partitions"))?;
        partition
            .propose(StoreCommand::Retire { cell })
            .await
            .map(|_| ())
    }

    /// Every Cell's latest committed batch, for cold start (ADR-0008 §D4), in (partition, Cell) order.
    pub fn latest_batches(&self) -> Vec<CommittedBatch> {
        let mut out = Vec::new();
        for p in &self.partitions {
            p.read(|core| {
                for (_, slot) in core.cells() {
                    if let Some(stored) = &slot.latest {
                        out.push(CommittedBatch {
                            partition: p.id(),
                            floor: slot.floor,
                            stored: stored.clone(),
                        });
                    }
                }
            });
        }
        out
    }

    /// Cells with checkpoint state.
    pub fn cells(&self) -> BTreeSet<CellId> {
        let mut out = BTreeSet::new();
        for p in &self.partitions {
            p.read(|core| out.extend(core.cells().map(|(c, _)| *c)));
        }
        out
    }

    /// An exact cut of every partition for a backup (ADR-0008 §D6: "a cluster of one takes all marks under one apply
    /// barrier"): every partition's state is copied while every partition's read lock is held at once, so no
    /// checkpoint lands between two partitions' copies. The copies are cheap (batches are shared `Arc`s), so appliers
    /// pause only for them; the logical streams are encoded after the locks are released. `tick` is this store's
    /// cluster tick (the manifest's cut skew is measured on the cluster timeline against the cell manager's image,
    /// never on the wall clock).
    pub fn backup_cut(&self, tick: Tick) -> Result<StoreCut, StoreError> {
        use crate::storage::StateMachineCore;
        let mut cores = Vec::with_capacity(self.partitions.len());
        cut_all(&self.partitions, &mut cores);
        let mut partitions = Vec::with_capacity(cores.len());
        let mut marks = crate::backup::HighWaterMarks::new();
        for (id, core) in &cores {
            core.raise_marks(&mut marks);
            partitions.push(PartitionImage {
                id: *id,
                state: <CheckpointCore as StateMachineCore<StoreConfig>>::encode_state(core)?,
            });
        }
        tracing::info!(
            partitions = partitions.len(),
            bytes = partitions.iter().map(|p| p.state.len()).sum::<usize>(),
            tick = tick.get(),
            "store backup cut taken"
        );
        Ok(StoreCut {
            tick,
            partitions,
            marks,
        })
    }

    /// True if no partition holds any state (a store opened on a fresh data directory).
    pub fn is_empty(&self) -> bool {
        self.partitions
            .iter()
            .all(|p| p.read(CheckpointCore::is_empty))
    }

    /// Restores a verified backup into this **fresh** store (ADR-0008 §D6; `vn restore` on a stopped world, into a
    /// new data directory). Every id high-water mark and epoch maximum is advanced past anything issued since the
    /// cut (`advance_for_restore`); every Cell's latest batch comes back with its fence floor advanced the same way
    /// (lease_epoch is per lease), so no lease from before the restore can write again and the cell manager's next
    /// grant (≥ the advanced lease-epoch mark) is above it; identity links come back (PlayerId continuity); sessions
    /// are invalidated and placement locks dropped. Returns the advanced marks, which the cell manager's and `auth`'s
    /// restores must use. Partition states are decoded with the bounded decoders and each Cell is checked against
    /// this store's partitioning (backups are untrusted input even after their signature verified).
    pub async fn restore_from_backup(
        &self,
        contents: &crate::archive::BackupContents,
        plan: &RestorePlan,
    ) -> Result<RestoreReport, RestoreError> {
        use crate::backup::{advance_for_restore, advance_lease_epoch};
        use crate::storage::StateMachineCore;
        let manifest = &contents.manifest;
        if manifest.world_id() != plan.world {
            return Err(RestoreError::Refused("the backup belongs to another world"));
        }
        if usize::from(manifest.partitions) != self.partitions.len()
            || contents.partitions.len() != self.partitions.len()
        {
            return Err(RestoreError::Refused(
                "partition count differs (an offline `vn restore --partitions N` re-partitions)",
            ));
        }
        if !self.is_empty() {
            return Err(RestoreError::Refused(
                "restore runs into a fresh data directory only",
            ));
        }
        let snapshot = manifest.snapshot_time();
        let marks = manifest
            .high_water_marks()
            .map_err(|e| RestoreError::Archive(e.to_string()))?;
        let advanced = advance_for_restore(&marks, &plan.live, snapshot, plan.now, &plan.caps)
            .map_err(RestoreError::Advance)?;
        let mut report = RestoreReport {
            marks: advanced,
            cells: 0,
            identities: 0,
            sessions_dropped: 0,
            locks_dropped: 0,
        };
        for (p, bytes) in (0u16..).zip(&contents.partitions) {
            let mut core = CheckpointCore::new();
            <CheckpointCore as StateMachineCore<StoreConfig>>::restore_state(&mut core, bytes)
                .map_err(|e| RestoreError::Archive(format!("partition {p}: {e}")))?;
            for (cell, slot) in core.cells() {
                if self.partition_of(*cell).map(Partition::id) != Some(p) {
                    return Err(RestoreError::Archive(format!(
                        "{cell} is not partition {p}'s"
                    )));
                }
                let stored = slot
                    .floor
                    .into_iter()
                    .chain(slot.latest.as_ref().map(|s| s.batch.lease_epoch))
                    .max()
                    .unwrap_or(LeaseEpoch::ZERO);
                let floor = advance_lease_epoch(stored, None, snapshot, plan.now, &plan.caps)
                    .map_err(RestoreError::Advance)?;
                let (writer, batch) = match &slot.latest {
                    Some(s) => (
                        s.writer,
                        Some(
                            encode_batch(&s.batch)
                                .ok()
                                .and_then(|b| BoundedBytes::new(b).ok())
                                .ok_or_else(|| {
                                    RestoreError::Archive(format!("{cell}: batch too large"))
                                })?,
                        ),
                    ),
                    None => (NodeId::new(0), None),
                };
                let target = self
                    .partition_of(*cell)
                    .ok_or(RestoreError::Refused("no partitions"))?;
                match target
                    .propose(StoreCommand::RestoreCell {
                        cell: *cell,
                        floor,
                        writer,
                        batch,
                    })
                    .await
                    .map_err(RestoreError::Store)?
                {
                    StoreResponse::Ok => report.cells = report.cells.saturating_add(1),
                    other => {
                        return Err(RestoreError::Archive(format!(
                            "{cell}: restore refused ({other:?})"
                        )));
                    }
                }
            }
            let (sessions, _, locks) = core.records().counts();
            report.sessions_dropped = report.sessions_dropped.saturating_add(sessions);
            report.locks_dropped = report.locks_dropped.saturating_add(locks);
            for (key, link) in core.records().identities() {
                match self
                    .put_identity(*key, link.clone())
                    .await
                    .map_err(RestoreError::Store)?
                {
                    crate::records::RecordOutcome::Applied => {
                        report.identities = report.identities.saturating_add(1);
                    }
                    other => {
                        return Err(RestoreError::Archive(format!(
                            "identity link refused ({other:?})"
                        )));
                    }
                }
            }
        }
        self.persist_all().await.map_err(RestoreError::Store)?;
        tracing::warn!(
            cells = report.cells,
            identities = report.identities,
            sessions_dropped = report.sessions_dropped,
            locks_dropped = report.locks_dropped,
            snapshot_unix_ms = snapshot.get(),
            "store restored from a backup: ids and epochs advanced, sessions invalidated"
        );
        Ok(report)
    }

    /// Takes a durable point on every partition (planned stop, ADR-0008 §D4).
    pub async fn persist_all(&self) -> Result<(), StoreError> {
        for p in &self.partitions {
            p.persist_now().await?;
        }
        Ok(())
    }

    /// Stops every partition and waits (≤5 s) until openraft's tasks released the engines, so the files can be
    /// reopened (redb holds an exclusive file lock while open).
    pub async fn shutdown(self) -> Result<(), StoreError> {
        for p in &self.partitions {
            p.shutdown().await?;
        }
        let Store {
            partitions,
            engines,
            ..
        } = self;
        drop(partitions);
        engines.wait(Duration::from_secs(5)).await;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Backup cut and restore (ADR-0008 §D6)
// ---------------------------------------------------------------------------------------------------------------

/// One partition's logical stream in a backup cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionImage {
    /// The partition.
    pub id: u16,
    /// Its `CheckpointCore` logical stream (the Raft snapshot format).
    pub state: Vec<u8>,
}

/// An exact cut of every store partition ([`Store::backup_cut`]).
#[derive(Debug, Clone, PartialEq)]
pub struct StoreCut {
    /// The store's cluster tick at the cut.
    pub tick: Tick,
    /// Every partition, in order.
    pub partitions: Vec<PartitionImage>,
    /// The id high-water marks and epoch maxima the cut holds (lease epochs and floors, Cells, EntityId blocks,
    /// writer NodeIds, SessionIds).
    pub marks: crate::backup::HighWaterMarks,
}

/// Copies every partition's state while holding every partition's read lock at once (nested; the depth is the
/// partition count, at most 256), so no apply lands between two partitions' copies. An apply takes only its own
/// partition's lock, so the nesting cannot deadlock with appliers.
fn cut_all(parts: &[Partition], out: &mut Vec<(u16, CheckpointCore)>) {
    let Some((first, rest)) = parts.split_first() else {
        return;
    };
    first.read(|core| {
        out.push((first.id(), core.clone()));
        cut_all(rest, out);
    });
}

/// What a restore needs besides the archive.
#[derive(Debug, Clone)]
pub struct RestorePlan {
    /// The world being restored (the archive must name it).
    pub world: vn_types::WorldId,
    /// Now (wall clock, S6 age; a snapshot after now is refused).
    pub now: vn_types::UnixMillis,
    /// The issue caps the issuers enforce.
    pub caps: crate::backup::IssueCaps,
    /// Marks of `--from-live` data directories and any reachable surviving voter.
    pub live: Vec<crate::backup::HighWaterMarks>,
}

/// What [`Store::restore_from_backup`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// The advanced id high-water marks and epoch floors: the cell manager's and `auth`'s restores use these.
    pub marks: crate::backup::HighWaterMarks,
    /// Cells restored.
    pub cells: usize,
    /// Identity links restored.
    pub identities: usize,
    /// Session records invalidated (not restored).
    pub sessions_dropped: usize,
    /// Placement locks dropped.
    pub locks_dropped: usize,
}

/// Why a restore failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RestoreError {
    /// The restore is not allowed here.
    #[error("restore refused: {0}")]
    Refused(&'static str),
    /// The archive's content is invalid.
    #[error("backup content: {0}")]
    Archive(String),
    /// Advancing ids and epochs failed (a future snapshot, or an id space would be exhausted).
    #[error(transparent)]
    Advance(crate::backup::RestoreError),
    /// The store failed.
    #[error(transparent)]
    Store(StoreError),
}
