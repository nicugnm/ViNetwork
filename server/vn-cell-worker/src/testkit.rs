// SPDX-License-Identifier: MIT OR Apache-2.0
//! In-memory bus, store and cell-manager fakes and a deterministic cluster simulator (feature `testkit`).
//!
//! Test doubles, not production code: keys are keyed hashes (unforgeable only against code that holds no other
//! node's secret, which is all a Byzantine actor in these tests gets), the cell manager answers `AuthorityFetch` from
//! an oracle over the simulated workers instead of walking the forwarding chain, and the store keeps everything in
//! memory. What is real: the cell workers, the A3 views, C6 batch validation (`vn_repl::validate_batch`), the
//! reference sweep (`vn_repl::sweep`), fence floors and lease epochs.
//!
//! The simulator is single-threaded and seeded: the same seed and crash plan give the same run.
// Test doubles behind a feature flag: the I0 ingress deny list does not apply to them.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use vn_repl::{
    AuthorityRecord, AuthorityRecordBody, AuthorityView, BatchRules, CheckpointBatch, DecisionId,
    Digest32, Kinematics, LiveReport, Outcome, Resolve, ResolveBody, Signature64, StreamMirror,
    ViewConfig, Winner, sweep, validate_batch,
};
use vn_spatial::{CellLease, PartitionMap, SequentialIds, Vec2, WorldData, WorldMap};
use vn_types::{
    AuthorityEpoch, CellId, CellLeaseToken, EntityId, EntityIdBlock, EntityIdBlockIndex,
    LeaseEpoch, NodeId, OwnershipEpoch, PlayerId, SessionId, Tick, TickSpan, Vec3,
};

use crate::cell::CellPhase;
use crate::config::WorkerConfig;
use crate::ctx::{ClusterView, KeyRing};
use crate::events::SecurityEvent;
use crate::msg::{
    Endpoint, Envelope, GrantMode, LeaseGrant, Message, OwnerUpdate, StoreRefusal, SweepAction,
};
use crate::quarantine::QuarantineAction;
use crate::worker::CellWorker;

// ---------------------------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------------------------

fn mac(secret: u64, d: &Digest32) -> Signature64 {
    // Keyed FNV-1a over (secret ‖ digest), expanded to 64 bytes. Test-only.
    let mut out = [0u8; 64];
    for (i, chunk) in out.chunks_mut(8).enumerate() {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ secret.rotate_left(i as u32);
        for b in secret
            .to_le_bytes()
            .iter()
            .chain(d.0.iter())
            .chain((i as u64).to_le_bytes().iter())
        {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        chunk.copy_from_slice(&h.to_le_bytes());
    }
    Signature64(out)
}

fn node_secret(n: NodeId) -> u64 {
    0x6e6f_6465_0000_0000 ^ u64::from(n.get()).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}
const CM_SECRET: u64 = 0x636d_5f73_6563_7265;

/// Test key ring: node `n` signs with `node_secret(n)`, the cell manager with a fixed secret.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestKeys;

impl KeyRing for TestKeys {
    fn verify_node(&self, node: NodeId, digest: &Digest32, sig: &Signature64) -> bool {
        mac(node_secret(node), digest) == *sig
    }
    fn verify_cm(&self, digest: &Digest32, sig: &Signature64) -> bool {
        mac(CM_SECRET, digest) == *sig
    }
}

/// A node's test signer.
#[derive(Debug, Clone, Copy)]
pub struct TestSigner(pub NodeId);

impl vn_repl::OfferSigner for TestSigner {
    fn node(&self) -> NodeId {
        self.0
    }
    fn sign(&self, d: &Digest32) -> Signature64 {
        mac(node_secret(self.0), d)
    }
}

/// Signs as the cell manager.
pub fn cm_sign(d: &Digest32) -> Signature64 {
    mac(CM_SECRET, d)
}

// ---------------------------------------------------------------------------------------------------------------
// Deterministic RNG
// ---------------------------------------------------------------------------------------------------------------

/// xorshift64*.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// A generator from a seed (0 is mapped to a constant).
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x2545_f491_4f6c_dd1d
        } else {
            seed
        })
    }
    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    /// Uniform in `[0, n)` (n > 0).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }
    /// Uniform in `[lo, hi)`.
    pub fn range_f32(&mut self, lo: f32, hi: f32) -> f32 {
        let u = (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32;
        lo + (hi - lo) * u
    }
}

// ---------------------------------------------------------------------------------------------------------------
// World
// ---------------------------------------------------------------------------------------------------------------

/// A rectangular test world of `nx × ny` square Regions of `edge` metres, two layer groups (G7), Cells of
/// `cell_edge` metres.
pub fn grid_world(nx: u16, ny: u16, edge: f64, cell_edge: f64) -> WorldData {
    let mut regions = Vec::new();
    for ix in 0..nx {
        for iy in 0..ny {
            let (x0, y0) = (f64::from(ix) * edge, f64::from(iy) * edge);
            regions.push(vn_spatial::RegionData {
                id: ix * ny + iy + 1,
                name: format!("r{ix}_{iy}"),
                county: if ix % 2 == 0 {
                    "West".into()
                } else {
                    "East".into()
                },
                polygon: vec![
                    [x0, y0],
                    [x0 + edge, y0],
                    [x0 + edge, y0 + edge],
                    [x0, y0 + edge],
                ],
                cell_edge_m: None,
            });
        }
    }
    let first: Vec<u16> = (1..=ny).collect();
    WorldData {
        regions,
        layer_groups: vec![vn_spatial::LayerGroupData {
            id: 900,
            name: "west-strip".into(),
            regions: first,
            l_max: 1,
            preset: None,
            approach_strip_m: None,
        }],
        cells: vn_spatial::CellSeedData {
            cell_edge_m: cell_edge,
            min_edge_m: 64.0,
        },
    }
}

/// The partition map of a world (sequential ids from 1).
pub fn partition(data: &WorldData) -> PartitionMap {
    let world = match WorldMap::build(data) {
        Ok(w) => w,
        Err(e) => unreachable_world(e),
    };
    match PartitionMap::build_static(Arc::new(world), &mut SequentialIds::default()) {
        Ok(m) => m,
        Err(e) => unreachable_partition(e),
    }
}

fn unreachable_world(e: vn_spatial::MapError) -> WorldMap {
    panic!("test world invalid: {e}")
}
fn unreachable_partition(e: vn_spatial::PartitionError) -> PartitionMap {
    panic!("test partition invalid: {e}")
}

// ---------------------------------------------------------------------------------------------------------------
// Store fake
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct StoredCell {
    floor: LeaseEpoch,
    last: Option<CheckpointBatch>,
}

/// The framework store fake: fence floors, `(lease_epoch, tick)` ordering and C6 validation (ADR-0008 §D4).
pub struct FakeStore {
    cells: BTreeMap<CellId, StoredCell>,
    view: ClusterView,
    rules: BatchRules,
    /// Every entity that ever appeared in a committed batch (record or Offer copy).
    pub ever_committed: BTreeSet<EntityId>,
    /// Refusals (cell, reason) for assertions.
    pub refusals: Vec<(CellId, StoreRefusal)>,
    /// Committed batches.
    pub commits: u64,
}

impl FakeStore {
    fn new(map: PartitionMap, rules: BatchRules) -> Self {
        Self {
            cells: BTreeMap::new(),
            view: ClusterView::new(map, Arc::new(TestKeys)),
            rules,
            ever_committed: BTreeSet::new(),
            refusals: Vec::new(),
            commits: 0,
        }
    }

    /// The last committed batch of a Cell.
    pub fn last(&self, cell: CellId) -> Option<&CheckpointBatch> {
        self.cells.get(&cell).and_then(|c| c.last.as_ref())
    }

    fn handle(&mut self, env: Envelope, now: Tick, out: &mut Vec<Envelope>) {
        match env.body {
            Message::LeaseInfo { cell, lease, .. } => self.view.set_lease(cell, lease),
            Message::IdBlock(b) => self.view.add_block(b, now),
            Message::CheckpointWrite(batch) => {
                let cell = batch.cell;
                let stamp = batch.stamp();
                let writer = batch.writer;
                let st = self.cells.entry(cell).or_default();
                let holder =
                    vn_repl::BatchContext::lease_holder(&self.view, cell, batch.lease_epoch);
                let current = vn_repl::AuthorityContext::current_lease(&self.view, cell);
                let reason = if batch.lease_epoch < st.floor
                    || holder != Some(writer)
                    || current != Some(batch.lease_epoch)
                {
                    Some(StoreRefusal::Fenced)
                } else if st.last.as_ref().is_some_and(|l| stamp <= l.stamp()) {
                    Some(StoreRefusal::Stale)
                } else {
                    validate_batch(&batch, st.last.as_ref(), &self.view, &self.rules)
                        .err()
                        .map(|e| StoreRefusal::Invalid(e.event_kind()))
                };
                let body = match reason {
                    Some(r) => {
                        self.refusals.push((cell, r));
                        Message::CheckpointRefused {
                            cell,
                            stamp,
                            reason: r,
                        }
                    }
                    None => {
                        for e in batch.entities.iter() {
                            self.ever_committed.insert(e.record.id);
                        }
                        for c in batch.offer_copies.iter() {
                            self.ever_committed.insert(c.record.id);
                        }
                        st.last = Some(*batch);
                        self.commits = self.commits.saturating_add(1);
                        Message::CheckpointWritten { cell, stamp }
                    }
                };
                out.push(Envelope {
                    from: Endpoint::Store,
                    to: Endpoint::Worker(writer),
                    lease: None,
                    body,
                });
            }
            Message::CheckpointRecover { cell, lease_epoch } => {
                let st = self.cells.entry(cell).or_default();
                st.floor = st.floor.max(lease_epoch);
                let batch = st.last.clone().map(Box::new);
                if let Some(node) =
                    vn_repl::BatchContext::lease_holder(&self.view, cell, lease_epoch)
                {
                    out.push(Envelope {
                        from: Endpoint::Store,
                        to: Endpoint::Worker(node),
                        lease: None,
                        body: Message::CheckpointRecovered {
                            cell,
                            lease_epoch,
                            batch,
                        },
                    });
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Cell-manager fake
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct PendingSweep {
    fenced: BTreeSet<CellId>,
    started: Tick,
    awaiting: BTreeMap<CellId, BTreeSet<NodeId>>,
    reports: Vec<LiveReport>,
}

/// Statistics of the cell-manager fake.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CmStats {
    /// Sweeps run.
    pub sweeps: u64,
    /// Contested decisions (A4 alerts).
    pub contested: u64,
    /// Resolves issued.
    pub resolves: u64,
    /// Fetches answered.
    pub records: u64,
    /// Escalations received.
    pub escalations: u64,
    /// Quarantine actions received.
    pub quarantines: Vec<QuarantineAction>,
    /// Every sweep decision with its tick and the fenced set (diagnostics).
    pub decisions: Vec<(Tick, Vec<CellId>, vn_repl::SweepDecision)>,
    /// The live reports each sweep used, with its tick (diagnostics).
    pub reports: Vec<(Tick, Vec<LiveReport>)>,
}

/// The cell-manager fake (lease authority, node sessions, id blocks, sweep, Resolve).
pub struct FakeCellManager {
    leases: BTreeMap<CellId, (NodeId, LeaseEpoch)>,
    history: Vec<(CellId, CellLease)>,
    last_hb: BTreeMap<NodeId, Tick>,
    dead: BTreeSet<NodeId>,
    next_block: u64,
    next_decision: u64,
    sweeps: Vec<PendingSweep>,
    max_seen: BTreeMap<EntityId, AuthorityEpoch>,
    /// Statistics.
    pub stats: CmStats,
}

/// Node-session TTL before fencing (contracts §5.4: reassignment ≥6 s after the last acknowledged heartbeat).
const REASSIGN_AFTER: TickSpan = TickSpan::from_secs(6);
/// How long the sweep waits for C4 reports (500 ms).
const REPORT_WAIT: TickSpan = TickSpan::from_ticks(15);

impl FakeCellManager {
    fn new() -> Self {
        Self {
            leases: BTreeMap::new(),
            history: Vec::new(),
            last_hb: BTreeMap::new(),
            dead: BTreeSet::new(),
            next_block: 1,
            next_decision: 1,
            sweeps: Vec::new(),
            max_seen: BTreeMap::new(),
            stats: CmStats::default(),
        }
    }

    /// The lease table.
    pub fn leases(&self) -> &BTreeMap<CellId, (NodeId, LeaseEpoch)> {
        &self.leases
    }

    fn token(&self, cell: CellId) -> Option<CellLeaseToken> {
        self.leases.get(&cell).map(|(_, e)| CellLeaseToken {
            cell,
            lease_epoch: *e,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Gateway double and clients
// ---------------------------------------------------------------------------------------------------------------

/// Acceleration limit of simulated bodies (m/s²). Test choice.
const CLIENT_ACCEL: f32 = 15.0;

/// The gateway node id used by the simulator.
pub const GATEWAY: NodeId = NodeId::new(10_000);

/// A gateway double: subscribes to every Cell, mirrors streams, runs an A3 view over the authority entries.
pub struct FakeGateway {
    /// The gateway's A3 view.
    pub view: AuthorityView,
    mirrors: BTreeMap<CellId, StreamMirror>,
    /// Security events its view raised.
    pub events: Vec<vn_repl::ReplEvent>,
    /// Corrections received (session, entity).
    pub corrections: Vec<(SessionId, EntityId)>,
    /// Ownership revocations received.
    pub revocations: Vec<(SessionId, EntityId)>,
    /// Ownership grants received (session, entity, epoch).
    pub grants: Vec<(SessionId, EntityId, OwnershipEpoch)>,
    /// Kicks received.
    pub kicks: Vec<(SessionId, &'static str)>,
    /// Keyframes received.
    pub keyframes: u64,
    /// Resync requests sent.
    pub resyncs: u64,
}

/// One simulated owner client.
#[derive(Debug, Clone)]
pub struct SimClient {
    /// The owned entity.
    pub entity: EntityId,
    /// The session.
    pub session: SessionId,
    /// The player.
    pub player: PlayerId,
    /// Ownership epoch held.
    pub ownership: OwnershipEpoch,
    /// Next sequence number.
    pub seq: u16,
    /// Position.
    pub pos: Vec3,
    /// Velocity.
    pub vel: Vec3,
    /// Desired velocity (the client accelerates toward it).
    pub target_vel: Vec3,
    /// Cheat mode: extra metres per update (0 = honest).
    pub cheat_extra_m: f32,
    /// Sending updates.
    pub active: bool,
}

// ---------------------------------------------------------------------------------------------------------------
// Simulator
// ---------------------------------------------------------------------------------------------------------------

/// Simulator parameters.
#[derive(Debug, Clone)]
pub struct SimConfig {
    /// RNG seed.
    pub seed: u64,
    /// Number of cell workers at start.
    pub workers: u32,
    /// The world.
    pub world: WorldData,
    /// Entities (one owner client each).
    pub entities: usize,
    /// Entity speed (m/s).
    pub speed: f32,
    /// Ticks between random heading changes.
    pub turn_every: u64,
    /// Adjusts the workers' configuration before the cluster starts (timing variants of trace replays).
    pub tweak: Option<fn(&mut WorkerConfig)>,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            seed: 1,
            workers: 3,
            world: grid_world(2, 2, 256.0, 64.0),
            entities: 24,
            speed: 8.0,
            turn_every: 300,
            tweak: None,
        }
    }
}

/// A violation the simulator observed.
#[derive(Debug, Clone, PartialEq)]
pub enum Violation {
    /// Two Cells hold the same entity ACTIVE.
    Duplicate {
        /// The entity.
        entity: EntityId,
        /// The Cells.
        cells: Vec<CellId>,
        /// When.
        tick: Tick,
    },
    /// A protected entity exists nowhere (or more than once) after settling.
    Lost {
        /// The entity.
        entity: EntityId,
        /// Copies found.
        copies: usize,
    },
}

/// The deterministic cluster simulator.
pub struct Sim {
    /// Current tick.
    pub now: Tick,
    cfg: WorkerConfig,
    map: PartitionMap,
    /// Cell workers by node (dead ones removed).
    pub workers: BTreeMap<NodeId, CellWorker>,
    next_node: u32,
    /// The cell-manager fake.
    pub cm: FakeCellManager,
    /// The store fake.
    pub store: FakeStore,
    /// The gateway double.
    pub gateway: FakeGateway,
    /// Owner clients.
    pub clients: Vec<SimClient>,
    bus: VecDeque<Envelope>,
    /// While true, owner updates are held back (a stalled gateway or server); released together when it turns false
    /// (the burst a stall delivers in one tick).
    pub hold_owner_updates: bool,
    held: Vec<Envelope>,
    rng: Rng,
    sim: SimConfig,
    bounds: (f32, f32, f32, f32),
    /// Violations seen so far.
    pub violations: Vec<Violation>,
    /// Security events collected from workers.
    pub events: Vec<SecurityEvent>,
    /// Envelopes delivered.
    pub delivered: u64,
    /// Envelopes delivered per message kind.
    pub counts: BTreeMap<&'static str, u64>,
    /// Wall time of every worker tick so far (ns), for the tick p99 gate.
    pub tick_ns: Vec<u64>,
    /// Fault injection on the cluster bus (ADR-0003 rev 4.2 trace replays): decides per envelope, when it would
    /// be delivered, whether it is delivered, dropped, delayed or replaced. Delayed and injected envelopes are
    /// not filtered again.
    pub fault: Option<FaultHook>,
    delayed: Vec<(Tick, Envelope)>,
}

/// What the fault hook does with one envelope.
#[derive(Debug, Clone, PartialEq)]
pub enum Fault {
    /// Deliver it now.
    Deliver,
    /// Lose it.
    Drop,
    /// Deliver it this many ticks later.
    Delay(u64),
    /// Lose it and deliver these instead, each after its delay in ticks (a scripted peer's answer).
    Replace(Vec<(u64, Envelope)>),
}

/// The fault hook: `(envelope, now) -> Fault`.
pub type FaultHook = Box<dyn FnMut(&Envelope, Tick) -> Fault>;

impl Sim {
    /// Builds a cluster: `workers` nodes, every Cell leased (round robin), entities spawned and owned.
    pub fn new(sim: SimConfig) -> Self {
        let map = partition(&sim.world);
        let b = map.world().bounds();
        let bounds = (
            b.min.x as f32,
            b.min.y as f32,
            b.max.x as f32,
            b.max.y as f32,
        );
        let mut cfg = match WorkerConfig::new(bounds.0 - 1000.0, bounds.1 - 1000.0) {
            Ok(c) => c,
            Err(_) => unreachable_cfg(),
        };
        if let Some(tweak) = sim.tweak {
            tweak(&mut cfg);
        }
        let mut s = Self {
            now: Tick::new(1),
            store: FakeStore::new(map.clone(), cfg.batch_rules),
            cfg,
            map,
            workers: BTreeMap::new(),
            next_node: 1,
            cm: FakeCellManager::new(),
            gateway: FakeGateway {
                view: AuthorityView::new(ViewConfig::default()),
                mirrors: BTreeMap::new(),
                events: Vec::new(),
                corrections: Vec::new(),
                revocations: Vec::new(),
                grants: Vec::new(),
                kicks: Vec::new(),
                keyframes: 0,
                resyncs: 0,
            },
            clients: Vec::new(),
            bus: VecDeque::new(),
            hold_owner_updates: false,
            held: Vec::new(),
            rng: Rng::new(sim.seed),
            sim,
            bounds,
            violations: Vec::new(),
            events: Vec::new(),
            delivered: 0,
            counts: BTreeMap::new(),
            tick_ns: Vec::new(),
            fault: None,
            delayed: Vec::new(),
        };
        for _ in 0..s.sim.workers {
            s.add_worker();
        }
        // Lease every Cell round robin (Fresh), then let grants and id blocks settle.
        let nodes: Vec<NodeId> = s.workers.keys().copied().collect();
        let cells: Vec<CellId> = s.map.cells().map(|c| c.id).collect();
        for (i, c) in cells.iter().enumerate() {
            let node = nodes
                .get(i % nodes.len().max(1))
                .copied()
                .unwrap_or(NodeId::new(1));
            s.grant(*c, node, LeaseEpoch::new(1), GrantMode::Fresh);
        }
        for _ in 0..3 {
            s.step();
        }
        for c in &cells {
            s.bus.push_back(Envelope {
                from: Endpoint::Gateway(GATEWAY),
                to: Endpoint::Cell(*c),
                lease: None,
                body: Message::Subscribe,
            });
        }
        // Spawn entities in random Cells and grant ownership.
        for i in 0..s.sim.entities {
            let x = s.rng.range_f32(bounds.0 + 5.0, bounds.2 - 5.0);
            let y = s.rng.range_f32(bounds.1 + 5.0, bounds.3 - 5.0);
            let pos = Vec3::new(x, y, 0.0);
            let Some(cell) = s.map.cell_at(vn_types::SpaceId::BASE, Vec2::from_vec3(pos)) else {
                continue;
            };
            let Some((node, _)) = s.cm.leases.get(&cell).copied() else {
                continue;
            };
            let now = s.now;
            let Some(w) = s.workers.get_mut(&node) else {
                continue;
            };
            let kin = Kinematics {
                pos,
                ..Kinematics::default()
            };
            let Ok(e) = w.spawn(cell, 1, kin, now) else {
                continue;
            };
            let session = SessionId::new(1000 + i as u64).unwrap_or(SessionId::MIN);
            let player = PlayerId::new(5000 + i as u64).unwrap_or(PlayerId::MIN);
            let ownership = w
                .grant_ownership(cell, e, session, GATEWAY)
                .unwrap_or_default();
            let angle = s.rng.range_f32(0.0, core::f32::consts::TAU);
            s.clients.push(SimClient {
                entity: e,
                session,
                player,
                ownership,
                seq: 0,
                pos,
                vel: Vec3::ZERO,
                target_vel: Vec3::new(angle.cos() * s.sim.speed, angle.sin() * s.sim.speed, 0.0),
                cheat_extra_m: 0.0,
                active: true,
            });
        }
        s
    }

    fn add_worker(&mut self) -> NodeId {
        let node = NodeId::new(self.next_node);
        self.next_node = self.next_node.saturating_add(1);
        let map = self.map.clone();
        let mut w = CellWorker::new(
            node,
            self.cfg.clone(),
            map,
            Arc::new(TestKeys),
            Arc::new(TestSigner(node)),
        );
        // Replay the lease history in grant order so Offers signed under earlier leases verify (the real cm serves
        // the lease table from its log).
        for (cell, lease) in self.cm.history.clone() {
            let _ = w.deliver(Envelope {
                from: Endpoint::CellManager,
                to: Endpoint::Worker(node),
                lease: None,
                body: Message::LeaseInfo {
                    cell,
                    lease: Some(lease),
                    // The fake cell manager has no planned migration: every grant starts a continuity.
                    continuity: Some(lease.lease_epoch),
                },
            });
        }
        self.workers.insert(node, w);
        self.cm.last_hb.insert(node, self.now);
        // Existing grants of other nodes' blocks are not replayed: receivers fetch for unseen old ids (A3 gap).
        node
    }

    /// The worker configuration in use.
    pub fn config(&self) -> &WorkerConfig {
        &self.cfg
    }

    fn broadcast(&mut self, body: Message) {
        let nodes: Vec<NodeId> = self.workers.keys().copied().collect();
        for n in nodes {
            self.bus.push_back(Envelope {
                from: Endpoint::CellManager,
                to: Endpoint::Worker(n),
                lease: None,
                body: body.clone(),
            });
        }
        self.bus.push_back(Envelope {
            from: Endpoint::CellManager,
            to: Endpoint::Store,
            lease: None,
            body,
        });
    }

    fn grant(&mut self, cell: CellId, node: NodeId, lease_epoch: LeaseEpoch, mode: GrantMode) {
        self.cm.leases.insert(cell, (node, lease_epoch));
        self.cm.history.push((
            cell,
            CellLease {
                holder: node,
                lease_epoch,
            },
        ));
        self.broadcast(Message::LeaseInfo {
            cell,
            lease: Some(CellLease {
                holder: node,
                lease_epoch,
            }),
            continuity: Some(lease_epoch),
        });
        self.bus.push_back(Envelope {
            from: Endpoint::CellManager,
            to: Endpoint::Worker(node),
            lease: None,
            body: Message::LeaseGrant(LeaseGrant {
                cell,
                lease_epoch,
                holder: node,
                continuity_epoch: lease_epoch,
                mode,
            }),
        });
    }

    fn route(&self, to: Endpoint) -> Option<Endpoint> {
        match to {
            Endpoint::Cell(c) => self.cm.leases.get(&c).map(|(n, _)| Endpoint::Worker(*n)),
            other => Some(other),
        }
    }

    /// Where `e` is ACTIVE (or OFFERING) right now: `(node, cell, active)` (oracle for routing and fetches).
    pub fn holders(&self, e: EntityId) -> Vec<(NodeId, CellId, bool)> {
        let mut v = Vec::new();
        for (n, w) in &self.workers {
            for c in w.cells() {
                if c.phase() != CellPhase::Active {
                    continue;
                }
                if let Some(h) = c.entities().get(&e) {
                    v.push((*n, c.id(), h.is_active()));
                }
            }
        }
        v
    }

    fn answer_fetch(&mut self, from: Endpoint, f: vn_repl::AuthorityFetch) {
        let holders = self.holders(f.entity);
        let Some((_, cell, _)) = holders.iter().find(|(_, _, active)| *active).copied() else {
            return;
        };
        let Some(token) = self.cm.token(cell) else {
            return;
        };
        let epoch = self
            .workers
            .values()
            .flat_map(|w| w.cell(cell))
            .find_map(|c| {
                c.entities()
                    .get(&f.entity)
                    .map(|h| h.record.authority_epoch)
            });
        let Some(epoch) = epoch else { return };
        let decision = DecisionId(self.cm.next_decision);
        self.cm.next_decision = self.cm.next_decision.saturating_add(1);
        let body = AuthorityRecordBody {
            entity: f.entity,
            epoch,
            holder: token,
            decision,
            request: f.request,
        };
        let rec = AuthorityRecord {
            body,
            signature: cm_sign(&body.digest()),
        };
        self.cm.stats.records = self.cm.stats.records.saturating_add(1);
        self.bus.push_back(Envelope {
            from: Endpoint::CellManager,
            to: from,
            lease: None,
            body: Message::Record(rec),
        });
    }

    fn handle_cm(&mut self, env: Envelope) {
        match env.body {
            Message::Heartbeat { node, .. } => {
                if !self.cm.dead.contains(&node) {
                    self.cm.last_hb.insert(node, self.now);
                    self.bus.push_back(Envelope {
                        from: Endpoint::CellManager,
                        to: Endpoint::Worker(node),
                        lease: None,
                        body: Message::HeartbeatAck { node },
                    });
                }
            }
            Message::IdBlockRequest { node } => {
                if let Ok(index) = EntityIdBlockIndex::new(self.cm.next_block) {
                    self.cm.next_block = self.cm.next_block.saturating_add(1);
                    let b = EntityIdBlock {
                        index,
                        node,
                        grant_tick: self.now,
                    };
                    self.broadcast(Message::IdBlock(b));
                }
            }
            Message::Fetch(f) => self.answer_fetch(env.from, f),
            Message::Escalate { .. } => {
                self.cm.stats.escalations = self.cm.stats.escalations.saturating_add(1)
            }
            Message::RtjReport {
                fenced, reports, ..
            } => {
                if let Endpoint::Worker(n) = env.from {
                    for s in self.cm.sweeps.iter_mut() {
                        if let Some(aw) = s.awaiting.get_mut(&fenced)
                            && aw.remove(&n)
                        {
                            s.reports.extend(reports.iter().cloned());
                        }
                    }
                }
            }
            Message::LeaseSurrender {
                cell, lease_epoch, ..
            } => {
                if self
                    .cm
                    .leases
                    .get(&cell)
                    .is_some_and(|(_, e)| *e == lease_epoch)
                {
                    self.fence(BTreeSet::from([cell]));
                }
            }
            Message::Quarantine(a) => {
                // auth/gateways enforce: the quarantined session is disconnected.
                if let QuarantineAction::Quarantine { session, .. } = &a
                    && let Some(c) = self.clients.iter_mut().find(|c| c.session == *session)
                {
                    c.active = false;
                }
                self.cm.stats.quarantines.push(a);
            }
            _ => {}
        }
    }

    /// Fences `cells` together (one sweep, rule (d)), re-grants them to live workers and collects C4 reports.
    fn fence(&mut self, cells: BTreeSet<CellId>) {
        let alive: Vec<NodeId> = self
            .workers
            .keys()
            .copied()
            .filter(|n| !self.cm.dead.contains(n))
            .collect();
        if alive.is_empty() {
            return;
        }
        let mut awaiting = BTreeMap::new();
        for c in &cells {
            let Some((_, e)) = self.cm.leases.get(c).copied() else {
                continue;
            };
            let named: Vec<EntityId> = self
                .store
                .last(*c)
                .map(|b| {
                    let mut v: Vec<EntityId> = b.entities.iter().map(|x| x.record.id).collect();
                    v.extend(b.offer_copies.iter().map(|x| x.record.id));
                    v.extend(b.tombstones.iter().map(|t| t.entity));
                    v.sort_unstable();
                    v.dedup();
                    v
                })
                .unwrap_or_default();
            let next = LeaseEpoch::new(e.get().saturating_add(1));
            let node = alive
                .get(self.rng.below(alive.len() as u64) as usize)
                .copied()
                .unwrap_or(NodeId::new(1));
            // Fence first (C4), then grant the replacement.
            for n in &alive {
                self.bus.push_back(Envelope {
                    from: Endpoint::CellManager,
                    to: Endpoint::Worker(*n),
                    lease: None,
                    body: Message::CellFenced {
                        cell: *c,
                        lease_epoch: e,
                        named: named.clone(),
                    },
                });
            }
            awaiting.insert(*c, alive.iter().copied().collect::<BTreeSet<_>>());
            self.grant(*c, node, next, GrantMode::Recover);
            // Gateways resubscribe when the partition map shows a new holder.
            self.bus.push_back(Envelope {
                from: Endpoint::Gateway(GATEWAY),
                to: Endpoint::Cell(*c),
                lease: None,
                body: Message::Subscribe,
            });
            self.gateway.mirrors.remove(c);
        }
        self.cm.sweeps.push(PendingSweep {
            fenced: cells,
            started: self.now,
            awaiting,
            reports: Vec::new(),
        });
    }

    fn run_sweeps(&mut self) {
        let now = self.now;
        let ready: Vec<usize> = self
            .cm
            .sweeps
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.awaiting.values().all(BTreeSet::is_empty)
                    || now
                        .checked_since(s.started)
                        .is_some_and(|d| d >= REPORT_WAIT)
            })
            .map(|(i, _)| i)
            .collect();
        for i in ready.into_iter().rev() {
            let s = self.cm.sweeps.remove(i);
            let batches: Vec<CheckpointBatch> = s
                .fenced
                .iter()
                .filter_map(|c| self.store.last(*c).cloned())
                .collect();
            let max_seen = self.cm.max_seen.clone();
            let decisions = sweep(&s.fenced, &batches, &s.reports, |e| {
                max_seen.get(&e).copied()
            });
            self.cm.stats.reports.push((now, s.reports.clone()));
            self.cm.stats.sweeps = self.cm.stats.sweeps.saturating_add(1);
            let mut per_cell: BTreeMap<CellId, Vec<SweepAction>> =
                s.fenced.iter().map(|c| (*c, Vec::new())).collect();
            for d in decisions {
                self.cm
                    .stats
                    .decisions
                    .push((now, s.fenced.iter().copied().collect(), d.clone()));
                if d.contested {
                    self.cm.stats.contested = self.cm.stats.contested.saturating_add(1);
                }
                for l in &d.losers {
                    per_cell.entry(*l).or_default().push(SweepAction::Drop {
                        entity: d.entity,
                        upto: d.max_verified,
                    });
                }
                for r in &d.release_copies {
                    per_cell
                        .entry(*r)
                        .or_default()
                        .push(SweepAction::ReleaseCopy {
                            entity: d.entity,
                            upto: d.max_verified,
                        });
                }
                if let (Some(Winner::Restore { cell, record }), Some(epoch)) =
                    (d.winner, d.resolve_epoch)
                {
                    let Some(winner) = self.cm.token(cell) else {
                        continue;
                    };
                    let body = ResolveBody {
                        entity: d.entity,
                        epoch,
                        winner,
                        decision: DecisionId(self.cm.next_decision),
                    };
                    self.cm.next_decision = self.cm.next_decision.saturating_add(1);
                    let resolve = Resolve {
                        body,
                        signature: cm_sign(&body.digest()),
                    };
                    self.cm.max_seen.insert(d.entity, epoch);
                    self.cm.stats.resolves = self.cm.stats.resolves.saturating_add(1);
                    per_cell
                        .entry(cell)
                        .or_default()
                        .push(SweepAction::Activate {
                            record: Box::new(record),
                            resolve,
                            ack_to: vn_types::BoundedVec::new(d.copy_source.into_iter().collect())
                                .unwrap_or_default(),
                        });
                }
            }
            for (cell, actions) in per_cell {
                if actions.is_empty() && !s.fenced.contains(&cell) {
                    continue;
                }
                self.bus.push_back(Envelope {
                    from: Endpoint::CellManager,
                    to: Endpoint::Cell(cell),
                    lease: None,
                    body: Message::Sweep { cell, actions },
                });
            }
        }
    }

    fn check_sessions(&mut self) {
        let now = self.now;
        let dead: Vec<NodeId> = self
            .cm
            .last_hb
            .iter()
            .filter(|(n, t)| {
                !self.cm.dead.contains(n)
                    && now.checked_since(**t).is_some_and(|d| d >= REASSIGN_AFTER)
            })
            .map(|(n, _)| *n)
            .collect();
        // Nodes expiring together are fenced in one sweep (rule (d)).
        let mut cells = BTreeSet::new();
        for n in dead {
            self.cm.dead.insert(n);
            cells.extend(
                self.cm
                    .leases
                    .iter()
                    .filter(|(_, (h, _))| *h == n)
                    .map(|(c, _)| *c),
            );
            tracing::info!(node = %n, "node session expired; fencing");
        }
        if !cells.is_empty() {
            self.fence(cells);
        }
    }

    fn handle_gateway(&mut self, env: Envelope) {
        let now = self.now;
        match env.body {
            Message::Delta(d) => {
                let Some(tok) = env.lease else { return };
                let mirror = self
                    .gateway
                    .mirrors
                    .entry(d.cell)
                    .or_insert_with(|| StreamMirror::new(d.cell, tok.lease_epoch, 1 << 14));
                match mirror.apply_delta(&d) {
                    Ok(auth) => {
                        let auth = auth.to_vec();
                        for ac in auth {
                            let v = self.gateway.view.on_authority_changed(
                                &self.store.view,
                                tok,
                                &ac,
                                now,
                            );
                            if let Some(ev) = v.event {
                                self.gateway.events.push(ev);
                            }
                            if let Some(f) = v.fetch {
                                self.answer_fetch(Endpoint::Gateway(GATEWAY), f);
                            }
                        }
                    }
                    Err(_) => {
                        self.gateway.resyncs = self.gateway.resyncs.saturating_add(1);
                        self.bus.push_back(Envelope {
                            from: Endpoint::Gateway(GATEWAY),
                            to: Endpoint::Cell(d.cell),
                            lease: None,
                            body: Message::ResyncRequest,
                        });
                    }
                }
            }
            Message::Keyframe(k) => {
                let Some(tok) = env.lease else { return };
                self.gateway.keyframes = self.gateway.keyframes.saturating_add(1);
                let mirror = self
                    .gateway
                    .mirrors
                    .entry(k.cell)
                    .or_insert_with(|| StreamMirror::new(k.cell, tok.lease_epoch, 1 << 14));
                mirror.rebind(k.lease_epoch);
                let _ = mirror.apply_keyframe(&k);
                for e in k.entries.iter() {
                    let pos = self.cfg.quant.dequantize(&e.kin).pos;
                    if let Some(link) = e.link {
                        let ac = vn_repl::AuthorityChanged {
                            entity: e.entity,
                            epoch: e.epoch,
                            holder: tok,
                            previous: e.previous,
                            position: pos,
                            tick: k.tick,
                            link,
                        };
                        let v =
                            self.gateway
                                .view
                                .on_keyframe_entry(&self.store.view, tok, &ac, now);
                        if let Some(ev) = v.event {
                            self.gateway.events.push(ev);
                        }
                        if let Some(f) = v.fetch {
                            self.answer_fetch(Endpoint::Gateway(GATEWAY), f);
                        }
                    } else {
                        let v = self.gateway.view.on_ghost(
                            &self.store.view,
                            tok,
                            e.entity,
                            e.epoch,
                            pos,
                            0.0,
                            k.tick,
                            now,
                        );
                        if let Some(f) = v.fetch {
                            self.answer_fetch(Endpoint::Gateway(GATEWAY), f);
                        }
                    }
                }
            }
            Message::Record(rec) => {
                let v = self.gateway.view.on_record(&self.store.view, &rec, now);
                if let Some(ev) = v.event {
                    self.gateway.events.push(ev);
                }
                let _ = v.outcome == Outcome::Accepted;
            }
            Message::Correction {
                session,
                entity,
                kin,
                ..
            } => {
                self.gateway.corrections.push((session, entity));
                if let Some(c) = self.clients.iter_mut().find(|c| c.session == session) {
                    // A well-behaved client snaps to the authoritative state, velocity included.
                    c.pos = kin.pos;
                    c.vel = kin.vel;
                }
            }
            Message::OwnershipRevoke {
                session, entity, ..
            } => {
                self.gateway.revocations.push((session, entity));
                if let Some(c) = self.clients.iter_mut().find(|c| c.session == session) {
                    c.active = false;
                }
            }
            Message::OwnershipGrant {
                session,
                entity,
                epoch,
            } => {
                self.gateway.grants.push((session, entity, epoch));
                let kicked = self.gateway.kicks.iter().any(|(s, _)| *s == session);
                if let Some(c) = self.clients.iter_mut().find(|c| c.session == session) {
                    c.ownership = epoch;
                    // A re-grant (the ladder's hold ended) resumes a well-behaved client; a kicked one stays off.
                    c.active = !kicked;
                }
            }
            Message::Kick { session, reason } => {
                self.gateway.kicks.push((session, reason));
                if let Some(c) = self.clients.iter_mut().find(|c| c.session == session) {
                    c.active = false;
                }
            }
            _ => {}
        }
    }

    fn move_clients(&mut self) {
        let now = self.now;
        let dt = 1.0 / 30.0;
        let turn = self.sim.turn_every.max(1);
        let speed = self.sim.speed;
        let (x0, y0, x1, y1) = self.bounds;
        let mut sends = Vec::new();
        for i in 0..self.clients.len() {
            let turn_now = self.rng.below(turn) == 0;
            let angle = self.rng.range_f32(0.0, core::f32::consts::TAU);
            let Some(c) = self.clients.get_mut(i) else {
                continue;
            };
            if !c.active {
                continue;
            }
            if turn_now {
                c.target_vel = Vec3::new(angle.cos() * speed, angle.sin() * speed, 0.0);
            }
            // Turn away from the world edge well before reaching it: beyond the stopping distance at the bounded
            // acceleration, so no body is stopped by the clamp below (that would be a reported velocity its motion
            // contradicts, a V8.vel failure of the client's own making).
            let margin = (speed * speed / (2.0 * CLIENT_ACCEL) + 5.0).max(20.0);
            if (c.pos.x < x0 + margin && c.target_vel.x < 0.0)
                || (c.pos.x > x1 - margin && c.target_vel.x > 0.0)
            {
                c.target_vel.x = -c.target_vel.x;
            }
            if (c.pos.y < y0 + margin && c.target_vel.y < 0.0)
                || (c.pos.y > y1 - margin && c.target_vel.y > 0.0)
            {
                c.target_vel.y = -c.target_vel.y;
            }
            // Bounded acceleration (15 m/s²): bodies cannot change velocity instantly.
            let max_dv = CLIENT_ACCEL * dt;
            let dvx = c.target_vel.x - c.vel.x;
            let dvy = c.target_vel.y - c.vel.y;
            let dv = (dvx * dvx + dvy * dvy).sqrt();
            let k = if dv > max_dv { max_dv / dv } else { 1.0 };
            c.vel = Vec3::new(c.vel.x + dvx * k, c.vel.y + dvy * k, 0.0);
            let mut p = Vec3::new(c.pos.x + c.vel.x * dt, c.pos.y + c.vel.y * dt, 0.0);
            p.x = p.x.clamp(x0 + 1.0, x1 - 1.0);
            p.y = p.y.clamp(y0 + 1.0, y1 - 1.0);
            if c.cheat_extra_m > 0.0 {
                p.x += c.cheat_extra_m;
            }
            c.pos = p;
            c.seq = c.seq.wrapping_add(1);
            sends.push(OwnerUpdate {
                session: c.session,
                player: c.player,
                gateway: GATEWAY,
                entity: c.entity,
                ownership_epoch: c.ownership,
                owner_seq: c.seq,
                kin: Kinematics {
                    pos: p,
                    vel: c.vel,
                    yaw: 0.0,
                    flags: 0,
                },
            });
        }
        for u in sends {
            // The gateway routes to the holder (oracle routing: the gateway's own view is tested separately).
            let holders = self.holders(u.entity);
            if let Some((_, cell, _)) = holders.first().copied() {
                let env = Envelope {
                    from: Endpoint::Gateway(GATEWAY),
                    to: Endpoint::Cell(cell),
                    lease: None,
                    body: Message::Owner(u),
                };
                if self.hold_owner_updates {
                    self.held.push(env);
                } else {
                    self.bus.push_back(env);
                }
            }
        }
        let _ = now;
    }

    fn check_invariants(&mut self) {
        let mut active: BTreeMap<EntityId, Vec<CellId>> = BTreeMap::new();
        for w in self.workers.values() {
            for c in w.cells() {
                for (e, h) in c.entities() {
                    if h.is_active() {
                        active.entry(*e).or_default().push(c.id());
                    }
                }
            }
        }
        for (e, cells) in active {
            if cells.len() > 1 {
                self.violations.push(Violation::Duplicate {
                    entity: e,
                    cells,
                    tick: self.now,
                });
            }
        }
    }

    /// Runs one tick of the whole cluster.
    pub fn step(&mut self) {
        let now = self.now;
        // 1. Deliver everything sent last tick (and a released burst of held owner updates).
        if !self.hold_owner_updates && !self.held.is_empty() {
            let held = std::mem::take(&mut self.held);
            self.bus.extend(held);
        }
        let mut pending: Vec<Envelope> = Vec::new();
        for env in self.bus.drain(..).collect::<Vec<_>>() {
            match self.fault.as_mut().map_or(Fault::Deliver, |f| f(&env, now)) {
                Fault::Deliver => pending.push(env),
                Fault::Drop => {}
                Fault::Delay(n) => self
                    .delayed
                    .push((now.saturating_add(TickSpan::from_ticks(n)), env)),
                Fault::Replace(v) => {
                    for (n, e) in v {
                        self.delayed
                            .push((now.saturating_add(TickSpan::from_ticks(n)), e));
                    }
                }
            }
        }
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.delayed)
            .into_iter()
            .partition(|(t, _)| *t <= now);
        self.delayed = later;
        pending.extend(due.into_iter().map(|(_, e)| e));
        for env in pending {
            let Some(dest) = self.route(env.to) else {
                continue;
            };
            self.delivered = self.delivered.saturating_add(1);
            *self.counts.entry(kind(&env.body)).or_insert(0) += 1;
            match dest {
                Endpoint::Worker(n) => {
                    if let Some(w) = self.workers.get_mut(&n) {
                        let _ = w.deliver(env);
                    }
                }
                Endpoint::CellManager => self.handle_cm(env),
                Endpoint::Store => {
                    let mut out = Vec::new();
                    self.store.handle(env, now, &mut out);
                    self.bus.extend(out);
                }
                Endpoint::Gateway(_) => self.handle_gateway(env),
                Endpoint::Cell(_) => {}
            }
        }
        // 2. Clients send owner updates.
        self.move_clients();
        // 3. Workers tick.
        let nodes: Vec<NodeId> = self.workers.keys().copied().collect();
        for n in nodes {
            if let Some(w) = self.workers.get_mut(&n) {
                let started = std::time::Instant::now();
                let out = w.tick(now);
                let ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
                if self.tick_ns.len() < 1 << 20 {
                    self.tick_ns.push(ns);
                }
                self.events.extend(w.take_events());
                self.bus.extend(out);
            }
        }
        // 4. Cell manager: sessions and sweeps.
        self.check_sessions();
        self.run_sweeps();
        // 5. Invariants.
        self.check_invariants();
        self.now = now.next().unwrap_or(Tick::MAX);
    }

    /// Percentile (0..=100) of recorded worker tick durations, in microseconds.
    pub fn tick_percentile_us(&self, p: f64) -> f64 {
        let mut v = self.tick_ns.clone();
        if v.is_empty() {
            return 0.0;
        }
        v.sort_unstable();
        let idx = ((p / 100.0) * (v.len() - 1) as f64).round() as usize;
        v[idx.min(v.len() - 1)] as f64 / 1000.0
    }

    /// Queues an envelope for delivery at the next tick (fault injection, Byzantine actors).
    pub fn inject(&mut self, env: Envelope) {
        self.bus.push_back(env);
    }

    /// The node currently holding `cell`'s lease.
    pub fn holder_of(&self, cell: CellId) -> Option<NodeId> {
        self.cm.leases.get(&cell).map(|(n, _)| *n)
    }

    /// Runs `n` ticks.
    pub fn run(&mut self, n: u64) {
        for _ in 0..n {
            self.step();
        }
    }

    /// Crashes a worker: its whole state is lost and messages to it are dropped.
    pub fn crash(&mut self, node: NodeId) {
        self.workers.remove(&node);
        tracing::info!(%node, tick = %self.now, "crash");
    }

    /// Crashes every worker (whole-world power cut; the cm's Raft-committed lease table and the store survive).
    pub fn crash_all(&mut self) {
        let nodes: Vec<NodeId> = self.workers.keys().copied().collect();
        for n in nodes {
            self.crash(n);
        }
    }

    /// Whole-world restart after a power cut (contracts C6 cold start): every old node is gone, `workers` new nodes
    /// start, and every Cell is fenced in **one** sweep over the committed batches (no live evidence).
    pub fn cold_start(&mut self, workers: u32) {
        let old: Vec<NodeId> = self.cm.last_hb.keys().copied().collect();
        self.workers.clear();
        self.bus.clear();
        for n in old {
            self.cm.dead.insert(n);
        }
        for _ in 0..workers {
            self.add_worker();
        }
        self.step();
        let all: BTreeSet<CellId> = self.cm.leases.keys().copied().collect();
        self.fence(all);
    }

    /// Starts a new worker node (a restarted child gets a new NodeId, B11) and returns it.
    pub fn restart_worker(&mut self) -> NodeId {
        let n = self.add_worker();
        // Its first heartbeat registers it; give it the current id grants it needs for its own spawns later.
        n
    }

    /// A live worker chosen at random.
    pub fn random_worker(&mut self) -> Option<NodeId> {
        let nodes: Vec<NodeId> = self.workers.keys().copied().collect();
        if nodes.is_empty() {
            return None;
        }
        nodes
            .get(self.rng.below(nodes.len() as u64) as usize)
            .copied()
    }

    /// Number of entities ACTIVE somewhere.
    pub fn active_entities(&self) -> BTreeMap<EntityId, usize> {
        let mut m = BTreeMap::new();
        for w in self.workers.values() {
            for c in w.cells() {
                for (e, h) in c.entities() {
                    if h.is_active() {
                        *m.entry(*e).or_insert(0usize) += 1;
                    }
                }
            }
        }
        m
    }

    /// Every entity some Cell holds now, in any state (ACTIVE, OFFERING, or ARRIVING: a transfer in flight is held
    /// by its source until the Accept and by its target from then on; ADR-0003 rev 4.2 adds the ARRIVING hop).
    pub fn present_entities(&self) -> BTreeSet<EntityId> {
        self.workers
            .values()
            .flat_map(|w| w.cells().flat_map(|c| c.entities().keys().copied()))
            .collect()
    }

    /// After settling: every entity that was ever committed exists exactly once (C5 "no lost entity").
    ///
    /// An entity exists if some Cell holds it ACTIVE, or OFFERING (a transfer in flight is still held by its
    /// source); more than one ACTIVE holder is a duplicate.
    pub fn check_no_loss(&mut self) {
        let mut active: BTreeMap<EntityId, usize> = BTreeMap::new();
        let mut offering: BTreeSet<EntityId> = BTreeSet::new();
        for w in self.workers.values() {
            for c in w.cells() {
                for (e, h) in c.entities() {
                    if h.is_active() {
                        *active.entry(*e).or_insert(0) += 1;
                    } else {
                        offering.insert(*e);
                    }
                }
            }
        }
        let protected: Vec<EntityId> = self.store.ever_committed.iter().copied().collect();
        for e in protected {
            let copies = active.get(&e).copied().unwrap_or(0);
            let exists = copies == 1 || (copies == 0 && offering.contains(&e));
            if !exists {
                self.violations.push(Violation::Lost { entity: e, copies });
            }
        }
    }

    /// Security events of the given types collected from workers.
    pub fn events_of(&self, types: &[&str]) -> Vec<SecurityEvent> {
        self.events
            .iter()
            .filter(|e| types.contains(&e.ty))
            .copied()
            .collect()
    }

    /// Handoffs completed so far (forwarding entries created), summed over live Cells.
    pub fn transfers_in_flight(&self) -> usize {
        self.workers
            .values()
            .flat_map(|w| w.cells())
            .map(|c| c.rtj().sizes().0)
            .sum()
    }
}

fn unreachable_cfg() -> WorkerConfig {
    panic!("test world origin invalid")
}

/// A short name of a message kind (for counters).
pub fn kind(m: &Message) -> &'static str {
    match m {
        Message::Owner(_) => "Owner",
        Message::Subscribe => "Subscribe",
        Message::Unsubscribe => "Unsubscribe",
        Message::ResyncRequest => "ResyncRequest",
        Message::LinkBlocked => "LinkBlocked",
        Message::LinkWritable => "LinkWritable",
        Message::Delta(_) => "Delta",
        Message::Keyframe(_) => "Keyframe",
        Message::Correction { .. } => "Correction",
        Message::OwnershipGrant { .. } => "OwnershipGrant",
        Message::OwnershipRevoke { .. } => "OwnershipRevoke",
        Message::Kick { .. } => "Kick",
        Message::Offer(_) => "Offer",
        Message::Accept { .. } => "Accept",
        Message::Have { .. } => "Have",
        Message::Refused { .. } => "Refused",
        Message::Query { .. } => "Query",
        Message::Commit { .. } => "Commit",
        Message::Cancelled { .. } => "Cancelled",
        Message::Forwarded { .. } => "Forwarded",
        Message::Ghost(_) => "Ghost",
        Message::GhostDrop { .. } => "GhostDrop",
        Message::ArrivalCheckpointed { .. } => "ArrivalCheckpointed",
        Message::Heartbeat { .. } => "Heartbeat",
        Message::HeartbeatAck { .. } => "HeartbeatAck",
        Message::Fetch(_) => "Fetch",
        Message::Escalate { .. } => "Escalate",
        Message::RtjReport { .. } => "RtjReport",
        Message::LeaseSurrender { .. } => "LeaseSurrender",
        Message::IdBlockRequest { .. } => "IdBlockRequest",
        Message::Quarantine(_) => "Quarantine",
        Message::LeaseGrant(_) => "LeaseGrant",
        Message::LeaseRevoke { .. } => "LeaseRevoke",
        Message::LeaseInfo { .. } => "LeaseInfo",
        Message::CellFenced { .. } => "CellFenced",
        Message::Record(_) => "Record",
        Message::IdBlock(_) => "IdBlock",
        Message::Sweep { .. } => "Sweep",
        Message::CheckpointWrite(_) => "CheckpointWrite",
        Message::CheckpointRecover { .. } => "CheckpointRecover",
        Message::CheckpointWritten { .. } => "CheckpointWritten",
        Message::CheckpointRefused { .. } => "CheckpointRefused",
        Message::CheckpointRecovered { .. } => "CheckpointRecovered",
    }
}
