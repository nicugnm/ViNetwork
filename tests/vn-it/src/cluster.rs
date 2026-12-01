// SPDX-License-Identifier: MIT OR Apache-2.0
//! A cluster of one on the real bus (contracts §3.2 "cluster of one", §3.3 B4-B6, A1-A5, C1-C6).
//!
//! | Piece | Real or stand-in |
//! |---|---|
//! | bus links: in-process serialize-always (B5), or UDS with mTLS, `vn-ca` certificates and the CA's certificate hook (B6) | real |
//! | cell manager: openraft ConsensusLog, leases, node sessions, id blocks, partition map, A4 sweep, fetch chain walk | real (`CellManager` + `CmBus`, in-memory engines) |
//! | store: checkpoints with C6 validation, fence floors, recover | real (`Store` + `StoreService`, in memory or **redb on disk**) |
//! | cell workers: 30 Hz Cells, A3 handoffs, RTJ, checkpoints, quarantine | real (`CellWorker` + `WorkerBinding`) |
//! | gateway | the bus-side [`TestGateway`](crate::gateway::TestGateway) (optional) |
//! | auth's session directory (T12 binding and Q2 players) | stand-in [`Sessions`] |
//! | owner clients | test logic: acceleration-limited bodies (15 m/s²) bouncing in an x lane |
//! | supervisor | the test: "crash" closes every link of a node (process death); "reported exit" also calls `CmBus::on_child_exit` |
//!
//! The tick loop runs every live worker's `WorkerBinding::step` in real time at 30 Hz on the test task and times
//! each one (the per-worker tick histogram). In production every worker is its own child process; here they share
//! one tokio runtime with the cell manager and the store.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tokio::sync::watch;
use vn_bus::authz::DenyAll;
use vn_bus::testing::RecordingSink;
use vn_bus::{
    AuthzViews, Bus, BusConfig, BusTls, ExpectedPeer, MapMirror, PeerIdentity, SessionView,
    TlsSide, inproc, uds,
};
use vn_ca::{
    Ca, CaPeerVerifier, CaPolicy, CertKind, DenyList, EnrollRequest, EnrollmentGrant,
    IssuedCredentials, NodeKey, PeerPolicy, RootCa,
};
use vn_cell_manager::manager::{CellManager, CellManagerOptions};
use vn_cell_manager::partition_map::Bounds;
use vn_cell_manager::resolve::DecisionSigner;
use vn_cell_manager::session::SystemClock;
use vn_cell_manager::state::{CellDef, CellKey};
use vn_cell_manager::storage::{Engine, MemEngine, TagKey};
use vn_cell_manager::{Assignments, CmBus, CmBusConfig};
use vn_cell_worker::driver::TickClock;
use vn_cell_worker::{
    BindingConfig, CellPhase, CellWorker, CertKeyRing, Endpoint, Envelope, GrantMode, Message,
    OwnerUpdate, PlayerDirectory, SecurityEvent, WorkerBinding, WorkerConfig,
};
use vn_repl::Kinematics;
use vn_repl::authority::ed25519::Ed25519Signer;
use vn_spatial::{PartitionMap, Vec2, WorldData};
use vn_store::DataLayout;
use vn_store::partition::{Store, StoreOptions};
use vn_store::{CertLinks, StoreService};
use vn_types::{
    CellId, EntityId, NodeId, OwnershipEpoch, PlayerId, Role, RoleSet, SessionId, SpaceId, Tick,
    UnixMillis, Vec3, WorldId,
};

use crate::gateway::{OwnerInput, Routed, TestGateway};
use crate::stats::{Histogram, histogram, us};

/// The test world.
pub const WORLD: WorldId = WorldId::new(0x0000_5eed_0042);
/// The gateway id owner updates claim when the test delivers them directly (never on the bus).
pub const DIRECT_GATEWAY: NodeId = NodeId::new(9_999);
/// One tick at 30 Hz.
pub const TICK: Duration = Duration::from_nanos(1_000_000_000 / 30);
/// Body acceleration limit (m/s²) of the simulated clients.
pub const ACCEL: f32 = 15.0;

/// Bus transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// In-process links: every frame encoded and decoded (serialize-always, B5).
    InProc,
    /// UDS links with mTLS, `vn-ca` certificates and the CA certificate hook (B6).
    Uds,
}

/// Store engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreKind {
    /// In-memory engines (no fsync).
    Mem,
    /// redb files in a temporary directory (real fsync on the host's disk).
    Disk,
}

/// Cluster parameters.
#[derive(Debug, Clone)]
pub struct ClusterOptions {
    /// Transport.
    pub mode: Mode,
    /// The world (Cells are its static partition).
    pub world: WorldData,
    /// Cell workers at start.
    pub workers: usize,
    /// Store engine.
    pub store: StoreKind,
    /// Add the bus-side test gateway.
    pub gateway: bool,
    /// Let the cell manager place vacant Cells on live workers (least loaded).
    pub auto_place: bool,
}

impl ClusterOptions {
    /// `workers` workers on `world`, in-memory store, no gateway, explicit placement.
    pub fn new(mode: Mode, world: WorldData, workers: usize) -> Self {
        Self {
            mode,
            world,
            workers,
            store: StoreKind::Mem,
            gateway: false,
            auto_place: false,
        }
    }
}

/// Wall clock as `UnixMillis`.
pub fn wall() -> UnixMillis {
    UnixMillis::from_system_time(std::time::SystemTime::now()).unwrap()
}

// ---------------------------------------------------------------------------------------------------------------
// Sessions (the auth stand-in)
// ---------------------------------------------------------------------------------------------------------------

/// Session → (gateway, player): the T12 binding the worker buses check and the Q2 player directory.
#[derive(Debug, Default)]
pub struct Sessions(RwLock<HashMap<SessionId, (NodeId, PlayerId)>>);

impl Sessions {
    /// Binds `session` to `gateway` for `player`.
    pub fn bind(&self, session: SessionId, gateway: NodeId, player: PlayerId) {
        self.0.write().unwrap().insert(session, (gateway, player));
    }
}

impl SessionView for Sessions {
    fn bound_gateway(&self, session: SessionId) -> Option<NodeId> {
        self.0.read().unwrap().get(&session).map(|(g, _)| *g)
    }
}

impl PlayerDirectory for Sessions {
    fn player_of(&self, session: SessionId) -> Option<PlayerId> {
        self.0.read().unwrap().get(&session).map(|(_, p)| *p)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// PKI (UDS mode)
// ---------------------------------------------------------------------------------------------------------------

struct Pki {
    ca: Ca,
    root: Vec<u8>,
    deny: Arc<RwLock<DenyList>>,
}

impl Pki {
    fn new() -> Self {
        let root =
            RootCa::generate(WORLD, wall(), vn_ca::authority::DEFAULT_ROOT_LIFETIME).unwrap();
        let inter = root
            .issue_intermediate(wall(), vn_ca::authority::DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        Self {
            ca: Ca::new(inter, CaPolicy::default(), Box::new(vn_ca::log::NullSink)).unwrap(),
            root: root.certificate_der().to_vec(),
            deny: Arc::new(RwLock::new(DenyList::new(WORLD))),
        }
    }

    fn issue(&mut self, node: NodeId, roles: RoleSet, key: &NodeKey) -> IssuedCredentials {
        let grant = EnrollmentGrant {
            node,
            roles,
            domain: roles.domain().unwrap(),
            kind: CertKind::Child,
        };
        let token = self
            .ca
            .issue_enrollment_token(grant, Duration::from_secs(60), wall())
            .unwrap();
        let cert = self
            .ca
            .enroll(
                &EnrollRequest {
                    token,
                    csr_der: key.csr_der().unwrap(),
                    roles,
                    domain: grant.domain,
                },
                wall(),
            )
            .unwrap();
        IssuedCredentials::new(&cert, key, &self.root).unwrap()
    }

    fn hook(&self) -> Arc<CaPeerVerifier> {
        Arc::new(CaPeerVerifier::new(
            self.ca.trust_bundle().clone(),
            self.deny.clone(),
            PeerPolicy::default(),
        ))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Nodes
// ---------------------------------------------------------------------------------------------------------------

/// One node's bus, its TLS configuration (UDS), its signing seed and its security-event sink.
pub struct NodeBus {
    /// The bus.
    pub bus: Bus,
    tls: Option<BusTls>,
    seed: [u8; 32],
    /// Bus security events on this node.
    pub sink: Arc<RecordingSink>,
}

fn node_bus(
    mode: Mode,
    pki: &mut Option<Pki>,
    node: NodeId,
    roles: RoleSet,
    views: AuthzViews,
    key: Option<&NodeKey>,
) -> NodeBus {
    let sink = Arc::new(RecordingSink::new());
    match mode {
        Mode::InProc => {
            let seed = match key {
                Some(k) => *k.ed25519_seed().unwrap(),
                None => {
                    let mut s = [0u8; 32];
                    for (i, b) in s.iter_mut().enumerate() {
                        *b = (node.get() as u8)
                            .wrapping_mul(31)
                            .wrapping_add(i as u8 ^ 0x5a);
                    }
                    s
                }
            };
            let id = PeerIdentity::for_roles(WORLD, node, roles).unwrap();
            let bus = Bus::new(id, BusConfig::default(), views, sink.clone());
            bus.set_local_key(Ed25519Signer::from_secret(node, seed).public());
            NodeBus {
                bus,
                tls: None,
                seed,
                sink,
            }
        }
        Mode::Uds => {
            let pki = pki.as_mut().unwrap();
            let own;
            let key = match key {
                Some(k) => k,
                None => {
                    own = NodeKey::generate().unwrap();
                    &own
                }
            };
            let creds = pki.issue(node, roles, key);
            let tls = BusTls::from_source(&creds)
                .unwrap()
                .with_peer_verifier(pki.hook());
            let id = PeerIdentity::from_certificate_der(
                vn_bus::CredentialSource::node_credentials(&creds)
                    .unwrap()
                    .chain[0]
                    .as_ref(),
            )
            .unwrap();
            assert_eq!(id.node(), node);
            let bus = Bus::new(id, BusConfig::default(), views, sink.clone());
            let seed = *creds.signing_seed();
            bus.set_local_key(Ed25519Signer::from_secret(node, seed).public());
            NodeBus {
                bus,
                tls: Some(tls),
                seed,
                sink,
            }
        }
    }
}

async fn connect(a: &NodeBus, b: &NodeBus) {
    match (&a.tls, &b.tls) {
        (None, None) => {
            inproc::connect(&a.bus, &b.bus).unwrap();
        }
        (Some(ta), Some(tb)) => {
            let (sa, sb) = tokio::net::UnixStream::pair().unwrap();
            let (la, lb) = tokio::join!(
                uds::connect(
                    &a.bus,
                    ta,
                    sa,
                    TlsSide::Client,
                    ExpectedPeer::node(b.bus.local().node())
                ),
                uds::connect(
                    &b.bus,
                    tb,
                    sb,
                    TlsSide::Server,
                    ExpectedPeer::node(a.bus.local().node())
                ),
            );
            la.unwrap();
            lb.unwrap();
        }
        _ => panic!("mixed transports"),
    }
}

/// One cell worker child.
pub struct Worker {
    /// The worker.
    pub w: CellWorker,
    /// Its bus binding.
    pub b: WorkerBinding,
    /// False once crashed.
    pub alive: bool,
    /// Bus security events on its node.
    pub sink: Arc<RecordingSink>,
    /// Wall time of each `WorkerBinding::step` (poll + 30 Hz tick + send), µs.
    pub tick_us: Histogram,
    /// Worker security events (repl, mov, flt, …), drained every step.
    pub events: Vec<SecurityEvent>,
}

/// How a client's owner updates reach the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// The test delivers them to the worker hosting the entity (it plays the gateway; no bus frame).
    Direct,
    /// Through the [`TestGateway`] as `ClientBatch` frames on the bus.
    Gateway,
    /// Through the gateway while it has the entity on a subscribed stream or is resolving a gap for it (it then
    /// buffers); directly otherwise (as a gateway subscribed where the entity is would).
    Auto,
}

/// One owner client.
#[derive(Debug, Clone)]
pub struct Client {
    /// Owned entity.
    pub entity: EntityId,
    /// Session.
    pub session: SessionId,
    /// Player.
    pub player: PlayerId,
    /// Ownership epoch held.
    pub ownership: OwnershipEpoch,
    /// Owner sequence.
    pub seq: u16,
    /// Position.
    pub pos: Vec3,
    /// Velocity.
    pub vel: Vec3,
    /// Desired velocity.
    pub target: Vec3,
    /// x lane `[lo, hi]` the body bounces in.
    pub lane: (f32, f32),
    /// Cruise speed (m/s) along x.
    pub speed: f32,
    /// Sending updates and moving.
    pub moving: bool,
    /// Route of the updates.
    pub route: Route,
    /// The entity had no live holder at the last step (its Cell died): the client waits, and on recovery snaps to
    /// the restored record as it would on the server's Correction (which has no bus type yet).
    pub frozen: bool,
}

/// How long after an observed transfer a gateway-routed update may still reach the previous holder (5 ticks, about
/// 167 ms at 30 Hz: the target's AuthorityChanged crossing the bus and the gateway's next step) [INVENTED].
pub const IN_FLIGHT_TICKS: u64 = 5;

/// Counters of the owner-update path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteStats {
    /// Updates generated.
    pub sent: u64,
    /// Delivered directly.
    pub direct: u64,
    /// Routed by the gateway.
    pub via_gateway: u64,
    /// Routed by the gateway to a node hosting no copy of the entity, outside a transfer (a misroute).
    pub misrouted: u64,
    /// Routed by the gateway to a node hosting no copy of the entity while a transfer of that entity was in flight:
    /// no ACTIVE holder at that moment, or its ACTIVE Cell changed within [`IN_FLIGHT_TICKS`] ticks. The gateway
    /// learns a transfer from the target's stream, so an owner update sent in that window reaches the old holder
    /// and is dropped there (owner updates are unreliable, the next one routes correctly); it is not a misroute.
    pub in_flight: u64,
    /// Routed by the gateway to the previous holder of a committed handoff while that Cell still publishes the entity
    /// (`WorkerConfig::departure_grace` after the Commit, plus [`IN_FLIGHT_TICKS`]; ADR-0003 rev 4.2 H6-2: the new
    /// holder announces the entity first, then the source publishes its removal), and only if that Cell holds a
    /// forwarding entry to a live holder: it forwards the update there (`Forwarded`), so the update reaches a holder.
    /// Anything routed to a node without a copy outside these windows, or with no such forwarding entry, is a
    /// misroute.
    pub forwarded: u64,
    /// Buffered by the gateway (gap).
    pub buffered: u64,
    /// Not routable by the gateway.
    pub unroutable: u64,
    /// Corrections applied to clients (emulated from the worker's `val.move_reject` events).
    pub corrections: u64,
}

/// Misroutes kept for failure messages (the counter counts all of them) [INVENTED].
pub const MAX_MISROUTES: usize = 32;

/// One owner update the gateway routed to a node that hosts no copy of its entity, outside every window in which that
/// is expected ([`RouteStats::misrouted`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Misroute {
    /// The entity.
    pub entity: EntityId,
    /// The cluster step ([`Cluster::ticks`]) of the routing.
    pub step: u64,
    /// Steps since the entity's last observed transfer, if any.
    pub since_transfer: Option<u64>,
    /// Where the gateway sent it.
    pub routed_to: NodeId,
    /// Where the entity is held on live workers then: `(node, cell, active)`.
    pub holders: Vec<(NodeId, CellId, bool)>,
    /// Cells on `routed_to` with a forwarding entry for the entity, and its target: `(cell, target)`.
    pub forwards: Vec<(CellId, CellId)>,
}

/// A duplicate seen during the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Duplicate {
    /// Entity.
    pub entity: EntityId,
    /// Cells holding it ACTIVE.
    pub cells: Vec<CellId>,
}

/// The cluster.
pub struct Cluster {
    /// Transport.
    pub mode: Mode,
    pki: Option<Pki>,
    /// The static partition.
    pub map: PartitionMap,
    /// The cell manager.
    pub cm: Arc<CellManager>,
    /// Its bus endpoint.
    pub cm_bus: Arc<CmBus>,
    /// Its node.
    pub cm_node: NodeId,
    /// The store.
    pub store: Arc<Store>,
    /// Its node.
    pub store_node: NodeId,
    /// Store service counters.
    pub store_stats: Arc<vn_store::service::ServiceStats>,
    /// Every node's bus.
    pub nodes: BTreeMap<NodeId, NodeBus>,
    /// Cell workers (crashed ones stay with `alive = false`).
    pub workers: BTreeMap<NodeId, Worker>,
    /// The world tick clock.
    pub clock: TickClock,
    stop: watch::Sender<bool>,
    /// Owner clients.
    pub clients: Vec<Client>,
    /// Duplicates seen at any tick.
    pub duplicates: Vec<Duplicate>,
    /// The auth stand-in.
    pub sessions: Arc<Sessions>,
    /// The bus-side test gateway.
    pub gateway: Option<TestGateway>,
    /// Owner-update counters.
    pub routes: RouteStats,
    /// The first [`MAX_MISROUTES`] misroutes counted in [`RouteStats::misrouted`], for failure messages.
    pub misroutes: Vec<Misroute>,
    /// Record tick times only while true.
    pub timing: bool,
    /// Worker configuration (quantization, bounds).
    pub cfg: WorkerConfig,
    /// Ticks stepped.
    pub ticks: u64,
    /// World ticks the loop skipped because it fell behind 30 Hz.
    pub late_steps: u64,
    next_tick: Option<Tick>,
    data_dir: Option<TempDir>,
    /// Authority transfers observed (an entity's ACTIVE Cell changed between ticks).
    pub transfers: u64,
    last_cell: HashMap<EntityId, CellId>,
    /// The tick counter value at each entity's last observed transfer.
    last_transfer: HashMap<EntityId, u64>,
    /// Wall time of each gateway step, µs (while `timing`).
    pub gateway_us: Histogram,
    last_move: Option<Tick>,
    /// Impairment of directly delivered owner updates (None: ideal).
    pub impair: Option<Impair>,
    /// Client body acceleration limit (m/s², default [`ACCEL`]).
    pub accel: f32,
    /// What the impairment did.
    pub impaired: ImpairStats,
    delayed: Vec<(u64, u64, OwnerUpdate)>,
    rng: vn_cell_worker::testkit::Rng,
}

/// Impairment of the client → Cell path for owner updates (ADR-0003 §D15 S11: "2%/5% loss + 30 ms jitter").
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Impair {
    /// Drop probability.
    pub loss: f64,
    /// Uniform extra delay in `0..=jitter_ticks` ticks (1 tick = 33 ms).
    pub jitter_ticks: u64,
    /// Probability of an extra `reorder_ticks` delay (overtaken by later updates).
    pub reorder: f64,
    /// Extra delay of reordered updates (ticks).
    pub reorder_ticks: u64,
}

/// Counters of [`Impair`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImpairStats {
    /// Updates dropped.
    pub dropped: u64,
    /// Updates delayed by ≥1 tick.
    pub delayed: u64,
    /// Updates given the reorder delay.
    pub reordered: u64,
    order: u64,
}

/// Wait until every listed worker has a live cm session.
pub async fn wait_live(c: &mut Cluster, nodes: &[NodeId]) {
    let cm = c.cm.clone();
    let nodes = nodes.to_vec();
    assert!(
        c.run_until(Duration::from_secs(8), false, |_| nodes
            .iter()
            .all(|n| cm.is_live(*n)))
            .await,
        "workers never became live"
    );
}

impl Cluster {
    /// Starts the cell manager, the store, the gateway (if asked) and the workers, all linked.
    pub async fn new(o: ClusterOptions) -> Self {
        let map = vn_cell_worker::testkit::partition(&o.world);
        let mut pki = (o.mode == Mode::Uds).then(Pki::new);

        let cm_key = NodeKey::generate().unwrap();
        let cm_seed = *cm_key.ed25519_seed().unwrap();
        let log: Arc<dyn Engine> = Arc::new(MemEngine::new());
        let sm: Arc<dyn Engine> = Arc::new(MemEngine::new());
        let mut opts = CellManagerOptions::new(WORLD);
        opts.service_partitions = 16;
        let cm = Arc::new(
            CellManager::open_engines(
                log,
                sm,
                TagKey::insecure_test_key(),
                DecisionSigner::from_secret(&cm_seed, WORLD),
                opts,
                Arc::new(SystemClock),
            )
            .await
            .unwrap(),
        );
        let cm_node = cm
            .enroll_node(RoleSet::single(Role::CellManager))
            .await
            .unwrap();
        let store_node = cm.enroll_node(RoleSet::single(Role::Store)).await.unwrap();
        for c in map.cells() {
            let auth_space = map.base_auth_space(c.region).unwrap();
            cm.define_cell(CellDef {
                key: CellKey {
                    region: c.region,
                    layer: c.layer,
                    cell: c.id,
                },
                auth_space,
                bounds: Bounds::new(
                    Vec3::new(c.bounds.min.x as f32, c.bounds.min.y as f32, -1000.0),
                    Vec3::new(c.bounds.max.x as f32, c.bounds.max.y as f32, 10_000.0),
                )
                .unwrap(),
                dilation_m: 32.0,
            })
            .await
            .unwrap();
        }
        let t0 = cm.world().unwrap().t0;
        let behind = wall().saturating_since(t0);
        let clock = TickClock::new(Instant::now().checked_sub(behind).unwrap());
        let b = map.world().bounds();
        let cfg = WorkerConfig::new(b.min.x as f32 - 1000.0, b.min.y as f32 - 1000.0).unwrap();

        let cm_views = AuthzViews {
            leases: Arc::new(cm.lease_view()),
            sessions: Arc::new(DenyAll),
            assignment: Arc::new(Assignments::new()),
        };
        let cm_nb = node_bus(
            o.mode,
            &mut pki,
            cm_node,
            RoleSet::single(Role::CellManager),
            cm_views,
            Some(&cm_key),
        );
        let store_mirror = Arc::new(MapMirror::new());
        let store_nb = node_bus(
            o.mode,
            &mut pki,
            store_node,
            RoleSet::single(Role::Store),
            AuthzViews {
                leases: store_mirror.clone(),
                sessions: Arc::new(DenyAll),
                assignment: Arc::new(DenyAll),
            },
            None,
        );
        connect(&cm_nb, &store_nb).await;

        let (stop, stop_rx) = watch::channel(false);
        let cm_bus = CmBus::new(
            cm.clone(),
            cm_nb.bus.clone(),
            CmBusConfig {
                store: Some(store_node),
                auto_place: o.auto_place,
                ..CmBusConfig::default()
            },
        );
        tokio::spawn(
            cm_bus
                .clone()
                .run(cm_nb.bus.take_inbox().unwrap(), stop_rx.clone()),
        );

        let mut sopts = StoreOptions::new(store_node);
        sopts.partitions = 4;
        let (store, data_dir) = match o.store {
            StoreKind::Mem => {
                let sms: Vec<Arc<dyn Engine>> = (0..4)
                    .map(|_| Arc::new(MemEngine::new()) as Arc<dyn Engine>)
                    .collect();
                let s = Store::open_engines(
                    Arc::new(MemEngine::new()),
                    sms,
                    TagKey::insecure_test_key(),
                    sopts,
                )
                .await
                .unwrap();
                (s, None)
            }
            StoreKind::Disk => {
                let dir = tempfile::tempdir().unwrap();
                let s = Store::open(
                    &DataLayout::new(dir.path()),
                    TagKey::insecure_test_key(),
                    sopts,
                )
                .await
                .unwrap();
                (s, Some(dir))
            }
        };
        let store = Arc::new(store);
        let now_clock = clock;
        let svc = StoreService::new(
            store.clone(),
            store_nb.bus.clone(),
            store_mirror,
            Arc::new(CertLinks::new(store_nb.bus.peer_keys().clone(), cm_node)),
            cm_node,
            Arc::new(move || now_clock.now()),
        );
        let store_stats = svc.stats();
        tokio::spawn(svc.run(store_nb.bus.take_inbox().unwrap(), stop_rx));

        let mut nodes = BTreeMap::new();
        nodes.insert(cm_node, cm_nb);
        nodes.insert(store_node, store_nb);

        // The gateway: role `gateway`, linked to the cell manager now and to every worker as it joins.
        let gateway = if o.gateway {
            let node = cm
                .enroll_node(RoleSet::single(Role::Gateway))
                .await
                .unwrap();
            let mirror = Arc::new(MapMirror::new());
            let nb = node_bus(
                o.mode,
                &mut pki,
                node,
                RoleSet::single(Role::Gateway),
                AuthzViews {
                    leases: mirror.clone(),
                    sessions: Arc::new(DenyAll),
                    assignment: Arc::new(DenyAll),
                },
                None,
            );
            connect(&nb, nodes.get(&cm_node).unwrap()).await;
            let g = TestGateway::new(nb.bus.clone(), mirror, cm_node, map.clone(), cfg.quant);
            nodes.insert(node, nb);
            Some(g)
        } else {
            None
        };

        let mut c = Self {
            mode: o.mode,
            pki,
            map,
            cm,
            cm_bus,
            cm_node,
            store,
            store_node,
            store_stats,
            nodes,
            workers: BTreeMap::new(),
            clock,
            stop,
            clients: Vec::new(),
            duplicates: Vec::new(),
            sessions: Arc::new(Sessions::default()),
            gateway,
            routes: RouteStats::default(),
            misroutes: Vec::new(),
            timing: false,
            cfg,
            ticks: 0,
            late_steps: 0,
            next_tick: None,
            data_dir,
            transfers: 0,
            last_cell: HashMap::new(),
            last_transfer: HashMap::new(),
            gateway_us: histogram(),
            last_move: None,
            impair: None,
            accel: ACCEL,
            impaired: ImpairStats::default(),
            delayed: Vec::new(),
            rng: vn_cell_worker::testkit::Rng::new(0x5eed),
        };
        for _ in 0..o.workers {
            c.add_worker().await;
        }
        c
    }

    /// The store's data directory (disk store only).
    pub fn data_dir(&self) -> Option<&std::path::Path> {
        self.data_dir.as_ref().map(TempDir::path)
    }

    /// The gateway id ownership is granted to (the test gateway's node, or [`DIRECT_GATEWAY`]).
    pub fn gateway_node(&self) -> NodeId {
        self.gateway.as_ref().map_or(DIRECT_GATEWAY, |g| g.node)
    }

    /// Enrolls and starts a cell worker linked to every live node (the supervisor spawning a child).
    pub async fn add_worker(&mut self) -> NodeId {
        let node = self
            .cm
            .enroll_node(RoleSet::single(Role::CellWorker))
            .await
            .unwrap();
        let mirror = Arc::new(MapMirror::new());
        let nb = node_bus(
            self.mode,
            &mut self.pki,
            node,
            RoleSet::single(Role::CellWorker),
            AuthzViews {
                leases: mirror.clone(),
                sessions: self.sessions.clone(),
                assignment: Arc::new(DenyAll),
            },
            None,
        );
        let alive: Vec<NodeId> = self
            .nodes
            .keys()
            .copied()
            .filter(|n| self.workers.get(n).is_none_or(|w| w.alive))
            .collect();
        for peer in alive {
            connect(&nb, self.nodes.get(&peer).unwrap()).await;
        }
        let keys = Arc::new(CertKeyRing::new(nb.bus.peer_keys().clone(), self.cm_node));
        let w = CellWorker::new(
            node,
            self.cfg.clone(),
            self.map.clone(),
            keys,
            Arc::new(Ed25519Signer::from_secret(node, nb.seed)),
        );
        let mut binding = WorkerBinding::new(
            nb.bus.clone(),
            mirror,
            BindingConfig::new(self.cm_node, self.store_node),
        )
        .unwrap();
        binding.set_clock(self.clock);
        binding.set_players(self.sessions.clone());
        let sink = nb.sink.clone();
        self.nodes.insert(node, nb);
        self.workers.insert(
            node,
            Worker {
                w,
                b: binding,
                alive: true,
                sink,
                tick_us: histogram(),
                events: Vec::new(),
            },
        );
        node
    }

    /// Live worker nodes.
    pub fn worker_nodes(&self) -> Vec<NodeId> {
        self.workers
            .iter()
            .filter(|(_, w)| w.alive)
            .map(|(n, _)| *n)
            .collect()
    }

    /// A process death: the node stops and every link it had closes (its peers see EOF).
    pub fn crash(&mut self, node: NodeId) {
        let w = self.workers.get_mut(&node).unwrap();
        w.alive = false;
        for l in self.nodes.get(&node).unwrap().bus.links() {
            l.close();
        }
    }

    /// A death the supervisor saw and reported (B11): crash plus `CmBus::on_child_exit`.
    pub async fn reported_exit(&mut self, node: NodeId) {
        self.crash(node);
        self.cm_bus.on_child_exit(node).await.unwrap();
    }

    /// Grants `cell` to `node` (Fresh) and waits until it is ACTIVE there.
    pub async fn grant(&mut self, cell: CellId, node: NodeId) {
        self.cm_bus
            .grant(cell, node, GrantMode::Fresh)
            .await
            .unwrap();
        let ok = self
            .run_until(Duration::from_secs(8), false, |c| {
                c.workers[&node]
                    .w
                    .cell(cell)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
            })
            .await;
        assert!(ok, "Cell {cell} never became ACTIVE on {node}");
    }

    /// Grants every Cell round robin over the live workers and waits for all of them.
    pub async fn grant_all(&mut self) {
        let nodes = self.worker_nodes();
        wait_live(self, &nodes).await;
        let cells: Vec<CellId> = self.map.cells().map(|c| c.id).collect();
        for (i, cell) in cells.iter().enumerate() {
            let node = nodes[i % nodes.len()];
            self.cm_bus
                .grant(*cell, node, GrantMode::Fresh)
                .await
                .unwrap();
        }
        let ok = self
            .run_until(Duration::from_secs(10), false, |c| {
                cells.iter().all(|cell| c.holder_node(*cell).is_some())
            })
            .await;
        assert!(ok, "not every Cell became ACTIVE");
    }

    /// The live node hosting `cell` ACTIVE.
    pub fn holder_node(&self, cell: CellId) -> Option<NodeId> {
        self.workers
            .iter()
            .filter(|(_, w)| w.alive)
            .find(|(_, w)| {
                w.w.cell(cell)
                    .is_some_and(|c| c.phase() == CellPhase::Active)
            })
            .map(|(n, _)| *n)
    }

    /// Where `e` is hosted on live workers: `(node, cell, active)`.
    pub fn holders(&self, e: EntityId) -> Vec<(NodeId, CellId, bool)> {
        let mut v = Vec::new();
        for (n, w) in self.workers.iter().filter(|(_, w)| w.alive) {
            for c in w.w.cells() {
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

    /// The Cell holding `e` ACTIVE.
    pub fn cell_of(&self, e: EntityId) -> Option<CellId> {
        self.holders(e)
            .into_iter()
            .find(|(_, _, a)| *a)
            .map(|(_, c, _)| c)
    }

    /// The authority epoch of `e` at its ACTIVE holder.
    pub fn epoch_of(&self, e: EntityId) -> Option<vn_types::AuthorityEpoch> {
        let (n, cell, _) = self.holders(e).into_iter().find(|(_, _, a)| *a)?;
        self.workers[&n]
            .w
            .cell(cell)?
            .entities()
            .get(&e)
            .map(|h| h.record.authority_epoch)
    }

    /// The record of `e` at its ACTIVE holder.
    pub fn record_of(&self, e: EntityId) -> Option<vn_repl::EntityRecord> {
        let (n, cell, _) = self.holders(e).into_iter().find(|(_, _, a)| *a)?;
        self.workers[&n]
            .w
            .cell(cell)?
            .entities()
            .get(&e)
            .map(|h| h.record.clone())
    }

    fn check_duplicates(&mut self) {
        let ids: Vec<EntityId> = self.clients.iter().map(|c| c.entity).collect();
        for e in ids {
            let active: Vec<CellId> = self
                .holders(e)
                .into_iter()
                .filter(|(_, _, a)| *a)
                .map(|(_, c, _)| c)
                .collect();
            if let [only] = active.as_slice()
                && self
                    .last_cell
                    .insert(e, *only)
                    .is_some_and(|prev| prev != *only)
            {
                self.transfers += 1;
                self.last_transfer.insert(e, self.ticks);
            }
            if active.len() > 1 && self.duplicates.len() < 1024 {
                self.duplicates.push(Duplicate {
                    entity: e,
                    cells: active,
                });
            }
        }
    }

    /// The census once in-flight transfers settled: `(lost, duplicated)`. An entity without an ACTIVE copy at one
    /// instant may be mid-handoff (an OFFERING source, a target that has not accepted yet); it is lost only if it
    /// has no ACTIVE copy at **every** tick over `within` while the cluster keeps running. A duplicate seen at any
    /// check is reported.
    pub async fn settled_census(&mut self, within: Duration) -> (Vec<EntityId>, Vec<EntityId>) {
        let start = Instant::now();
        let (mut lost, mut dup) = self.census();
        while !lost.is_empty() && start.elapsed() < within {
            self.run_for(Duration::from_millis(34), true).await;
            let (now_lost, now_dup) = self.census();
            lost.retain(|e| now_lost.contains(e));
            for d in now_dup {
                if !dup.contains(&d) {
                    dup.push(d);
                }
            }
        }
        (lost, dup)
    }

    /// Exactly one ACTIVE copy of every client entity at this instant: `(lost, duplicated)`. A transfer in flight
    /// counts as lost here; final checks use [`Cluster::settled_census`].
    pub fn census(&self) -> (Vec<EntityId>, Vec<EntityId>) {
        let mut lost = Vec::new();
        let mut dup = Vec::new();
        for c in &self.clients {
            match self.holders(c.entity).iter().filter(|(_, _, a)| *a).count() {
                0 => lost.push(c.entity),
                1 => {}
                _ => dup.push(c.entity),
            }
        }
        (lost, dup)
    }

    /// Spawns one owned entity in `cell` at `pos`, bouncing in `lane` at `speed` once moving.
    pub async fn spawn_client(
        &mut self,
        cell: CellId,
        pos: Vec3,
        lane: (f32, f32),
        speed: f32,
        route: Route,
    ) -> EntityId {
        let start = Instant::now();
        loop {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "no EntityId block arrived"
            );
            let node = self
                .holder_node(cell)
                .unwrap_or_else(|| panic!("no live worker hosts {cell}"));
            let i = self.clients.len();
            let now = self.clock.now();
            let gateway = self.gateway_node();
            let w = &mut self.workers.get_mut(&node).unwrap().w;
            match w.spawn(
                cell,
                1,
                Kinematics {
                    pos,
                    ..Kinematics::default()
                },
                now,
            ) {
                Ok(e) => {
                    let session = SessionId::new(1000 + i as u64).unwrap();
                    let player = PlayerId::new(5000 + i as u64).unwrap();
                    let ownership = w.grant_ownership(cell, e, session, gateway).unwrap();
                    self.sessions.bind(session, gateway, player);
                    self.clients.push(Client {
                        entity: e,
                        session,
                        player,
                        ownership,
                        seq: 0,
                        pos,
                        vel: Vec3::ZERO,
                        target: Vec3::new(speed, 0.0, 0.0),
                        lane,
                        speed,
                        moving: true,
                        route,
                        frozen: false,
                    });
                    return e;
                }
                Err(_) => {
                    self.run_until(TICK * 3, false, |_| false).await;
                }
            }
        }
    }

    /// Stops every client (no more movement or updates).
    pub fn halt_clients(&mut self) {
        for c in &mut self.clients {
            c.moving = false;
            c.vel = Vec3::ZERO;
            c.target = Vec3::ZERO;
        }
    }

    fn move_clients(&mut self, now: Tick) {
        // Clients integrate over the world time that really passed since their last update: when the loop falls
        // behind and skips ticks, a body still moves `v × elapsed` (otherwise the server-derived velocity, which
        // uses receive ticks, would read half the reported speed: a V8.vel reject caused by the harness).
        let elapsed = self
            .last_move
            .and_then(|t| now.checked_since(t))
            .map_or(1, |d| d.get().clamp(1, 900));
        self.last_move = Some(now);
        let dt = TICK.as_secs_f32() * elapsed as f32;
        let b = self.map.world().bounds();
        let (xmin, xmax) = (b.min.x as f32 + 1.0, b.max.x as f32 - 1.0);
        let mut sends = Vec::new();
        // Entities without a live holder (their Cell died; recovery pending) freeze their client; on recovery the
        // client snaps to the restored record.
        let restored: HashMap<EntityId, Option<Vec3>> = self
            .clients
            .iter()
            .filter(|c| c.moving)
            .map(|c| (c.entity, self.record_of(c.entity).map(|r| r.kin.pos)))
            .collect();
        let exists: HashMap<EntityId, bool> = self
            .clients
            .iter()
            .filter(|c| c.moving)
            .map(|c| (c.entity, !self.holders(c.entity).is_empty()))
            .collect();
        for c in self.clients.iter_mut().filter(|c| c.moving) {
            if !exists.get(&c.entity).copied().unwrap_or(false) {
                c.frozen = true;
                continue;
            }
            if c.frozen {
                c.frozen = false;
                if let Some(Some(p)) = restored.get(&c.entity) {
                    c.pos = *p;
                }
                c.vel = Vec3::ZERO;
            }
            if c.pos.x >= c.lane.1 {
                c.target = Vec3::new(-c.speed, 0.0, 0.0);
            } else if c.pos.x <= c.lane.0 {
                c.target = Vec3::new(c.speed, 0.0, 0.0);
            }
            let max_dv = self.accel * dt;
            let dv = Vec3::new(c.target.x - c.vel.x, c.target.y - c.vel.y, 0.0);
            let len = (dv.x * dv.x + dv.y * dv.y).sqrt();
            let k = if len > max_dv { max_dv / len } else { 1.0 };
            c.vel = Vec3::new(c.vel.x + dv.x * k, c.vel.y + dv.y * k, 0.0);
            let x = c.pos.x + c.vel.x * dt;
            if !(xmin..=xmax).contains(&x) {
                // A body stopped by the world edge reports what it does: no velocity into the wall (an honest
                // client; a clamped position with a moving velocity is a V8.vel reject).
                c.vel.x = 0.0;
            }
            c.pos = Vec3::new(x.clamp(xmin, xmax), c.pos.y + c.vel.y * dt, 0.0);
            c.seq = c.seq.wrapping_add(1);
            sends.push((
                c.route,
                OwnerInput {
                    session: c.session,
                    entity: c.entity,
                    ownership: c.ownership,
                    seq: c.seq,
                    kin: Kinematics {
                        pos: c.pos,
                        vel: c.vel,
                        yaw: 0.0,
                        flags: 0,
                    },
                },
                c.player,
            ));
        }
        let gateway = self.gateway_node();
        for (route, u, player) in sends {
            self.routes.sent += 1;
            let route = match (route, self.gateway.as_ref()) {
                (Route::Auto, Some(g))
                    if g.stream_of(u.entity).is_some() || g.view.is_unknown(u.entity) =>
                {
                    Route::Gateway
                }
                (Route::Auto, _) => Route::Direct,
                (r, _) => r,
            };
            match route {
                Route::Direct => {
                    let upd = OwnerUpdate {
                        session: u.session,
                        player,
                        gateway,
                        entity: u.entity,
                        ownership_epoch: u.ownership,
                        owner_seq: u.seq,
                        kin: u.kin,
                    };
                    match self.impair {
                        None => self.deliver_direct(upd),
                        Some(im) => {
                            // S11-style impairment of the client → Cell path: loss, jitter, reordering.
                            if self.rng.below(1_000_000) < (im.loss * 1e6) as u64 {
                                self.impaired.dropped += 1;
                                continue;
                            }
                            let mut delay = self.rng.below(im.jitter_ticks + 1);
                            if self.rng.below(1_000_000) < (im.reorder * 1e6) as u64 {
                                delay += im.reorder_ticks;
                                self.impaired.reordered += 1;
                            }
                            if delay == 0 {
                                self.deliver_direct(upd);
                            } else {
                                self.impaired.delayed += 1;
                                let order = self.impaired.order;
                                self.impaired.order += 1;
                                self.delayed.push((now.get() + delay, order, upd));
                            }
                        }
                    }
                }
                Route::Gateway | Route::Auto => {
                    let Some(g) = self.gateway.as_mut() else {
                        continue;
                    };
                    match g.route(u, now) {
                        Routed::To(node) => {
                            self.routes.via_gateway += 1;
                            let hosts = self.workers.get(&node).is_some_and(|w| {
                                w.alive && w.w.cells().any(|c| c.entities().contains_key(&u.entity))
                            });
                            if !hosts {
                                // Transfers are recorded at the end of a step; one that completed during this step's
                                // worker ticks (the entity is ACTIVE in another Cell than the last one recorded) is
                                // 0 steps old.
                                let unrecorded = self.cell_of(u.entity).is_some_and(|now| {
                                    self.last_cell
                                        .get(&u.entity)
                                        .is_some_and(|last| *last != now)
                                });
                                let since = if unrecorded {
                                    Some(0)
                                } else {
                                    self.last_transfer
                                        .get(&u.entity)
                                        .map(|t| self.ticks.saturating_sub(*t))
                                };
                                let recent = since.is_some_and(|d| d <= IN_FLIGHT_TICKS);
                                let in_flight = recent
                                    || !self.workers.values().any(|w| {
                                        w.alive
                                            && w.w.cells().any(|c| {
                                                c.phase() == CellPhase::Active
                                                    && c.entities()
                                                        .get(&u.entity)
                                                        .is_some_and(|h| h.is_active())
                                            })
                                    });
                                let departing = since.is_some_and(|d| {
                                    d <= self.cfg.departure_grace.get() + IN_FLIGHT_TICKS
                                }) && self.forwards_to_holder(node, u.entity);
                                if in_flight {
                                    self.routes.in_flight += 1;
                                } else if departing {
                                    self.routes.forwarded += 1;
                                } else {
                                    self.routes.misrouted += 1;
                                    if self.misroutes.len() < MAX_MISROUTES {
                                        let m = self.misroute(u.entity, node, since);
                                        self.misroutes.push(m);
                                    }
                                }
                            }
                        }
                        Routed::Buffered => self.routes.buffered += 1,
                        Routed::Unroutable => self.routes.unroutable += 1,
                    }
                }
            }
        }
    }

    /// The record of one misroute ([`Cluster::misroutes`]).
    fn misroute(&self, e: EntityId, node: NodeId, since: Option<u64>) -> Misroute {
        let forwards = self
            .workers
            .get(&node)
            .map(|w| {
                w.w.cells()
                    .filter_map(|c| c.rtj().forward(e).map(|f| (c.id(), f.target)))
                    .collect()
            })
            .unwrap_or_default();
        Misroute {
            entity: e,
            step: self.ticks,
            since_transfer: since,
            routed_to: node,
            holders: self.holders(e),
            forwards,
        }
    }

    /// A live Cell on `node` forwards owner updates of `e` to a live holder: its RTJ has a forwarding entry for `e`
    /// (the source of a committed handoff; `Cell::on_owner` sends stragglers on as `Forwarded`) whose target Cell holds
    /// `e` ACTIVE or ARRIVING (`on_forwarded` applies updates from its source in both states).
    fn forwards_to_holder(&self, node: NodeId, e: EntityId) -> bool {
        let Some(w) = self.workers.get(&node).filter(|w| w.alive) else {
            return false;
        };
        w.w.cells()
            .filter(|c| c.phase() == CellPhase::Active)
            .filter_map(|c| c.rtj().forward(e))
            .any(|f| {
                self.workers.values().filter(|x| x.alive).any(|x| {
                    x.w.cell(f.target).is_some_and(|t| {
                        t.phase() == CellPhase::Active
                            && t.entities().get(&e).is_some_and(|h| h.is_held())
                    })
                })
            })
    }

    /// One 30 Hz tick: every live worker over the bus (timed), the gateway, then the clients' owner updates for the
    /// next tick, then the duplicate check.
    ///
    /// Owner updates are produced after the workers ticked, so a `ClientBatch` has one full tick to cross the bus
    /// before the next poll (a gateway batching per tick). Link impairments are modelled explicitly instead
    /// ([`Impair`], `m1_edge_chaos.rs`).
    /// Delivers an owner update to the worker hosting its entity (ACTIVE first), as a gateway would.
    fn deliver_direct(&mut self, upd: OwnerUpdate) {
        let mut h = self.holders(upd.entity);
        h.sort_by_key(|(_, _, active)| !*active);
        if let Some((node, cell, _)) = h.first().copied() {
            self.routes.direct += 1;
            let _ = self.workers.get_mut(&node).unwrap().w.deliver(Envelope {
                from: Endpoint::Gateway(upd.gateway),
                to: Endpoint::Cell(cell),
                lease: None,
                body: Message::Owner(upd),
            });
        }
    }

    fn step_at(&mut self, now: Tick, moving: bool) {
        let mut corrected: Vec<SessionId> = Vec::new();
        if !self.delayed.is_empty() {
            // Impaired updates whose delivery tick came, in delivery order (reordering shows up here).
            self.delayed.sort_by_key(|(due, order, _)| (*due, *order));
            let n = self
                .delayed
                .partition_point(|(due, _, _)| *due <= now.get());
            let due: Vec<(u64, u64, OwnerUpdate)> = self.delayed.drain(..n).collect();
            for (_, _, u) in due {
                self.deliver_direct(u);
            }
        }
        for w in self.workers.values_mut().filter(|w| w.alive) {
            let t = Instant::now();
            w.b.step(&mut w.w, now);
            if self.timing {
                w.tick_us.record(us(t.elapsed()));
            }
            let ev = w.w.take_events();
            for e in &ev {
                if e.ty == "val.move_reject"
                    && let Some(s) = e.session
                {
                    corrected.push(s);
                }
            }
            if w.events.len() < 65_536 {
                w.events.extend(ev);
            }
        }
        // The server answers a rejected update with a Correction (last accepted position, server-derived
        // velocity) that a well-behaved client snaps to. Gateway-bound Corrections have no bus type yet
        // (`BindingStats::unmapped`), so the harness applies them from the worker's reject events. Approximation:
        // the velocity is the last accepted one (it passed V8); the Cell's v_d itself is private to the Cell.
        for s in corrected {
            let Some(i) = self.clients.iter().position(|c| c.session == s) else {
                continue;
            };
            if let Some(r) = self.record_of(self.clients[i].entity) {
                let c = &mut self.clients[i];
                c.pos = r.kin.pos;
                c.vel = r.kin.vel;
                self.routes.corrections += 1;
            }
        }
        if let Some(g) = self.gateway.as_mut() {
            let t = Instant::now();
            g.step(now);
            if self.timing {
                self.gateway_us.record(us(t.elapsed()));
            }
        }
        if moving {
            self.move_clients(now);
        } else {
            // Clients are frozen while the loop runs without movement; time resumes from the next moving step.
            self.last_move = None;
        }
        self.ticks += 1;
        self.check_duplicates();
    }

    /// Runs ticks in real time until `done` holds or `limit` passes; returns whether `done` held.
    pub async fn run_until(
        &mut self,
        limit: Duration,
        moving: bool,
        mut done: impl FnMut(&Self) -> bool,
    ) -> bool {
        // Tick-driven like `vn_cell_worker::driver::run`: every world tick is stepped at most once, in order; a late
        // loop skips to the current tick (counted) instead of bursting. Stepping a tick twice would publish a
        // `CellDelta` with `prev_tick == tick` (a stream break) and receive owner updates with a zero Δt.
        let start = Instant::now();
        while start.elapsed() < limit {
            let now = self.clock.now();
            if let Some(next) = self.next_tick
                && now < next
            {
                let wait = self
                    .clock
                    .start_of(next)
                    .saturating_duration_since(Instant::now());
                tokio::time::sleep(wait.max(Duration::from_micros(200))).await;
                continue;
            }
            if let Some(skipped) = self.next_tick.and_then(|n| now.checked_since(n)) {
                self.late_steps += skipped.get();
            }
            self.step_at(now, moving);
            self.next_tick = now.next();
            if done(self) {
                return true;
            }
            tokio::task::yield_now().await;
        }
        false
    }

    /// Runs for `d` in real time.
    pub async fn run_for(&mut self, d: Duration, moving: bool) {
        self.run_until(d, moving, |_| false).await;
    }

    /// The Cell at `(x, y)` of the base Space.
    pub fn cell_at(&self, x: f32, y: f32) -> Option<CellId> {
        self.map
            .cell_at(SpaceId::BASE, Vec2::new(f64::from(x), f64::from(y)))
    }

    /// Bus security events on live nodes (the crashed nodes' sinks are excluded).
    pub fn live_bus_events(&self) -> Vec<String> {
        let mut v = Vec::new();
        for (n, nb) in &self.nodes {
            if self.workers.get(n).is_some_and(|w| !w.alive) {
                continue;
            }
            for e in nb.sink.events() {
                v.push(format!("{n}: {e:?}"));
            }
        }
        v
    }

    /// Worker security events of the given types on live workers.
    pub fn worker_events(&self, types: &[&str]) -> Vec<SecurityEvent> {
        self.workers
            .values()
            .filter(|w| w.alive)
            .flat_map(|w| w.events.iter())
            .filter(|e| types.is_empty() || types.contains(&e.ty))
            .cloned()
            .collect()
    }

    /// Merged tick histogram of every worker (alive or not).
    pub fn tick_histogram(&self) -> Histogram {
        let mut h = histogram();
        for w in self.workers.values() {
            h.merge(&w.tick_us);
        }
        h
    }

    /// Bus counters summed over every node.
    pub fn bus_totals(&self) -> vn_bus::StatsSnapshot {
        let mut t = vn_bus::StatsSnapshot::default();
        for nb in self.nodes.values() {
            let s = nb.bus.stats();
            t.frames_sent += s.frames_sent;
            t.bytes_sent += s.bytes_sent;
            t.frames_received += s.frames_received;
            t.bytes_received += s.bytes_received;
            t.delivered += s.delivered;
            t.malformed += s.malformed;
            t.denied += s.denied;
            t.backpressure += s.backpressure;
            t.resyncs += s.resyncs;
            t.deltas_dropped += s.deltas_dropped;
            t.lease_expired += s.lease_expired;
        }
        t
    }

    /// Stops the cell manager and store services and drops the workers.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        drop(self.workers);
        drop(self.gateway);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
