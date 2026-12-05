// SPDX-License-Identifier: MIT OR Apache-2.0
//! The cluster seam end to end (contracts A3, A4, B4-B6, B11, C1-C6; ADR-0003 §D7; ADR-0008 §D4): two cell
//! workers, the cell manager and the store talk over the real `vn-bus` (in-process serialize-always, and UDS with
//! mTLS and `vn-ca`-issued certificates plus the CA's certificate hook). No shims: leases, the partition map,
//! id blocks, Offers/Accepts, checkpoints, fencing, C4 reports, the A4 sweep and its signed Resolves all cross the
//! bus as catalogue messages.
//!
//! Scenarios:
//! 1. a handoff of every entity from worker A's Cell to worker B's Cell;
//! 2. a crash of the target B mid-handoff (some entities accepted, some still offered), detection by TTL,
//!    `CellFenced`, A's RTJ reports, the sweep, re-grant to a fresh worker C, recovery — 0 duplicate and 0 lost;
//! 3. (W3code-1) wall-clock steps of +1.8 s every 31 s while workers are killed and replaced: the replacements keep
//!    checkpointing (0 refusals) and a second kill restores every entity;
//! 4. a store restarted under a new NodeId (runtime peer updates), also with its own clock lagging the cluster
//!    timeline, and a worker killed while the store is down (the sweep waits, fenced, until the store is back);
//! 5. (ADR-0008 §D6) a signed backup, the loss of the whole world, a restore into fresh data directories: every
//!    checkpointed entity back above the advanced floors.
//!
//! Every node's tick clock is derived as in the child layout: from the cell manager's published cluster epoch and the
//! host's `CLOCK_MONOTONIC` at the node's own start (`TickClock::from_published`), and the cell manager runs on an
//! injected clock whose wall time can be stepped.
//!
//! The test plays the gateway: owner updates are delivered to the hosting worker directly (the edge seam is a
//! separate integration); every cluster-internal message goes over the bus.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use vn_bus::authz::DenyAll;
use vn_bus::testing::RecordingSink;
use vn_bus::{
    AuthzViews, Bus, BusConfig, BusTls, ExpectedPeer, MapMirror, PeerIdentity, TlsSide, inproc, uds,
};
use vn_ca::{
    Ca, CaPeerVerifier, CaPolicy, CertKind, DenyList, EnrollRequest, EnrollmentGrant,
    IssuedCredentials, NodeKey, PeerPolicy, RootCa,
};
use vn_cell_manager::manager::{CellManager, CellManagerOptions};
use vn_cell_manager::partition_map::Bounds;
use vn_cell_manager::resolve::DecisionSigner;
use vn_cell_manager::session::Clock;
use vn_cell_manager::state::{CellDef, CellKey};
use vn_cell_manager::storage::{Engine, MemEngine, TagKey};
use vn_cell_manager::{Assignments, CmBus, CmBusConfig};
use vn_cell_worker::driver::{TickClock, host_sample};
use vn_cell_worker::{
    BindingConfig, CellPhase, CellWorker, CertKeyRing, Endpoint, Envelope, GrantMode, Message,
    OwnerUpdate, WorkerBinding, WorkerConfig,
};
use vn_repl::Kinematics;
use vn_repl::authority::ed25519::Ed25519Signer;
use vn_spatial::{PartitionMap, Vec2};
use vn_store::partition::{Store, StoreOptions};
use vn_store::{CertLinks, StoreService};
use vn_types::{
    CellId, EntityId, NodeId, OwnershipEpoch, PlayerId, Role, RoleSet, SessionId, SpaceId,
    UnixMillis, Vec3, WorldId,
};

const WORLD: WorldId = WorldId::new(0x0000_5eed_0001);
/// The node the test's owner updates claim as their gateway (never on the bus).
const GATEWAY: NodeId = NodeId::new(9_999);
const TICK: Duration = Duration::from_nanos(1_000_000_000 / 30);
/// Body acceleration limit (m/s²), as the simulator's clients.
const ACCEL: f32 = 15.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    InProc,
    Uds,
}

fn wall() -> UnixMillis {
    UnixMillis::from_system_time(std::time::SystemTime::now()).unwrap()
}

/// The cell manager's clock: the real monotonic clock, and the real wall clock plus injected steps (what NTP or the
/// WSL2 hypervisor does to `CLOCK_REALTIME` without touching `CLOCK_MONOTONIC`).
#[derive(Debug, Default)]
struct SteppedWall {
    steps_ms: std::sync::atomic::AtomicI64,
}

impl SteppedWall {
    /// Steps the wall clock by `ms` (negative: back).
    fn step(&self, ms: i64) {
        self.steps_ms
            .fetch_add(ms, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Clock for SteppedWall {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn wall(&self) -> UnixMillis {
        let steps = self.steps_ms.load(std::sync::atomic::Ordering::SeqCst);
        UnixMillis::new(wall().get().saturating_add_signed(steps))
    }
}

/// How a node's tick clock is derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Derive {
    /// The fix (child layout): the published cluster epoch plus the host's monotonic clock at the node's start.
    Epoch,
    /// The W3code-1 defect, kept as a control: `wall − t0` read once at the node's start (`dev::tick_clock` before
    /// the fix), then free-running on the monotonic clock.
    WallAnchored,
}

// ---------------------------------------------------------------------------------------------------------------
// PKI (UDS mode): the real CA issues every certificate; the CA verifier is every bus's certificate hook.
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

/// One node's bus, its TLS configuration (UDS) and its certificate key seed (Offer and decision signing).
struct NodeBus {
    bus: Bus,
    tls: Option<BusTls>,
    seed: [u8; 32],
    sink: Arc<RecordingSink>,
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
            // In-process there is no certificate: the bus hands the node's key to peers as mTLS would.
            let seed = match key {
                Some(k) => *k.ed25519_seed().unwrap(),
                None => [u8::try_from(node.get() % 251).unwrap().wrapping_add(3); 32],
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

struct Worker {
    w: CellWorker,
    b: WorkerBinding,
    alive: bool,
    sink: Arc<RecordingSink>,
    /// This node's own tick clock (derived at its start).
    clock: TickClock,
}

struct Client {
    entity: EntityId,
    session: SessionId,
    player: PlayerId,
    ownership: OwnershipEpoch,
    seq: u16,
    pos: Vec3,
    vel: Vec3,
    target: Vec3,
}

struct Cluster {
    mode: Mode,
    pki: Option<Pki>,
    map: PartitionMap,
    cm: Arc<CellManager>,
    cm_bus: Arc<CmBus>,
    cm_node: NodeId,
    store: Arc<Store>,
    store_node: NodeId,
    store_stats: Arc<vn_store::service::ServiceStats>,
    /// The store's engines (log, partitions): a restart reopens their crash image.
    store_engines: (Arc<MemEngine>, Vec<Arc<MemEngine>>),
    nodes: BTreeMap<NodeId, NodeBus>,
    workers: BTreeMap<NodeId, Worker>,
    /// The harness's own clock (the store's, derived at the store's start like a child's).
    clock: TickClock,
    /// The cell manager's injected clock.
    cm_clock: Arc<SteppedWall>,
    /// The cell manager's ConsensusLog engine (fault injection: `fail_next_sync`).
    cm_log: Arc<MemEngine>,
    /// The cell manager's published cluster epoch (what the supervisor hands every child).
    published: u64,
    /// Checkpoint interval of workers added from now on (`None`: the default).
    checkpoint_interval: Option<vn_types::TickSpan>,
    /// RTJ retention and forwarding TTL of workers added from now on (`None`: the defaults; W6code-3).
    short_rtj: Option<vn_types::TickSpan>,
    stop: watch::Sender<bool>,
    clients: Vec<Client>,
    duplicates: Vec<(EntityId, Vec<CellId>)>,
    /// Workers whose lease surrenders (`CellLeaseRelease`) are lost on the way to the cell manager (W6code-2).
    lose_surrenders: BTreeSet<NodeId>,
    /// Lease surrenders lost so far.
    lost_surrenders: usize,
}

/// A 256 m × 128 m world: Cell 1 is x ∈ [0, 128), Cell 2 is x ∈ [128, 256).
fn world() -> PartitionMap {
    vn_cell_worker::testkit::partition(&vn_cell_worker::testkit::grid_world(2, 1, 128.0, 128.0))
}

impl Cluster {
    async fn new(mode: Mode) -> Self {
        Self::build(mode, false, 2).await
    }

    /// A cluster with `workers` cell workers; with `auto_place` the cell manager places (and rebalances) Cells.
    async fn build(mode: Mode, auto_place: bool, workers: usize) -> Self {
        Self::build_from(mode, auto_place, workers, None).await
    }

    /// [`Cluster::build`], or with `restore` (a verified backup and the restore's "now") a world restored into fresh
    /// data directories as `vn restore` does (ADR-0008 §D6): the cell manager's image restored above the advanced
    /// floors and reopened (the restart path), the store restored from the partition images.
    async fn build_from(
        mode: Mode,
        auto_place: bool,
        workers: usize,
        restore: Option<(&vn_store::archive::BackupContents, UnixMillis)>,
    ) -> Self {
        Self::build_with(mode, auto_place, workers, restore, CmBusConfig::default()).await
    }

    /// [`Cluster::build_from`] with the cell manager's bus endpoint configured by `cm_cfg` (its `store` and
    /// `auto_place` are set here).
    async fn build_with(
        mode: Mode,
        auto_place: bool,
        workers: usize,
        restore: Option<(&vn_store::archive::BackupContents, UnixMillis)>,
        cm_cfg: CmBusConfig,
    ) -> Self {
        let map = world();
        assert_eq!(map.cells().count(), 2, "two Cells");
        let mut pki = (mode == Mode::Uds).then(Pki::new);

        // The cell manager's key is its certificate key: generate it first (it signs decisions from open).
        let cm_key = NodeKey::generate().unwrap();
        let cm_seed = *cm_key.ed25519_seed().unwrap();
        let mut log = Arc::new(MemEngine::new());
        let sm = Arc::new(MemEngine::new());
        let mut opts = CellManagerOptions::new(WORLD);
        opts.service_partitions = 16;
        let cm_clock = Arc::new(SteppedWall::default());
        let mut cm = CellManager::open_engines(
            log.clone(),
            sm.clone(),
            TagKey::insecure_test_key(),
            DecisionSigner::from_secret(&cm_seed, WORLD),
            opts,
            cm_clock.clone(),
        )
        .await
        .unwrap();
        let mut advanced = None;
        if let Some((contents, now)) = restore {
            // The integrator's restore: advance every mark, restore the cm's image above them, then start it.
            let marks = contents.manifest.high_water_marks().unwrap();
            let adv = vn_store::backup::advance_for_restore(
                &marks,
                &[],
                contents.manifest.snapshot_time(),
                now,
                &vn_store::backup::IssueCaps::default(),
            )
            .unwrap();
            let resume =
                vn_types::Tick::new(contents.manifest.cm_tick.max(contents.manifest.store_tick));
            cm.restore_image(&contents.cm_image, cm_marks(&adv).floors_above(), resume)
                .await
                .unwrap();
            drop(cm);
            log = Arc::new(log.crash());
            cm = CellManager::open_engines(
                log.clone(),
                Arc::new(sm.crash()),
                TagKey::insecure_test_key(),
                DecisionSigner::from_secret(&cm_seed, WORLD),
                opts,
                cm_clock.clone(),
            )
            .await
            .unwrap();
            advanced = Some(adv);
        }
        let cm = Arc::new(cm);
        // The cm child publishes its cluster epoch in `Ready`; every child started later derives its clock from it.
        let published = cm.publish_epoch(host_sample()).unwrap().pack();
        let cm_node = cm
            .enroll_node(RoleSet::single(Role::CellManager))
            .await
            .unwrap();
        let store_node = cm.enroll_node(RoleSet::single(Role::Store)).await.unwrap();
        for c in map.cells().filter(|_| restore.is_none()) {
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
        let clock = TickClock::from_published(published, host_sample()).unwrap();

        // Buses.
        let cm_views = AuthzViews {
            leases: Arc::new(cm.lease_view()),
            sessions: Arc::new(DenyAll),
            assignment: Arc::new(Assignments::new()),
        };
        let cm_nb = node_bus(
            mode,
            &mut pki,
            cm_node,
            RoleSet::single(Role::CellManager),
            cm_views,
            Some(&cm_key),
        );
        assert_eq!(
            cm_nb.bus.local_key(),
            Some(cm.signing_public_key()),
            "the decision key is the certificate key"
        );
        let store_mirror = Arc::new(MapMirror::new());
        let store_nb = node_bus(
            mode,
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

        // Services.
        let (stop, stop_rx) = watch::channel(false);
        let cm_bus = CmBus::new(
            cm.clone(),
            cm_nb.bus.clone(),
            CmBusConfig {
                store: Some(store_node),
                auto_place,
                ..cm_cfg
            },
        );
        tokio::spawn(
            cm_bus
                .clone()
                .run(cm_nb.bus.take_inbox().unwrap(), stop_rx.clone()),
        );
        let store_log = Arc::new(MemEngine::new());
        let store_sms: Vec<Arc<MemEngine>> = (0..4).map(|_| Arc::new(MemEngine::new())).collect();
        let mut sopts = StoreOptions::new(store_node);
        sopts.partitions = 4;
        let store = Arc::new(
            Store::open_engines(
                store_log.clone() as Arc<dyn Engine>,
                store_sms
                    .iter()
                    .map(|e| e.clone() as Arc<dyn Engine>)
                    .collect(),
                TagKey::insecure_test_key(),
                sopts,
            )
            .await
            .unwrap(),
        );
        if let Some((contents, now)) = restore {
            let report = store
                .restore_from_backup(
                    contents,
                    &vn_store::RestorePlan {
                        world: WORLD,
                        now,
                        caps: vn_store::backup::IssueCaps::default(),
                        live: Vec::new(),
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                Some(&report.marks),
                advanced.as_ref(),
                "one advancement for both"
            );
        }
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
        let mut c = Self {
            mode,
            pki,
            map,
            cm,
            cm_bus,
            cm_node,
            store,
            store_node,
            store_stats,
            store_engines: (store_log, store_sms),
            nodes,
            workers: BTreeMap::new(),
            clock,
            cm_clock,
            cm_log: log,
            published,
            checkpoint_interval: None,
            short_rtj: None,
            stop,
            clients: Vec::new(),
            duplicates: Vec::new(),
            lose_surrenders: BTreeSet::new(),
            lost_surrenders: 0,
        };
        for _ in 0..workers {
            c.add_worker().await;
        }
        c
    }

    /// Enrolls and starts a cell worker linked to every live node, its clock derived from the published epoch.
    async fn add_worker(&mut self) -> NodeId {
        self.add_worker_derived(Derive::Epoch).await
    }

    /// Enrolls and starts a cell worker whose tick clock is derived as `derive` says, at this moment.
    async fn add_worker_derived(&mut self, derive: Derive) -> NodeId {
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
                sessions: Arc::new(DenyAll),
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
        let b = self.map.world().bounds();
        let mut cfg = WorkerConfig::new(b.min.x as f32 - 1000.0, b.min.y as f32 - 1000.0).unwrap();
        if let Some(i) = self.checkpoint_interval {
            cfg.checkpoint_interval = i;
        }
        if let Some(t) = self.short_rtj {
            cfg.rtj_retention = t;
            cfg.forwarding_ttl = t;
        }
        let keys = Arc::new(CertKeyRing::new(nb.bus.peer_keys().clone(), self.cm_node));
        let w = CellWorker::new(
            node,
            cfg,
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
        let clock = match derive {
            Derive::Epoch => TickClock::from_published(self.published, host_sample()).unwrap(),
            Derive::WallAnchored => {
                let t0 = self.cm.world().unwrap().t0;
                TickClock::anchored(Instant::now(), self.cm_clock.wall().saturating_since(t0))
            }
        };
        binding.set_clock(clock);
        let sink = nb.sink.clone();
        self.nodes.insert(node, nb);
        self.workers.insert(
            node,
            Worker {
                w,
                b: binding,
                alive: true,
                sink,
                clock,
            },
        );
        node
    }

    /// The store child dies: every link to it closes (its engines keep what was durable).
    fn kill_store(&mut self) {
        if let Some(nb) = self.nodes.remove(&self.store_node) {
            for l in nb.bus.links() {
                l.close();
            }
        }
    }

    /// A store child kill and restart under a new NodeId with its data intact (the crash image of its engines),
    /// linked to every live node. Nothing else restarts: the caller re-points the cm and the workers at runtime.
    async fn restart_store(&mut self) -> NodeId {
        self.restart_store_lagging(0).await
    }

    /// [`Cluster::restart_store`] with the restarted store's own clock `lag_ticks` behind the cluster timeline (a
    /// store that derived its clock from a stale reading; on another host its monotonic clock is not the cm's).
    async fn restart_store_lagging(&mut self, lag_ticks: u64) -> NodeId {
        self.kill_store();
        let log = Arc::new(self.store_engines.0.crash());
        let sms: Vec<Arc<MemEngine>> = self
            .store_engines
            .1
            .iter()
            .map(|e| Arc::new(e.crash()))
            .collect();
        self.store_engines = (log.clone(), sms.clone());
        let node = self
            .cm
            .enroll_node(RoleSet::single(Role::Store))
            .await
            .unwrap();
        let mirror = Arc::new(MapMirror::new());
        let nb = node_bus(
            self.mode,
            &mut self.pki,
            node,
            RoleSet::single(Role::Store),
            AuthzViews {
                leases: mirror.clone(),
                sessions: Arc::new(DenyAll),
                assignment: Arc::new(DenyAll),
            },
            None,
        );
        let live: Vec<NodeId> = self
            .nodes
            .keys()
            .copied()
            .filter(|n| self.workers.get(n).is_none_or(|w| w.alive))
            .collect();
        for peer in live {
            connect(&nb, &self.nodes[&peer]).await;
        }
        let mut sopts = StoreOptions::new(node);
        sopts.partitions = 4;
        let store = Arc::new(
            Store::open_engines(
                log as Arc<dyn Engine>,
                sms.into_iter().map(|e| e as Arc<dyn Engine>).collect(),
                TagKey::insecure_test_key(),
                sopts,
            )
            .await
            .unwrap(),
        );
        let clock = TickClock::from_published(self.published, host_sample()).unwrap();
        let svc = StoreService::new(
            store.clone(),
            nb.bus.clone(),
            mirror,
            Arc::new(CertLinks::new(nb.bus.peer_keys().clone(), self.cm_node)),
            self.cm_node,
            Arc::new(move || vn_types::Tick::new(clock.now().get().saturating_sub(lag_ticks))),
        );
        self.store_stats = svc.stats();
        tokio::spawn(svc.run(nb.bus.take_inbox().unwrap(), self.stop.subscribe()));
        self.store = store;
        self.store_node = node;
        self.nodes.insert(node, nb);
        node
    }

    fn worker_nodes(&self) -> Vec<NodeId> {
        self.workers
            .iter()
            .filter(|(_, w)| w.alive)
            .map(|(n, _)| *n)
            .collect()
    }

    /// A process death: the node stops and every link it had closes (its peers see EOF).
    fn crash(&mut self, node: NodeId) {
        let w = self.workers.get_mut(&node).unwrap();
        w.alive = false;
        for l in self.nodes.get(&node).unwrap().bus.links() {
            l.close();
        }
    }

    /// Where `e` is hosted right now on live workers: `(node, cell, active)`.
    fn holders(&self, e: EntityId) -> Vec<(NodeId, CellId, bool)> {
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

    fn check_duplicates(&mut self) {
        let ids: Vec<EntityId> = self.clients.iter().map(|c| c.entity).collect();
        for e in ids {
            let active: Vec<CellId> = self
                .holders(e)
                .into_iter()
                .filter(|(_, _, a)| *a)
                .map(|(_, c, _)| c)
                .collect();
            if active.len() > 1 {
                self.duplicates.push((e, active));
            }
        }
    }

    /// Owner updates for every moving client, delivered to the hosting worker (the test plays the gateway).
    fn move_clients(&mut self) {
        let dt = TICK.as_secs_f32();
        let mut sends = Vec::new();
        for c in &mut self.clients {
            let max_dv = ACCEL * dt;
            let dv = Vec3::new(c.target.x - c.vel.x, c.target.y - c.vel.y, 0.0);
            let len = (dv.x * dv.x + dv.y * dv.y).sqrt();
            let k = if len > max_dv { max_dv / len } else { 1.0 };
            c.vel = Vec3::new(c.vel.x + dv.x * k, c.vel.y + dv.y * k, 0.0);
            c.pos = Vec3::new(
                (c.pos.x + c.vel.x * dt).clamp(1.0, 255.0),
                c.pos.y + c.vel.y * dt,
                0.0,
            );
            c.seq = c.seq.wrapping_add(1);
            sends.push(OwnerUpdate {
                session: c.session,
                player: c.player,
                gateway: GATEWAY,
                entity: c.entity,
                ownership_epoch: c.ownership,
                owner_seq: c.seq,
                kin: Kinematics {
                    pos: c.pos,
                    vel: c.vel,
                    yaw: 0.0,
                    flags: 0,
                },
            });
        }
        for u in sends {
            let mut h = self.holders(u.entity);
            h.sort_by_key(|(_, _, active)| !*active);
            if let Some((node, cell, _)) = h.first().copied() {
                let _ = self.workers.get_mut(&node).unwrap().w.deliver(Envelope {
                    from: Endpoint::Gateway(GATEWAY),
                    to: Endpoint::Cell(cell),
                    lease: None,
                    body: Message::Owner(u),
                });
            }
        }
    }

    /// One 30 Hz tick of every live worker over the bus.
    fn step(&mut self, moving: bool) {
        if moving {
            self.move_clients();
        }
        for (node, w) in self.workers.iter_mut().filter(|(_, w)| w.alive) {
            let now = w.clock.now();
            if self.lose_surrenders.contains(node) {
                // W6code-2 fault: the worker's one-way `CellLeaseRelease` never reaches the cell manager.
                w.b.poll(&mut w.w, now);
                let mut out = w.w.tick(now);
                let before = out.len();
                out.retain(|e| !matches!(e.body, Message::LeaseSurrender { .. }));
                self.lost_surrenders += before - out.len();
                w.b.send_all(out, now);
            } else {
                w.b.step(&mut w.w, now);
            }
        }
        self.check_duplicates();
    }

    /// Runs ticks in real time until `done` holds or `limit` passes; returns whether `done` held.
    async fn run_until(
        &mut self,
        limit: Duration,
        moving: bool,
        mut done: impl FnMut(&Self) -> bool,
    ) -> bool {
        let start = Instant::now();
        let mut next = Instant::now();
        while start.elapsed() < limit {
            self.step(moving);
            if done(self) {
                return true;
            }
            next += TICK;
            let now = Instant::now();
            if next > now {
                tokio::time::sleep(next - now).await;
            } else {
                next = now;
                tokio::task::yield_now().await;
            }
        }
        false
    }

    /// Spawns `n` owned entities in `cell` near x = `x`, heading +x at `speed` once moving.
    async fn spawn_clients(&mut self, cell: CellId, n: usize, x: f32, speed: f32) {
        let node = self
            .workers
            .iter()
            .find(|(_, w)| {
                w.alive
                    && w.w
                        .cell(cell)
                        .is_some_and(|c| c.phase() == CellPhase::Active)
            })
            .map(|(n, _)| *n)
            .expect("a live worker hosts the Cell");
        let mut made = 0usize;
        let start = Instant::now();
        while made < n {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "no EntityId block arrived"
            );
            let i = self.clients.len();
            let pos = Vec3::new(x, 16.0 + 12.0 * i as f32, 0.0);
            let host = self.workers.get_mut(&node).unwrap();
            let now = host.clock.now();
            let w = &mut host.w;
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
                    let ownership = w.grant_ownership(cell, e, session, GATEWAY).unwrap();
                    self.clients.push(Client {
                        entity: e,
                        session,
                        player: PlayerId::new(5000 + i as u64).unwrap(),
                        ownership,
                        seq: 0,
                        pos,
                        vel: Vec3::ZERO,
                        target: Vec3::new(speed, 0.0, 0.0),
                    });
                    made += 1;
                }
                Err(_) => {
                    // The id block is requested on the next tick and granted over the bus.
                    self.run_until(TICK * 3, false, |_| false).await;
                }
            }
        }
    }

    /// Exactly one ACTIVE copy of every entity: `(lost, duplicated)`.
    fn census(&self) -> (Vec<EntityId>, Vec<EntityId>) {
        let mut lost = Vec::new();
        let mut dup = Vec::new();
        for c in &self.clients {
            let n = self.holders(c.entity).iter().filter(|(_, _, a)| *a).count();
            match n {
                0 => lost.push(c.entity),
                1 => {}
                _ => dup.push(c.entity),
            }
        }
        (lost, dup)
    }

    fn cell_of(&self, e: EntityId) -> Option<CellId> {
        self.holders(e)
            .into_iter()
            .find(|(_, _, a)| *a)
            .map(|(_, c, _)| c)
    }

    fn security_events(&self) -> usize {
        self.nodes
            .values()
            .map(|n| n.sink.events().len())
            .sum::<usize>()
    }

    async fn shutdown(self) {
        let _ = self.stop.send(true);
        drop(self.workers);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until every listed worker has a live cm session.
async fn wait_live(c: &mut Cluster, nodes: &[NodeId]) {
    let cm = c.cm.clone();
    let nodes = nodes.to_vec();
    assert!(
        c.run_until(Duration::from_secs(5), false, |_| nodes
            .iter()
            .all(|n| cm.is_live(*n)))
            .await,
        "workers never became live"
    );
}

const C1: CellId = CellId::new(1);
const C2: CellId = CellId::new(2);

fn cell_side(map: &PartitionMap, x: f32) -> Option<CellId> {
    map.cell_at(SpaceId::BASE, Vec2::new(f64::from(x), 64.0))
}

async fn handoff_then_target_crash(mode: Mode) {
    let mut c = Cluster::new(mode).await;
    assert_eq!(cell_side(&c.map, 10.0), Some(C1));
    assert_eq!(cell_side(&c.map, 200.0), Some(C2));
    let nodes = c.worker_nodes();
    let (a, b) = (nodes[0], nodes[1]);
    wait_live(&mut c, &[a, b]).await;

    // Leases from the cell manager over the bus (Fresh: vacant Cells).
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    c.cm_bus.grant(C2, b, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&a]
                .w
                .cell(C1)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.workers[&b]
                    .w
                    .cell(C2)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await,
        "Cells never became ACTIVE on their workers"
    );

    // ---- 1. handoff: 6 entities walk from Cell 1 (worker A) into Cell 2 (worker B). -------------------------
    c.spawn_clients(C1, 6, 100.0, 10.0).await;
    let ids: Vec<EntityId> = c.clients.iter().map(|x| x.entity).collect();
    let moved = c
        .run_until(Duration::from_secs(20), true, |c| {
            ids.iter().all(|e| c.cell_of(*e) == Some(C2))
        })
        .await;
    assert!(
        moved,
        "handoff did not complete: {:?}",
        ids.iter().map(|e| (e, c.holders(*e))).collect::<Vec<_>>()
    );
    assert!(
        c.duplicates.is_empty(),
        "duplicate authority: {:?}",
        c.duplicates
    );
    let (lost, dup) = c.census();
    assert!(
        lost.is_empty() && dup.is_empty(),
        "lost {lost:?} dup {dup:?}"
    );
    // Every holder is the Cell's current lease holder and the transfers went over the bus.
    assert!(c.workers[&a].b.stats().sent > 0 && c.workers[&b].b.stats().delivered > 0);

    // ---- 1b. the A3 gap answer: a receiver (here the store, an allowed fetcher) asks the cell manager where an
    // entity went; the cm walks A's forwarding entry (signed Offer) to B over the bus and signs the record.
    let e0 = ids[0];
    // Until A receives the Accept it still answers Holder{k} for its OFFERING copy (safe: the receiver then takes
    // B's AuthorityChanged{k+1} by the +1 rule); wait for the transfer to finish on both sides.
    assert!(
        c.run_until(Duration::from_secs(3), false, |c| c
            .holders(e0)
            .iter()
            .all(|(n, _, _)| *n == b))
            .await
    );
    let k1 = c
        .holders(e0)
        .iter()
        .find(|(_, _, act)| *act)
        .and_then(|(n, cell, _)| c.workers[n].w.cell(*cell))
        .and_then(|x| x.entities().get(&e0).map(|h| h.record.authority_epoch))
        .unwrap();
    let k0 = vn_types::AuthorityEpoch::new(k1.get() - 1);
    for (i, anchor) in [Some((k0, C1)), None].into_iter().enumerate() {
        let link = c.nodes[&c.store_node].bus.link_to(c.cm_node).unwrap();
        let fetch = vn_repl::AuthorityFetch {
            entity: e0,
            anchor,
            request: vn_repl::FetchId(70 + i as u64),
            claim: None,
        };
        let meta = vn_bus::SendMeta::at(c.clock.now());
        let h =
            tokio::spawn(async move { link.request(&fetch, meta, Duration::from_secs(3)).await });
        c.run_until(Duration::from_secs(5), false, |_| h.is_finished())
            .await;
        let rec = h
            .await
            .unwrap()
            .expect("the cell manager answers the fetch");
        assert_eq!(rec.body.entity, e0);
        assert_eq!(rec.body.holder.cell, C2, "the record names B's Cell");
        assert_eq!(rec.body.epoch, k1);
        assert_eq!(rec.body.request, fetch.request);
        assert!(vn_repl::authority::ed25519::verify(
            &c.cm.signing_public_key(),
            &rec.body.digest(),
            &rec.signature
        ));
    }

    // ---- 2. a second wave; the target dies mid-handoff. ------------------------------------------------------
    // Stop the first wave in Cell 2 (no more owner updates for it) and send a new wave from Cell 1.
    let first: BTreeSet<EntityId> = ids.iter().copied().collect();
    for cl in &mut c.clients {
        cl.target = Vec3::ZERO;
    }
    c.spawn_clients(C1, 8, 120.0, 12.0).await;
    let wave: Vec<EntityId> = c
        .clients
        .iter()
        .map(|x| x.entity)
        .filter(|e| !first.contains(e))
        .collect();
    // Crash B mid-handoff: at least one entity is ACTIVE at B while A still holds it OFFERING (B dies between
    // its AuthorityChanged and A receiving the Accept, ADR-0003 §D15 chaos case), and B already accepted some.
    let straddling = |c: &Cluster, e: EntityId| {
        let h = c.holders(e);
        h.iter()
            .any(|(n, cell, act)| *n == a && *cell == C1 && !*act)
            && h.iter()
                .any(|(n, cell, act)| *n == b && *cell == C2 && *act)
    };
    let waiting = Instant::now();
    let mid = c
        .run_until(Duration::from_secs(20), true, |c| {
            // Preferred: an entity in flight. Under heavy CPU load the one-tick window can be missed; after 10 s
            // a wave split between B (accepted) and A (not yet transferred) is still a mid-handoff crash.
            wave.iter().any(|e| straddling(c, *e))
                || (waiting.elapsed() > Duration::from_secs(10)
                    && wave.iter().any(|e| c.cell_of(*e) == Some(C2))
                    && wave
                        .iter()
                        .any(|e| c.holders(*e).iter().any(|(_, cell, _)| *cell == C1)))
        })
        .await;
    assert!(
        mid,
        "never caught the wave mid-handoff: {:?}",
        wave.iter()
            .map(|e| (
                *e,
                c.holders(*e),
                c.clients.iter().find(|x| x.entity == *e).map(|x| x.pos)
            ))
            .collect::<Vec<_>>()
    );
    let in_flight: Vec<EntityId> = wave
        .iter()
        .copied()
        .filter(|e| straddling(&c, *e))
        .collect();
    let accepted_by_b: Vec<EntityId> = wave
        .iter()
        .copied()
        .filter(|e| c.cell_of(*e) == Some(C2))
        .collect();
    let still_in_a: Vec<EntityId> = wave
        .iter()
        .copied()
        .filter(|e| c.holders(*e).iter().all(|(n, _, _)| *n == a))
        .collect();
    eprintln!(
        "{mode:?}: crash of B with {} wave entities in flight (A OFFERING, B ACTIVE), {} ACTIVE at B, {} only at A",
        in_flight.len(),
        accepted_by_b.len(),
        still_in_a.len()
    );
    c.crash(b);
    let crash_at = Instant::now();
    // Movement stops: what remains is the cluster's recovery, not new transfers.
    for cl in &mut c.clients {
        cl.target = Vec3::ZERO;
        cl.vel = Vec3::ZERO;
    }

    // A fresh worker C joins (the supervisor respawned the child under a new NodeId).
    let cw = c.add_worker().await;
    wait_live(&mut c, &[a, cw]).await;

    // TTL 5 s → expiry → CellFenced → A's C4 reports → sweep → Cell 2 re-granted (≥ 6 s) → SweepResult.
    let recovered = c
        .run_until(Duration::from_secs(25), false, |c| {
            c.workers[&cw]
                .w
                .cell(C2)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.cm_bus.pending_sweeps() == 0
                && c.cm_bus.owed_cells().is_empty()
        })
        .await;
    assert!(recovered, "Cell 2 never recovered on worker C");
    assert!(
        crash_at.elapsed() >= Duration::from_secs(5),
        "fenced before the TTL"
    );
    // Let Resolves, re-offers and checkpoints settle.
    let settled = c
        .run_until(Duration::from_secs(10), false, |c| {
            let (lost, dup) = c.census();
            lost.is_empty() && dup.is_empty()
        })
        .await;
    c.run_until(Duration::from_secs(1), false, |_| false).await;
    let (lost, dup) = c.census();
    assert!(
        settled && lost.is_empty() && dup.is_empty(),
        "after recovery: lost {lost:?}, duplicated {dup:?} (accepted by B before the crash: {accepted_by_b:?})"
    );
    assert!(
        c.duplicates.is_empty(),
        "duplicate authority during the run: {:?}",
        c.duplicates
    );

    let st = c.cm_bus.stats();
    use std::sync::atomic::Ordering::Relaxed;
    assert!(st.sweeps_finished.load(Relaxed) >= 1, "a sweep ran");
    assert!(
        st.reports_accepted.load(Relaxed) >= 1,
        "A's C4 reports were verified and used"
    );
    assert_eq!(
        st.reports_refused.load(Relaxed),
        0,
        "no honest report refused"
    );
    assert!(st.sweep_results.load(Relaxed) >= 1);
    assert!(
        c.store_stats.written.load(Relaxed) >= 1,
        "checkpoints were written over the bus"
    );
    assert!(
        c.workers
            .iter()
            .filter(|(_, w)| w.alive)
            .map(|(_, w)| w.w.cells().count())
            .sum::<usize>()
            >= 2,
        "both Cells are hosted by live workers"
    );
    // Honest traffic raised no bus security event on the live nodes.
    let live_events: usize = c
        .workers
        .iter()
        .filter(|(_, w)| w.alive)
        .map(|(_, w)| w.sink.events().len())
        .sum::<usize>();
    assert_eq!(live_events, 0, "bus security events on live workers");
    let _ = c.security_events();
    let _ = &c.store;
    eprintln!(
        "{mode:?}: {} entities, {} accepted by B before its crash, sweeps {}, resolves {}, reports {}",
        c.clients.len(),
        accepted_by_b.len(),
        st.sweeps_finished.load(Relaxed),
        st.resolves.load(Relaxed),
        st.reports_accepted.load(Relaxed)
    );
    c.shutdown().await;
}

/// The supervisor saw the child exit (B11): the cell manager deny-lists the NodeId on every bus and fences its
/// Cells at once — recovery does not wait for the 5 s TTL.
async fn reported_exit(mode: Mode) {
    let mut c = Cluster::new(mode).await;
    let nodes = c.worker_nodes();
    let (a, b) = (nodes[0], nodes[1]);
    wait_live(&mut c, &[a, b]).await;
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    c.cm_bus.grant(C2, b, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&b]
                .w
                .cell(C2)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.workers[&a]
                    .w
                    .cell(C1)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await
    );
    c.spawn_clients(C1, 5, 110.0, 10.0).await;
    let ids: Vec<EntityId> = c.clients.iter().map(|x| x.entity).collect();
    assert!(
        c.run_until(Duration::from_secs(20), true, |c| ids
            .iter()
            .all(|e| c.cell_of(*e) == Some(C2)))
            .await,
        "handoff did not complete"
    );
    for cl in &mut c.clients {
        cl.target = Vec3::ZERO;
        cl.vel = Vec3::ZERO;
    }
    c.crash(b);
    let t = Instant::now();
    c.cm_bus.on_child_exit(b).await.unwrap();
    let recovered = c
        .run_until(Duration::from_secs(10), false, |c| {
            c.workers[&a]
                .w
                .cell(C2)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.cm_bus.owed_cells().is_empty()
                && {
                    let (lost, dup) = c.census();
                    lost.is_empty() && dup.is_empty()
                }
        })
        .await;
    assert!(recovered, "Cell 2 never recovered on A");
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "a reported exit does not wait for the TTL ({:?})",
        t.elapsed()
    );
    assert!(c.duplicates.is_empty(), "{:?}", c.duplicates);
    // Every live bus refuses the exited NodeId (CertDenyList, B11).
    let live: Vec<NodeId> = c.nodes.keys().copied().filter(|n| *n != b).collect();
    let all = c
        .run_until(Duration::from_secs(2), false, |c| {
            live.iter().all(|n| c.nodes[n].bus.deny_list().contains(b))
        })
        .await;
    assert!(all, "the deny list did not reach every bus");
    c.shutdown().await;
}

/// The Cells `node` hosts ACTIVE.
fn active_cells(c: &Cluster, node: NodeId) -> Vec<CellId> {
    c.workers[&node]
        .w
        .cells()
        .filter(|x| x.phase() == CellPhase::Active)
        .map(|x| x.id())
        .collect()
}

/// T4code-12 regression: Cells are redistributed when workers join. One worker starts alone and takes both Cells;
/// a second one joins later. Before the fix `place()` never moved a held Cell, so the second worker stayed idle for
/// the whole run. Now the cell manager migrates one Cell (drain: final checkpoint, release, sweep, Recover grant to
/// the new worker), and every entity keeps its EntityId, exactly once, with its owner.
async fn workers_joining_later_get_cells(mode: Mode) {
    let mut c = Cluster::build(mode, true, 1).await;
    let a = c.worker_nodes()[0];
    wait_live(&mut c, &[a]).await;
    assert!(
        c.run_until(Duration::from_secs(10), false, |c| active_cells(c, a).len()
            == 2)
            .await,
        "the only worker never got both Cells"
    );
    c.spawn_clients(C1, 3, 40.0, 0.0).await;
    c.spawn_clients(C2, 3, 200.0, 0.0).await;
    let before: Vec<(EntityId, SessionId)> =
        c.clients.iter().map(|x| (x.entity, x.session)).collect();
    // Let the Cells checkpoint once with their entities.
    c.run_until(Duration::from_secs(2), false, |_| false).await;

    let b = c.add_worker().await;
    wait_live(&mut c, &[a, b]).await;
    let balanced = c
        .run_until(Duration::from_secs(25), false, |c| {
            active_cells(c, a).len() == 1
                && active_cells(c, b).len() == 1
                && c.cm_bus.migrations().is_empty()
                && c.cm_bus.owed_cells().is_empty()
                && {
                    let (lost, dup) = c.census();
                    lost.is_empty() && dup.is_empty()
                }
        })
        .await;
    assert!(
        balanced,
        "not redistributed: a {:?}, b {:?}, census {:?}",
        active_cells(&c, a),
        active_cells(&c, b),
        c.census()
    );
    assert!(c.duplicates.is_empty(), "{:?}", c.duplicates);
    // The same entities, each hosted once, still owned by their sessions.
    for (e, session) in before {
        let h = c.holders(e);
        assert_eq!(h.iter().filter(|(_, _, a)| *a).count(), 1, "{e:?}: {h:?}");
        let (node, cell, _) = h.into_iter().find(|(_, _, a)| *a).unwrap();
        let rec = &c.workers[&node].w.cell(cell).unwrap().entities()[&e].record;
        assert_eq!(rec.owner, Some(session), "{e:?} kept its owner");
    }
    assert_eq!(
        c.security_events(),
        0,
        "no security event on a planned migration"
    );
    c.shutdown().await;
}

/// T4code-10: the ladder's messages reach the gateway over the bus. A gateway node (the session's bound gateway)
/// is linked to the worker and the cell manager; the Cell's `OwnershipGrant` at spawn and its `Correction` after a
/// refused (teleporting) owner update arrive as catalogue messages carrying the Cell's lease, accepted by the
/// gateway's bus against its map mirror. Before the fix the worker binding counted them as unmapped and dropped them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_ladder_messages_reach_the_gateway_over_the_bus() {
    let mut c = Cluster::new(Mode::InProc).await;
    let a = c.worker_nodes()[0];
    wait_live(&mut c, &[a]).await;
    // The gateway: a bus node whose lease view is the partition map it receives from the cell manager.
    let mirror = Arc::new(MapMirror::new());
    let gw = node_bus(
        Mode::InProc,
        &mut c.pki,
        GATEWAY,
        RoleSet::single(Role::Gateway),
        AuthzViews {
            leases: mirror.clone(),
            sessions: Arc::new(DenyAll),
            assignment: Arc::new(DenyAll),
        },
        None,
    );
    connect(&gw, &c.nodes[&c.cm_node]).await;
    connect(&gw, &c.nodes[&a]).await;
    let mut inbox = gw.bus.take_inbox().unwrap();
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| c.workers[&a]
            .w
            .cell(C1)
            .is_some_and(|x| x.phase() == CellPhase::Active))
            .await
    );
    let token = c.workers[&a].w.cell(C1).unwrap().token();
    // Wait until the gateway's map knows C1's lease, then spawn an owned entity (the grant goes to the gateway).
    let start = Instant::now();
    while mirror
        .cell(C1)
        .is_none_or(|m| m.lease_epoch != token.lease_epoch)
    {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "no map at the gateway"
        );
        if let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(50), inbox.recv()).await
            && let vn_bus::BusMessage::PartitionMapDelta(d) = &m.message
        {
            let _ = mirror.apply(d);
            gw.bus.lease_view_changed();
        }
    }
    c.spawn_clients(C1, 1, 40.0, 0.0).await;
    c.run_until(Duration::from_millis(300), false, |_| false)
        .await;
    // A teleport: refused by the single-update rule, answered with a Correction.
    let cl = &mut c.clients[0];
    cl.seq = cl.seq.wrapping_add(1);
    let u = OwnerUpdate {
        session: cl.session,
        player: cl.player,
        gateway: GATEWAY,
        entity: cl.entity,
        ownership_epoch: cl.ownership,
        owner_seq: cl.seq,
        kin: Kinematics {
            pos: Vec3::new(120.0, cl.pos.y, 0.0),
            ..Kinematics::default()
        },
    };
    let _ = c.workers.get_mut(&a).unwrap().w.deliver(Envelope {
        from: Endpoint::Gateway(GATEWAY),
        to: Endpoint::Cell(C1),
        lease: None,
        body: Message::Owner(u),
    });
    let entity = c.clients[0].entity;
    let (mut granted, mut corrected) = (false, false);
    let start = Instant::now();
    while !(granted && corrected) && start.elapsed() < Duration::from_secs(5) {
        c.run_until(TICK, false, |_| false).await;
        while let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(5), inbox.recv()).await {
            match &m.message {
                vn_bus::BusMessage::PartitionMapDelta(d) => {
                    let _ = mirror.apply(d);
                    gw.bus.lease_view_changed();
                }
                vn_bus::BusMessage::OwnershipGrant(g) if g.entity == entity => {
                    assert_eq!(
                        m.header.lease,
                        Some(token),
                        "the grant carries the Cell's lease"
                    );
                    granted = true;
                }
                vn_bus::BusMessage::Correction(k) if k.entity == entity => {
                    assert_eq!(
                        m.header.lease,
                        Some(token),
                        "the Correction carries the Cell's lease"
                    );
                    assert!(
                        (k.kin.pos.x - 40.0).abs() < 1.0,
                        "pinned to the accepted state: {:?}",
                        k.kin
                    );
                    corrected = true;
                }
                _ => {}
            }
        }
    }
    assert!(granted, "no OwnershipGrant reached the gateway");
    assert!(corrected, "no Correction reached the gateway");
    assert_eq!(
        gw.sink.events().len(),
        0,
        "the gateway's bus refused nothing"
    );
    c.shutdown().await;
}

/// The cell manager's marks from a restore's advanced marks (the integrator maps the store's counters by name; B2
/// keeps the two role crates apart).
fn cm_marks(m: &vn_store::backup::HighWaterMarks) -> vn_cell_manager::CmMarks {
    use vn_store::backup::Counter;
    vn_cell_manager::CmMarks {
        entity_id_block: m.get(Counter::EntityIdBlock),
        decision_id: m.get(Counter::DecisionId),
        node_id: u32::try_from(m.get(Counter::NodeId)).unwrap(),
        lease_epoch: u32::try_from(m.get(Counter::LeaseEpoch)).unwrap(),
        cell_id: u32::try_from(m.get(Counter::CellId)).unwrap(),
        auth_space_id: m.get(Counter::AuthSpaceId),
    }
}

/// The store's marks from the cell manager's image marks.
fn store_marks(m: vn_cell_manager::CmMarks) -> vn_store::backup::HighWaterMarks {
    use vn_store::backup::Counter;
    let mut h = vn_store::backup::HighWaterMarks::new();
    h.set(Counter::EntityIdBlock, m.entity_id_block);
    h.set(Counter::DecisionId, m.decision_id);
    h.set(Counter::NodeId, u64::from(m.node_id));
    h.set(Counter::LeaseEpoch, u64::from(m.lease_epoch));
    h.set(Counter::CellId, u64::from(m.cell_id));
    h.set(Counter::AuthSpaceId, m.auth_space_id);
    h
}

/// ADR-0008 §D6 end to end over the bus: a running world is backed up (the store's exact cut and the cell manager's
/// image, on the cluster timeline, into a signed `vnbak/1` archive), then lost entirely; the archive is verified and
/// restored into fresh data directories and the world started again. Every checkpointed entity comes back with its
/// EntityId and no duplicate, every Cell is held at a lease epoch above the advanced floor (no pre-restore lease can
/// write again), new EntityId blocks are above the advanced mark, and the restored world keeps checkpointing.
async fn backup_restore_round_trip(mode: Mode) {
    use vn_store::archive::{
        ArchiveInput, BackupSigningKey, CmPart, ReadLimits, read_archive, write_archive,
    };
    let mut c = Cluster::build(mode, false, 0).await;
    c.checkpoint_interval = Some(FAST_CHECKPOINTS);
    let a = c.add_worker().await;
    let b = c.add_worker().await;
    wait_live(&mut c, &[a, b]).await;
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    c.cm_bus.grant(C2, b, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&a]
                .w
                .cell(C1)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.workers[&b]
                    .w
                    .cell(C2)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await
    );
    c.spawn_clients(C1, 3, 40.0, 0.0).await;
    c.spawn_clients(C2, 3, 200.0, 0.0).await;
    let ids: Vec<EntityId> = c.clients.iter().map(|x| x.entity).collect();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            checkpointed_by(c, C1, a, &ids[..3]) && checkpointed_by(c, C2, b, &ids[3..])
        })
        .await,
        "never checkpointed"
    );

    // ---- backup ------------------------------------------------------------------------------------------------
    let key = BackupSigningKey::from_seed(&[9; 32]);
    let cut = c.store.backup_cut(c.clock.now()).unwrap();
    let image = c.cm.backup_image().unwrap();
    let before_epochs: Vec<u32> = [C1, C2]
        .iter()
        .map(|cell| c.cm.read(|s| s.cell(*cell).unwrap().lease_epoch.get()))
        .collect();
    let snapshot = wall();
    let mut archive = Vec::new();
    write_archive(
        &mut archive,
        &ArchiveInput {
            world: WORLD,
            snapshot_time: snapshot,
            store: &cut,
            cm: &CmPart {
                image: image.state.clone(),
                tick: image.tick,
                marks: store_marks(image.marks),
            },
            extra: &[],
        },
        &key,
    )
    .unwrap();
    let clients = std::mem::take(&mut c.clients);
    c.shutdown().await;

    // ---- the whole world is lost; restore into fresh data directories and start --------------------------------
    let contents =
        read_archive(archive.as_slice(), &[key.public()], &ReadLimits::default()).unwrap();
    // Never "before the snapshot", whatever the wall clock did meanwhile (a future snapshot is refused).
    let now = || UnixMillis::new(wall().get().max(snapshot.get()));
    let floor = cm_marks(
        &vn_store::backup::advance_for_restore(
            &contents.manifest.high_water_marks().unwrap(),
            &[],
            snapshot,
            now(),
            &vn_store::backup::IssueCaps::default(),
        )
        .unwrap(),
    )
    .floors_above();
    let mut r = Cluster::build_from(mode, false, 0, Some((&contents, now()))).await;
    r.checkpoint_interval = Some(FAST_CHECKPOINTS);
    r.clients = clients;
    let a2 = r.add_worker().await;
    let b2 = r.add_worker().await;
    wait_live(&mut r, &[a2, b2]).await;
    let back = r
        .run_until(Duration::from_secs(20), false, |r| {
            let (lost, dup) = r.census();
            lost.is_empty() && dup.is_empty() && r.cm_bus.pending_sweeps() == 0
        })
        .await;
    let (lost, dup) = r.census();
    assert!(back, "after the restore: lost {lost:?}, duplicated {dup:?}");
    assert!(
        r.duplicates.is_empty(),
        "duplicate authority: {:?}",
        r.duplicates
    );
    for (cell, before) in [C1, C2].into_iter().zip(before_epochs) {
        let now = r.cm.read(|s| s.cell(cell).unwrap().lease_epoch.get());
        assert!(
            now >= floor.lease_epoch && now > before,
            "{cell}: lease epoch {now} not above the floor {} (before {before})",
            floor.lease_epoch
        );
    }
    // The restored world keeps checkpointing, and a new entity's block is above the advanced mark.
    let holder = |r: &Cluster, cell| {
        r.workers
            .iter()
            .find(|(_, w)| {
                w.alive
                    && w.w
                        .cell(cell)
                        .is_some_and(|x| x.phase() == CellPhase::Active)
            })
            .map(|(n, _)| *n)
            .unwrap()
    };
    let h1 = holder(&r, C1);
    r.spawn_clients(C1, 1, 60.0, 0.0).await;
    let fresh_id = r.clients.last().unwrap().entity;
    assert!(
        vn_types::EntityIdBlockIndex::of(fresh_id).get() >= floor.entity_block,
        "a new EntityId from a block below the advanced floor"
    );
    let all_c1: Vec<EntityId> = ids[..3].iter().copied().chain([fresh_id]).collect();
    assert!(
        r.run_until(Duration::from_secs(6), false, |r| checkpointed_by(
            r, C1, h1, &all_c1
        ))
        .await,
        "the restored world does not checkpoint"
    );
    assert_eq!(store_counts(&r).1, 0, "the restored store refused batches");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_a_restored_backup_brings_every_checkpointed_entity_back_above_the_floors() {
    backup_restore_round_trip(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_a_restored_backup_brings_every_checkpointed_entity_back_above_the_floors() {
    backup_restore_round_trip(Mode::Uds).await;
}

/// One simulated WSL2 wall-clock step: +1.8 s, once every 31 s of host time (W3code-1 host note).
const WALL_STEP_MS: i64 = 1_800;
/// Checkpoint interval of the wall-step scenario's workers (the default is 5 s; 1 s keeps the test short).
const FAST_CHECKPOINTS: vn_types::TickSpan = vn_types::TickSpan::from_secs(1);

/// Store counters `(written, refused)`.
fn store_counts(c: &Cluster) -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (
        c.store_stats.written.load(Relaxed),
        c.store_stats.refused.load(Relaxed),
    )
}

/// Kills `victim` (process death, reported by the supervisor), starts its replacement with a clock derived as
/// `derive` (a child spawned now) and waits until the replacement hosts `cell` ACTIVE with nothing owed.
async fn replace_worker(
    c: &mut Cluster,
    victim: NodeId,
    keep: NodeId,
    cell: CellId,
    derive: Derive,
) -> NodeId {
    c.crash(victim);
    let r = c.add_worker_derived(derive).await;
    wait_live(c, &[keep, r]).await;
    c.cm_bus.on_child_exit(victim).await.unwrap();
    let ok = c
        .run_until(Duration::from_secs(15), false, |c| {
            c.workers[&r]
                .w
                .cell(cell)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.cm_bus.owed_cells().is_empty()
                && c.cm_bus.pending_sweeps() == 0
        })
        .await;
    assert!(ok, "{cell} never recovered on the replacement {r}");
    r
}

/// True once the store's latest batch of `cell` was written by `writer` and names every entity in `ids`.
fn checkpointed_by(c: &Cluster, cell: CellId, writer: NodeId, ids: &[EntityId]) -> bool {
    c.store.latest(cell).1.is_some_and(|b| {
        b.writer == writer
            && ids
                .iter()
                .all(|e| b.entities.iter().any(|x| x.record.id == *e))
    })
}

/// W3code-1 / T4code-22 scenario: the wall clock steps +1.8 s every 31 s of host time while the world runs; worker B
/// is killed and replaced, the replacement (started after three steps) gets new entities, then it is killed and
/// replaced again after two more steps. Returns `(refused batches, every entity restored after the second kill)`.
///
/// With [`Derive::Epoch`] (the fix) the replacements agree with the store tick for tick and checkpoint at once.
/// With [`Derive::WallAnchored`] (the defect) the first replacement starts 5.4 s ahead of the store, every batch it
/// writes is refused as "in the future", and its entities are not in the store when it dies.
async fn wall_steps_across_worker_restarts(mode: Mode, derive: Derive) -> (u64, Vec<EntityId>) {
    let mut c = Cluster::build(mode, false, 0).await;
    c.checkpoint_interval = Some(FAST_CHECKPOINTS);
    let a = c.add_worker().await;
    let b = c.add_worker().await;
    wait_live(&mut c, &[a, b]).await;
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    c.cm_bus.grant(C2, b, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&a]
                .w
                .cell(C1)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.workers[&b]
                    .w
                    .cell(C2)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await,
        "Cells never became ACTIVE"
    );
    c.spawn_clients(C1, 3, 40.0, 0.0).await;
    c.spawn_clients(C2, 3, 200.0, 0.0).await;
    let first: Vec<EntityId> = c.clients.iter().map(|x| x.entity).collect();
    let in_c2: Vec<EntityId> = first[3..].to_vec();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| checkpointed_by(
            c, C2, b, &in_c2
        ))
        .await,
        "B never checkpointed its entities"
    );
    let (_, refused_before) = store_counts(&c);
    assert_eq!(refused_before, 0, "no batch refused before any wall step");

    // 93 s of host time: three wall steps. The cell manager's tick does not move with them.
    let cm_tick = c.cm.now_tick();
    for _ in 0..3 {
        c.cm_clock.step(WALL_STEP_MS);
    }
    assert!(
        c.cm.now_tick().get().abs_diff(cm_tick.get()) <= 3,
        "the cm's tick moved with the wall clock"
    );

    // ---- first kill: B dies, its replacement R1 starts now and gets C2 back. ---------------------------------
    let r1 = replace_worker(&mut c, b, a, C2, derive).await;
    // New entities that only R1's checkpoints know.
    c.spawn_clients(C2, 3, 220.0, 0.0).await;
    let on_r1: Vec<EntityId> = c.clients[6..].iter().map(|x| x.entity).collect();
    let all_c2: Vec<EntityId> = in_c2.iter().chain(on_r1.iter()).copied().collect();
    // Three checkpoint intervals at least.
    let durable = c
        .run_until(Duration::from_secs(4), false, |c| {
            checkpointed_by(c, C2, r1, &all_c2)
        })
        .await;
    c.run_until(Duration::from_secs(2), false, |_| false).await;
    eprintln!(
        "{mode:?} {derive:?}: replacement {r1} tick {} vs store tick {} (store written {}, refused {})",
        c.workers[&r1].clock.now(),
        c.clock.now(),
        store_counts(&c).0,
        store_counts(&c).1
    );
    if derive == Derive::Epoch {
        assert!(
            durable,
            "the replacement's checkpoints never reached the store"
        );
    }

    // ---- second kill after two more steps: every entity must come back from the store. -------------------------
    for _ in 0..2 {
        c.cm_clock.step(WALL_STEP_MS);
    }
    let r2 = replace_worker(&mut c, r1, a, C2, derive).await;
    c.run_until(Duration::from_secs(3), false, |c| {
        let (lost, dup) = c.census();
        lost.is_empty() && dup.is_empty()
    })
    .await;
    let (lost, dup) = c.census();
    assert!(dup.is_empty(), "duplicated after the second kill: {dup:?}");
    assert!(
        c.duplicates.is_empty(),
        "duplicate authority: {:?}",
        c.duplicates
    );
    if derive == Derive::Epoch {
        // The second replacement checkpoints too.
        assert!(
            c.run_until(Duration::from_secs(4), false, |c| checkpointed_by(
                c, C2, r2, &all_c2
            ))
            .await,
            "the second replacement's checkpoints never reached the store"
        );
        let live_events: usize = c
            .workers
            .values()
            .filter(|w| w.alive)
            .map(|w| w.sink.events().len())
            .sum();
        assert_eq!(live_events, 0, "bus security events on live workers");
    }
    let (_, refused) = store_counts(&c);
    c.shutdown().await;
    (refused, lost)
}

/// W3code-1 / T4code-22 regression: with +1.8 s wall steps every 31 s, restarted workers keep checkpointing (0
/// refusals) and a second worker kill restores every entity, including those only the first replacement created.
/// Before the fix every replacement anchored its ticks on `wall − t0` at its start (see the control below).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_wall_steps_restarted_workers_keep_checkpointing_and_a_second_kill_restores_all() {
    let (refused, lost) = wall_steps_across_worker_restarts(Mode::InProc, Derive::Epoch).await;
    assert_eq!(refused, 0, "checkpoint batches refused by the store");
    assert!(
        lost.is_empty(),
        "entities lost after the second kill: {lost:?}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_wall_steps_restarted_workers_keep_checkpointing_and_a_second_kill_restores_all() {
    let (refused, lost) = wall_steps_across_worker_restarts(Mode::Uds, Derive::Epoch).await;
    assert_eq!(refused, 0, "checkpoint batches refused by the store");
    assert!(
        lost.is_empty(),
        "entities lost after the second kill: {lost:?}"
    );
}

/// Control for the regression above: the same run with the pre-fix derivation (a replacement anchored once on
/// `wall − t0`) reproduces W3code-1 — the store refuses the replacement's batches and the second kill loses the
/// entities only that replacement knew. This proves the scenario detects the defect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_control_wall_anchored_replacements_are_refused_and_lose_entities() {
    let (refused, lost) =
        wall_steps_across_worker_restarts(Mode::InProc, Derive::WallAnchored).await;
    assert!(refused > 0, "the wall-anchored replacement was not refused");
    assert!(
        !lost.is_empty(),
        "the wall-anchored replacement lost nothing"
    );
}

/// Runtime peer updates (F1 NEEDS; ADR-0001 death table "Cells keep ticking" for a store death): the store dies and
/// restarts under a new NodeId with its data intact; nothing else restarts. The cell manager and the live workers
/// are re-pointed at runtime (`CmBus::set_store`, `WorkerBinding::set_store`): checkpoints continue into the new
/// store with no refusal, and a worker killed afterwards is restored from it with every entity. Without the peer
/// updates the workers keep writing to the dead NodeId and the sweep never gets its batch (the Cell stays fenced).
async fn store_restart_with_peer_updates(mode: Mode) {
    let mut c = Cluster::build(mode, false, 0).await;
    c.checkpoint_interval = Some(FAST_CHECKPOINTS);
    let a = c.add_worker().await;
    let b = c.add_worker().await;
    wait_live(&mut c, &[a, b]).await;
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    c.cm_bus.grant(C2, b, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&a]
                .w
                .cell(C1)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.workers[&b]
                    .w
                    .cell(C2)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await
    );
    c.spawn_clients(C1, 2, 40.0, 0.0).await;
    c.spawn_clients(C2, 2, 200.0, 0.0).await;
    let in_c2: Vec<EntityId> = c.clients[2..].iter().map(|x| x.entity).collect();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| checkpointed_by(
            c, C2, b, &in_c2
        ))
        .await
    );

    // ---- the store dies and comes back as a new node; the cm and the workers follow it at runtime. ------------
    let s2 = c.restart_store().await;
    c.cm_bus.set_store(s2);
    assert_eq!(c.cm_bus.store(), Some(s2));
    for w in c.workers.values_mut().filter(|w| w.alive) {
        w.b.set_store(s2);
        assert_eq!(w.b.peers().1, s2);
    }
    // The restarted store serves what the old one acknowledged.
    assert!(
        checkpointed_by(&c, C2, b, &in_c2),
        "acknowledged checkpoints survive the store restart"
    );
    // An entity created after the restart, then checkpoints into the new store with nothing refused.
    c.spawn_clients(C2, 1, 220.0, 0.0).await;
    let all_c2: Vec<EntityId> = c.clients[2..].iter().map(|x| x.entity).collect();
    assert!(
        c.run_until(Duration::from_secs(6), false, |c| {
            checkpointed_by(c, C2, b, &all_c2) && store_counts(c).0 >= 2
        })
        .await,
        "no checkpoint reached the restarted store (written {}, refused {})",
        store_counts(&c).0,
        store_counts(&c).1
    );
    assert_eq!(store_counts(&c).1, 0, "the restarted store refused batches");

    // ---- a worker dies after the store restart: the sweep reads the new store and restores everything. ---------
    let r = replace_worker(&mut c, b, a, C2, Derive::Epoch).await;
    c.run_until(Duration::from_secs(3), false, |c| {
        let (lost, dup) = c.census();
        lost.is_empty() && dup.is_empty()
    })
    .await;
    let (lost, dup) = c.census();
    assert!(
        lost.is_empty() && dup.is_empty(),
        "after the kill: lost {lost:?}, duplicated {dup:?}"
    );
    assert!(
        c.run_until(Duration::from_secs(4), false, |c| checkpointed_by(
            c, C2, r, &all_c2
        ))
        .await,
        "the replacement does not checkpoint into the restarted store"
    );
    assert_eq!(store_counts(&c).1, 0, "the restarted store refused batches");
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_store_restart_with_runtime_peer_updates_keeps_checkpointing_and_recovering() {
    store_restart_with_peer_updates(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_store_restart_with_runtime_peer_updates_keeps_checkpointing_and_recovering() {
    store_restart_with_peer_updates(Mode::Uds).await;
}

/// T4code-5 at the seam (wave-3 hand-off, "sweep with the store unavailable"): a worker dies while the store is down.
/// The sweep cannot read the Cell's last batch, so the Cell stays fenced (never re-granted empty, never "recovered"
/// with nothing) and the sweep is retried; once the store is back under a new NodeId and the cell manager follows it
/// (`CmBus::set_store`), the sweep completes and every checkpointed entity is restored on the replacement.
async fn sweep_waits_for_a_restarting_store(mode: Mode) {
    let mut c = Cluster::build(mode, false, 0).await;
    c.checkpoint_interval = Some(FAST_CHECKPOINTS);
    let a = c.add_worker().await;
    let b = c.add_worker().await;
    wait_live(&mut c, &[a, b]).await;
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    c.cm_bus.grant(C2, b, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&a]
                .w
                .cell(C1)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.workers[&b]
                    .w
                    .cell(C2)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await
    );
    c.spawn_clients(C2, 3, 200.0, 0.0).await;
    let in_c2: Vec<EntityId> = c.clients.iter().map(|x| x.entity).collect();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| checkpointed_by(
            c, C2, b, &in_c2
        ))
        .await
    );

    // The store dies, then worker B; the replacement joins and the supervisor reports B's exit.
    c.kill_store();
    c.crash(b);
    let r = c.add_worker_derived(Derive::Epoch).await;
    wait_live(&mut c, &[a, r]).await;
    c.cm_bus.on_child_exit(b).await.unwrap();
    c.run_until(Duration::from_secs(3), false, |_| false).await;
    let held = c.cm.read(|s| s.cell(C2).unwrap().state.is_held());
    assert!(
        !held,
        "C2 was re-granted without its checkpoint while the store was down"
    );
    assert!(
        c.workers[&r].w.cell(C2).is_none(),
        "the replacement hosts C2 without its checkpoint"
    );

    // The store comes back; the cell manager and the live workers follow it.
    let s2 = c.restart_store().await;
    c.cm_bus.set_store(s2);
    for w in c.workers.values_mut().filter(|w| w.alive) {
        w.b.set_store(s2);
    }
    let back = c
        .run_until(Duration::from_secs(15), false, |c| {
            c.workers[&r]
                .w
                .cell(C2)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.census().0.is_empty()
        })
        .await;
    let (lost, dup) = c.census();
    assert!(
        back,
        "after the store returned: lost {lost:?}, duplicated {dup:?}"
    );
    assert!(dup.is_empty() && c.duplicates.is_empty());
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_a_sweep_waits_for_a_restarting_store_and_restores_everything() {
    sweep_waits_for_a_restarting_store(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_a_sweep_waits_for_a_restarting_store_and_restores_everything() {
    sweep_waits_for_a_restarting_store(Mode::Uds).await;
}

/// W3code-1, store side ("checkpoint acceptance depends on the lease and on ordering, not on a clock"): a store whose
/// own clock lags the cluster timeline by 5 s (here: restarted with a stale reading; in a distributed world its
/// host's monotonic clock is not the cell manager's) accepts every honest batch, because its future-tick bound reads
/// the cell manager's timeline as observed from its frames. Before, the bound read the store's own clock only, and
/// every batch of workers that follow the cell manager was refused as "in the future" until the store restarted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_a_store_with_a_lagging_clock_refuses_no_honest_batch() {
    let mut c = Cluster::build(Mode::InProc, false, 0).await;
    c.checkpoint_interval = Some(FAST_CHECKPOINTS);
    let a = c.add_worker().await;
    let b = c.add_worker().await;
    wait_live(&mut c, &[a, b]).await;
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    c.cm_bus.grant(C2, b, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&a]
                .w
                .cell(C1)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.workers[&b]
                    .w
                    .cell(C2)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await
    );
    // 5 s behind: far beyond the 1 s future-tick bound.
    let s2 = c.restart_store_lagging(150).await;
    c.cm_bus.set_store(s2);
    for w in c.workers.values_mut().filter(|w| w.alive) {
        w.b.set_store(s2);
    }
    c.spawn_clients(C2, 2, 200.0, 0.0).await;
    let in_c2: Vec<EntityId> = c.clients.iter().map(|x| x.entity).collect();
    let durable = c
        .run_until(Duration::from_secs(6), false, |c| {
            checkpointed_by(c, C2, b, &in_c2) && store_counts(c).0 >= 3
        })
        .await;
    let (written, refused) = store_counts(&c);
    assert!(
        durable,
        "no checkpoint reached the lagging store (written {written}, refused {refused})"
    );
    assert_eq!(refused, 0, "the lagging store refused honest batches");
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_workers_joining_later_get_cells() {
    workers_joining_later_get_cells(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_workers_joining_later_get_cells() {
    workers_joining_later_get_cells(Mode::Uds).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_reported_child_exit_fences_at_once_and_deny_lists_everywhere() {
    reported_exit(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_reported_child_exit_fences_at_once_and_deny_lists_everywhere() {
    reported_exit(Mode::Uds).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_handoff_and_target_crash_recover_without_dup_or_loss() {
    handoff_then_target_crash(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_mtls_handoff_and_target_crash_recover_without_dup_or_loss() {
    handoff_then_target_crash(Mode::Uds).await;
}

/// ADR-0012 D5 / F1 (test S1 over the bus): the cell manager's ConsensusLog stops appending (fsync fails, the engine
/// fail-stops) while a worker holds a Cell and checkpoints. No clock mark commits any more, so:
///
/// - the cell manager withholds every lease renewal once its horizon (the last committed mark) leads by less than
///   `MIN_HORIZON_LEAD`, and the holder self-fences seconds before the horizon (it no longer keeps renewing);
/// - the worker learned the horizon from heartbeat answers (`HeartbeatAck` v2) and is HELD there: neither it nor the
///   cell manager ever reads, and so never stamps, a tick at or beyond the horizon (the store service clamps the same
///   way: `service::tests::the_store_reads_below_its_horizon_and_the_horizon_only_rises`);
/// - the store learned the horizon from its own probes and refuses a batch stamped at it (counted, no security event).
///
/// Before F1 the cell manager kept renewing and every process ticked and checkpointed past the mark, so a world
/// restarted after such an outage resumed below ticks already stamped. Runs in real time (≈ the horizon lead, 30-60 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_a_cm_log_that_cannot_append_fences_every_holder_and_holds_every_clock_below_the_horizon()
 {
    use vn_bus::msg::{CheckpointWrite, WriteOutcome};
    use vn_cell_manager::manager::MIN_HORIZON_LEAD;
    let mut c = Cluster::build(Mode::InProc, false, 0).await;
    c.checkpoint_interval = Some(FAST_CHECKPOINTS);
    let a = c.add_worker().await;
    wait_live(&mut c, &[a]).await;
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&a]
                .w
                .cell(C1)
                .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await
    );
    c.spawn_clients(C1, 3, 40.0, 0.0).await;
    let ids: Vec<EntityId> = c.clients.iter().map(|x| x.entity).collect();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| checkpointed_by(
            c, C1, a, &ids
        ))
        .await,
        "never checkpointed"
    );

    // The log fails; whatever mark committed before is the horizon from now on.
    c.cm_log.fail_next_sync();
    c.run_until(Duration::from_millis(300), false, |_| false)
        .await;
    let horizon = c.cm.horizon();
    let lead = c.cm.horizon_lead();
    assert!(lead > MIN_HORIZON_LEAD, "lead {lead:?}");
    // Both the worker and the store know it (heartbeat answers, store probes).
    assert!(
        c.run_until(Duration::from_secs(3), false, |c| {
            c.workers[&a].clock.horizon() == Some(horizon)
                && c.store_stats.horizon() == Some(horizon)
        })
        .await,
        "the horizon never reached the worker and the store"
    );

    let mut fenced_at = None;
    let mut worst = vn_types::Tick::ZERO;
    let held = c
        .run_until(lead + Duration::from_secs(8), false, |c| {
            let w = &c.workers[&a];
            let now = w.clock.now();
            worst = worst.max(now).max(c.cm.now_tick());
            if fenced_at.is_none() && w.w.cell(C1).is_none() {
                fenced_at = Some(now);
            }
            w.clock.held()
        })
        .await;
    assert!(held, "the worker never reached its horizon");
    assert!(
        worst < horizon,
        "a tick at or beyond the horizon was read: {worst} ≥ {horizon}"
    );
    assert!(c.workers[&a].clock.cluster_clock().unwrap().high_water() < horizon);
    assert!(c.cm.now_tick() < horizon);
    let fenced_at = fenced_at.expect("the holder never self-fenced");
    assert!(
        horizon.get() - fenced_at.get() >= 3 * 30,
        "self-fenced at {fenced_at}, only {} ticks before the horizon {horizon}",
        horizon.get() - fenced_at.get()
    );
    assert!(
        c.cm_bus
            .stats()
            .renewals_withheld
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0,
        "renewals were never withheld"
    );
    // HELD, the worker's tick-driven heartbeat cadence is frozen; the binding keeps asking for a higher horizon once a
    // second (`HELD_PROBE_EVERY`), so it is released as soon as a mark commits again. Here every probe is refused.
    let withheld = |c: &Cluster| {
        c.cm_bus
            .stats()
            .renewals_withheld
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let before = (withheld(&c), c.workers[&a].b.stats().sent);
    c.run_until(Duration::from_millis(2_500), false, |_| false)
        .await;
    let after = (withheld(&c), c.workers[&a].b.stats().sent);
    assert!(
        after.0 >= before.0 + 2,
        "renewals are still being asked for and withheld"
    );
    assert!(
        after.1 >= before.1 + 2,
        "a HELD worker stopped asking for the horizon"
    );
    assert!(c.workers[&a].clock.now() < horizon);
    // Nothing checkpointed at or beyond the horizon.
    let latest = c.store.latest(C1).1.expect("C1 checkpointed");
    assert!(latest.tick < horizon);

    // Belt and braces: the store refuses a batch stamped at the horizon (as unavailable; no security event).
    let mut batch = (*latest).clone();
    batch.tick = horizon;
    let token = vn_types::CellLeaseToken {
        cell: C1,
        lease_epoch: batch.lease_epoch,
    };
    let link = c.nodes[&a].bus.link_to(c.store_node).unwrap();
    let meta = vn_bus::SendMeta {
        lease: Some(token),
        ..vn_bus::SendMeta::at(horizon.saturating_sub(vn_types::TickSpan::from_ticks(1)))
    };
    let r = link
        .request(&CheckpointWrite { batch }, meta, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(r.outcome, WriteOutcome::Unavailable);
    assert_eq!(
        c.store_stats
            .beyond_horizon
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    c.shutdown().await;
}

/// W3code-8 regression: a planned migration raises no `repl.stale_lease` on honest workers. Moving clients cross the
/// seam between the two Cells (ghosts, deltas and handoffs flow between the workers) while one Cell migrates to a
/// worker that joined later. Before the fix the draining Cell kept publishing until it surrendered, and a receiver
/// reported every frame of a Cell its map no longer listed (released, or not yet learned) as a stale lease.
async fn planned_migration_raises_no_stale_lease(mode: Mode) {
    let mut c = Cluster::build(mode, true, 1).await;
    let a = c.worker_nodes()[0];
    wait_live(&mut c, &[a]).await;
    assert!(
        c.run_until(Duration::from_secs(10), false, |c| active_cells(c, a).len()
            == 2)
            .await,
        "the only worker never got both Cells"
    );
    c.spawn_clients(C1, 6, 110.0, 6.0).await;
    c.spawn_clients(C2, 6, 146.0, -6.0).await;
    c.run_until(Duration::from_secs(1), true, |_| false).await;
    let b = c.add_worker().await;
    wait_live(&mut c, &[a, b]).await;
    let balanced = c
        .run_until(Duration::from_secs(25), true, |c| {
            active_cells(c, a).len() == 1
                && active_cells(c, b).len() == 1
                && c.cm_bus.migrations().is_empty()
                && c.cm_bus.owed_cells().is_empty()
        })
        .await;
    assert!(balanced, "not redistributed");
    c.run_until(Duration::from_secs(3), true, |_| false).await;
    let stale: Vec<_> = c
        .workers
        .values_mut()
        .flat_map(|w| w.w.take_events())
        .filter(|e| e.ty == "repl.stale_lease")
        .collect();
    assert!(
        c.cm_bus
            .stats()
            .migrations
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "no migration happened"
    );
    assert!(
        stale.is_empty(),
        "stale-lease events on honest workers: {stale:?}"
    );
    assert_eq!(c.security_events(), 0, "bus security events");
    assert!(c.duplicates.is_empty(), "{:?}", c.duplicates);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_planned_migration_raises_no_stale_lease_on_honest_workers() {
    planned_migration_raises_no_stale_lease(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_planned_migration_raises_no_stale_lease_on_honest_workers() {
    planned_migration_raises_no_stale_lease(Mode::Uds).await;
}

/// ADR-0003 §D3 rev 4.2 (`continuity_epoch`, brief §3.6/§3.9 item 4): a planned migration whose drain settled is
/// **no fence**. The Cell moves to the new worker at the next lease epoch of the same continuity
/// (`GrantMode::Migrate`): no `CellFenced`, no sweep, no Resolve; every entity keeps its proof; handoffs that cross
/// the migration complete (frames and links naming the predecessor's lease serve the successor); at no point is an
/// entity on no Cell for longer than a transfer takes, and at the end each is held exactly once. Before this change
/// every planned migration was a release plus a sweep that fenced the lease and re-certified every entity by Resolve.
async fn planned_migration_keeps_continuity(mode: Mode) {
    use std::sync::atomic::Ordering::Relaxed;
    let mut c = Cluster::build(mode, true, 1).await;
    let a = c.worker_nodes()[0];
    wait_live(&mut c, &[a]).await;
    assert!(
        c.run_until(Duration::from_secs(10), false, |c| active_cells(c, a).len()
            == 2)
            .await,
        "the only worker never got both Cells"
    );
    c.spawn_clients(C1, 6, 110.0, 6.0).await;
    c.spawn_clients(C2, 6, 146.0, -6.0).await;
    c.run_until(Duration::from_secs(1), true, |_| false).await;
    let continuity_before: Vec<(CellId, u32, u32)> = [C1, C2]
        .iter()
        .map(|cell| {
            c.cm.read(|s| {
                let l = s.cell(*cell).unwrap();
                (*cell, l.lease_epoch.get(), l.continuity_epoch.get())
            })
        })
        .collect();
    let (sweeps0, resolves0) = (
        c.cm_bus.stats().sweeps_started.load(Relaxed),
        c.cm_bus.stats().resolves.load(Relaxed),
    );
    let b = c.add_worker().await;
    wait_live(&mut c, &[a, b]).await;
    // An entity may be on no Cell only while a transfer is in flight (a few ticks), never across the migration.
    let mut missing: BTreeMap<EntityId, u32> = BTreeMap::new();
    let mut worst = 0u32;
    let deadline = Instant::now() + Duration::from_secs(25);
    let mut balanced = false;
    while Instant::now() < deadline {
        c.run_until(TICK, true, |_| false).await;
        let (lost, _) = c.census();
        missing.retain(|e, _| lost.contains(e));
        for e in lost {
            let n = missing.entry(e).or_insert(0);
            *n += 1;
            worst = worst.max(*n);
        }
        if active_cells(&c, a).len() == 1
            && active_cells(&c, b).len() == 1
            && c.cm_bus.migrations().is_empty()
        {
            balanced = true;
            break;
        }
    }
    assert!(balanced, "not redistributed");
    c.run_until(Duration::from_secs(3), true, |_| false).await;
    let (lost, dup) = c.census();
    assert!(
        lost.is_empty() && dup.is_empty(),
        "lost {lost:?}, duplicated {dup:?}"
    );
    assert!(c.duplicates.is_empty(), "{:?}", c.duplicates);
    assert!(
        worst <= 30,
        "an entity was on no Cell for {worst} ticks across the planned migration"
    );
    let stats = c.cm_bus.stats();
    assert!(
        stats.migrations_continuous.load(Relaxed) >= 1,
        "the planned migration did not complete at the same continuity (migrations started: {})",
        stats.migrations.load(Relaxed)
    );
    assert_eq!(
        stats.sweeps_started.load(Relaxed),
        sweeps0,
        "a settled planned migration runs no sweep"
    );
    assert_eq!(
        stats.resolves.load(Relaxed),
        resolves0,
        "no entity is re-certified by Resolve across a planned migration"
    );
    let moved: Vec<(CellId, u32, u32, u32)> = continuity_before
        .iter()
        .filter_map(|(cell, lease, cont)| {
            let (l, k) = c.cm.read(|s| {
                let x = s.cell(*cell).unwrap();
                (x.lease_epoch.get(), x.continuity_epoch.get())
            });
            (l > *lease).then_some((*cell, *cont, l, k))
        })
        .collect();
    assert!(!moved.is_empty(), "no Cell moved");
    for (cell, cont, lease, now_cont) in moved {
        assert_eq!(
            now_cont, cont,
            "{cell}: lease {lease} has continuity {now_cont}, its predecessor's was {cont}"
        );
    }
    let stale: Vec<_> = c
        .workers
        .values_mut()
        .flat_map(|w| w.w.take_events())
        .filter(|e| e.ty.starts_with("repl."))
        .collect();
    assert!(stale.is_empty(), "repl events on honest workers: {stale:?}");
    assert_eq!(c.security_events(), 0, "bus security events");
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_a_settled_planned_migration_keeps_continuity_without_a_sweep() {
    planned_migration_keeps_continuity(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_a_settled_planned_migration_keeps_continuity_without_a_sweep() {
    planned_migration_keeps_continuity(Mode::Uds).await;
}

/// Root cause of the vn-it two-worker-kill census "loss" (A2, wave 5): an entity created by a worker that later died
/// lives on in a Cell that holds it **by Resolve**. A receiver that has never seen it (a neighbour Cell whose lease
/// changed, or any first-time receiver) fetches with no anchor. The walk started at the dead creator, got no answer,
/// and the corroboration accepted only Offer-proven (`HolderVia`) holders, so the fetch failed for ever: that
/// neighbour refused every Offer of the entity (`not_verified`), the entity cycled OFFERING → Refused every 10 ticks
/// at the border, and the census (1 s samples, phase-locked to that cycle) never counted it. Now the walk starts at
/// the winner of the cell manager's own newest Resolve (ADR-0003 §D7 rev 4.2, H6-4).
async fn unanchored_fetch_finds_a_resolve_restored_entity(mode: Mode, index_cap: Option<usize>) {
    use std::sync::atomic::Ordering::Relaxed;
    let mut c = match index_cap {
        None => Cluster::new(mode).await,
        Some(cap) => {
            Cluster::build_with(
                mode,
                false,
                2,
                None,
                CmBusConfig {
                    resolve_index_cap: cap,
                    ..CmBusConfig::default()
                },
            )
            .await
        }
    };
    let nodes = c.worker_nodes();
    let (a, b) = (nodes[0], nodes[1]);
    wait_live(&mut c, &[a, b]).await;
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    c.cm_bus.grant(C2, b, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&a]
                .w
                .cell(C1)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.workers[&b]
                    .w
                    .cell(C2)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await,
        "Cells never became ACTIVE on their workers"
    );
    // Entities created by A (from A's id block), standing still in Cell 1: one, or two when the walk-start index
    // holds a single Resolve (the second Resolve evicts the first, rev 4.3 §9.6).
    let n = if index_cap.is_some() { 2 } else { 1 };
    c.spawn_clients(C1, n, 50.0, 0.0).await;
    let ids: Vec<EntityId> = c.clients.iter().map(|x| x.entity).collect();
    assert!(
        c.run_until(Duration::from_secs(12), false, |c| checkpointed_by(
            c, C1, a, &ids
        ))
        .await,
        "A never checkpointed the entities"
    );
    // A dies: its Cells are fenced and swept; the entities are restored into Cell 1 on B by Resolves.
    c.crash(a);
    assert!(
        c.run_until(Duration::from_secs(25), false, |c| {
            ids.iter().all(|e| c.cell_of(*e) == Some(C1))
                && c.workers[&b]
                    .w
                    .cell(C1)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await,
        "the entities were not restored on B: {:?}",
        ids.iter().map(|e| c.holders(*e)).collect::<Vec<_>>()
    );
    if index_cap.is_some() {
        assert!(
            c.cm_bus.stats().resolve_index_evicted.load(Relaxed) >= 1,
            "the walk-start index evicted nothing"
        );
    }
    let held = c.workers[&b].w.cell(C1).unwrap().token();
    for (i, e) in ids.iter().copied().enumerate() {
        let proof = c.workers[&b].w.cell(C1).unwrap().entities()[&e].inbound;
        assert!(
            matches!(proof, vn_repl::InboundLink::Resolve(_)),
            "restored by Resolve: {proof:?}"
        );
        // A receiver that never saw the entity (here the store, over the bus like any receiver) fetches it without
        // an anchor; the workers keep ticking so the walk's `AuthorityQuery` is answered.
        let link = c.nodes[&c.store_node].bus.link_to(c.cm_node).unwrap();
        let fetch = vn_repl::AuthorityFetch {
            entity: e,
            anchor: None,
            request: vn_repl::FetchId(7 + i as u64),
            claim: None,
        };
        let meta = vn_bus::SendMeta::at(c.clock.now());
        let h =
            tokio::spawn(async move { link.request(&fetch, meta, Duration::from_secs(4)).await });
        c.run_until(Duration::from_secs(6), false, |_| h.is_finished())
            .await;
        let rec = match h.await.unwrap() {
            Ok(r) => r.body,
            Err(err) => panic!(
                "an unanchored fetch of {e} certified nothing ({err:?}): the walk started at the dead creator and \
                 the Resolve-proven holder could not corroborate"
            ),
        };
        assert_eq!(rec.holder, held, "the record names the Resolve's winner");
        assert_eq!(rec.entity, e);
    }
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_an_unanchored_fetch_finds_an_entity_restored_by_resolve_after_its_creator_died() {
    unanchored_fetch_finds_a_resolve_restored_entity(Mode::InProc, None).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_an_unanchored_fetch_finds_an_entity_restored_by_resolve_after_its_creator_died() {
    unanchored_fetch_finds_a_resolve_restored_entity(Mode::Uds, None).await;
}

/// Rev 4.3 §9.6 (Q-044): the walk-start Resolve index is a cache that must not change what is certified. With the
/// index capped at one entry, the second Resolve of the sweep evicts the first; the unanchored fetch of the evicted
/// entity still starts at its Resolve's winner (looked up in the decision log), not at the dead creator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_h6_4_unanchored_fetch_after_index_eviction() {
    unanchored_fetch_finds_a_resolve_restored_entity(Mode::InProc, Some(1)).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_h6_4_unanchored_fetch_after_index_eviction() {
    unanchored_fetch_finds_a_resolve_restored_entity(Mode::Uds, Some(1)).await;
}

/// W6code-3: the walk failed for ever once its start node answered `Unknown`. A walk that starts at the cell
/// manager's Resolve hint (or the receiver's anchor) had no corroboration origin, so the first `Unknown` was
/// `Broken`; the hint is never updated when the entity moves on, and forwarding entries expire after
/// `forwarding_ttl`. Here: A creates e in Cell 1 and dies; the sweep restores e into Cell 1 on another worker by
/// Resolve (the hint); e walks into Cell 2 on a third worker; after the source's forwarding and RTJ entries expired,
/// an unanchored fetch starts at Cell 1's worker, which answers `Unknown`. Now the chain is corroborated from the
/// start Cell: Cell 2's holder answers with its inbound Offer from Cell 1 and is certified.
async fn walk_from_a_stale_resolve_hint(mode: Mode) {
    let mut c = Cluster::new(mode).await;
    c.short_rtj = Some(vn_types::TickSpan::from_secs(2));
    let nodes = c.worker_nodes();
    let (a, b) = (nodes[0], nodes[1]);
    // B's config predates `short_rtj`: B gets Cell 2 (it keeps e's arrival); Cell 1 goes to the new worker X.
    wait_live(&mut c, &[a, b]).await;
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    c.cm_bus.grant(C2, b, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&a]
                .w
                .cell(C1)
                .is_some_and(|x| x.phase() == CellPhase::Active)
                && c.workers[&b]
                    .w
                    .cell(C2)
                    .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await,
        "Cells never became ACTIVE on their workers"
    );
    c.spawn_clients(C1, 1, 50.0, 0.0).await;
    let e = c.clients[0].entity;
    assert!(
        c.run_until(Duration::from_secs(12), false, |c| checkpointed_by(
            c,
            C1,
            a,
            &[e]
        ))
        .await,
        "A never checkpointed the entity"
    );
    let x = c.add_worker().await;
    wait_live(&mut c, &[x]).await;
    c.crash(a);
    // The sweep restores e into Cell 1 by Resolve on a live worker; move Cell 1 to X if it went to B.
    assert!(
        c.run_until(Duration::from_secs(25), false, |c| {
            c.cell_of(e) == Some(C1) && c.cm_bus.pending_sweeps() == 0
        })
        .await,
        "the entity was not restored: {:?}",
        c.holders(e)
    );
    let c1_node = c.holders(e)[0].0;
    assert_ne!(
        c1_node, b,
        "Cell 1 was restored on Cell 2's worker; the walk would not cross nodes (placement changed?)"
    );
    // e walks into Cell 2 (worker B).
    c.clients[0].target = Vec3::new(12.0, 0.0, 0.0);
    assert!(
        c.run_until(Duration::from_secs(20), true, |c| c.cell_of(e) == Some(C2))
            .await,
        "e never reached Cell 2: {:?}",
        c.holders(e)
    );
    c.clients[0].target = Vec3::ZERO;
    // Cell 1's worker forgets e (forwarding and RTJ entries expire after 2 s + B's checkpoint acknowledgement).
    c.run_until(Duration::from_secs(9), true, |_| false).await;
    assert!(
        c.workers[&c1_node].w.answer_query(e).is_none(),
        "Cell 1's worker still answers for e; the start would not be Unknown"
    );
    let link = c.nodes[&c.store_node].bus.link_to(c.cm_node).unwrap();
    let fetch = vn_repl::AuthorityFetch {
        entity: e,
        anchor: None,
        request: vn_repl::FetchId(9),
        claim: None,
    };
    let meta = vn_bus::SendMeta::at(c.clock.now());
    let h = tokio::spawn(async move { link.request(&fetch, meta, Duration::from_secs(4)).await });
    c.run_until(Duration::from_secs(6), true, |_| h.is_finished())
        .await;
    let rec = match h.await.unwrap() {
        Ok(r) => r.body,
        Err(err) => panic!("the walk from the stale Resolve hint certified nothing ({err:?})"),
    };
    assert_eq!(rec.holder, c.workers[&b].w.cell(C2).unwrap().token());
    assert_eq!(rec.entity, e);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_a_walk_from_a_stale_resolve_hint_corroborates_from_the_start_cell() {
    walk_from_a_stale_resolve_hint(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_a_walk_from_a_stale_resolve_hint_corroborates_from_the_start_cell() {
    walk_from_a_stale_resolve_hint(Mode::Uds).await;
}

/// W6code-2 regression: a drained Cell whose surrender is lost is not left granted to a worker that dropped it.
/// Worker A holds both Cells; B joins; the cell manager migrates one Cell (drain revoke). A drains, writes the final
/// checkpoint, drops the Cell and sends its one-way `CellLeaseRelease`, which is lost here. Before the fix the cell
/// manager logged "migration not completed in time; the holder keeps the Cell" and kept A as the holder for as long
/// as A lived: the Cell had no simulation and no checkpoint, and its entities were on no Cell. Now it sends the drain
/// revoke once more (A no longer hosts the Cell and ignores it), then fences the drained lease and recovers the Cell
/// on a live worker from the final checkpoint: every entity is back, exactly once, with its owner.
async fn a_lost_drain_surrender_is_reconciled(mode: Mode) {
    use std::sync::atomic::Ordering::Relaxed;
    let mut c = Cluster::build_with(
        mode,
        true,
        1,
        None,
        CmBusConfig {
            migration_timeout: Duration::from_secs(1),
            ..CmBusConfig::default()
        },
    )
    .await;
    let a = c.worker_nodes()[0];
    wait_live(&mut c, &[a]).await;
    assert!(
        c.run_until(Duration::from_secs(10), false, |c| active_cells(c, a).len()
            == 2)
            .await,
        "the only worker never got both Cells"
    );
    c.spawn_clients(C1, 3, 40.0, 0.0).await;
    c.spawn_clients(C2, 3, 200.0, 0.0).await;
    let before: Vec<(EntityId, SessionId)> =
        c.clients.iter().map(|x| (x.entity, x.session)).collect();
    // Let the Cells checkpoint once with their entities.
    c.run_until(Duration::from_secs(2), false, |_| false).await;

    c.lose_surrenders.insert(a);
    let b = c.add_worker().await;
    wait_live(&mut c, &[a, b]).await;
    assert!(
        c.run_until(Duration::from_secs(15), false, |c| c.lost_surrenders >= 1)
            .await,
        "no Cell was drained"
    );
    c.lose_surrenders.clear();
    let dropped: Vec<CellId> = [C1, C2]
        .into_iter()
        .filter(|x| c.workers[&a].w.cell(*x).is_none())
        .collect();
    assert_eq!(dropped.len(), 1, "A dropped exactly the drained Cell");
    let cell = dropped[0];
    let lease = |c: &Cluster| {
        c.cm.read(|s| {
            s.cell(cell)
                .filter(|l| l.state.is_held())
                .and_then(|l| l.holder.map(|h| (h, l.lease_epoch)))
        })
    };
    // The surrender was lost: the cell manager still names A as the holder of the drained lease.
    let (holder, drained) = lease(&c).expect("the drained lease is still held");
    assert_eq!(holder, a);

    let recovered = c
        .run_until(Duration::from_secs(20), false, |c| {
            lease(c).is_some_and(|(h, e)| {
                e > drained
                    && c.workers.get(&h).is_some_and(|w| {
                        w.alive
                            && w.w
                                .cell(cell)
                                .is_some_and(|x| x.phase() == CellPhase::Active)
                    })
            }) && c.cm_bus.migrations().is_empty()
                && c.cm_bus.owed_cells().is_empty()
                && {
                    let (lost, dup) = c.census();
                    lost.is_empty() && dup.is_empty()
                }
        })
        .await;
    assert!(
        recovered,
        "the drained Cell was never recovered: lease {:?} (drained {drained:?}), census {:?}",
        lease(&c),
        c.census()
    );
    let stats = c.cm_bus.stats();
    assert!(stats.migration_revokes_resent.load(Relaxed) >= 1);
    assert!(stats.migrations_fenced.load(Relaxed) >= 1);
    assert!(c.duplicates.is_empty(), "{:?}", c.duplicates);
    // The same entities, each hosted once, still owned by their sessions.
    for (e, session) in before {
        let h = c.holders(e);
        assert_eq!(h.iter().filter(|(_, _, a)| *a).count(), 1, "{e:?}: {h:?}");
        let (node, at, _) = h.into_iter().find(|(_, _, a)| *a).unwrap();
        let rec = &c.workers[&node].w.cell(at).unwrap().entities()[&e].record;
        assert_eq!(rec.owner, Some(session), "{e:?} kept its owner");
    }
    assert_eq!(c.security_events(), 0, "bus security events");
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_a_lost_drain_surrender_never_leaves_the_cell_with_a_worker_that_dropped_it() {
    a_lost_drain_surrender_is_reconciled(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_a_lost_drain_surrender_never_leaves_the_cell_with_a_worker_that_dropped_it() {
    a_lost_drain_surrender_is_reconciled(Mode::Uds).await;
}

/// Panics in the first entity tick after it is armed (a FAULTED Cell), then never again.
struct PanicOnce(std::sync::atomic::AtomicBool);

impl vn_cell_worker::SimHook for PanicOnce {
    fn on_entity_tick(
        &mut self,
        _cell: CellId,
        _record: &mut vn_repl::EntityRecord,
        _now: vn_types::Tick,
    ) {
        if self.0.swap(false, std::sync::atomic::Ordering::Relaxed) {
            panic!("seeded fault: FAULTED Cell (W6code-2 residual test)");
        }
    }
}

/// W6code-2 residual (G1): a FAULTED Cell's surrender is a one-way `CellLeaseRelease`. Lost on the wire (here: A's
/// link to the cell manager is down at that tick), the cell manager kept the Cell granted to a worker that had
/// dropped it: no simulation, no checkpoint, until that worker died. Now the worker's binding sends the same release
/// again every second while its map still shows it holding that lease, and the cell manager applies it.
async fn lost_faulted_surrender_is_sent_again(mode: Mode) {
    let mut c = Cluster::new(mode).await;
    let nodes = c.worker_nodes();
    let (a, b) = (nodes[0], nodes[1]);
    wait_live(&mut c, &[a, b]).await;
    c.cm_bus.grant(C1, a, GrantMode::Fresh).await.unwrap();
    c.cm_bus.grant(C2, b, GrantMode::Fresh).await.unwrap();
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            c.workers[&a]
                .w
                .cell(C1)
                .is_some_and(|x| x.phase() == CellPhase::Active)
        })
        .await,
        "Cell 1 never became ACTIVE on A"
    );
    c.spawn_clients(C1, 1, 50.0, 0.0).await;
    c.run_until(Duration::from_millis(500), false, |_| false)
        .await;
    let lease = c.cm.read(|s| s.cell(C1).unwrap().lease_epoch);
    // A's link to the cell manager goes down; Cell 1 faults on its next tick and surrenders into the void.
    c.nodes[&a].bus.link_to(c.cm_node).unwrap().close();
    c.workers
        .get_mut(&a)
        .unwrap()
        .w
        .set_hook(Box::new(PanicOnce(std::sync::atomic::AtomicBool::new(
            true,
        ))));
    assert!(
        c.run_until(Duration::from_secs(2), false, |c| c.workers[&a]
            .w
            .cell(C1)
            .is_none())
            .await,
        "Cell 1 did not fault"
    );
    let (an, cmn) = (c.nodes.get(&a).unwrap(), c.nodes.get(&c.cm_node).unwrap());
    connect(an, cmn).await;
    let released = c
        .run_until(Duration::from_secs(8), false, |c| {
            c.cm.read(|s| {
                s.cell(C1).is_some_and(|l| {
                    !(l.holder == Some(a) && l.lease_epoch == lease && l.state.is_held())
                })
            })
        })
        .await;
    let resent = c.workers[&a].b.stats().surrenders_resent;
    assert!(
        released,
        "the cell manager still grants Cell 1 to A at {lease} (re-sent surrenders: {resent})"
    );
    assert!(resent >= 1, "the surrender was not sent again");
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_a_lost_faulted_surrender_is_sent_again_until_the_map_shows_it() {
    lost_faulted_surrender_is_sent_again(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_a_lost_faulted_surrender_is_sent_again_until_the_map_shows_it() {
    lost_faulted_surrender_is_sent_again(Mode::Uds).await;
}
