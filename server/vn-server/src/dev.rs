// SPDX-License-Identifier: MIT OR Apache-2.0
//! The dev profile in one process (contracts §3.2: "MAY run as one process; binds loopback only unless `--lan`").
//!
//! Every role runs on its own bus endpoint with its own identity, linked by the in-process bus, which **always
//! serializes** (B5: every message is encoded into a frame and runs the same receive pipeline as UDS, including the
//! receiver-side authorization). Only the transport differs from the production layout: no processes, no mTLS
//! (the in-process bus attaches the identity mTLS would; it does not protect against code in the same address
//! space, which is why production uses children).
//!
//! Layout: `cm`, `store`, `auth`, `edge` (gateway on UDP), `sim-0..N` (cell workers, one thread each), and the
//! management socket. Keys of this run (node keys, the dev connect-token key) are generated per start; the
//! record-tag keys persist in `secrets/` so the data directory stays readable across restarts.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use vn_bus::authz::DenyAll;
use vn_bus::{AuthzViews, Bus, BusConfig, MapMirror, PeerIdentity, TracingSecuritySink, inproc};
use vn_cell_manager::{Assignments, CmBus};
use vn_cell_worker::SessionTable;
use vn_cell_worker::driver::TickClock;
use vn_mgmt::backend::ChildStatus;
use vn_repl::authority::ed25519::Ed25519Signer;
use vn_types::{NodeId, Role, RoleSet, UnixMillis, WorldId};

use crate::config::RunConfig;
use crate::edge::{self, EdgeCounters, EdgeSpec};
use crate::roles::auth::{AuthSpec, AuthState};
use crate::roles::mgmt::{LocalBackend, LocalView};
use crate::roles::worker::{WorkerSpec, WorkerStats};
use crate::roles::{self, cm};
use crate::stats::Snapshot;
use crate::world::World;

/// A running dev cluster.
pub struct DevCluster {
    stop: watch::Sender<bool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    /// The edge's UDP address.
    pub addr: SocketAddr,
    /// The world.
    pub world: WorldId,
    /// The dev connect-token key (bots and dev clients mint loopback tokens with it).
    pub token_key: [u8; 32],
    /// Where the key was written (hex, 0600).
    pub token_key_path: std::path::PathBuf,
    /// Workers' counters.
    pub workers: Vec<(String, Arc<WorkerStats>)>,
    /// The edge's counters.
    pub edge: Arc<EdgeCounters>,
    /// `auth`'s sessions.
    pub auth: Arc<AuthState>,
    /// The cm's bus endpoint.
    pub cm: Arc<CmBus>,
    /// The map.
    pub world_map: Arc<World>,
    /// The edge's partition-map mirror.
    pub map: Arc<MapMirror>,
    started: Instant,
}

impl core::fmt::Debug for DevCluster {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevCluster")
            .field("addr", &self.addr)
            .field("world", &self.world)
            .finish_non_exhaustive()
    }
}

fn wall() -> UnixMillis {
    UnixMillis::from_system_time(std::time::SystemTime::now()).unwrap_or(UnixMillis::new(0))
}

/// The world tick clock from the consensus log's t0 (B8: local monotonic time anchored once).
pub fn tick_clock(t0: UnixMillis) -> TickClock {
    TickClock::anchored(Instant::now(), wall().saturating_since(t0))
}

struct NodeBus {
    bus: Bus,
    seed: [u8; 32],
}

fn node_bus(
    world: WorldId,
    node: NodeId,
    roles: RoleSet,
    views: AuthzViews,
) -> anyhow::Result<NodeBus> {
    let seed: [u8; 32] = rand::random();
    let id = PeerIdentity::for_roles(world, node, roles)
        .map_err(|e| anyhow::anyhow!("identity of {node}: {e}"))?;
    let bus = Bus::new(
        id,
        BusConfig::default(),
        views,
        Arc::new(TracingSecuritySink),
    );
    bus.set_local_key(Ed25519Signer::from_secret(node, seed).public());
    Ok(NodeBus { bus, seed })
}

fn deny_views(leases: Arc<MapMirror>) -> AuthzViews {
    AuthzViews {
        leases,
        sessions: Arc::new(DenyAll),
        assignment: Arc::new(DenyAll),
    }
}

/// Writes the dev connect-token key as hex (0600) where bots and dev clients read it: a fresh temporary name created
/// exclusively without following links, made 0600 before the key is written, synced, renamed over the key file, and
/// the directory synced (T4secu-15).
pub fn write_token_key(path: &std::path::Path, key: &[u8; 32]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(std::path::Path::new("."));
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let suffix: u64 = rand::random();
    let tmp = dir.join(format!(".token.{suffix:016x}.tmp"));
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600).custom_flags(libc_nofollow());
        }
        let mut f = o.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The umask could only have narrowed the mode; make it exactly 0600 before any secret byte is written.
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        let r = writeln!(f, "{}", roles::hex32(key)).and_then(|()| f.sync_all());
        if let Err(e) = r {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(unix)]
fn libc_nofollow() -> i32 {
    rustix::fs::OFlags::NOFOLLOW.bits() as i32
}

/// Removes the dev key file at shutdown if it still holds `key` (a newer edge may have replaced it).
pub fn remove_token_key(path: &std::path::Path, key: &[u8; 32]) {
    if std::fs::read_to_string(path)
        .ok()
        .and_then(|s| roles::parse_hex32(&s))
        .is_some_and(|k| k == *key)
    {
        let _ = std::fs::remove_file(path);
    }
}

/// Starts every role in this process (call inside a multi-threaded tokio runtime).
pub async fn start(cfg: &RunConfig) -> anyhow::Result<DevCluster> {
    let started = Instant::now();
    let world = Arc::new(World::build(cfg.map.clone())?);
    std::fs::create_dir_all(cfg.data_dir())?;
    let secrets = roles::secrets(&cfg.world_dir)?;
    let cm_tag = roles::key32(&secrets, "cm", "tag.key")?;
    let store_tag = roles::key32(&secrets, "store", "tag.key")?;
    let cm_seed: [u8; 32] = rand::random();

    let cmgr = cm::open(cfg.world, &cfg.data_dir(), cm_tag, &cm_seed, 16)
        .await
        .map_err(|e| anyhow::anyhow!("cell manager: {e}"))?;
    let defined = cm::define_world(&cmgr, &world)
        .await
        .map_err(|e| anyhow::anyhow!("define cells: {e}"))?;
    let info = cmgr
        .world()
        .ok_or_else(|| anyhow::anyhow!("cell manager has no world"))?;
    let clock = tick_clock(info.t0);
    let enroll = |r: &[Role]| {
        let cmgr = cmgr.clone();
        let roles = RoleSet::of(r);
        async move {
            cmgr.enroll_node(roles)
                .await
                .map_err(|e| anyhow::anyhow!("enroll: {e}"))
        }
    };
    let cm_node = enroll(&[Role::CellManager]).await?;
    let store_node = enroll(&[Role::Store]).await?;
    let auth_node = enroll(&[Role::Auth]).await?;
    let edge_node = enroll(&[Role::Gateway]).await?;
    let n_workers = cfg.worker_count();
    let mut worker_nodes = Vec::new();
    for _ in 0..n_workers {
        worker_nodes.push(enroll(&[Role::CellWorker]).await?);
    }
    tracing::info!(cells = world.cell_count(), newly_defined = defined, workers = n_workers, %cm_node, %store_node, %auth_node, %edge_node, "dev cluster: nodes enrolled");

    // Buses (in-process, serialize always).
    let cm_bus = {
        let id = PeerIdentity::for_roles(cfg.world, cm_node, RoleSet::single(Role::CellManager))
            .map_err(|e| anyhow::anyhow!("identity: {e}"))?;
        let bus = Bus::new(
            id,
            BusConfig::default(),
            AuthzViews {
                leases: Arc::new(cmgr.lease_view()),
                sessions: Arc::new(DenyAll),
                assignment: Arc::new(Assignments::new()),
            },
            Arc::new(TracingSecuritySink),
        );
        bus.set_local_key(Ed25519Signer::from_secret(cm_node, cm_seed).public());
        NodeBus { bus, seed: cm_seed }
    };
    let store_mirror = Arc::new(MapMirror::new());
    let store_bus = node_bus(
        cfg.world,
        store_node,
        RoleSet::single(Role::Store),
        deny_views(store_mirror.clone()),
    )?;
    let auth_bus = node_bus(
        cfg.world,
        auth_node,
        RoleSet::single(Role::Auth),
        deny_views(Arc::new(MapMirror::new())),
    )?;
    let edge_mirror = Arc::new(MapMirror::new());
    let edge_bus = node_bus(
        cfg.world,
        edge_node,
        RoleSet::single(Role::Gateway),
        deny_views(edge_mirror.clone()),
    )?;
    let mut workers = Vec::new();
    for n in &worker_nodes {
        let mirror = Arc::new(MapMirror::new());
        let sessions = Arc::new(SessionTable::new(crate::roles::auth::MAX_SESSIONS));
        let nb = node_bus(
            cfg.world,
            *n,
            RoleSet::single(Role::CellWorker),
            AuthzViews {
                leases: mirror.clone(),
                sessions: sessions.clone(),
                assignment: Arc::new(DenyAll),
            },
        )?;
        workers.push((*n, nb, mirror, sessions));
    }
    // Full mesh.
    let mut all: Vec<&Bus> = vec![&cm_bus.bus, &store_bus.bus, &auth_bus.bus, &edge_bus.bus];
    for (_, nb, _, _) in &workers {
        all.push(&nb.bus);
    }
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            if let (Some(a), Some(b)) = (all.get(i), all.get(j)) {
                inproc::connect(a, b).map_err(|e| anyhow::anyhow!("in-process link: {e:?}"))?;
            }
        }
    }

    let (stop, stop_rx) = watch::channel(false);
    let cmbus = cm::run(
        cmgr.clone(),
        cm_bus.bus.clone(),
        store_node,
        stop_rx.clone(),
    )
    .await;
    roles::store::run(
        &cfg.data_dir(),
        store_tag,
        store_node,
        cfg.partitions,
        cm_node,
        store_bus.bus.clone(),
        store_mirror,
        clock,
        stop_rx.clone(),
    )
    .await?;
    let auth = Arc::new(AuthState::default());
    tokio::spawn(roles::auth::run(
        AuthSpec {
            dev_tokens: cfg.dev_tokens,
        },
        auth_bus.bus.clone(),
        auth.clone(),
        stop_rx.clone(),
    ));

    // The edge.
    let token_key: [u8; 32] = rand::random();
    let token_key_path = cfg.dev_token_key_path();
    write_token_key(&token_key_path, &token_key)?;
    let socket = edge::bind_udp(cfg.edge_bind)?;
    let addr = socket.local_addr()?;
    let edge_counters = Arc::new(EdgeCounters::default());
    let spec = EdgeSpec {
        world: cfg.world,
        node: edge_node,
        cm: cm_node,
        auth: auth_node,
        token_keys: vec![token_key],
        dev: true,
        max_clients: 10_000,
        worker_quant: world.worker_config().quant,
        relax_request_rate: addr.ip().is_loopback(),
        map: world.clone(),
        up_hz: 30,
    };
    {
        let bus = edge_bus.bus.clone();
        let mirror = edge_mirror.clone();
        let counters = edge_counters.clone();
        let stop = stop_rx.clone();
        tokio::spawn(async move {
            if let Err(e) = edge::run(spec, bus, mirror, socket, counters, stop).await {
                tracing::error!(error = %e, "edge failed");
            }
        });
    }

    // Workers, one OS thread each.
    let handle = tokio::runtime::Handle::current();
    let mut threads = Vec::new();
    let mut worker_stats = Vec::new();
    for (i, (node, nb, mirror, sessions)) in workers.into_iter().enumerate() {
        let stats = Arc::new(WorkerStats::default());
        let name = format!("sim-{i}");
        worker_stats.push((name.clone(), stats.clone()));
        let spec = WorkerSpec {
            node,
            cm: cm_node,
            store: store_node,
            world: world.clone(),
            seed: nb.seed,
            clock,
        };
        let stop = stop_rx.clone();
        let h = handle.clone();
        let t = std::thread::Builder::new().name(name).spawn(move || {
            let _g = h.enter();
            roles::worker::run_blocking(spec, nb.bus, mirror, sessions, stats, stop, None);
        })?;
        threads.push(t);
    }

    // Management socket.
    let children: Vec<ChildStatus> = Vec::new();
    let backend = Arc::new(LocalBackend::new(LocalView {
        world: cfg.world,
        profile: cfg.profile,
        public: false,
        started,
        clock: Some(clock),
        auth: Some(auth.clone()),
        workers: worker_stats.clone(),
        edge: Some(edge_counters.clone()),
        map: Some(edge_mirror.clone()),
        children: Arc::new(move || children.clone()),
        capacity: 10_000,
    }));
    if let Err(e) = roles::mgmt::spawn(
        cfg.mgmt_socket(),
        backend,
        Arc::new(vn_mgmt::NoChildren),
        stop_rx.clone(),
    ) {
        tracing::warn!(error = %e, "management socket not available");
    }
    Ok(DevCluster {
        stop,
        threads,
        addr,
        world: cfg.world,
        token_key,
        token_key_path,
        workers: worker_stats,
        edge: edge_counters,
        auth,
        cm: cmbus,
        world_map: world,
        map: edge_mirror,
        started,
    })
}

/// Tick statistics of every worker together.
pub fn merged_ticks(workers: &[(String, Arc<WorkerStats>)]) -> Option<Snapshot> {
    let mut it = workers.iter();
    let (_, first) = it.next()?;
    let mut s = first.ticks.snapshot();
    for (_, w) in it {
        s.merge(&w.ticks.snapshot());
    }
    Some(s)
}

impl DevCluster {
    /// Stops every role, joins the worker threads and removes the dev key file.
    pub fn shutdown(self) {
        let _ = self.stop.send(true);
        for t in self.threads {
            let _ = t.join();
        }
        remove_token_key(&self.token_key_path, &self.token_key);
    }

    /// Uptime.
    pub fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    /// Leased Cells and their holders as the edge sees them.
    pub fn leased_cells(&self) -> usize {
        self.map.cells().len()
    }
}
