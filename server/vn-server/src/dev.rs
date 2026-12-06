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
use vn_mgmt::backend::ChildStatus;
use vn_repl::authority::ed25519::Ed25519Signer;
use vn_types::{NodeId, Role, RoleSet, WorldId};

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
    /// The world's resources (sim executors, client bundles, hot reload).
    pub scripts: Arc<crate::scripts::ResourceHub>,
    /// The assets origin serving client bundles, if it started.
    pub assets: Option<Arc<crate::assets::AssetsOrigin>>,
    /// The `/join` front, if `[front] bind` is set.
    pub front: Option<crate::front::RunningFront>,
    /// Persistent per-resource KV store (`vn-kv`, P9), if opened.
    pub kv: Option<Arc<vn_kv::KvService>>,
    /// Live cluster administration state (`cluster.*` ops).
    pub cluster: Arc<crate::roles::cluster_mgmt::ClusterAdminState>,
    started: Instant,
    /// Keeps the lane channels open for the run.
    _lanes: (
        tokio::sync::mpsc::Sender<roles::auth::AuthLane>,
        tokio::sync::mpsc::Sender<crate::lane::Lane>,
    ),
}

impl core::fmt::Debug for DevCluster {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevCluster")
            .field("addr", &self.addr)
            .field("world", &self.world)
            .finish_non_exhaustive()
    }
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

/// Writes the dev connect-token key as hex (0600) where bots and dev clients read it: a fresh random temporary name
/// created exclusively (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600: a new inode whose mode the umask can only narrow, so
/// no planted file or link is ever written through and no `fchmod` is needed, which the edge's seccomp allow-list
/// refuses anyway), synced, renamed over the key file (a planted link at the key's name is replaced, never
/// followed), and the directory synced (T4secu-15).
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
    // W6code-4: a world whose restore did not complete never starts.
    crate::backup::refuse_incomplete_restore(&cfg.world_dir).map_err(|m| anyhow::anyhow!(m))?;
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
    cmgr.world()
        .ok_or_else(|| anyhow::anyhow!("cell manager has no world"))?;
    // W3code-1: every role of this process runs on the cell manager's own cluster timeline (never `wall − t0`).
    let clock = crate::clock::reference(&cmgr);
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
    // The services node: the resources' service sides (contracts §5.1 `service`).
    let services_node = enroll(&[Role::Services]).await?;
    // The plugin host (`crate::plugins`, Linux, only with approved plugins); its workers are `vn-server plugin-worker`.
    let plugins_node = if cfg!(target_os = "linux") && !cfg.plugins.is_empty() {
        Some(enroll(&[Role::PluginHost]).await?)
    } else {
        None
    };
    tracing::info!(cells = world.cell_count(), newly_defined = defined, workers = n_workers, %cm_node, %store_node, %auth_node, %edge_node, "dev cluster: nodes enrolled");

    // Buses (in-process, serialize always). The cell manager's TD5 assignment table (which script node hosts which
    // resource: lease calls name a resource the sender must host) is filled once the resources are known.
    let cm_assign = Arc::new(Assignments::new());
    let script_assign = Arc::new(roles::services::ScriptAssignment::new());
    let cm_bus = {
        let id = PeerIdentity::for_roles(cfg.world, cm_node, RoleSet::single(Role::CellManager))
            .map_err(|e| anyhow::anyhow!("identity: {e}"))?;
        let bus = Bus::new(
            id,
            BusConfig::default(),
            AuthzViews {
                leases: Arc::new(cmgr.lease_view()),
                sessions: Arc::new(DenyAll),
                assignment: cm_assign.clone(),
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
    let services_bus = node_bus(
        cfg.world,
        services_node,
        RoleSet::single(Role::Services),
        AuthzViews {
            leases: Arc::new(MapMirror::new()),
            sessions: Arc::new(DenyAll),
            assignment: script_assign.clone(),
        },
    )?;
    for n in &worker_nodes {
        script_assign.add_node(*n, true);
    }
    script_assign.add_node(services_node, false);
    let plugins_bus = match plugins_node {
        Some(n) => Some((
            n,
            node_bus(
                cfg.world,
                n,
                RoleSet::single(Role::PluginHost),
                AuthzViews {
                    leases: Arc::new(MapMirror::new()),
                    sessions: Arc::new(DenyAll),
                    assignment: script_assign.clone(),
                },
            )?,
        )),
        None => None,
    };
    // Full mesh.
    let mut all: Vec<&Bus> = vec![
        &cm_bus.bus,
        &store_bus.bus,
        &auth_bus.bus,
        &edge_bus.bus,
        &services_bus.bus,
    ];
    for (_, nb, _, _) in &workers {
        all.push(&nb.bus);
    }
    if let Some((_, nb)) = &plugins_bus {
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
    // The world's resources: sim executors in every worker, client bundles on the assets origin (M2).
    let hub = crate::scripts::ResourceHub::open(
        cfg.world,
        &cfg.world_dir,
        cfg.profile == crate::config::Profile::Dev,
        cfg.resources.clone(),
    )?;
    let assets = match crate::assets::AssetsOrigin::start_dev(
        &cfg.world_dir,
        &cfg.run_dir(),
        SocketAddr::new(cfg.edge_bind.ip(), 0),
        stop_rx.clone(),
    )
    .await
    {
        Ok(a) => {
            let pubr = a.clone();
            hub.set_publisher(Box::new(move |res| pubr.publish(res)))
                .map_err(|e| anyhow::anyhow!("publishing client bundles: {e}"))?;
            Some(a)
        }
        Err(e) => {
            tracing::warn!(error = %e, "assets origin not available: clients get no resource list");
            None
        }
    };
    let cmbus = cm::run(
        cmgr.clone(),
        cm_bus.bus.clone(),
        store_node,
        stop_rx.clone(),
    )
    .await;
    let store_handle = roles::store::run(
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
    let kv = match roles::kv::open(&cfg.data_dir(), store_tag, vn_kv::KvLimits::default()) {
        Ok(svc) => {
            hub.set_kv(svc.clone());
            Some(svc)
        }
        Err(e) => {
            tracing::warn!(error = %e, "dev cluster: vn-kv did not open");
            None
        }
    };
    if let Ok(egress) = crate::egress_child::EgressRuntime::new(
        vn_egress::BrokerConfig::default(),
        vn_egress::EgressPolicy::default(),
        vn_egress::CredentialStore::default(),
    ) {
        hub.set_egress(Arc::new(egress));
    }
    let revoke_buses = vec![
        cm_bus.bus.clone(),
        store_bus.bus.clone(),
        auth_bus.bus.clone(),
        edge_bus.bus.clone(),
    ];
    let cluster = Arc::new(
        roles::cluster_mgmt::ClusterAdminState::new(
            cfg.world,
            <sha2::Sha256 as sha2::Digest>::digest(cm_seed).into(),
            cm_node.get(),
        )
        .with_on_revoke(Arc::new(move |nodes| {
            for b in &revoke_buses {
                b.deny_nodes(nodes.iter().map(|n| NodeId::new(*n)));
            }
        })),
    );
    if let Ok(local_host) =
        crate::hostagent::HostKeyStore::load_or_create(cfg.world, &cfg.world_dir.join("secrets"))
    {
        let _ =
            cluster.register_ca_host(local_host.host_id(), cm_node, *local_host.pubkey(), "local");
    }
    let auth = Arc::new(AuthState::default());
    // P6: the receipt key set under the world's attestation root (`secrets/auth/`, as in the child layout).
    let (root, root_pub) = crate::receipts::attestation_root(&cfg.world_dir)?;
    auth.set_receipts(crate::receipts::KeySetAuthority::new(
        root,
        Some(
            cfg.world_dir
                .join("secrets")
                .join("auth")
                .join(crate::receipts::VERSION_FILE),
        ),
    ));
    // Auth lanes (`crate::lane`, in memory here): the edge's session ends and live reports, connect-token keys.
    let (auth_lanes, auth_lanes_rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(roles::auth::run(
        AuthSpec {
            dev_tokens: cfg.dev_tokens,
        },
        auth_bus.bus.clone(),
        auth.clone(),
        auth_lanes_rx,
        stop_rx.clone(),
    ));

    // The edge.
    let token_key: [u8; 32] = rand::random();
    let token_key_path = cfg.dev_token_key_path();
    write_token_key(&token_key_path, &token_key)?;
    let socket = edge::bind_udp(cfg.edge_bind)?;
    let addr = socket.local_addr()?;
    let edge_counters = Arc::new(EdgeCounters::default());
    // The `/join` front (M2, `[front] bind`): `JoinService` with the world's identity providers; the edge accepts
    // its connect-token key next to the dev key, and `auth` checks its sessions' binds (T4).
    // R0-5 (J3 "Configured"): the hooks are configured when `[connection] hook` names a handler; `auth` decides from
    // that alone (a missing handler is then a failure under the fail policy).
    let connection = cfg.resources.connection.clone().unwrap_or_default();
    crate::hooks::log_unconfigured(&connection, "start");
    let (script_hooks, hook_host) =
        crate::hooks::channel_with(crate::hooks::configured_by(&connection));
    let front = match cfg.front_bind {
        Some(bind) => {
            let f = crate::front::start(crate::front::FrontStart {
                world_dir: &cfg.world_dir,
                world: cfg.world,
                dev: cfg.profile == crate::config::Profile::Dev,
                bind,
                identity: &cfg.identity,
                edge: addr,
                // J3/J4: the world's `connection.request` / `connection.waitlist` script handlers, served by the
                // services node's executor (`crate::hooks`).
                hooks: script_hooks.owner_hooks(),
                fail_open: connection.fail_open(),
                receipt_keys: Some({
                    let auth = auth.clone();
                    Arc::new(move || {
                        auth.with_receipts(crate::receipts::KeySetAuthority::current_bytes)
                            .flatten()
                    })
                }),
                stop: stop_rx.clone(),
            })
            .await?;
            auth.set_front_api(f.api.clone());
            Some(f)
        }
        None => None,
    };
    // The dev key and `JoinService`'s whole accept set; `auth` replaces the latter at run time (W6code-9).
    let token_keys = crate::edge::accept_set(
        Some(token_key),
        &front
            .as_ref()
            .map(|f| crate::front::edge_token_keys(&f.join))
            .unwrap_or_default(),
    );
    let spec = EdgeSpec {
        world: cfg.world,
        node: edge_node,
        cm: cm_node,
        auth: auth_node,
        token_keys,
        dev: true,
        max_clients: 10_000,
        worker_quant: world.worker_config().quant,
        relax_request_rate: addr.ip().is_loopback(),
        map: world.clone(),
        up_hz: 30,
        scripts: Some(hub.edge()),
        recover_token_mac: front.is_some(),
        wait_join_keys: false,
    };
    let (edge_lanes, edge_lanes_rx) = tokio::sync::mpsc::channel(4);
    {
        let (a, e) = crate::lane::mem_pair();
        let _ = auth_lanes
            .send(roles::auth::AuthLane {
                peer: roles::auth::LanePeer::Gateway(edge_node),
                lane: a,
            })
            .await;
        let _ = edge_lanes.send(e).await;
    }
    {
        let bus = edge_bus.bus.clone();
        let mirror = edge_mirror.clone();
        let counters = edge_counters.clone();
        let stop = stop_rx.clone();
        tokio::spawn(async move {
            if let Err(e) =
                edge::run(spec, bus, mirror, socket, counters, edge_lanes_rx, stop).await
            {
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
            scripts: Some(hub.clone()),
            name: name.clone(),
        };
        let stop = stop_rx.clone();
        let h = handle.clone();
        let t = std::thread::Builder::new().name(name).spawn(move || {
            let _g = h.enter();
            roles::worker::run_blocking(spec, nb.bus, mirror, sessions, stats, stop, None);
        })?;
        threads.push(t);
    }

    // TD5 assignment: every script node hosts every world resource (each executor loads them all); refreshed after
    // a reload adds resources.
    {
        let (hub, cm_assign, script_assign) =
            (hub.clone(), cm_assign.clone(), script_assign.clone());
        let mut nodes = worker_nodes.clone();
        nodes.push(services_node);
        let mut stop = stop_rx.clone();
        tokio::spawn(async move {
            let mut generation = u64::MAX;
            let mut iv = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = iv.tick() => {}
                    _ = stop.changed() => {}
                }
                if *stop.borrow() {
                    return;
                }
                let (g, res) = hub.current();
                if g == generation {
                    continue;
                }
                generation = g;
                let names = res.names();
                script_assign.set_resources(names.iter().cloned());
                for n in &nodes {
                    for r in &names {
                        let _ = cm_assign.host(*n, r.clone());
                    }
                }
            }
        });
    }
    // The services node, on its own thread (its executor is not `Send`).
    let services_stats = Arc::new(roles::services::ServicesStats::default());
    {
        let spec = roles::services::ServicesSpec {
            node: services_node,
            world: cfg.world,
            cm: cm_node,
            attestation_root: root_pub,
            hub: hub.clone(),
            clock,
            authority: Some(crate::fence::bus_client(services_bus.bus.clone(), cm_node)),
            partitions: cmgr.world().map_or(1, |w| w.service_partitions),
            name: "services".to_owned(),
            // P3 across restarts of the services thread's process: the store's durable key table.
            idem: match vn_store::idem::IdemTable::open(
                &cfg.world_dir.join("data").join("store").join("idem"),
                vn_types::UnixMillis::now().get(),
            ) {
                Ok(t) => Some(crate::idem_lane::IdemClient::local(Arc::new(
                    std::sync::Mutex::new(t),
                ))),
                Err(e) => anyhow::bail!("idempotency-key table: {e}"),
            },
        };
        let (bus, stop, stats) = (
            services_bus.bus.clone(),
            stop_rx.clone(),
            services_stats.clone(),
        );
        let h = handle.clone();
        let t = std::thread::Builder::new()
            .name("services".into())
            .spawn(move || {
                let _g = h.enter();
                roles::services::run_blocking(spec, bus, stop, stats, Some(hook_host));
            })?;
        threads.push(t);
    }
    // The plugin host: native plugins in `vn-server plugin-worker` processes (dev: no sandbox, like this process).
    #[cfg(target_os = "linux")]
    if let Some((node, nb)) = &plugins_bus {
        let spec = crate::plugins::NodeSpec {
            node: *node,
            world: cfg.world,
            world_dir: cfg.world_dir.clone(),
            section: cfg.plugins.clone(),
            attestation_root: root_pub,
            grants: crate::plugins::Grantor::Hub(hub.clone()),
            spawner: crate::plugins::dev_spawner().map_err(|e| anyhow::anyhow!(e))?,
            authority: Some(crate::fence::bus_client(nb.bus.clone(), cm_node)),
        };
        let (bus, stop) = (nb.bus.clone(), stop_rx.clone());
        let stats = Arc::new(crate::plugins::PluginsStats::default());
        tokio::spawn(async move {
            if let Err(e) = crate::plugins::serve(spec, bus, stop, stats).await {
                tracing::error!(error = %e, "plugins node failed: plugin calls are not served");
            }
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = &plugins_bus;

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
        reload: Some(roles::mgmt::hub_reloader_logged(
            hub.clone(),
            cfg.resources.connection.clone().unwrap_or_default(),
        )),
        load: None,
        backup: Some(crate::backup::local(
            store_handle,
            cmgr.clone(),
            clock,
            cfg.world_dir.clone(),
            cfg.world,
        )),
        kick: Some(roles::mgmt::auth_kicker(auth_bus.bus.clone(), auth.clone())),
        cluster: Some(cluster.clone()),
    }));
    let mgmt_sock_path = cfg.mgmt_socket();
    let mgmt_dir = mgmt_sock_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    roles::mgmt::spawn_http_if_configured(
        cfg.world,
        &mgmt_dir.join("http-audit.jsonl"),
        backend.clone(),
        stop_rx.clone(),
    )
    .await;
    crate::list_heartbeat::ListPublisher::spawn_if_configured(
        &cfg.world_dir,
        cfg.world,
        mgmt_dir.join("world-descriptor.json"),
        backend.clone(),
        stop_rx.clone(),
    );
    if let Err(e) = roles::mgmt::spawn(
        mgmt_sock_path,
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
        scripts: hub,
        assets,
        front,
        kv,
        cluster,
        started,
        _lanes: (auth_lanes, edge_lanes),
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

/// The entity census over `workers` (the same line the supervisor logs in the child layout, target
/// `vn_server::census`): hosted entities, the XOR and wrapping sum of their [`roles::worker::census_hash`]es, and
/// `name:entities/avatars spawned` per worker.
pub fn census(workers: &[(String, Arc<WorkerStats>)]) -> crate::supervisor::Census {
    use std::sync::atomic::Ordering;
    let mut c = crate::supervisor::Census::default();
    for (_, w) in workers {
        c.entities = c
            .entities
            .saturating_add(w.entities.load(Ordering::Relaxed));
        c.xor ^= w.census_xor.load(Ordering::Relaxed);
        c.sum = c.sum.wrapping_add(w.census_sum.load(Ordering::Relaxed));
        c.workers = c.workers.saturating_add(1);
    }
    c
}

/// Logs [`census`] (debug, target `vn_server::census`; tests and operators read it with
/// `--log …,vn_server::census=debug`).
pub fn log_census(workers: &[(String, Arc<WorkerStats>)]) {
    use std::sync::atomic::Ordering;
    let c = census(workers);
    let per: Vec<String> = workers
        .iter()
        .map(|(n, w)| {
            format!(
                "{n}:{}/{}",
                w.entities.load(Ordering::Relaxed),
                w.avatars.load(Ordering::Relaxed)
            )
        })
        .collect();
    // Entities held OFFERING are in no census (a handoff waiting for its Accept): logged beside it, so a census short
    // by n with `offering` = n reads as a handoff in flight, not a loss.
    let offering: u64 = workers
        .iter()
        .map(|(_, w)| w.offering.load(Ordering::Relaxed))
        .fold(0, u64::saturating_add);
    tracing::debug!(target: "vn_server::census", entities = c.entities, xor = c.xor, sum = c.sum, workers = c.workers, offering, per_worker = %per.join(","), "census");
}

impl DevCluster {
    /// Stops every role, joins the worker threads and removes the dev key file.
    pub fn shutdown(self) {
        let _ = self.stop.send(true);
        for t in self.threads {
            let _ = t.join();
        }
        remove_token_key(&self.token_key_path, &self.token_key);
        if let Some(a) = &self.assets {
            a.remove_files();
        }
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

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn the_token_key_is_never_written_through_a_planted_file_or_link() {
        // T4secu-15 regression: wave 2 wrote through the fixed name `token.tmp` with create+truncate, so a planted
        // link there received the key and a planted 0644 file kept its mode.
        let d = tempfile::tempdir().unwrap();
        let dev = d.path().join("run").join("dev");
        std::fs::create_dir_all(&dev).unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        std::os::unix::fs::symlink(&victim, dev.join("token.tmp")).unwrap();
        let key_path = dev.join("token.key");
        let key = [0x5au8; 32];
        write_token_key(&key_path, &key).unwrap();
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"untouched",
            "the planted link was followed"
        );
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            roles::parse_hex32(&std::fs::read_to_string(&key_path).unwrap()),
            Some(key)
        );
        // A planted world-readable file at the old temporary name, and a link at the key's own name: the key file is
        // a fresh 0600 inode and the link target is never written.
        std::fs::remove_file(dev.join("token.tmp")).unwrap();
        std::fs::write(dev.join("token.tmp"), b"").unwrap();
        std::fs::set_permissions(
            dev.join("token.tmp"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        std::fs::remove_file(&key_path).unwrap();
        std::os::unix::fs::symlink(&victim, &key_path).unwrap();
        write_token_key(&key_path, &[1u8; 32]).unwrap();
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"untouched",
            "the link at the key's name was followed"
        );
        let meta = std::fs::symlink_metadata(&key_path).unwrap();
        assert!(
            meta.file_type().is_file(),
            "the key is a regular file, not the planted link"
        );
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::metadata(&dev).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // No temporary file is left behind; shutdown removes the key only if it is still ours.
        let left: Vec<_> = std::fs::read_dir(&dev)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".token."))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        remove_token_key(&key_path, &key);
        assert!(key_path.exists(), "a newer key is not removed");
        remove_token_key(&key_path, &[1u8; 32]);
        assert!(!key_path.exists());
    }
}
