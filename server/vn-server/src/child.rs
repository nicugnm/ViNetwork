// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-server child`: one supervised child of the production layout (ADR-0001 rev 4 §4 I5).
//!
//! Order (before any untrusted input): spawn hygiene → read the `Start` spec from the inherited control socket →
//! Landlock (main thread, no other thread yet) → the async runtime → seccomp on every thread → canaries (core) and
//! the self-test → per-spawn key, CSR, certificate from `ca` (relayed by the supervisor; the private key never
//! leaves the child) → the bus with mTLS on every link the supervisor passes down (`SCM_RIGHTS`) → the role.
//!
//! The child holds no listener except the edge's UDP socket and the management socket; script children cannot
//! create sockets at all (TD3).

use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use vn_bus::authz::DenyAll;
use vn_bus::{
    AuthzViews, Bus, BusConfig, BusTls, CredentialSource, ExpectedPeer, MapMirror, NodeCredentials,
    PeerIdentity, TlsError, TlsSide, TracingSecuritySink,
};
use vn_ca::{CaPeerVerifier, PeerPolicy, TrustBundle};
use vn_cell_manager::{Assignments, CmBus};
use vn_cell_worker::SessionTable;
use vn_repl::authority::ed25519::Ed25519Signer;
use vn_types::{NodeId, UnixMillis, WorldId};

use crate::control::{self, Msg, Sender};
use crate::plan::ChildKind;
use crate::sandbox::{self, Barriers};
use crate::world::{MapSpec, World};

/// `vn-server child` arguments (non-secret; set by the supervisor).
#[derive(Debug, clap::Args)]
pub struct ChildArgs {
    /// Child kind.
    #[arg(long)]
    pub kind: String,
    /// Instance index (`sim-N`).
    #[arg(long, default_value_t = 0)]
    pub index: u32,
    /// The inherited control socket.
    #[arg(long)]
    pub control_fd: i32,
    /// The supervisor's pid (checked after arming the parent-death signal).
    #[arg(long)]
    pub parent_pid: u32,
    /// World directory.
    #[arg(long)]
    pub world_dir: PathBuf,
}

/// The child's specification (JSON in `Start`; only children parse it).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChildSpec {
    /// World.
    pub world: u64,
    /// `dev` or `production`.
    pub profile: String,
    /// This child's node (0 for `ca`, `mgmt`; `cm` allocates its own).
    pub node: u32,
    /// The cell manager.
    pub cm: u32,
    /// The store.
    pub store: u32,
    /// `auth`.
    pub auth: u32,
    /// World t0 (ms).
    pub t0_ms: u64,
    /// Store partitions.
    pub partitions: u16,
    /// Map.
    pub map: MapSpec,
    /// Edge bind.
    pub edge_bind: String,
    /// Accept dev tokens.
    pub dev_tokens: bool,
    /// Wait for `GoPublic` before binding (non-loopback bind).
    pub public: bool,
    /// Owner-update rate.
    pub up_hz: u8,
}

/// Per-spawn credentials (the private key was generated here).
struct ChildCredentials {
    chain_pem: String,
    key_pem: zeroize::Zeroizing<String>,
    root_der: Vec<u8>,
}

impl CredentialSource for ChildCredentials {
    fn node_credentials(&self) -> Result<NodeCredentials, TlsError> {
        NodeCredentials::from_pem(self.chain_pem.as_bytes(), self.key_pem.as_bytes())
    }
    fn trust_anchors(&self) -> Result<Vec<rustls_pki_types::CertificateDer<'static>>, TlsError> {
        Ok(vec![rustls_pki_types::CertificateDer::from(
            self.root_der.clone(),
        )])
    }
}

fn init_tracing(kind: &str, index: u32, log: Option<&str>) {
    let f = log
        .map(str::to_owned)
        .or_else(|| std::env::var("VN_LOG").ok())
        .unwrap_or_else(|| "info".to_owned());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(f))
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
    tracing::debug!(kind, index, "child starting");
}

/// Child entry point.
pub fn main(a: ChildArgs, log: Option<&str>) -> ExitCode {
    let mut barriers = sandbox::hygiene(a.parent_pid);
    init_tracing(&a.kind, a.index, log);
    let Some(kind) = ChildKind::parse(&a.kind) else {
        eprintln!("unknown child kind {:?}", a.kind);
        return ExitCode::from(2);
    };
    if a.control_fd < 3 {
        eprintln!("invalid control descriptor");
        return ExitCode::from(2);
    }
    // SAFETY: the supervisor passed this descriptor (its number in argv); nothing else in this process owns or uses
    // it, so taking ownership once is sound.
    let ctl = Arc::new(unsafe { OwnedFd::from_raw_fd(a.control_fd) });
    let _ = rustix::io::fcntl_setfd(ctl.as_fd(), rustix::io::FdFlags::CLOEXEC);
    let spec = match control::recv(ctl.as_fd()) {
        Ok((Msg::Start(json), _)) => match serde_json::from_slice::<ChildSpec>(&json) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "bad child spec");
                return ExitCode::from(2);
            }
        },
        other => {
            tracing::error!(?other, "expected Start on the control channel");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = sandbox::prepare_dirs(kind, &a.world_dir) {
        tracing::error!(error = %e, "child directories");
        return ExitCode::from(1);
    }
    // Landlock on the main thread before any other thread exists (rulesets are per thread until TSYNC).
    barriers.0 |= sandbox::landlock(kind, &a.world_dir).0;
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(if kind == ChildKind::Sim { 2 } else { 4 })
        .enable_all()
        .thread_name(format!("{}-{}", kind.name(), a.index))
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "runtime");
            return ExitCode::from(1);
        }
    };
    // Make sure the runtime's worker threads exist, then filter every thread.
    rt.block_on(async { tokio::task::yield_now().await });
    barriers.0 |= sandbox::seccomp(kind).0;
    if kind.domain() != vn_types::TrustDomain::Script {
        sandbox::write_canaries(kind, &a.world_dir);
    }
    let mgmt_sock = vn_mgmt::server::default_socket_path(&a.world_dir);
    // The self-test is the edge and script children's start gate (I5); core children hold the canaries.
    let failed = if kind.domain() == vn_types::TrustDomain::Core {
        0
    } else {
        sandbox::self_test(kind, &a.world_dir, &mgmt_sock, a.parent_pid)
    };
    tracing::info!(child = kind.name(), barriers = ?barriers.names(), selftest_failed = ?sandbox::Check::names(failed), "sandbox applied");
    let ctx = Ctx {
        kind,
        index: a.index,
        world_dir: a.world_dir.clone(),
        spec,
        ctl: Sender::new(ctl.clone()),
        barriers,
        failed,
    };
    let (tx, rx) = mpsc::channel::<(Msg, Vec<OwnedFd>)>(256);
    let reader = ctl.clone();
    let _ = std::thread::Builder::new()
        .name("control".to_owned())
        .spawn(move || {
            loop {
                match control::recv(reader.as_fd()) {
                    Ok(m) => {
                        if tx.blocking_send(m).is_err() {
                            break;
                        }
                    }
                    Err(control::CtlError::Malformed(e)) => {
                        tracing::warn!(error = %e, "malformed control message dropped");
                    }
                    Err(_) => {
                        let _ = tx.blocking_send((Msg::Stop, Vec::new()));
                        break;
                    }
                }
            }
        });
    let code = rt.block_on(async move {
        match run(ctx, rx).await {
            Ok(()) => 0u8,
            Err(e) => {
                tracing::error!(error = %e, "child failed");
                1
            }
        }
    });
    rt.shutdown_timeout(Duration::from_secs(2));
    ExitCode::from(code)
}

struct Ctx {
    kind: ChildKind,
    index: u32,
    world_dir: PathBuf,
    spec: ChildSpec,
    ctl: Sender,
    barriers: Barriers,
    failed: u32,
}

impl Ctx {
    fn send(&self, m: &Msg) {
        if let Err(e) = self.ctl.send(m, &[]) {
            tracing::warn!(error = %e, "control send failed");
        }
    }
    fn ready(&self, node: u32, t0_ms: u64) {
        self.send(&Msg::Ready {
            node,
            t0_ms,
            selftest_failed: self.failed,
            barriers: self.barriers.0,
        });
    }
    fn world(&self) -> WorldId {
        WorldId::new(self.spec.world)
    }
}

fn wall() -> UnixMillis {
    UnixMillis::from_system_time(std::time::SystemTime::now()).unwrap_or(UnixMillis::new(0))
}

/// Waits for `Credentials`, handing other messages back.
async fn credentials(
    rx: &mut mpsc::Receiver<(Msg, Vec<OwnedFd>)>,
    backlog: &mut Vec<(Msg, Vec<OwnedFd>)>,
) -> anyhow::Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let deadline = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            m = rx.recv() => match m {
                Some((Msg::Credentials { chain, root }, _)) => return Ok((chain, root)),
                Some((Msg::Stop, _)) | None => anyhow::bail!("stopped before enrollment"),
                Some(other) => backlog.push(other),
            },
            _ = &mut deadline => anyhow::bail!("no certificate within 30 s"),
        }
    }
}

/// Enrolls `node` (key generated here; CSR relayed to `ca`) and builds the bus with mTLS and the CA hook.
async fn enroll_bus(
    ctx: &Ctx,
    node: NodeId,
    key: &vn_ca::NodeKey,
    views: AuthzViews,
    rx: &mut mpsc::Receiver<(Msg, Vec<OwnedFd>)>,
    backlog: &mut Vec<(Msg, Vec<OwnedFd>)>,
) -> anyhow::Result<(Bus, Arc<BusTls>, [u8; 32])> {
    let csr = key.csr_der().map_err(|e| anyhow::anyhow!("csr: {e}"))?;
    ctx.send(&Msg::Csr {
        node: node.get(),
        der: csr,
    });
    let (chain, root) = credentials(rx, backlog).await?;
    let leaf = chain
        .first()
        .ok_or_else(|| anyhow::anyhow!("empty chain"))?
        .clone();
    let mut chain_pem = String::new();
    for c in &chain {
        chain_pem.push_str(&vn_ca::authority::der_to_pem(c));
    }
    let creds = ChildCredentials {
        chain_pem,
        key_pem: key.private_key_pem(),
        root_der: root.clone(),
    };
    let trust = TrustBundle::new(ctx.world(), root, chain.iter().skip(1).cloned().collect())
        .map_err(|e| anyhow::anyhow!("trust bundle: {e}"))?;
    let deny = Arc::new(RwLock::new(vn_ca::DenyList::new(ctx.world())));
    let tls = BusTls::from_source(&creds)
        .map_err(|e| anyhow::anyhow!("tls: {e}"))?
        .with_peer_verifier(Arc::new(CaPeerVerifier::new(
            trust,
            deny,
            PeerPolicy::default(),
        )));
    let id =
        PeerIdentity::from_certificate_der(&leaf).map_err(|e| anyhow::anyhow!("identity: {e}"))?;
    if id.node() != node {
        anyhow::bail!("certificate names {} not {node}", id.node());
    }
    let seed = *key
        .ed25519_seed()
        .map_err(|e| anyhow::anyhow!("seed: {e}"))?;
    let bus = Bus::new(
        id,
        BusConfig::default(),
        views,
        Arc::new(TracingSecuritySink),
    );
    bus.set_local_key(Ed25519Signer::from_secret(node, seed).public());
    Ok((bus, Arc::new(tls), seed))
}

/// Attaches one inherited link (mTLS handshake on a task).
fn link(bus: &Bus, tls: &Arc<BusTls>, peer: u32, peer_kind: u8, client: bool, fd: OwnedFd) {
    let Some(kind) = ChildKind::from_code(peer_kind) else {
        return;
    };
    let bus = bus.clone();
    let tls = tls.clone();
    let side = if client {
        TlsSide::Client
    } else {
        TlsSide::Server
    };
    tokio::spawn(async move {
        let stream = vn_bus::uds::stream_from_fd(fd);
        let expected = ExpectedPeer::node(NodeId::new(peer)).with_roles(kind.roles());
        match vn_bus::uds::connect_std(&bus, &tls, stream, side, expected).await {
            Ok(_) => tracing::debug!(peer, kind = kind.name(), "bus link up (UDS, mTLS)"),
            Err(e) => tracing::warn!(peer, error = %e, "bus link refused"),
        }
    });
}

/// The control loop after start: links, stop, and the role's own messages.
async fn control_loop(
    ctx: &Ctx,
    bus: Option<(&Bus, &Arc<BusTls>)>,
    rx: &mut mpsc::Receiver<(Msg, Vec<OwnedFd>)>,
    backlog: Vec<(Msg, Vec<OwnedFd>)>,
    mut on_other: impl FnMut(Msg) -> Option<Msg>,
) {
    let mut handle = |m: Msg, fds: Vec<OwnedFd>| -> bool {
        match m {
            Msg::Stop => return false,
            Msg::Link {
                peer,
                peer_kind,
                client,
            } => {
                if let (Some((b, t)), Some(fd)) = (bus, fds.into_iter().next()) {
                    link(b, t, peer, peer_kind, client, fd);
                }
            }
            other => {
                if let Some(reply) = on_other(other) {
                    ctx.send(&reply);
                }
            }
        }
        true
    };
    for (m, fds) in backlog {
        if !handle(m, fds) {
            return;
        }
    }
    while let Some((m, fds)) = rx.recv().await {
        if !handle(m, fds) {
            return;
        }
    }
}

async fn run(ctx: Ctx, mut rx: mpsc::Receiver<(Msg, Vec<OwnedFd>)>) -> anyhow::Result<()> {
    let mut backlog = Vec::new();
    let world = Arc::new(World::build(ctx.spec.map.clone())?);
    let clock = crate::dev::tick_clock(UnixMillis::new(ctx.spec.t0_ms));
    let (stop_tx, stop) = watch::channel(false);
    match ctx.kind {
        ChildKind::Ca => run_ca(&ctx, &mut rx).await?,
        ChildKind::Mgmt => {
            let backend = Arc::new(crate::roles::mgmt::LocalBackend::new(
                crate::roles::mgmt::LocalView {
                    world: ctx.world(),
                    profile: crate::config::Profile::parse(&ctx.spec.profile)
                        .unwrap_or(crate::config::Profile::Production),
                    public: ctx.spec.public,
                    started: std::time::Instant::now(),
                    clock: None,
                    auth: None,
                    workers: Vec::new(),
                    edge: None,
                    map: None,
                    children: Arc::new(Vec::new),
                    capacity: 10_000,
                },
            ));
            crate::roles::mgmt::spawn(
                vn_mgmt::server::default_socket_path(&ctx.world_dir),
                backend,
                Arc::new(vn_mgmt::NoChildren),
                stop.clone(),
            )?;
            ctx.ready(0, 0);
            control_loop(&ctx, None, &mut rx, backlog, |_| None).await;
        }
        ChildKind::Cm => {
            let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("key: {e}"))?;
            let seed = *key
                .ed25519_seed()
                .map_err(|e| anyhow::anyhow!("seed: {e}"))?;
            let secrets = crate::roles::secrets(&ctx.world_dir)?;
            let tag = crate::roles::key32(&secrets, "cm", "tag.key")?;
            let data = ctx.world_dir.join("data");
            let cmgr = crate::roles::cm::open(ctx.world(), &data, tag, &seed, 16)
                .await
                .map_err(|e| anyhow::anyhow!("cell manager: {e}"))?;
            crate::roles::cm::define_world(&cmgr, &world)
                .await
                .map_err(|e| anyhow::anyhow!("cells: {e}"))?;
            let node = cmgr
                .enroll_node(ChildKind::Cm.roles())
                .await
                .map_err(|e| anyhow::anyhow!("enroll: {e}"))?;
            let views = AuthzViews {
                leases: Arc::new(cmgr.lease_view()),
                sessions: Arc::new(DenyAll),
                assignment: Arc::new(Assignments::new()),
            };
            let (bus, tls, _) = enroll_bus(&ctx, node, &key, views, &mut rx, &mut backlog).await?;
            let t0 = cmgr.world().map_or(0, |w| w.t0.get());
            let cmbus: Arc<CmBus> = crate::roles::cm::run(
                cmgr.clone(),
                bus.clone(),
                NodeId::new(ctx.spec.store),
                stop.clone(),
            )
            .await;
            ctx.ready(node.get(), t0);
            let rt = tokio::runtime::Handle::current();
            control_loop(&ctx, Some((&bus, &tls)), &mut rx, backlog, |m| match m {
                Msg::AllocNode { kind } => {
                    let k = ChildKind::from_code(kind)?;
                    let cm = cmgr.clone();
                    // enroll_node is async; the control loop runs on the runtime, so block in place.
                    let r = tokio::task::block_in_place(|| rt.block_on(cm.enroll_node(k.roles())));
                    Some(match r {
                        Ok(n) => Msg::NodeAllocated { node: n.get() },
                        Err(e) => Msg::Failed {
                            code: 1,
                            message: e.to_string().into_bytes(),
                        },
                    })
                }
                Msg::ChildExited { node } => {
                    let cb = cmbus.clone();
                    rt.spawn(async move {
                        if let Err(e) = cb.on_child_exit(NodeId::new(node)).await {
                            tracing::warn!(node, error = %e, "child exit not recorded");
                        }
                    });
                    None
                }
                _ => None,
            })
            .await;
        }
        ChildKind::Store => {
            let node = NodeId::new(ctx.spec.node);
            let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("key: {e}"))?;
            let mirror = Arc::new(MapMirror::new());
            let views = AuthzViews {
                leases: mirror.clone(),
                sessions: Arc::new(DenyAll),
                assignment: Arc::new(DenyAll),
            };
            let (bus, tls, _) = enroll_bus(&ctx, node, &key, views, &mut rx, &mut backlog).await?;
            let secrets = crate::roles::secrets(&ctx.world_dir)?;
            let tag = crate::roles::key32(&secrets, "store", "tag.key")?;
            crate::roles::store::run(
                &ctx.world_dir.join("data"),
                tag,
                node,
                ctx.spec.partitions,
                NodeId::new(ctx.spec.cm),
                bus.clone(),
                mirror,
                clock,
                stop.clone(),
            )
            .await?;
            ctx.ready(node.get(), 0);
            control_loop(&ctx, Some((&bus, &tls)), &mut rx, backlog, |_| None).await;
        }
        ChildKind::Auth => {
            let node = NodeId::new(ctx.spec.node);
            let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("key: {e}"))?;
            let views = AuthzViews {
                leases: Arc::new(MapMirror::new()),
                sessions: Arc::new(DenyAll),
                assignment: Arc::new(DenyAll),
            };
            let (bus, tls, _) = enroll_bus(&ctx, node, &key, views, &mut rx, &mut backlog).await?;
            let state = Arc::new(crate::roles::auth::AuthState::default());
            tokio::spawn(crate::roles::auth::run(
                crate::roles::auth::AuthSpec {
                    dev_tokens: ctx.spec.dev_tokens,
                },
                bus.clone(),
                state,
                stop.clone(),
            ));
            ctx.ready(node.get(), 0);
            control_loop(&ctx, Some((&bus, &tls)), &mut rx, backlog, |_| None).await;
        }
        ChildKind::Edge => run_edge(&ctx, world, &mut rx, backlog, stop.clone()).await?,
        ChildKind::Sim => {
            let node = NodeId::new(ctx.spec.node);
            let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("key: {e}"))?;
            let mirror = Arc::new(MapMirror::new());
            let sessions = Arc::new(SessionTable::new(crate::roles::auth::MAX_SESSIONS));
            let views = AuthzViews {
                leases: mirror.clone(),
                sessions: sessions.clone(),
                assignment: Arc::new(DenyAll),
            };
            let (bus, tls, seed) =
                enroll_bus(&ctx, node, &key, views, &mut rx, &mut backlog).await?;
            let stats = Arc::new(crate::roles::worker::WorkerStats::default());
            let spec = crate::roles::worker::WorkerSpec {
                node,
                cm: NodeId::new(ctx.spec.cm),
                store: NodeId::new(ctx.spec.store),
                world: world.clone(),
                seed,
                clock,
            };
            let h = tokio::runtime::Handle::current();
            let wbus = bus.clone();
            let wstop = stop.clone();
            let wstats = stats.clone();
            let worker = std::thread::Builder::new()
                .name(format!("sim-{}", ctx.index))
                .spawn(move || {
                    let _g = h.enter();
                    crate::roles::worker::run_blocking(spec, wbus, mirror, sessions, wstats, wstop);
                })?;
            ctx.ready(node.get(), 0);
            // Tick statistics to the supervisor every 5 s (fixed-format, for the run summary).
            let st = stats.clone();
            let sender = ctx.ctl.clone();
            let mut tstop = stop.clone();
            tokio::spawn(async move {
                let mut iv = tokio::time::interval(Duration::from_secs(5));
                loop {
                    tokio::select! {
                        _ = iv.tick() => {}
                        _ = tstop.changed() => {}
                    }
                    let _ = sender.send(&tick_stats(&st), &[]);
                    if *tstop.borrow() {
                        break;
                    }
                }
            });
            control_loop(&ctx, Some((&bus, &tls)), &mut rx, backlog, |_| None).await;
            let _ = stop_tx.send(true);
            let _ = ctx.ctl.send(&tick_stats(&stats), &[]);
            let _ = tokio::task::spawn_blocking(move || worker.join()).await;
        }
    }
    let _ = stop_tx.send(true);
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}

fn tick_stats(w: &crate::roles::worker::WorkerStats) -> Msg {
    use std::sync::atomic::Ordering;
    let s = w.ticks.snapshot();
    let c = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    Msg::TickStats {
        ticks: s.count(),
        p50_us: c(s.quantile_us(0.5)),
        p99_us: c(s.quantile_us(0.99)),
        p999_us: c(s.quantile_us(0.999)),
        max_us: c(s.max_us()),
        entities: c(w.entities.load(Ordering::Relaxed)),
        avatars: w.avatars.load(Ordering::Relaxed),
        cell_changes: w.cell_changes.load(Ordering::Relaxed),
        overruns: w.overruns.load(Ordering::Relaxed),
    }
}

async fn run_ca(ctx: &Ctx, rx: &mut mpsc::Receiver<(Msg, Vec<OwnedFd>)>) -> anyhow::Result<()> {
    let world = ctx.world();
    let secrets = crate::roles::secrets(&ctx.world_dir)?;
    let ca_dir = ctx.world_dir.join("secrets").join("ca");
    let mut ca = if ca_dir.join("intermediate.key.pem").exists() {
        vn_ca::Ca::load(
            world,
            &secrets,
            vn_ca::CaPolicy::default(),
            Box::new(vn_ca::log::NullSink),
        )
        .map_err(|e| anyhow::anyhow!("ca: {e}"))?
    } else if ctx.spec.profile == "dev" {
        // A dev world without `vn world init`: an ephemeral in-memory root and intermediate for this run.
        let root = vn_ca::RootCa::generate(world, wall(), vn_ca::authority::DEFAULT_ROOT_LIFETIME)
            .map_err(|e| anyhow::anyhow!("root: {e}"))?;
        let inter = root
            .issue_intermediate(wall(), vn_ca::authority::DEFAULT_INTERMEDIATE_LIFETIME)
            .map_err(|e| anyhow::anyhow!("intermediate: {e}"))?;
        tracing::warn!("dev world without `vn world init`: ephemeral CA for this run");
        vn_ca::Ca::new(
            inter,
            vn_ca::CaPolicy::default(),
            Box::new(vn_ca::log::NullSink),
        )
        .map_err(|e| anyhow::anyhow!("ca: {e}"))?
    } else {
        anyhow::bail!("secrets/ca/ has no intermediate: run `vn world init`")
    };
    ctx.ready(0, 0);
    while let Some((m, _)) = rx.recv().await {
        match m {
            Msg::Stop => break,
            Msg::Issue { node, kind, csr } => {
                let reply = match issue(&mut ca, node, kind, csr) {
                    Ok(m) => m,
                    Err(e) => Msg::Failed {
                        code: 2,
                        message: e.into_bytes(),
                    },
                };
                ctx.send(&reply);
            }
            Msg::ChildExited { node } => {
                if let Err(e) = ca.on_child_exit(NodeId::new(node), wall()) {
                    tracing::warn!(node, error = %e, "ca: child exit");
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn issue(ca: &mut vn_ca::Ca, node: u32, kind: u8, csr: Vec<u8>) -> Result<Msg, String> {
    let k = ChildKind::from_code(kind).ok_or("unknown kind")?;
    let roles = k.roles();
    let domain = k.domain();
    let grant = vn_ca::EnrollmentGrant {
        node: NodeId::new(node),
        roles,
        domain,
        kind: vn_ca::CertKind::Child,
    };
    let now = wall();
    let token = ca
        .issue_enrollment_token(grant, Duration::from_secs(60), now)
        .map_err(|e| e.to_string())?;
    let cert = ca
        .enroll(
            &vn_ca::EnrollRequest {
                token,
                csr_der: csr,
                roles,
                domain,
            },
            now,
        )
        .map_err(|e| e.to_string())?;
    let mut chain = vec![cert.der];
    chain.extend(cert.chain);
    Ok(Msg::Issued {
        chain,
        root: ca.trust_bundle().root_der().to_vec(),
    })
}

async fn run_edge(
    ctx: &Ctx,
    world: Arc<World>,
    rx: &mut mpsc::Receiver<(Msg, Vec<OwnedFd>)>,
    mut backlog: Vec<(Msg, Vec<OwnedFd>)>,
    stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let node = NodeId::new(ctx.spec.node);
    let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("key: {e}"))?;
    let mirror = Arc::new(MapMirror::new());
    let views = AuthzViews {
        leases: mirror.clone(),
        sessions: Arc::new(DenyAll),
        assignment: Arc::new(DenyAll),
    };
    let (bus, tls, _) = enroll_bus(ctx, node, &key, views, rx, &mut backlog).await?;
    let bind: std::net::SocketAddr = ctx
        .spec
        .edge_bind
        .parse()
        .map_err(|e| anyhow::anyhow!("edge bind: {e}"))?;
    // Dev tokens: a per-boot key written where local bots read it; otherwise a key nobody holds (no /join in M1).
    let token_key: [u8; 32] = rand::random();
    if ctx.spec.dev_tokens {
        crate::dev::write_token_key(
            &ctx.world_dir.join("run").join("dev").join("token.key"),
            &token_key,
        )?;
    }
    ctx.ready(node.get(), 0);
    let (go_tx, mut go_rx) = watch::channel(!ctx.spec.public);
    let counters = Arc::new(crate::edge::EdgeCounters::default());
    let spec = crate::edge::EdgeSpec {
        world: ctx.world(),
        node,
        cm: NodeId::new(ctx.spec.cm),
        auth: NodeId::new(ctx.spec.auth),
        token_keys: vec![token_key],
        dev: ctx.spec.profile == "dev",
        max_clients: 10_000,
        worker_quant: world.worker_config().quant,
        relax_request_rate: bind.ip().is_loopback(),
        up_hz: ctx.spec.up_hz,
        map: world.clone(),
    };
    let ebus = bus.clone();
    let estop = stop.clone();
    tokio::spawn(async move {
        // TD4: a public listener opens only after the supervisor says every self-test passed.
        while !*go_rx.borrow() {
            if go_rx.changed().await.is_err() {
                return;
            }
        }
        match crate::edge::bind_udp(bind) {
            Ok(sock) => {
                if let Err(e) = crate::edge::run(spec, ebus, mirror, sock, counters, estop).await {
                    tracing::error!(error = %e, "edge failed");
                }
            }
            Err(e) => tracing::error!(%bind, error = %e, "edge bind failed"),
        }
    });
    control_loop(ctx, Some((&bus, &tls)), rx, backlog, |m| {
        if matches!(m, Msg::GoPublic) {
            let _ = go_tx.send(true);
        }
        None
    })
    .await;
    Ok(())
}
