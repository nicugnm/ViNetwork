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
//!
//! Per kind (wave 3, the M1 recovery criteria):
//! - `cm` reports ready with its own NodeId and t0 but starts its bus endpoint (leases, sweeps) only on `Serve`,
//!   which names the store and arrives once the store is linked, so no sweep ever runs without the store's batches
//!   (T4code-1). A dead script child's crash ring arrives with `ChildExited`; the attribution is checked against the
//!   leases (Q5) and reported as `Attributed` (the supervisor relays it to `auth` as `Quarantine`).
//! - `store` runs its partitions under a replica id that is stable across restarts (`data/store/replica.id`), so a
//!   restarted store leads its own one-voter partitions (T4code-2).
//! - `edge` binds a loopback listener *before* it reports ready and reports `Listening`; a public bind waits for
//!   `GoPublic` and reports its outcome; a failed bind exits non-zero (T4code-18, T4secu-3).
//! - `ca` persists a dev world's CA in `secrets/ca/` (restarts keep the root every child trusts), writes the
//!   append-only issuance log to `secrets/ca/issuance.jsonl` (one hash chain across restarts, verified from genesis at
//!   start; fsync per record, enrollment fails closed
//!   when it cannot append) and prunes on a timer (T4secu-14).
//! - every bus child merges `Deny` NodeIds into its CA peer verifier's deny-list and its bus (B11).

use std::collections::HashMap;
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc, watch};
use vn_bus::authz::DenyAll;
use vn_bus::{
    AuthzViews, Bus, BusConfig, BusTls, CredentialSource, ExpectedPeer, MapMirror, NodeCredentials,
    PeerIdentity, TlsError, TlsSide, TracingSecuritySink,
};
use vn_ca::{CaPeerVerifier, PeerPolicy, RevocationReason, SharedDenyList, TrustBundle};
use vn_cell_manager::CmBus;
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
    /// NodeIds that exited before this child started (deny-listed from the start, B11).
    #[serde(default)]
    pub denied: Vec<u32>,
    /// `[resources]` of `world.toml` (the edge and the sim children load `<world>/resources/` under it, M2).
    #[serde(default)]
    pub resources: crate::resources::ResourcesSection,
    /// `[front]` and `[identity]` (`auth` builds `JoinService`, `front` serves HTTPS), if `[front] bind` is set.
    #[serde(default)]
    pub front: Option<crate::front::FrontChildSpec>,
    /// This supervisor run (a world boot): `auth` keeps its connect-token key for the boot only.
    #[serde(default)]
    pub boot: u64,
    /// The audit-chain head of this child's security log (verified by the supervisor; `None`: a new chain).
    #[serde(default)]
    pub seclog_head: Option<String>,
    /// The world's attestation root public key (hex; P6 receipt key sets verify against it).
    #[serde(default)]
    pub attestation_root: String,
    /// `[plugins]` (the plugin host and its workers, `crate::plugins`).
    #[serde(default)]
    pub plugins: crate::plugins::PluginsSection,
    /// A plugin worker's group (its index in [`crate::plugins::PluginsSection::groups`]).
    #[serde(default)]
    pub plugin_group: Option<u16>,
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
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    let f = log
        .map(str::to_owned)
        .or_else(|| std::env::var("VN_LOG").ok())
        .unwrap_or_else(|| "info".to_owned());
    // The security layer is bound to the inherited security-log descriptor once `Start` arrives (crate::seclog).
    let _ = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .with_filter(tracing_subscriber::EnvFilter::new(f)),
        )
        .with(crate::seclog::layer())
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
    let (spec, ring, seclog_fd, worker_sock) = match control::recv(ctl.as_fd()) {
        Ok((Msg::Start(json), fds)) => match serde_json::from_slice::<ChildSpec>(&json) {
            // Start carries the security-log descriptor, then the crash ring (script children) or a plugin
            // worker's IPC socket.
            Ok(s) => {
                let mut fds = fds.into_iter();
                let seclog = fds.next();
                let second = fds.next();
                let (ring, sock) = match kind {
                    k if k.has_ring() => (second, None),
                    ChildKind::PluginWorker => (None, second),
                    _ => (None, None),
                };
                (s, ring, seclog, sock)
            }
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
    // The security-event log (threat model §9): the supervisor opened our file append-only; we only write to it.
    let child_name = match kind {
        ChildKind::Sim => format!("sim-{}", a.index),
        ChildKind::PluginWorker => format!("plugin-{}", a.index),
        _ => kind.name().to_owned(),
    };
    let _seclog = match seclog_fd {
        Some(fd) => match crate::seclog::install(
            spec.world,
            (spec.node != 0).then_some(spec.node),
            &child_name,
            &kind
                .roles()
                .iter()
                .map(vn_types::Role::as_str)
                .collect::<Vec<_>>()
                .join("+"),
            vn_seclog::Sink::File(std::fs::File::from(fd)),
            spec.seclog_head.clone(),
        ) {
            Ok(w) => Some(w),
            Err(e) => {
                // Mandatory in production (threat model §9): no security log, no child.
                tracing::error!(error = %e, "security log not opened");
                return ExitCode::from(1);
            }
        },
        None => {
            tracing::error!("Start carried no security-log descriptor");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = sandbox::prepare_dirs(kind, &a.world_dir) {
        tracing::error!(error = %e, "child directories");
        return ExitCode::from(1);
    }
    if kind == ChildKind::PluginWorker {
        return plugin_worker(&a, &spec, worker_sock, barriers, ctl);
    }
    drop(worker_sock);
    // The edge's dev assets origin (client bundles over HTTPS, M2) listens on TCP, which the edge's Landlock ruleset
    // refuses to bind: bind it first. Only the dev profile has an origin of its own (`crate::assets`), and only on a
    // loopback edge: a listener bound here opens before the self-test, which TD4 allows for no public listener.
    let assets_listener = (kind == ChildKind::Edge
        && spec.profile == "dev"
        && !spec.public
        && a.world_dir.join("resources").is_dir())
    .then(|| {
        let ip = spec
            .edge_bind
            .parse::<std::net::SocketAddr>()
            .map_or(std::net::IpAddr::from([127, 0, 0, 1]), |b| b.ip());
        std::net::TcpListener::bind((ip, 0))
            .inspect_err(|e| tracing::warn!(error = %e, "assets listener not bound: clients get no resource list"))
            .ok()
    })
    .flatten();
    // `front`'s HTTPS listener: Landlock refuses TCP binds to edge children, so it is bound here. A loopback front
    // listens at once; a public one only after `GoPublic` (TD4: no public listener before every self-test passed).
    let front_socket = match (kind, &spec.front) {
        (ChildKind::Front, Some(f)) => match crate::front_child::bind(&f.bind) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::error!(bind = %f.bind, error = %e, "front bind failed");
                return ExitCode::from(1);
            }
        },
        _ => None,
    };
    // `mgmt`'s optional ADR-0007 HTTP/SSE listener (`VN_MGMT_HTTP_BIND`): seccomp keeps `ChildKind::Mgmt` restricted
    // to `AF_UNIX`, so bind any configured TCP socket here before Landlock/seccomp close `AF_INET`/`AF_INET6`.
    let mgmt_http_listener = (kind == ChildKind::Mgmt)
        .then(crate::roles::mgmt::prebind_http_if_configured)
        .flatten();
    // Landlock on the main thread before any other thread exists (rulesets are per thread until TSYNC).
    // The plugin host reads the approved libraries and the pinned IR (`<world>/plugins/`, operator input).
    let extra = match kind {
        ChildKind::Plugins => sandbox::ExtraPaths {
            rw: Vec::new(),
            ro: vec![a.world_dir.join(crate::plugins::PLUGINS_DIR)],
        },
        _ => sandbox::ExtraPaths::default(),
    };
    barriers.0 |= sandbox::landlock_with(kind, &a.world_dir, &extra).0;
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
        ring: std::sync::Mutex::new(ring),
        assets_listener: std::sync::Mutex::new(assets_listener),
        front_socket: std::sync::Mutex::new(front_socket),
        mgmt_http_listener: std::sync::Mutex::new(mgmt_http_listener),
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

/// A plugin worker (`plugin-N`, ADR-0001 I5): its plugins' directories and canaries, Landlock with them and the
/// system library directories, seccomp (the script allow-list with executable mappings for `dlopen`), the self-test
/// (also the other plugins' canaries), `Ready`, then the worker loop on the IPC socket until the plugin host goes
/// away. After its last load the worker seals itself (ADR-0013: a second filter, no executable memory from then on;
/// `vn_plugin_host::seal`) unless its plugins declare `exec_memory`. The supervisor's `Stop` (or a closed control
/// channel) ends it.
fn plugin_worker(
    a: &ChildArgs,
    spec: &ChildSpec,
    sock: Option<OwnedFd>,
    mut barriers: Barriers,
    ctl: Arc<OwnedFd>,
) -> ExitCode {
    let Some(sock) = sock else {
        tracing::error!("plugin worker: Start carried no IPC socket");
        return ExitCode::from(2);
    };
    let groups = spec.plugins.groups();
    let Some((group, ids)) = spec
        .plugin_group
        .and_then(|g| groups.get(usize::from(g)))
        .cloned()
    else {
        tracing::error!(group = ?spec.plugin_group, "plugin worker: unknown plugin group");
        return ExitCode::from(2);
    };
    if let Err(e) = crate::plugins::prepare_plugin_dirs(&a.world_dir, &ids) {
        tracing::error!(error = %e, "plugin worker: plugin directories");
        return ExitCode::from(1);
    }
    let kind = ChildKind::PluginWorker;
    let (extra, foreign) = crate::plugins::worker_sandbox(&a.world_dir, &spec.plugins, &ids);
    // ADR-0013 §D2: what the seal reads later, before the sandbox closes it: `/proc/self/maps` (open descriptor) and
    // the executable's path before Landlock, the persona before seccomp refuses `personality`.
    #[cfg(target_os = "linux")]
    vn_plugin_host::seal::prepare();
    barriers.0 |= sandbox::landlock_with(kind, &a.world_dir, &extra).0;
    barriers.0 |= sandbox::seccomp(kind).0;
    let mgmt_sock = vn_mgmt::server::default_socket_path(&a.world_dir);
    let failed = sandbox::self_test(kind, &a.world_dir, &mgmt_sock, a.parent_pid)
        | sandbox::probe_foreign(kind, &foreign);
    tracing::info!(group = %group, plugins = ?ids, barriers = ?barriers.names(), selftest_failed = ?sandbox::Check::names(failed), "plugin worker sandbox applied");
    let sender = Sender::new(ctl.clone());
    if let Err(e) = sender.send(
        &Msg::Ready {
            node: 0,
            t0_ms: 0,
            selftest_failed: failed,
            barriers: barriers.0,
        },
        &[],
    ) {
        tracing::error!(error = %e, "plugin worker: Ready not sent");
        return ExitCode::from(1);
    }
    // The control channel: `Stop` or its end stops the worker (the plugin host's end of the IPC socket does too).
    let _ = std::thread::Builder::new()
        .name("control".to_owned())
        .spawn(move || {
            loop {
                match control::recv(ctl.as_fd()) {
                    Ok((Msg::Stop, _)) | Err(control::CtlError::Closed) => std::process::exit(0),
                    Ok(_) | Err(control::CtlError::Malformed(_)) => {}
                    Err(_) => std::process::exit(0),
                }
            }
        });
    #[cfg(target_os = "linux")]
    {
        let code = vn_plugin_host::worker::run(sock);
        ExitCode::from(u8::try_from(code).unwrap_or(1))
    }
    #[cfg(not(target_os = "linux"))]
    {
        drop(sock);
        ExitCode::from(2)
    }
}

struct Ctx {
    kind: ChildKind,
    index: u32,
    world_dir: PathBuf,
    spec: ChildSpec,
    ctl: Sender,
    barriers: Barriers,
    failed: u32,
    ring: std::sync::Mutex<Option<OwnedFd>>,
    /// The edge's dev assets listener, bound before Landlock closed TCP binds (dev profile with resources).
    assets_listener: std::sync::Mutex<Option<std::net::TcpListener>>,
    /// `front`'s bound TCP socket (listening unless public).
    front_socket: std::sync::Mutex<Option<crate::front_child::BoundSocket>>,
    /// `mgmt`'s optional pre-bound ADR-0007 HTTP/SSE TCP listener (`VN_MGMT_HTTP_BIND`), bound before seccomp.
    mgmt_http_listener: std::sync::Mutex<Option<std::net::TcpListener>>,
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

pub(crate) type CtlRx = mpsc::Receiver<(Msg, Vec<OwnedFd>)>;
pub(crate) type Backlog = Vec<(Msg, Vec<OwnedFd>)>;

/// Waits for `Credentials`, handing other messages back.
async fn credentials(
    rx: &mut CtlRx,
    backlog: &mut Backlog,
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

/// Renewal state of one bus child (S3.6: renew at ~2/3 of the certificate lifetime with ±10 % jitter).
struct RenewState {
    world: WorldId,
    node: NodeId,
    key_pem: zeroize::Zeroizing<String>,
    csr_der: Vec<u8>,
    /// Current leaf certificate DER and its `(not_before_ms, not_after_ms)` validity window.
    current: Mutex<(Vec<u8>, u64, u64)>,
    generation: AtomicU64,
    notify: Notify,
}

/// Computes the delay until the next renewal attempt: 2/3 of `[not_before, not_after]` with ±10 % jitter
/// (`jitter_unit` in `[-1.0, 1.0]`, `[INVENTED]`, ADR-0014 §D3 / S3.6), clamped to at least 1 s and at least 1 s
/// before expiry when the remaining window permits.
fn renew_delay(not_before_ms: u64, not_after_ms: u64, now_ms: u64, jitter_unit: f64) -> Duration {
    let lifetime_ms = not_after_ms.saturating_sub(not_before_ms);
    if lifetime_ms == 0 {
        return Duration::from_secs(1);
    }
    let j = jitter_unit.clamp(-1.0, 1.0);
    // 2/3 * (1 + 0.1 * j) in [0.60, 0.7333...]
    let frac = (2.0 / 3.0) * (1.0 + 0.1 * j);
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let offset_ms = ((lifetime_ms as f64) * frac).round() as u64;
    let target_ms = not_before_ms.saturating_add(offset_ms);
    let wait_ms = target_ms.saturating_sub(now_ms);
    let rem_ms = not_after_ms.saturating_sub(now_ms);
    let cap_ms = rem_ms.saturating_sub(1_000).max(1_000);
    Duration::from_millis(wait_ms.clamp(1_000, cap_ms))
}

fn build_bus_tls(
    world: WorldId,
    node: NodeId,
    key_pem: &zeroize::Zeroizing<String>,
    chain: &[Vec<u8>],
    root: &[u8],
    deny: SharedDenyList,
) -> anyhow::Result<(BusTls, Vec<u8>, u64, u64)> {
    let leaf = chain
        .first()
        .ok_or_else(|| anyhow::anyhow!("empty chain"))?
        .clone();
    let mut chain_pem = String::new();
    for c in chain {
        chain_pem.push_str(&vn_ca::authority::der_to_pem(c));
    }
    let creds = ChildCredentials {
        chain_pem,
        key_pem: key_pem.clone(),
        root_der: root.to_vec(),
    };
    let trust = TrustBundle::new(
        world,
        root.to_vec(),
        chain.iter().skip(1).cloned().collect(),
    )
    .map_err(|e| anyhow::anyhow!("trust bundle: {e}"))?;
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
    let (nb, na) = vn_ca::verify::cert_validity(&leaf)
        .ok_or_else(|| anyhow::anyhow!("certificate validity unreadable"))?;
    Ok((tls, leaf, nb.get(), na.get()))
}

/// A child's bus, its rotatable TLS configuration and the CA peer verifier's deny-list.
struct BusCtx {
    bus: Bus,
    tls: Arc<RwLock<Arc<BusTls>>>,
    deny: SharedDenyList,
    renew: Arc<RenewState>,
    /// Root CA certificate DER delivered during enrollment (used for real SPKI pinning; ADR-0014 §D3).
    root_der: Vec<u8>,
}

/// How long a deny-list entry from an exit is kept: longer than any certificate lives (24 h, `vn_ca`).
const DENY_HORIZON: Duration = Duration::from_secs(25 * 3600);

impl BusCtx {
    /// B11: these NodeIds exited; neither the bus nor the certificate verifier accepts them again.
    fn deny(&self, nodes: &[u32]) {
        let now = wall();
        let horizon = UnixMillis::new(
            now.get()
                .saturating_add(u64::try_from(DENY_HORIZON.as_millis()).unwrap_or(u64::MAX)),
        );
        {
            let mut d = self
                .deny
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for n in nodes {
                if let Err(e) = d.deny(NodeId::new(*n), now, RevocationReason::ChildExit, horizon) {
                    tracing::warn!(node = n, error = %e, "deny-list entry not recorded");
                }
            }
        }
        self.bus.deny_nodes(nodes.iter().map(|n| NodeId::new(*n)));
    }

    fn current_tls(&self) -> Arc<BusTls> {
        Arc::clone(
            &self
                .tls
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Rotates the TLS configuration to a renewed certificate chain without dropping established links (S3.6).
    fn apply_renewed(&self, chain: Vec<Vec<u8>>, root: Vec<u8>) -> bool {
        match build_bus_tls(
            self.renew.world,
            self.renew.node,
            &self.renew.key_pem,
            &chain,
            &root,
            self.deny.clone(),
        ) {
            Ok((tls, leaf, nb, na)) => {
                *self
                    .tls
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(tls);
                *self
                    .renew
                    .current
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = (leaf, nb, na);
                let gen_num = self.renew.generation.fetch_add(1, Ordering::Release) + 1;
                self.renew.notify.notify_waiters();
                tracing::info!(
                    node = self.renew.node.get(),
                    generation = gen_num,
                    not_after_ms = na,
                    "bus certificate renewed"
                );
                true
            }
            Err(e) => {
                tracing::warn!(
                    node = self.renew.node.get(),
                    error = %e,
                    "renewed bus certificate refused; keeping current credentials"
                );
                false
            }
        }
    }
}

fn spawn_renewal_task(ctl: control::Sender, renew: std::sync::Weak<RenewState>) {
    tokio::spawn(async move {
        loop {
            let Some(state) = renew.upgrade() else {
                return;
            };
            let (nb, na) = {
                let g = state
                    .current
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (g.1, g.2)
            };
            let jitter = (f64::from(rand::random::<u32>()) / f64::from(u32::MAX)) * 2.0 - 1.0;
            let wait = renew_delay(nb, na, wall().get(), jitter);
            let gen_before = state.generation.load(Ordering::Acquire);
            drop(state);
            tokio::time::sleep(wait).await;

            // Retry with exponential backoff until the certificate generation advances or the child stops.
            let mut backoff = Duration::from_secs(1);
            loop {
                let Some(state) = renew.upgrade() else {
                    return;
                };
                if state.generation.load(Ordering::Acquire) != gen_before {
                    break;
                }
                let presented = state
                    .current
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0
                    .clone();
                let msg = Msg::Renew {
                    req: 0,
                    node: state.node.get(),
                    presented,
                    csr: state.csr_der.clone(),
                };
                if let Err(e) = ctl.send(&msg, &[]) {
                    tracing::debug!(node = state.node.get(), error = %e, "renewal task stopping");
                    return;
                }
                let notified = state.notify.notified();
                tokio::pin!(notified);
                if state.generation.load(Ordering::Acquire) != gen_before {
                    break;
                }
                let sleep = tokio::time::sleep(backoff);
                tokio::pin!(sleep);
                tokio::select! {
                    () = &mut notified => {
                        if state.generation.load(Ordering::Acquire) != gen_before {
                            break;
                        }
                    }
                    () = &mut sleep => {
                        backoff = backoff.saturating_mul(2).min(Duration::from_secs(30));
                    }
                }
            }
        }
    });
}

/// Enrolls `node` (key generated here; CSR relayed to `ca`) and builds the bus with mTLS and the CA hook.
async fn enroll_bus(
    ctx: &Ctx,
    node: NodeId,
    key: &vn_ca::NodeKey,
    views: AuthzViews,
    rx: &mut CtlRx,
    backlog: &mut Backlog,
) -> anyhow::Result<(BusCtx, [u8; 32])> {
    let csr = key.csr_der().map_err(|e| anyhow::anyhow!("csr: {e}"))?;
    ctx.send(&Msg::Csr {
        node: node.get(),
        der: csr.clone(),
    });
    let (chain, root) = credentials(rx, backlog).await?;
    let key_pem = key.private_key_pem();
    let deny: SharedDenyList = Arc::new(RwLock::new(vn_ca::DenyList::new(ctx.world())));
    let (tls, leaf, nb, na) =
        build_bus_tls(ctx.world(), node, &key_pem, &chain, &root, deny.clone())?;
    let id = *tls.local_identity();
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
    let renew = Arc::new(RenewState {
        world: ctx.world(),
        node,
        key_pem,
        csr_der: csr,
        current: Mutex::new((leaf, nb, na)),
        generation: AtomicU64::new(0),
        notify: Notify::new(),
    });
    spawn_renewal_task(ctx.ctl.clone(), Arc::downgrade(&renew));
    let b = BusCtx {
        bus,
        tls: Arc::new(RwLock::new(Arc::new(tls))),
        deny,
        renew,
        root_der: root,
    };
    // Children started after an exit learn the earlier denials too (B11).
    b.deny(&ctx.spec.denied);
    Ok((b, seed))
}

/// Attaches one inherited link (mTLS handshake on a task).
fn link(b: &BusCtx, peer: u32, peer_kind: u8, client: bool, fd: OwnedFd) {
    let Some(kind) = ChildKind::from_code(peer_kind) else {
        return;
    };
    let bus = b.bus.clone();
    let tls = b.current_tls();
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

/// The next control message: the backlog first, then the channel.
pub(crate) async fn next(rx: &mut CtlRx, backlog: &mut Backlog) -> Option<(Msg, Vec<OwnedFd>)> {
    if !backlog.is_empty() {
        return Some(backlog.remove(0));
    }
    rx.recv().await
}

/// Handles the messages every bus child understands; returns the others. `None`: stop.
fn common(b: Option<&BusCtx>, m: Msg, fds: Vec<OwnedFd>) -> Option<Option<(Msg, Vec<OwnedFd>)>> {
    match m {
        Msg::Stop => None,
        Msg::Link {
            peer,
            peer_kind,
            client,
        } => {
            if let (Some(b), Some(fd)) = (b, fds.into_iter().next()) {
                link(b, peer, peer_kind, client, fd);
            }
            Some(None)
        }
        Msg::Deny { nodes } => {
            if let Some(b) = b {
                b.deny(&nodes);
            }
            Some(None)
        }
        Msg::Credentials { chain, root } => {
            if let Some(b) = b {
                b.apply_renewed(chain, root);
            }
            Some(None)
        }
        other => Some(Some((other, fds))),
    }
}

/// The world's resources for this child (edge, sim-N): `<world>/resources/` under `[resources]` of `world.toml`,
/// read through the child's read-only Landlock rule. A world without resources runs none (`None`); a bad bundle
/// is logged and the child runs without scripts rather than failing its start.
fn open_resources(ctx: &Ctx) -> Option<Arc<crate::scripts::ResourceHub>> {
    if !ctx.world_dir.join("resources").is_dir() {
        return None;
    }
    match crate::scripts::ResourceHub::open(
        ctx.world(),
        &ctx.world_dir,
        ctx.spec.profile == "dev",
        ctx.spec.resources.clone(),
    ) {
        Ok(h) => Some(h),
        Err(e) => {
            tracing::error!(error = %e, "world resources not loaded: this child runs no scripts");
            None
        }
    }
}

/// Handles [`Msg::Reload`]: reloads `hub` (and waits for this child's executors) in the background and answers
/// [`Msg::Reloaded`] with the outcome (JSON).
fn spawn_reload(ctx: &Ctx, hub: Option<&Arc<crate::scripts::ResourceHub>>, req: u32, only: &[u8]) {
    let sender = ctx.ctl.clone();
    let hub = hub.cloned();
    let only = std::str::from_utf8(only)
        .ok()
        .filter(|s| !s.is_empty())
        .map(vn_types::ResourceId::new);
    tokio::spawn(async move {
        let failed = |e: String| vn_mgmt::backend::ReloadOutcome {
            generation: 0,
            reloaded: Vec::new(),
            started: Vec::new(),
            stopped: Vec::new(),
            applied: 0,
            executors: 0,
            took_ms: None,
            errors: vec![e],
        };
        let outcome = match (hub, only) {
            (None, _) => failed("this child runs no resources".into()),
            (_, Some(Err(e))) => failed(format!("resource name: {e}")),
            (Some(h), only) => {
                let only = only.and_then(Result::ok);
                h.reload_and_wait(only.as_ref())
                    .await
                    .unwrap_or_else(|e| failed(e.0))
            }
        };
        let outcome = serde_json::to_vec(&outcome).unwrap_or_default();
        if let Err(e) = sender.send(&Msg::Reloaded { req, outcome }, &[]) {
            tracing::warn!(error = %e, "reload answer not sent");
        }
    });
}

/// The control loop after start: links, deny-lists, stop, and the role's own messages.
async fn control_loop(
    ctx: &Ctx,
    b: Option<&BusCtx>,
    rx: &mut CtlRx,
    mut backlog: Backlog,
    mut on_other: impl FnMut(Msg) -> Option<Msg>,
) {
    while let Some((m, fds)) = next(rx, &mut backlog).await {
        match common(b, m, fds) {
            None => return,
            Some(None) => {}
            Some(Some((other, _))) => {
                if let Some(reply) = on_other(other) {
                    ctx.send(&reply);
                }
            }
        }
    }
}

async fn run(ctx: Ctx, mut rx: CtlRx) -> anyhow::Result<()> {
    let mut backlog = Vec::new();
    let world = Arc::new(World::build(ctx.spec.map.clone())?);
    // W3code-1: the tick clock comes from the cell manager's published cluster epoch (carried in `t0_ms`), never
    // from a one-time `wall − t0` reading.
    let clock = crate::clock::child_clock(ctx.kind, ctx.spec.t0_ms)?;
    let (stop_tx, stop) = watch::channel(false);
    match ctx.kind {
        ChildKind::Ca => run_ca(&ctx, &mut rx).await?,
        ChildKind::Mgmt => {
            // W3code-10: `status` reports the world tick (mgmt starts after the cell manager published its epoch).
            let clock = (ctx.spec.t0_ms != 0).then_some(clock);
            run_mgmt(&ctx, clock, &mut rx, backlog, stop.clone()).await?
        }
        ChildKind::Cm => run_cm(&ctx, world, &mut rx, backlog, stop.clone()).await?,
        ChildKind::Store => {
            let node = NodeId::new(ctx.spec.node);
            let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("key: {e}"))?;
            let mirror = Arc::new(MapMirror::new());
            let views = AuthzViews {
                leases: mirror.clone(),
                sessions: Arc::new(DenyAll),
                assignment: Arc::new(DenyAll),
            };
            let (b, _) = enroll_bus(&ctx, node, &key, views, &mut rx, &mut backlog).await?;
            let secrets = crate::roles::secrets(&ctx.world_dir)?;
            let tag = crate::roles::key32(&secrets, "store", "tag.key")?;
            let store = crate::roles::store::run(
                &ctx.world_dir.join("data"),
                tag,
                node,
                ctx.spec.partitions,
                NodeId::new(ctx.spec.cm),
                b.bus.clone(),
                mirror,
                clock,
                stop.clone(),
            )
            .await?;
            let _kv = match crate::roles::kv::open(
                &ctx.world_dir.join("data"),
                tag,
                vn_kv::KvLimits::default(),
            ) {
                Ok(svc) => Some(svc),
                Err(e) => {
                    tracing::warn!(error = %e, "store: vn-kv did not open");
                    None
                }
            };
            ctx.ready(node.get(), 0);
            let (world_dir, world, sender) = (ctx.world_dir.clone(), ctx.world(), ctx.ctl.clone());
            // P3 across services-node restarts: the durable idempotency keys (`crate::idem_lane`), in the store's
            // own directory; served to the services child over its lane.
            let idem = match vn_store::idem::IdemTable::open(
                &ctx.world_dir.join("data").join("store").join("idem"),
                vn_types::UnixMillis::now().get(),
            ) {
                Ok(t) => Some(Arc::new(std::sync::Mutex::new(t))),
                Err(e) => {
                    tracing::error!(error = %e, "store: idempotency-key table not opened: new service calls are refused");
                    None
                }
            };
            while let Some((m, fds)) = next(&mut rx, &mut backlog).await {
                let m = match common(Some(&b), m, fds) {
                    None => break,
                    Some(None) => continue,
                    Some(Some((Msg::Lane { peer_kind, .. }, fds)))
                        if ChildKind::from_code(peer_kind) == Some(ChildKind::Services) =>
                    {
                        if let (Some(t), Some(fd)) = (idem.clone(), fds.into_iter().next()) {
                            match crate::lane::from_fd(fd, "store-idem") {
                                Ok(lane) => {
                                    tokio::spawn(crate::idem_lane::serve(lane, t));
                                }
                                Err(e) => {
                                    tracing::error!(error = %e, "store: idem lane reader not started")
                                }
                            }
                        }
                        continue;
                    }
                    Some(Some((m, _))) => m,
                };
                // `vn admin backup` (child layout): cut and write with the cell manager's part, off the loop.
                if let Msg::Backup {
                    req,
                    step: crate::control::BACKUP_WRITE,
                    body,
                } = m
                {
                    let (dir, store, sender) = (world_dir.clone(), store.clone(), sender.clone());
                    tokio::task::spawn_blocking(move || {
                        let r = crate::backup::store_step(&dir, world, &store, clock.now(), &body);
                        let m = Msg::Backup {
                            req,
                            step: crate::control::BACKUP_RESULT,
                            body: r.to_bytes(),
                        };
                        if let Err(e) = sender.send(&m, &[]) {
                            tracing::warn!(error = %e, "store: backup answer not sent");
                        }
                    });
                }
            }
        }
        ChildKind::Auth => {
            let node = NodeId::new(ctx.spec.node);
            let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("key: {e}"))?;
            let views = AuthzViews {
                leases: Arc::new(MapMirror::new()),
                sessions: Arc::new(DenyAll),
                assignment: Arc::new(DenyAll),
            };
            let (b, _) = enroll_bus(&ctx, node, &key, views, &mut rx, &mut backlog).await?;
            // The session table survives this child's restarts (W3code-3: live sessions continue, avatars stay):
            // restored from and snapshotted to `secrets/auth/`; gateways that exited meanwhile linger theirs. A
            // snapshot of an earlier world boot restores every session lingering (W6code-6).
            let denied: Vec<NodeId> = ctx.spec.denied.iter().map(|n| NodeId::new(*n)).collect();
            let state = Arc::new(crate::roles::auth::AuthState::persistent(
                ctx.world_dir
                    .join("secrets")
                    .join("auth")
                    .join(crate::roles::auth::SNAPSHOT_FILE),
                &denied,
                ctx.spec.boot,
            ));
            // J3/J4: the owner's login hooks run in the services child, reached over a hook lane. R0-5: whether a hook
            // is configured comes from `[connection]` in this child's spec, never from the services child.
            let connection = ctx.spec.resources.connection.clone().unwrap_or_default();
            crate::hooks::log_unconfigured(&connection, "start");
            let lane_hooks = crate::hook_lane::LaneHooks::new(connection.configured());
            // W6code-7: within one boot `JoinService` continues (sessions, capacity, key rings).
            if let Some(api) = crate::front::child_api(
                &ctx.world_dir,
                &ctx.spec,
                lane_hooks.owner_hooks(),
                state.take_join_state(),
            )? {
                state.set_front_api(api);
            }
            // The table as restored, and a fresh boot's key rings, are on disk before any token is sealed.
            state.persist_now();
            // P6: the receipt key set, signed under the world's attestation root (`secrets/auth/`).
            let (root, _) = crate::receipts::attestation_root(&ctx.world_dir)?;
            state.set_receipts(crate::receipts::KeySetAuthority::new(
                root,
                Some(
                    ctx.world_dir
                        .join("secrets")
                        .join("auth")
                        .join(crate::receipts::VERSION_FILE),
                ),
            ));
            let (lanes_tx, lanes_rx) = mpsc::channel(16);
            tokio::spawn(crate::roles::auth::run(
                crate::roles::auth::AuthSpec {
                    dev_tokens: ctx.spec.dev_tokens,
                },
                b.bus.clone(),
                state.clone(),
                lanes_rx,
                stop.clone(),
            ));
            ctx.ready(node.get(), 0);
            let bus = b.bus.clone();
            while let Some((m, fds)) = next(&mut rx, &mut backlog).await {
                match common(Some(&b), m, fds) {
                    None => break,
                    Some(None) => {}
                    Some(Some((Msg::Quarantine { session, reason }, _))) => {
                        match vn_types::SessionId::new(session) {
                            Ok(s) => {
                                tracing::info!(
                                    session,
                                    reason,
                                    "auth: quarantine from the cell manager"
                                );
                                crate::roles::auth::quarantine(&bus, &state, s);
                            }
                            Err(_) => tracing::warn!("auth: quarantine of session 0 ignored"),
                        }
                    }
                    Some(Some((Msg::Kick { req, session }, _))) => {
                        // W6code-24: `vn admin kick`, relayed by the supervisor from mgmt.
                        let kicked = vn_types::SessionId::new(session)
                            .is_ok_and(|s| crate::roles::auth::kick(&bus, &state, s));
                        ctx.send(&Msg::KickResult {
                            req,
                            outcome: if kicked {
                                crate::control::KICK_DONE
                            } else {
                                crate::control::KICK_NOT_FOUND
                            },
                        });
                    }
                    Some(Some((Msg::Lane { peer, peer_kind }, fds))) => {
                        let peer = match ChildKind::from_code(peer_kind) {
                            Some(ChildKind::Edge) => {
                                crate::roles::auth::LanePeer::Gateway(NodeId::new(peer))
                            }
                            Some(ChildKind::Front) => crate::roles::auth::LanePeer::Front,
                            Some(ChildKind::Services) => {
                                match fds
                                    .into_iter()
                                    .next()
                                    .map(|fd| crate::lane::from_fd(fd, "auth-hooks"))
                                {
                                    Some(Ok(lane)) => lane_hooks.attach(lane),
                                    Some(Err(e)) => {
                                        tracing::error!(error = %e, "auth: hook lane reader not started")
                                    }
                                    None => {}
                                }
                                continue;
                            }
                            _ => continue,
                        };
                        let Some(fd) = fds.into_iter().next() else {
                            continue;
                        };
                        match crate::lane::from_fd(fd, &format!("auth-{peer:?}")) {
                            Ok(lane) => {
                                if lanes_tx
                                    .try_send(crate::roles::auth::AuthLane { peer, lane })
                                    .is_err()
                                {
                                    tracing::error!("auth: lane queue full; lane dropped");
                                }
                            }
                            Err(e) => tracing::error!(error = %e, "auth: lane reader not started"),
                        }
                    }
                    Some(Some(_)) => {}
                }
            }
        }
        ChildKind::Edge => run_edge(&ctx, world, &mut rx, backlog, stop.clone()).await?,
        ChildKind::Front => {
            let socket = ctx
                .front_socket
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let Some(socket) = socket else {
                anyhow::bail!("front: no [front] bind in the spec");
            };
            crate::front_child::run(
                crate::front_child::FrontChild {
                    world_dir: &ctx.world_dir,
                    dev: ctx.spec.profile == "dev",
                    socket,
                    ctl: &ctx.ctl,
                    ready: Msg::Ready {
                        node: 0,
                        t0_ms: 0,
                        selftest_failed: ctx.failed,
                        barriers: ctx.barriers.0,
                    },
                },
                &mut rx,
                backlog,
                stop.clone(),
            )
            .await?;
        }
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
            let (b, seed) = enroll_bus(&ctx, node, &key, views, &mut rx, &mut backlog).await?;
            let stats = Arc::new(crate::roles::worker::WorkerStats::default());
            // M2: this child's sim executor runs the world's resources (`crate::scripts::sim`); world-scope state
            // is per sim child in this layout (`crate::scripts::WorldState`).
            let hub = open_resources(&ctx);
            let spec = crate::roles::worker::WorkerSpec {
                node,
                cm: NodeId::new(ctx.spec.cm),
                store: NodeId::new(ctx.spec.store),
                world: world.clone(),
                seed,
                clock,
                scripts: hub.clone(),
                name: format!("sim-{}", ctx.index),
            };
            // The crash ring (ADR-0001 I3) and the seeded-abort switch.
            let ring = ctx
                .ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .map(crate::ring::RingWriter::new);
            if ring.is_none() {
                tracing::warn!("no crash ring inherited: aborts will be unattributed");
            }
            let abort = Arc::new(AtomicBool::new(false));
            let hook = crate::roles::worker::SharedHook(Arc::new(std::sync::Mutex::new(
                crate::roles::worker::RingHook::new(ring, abort.clone()),
            )));
            let h = tokio::runtime::Handle::current();
            let wbus = b.bus.clone();
            let wstop = stop.clone();
            let wstats = stats.clone();
            let worker = std::thread::Builder::new()
                .name(format!("sim-{}", ctx.index))
                .spawn(move || {
                    let _g = h.enter();
                    crate::roles::worker::run_blocking(
                        spec,
                        wbus,
                        mirror,
                        sessions,
                        wstats,
                        wstop,
                        Some(hook),
                    );
                })?;
            ctx.ready(node.get(), 0);
            // Tick statistics and the entity census to the supervisor every second (fixed-format).
            let st = stats.clone();
            let sender = ctx.ctl.clone();
            let mut tstop = stop.clone();
            let counters = hub.as_ref().map(|h| h.counters());
            tokio::spawn(async move {
                let mut iv = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tokio::select! {
                        _ = iv.tick() => {}
                        _ = tstop.changed() => {}
                    }
                    let _ = sender.send(&tick_stats(&st), &[]);
                    if let Some(k) = &counters {
                        let _ = sender.send(&script_stats(k), &[]);
                    }
                    if *tstop.borrow() {
                        break;
                    }
                }
            });
            control_loop(&ctx, Some(&b), &mut rx, backlog, |m| {
                match m {
                    Msg::SeedAbort => {
                        tracing::warn!(
                            "seeded abort armed (test hook): the next owner update aborts this child"
                        );
                        abort.store(true, Ordering::Relaxed);
                    }
                    Msg::Reload { req, only } => spawn_reload(&ctx, hub.as_ref(), req, &only),
                    _ => {}
                }
                None
            })
            .await;
            let _ = stop_tx.send(true);
            let _ = ctx.ctl.send(&tick_stats(&stats), &[]);
            if let Some(h) = &hub {
                let _ = ctx.ctl.send(&script_stats(&h.counters()), &[]);
            }
            let _ = tokio::task::spawn_blocking(move || worker.join()).await;
        }
        ChildKind::Services => {
            let node = NodeId::new(ctx.spec.node);
            let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("key: {e}"))?;
            // TD5: the sim children (linked cell workers) host every world resource; the view follows the links.
            let assign = Arc::new(crate::roles::services::ScriptAssignment::new());
            let views = AuthzViews {
                leases: Arc::new(MapMirror::new()),
                sessions: Arc::new(DenyAll),
                assignment: assign.clone(),
            };
            let (b, _seed) = enroll_bus(&ctx, node, &key, views, &mut rx, &mut backlog).await?;
            let hub = open_resources(&ctx);
            let root = crate::roles::parse_hex32(&ctx.spec.attestation_root)
                .ok_or_else(|| anyhow::anyhow!("services: no attestation root in the spec"))?;
            let stats = Arc::new(crate::roles::services::ServicesStats::default());
            // The owner's J3/J4 hooks: `auth`'s calls over the hook lane, served from this node's executor. Configured
            // while the hub's resources include a `connection.hook` resource; a world without resources has none; a
            // world whose resources could not be read counts as configured (fail closed, `crate::hooks`).
            let presence = match (&hub, ctx.world_dir.join("resources").is_dir()) {
                (Some(h), _) => crate::hooks::presence(h.clone()),
                (None, false) => crate::hooks::never(),
                (None, true) => crate::hooks::always(),
            };
            let (script_hooks, hook_host) = crate::hooks::channel_with(presence);
            let mut hook_host = Some(hook_host);
            // P3: new calls claim their key in the store's durable table first (the lane arrives as `Lane`).
            let idem = crate::idem_lane::IdemClient::remote();
            let worker = match hub.clone() {
                Some(hub) => {
                    assign.set_resources(hub.current().1.names());
                    assign.add_node(node, false);
                    let spec = crate::roles::services::ServicesSpec {
                        node,
                        world: ctx.world(),
                        cm: NodeId::new(ctx.spec.cm),
                        attestation_root: root,
                        hub,
                        clock,
                        authority: Some(crate::fence::bus_client(
                            b.bus.clone(),
                            NodeId::new(ctx.spec.cm),
                        )),
                        partitions: crate::roles::cm::SERVICE_PARTITIONS,
                        name: "services".to_owned(),
                        idem: Some(idem.clone()),
                    };
                    let h = tokio::runtime::Handle::current();
                    let (wbus, wstop, wstats) = (b.bus.clone(), stop.clone(), stats.clone());
                    let wassign = assign.clone();
                    let host = hook_host.take();
                    Some(
                        std::thread::Builder::new()
                            .name("services".into())
                            .spawn(move || {
                                let _g = h.enter();
                                // Linked cell workers may assert world resources and entity actors (TD5 interim).
                                let links = wbus.clone();
                                let _keep = h.spawn(async move {
                                    loop {
                                        for l in links.links() {
                                            if l.peer().has_role(vn_types::Role::CellWorker) {
                                                wassign.add_node(l.peer().node(), true);
                                            }
                                        }
                                        tokio::time::sleep(Duration::from_millis(250)).await;
                                    }
                                });
                                crate::roles::services::run_blocking(
                                    spec, wbus, wstop, wstats, host,
                                );
                            })?,
                    )
                }
                None => {
                    tracing::info!("services: the world has no resources; the node serves nothing");
                    None
                }
            };
            ctx.ready(node.get(), 0);
            // The control loop with descriptors: `auth`'s hook lane arrives as `Lane` (J3/J4, `crate::hook_lane`).
            while let Some((m, fds)) = next(&mut rx, &mut backlog).await {
                match common(Some(&b), m, fds) {
                    None => break,
                    Some(None) => {}
                    Some(Some((Msg::Reload { req, only }, _))) => {
                        spawn_reload(&ctx, hub.as_ref(), req, &only);
                    }
                    Some(Some((Msg::Lane { peer_kind, .. }, fds)))
                        if ChildKind::from_code(peer_kind) == Some(ChildKind::Store) =>
                    {
                        match fds
                            .into_iter()
                            .next()
                            .map(|fd| crate::lane::from_fd(fd, "services-idem"))
                        {
                            Some(Ok(lane)) => idem.attach(lane),
                            Some(Err(e)) => {
                                tracing::error!(error = %e, "services: idem lane reader not started")
                            }
                            None => {}
                        }
                    }
                    Some(Some((Msg::Lane { peer_kind, .. }, fds)))
                        if ChildKind::from_code(peer_kind) == Some(ChildKind::Auth) =>
                    {
                        match fds
                            .into_iter()
                            .next()
                            .map(|fd| crate::lane::from_fd(fd, "services-hooks"))
                        {
                            Some(Ok(lane)) => {
                                tokio::spawn(crate::hook_lane::serve(lane, script_hooks.clone()));
                            }
                            Some(Err(e)) => {
                                tracing::error!(error = %e, "services: hook lane reader not started");
                            }
                            None => {}
                        }
                    }
                    Some(Some(_)) => {}
                }
            }
            let _ = stop_tx.send(true);
            if let Some(w) = worker {
                let _ = tokio::task::spawn_blocking(move || w.join()).await;
            }
        }
        ChildKind::Plugins => run_plugins(&ctx, &mut rx, backlog, stop.clone()).await?,
        ChildKind::PluginWorker => anyhow::bail!("plugin workers do not run the child loop"),
        ChildKind::Host => {
            // Host agent child: wait for stop signal (network fabric driven via crate::hostagent).
            let _ = ctx.ctl.send(
                &Msg::Ready {
                    node: ctx.spec.node,
                    t0_ms: 0,
                    barriers: 0,
                    selftest_failed: 0,
                },
                &[],
            );
            let mut stop_rx = stop.clone();
            let _ = stop_rx.changed().await;
        }
        ChildKind::Egress => {
            // Live egress broker (ADR-0014 §D2; contracts P7/P8 SSRF-safe outbound HTTP & raw socket brokering).
            let _egress = crate::egress_child::EgressRuntime::new(
                vn_egress::BrokerConfig::default(),
                vn_egress::EgressPolicy::default(),
                vn_egress::CredentialStore::default(),
            )
            .map_err(|e| anyhow::anyhow!("egress broker init: {e}"))?;
            tracing::info!(
                node = ctx.spec.node,
                "egress: live vn-egress SSRF broker ready"
            );
            ctx.ready(ctx.spec.node, 0);
            control_loop(&ctx, None, &mut rx, backlog, |_| None).await;
        }
    }
    let _ = stop_tx.send(true);
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}

/// `plugins`: the plugin host (`crate::plugins`). Its workers are `plugin-N` children the supervisor starts on its
/// request ([`crate::plugins::SupervisorSpawner`]); the answers arrive on this child's control channel.
#[cfg(target_os = "linux")]
async fn run_plugins(
    ctx: &Ctx,
    rx: &mut CtlRx,
    mut backlog: Backlog,
    stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let node = NodeId::new(ctx.spec.node);
    let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("key: {e}"))?;
    // TD5: linked cell workers and services nodes may assert the world's resources (as the services node's view).
    let assign = Arc::new(crate::roles::services::ScriptAssignment::new());
    let views = AuthzViews {
        leases: Arc::new(MapMirror::new()),
        sessions: Arc::new(DenyAll),
        assignment: assign.clone(),
    };
    let (b, _seed) = enroll_bus(ctx, node, &key, views, rx, &mut backlog).await?;
    // ADR-0013 §D4: this child reads no resource file (no Landlock rule on `resources/`); the supervisor pushes the
    // resources' names and `plugin:` grants right after `Start` and after every reload it accepted.
    let pushed = Arc::new(crate::plugins::PushedGrants::default());
    first_grant_table(rx, &mut backlog, &pushed).await?;
    let grants = crate::plugins::Grantor::Pushed(pushed.clone());
    let root = crate::roles::parse_hex32(&ctx.spec.attestation_root)
        .ok_or_else(|| anyhow::anyhow!("plugins: no attestation root in the spec"))?;
    let groups = ctx
        .spec
        .plugins
        .groups()
        .into_iter()
        .map(|(g, _)| g)
        .collect();
    let spawner = Arc::new(crate::plugins::SupervisorSpawner::new(
        ctx.ctl.clone(),
        groups,
    ));
    let spec = crate::plugins::NodeSpec {
        node,
        world: ctx.world(),
        world_dir: ctx.world_dir.clone(),
        section: ctx.spec.plugins.clone(),
        attestation_root: root,
        grants: grants.clone(),
        spawner: spawner.clone(),
        authority: Some(crate::fence::bus_client(
            b.bus.clone(),
            NodeId::new(ctx.spec.cm),
        )),
    };
    tokio::spawn(crate::plugins::follow_script_nodes(
        b.bus.clone(),
        assign,
        grants,
        stop.clone(),
    ));
    let stats = Arc::new(crate::plugins::PluginsStats::default());
    // Its own stop: set when the control loop ends (the caller's stop is set only after this returns).
    let (stop_tx, nstop) = watch::channel(false);
    let bus = b.bus.clone();
    let serving = stats.clone();
    let mut serve = tokio::spawn(async move {
        let r = crate::plugins::serve(spec, bus, nstop, stats).await;
        if let Err(e) = &r {
            tracing::error!(error = %e, "plugins node failed: plugin calls are not served");
        }
        r
    });
    // W6code-25: ready only once `serve` loaded the API and started the host (its workers' spawns are answered by
    // the control loop meanwhile); a `serve` that ends ends this child, so a supervisor never counts a plugins
    // child that serves nothing as ready.
    let lp = async {
        while let Some((m, fds)) = next(rx, &mut backlog).await {
            match common(Some(&b), m, fds) {
                None => return,
                Some(None) => {}
                Some(Some((Msg::PluginGrants { generation, len }, fds))) => {
                    apply_grant_table(&pushed, generation, len, fds);
                }
                Some(Some((Msg::PluginSpawned { req, pid }, _))) => {
                    spawner.answer(req, Ok(pid));
                }
                Some(Some((Msg::Failed { req, message, .. }, _))) => {
                    spawner.answer(req, Err(String::from_utf8_lossy(&message).into_owned()));
                }
                Some(Some((Msg::PluginExited { pid }, _))) => spawner.exited(pid),
                Some(Some(_)) => {}
            }
        }
    };
    tokio::pin!(lp);
    let mut poll = tokio::time::interval(Duration::from_millis(20));
    let mut ready = false;
    let ended = loop {
        tokio::select! {
            () = &mut lp => break None,
            r = &mut serve => break Some(r),
            _ = poll.tick(), if !ready => {
                if serving.running.load(Ordering::Acquire) {
                    ready = true;
                    ctx.ready(node.get(), 0);
                }
            }
        }
    };
    if let Some(r) = ended {
        let why = match r {
            Ok(Ok(())) => "the plugins node stopped".to_owned(),
            Ok(Err(e)) => e.to_string(),
            Err(e) => format!("the plugins node task: {e}"),
        };
        anyhow::bail!("plugins: {why}");
    }
    let _ = stop_tx.send(true);
    // The host stops its workers (they also end with this process: end of their IPC stream).
    match tokio::time::timeout(Duration::from_secs(5), serve).await {
        Ok(_) => {}
        Err(_) => tracing::warn!("plugins node did not stop in 5 s"),
    }
    Ok(())
}

/// Applies a pushed grant table ([`Msg::PluginGrants`], one sealed memfd attached); a malformed one is logged and
/// ignored (the previous table stays: no grant is added by a table that does not decode).
#[cfg(target_os = "linux")]
fn apply_grant_table(
    pushed: &crate::plugins::PushedGrants,
    generation: u64,
    len: u32,
    fds: Vec<OwnedFd>,
) -> bool {
    let Some(fd) = fds.into_iter().next() else {
        tracing::error!(
            generation,
            "plugins: grant table without its descriptor; ignored"
        );
        return false;
    };
    match crate::plugins::read_grant_table(fd, len) {
        Ok(t) if t.generation != generation => {
            tracing::error!(
                generation,
                table = t.generation,
                "plugins: grant table generation mismatch; ignored"
            );
            false
        }
        Ok(t) => {
            let resources = t.resources.len();
            let applied = pushed.apply(t);
            tracing::info!(
                generation,
                resources,
                applied,
                "plugins: grant table received"
            );
            applied
        }
        Err(e) => {
            tracing::error!(generation, error = %e, "plugins: grant table refused; the previous one stays");
            false
        }
    }
}

/// Waits for the first grant table (the supervisor sends it right after `Start`, so it is usually in the backlog);
/// other messages stay queued in order. No table within 30 s fails the child (fail closed: no grants, no calls).
#[cfg(target_os = "linux")]
async fn first_grant_table(
    rx: &mut CtlRx,
    backlog: &mut Backlog,
    pushed: &crate::plugins::PushedGrants,
) -> anyhow::Result<()> {
    let mut keep: Backlog = Vec::new();
    let mut found = false;
    for (m, fds) in std::mem::take(backlog) {
        match m {
            Msg::PluginGrants { generation, len } if !found => {
                found = apply_grant_table(pushed, generation, len, fds);
            }
            other => keep.push((other, fds)),
        }
    }
    *backlog = keep;
    let deadline = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(deadline);
    while !found {
        tokio::select! {
            m = rx.recv() => match m {
                Some((Msg::PluginGrants { generation, len }, fds)) => {
                    found = apply_grant_table(pushed, generation, len, fds);
                }
                Some((Msg::Stop, _)) | None => anyhow::bail!("plugins: stopped before the grant table arrived"),
                Some(other) => backlog.push(other),
            },
            _ = &mut deadline => anyhow::bail!("plugins: no grant table from the supervisor within 30 s"),
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
async fn run_plugins(
    _ctx: &Ctx,
    _rx: &mut CtlRx,
    _backlog: Backlog,
    _stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    anyhow::bail!("native plugins run on Linux only")
}

fn script_stats(k: &crate::scripts::ScriptCounters) -> Msg {
    let g = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
    Msg::ScriptStats {
        joined: g(&k.joined),
        events_in: g(&k.events_in),
        events_refused: g(&k.events_refused),
        events_out: g(&k.events_out),
        events_dropped: g(&k.events_dropped),
        spawned: g(&k.spawned),
        component_writes: g(&k.component_writes),
        escalations: g(&k.escalations),
    }
}

fn tick_stats(w: &crate::roles::worker::WorkerStats) -> Msg {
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
        census_xor: w.census_xor.load(Ordering::Relaxed),
        census_sum: w.census_sum.load(Ordering::Relaxed),
        offering: w.offering.load(Ordering::Relaxed),
    }
}

/// `mgmt`: the management socket, with the supervisor's child table for `status` and the pid set it refuses as
/// peers (contracts §5.18 "no child identity"; T4code-19, T4secu-10).
async fn run_mgmt(
    ctx: &Ctx,
    clock: Option<vn_cell_worker::driver::TickClock>,
    rx: &mut CtlRx,
    mut backlog: Backlog,
    stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let node = NodeId::new(ctx.spec.node);
    let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("mgmt key: {e}"))?;
    let mirror = Arc::new(MapMirror::new());
    let views = AuthzViews {
        leases: mirror.clone(),
        sessions: Arc::new(DenyAll),
        assignment: Arc::new(DenyAll),
    };
    let (bus_handle, _) = enroll_bus(ctx, node, &key, views, rx, &mut backlog).await?;
    if let Some(mut inbox) = bus_handle.bus.take_inbox() {
        let m = mirror.clone();
        let b = bus_handle.bus.clone();
        let mut stop_inbox = stop.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_inbox.changed() => if *stop_inbox.borrow() { break; },
                    maybe = inbox.recv() => {
                        let Some(inbound) = maybe else { break; };
                        match &inbound.message {
                            vn_bus::BusMessage::PartitionMapDelta(d) => {
                                if m.apply(d).is_ok() {
                                    b.lease_view_changed();
                                }
                            }
                            vn_bus::BusMessage::LayerTableDelta(ld) => {
                                tracing::info!(
                                    version = ld.version,
                                    groups = ld.groups.len(),
                                    "mgmt observed live LayerTableDelta"
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
        });
    }
    let table = crate::roles::mgmt::ChildTable::default();
    // The gateway's bound sessions, relayed by the supervisor (W3code-10).
    let load = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let children = table.clone();
    // `reload` goes to the supervisor, which asks every child running resources (edge, sim-N) and answers once
    // they all did (or the wait ended).
    let reloads: ReloadWaiters = Arc::new(std::sync::Mutex::new((1, HashMap::new())));
    let reload: crate::roles::mgmt::Reloader = {
        let reloads = reloads.clone();
        let sender = ctx.ctl.clone();
        Arc::new(move |only| {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let req = {
                let mut g = reloads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if g.1.len() >= MAX_RELOAD_WAITERS {
                    None
                } else {
                    let req = g.0;
                    g.0 = g.0.wrapping_add(1).max(1);
                    g.1.insert(req, tx);
                    Some(req)
                }
            };
            let only = only
                .map(|r| r.as_str().as_bytes().to_vec())
                .unwrap_or_default();
            let sent = req.map(|req| sender.send(&Msg::ReloadRequest { req, only }, &[]));
            let reloads = reloads.clone();
            Box::pin(async move {
                let Some(req) = req else {
                    return Err("too many reloads in flight".to_owned());
                };
                if let Some(Err(e)) = sent {
                    reloads
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .1
                        .remove(&req);
                    return Err(format!("supervisor unreachable: {e}"));
                }
                match tokio::time::timeout(crate::scripts::RELOAD_WAIT + Duration::from_secs(5), rx)
                    .await
                {
                    Ok(Ok(json)) => {
                        serde_json::from_slice::<vn_mgmt::backend::ReloadOutcome>(&json)
                            .map_err(|e| format!("bad reload answer: {e}"))
                    }
                    _ => {
                        reloads
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .1
                            .remove(&req);
                        Err("no reload answer from the supervisor".to_owned())
                    }
                }
            })
        })
    };
    // `backup` goes to the supervisor, which takes the cell manager's image and has the store cut and write.
    let backups: ReloadWaiters = Arc::new(std::sync::Mutex::new((1, HashMap::new())));
    let backup: crate::roles::mgmt::Backuper = {
        let backups = backups.clone();
        let sender = ctx.ctl.clone();
        Arc::new(move |req_args| {
            use vn_mgmt::backend::BackendError;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let req = {
                let mut g = backups
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if g.1.len() >= MAX_BACKUP_WAITERS {
                    None
                } else {
                    let req = g.0;
                    g.0 = g.0.wrapping_add(1).max(1);
                    g.1.insert(req, tx);
                    Some(req)
                }
            };
            let body = serde_json::to_vec(&req_args).unwrap_or_default();
            let sent = req.map(|req| {
                sender.send(
                    &Msg::Backup {
                        req,
                        step: crate::control::BACKUP_REQUEST,
                        body,
                    },
                    &[],
                )
            });
            let backups = backups.clone();
            Box::pin(async move {
                let Some(req) = req else {
                    return Err(BackendError::Unavailable(
                        "a backup is already running".into(),
                    ));
                };
                let forget = || {
                    backups
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .1
                        .remove(&req);
                };
                if let Some(Err(e)) = sent {
                    forget();
                    return Err(BackendError::Unavailable(format!(
                        "supervisor unreachable: {e}"
                    )));
                }
                match tokio::time::timeout(Duration::from_secs(28), rx).await {
                    Ok(Ok(bytes)) => match crate::backup::Reply::from_bytes(&bytes) {
                        Some(crate::backup::Reply {
                            outcome: Some(o), ..
                        }) => Ok(o),
                        Some(r) => Err(BackendError::Unavailable(format!(
                            "backup failed: {}",
                            r.error.unwrap_or_default()
                        ))),
                        None => Err(BackendError::Unavailable("bad backup answer".into())),
                    },
                    _ => {
                        forget();
                        Err(BackendError::Unavailable(
                            "no backup answer from the supervisor".into(),
                        ))
                    }
                }
            })
        })
    };
    // `kick` (W6code-24) goes to the supervisor, which asks `auth` and relays its answer.
    let kicks: ReloadWaiters = Arc::new(std::sync::Mutex::new((1, HashMap::new())));
    let kick: crate::roles::mgmt::Kicker = {
        let kicks = kicks.clone();
        let sender = ctx.ctl.clone();
        Arc::new(move |session| {
            use vn_mgmt::backend::BackendError;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let req = {
                let mut g = kicks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if g.1.len() >= MAX_RELOAD_WAITERS {
                    None
                } else {
                    let req = g.0;
                    g.0 = g.0.wrapping_add(1).max(1);
                    g.1.insert(req, tx);
                    Some(req)
                }
            };
            let sent = req.map(|req| {
                sender.send(
                    &Msg::Kick {
                        req,
                        session: session.get(),
                    },
                    &[],
                )
            });
            let kicks = kicks.clone();
            Box::pin(async move {
                let Some(req) = req else {
                    return Err(BackendError::Unavailable("too many kicks in flight".into()));
                };
                let forget = || {
                    kicks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .1
                        .remove(&req);
                };
                if let Some(Err(e)) = sent {
                    forget();
                    return Err(BackendError::Unavailable(format!(
                        "supervisor unreachable: {e}"
                    )));
                }
                match tokio::time::timeout(Duration::from_secs(10), rx).await {
                    Ok(Ok(b)) => match b.first().copied() {
                        Some(crate::control::KICK_DONE) => Ok(true),
                        Some(crate::control::KICK_NOT_FOUND) => Ok(false),
                        _ => Err(BackendError::Unavailable("auth".into())),
                    },
                    _ => {
                        forget();
                        Err(BackendError::Unavailable(
                            "no kick answer from the supervisor".into(),
                        ))
                    }
                }
            })
        })
    };
    // Pin the genuine world root CA certificate's SubjectPublicKeyInfo SHA-256 (ADR-0014 §D3).
    let root_spki = vn_ca::host_enroll::cert_spki_sha256(&bus_handle.root_der)
        .map_err(|e| anyhow::anyhow!("mgmt: root CA SPKI pin: {e}"))?;
    let revoke_bus = bus_handle.bus.clone();
    let cluster = Arc::new(
        crate::roles::cluster_mgmt::ClusterAdminState::new(ctx.world(), root_spki, ctx.spec.cm)
            .with_on_revoke(Arc::new(move |nodes| {
                revoke_bus.deny_nodes(nodes.iter().map(|n| NodeId::new(*n)));
            })),
    );
    if let Ok(pk) = <[u8; 32]>::try_from(key.public_key_raw())
        && let Ok(host_id) = vn_ca::host_enroll::derive_host_id(ctx.world(), &pk)
    {
        let _ = cluster.register_ca_host(host_id, node, pk, "local");
    }
    let backend = Arc::new(crate::roles::mgmt::LocalBackend::new(
        crate::roles::mgmt::LocalView {
            world: ctx.world(),
            profile: crate::config::Profile::parse(&ctx.spec.profile)
                .unwrap_or(crate::config::Profile::Production),
            public: ctx.spec.public,
            started: std::time::Instant::now(),
            clock,
            load: Some(load.clone()),
            backup: Some(backup),
            auth: None,
            workers: Vec::new(),
            edge: None,
            map: Some(mirror),
            children: Arc::new(move || children.statuses()),
            capacity: 10_000,
            reload: Some(reload),
            kick: Some(kick),
            cluster: Some(cluster),
        },
    ));
    let mgmt_sock_path = vn_mgmt::server::default_socket_path(&ctx.world_dir);
    let mgmt_dir = mgmt_sock_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let mgmt_http_listener = ctx
        .mgmt_http_listener
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(listener) = mgmt_http_listener
        && let Err(e) = crate::roles::mgmt::spawn_http_on_listener(
            ctx.world(),
            listener,
            Some(&mgmt_dir.join("http-audit.jsonl")),
            backend.clone(),
            stop.clone(),
        )
    {
        tracing::warn!(error = %e, "mgmt: optional pre-bound HTTP/SSE listener did not start");
    }
    crate::list_heartbeat::ListPublisher::spawn_if_configured(
        &ctx.world_dir,
        ctx.world(),
        mgmt_dir.join("world-descriptor.json"),
        backend.clone(),
        stop.clone(),
    );
    crate::roles::mgmt::spawn(mgmt_sock_path, backend, Arc::new(table.clone()), stop)?;
    ctx.ready(node.get(), 0);
    control_loop(ctx, Some(&bus_handle), rx, backlog, |m| {
        match m {
            Msg::Children(rows) => table.replace(&rows),
            Msg::Load { sessions } => {
                load.store(u64::from(sessions), std::sync::atomic::Ordering::Relaxed)
            }
            Msg::Backup {
                req,
                step: crate::control::BACKUP_RESULT,
                body,
            } => {
                let w = backups
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .1
                    .remove(&req);
                if let Some(tx) = w {
                    let _ = tx.send(body);
                }
            }
            Msg::ReloadResult { req, outcome } => {
                let w = reloads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .1
                    .remove(&req);
                if let Some(tx) = w {
                    let _ = tx.send(outcome);
                }
            }
            Msg::KickResult { req, outcome } => {
                let w = kicks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .1
                    .remove(&req);
                if let Some(tx) = w {
                    let _ = tx.send(vec![outcome]);
                }
            }
            _ => {}
        }
        None
    })
    .await;
    Ok(())
}

/// Reloads waiting for the supervisor's answer: (next request id, waiters).
type ReloadWaiters =
    Arc<std::sync::Mutex<(u32, HashMap<u32, tokio::sync::oneshot::Sender<Vec<u8>>>)>>;
/// Most `reload`s in flight at once `[INVENTED]`.
const MAX_RELOAD_WAITERS: usize = 8;
/// Most `backup`s waiting at once `[INVENTED]` (the supervisor runs at most two).
const MAX_BACKUP_WAITERS: usize = 2;

/// The commands the cm's bus endpoint task receives, in order.
enum CmCmd {
    Serve(NodeId),
    Exited(NodeId, u8, Option<OwnedFd>),
}

/// `cm`: the consensus log and its NodeId allocation from the start; the bus endpoint once the store is linked.
async fn run_cm(
    ctx: &Ctx,
    world: Arc<World>,
    rx: &mut CtlRx,
    mut backlog: Backlog,
    stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let key = vn_ca::NodeKey::generate().map_err(|e| anyhow::anyhow!("key: {e}"))?;
    let seed = *key
        .ed25519_seed()
        .map_err(|e| anyhow::anyhow!("seed: {e}"))?;
    let secrets = crate::roles::secrets(&ctx.world_dir)?;
    let tag = crate::roles::key32(&secrets, "cm", "tag.key")?;
    let data = ctx.world_dir.join("data");
    // W3code-1 / ADR-0012 F2: the running children's epoch (the supervisor's hand-back in `t0_ms`) is adopted inside
    // `open`, before anything is logged at a tick; `Ready` publishes the timeline to every child started later.
    let cmgr = crate::clock::open_cm(ctx.world(), &data, tag, &seed, 16, ctx.spec.t0_ms)
        .await
        .map_err(|e| anyhow::anyhow!("cell manager: {e}"))?;
    let epoch = crate::clock::cm_epoch(&cmgr)?;
    crate::roles::cm::define_world(&cmgr, &world)
        .await
        .map_err(|e| anyhow::anyhow!("cells: {e}"))?;
    let node = cmgr
        .enroll_node(ChildKind::Cm.roles())
        .await
        .map_err(|e| anyhow::anyhow!("enroll: {e}"))?;
    // TD5 for the P4 lease calls (`LeaseMutate`/`LeaseLookup` name a resource the sender must host): every script
    // child this cell manager enrolls hosts every world resource (each loads all of them).
    let script_nodes = Arc::new(crate::roles::services::ScriptAssignment::new());
    script_nodes.set_any_resource(true);
    let views = AuthzViews {
        leases: Arc::new(cmgr.lease_view()),
        sessions: Arc::new(DenyAll),
        assignment: script_nodes.clone(),
    };
    let (b, _) = enroll_bus(ctx, node, &key, views, rx, &mut backlog).await?;
    ctx.ready(node.get(), epoch);
    let (cmd_tx, cmd_rx) = mpsc::channel::<CmCmd>(1024);
    tokio::spawn(cm_service(
        cmgr.clone(),
        b.bus.clone(),
        ctx.ctl.clone(),
        cmd_rx,
        stop,
    ));
    while let Some((m, fds)) = next(rx, &mut backlog).await {
        match common(Some(&b), m, fds) {
            None => break,
            Some(None) => {}
            Some(Some((Msg::AllocNode { req, kind }, _))) => {
                let reply = match ChildKind::from_code(kind) {
                    Some(k) => match cmgr.enroll_node(k.roles()).await {
                        Ok(n) => {
                            if matches!(k, ChildKind::Sim | ChildKind::Services) {
                                script_nodes.add_node(n, k == ChildKind::Sim);
                            }
                            Msg::NodeAllocated { req, node: n.get() }
                        }
                        Err(e) => Msg::Failed {
                            req,
                            code: 1,
                            message: e.to_string().into_bytes(),
                        },
                    },
                    None => Msg::Failed {
                        req,
                        code: 2,
                        message: b"unknown child kind".to_vec(),
                    },
                };
                ctx.send(&reply);
            }
            Some(Some((Msg::Serve { store }, _))) => {
                let _ = cmd_tx.try_send(CmCmd::Serve(NodeId::new(store)));
            }
            Some(Some((Msg::ChildExited { node, kind }, fds))) => {
                if cmd_tx
                    .try_send(CmCmd::Exited(
                        NodeId::new(node),
                        kind,
                        fds.into_iter().next(),
                    ))
                    .is_err()
                {
                    tracing::error!(node, "cm: exit queue full; exit not recorded");
                }
            }
            Some(Some((
                Msg::Backup {
                    req,
                    step: crate::control::BACKUP_CM_IMAGE,
                    ..
                },
                _,
            ))) => {
                // `vn admin backup` (child layout): this cell manager's part, through the supervisor to the store.
                let reply = match crate::backup::cm_part(&cmgr)
                    .map_err(|e| e.to_string())
                    .and_then(|p| crate::backup::encode_cm_part(&p))
                {
                    Ok(body) => Msg::Backup {
                        req,
                        step: crate::control::BACKUP_CM_PART,
                        body,
                    },
                    Err(e) => Msg::Backup {
                        req,
                        step: crate::control::BACKUP_FAILED,
                        body: e.into_bytes(),
                    },
                };
                ctx.send(&reply);
            }
            Some(Some(_)) => {}
        }
    }
    Ok(())
}

/// The cm's bus endpoint: waits for `Serve`, then for the store's link, runs `CmBus`, and applies exits in order.
async fn cm_service(
    cmgr: Arc<vn_cell_manager::manager::CellManager>,
    bus: Bus,
    ctl: Sender,
    mut cmds: mpsc::Receiver<CmCmd>,
    stop: watch::Receiver<bool>,
) {
    let mut early: Vec<CmCmd> = Vec::new();
    let store = loop {
        match cmds.recv().await {
            Some(CmCmd::Serve(s)) => break s,
            Some(other) => early.push(other),
            None => return,
        }
    };
    // No sweep without the store's batches (T4code-1, T4code-5): the endpoint starts once the store is linked.
    // Never "serve anyway": without the link every sweep would decide without the store's batches and drop the
    // fenced Cells' entities. The supervisor's `Serve` deadline turns a store that never links into a retried restart.
    let t = std::time::Instant::now();
    let mut warned = false;
    while bus.link_to(store).is_none() {
        if *stop.borrow() {
            return;
        }
        if !warned && t.elapsed() > Duration::from_secs(10) {
            tracing::error!(%store, "cm: the store's bus link is not up after 10 s; not serving without it");
            warned = true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let cmbus: Arc<CmBus> = crate::roles::cm::run(cmgr.clone(), bus, store, stop).await;
    tracing::info!(%store, wait_ms = t.elapsed().as_millis() as u64, "cm: bus endpoint running");
    let _ = ctl.send(&Msg::Serving, &[]);
    for c in early {
        on_cm_cmd(&cmgr, &cmbus, &ctl, c).await;
    }
    while let Some(c) = cmds.recv().await {
        on_cm_cmd(&cmgr, &cmbus, &ctl, c).await;
    }
}

async fn on_cm_cmd(
    cmgr: &vn_cell_manager::manager::CellManager,
    cmbus: &Arc<CmBus>,
    ctl: &Sender,
    c: CmCmd,
) {
    let CmCmd::Exited(node, kind, ring) = c else {
        return;
    };
    // I3/Q5: read the dead child's ring before its leases are fenced; accept only its own Cells.
    if let Some(fd) = ring.filter(|_| ChildKind::from_code(kind).is_some_and(ChildKind::has_ring)) {
        match crate::ring::read_image(fd) {
            Ok(img) => {
                let recs = crate::ring::decode(&img);
                match crate::ring::attribution(&recs) {
                    Some(a) => {
                        let held = |cell: vn_types::CellId| {
                            cmgr.read(|s| {
                                s.cells().find(|(c, _)| **c == cell).and_then(|(_, l)| {
                                    l.state.is_held().then_some(l.holder).flatten()
                                })
                            })
                        };
                        match crate::ring::accept_attribution(&a, node, held) {
                            Some((session, entity, cell)) => {
                                tracing::warn!(target: "security", r#type = "flt.child_abort", action = "quarantine", %node, session = %session, entity = %entity, %cell, records = recs.len(), "crash ring: abort attributed (Q5 checked)");
                                let _ = ctl.send(
                                    &Msg::Attributed {
                                        node: node.get(),
                                        session: session.get(),
                                        entity: entity.get(),
                                        cell: cell.get(),
                                    },
                                    &[],
                                );
                            }
                            None => {
                                tracing::warn!(target: "security", r#type = "flt.ring_refused", action = "none", %node, session = a.session, cell = a.cell, "crash ring names a Cell the child did not hold: nobody quarantined (Q5)");
                            }
                        }
                    }
                    None => {
                        tracing::info!(%node, records = recs.len(), "crash ring: fault outside attributed input (unattributed, Q3)")
                    }
                }
            }
            Err(e) => tracing::warn!(%node, error = %e, "crash ring not readable"),
        }
    }
    if let Err(e) = cmbus.on_child_exit(node).await {
        tracing::warn!(%node, error = %e, "child exit not recorded");
    }
}

/// The issuance log of the world's `ca` (`[INVENTED]` name): one hash chain across `ca` restarts (W3code-9). Logs of
/// earlier versions (`issuance-<start ms>.jsonl`, one chain per start) are left as they are.
fn issuance_log_path(ctx: &Ctx) -> PathBuf {
    ctx.world_dir
        .join("secrets")
        .join("ca")
        .join("issuance.jsonl")
}

/// The issuance chain's anchor next to the log (W6code-22, `[INVENTED]` name): the genesis record's hash and the
/// highest sequence number a `ca` start or issuance saw. A log that is missing, shorter, or of another chain while the
/// anchor exists is refused instead of silently starting a new chain.
const ISSUANCE_ANCHOR: &str = "issuance.anchor";

/// [`ISSUANCE_ANCHOR`]'s content.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuanceAnchor {
    v: u32,
    genesis: String,
    seq: u64,
}

fn read_anchor(log: &std::path::Path) -> anyhow::Result<Option<IssuanceAnchor>> {
    let p = log.with_file_name(ISSUANCE_ANCHOR);
    match std::fs::read(&p) {
        Ok(b) if b.len() <= 4096 => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("{}: {e}", p.display())),
        Ok(_) => Err(anyhow::anyhow!("{}: too large", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow::anyhow!("{}: {e}", p.display())),
    }
}

/// Records the chain's genesis and its highest sequence number seen (never lowered).
fn write_anchor(log: &std::path::Path, genesis: &str, seq: u64) -> std::io::Result<()> {
    let seq = match read_anchor(log) {
        Ok(Some(a)) if a.genesis == genesis => a.seq.max(seq),
        _ => seq,
    };
    let text = serde_json::to_string(&IssuanceAnchor {
        v: 1,
        genesis: genesis.to_owned(),
        seq,
    })
    .map_err(std::io::Error::other)?;
    crate::roles::auth::write_text_0600(&log.with_file_name(ISSUANCE_ANCHOR), &text)
}

/// The genesis record's hash of a verified log's first line.
fn genesis_hash(first: &str) -> Option<String> {
    serde_json::from_str::<vn_ca::log::LogRecord>(first)
        .ok()
        .map(|r| r.hash)
}

/// Reads the durable issuance log, drops a torn final line (a write `fsync` never acknowledged, so nothing was
/// issued for it) and verifies the whole chain from its genesis record. Fails closed: a log that does not verify
/// stops the `ca`, so enrollment stops instead of continuing an unprovable chain. W6code-22: so does a log that is
/// missing (or empty), shorter than, or another chain than its [`ISSUANCE_ANCHOR`] records (`log.chain_broken`); the
/// operator restores the log, or removes the anchor to start a new chain on purpose.
fn issuance_resume_point(path: &std::path::Path) -> anyhow::Result<Option<vn_ca::log::LogRecord>> {
    let anchor = read_anchor(path)?;
    let broken = |why: &str| -> anyhow::Error {
        tracing::error!(target: "vn::security", r#type = "log.chain_broken", action = "refuse", rule = "W3code-9", log = %path.display(), detail = why, "ca: the issuance log does not match its anchor");
        anyhow::anyhow!(
            "issuance log {}: {why}. Restore the log from a backup of secrets/ca/, or remove secrets/ca/{ISSUANCE_ANCHOR} \
             to start a new chain (the old chain's evidence is then lost)",
            path.display()
        )
    };
    let text = match std::fs::read(path) {
        Ok(b) => String::from_utf8(b)
            .map_err(|_| anyhow::anyhow!("issuance log {} is not UTF-8", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(anyhow::anyhow!("issuance log {}: {e}", path.display())),
    };
    let (lines, complete) = vn_ca::log::complete_lines(&text);
    let last = vn_ca::log::last_verified(lines.iter().copied())
        .map_err(|e| anyhow::anyhow!("issuance log {} does not verify: {e}", path.display()))?;
    match (&anchor, lines.first()) {
        (Some(a), None) => {
            return Err(broken(&format!(
                "missing or empty, but its anchor records a chain up to record {}",
                a.seq
            )));
        }
        (Some(a), Some(first)) => {
            if genesis_hash(first).as_deref() != Some(a.genesis.as_str()) {
                return Err(broken("another chain than its anchor records"));
            }
            if last.as_ref().is_none_or(|l| l.seq < a.seq) {
                return Err(broken(&format!(
                    "shorter than its anchor records (record {} was seen)",
                    a.seq
                )));
            }
        }
        (None, None) => {
            tracing::info!(log = %path.display(), "ca: no issuance log yet: a new chain starts");
        }
        (None, Some(_)) => {}
    }
    if complete < text.len() {
        tracing::warn!(log = %path.display(), dropped = text.len() - complete, "issuance log: torn final line dropped");
        let f = std::fs::OpenOptions::new().write(true).open(path)?;
        f.set_len(u64::try_from(complete).unwrap_or(u64::MAX))?;
        f.sync_all()?;
    }
    if let (Some(first), Some(l)) = (lines.first().and_then(|f| genesis_hash(f)), &last) {
        write_anchor(path, &first, l.seq).map_err(|e| anyhow::anyhow!("{ISSUANCE_ANCHOR}: {e}"))?;
    }
    Ok(last)
}

/// After an issuance: the anchor follows the chain to `last_seq` (the chain's first record creates it).
fn anchor_after_issue(path: &std::path::Path, last_seq: u64) {
    let first = std::fs::File::open(path).ok().and_then(|f| {
        use std::io::{BufRead, Read};
        let mut line = String::new();
        std::io::BufReader::new(f.take(64 * 1024))
            .read_line(&mut line)
            .ok()?;
        Some(line)
    });
    let Some(genesis) = first.as_deref().map(str::trim_end).and_then(genesis_hash) else {
        return;
    };
    if let Err(e) = write_anchor(path, &genesis, last_seq) {
        tracing::warn!(error = %e, "ca: issuance anchor not updated");
    }
}

async fn run_ca(ctx: &Ctx, rx: &mut CtlRx) -> anyhow::Result<()> {
    let world = ctx.world();
    let secrets = crate::roles::secrets(&ctx.world_dir)?;
    let ca_dir = ctx.world_dir.join("secrets").join("ca");
    if !ca_dir.join("intermediate.key.pem").exists() {
        if ctx.spec.profile != "dev" {
            anyhow::bail!("secrets/ca/ has no intermediate: run `vn world init`");
        }
        // A dev world without `vn world init`: create its CA once and keep it, so a restarted ca (or world) issues
        // under the root every running child trusts. The root key is not kept (dev only).
        let _root = vn_ca::Ca::init_world(world, &secrets, wall())
            .map_err(|e| anyhow::anyhow!("dev CA: {e}"))?;
        tracing::warn!(
            "dev world without `vn world init`: CA created in secrets/ca (root key discarded)"
        );
    }
    let log = issuance_log_path(ctx);
    let last = issuance_resume_point(&log)?;
    let sink = vn_ca::log::FileSink::open(&log)
        .map_err(|e| anyhow::anyhow!("issuance log {}: {e}", log.display()))?;
    let mut ca = vn_ca::Ca::load_resuming(
        world,
        &secrets,
        vn_ca::CaPolicy::default(),
        Box::new(sink),
        last.as_ref(),
    )
    .map_err(|e| anyhow::anyhow!("ca: {e}"))?;
    tracing::info!(log = %log.display(), next_seq = ca.log().next_seq(), "ca: issuance log (append-only, fsync per record, one chain across restarts)");
    ctx.ready(0, 0);
    let mut prune = tokio::time::interval(Duration::from_secs(60));
    prune.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            m = rx.recv() => {
                let Some((m, _)) = m else { break };
                match m {
                    Msg::Stop => break,
                    Msg::Issue { req, node, kind, csr } => {
                        let reply = match issue(&mut ca, req, node, kind, csr) {
                            Ok(m) => {
                                anchor_after_issue(&log, ca.log().next_seq().saturating_sub(1));
                                m
                            }
                            Err(e) => Msg::Failed {
                                req,
                                code: 2,
                                message: e.into_bytes(),
                            },
                        };
                        ctx.send(&reply);
                    }
                    Msg::Renew {
                        req,
                        node,
                        presented,
                        csr,
                    } => {
                        let reply = match renew(&mut ca, req, node, presented, csr) {
                            Ok(m) => {
                                anchor_after_issue(&log, ca.log().next_seq().saturating_sub(1));
                                m
                            }
                            Err(e) => Msg::Failed {
                                req,
                                code: 2,
                                message: e.into_bytes(),
                            },
                        };
                        ctx.send(&reply);
                    }
                    Msg::ChildExited { node, .. } => {
                        if let Err(e) = ca.on_child_exit(NodeId::new(node), wall()) {
                            tracing::warn!(node, error = %e, "ca: child exit");
                        }
                    }
                    _ => {}
                }
            }
            _ = prune.tick() => ca.prune(wall()),
        }
    }
    Ok(())
}

fn issue(ca: &mut vn_ca::Ca, req: u32, node: u32, kind: u8, csr: Vec<u8>) -> Result<Msg, String> {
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
        req,
        chain,
        root: ca.trust_bundle().root_der().to_vec(),
    })
}

fn renew(
    ca: &mut vn_ca::Ca,
    req: u32,
    node: u32,
    presented: Vec<u8>,
    csr: Vec<u8>,
) -> Result<Msg, String> {
    let cert = ca
        .renew(&presented, &csr, wall())
        .map_err(|e| e.to_string())?;
    if cert.identity.node() != NodeId::new(node) {
        return Err(format!(
            "presented certificate belongs to {}, not {node}",
            cert.identity.node()
        ));
    }
    let mut chain = vec![cert.der];
    chain.extend(cert.chain);
    Ok(Msg::Issued {
        req,
        chain,
        root: ca.trust_bundle().root_der().to_vec(),
    })
}

async fn run_edge(
    ctx: &Ctx,
    world: Arc<World>,
    rx: &mut CtlRx,
    mut backlog: Backlog,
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
    let (b, _) = enroll_bus(ctx, node, &key, views, rx, &mut backlog).await?;
    let bind: std::net::SocketAddr = ctx
        .spec
        .edge_bind
        .parse()
        .map_err(|e| anyhow::anyhow!("edge bind: {e}"))?;
    // Dev tokens: a per-boot key written where local bots read it; otherwise a key nobody holds (no /join in M1).
    let token_key: [u8; 32] = rand::random();
    let key_path = ctx.world_dir.join("run").join("dev").join("token.key");
    if ctx.spec.dev_tokens {
        crate::dev::write_token_key(&key_path, &token_key)?;
    }
    let counters = Arc::new(crate::edge::EdgeCounters::default());
    // M2: the declared client events and, in the dev profile, the client bundles on this child's assets origin.
    let hub = open_resources(ctx);
    let listener = ctx
        .assets_listener
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let assets = match (&hub, listener) {
        (Some(h), Some(listener)) => {
            // A per-boot manifest key: this child cannot read `secrets/assets/` (its trust files are rewritten).
            let seed: [u8; 32] = rand::random();
            match crate::assets::AssetsOrigin::start(
                &ctx.world_dir,
                &ctx.world_dir.join("run"),
                listener,
                &seed,
                stop.clone(),
            )
            .await
            {
                Ok(a) => {
                    let p = a.clone();
                    if let Err(e) = h.set_publisher(Box::new(move |res| p.publish(res))) {
                        tracing::error!(error = %e, "client bundles not published");
                    }
                    Some(a)
                }
                Err(e) => {
                    tracing::warn!(error = %e, "assets origin not available: clients get no resource list");
                    None
                }
            }
        }
        _ => None,
    };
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
        scripts: hub.as_ref().map(|h| h.edge()),
        // `/join` tokens: `auth` sends its connect-token keys on the lane before the transport starts.
        recover_token_mac: false,
        wait_join_keys: ctx.spec.front.is_some(),
    };
    let (lanes_tx, lanes_rx) = mpsc::channel::<crate::lane::Lane>(4);
    let mut lanes_rx = Some(lanes_rx);
    let mut serve = |sock: std::net::UdpSocket| {
        let (spec, bus, mirror, counters, stop) = (
            spec.clone(),
            b.bus.clone(),
            mirror.clone(),
            counters.clone(),
            stop.clone(),
        );
        let Some(lanes) = lanes_rx.take() else {
            return;
        };
        tokio::spawn(async move {
            if let Err(e) = crate::edge::run(spec, bus, mirror, sock, counters, lanes, stop).await {
                tracing::error!(error = %e, "edge failed");
            }
        });
    };
    let mut listening = false;
    if !ctx.spec.public {
        // Loopback: bound before ready, so "every child ready" means a listener exists (T4code-18).
        let sock = match crate::edge::bind_udp(bind) {
            Ok(s) => s,
            Err(e) => {
                ctx.send(&Msg::Listening { ok: false });
                anyhow::bail!("edge bind {bind}: {e}");
            }
        };
        ctx.send(&Msg::Listening { ok: true });
        serve(sock);
        listening = true;
    }
    ctx.ready(node.get(), 0);
    {
        // W3code-10: the bound sessions for `vn admin status` (the supervisor relays them to `mgmt`).
        let (sender, counters, mut stop) = (ctx.ctl.clone(), counters.clone(), stop.clone());
        tokio::spawn(async move {
            let mut every = tokio::time::interval(Duration::from_secs(1));
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = every.tick() => {
                        let sessions = counters.sessions.load(std::sync::atomic::Ordering::Relaxed);
                        let m = Msg::Load { sessions: u32::try_from(sessions).unwrap_or(u32::MAX) };
                        if sender.send(&m, &[]).is_err() {
                            break;
                        }
                    }
                    _ = stop.changed() => break,
                }
            }
        });
    }
    let mut result = Ok(());
    while let Some((m, fds)) = next(rx, &mut backlog).await {
        match common(Some(&b), m, fds) {
            None => break,
            Some(None) => {}
            Some(Some((Msg::GoPublic, _))) if !listening => {
                // TD4: a public listener opens only after the supervisor says every self-test passed.
                match crate::edge::bind_udp(bind) {
                    Ok(sock) => {
                        ctx.send(&Msg::Listening { ok: true });
                        serve(sock);
                        listening = true;
                    }
                    Err(e) => {
                        tracing::error!(%bind, error = %e, "edge bind failed");
                        ctx.send(&Msg::Listening { ok: false });
                        result = Err(anyhow::anyhow!("edge bind {bind}: {e}"));
                        break;
                    }
                }
            }
            Some(Some((Msg::Reload { req, only }, _))) => {
                spawn_reload(ctx, hub.as_ref(), req, &only);
            }
            Some(Some((Msg::Lane { peer_kind, .. }, fds)))
                if peer_kind == ChildKind::Auth.code() =>
            {
                if let Some(fd) = fds.into_iter().next() {
                    match crate::lane::from_fd(fd, "edge-auth") {
                        Ok(l) => {
                            if lanes_tx.try_send(l).is_err() {
                                tracing::error!("edge: lane queue full; lane dropped");
                            }
                        }
                        Err(e) => tracing::error!(error = %e, "edge: lane reader not started"),
                    }
                }
            }
            Some(Some(_)) => {}
        }
    }
    if ctx.spec.dev_tokens {
        crate::dev::remove_token_key(&key_path, &token_key);
    }
    if let Some(a) = &assets {
        a.remove_files();
    }
    result
}

#[cfg(test)]
mod issuance_tests {
    use super::*;
    use vn_ca::log::{FileSink, IssuanceLog, LogEvent};

    fn append(
        log: &std::path::Path,
        n: u64,
        last: Option<&vn_ca::log::LogRecord>,
        base: u64,
    ) -> vn_ca::log::LogRecord {
        let sink = Box::new(FileSink::open(log).unwrap());
        let world = WorldId::new(7);
        let mut l = match last {
            Some(r) => IssuanceLog::resume(world, sink, r).unwrap(),
            None => IssuanceLog::new(world, sink),
        };
        let mut rec = None;
        for i in 0..n {
            rec = Some(
                l.append(
                    UnixMillis::new(base + i),
                    LogEvent::Revoked {
                        node: u32::try_from(i).unwrap(),
                        reason: "child-exit".into(),
                        horizon: 0,
                    },
                )
                .unwrap(),
            );
        }
        rec.unwrap()
    }

    /// W6code-22 regression: a missing issuance log used to start a new chain silently (`NotFound => Ok(None)`).
    /// Once a chain exists, a missing, shortened or replaced log stops the `ca`; removing the anchor on purpose
    /// starts a new chain.
    #[test]
    fn a_missing_shortened_or_replaced_issuance_log_is_refused_once_a_chain_exists() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("issuance.jsonl");
        assert!(
            issuance_resume_point(&log).unwrap().is_none(),
            "a world's first chain"
        );
        let last = append(&log, 3, None, 1_000);
        anchor_after_issue(&log, last.seq);
        assert_eq!(issuance_resume_point(&log).unwrap(), Some(last.clone()));
        // Continued across a restart: still fine, the anchor follows.
        let last = append(&log, 2, Some(&last), 2_000);
        assert_eq!(issuance_resume_point(&log).unwrap().map(|r| r.seq), Some(4));
        let full = std::fs::read_to_string(&log).unwrap();
        // Missing.
        std::fs::remove_file(&log).unwrap();
        let e = issuance_resume_point(&log).unwrap_err().to_string();
        assert!(e.contains("missing"), "{e}");
        // Empty.
        std::fs::write(&log, "").unwrap();
        assert!(issuance_resume_point(&log).is_err());
        // Shortened (its tail cut at a record boundary: it still verifies from genesis).
        let keep: String = full.lines().take(2).map(|l| format!("{l}\n")).collect();
        std::fs::write(&log, keep).unwrap();
        let e = issuance_resume_point(&log).unwrap_err().to_string();
        assert!(e.contains("shorter"), "{e}");
        // Another chain.
        std::fs::remove_file(&log).unwrap();
        let other = append(&log, 6, None, 9_000);
        let e = issuance_resume_point(&log).unwrap_err().to_string();
        assert!(e.contains("another chain"), "{e}");
        // The operator removes the anchor on purpose: the present log becomes the chain.
        std::fs::remove_file(d.path().join(ISSUANCE_ANCHOR)).unwrap();
        assert_eq!(issuance_resume_point(&log).unwrap(), Some(other));
        // The original log restored is refused now too (the anchor names the new chain).
        std::fs::write(&log, &full).unwrap();
        assert!(issuance_resume_point(&log).is_err());
        let _ = last;
    }

    /// S3.6 regression: a child's renewal schedule targets ~2/3 of the certificate lifetime with ±10 % jitter,
    /// `ca` renews through `Ca::renew`, `BusCtx::apply_renewed` swaps `BusTls` without dropping established links,
    /// and new mTLS links use the renewed certificate (including after the initial certificate's lifetime).
    #[tokio::test]
    async fn child_certificate_renews_and_rotates_tls_without_dropping_live_links() {
        // Schedule bounds: 2/3 of 24 h = 16 h, ±10 % => [14.4 h, 17.6 h].
        let day_ms = 24 * 3600 * 1000u64;
        let base = 1_700_000_000_000u64;
        assert_eq!(
            renew_delay(base, base + day_ms, base, 0.0),
            Duration::from_secs(16 * 3600)
        );
        assert_eq!(
            renew_delay(base, base + day_ms, base, -1.0),
            Duration::from_secs(14 * 3600 + 24 * 60)
        );
        assert_eq!(
            renew_delay(base, base + day_ms, base, 1.0),
            Duration::from_secs(17 * 3600 + 36 * 60)
        );

        let world = WorldId::new(42);
        let now = wall();
        let root_ca =
            vn_ca::authority::RootCa::generate(world, now, vn_ca::authority::DEFAULT_ROOT_LIFETIME)
                .unwrap();
        let inter = root_ca
            .issue_intermediate(now, vn_ca::authority::DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        // Shortened child lifetime (60 s) so renewal visibly advances `not_after`.
        let policy = vn_ca::CaPolicy {
            child_cert_lifetime: Duration::from_secs(60),
            ..vn_ca::CaPolicy::default()
        };
        let mut ca = vn_ca::Ca::new(inter, policy, Box::new(vn_ca::log::NullSink)).unwrap();

        let n1 = NodeId::new(10);
        let n2 = NodeId::new(11);
        let k1 = vn_ca::NodeKey::generate().unwrap();
        let k2 = vn_ca::NodeKey::generate().unwrap();
        let csr1 = k1.csr_der().unwrap();
        let csr2 = k2.csr_der().unwrap();

        let (chain1, root) =
            match issue(&mut ca, 1, n1.get(), ChildKind::Sim.code(), csr1.clone()).unwrap() {
                Msg::Issued { chain, root, .. } => (chain, root),
                other => panic!("expected Issued, got {other:?}"),
            };
        let (chain2, _) =
            match issue(&mut ca, 2, n2.get(), ChildKind::Cm.code(), csr2.clone()).unwrap() {
                Msg::Issued { chain, root, .. } => (chain, root),
                other => panic!("expected Issued, got {other:?}"),
            };

        let make_bus = |node: NodeId, key: &vn_ca::NodeKey, csr: Vec<u8>, chain: Vec<Vec<u8>>| {
            let key_pem = key.private_key_pem();
            let deny: SharedDenyList = Arc::new(RwLock::new(vn_ca::DenyList::new(world)));
            let (tls, leaf, nb, na) =
                build_bus_tls(world, node, &key_pem, &chain, &root, deny.clone()).unwrap();
            let id = *tls.local_identity();
            let views = AuthzViews {
                leases: Arc::new(MapMirror::new()),
                sessions: Arc::new(DenyAll),
                assignment: Arc::new(DenyAll),
            };
            let bus = Bus::new(
                id,
                BusConfig::default(),
                views,
                Arc::new(TracingSecuritySink),
            );
            let renew = Arc::new(RenewState {
                world,
                node,
                key_pem,
                csr_der: csr,
                current: Mutex::new((leaf, nb, na)),
                generation: AtomicU64::new(0),
                notify: Notify::new(),
            });
            BusCtx {
                bus,
                tls: Arc::new(RwLock::new(Arc::new(tls))),
                deny,
                renew,
                root_der: root.clone(),
            }
        };

        let b1 = make_bus(n1, &k1, csr1.clone(), chain1.clone());
        let b2 = make_bus(n2, &k2, csr2, chain2);

        // Open an initial mTLS link between b1 and b2.
        let (s1, s2) = control::stream_pair().unwrap();
        let exp2 = ExpectedPeer::node(n2).with_roles(ChildKind::Cm.roles());
        let exp1 = ExpectedPeer::node(n1).with_roles(ChildKind::Sim.roles());
        let (tls1, tls2) = (b1.current_tls(), b2.current_tls());
        let (r1, r2) = tokio::join!(
            vn_bus::uds::connect_std(
                &b1.bus,
                &tls1,
                vn_bus::uds::stream_from_fd(s1),
                TlsSide::Client,
                exp2,
            ),
            vn_bus::uds::connect_std(
                &b2.bus,
                &tls2,
                vn_bus::uds::stream_from_fd(s2),
                TlsSide::Server,
                exp1,
            ),
        );
        let live_link = r1.unwrap();
        let _peer_link = r2.unwrap();
        assert!(!live_link.is_closed());

        // Advance >= 1 s (X.509 GeneralizedTime is 1-second granular) and renew n1's certificate through `ca`.
        let old_na = b1.renew.current.lock().unwrap().2;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let presented = b1.renew.current.lock().unwrap().0.clone();
        let (new_chain, new_root) = match renew(&mut ca, 3, n1.get(), presented, csr1).unwrap() {
            Msg::Issued { chain, root, .. } => (chain, root),
            other => panic!("expected Issued from renew, got {other:?}"),
        };
        assert!(b1.apply_renewed(new_chain, new_root));
        let new_na = b1.renew.current.lock().unwrap().2;
        assert!(
            new_na > old_na,
            "renewed certificate extends validity ({new_na} > {old_na})"
        );
        assert_eq!(b1.renew.generation.load(Ordering::Acquire), 1);

        // The existing link stayed open across the credential rotation.
        assert!(!live_link.is_closed());

        // A brand-new mTLS link succeeds using the rotated BusTls credentials.
        let (s3, s4) = control::stream_pair().unwrap();
        let (tls1_new, tls2_cur) = (b1.current_tls(), b2.current_tls());
        let (r3, r4) = tokio::join!(
            vn_bus::uds::connect_std(
                &b1.bus,
                &tls1_new,
                vn_bus::uds::stream_from_fd(s3),
                TlsSide::Client,
                exp2,
            ),
            vn_bus::uds::connect_std(
                &b2.bus,
                &tls2_cur,
                vn_bus::uds::stream_from_fd(s4),
                TlsSide::Server,
                exp1,
            ),
        );
        assert!(!r3.unwrap().is_closed());
        assert!(!r4.unwrap().is_closed());
    }
}
