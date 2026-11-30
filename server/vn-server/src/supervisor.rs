// SPDX-License-Identifier: MIT OR Apache-2.0
//! The supervisor of the production layout (ADR-0001 rev 4 §4 I5 *Supervisor*).
//!
//! It holds no roles, secrets or listeners. It re-executes this binary into children in the start order
//! (`ca` → `cm` → `store` → `auth` → `mgmt` → `edge` → `sim-N`), each with:
//! - stdin `/dev/null`, stdout and stderr as pipes (lines relayed with control characters stripped and capped);
//! - an environment rebuilt from an allow-list (locale, time zone, log level); no secret in argv;
//! - exactly one inherited descriptor: its control socket (close-on-exec is cleared on that one descriptor only
//!   for the duration of the spawn, on this single spawner thread); a script child's crash ring arrives with
//!   `Start` (ADR-0001 I3).
//!
//! Enrollment (B11): `cm` allocates each child's NodeId; the child generates its key and sends a CSR; the
//! supervisor relays it to `ca` and the issued chain back. The supervisor never sees a private key. Bus links:
//! one `SOCK_STREAM` pair per pair of bus children, passed with `SCM_RIGHTS`; the children run mTLS over it.
//!
//! **Child messages are untrusted** (T4secu-6): one `Csr` and one `Ready` per spawn, each naming exactly the NodeId
//! `cm` allocated for that spawn (`cm` names its own once, and it must be unused); answers from `cm` and `ca` are
//! matched by request id; every send is non-blocking and a child that stops reading is killed; at most
//! [`MAX_INFLIGHT`] messages per child wait for the event loop (a flooding child is killed). A violation kills the
//! child (its exit then counts towards scoped safe mode).
//!
//! **Death table** ([`crate::plan::ChildKind::death`]): exits are queued and handled one at a time from the main
//! loop, never from inside a start (T4code-3, T4secu-1). Every exit is reported to `cm` (deny-list everywhere, its
//! Cells fenced at once; a script child's ring rides along) and `ca`, and every bus child merges the NodeId into its
//! certificate verifier's deny-list. The dead child restarts together with exactly the children that hold its
//! NodeId ([`crate::plan::ChildKind::restarts_with`]); children the supervisor stops for that are *expected* exits:
//! reported, never counted as crashes, never restarted twice. Failed restarts are retried with backoff. Three
//! crashes of one kind in ten minutes stop its restarts (scoped safe mode, I3 Q6); a core child that crash-loops or
//! cannot be restarted stops the world with a non-zero exit (world-wide safe mode). The TD4 gate runs after every
//! start and restart: a restarted edge gets `GoPublic` again, a non-core child that failed its self-test never
//! joins a public world and closes its public listener (T4code-13, T4secu-3). Recovery times run from the exit to
//! the whole restarted set being ready (and, public, listening).
//!
//! The supervisor parses only fixed-format control messages ([`crate::control::Msg::decode`] is total).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::BufRead;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::child::ChildSpec;
use crate::config::RunConfig;
use crate::control::{self, ChildRow, ChildState, CtlError, Msg, Sender};
use crate::plan::ChildKind;
use crate::sandbox::{self, Barriers, Check};

/// Environment variables a child inherits (ADR-0001 rev 4 §4 I5 spawn hygiene).
const ENV_ALLOW: [&str; 5] = ["LANG", "LC_ALL", "TZ", "VN_LOG", "RUST_BACKTRACE"];
/// Longest relayed output line (bytes).
const MAX_LINE: usize = 4096;
/// Crashes of one kind within [`SAFE_MODE_WINDOW`] before its restarts stop.
const SAFE_MODE_EXITS: usize = 3;
/// The scoped safe-mode window (I3 Q6).
const SAFE_MODE_WINDOW: Duration = Duration::from_secs(600);
/// How long a child may take to report ready.
const READY_TIMEOUT: Duration = Duration::from_secs(60);
/// How long `cm` may take to allocate a NodeId.
const ALLOC_TIMEOUT: Duration = Duration::from_secs(10);
/// How long `cm` may take to start its bus endpoint once the store is linked.
const SERVE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a public edge may take to bind after `GoPublic`.
const LISTEN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long stopped children get before they are killed.
const STOP_GRACE: Duration = Duration::from_secs(5);
/// Restart attempts of one set before it is given up (`[INVENTED]`), with exponential backoff from
/// [`RESTART_BACKOFF`].
const RESTART_ATTEMPTS: u32 = 5;
/// First restart backoff (`[INVENTED]`).
const RESTART_BACKOFF: Duration = Duration::from_millis(250);
/// Control messages of one child waiting for the event loop (`[INVENTED]`); above it the child is killed.
pub const MAX_INFLIGHT: usize = 64;
/// Relayed certificate requests older than this are forgotten.
const ISSUE_TTL: Duration = Duration::from_secs(60);
/// NodeIds remembered as exited (sent to new children, B11).
const MAX_DENIED: usize = 4096;
/// Attributions kept for the summary.
const MAX_ATTRIBUTIONS: usize = 256;

type ChildId = u64;

enum Event {
    Ctl(ChildId, Msg, Vec<OwnedFd>),
    CtlClosed(ChildId),
    Flood(ChildId),
    Exited(ChildId, Option<i32>),
}

struct Proc {
    kind: ChildKind,
    index: u32,
    name: String,
    /// The NodeId this spawn may use: allocated by `cm` (others), named by its first CSR (`cm`), 0 (`ca`, `mgmt`).
    node: u32,
    pid: u32,
    ctl: Sender,
    inflight: Arc<AtomicUsize>,
    csr: bool,
    ready: bool,
    listening: bool,
    public_sent: bool,
    serving: bool,
    barriers: Barriers,
    failed: u32,
    started: Instant,
    stats: Option<Msg>,
    /// Stopped (or killed) by the supervisor: its exit is not a crash.
    expected_exit: bool,
    ring: Option<OwnedFd>,
}

/// A child at exit: `(name, pid, node, barriers, failed checks)`.
pub type ChildRowSummary = (String, u32, u32, Vec<&'static str>, Vec<&'static str>);
/// A worker's last statistics: `(name, ticks, p50, p99, p99.9, max, entities, avatars, cell changes, overruns)`.
pub type WorkerRow = (String, u64, u32, u32, u32, u32, u32, u64, u64, u64);

/// One recovery, measured.
#[derive(Debug, Clone, Serialize)]
pub struct Recovery {
    /// The child that died.
    pub child: String,
    /// Exit status (None: killed by a signal).
    pub status: Option<i32>,
    /// Whether children other than the dead one restarted with it.
    pub cascade: bool,
    /// The children that were restarted.
    pub restarted: Vec<String>,
    /// Exit detected → the restarted set ready (and listening when public) (ms).
    pub rto_ms: u64,
    /// The ADR's target (ms).
    pub target_ms: u64,
}

/// A crash-ring attribution `cm` reported (Q5 checked there) and the supervisor relayed to `auth`.
#[derive(Debug, Clone, Serialize)]
pub struct Attribution {
    /// The dead child's node.
    pub node: u32,
    /// The dead child's name, if known.
    pub child: String,
    /// The quarantined session.
    pub session: u64,
    /// The entity whose input was being applied.
    pub entity: u64,
    /// The Cell.
    pub cell: u32,
}

/// The entity census over every ready worker (the union of their hosted EntityIds, hashed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Census {
    /// Hosted entities.
    pub entities: u64,
    /// XOR of the entity hashes.
    pub xor: u64,
    /// Wrapping sum of the entity hashes.
    pub sum: u64,
    /// Workers that reported.
    pub workers: u32,
}

/// What the supervisor reports at exit.
#[derive(Debug, Clone, Serialize, Default)]
pub struct SupervisorSummary {
    /// Uptime (s).
    pub uptime_s: f64,
    /// Children at exit: `(name, pid, node, barriers, failed checks)`.
    pub children: Vec<ChildRowSummary>,
    /// Why the world may not be public (TD4); `None` = every self-test passed with a barrier.
    pub public_refused: Option<String>,
    /// Recoveries.
    pub recoveries: Vec<Recovery>,
    /// Crash-ring attributions.
    pub attributions: Vec<Attribution>,
    /// Kinds in scoped safe mode.
    pub safe_mode: Vec<String>,
    /// World-wide safe mode: why the world stopped.
    pub fatal: Option<String>,
    /// The last entity census.
    pub census: Census,
    /// Per-worker tick statistics: `(name, ticks, p50, p99, p99.9, max, entities, avatars, cell changes, overruns)`.
    pub workers: Vec<WorkerRow>,
    /// Worst p99 over workers (µs).
    pub tick_p99_us: u32,
    /// Longest tick over workers (µs).
    pub tick_max_us: u32,
}

/// Test hooks of a supervised run.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// `--seed-abort CHILD@SECS`: arm an abort in CHILD SECS seconds after the world started (I3 exit test).
    pub seed_abort: Option<(String, Duration)>,
}

/// Parses `CHILD@SECS` (`sim-0@20`).
pub fn parse_seed_abort(s: &str) -> Result<(String, Duration), String> {
    let (child, secs) = s
        .split_once('@')
        .ok_or_else(|| format!("--seed-abort {s:?}: expected CHILD@SECS"))?;
    let secs: f64 = secs
        .parse()
        .map_err(|_| format!("--seed-abort {s:?}: SECS is not a number"))?;
    if !(0.0..=86_400.0).contains(&secs) || child.is_empty() || child.len() > 32 {
        return Err(format!("--seed-abort {s:?}: out of range"));
    }
    Ok((child.to_owned(), Duration::from_secs_f64(secs)))
}

#[derive(Debug, Clone)]
struct Row {
    kind: ChildKind,
    pid: u32,
    state: ChildState,
    restarts: u32,
}

struct Dead {
    p: Proc,
    status: Option<i32>,
    detected: Instant,
}

struct Supervisor {
    cfg: RunConfig,
    opts: Options,
    exe: PathBuf,
    tx: mpsc::Sender<Event>,
    rx: mpsc::Receiver<Event>,
    stop: Arc<AtomicBool>,
    procs: BTreeMap<ChildId, Proc>,
    next_id: ChildId,
    next_req: u32,
    pending_issue: HashMap<u32, (ChildId, Instant)>,
    allocs: HashMap<u32, Option<Option<u32>>>,
    store_node: u32,
    auth_node: u32,
    t0_ms: u64,
    crashes: HashMap<ChildKind, VecDeque<Instant>>,
    recoveries: Vec<Recovery>,
    attributions: Vec<Attribution>,
    started: Instant,
    spawn_lock: Arc<Mutex<()>>,
    dead: VecDeque<Dead>,
    /// Exits not yet reported to `cm` (no serving cm at the time): `(node, kind, ring)`.
    unreported_cm: Vec<(u32, ChildKind, Option<OwnedFd>)>,
    /// Exits not yet reported to `ca`.
    unreported_ca: Vec<u32>,
    denied: Vec<u32>,
    names: HashMap<u32, String>,
    rows: BTreeMap<String, Row>,
    rows_dirty: bool,
    safe_mode: BTreeSet<ChildKind>,
    fatal: Option<String>,
    public_refused: Option<String>,
    public_blocked: bool,
    seeded: bool,
    last_census: Census,
    last_census_log: Instant,
}

fn strip(line: &str) -> String {
    let mut s: String = line
        .chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .collect();
    if s.len() > MAX_LINE {
        let mut cut = MAX_LINE;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
    s
}

fn relay_output(name: String, r: impl std::io::Read + Send + 'static) {
    let _ = std::thread::Builder::new()
        .name(format!("log-{name}"))
        .spawn(move || {
            let mut br = std::io::BufReader::new(r);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match br.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf);
                        eprintln!("[{name}] {}", strip(line.trim_end()));
                    }
                }
            }
        });
}

/// Why a start failed.
#[derive(Debug, thiserror::Error)]
enum StartError {
    /// The supervisor is stopping (signal, `--duration`).
    #[error("stopping")]
    Stopping,
    /// Anything else.
    #[error("{0}")]
    Failed(String),
}

impl From<std::io::Error> for StartError {
    fn from(e: std::io::Error) -> Self {
        StartError::Failed(e.to_string())
    }
}
impl From<rustix::io::Errno> for StartError {
    fn from(e: rustix::io::Errno) -> Self {
        StartError::Failed(e.to_string())
    }
}
impl From<serde_json::Error> for StartError {
    fn from(e: serde_json::Error) -> Self {
        StartError::Failed(e.to_string())
    }
}

fn fail<T>(m: impl Into<String>) -> Result<T, StartError> {
    Err(StartError::Failed(m.into()))
}

impl Supervisor {
    fn new(cfg: RunConfig, opts: Options, stop: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let (tx, rx) = mpsc::channel();
        Ok(Self {
            exe: std::env::current_exe()?,
            cfg,
            opts,
            tx,
            rx,
            stop,
            procs: BTreeMap::new(),
            next_id: 1,
            next_req: 1,
            pending_issue: HashMap::new(),
            allocs: HashMap::new(),
            store_node: 0,
            auth_node: 0,
            t0_ms: 0,
            crashes: HashMap::new(),
            recoveries: Vec::new(),
            attributions: Vec::new(),
            started: Instant::now(),
            spawn_lock: Arc::new(Mutex::new(())),
            dead: VecDeque::new(),
            unreported_cm: Vec::new(),
            unreported_ca: Vec::new(),
            denied: Vec::new(),
            names: HashMap::new(),
            rows: BTreeMap::new(),
            rows_dirty: false,
            safe_mode: BTreeSet::new(),
            fatal: None,
            public_refused: None,
            public_blocked: false,
            seeded: false,
            last_census: Census::default(),
            last_census_log: Instant::now(),
        })
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn wants_public(&self) -> bool {
        !self.cfg.edge_bind.ip().is_loopback()
    }

    fn req(&mut self) -> u32 {
        let r = self.next_req;
        self.next_req = self.next_req.wrapping_add(1).max(1);
        r
    }

    fn ready_id(&self, kind: ChildKind) -> Option<ChildId> {
        self.procs
            .iter()
            .find(|(_, p)| p.kind == kind && p.ready && !p.expected_exit)
            .map(|(i, _)| *i)
    }

    fn cm_node(&self) -> u32 {
        self.ready_id(ChildKind::Cm)
            .and_then(|i| self.procs.get(&i))
            .map_or(0, |p| p.node)
    }

    fn spec(&self, node: u32) -> ChildSpec {
        ChildSpec {
            world: self.cfg.world.get(),
            profile: self.cfg.profile.as_str().to_owned(),
            node,
            cm: self.cm_node(),
            store: self.store_node,
            auth: self.auth_node,
            t0_ms: self.t0_ms,
            partitions: self.cfg.partitions,
            map: self.cfg.map.clone(),
            edge_bind: self.cfg.edge_bind.to_string(),
            dev_tokens: self.cfg.dev_tokens,
            public: self.wants_public(),
            up_hz: 30,
            denied: self.denied.clone(),
        }
    }

    fn set_row(&mut self, name: &str, kind: ChildKind, pid: u32, state: ChildState) {
        let r = self.rows.entry(name.to_owned()).or_insert(Row {
            kind,
            pid,
            state,
            restarts: 0,
        });
        r.pid = pid;
        r.state = state;
        self.rows_dirty = true;
    }

    /// Sends to a child without blocking; a child whose queue is full is killed (T4secu-6).
    fn send(&mut self, id: ChildId, msg: &Msg, fds: &[std::os::fd::BorrowedFd<'_>]) -> bool {
        let Some(p) = self.procs.get(&id) else {
            return false;
        };
        match p.ctl.try_send(msg, fds) {
            Ok(()) => true,
            Err(CtlError::Full) => {
                tracing::warn!(target: "security", r#type = "sup.child_not_reading", action = "kill", child = %p.name, "child stopped reading its control channel");
                let pid = p.pid;
                if let Some(p) = self.procs.get_mut(&id) {
                    p.expected_exit = false;
                }
                kill(pid, true);
                false
            }
            Err(e) => {
                tracing::debug!(child = %p.name, error = %e, "control send failed");
                false
            }
        }
    }

    /// Spawns one child (on this thread only: the parent-death signal follows the creating thread, V38).
    fn spawn(&mut self, kind: ChildKind, index: u32, node: u32) -> Result<ChildId, StartError> {
        let (ours, theirs) = control::pair()?;
        let theirs_raw = theirs.as_raw_fd();
        let name = if kind == ChildKind::Sim {
            format!("sim-{index}")
        } else {
            kind.name().to_owned()
        };
        #[cfg(target_os = "linux")]
        let ring = if kind.has_ring() {
            Some(crate::ring::create(&name)?)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let ring: Option<OwnedFd> = None;
        let mut cmd = Command::new(&self.exe);
        cmd.arg("child")
            .arg("--kind")
            .arg(kind.name())
            .arg("--index")
            .arg(index.to_string())
            .arg("--control-fd")
            .arg(theirs_raw.to_string())
            .arg("--parent-pid")
            .arg(std::process::id().to_string())
            .arg("--world-dir")
            .arg(&self.cfg.world_dir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for k in ENV_ALLOW {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        let child: Child = {
            let _g = self
                .spawn_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // Only this descriptor crosses exec; it is close-on-exec again right after the spawn.
            rustix::io::fcntl_setfd(theirs.as_fd(), rustix::io::FdFlags::empty())?;
            let r = cmd.spawn();
            rustix::io::fcntl_setfd(theirs.as_fd(), rustix::io::FdFlags::CLOEXEC)?;
            r?
        };
        drop(theirs);
        let pid = child.id();
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let ours = Arc::new(ours);
        let sender = Sender::new(ours.clone());
        let start = Msg::Start(serde_json::to_vec(&self.spec(node))?);
        let sent = match &ring {
            Some(r) => sender.try_send(&start, &[r.as_fd()]),
            None => sender.try_send(&start, &[]),
        };
        if let Err(e) = sent {
            kill(pid, true);
            return fail(format!("{name}: Start not sent: {e}"));
        }
        let mut child = child;
        if let Some(o) = child.stdout.take() {
            relay_output(name.clone(), o);
        }
        if let Some(e) = child.stderr.take() {
            relay_output(name.clone(), e);
        }
        let inflight = Arc::new(AtomicUsize::new(0));
        let tx = self.tx.clone();
        let counter = inflight.clone();
        let _ = std::thread::Builder::new()
            .name(format!("ctl-{name}"))
            .spawn(move || {
                loop {
                    match control::recv(ours.as_fd()) {
                        Ok((m, fds)) => {
                            // Bounded per child: a child that floods the channel is killed, never queued without end.
                            if counter.fetch_add(1, Ordering::AcqRel) >= MAX_INFLIGHT {
                                let _ = tx.send(Event::Flood(id));
                                break;
                            }
                            if tx.send(Event::Ctl(id, m, fds)).is_err() {
                                break;
                            }
                        }
                        Err(control::CtlError::Malformed(e)) => {
                            tracing::warn!(child = id, error = %e, "malformed control message dropped");
                        }
                        Err(_) => {
                            let _ = tx.send(Event::CtlClosed(id));
                            break;
                        }
                    }
                }
            });
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name(format!("wait-{name}"))
            .spawn(move || {
                let st = child.wait().ok().and_then(|s| s.code());
                let _ = tx.send(Event::Exited(id, st));
            });
        tracing::info!(child = %name, pid, node, "child spawned");
        if node != 0 {
            self.names.insert(node, name.clone());
        }
        self.set_row(&name, kind, pid, ChildState::Starting);
        self.procs.insert(
            id,
            Proc {
                kind,
                index,
                name,
                node,
                pid,
                ctl: sender,
                inflight,
                csr: false,
                ready: false,
                listening: false,
                public_sent: false,
                serving: false,
                barriers: Barriers(0),
                failed: 0,
                started: Instant::now(),
                stats: None,
                expected_exit: false,
                ring,
            },
        );
        Ok(id)
    }

    /// Links `id` to every ready bus child.
    fn link_all(&mut self, id: ChildId) {
        let Some(me) = self.procs.get(&id) else {
            return;
        };
        if !me.kind.on_bus() {
            return;
        }
        let (my_node, my_kind) = (me.node, me.kind);
        let peers: Vec<(ChildId, u32, ChildKind)> = self
            .procs
            .iter()
            .filter(|(pid, p)| **pid != id && p.ready && !p.expected_exit && p.kind.on_bus())
            .map(|(i, p)| (*i, p.node, p.kind))
            .collect();
        for (peer, node, kind) in peers {
            let Ok((a, b)) = control::stream_pair() else {
                continue;
            };
            self.send(
                id,
                &Msg::Link {
                    peer: node,
                    peer_kind: kind.code(),
                    client: true,
                },
                &[a.as_fd()],
            );
            self.send(
                peer,
                &Msg::Link {
                    peer: my_node,
                    peer_kind: my_kind.code(),
                    client: false,
                },
                &[b.as_fd()],
            );
        }
    }

    /// A child broke the control protocol: it is killed (its exit is a crash, T4secu-6).
    fn violation(&mut self, id: ChildId, why: &str) {
        if let Some(p) = self.procs.get_mut(&id) {
            tracing::warn!(target: "security", r#type = "sup.control_violation", action = "kill", child = %p.name, reason = why, "child broke the control protocol");
            p.expected_exit = false;
            kill(p.pid, true);
        }
    }

    fn node_in_use(&self, node: u32, except: ChildId) -> bool {
        self.procs
            .iter()
            .any(|(i, p)| *i != except && p.node == node && node != 0)
            || self.denied.contains(&node)
    }

    /// Handles one control message from child `id`.
    fn on_ctl(&mut self, id: ChildId, msg: Msg) {
        let Some(p) = self.procs.get(&id) else {
            return;
        };
        let (kind, ready, csr, expected) = (p.kind, p.ready, p.csr, p.node);
        match msg {
            Msg::Csr { node, der } => {
                if csr || ready || !kind.on_bus() {
                    return self.violation(id, "a second or unexpected CSR");
                }
                let ok = if kind == ChildKind::Cm {
                    node != 0 && !self.node_in_use(node, id)
                } else {
                    node != 0 && node == expected
                };
                if !ok {
                    return self.violation(id, "CSR for a foreign NodeId");
                }
                if let Some(p) = self.procs.get_mut(&id) {
                    p.csr = true;
                    p.node = node;
                }
                if kind == ChildKind::Cm {
                    self.names.insert(node, kind.name().to_owned());
                }
                let Some(ca) = self.ready_id(ChildKind::Ca) else {
                    tracing::error!(child = id, "no ready ca to issue a certificate");
                    return;
                };
                let req = self.req();
                self.pending_issue.insert(req, (id, Instant::now()));
                if !self.send(
                    ca,
                    &Msg::Issue {
                        req,
                        node,
                        kind: kind.code(),
                        csr: der,
                    },
                    &[],
                ) {
                    self.pending_issue.remove(&req);
                }
            }
            Msg::Issued { req, chain, root } if kind == ChildKind::Ca => {
                match self.pending_issue.remove(&req) {
                    Some((to, _)) if self.procs.get(&to).is_some_and(|p| !p.ready) => {
                        self.send(to, &Msg::Credentials { chain, root }, &[]);
                    }
                    _ => tracing::debug!(req, "certificate for a gone or unknown request dropped"),
                }
            }
            Msg::Failed { req, message, .. } if kind == ChildKind::Ca => {
                let to = self.pending_issue.remove(&req);
                tracing::error!(req, child = ?to.map(|t| t.0), message = %strip(&String::from_utf8_lossy(&message)), "ca refused a certificate");
                // Fail fast: the child would only wait for its certificate until it times out.
                if let Some((to, _)) = to
                    && let Some(p) = self.procs.get(&to)
                {
                    kill(p.pid, true);
                }
            }
            Msg::NodeAllocated { req, node } if kind == ChildKind::Cm => {
                if let Some(slot) = self.allocs.get_mut(&req)
                    && slot.is_none()
                {
                    let ok = node != 0;
                    *slot = Some(ok.then_some(node));
                } else {
                    tracing::debug!(req, node, "NodeId allocation for a gone request dropped");
                }
            }
            Msg::Failed { req, message, .. } if kind == ChildKind::Cm => {
                tracing::error!(req, message = %strip(&String::from_utf8_lossy(&message)), "cm refused");
                if let Some(slot) = self.allocs.get_mut(&req) {
                    *slot = Some(None);
                }
            }
            Msg::Ready {
                node,
                t0_ms,
                selftest_failed,
                barriers,
            } => {
                if ready {
                    return self.violation(id, "a second Ready");
                }
                let ok = if kind.on_bus() {
                    csr && node == expected
                } else {
                    node == 0
                };
                if !ok {
                    return self.violation(id, "Ready for a foreign NodeId or before enrollment");
                }
                if kind == ChildKind::Cm {
                    self.t0_ms = t0_ms;
                }
                if let Some(p) = self.procs.get_mut(&id) {
                    p.ready = true;
                    p.barriers = Barriers(barriers);
                    p.failed = selftest_failed;
                    tracing::info!(child = %p.name, node = p.node, barriers = ?p.barriers.names(), selftest_failed = ?Check::names(selftest_failed), ready_ms = p.started.elapsed().as_millis() as u64, "child ready");
                }
            }
            m @ Msg::TickStats { .. } if kind == ChildKind::Sim => {
                if let Some(p) = self.procs.get_mut(&id) {
                    p.stats = Some(m);
                }
            }
            Msg::Listening { ok } if kind == ChildKind::Edge => {
                if let Some(p) = self.procs.get_mut(&id) {
                    p.listening = ok;
                    if ok {
                        tracing::info!(child = %p.name, bind = %self.cfg.edge_bind, "edge listening");
                    } else {
                        tracing::error!(child = %p.name, bind = %self.cfg.edge_bind, "edge could not bind its listener");
                    }
                }
            }
            Msg::Serving if kind == ChildKind::Cm => {
                if let Some(p) = self.procs.get_mut(&id) {
                    p.serving = true;
                }
            }
            Msg::Attributed {
                node,
                session,
                entity,
                cell,
            } if kind == ChildKind::Cm && ready => {
                let child = self.names.get(&node).cloned().unwrap_or_default();
                tracing::warn!(child = %child, node, session, entity, cell, "crash ring attribution read by cm (Q5): quarantining the session");
                if self.attributions.len() < MAX_ATTRIBUTIONS {
                    self.attributions.push(Attribution {
                        node,
                        child,
                        session,
                        entity,
                        cell,
                    });
                }
                match self.ready_id(ChildKind::Auth) {
                    Some(auth) => {
                        self.send(auth, &Msg::Quarantine { session, reason: 1 }, &[]);
                    }
                    None => tracing::error!(session, "no ready auth to enforce the quarantine"),
                }
            }
            other => {
                tracing::debug!(child = id, msg = ?other, "unexpected control message");
            }
        }
    }

    /// Handles one event (never runs the death table: exits are queued for the main loop).
    fn handle(&mut self, ev: Event) {
        match ev {
            Event::Ctl(id, msg, fds) => {
                if let Some(p) = self.procs.get(&id) {
                    p.inflight.fetch_sub(1, Ordering::AcqRel);
                    drop(fds); // children never pass descriptors up
                    self.on_ctl(id, msg);
                }
            }
            Event::CtlClosed(id) => tracing::debug!(child = id, "control channel closed"),
            Event::Flood(id) => {
                if let Some(p) = self.procs.get_mut(&id) {
                    tracing::warn!(target: "security", r#type = "sup.control_flood", action = "kill", child = %p.name, "child flooded its control channel");
                    p.expected_exit = false;
                    kill(p.pid, true);
                }
            }
            Event::Exited(id, status) => {
                let Some(p) = self.procs.remove(&id) else {
                    return;
                };
                if p.expected_exit {
                    tracing::info!(child = %p.name, pid = p.pid, ?status, "stopped child exited");
                    self.set_row(&p.name, p.kind, 0, ChildState::Restarting);
                    self.forget(p, false);
                } else {
                    self.set_row(&p.name, p.kind, 0, ChildState::Restarting);
                    self.dead.push_back(Dead {
                        p,
                        status,
                        detected: Instant::now(),
                    });
                }
            }
        }
    }

    /// Pumps events until `done`, the timeout, or a stop request. True if `done`.
    fn pump(&mut self, timeout: Duration, mut done: impl FnMut(&Self) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if done(self) {
                return true;
            }
            if self.stopping() {
                return false;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            match self.rx.recv_timeout(left.min(Duration::from_millis(100))) {
                Ok(ev) => self.handle(ev),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return false,
            }
        }
    }

    /// B11: a child's NodeId is gone for good: `cm` deny-lists it and fences its Cells (a script child's crash
    /// ring rides along when it crashed), `ca` revokes it, every bus child's verifier refuses it.
    fn forget(&mut self, mut p: Proc, crashed: bool) {
        p.inflight.store(0, Ordering::Relaxed);
        if p.node == 0 {
            return;
        }
        let ring = if crashed { p.ring.take() } else { None };
        if !self.denied.contains(&p.node) {
            if self.denied.len() >= MAX_DENIED {
                self.denied.remove(0);
            }
            self.denied.push(p.node);
        }
        let bus: Vec<ChildId> = self
            .procs
            .iter()
            .filter(|(_, q)| q.ready && q.kind.on_bus() && !q.expected_exit)
            .map(|(i, _)| *i)
            .collect();
        for i in bus {
            self.send(i, &Msg::Deny { nodes: vec![p.node] }, &[]);
        }
        self.unreported_cm.push((p.node, p.kind, ring));
        self.unreported_ca.push(p.node);
        self.flush_reports();
    }

    /// Sends queued exit reports to a serving `cm` and a ready `ca`.
    fn flush_reports(&mut self) {
        let cm = self
            .procs
            .iter()
            .find(|(_, p)| p.kind == ChildKind::Cm && p.serving && !p.expected_exit)
            .map(|(i, _)| *i);
        if let Some(cm) = cm {
            for (node, kind, ring) in std::mem::take(&mut self.unreported_cm) {
                let m = Msg::ChildExited {
                    node,
                    kind: kind.code(),
                };
                match &ring {
                    Some(r) => self.send(cm, &m, &[r.as_fd()]),
                    None => self.send(cm, &m, &[]),
                };
            }
        }
        if let Some(ca) = self.ready_id(ChildKind::Ca) {
            for node in std::mem::take(&mut self.unreported_ca) {
                self.send(ca, &Msg::ChildExited { node, kind: 0 }, &[]);
            }
        }
    }

    fn alloc_node(&mut self, kind: ChildKind) -> Result<u32, StartError> {
        let Some(cm) = self.ready_id(ChildKind::Cm) else {
            return fail("no cell manager");
        };
        let req = self.req();
        self.allocs.insert(req, None);
        if !self.send(
            cm,
            &Msg::AllocNode {
                req,
                kind: kind.code(),
            },
            &[],
        ) {
            self.allocs.remove(&req);
            return fail("cm not reachable");
        }
        self.pump(ALLOC_TIMEOUT, |s| {
            s.allocs.get(&req).is_some_and(Option::is_some) || s.ready_id(ChildKind::Cm).is_none()
        });
        // The waiter is removed whatever happened: a late answer finds no slot and is dropped (T4code-16).
        match self.allocs.remove(&req) {
            Some(Some(Some(n))) if !self.node_in_use(n, 0) => Ok(n),
            Some(Some(Some(n))) => fail(format!("cm allocated NodeId {n}, which is in use")),
            _ if self.stopping() => Err(StartError::Stopping),
            _ => fail(format!("cm did not allocate a NodeId for {}", kind.name())),
        }
    }

    /// Starts one child and waits until it is ready (and, for a loopback edge, listening).
    fn start_one(&mut self, kind: ChildKind, index: u32) -> Result<ChildId, StartError> {
        let node = match kind {
            ChildKind::Ca | ChildKind::Cm | ChildKind::Mgmt => 0,
            _ => self.alloc_node(kind)?,
        };
        let id = self.spawn(kind, index, node)?;
        self.pump(READY_TIMEOUT, |s| s.procs.get(&id).is_none_or(|p| p.ready));
        let (ready, failed, name, pid) = match self.procs.get(&id) {
            Some(p) => (p.ready, p.failed, p.name.clone(), p.pid),
            None => (false, 0, kind.name().to_owned(), 0),
        };
        if !ready {
            if let Some(p) = self.procs.get_mut(&id) {
                p.expected_exit = true;
                kill(pid, true);
            }
            if self.stopping() {
                return Err(StartError::Stopping);
            }
            return fail(format!("{name} did not become ready"));
        }
        // TD4: a non-core child whose self-test failed never joins a public world, and the world closes its public
        // listener (T4code-13).
        if self.wants_public() && kind.domain() != vn_types::TrustDomain::Core && failed != 0 {
            let why = format!(
                "{name}: self-test failed: {}",
                Check::names(failed).join(", ")
            );
            if let Some(p) = self.procs.get_mut(&id) {
                p.expected_exit = true;
                kill(pid, true);
            }
            self.refuse_public(&why);
            return fail(why);
        }
        match kind {
            ChildKind::Store => self.store_node = node,
            ChildKind::Auth => self.auth_node = node,
            _ => {}
        }
        if kind == ChildKind::Edge && !self.wants_public() {
            let listening = self.procs.get(&id).is_some_and(|p| p.listening);
            if !listening {
                if let Some(p) = self.procs.get_mut(&id) {
                    p.expected_exit = true;
                    kill(pid, true);
                }
                return fail("the edge reported ready without a listener");
            }
        }
        self.link_all(id);
        self.set_row(&name, kind, pid, ChildState::Ready);
        self.flush_reports();
        self.push_rows();
        Ok(id)
    }

    /// The cm starts its bus endpoint once the store is linked (T4code-1).
    fn serve(&mut self) -> Result<(), StartError> {
        let Some(cm) = self.ready_id(ChildKind::Cm) else {
            return fail("no cell manager");
        };
        let store = self.store_node;
        if store == 0 {
            return fail("no store");
        }
        if !self.send(cm, &Msg::Serve { store }, &[]) {
            return fail("cm not reachable");
        }
        let ok = self.pump(SERVE_TIMEOUT, |s| {
            s.procs.get(&cm).is_none_or(|p| p.serving)
        });
        if ok && self.procs.get(&cm).is_some_and(|p| p.serving) {
            self.flush_reports();
            Ok(())
        } else if self.stopping() {
            Err(StartError::Stopping)
        } else {
            fail("cm did not start its bus endpoint")
        }
    }

    /// Starts `set` in the start order (`Serve` right after the store when `cm` is part of it).
    fn start_set(&mut self, set: &[(ChildKind, u32)]) -> Result<(), StartError> {
        let has_cm = set.iter().any(|(k, _)| *k == ChildKind::Cm);
        for kind in ChildKind::START_ORDER {
            let mut members: Vec<u32> = set
                .iter()
                .filter(|(k, _)| *k == kind)
                .map(|(_, i)| *i)
                .collect();
            members.sort_unstable();
            for i in members {
                if self.safe_mode.contains(&kind) {
                    continue;
                }
                self.start_one(kind, i)?;
            }
            if kind == ChildKind::Store && has_cm {
                self.serve()?;
            }
        }
        Ok(())
    }

    /// Stops the live members of `set` (expected exits: reported, never counted as crashes).
    fn stop_set(&mut self, set: &[(ChildKind, u32)]) {
        let ids: Vec<ChildId> = self
            .procs
            .iter()
            .filter(|(_, p)| set.contains(&(p.kind, p.index)))
            .map(|(i, _)| *i)
            .collect();
        for i in &ids {
            if let Some(p) = self.procs.get_mut(i) {
                p.expected_exit = true;
            }
            self.send(*i, &Msg::Stop, &[]);
        }
        self.pump(STOP_GRACE, |s| ids.iter().all(|i| !s.procs.contains_key(i)));
        for i in &ids {
            if let Some(p) = self.procs.get(i) {
                kill(p.pid, true);
            }
        }
        // Their exits arrive promptly after SIGKILL; collect them so their NodeIds are reported.
        self.pump(Duration::from_secs(2), |s| {
            ids.iter().all(|i| !s.procs.contains_key(i))
        });
        for i in &ids {
            if let Some(p) = self.procs.remove(i) {
                self.forget(p, false);
            }
        }
    }

    fn all_children(&self) -> Vec<(ChildKind, u32)> {
        let mut v = vec![
            (ChildKind::Ca, 0),
            (ChildKind::Cm, 0),
            (ChildKind::Store, 0),
            (ChildKind::Auth, 0),
            (ChildKind::Mgmt, 0),
            (ChildKind::Edge, 0),
        ];
        for i in 0..self.cfg.worker_count() {
            v.push((ChildKind::Sim, i));
        }
        v
    }

    /// The children that restart when `kind`/`index` dies.
    fn restart_set(&self, kind: ChildKind, index: u32) -> Vec<(ChildKind, u32)> {
        let mut v = Vec::new();
        for k in kind.restarts_with() {
            if *k == ChildKind::Sim {
                if kind == ChildKind::Sim {
                    v.push((ChildKind::Sim, index));
                } else {
                    for i in 0..self.cfg.worker_count() {
                        v.push((ChildKind::Sim, i));
                    }
                }
            } else {
                v.push((*k, 0));
            }
        }
        v
    }

    fn start_tree(&mut self) -> Result<(), StartError> {
        let all = self.all_children();
        self.start_set(&all)?;
        self.gate();
        Ok(())
    }

    /// Closes the world to the public (TD4): public edges stop and are not restarted while refused.
    fn refuse_public(&mut self, why: &str) {
        tracing::error!(target: "security", r#type = "sbx.selftest_fail", action = "refuse_public", reason = %why, "world refused public exposure (TD4); public listeners closed");
        self.public_refused = Some(why.to_owned());
        if !self.wants_public() {
            return;
        }
        self.public_blocked = true;
        let edges: Vec<ChildId> = self
            .procs
            .iter()
            .filter(|(_, p)| p.kind == ChildKind::Edge && (p.public_sent || p.listening))
            .map(|(i, _)| *i)
            .collect();
        for i in edges {
            if let Some(p) = self.procs.get_mut(&i) {
                p.expected_exit = true;
            }
            self.send(i, &Msg::Stop, &[]);
        }
    }

    /// TD4, after every start and restart: the world becomes (or stays) public only if every edge and script child
    /// passed its self-test with a barrier; a restarted public edge gets `GoPublic` and must report its listener.
    fn gate(&mut self) {
        let results: Vec<(ChildKind, Barriers, u32)> = self
            .procs
            .values()
            .filter(|p| p.ready && !p.expected_exit)
            .map(|p| (p.kind, p.barriers, p.failed))
            .collect();
        let verdict = sandbox::public_allowed(&results);
        let wants_public = self.wants_public();
        match (&verdict, wants_public) {
            (Ok(()), true) if !self.public_blocked => {
                let edges: Vec<ChildId> = self
                    .procs
                    .iter()
                    .filter(|(_, p)| p.kind == ChildKind::Edge && p.ready && !p.public_sent)
                    .map(|(i, _)| *i)
                    .collect();
                for e in &edges {
                    if let Some(p) = self.procs.get_mut(e) {
                        p.public_sent = true;
                    }
                    self.send(*e, &Msg::GoPublic, &[]);
                }
                let listening = self.pump(LISTEN_TIMEOUT, |s| {
                    edges
                        .iter()
                        .all(|e| s.procs.get(e).is_none_or(|p| p.listening))
                });
                self.public_refused = None;
                if listening {
                    tracing::info!("every self-test passed: the edge listens publicly");
                } else {
                    tracing::error!("an edge did not report its public listener");
                }
            }
            (Ok(()), true) => {}
            (Err(why), true) => {
                let why = why.clone();
                self.refuse_public(&why);
            }
            (Ok(()), false) => {
                self.public_refused = None;
                tracing::info!("loopback world; self-tests passed");
            }
            (Err(why), false) => {
                self.public_refused = Some(why.clone());
                tracing::warn!(reason = %why, "loopback world; the I5 self-test did not pass (it would refuse public exposure)");
            }
        }
    }

    /// The death table for one crash (called from the main loop only).
    fn on_exit(&mut self, d: Dead) {
        let Dead {
            p,
            status,
            detected,
        } = d;
        let (kind, index, name) = (p.kind, p.index, p.name.clone());
        tracing::warn!(child = %name, pid = p.pid, node = p.node, ?status, effect = kind.death().effect, "child exited");
        self.forget(p, true);
        // A cascade already replaced it.
        if self
            .procs
            .values()
            .any(|q| q.kind == kind && q.index == index && !q.expected_exit)
        {
            tracing::info!(child = %name, "already replaced");
            return;
        }
        if self.safe_mode.contains(&kind) || (kind == ChildKind::Edge && self.public_blocked) {
            self.set_row(&name, kind, 0, ChildState::Failed);
            return;
        }
        let q = self.crashes.entry(kind).or_default();
        q.push_back(detected);
        while q
            .front()
            .is_some_and(|t| detected.saturating_duration_since(*t) > SAFE_MODE_WINDOW)
        {
            q.pop_front();
        }
        if q.len() >= SAFE_MODE_EXITS {
            let n = q.len();
            self.set_row(&name, kind, 0, ChildState::Failed);
            if kind.domain() == vn_types::TrustDomain::Core {
                let why = format!("core child {name} crash-loops ({n} crashes in 10 min): world-wide safe mode");
                tracing::error!("{why}");
                self.fatal = Some(why);
            } else {
                tracing::error!(kind = kind.name(), exits = n, "scoped safe mode: this child kind is not restarted again (I3 Q6)");
                self.safe_mode.insert(kind);
            }
            self.push_rows();
            return;
        }
        let set = self.restart_set(kind, index);
        let others: Vec<(ChildKind, u32)> =
            set.iter().copied().filter(|m| *m != (kind, index)).collect();
        self.stop_set(&others);
        let mut ok = false;
        let mut backoff = RESTART_BACKOFF;
        for attempt in 1..=RESTART_ATTEMPTS {
            if self.stopping() || self.fatal.is_some() {
                return;
            }
            // Members of the set that died or were started in a failed attempt are stopped again.
            let partial: Vec<(ChildKind, u32)> = set
                .iter()
                .copied()
                .filter(|(k, i)| {
                    self.procs
                        .values()
                        .any(|p| p.kind == *k && p.index == *i)
                })
                .collect();
            self.stop_set(&partial);
            match self.start_set(&set) {
                Ok(()) => {
                    ok = true;
                    break;
                }
                Err(StartError::Stopping) => return,
                Err(StartError::Failed(e)) => {
                    tracing::error!(child = %name, attempt, error = %e, "restart failed; retrying");
                    let until = Instant::now() + backoff;
                    self.pump(until.saturating_duration_since(Instant::now()), |_| false);
                    backoff = (backoff * 2).min(Duration::from_secs(4));
                }
            }
        }
        if !ok {
            self.set_row(&name, kind, 0, ChildState::Failed);
            if kind.domain() == vn_types::TrustDomain::Core {
                let why = format!("core child {name} could not be restarted: world-wide safe mode");
                tracing::error!("{why}");
                self.fatal = Some(why);
            } else {
                tracing::error!(child = %name, "restart given up: scoped safe mode");
                self.safe_mode.insert(kind);
            }
            self.push_rows();
            return;
        }
        self.gate();
        let restarted: Vec<String> = set
            .iter()
            .map(|(k, i)| {
                if *k == ChildKind::Sim {
                    format!("sim-{i}")
                } else {
                    k.name().to_owned()
                }
            })
            .collect();
        for r in &restarted {
            if let Some(row) = self.rows.get_mut(r) {
                row.restarts = row.restarts.saturating_add(1);
            }
        }
        self.rows_dirty = true;
        self.push_rows();
        let rto = detected.elapsed();
        let policy = kind.death();
        tracing::info!(child = %name, rto_ms = rto.as_millis() as u64, target_ms = policy.rto.as_millis() as u64, restarted = ?restarted, "recovered");
        self.recoveries.push(Recovery {
            child: name,
            status,
            cascade: set.len() > 1,
            restarted,
            rto_ms: u64::try_from(rto.as_millis()).unwrap_or(u64::MAX),
            target_ms: u64::try_from(policy.rto.as_millis()).unwrap_or(u64::MAX),
        });
    }

    /// Sends the child table to `mgmt` when it changed.
    fn push_rows(&mut self) {
        if !self.rows_dirty {
            return;
        }
        let Some(mgmt) = self.ready_id(ChildKind::Mgmt) else {
            return;
        };
        let rows: Vec<ChildRow> = self
            .rows
            .iter()
            .map(|(n, r)| ChildRow {
                name: n.as_bytes().to_vec(),
                kind: r.kind.code(),
                pid: r.pid,
                state: r.state as u8,
                restarts: r.restarts,
            })
            .collect();
        if self.send(mgmt, &Msg::Children(rows), &[]) {
            self.rows_dirty = false;
        }
    }

    fn census(&self) -> Census {
        let mut c = Census::default();
        for p in self.procs.values() {
            if p.kind != ChildKind::Sim || !p.ready || p.expected_exit {
                continue;
            }
            if let Some(Msg::TickStats {
                entities,
                census_xor,
                census_sum,
                ..
            }) = &p.stats
            {
                c.entities = c.entities.saturating_add(u64::from(*entities));
                c.xor ^= census_xor;
                c.sum = c.sum.wrapping_add(*census_sum);
                c.workers = c.workers.saturating_add(1);
            }
        }
        c
    }

    /// Main-loop housekeeping: queued exits, the seeded abort, the child table, the census line.
    fn housekeeping(&mut self) {
        while let Some(d) = self.dead.pop_front() {
            self.on_exit(d);
            if self.stopping() || self.fatal.is_some() {
                break;
            }
        }
        if let Some((child, after)) = self.opts.seed_abort.clone()
            && !self.seeded
            && self.started.elapsed() >= after
            && let Some(id) = self
                .procs
                .iter()
                .find(|(_, p)| p.name == child && p.ready && !p.expected_exit)
                .map(|(i, _)| *i)
        {
            tracing::warn!(child = %child, "seeding an abort (--seed-abort)");
            self.send(id, &Msg::SeedAbort, &[]);
            self.seeded = true;
        }
        let now = Instant::now();
        self.pending_issue
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < ISSUE_TTL);
        self.push_rows();
        if now.saturating_duration_since(self.last_census_log) >= Duration::from_secs(1) {
            self.last_census_log = now;
            let c = self.census();
            self.last_census = c;
            // Per worker: name:entities/avatars spawned (tests read this line, `--log …,vn_server::census=debug`).
            let mut per: Vec<String> = Vec::new();
            for p in self.procs.values() {
                if let (ChildKind::Sim, Some(Msg::TickStats { entities, avatars, .. })) =
                    (p.kind, &p.stats)
                {
                    per.push(format!("{}:{entities}/{avatars}", p.name));
                }
            }
            tracing::debug!(target: "vn_server::census", entities = c.entities, xor = c.xor, sum = c.sum, workers = c.workers, per_worker = %per.join(","), "census");
        }
    }

    fn summary(&self) -> SupervisorSummary {
        let mut s = SupervisorSummary {
            uptime_s: self.started.elapsed().as_secs_f64(),
            public_refused: self.public_refused.clone().or_else(|| {
                sandbox::public_allowed(
                    &self
                        .procs
                        .values()
                        .filter(|p| p.ready)
                        .map(|p| (p.kind, p.barriers, p.failed))
                        .collect::<Vec<_>>(),
                )
                .err()
            }),
            recoveries: self.recoveries.clone(),
            attributions: self.attributions.clone(),
            safe_mode: self.safe_mode.iter().map(|k| k.name().to_owned()).collect(),
            fatal: self.fatal.clone(),
            census: self.census(),
            ..SupervisorSummary::default()
        };
        for p in self.procs.values() {
            s.children.push((
                p.name.clone(),
                p.pid,
                p.node,
                p.barriers.names(),
                Check::names(p.failed),
            ));
            if let Some(Msg::TickStats {
                ticks,
                p50_us,
                p99_us,
                p999_us,
                max_us,
                entities,
                avatars,
                cell_changes,
                overruns,
                ..
            }) = &p.stats
            {
                s.workers.push((
                    p.name.clone(),
                    *ticks,
                    *p50_us,
                    *p99_us,
                    *p999_us,
                    *max_us,
                    *entities,
                    *avatars,
                    *cell_changes,
                    *overruns,
                ));
                s.tick_p99_us = s.tick_p99_us.max(*p99_us);
                s.tick_max_us = s.tick_max_us.max(*max_us);
            }
        }
        s
    }

    fn shutdown(&mut self) {
        let mut order: Vec<(ChildId, ChildKind)> =
            self.procs.iter().map(|(i, p)| (*i, p.kind)).collect();
        order.sort_by_key(|(_, k)| core::cmp::Reverse(*k));
        for (i, _) in &order {
            if let Some(p) = self.procs.get_mut(i) {
                p.expected_exit = true;
            }
            self.send(*i, &Msg::Stop, &[]);
        }
        // Collect final statistics and exits (signals no longer interrupt this).
        let deadline = Instant::now() + STOP_GRACE;
        while !self.procs.is_empty() && Instant::now() < deadline {
            match self.rx.recv_timeout(Duration::from_millis(100)) {
                Ok(Event::Exited(id, _)) => {
                    self.procs.remove(&id);
                }
                Ok(ev) => self.handle(ev),
                Err(_) => {}
            }
        }
        for p in self.procs.values() {
            kill(p.pid, true);
        }
    }
}

fn kill(pid: u32, hard: bool) {
    if let Some(p) = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap_or(0)) {
        let sig = if hard {
            rustix::process::Signal::KILL
        } else {
            rustix::process::Signal::TERM
        };
        let _ = rustix::process::kill_process(p, sig);
    }
}

/// Runs the production layout until a signal or `duration`. Errors (exit 1) when the world could not start or went
/// into world-wide safe mode.
pub fn run(
    cfg: &RunConfig,
    duration: Option<Duration>,
    stats_out: Option<&Path>,
    opts: Options,
) -> anyhow::Result<()> {
    sandbox::harden_supervisor();
    let stop = Arc::new(AtomicBool::new(false));
    let mut sup = Supervisor::new(cfg.clone(), opts, stop.clone())?;
    {
        let stop = stop.clone();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .name("signals".to_owned())
            .spawn(move || {
                rt.block_on(crate::cli::wait_for_stop(duration));
                stop.store(true, Ordering::Relaxed);
            })?;
    }
    eprintln!(
        "vn-server {}: world {:016x} (--world-id {}) | supervisor pid {} | profile {} (children over UDS + mTLS)",
        env!("CARGO_PKG_VERSION"),
        cfg.world.get(),
        cfg.world.get(),
        std::process::id(),
        cfg.profile.as_str()
    );
    let started = sup.start_tree();
    match &started {
        Err(e) => tracing::error!(error = %e, "world start failed"),
        Ok(()) => eprintln!(
            "vn-server: every child ready; edge on udp://{}{}",
            cfg.edge_bind,
            if cfg.dev_tokens {
                format!(
                    " | dev token key {} (vn-bot run --transport vn-net --server {} --token-key-file {} --world-id {})",
                    cfg.dev_token_key_path().display(),
                    cfg.edge_bind,
                    cfg.dev_token_key_path().display(),
                    cfg.world.get()
                )
            } else {
                String::new()
            }
        ),
    }
    if started.is_ok() {
        sup.started = Instant::now();
    }
    while started.is_ok() && !sup.stopping() && sup.fatal.is_none() {
        match sup.rx.recv_timeout(Duration::from_millis(200)) {
            Ok(ev) => sup.handle(ev),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        sup.housekeeping();
    }
    let summary = sup.summary();
    sup.shutdown();
    eprintln!(
        "vn-server: stopped | workers {} | worst tick p99 {} us, max {} us | recoveries {} | entities {} | public refused: {:?}{}",
        summary.workers.len(),
        summary.tick_p99_us,
        summary.tick_max_us,
        summary.recoveries.len(),
        summary.census.entities,
        summary.public_refused,
        summary
            .fatal
            .as_ref()
            .map(|f| format!(" | WORLD-WIDE SAFE MODE: {f}"))
            .unwrap_or_default()
    );
    if let Some(p) = stats_out {
        std::fs::write(p, serde_json::to_string_pretty(&summary)?)?;
    }
    match (started, &summary.fatal) {
        (Err(StartError::Stopping), None) => Ok(()),
        (Err(e), _) => Err(anyhow::anyhow!("world start failed: {e}")),
        (Ok(()), Some(f)) => Err(anyhow::anyhow!("{f}")),
        (Ok(()), None) => Ok(()),
    }
}

/// `vn-server self-test`: runs a script child and an edge child under the sandbox in a scratch world and reports.
/// The scratch world is a fresh private directory (`mkdtemp`, 0700; T4secu-12), removed afterwards.
pub fn self_test_command(json: bool) -> ExitCode {
    let r = (|| -> anyhow::Result<SupervisorSummary> {
        let tmp = tempfile::Builder::new().prefix("vn-selftest-").tempdir()?;
        let dir = tmp.path().join("w");
        std::fs::create_dir(&dir)?;
        let o = crate::config::Overrides {
            profile: Some(crate::config::Profile::Dev),
            single_process: Some(false),
            workers: Some(1),
            bind: Some("127.0.0.1:0".parse()?),
            ..crate::config::Overrides::default()
        };
        let cfg = crate::config::resolve(&dir, &o).map_err(|e| anyhow::anyhow!("{e}"))?;
        sandbox::harden_supervisor();
        let mut sup = Supervisor::new(cfg, Options::default(), Arc::new(AtomicBool::new(false)))?;
        let r = sup.start_tree();
        let s = sup.summary();
        sup.shutdown();
        r.map_err(|e| anyhow::anyhow!("{e}"))?;
        drop(tmp);
        Ok(s)
    })();
    match r {
        Ok(s) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
            } else {
                for (name, pid, node, barriers, failed) in &s.children {
                    println!(
                        "{name:8} pid {pid:7} node {node:4} barriers [{}] failed [{}]",
                        barriers.join(", "),
                        failed.join(", ")
                    );
                }
                match &s.public_refused {
                    None => {
                        println!("public exposure: allowed (every self-test passed with a barrier)")
                    }
                    Some(why) => println!("public exposure: REFUSED: {why}"),
                }
            }
            if s.public_refused.is_none() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("self-test could not run: {e:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relayed_lines_are_stripped_and_capped() {
        assert_eq!(strip("a\x1b[31mb\u{7}c"), "a[31mbc");
        let long = "x".repeat(MAX_LINE * 2);
        assert!(strip(&long).len() <= MAX_LINE + '…'.len_utf8());
        let uni = "é".repeat(MAX_LINE);
        let s = strip(&uni);
        assert!(s.len() <= MAX_LINE + '…'.len_utf8());
    }

    #[test]
    fn seed_abort_is_parsed_strictly() {
        assert_eq!(
            parse_seed_abort("sim-0@20").unwrap(),
            ("sim-0".to_owned(), Duration::from_secs(20))
        );
        assert!(parse_seed_abort("sim-0").is_err());
        assert!(parse_seed_abort("@3").is_err());
        assert!(parse_seed_abort("sim-0@-1").is_err());
        assert!(parse_seed_abort("sim-0@x").is_err());
    }
}
