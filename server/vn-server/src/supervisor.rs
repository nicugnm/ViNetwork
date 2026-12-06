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

/// Environment variables every child inherits (ADR-0001 rev 4 §4 I5 spawn hygiene).
const ENV_ALLOW: [&str; 5] = ["LANG", "LC_ALL", "TZ", "VN_LOG", "RUST_BACKTRACE"];

/// Role-scoped operator configuration variables forwarded only to the specific core child that reads them
/// (least privilege: script, edge, and CA children never see them).
const fn role_env_allow(kind: ChildKind) -> &'static [&'static str] {
    match kind {
        ChildKind::Cm => &[
            "VN_AUTOSPLIT_ENTITIES",
            "VN_AUTOSPLIT_SUSTAIN_S",
            "VN_LAYER_OPEN_PRESSURE",
            "VN_LAYER_OPEN_SUSTAIN_S",
        ],
        ChildKind::Mgmt => &[
            "VN_MGMT_HTTP_BIND",
            "VN_LIST_NAME",
            "VN_LIST_JOIN_URL",
            "VN_LIST_REGION",
            "VN_LIST_TAGS",
            "VN_LIST_FRONT_SPKI_SHA256",
        ],
        _ => &[],
    }
}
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
    /// The child sent [`MAX_MALFORMED_CTL`] unreadable control messages (W3secu-3).
    Malformed(ChildId),
    Exited(ChildId, Option<i32>),
}

/// Unreadable control messages one child may send before it is killed (`[INVENTED]`; W3secu-3).
pub const MAX_MALFORMED_CTL: u32 = 8;
/// Output lines relayed per child and second; the rest are dropped and counted (`[INVENTED]`; W3secu-3, T-17).
pub const MAX_LINES_PER_SEC: u32 = 200;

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
    /// The latest `ScriptStats` (sim-N).
    scripts: Option<Msg>,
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
    /// Script counters summed over the live sim children (M2; counters restart with a child).
    pub scripts: crate::summary::ScriptSummary,
}

/// Test hooks of a supervised run.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// `--seed-abort CHILD@SECS`: arm an abort in CHILD (`sim-N`, or `sim`: the cell worker hosting the most
    /// entities) SECS seconds after the world started (I3 exit test).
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

/// A restart that waits for a dependency (W6code-10): the CA every bus child enrolls through, or the cell manager
/// every child with a NodeId gets it from. Its crash was counted when it died; the wait is not.
#[derive(Debug, Clone)]
struct Restart {
    kind: ChildKind,
    index: u32,
    name: String,
    status: Option<i32>,
    detected: Instant,
}

/// The order queued exits are handled in (W6code-10): the CA first, then the cell manager and the store (their
/// cascade restarts every worker), then the rest in arrival order.
const fn exit_rank(k: ChildKind) -> u8 {
    match k {
        ChildKind::Ca => 0,
        ChildKind::Cm | ChildKind::Store => 1,
        _ => 2,
    }
}

/// Plugin worker spawns one group may request at once (W6secu-12) `[INVENTED]`.
const PLUGIN_SPAWN_BURST: f64 = 4.0;
/// One more spawn per group per this period after the burst `[INVENTED]` (the plugin host's restart backoff is slower).
const PLUGIN_SPAWN_EVERY: Duration = Duration::from_secs(5);

/// The per-group spawn budget of the plugin host (token bucket; groups ≤ the world's plugin count).
static PLUGIN_SPAWNS: std::sync::LazyLock<Mutex<BTreeMap<u16, (f64, Instant)>>> =
    std::sync::LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// Takes one spawn token of plugin group `group` at `now` (W6secu-12: the supervisor rate-limits `PluginSpawn`).
fn plugin_spawn_allowed(group: u16, now: Instant) -> bool {
    let mut m = PLUGIN_SPAWNS.lock().unwrap_or_else(PoisonError::into_inner);
    let (tokens, at) = m.entry(group).or_insert((PLUGIN_SPAWN_BURST, now));
    let refill =
        now.saturating_duration_since(*at).as_secs_f64() / PLUGIN_SPAWN_EVERY.as_secs_f64();
    *tokens = (*tokens + refill).min(PLUGIN_SPAWN_BURST);
    *at = now;
    if *tokens < 1.0 {
        return false;
    }
    *tokens -= 1.0;
    true
}

/// A test double for spawning a child (unit tests only): returns the new child's id, ready.
#[cfg(test)]
type TestStart = fn(&mut Supervisor, ChildKind, u32, u32) -> Result<ChildId, StartError>;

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
    /// Restarts waiting for the CA or the cell manager to be back (W6code-10).
    deferred: VecDeque<Restart>,
    /// Unit tests: spawn doubles instead of processes.
    #[cfg(test)]
    test_start: Option<TestStart>,
    #[cfg(test)]
    test_node: u32,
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
    /// `vn admin reload`s relayed to the children running resources, waiting for their answers.
    reloads: Vec<PendingReload>,
    /// This run of the world (a boot): `auth` keeps its connect-token key per boot (`crate::front::child_api`).
    boot: u64,
    /// The world's attestation root public key, hex (P6: verifiers pin it; `crate::receipts`).
    attestation_root: String,
    /// The gateway's bound sessions as the edge last reported them (relayed to `mgmt`, W3code-10).
    edge_sessions: Option<u32>,
    /// `vn admin backup`s in flight (child layout, `crate::backup`), by the supervisor's request id.
    backups: HashMap<u32, PendingBackup>,
    next_backup: u32,
    /// Live plugin workers (`plugin-N`) and the plugin host that asked for each.
    plugin_workers: HashMap<ChildId, ChildId>,
    /// `vn admin kick`s relayed to `auth`: supervisor request id -> (mgmt, mgmt's request id, when).
    kicks: HashMap<u32, (ChildId, u32, Instant)>,
    /// The generation of the last grant table pushed to the `plugins` child (ADR-0013 §D4).
    #[cfg(target_os = "linux")]
    grant_generation: u64,
    /// Certificate renewals relayed to `ca`: supervisor request id -> (the child, when).
    pending_renew: HashMap<u32, (ChildId, Instant)>,
}

/// A backup the supervisor relays between mgmt, cm and store.
#[derive(Debug, Clone, Copy)]
struct PendingBackup {
    mgmt: ChildId,
    mgmt_req: u32,
    attempts: u32,
    at: Instant,
}

/// Backups in flight at once `[INVENTED]`.
const MAX_BACKUPS: usize = 2;
/// Kicks in flight at once `[INVENTED]`.
const MAX_KICKS: usize = 64;
/// A kick `auth` did not answer within this is answered unavailable `[INVENTED]`.
const KICK_WAIT: Duration = Duration::from_secs(5);
/// A backup not answered within this is failed `[INVENTED]` (mgmt's own wait is longer).
const BACKUP_WAIT: Duration = Duration::from_secs(25);

/// Most reloads relayed at once `[INVENTED]` (the mgmt child allows 8 in flight).
const MAX_RELOADS: usize = 8;
/// Most names and errors in an aggregated reload answer `[INVENTED]`.
const MAX_RELOAD_ITEMS: usize = 64;

/// A `vn admin reload` the supervisor relayed (mgmt → supervisor → edge and sim-N, contracts §5.6).
struct PendingReload {
    /// The mgmt child and its request id.
    mgmt: ChildId,
    mgmt_req: u32,
    /// The id the children echo.
    req: u32,
    started: Instant,
    /// Children asked and not answered yet.
    waiting: BTreeMap<ChildId, String>,
    /// Answers: child name, its outcome (`Err`: an answer that did not parse).
    answers: Vec<(String, Result<vn_mgmt::backend::ReloadOutcome, String>)>,
}

/// Merges the children's reload answers into the management answer. A child that did not answer, or answered
/// something unreadable, is an error and leaves `took_ms` unset (the reload is not known to be complete).
fn merge_reload(
    answers: &[(String, Result<vn_mgmt::backend::ReloadOutcome, String>)],
    missing: &[String],
) -> vn_mgmt::backend::ReloadOutcome {
    let mut out = vn_mgmt::backend::ReloadOutcome {
        generation: 0,
        reloaded: Vec::new(),
        started: Vec::new(),
        stopped: Vec::new(),
        applied: 0,
        executors: 0,
        took_ms: Some(0),
        errors: Vec::new(),
    };
    let push = |v: &mut Vec<String>, s: String| {
        if v.len() < MAX_RELOAD_ITEMS && !v.contains(&s) {
            v.push(s);
        }
    };
    for (name, a) in answers {
        match a {
            Ok(o) => {
                out.generation = out.generation.max(o.generation);
                for (to, from) in [
                    (&mut out.reloaded, &o.reloaded),
                    (&mut out.started, &o.started),
                    (&mut out.stopped, &o.stopped),
                ] {
                    for r in from.iter().take(MAX_RELOAD_ITEMS) {
                        push(to, strip(r));
                    }
                }
                out.applied = out.applied.saturating_add(o.applied);
                out.executors = out.executors.saturating_add(o.executors);
                out.took_ms = match (out.took_ms, o.took_ms) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    _ => None,
                };
                for e in o.errors.iter().take(MAX_RELOAD_ITEMS) {
                    push(&mut out.errors, format!("{name}: {}", strip(e)));
                }
            }
            Err(e) => {
                out.took_ms = None;
                push(&mut out.errors, format!("{name}: {e}"));
            }
        }
    }
    for m in missing {
        out.took_ms = None;
        push(
            &mut out.errors,
            format!("{m}: no answer within the reload wait"),
        );
    }
    for v in [&mut out.reloaded, &mut out.started, &mut out.stopped] {
        v.sort();
    }
    out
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

/// Reads one line of at most `max` bytes into `out` (the rest of a longer line is read and discarded, never
/// buffered: W3secu-3). Returns `None` at the end of the stream, else whether the line was cut.
fn read_line_bounded(
    r: &mut impl BufRead,
    out: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<Option<bool>> {
    out.clear();
    let mut cut = false;
    let mut any = false;
    loop {
        let (done, used) = {
            let buf = match r.fill_buf() {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if buf.is_empty() {
                return Ok(any.then_some(cut));
            }
            any = true;
            let (chunk, done) = match buf.iter().position(|b| *b == b'\n') {
                Some(i) => (&buf[..i], i + 1),
                None => (buf, 0),
            };
            let room = max.saturating_sub(out.len());
            if chunk.len() > room {
                cut = true;
            }
            out.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if done > 0 {
                (true, done)
            } else {
                (false, buf.len())
            }
        };
        r.consume(used);
        if done {
            return Ok(Some(cut));
        }
    }
}

/// A per-second line budget (W3secu-3): `Ok(dropped_before)` when a line may be relayed.
#[derive(Debug)]
struct LineBudget {
    window: Instant,
    used: u32,
    dropped: u64,
}

impl LineBudget {
    fn new() -> Self {
        Self {
            window: Instant::now(),
            used: 0,
            dropped: 0,
        }
    }
    /// `Some(n)`: relay this line (n lines were dropped since the last relayed one); `None`: drop it.
    fn take(&mut self, now: Instant) -> Option<u64> {
        if now.saturating_duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.used = 0;
        }
        if self.used >= MAX_LINES_PER_SEC {
            self.dropped = self.dropped.saturating_add(1);
            return None;
        }
        self.used += 1;
        Some(core::mem::take(&mut self.dropped))
    }
}

fn relay_output(name: String, r: impl std::io::Read + Send + 'static) {
    let _ = std::thread::Builder::new()
        .name(format!("log-{name}"))
        .spawn(move || {
            let mut br = std::io::BufReader::new(r);
            let mut buf = Vec::new();
            let mut budget = LineBudget::new();
            loop {
                match read_line_bounded(&mut br, &mut buf, MAX_LINE) {
                    Ok(None) | Err(_) => break,
                    Ok(Some(cut)) => {
                        let Some(dropped) = budget.take(Instant::now()) else {
                            continue;
                        };
                        if dropped > 0 {
                            eprintln!(
                                "[{name}] log.dropped: {dropped} lines over {MAX_LINES_PER_SEC}/s"
                            );
                        }
                        let line = String::from_utf8_lossy(&buf);
                        let tail = if cut { "…" } else { "" };
                        eprintln!("[{name}] {}{tail}", strip(line.trim_end()));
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

/// Opens child `name`'s security-log file in world `wd` for its next spawn ([`crate::seclog::open_child_file`]) and
/// returns it with the verified chain head. A chain that does not verify (a file removed or altered outside the
/// pruner) is moved aside as evidence and raised as `log.chain_broken` (threat model §9 rev 4.2: an audit type the
/// supervisor emits); the child starts a new chain. Before wave 7 the break was a plain error log, never a security
/// event (G5 finding).
fn open_child_seclog(wd: &Path, name: &str) -> Result<(std::fs::File, String), StartError> {
    let (file, seed) = crate::seclog::open_child_file(wd, name)?;
    match seed {
        crate::seclog::ChainSeed::Verified(head) => Ok((file, head)),
        crate::seclog::ChainSeed::Broken(why) => {
            drop(file);
            let aside = crate::seclog::quarantine_child_files(wd, name)?;
            tracing::error!(target: "security", r#type = "log.chain_broken", action = "alert", child = name, detail = %why, moved_to = %aside.display(), "security-log audit chain of a child does not verify: files moved aside, a new chain starts");
            let (file, seed) = crate::seclog::open_child_file(wd, name)?;
            match seed {
                crate::seclog::ChainSeed::Verified(head) => Ok((file, head)),
                crate::seclog::ChainSeed::Broken(why) => {
                    fail(format!("{name}: security log still broken: {why}"))
                }
            }
        }
    }
}

impl Supervisor {
    fn new(cfg: RunConfig, opts: Options, stop: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let (tx, rx) = mpsc::channel();
        // P6: the attestation root (created on first start in `secrets/auth/`); its public half goes to every child
        // that verifies receipts, and to `run/attestation-root.pub` for owner backends.
        let (_, root_pub) = crate::receipts::attestation_root(&cfg.world_dir)
            .map_err(|e| anyhow::anyhow!("attestation root: {e}"))?;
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
            deferred: VecDeque::new(),
            #[cfg(test)]
            test_start: None,
            #[cfg(test)]
            test_node: 100,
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
            reloads: Vec::new(),
            boot: rand::random::<u64>() | 1,
            attestation_root: crate::roles::hex32(&root_pub),
            edge_sessions: None,
            backups: HashMap::new(),
            next_backup: 1,
            plugin_workers: HashMap::new(),
            kicks: HashMap::new(),
            #[cfg(target_os = "linux")]
            grant_generation: 0,
            pending_renew: HashMap::new(),
        })
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// True if any listener of the world is public (the edge's UDP or `front`'s HTTPS).
    fn wants_public(&self) -> bool {
        !self.cfg.edge_bind.ip().is_loopback() || self.front_public()
    }

    /// True if `[front] bind` is not loopback.
    fn front_public(&self) -> bool {
        self.cfg.front_bind.is_some_and(|b| !b.ip().is_loopback())
    }

    /// True if `kind`'s own listener is public (it binds only after `GoPublic`).
    fn listener_public(&self, kind: ChildKind) -> bool {
        match kind {
            ChildKind::Edge => !self.cfg.edge_bind.ip().is_loopback(),
            ChildKind::Front => self.front_public(),
            _ => false,
        }
    }

    fn req(&mut self) -> u32 {
        let r = self.next_req;
        self.next_req = self.next_req.wrapping_add(1).max(1);
        r
    }

    /// A running child of `kind` (ready or still starting), not on its way out.
    fn live_id(&self, kind: ChildKind) -> Option<ChildId> {
        self.procs
            .iter()
            .find(|(_, p)| p.kind == kind && !p.expected_exit)
            .map(|(i, _)| *i)
    }

    /// The plugin host's grant table of the resources on disk now (ADR-0013 §D4).
    fn grant_table(&mut self) -> Result<(Msg, OwnedFd), String> {
        let res = crate::resources::WorldResources::load(
            &self.cfg.world_dir,
            self.cfg.profile == crate::config::Profile::Dev,
            &self.cfg.resources,
        )
        .map_err(|e| e.to_string())?;
        self.grant_table_of(&res)
    }

    /// `res`'s grant table as a [`Msg::PluginGrants`] and its sealed memfd, at the next generation; refused above
    /// [`crate::plugins::MAX_GRANT_TABLE`].
    fn grant_table_of(
        &mut self,
        res: &crate::resources::WorldResources,
    ) -> Result<(Msg, OwnedFd), String> {
        #[cfg(target_os = "linux")]
        {
            let generation = self.grant_generation.saturating_add(1);
            let b = crate::plugins::GrantTable::of(generation, res).encode()?;
            let len = u32::try_from(b.len()).map_err(|_| "grant table length".to_owned())?;
            let fd = crate::plugins::sealed_memfd(c"vn-plugin-grants", &b)
                .map_err(|e| format!("grant table memfd: {e}"))?;
            self.grant_generation = generation;
            Ok((Msg::PluginGrants { generation, len }, fd))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = res;
            Err("native plugins run on Linux only".to_owned())
        }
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
            public: !self.cfg.edge_bind.ip().is_loopback(),
            up_hz: 30,
            denied: self.denied.clone(),
            resources: self.cfg.resources.clone(),
            front: self.cfg.front_bind.map(|b| crate::front::FrontChildSpec {
                bind: b.to_string(),
                identity: self.cfg.identity.clone(),
            }),
            boot: self.boot,
            seclog_head: None,
            attestation_root: self.attestation_root.clone(),
            plugins: self.cfg.plugins.clone(),
            plugin_group: None,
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

    /// Opens `name`'s security-log file for its next spawn (see [`open_child_seclog`]).
    fn open_seclog(&self, name: &str) -> Result<(std::fs::File, String), StartError> {
        open_child_seclog(&self.cfg.world_dir, name)
    }

    /// Spawns one child (on this thread only: the parent-death signal follows the creating thread, V38).
    fn spawn(&mut self, kind: ChildKind, index: u32, node: u32) -> Result<ChildId, StartError> {
        self.spawn_with(kind, index, node, None)
    }

    /// [`Self::spawn`] with one more descriptor in `Start` (a plugin worker's IPC socket).
    fn spawn_with(
        &mut self,
        kind: ChildKind,
        index: u32,
        node: u32,
        extra: Option<OwnedFd>,
    ) -> Result<ChildId, StartError> {
        let (ours, theirs) = control::pair()?;
        let theirs_raw = theirs.as_raw_fd();
        let name = crate::plan::child_name(kind, index);
        #[cfg(target_os = "linux")]
        let ring = if kind.has_ring() {
            Some(crate::ring::create(&name)?)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let ring: Option<OwnedFd> = None;
        // The child's security log (threat model §9): opened here append-only, passed with Start, rotated by size
        // at (re)spawn; the chain head is verified first. A chain broken outside the pruner is moved aside (kept as
        // evidence) and raised as a security event; the child starts a new chain.
        let (seclog_file, seclog_head) = self.open_seclog(&name)?;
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
        for k in ENV_ALLOW.iter().chain(role_env_allow(kind)) {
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
        let mut spec = self.spec(node);
        spec.seclog_head = Some(seclog_head);
        if kind == ChildKind::PluginWorker {
            spec.plugin_group = u16::try_from(index).ok();
        }
        let start = Msg::Start(serde_json::to_vec(&spec)?);
        let sent = match (&ring, &extra) {
            (Some(r), _) | (None, Some(r)) => {
                sender.try_send(&start, &[seclog_file.as_fd(), r.as_fd()])
            }
            (None, None) => sender.try_send(&start, &[seclog_file.as_fd()]),
        };
        drop(extra);
        drop(seclog_file);
        if let Err(e) = sent {
            kill(pid, true);
            return fail(format!("{name}: Start not sent: {e}"));
        }
        // ADR-0013 §D4: the plugin host reads no resource file; its grant table follows `Start` at once. A table that
        // cannot be built or is too large refuses the start (fail closed, named in the error).
        if kind == ChildKind::Plugins {
            let pushed = self.grant_table().and_then(|(m, fd)| {
                sender
                    .try_send(&m, &[fd.as_fd()])
                    .map_err(|e| e.to_string())
            });
            if let Err(e) = pushed {
                kill(pid, true);
                return fail(format!("{name}: plugin grant table not sent: {e}"));
            }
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
                let mut malformed = 0u32;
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
                            // Counted and bounded (W3secu-3): logged a few times, then the child is killed.
                            malformed = malformed.saturating_add(1);
                            if malformed <= 3 {
                                tracing::warn!(child = id, error = %e, count = malformed, "malformed control message dropped");
                            }
                            if malformed >= MAX_MALFORMED_CTL {
                                let _ = tx.send(Event::Malformed(id));
                                break;
                            }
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
                scripts: None,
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

    /// Auth lanes (`crate::lane`): a new `auth` gets one to every ready edge and front, a new edge or front one to
    /// the ready `auth`. A lane is a `SOCK_SEQPACKET` pair; each end goes to exactly one of the two children.
    fn lanes_for(&mut self, id: ChildId) {
        let Some(me) = self.procs.get(&id) else {
            return;
        };
        let kind = me.kind;
        // The services node gets one too: `auth`'s J3/J4 owner-hook calls (`crate::hook_lane`); and one to the store
        // for durable idempotency keys (`crate::idem_lane`).
        if matches!(kind, ChildKind::Store | ChildKind::Services) {
            let other = if kind == ChildKind::Store {
                ChildKind::Services
            } else {
                ChildKind::Store
            };
            if let Some(o) = self.ready_id(other) {
                let (a, b) = if kind == ChildKind::Store {
                    (id, o)
                } else {
                    (o, id)
                };
                self.lane_pair(a, ChildKind::Store, b, ChildKind::Services);
            }
        }
        let lane_peer = |k: ChildKind| k.has_auth_lane() || k == ChildKind::Services;
        let pairs: Vec<(ChildId, ChildId)> = if kind == ChildKind::Auth {
            self.procs
                .iter()
                .filter(|(i, p)| **i != id && p.ready && !p.expected_exit && lane_peer(p.kind))
                .map(|(i, _)| (id, *i))
                .collect()
        } else if lane_peer(kind) {
            self.ready_id(ChildKind::Auth)
                .map(|a| (a, id))
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };
        for (auth, peer) in pairs {
            let (Some(a), Some(p)) = (self.procs.get(&auth), self.procs.get(&peer)) else {
                continue;
            };
            let (auth_node, peer_node, peer_kind) = (a.node, p.node, p.kind);
            let Ok((x, y)) = control::pair() else {
                tracing::error!("auth lane: socket pair failed");
                continue;
            };
            self.send(
                auth,
                &Msg::Lane {
                    peer: peer_node,
                    peer_kind: peer_kind.code(),
                },
                &[x.as_fd()],
            );
            self.send(
                peer,
                &Msg::Lane {
                    peer: auth_node,
                    peer_kind: ChildKind::Auth.code(),
                },
                &[y.as_fd()],
            );
        }
    }

    /// One lane between children `a` (of kind `ka`) and `b` (of kind `kb`): each gets one end naming the other.
    fn lane_pair(&mut self, a: ChildId, ka: ChildKind, b: ChildId, kb: ChildKind) {
        let (Some(pa), Some(pb)) = (self.procs.get(&a), self.procs.get(&b)) else {
            return;
        };
        let (na, nb) = (pa.node, pb.node);
        let Ok((x, y)) = control::pair() else {
            tracing::error!("lane: socket pair failed");
            return;
        };
        self.send(
            a,
            &Msg::Lane {
                peer: nb,
                peer_kind: kb.code(),
            },
            &[x.as_fd()],
        );
        self.send(
            b,
            &Msg::Lane {
                peer: na,
                peer_kind: ka.code(),
            },
            &[y.as_fd()],
        );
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
            Msg::Renew {
                node,
                presented,
                csr: der,
                ..
            } if kind.on_bus() => {
                if !ready || node == 0 || node != expected {
                    return self.violation(id, "Renew before Ready or for a foreign NodeId");
                }
                if self.pending_renew.len() >= 128 {
                    tracing::warn!(child = id, node, "too many certificate renewals in flight");
                    return;
                }
                let Some(ca) = self.ready_id(ChildKind::Ca) else {
                    tracing::warn!(child = id, node, "no ready ca to renew a certificate");
                    return;
                };
                let req = self.req();
                self.pending_renew.insert(req, (id, Instant::now()));
                if !self.send(
                    ca,
                    &Msg::Renew {
                        req,
                        node,
                        presented,
                        csr: der,
                    },
                    &[],
                ) {
                    self.pending_renew.remove(&req);
                }
            }
            Msg::Issued { req, chain, root } if kind == ChildKind::Ca => {
                if let Some((to, _)) = self.pending_issue.remove(&req) {
                    if self.procs.get(&to).is_some_and(|p| !p.ready) {
                        self.send(to, &Msg::Credentials { chain, root }, &[]);
                    } else {
                        tracing::debug!(
                            req,
                            "initial certificate for a gone or ready child dropped"
                        );
                    }
                } else if let Some((to, _)) = self.pending_renew.remove(&req) {
                    if self.procs.get(&to).is_some_and(|p| p.ready) {
                        self.send(to, &Msg::Credentials { chain, root }, &[]);
                    } else {
                        tracing::debug!(req, "renewed certificate for a gone child dropped");
                    }
                } else {
                    tracing::debug!(req, "certificate for a gone or unknown request dropped");
                }
            }
            Msg::Failed { req, message, .. } if kind == ChildKind::Ca => {
                if let Some((to, _)) = self.pending_issue.remove(&req) {
                    tracing::error!(req, child = to, message = %strip(&String::from_utf8_lossy(&message)), "ca refused a certificate");
                    // Fail fast: the child would only wait for its certificate until it times out.
                    if let Some(p) = self.procs.get(&to) {
                        kill(p.pid, true);
                    }
                } else if let Some((to, _)) = self.pending_renew.remove(&req) {
                    // Live child keeps serving under its current certificate and will retry before expiry.
                    tracing::warn!(req, child = to, message = %strip(&String::from_utf8_lossy(&message)), "ca refused certificate renewal");
                } else {
                    tracing::error!(req, message = %strip(&String::from_utf8_lossy(&message)), "ca refused an unknown certificate request");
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
                // TD4 for workers started after the gate: a public world never runs one whose self-test failed.
                if kind == ChildKind::PluginWorker && self.wants_public() && selftest_failed != 0 {
                    let why = format!(
                        "plugin worker: self-test failed: {}",
                        Check::names(selftest_failed).join(", ")
                    );
                    if let Some(p) = self.procs.get_mut(&id) {
                        p.expected_exit = true;
                        kill(p.pid, true);
                    }
                    self.refuse_public(&why);
                }
            }
            m @ Msg::TickStats { .. } if kind == ChildKind::Sim => {
                if let Some(p) = self.procs.get_mut(&id) {
                    p.stats = Some(m);
                }
            }
            m @ Msg::ScriptStats { .. } if kind == ChildKind::Sim => {
                if let Some(p) = self.procs.get_mut(&id) {
                    p.scripts = Some(m);
                }
            }
            Msg::Listening { ok } if kind.has_auth_lane() => {
                let bind = if kind == ChildKind::Front {
                    self.cfg
                        .front_bind
                        .map(|b| b.to_string())
                        .unwrap_or_default()
                } else {
                    self.cfg.edge_bind.to_string()
                };
                if let Some(p) = self.procs.get_mut(&id) {
                    p.listening = ok;
                    if ok {
                        tracing::info!(child = %p.name, %bind, "{} listening", kind.name());
                    } else {
                        tracing::error!(child = %p.name, %bind, "{} could not bind its listener", kind.name());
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
            Msg::ReloadRequest { req, only } if kind == ChildKind::Mgmt && ready => {
                self.relay_reload(id, req, only);
            }
            // W6code-24: `vn admin kick` from mgmt, relayed to auth and its answer back.
            Msg::Kick { req, session } if kind == ChildKind::Mgmt && ready => {
                self.relay_kick(id, req, session);
            }
            Msg::KickResult { req, outcome } if kind == ChildKind::Auth && ready => {
                if let Some((mgmt, mgmt_req, _)) = self.kicks.remove(&req) {
                    self.send(
                        mgmt,
                        &Msg::KickResult {
                            req: mgmt_req,
                            outcome,
                        },
                        &[],
                    );
                }
            }
            Msg::Reloaded { req, outcome }
                if matches!(kind, ChildKind::Sim | ChildKind::Edge | ChildKind::Services) =>
            {
                self.on_reloaded(id, req, &outcome);
            }
            Msg::PluginKill { pid } if kind == ChildKind::Plugins => {
                // Only a worker this plugin host asked for.
                let worker = self
                    .plugin_workers
                    .iter()
                    .filter(|(_, h)| **h == id)
                    .find_map(|(w, _)| self.procs.get(w).filter(|p| p.pid == pid).map(|_| *w));
                match worker {
                    Some(w) => {
                        if let Some(p) = self.procs.get_mut(&w) {
                            p.expected_exit = true;
                        }
                        kill(pid, true);
                    }
                    None => tracing::debug!(pid, "kill of an unknown plugin worker ignored"),
                }
            }
            Msg::Backup { req, step, body } if ready => self.on_backup(id, kind, req, step, &body),
            Msg::Load { sessions } if kind == ChildKind::Edge && ready => {
                // W3code-10: `vn admin status` shows the gateway's bound sessions (relayed when they change).
                if self.edge_sessions != Some(sessions) {
                    self.edge_sessions = Some(sessions);
                    if let Some(mgmt) = self.ready_id(ChildKind::Mgmt) {
                        self.send(mgmt, &Msg::Load { sessions }, &[]);
                    }
                }
            }
            other => {
                tracing::debug!(child = id, msg = ?other, "unexpected control message");
            }
        }
    }

    /// The plugin host `host` asks for the worker of plugin group `group` with `fds[0]` as its IPC socket: a
    /// sandboxed `plugin-<group>` child (answered `PluginSpawned` or `Failed`). One live worker per group.
    fn on_plugin_spawn(&mut self, host: ChildId, req: u32, group: u16, fds: Vec<OwnedFd>) {
        let kind = self.procs.get(&host).map(|p| p.kind);
        if kind != Some(ChildKind::Plugins) {
            drop(fds);
            return self.violation(
                host,
                "plugin worker requested by a child that is not the plugin host",
            );
        }
        let groups = self.cfg.plugins.groups().len();
        let mut fds = fds.into_iter();
        let (Some(sock), None) = (fds.next(), fds.next()) else {
            return self.violation(host, "plugin worker request without exactly one descriptor");
        };
        let refuse = |s: &mut Self, why: &str| {
            tracing::warn!(req, group, reason = why, "plugin worker not started");
            s.send(
                host,
                &Msg::Failed {
                    req,
                    code: 1,
                    message: why.as_bytes().to_vec(),
                },
                &[],
            );
        };
        if usize::from(group) >= groups {
            return refuse(self, "unknown plugin group");
        }
        if self.stopping() {
            return refuse(self, "the world is stopping");
        }
        // W6secu-12: a plugin host may not churn workers faster than PLUGIN_SPAWN_BURST at once and one per
        // PLUGIN_SPAWN_EVERY afterwards, per group (an honest host restarts a crashed worker with backoff).
        if !plugin_spawn_allowed(group, Instant::now()) {
            tracing::warn!(
                req,
                group,
                "plugin worker spawn requests above the rate limit: refused"
            );
            return refuse(self, "plugin worker spawns are rate-limited");
        }
        // A worker of this group still alive (the host restarts only after an exit): replace it.
        let old: Vec<ChildId> = self
            .plugin_workers
            .keys()
            .copied()
            .filter(|w| {
                self.procs
                    .get(w)
                    .is_some_and(|p| p.index == u32::from(group))
            })
            .collect();
        for w in old {
            if let Some(p) = self.procs.get_mut(&w) {
                p.expected_exit = true;
                kill(p.pid, true);
            }
        }
        match self.spawn_with(ChildKind::PluginWorker, u32::from(group), 0, Some(sock)) {
            Ok(w) => {
                self.plugin_workers.insert(w, host);
                let pid = self.procs.get(&w).map_or(0, |p| p.pid);
                self.send(host, &Msg::PluginSpawned { req, pid }, &[]);
            }
            Err(e) => {
                let why = match e {
                    StartError::Stopping => "the world is stopping".to_owned(),
                    StartError::Failed(m) => m,
                };
                refuse(self, &why);
            }
        }
    }

    /// Kills the workers of plugin host `host` (it exited: they lost their host).
    fn kill_plugin_workers(&mut self, host: ChildId) {
        let ws: Vec<ChildId> = self
            .plugin_workers
            .iter()
            .filter(|(_, h)| **h == host)
            .map(|(w, _)| *w)
            .collect();
        for w in ws {
            if let Some(p) = self.procs.get_mut(&w) {
                p.expected_exit = true;
                kill(p.pid, true);
            }
        }
    }

    /// `vn admin backup` relay (child layout, `crate::backup`): mgmt → cm (its image) → store (cut and write) → mgmt.
    fn on_backup(&mut self, id: ChildId, kind: ChildKind, req: u32, step: u8, body: &[u8]) {
        use crate::control::{
            BACKUP_CM_IMAGE, BACKUP_CM_PART, BACKUP_FAILED, BACKUP_REQUEST, BACKUP_RESULT,
            BACKUP_WRITE,
        };
        let fail = |s: &mut Self, mgmt: ChildId, mgmt_req: u32, why: &str| {
            let r = crate::backup::Reply::failed(why);
            s.send(
                mgmt,
                &Msg::Backup {
                    req: mgmt_req,
                    step: BACKUP_RESULT,
                    body: r.to_bytes(),
                },
                &[],
            );
        };
        match (kind, step) {
            (ChildKind::Mgmt, BACKUP_REQUEST) => {
                if self.backups.len() >= MAX_BACKUPS {
                    return fail(self, id, req, "a backup is already running");
                }
                let Some(cm) = self.ready_id(ChildKind::Cm) else {
                    return fail(self, id, req, "the cell manager is not ready");
                };
                let ours = self.next_backup;
                self.next_backup = self.next_backup.wrapping_add(1).max(1);
                self.backups.insert(
                    ours,
                    PendingBackup {
                        mgmt: id,
                        mgmt_req: req,
                        attempts: 1,
                        at: Instant::now(),
                    },
                );
                self.send(
                    cm,
                    &Msg::Backup {
                        req: ours,
                        step: BACKUP_CM_IMAGE,
                        body: Vec::new(),
                    },
                    &[],
                );
            }
            (ChildKind::Cm, BACKUP_CM_PART) => {
                let Some(p) = self.backups.get(&req).copied() else {
                    return;
                };
                match self.ready_id(ChildKind::Store) {
                    Some(store) => {
                        self.send(
                            store,
                            &Msg::Backup {
                                req,
                                step: BACKUP_WRITE,
                                body: body.to_vec(),
                            },
                            &[],
                        );
                    }
                    None => {
                        self.backups.remove(&req);
                        fail(self, p.mgmt, p.mgmt_req, "the store is not ready");
                    }
                }
            }
            (ChildKind::Cm, BACKUP_FAILED) => {
                if let Some(p) = self.backups.remove(&req) {
                    let why = crate::lane::short_text(&String::from_utf8_lossy(body));
                    fail(self, p.mgmt, p.mgmt_req, &why);
                }
            }
            (ChildKind::Store, BACKUP_RESULT) => {
                let Some(p) = self.backups.get(&req).copied() else {
                    return;
                };
                let reply = crate::backup::Reply::from_bytes(body);
                if reply.as_ref().is_some_and(|r| r.skew)
                    && p.attempts < crate::backup::MAX_ATTEMPTS
                    && let Some(cm) = self.ready_id(ChildKind::Cm)
                {
                    if let Some(x) = self.backups.get_mut(&req) {
                        x.attempts += 1;
                    }
                    self.send(
                        cm,
                        &Msg::Backup {
                            req,
                            step: BACKUP_CM_IMAGE,
                            body: Vec::new(),
                        },
                        &[],
                    );
                    return;
                }
                self.backups.remove(&req);
                let r = reply.unwrap_or_else(|| {
                    crate::backup::Reply::failed("unreadable answer from the store")
                });
                self.send(
                    p.mgmt,
                    &Msg::Backup {
                        req: p.mgmt_req,
                        step: BACKUP_RESULT,
                        body: r.to_bytes(),
                    },
                    &[],
                );
            }
            _ => tracing::debug!(child = id, step, "unexpected backup step"),
        }
    }

    /// Backups not answered within [`BACKUP_WAIT`] fail.
    fn expire_backups(&mut self, now: Instant) {
        let late: Vec<u32> = self
            .backups
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.at) >= BACKUP_WAIT)
            .map(|(r, _)| *r)
            .collect();
        for r in late {
            if let Some(p) = self.backups.remove(&r) {
                let reply = crate::backup::Reply::failed("the backup timed out");
                self.send(
                    p.mgmt,
                    &Msg::Backup {
                        req: p.mgmt_req,
                        step: crate::control::BACKUP_RESULT,
                        body: reply.to_bytes(),
                    },
                    &[],
                );
            }
        }
    }

    /// `vn admin kick` from the mgmt child (W6code-24): asks the ready `auth`; no `auth`, or too many kicks in flight,
    /// answers [`crate::control::KICK_UNAVAILABLE`] at once.
    fn relay_kick(&mut self, mgmt: ChildId, mgmt_req: u32, session: u64) {
        let auth = self.ready_id(ChildKind::Auth);
        let unavailable = |s: &mut Self| {
            s.send(
                mgmt,
                &Msg::KickResult {
                    req: mgmt_req,
                    outcome: crate::control::KICK_UNAVAILABLE,
                },
                &[],
            );
        };
        let Some(auth) = auth.filter(|_| self.kicks.len() < MAX_KICKS) else {
            return unavailable(self);
        };
        let req = self.req();
        if self.send(auth, &Msg::Kick { req, session }, &[]) {
            self.kicks.insert(req, (mgmt, mgmt_req, Instant::now()));
        } else {
            unavailable(self);
        }
    }

    /// Kicks `auth` did not answer within [`KICK_WAIT`] are answered unavailable.
    fn expire_kicks(&mut self, now: Instant) {
        let late: Vec<u32> = self
            .kicks
            .iter()
            .filter(|(_, (_, _, at))| now.saturating_duration_since(*at) >= KICK_WAIT)
            .map(|(r, _)| *r)
            .collect();
        for r in late {
            if let Some((mgmt, mgmt_req, _)) = self.kicks.remove(&r) {
                self.send(
                    mgmt,
                    &Msg::KickResult {
                        req: mgmt_req,
                        outcome: crate::control::KICK_UNAVAILABLE,
                    },
                    &[],
                );
            }
        }
    }

    /// `vn admin reload` from the mgmt child: ask every ready child that runs resources (edge, sim-N).
    fn relay_reload(&mut self, mgmt: ChildId, mgmt_req: u32, only: Vec<u8>) {
        if self.reloads.len() >= MAX_RELOADS {
            let o = merge_reload(&[], &["supervisor: too many reloads in flight".to_owned()]);
            self.answer_reload(mgmt, mgmt_req, &o);
            return;
        }
        // R0-5: a reload that breaks the world's rules (`[connection]`, grants) is refused before any child applies it.
        let res = match crate::resources::WorldResources::load(
            &self.cfg.world_dir,
            self.cfg.profile == crate::config::Profile::Dev,
            &self.cfg.resources,
        ) {
            Ok(r) => r,
            Err(e) => {
                let o = merge_reload(&[], &[format!("reload refused: {e}")]);
                self.answer_reload(mgmt, mgmt_req, &o);
                return;
            }
        };
        // ADR-0013 §D4: the plugin host gets the new grant table before any child runs the reloaded resources (no
        // plugin worker restarts); a table too large refuses the reload.
        if let Some(ph) = self.live_id(ChildKind::Plugins) {
            match self.grant_table_of(&res) {
                Ok((m, fd)) => {
                    if !self.send(ph, &m, &[fd.as_fd()]) {
                        tracing::warn!(
                            "plugin grant table not delivered (the plugin host gets a fresh one at its restart)"
                        );
                    }
                }
                Err(e) => {
                    let o = merge_reload(&[], &[format!("reload refused: {e}")]);
                    self.answer_reload(mgmt, mgmt_req, &o);
                    return;
                }
            }
        }
        crate::hooks::log_unconfigured(
            &self.cfg.resources.connection.clone().unwrap_or_default(),
            "reload",
        );
        let req = self.req();
        let targets: Vec<(ChildId, String)> = self
            .procs
            .iter()
            .filter(|(_, p)| {
                matches!(
                    p.kind,
                    ChildKind::Sim | ChildKind::Edge | ChildKind::Services
                ) && p.ready
                    && !p.expected_exit
            })
            .map(|(i, p)| (*i, p.name.clone()))
            .collect();
        let mut waiting = BTreeMap::new();
        for (i, name) in targets {
            if self.send(
                i,
                &Msg::Reload {
                    req,
                    only: only.clone(),
                },
                &[],
            ) {
                waiting.insert(i, name);
            }
        }
        tracing::info!(
            req,
            children = waiting.len(),
            "reload relayed to the children running resources"
        );
        if waiting.is_empty() {
            let o = merge_reload(&[], &["no child runs the world's resources".to_owned()]);
            self.answer_reload(mgmt, mgmt_req, &o);
            return;
        }
        self.reloads.push(PendingReload {
            mgmt,
            mgmt_req,
            req,
            started: Instant::now(),
            waiting,
            answers: Vec::new(),
        });
    }

    fn on_reloaded(&mut self, id: ChildId, req: u32, outcome: &[u8]) {
        let Some(i) = self
            .reloads
            .iter()
            .position(|r| r.req == req && r.waiting.contains_key(&id))
        else {
            return tracing::debug!(child = id, req, "late or unknown reload answer dropped");
        };
        if let Some(r) = self.reloads.get_mut(i)
            && let Some(name) = r.waiting.remove(&id)
        {
            // Child output is untrusted: parsed (bounded by the decoder), never relayed raw.
            let parsed = serde_json::from_slice::<vn_mgmt::backend::ReloadOutcome>(outcome)
                .map_err(|_| "unreadable reload answer".to_owned());
            r.answers.push((name, parsed));
        }
        if self.reloads.get(i).is_some_and(|r| r.waiting.is_empty()) {
            let r = self.reloads.remove(i);
            let o = merge_reload(&r.answers, &[]);
            self.answer_reload(r.mgmt, r.mgmt_req, &o);
        }
    }

    /// Reloads whose children did not all answer within the wait are answered with what arrived.
    fn expire_reloads(&mut self, now: Instant) {
        let wait = crate::scripts::RELOAD_WAIT + Duration::from_secs(2);
        let (late, keep): (Vec<PendingReload>, Vec<PendingReload>) =
            std::mem::take(&mut self.reloads)
                .into_iter()
                .partition(|r| now.saturating_duration_since(r.started) >= wait);
        self.reloads = keep;
        for r in late {
            let missing: Vec<String> = r.waiting.values().cloned().collect();
            let o = merge_reload(&r.answers, &missing);
            self.answer_reload(r.mgmt, r.mgmt_req, &o);
        }
    }

    fn answer_reload(&mut self, mgmt: ChildId, req: u32, o: &vn_mgmt::backend::ReloadOutcome) {
        let outcome = serde_json::to_vec(o).unwrap_or_default();
        tracing::info!(req, reloaded = ?o.reloaded, applied = o.applied, executors = o.executors, took_ms = ?o.took_ms, errors = o.errors.len(), "reload answered");
        self.send(mgmt, &Msg::ReloadResult { req, outcome }, &[]);
    }

    /// Handles one event (never runs the death table: exits are queued for the main loop).
    fn handle(&mut self, ev: Event) {
        match ev {
            Event::Ctl(id, msg, fds) => {
                if let Some(p) = self.procs.get(&id) {
                    p.inflight.fetch_sub(1, Ordering::AcqRel);
                    // Only the plugin host passes a descriptor up: its new worker's socket end.
                    if let Msg::PluginSpawn { req, group } = msg {
                        return self.on_plugin_spawn(id, req, group, fds);
                    }
                    drop(fds); // children never pass descriptors up otherwise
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
            Event::Malformed(id) => {
                if let Some(p) = self.procs.get_mut(&id) {
                    tracing::warn!(target: "security", r#type = "sup.control_malformed", action = "kill", child = %p.name, count = MAX_MALFORMED_CTL, "child sent unreadable control messages");
                    p.expected_exit = false;
                    kill(p.pid, true);
                }
            }
            Event::Exited(id, status) => {
                let Some(p) = self.procs.remove(&id) else {
                    return;
                };
                if p.kind == ChildKind::PluginWorker {
                    // The plugin host restarts its workers (with its own backoff and crash-loop rule).
                    let host = self.plugin_workers.remove(&id);
                    tracing::info!(child = %p.name, pid = p.pid, ?status, "plugin worker exited");
                    self.set_row(&p.name, p.kind, 0, ChildState::Restarting);
                    if let Some(h) = host {
                        self.send(h, &Msg::PluginExited { pid: p.pid }, &[]);
                    }
                    self.forget(p, false);
                    return;
                }
                if p.kind == ChildKind::Plugins {
                    self.kill_plugin_workers(id);
                }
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
            self.send(
                i,
                &Msg::Deny {
                    nodes: vec![p.node],
                },
                &[],
            );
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
        #[cfg(test)]
        if self.test_start.is_some() {
            self.test_node += 1;
            return Ok(self.test_node);
        }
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
            ChildKind::Ca | ChildKind::Cm | ChildKind::Front => 0,
            _ => self.alloc_node(kind)?,
        };
        #[cfg(test)]
        if let Some(start) = self.test_start {
            let id = start(self, kind, index, node)?;
            match kind {
                ChildKind::Store => self.store_node = node,
                ChildKind::Auth => self.auth_node = node,
                _ => {}
            }
            return Ok(id);
        }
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
        if kind.has_auth_lane() && !self.listener_public(kind) {
            let listening = self.procs.get(&id).is_some_and(|p| p.listening);
            if !listening {
                if let Some(p) = self.procs.get_mut(&id) {
                    p.expected_exit = true;
                    kill(pid, true);
                }
                return fail(format!("{name} reported ready without a listener"));
            }
        }
        self.link_all(id);
        self.lanes_for(id);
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
        crate::plan::children(&self.cfg)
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
            .filter(|(_, p)| {
                p.kind.has_auth_lane()
                    && self.listener_public(p.kind)
                    && (p.public_sent || p.listening)
            })
            .map(|(i, _)| *i)
            .collect();
        for i in &edges {
            if let Some(p) = self.procs.get_mut(i) {
                p.expected_exit = true;
            }
            self.send(*i, &Msg::Stop, &[]);
        }
        // W3secu-4: a wedged or compromised child that ignores Stop keeps its public listener open; after the grace
        // it is killed, and the listener counts as closed only once its exit is seen.
        if edges.is_empty() {
            return;
        }
        self.pump(STOP_GRACE, |s| {
            edges.iter().all(|i| !s.procs.contains_key(i))
        });
        for i in &edges {
            if let Some(p) = self.procs.get(i) {
                tracing::warn!(child = %p.name, pid = p.pid, "public listener did not close on Stop; killing the child");
                kill(p.pid, true);
            }
        }
        let closed = self.pump(Duration::from_secs(2), |s| {
            edges.iter().all(|i| !s.procs.contains_key(i))
        });
        if closed {
            tracing::info!(
                children = edges.len(),
                "public listeners closed (their children exited)"
            );
        } else {
            tracing::error!("a public listener's child did not exit after SIGKILL");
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
                    .filter(|(_, p)| {
                        p.kind.has_auth_lane()
                            && self.listener_public(p.kind)
                            && p.ready
                            && !p.public_sent
                    })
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
                let why = format!(
                    "core child {name} crash-loops ({n} crashes in 10 min): world-wide safe mode"
                );
                tracing::error!("{why}");
                self.fatal = Some(why);
            } else {
                tracing::error!(
                    kind = kind.name(),
                    exits = n,
                    "scoped safe mode: this child kind is not restarted again (I3 Q6)"
                );
                self.safe_mode.insert(kind);
            }
            self.push_rows();
            return;
        }
        self.restart(Restart {
            kind,
            index,
            name,
            status,
            detected,
        });
    }

    /// What starting `set` needs that is not there now (W6code-10): the CA (every bus child enrolls through it) and
    /// a serving cell manager (every child with a NodeId is allocated it by the cm), unless `set` starts that
    /// dependency itself. A dependency whose own exit is still queued, or a store exit (its cascade replaces the
    /// cm), counts as missing.
    fn missing_dependency(&self, set: &[(ChildKind, u32)]) -> Option<&'static str> {
        let in_set = |k: ChildKind| set.iter().any(|(x, _)| *x == k);
        let queued = |k: ChildKind| self.dead.iter().any(|d| d.p.kind == k);
        let needs_ca = set.iter().any(|(k, _)| *k != ChildKind::Ca && k.on_bus());
        if needs_ca
            && !in_set(ChildKind::Ca)
            && (self.ready_id(ChildKind::Ca).is_none() || queued(ChildKind::Ca))
        {
            return Some("ca");
        }
        let needs_cm = set.iter().any(|(k, _)| {
            !matches!(
                k,
                ChildKind::Ca | ChildKind::Cm | ChildKind::Front | ChildKind::PluginWorker
            )
        });
        let cm_serving = self
            .procs
            .values()
            .any(|p| p.kind == ChildKind::Cm && p.serving && !p.expected_exit);
        if needs_cm
            && !in_set(ChildKind::Cm)
            && (!cm_serving || queued(ChildKind::Cm) || queued(ChildKind::Store))
        {
            return Some("cell manager");
        }
        None
    }

    /// The queued exit to handle next ([`exit_rank`]; arrival order within a rank).
    fn next_dead(&mut self) -> Option<Dead> {
        let i = self
            .dead
            .iter()
            .enumerate()
            .min_by_key(|(i, d)| (exit_rank(d.p.kind), *i))
            .map(|(i, _)| i)?;
        self.dead.remove(i)
    }

    /// Restarts the set of a dead child. A restart whose dependency is missing waits ([`Restart`], W6code-10):
    /// before its first attempt, or when an attempt failed because the dependency died meanwhile (that attempt is
    /// not counted). Only attempts that had their dependencies count towards [`RESTART_ATTEMPTS`].
    fn restart(&mut self, r: Restart) {
        let (kind, index) = (r.kind, r.index);
        if self
            .procs
            .values()
            .any(|q| q.kind == kind && q.index == index && !q.expected_exit)
        {
            tracing::info!(child = %r.name, "already replaced");
            return;
        }
        let set = self.restart_set(kind, index);
        if let Some(dep) = self.missing_dependency(&set) {
            tracing::warn!(child = %r.name, dependency = dep, "restart waits for its dependency to be back");
            self.deferred.push_back(r);
            return;
        }
        let Restart {
            name,
            status,
            detected,
            ..
        } = r.clone();
        let others: Vec<(ChildKind, u32)> = set
            .iter()
            .copied()
            .filter(|m| *m != (kind, index))
            .collect();
        self.stop_set(&others);
        let mut ok = false;
        let mut backoff = RESTART_BACKOFF;
        let mut attempt = 0;
        while attempt < RESTART_ATTEMPTS {
            if self.stopping() || self.fatal.is_some() {
                return;
            }
            // Members of the set that died or were started in a failed attempt are stopped again.
            let partial: Vec<(ChildKind, u32)> = set
                .iter()
                .copied()
                .filter(|(k, i)| self.procs.values().any(|p| p.kind == *k && p.index == *i))
                .collect();
            self.stop_set(&partial);
            match self.start_set(&set) {
                Ok(()) => {
                    ok = true;
                    break;
                }
                Err(StartError::Stopping) => return,
                Err(StartError::Failed(e)) => {
                    if let Some(dep) = self.missing_dependency(&set) {
                        // Not this child's failure: the CA or the cell manager went away meanwhile.
                        let partial: Vec<(ChildKind, u32)> = set
                            .iter()
                            .copied()
                            .filter(|(k, i)| {
                                self.procs.values().any(|p| p.kind == *k && p.index == *i)
                            })
                            .collect();
                        self.stop_set(&partial);
                        tracing::warn!(child = %name, dependency = dep, error = %e, "restart failed without its dependency; it waits for it (not counted)");
                        self.deferred.push_back(r);
                        return;
                    }
                    attempt += 1;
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
            .map(|(k, i)| crate::plan::child_name(*k, *i))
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
            // A restarted mgmt learns the load too.
            if let Some(sessions) = self.edge_sessions {
                self.send(mgmt, &Msg::Load { sessions }, &[]);
            }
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

    /// The child `--seed-abort` arms: the named ready child, or for `sim` the ready cell worker hosting the most
    /// entities (none until one hosts any, so the abort lands inside an owner update).
    fn seed_target(&self, child: &str) -> Option<(ChildId, String)> {
        let mut live = self
            .procs
            .iter()
            .filter(|(_, p)| p.ready && !p.expected_exit);
        if child == ChildKind::Sim.name() {
            live.filter(|(_, p)| p.kind == ChildKind::Sim)
                .filter_map(|(i, p)| match &p.stats {
                    Some(Msg::TickStats { entities, .. }) if *entities > 0 => {
                        Some((*entities, *i, p.name.clone()))
                    }
                    _ => None,
                })
                .max_by_key(|(n, i, _)| (*n, core::cmp::Reverse(*i)))
                .map(|(_, i, name)| (i, name))
        } else {
            live.find(|(_, p)| p.name == child)
                .map(|(i, p)| (*i, p.name.clone()))
        }
    }

    /// Main-loop housekeeping: queued exits, the seeded abort, the child table, the census line.
    fn housekeeping(&mut self) {
        // W6code-10: exits that arrived together are handled together, dependencies first (`exit_rank`), and
        // restarts that waited for a dependency run once it is back.
        while let Ok(ev) = self.rx.try_recv() {
            self.handle(ev);
        }
        while let Some(d) = self.next_dead() {
            self.on_exit(d);
            if self.stopping() || self.fatal.is_some() {
                break;
            }
        }
        let waiting = std::mem::take(&mut self.deferred);
        for r in waiting {
            if self.stopping() || self.fatal.is_some() {
                break;
            }
            if !self.dead.is_empty()
                || self
                    .missing_dependency(&self.restart_set(r.kind, r.index))
                    .is_some()
            {
                self.deferred.push_back(r);
                continue;
            }
            self.restart(r);
        }
        if let Some((child, after)) = self.opts.seed_abort.clone()
            && !self.seeded
            && self.started.elapsed() >= after
            && let Some((id, name)) = self.seed_target(&child)
        {
            tracing::warn!(child = %name, "seeding an abort (--seed-abort)");
            self.send(id, &Msg::SeedAbort, &[]);
            self.seeded = true;
        }
        let now = Instant::now();
        self.pending_issue
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < ISSUE_TTL);
        self.pending_renew
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < ISSUE_TTL);
        self.expire_reloads(now);
        self.expire_backups(now);
        self.expire_kicks(now);
        self.push_rows();
        if now.saturating_duration_since(self.last_census_log) >= Duration::from_secs(1) {
            self.last_census_log = now;
            let c = self.census();
            self.last_census = c;
            // Per worker: name:entities/avatars spawned (tests read this line, `--log …,vn_server::census=debug`).
            // `offering`: entities the counted workers are handing off (not in their census; A4): a census short by n
            // with `offering` = n is a handoff in flight, not a loss (as the one-process census line says).
            let mut per: Vec<String> = Vec::new();
            let mut offering = 0u64;
            for p in self.procs.values() {
                if let (
                    ChildKind::Sim,
                    Some(Msg::TickStats {
                        entities,
                        avatars,
                        offering: o,
                        ..
                    }),
                ) = (p.kind, &p.stats)
                {
                    per.push(format!("{}:{entities}/{avatars}", p.name));
                    if p.ready && !p.expected_exit {
                        offering = offering.saturating_add(*o);
                    }
                }
            }
            tracing::debug!(target: "vn_server::census", entities = c.entities, xor = c.xor, sum = c.sum, workers = c.workers, offering, per_worker = %per.join(","), "census");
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
            if let Some(Msg::ScriptStats {
                joined,
                events_in,
                events_refused,
                events_out,
                events_dropped,
                spawned,
                component_writes,
                ..
            }) = &p.scripts
            {
                let k = &mut s.scripts;
                k.joined = k.joined.saturating_add(*joined);
                k.events_in = k.events_in.saturating_add(*events_in);
                k.events_refused = k.events_refused.saturating_add(*events_refused);
                k.events_out = k.events_out.saturating_add(*events_out);
                k.events_dropped = k.events_dropped.saturating_add(*events_dropped);
                k.spawned = k.spawned.saturating_add(*spawned);
                k.component_writes = k.component_writes.saturating_add(*component_writes);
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
    // W6code-4: a world whose restore did not complete never starts.
    crate::backup::refuse_incomplete_restore(&cfg.world_dir).map_err(|m| anyhow::anyhow!(m))?;
    sandbox::harden_supervisor();
    let stop = Arc::new(AtomicBool::new(false));
    // The supervisor's own security log (it writes its directory directly) and the world cap over every child's.
    let _seclog = crate::seclog::install(
        cfg.world.get(),
        None,
        "supervisor",
        "supervisor",
        vn_seclog::Sink::Dir(crate::seclog::dir(&cfg.world_dir)),
        None,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    crate::seclog::spawn_pruner(cfg.world_dir.clone(), stop.clone());
    // R0-5: the world's resources load under its rules (grants name loaded resources, `[connection]` names a
    // loadable handler) or the world does not start; children would otherwise run without scripts.
    let res = crate::resources::WorldResources::load(
        &cfg.world_dir,
        cfg.profile == crate::config::Profile::Dev,
        &cfg.resources,
    )
    .map_err(|e| anyhow::anyhow!("{e}: the world does not start"))?;
    // ADR-0013 §D4: the plugin host's grant table must fit its bound, or the world does not start.
    if !cfg.plugins.is_empty() {
        crate::plugins::GrantTable::of(0, &res)
            .encode()
            .map_err(|e| anyhow::anyhow!("{e}: the world does not start"))?;
    }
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
        // A fresh random name created exclusively (mkdtemp) and 0700 from the start, so no other local user can
        // pre-create, link or read it (T4secu-12).
        let mut builder = tempfile::Builder::new();
        builder.prefix("vn-selftest-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let tmp = builder.tempdir()?;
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

    /// G5 finding (wave 7): a child's broken audit chain was moved aside with a plain error log, so the security log
    /// never recorded it. It is now `log.chain_broken` (an audit type) on the supervisor's security log, the files
    /// stay aside as evidence, and the child gets a fresh, verified chain.
    #[test]
    fn a_broken_child_audit_chain_is_raised_as_log_chain_broken() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let wd = tmp.path();
        let d = crate::seclog::dir(wd);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            vn_seclog::writer::current_path(&d, "sim-0"),
            b"this is not a security record\n",
        )
        .unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let (log, _t) = vn_seclog::SecLog::open(
            vn_seclog::SecLogConfig::new(5, "supervisor", "supervisor"),
            vn_seclog::Sink::Memory(lines.clone()),
            Arc::new(vn_seclog::SystemClock),
        )
        .unwrap();
        let sub = tracing_subscriber::registry().with(vn_seclog::SecLogLayer::new(log.clone()));
        let (_file, head) =
            tracing::subscriber::with_default(sub, || open_child_seclog(wd, "sim-0")).unwrap();
        log.flush();
        assert_eq!(head, "0".repeat(64), "a new chain starts at genesis");
        let recs: Vec<serde_json::Value> = lines
            .lock()
            .unwrap()
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let broken: Vec<_> = recs
            .iter()
            .filter(|r| r["type"] == "log.chain_broken")
            .collect();
        assert_eq!(broken.len(), 1, "{recs:#?}");
        assert_eq!(broken[0]["sev"], "high");
        assert!(
            broken[0]
                .get("chain")
                .is_some_and(serde_json::Value::is_string),
            "an audit type is hash-chained: {}",
            broken[0]
        );
        let aside: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("broken-sim-0-"))
            .collect();
        assert_eq!(aside.len(), 1, "the broken files are kept as evidence");
        // The second open sees the fresh chain: nothing more is raised.
        let sub = tracing_subscriber::registry().with(vn_seclog::SecLogLayer::new(log.clone()));
        tracing::subscriber::with_default(sub, || open_child_seclog(wd, "sim-0")).unwrap();
        log.flush();
        let n = lines
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("log.chain_broken"))
            .count();
        assert_eq!(n, 1);
    }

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
    fn an_endless_line_is_read_in_bounded_memory_and_floods_are_dropped() {
        // W3secu-3: a child writing 4 MiB without a newline never grows the supervisor beyond MAX_LINE per line.
        let mut input = vec![b'x'; 4 << 20];
        input.extend_from_slice(b"\nshort\n");
        let mut r = std::io::BufReader::with_capacity(8192, input.as_slice());
        let mut out = Vec::new();
        assert_eq!(
            read_line_bounded(&mut r, &mut out, MAX_LINE).unwrap(),
            Some(true)
        );
        assert_eq!(out.len(), MAX_LINE);
        assert!(out.capacity() < 2 * MAX_LINE + 8192, "{}", out.capacity());
        assert_eq!(
            read_line_bounded(&mut r, &mut out, MAX_LINE).unwrap(),
            Some(false)
        );
        assert_eq!(out, b"short");
        assert_eq!(read_line_bounded(&mut r, &mut out, MAX_LINE).unwrap(), None);
        // At most MAX_LINES_PER_SEC lines a second are relayed; the next relayed line reports the dropped count.
        let mut b = LineBudget::new();
        let t = Instant::now();
        for _ in 0..MAX_LINES_PER_SEC {
            assert_eq!(b.take(t), Some(0));
        }
        assert_eq!(b.take(t), None);
        assert_eq!(b.take(t), None);
        assert_eq!(b.take(t + Duration::from_millis(1001)), Some(2));
    }

    #[test]
    fn a_child_sending_unreadable_control_messages_is_killed() {
        // W3secu-3: malformed control messages count; at MAX_MALFORMED_CTL the child is killed (a crash).
        let (mut s, _d) = sup(false);
        let mut sim = fake(&mut s, ChildKind::Sim, 6);
        s.handle(Event::Malformed(sim.id));
        assert!(sim.killed(), "the child was not killed");
        assert!(
            s.procs.get(&sim.id).is_some_and(|p| !p.expected_exit),
            "its exit counts as a crash"
        );
    }

    /// A child the supervisor believes it spawned: a real process (so a SIGKILL is observable) and the child's end of
    /// its control channel (non-blocking, so a test can see what the supervisor sent).
    struct Fake {
        id: ChildId,
        proc: std::process::Child,
        theirs: OwnedFd,
    }

    impl Fake {
        /// Waits up to 3 s for the process to die of SIGKILL.
        fn killed(&mut self) -> bool {
            use std::os::unix::process::ExitStatusExt;
            for _ in 0..60 {
                if let Some(st) = self.proc.try_wait().unwrap() {
                    return st.signal() == Some(9);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            false
        }
        /// True if the process is still running.
        fn alive(&mut self) -> bool {
            self.proc.try_wait().unwrap().is_none()
        }
        /// Every message the supervisor sent this child so far.
        fn sent(&self) -> Vec<Msg> {
            let mut v = Vec::new();
            while let Ok((m, _)) = control::recv(self.theirs.as_fd()) {
                v.push(m);
            }
            v
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = self.proc.kill();
            let _ = self.proc.wait();
        }
    }

    fn sup(public: bool) -> (Supervisor, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let o = crate::config::Overrides {
            profile: Some(crate::config::Profile::Dev),
            single_process: Some(false),
            workers: Some(1),
            lan: public,
            bind: Some(
                if public { "0.0.0.0:0" } else { "127.0.0.1:0" }
                    .parse()
                    .unwrap(),
            ),
            ..crate::config::Overrides::default()
        };
        let cfg = crate::config::resolve(d.path(), &o).unwrap();
        let s = Supervisor::new(cfg, Options::default(), Arc::new(AtomicBool::new(false))).unwrap();
        (s, d)
    }

    fn fake(s: &mut Supervisor, kind: ChildKind, node: u32) -> Fake {
        let (ours, theirs) = control::pair().unwrap();
        rustix::fs::fcntl_setfl(&theirs, rustix::fs::OFlags::NONBLOCK).unwrap();
        let proc = Command::new("sleep").arg("60").spawn().unwrap();
        let id = s.next_id;
        s.next_id += 1;
        s.procs.insert(
            id,
            Proc {
                kind,
                index: 0,
                name: kind.name().to_owned(),
                node,
                pid: proc.id(),
                ctl: Sender::new(Arc::new(ours)),
                inflight: Arc::new(AtomicUsize::new(0)),
                csr: false,
                ready: false,
                listening: false,
                public_sent: false,
                serving: false,
                barriers: Barriers(0),
                failed: 0,
                started: Instant::now(),
                stats: None,
                scripts: None,
                expected_exit: false,
                ring: None,
            },
        );
        Fake { id, proc, theirs }
    }

    /// Delivers `m` as the control reader thread would.
    fn ctl(s: &mut Supervisor, f: &Fake, m: Msg) {
        if let Some(p) = s.procs.get(&f.id) {
            p.inflight.fetch_add(1, Ordering::AcqRel);
        }
        s.handle(Event::Ctl(f.id, m, Vec::new()));
    }

    fn ready_msg(node: u32) -> Msg {
        Msg::Ready {
            node,
            t0_ms: 0,
            selftest_failed: 0,
            barriers: 0,
        }
    }

    fn csr(node: u32) -> Msg {
        Msg::Csr {
            node,
            der: vec![1, 2, 3],
        }
    }

    #[test]
    fn a_child_naming_a_foreign_node_id_is_killed_and_never_relabelled() {
        // T4code-6 / T4secu-6 regression: wave 2 took the NodeId of any `Ready`, so a script child could have
        // another child's NodeId deny-listed by naming it and exiting.
        let (mut s, _d) = sup(false);
        let ca = fake(&mut s, ChildKind::Ca, 0);
        s.procs.get_mut(&ca.id).unwrap().ready = true;
        let mut cm = fake(&mut s, ChildKind::Cm, 2);
        s.procs.get_mut(&cm.id).unwrap().ready = true;
        // Ready before its CSR (no enrollment yet).
        let mut early = fake(&mut s, ChildKind::Sim, 7);
        ctl(&mut s, &early, ready_msg(7));
        assert!(early.killed(), "Ready before enrollment");
        // A CSR for another NodeId: killed, and nothing reaches ca.
        let mut foreign = fake(&mut s, ChildKind::Sim, 8);
        ctl(&mut s, &foreign, csr(2));
        assert!(foreign.killed(), "CSR for the cm's NodeId");
        assert!(
            ca.sent().is_empty(),
            "no certificate requested for a foreign NodeId"
        );
        // An honest CSR is relayed with the allocated NodeId; the answer reaches only that child.
        let mut sim = fake(&mut s, ChildKind::Sim, 9);
        ctl(&mut s, &sim, csr(9));
        let req = match ca.sent().as_slice() {
            [Msg::Issue { req, node: 9, .. }] => *req,
            other => panic!("expected one Issue for node 9, got {other:?}"),
        };
        ctl(
            &mut s,
            &ca,
            Msg::Issued {
                req: req.wrapping_add(1),
                chain: vec![vec![1]],
                root: vec![2],
            },
        );
        assert!(
            sim.sent().is_empty(),
            "a certificate for another request id is dropped"
        );
        ctl(
            &mut s,
            &ca,
            Msg::Issued {
                req,
                chain: vec![vec![1]],
                root: vec![2],
            },
        );
        assert!(matches!(sim.sent().as_slice(), [Msg::Credentials { .. }]));
        // A second CSR is a violation.
        let mut twice = fake(&mut s, ChildKind::Sim, 10);
        ctl(&mut s, &twice, csr(10));
        ctl(&mut s, &twice, csr(10));
        assert!(twice.killed(), "a second CSR");
        // Ready naming the cm's NodeId after an honest CSR: killed, and its recorded NodeId is still its own.
        ctl(&mut s, &sim, ready_msg(2));
        assert!(sim.killed(), "Ready for a foreign NodeId");
        assert_eq!(
            s.procs.get(&sim.id).map(|p| (p.node, p.ready)),
            Some((9, false))
        );
        // An honest Ready is accepted once; a second one is a violation.
        let mut ok = fake(&mut s, ChildKind::Sim, 11);
        ctl(&mut s, &ok, csr(11));
        ctl(&mut s, &ok, ready_msg(11));
        assert!(s.procs.get(&ok.id).is_some_and(|p| p.ready && p.node == 11));
        assert!(ok.alive());
        ctl(&mut s, &ok, ready_msg(11));
        assert!(ok.killed(), "a second Ready");
        // A child outside the bus (front) may only say node 0.
        let mut front = fake(&mut s, ChildKind::Front, 0);
        ctl(&mut s, &front, ready_msg(3));
        assert!(front.killed(), "front naming a NodeId");
        // cm names its own NodeId once, and never one in use.
        let mut cm2 = fake(&mut s, ChildKind::Cm, 0);
        ctl(&mut s, &cm2, csr(11));
        assert!(cm2.killed(), "cm claiming a NodeId in use");

        // Certificate renewal (S3.6): a ready bus child renews through ca and receives Credentials without restart;
        // a foreign NodeId is a violation, and a refused renewal does not kill the live child.
        let mut ren = fake(&mut s, ChildKind::Sim, 12);
        ctl(&mut s, &ren, csr(12));
        let _ = ca.sent();
        ctl(&mut s, &ren, ready_msg(12));
        ctl(
            &mut s,
            &ren,
            Msg::Renew {
                req: 0,
                node: 12,
                presented: vec![0xAA],
                csr: vec![0xBB],
            },
        );
        let renew_req = match ca.sent().as_slice() {
            [Msg::Renew { req, node: 12, .. }] => *req,
            other => panic!("expected one Renew for node 12, got {other:?}"),
        };
        ctl(
            &mut s,
            &ca,
            Msg::Issued {
                req: renew_req,
                chain: vec![vec![9]],
                root: vec![8],
            },
        );
        assert!(matches!(
            ren.sent().as_slice(),
            [Msg::Credentials { chain, root }] if chain == &[vec![9]] && root == &[8]
        ));
        assert!(ren.alive());
        // Failed renewal logs a warning but does NOT kill the live child.
        ctl(
            &mut s,
            &ren,
            Msg::Renew {
                req: 0,
                node: 12,
                presented: vec![0xAA],
                csr: vec![0xBB],
            },
        );
        let renew_req2 = match ca.sent().as_slice() {
            [Msg::Renew { req, node: 12, .. }] => *req,
            other => panic!("expected second Renew for node 12, got {other:?}"),
        };
        ctl(
            &mut s,
            &ca,
            Msg::Failed {
                req: renew_req2,
                code: 2,
                message: b"transient".to_vec(),
            },
        );
        assert!(ren.alive(), "failed renewal must not kill a live child");
        // Renew naming a foreign NodeId is killed and never reaches ca.
        ctl(
            &mut s,
            &ren,
            Msg::Renew {
                req: 0,
                node: 11,
                presented: vec![0xAA],
                csr: vec![0xBB],
            },
        );
        assert!(ren.killed(), "Renew for a foreign NodeId");
        assert!(ca.sent().is_empty());
        assert!(cm.alive(), "the honest cm is untouched");
    }

    #[test]
    fn allocation_answers_are_matched_by_request_id_and_late_ones_are_dropped() {
        // T4code-16 regression: wave 2 matched NodeAllocated first-in-first-out, so one timed-out waiter made every
        // later allocation take the previous answer.
        let (mut s, _d) = sup(false);
        let cm = fake(&mut s, ChildKind::Cm, 2);
        s.procs.get_mut(&cm.id).unwrap().ready = true;
        let sim = fake(&mut s, ChildKind::Sim, 0);
        // A late answer for a request whose waiter timed out and was removed: dropped.
        ctl(&mut s, &cm, Msg::NodeAllocated { req: 40, node: 5 });
        assert!(s.allocs.is_empty());
        // A waiting request takes only its own answer, and only from cm.
        s.allocs.insert(41, None);
        ctl(&mut s, &cm, Msg::NodeAllocated { req: 40, node: 6 });
        assert_eq!(s.allocs.get(&41), Some(&None));
        ctl(&mut s, &sim, Msg::NodeAllocated { req: 41, node: 7 });
        assert_eq!(
            s.allocs.get(&41),
            Some(&None),
            "an allocation from a non-cm child is ignored"
        );
        ctl(&mut s, &cm, Msg::NodeAllocated { req: 41, node: 8 });
        assert_eq!(s.allocs.get(&41), Some(&Some(Some(8))));
        // Answered once: a duplicate does not overwrite it; a refusal for an answered request changes nothing.
        ctl(&mut s, &cm, Msg::NodeAllocated { req: 41, node: 9 });
        assert_eq!(s.allocs.get(&41), Some(&Some(Some(8))));
        // A CSR waiter whose send to ca failed is never left behind (wave 2 queued it anyway, so the next child got
        // another child's chain): ca's end of the channel is gone.
        let mut ca = fake(&mut s, ChildKind::Ca, 0);
        s.procs.get_mut(&ca.id).unwrap().ready = true;
        let (closed, _) = control::pair().unwrap();
        drop(std::mem::replace(&mut ca.theirs, closed));
        let sim2 = fake(&mut s, ChildKind::Sim, 12);
        ctl(&mut s, &sim2, csr(12));
        assert!(s.pending_issue.is_empty(), "the failed relay left a waiter");
    }

    /// Barriers that pass the TD4 verdict for an edge or script child.
    fn passing() -> Barriers {
        Barriers(
            Barriers::SECCOMP
                | Barriers::SECCOMP_ARCH_GUARD
                | Barriers::SECCOMP_ALLOWLIST
                | Barriers::NO_NEW_PRIVS
                | Barriers::NON_DUMPABLE
                | Barriers::LANDLOCK,
        )
        .with_landlock_abi(sandbox::MIN_PUBLIC_LANDLOCK_ABI)
    }

    #[test]
    fn a_failed_script_self_test_closes_the_public_listener_and_the_edge_stays_down() {
        // T4code-13 / T4secu-3: the gate runs after every (re)start; a non-core child that failed its self-test
        // closes the public world, and an edge restart does not reopen it.
        let (mut s, _d) = sup(true);
        assert!(s.wants_public());
        // With every barrier and no failed check the world would be public: only the failed check refuses it below.
        assert_eq!(
            sandbox::public_allowed(&[
                (ChildKind::Edge, passing(), 0),
                (ChildKind::Sim, passing(), 0)
            ]),
            Ok(())
        );
        let mut edge = fake(&mut s, ChildKind::Edge, 4);
        {
            let p = s.procs.get_mut(&edge.id).unwrap();
            p.ready = true;
            p.public_sent = true;
            p.listening = true;
            p.barriers = passing();
        }
        let sim = fake(&mut s, ChildKind::Sim, 5);
        {
            let p = s.procs.get_mut(&sim.id).unwrap();
            p.ready = true;
            p.barriers = passing();
            p.failed = Check::SOCKET; // the restarted sim could create a socket
        }
        s.gate();
        assert!(s.public_refused.is_some());
        assert!(s.public_blocked);
        assert!(
            edge.sent().iter().any(|m| matches!(m, Msg::Stop)),
            "the public edge is told to stop"
        );
        // W3secu-4: this edge ignores Stop (a wedged or compromised child): after the grace it is killed, so its
        // public listener really closes.
        assert!(edge.killed(), "an edge ignoring Stop was left running");
        assert!(s.procs.get(&edge.id).is_some_and(|p| p.expected_exit));
        // The edge's exit while the world is refused: not restarted, its row failed.
        let p = s.procs.remove(&edge.id).unwrap();
        s.on_exit(Dead {
            p,
            status: Some(0),
            detected: Instant::now(),
        });
        assert!(
            !s.procs.values().any(|p| p.kind == ChildKind::Edge),
            "no new public edge"
        );
        assert_eq!(
            s.rows.get("edge").map(|r| r.state),
            Some(ChildState::Failed)
        );
    }

    #[test]
    fn exits_of_children_stopped_by_the_supervisor_are_not_crashes() {
        // T4code-3 / T4secu-1 regression: wave 2 ran every child stopped by a cascade through the death table again,
        // tripping scoped safe mode within seconds of one cm kill.
        let (mut s, _d) = sup(false);
        let mut sim = fake(&mut s, ChildKind::Sim, 6);
        s.procs.get_mut(&sim.id).unwrap().expected_exit = true;
        let _ = sim.proc.kill();
        let _ = sim.proc.wait();
        s.handle(Event::Exited(sim.id, None));
        assert!(
            s.dead.is_empty(),
            "an expected exit never reaches the death table"
        );
        assert!(s.crashes.is_empty());
        assert!(
            s.denied.contains(&6),
            "its NodeId is still deny-listed (B11)"
        );
        assert_eq!(
            s.unreported_cm.len(),
            1,
            "and reported to cm once one serves"
        );
        // A crash is queued for the main loop, never handled inside the event pump.
        let mut crash = fake(&mut s, ChildKind::Sim, 7);
        let _ = crash.proc.kill();
        let _ = crash.proc.wait();
        s.handle(Event::Exited(crash.id, None));
        assert_eq!(s.dead.len(), 1);
        assert!(
            s.crashes.is_empty(),
            "counted only when the main loop handles it"
        );
    }

    fn stats(entities: u32) -> Msg {
        Msg::TickStats {
            ticks: 1,
            p50_us: 1,
            p99_us: 1,
            p999_us: 1,
            max_us: 1,
            entities,
            avatars: 0,
            cell_changes: 0,
            overruns: 0,
            census_xor: 0,
            census_sum: 0,
            offering: 0,
        }
    }

    #[test]
    fn the_seeded_abort_targets_the_named_child_or_the_busiest_worker() {
        let (mut s, _d) = sup(false);
        let a = fake(&mut s, ChildKind::Sim, 5);
        let b = fake(&mut s, ChildKind::Sim, 6);
        for (f, name) in [(&a, "sim-0"), (&b, "sim-1")] {
            let p = s.procs.get_mut(&f.id).unwrap();
            p.ready = true;
            p.name = name.to_owned();
        }
        // No worker hosts anything yet: `sim` waits (an abort outside input processing proves nothing).
        assert_eq!(s.seed_target("sim"), None);
        s.procs.get_mut(&a.id).unwrap().stats = Some(stats(3));
        s.procs.get_mut(&b.id).unwrap().stats = Some(stats(5));
        assert_eq!(s.seed_target("sim"), Some((b.id, "sim-1".to_owned())));
        assert_eq!(s.seed_target("sim-0"), Some((a.id, "sim-0".to_owned())));
        // A child the supervisor is stopping is never armed.
        s.procs.get_mut(&b.id).unwrap().expected_exit = true;
        assert_eq!(s.seed_target("sim"), Some((a.id, "sim-0".to_owned())));
        assert_eq!(s.seed_target("sim-7"), None);
    }

    fn outcome(
        reloaded: &[&str],
        applied: u32,
        took: Option<u64>,
    ) -> vn_mgmt::backend::ReloadOutcome {
        vn_mgmt::backend::ReloadOutcome {
            generation: 2,
            reloaded: reloaded.iter().map(|s| (*s).to_owned()).collect(),
            started: Vec::new(),
            stopped: Vec::new(),
            applied,
            executors: applied,
            took_ms: took,
            errors: Vec::new(),
        }
    }

    #[test]
    fn a_reload_is_relayed_to_every_child_running_resources_and_answered_once_all_did() {
        let (mut s, _d) = sup(false);
        let mgmt = fake(&mut s, ChildKind::Mgmt, 0);
        let edge = fake(&mut s, ChildKind::Edge, 4);
        let sim0 = fake(&mut s, ChildKind::Sim, 5);
        let sim1 = fake(&mut s, ChildKind::Sim, 6);
        let cm = fake(&mut s, ChildKind::Cm, 1);
        for f in [&mgmt, &edge, &sim0, &sim1, &cm] {
            s.procs.get_mut(&f.id).unwrap().ready = true;
        }
        // Only mgmt may ask.
        ctl(
            &mut s,
            &sim0,
            Msg::ReloadRequest {
                req: 1,
                only: Vec::new(),
            },
        );
        assert!(s.reloads.is_empty() && edge.sent().is_empty());
        ctl(
            &mut s,
            &mgmt,
            Msg::ReloadRequest {
                req: 40,
                only: b"a".to_vec(),
            },
        );
        let req = match edge.sent().as_slice() {
            [Msg::Reload { req, only }] => {
                assert_eq!(only, b"a");
                *req
            }
            other => panic!("edge got {other:?}"),
        };
        for f in [&sim0, &sim1] {
            assert!(matches!(f.sent().as_slice(), [Msg::Reload { req: r, .. }] if *r == req));
        }
        assert!(cm.sent().is_empty(), "cm runs no resources");
        let json = |o: &vn_mgmt::backend::ReloadOutcome| serde_json::to_vec(o).unwrap();
        ctl(
            &mut s,
            &edge,
            Msg::Reloaded {
                req,
                outcome: json(&outcome(&["a"], 0, Some(0))),
            },
        );
        ctl(
            &mut s,
            &sim0,
            Msg::Reloaded {
                req,
                outcome: json(&outcome(&["a"], 1, Some(40))),
            },
        );
        // An answer from a child that was not asked, or to another request, changes nothing.
        ctl(
            &mut s,
            &cm,
            Msg::Reloaded {
                req,
                outcome: json(&outcome(&["x"], 9, Some(1))),
            },
        );
        ctl(
            &mut s,
            &sim1,
            Msg::Reloaded {
                req: req + 1,
                outcome: json(&outcome(&["x"], 9, Some(1))),
            },
        );
        assert!(mgmt.sent().is_empty(), "not every child answered yet");
        ctl(
            &mut s,
            &sim1,
            Msg::Reloaded {
                req,
                outcome: json(&outcome(&["a"], 1, Some(70))),
            },
        );
        let o = match mgmt.sent().as_slice() {
            [Msg::ReloadResult { req: 40, outcome }] => {
                serde_json::from_slice::<vn_mgmt::backend::ReloadOutcome>(outcome).unwrap()
            }
            other => panic!("mgmt got {other:?}"),
        };
        assert_eq!(o.reloaded, ["a"]);
        assert_eq!((o.applied, o.executors, o.took_ms), (2, 2, Some(70)));
        assert!(o.errors.is_empty(), "{:?}", o.errors);
        assert!(s.reloads.is_empty());
    }

    #[test]
    fn a_reload_with_a_silent_or_garbled_child_reports_it_and_no_completion_time() {
        let (mut s, _d) = sup(false);
        let mgmt = fake(&mut s, ChildKind::Mgmt, 0);
        let sim0 = fake(&mut s, ChildKind::Sim, 5);
        let sim1 = fake(&mut s, ChildKind::Sim, 6);
        for f in [&mgmt, &sim0, &sim1] {
            s.procs.get_mut(&f.id).unwrap().ready = true;
        }
        ctl(
            &mut s,
            &mgmt,
            Msg::ReloadRequest {
                req: 7,
                only: Vec::new(),
            },
        );
        let req = match sim0.sent().as_slice() {
            [Msg::Reload { req, .. }] => *req,
            other => panic!("{other:?}"),
        };
        let _ = sim1.sent();
        ctl(
            &mut s,
            &sim0,
            Msg::Reloaded {
                req,
                outcome: b"{not json".to_vec(),
            },
        );
        assert!(mgmt.sent().is_empty());
        // sim-1 never answers: the wait ends.
        let later = Instant::now() + crate::scripts::RELOAD_WAIT + Duration::from_secs(3);
        s.expire_reloads(later);
        let o = match mgmt.sent().as_slice() {
            [Msg::ReloadResult { req: 7, outcome }] => {
                serde_json::from_slice::<vn_mgmt::backend::ReloadOutcome>(outcome).unwrap()
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(o.took_ms, None, "the reload is not known to be complete");
        assert_eq!(o.errors.len(), 2, "{:?}", o.errors);
        assert!(o.errors.iter().any(|e| e.contains("unreadable")));
        assert!(o.errors.iter().any(|e| e.contains("no answer")));
        // With nobody running resources the answer comes at once.
        let (mut s2, _d2) = sup(false);
        let m2 = fake(&mut s2, ChildKind::Mgmt, 0);
        s2.procs.get_mut(&m2.id).unwrap().ready = true;
        ctl(
            &mut s2,
            &m2,
            Msg::ReloadRequest {
                req: 3,
                only: Vec::new(),
            },
        );
        assert!(matches!(
            m2.sent().as_slice(),
            [Msg::ReloadResult { req: 3, .. }]
        ));
    }

    /// A ready child double: a real process (`sleep`) whose exit reaches the supervisor as `Event::Exited`, and
    /// whose control channel is read so a `Stop` ends it at once.
    fn live_child(s: &mut Supervisor, kind: ChildKind, index: u32, node: u32) -> ChildId {
        let (ours, theirs) = control::pair().unwrap();
        let mut proc = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = proc.id();
        let id = s.next_id;
        s.next_id += 1;
        s.procs.insert(
            id,
            Proc {
                kind,
                index,
                name: crate::plan::child_name(kind, index),
                node,
                pid,
                ctl: Sender::new(Arc::new(ours)),
                inflight: Arc::new(AtomicUsize::new(0)),
                csr: kind.on_bus(),
                ready: true,
                listening: true,
                public_sent: false,
                serving: kind == ChildKind::Cm,
                barriers: Barriers(0),
                failed: 0,
                started: Instant::now(),
                stats: None,
                scripts: None,
                expected_exit: false,
                ring: None,
            },
        );
        let tx = s.tx.clone();
        std::thread::spawn(move || {
            let code = proc.wait().ok().and_then(|st| st.code());
            let _ = tx.send(Event::Exited(id, code));
        });
        std::thread::spawn(move || {
            while let Ok((m, _)) = control::recv(theirs.as_fd()) {
                if m == Msg::Stop {
                    kill(pid, true);
                }
            }
        });
        id
    }

    fn start_double(
        s: &mut Supervisor,
        kind: ChildKind,
        index: u32,
        node: u32,
    ) -> Result<ChildId, StartError> {
        Ok(live_child(s, kind, index, node))
    }

    /// A running tree of doubles (ca, cm, store, auth, one sim) with restarts started as doubles.
    fn tree() -> (Supervisor, tempfile::TempDir, BTreeMap<ChildKind, ChildId>) {
        let (mut s, d) = sup(false);
        s.test_start = Some(start_double);
        let mut ids = BTreeMap::new();
        for (k, node) in [
            (ChildKind::Ca, 0),
            (ChildKind::Cm, 2),
            (ChildKind::Store, 3),
            (ChildKind::Auth, 4),
            (ChildKind::Sim, 5),
        ] {
            ids.insert(k, live_child(&mut s, k, 0, node));
        }
        s.store_node = 3;
        s.auth_node = 4;
        (s, d, ids)
    }

    /// Kills `victims` in this order and queues their exits as the event pump does.
    fn kill_together(
        s: &mut Supervisor,
        ids: &BTreeMap<ChildKind, ChildId>,
        victims: &[ChildKind],
    ) {
        for k in victims {
            kill(s.procs[&ids[k]].pid, true);
        }
        let ok = s.pump(Duration::from_secs(5), |s| s.dead.len() == victims.len());
        assert!(ok, "the exits reached the supervisor");
        // The order of arrival is the order the regression needs: the dependent first.
        let order: Vec<ChildKind> = s.dead.iter().map(|d| d.p.kind).collect();
        if order != victims {
            let mut sorted = VecDeque::new();
            for k in victims {
                let i = s.dead.iter().position(|d| d.p.kind == *k).unwrap();
                sorted.push_back(s.dead.remove(i).unwrap());
            }
            s.dead = sorted;
        }
    }

    fn running(s: &Supervisor, k: ChildKind) -> usize {
        s.procs
            .values()
            .filter(|p| p.kind == k && p.ready && !p.expected_exit)
            .count()
    }

    /// W6code-10 regression: `auth` and the cell manager die together, `auth`'s exit queued first. Its restart used
    /// to need a NodeId from the dead cm, fail five times ("no cell manager") and stop the world (core child). Now the
    /// cm's exit is handled first and `auth` restarts after it.
    #[test]
    fn auth_and_cm_dying_together_both_recover() {
        let (mut s, _d, ids) = tree();
        kill_together(&mut s, &ids, &[ChildKind::Auth, ChildKind::Cm]);
        s.housekeeping();
        assert!(s.fatal.is_none(), "{:?}", s.fatal);
        assert!(s.safe_mode.is_empty(), "{:?}", s.safe_mode);
        for k in [
            ChildKind::Cm,
            ChildKind::Store,
            ChildKind::Auth,
            ChildKind::Sim,
        ] {
            assert_eq!(running(&s, k), 1, "{k:?} is back");
        }
        assert!(s.deferred.is_empty());
        let recovered: Vec<&str> = s.recoveries.iter().map(|r| r.child.as_str()).collect();
        assert!(
            recovered.contains(&"cm") && recovered.contains(&"auth"),
            "{recovered:?}"
        );
    }

    /// W6code-10 regression: a worker and the cell manager die together, the worker's exit first. Its restart used
    /// to fail five times, put `sim` into scoped safe mode, and the cm cascade then skipped every worker: a world
    /// without workers. Now the cascade restarts the worker and its own exit finds it replaced.
    #[test]
    fn a_worker_and_the_cm_dying_together_leave_a_world_with_workers() {
        let (mut s, _d, ids) = tree();
        kill_together(&mut s, &ids, &[ChildKind::Sim, ChildKind::Cm]);
        s.housekeeping();
        assert!(s.fatal.is_none(), "{:?}", s.fatal);
        assert!(!s.safe_mode.contains(&ChildKind::Sim), "{:?}", s.safe_mode);
        assert_eq!(running(&s, ChildKind::Sim), 1, "the world has its worker");
        assert_eq!(running(&s, ChildKind::Cm), 1);
    }

    /// W6code-10: a restart whose dependency is gone waits for it and does not count as a failed attempt; it runs
    /// once the dependency is back.
    #[test]
    fn a_restart_without_its_dependency_waits_and_runs_when_it_is_back() {
        let (mut s, _d, ids) = tree();
        // The CA is gone (its own restart is not handled yet); the worker dies.
        let ca = ids[&ChildKind::Ca];
        s.procs.get_mut(&ca).unwrap().ready = false;
        kill_together(&mut s, &ids, &[ChildKind::Sim]);
        let sim = s.dead.pop_front().unwrap();
        s.on_exit(sim);
        assert_eq!(s.deferred.len(), 1, "waits for the CA");
        assert!(s.safe_mode.is_empty() && s.fatal.is_none());
        assert_eq!(running(&s, ChildKind::Sim), 0);
        assert_eq!(s.crashes.get(&ChildKind::Sim).map(VecDeque::len), Some(1));
        s.housekeeping();
        assert_eq!(s.deferred.len(), 1, "still waiting");
        s.procs.get_mut(&ca).unwrap().ready = true;
        s.housekeeping();
        assert!(s.deferred.is_empty());
        assert_eq!(
            running(&s, ChildKind::Sim),
            1,
            "restarted once the CA is back"
        );
        assert_eq!(
            s.crashes.get(&ChildKind::Sim).map(VecDeque::len),
            Some(1),
            "the wait counted no crash"
        );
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

#[cfg(test)]
mod plugin_spawn_limit {
    use super::*;

    /// W6secu-12: a plugin host cannot churn worker processes; each group gets a burst, then one spawn per period,
    /// and another group keeps its own budget. Before the fix every `PluginSpawn` was served.
    #[test]
    fn plugin_worker_spawns_are_rate_limited_per_group() {
        let t0 = Instant::now();
        let (g, other) = (900u16, 901u16);
        for _ in 0..4 {
            assert!(plugin_spawn_allowed(g, t0));
        }
        assert!(!plugin_spawn_allowed(g, t0), "over the burst");
        assert!(plugin_spawn_allowed(other, t0), "groups are independent");
        assert!(plugin_spawn_allowed(g, t0 + PLUGIN_SPAWN_EVERY));
        assert!(!plugin_spawn_allowed(g, t0 + PLUGIN_SPAWN_EVERY));
    }
}
