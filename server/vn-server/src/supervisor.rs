// SPDX-License-Identifier: MIT OR Apache-2.0
//! The supervisor of the production layout (ADR-0001 rev 4 §4 I5 *Supervisor*).
//!
//! It holds no roles, secrets or listeners. It re-executes this binary into children in the start order
//! (`ca` → `cm` → `store` → `auth` → `mgmt` → `edge` → `sim-N`), each with:
//! - stdin `/dev/null`, stdout and stderr as pipes (lines relayed with control characters stripped and capped);
//! - an environment rebuilt from an allow-list (locale, time zone, log level); no secret in argv;
//! - exactly one inherited descriptor: its control socket (close-on-exec is cleared on that one descriptor only
//!   for the duration of the spawn, on this single spawner thread).
//!
//! Enrollment (B11): `cm` allocates each child's NodeId; the child generates its key and sends a CSR; the
//! supervisor relays it to `ca` and the issued chain back. The supervisor never sees a private key. Bus links:
//! one `SOCK_STREAM` pair per pair of bus children, passed with `SCM_RIGHTS`; the children run mTLS over it.
//!
//! **Death table** ([`crate::plan::ChildKind::death`]): every exit is reported to `cm` (deny-list everywhere, its
//! Cells fenced at once) and `ca`; a script or edge child is restarted alone with a fresh NodeId and links; a core
//! child whose NodeId others hold (`cm`, `store`, `auth`) restarts the whole tree below `ca`. Three exits of one kind
//! in ten minutes stop its restarts (scoped safe mode, I3). Recovery times are measured and reported.
//!
//! The supervisor parses only fixed-format control messages ([`crate::control::Msg::decode`] is total).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::BufRead;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::child::ChildSpec;
use crate::config::RunConfig;
use crate::control::{self, Msg, Sender};
use crate::plan::ChildKind;
use crate::sandbox::{self, Barriers, Check};

/// Environment variables a child inherits (ADR-0001 rev 4 §4 I5 spawn hygiene).
const ENV_ALLOW: [&str; 5] = ["LANG", "LC_ALL", "TZ", "VN_LOG", "RUST_BACKTRACE"];
/// Longest relayed output line (bytes).
const MAX_LINE: usize = 4096;
/// Restarts of one kind within [`SAFE_MODE_WINDOW`] before its restarts stop.
const SAFE_MODE_EXITS: usize = 3;
/// The scoped safe-mode window (I3 Q6).
const SAFE_MODE_WINDOW: Duration = Duration::from_secs(600);
/// How long a child may take to report ready.
const READY_TIMEOUT: Duration = Duration::from_secs(60);

type ChildId = u64;

enum Event {
    Ctl(ChildId, Msg, Vec<OwnedFd>),
    CtlClosed(ChildId),
    Exited(ChildId, Option<i32>),
}

struct Proc {
    kind: ChildKind,
    index: u32,
    name: String,
    node: u32,
    pid: u32,
    ctl: Sender,
    ready: bool,
    barriers: Barriers,
    failed: u32,
    started: Instant,
    stats: Option<Msg>,
}

/// A child at exit: `(name, pid, node, barriers, failed checks)`.
pub type ChildRow = (String, u32, u32, Vec<&'static str>, Vec<&'static str>);
/// A worker's last statistics: `(name, ticks, p50, p99, p99.9, max, entities, avatars, cell changes, overruns)`.
pub type WorkerRow = (String, u64, u32, u32, u32, u32, u32, u64, u64, u64);
/// Exits observed while pumping.
type Exits = Vec<(ChildId, Option<i32>)>;

/// One recovery, measured.
#[derive(Debug, Clone, Serialize)]
pub struct Recovery {
    /// The child that died.
    pub child: String,
    /// Exit status (None: killed by a signal).
    pub status: Option<i32>,
    /// Whether the tree below `ca` restarted.
    pub cascade: bool,
    /// Exit detected → replacement ready (ms).
    pub rto_ms: u64,
    /// The ADR's target (ms).
    pub target_ms: u64,
}

/// What the supervisor reports at exit.
#[derive(Debug, Clone, Serialize, Default)]
pub struct SupervisorSummary {
    /// Uptime (s).
    pub uptime_s: f64,
    /// Children at exit: `(name, pid, node, barriers, failed checks)`.
    pub children: Vec<ChildRow>,
    /// Why the world may not be public (TD4); `None` = every self-test passed with a barrier.
    pub public_refused: Option<String>,
    /// Recoveries.
    pub recoveries: Vec<Recovery>,
    /// Per-worker tick statistics: `(name, ticks, p50, p99, p99.9, max, entities, avatars, cell changes, overruns)`.
    pub workers: Vec<WorkerRow>,
    /// Worst p99 over workers (µs).
    pub tick_p99_us: u32,
    /// Longest tick over workers (µs).
    pub tick_max_us: u32,
}

struct Supervisor {
    cfg: RunConfig,
    exe: PathBuf,
    tx: mpsc::Sender<Event>,
    rx: mpsc::Receiver<Event>,
    procs: BTreeMap<ChildId, Proc>,
    next_id: ChildId,
    pending_issue: VecDeque<ChildId>,
    pending_alloc: VecDeque<mpsc::Sender<Option<u32>>>,
    cm_node: u32,
    store_node: u32,
    auth_node: u32,
    t0_ms: u64,
    exits: HashMap<ChildKind, VecDeque<Instant>>,
    recoveries: Vec<Recovery>,
    started: Instant,
    published: bool,
    spawn_lock: Arc<Mutex<()>>,
    /// Children whose exit was seen while pumping, waiting for the death table.
    dead: Vec<(ChildId, Proc, Option<i32>)>,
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

impl Supervisor {
    fn new(cfg: RunConfig) -> anyhow::Result<Self> {
        let (tx, rx) = mpsc::channel();
        Ok(Self {
            exe: std::env::current_exe()?,
            cfg,
            tx,
            rx,
            procs: BTreeMap::new(),
            next_id: 1,
            pending_issue: VecDeque::new(),
            pending_alloc: VecDeque::new(),
            cm_node: 0,
            store_node: 0,
            auth_node: 0,
            t0_ms: 0,
            exits: HashMap::new(),
            recoveries: Vec::new(),
            started: Instant::now(),
            published: false,
            spawn_lock: Arc::new(Mutex::new(())),
            dead: Vec::new(),
        })
    }

    fn spec(&self, node: u32) -> ChildSpec {
        ChildSpec {
            world: self.cfg.world.get(),
            profile: self.cfg.profile.as_str().to_owned(),
            node,
            cm: self.cm_node,
            store: self.store_node,
            auth: self.auth_node,
            t0_ms: self.t0_ms,
            partitions: self.cfg.partitions,
            map: self.cfg.map.clone(),
            edge_bind: self.cfg.edge_bind.to_string(),
            dev_tokens: self.cfg.dev_tokens,
            public: !self.cfg.edge_bind.ip().is_loopback(),
            up_hz: 30,
        }
    }

    /// Spawns one child (on this thread only: the parent-death signal follows the creating thread, V38).
    fn spawn(&mut self, kind: ChildKind, index: u32, node: u32) -> anyhow::Result<ChildId> {
        let (ours, theirs) = control::pair()?;
        let theirs_raw = theirs.as_raw_fd();
        let name = if kind == ChildKind::Sim {
            format!("sim-{index}")
        } else {
            kind.name().to_owned()
        };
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
        sender.send(&Msg::Start(serde_json::to_vec(&self.spec(node))?), &[])?;
        let mut child = child;
        if let Some(o) = child.stdout.take() {
            relay_output(name.clone(), o);
        }
        if let Some(e) = child.stderr.take() {
            relay_output(name.clone(), e);
        }
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name(format!("ctl-{name}"))
            .spawn(move || {
                loop {
                    match control::recv(ours.as_fd()) {
                        Ok((m, fds)) => {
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
        self.procs.insert(
            id,
            Proc {
                kind,
                index,
                name,
                node,
                pid,
                ctl: sender,
                ready: false,
                barriers: Barriers(0),
                failed: 0,
                started: Instant::now(),
                stats: None,
            },
        );
        Ok(id)
    }

    fn ca(&self) -> Option<&Proc> {
        self.procs.values().find(|p| p.kind == ChildKind::Ca)
    }
    fn cm(&self) -> Option<&Proc> {
        self.procs.values().find(|p| p.kind == ChildKind::Cm)
    }

    /// Links `id` to every ready bus child.
    fn link_all(&mut self, id: ChildId) {
        let Some(me) = self.procs.get(&id) else {
            return;
        };
        if !me.kind.on_bus() {
            return;
        }
        let (my_node, my_kind, my_ctl) = (me.node, me.kind, me.ctl.clone());
        let peers: Vec<(u32, ChildKind, Sender)> = self
            .procs
            .iter()
            .filter(|(pid, p)| **pid != id && p.ready && p.kind.on_bus())
            .map(|(_, p)| (p.node, p.kind, p.ctl.clone()))
            .collect();
        for (node, kind, ctl) in peers {
            let Ok((a, b)) = control::stream_pair() else {
                continue;
            };
            let _ = my_ctl.send(
                &Msg::Link {
                    peer: node,
                    peer_kind: kind.code(),
                    client: true,
                },
                &[a.as_fd()],
            );
            let _ = ctl.send(
                &Msg::Link {
                    peer: my_node,
                    peer_kind: my_kind.code(),
                    client: false,
                },
                &[b.as_fd()],
            );
        }
    }

    /// Handles one event; returns the id of a child that exited, if any.
    fn handle(&mut self, ev: Event) -> Option<(ChildId, Option<i32>)> {
        match ev {
            Event::Ctl(id, msg, _fds) => {
                let kind = self.procs.get(&id).map(|p| p.kind);
                match (kind, msg) {
                    (Some(k), Msg::Csr { node, der }) => {
                        // The NodeId must be the one cm allocated for this child (cm allocates its own).
                        let expected = self.procs.get(&id).map_or(0, |p| p.node);
                        if k != ChildKind::Cm && node != expected {
                            tracing::error!(
                                child = id,
                                node,
                                expected,
                                "CSR for a foreign NodeId refused"
                            );
                            return None;
                        }
                        if k == ChildKind::Cm
                            && let Some(p) = self.procs.get_mut(&id)
                        {
                            p.node = node;
                        }
                        if let Some(ca) = self.ca() {
                            let _ = ca.ctl.send(
                                &Msg::Issue {
                                    node,
                                    kind: k.code(),
                                    csr: der,
                                },
                                &[],
                            );
                            self.pending_issue.push_back(id);
                        }
                    }
                    (Some(ChildKind::Ca), Msg::Issued { chain, root }) => {
                        if let Some(to) = self.pending_issue.pop_front()
                            && let Some(p) = self.procs.get(&to)
                        {
                            let _ = p.ctl.send(&Msg::Credentials { chain, root }, &[]);
                        }
                    }
                    (Some(ChildKind::Ca), Msg::Failed { message, .. }) => {
                        let to = self.pending_issue.pop_front();
                        tracing::error!(child = ?to, message = %strip(&String::from_utf8_lossy(&message)), "ca refused a certificate");
                    }
                    (Some(ChildKind::Cm), Msg::NodeAllocated { node }) => {
                        if let Some(w) = self.pending_alloc.pop_front() {
                            let _ = w.send(Some(node));
                        }
                    }
                    (Some(ChildKind::Cm), Msg::Failed { message, .. }) => {
                        tracing::error!(message = %strip(&String::from_utf8_lossy(&message)), "cm refused");
                        if let Some(w) = self.pending_alloc.pop_front() {
                            let _ = w.send(None);
                        }
                    }
                    (
                        Some(k),
                        Msg::Ready {
                            node,
                            t0_ms,
                            selftest_failed,
                            barriers,
                        },
                    ) => {
                        if k == ChildKind::Cm {
                            self.cm_node = node;
                            self.t0_ms = t0_ms;
                        }
                        if let Some(p) = self.procs.get_mut(&id) {
                            p.ready = true;
                            p.barriers = Barriers(barriers);
                            p.failed = selftest_failed;
                            if node != 0 {
                                p.node = node;
                            }
                            tracing::info!(child = %p.name, node = p.node, barriers = ?p.barriers.names(), selftest_failed = ?Check::names(selftest_failed), ready_ms = p.started.elapsed().as_millis() as u64, "child ready");
                        }
                        self.link_all(id);
                    }
                    (Some(ChildKind::Sim), m @ Msg::TickStats { .. }) => {
                        if let Some(p) = self.procs.get_mut(&id) {
                            p.stats = Some(m);
                        }
                    }
                    (_, other) => {
                        tracing::debug!(child = id, msg = ?other, "unexpected control message");
                    }
                }
                None
            }
            Event::CtlClosed(id) => {
                tracing::debug!(child = id, "control channel closed");
                None
            }
            Event::Exited(id, st) => Some((id, st)),
        }
    }

    /// Pumps events until `done` or `timeout`; exits seen meanwhile are returned for the death table.
    fn pump_until(
        &mut self,
        timeout: Duration,
        mut done: impl FnMut(&Self) -> bool,
    ) -> Result<Exits, Exits> {
        let deadline = Instant::now() + timeout;
        let mut exits = Vec::new();
        loop {
            if done(self) {
                return Ok(exits);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(exits);
            }
            match self.rx.recv_timeout(left.min(Duration::from_millis(100))) {
                Ok(ev) => {
                    if let Some((x, st)) = self.handle(ev) {
                        // Mark the exit at once so `done` can see it; the death table runs after the pump.
                        if let Some(p) = self.procs.remove(&x) {
                            self.dead.push((x, p, st));
                        }
                        exits.push((x, st));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(exits),
            }
        }
    }

    /// Starts one child and waits until it is ready.
    fn start(&mut self, kind: ChildKind, index: u32) -> anyhow::Result<ChildId> {
        let node = match kind {
            ChildKind::Ca | ChildKind::Cm | ChildKind::Mgmt => 0,
            _ => self.alloc_node(kind)?,
        };
        match kind {
            ChildKind::Store => self.store_node = node,
            ChildKind::Auth => self.auth_node = node,
            _ => {}
        }
        let id = self.spawn(kind, index, node)?;
        // Ready, or gone (its exit is in the event stream: stop waiting at once).
        let r = self.pump_until(READY_TIMEOUT, |s| s.procs.get(&id).is_none_or(|p| p.ready));
        let ok = r.is_ok() && self.procs.get(&id).is_some_and(|p| p.ready);
        if !ok {
            if let Some(p) = self.procs.remove(&id) {
                self.kill(p.pid, true);
            }
            self.dead.retain(|(x, _, _)| *x != id);
            anyhow::bail!("{} did not become ready", kind.name());
        }
        // Other children that died meanwhile go through the death table now.
        let others: Vec<(ChildId, Option<i32>)> =
            self.dead.iter().map(|(x, _, st)| (*x, *st)).collect();
        for (x, st) in others {
            self.on_exit(x, st);
        }
        Ok(id)
    }

    fn alloc_node(&mut self, kind: ChildKind) -> anyhow::Result<u32> {
        let Some(cm) = self.cm() else {
            anyhow::bail!("no cell manager");
        };
        let (w_tx, w_rx) = mpsc::channel();
        cm.ctl.send(&Msg::AllocNode { kind: kind.code() }, &[])?;
        self.pending_alloc.push_back(w_tx);
        let mut got = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while got.is_none() && Instant::now() < deadline {
            match self.rx.recv_timeout(Duration::from_millis(50)) {
                Ok(ev) => {
                    if let Some((x, st)) = self.handle(ev) {
                        self.on_exit(x, st);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            if let Ok(r) = w_rx.try_recv() {
                got = Some(r);
            }
        }
        match got.flatten() {
            Some(n) => Ok(n),
            None => anyhow::bail!("cm did not allocate a NodeId for {}", kind.name()),
        }
    }

    fn start_tree(&mut self) -> anyhow::Result<()> {
        if self.ca().is_none() {
            self.start(ChildKind::Ca, 0)?;
        }
        self.start(ChildKind::Cm, 0)?;
        self.start(ChildKind::Store, 0)?;
        self.start(ChildKind::Auth, 0)?;
        if !self.procs.values().any(|p| p.kind == ChildKind::Mgmt) {
            self.start(ChildKind::Mgmt, 0)?;
        }
        self.start(ChildKind::Edge, 0)?;
        for i in 0..self.cfg.worker_count() {
            self.start(ChildKind::Sim, i)?;
        }
        self.gate_public();
        Ok(())
    }

    /// TD4: the world becomes public only if every edge and script child passed its self-test with a barrier.
    fn gate_public(&mut self) {
        let results: Vec<(ChildKind, Barriers, u32)> = self
            .procs
            .values()
            .filter(|p| p.ready)
            .map(|p| (p.kind, p.barriers, p.failed))
            .collect();
        let verdict = sandbox::public_allowed(&results);
        let wants_public = !self.cfg.edge_bind.ip().is_loopback();
        match (&verdict, wants_public) {
            (Ok(()), true) => {
                for p in self.procs.values().filter(|p| p.kind == ChildKind::Edge) {
                    let _ = p.ctl.send(&Msg::GoPublic, &[]);
                }
                self.published = true;
                tracing::info!("every self-test passed: the edge may open its public listener");
            }
            (Err(why), true) => {
                tracing::error!(reason = %why, "world refused public exposure (TD4); the edge stays closed. `vn doctor --hosting` names the barrier (TODO(M2))");
            }
            (Ok(()), false) => tracing::info!("loopback world; self-tests passed"),
            (Err(why), false) => {
                tracing::warn!(reason = %why, "loopback world; the I5 self-test did not pass (it would refuse public exposure)");
            }
        }
    }

    fn kill(&self, pid: u32, hard: bool) {
        if let Some(p) = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap_or(0)) {
            let sig = if hard {
                rustix::process::Signal::KILL
            } else {
                rustix::process::Signal::TERM
            };
            let _ = rustix::process::kill_process(p, sig);
        }
    }

    /// The death table.
    fn on_exit(&mut self, id: ChildId, status: Option<i32>) {
        let p = match self.procs.remove(&id) {
            Some(p) => p,
            None => match self.dead.iter().position(|(x, _, _)| *x == id) {
                Some(i) => self.dead.swap_remove(i).1,
                None => return,
            },
        };
        let detected = Instant::now();
        tracing::warn!(child = %p.name, pid = p.pid, node = p.node, ?status, effect = p.kind.death().effect, "child exited");
        if p.node != 0 {
            for t in [self.cm(), self.ca()].into_iter().flatten() {
                let _ = t.ctl.send(&Msg::ChildExited { node: p.node }, &[]);
            }
        }
        let q = self.exits.entry(p.kind).or_default();
        q.push_back(detected);
        while q
            .front()
            .is_some_and(|t| detected.saturating_duration_since(*t) > SAFE_MODE_WINDOW)
        {
            q.pop_front();
        }
        if q.len() >= SAFE_MODE_EXITS {
            tracing::error!(
                kind = p.kind.name(),
                exits = q.len(),
                "scoped safe mode: this child kind is not restarted again (I3 Q6)"
            );
            return;
        }
        let policy = p.kind.death();
        let restarted = if policy.cascade {
            // Everyone below ca holds this NodeId: restart the tree.
            let ids: Vec<ChildId> = self
                .procs
                .iter()
                .filter(|(_, q)| q.kind != ChildKind::Ca && q.kind != ChildKind::Mgmt)
                .map(|(i, _)| *i)
                .collect();
            for i in &ids {
                if let Some(q) = self.procs.get(i) {
                    let _ = q.ctl.send(&Msg::Stop, &[]);
                }
            }
            let _ = self.pump_until(Duration::from_secs(5), |s| {
                ids.iter().all(|i| !s.procs.contains_key(i))
            });
            for i in &ids {
                if let Some(q) = self.procs.remove(i) {
                    self.kill(q.pid, true);
                }
            }
            self.start_tree().map(|()| 0)
        } else {
            self.start(p.kind, p.index).map(|_| 0)
        };
        match restarted {
            Ok(_) => {
                let rto = detected.elapsed();
                tracing::info!(child = %p.name, rto_ms = rto.as_millis() as u64, target_ms = policy.rto.as_millis() as u64, "recovered");
                self.recoveries.push(Recovery {
                    child: p.name.clone(),
                    status,
                    cascade: policy.cascade,
                    rto_ms: u64::try_from(rto.as_millis()).unwrap_or(u64::MAX),
                    target_ms: u64::try_from(policy.rto.as_millis()).unwrap_or(u64::MAX),
                });
            }
            Err(e) => tracing::error!(child = %p.name, error = %e, "restart failed"),
        }
    }

    fn summary(&self) -> SupervisorSummary {
        let mut s = SupervisorSummary {
            uptime_s: self.started.elapsed().as_secs_f64(),
            public_refused: sandbox::public_allowed(
                &self
                    .procs
                    .values()
                    .filter(|p| p.ready)
                    .map(|p| (p.kind, p.barriers, p.failed))
                    .collect::<Vec<_>>(),
            )
            .err(),
            recoveries: self.recoveries.clone(),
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
            if let Some(p) = self.procs.get(i) {
                let _ = p.ctl.send(&Msg::Stop, &[]);
            }
        }
        // Collect final statistics and exits.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.procs.is_empty() && Instant::now() < deadline {
            match self.rx.recv_timeout(Duration::from_millis(100)) {
                Ok(Event::Exited(id, _)) => {
                    self.procs.remove(&id);
                }
                Ok(ev) => {
                    let _ = self.handle(ev);
                }
                Err(_) => {}
            }
        }
        for p in self.procs.values() {
            self.kill(p.pid, true);
        }
    }
}

/// Runs the production layout until a signal or `duration`.
pub fn run(
    cfg: &RunConfig,
    duration: Option<Duration>,
    stats_out: Option<&Path>,
) -> anyhow::Result<()> {
    sandbox::harden_supervisor();
    let mut sup = Supervisor::new(cfg.clone())?;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let stop = stop.clone();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .name("signals".to_owned())
            .spawn(move || {
                rt.block_on(crate::cli::wait_for_stop(duration));
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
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
    if let Err(e) = &started {
        tracing::error!(error = %e, "world start failed");
    } else {
        eprintln!(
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
        );
    }
    while started.is_ok() && !stop.load(std::sync::atomic::Ordering::Relaxed) {
        match sup.rx.recv_timeout(Duration::from_millis(200)) {
            Ok(ev) => {
                if let Some((id, st)) = sup.handle(ev) {
                    sup.on_exit(id, st);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let summary = sup.summary();
    sup.shutdown();
    eprintln!(
        "vn-server: stopped | workers {} | worst tick p99 {} us, max {} us | recoveries {} | public refused: {:?}",
        summary.workers.len(),
        summary.tick_p99_us,
        summary.tick_max_us,
        summary.recoveries.len(),
        summary.public_refused
    );
    if let Some(p) = stats_out {
        std::fs::write(p, serde_json::to_string_pretty(&summary)?)?;
    }
    started
}

/// `vn-server self-test`: runs a script child and an edge child under the sandbox in a scratch world and reports.
pub fn self_test_command(json: bool) -> ExitCode {
    let dir = std::env::temp_dir().join(format!("vn-selftest-{}", std::process::id()));
    let r = (|| -> anyhow::Result<SupervisorSummary> {
        std::fs::create_dir_all(&dir)?;
        let o = crate::config::Overrides {
            profile: Some(crate::config::Profile::Dev),
            single_process: Some(false),
            workers: Some(1),
            bind: Some("127.0.0.1:0".parse()?),
            ..crate::config::Overrides::default()
        };
        let cfg = crate::config::resolve(&dir, &o).map_err(|e| anyhow::anyhow!("{e}"))?;
        sandbox::harden_supervisor();
        let mut sup = Supervisor::new(cfg)?;
        sup.start_tree()?;
        let s = sup.summary();
        sup.shutdown();
        Ok(s)
    })();
    let _ = std::fs::remove_dir_all(&dir);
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
}
