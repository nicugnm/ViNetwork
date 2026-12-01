// SPDX-License-Identifier: MIT OR Apache-2.0
//! A running `vn-server` world for the process-level exit tests (contracts §6 M1 row: child abort, cm/store/auth
//! kills within RTO, restart of an initialised world; M2: the fail-closed public gate).
//!
//! Everything observed here comes from the **real binary** ([`crate::process::server_binary`]) and real clients
//! (`vn-client-core` over vn-net, through `vn_bot::vnnet`):
//!
//! - the supervisor's entity **census** (target `vn_server::census`, logged every second at debug level by both
//!   layouts): the count, XOR and wrapping sum of a hash of every hosted EntityId over the ready workers, plus the
//!   avatars each worker spawned in its process lifetime. "The same set" (count, XOR and sum equal) is how 0 lost
//!   and 0 duplicated entities are checked; a worker's avatar counter is how "no new avatar" is checked;
//! - the `--stats-out` JSON summary (recoveries with the supervisor's RTO, crash-ring attributions, safe mode);
//! - `vn admin status` over the management socket (child names, states, pids, restart counts);
//! - `/proc` (child pids from their `--kind K --index I` command lines, orphans, UDP listeners).
//!
//! A missing binary is reported as `BLOCKED` by the tests, never as a pass. Every number chosen here is
//! `[INVENTED]` test data.

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vn_bot::fleet::FleetConfig;
use vn_bot::vnnet::{Target, Tokens, VnNetConfig, VnNetReport, run_vn_net};
use vn_mockworld::{MockMap, Scenario};

use crate::process::{processes, server_binary};

/// The recovery time objective of a child kind (ADR-0001 rev 4 death table, as `vn-server` implements it).
pub fn rto(kind: vn_server::plan::ChildKind) -> Duration {
    kind.death().rto
}

/// Only checkpointed entities survive a crash (contracts C5/C6): one checkpoint interval of the dev world plus a
/// 2 s margin, waited after the census settled and before a kill or a stop.
pub fn checkpointed() -> Duration {
    vn_server::world::World::build(vn_server::world::MapSpec::default())
        .map(|w| w.worker_config().checkpoint_interval.as_duration())
        .unwrap_or(Duration::from_secs(5))
        + Duration::from_secs(2)
}

/// One census line of the supervisor (`vn_server::census`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Census {
    /// Hosted entities over every ready worker.
    pub entities: u64,
    /// XOR of the entity hashes.
    pub xor: u64,
    /// Wrapping sum of the entity hashes.
    pub sum: u64,
    /// Reporting workers.
    pub workers: u64,
    /// `sim-N:entities/avatars spawned,...`.
    pub per_worker: String,
}

impl Census {
    /// The same set of EntityIds (count, XOR and sum of their hashes).
    pub fn same_set(&self, o: &Census) -> bool {
        (self.entities, self.xor, self.sum) == (o.entities, o.xor, o.sum)
    }

    /// This set without the entity `e` (its [`vn_server::roles::worker::census_hash`] removed).
    pub fn without(&self, e: u64) -> Census {
        let h = vn_server::roles::worker::census_hash(e);
        Census {
            entities: self.entities.saturating_sub(1),
            xor: self.xor ^ h,
            sum: self.sum.wrapping_sub(h),
            workers: self.workers,
            per_worker: String::new(),
        }
    }

    /// Avatars spawned by worker `name` in its process lifetime, if it reported.
    pub fn avatars_of(&self, name: &str) -> Option<u64> {
        self.per_worker.split(',').find_map(|w| {
            let (n, rest) = w.split_once(':')?;
            (n == name).then(|| rest.split_once('/')?.1.parse().ok())?
        })
    }

    /// Avatars spawned, summed over the reporting workers.
    pub fn avatars(&self) -> u64 {
        self.per_worker
            .split(',')
            .filter_map(|w| w.split_once('/')?.1.parse::<u64>().ok())
            .sum()
    }

    /// Entities worker `name` hosts on this line, if it reported.
    pub fn entities_of(&self, name: &str) -> Option<u64> {
        self.per_worker.split(',').find_map(|w| {
            let (n, rest) = w.split_once(':')?;
            (n == name).then(|| rest.split_once('/')?.0.parse().ok())?
        })
    }

    /// The reporting worker hosting the most entities on this line, and how many (a kill of it is meaningful only if
    /// it hosts at least one: W3code-6).
    pub fn busiest(&self) -> Option<(String, u64)> {
        self.per_worker
            .split(',')
            .filter_map(|w| {
                let (n, rest) = w.split_once(':')?;
                let e: u64 = rest.split_once('/')?.0.parse().ok()?;
                Some((n.to_owned(), e))
            })
            .max_by_key(|(_, e)| *e)
    }
}

/// Parses one census line of the supervisor (`vn_server::census`), `None` for any other line.
fn census_line(line: &str) -> Option<Census> {
    if !(line.contains("vn_server::census") && line.contains(" entities=")) {
        return None;
    }
    Some(Census {
        entities: field(line, "entities")?.parse().ok()?,
        xor: field(line, "xor")?.parse().ok()?,
        sum: field(line, "sum")?.parse().ok()?,
        workers: field(line, "workers")?.parse().ok()?,
        per_worker: field(line, "per_worker").unwrap_or_default(),
    })
}

/// The supervisor's `child exited` line of a cell worker (`child=sim-N`), logged when it takes the death from its
/// queue and before it restarts the worker.
fn is_worker_exit(line: &str) -> bool {
    line.contains("vn_server::supervisor")
        && line.contains("child exited")
        && line.contains(" child=sim-")
}

/// The decision of [`World::census_back`] on the log text so far: after census line `mark`, the loss (a census line
/// without `want`'s set, or a cell worker's `child exited` line; at once without `need_loss`) followed by a census
/// line from all `workers` that shows exactly that set.
fn set_back_in(log: &str, want: &Census, mark: usize, need_loss: bool, workers: u64) -> bool {
    let mut lost = !need_loss;
    let mut seen = 0usize;
    for line in log.lines() {
        if let Some(c) = census_line(line) {
            seen += 1;
            if seen <= mark {
                continue;
            }
            let full = c.workers == workers && c.same_set(want);
            if !lost {
                lost = !full;
            } else if full {
                return true;
            }
        } else if seen >= mark && is_worker_exit(line) {
            lost = true;
        }
    }
    false
}

/// The decision of [`World::missing_entity`] on the log text.
fn decode_missing(log: &str, want: &Census, now: &Census) -> Option<u64> {
    if now.entities.checked_add(1) != Some(want.entities) {
        return None;
    }
    let h = want.xor ^ now.xor;
    if want.sum.wrapping_sub(now.sum) != h {
        return None;
    }
    let is = |e: u64| vn_server::roles::worker::census_hash(e) == h;
    let named = log.split("entity=").skip(1).filter_map(|r| {
        r.split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse::<u64>()
            .ok()
    });
    let mut found = None;
    for e in named {
        if is(e) {
            found = Some(e);
            break;
        }
    }
    found.or_else(|| (0..1u64 << 22).find(|e| is(*e)))
}

/// The decision of [`World::offering_since`] on a log excerpt.
fn offering_in(log: &str, min_refusals: usize) -> Vec<StuckOffer> {
    let mut by: std::collections::BTreeMap<u64, StuckOffer> = std::collections::BTreeMap::new();
    for line in log.lines().filter(|l| l.contains("vn_cell_worker::cell")) {
        let Some(e) = field(line, "entity").and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        let s = by.entry(e).or_insert_with(|| StuckOffer {
            entity: e,
            ..StuckOffer::default()
        });
        if line.contains("offer refused: active again") {
            s.refusals += 1;
            s.cell = field(line, "cell").unwrap_or_default();
            s.target = field(line, "target").unwrap_or_default();
        } else if line.contains("offer refused ") {
            s.why = field(line, "why").unwrap_or_default();
        } else if line.contains("escalating") {
            s.escalations += 1;
            s.cell = field(line, "cell").unwrap_or_default();
        } else if line.contains("accept: committed, entity handed off") {
            s.refusals = 0;
            s.escalations = 0;
        }
    }
    by.into_values()
        .filter(|s| s.refusals >= min_refusals.max(1) || s.escalations > 0)
        .collect()
}

/// An entity whose handoff did not complete, as the cell workers logged it (see [`World::offering_since`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StuckOffer {
    /// The EntityId.
    pub entity: u64,
    /// Offers of it refused in a row (`offer refused: active again`, debug) with no completed handoff after them.
    pub refusals: usize,
    /// Offers of it that went unanswered for 1 s (`offer unanswered for 1 s; escalating`, WARN).
    pub escalations: usize,
    /// The Cell that keeps offering it (from the last refusal or escalation).
    pub cell: String,
    /// The target Cell of the last refused Offer.
    pub target: String,
    /// The refusing Cell's reason for the last refusal (`why=`), if logged.
    pub why: String,
}

/// Security-event lines of a `vn-server` log (threat model §9): the gateway's (`vn::security` target, field
/// `type="…"`, subject `session=Some(N)`) and the Cells' (field `ty="…"`, subject `session=Some(SessionId(N))`).
pub fn security_events(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|l| l.contains("vn::security") || l.contains(" ty=\""))
        .collect()
}

/// The security-event lines whose subject is one of `sessions`.
pub fn security_events_for<'a>(log: &'a str, sessions: &[u64]) -> Vec<&'a str> {
    security_events(log)
        .into_iter()
        .filter(|l| sessions.iter().any(|s| names_session(l, *s)))
        .collect()
}

/// `line` names session `s` as its subject, in any of the forms the emitters use.
fn names_session(line: &str, s: u64) -> bool {
    let wrapped = format!("session=Some({s})");
    let typed = format!("session=Some(SessionId({s}))");
    let bare = format!("session={s}");
    line.contains(&wrapped)
        || line.contains(&typed)
        || line.split_whitespace().any(|w| w == bare.as_str())
}

/// How far the wall clock moved against the monotonic clock since [`WallDrift::start`]. On the WSL2 host of this
/// project `CLOCK_REALTIME` steps about +1.8 s every ~31 s; the recovery tests print what the host did during their
/// run, so a pass on a host without steps is not read as "tested under wall-clock steps".
#[derive(Debug, Clone, Copy)]
pub struct WallDrift {
    wall: std::time::SystemTime,
    mono: Instant,
}

impl WallDrift {
    /// Starts measuring now.
    pub fn start() -> Self {
        Self {
            wall: std::time::SystemTime::now(),
            mono: Instant::now(),
        }
    }

    /// Wall time elapsed minus monotonic time elapsed, in milliseconds (positive: the wall clock stepped forward).
    pub fn ms(&self) -> i64 {
        let mono = self.mono.elapsed().as_millis() as i64;
        let wall = match std::time::SystemTime::now().duration_since(self.wall) {
            Ok(d) => d.as_millis() as i64,
            Err(e) => -(e.duration().as_millis() as i64),
        };
        wall - mono
    }
}

fn field(line: &str, key: &str) -> Option<String> {
    let pat = format!(" {key}=");
    let i = line.find(&pat)? + pat.len();
    let rest = &line[i..];
    if let Some(r) = rest.strip_prefix('"') {
        return Some(r.split('"').next()?.to_owned());
    }
    Some(rest.split_whitespace().next()?.to_owned())
}

/// Polls `f` every 50 ms until it holds or `limit` passed; returns the elapsed time if it held.
pub fn wait_for(limit: Duration, mut f: impl FnMut() -> bool) -> Option<Duration> {
    let t = Instant::now();
    loop {
        if f() {
            return Some(t.elapsed());
        }
        if t.elapsed() >= limit {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A loopback UDP address that was free a moment ago.
pub fn free_udp() -> SocketAddr {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 47_650)))
}

/// Direct, live (non-zombie) children of `parent`: `(pid, cmdline)`.
pub fn children_of(parent: u32) -> Vec<(u32, String)> {
    processes()
        .into_iter()
        .filter(|p| p.ppid == parent && p.state != 'Z')
        .map(|p| (p.pid, p.cmdline))
        .collect()
}

/// True while `pid` exists and is not a zombie.
pub fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.contains(") Z "))
}

/// True if some UDP socket on this host is bound to local `port` (`/proc/net/udp`, `/proc/net/udp6`).
pub fn udp_port_bound(port: u16) -> bool {
    let want = format!(":{port:04X}");
    ["/proc/net/udp", "/proc/net/udp6"].iter().any(|f| {
        std::fs::read_to_string(f).is_ok_and(|t| {
            t.lines()
                .skip(1)
                .filter_map(|l| l.split_whitespace().nth(1))
                .any(|local| local.ends_with(&want))
        })
    })
}

/// `kill -<sig> pid`.
pub fn signal(pid: u32, sig: &str) -> bool {
    Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

/// Where full server logs are kept for post-mortems (never under the repository: `$CARGO_TARGET_DIR/vn-it-logs`,
/// else the system temporary directory).
pub fn log_dir() -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let d = base.join("vn-it-logs");
    let _ = std::fs::create_dir_all(&d);
    d
}

/// Cap on the captured log kept in memory (the tail is kept).
const LOG_CAP: usize = 32 << 20;

/// How a world is started.
#[derive(Debug, Clone)]
pub struct Launch {
    /// The production child layout (`--children`: a supervisor and its children) instead of one process.
    pub children: bool,
    /// Cell workers.
    pub workers: u32,
    /// `--duration` (s): the world stops by itself after this.
    pub duration_s: u32,
    /// More `run` arguments.
    pub extra: Vec<String>,
    /// A wrapper program and its arguments run in front of `vn-server` (e.g. the no-Landlock seccomp wrapper).
    pub wrapper: Option<(PathBuf, Vec<String>)>,
    /// More `--log` filter directives, appended to the default filter (or to `VN_IT_SERVER_LOG`).
    pub log: Vec<String>,
}

impl Launch {
    /// The child layout, 2 workers, `duration_s` seconds.
    pub fn children(duration_s: u32) -> Self {
        Self {
            children: true,
            workers: 2,
            duration_s,
            extra: Vec::new(),
            wrapper: None,
            log: Vec::new(),
        }
    }
    /// The one-process dev layout, 2 workers.
    pub fn dev(duration_s: u32) -> Self {
        Self {
            children: false,
            ..Self::children(duration_s)
        }
    }
    /// Adds `run` arguments.
    pub fn arg(mut self, a: &str) -> Self {
        self.extra.push(a.to_owned());
        self
    }
    /// Adds a `--log` filter directive (e.g. `vn_cell_worker::cell=debug` for the transfer lines
    /// [`World::offering_since`] reads).
    pub fn log(mut self, directive: &str) -> Self {
        self.log.push(directive.to_owned());
        self
    }
}

/// A `vn-server run --profile dev` with its stderr captured.
pub struct World {
    /// The process (supervisor in the child layout).
    pub child: Child,
    /// Its pid.
    pub pid: u32,
    /// Where clients connect (loopback, also for a `0.0.0.0` bind).
    pub addr: SocketAddr,
    /// The data directory.
    pub dir: PathBuf,
    /// The `--stats-out` file.
    pub stats: PathBuf,
    /// The child layout.
    pub children: bool,
    /// The full log on disk.
    pub log_file: PathBuf,
    workers: u64,
    log: Arc<Mutex<String>>,
}

impl World {
    /// Starts a world in `dir` bound to `addr`. `Err` only if the binary cannot be found or spawned (BLOCKED).
    pub fn start(dir: &Path, addr: SocketAddr, l: &Launch) -> Result<World, String> {
        let bin = server_binary()?;
        let stats = dir.with_extension(format!("stats-{}.json", nanos()));
        let mut cmd = match &l.wrapper {
            Some((w, args)) => {
                let mut c = Command::new(w);
                c.args(args).arg(&bin);
                c
            }
            None => Command::new(&bin),
        };
        // `VN_IT_SERVER_LOG` widens the server's log filter for a debugging run (the census must stay at debug).
        let mut filter = std::env::var("VN_IT_SERVER_LOG")
            .unwrap_or_else(|_| "info,vn_server::census=debug".to_owned());
        for d in &l.log {
            filter.push(',');
            filter.push_str(d);
        }
        cmd.args(["--log", &filter])
            .args(["run", "--profile", "dev", "--workers"])
            .arg(l.workers.to_string())
            .arg("--duration")
            .arg(l.duration_s.to_string());
        if l.children {
            cmd.arg("--children");
        }
        let mut child = cmd
            .arg("--data-dir")
            .arg(dir)
            .arg("--bind")
            .arg(addr.to_string())
            .arg("--stats-out")
            .arg(&stats)
            .args(&l.extra)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
        let pid = child.id();
        let log = Arc::new(Mutex::new(String::new()));
        let log_file = log_dir().join(format!("vn-server-{pid}-{}.log", nanos()));
        eprintln!(
            "vn-server {} pid {pid}: full log in {}",
            bin.display(),
            log_file.display()
        );
        if let Some(mut err) = child.stderr.take() {
            let log = log.clone();
            let mut file = std::fs::File::create(&log_file).ok();
            std::thread::spawn(move || {
                let mut b = [0u8; 16384];
                loop {
                    let n = err.read(&mut b).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    if let Some(f) = file.as_mut() {
                        use std::io::Write;
                        let _ = f.write_all(&b[..n]);
                    }
                    let mut s = log.lock().unwrap();
                    s.push_str(&String::from_utf8_lossy(&b[..n]));
                    if s.len() > LOG_CAP {
                        let mut c = s.len() - LOG_CAP / 2;
                        while !s.is_char_boundary(c) {
                            c += 1;
                        }
                        s.drain(..c);
                    }
                }
            });
        }
        let addr = if addr.ip().is_unspecified() {
            SocketAddr::from(([127, 0, 0, 1], addr.port()))
        } else {
            addr
        };
        Ok(World {
            child,
            pid,
            addr,
            dir: dir.to_path_buf(),
            stats,
            children: l.children,
            log_file,
            workers: u64::from(l.workers),
            log,
        })
    }

    /// The captured log so far.
    pub fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// The log from byte `from` on (a mark taken with `log().len()`).
    pub fn log_since(&self, from: usize) -> String {
        self.log().get(from..).unwrap_or_default().to_owned()
    }

    /// The last `n` lines of the log (for failure messages).
    pub fn tail(&self, n: usize) -> String {
        let l = self.log();
        let lines: Vec<&str> = l.lines().collect();
        lines[lines.len().saturating_sub(n)..].join("\n")
    }

    /// Waits for "every child ready" and every worker process (child layout), or the banner and a census from
    /// every worker (dev layout). `Err` with the log tail otherwise.
    pub fn wait_ready(&mut self, limit: Duration) -> Result<(), String> {
        let workers = self.workers;
        let ok = wait_for(limit, || {
            if self.child.try_wait().ok().flatten().is_some() {
                return true;
            }
            if self.children {
                self.log().contains("every child ready")
                    && children_of(self.pid)
                        .iter()
                        .filter(|(_, c)| c.contains("--kind sim"))
                        .count() as u64
                        == workers
            } else {
                self.log().contains("(one process, in-process bus")
                    && self.census().is_some_and(|c| c.workers == workers)
            }
        });
        if let Some(code) = self.try_exit() {
            return Err(format!(
                "vn-server exited during start-up ({code:?}):\n{}",
                self.tail(60)
            ));
        }
        if ok.is_none() {
            return Err(format!(
                "the world did not become ready in {limit:?}:\n{}",
                self.tail(60)
            ));
        }
        Ok(())
    }

    /// The exit code if the server already exited (`Some(None)`: killed by a signal).
    pub fn try_exit(&mut self) -> Option<Option<i32>> {
        self.child.try_wait().ok().flatten().map(|s| s.code())
    }

    /// `vn admin status` over the management socket, if it answers.
    pub fn status(&self) -> Option<vn_mgmt::backend::StatusReport> {
        let path = vn_mgmt::default_socket_path(&self.dir);
        let mut c = vn_mgmt::MgmtClient::connect(&path, Duration::from_secs(5)).ok()?;
        c.status().ok()
    }

    /// The world id from the banner.
    pub fn world_id(&self) -> Option<u64> {
        self.log()
            .split("--world-id ")
            .nth(1)
            .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|s| s.parse().ok())
    }

    /// The current dev token key (a restarted edge writes a new one).
    pub fn key(&self) -> Option<[u8; 32]> {
        let text = std::fs::read_to_string(self.dir.join("run/dev/token.key")).ok()?;
        vn_server::roles::parse_hex32(&text)
    }

    /// The pid of the child named `name` (`cm`, `store`, `sim-0`, ...).
    pub fn pid_of(&self, name: &str) -> Option<u32> {
        let (kind, index) = match name.strip_prefix("sim-") {
            Some(i) => ("sim", i),
            None => (name, "0"),
        };
        let want = format!("--kind {kind} --index {index} ");
        children_of(self.pid)
            .into_iter()
            .find(|(_, c)| c.contains(&want))
            .map(|(p, _)| p)
    }

    /// Every census line so far, oldest first.
    pub fn censuses(&self) -> Vec<Census> {
        self.log().lines().filter_map(census_line).collect()
    }

    /// The last census line.
    pub fn census(&self) -> Option<Census> {
        self.censuses().pop()
    }

    /// How many census lines were logged so far (a mark).
    pub fn census_mark(&self) -> usize {
        self.censuses().len()
    }

    /// Waits until the last two census lines show `entities` entities from every worker with the same set.
    pub fn stable_census(&self, entities: u64, limit: Duration) -> Result<Census, String> {
        let mut got = None;
        let workers = self.workers;
        wait_for(limit, || {
            let v = self.censuses();
            let [.., a, b] = v.as_slice() else {
                return false;
            };
            let stable = b.entities == entities
                && b.workers == workers
                && a.workers == workers
                && a.same_set(b);
            if stable {
                got = Some(b.clone());
            }
            stable
        });
        got.ok_or_else(|| {
            format!(
                "no stable census of {entities} entities in {limit:?} (last {:?}):\n{}",
                self.census(),
                self.tail(60)
            )
        })
    }

    /// After census line `mark` (taken just before a fault at `t0`): with `need_loss`, first waits for the loss, then
    /// for a census line from every worker that shows exactly `want`'s set again. Returns the time from `t0` to that
    /// line, `None` if it did not appear within `limit`.
    ///
    /// The loss is a census line after `mark` that no longer shows the set, or the supervisor's `child exited` line of
    /// a cell worker after census line `mark`. A census line alone is not enough: the supervisor logs none while it
    /// restarts a child, and the survivor can restore every entity by Resolve before the next one (A2, wave 5: a
    /// restore in about 330 ms, between two 1-s lines), so a dip need not be logged at all. Only census lines after
    /// the loss count as "back", so a line logged before the supervisor took the death (with the dead worker's last
    /// stats still in it) is never taken for the recovery.
    pub fn census_back(
        &self,
        want: &Census,
        mark: usize,
        need_loss: bool,
        t0: Instant,
        limit: Duration,
    ) -> Option<Duration> {
        let workers = self.workers;
        wait_for(limit, || {
            set_back_in(&self.log(), want, mark, need_loss, workers)
        })
        .map(|_| t0.elapsed())
    }

    /// The EntityId `want` has and `now` lacks when `now` is `want` minus exactly one entity (the census XOR and sum
    /// of a single loss are that entity's census hash), searched among the EntityIds the log names (`entity=N`) and
    /// then among the first 2^22 ids. `None` for any other difference.
    pub fn missing_entity(&self, want: &Census, now: &Census) -> Option<u64> {
        decode_missing(&self.log(), want, now)
    }

    /// Entities still OFFERING since log byte `from`: at least `min_refusals` Offers refused in a row with no completed
    /// handoff after them, or an Offer unanswered for 1 s. The census counts only ACTIVE and ARRIVING entities, so an
    /// entity in an endless Offer → Refused loop reads as lost on every census line; this tells a stuck handoff from a
    /// loss. Refusals need the cell workers' debug lines ([`Launch::log`]`("vn_cell_worker::cell=debug")`);
    /// escalations are WARN and always logged.
    pub fn offering_since(&self, from: usize, min_refusals: usize) -> Vec<StuckOffer> {
        offering_in(&self.log_since(from), min_refusals)
    }

    /// Every Cell a cell worker logged `lease granted` for so far.
    pub fn cells_granted(&self) -> std::collections::BTreeSet<u64> {
        self.log()
            .lines()
            .filter(|l| l.contains("vn_cell_worker::worker") && l.contains("lease granted"))
            .filter_map(|l| field(l, "cell")?.parse().ok())
            .collect()
    }

    /// Waits until a cell worker holds the Cell `session`'s avatar is placed in (the dev map, the default
    /// [`vn_server::world::MapSpec`]): from then on the world places that avatar on its next tick, so a client event it
    /// sends after its ped appeared is not dropped as "not placed yet". Returns that Cell; `Err` with the log tail if
    /// it was not granted within `limit`.
    pub fn wait_placement_cell(&self, session: u64, limit: Duration) -> Result<u64, String> {
        let world = vn_server::world::World::build(vn_server::world::MapSpec::default())
            .map_err(|e| format!("the dev map: {e}"))?;
        let s =
            vn_types::SessionId::new(session).map_err(|e| format!("session {session}: {e:?}"))?;
        let cell = u64::from(
            world
                .cell_at(world.placement(s))
                .ok_or_else(|| format!("session {session} is placed outside the map"))?
                .get(),
        );
        wait_for(limit, || self.cells_granted().contains(&cell))
            .map(|_| cell)
            .ok_or_else(|| {
                format!(
                    "Cell {cell} (session {session}'s placement) was not granted in {limit:?}:\n{}",
                    self.tail(40)
                )
            })
    }

    /// Waits until `n` census lines after `mark` exist; returns them.
    pub fn censuses_after(&self, mark: usize, n: usize, limit: Duration) -> Vec<Census> {
        wait_for(limit, || self.censuses().len() >= mark + n);
        self.censuses().into_iter().skip(mark).collect()
    }

    /// After census line `mark`: waits until the last `lines` census lines all come from every worker and show
    /// exactly `want`'s set. Returns the time from `t0` to the moment the first line of that run was seen, `None` if
    /// no such run appeared within `limit`.
    ///
    /// Unlike [`World::census_back`] it does not need a loss first, so "the same set is back and stays" is measured
    /// whether or not a fault took entities away (a cell-manager or auth death need not restart any worker). Take
    /// `mark` after the faulted child and everything restarted with it are ready again ([`World::all_ready`]), so a
    /// run of pre-restart lines is not taken for the recovery.
    pub fn census_settled(
        &self,
        want: &Census,
        mark: usize,
        lines: usize,
        t0: Instant,
        limit: Duration,
    ) -> Option<Duration> {
        let workers = self.workers;
        let need = lines.max(1);
        let mut run_start: Option<(usize, Duration)> = None;
        let held = wait_for(limit, || {
            let all = self.censuses();
            let after = all.get(mark..).unwrap_or_default();
            let run = after
                .iter()
                .rev()
                .take_while(|c| c.workers == workers && c.same_set(want))
                .count();
            let start = after.len() - run;
            if run == 0 {
                run_start = None;
                return false;
            }
            if run_start.is_none_or(|(i, _)| i != start) {
                run_start = Some((start, t0.elapsed()));
            }
            run >= need
        });
        held.and(run_start.map(|(_, d)| d))
    }

    /// The most entities any census line after `mark` showed. With no new players in between, more than a set had
    /// before a fault is a duplicate (0 duplicated, contracts C5).
    pub fn max_entities_after(&self, mark: usize) -> u64 {
        self.censuses()
            .iter()
            .skip(mark)
            .map(|c| c.entities)
            .max()
            .unwrap_or(0)
    }

    /// `vn admin status` answers and lists every child as ready (child layout).
    pub fn all_ready(&self) -> bool {
        self.status().is_some_and(|s| {
            !s.children.is_empty() && s.children.iter().all(|c| c.state == "ready")
        })
    }

    /// Stops the world (SIGTERM), waits for it and lists children that outlived it. Returns the exit code, the
    /// `--stats-out` summary (`Null` if none was written) and the orphans.
    pub fn stop(mut self) -> (Option<i32>, serde_json::Value, Vec<u32>) {
        let all: Vec<u32> = children_of(self.pid).into_iter().map(|(p, _)| p).collect();
        signal(self.pid, "-TERM");
        let code = self.child.wait().ok().and_then(|s| s.code());
        std::thread::sleep(Duration::from_secs(1));
        let left: Vec<u32> = all.iter().copied().filter(|p| alive(*p)).collect();
        let v = std::fs::read_to_string(&self.stats)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(serde_json::Value::Null);
        (code, v, left)
    }

    /// Waits for the supervisor's `recovered child=<name> ` line after log byte `from`.
    pub fn wait_recovered(&self, name: &str, from: usize, limit: Duration) -> Option<Duration> {
        let pat = format!("recovered child={name} ");
        wait_for(limit, || self.log_since(from).contains(&pat))
    }

    /// Clients (vn-client-core over vn-net with bot-minted loopback dev tokens) for sessions
    /// `first_session..first_session + bots`, run on this thread for `secs` seconds.
    pub fn fleet(&self, first_session: u64, bots: usize, secs: f64) -> Result<VnNetReport, String> {
        let key = self.key().ok_or("no run/dev/token.key")?;
        let world = self.world_id().ok_or("no world id in the banner")?;
        fleet(
            self.addr,
            key,
            world,
            first_session,
            bots,
            Scenario::Walk,
            secs,
        )
    }

    /// Like [`World::fleet`], in the background.
    pub fn fleet_in_background(
        &self,
        first_session: u64,
        bots: usize,
        secs: f64,
    ) -> Result<std::thread::JoinHandle<Result<VnNetReport, String>>, String> {
        let key = self.key().ok_or("no run/dev/token.key")?;
        let world = self.world_id().ok_or("no world id in the banner")?;
        let addr = self.addr;
        Ok(std::thread::spawn(move || {
            fleet(addr, key, world, first_session, bots, Scenario::Walk, secs)
        }))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

/// Runs `bots` real clients against `server` for `secs` seconds.
pub fn fleet(
    server: SocketAddr,
    key: [u8; 32],
    world: u64,
    first_session: u64,
    bots: usize,
    scenario: Scenario,
    secs: f64,
) -> Result<VnNetReport, String> {
    let map = MockMap::builtin().map_err(|e| format!("mock map: {e}"))?;
    let cfg = VnNetConfig {
        fleet: FleetConfig {
            bots,
            scenario,
            seed: 7,
            map: Arc::new(map),
        },
        duration_s: secs,
        fps: 60,
        threads: 2,
        target: Target::Udp {
            server,
            tokens: Tokens::DevKey {
                key,
                world,
                first_session,
            },
            spread_sources: false,
        },
    };
    run_vn_net(&cfg).map_err(|e| format!("vn-bot fleet: {e}"))
}

/// The recovery rows of a summary: `(child, rto_ms, target_ms, cascade)`.
pub fn recoveries(v: &serde_json::Value) -> Vec<(String, u64, u64, bool)> {
    v["recoveries"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|r| {
                    (
                        r["child"].as_str().unwrap_or("").to_owned(),
                        r["rto_ms"].as_u64().unwrap_or(u64::MAX),
                        r["target_ms"].as_u64().unwrap_or(0),
                        r["cascade"].as_bool().unwrap_or(false),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Counts `pat` in `text`.
pub fn count(text: &str, pat: &str) -> usize {
    text.matches(pat).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Census and supervisor lines as `vn-server` logs them (A2's two-kill run `vn-server-1564-*.log`, wave 5).
    const FULL: &str = "2026-12-01T18:05:34.048609Z DEBUG vn_server::census: census entities=12 \
        xor=14334984389884458774 sum=3916664340243072108 workers=2 per_worker=sim-0:8/8,sim-1:4/4";
    const FULL_AFTER: &str = "2026-12-01T18:05:36.075842Z DEBUG vn_server::census: census entities=12 \
        xor=14334984389884458774 sum=3916664340243072108 workers=2 per_worker=sim-1:12/4,sim-0:0/0";
    const DIP: &str = "2026-12-01T14:57:04.842909Z DEBUG vn_server::census: census entities=4 \
        xor=7295038462733301395 sum=11301524805824311937 workers=2 per_worker=sim-1:4/4,sim-0:0/0";
    const EXIT: &str = "2026-12-01T18:05:35.146174Z  WARN vn_server::supervisor: child exited child=sim-0 pid=1642 \
        node=5 status=None effect=\"its Cells are fenced at once (supervisor report) and swept; leases reassigned\"";
    const RECOVERED: &str = "2026-12-01T18:05:35.178166Z  INFO vn_server::supervisor: recovered child=sim-0 \
        rto_ms=32 target_ms=8000 restarted=[\"sim-0\"]";

    fn want() -> Census {
        census_line(FULL).unwrap()
    }

    fn log(lines: &[&str]) -> String {
        lines.join("\n")
    }

    #[test]
    fn a_restore_between_two_census_lines_counts_from_the_supervisors_exit_line() {
        // The kill came after the second line (mark 2); the survivor restored every entity before the next census.
        let l = log(&[FULL, FULL, EXIT, RECOVERED, FULL_AFTER]);
        assert!(set_back_in(&l, &want(), 2, true, 2));
        // The census alone shows no dip here (the decision before wave 5 waited for one until its limit).
        assert!(!set_back_in(
            &log(&[FULL, FULL, FULL_AFTER]),
            &want(),
            2,
            true,
            2
        ));
    }

    #[test]
    fn a_census_line_before_the_exit_line_is_not_the_recovery() {
        // The supervisor logged one more line with the dead worker's last stats before it took the death.
        assert!(!set_back_in(
            &log(&[FULL, FULL, FULL, EXIT]),
            &want(),
            2,
            true,
            2
        ));
        let l = log(&[FULL, FULL, FULL, EXIT, RECOVERED, FULL_AFTER]);
        assert!(set_back_in(&l, &want(), 2, true, 2));
    }

    #[test]
    fn an_exit_before_the_mark_is_not_this_faults_loss() {
        // An earlier kill (round 1) is before census line `mark`: round 2 still needs its own loss.
        let l = log(&[FULL, EXIT, FULL_AFTER, FULL, FULL]);
        assert!(!set_back_in(&l, &want(), 3, true, 2));
    }

    #[test]
    fn a_logged_dip_still_counts_and_a_partial_set_is_not_back() {
        assert!(set_back_in(
            &log(&[FULL, DIP, FULL_AFTER]),
            &want(),
            1,
            true,
            2
        ));
        assert!(!set_back_in(&log(&[FULL, EXIT, DIP]), &want(), 1, true, 2));
        // The same set from fewer workers than the world runs is not back.
        let one = FULL_AFTER.replace("workers=2", "workers=1");
        assert!(!set_back_in(
            &log(&[FULL, EXIT, one.as_str()]),
            &want(),
            1,
            true,
            2
        ));
    }

    #[test]
    fn without_need_loss_the_first_full_line_after_the_mark_is_back() {
        assert!(set_back_in(&log(&[DIP, FULL_AFTER]), &want(), 0, false, 2));
        assert!(!set_back_in(&log(&[DIP]), &want(), 0, false, 2));
    }

    #[test]
    fn an_endless_refused_offer_loop_is_reported_as_offering_and_a_completed_handoff_clears_it() {
        // The cell workers' transfer lines (debug) as A2's run `vn-server-14993-*.log` logged them, wave 5.
        let mut lines = Vec::new();
        for attempt in 2..=5 {
            lines.push(format!(
                "[sim-0] 2026-12-01T14:58:39.336642Z DEBUG vn_cell_worker::cell: offer refused cell=50 entity=6 \
                 attempt={attempt} from=27 why=\"not_verified\" phase=Active"
            ));
            lines.push(format!(
                "[sim-1] 2026-12-01T14:58:39.364967Z DEBUG vn_cell_worker::cell: offer refused: active again \
                 cell=27 entity=6 attempt={attempt} target=50"
            ));
        }
        for l in [
            "[sim-1] 2026-12-01T14:56:44.198126Z DEBUG vn_cell_worker::cell: offer refused: active again cell=16 \
             entity=8 attempt=1 target=27",
            "[sim-1] 2026-12-01T14:56:44.265847Z DEBUG vn_cell_worker::cell: accept: committed, entity handed off \
             cell=16 entity=8 epoch=1 attempt=2 target=27",
            "[sim-0] 2026-12-01T14:57:01.000000Z  WARN vn_cell_worker::cell: offer unanswered for 1 s; escalating \
             cell=49 entity=9",
        ] {
            lines.push(l.to_owned());
        }
        let stuck = offering_in(&lines.join("\n"), 3);
        assert_eq!(
            stuck,
            vec![
                StuckOffer {
                    entity: 6,
                    refusals: 4,
                    escalations: 0,
                    cell: "27".to_owned(),
                    target: "50".to_owned(),
                    why: "not_verified".to_owned(),
                },
                StuckOffer {
                    entity: 9,
                    refusals: 0,
                    escalations: 1,
                    cell: "49".to_owned(),
                    target: String::new(),
                    why: String::new(),
                },
            ]
        );
    }

    #[test]
    fn a_single_loss_decodes_to_its_entity() {
        let want = want();
        let h = vn_server::roles::worker::census_hash(65_538);
        let now = Census {
            entities: want.entities - 1,
            xor: want.xor ^ h,
            sum: want.sum.wrapping_sub(h),
            workers: 2,
            per_worker: String::new(),
        };
        assert_eq!(
            decode_missing("cell=3 entity=65538 entity=3", &want, &now),
            Some(65_538)
        );
        assert_eq!(decode_missing("", &want, &now), Some(65_538));
        assert_eq!(decode_missing("", &want, &want), None);
    }
}
