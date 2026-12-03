// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers: a free loopback port, a bot fleet against a running vn-server, and a supervised `vn-server`
//! process with its relayed log, entity census and process tree.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vn_bot::fleet::FleetConfig;
use vn_bot::vnnet::{Target, Tokens, VnNetConfig, VnNetReport, run_vn_net};
use vn_mockworld::{MockMap, Scenario};

/// A loopback UDP port that was free a moment ago.
pub fn free_udp() -> SocketAddr {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap()
}

/// Runs `bots` real clients (vn-client-core over vn-net, bot-minted loopback dev tokens) for `secs` seconds.
pub fn fleet(
    server: SocketAddr,
    key: [u8; 32],
    world: u64,
    first_session: u64,
    bots: usize,
    scenario: Scenario,
    secs: f64,
) -> VnNetReport {
    let cfg = VnNetConfig {
        fleet: FleetConfig {
            bots,
            scenario,
            seed: 7,
            map: Arc::new(MockMap::builtin().unwrap()),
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
    run_vn_net(&cfg).unwrap()
}

/// Reads a hex key file.
pub fn read_key(path: &std::path::Path) -> [u8; 32] {
    vn_server::roles::parse_hex32(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Polls `f` every 50 ms until it is true or `limit` passed; returns the time it took.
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

/// Direct children of `parent`: `(pid, cmdline)`.
pub fn children_of(parent: u32) -> Vec<(u32, String)> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return v;
    };
    for e in rd.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // pid (comm) state ppid ...
        let Some(rest) = stat.rsplit_once(')').map(|(_, r)| r.to_owned()) else {
            continue;
        };
        let mut it = rest.split_whitespace();
        let state = it.next().unwrap_or("");
        let ppid: u32 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        if ppid == parent && state != "Z" {
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            v.push((pid, String::from_utf8_lossy(&cmd).replace('\0', " ")));
        }
    }
    v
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

/// True while `pid` exists and is not a zombie.
pub fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.contains(") Z "))
}

/// `kill -<sig> pid`.
pub fn signal(pid: u32, sig: &str) {
    let _ = Command::new("kill").args([sig, &pid.to_string()]).status();
}

/// One entity census line of the supervisor (`vn_server::census`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Census {
    /// Hosted entities over every ready worker.
    pub entities: u64,
    /// XOR of the entity hashes.
    pub xor: u64,
    /// Sum of the entity hashes.
    pub sum: u64,
    /// Reporting workers.
    pub workers: u64,
    /// `sim-N:entities/avatars spawned`.
    pub per_worker: String,
}

impl Census {
    /// The same set of EntityIds (count, XOR and sum of their hashes).
    pub fn same_set(&self, o: &Census) -> bool {
        (self.entities, self.xor, self.sum) == (o.entities, o.xor, o.sum)
    }
    /// Avatars spawned by worker `name` (process lifetime), if it reported.
    pub fn avatars_of(&self, name: &str) -> Option<u64> {
        self.per_worker.split(',').find_map(|w| {
            let (n, rest) = w.split_once(':')?;
            (n == name).then(|| rest.split_once('/')?.1.parse().ok())?
        })
    }
    /// Entities worker `name` hosts on this line, if it reported.
    pub fn entities_of(&self, name: &str) -> Option<u64> {
        self.per_worker.split(',').find_map(|w| {
            let (n, rest) = w.split_once(':')?;
            (n == name).then(|| rest.split_once('/')?.0.parse().ok())?
        })
    }
    /// The reporting worker hosting the most entities, and how many (W3code-6: a kill of a worker that hosts
    /// nothing tests nothing).
    pub fn busiest(&self) -> Option<(String, u64)> {
        self.per_worker
            .split(',')
            .filter_map(|w| {
                let (n, rest) = w.split_once(':')?;
                Some((n.to_owned(), rest.split_once('/')?.0.parse().ok()?))
            })
            .max_by_key(|(_, e)| *e)
    }
}

/// The `node.*` audit types every child restart writes by design: enrollment and certificate issue, revocation of the
/// dead child's certificate, child exit, membership change. Every other `node.*` type (clock drift, heartbeats from
/// unknown or deny-listed nodes) is a violation the recovery tests must see (W6code-21).
const RESTART_AUDIT: [&str; 4] = ["enroll", "cert_revoked", "child_exit", "membership_change"];

/// True for a line that carries one of [`RESTART_AUDIT`], in any spelling the emitters use: `type="node.<t>"`, its
/// escaped form inside a relayed line, or `family="node" event="<t>"` (vn-cell-manager).
fn is_restart_audit(l: &str) -> bool {
    RESTART_AUDIT.iter().any(|t| {
        l.contains(&format!("type=\"node.{t}\""))
            || l.contains(&format!("type=\\\"node.{t}\\\""))
            || ((l.contains("family=\"node\"") || l.contains("family=\\\"node\\\""))
                && (l.contains(&format!("event=\"{t}\""))
                    || l.contains(&format!("event=\\\"{t}\\\""))))
    })
}

/// The configuration notice `auth` writes at every start and reload by design (contracts J3, R0-5: no connection hook
/// is configured, every identity is admitted): about the world's configuration, not against a client.
const START_NOTICE: &str = "auth.hook_unconfigured";

/// Security-event lines of a log slice (threat model §9): the `vn::security` / `security` targets and the Cells'
/// events (`ty="…"`), without the audit records every child restart writes by design ([`RESTART_AUDIT`],
/// [`START_NOTICE`]) and the management socket's login audit (an operator). What remains are refusals and violations
/// against clients or nodes, including the `node.*` clock and heartbeat events (W6code-21: every `type="node.` line
/// used to be dropped).
pub fn security_lines(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|l| {
            (l.contains("vn::security") || l.contains(" security:") || l.contains(" ty=\""))
                && !l.contains("mgmt.login")
                && !l.contains(START_NOTICE)
                && !is_restart_audit(l)
        })
        .collect()
}

/// W6code-21: the clock and heartbeat events stay in [`security_lines`]; only the restart audit records leave. Before
/// the fix `node.clock_drift`, `node.denied_heartbeat` and `node.unknown_heartbeat` lines were dropped with them.
#[test]
fn security_lines_keep_clock_and_heartbeat_events_and_drop_only_restart_audit() {
    let log = [
        r#"WARN vn::security: security event type="node.clock_drift" node=7 detail="offset 1713588 us""#,
        r#"WARN vn::security: security event family="node" event="clock_drift" node=Some(7)"#,
        r#"WARN vn::security: security event family="node" event="unknown_heartbeat" node=Some(9)"#,
        r#"[cm] {"msg":"WARN vn::security: x type=\"node.denied_heartbeat\" node=3"}"#,
        r#"INFO vn::security: certificate issued type="node.enroll" node=4"#,
        r#"WARN vn::security: node deny-listed type="node.cert_revoked" node=4"#,
        r#"INFO vn::security: x type="node.child_exit" child="sim-0""#,
        r#"[cm] {"msg":"INFO vn::security: x type=\"node.membership_change\""}"#,
        r#"INFO vn::security: x family="node" event="enroll" node=Some(4)"#,
        r#"INFO vn::security: operator type="mgmt.login""#,
        r#"INFO vn_server::census: entities=12"#,
        // Wave 7 (R0-5): written at every auth start and reload; an auth restart must not count it against clients.
        r#"[auth] 2026-12-03T01:11:49Z  INFO vn::security: no connection hook is configured type="auth.hook_unconfigured" action="admit" rule="J3""#,
    ]
    .join("\n");
    let kept = security_lines(&log);
    assert_eq!(kept.len(), 4, "{kept:#?}");
    for t in ["clock_drift", "unknown_heartbeat", "denied_heartbeat"] {
        assert!(kept.iter().any(|l| l.contains(t)), "{t} dropped: {kept:#?}");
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

/// A `vn-server run --profile dev` with its stderr captured: the child layout (`--children`, a supervisor) or the
/// one-process dev layout.
pub struct Server {
    pub child: Child,
    pub pid: u32,
    /// Where clients connect (loopback, also for a `0.0.0.0` bind).
    pub addr: SocketAddr,
    pub dir: PathBuf,
    pub stats: PathBuf,
    /// The child layout (a supervisor and its children).
    pub children: bool,
    log: Arc<Mutex<String>>,
}

/// Cap on the captured log (the tail is kept).
const LOG_CAP: usize = 32 << 20;

impl Server {
    /// Starts the child layout in `dir` (a world directory) on `addr`; `extra` are more `run` arguments.
    pub fn start(dir: &Path, addr: SocketAddr, duration_s: u32, extra: &[&str]) -> Server {
        Self::start_layout(dir, addr, duration_s, true, extra)
    }

    /// Starts the child layout (`children`) or the one-process dev layout in `dir` bound to `addr`.
    pub fn start_layout(
        dir: &Path,
        addr: SocketAddr,
        duration_s: u32,
        children: bool,
        extra: &[&str],
    ) -> Server {
        let stats = dir.with_extension(format!("stats-{}.json", rand_suffix()));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vn-server"));
        cmd.args(["--log", "info,vn_server::census=debug"])
            .args(["run", "--profile", "dev", "--workers", "2", "--duration"])
            .arg(duration_s.to_string());
        if children {
            cmd.arg("--children");
        }
        let mut child = cmd
            .arg("--data-dir")
            .arg(dir)
            .arg("--bind")
            .arg(addr.to_string())
            .arg("--stats-out")
            .arg(&stats)
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let log = Arc::new(Mutex::new(String::new()));
        // The whole log is also kept for post-mortems (the tempdir goes with the test).
        let keep = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("vn-server-{pid}.log"));
        eprintln!("vn-server pid {pid}: full log in {}", keep.display());
        {
            let mut err = child.stderr.take().unwrap();
            let log = log.clone();
            let mut file = std::fs::File::create(&keep).ok();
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
                        let cut = s.len() - LOG_CAP / 2;
                        let mut c = cut;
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
        Server {
            child,
            pid,
            addr,
            dir: dir.to_path_buf(),
            stats,
            children,
            log,
        }
    }

    /// The captured log so far.
    pub fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// The last `n` lines of the log (for failure messages).
    pub fn tail(&self, n: usize) -> String {
        let l = self.log();
        let lines: Vec<&str> = l.lines().collect();
        lines[lines.len().saturating_sub(n)..].join("\n")
    }

    /// Lines containing `pat`.
    pub fn count(&self, pat: &str) -> usize {
        self.log().matches(pat).count()
    }

    /// Waits for "every child ready" and both workers (child layout), or the banner and a census from both
    /// workers (dev layout); panics with the log otherwise.
    pub fn wait_ready(&self, limit: Duration) {
        let ok = wait_for(limit, || {
            if self.children {
                self.log().contains("every child ready")
                    && children_of(self.pid)
                        .iter()
                        .filter(|(_, c)| c.contains("--kind sim"))
                        .count()
                        == 2
            } else {
                self.log().contains("(one process, in-process bus")
                    && self.census().is_some_and(|c| c.workers == 2)
            }
        });
        assert!(ok.is_some(), "the world did not start:\n{}", self.tail(80));
    }

    /// The exit status if the server already exited.
    pub fn try_exit(&mut self) -> Option<Option<i32>> {
        self.child.try_wait().ok().flatten().map(|s| s.code())
    }

    /// `vn admin status` over the management socket.
    pub fn status(&self) -> vn_mgmt::backend::StatusReport {
        let path = vn_mgmt::default_socket_path(&self.dir);
        let mut c = vn_mgmt::MgmtClient::connect(&path, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("mgmt connect {}: {e}", path.display()));
        c.status().unwrap()
    }

    /// The census avatars-spawned counters summed over workers (process lifetimes).
    pub fn avatars_spawned(c: &Census) -> u64 {
        c.per_worker
            .split(',')
            .filter_map(|w| w.split_once('/')?.1.parse::<u64>().ok())
            .sum()
    }

    /// The world id from the banner.
    pub fn world_id(&self) -> u64 {
        self.log()
            .split("--world-id ")
            .nth(1)
            .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|s| s.parse().ok())
            .expect("world id in the banner")
    }

    /// The names of the children the supervisor's plan starts for this world (`vn_server::plan::children` over the
    /// config the server resolved from its world directory and the arguments [`Server::start_layout`] passes:
    /// `--profile dev --workers 2 --children`). Call after [`Server::wait_ready`] (a dev world's id file exists).
    pub fn planned_children(&self) -> Vec<String> {
        let cfg = vn_server::config::resolve(
            &self.dir,
            &vn_server::config::Overrides {
                profile: Some(vn_server::config::Profile::Dev),
                workers: Some(2),
                single_process: Some(false),
                ..vn_server::config::Overrides::default()
            },
        )
        .unwrap();
        vn_server::plan::children(&cfg)
            .into_iter()
            .map(|(k, i)| vn_server::plan::child_name(k, i))
            .collect()
    }

    /// The current dev token key (a restarted edge writes a new one).
    pub fn key(&self) -> [u8; 32] {
        read_key(&self.dir.join("run/dev/token.key"))
    }

    /// The pid of the child named `name` (`cm`, `sim-0`, ...).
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
        self.log()
            .lines()
            .filter(|x| x.contains("vn_server::census") && x.contains(" entities="))
            .filter_map(|line| {
                Some(Census {
                    entities: field(line, "entities")?.parse().ok()?,
                    xor: field(line, "xor")?.parse().ok()?,
                    sum: field(line, "sum")?.parse().ok()?,
                    workers: field(line, "workers")?.parse().ok()?,
                    per_worker: field(line, "per_worker").unwrap_or_default(),
                })
            })
            .collect()
    }

    /// The last census line, if any.
    pub fn census(&self) -> Option<Census> {
        self.censuses().pop()
    }

    /// How many census lines were logged so far (a mark for [`Server::census_restored`]).
    pub fn census_mark(&self) -> usize {
        self.censuses().len()
    }

    /// Waits until the last two census lines show `entities` entities from both workers with the same set.
    pub fn stable_census(&self, entities: u64, limit: Duration) -> Census {
        let mut got = None;
        let ok = wait_for(limit, || {
            let v = self.censuses();
            let [.., a, b] = v.as_slice() else {
                return false;
            };
            let stable =
                b.entities == entities && b.workers == 2 && a.workers == 2 && a.same_set(b);
            if stable {
                got = Some(b.clone());
            }
            stable
        });
        assert!(
            ok.is_some(),
            "no stable census of {entities} entities (last {:?}):\n{}",
            self.census(),
            self.tail(60)
        );
        got.unwrap()
    }

    /// After census line `mark` (taken just before a kill at `t0`): waits for a line that no longer shows `want`'s
    /// set (the loss), then for one from both workers that shows exactly that set again. Returns the time from `t0`
    /// to the restored line, `None` if it did not come back within `limit`.
    pub fn census_restored(
        &self,
        want: &Census,
        mark: usize,
        t0: Instant,
        limit: Duration,
    ) -> Option<Duration> {
        self.census_matches(want, mark, true, t0, limit)
    }

    /// Like [`Server::census_restored`]; `need_loss = false` accepts a matching line without a loss before it (a
    /// fresh process whose first census may already show the restored set).
    pub fn census_matches(
        &self,
        want: &Census,
        mark: usize,
        need_loss: bool,
        t0: Instant,
        limit: Duration,
    ) -> Option<Duration> {
        let mut lost = !need_loss;
        wait_for(limit, || {
            for c in self.censuses().iter().skip(mark) {
                if !lost {
                    lost = !(c.workers == 2 && c.same_set(want));
                } else if c.workers == 2 && c.same_set(want) {
                    return true;
                }
            }
            false
        })
        .map(|_| t0.elapsed())
    }

    /// Waits until `n` census lines after `mark` exist; returns them.
    pub fn censuses_after(&self, mark: usize, n: usize, limit: Duration) -> Vec<Census> {
        let ok = wait_for(limit, || self.censuses().len() >= mark + n);
        assert!(
            ok.is_some(),
            "no {n} census lines after the mark:\n{}",
            self.tail(60)
        );
        self.censuses().into_iter().skip(mark).collect()
    }

    /// Stops the supervisor (SIGTERM), waits for it and checks no child outlives it. Returns its exit code and
    /// the `--stats-out` summary.
    pub fn stop(mut self) -> (Option<i32>, serde_json::Value) {
        let all: Vec<u32> = children_of(self.pid).into_iter().map(|(p, _)| p).collect();
        signal(self.pid, "-TERM");
        let st = self.child.wait().unwrap();
        std::thread::sleep(Duration::from_secs(1));
        let left: Vec<u32> = all.iter().copied().filter(|p| alive(*p)).collect();
        assert!(
            left.is_empty(),
            "orphans after the supervisor exited: {left:?}"
        );
        let text = std::fs::read_to_string(&self.stats)
            .unwrap_or_else(|_| panic!("no --stats-out summary:\n{}", self.tail(80)));
        (st.code(), serde_json::from_str(&text).unwrap())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn rand_suffix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

/// Runs `bots` clients in the background (sessions `first..first+bots`) for `secs` seconds.
pub fn bots_in_background(
    s: &Server,
    first_session: u64,
    bots: usize,
    secs: f64,
) -> std::thread::JoinHandle<VnNetReport> {
    let (addr, key, world) = (s.addr, s.key(), s.world_id());
    std::thread::spawn(move || fleet(addr, key, world, first_session, bots, Scenario::Walk, secs))
}

/// The `ca` issuance log of a world (contracts §3.1: append-only, hash-chained): every record, in file order. One
/// chain across every `ca` start (W3code-9): it must verify from its genesis record (`vn_ca::log::last_verified`),
/// with every hash recomputed.
pub fn issuance_records(dir: &Path) -> Vec<serde_json::Value> {
    let f = dir.join("secrets").join("ca").join("issuance.jsonl");
    let text = std::fs::read_to_string(&f).unwrap_or_default();
    if let Err(e) = vn_ca::log::last_verified(text.lines()) {
        panic!(
            "{}: the hash chain does not verify from genesis: {e}",
            f.display()
        );
    }
    let mut v = Vec::new();
    let mut prev = "0".repeat(64);
    for line in text.lines() {
        let r: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("{}: not JSON ({e}): {line}", f.display()));
        assert_eq!(
            r["prev"].as_str(),
            Some(prev.as_str()),
            "{}: chain broken at {line}",
            f.display()
        );
        prev = r["hash"].as_str().unwrap_or_default().to_owned();
        v.push(r);
    }
    v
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
