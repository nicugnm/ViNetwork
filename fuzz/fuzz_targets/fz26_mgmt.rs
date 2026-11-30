// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-26 (threat model §10, gate M1; the network API joins at M5): management socket commands (`vn-mgmt`;
//! contracts §5.18).
//!
//! Three parts per input:
//! 1. **Parser.** `parse_request` is total; an accepted line is within `MAX_REQUEST_LINE` and nests at most
//!    `MAX_DEPTH` (counted independently here); a kick reason carries no control character; the error answer the
//!    server would write is one JSON line (no line injection from request bytes).
//! 2. **Peer policy model.** `PeerPolicy::authorize` admits exactly: the world uid, root when allowed, or a listed
//!    operator uid; never a world child's pid; never an unknown pid when pids are required.
//! 3. **Peer-credential checks precede parsing (the §10 oracle), on the real server.** Two `MgmtServer`s on Unix
//!    sockets with counting backends: one whose policy refuses this process, one that admits it. The input's lines
//!    go to both. The refusing server must answer exactly one `unauthorized` line and never reach its backend,
//!    whatever the bytes; the admitting server answers only valid JSON response lines and reaches its backend at
//!    most once per line that parses.
#![no_main]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vn_mgmt::backend::{
    BoxFuture, KickOutcome, LeaseReport, PartitionReport, SessionInfo, StatusReport, TopReport,
};
use vn_mgmt::proto::{MAX_DEPTH, MAX_REASON, MAX_REQUEST_LINE, parse_request};
use vn_mgmt::{
    AuditLog, BackendError, ChildPids, Command, MgmtBackend, MgmtServer, NullAuditSink,
    PeerCredentials, PeerPolicy, Response, ServerConfig,
};
use vn_types::{CellId, SessionId};

struct Counting(Arc<AtomicU64>);
impl Counting {
    fn hit<T: Send + 'static>(&self) -> BoxFuture<'_, Result<T, BackendError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(BackendError::Unsupported) })
    }
}
impl MgmtBackend for Counting {
    fn status(&self) -> BoxFuture<'_, Result<StatusReport, BackendError>> {
        self.hit()
    }
    fn top(&self, _limit: u32) -> BoxFuture<'_, Result<TopReport, BackendError>> {
        self.hit()
    }
    fn sessions(&self, _limit: u32) -> BoxFuture<'_, Result<Vec<SessionInfo>, BackendError>> {
        self.hit()
    }
    fn kick(
        &self,
        _s: SessionId,
        _r: Option<String>,
    ) -> BoxFuture<'_, Result<KickOutcome, BackendError>> {
        self.hit()
    }
    fn leases(&self, _c: Option<CellId>) -> BoxFuture<'_, Result<LeaseReport, BackendError>> {
        self.hit()
    }
    fn partitions(&self) -> BoxFuture<'_, Result<PartitionReport, BackendError>> {
        self.hit()
    }
}

struct Live {
    refusing: PathBuf,
    refusing_calls: Arc<AtomicU64>,
    admitting: PathBuf,
    admitting_calls: Arc<AtomicU64>,
}

fn live() -> &'static Live {
    static L: OnceLock<Live> = OnceLock::new();
    L.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("vn-fuzz-mgmt-{}", std::process::id()));
        let me = rustix_euid();
        let refusing_calls = Arc::new(AtomicU64::new(0));
        let admitting_calls = Arc::new(AtomicU64::new(0));
        let refusing = dir.join("refusing").join("mgmt.sock");
        let admitting = dir.join("admitting").join("mgmt.sock");
        let rp =
            PeerPolicy::new(me.wrapping_add(1), Arc::new(vn_mgmt::NoChildren)).allow_root(false);
        let ap = PeerPolicy::new(me, Arc::new(vn_mgmt::NoChildren));
        let mk = |path: &PathBuf, policy: PeerPolicy, calls: &Arc<AtomicU64>| {
            let mut cfg = ServerConfig::new(path.clone());
            cfg.requests_per_minute = u32::MAX;
            cfg.request_timeout = Duration::from_millis(200);
            MgmtServer::bind(
                cfg,
                policy,
                Arc::new(Counting(calls.clone())),
                AuditLog::new(Box::new(NullAuditSink)),
            )
            .unwrap_or_else(|e| panic!("harness: bind {}: {e}", path.display()))
        };
        let rs = mk(&refusing, rp, &refusing_calls);
        let as_ = mk(&admitting, ap, &admitting_calls);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("harness runtime: {e}"));
            rt.block_on(async move {
                let a = tokio::spawn(rs.serve(std::future::pending::<()>()));
                let b = tokio::spawn(as_.serve(std::future::pending::<()>()));
                let _ = tokio::join!(a, b);
            });
        });
        Live {
            refusing,
            refusing_calls,
            admitting,
            admitting_calls,
        }
    })
}

fn rustix_euid() -> u32 {
    // The process's effective uid via /proc (no unsafe; Linux only, like this target).
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2).and_then(|u| u.parse().ok()))
        })
        .unwrap_or(1000)
}

/// Sends `payload` (then EOF) and reads the answer lines until the server closes.
fn exchange(path: &PathBuf, payload: &[u8]) -> Vec<String> {
    let mut s = None;
    for _ in 0..200 {
        match UnixStream::connect(path) {
            Ok(c) => {
                s = Some(c);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    let Some(mut s) = s else {
        panic!(
            "harness: management socket {} never came up",
            path.display()
        );
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.write_all(payload);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// JSON nesting depth outside strings.
fn depth(s: &str) -> usize {
    let (mut d, mut max, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for c in s.chars() {
        if in_str {
            match (esc, c) {
                (true, _) => esc = false,
                (false, '\\') => esc = true,
                (false, '"') => in_str = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '[' | '{' => {
                d += 1;
                max = max.max(d);
            }
            ']' | '}' => d = d.saturating_sub(1),
            _ => {}
        }
    }
    max
}

struct Kids(Vec<i32>);
impl ChildPids for Kids {
    fn is_child(&self, pid: i32) -> bool {
        self.0.contains(&pid)
    }
}

#[derive(Arbitrary, Debug)]
struct Policy {
    world: u8,
    allow_root: bool,
    require_pid: bool,
    operators: Vec<u8>,
    kids: Vec<i8>,
    uid: u8,
    pid: Option<i8>,
}

fn policy_model(p: &Policy) {
    let world = u32::from(p.world % 4) + 1000;
    let uid = match p.uid % 6 {
        0 => 0,
        n => 999 + u32::from(n),
    };
    let ops: Vec<u32> = p
        .operators
        .iter()
        .take(4)
        .map(|o| u32::from(o % 4) + 1000)
        .collect();
    let kids: Vec<i32> = p.kids.iter().take(4).map(|k| i32::from(*k)).collect();
    let pol = PeerPolicy::new(world, Arc::new(Kids(kids.clone())))
        .allow_root(p.allow_root)
        .require_pid(p.require_pid)
        .with_operator_uids(ops.clone());
    let peer = PeerCredentials {
        uid,
        gid: uid,
        pid: p.pid.map(i32::from),
    };
    let uid_ok = uid == world || (p.allow_root && uid == 0) || ops.contains(&uid);
    let pid_ok = match peer.pid {
        Some(pid) => !kids.contains(&pid),
        None => !p.require_pid,
    };
    let got = pol.authorize(&peer).is_ok();
    if got != (uid_ok && pid_ok) {
        panic!(
            "authorize({peer:?}) = {got}, model {} (world {world}, ops {ops:?}, kids {kids:?})",
            uid_ok && pid_ok
        );
    }
}

fn parser(line: &str) {
    match parse_request(line) {
        Ok((_id, cmd)) => {
            if line.len() > MAX_REQUEST_LINE {
                panic!("accepted a {} byte request line", line.len());
            }
            if depth(line) > MAX_DEPTH {
                panic!("accepted a request nested {} deep", depth(line));
            }
            if let Command::Kick {
                reason: Some(r), ..
            } = &cmd
                && (r.len() > MAX_REASON || r.chars().any(char::is_control))
            {
                panic!("kick reason with control characters or too long accepted: {r:?}");
            }
        }
        Err(e) => {
            // `to_line` is the line without its newline (the writer appends it).
            let out = Response::err(e.id, e.code, e.message).to_line();
            let body = out.as_str();
            if body.contains('\n') || body.contains('\r') {
                panic!("error answer spans lines: {out:?}");
            }
            if serde_json::from_str::<Response>(body).is_err() {
                panic!("error answer is not a response: {out:?}");
            }
        }
    }
}

#[derive(Arbitrary, Debug)]
struct Input {
    policy: Policy,
    lines: Vec<String>,
    raw_tail: Vec<u8>,
}

fuzz_target!(|inp: Input| {
    policy_model(&inp.policy);
    let mut payload = Vec::new();
    let mut parsed_ok = 0u64;
    for l in inp.lines.iter().take(8) {
        parser(l);
        if parse_request(l.trim_end_matches('\r')).is_ok() && !l.contains('\n') {
            parsed_ok += 1;
        }
        payload.extend_from_slice(l.as_bytes());
        payload.push(b'\n');
    }
    payload.extend_from_slice(&inp.raw_tail[..inp.raw_tail.len().min(256)]);
    let l = live();
    let before = l.refusing_calls.load(Ordering::SeqCst);
    let answer = exchange(&l.refusing, &payload);
    if l.refusing_calls.load(Ordering::SeqCst) != before {
        panic!("a refused peer reached the backend");
    }
    if answer.len() != 1 || !answer[0].contains("unauthorized") {
        panic!("refused peer got {answer:?}, not one unauthorized line");
    }
    let before = l.admitting_calls.load(Ordering::SeqCst);
    for line in exchange(&l.admitting, &payload) {
        if serde_json::from_str::<Response>(&line).is_err() {
            panic!("admitted peer got a non-response line: {line:?}");
        }
    }
    let calls = l.admitting_calls.load(Ordering::SeqCst) - before;
    // Lines that contain no newline parse alone; raw_tail can at most add one more (its bytes before EOF).
    if calls
        > parsed_ok + 1 + u64::from(inp.raw_tail.iter().filter(|b| **b == b'\n').count() as u32)
    {
        panic!("{calls} backend calls for {parsed_ok} parsed lines");
    }
});
