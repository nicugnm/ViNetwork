// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 exit (contracts §6) process-level criteria against the `vn-server` binary (ADR-0001 rev 4 §4 I5 death table,
//! contracts B11, §3.2):
//!
//! | Test | Criterion | Needs |
//! |---|---|---|
//! | `binary_dev_200_bots_tick_p99` | 200 bots at tick p99 < 15 ms, real client stack (vn-bot → vn-net UDP → gateway → bus → workers) | `vn-server run --profile dev`, `vn-bot` |
//! | `binary_core_child_kills_recover_within_rto` | killing `cm`, `store`, `auth` recovers within RTO (≈10-20 s, ≤5 s, ≤2 s) | the supervisor (`--children`) and `vn admin status` children |
//! | `binary_supervisor_kill_leaves_no_orphans` | a supervisor kill leaves no orphans | the supervisor |
//! | `binary_child_abort_recovered_with_ring_attribution` | a seeded child abort is recovered with ring attribution read by `cm` | the supervisor, crash rings and a seeding hook |
//!
//! All are `#[ignore]` (they need built binaries and take wall time). Run:
//! `cargo build -p vn-server -p vn-bot && cargo test -p vn-it --test m1_process -- --ignored --nocapture`.
//! A missing capability fails the test with a `BLOCKED:` message and the probe output: a blocked criterion is never
//! reported as a pass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::time::{Duration, Instant};

use vn_it::process::{
    bot_binary, free_udp_port, kill9, probe, scratch_world, server_binary, spawn_logged, stop,
    tree, wait_for, with_marker,
};

/// RTOs from the ADR-0001 rev 4 death table ([INVENTED] there).
const RTO_CM: Duration = Duration::from_secs(20);
const RTO_STORE: Duration = Duration::from_secs(5);
const RTO_AUTH: Duration = Duration::from_secs(2);

fn blocked(what: &str, detail: &str) -> ! {
    panic!("BLOCKED: {what}\n--- probe ---\n{detail}");
}

fn read_log(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

/// Waits until `vn-server` wrote the dev token key (the edge is up), or the process exits.
fn wait_ready(child: &mut std::process::Child, key: &Path, log: &Path, limit: Duration) {
    let ok = wait_for(limit, || {
        key.exists() || child.try_wait().ok().flatten().is_some()
    });
    if let Ok(Some(status)) = child.try_wait() {
        blocked(
            &format!("vn-server exited during start-up ({status})"),
            &read_log(log),
        );
    }
    if ok.is_none() || !key.exists() {
        stop(child);
        blocked("vn-server never wrote run/dev/token.key", &read_log(log));
    }
}

#[test]
#[ignore = "needs the vn-server and vn-bot binaries (cargo build -p vn-server -p vn-bot); run with --ignored"]
fn binary_dev_200_bots_tick_p99() {
    let server = server_binary().unwrap_or_else(|e| blocked(&e, ""));
    let bot = bot_binary().unwrap_or_else(|e| blocked(&e, ""));
    let port = free_udp_port();
    let (world, id) = scratch_world("dev", port).unwrap();
    let w = world.path();
    let log = w.join("server.log");
    let stats = w.join("stats.json");
    let secs = vn_it::env_u64("VN_IT_TICK_SECS").unwrap_or(30);
    let mut srv = spawn_logged(
        &server,
        &[
            "run",
            "--profile",
            "dev",
            "--data-dir",
            w.to_str().unwrap(),
            "--workers",
            "2",
            "--duration",
            &(secs + 25).to_string(),
            "--stats-out",
            stats.to_str().unwrap(),
        ],
        &log,
    )
    .unwrap();
    let key = w.join("run").join("dev").join("token.key");
    wait_ready(&mut srv, &key, &log, Duration::from_secs(30));
    let report = w.join("bots.json");
    let out = probe(
        &bot,
        &[
            "run",
            "--transport",
            "vn-net",
            "--server",
            &format!("127.0.0.1:{port}"),
            "--token-key-file",
            key.to_str().unwrap(),
            "--world-id",
            &id.to_string(),
            "-n",
            "200",
            "-s",
            "mixed",
            "-d",
            &format!("{secs}s"),
            "--json",
            report.to_str().unwrap(),
        ],
        Duration::from_secs(secs + 60),
    );
    eprintln!("vn-bot exit {:?}:\n{}", out.code, out.output);
    let done = wait_for(Duration::from_secs(60), || {
        srv.try_wait().ok().flatten().is_some()
    });
    if done.is_none() {
        stop(&mut srv);
    }
    let summary = std::fs::read_to_string(&stats)
        .unwrap_or_else(|_| blocked("vn-server wrote no --stats-out summary", &read_log(&log)));
    eprintln!("vn-server summary: {summary}");
    let v: serde_json_lite::Value = serde_json_lite::parse(&summary);
    let p99 = v
        .get_u64("tick_p99_us")
        .expect("tick_p99_us in the summary");
    let bound = v.get_u64("sessions_bound").unwrap_or(0);
    let bots = std::fs::read_to_string(&report).unwrap_or_default();
    let connected = serde_json_lite::parse(&bots)
        .get_u64("connected")
        .unwrap_or(0);
    eprintln!(
        "binary: tick p99 {p99} µs, bots connected {connected}, sessions bound at exit {bound}"
    );
    assert_eq!(connected, 200, "every bot connected");
    assert!(p99 < 15_000, "tick p99 {p99} µs ≥ 15 ms");
}

/// Starts the production child layout (`--children`); BLOCKED if the binary cannot.
fn start_children(tag: &str) -> (tempfile::TempDir, std::process::Child, std::path::PathBuf) {
    let server = server_binary().unwrap_or_else(|e| blocked(&e, ""));
    let port = free_udp_port();
    let (world, _id) = scratch_world("dev", port).unwrap();
    let w = world.path().to_path_buf();
    let log = w.join(format!("{tag}.log"));
    let mut srv = spawn_logged(
        &server,
        &[
            "run",
            "--profile",
            "dev",
            "--children",
            "--data-dir",
            w.to_str().unwrap(),
            "--workers",
            "2",
        ],
        &log,
    )
    .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    if let Ok(Some(status)) = srv.try_wait() {
        blocked(
            &format!(
                "`vn-server run --children` exited ({status}): the supervisor/child layout is not available"
            ),
            &read_log(&log),
        );
    }
    (world, srv, log)
}

fn mgmt_status(world: &Path) -> Option<vn_mgmt::backend::StatusReport> {
    let sock = vn_mgmt::server::default_socket_path(world);
    let mut c = vn_mgmt::client::MgmtClient::connect(&sock, Duration::from_secs(2)).ok()?;
    c.status().ok()
}

#[test]
#[ignore = "needs the vn-server supervisor (production child layout); run with --ignored"]
fn binary_core_child_kills_recover_within_rto() {
    let (world, mut srv, log) = start_children("kills");
    let ready = wait_for(Duration::from_secs(30), || {
        mgmt_status(world.path()).is_some_and(|s| {
            ["cm", "store", "auth"].iter().all(|k| {
                s.children
                    .iter()
                    .any(|c| c.name == *k && c.state == "ready" && c.pid.is_some())
            })
        })
    });
    if ready.is_none() {
        stop(&mut srv);
        blocked(
            "no `ready` cm/store/auth children in `vn admin status` within 30 s",
            &read_log(&log),
        );
    }
    let mut results = Vec::new();
    for (kind, rto) in [("auth", RTO_AUTH), ("store", RTO_STORE), ("cm", RTO_CM)] {
        let s = mgmt_status(world.path()).unwrap();
        let c = s.children.iter().find(|c| c.name == kind).unwrap().clone();
        let pid = c.pid.unwrap();
        assert!(kill9(pid), "kill -9 {kind} ({pid})");
        let t = Instant::now();
        let back = wait_for(rto + Duration::from_secs(10), || {
            mgmt_status(world.path()).is_some_and(|s| {
                s.children.iter().any(|n| {
                    n.name == kind
                        && n.state == "ready"
                        && n.pid.is_some_and(|p| p != pid)
                        && n.restarts > c.restarts
                })
            })
        });
        eprintln!(
            "kill -9 {kind} (pid {pid}): ready again after {back:?} (RTO {rto:?}); waited {:?}",
            t.elapsed()
        );
        results.push((kind, back, rto));
    }
    stop(&mut srv);
    for (kind, back, rto) in results {
        let back = back.unwrap_or_else(|| panic!("{kind} never came back"));
        assert!(back <= rto, "{kind} recovered in {back:?} > RTO {rto:?}");
    }
}

#[test]
#[ignore = "needs the vn-server supervisor (production child layout); run with --ignored"]
fn binary_supervisor_kill_leaves_no_orphans() {
    let (world, mut srv, log) = start_children("orphans");
    let marker = world.path().to_str().unwrap().to_owned();
    let up = wait_for(Duration::from_secs(30), || tree(srv.id()).len() > 3);
    let before = tree(srv.id());
    eprintln!("process tree before the kill: {} processes", before.len());
    for p in &before {
        eprintln!("  {} (ppid {}) {}", p.pid, p.ppid, p.cmdline);
    }
    if up.is_none() {
        stop(&mut srv);
        blocked(
            "the supervisor started no children within 30 s",
            &read_log(&log),
        );
    }
    assert!(kill9(srv.id()));
    let _ = srv.wait();
    let gone = wait_for(Duration::from_secs(10), || {
        before.iter().all(|p| {
            std::fs::read_to_string(format!("/proc/{}/stat", p.pid))
                .map_or(true, |s| s.contains(") Z "))
        }) && with_marker(&marker).is_empty()
    });
    let left = with_marker(&marker);
    assert!(
        gone.is_some(),
        "orphans after the supervisor kill: {left:?}"
    );
    eprintln!("supervisor kill: every child gone after {gone:?}");
}

#[test]
#[ignore = "needs the vn-server supervisor, crash rings and a seeded-abort hook; run with --ignored"]
fn binary_child_abort_recovered_with_ring_attribution() {
    let server = server_binary().unwrap_or_else(|e| blocked(&e, ""));
    let help = probe(&server, &["run", "--help"], Duration::from_secs(10));
    // The criterion needs a way to seed an abort inside one child (ADR-0001 §4 I3: the child's crash ring is read by
    // cm after the supervisor reports the exit). Until vn-server documents such a hook, this is blocked.
    if !help.output.contains("seed-abort") && std::env::var("VN_IT_SEED_ABORT_ARG").is_err() {
        blocked(
            "vn-server has no seeded child-abort hook (expected a `--seed-abort <child>` style test option) and no crash-ring reader is observable",
            &help.output,
        );
    }
    let (_world, mut srv, log) = start_children("abort");
    stop(&mut srv);
    blocked(
        "the seeded-abort flow is not specified yet",
        &read_log(&log),
    );
}

/// A tiny JSON field reader (the summaries are flat objects of numbers; avoids a JSON dependency in this crate).
mod serde_json_lite {
    pub struct Value(String);
    pub fn parse(s: &str) -> Value {
        Value(s.to_owned())
    }
    impl Value {
        /// The first `"key": <unsigned integer>` in the text.
        pub fn get_u64(&self, key: &str) -> Option<u64> {
            let pat = format!("\"{key}\"");
            let i = self.0.find(&pat)? + pat.len();
            let rest = self.0[i..].trim_start().strip_prefix(':')?.trim_start();
            let end = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            rest[..end].parse().ok()
        }
    }
}
