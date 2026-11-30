// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 exit (contracts §6) process-level criteria against the **real `vn-server` binary** (ADR-0001 rev 4 §4 I3,
//! I5 death table; contracts B11, C5, C6, §3.2), with real clients (`vn-client-core` over vn-net):
//!
//! | Test | Criterion |
//! |---|---|
//! | `binary_dev_200_bots_tick_p99` | 200 bots at tick p99 < 15 ms through the full client stack on a release `vn-server`, with cell changes; 0 rejects and 0 revocations for clients within the world's movement class limit, and every client over it (the `mixed` scenario's 250 m/s aircraft) caught |
//! | `binary_worker_kill_restores_every_entity_within_rto` | RTJ in the child layout: kill -9 of a worker, 0 lost, 0 duplicated, no new avatar |
//! | `binary_cm_kill_recovers_within_rto_with_no_lost_or_duplicate_entity` | cell-manager kill recovers within RTO |
//! | `binary_store_kill_restores_every_entity_without_duplicates` | store kill: tree within the store RTO, every entity back |
//! | `known_failure_binary_store_kill_entities_back_within_the_store_rto` | store kill: entities back within the store's own RTO |
//! | `binary_auth_kill_recovers_within_rto_and_keeps_every_entity` | auth kill recovers within RTO, Cells keep ticking |
//! | `binary_supervisor_kill_leaves_no_orphans` | a supervisor kill leaves no orphans |
//! | `binary_child_abort_recovered_with_ring_attribution` | a seeded child abort is recovered; cm reads the ring (Q5) and only that session is quarantined |
//! | `binary_initialised_world_restarts_in_the_child_layout` / `_dev_layout` | an initialised world starts again on its data directory with every checkpointed entity (C6) |
//! | `binary_whole_world_power_cut_loses_no_checkpointed_entity_in_the_child_layout` / `_dev_layout` | a whole-world power cut (kill -9 of the supervisor and so of every child, or of the one process) loses no checkpointed entity (C6) |
//!
//! "0 lost, 0 duplicated" is checked on the supervisor's entity census (count, XOR and sum of a hash of every hosted
//! EntityId, see `vn_it::server`). Only checkpointed entities survive a crash (C5/C6), so kills wait one checkpoint
//! interval after the census settled. RTOs are the ADR-0001 death table as the binary implements it
//! (`vn_server::plan::ChildKind::death`).
//!
//! All are `#[ignore]`: they need the built binaries and take wall time. Run (the serial step of
//! `tests/ci/exit-suites.sh`):
//! `cargo build -p vn-server -p vn-bot && cargo test -p vn-it --test m1_process -- --ignored --test-threads 2 --nocapture`.
//! `known_failure_*` tests assert the strict criterion that is not met yet; skip them with `--skip known_failure`.
//! A missing binary fails the test with `BLOCKED:`; a blocked criterion is never reported as a pass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::time::{Duration, Instant};

use vn_it::process::{
    bot_binary, free_udp_port, kill9, probe, scratch_world, server_binary, spawn_logged, stop,
    tree, wait_for, with_marker,
};
use vn_it::server::{
    Census, Launch, World, checkpointed, children_of, free_udp, recoveries, rto, signal,
};
use vn_server::plan::ChildKind;

const READY: Duration = Duration::from_secs(90);

/// Bots of the 200-bot binary run, and the seed of their `vn-mockworld` world (vn-bot `--seed`).
const BOTS: usize = 200;
const BOT_SEED: u64 = 1;

/// Sessions (`first_session` 1 + bot index, vn-bot's numbering) whose `vn-mockworld` agent in the `mixed` scenario
/// moves faster than the dev world's movement class allows, and that limit (m/s).
fn over_the_class_limit(bots: usize, seed: u64) -> (std::collections::BTreeSet<u64>, f64) {
    let v_max = vn_server::world::World::build(vn_server::world::MapSpec::default())
        .map(|w| f64::from(w.worker_config().movement.v_max))
        .expect("the dev world's config");
    let map = std::sync::Arc::new(vn_mockworld::MockMap::builtin().expect("mock map"));
    let world = vn_mockworld::MockWorld::new(map, vn_mockworld::Scenario::Mixed, bots, seed)
        .expect("mixed scenario");
    let over = world
        .agents()
        .iter()
        .enumerate()
        .filter(|(_, a)| a.class().v_max_mps() > v_max)
        .map(|(i, _)| 1 + i as u64)
        .collect();
    (over, v_max)
}
const STABLE: Duration = Duration::from_secs(40);

fn blocked(what: &str, detail: &str) -> ! {
    panic!("BLOCKED: {what}\n--- probe ---\n{detail}");
}

fn read_log(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

/// Starts a world and waits for it; a missing binary is BLOCKED, a world that does not start is a FAIL.
fn start(dir: &Path, addr: std::net::SocketAddr, l: &Launch) -> World {
    let mut w = World::start(dir, addr, l).unwrap_or_else(|e| blocked(&e, ""));
    if let Err(e) = w.wait_ready(READY) {
        panic!("FAIL: {e}");
    }
    w
}

/// The summary shows no scoped or world-wide safe mode.
fn no_safe_mode(v: &serde_json::Value) {
    assert_eq!(v["safe_mode"].as_array().map(Vec::len), Some(0), "{v:#}");
    assert!(v["fatal"].is_null(), "{v:#}");
}

/// Stops a world and checks it exited 0 with no orphans; returns its summary.
fn stop_clean(w: World) -> serde_json::Value {
    let (code, v, orphans) = w.stop();
    assert!(
        orphans.is_empty(),
        "orphans after the supervisor exited: {orphans:?}"
    );
    assert_eq!(code, Some(0), "{v:#}");
    v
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
    let ok = wait_for(Duration::from_secs(30), || {
        key.exists() || srv.try_wait().ok().flatten().is_some()
    });
    if ok.is_none() || !key.exists() {
        stop(&mut srv);
        panic!(
            "FAIL: vn-server never wrote run/dev/token.key:\n{}",
            read_log(&log)
        );
    }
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
            &BOTS.to_string(),
            "-s",
            "mixed",
            "--seed",
            &BOT_SEED.to_string(),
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
    let summary = std::fs::read_to_string(&stats).unwrap_or_else(|_| {
        panic!(
            "FAIL: vn-server wrote no --stats-out summary:\n{}",
            read_log(&log)
        )
    });
    let v: serde_json::Value = serde_json::from_str(&summary).unwrap();
    let p99 = v["tick_p99_us"].as_u64().expect("tick_p99_us");
    let changes: u64 = v["workers"]
        .as_array()
        .map(|a| a.iter().filter_map(|w| w["cell_changes"].as_u64()).sum())
        .unwrap_or(0);
    let bots: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).unwrap_or_default())
            .unwrap_or(serde_json::Value::Null);
    let connected = bots["connected"].as_u64().unwrap_or(0);
    let decode_errors = bots["decode_errors"].as_u64().unwrap_or(u64::MAX);
    let text = read_log(&log);
    let release = server.to_string_lossy().contains("/release/");
    // Which clients are honest is the world's rule, not the bot's: the dev world validates every avatar against one
    // movement class (`WorkerConfig::movement.v_max`). The `mixed` scenario's aircraft (10%, 250 m/s) move their ped
    // above it; the server must catch those (D8), and must not touch any client that stays within it.
    let (over, v_max) = over_the_class_limit(BOTS, BOT_SEED);
    let by_session = |ty: &str| -> std::collections::BTreeMap<u64, usize> {
        let mut m = std::collections::BTreeMap::new();
        for l in text.lines().filter(|l| l.contains(&format!("ty=\"{ty}\""))) {
            if let Some(s) = l
                .split("session=Some(SessionId(")
                .nth(1)
                .and_then(|r| r.split(')').next())
                .and_then(|n| n.parse::<u64>().ok())
            {
                *m.entry(s).or_insert(0) += 1;
            }
        }
        m
    };
    let rejects = by_session("val.move_reject");
    let revoked = by_session("val.ownership_revoked");
    let honest_rejects: Vec<(&u64, &usize)> =
        rejects.iter().filter(|(s, _)| !over.contains(s)).collect();
    let honest_revoked: Vec<(&u64, &usize)> =
        revoked.iter().filter(|(s, _)| !over.contains(s)).collect();
    let uncaught: Vec<&u64> = over.iter().filter(|s| !rejects.contains_key(s)).collect();
    let rules: std::collections::BTreeMap<String, usize> = text
        .lines()
        .filter(|l| l.contains("ty=\"val.move_reject\""))
        .filter_map(|l| l.split(" rule=\"").nth(1)?.split('"').next())
        .fold(Default::default(), |mut m, r| {
            *m.entry(r.to_owned()).or_insert(0) += 1;
            m
        });
    eprintln!(
        "binary ({}): tick p99 {p99} µs, bots connected {connected}, decode errors {decode_errors}, cell changes \
         {changes}; class limit {v_max} m/s, {} clients over it (sessions {over:?}); move rejects by rule {rules:?}: \
         {} on clients within the limit, {} sessions over it rejected, uncaught {uncaught:?}; ownership revocations: \
         {} within the limit, {} over it",
        if release { "release" } else { "debug" },
        over.len(),
        honest_rejects.iter().map(|(_, n)| **n).sum::<usize>(),
        rejects.len() - honest_rejects.len(),
        honest_revoked.iter().map(|(_, n)| **n).sum::<usize>(),
        revoked.len() - honest_revoked.len(),
    );
    assert_eq!(connected, BOTS as u64, "every bot connected");
    assert_eq!(decode_errors, 0, "client decode errors");
    assert!(changes > 0, "the run must exercise cell changes (handoffs)");
    // wave-2 NEEDS: honest clients keep their avatar (V8/D8 no longer charge server stalls to them, T4code-10).
    assert!(
        honest_rejects.is_empty(),
        "clients within the class limit rejected: {honest_rejects:?}"
    );
    assert!(
        honest_revoked.is_empty(),
        "clients within the class limit lost ownership: {honest_revoked:?}"
    );
    // ...and the movement checks still catch a client over the limit, end to end.
    assert!(
        uncaught.is_empty(),
        "clients over the {v_max} m/s class limit never rejected: {uncaught:?}"
    );
    if !release {
        panic!(
            "BLOCKED: tick p99 {p99} µs from a debug vn-server is not the M1 gate: run it on a release build \
             (VN_SERVER_BIN, `sh tests/ci/exit-suites.sh perf`)"
        );
    }
    assert!(p99 < 15_000, "tick p99 {p99} µs ≥ 15 ms");
}

/// Kills worker `sim-0` with 12 walking clients connected: the replacement restores exactly the same entities from
/// checkpoints within the sim RTO and places no avatar for an existing session.
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_worker_kill_restores_every_entity_within_rto() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(&dir.path().join("w"), free_udp(), &Launch::children(120));
    let bots = w.fleet_in_background(1, 12, 30.0).unwrap();
    let before = w.stable_census(12, STABLE).unwrap();
    std::thread::sleep(checkpointed());
    let old = w.pid_of("sim-0").unwrap();
    let mark = w.census_mark();
    let t0 = Instant::now();
    assert!(signal(old, "-9"));
    let back = w.census_back(&before, mark, true, t0, rto(ChildKind::Sim));
    let after = w.census().unwrap();
    let report = bots.join().unwrap().unwrap();
    eprintln!(
        "worker kill: same {} entities back after {back:?} (RTO {:?}); census after {after:?}",
        before.entities,
        rto(ChildKind::Sim)
    );
    assert!(
        back.is_some(),
        "the same {} entities were not back within {:?} (last {after:?}):\n{}",
        before.entities,
        rto(ChildKind::Sim),
        w.tail(60)
    );
    assert_eq!(
        after.avatars_of("sim-0"),
        Some(0),
        "the replacement placed new avatars: {after:?}"
    );
    assert_eq!(report.connected, 12, "{}", report.to_text());
    assert_eq!(report.decode_errors, 0, "{}", report.to_text());
    let v = stop_clean(w);
    no_safe_mode(&v);
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 1, "{v:#}");
    assert_eq!(rec[0].0, "sim-0");
    assert!(
        rec[0].1 <= rec[0].2,
        "supervisor RTO {} ms over {} ms",
        rec[0].1,
        rec[0].2
    );
}

/// What one core-child kill measured.
struct Kill {
    before: Census,
    /// Kill → the same set from every worker again.
    entities_back: Option<Duration>,
    after: Option<Census>,
    /// The supervisor's recovery rows: `(child, rto_ms, target_ms, cascade)`.
    recoveries: Vec<(String, u64, u64, bool)>,
    summary: serde_json::Value,
    /// `vn admin status` showed the killed child ready again under a new pid with one more restart.
    status_back: Option<Duration>,
    safe_mode_logged: bool,
    late_clients: vn_bot::vnnet::VnNetReport,
}

/// Kills `kind` (cm or store) with 8 walking clients connected and every entity checkpointed, then measures the tree
/// and the entities. The census is watched for `watch` after the kill.
fn core_kill(kind: ChildKind, watch: Duration) -> Kill {
    let dir = tempfile::tempdir().unwrap();
    let w = start(&dir.path().join("w"), free_udp(), &Launch::children(150));
    let bots = w.fleet_in_background(1, 8, 20.0).unwrap();
    let before = w.stable_census(8, STABLE).unwrap();
    std::thread::sleep(checkpointed());
    let st0 = w.status().expect("vn admin status");
    let c0 = st0
        .children
        .iter()
        .find(|c| c.name == kind.name())
        .cloned()
        .unwrap_or_else(|| panic!("{} not in vn admin status: {:?}", kind.name(), st0.children));
    let pid = w.pid_of(kind.name()).unwrap();
    assert_eq!(c0.pid, Some(pid), "status pid = /proc pid");
    let from = w.log().len();
    let mark = w.census_mark();
    let t0 = Instant::now();
    assert!(signal(pid, "-9"));
    let status_back = vn_it::server::wait_for(watch, || {
        w.status().is_some_and(|s| {
            s.children.iter().any(|n| {
                n.name == kind.name()
                    && n.state == "ready"
                    && n.pid.is_some_and(|p| p != pid)
                    && n.restarts > c0.restarts
            })
        })
    })
    .map(|_| t0.elapsed());
    let entities_back = w.census_back(&before, mark, true, t0, watch);
    let after = w.census();
    let safe_mode_logged = w.log_since(from).contains("safe mode");
    let _ = bots.join().unwrap();
    // New clients bind and play after the recovery.
    let late_clients = w.fleet(100, 4, 4.0).unwrap();
    let v = stop_clean(w);
    Kill {
        before,
        entities_back,
        after,
        recoveries: recoveries(&v),
        summary: v,
        status_back,
        safe_mode_logged,
        late_clients,
    }
}

fn report(kind: ChildKind, k: &Kill) {
    eprintln!(
        "{} kill: tree rows {:?}; status ready again after {:?}; same {} entities back after {:?} (RTO {:?}); \
         census before {:?} after {:?}; late clients connected {}",
        kind.name(),
        k.recoveries,
        k.status_back,
        k.before.entities,
        k.entities_back,
        rto(kind),
        k.before,
        k.after,
        k.late_clients.connected
    );
}

/// The assertions shared by the cm and store kills, apart from the entity deadline.
fn core_kill_common(kind: ChildKind, k: &Kill) {
    assert!(
        !k.safe_mode_logged,
        "the cascade's own stops counted as crashes (T4code-3)"
    );
    no_safe_mode(&k.summary);
    assert_eq!(
        k.recoveries.len(),
        1,
        "exactly one recovery, no nested cascades: {:#}",
        k.summary
    );
    let (child, rto_ms, target_ms, _) = &k.recoveries[0];
    assert_eq!(child, kind.name());
    assert!(
        rto_ms <= target_ms,
        "{child}: supervisor RTO {rto_ms} ms over the death table's {target_ms} ms"
    );
    assert!(
        k.status_back.is_some_and(|d| d <= rto(kind)),
        "{}: `vn admin status` did not show it ready again within {:?} ({:?})",
        kind.name(),
        rto(kind),
        k.status_back
    );
    let after = k.after.as_ref().unwrap();
    assert!(
        k.entities_back.is_some(),
        "{}: the same {} entities never came back (0 lost, 0 duplicated): last {after:?}",
        kind.name(),
        k.before.entities
    );
    // Every worker restarted with the cascade: every entity was restored from checkpoints, none placed again.
    assert_eq!(after.avatars(), 0, "avatars placed again: {after:?}");
    assert_eq!(k.late_clients.connected, 4, "{}", k.late_clients.to_text());
}

#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_cm_kill_recovers_within_rto_with_no_lost_or_duplicate_entity() {
    let k = core_kill(ChildKind::Cm, rto(ChildKind::Cm) + Duration::from_secs(5));
    report(ChildKind::Cm, &k);
    core_kill_common(ChildKind::Cm, &k);
    let back = k.entities_back.unwrap();
    assert!(
        back <= rto(ChildKind::Cm),
        "entities back after {back:?} > cm RTO {:?}",
        rto(ChildKind::Cm)
    );
}

/// The store's death cascades to cm (ADR-0001 death table as implemented in wave 3, pending chief-architect
/// ratification): the tree must be back within the store's RTO and every entity must come back with no duplicate,
/// bounded by the restarted cm's RTO. The store's own deadline for the entities is the `known_failure_` test.
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_store_kill_restores_every_entity_without_duplicates() {
    let k = core_kill(
        ChildKind::Store,
        rto(ChildKind::Cm) + Duration::from_secs(5),
    );
    report(ChildKind::Store, &k);
    core_kill_common(ChildKind::Store, &k);
    let back = k.entities_back.unwrap();
    assert!(
        back <= rto(ChildKind::Cm),
        "entities back after {back:?} > the cascade's cm RTO {:?}",
        rto(ChildKind::Cm)
    );
}

/// The strict M1 reading: after a store kill the entities are back within the store's RTO (ADR-0001: "Cells keep
/// ticking" on a store death). Fails while the store death cascades to cm and the restarted cm waits 6 s before
/// re-granting Cells (F1 wave-3 report; NEEDS vn-cell-manager / vn-cell-worker runtime peer updates).
#[test]
#[ignore = "KNOWN FAILURE (wave 3): store kill cascades to cm, entities return after ~8.5 s > the 5 s store RTO; run with --ignored"]
fn known_failure_binary_store_kill_entities_back_within_the_store_rto() {
    let k = core_kill(
        ChildKind::Store,
        rto(ChildKind::Cm) + Duration::from_secs(5),
    );
    report(ChildKind::Store, &k);
    let back = k
        .entities_back
        .expect("the entities came back at all (see the non-strict test)");
    assert!(
        back <= rto(ChildKind::Store),
        "entities back after {back:?} > store RTO {:?}",
        rto(ChildKind::Store)
    );
}

/// Kills auth with 8 bound sessions: the tree is back within the auth RTO, the Cells keep ticking (every census line
/// shows the same set), and re-binding every session leaves exactly one avatar each.
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_auth_kill_recovers_within_rto_and_keeps_every_entity() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(&dir.path().join("w"), free_udp(), &Launch::children(120));
    let r = w.fleet(1, 8, 6.0).unwrap();
    assert_eq!(r.connected, 8, "{}", r.to_text());
    let before = w.stable_census(8, STABLE).unwrap();
    let st0 = w.status().expect("vn admin status");
    let c0 = st0
        .children
        .iter()
        .find(|c| c.name == "auth")
        .cloned()
        .unwrap();
    let pid = w.pid_of("auth").unwrap();
    let from = w.log().len();
    let mark = w.census_mark();
    let t0 = Instant::now();
    assert!(signal(pid, "-9"));
    let status_back =
        vn_it::server::wait_for(rto(ChildKind::Auth) + Duration::from_secs(8), || {
            w.status().is_some_and(|s| {
                s.children.iter().any(|n| {
                    n.name == "auth"
                        && n.state == "ready"
                        && n.pid.is_some_and(|p| p != pid)
                        && n.restarts > c0.restarts
                })
            })
        })
        .map(|_| t0.elapsed());
    let lines = w.censuses_after(mark, 4, Duration::from_secs(10));
    let changed: Vec<&Census> = lines.iter().filter(|c| !c.same_set(&before)).collect();
    let r2 = w.fleet(1, 8, 6.0).unwrap();
    let after = w.stable_census(8, STABLE);
    let safe_mode = w.log_since(from).contains("safe mode");
    eprintln!(
        "auth kill: status ready again after {status_back:?} (RTO {:?}); {} census lines after the kill, {} differ; \
         re-bound {} sessions; census before {before:?} after {after:?}",
        rto(ChildKind::Auth),
        lines.len(),
        changed.len(),
        r2.connected
    );
    let v = stop_clean(w);
    eprintln!("auth kill: recoveries {:?}", recoveries(&v));
    assert!(lines.len() >= 4, "no census after the kill");
    assert!(
        changed.is_empty(),
        "an auth restart lost or added entities: {changed:?}"
    );
    assert!(!safe_mode);
    no_safe_mode(&v);
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 1, "{v:#}");
    assert_eq!(rec[0].0, "auth");
    assert!(
        rec[0].1 <= rec[0].2,
        "auth: supervisor RTO {} ms over {} ms",
        rec[0].1,
        rec[0].2
    );
    assert!(
        status_back.is_some(),
        "auth never showed ready again in `vn admin status`"
    );
    assert_eq!(r2.connected, 8, "{}", r2.to_text());
    let after = after.unwrap_or_else(|e| panic!("duplicated or lost avatars after re-binds: {e}"));
    assert_eq!(after.entities, 8, "one avatar per session: {after:?}");
}

#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_supervisor_kill_leaves_no_orphans() {
    let dir = tempfile::tempdir().unwrap();
    let mut w = start(&dir.path().join("w"), free_udp(), &Launch::children(60));
    let marker = w.dir.to_str().unwrap().to_owned();
    let before = tree(w.pid);
    eprintln!("process tree before the kill: {} processes", before.len());
    for p in &before {
        eprintln!("  {} (ppid {}) {}", p.pid, p.ppid, p.cmdline);
    }
    assert_eq!(
        children_of(w.pid).len(),
        8,
        "ca cm store auth mgmt edge sim-0 sim-1"
    );
    assert!(kill9(w.pid));
    let _ = w.child.wait();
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

/// ADR-0001 I3, Q2, Q5: `--seed-abort sim@SECS` aborts the worker hosting the most entities inside an owner update.
/// Its crash ring names the session; cm checks the Cell was that worker's and the session is quarantined: its
/// client is kicked, its avatar removed, its player held out for the rejoin delay. Every other entity is restored.
#[test]
#[ignore = "needs the vn-server binary (production child layout, crash rings, --seed-abort); run with --ignored"]
fn binary_child_abort_recovered_with_ring_attribution() {
    let server = server_binary().unwrap_or_else(|e| blocked(&e, ""));
    let help = probe(&server, &["run", "--help"], Duration::from_secs(10));
    if !help.output.contains("seed-abort") {
        blocked("vn-server has no --seed-abort hook", &help.output);
    }
    let dir = tempfile::tempdir().unwrap();
    let w = start(
        &dir.path().join("w"),
        free_udp(),
        &Launch::children(120).arg("--seed-abort").arg("sim@14"),
    );
    let bots = w.fleet_in_background(1, 8, 30.0).unwrap();
    // The abort fires ≥ 14 s after every child is ready, when every avatar has been checkpointed.
    let before = w.stable_census(8, Duration::from_secs(12)).unwrap();
    let pat = "crash ring attribution read by cm";
    let seen = vn_it::server::wait_for(Duration::from_secs(30), || w.log().contains(pat));
    assert!(seen.is_some(), "no attribution:\n{}", w.tail(80));
    // Restore times below are measured from the attribution (cm read the ring after the restart).
    let t0 = Instant::now();
    let line = w
        .log()
        .lines()
        .find(|l| l.contains(pat))
        .unwrap()
        .to_owned();
    eprintln!("attribution: {line}");
    let num = |k: &str| -> u64 {
        line.split(&format!(" {k}="))
            .nth(1)
            .and_then(|r| r.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("{k} in {line}"))
    };
    let (session, entity) = (num("session"), num("entity"));
    let child = line
        .split(" child=")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .unwrap()
        .to_owned();
    // Everything but the quarantined session's avatar is back.
    let want = before.without(entity);
    let back = vn_it::server::wait_for(rto(ChildKind::Sim) + Duration::from_secs(2), || {
        w.census()
            .is_some_and(|c| c.workers == 2 && c.same_set(&want))
    })
    .map(|_| t0.elapsed());
    assert!(
        back.is_some(),
        "expected {want:?} (the old set without entity {entity}), last {:?}:\n{}",
        w.census(),
        w.tail(80)
    );
    // The rejoin delay holds the quarantined player out; everyone else still binds.
    let held_out = w.fleet(session, 1, 3.0).unwrap();
    let refused_logged = w
        .log()
        .contains("bind refused: the player is under a rejoin delay");
    let fresh = w.fleet(100, 1, 3.0).unwrap();
    let r = bots.join().unwrap().unwrap();
    let kicked_logged = w
        .log()
        .contains("quarantined session kicked at its gateway");
    let v = stop_clean(w);
    eprintln!(
        "seeded abort in {child}: session {session} entity {entity}; others back {back:?} after the attribution; quarantined player \
         connected {} (refusal logged {refused_logged}); a fresh session connected {}; fleet ended {:?}, in session at \
         end {}; attributions {}; recoveries {:?}",
        held_out.connected,
        fresh.connected,
        r.ended.0,
        r.in_session_at_end,
        v["attributions"],
        recoveries(&v)
    );
    assert_eq!(held_out.connected, 0, "the quarantined player bound again");
    assert!(refused_logged);
    assert_eq!(fresh.connected, 1, "{}", fresh.to_text());
    assert_eq!(r.connected, 8, "{}", r.to_text());
    assert_eq!(r.ended.0.get("kicked"), Some(&1), "{}", r.to_text());
    assert_eq!(r.in_session_at_end, 7, "{}", r.to_text());
    assert!(kicked_logged);
    no_safe_mode(&v);
    let att = v["attributions"].as_array().unwrap();
    assert_eq!(att.len(), 1, "{v:#}");
    assert_eq!(att[0]["session"].as_u64(), Some(session));
    assert_eq!(att[0]["entity"].as_u64(), Some(entity));
    assert_eq!(att[0]["child"].as_str(), Some(child.as_str()));
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 1, "{v:#}");
    assert_eq!(rec[0].0, child);
    assert!(
        rec[0].1 <= rec[0].2,
        "RTO {} ms over {} ms",
        rec[0].1,
        rec[0].2
    );
}

/// How the first run of [`restart`] ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// SIGTERM: a clean stop.
    Stop,
    /// A whole-world power cut: SIGKILL of the supervisor (every child dies with it through PDEATHSIG) or of the one
    /// process, with no chance to flush anything after the last checkpoint.
    PowerCut,
}

/// Kills the whole world at once (no clean shutdown) and waits until no process of it is left.
fn power_cut(mut w: World) {
    let all: Vec<u32> = children_of(w.pid).into_iter().map(|(p, _)| p).collect();
    assert!(kill9(w.pid), "kill -9 {}", w.pid);
    let _ = w.child.wait();
    let gone = wait_for(Duration::from_secs(10), || {
        all.iter().all(|p| !vn_it::server::alive(*p))
    });
    assert!(gone.is_some(), "children outlived the power cut: {all:?}");
}

/// An initialised world, stopped (or cut off) with every entity checkpointed, starts again on the same data
/// directory with the same WorldId and exactly those entities, restored and not placed again (T4code-2, T4code-11,
/// C5/C6 cold start: only checkpointed entities survive, so the stop comes one checkpoint interval after the census
/// settled).
fn restart(l: &Launch, end: End) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("w");
    let w = start(&path, free_udp(), l);
    let world = w.world_id().unwrap();
    let r = w.fleet(1, 8, 6.0).unwrap();
    assert_eq!(r.connected, 8, "{}", r.to_text());
    let before = w.stable_census(8, STABLE).unwrap();
    std::thread::sleep(checkpointed());
    match end {
        End::Stop => {
            let _ = stop_clean(w);
        }
        End::PowerCut => power_cut(w),
    }
    let t0 = Instant::now();
    let w = start(&path, free_udp(), l);
    let same_world = w.world_id();
    let back = w.census_back(
        &before,
        0,
        false,
        t0,
        rto(ChildKind::Cm) + Duration::from_secs(10),
    );
    let after = w.census();
    let r2 = w.fleet(1, 8, 4.0).unwrap();
    let v = stop_clean(w);
    eprintln!(
        "{} layout, {end:?}: restarted, world {same_world:?} (was {world}); the {} checkpointed entities back after \
         {back:?}; census {after:?}; sessions re-bound {}; recoveries {:?}",
        if l.children { "child" } else { "dev" },
        before.entities,
        r2.connected,
        recoveries(&v)
    );
    assert_eq!(same_world, Some(world), "the data directory's world");
    assert!(
        back.is_some(),
        "the checkpointed entities were not restored"
    );
    assert_eq!(after.unwrap().avatars(), 0, "restored, not placed again");
    assert_eq!(r2.connected, 8, "{}", r2.to_text());
}

#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_initialised_world_restarts_in_the_child_layout() {
    restart(&Launch::children(60), End::Stop);
}

#[test]
#[ignore = "needs the vn-server binary; run with --ignored"]
fn binary_initialised_world_restarts_in_the_dev_layout() {
    restart(&Launch::dev(60), End::Stop);
}

/// M1 "a whole-world power cut loses no checkpointed entity (C6)", through the binary: kill -9 of the supervisor
/// (every child dies with it), then a cold start on the same data directory.
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_whole_world_power_cut_loses_no_checkpointed_entity_in_the_child_layout() {
    restart(&Launch::children(60), End::PowerCut);
}

/// The same for the one-process dev layout (kill -9 of the process).
#[test]
#[ignore = "needs the vn-server binary; run with --ignored"]
fn binary_whole_world_power_cut_loses_no_checkpointed_entity_in_the_dev_layout() {
    restart(&Launch::dev(60), End::PowerCut);
}
