// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 exit (contracts §6) process-level criteria against the **real `vn-server` binary** (ADR-0001 rev 4 §4 I3,
//! I5 death table; contracts B11, C5, C6, §3.2), with real clients (`vn-client-core` over vn-net):
//!
//! | Test | Criterion |
//! |---|---|
//! | `binary_dev_200_bots_tick_p99` | 200 bots at tick p99 < 15 ms through the full client stack on a release `vn-server`, with cell changes; 0 rejects and 0 revocations for clients within the world's movement class limit, and every client over it (the `mixed` scenario's 250 m/s aircraft) caught |
//! | `binary_worker_kill_restores_every_entity_within_rto_and_keeps_every_session` | RTJ in the child layout: kill -9 of the busiest worker (it hosts entities), 0 lost, 0 duplicated, no new avatar, every client still in session |
//! | `binary_two_worker_kills_restore_every_entity_and_checkpoints_stay_accepted` | M1 recovery durability (W3code-1, W3code-6): two consecutive kills, the second of the replacement once it hosts and checkpointed entities; the same set back each time, no refused checkpoint batch after the first kill, no security event in the steady windows, every client still in session |
//! | `binary_cm_kill_recovers_within_rto_with_no_lost_or_duplicate_entity` | cell-manager kill: tree within RTO, the same set back and stable within the cm RTO, no duplicate, no avatar placed again |
//! | `binary_store_kill_restores_every_entity_without_duplicates` | store kill: tree within the store RTO, the same set back within the cascade's cm RTO |
//! | `binary_store_kill_entities_back_within_the_store_rto` | store kill: entities back within the store's own RTO (a known failure until wave 7) |
//! | `binary_cm_kill_keeps_every_connected_session` / `binary_store_kill_keeps_every_connected_session` / `binary_auth_kill_keeps_every_connected_session_and_its_avatar` | ADR-0001 death table for sessions (W3code-3): clients connected through the kill stay in session, keep their avatars, and raise no security event once the recovery settled |
//! | `binary_auth_kill_recovers_within_rto_cells_keep_ticking_and_rebinds_leave_one_avatar_each` | auth kill: tree within RTO, the census unchanged right after the kill, re-binding every session leaves one avatar each |
//! | `binary_disconnected_clients_end_their_sessions_and_lose_their_avatars_in_the_child_layout` / `_dev_layout` | M1 session end (T4code-21, T4secu-4): a client that disconnects from a live gateway ends its session; its avatar goes after the linger; the player can join again |
//! | `binary_supervisor_kill_leaves_no_orphans` | a supervisor kill leaves no orphans |
//! | `binary_child_abort_recovered_with_ring_attribution` | a seeded child abort is recovered; cm reads the ring (Q5) and only that session is quarantined |
//! | `binary_initialised_world_restarts_in_the_child_layout` / `_dev_layout` | an initialised world starts again on its data directory with every checkpointed entity (C6) |
//! | `binary_whole_world_power_cut_loses_no_checkpointed_entity_in_the_child_layout` / `_dev_layout` | a whole-world power cut (kill -9 of the supervisor and so of every child, or of the one process) loses no checkpointed entity (C6) |
//!
//! "0 lost, 0 duplicated" is checked on the supervisor's entity census (count, XOR and sum of a hash of every hosted
//! EntityId, see `vn_it::server`). Only checkpointed entities survive a crash (C5/C6), so kills wait one checkpoint
//! interval after the census settled. RTOs are the ADR-0001 death table as the binary implements it
//! (`vn_server::plan::ChildKind::death`). A kill is meaningful only if its victim hosted entities (W3code-6): worker
//! kills pick the busiest worker and assert it hosted at least one.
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
    Census, Launch, WallDrift, World, checkpointed, children_of, count, free_udp, recoveries, rto,
    security_events, security_events_for, signal,
};
use vn_server::plan::ChildKind;

const READY: Duration = Duration::from_secs(90);

/// Bots of the 200-bot binary run, and the seed of their `vn-mockworld` world (vn-bot `--seed`).
const BOTS: usize = 200;
const BOT_SEED: u64 = 1;

/// The workers of [`Launch::children`] and [`Launch::dev`] (2 workers).
const WORKERS: [&str; 2] = ["sim-0", "sim-1"];

/// The worker-kill tests log the cell workers' transfer lines (debug), so an entity stuck OFFERING is told apart from a
/// lost one ([`World::offering_since`]).
const TRANSFER_LOG: &str = "vn_cell_worker::cell=debug";

/// Offers of one entity refused in a row before the diagnosis calls it stuck OFFERING [INVENTED].
const STUCK_REFUSALS: usize = 3;

/// Census lines (one per second) the same set must hold before a recovery counts as back [INVENTED].
const SETTLED_LINES: usize = 3;

/// How long the clients of a core-child kill play: through the kill, the recovery and the steady window after it.
const CORE_KILL_FLEET_S: f64 = 60.0;

/// The world has run at least this long before the first kill of the durability test, so on a host whose wall clock
/// steps (this project's WSL2 host: about +1.8 s every ~31 s) the replacement starts after at least one step
/// (W3code-1) [INVENTED].
const FIRST_KILL_AFTER: Duration = Duration::from_secs(45);

/// How long a replacement worker may take to host entities again (the cell manager moves Cells back to it, W3code-8)
/// before the durability test's second kill [INVENTED].
const REHOST: Duration = Duration::from_secs(40);

/// How long after clients left a live gateway their avatars may stay: auth's 30 s linger (the resume window) after
/// the gateway reported the end, plus margins [INVENTED bound].
const SESSION_END_LIMIT: Duration = Duration::from_secs(60);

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

/// The worker hosting the most entities now, and how many: a kill of a worker with none would test nothing.
fn victim_of(w: &World) -> (String, u64) {
    let c = w.census().expect("a census line");
    let (name, hosted) = c
        .busiest()
        .unwrap_or_else(|| panic!("no worker in the census: {c:?}"));
    assert!(
        hosted > 0,
        "no worker hosts an entity, so a kill tests nothing: {c:?}"
    );
    (name, hosted)
}

/// What the census misses, for failure messages: the decoded missing entity (a single loss) and every entity still
/// OFFERING since log byte `from`. The census counts only ACTIVE and ARRIVING entities, so an entity in an endless
/// Offer -> Refused loop reads as lost on every census line (A2, wave 5); this says which of the two it is.
fn census_diagnosis(w: &World, want: &Census, from: usize) -> String {
    let now = w.census();
    let missing = now.as_ref().and_then(|c| w.missing_entity(want, c));
    let offering = w.offering_since(from, STUCK_REFUSALS);
    format!(
        "census now {now:?}; missing entity {missing:?}; entities still OFFERING (>= {STUCK_REFUSALS} refusals in a row \
         or escalated): {offering:#?}"
    )
}

/// The pids of the workers now (`None`: not running).
fn worker_pids(w: &World) -> Vec<(String, Option<u32>)> {
    WORKERS
        .iter()
        .map(|n| ((*n).to_owned(), w.pid_of(n)))
        .collect()
}

/// Avatars placed after a fault: a worker still under its old pid must not have spawned more than before it; a
/// restarted worker must have spawned none (it restores every entity from checkpoints). Returns `(worker, placed)`.
fn placed_after(
    before: &Census,
    pids_before: &[(String, Option<u32>)],
    after: &Census,
    pids_after: &[(String, Option<u32>)],
) -> Vec<(String, u64)> {
    pids_after
        .iter()
        .filter_map(|(name, pid)| {
            let now = after.avatars_of(name)?;
            let same = pid.is_some() && pids_before.iter().any(|(n, p)| n == name && p == pid);
            let base = if same {
                before.avatars_of(name).unwrap_or(0)
            } else {
                0
            };
            if now > base {
                Some((name.clone(), now - base))
            } else {
                None
            }
        })
        .collect()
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

/// Kills the worker hosting the most entities with 12 walking clients connected: the replacement restores exactly
/// the same entities from checkpoints within the sim RTO and places no avatar for an existing session, and every
/// client is still in session at the end of its run (the edge does not depend on a worker).
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_worker_kill_restores_every_entity_within_rto_and_keeps_every_session() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(
        &dir.path().join("w"),
        free_udp(),
        &Launch::children(120).log(TRANSFER_LOG),
    );
    let bots = w.fleet_in_background(1, 12, 30.0).unwrap();
    let before = w.stable_census(12, STABLE).unwrap();
    std::thread::sleep(checkpointed());
    let (victim, hosted) = victim_of(&w);
    let old = w.pid_of(&victim).unwrap();
    let mark = w.census_mark();
    let from = w.log().len();
    let t0 = Instant::now();
    assert!(signal(old, "-9"));
    let back = w.census_back(&before, mark, true, t0, rto(ChildKind::Sim));
    let after = w.census().unwrap();
    let report = bots.join().unwrap().unwrap();
    eprintln!(
        "worker kill of {victim} (hosting {hosted}): same {} entities back after {back:?} (RTO {:?}); census after \
         {after:?}; clients connected {}, in session at end {}, ended {:?}",
        before.entities,
        rto(ChildKind::Sim),
        report.connected,
        report.in_session_at_end,
        report.ended.0
    );
    assert!(
        back.is_some(),
        "the same {} entities were not back within {:?} (last {after:?}); {}:\n{}",
        before.entities,
        rto(ChildKind::Sim),
        census_diagnosis(&w, &before, from),
        w.tail(60)
    );
    assert_eq!(
        after.avatars_of(&victim),
        Some(0),
        "the replacement placed new avatars: {after:?}"
    );
    assert_eq!(report.connected, 12, "{}", report.to_text());
    assert_eq!(report.decode_errors, 0, "{}", report.to_text());
    assert_eq!(
        report.in_session_at_end,
        12,
        "a worker kill dropped sessions: {}",
        report.to_text()
    );
    assert!(
        report.ended.0.is_empty(),
        "sessions ended during a worker kill: {}",
        report.to_text()
    );
    let v = stop_clean(w);
    no_safe_mode(&v);
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 1, "{v:#}");
    assert_eq!(rec[0].0, victim);
    assert!(
        rec[0].1 <= rec[0].2,
        "supervisor RTO {} ms over {} ms",
        rec[0].1,
        rec[0].2
    );
}

/// One kill of the durability test.
#[derive(Debug)]
struct Round {
    victim: String,
    /// Entities the victim hosted just before the kill.
    hosted: u64,
    /// Wall-clock drift against the monotonic clock since the test started, at the kill (ms).
    wall_drift_ms: i64,
    /// Kill → the same set from every worker again.
    back: Option<Duration>,
    after: Option<Census>,
    /// Avatars the replacement spawned (must be 0: restored, not placed again).
    replacement_avatars: Option<u64>,
    /// Surviving workers whose avatar counter grew during the round.
    survivors_placed: Vec<String>,
    /// Security events in the steady window (one checkpoint interval, starting one interval after the recovery).
    steady_events: Vec<String>,
}

/// M1 recovery durability (W3code-1, W3code-6): two consecutive kills of a worker with 12 walking clients connected.
///
/// The first kill hits the busiest worker at least [`FIRST_KILL_AFTER`] after the world started (on a host whose
/// wall clock steps, the replacement starts after a step: the failure of wave 3, where every checkpoint batch of a
/// restarted worker was refused as "in the future", forever). The second kill hits that replacement once it hosts
/// entities again and has had one checkpoint interval to checkpoint them. Asserted: each time the same set is back
/// within the sim RTO and the replacement placed no avatar; no `checkpoint batch refused` anywhere after the first
/// kill; no security event in the steady window of each round (honest clients and honest nodes); every client still
/// in session at the end; two recoveries within the death table's RTO. The wall-clock drift the host showed is
/// printed, so a pass on a host without steps is not read as a test under steps.
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_two_worker_kills_restore_every_entity_and_checkpoints_stay_accepted() {
    let drift = WallDrift::start();
    let dir = tempfile::tempdir().unwrap();
    let w = start(
        &dir.path().join("w"),
        free_udp(),
        &Launch::children(300).log(TRANSFER_LOG),
    );
    let born = Instant::now();
    let bots = w.fleet_in_background(1, 12, 150.0).unwrap();
    let before = w.stable_census(12, STABLE).unwrap();
    std::thread::sleep(checkpointed());
    if let Some(rest) = FIRST_KILL_AFTER.checked_sub(born.elapsed()) {
        std::thread::sleep(rest);
    }
    let from = w.log().len();
    let victim = victim_of(&w).0;
    let mut rounds: Vec<Round> = Vec::new();
    for round in 1..=2u32 {
        if round == 2 {
            // The replacement must host entities, and have checkpointed them, for its own checkpoints to be tested.
            let rehosted = vn_it::server::wait_for(REHOST, || {
                w.census()
                    .and_then(|c| c.entities_of(&victim))
                    .is_some_and(|e| e > 0)
            });
            assert!(
                rehosted.is_some(),
                "the replacement {victim} hosted no entity within {REHOST:?} of its recovery, so its checkpoints \
                 cannot be tested (W3code-8): {:?}\n{}",
                w.census(),
                w.tail(60)
            );
            std::thread::sleep(checkpointed());
        }
        let now = w.census().unwrap();
        let hosted = now.entities_of(&victim).unwrap_or(0);
        assert!(
            hosted > 0,
            "round {round}: {victim} hosts no entity before the kill: {now:?}"
        );
        let survivors: Vec<(String, Option<u64>)> = WORKERS
            .iter()
            .copied()
            .filter(|n| *n != victim.as_str())
            .map(|n| (n.to_owned(), now.avatars_of(n)))
            .collect();
        let pid = w.pid_of(&victim).unwrap();
        let wall_drift_ms = drift.ms();
        let mark = w.census_mark();
        let round_from = w.log().len();
        let t0 = Instant::now();
        assert!(signal(pid, "-9"));
        let back = w.census_back(&before, mark, true, t0, rto(ChildKind::Sim));
        assert!(
            back.is_some(),
            "round {round}: the same {} entities were not back within {:?} after the kill of {victim}; {}:\n{}",
            before.entities,
            rto(ChildKind::Sim),
            census_diagnosis(&w, &before, round_from),
            w.tail(80)
        );
        let after = w.census();
        // One checkpoint interval lets records in flight to the dead process settle; the next one is the steady
        // window, in which an honest world raises no security event.
        std::thread::sleep(checkpointed());
        let steady_from = w.log().len();
        std::thread::sleep(checkpointed());
        let steady_log = w.log_since(steady_from);
        let steady_events: Vec<String> = security_events(&steady_log)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let replacement_avatars = after.as_ref().and_then(|a| a.avatars_of(&victim));
        let survivors_placed: Vec<String> = survivors
            .iter()
            .filter(|(n, a)| after.as_ref().and_then(|c| c.avatars_of(n)) != *a)
            .map(|(n, _)| n.clone())
            .collect();
        rounds.push(Round {
            victim: victim.clone(),
            hosted,
            wall_drift_ms,
            back,
            after,
            replacement_avatars,
            survivors_placed,
            steady_events,
        });
    }
    let since_first_kill = w.log_since(from);
    let refused = count(&since_first_kill, "checkpoint batch refused");
    let refused_lines: Vec<&str> = since_first_kill
        .lines()
        .filter(|l| l.contains("checkpoint batch refused"))
        .take(5)
        .collect();
    let report = bots.join().unwrap();
    let end = w.census();
    let end_diagnosis = census_diagnosis(&w, &before, from);
    let total_drift_ms = drift.ms();
    let v = stop_clean(w);
    for r in &rounds {
        eprintln!(
            "durability: kill of {} hosting {} entities at a wall-clock drift of {} ms since the start: the set back \
             after {:?}",
            r.victim, r.hosted, r.wall_drift_ms, r.back
        );
    }
    eprintln!(
        "durability: census before {before:?}; rounds {rounds:#?}; checkpoint batches refused after the first kill \
         {refused} (first: {refused_lines:#?}); census at the end {end:?}; wall clock drift over the run \
         {total_drift_ms} ms ({}); recoveries {:?}",
        if total_drift_ms.abs() >= 1000 {
            "the host stepped its wall clock during the run"
        } else {
            "no wall-clock step on this host during the run: the wall-step part was not exercised"
        },
        recoveries(&v)
    );
    for r in &rounds {
        assert!(
            r.after.as_ref().is_some_and(|a| a.same_set(&before)),
            "after the kill of {} the census is {:?}, not the set before ({before:?})",
            r.victim,
            r.after
        );
        assert_eq!(
            r.replacement_avatars,
            Some(0),
            "the replacement {} placed avatars instead of restoring them",
            r.victim
        );
        assert!(
            r.survivors_placed.is_empty(),
            "surviving workers placed avatars during the round: {:?}",
            r.survivors_placed
        );
        assert!(
            r.steady_events.is_empty(),
            "security events against honest clients or nodes in the steady window after the kill of {} (W3code-6): \
             {:#?}",
            r.victim,
            r.steady_events
        );
    }
    assert_eq!(
        refused, 0,
        "checkpoint batches refused after the first kill: the recovered state is not durable (W3code-1): \
         {refused_lines:#?}"
    );
    assert!(
        end.as_ref().is_some_and(|e| e.same_set(&before)),
        "census at the end {end:?} is not the set before {before:?}; {end_diagnosis}"
    );
    let report = report.unwrap_or_else(|e| panic!("vn-bot fleet: {e}"));
    assert_eq!(report.connected, 12, "{}", report.to_text());
    assert_eq!(report.decode_errors, 0, "{}", report.to_text());
    assert_eq!(
        report.in_session_at_end,
        12,
        "worker kills dropped sessions: {}",
        report.to_text()
    );
    assert!(report.ended.0.is_empty(), "{}", report.to_text());
    no_safe_mode(&v);
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 2, "two recoveries: {v:#}");
    for (child, rto_ms, target_ms, _) in &rec {
        assert_eq!(child, &victim, "{v:#}");
        assert!(
            rto_ms <= target_ms,
            "{child}: supervisor RTO {rto_ms} ms over {target_ms} ms"
        );
    }
}

/// What one core-child kill measured.
struct Kill {
    before: Census,
    /// Kill → the killed child ready again in `vn admin status` (new pid, one more restart).
    status_back: Option<Duration>,
    /// Kill → every child ready again (the killed one and whatever restarted with it).
    tree_back: Option<Duration>,
    /// Kill → the same set from every worker, stable for [`SETTLED_LINES`] census lines once the tree was back.
    entities_back: Option<Duration>,
    after: Option<Census>,
    /// The most entities a census line showed from the kill to `after`; more than `before` is a duplicate.
    most_entities: u64,
    /// Workers that placed avatars after the kill: `(worker, avatars)`.
    new_avatars: Vec<(String, u64)>,
    /// The supervisor's recovery rows: `(child, rto_ms, target_ms, cascade)`.
    recoveries: Vec<(String, u64, u64, bool)>,
    summary: serde_json::Value,
    safe_mode_logged: bool,
    /// The 8 clients connected through the kill, the recovery and the steady window after it.
    fleet: Result<vn_bot::vnnet::VnNetReport, String>,
    /// The census when those clients' run ended.
    end: Option<Census>,
    /// Security events naming those clients in the checkpoint interval after the recovery settled.
    security: Vec<String>,
    late_clients: vn_bot::vnnet::VnNetReport,
}

/// Kills `kind` (cm, store or auth) with 8 walking clients connected and every entity checkpointed, then measures
/// the tree, the entities and the sessions. Each wait after the kill ends `watch` after it.
///
/// "Back" is measured without assuming how the binary recovers (a cascade that restarts the workers, or Cells that
/// keep ticking): the killed child is ready again, then every child is, then the census shows the set from before
/// for [`SETTLED_LINES`] consecutive lines from every worker.
fn core_kill(kind: ChildKind, watch: Duration) -> Kill {
    let dir = tempfile::tempdir().unwrap();
    let w = start(&dir.path().join("w"), free_udp(), &Launch::children(180));
    let bots = w.fleet_in_background(1, 8, CORE_KILL_FLEET_S).unwrap();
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
    let pids_before = worker_pids(&w);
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
    let tree_back = status_back.and_then(|_| {
        vn_it::server::wait_for(watch.saturating_sub(t0.elapsed()), || w.all_ready())
            .map(|_| t0.elapsed())
    });
    let ready_mark = w.census_mark();
    let entities_back = tree_back.and_then(|_| {
        w.census_settled(
            &before,
            ready_mark,
            SETTLED_LINES,
            t0,
            watch.saturating_sub(t0.elapsed()),
        )
    });
    let most_entities = w.max_entities_after(mark);
    let after = w.census();
    let pids_after = worker_pids(&w);
    let new_avatars = after
        .as_ref()
        .map(|a| placed_after(&before, &pids_before, a, &pids_after))
        .unwrap_or_default();
    let safe_mode_logged = w.log_since(from).contains("safe mode");
    // Once the recovery settled the clients play on: no security event may name them (their owner updates are
    // accepted again, nobody is revoked or refused).
    let settled = w.log().len();
    std::thread::sleep(checkpointed());
    let settled_log = w.log_since(settled);
    let sessions: Vec<u64> = (1..=8).collect();
    let security: Vec<String> = security_events_for(&settled_log, &sessions)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let fleet = bots.join().unwrap();
    let end = w.census();
    // New clients bind and play after the recovery.
    let late_clients = w.fleet(100, 4, 4.0).unwrap();
    let v = stop_clean(w);
    Kill {
        before,
        status_back,
        tree_back,
        entities_back,
        after,
        most_entities,
        new_avatars,
        recoveries: recoveries(&v),
        summary: v,
        safe_mode_logged,
        fleet,
        end,
        security,
        late_clients,
    }
}

fn report(kind: ChildKind, k: &Kill) {
    let fleet = match &k.fleet {
        Ok(r) => format!(
            "connected {}, in session at end {}, ended {:?}",
            r.connected, r.in_session_at_end, r.ended.0
        ),
        Err(e) => format!("fleet error: {e}"),
    };
    eprintln!(
        "{} kill: tree rows {:?}; status ready again after {:?}, every child ready after {:?}; same {} entities back \
         and stable after {:?} (RTO {:?}); most entities after the kill {} (before {}); avatars placed after it {:?}; \
         census before {:?} after {:?} at the clients' end {:?}; clients through the kill: {fleet}; security events \
         naming them after the recovery {}; late clients connected {}",
        kind.name(),
        k.recoveries,
        k.status_back,
        k.tree_back,
        k.before.entities,
        k.entities_back,
        rto(kind),
        k.most_entities,
        k.before.entities,
        k.new_avatars,
        k.before,
        k.after,
        k.end,
        k.security.len(),
        k.late_clients.connected
    );
}

/// The tree and entity assertions shared by the cm and store kills, apart from the entity deadline.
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
    assert!(
        k.entities_back.is_some(),
        "{}: the same {} entities never came back and stayed (0 lost, 0 duplicated): tree back {:?}, last {:?}",
        kind.name(),
        k.before.entities,
        k.tree_back,
        k.after
    );
    assert!(
        k.most_entities <= k.before.entities,
        "{}: a census showed {} entities after the kill, the set had {}: a duplicate",
        kind.name(),
        k.most_entities,
        k.before.entities
    );
    // Every entity was kept or restored from checkpoints, none placed again.
    assert!(
        k.new_avatars.is_empty(),
        "{}: avatars placed again: {:?} (census {:?})",
        kind.name(),
        k.new_avatars,
        k.after
    );
    assert_eq!(k.late_clients.connected, 4, "{}", k.late_clients.to_text());
}

/// The session criterion of the ADR-0001 death table (W3code-3): the 8 clients connected through the kill are still
/// in session at the end of their run and none was kicked or timed out; each keeps the avatar it had (the set is
/// back, no avatar placed again, the same set when their run ends); once the recovery settled no security event
/// names any of them.
fn sessions_kept(kind: ChildKind, k: &Kill) {
    let name = kind.name();
    let fleet = k
        .fleet
        .as_ref()
        .unwrap_or_else(|e| panic!("{name}: vn-bot fleet: {e}"));
    assert_eq!(fleet.connected, 8, "{name}: {}", fleet.to_text());
    assert_eq!(
        fleet.in_session_at_end,
        8,
        "{name}: sessions dropped by the kill (W3code-3): {}",
        fleet.to_text()
    );
    assert!(
        fleet.ended.0.is_empty(),
        "{name}: sessions ended by the kill: {:?}",
        fleet.ended.0
    );
    assert!(
        k.tree_back.is_some(),
        "{name}: the tree never came back (killed child ready after {:?})",
        k.status_back
    );
    assert!(
        k.entities_back.is_some(),
        "{name}: the clients' avatars were not back and stable: last {:?}, before {:?}",
        k.after,
        k.before
    );
    assert!(
        k.new_avatars.is_empty(),
        "{name}: avatars replaced (a session lost its avatar): {:?}",
        k.new_avatars
    );
    assert!(
        k.end.as_ref().is_some_and(|e| e.same_set(&k.before)),
        "{name}: at the end of the clients' run the avatars are gone or replaced: before {:?}, end {:?}",
        k.before,
        k.end
    );
    assert!(
        k.security.is_empty(),
        "{name}: security events against the honest clients after the recovery settled: {:#?}",
        k.security
    );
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
/// bounded by the restarted cm's RTO. The store's own deadline for the entities is
/// `binary_store_kill_entities_back_within_the_store_rto`.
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
/// ticking" on a store death). A known failure from wave 3 to wave 6 (the store death cascaded to cm and the restarted
/// cm waited 6 s before re-granting Cells: ~8.5 s, F1 wave-3 report); promoted to the m1 gate in wave 7 (QA7-exit):
/// 3/3 runs had the same 8 entities back and stable after 3.03 s (store tree back in ~975 ms).
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_store_kill_entities_back_within_the_store_rto() {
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

/// ADR-0001 death table, cm: "holders with intact state re-granted at lease_epoch + 1"; the clients play on.
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_cm_kill_keeps_every_connected_session() {
    let k = core_kill(ChildKind::Cm, rto(ChildKind::Cm) + Duration::from_secs(5));
    report(ChildKind::Cm, &k);
    sessions_kept(ChildKind::Cm, &k);
}

/// ADR-0001 death table, store: "Cells keep ticking inside the RTJ retention"; the clients play on.
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_store_kill_keeps_every_connected_session() {
    let k = core_kill(
        ChildKind::Store,
        rto(ChildKind::Cm) + Duration::from_secs(5),
    );
    report(ChildKind::Store, &k);
    sessions_kept(ChildKind::Store, &k);
}

/// ADR-0001 death table, auth: "live sessions continue". The clients connected through the kill stay in session and
/// keep their avatars, also past the 30 s after which an auth that forgot them would despawn them (the census when
/// their 60 s run ends is the set from before).
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_auth_kill_keeps_every_connected_session_and_its_avatar() {
    let k = core_kill(
        ChildKind::Auth,
        rto(ChildKind::Auth) + Duration::from_secs(10),
    );
    report(ChildKind::Auth, &k);
    no_safe_mode(&k.summary);
    assert!(
        k.status_back.is_some_and(|d| d <= rto(ChildKind::Auth)),
        "auth: not ready again within {:?} ({:?})",
        rto(ChildKind::Auth),
        k.status_back
    );
    sessions_kept(ChildKind::Auth, &k);
}

/// Kills auth after 8 sessions bound and left: the tree is back within the auth RTO, the Cells keep ticking (the 4
/// census lines after the kill show the same set), and re-binding every session afterwards leaves exactly one avatar
/// per session. Whether a session connected through the kill keeps its avatar is
/// `binary_auth_kill_keeps_every_connected_session_and_its_avatar`.
#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_auth_kill_recovers_within_rto_cells_keep_ticking_and_rebinds_leave_one_avatar_each() {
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

/// M1 session end (T4code-21, T4secu-4, W3secu-1): 4 clients play, then disconnect from the live gateway (vn-bot ends
/// every run with a requested disconnect). Their sessions end: within [`SESSION_END_LIMIT`] (auth's linger plus
/// margins) every avatar is despawned, so the census drops to 0. The same players join again and get one avatar
/// each.
fn session_end(l: &Launch) {
    let layout = if l.children {
        "child layout"
    } else {
        "dev layout"
    };
    let dir = tempfile::tempdir().unwrap();
    let w = start(&dir.path().join("w"), free_udp(), l);
    let bots = w.fleet_in_background(1, 4, 8.0).unwrap();
    let placed = w.stable_census(4, STABLE);
    let r = bots.join().unwrap();
    let left = Instant::now();
    let workers = u64::from(l.workers);
    let gone = vn_it::server::wait_for(SESSION_END_LIMIT, || {
        w.census()
            .is_some_and(|c| c.workers == workers && c.entities == 0)
    })
    .map(|_| left.elapsed());
    let last = w.census();
    let again = w.fleet(1, 4, 6.0).unwrap();
    let rejoined = w.stable_census(4, STABLE);
    let v = stop_clean(w);
    eprintln!(
        "session end ({layout}): avatars placed {placed:?}; clients {:?}; avatars gone {gone:?} after the clients \
         left (limit {SESSION_END_LIMIT:?}); last census {last:?}; the same players again: connected {}, census \
         {rejoined:?}",
        r.as_ref().map(|r| (r.connected, r.in_session_at_end)),
        again.connected
    );
    let r = r.unwrap_or_else(|e| panic!("{layout}: vn-bot fleet: {e}"));
    assert_eq!(r.connected, 4, "{layout}: {}", r.to_text());
    assert_eq!(r.in_session_at_end, 4, "{layout}: {}", r.to_text());
    assert!(
        placed.is_ok(),
        "{layout}: the 4 avatars were never placed: {placed:?}"
    );
    assert!(
        gone.is_some(),
        "{layout}: clients that left a live gateway kept their avatars for {SESSION_END_LIMIT:?} (their sessions \
         never ended, T4code-21): last census {last:?}"
    );
    assert_eq!(again.connected, 4, "{layout}: {}", again.to_text());
    assert!(
        rejoined.is_ok(),
        "{layout}: one avatar per player after the rejoin: {rejoined:?}"
    );
    // Safe mode is a supervisor state: only the child layout's summary has it.
    if l.children {
        no_safe_mode(&v);
    }
}

#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_disconnected_clients_end_their_sessions_and_lose_their_avatars_in_the_child_layout() {
    session_end(&Launch::children(150));
}

#[test]
#[ignore = "needs the vn-server binary; run with --ignored"]
fn binary_disconnected_clients_end_their_sessions_and_lose_their_avatars_in_the_dev_layout() {
    session_end(&Launch::dev(150));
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
        9,
        "ca cm store auth mgmt edge sim-0 sim-1 services"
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

/// How long the ladder test's `fly` clients play: long enough for the 10th counted failure (see [`ladder`]).
const LADDER_FLEET_S: f64 = 90.0;

/// The `session=` subject of a security or ladder line, in any of the emitters' forms.
fn session_of(line: &str) -> Option<u64> {
    for pat in ["session=Some(SessionId(", "session=Some(", "session="] {
        if let Some(i) = line.find(pat) {
            let digits: String = line[i + pat.len()..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if let Ok(s) = digits.parse() {
                return Some(s);
            }
        }
    }
    None
}

/// W3code-5: the movement ladder's temporary revocation and re-grant, end to end with the real edge and real
/// clients (vn-client-core). 4 `fly` clients (250 m/s against the dev world's 70 m/s movement class) trip the
/// ladder: each session's ownership is revoked, held and re-granted at the next epoch; the re-grant reaches the
/// client (its owner updates reach the Cell again: further `val.move_reject` after the re-grant, never a gateway
/// `D9.owner_only` refusal), and a client that keeps failing is kicked at 10 failures (ADR-0003 §D8). An honest
/// client revoked by mistake takes the same path; that half needs a client that trips the ladder once and then
/// behaves (NEEDS in the H1b report: no vn-mockworld scenario does that).
///
/// Timing: 5 counted failures (one per 0.5 s episode) revoke; every later counted failure revokes again after a 2 s
/// hold and a re-grant, and a failure of the re-granted client is counted only once its updates reach the Cell again,
/// so the 10th failure of the 60 s window, the kick, comes about a minute in (measured ~9 s per cycle on this host).
fn ladder(l: &Launch) {
    let layout = if l.children {
        "child layout"
    } else {
        "dev layout"
    };
    let dir = tempfile::tempdir().unwrap();
    let w = start(&dir.path().join("w"), free_udp(), l);
    let (key, world) = (w.key().unwrap(), w.world_id().unwrap());
    let r = vn_it::server::fleet(
        w.addr,
        key,
        world,
        1,
        4,
        vn_mockworld::Scenario::Fly,
        LADDER_FLEET_S,
    );
    let log = w.log();
    let v = stop_clean(w);
    let r = r.unwrap_or_else(|e| panic!("{layout}: vn-bot fleet: {e}"));
    let lines: Vec<&str> = log.lines().collect();
    let regranted: Vec<(usize, u64)> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains("ownership re-granted after the ladder's hold"))
        .filter_map(|(i, l)| Some((i, session_of(l)?)))
        .collect();
    let revoked = lines
        .iter()
        .filter(|l| l.contains("val.ownership_revoked") && l.contains("D8."))
        .count();
    let owner_only = lines.iter().filter(|l| l.contains("D9.owner_only")).count();
    // A re-granted session's updates reach the Cell again: a movement reject of that session after its re-grant.
    let used_after_regrant: Vec<u64> = regranted
        .iter()
        .filter(|(i, s)| {
            lines[*i..]
                .iter()
                .any(|l| l.contains("val.move_reject") && session_of(l) == Some(*s))
        })
        .map(|(_, s)| *s)
        .collect();
    let kicks = lines.iter().filter(|l| l.contains("val.kick")).count();
    eprintln!(
        "ladder ({layout}): {} revocations by the movement rules, {} re-grants {:?}, sessions whose updates reached \
         the Cell after the re-grant {used_after_regrant:?}, {owner_only} gateway D9.owner_only refusals, {kicks} \
         val.kick events; fleet connected {} in session at end {} ended {:?}",
        revoked,
        regranted.len(),
        regranted.iter().map(|(_, s)| s).collect::<Vec<_>>(),
        r.connected,
        r.in_session_at_end,
        r.ended.0
    );
    assert_eq!(r.connected, 4, "{layout}: {}", r.to_text());
    assert!(revoked >= 1, "{layout}: the ladder never revoked ownership");
    assert!(
        !regranted.is_empty(),
        "{layout}: no revoked ownership was re-granted after the hold"
    );
    assert!(
        !used_after_regrant.is_empty(),
        "{layout}: after the re-grant no client's owner update reached its Cell again (W3code-5)"
    );
    assert_eq!(
        owner_only, 0,
        "{layout}: the gateway refused owner updates of re-granted sessions as D9.owner_only (W3code-5)"
    );
    assert!(
        kicks >= 1 && r.ended.0.get("kicked").copied().unwrap_or(0) >= 1,
        "{layout}: clients that keep failing were never kicked at 10 failures: {kicks} val.kick, ended {:?}",
        r.ended.0
    );
    if l.children {
        no_safe_mode(&v);
    }
}

#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_ladder_regrant_reaches_the_client_and_repeat_offenders_are_kicked_in_the_child_layout() {
    ladder(&Launch::children(150));
}

#[test]
#[ignore = "needs the vn-server binary; run with --ignored"]
fn binary_ladder_regrant_reaches_the_client_and_repeat_offenders_are_kicked_in_the_dev_layout() {
    ladder(&Launch::dev(150));
}

/// W3code-2 at the edge: a client joining more than 90 s after the edge started is admitted. The edge checks connect
/// tokens against the system wall clock at every request (`vn_net::WallClock::System`); the old code anchored a Unix
/// clock once at start and advanced it monotonically, so on a host whose wall clock steps (this project's WSL2 host:
/// about +0.5–1.8 s every ~31 s) every fresh token was refused about a minute into a world's life. The transport's
/// token-time counters are exported (the one-process summary's `transport`, the edge's stop line).
fn late_join(l: &Launch) {
    let layout = if l.children {
        "child layout"
    } else {
        "dev layout"
    };
    let drift = WallDrift::start();
    let dir = tempfile::tempdir().unwrap();
    let w = start(&dir.path().join("w"), free_udp(), l);
    std::thread::sleep(Duration::from_secs(95));
    let r = w.fleet(1, 2, 5.0);
    let log_file = w.log_file.clone();
    let v = stop_clean(w);
    // The edge logs its counters when it stops: read the whole log after the stop (the relay thread drains last).
    std::thread::sleep(Duration::from_millis(500));
    let log = std::fs::read_to_string(&log_file).unwrap_or_default();
    let r = r.unwrap_or_else(|e| panic!("{layout}: vn-bot fleet: {e}"));
    eprintln!(
        "late join ({layout}): wall clock drift over the run {} ms; connected {} in session {}; transport {}",
        drift.ms(),
        r.connected,
        r.in_session_at_end,
        v["transport"]
    );
    assert_eq!(
        (r.connected, r.in_session_at_end),
        (2, 2),
        "{layout}: clients joining 95 s after the edge started were not admitted (W3code-2): {}",
        r.to_text()
    );
    if l.children {
        assert!(
            log.lines()
                .any(|l| l.contains("edge stopped") && l.contains("dropped_token_time")),
            "{layout}: the edge's stop line does not export the transport's token-time counters"
        );
    } else {
        assert_eq!(
            v["transport"]["dropped_token_time"].as_u64(),
            Some(0),
            "{layout}: {}",
            v["transport"]
        );
        assert!(v["transport"]["wall_clock_steps"].is_u64(), "{v:#}");
    }
}

#[test]
#[ignore = "needs the vn-server binary (production child layout); run with --ignored"]
fn binary_a_client_joining_95_s_after_the_edge_started_is_admitted_in_the_child_layout() {
    late_join(&Launch::children(150));
}

#[test]
#[ignore = "needs the vn-server binary; run with --ignored"]
fn binary_a_client_joining_95_s_after_the_edge_started_is_admitted_in_the_dev_layout() {
    late_join(&Launch::dev(150));
}
