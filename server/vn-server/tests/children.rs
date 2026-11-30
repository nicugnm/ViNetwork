// SPDX-License-Identifier: MIT OR Apache-2.0
//! The production child layout from the real binary (ADR-0001 rev 4 §4 I5; the M1 recovery exit criteria): a
//! supervisor re-executing itself into `ca`, `cm`, `store`, `auth`, `mgmt`, `edge` and two `sim` children, bus links
//! over inherited UDS with mTLS, the I5 sandbox, real clients (vn-client-core over vn-net) through the edge.
//!
//! Every kill test checks entities, not only processes: the supervisor logs an entity census every second (the
//! count, XOR and sum of a hash of every hosted EntityId over the ready workers), so "the same set" means 0 lost
//! and 0 duplicated entities, and each worker reports how many avatars it spawned, so "no new avatar" is checked
//! too. Recovery times are measured from the kill to the restored census and compared with the death table
//! ([`vn_server::plan::ChildKind::death`]).
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::{Duration, Instant};

use common::{Server, bots_in_background, children_of, fleet, free_udp, recoveries, wait_for};
use vn_mockworld::Scenario;
use vn_server::plan::ChildKind;

const READY: Duration = Duration::from_secs(90);
const STABLE: Duration = Duration::from_secs(40);

fn rto(k: ChildKind) -> Duration {
    k.death().rto
}

/// Only checkpointed entities survive a crash (C5/C6): kills and stops wait one checkpoint interval of the dev world
/// (`vn_cell_worker` `checkpoint_interval`) plus a margin after the census settled, so every entity is checkpointed.
fn checkpointed() -> Duration {
    vn_server::world::World::build(vn_server::world::MapSpec::default())
        .unwrap()
        .worker_config()
        .checkpoint_interval
        .as_duration()
        + Duration::from_secs(2)
}

/// The summary must show no scoped or world-wide safe mode.
fn no_safe_mode(v: &serde_json::Value) {
    assert_eq!(v["safe_mode"].as_array().map(Vec::len), Some(0), "{v:#}");
    assert!(v["fatal"].is_null(), "{v:#}");
}

/// Waits for the supervisor's "recovered child=<name>" line after `from` log bytes.
fn wait_recovered(s: &Server, name: &str, from: usize, limit: Duration) {
    let pat = format!("recovered child={name} ");
    let ok = wait_for(limit, || {
        s.log().get(from..).is_some_and(|l| l.contains(&pat))
    });
    assert!(ok.is_some(), "{name} not recovered:\n{}", s.tail(80));
}

#[test]
fn worker_kill_restores_the_same_entities_within_rto_and_places_no_new_avatar() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(&dir.path().join("w"), free_udp(), 120, &[]);
    s.wait_ready(READY);
    let kids = children_of(s.pid);
    assert_eq!(
        kids.len(),
        8,
        "ca cm store auth mgmt edge sim-0 sim-1: {kids:?}"
    );
    // 12 walking clients, connected through the kill.
    let bots = bots_in_background(&s, 1, 12, 30.0);
    let before = s.stable_census(12, STABLE);
    std::thread::sleep(checkpointed());
    let old = s.pid_of("sim-0").unwrap();
    let mark = s.census_mark();
    let t0 = Instant::now();
    common::signal(old, "-9");
    let back = s
        .census_restored(&before, mark, t0, rto(ChildKind::Sim))
        .unwrap_or_else(|| {
            panic!(
                "the same {} entities were not back within the sim RTO {:?} (last {:?}):\n{}",
                before.entities,
                rto(ChildKind::Sim),
                s.census(),
                s.tail(80)
            )
        });
    let after = s.census().unwrap();
    assert!(after.same_set(&before));
    // The replacement restored the entities from checkpoints; it spawned no avatar for an existing session.
    assert_eq!(after.avatars_of("sim-0"), Some(0), "{after:?}");
    let new = s.pid_of("sim-0").unwrap();
    assert_ne!(new, old);
    // `vn admin status` lists the children with the supervisor's pids, states and restart counts (T4code-19).
    let ok = wait_for(Duration::from_secs(5), || {
        let st = s.status();
        let names: Vec<&str> = st.children.iter().map(|c| c.name.as_str()).collect();
        [
            "ca", "cm", "store", "auth", "mgmt", "edge", "sim-0", "sim-1",
        ]
        .iter()
        .all(|n| names.contains(n))
            && st.children.iter().any(|c| {
                c.name == "sim-0" && c.state == "ready" && c.pid == Some(new) && c.restarts == 1
            })
            && st
                .children
                .iter()
                .filter(|c| c.name != "sim-0")
                .all(|c| c.state == "ready" && c.restarts == 0 && c.pid.is_some())
    });
    assert!(ok.is_some(), "status: {:#?}", s.status().children);
    let r = bots.join().unwrap();
    assert_eq!(r.connected, 12, "{}", r.to_text());
    assert_eq!(r.decode_errors, 0, "{}", r.to_text());
    let dir_w = s.dir.clone();
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    no_safe_mode(&v);
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 1, "{v:#}");
    assert_eq!(rec[0].0, "sim-0");
    assert!(!rec[0].3, "a worker restarts alone");
    assert!(
        rec[0].1 <= rec[0].2,
        "supervisor RTO {} ms over {} ms",
        rec[0].1,
        rec[0].2
    );
    // The ca's issuance log (T4secu-14): hash-chained, one `issued` record per enrolled NodeId, the replacement
    // included.
    let recs = common::issuance_records(&dir_w);
    let issued: Vec<u64> = recs
        .iter()
        .filter(|r| r["event"]["type"] == "issued")
        .filter_map(|r| r["event"]["node"].as_u64())
        .collect();
    for c in v["children"].as_array().unwrap() {
        let node = c[2].as_u64().unwrap();
        if node != 0 {
            assert!(
                issued.contains(&node),
                "no issuance record for {c} in {issued:?}"
            );
        }
    }
    assert!(
        issued.len() >= 7,
        "cm store auth edge sim-0 sim-1 and the new sim-0: {issued:?}"
    );
    eprintln!(
        "worker kill: entities restored in {back:?} (target {:?}); supervisor RTO {} ms",
        rto(ChildKind::Sim),
        rec[0].1
    );
}

/// cm and store: the cascade restarts every child that holds the dead NodeId (cm, store, edge, workers); the
/// restarted cm re-grants every fenced Cell and the workers restore the same entities from checkpoints.
fn core_kill(kind: ChildKind) {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(&dir.path().join("w"), free_udp(), 120, &[]);
    s.wait_ready(READY);
    let bots = bots_in_background(&s, 1, 8, 20.0);
    let before = s.stable_census(8, STABLE);
    std::thread::sleep(checkpointed());
    let from = s.log().len();
    let mark = s.census_mark();
    let t0 = Instant::now();
    common::signal(s.pid_of(kind.name()).unwrap(), "-9");
    // The entities come back once the restarted cm re-grants the Cells (ADR-0001: cm RTO ≈10-20 s); for a store
    // death the cascade includes cm, so its RTO bounds the entities too (see the wave-3 report).
    let back = s
        .census_restored(&before, mark, t0, rto(ChildKind::Cm))
        .unwrap_or_else(|| {
            panic!(
                "{}: the same {} entities were not back within {:?} (last {:?}):\n{}",
                kind.name(),
                before.entities,
                rto(ChildKind::Cm),
                s.census(),
                s.tail(80)
            )
        });
    wait_recovered(&s, kind.name(), from, Duration::from_secs(5));
    let after = s.census().unwrap();
    // Both workers are new processes: every entity was restored, none placed again.
    assert_eq!(Server::avatars_spawned(&after), 0, "{after:?}");
    assert!(
        !s.log()
            .get(from..)
            .unwrap_or_default()
            .contains("safe mode"),
        "the cascade's own stops counted as crashes (T4code-3):\n{}",
        s.tail(80)
    );
    let _ = bots.join().unwrap();
    // New clients bind and play after the recovery.
    let r = fleet(s.addr, s.key(), s.world_id(), 100, 4, Scenario::Walk, 4.0);
    assert_eq!(r.connected, 4, "{}", r.to_text());
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    no_safe_mode(&v);
    let rec = recoveries(&v);
    assert_eq!(
        rec.len(),
        1,
        "exactly one recovery, no nested cascades: {v:#}"
    );
    let (child, rto_ms, target_ms, cascade) = &rec[0];
    assert_eq!(child, kind.name());
    assert!(cascade);
    assert!(
        rto_ms <= target_ms,
        "{child}: tree RTO {rto_ms} ms over {target_ms} ms"
    );
    eprintln!(
        "{} kill: tree ready in {rto_ms} ms (target {target_ms} ms); entities restored in {back:?}",
        kind.name()
    );
}

#[test]
fn cm_kill_recovers_within_rto_with_every_entity_and_no_safe_mode() {
    core_kill(ChildKind::Cm);
}

#[test]
fn store_kill_restarts_its_holders_within_rto_and_restores_every_entity() {
    core_kill(ChildKind::Store);
}

#[test]
fn auth_kill_keeps_every_entity_and_a_rebind_never_duplicates_an_avatar() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(&dir.path().join("w"), free_udp(), 120, &[]);
    s.wait_ready(READY);
    let r = fleet(s.addr, s.key(), s.world_id(), 1, 8, Scenario::Walk, 6.0);
    assert_eq!(r.connected, 8, "{}", r.to_text());
    let before = s.stable_census(8, STABLE);
    let from = s.log().len();
    let mark = s.census_mark();
    common::signal(s.pid_of("auth").unwrap(), "-9");
    wait_recovered(
        &s,
        "auth",
        from,
        rto(ChildKind::Auth) + Duration::from_secs(3),
    );
    // The workers kept running: every census line since the kill shows the same entities.
    for c in s.censuses_after(mark, 3, Duration::from_secs(10)) {
        assert!(
            c.same_set(&before),
            "an entity was lost or added by an auth restart: {c:?}"
        );
    }
    // The restarted auth does not know the sessions: their re-binds are fresh. Each session ends up with exactly
    // one avatar (the stale one is despawned where it is hosted), never two (T4code-14).
    let r = fleet(s.addr, s.key(), s.world_id(), 1, 8, Scenario::Walk, 6.0);
    assert_eq!(r.connected, 8, "{}", r.to_text());
    let after = s.stable_census(8, STABLE);
    assert_eq!(after.entities, 8, "duplicated avatars: {after:?}");
    assert_eq!(
        Server::avatars_spawned(&after),
        Server::avatars_spawned(&before) + 8,
        "one fresh avatar per re-bound session: {before:?} → {after:?}"
    );
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    no_safe_mode(&v);
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 1, "{v:#}");
    assert_eq!(rec[0].0, "auth");
    assert!(
        rec[0].1 <= rec[0].2,
        "auth RTO {} ms over {} ms",
        rec[0].1,
        rec[0].2
    );
    eprintln!(
        "auth kill: auth and edge ready in {} ms (target {} ms)",
        rec[0].1, rec[0].2
    );
}

#[test]
fn edge_kill_keeps_every_entity_and_reconnected_sessions_keep_their_avatar() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(&dir.path().join("w"), free_udp(), 120, &[]);
    s.wait_ready(READY);
    let r = fleet(s.addr, s.key(), s.world_id(), 1, 8, Scenario::Walk, 6.0);
    assert_eq!(r.connected, 8, "{}", r.to_text());
    let before = s.stable_census(8, STABLE);
    let from = s.log().len();
    let mark = s.census_mark();
    common::signal(s.pid_of("edge").unwrap(), "-9");
    wait_recovered(&s, "edge", from, rto(ChildKind::Edge));
    for c in s.censuses_after(mark, 2, Duration::from_secs(10)) {
        assert!(
            c.same_set(&before),
            "an edge restart changed the entities: {c:?}"
        );
    }
    // The sessions linger in auth; reconnecting through the new edge keeps their avatars (no placement).
    let r = fleet(s.addr, s.key(), s.world_id(), 1, 8, Scenario::Walk, 6.0);
    assert_eq!(r.connected, 8, "{}", r.to_text());
    let after = s.stable_census(8, STABLE);
    assert!(after.same_set(&before), "{before:?} → {after:?}");
    assert_eq!(
        Server::avatars_spawned(&after),
        Server::avatars_spawned(&before)
    );
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    no_safe_mode(&v);
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 1, "{v:#}");
    assert_eq!(rec[0].0, "edge");
    assert!(!rec[0].3, "the edge restarts alone");
    assert!(
        rec[0].1 <= rec[0].2,
        "edge RTO {} ms over {} ms",
        rec[0].1,
        rec[0].2
    );
    eprintln!(
        "edge kill: listening again in {} ms (target {} ms)",
        rec[0].1, rec[0].2
    );
}

#[test]
fn a_public_edge_reopens_its_listener_after_a_kill_or_the_world_stays_closed() {
    // T4code-13 / T4secu-3: the TD4 gate runs again after every restart; a restarted public edge gets GoPublic and
    // must report its listener. Where this host cannot pass the self-test, the world must stay closed instead.
    let dir = tempfile::tempdir().unwrap();
    let port = free_udp().port();
    let bind = std::net::SocketAddr::from(([0, 0, 0, 0], port));
    let mut s = Server::start(&dir.path().join("w"), bind, 120, &["--lan"]);
    let up = wait_for(READY, || {
        s.log().contains("every child ready") || s.log().contains("world start failed")
    });
    assert!(up.is_some(), "{}", s.tail(60));
    if s.log().contains("world start failed") {
        // A host without the barriers: a non-core child failed its self-test, the start is refused (exit 1) and no
        // public listener ever opened.
        let ok = wait_for(Duration::from_secs(20), || s.try_exit().is_some());
        assert!(ok.is_some(), "{}", s.tail(60));
        assert_eq!(s.try_exit(), Some(Some(1)), "{}", s.tail(60));
        assert!(
            s.log().contains("refused public exposure"),
            "{}",
            s.tail(60)
        );
        assert!(!s.log().contains("edge listening"), "{}", s.tail(60));
        eprintln!("public edge: this host refuses public exposure at start");
        return;
    }
    s.wait_ready(READY);
    let public = s
        .log()
        .contains("every self-test passed: the edge listens publicly");
    // No client can join a public world in M1 (dev tokens list loopback addresses only; `/join` is M2), so the
    // listener is checked at the socket level: the edge is the only process binding this port.
    if public {
        assert!(
            common::udp_port_bound(port),
            "no public listener:\n{}",
            s.tail(40)
        );
        let old = s.pid_of("edge").unwrap();
        let from = s.log().len();
        common::signal(old, "-9");
        wait_recovered(&s, "edge", from, rto(ChildKind::Edge));
        assert!(!common::alive(old));
        assert!(
            common::udp_port_bound(port),
            "the restarted public edge did not reopen its listener (T4secu-3):\n{}",
            s.tail(40)
        );
        assert!(
            s.log()
                .get(from..)
                .unwrap_or_default()
                .contains("edge listening"),
            "{}",
            s.tail(40)
        );
        let (code, v) = s.stop();
        assert_eq!(code, Some(0), "{v:#}");
        assert!(v["public_refused"].is_null(), "{v:#}");
        let rec = recoveries(&v);
        assert_eq!(rec.len(), 1, "{v:#}");
        assert!(
            rec[0].1 <= rec[0].2,
            "public edge RTO {} ms over {} ms",
            rec[0].1,
            rec[0].2
        );
        eprintln!(
            "public edge kill: listening again in {} ms (counted to its Listening report)",
            rec[0].1
        );
    } else {
        assert!(
            !common::udp_port_bound(port),
            "a refused world listens:\n{}",
            s.tail(40)
        );
        assert!(
            s.log().contains("refused public exposure"),
            "{}",
            s.tail(60)
        );
        let (code, v) = s.stop();
        assert_eq!(code, Some(0), "{v:#}");
        assert!(v["public_refused"].is_string(), "{v:#}");
        eprintln!(
            "public edge: this host refuses public exposure: {}",
            v["public_refused"]
        );
    }
}

#[test]
fn child_abort_is_recovered_with_ring_attribution_and_quarantines_only_that_session() {
    // ADR-0001 I3: the seeded abort fires inside an owner update of the worker hosting the most entities; its crash
    // ring names the session; cm checks the Cell was that worker's (Q5) and auth quarantines the session (Q2).
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(
        &dir.path().join("w"),
        free_udp(),
        120,
        &["--seed-abort", "sim@14"],
    );
    s.wait_ready(READY);
    let bots = bots_in_background(&s, 1, 8, 30.0);
    // The abort fires ≥14 s after the start, when every avatar has been checkpointed.
    let before = s.stable_census(8, Duration::from_secs(12));
    let pat = "crash ring attribution read by cm";
    let ok = wait_for(Duration::from_secs(30), || s.log().contains(pat));
    assert!(ok.is_some(), "no attribution:\n{}", s.tail(80));
    let line = s
        .log()
        .lines()
        .find(|l| l.contains(pat))
        .unwrap()
        .to_owned();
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
    // Everything but the quarantined session's avatar is back: the expected set is the old one minus that entity.
    let h = vn_server::roles::worker::census_hash(entity);
    let want = common::Census {
        entities: before.entities - 1,
        xor: before.xor ^ h,
        sum: before.sum.wrapping_sub(h),
        workers: 2,
        per_worker: String::new(),
    };
    let ok = wait_for(rto(ChildKind::Sim) + Duration::from_secs(2), || {
        s.census()
            .is_some_and(|c| c.workers == 2 && c.same_set(&want))
    });
    assert!(
        ok.is_some(),
        "expected {want:?} (the old set without entity {entity}), last {:?}:\n{}",
        s.census(),
        s.tail(80)
    );
    // The rejoin delay holds the quarantined player out; everyone else still binds.
    let r = fleet(
        s.addr,
        s.key(),
        s.world_id(),
        session,
        1,
        Scenario::Walk,
        3.0,
    );
    assert_eq!(
        r.connected,
        0,
        "the quarantined session bound again: {}",
        r.to_text()
    );
    assert!(
        s.log()
            .contains("auth: bind refused: the player is under a rejoin delay")
    );
    let r = fleet(s.addr, s.key(), s.world_id(), 100, 1, Scenario::Walk, 3.0);
    assert_eq!(r.connected, 1, "{}", r.to_text());
    // Q2 enforced: the quarantined client was disconnected (the Cell hosting its avatar kicked it at the gateway);
    // every other client stayed in its session.
    let r = bots.join().unwrap();
    assert_eq!(r.connected, 8, "{}", r.to_text());
    assert_eq!(r.ended.0.get("kicked"), Some(&1), "{}", r.to_text());
    assert_eq!(r.in_session_at_end, 7, "{}", r.to_text());
    assert!(
        s.log()
            .contains("quarantined session kicked at its gateway"),
        "{}",
        s.tail(60)
    );
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    no_safe_mode(&v);
    let att = v["attributions"].as_array().unwrap();
    assert_eq!(att.len(), 1, "{v:#}");
    assert_eq!(att[0]["session"].as_u64(), Some(session));
    assert_eq!(att[0]["entity"].as_u64(), Some(entity));
    assert_eq!(att[0]["child"].as_str(), Some(child.as_str()));
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 1, "{v:#}");
    assert_eq!(rec[0].0, child);
    assert!(rec[0].1 <= rec[0].2);
    eprintln!(
        "seeded abort in {child}: session {session} quarantined, entity {entity} despawned, RTO {} ms",
        rec[0].1
    );
}

/// An initialised world, stopped with entities checkpointed, starts again on the same data directory with exactly
/// those entities and the same WorldId (T4code-2, T4code-11, C6 cold start).
fn restart(children: bool) {
    let dir = tempfile::tempdir().unwrap();
    let w = dir.path().join("w");
    let s = Server::start_layout(&w, free_udp(), 60, children, &[]);
    s.wait_ready(READY);
    let world = s.world_id();
    let r = fleet(s.addr, s.key(), world, 1, 8, Scenario::Walk, 6.0);
    assert_eq!(r.connected, 8, "{}", r.to_text());
    let before = s.stable_census(8, STABLE);
    std::thread::sleep(checkpointed());
    let (code, _) = s.stop();
    assert_eq!(code, Some(0));
    let t0 = Instant::now();
    let s = Server::start_layout(&w, free_udp(), 60, children, &[]);
    s.wait_ready(READY);
    assert_eq!(s.world_id(), world, "the data directory's world");
    let back = s.census_matches(
        &before,
        0,
        false,
        t0,
        rto(ChildKind::Cm) + Duration::from_secs(10),
    );
    assert!(
        back.is_some(),
        "the {} checkpointed entities were not restored (last {:?}):\n{}",
        before.entities,
        s.census(),
        s.tail(80)
    );
    let after = s.census().unwrap();
    assert_eq!(
        Server::avatars_spawned(&after),
        0,
        "restored, not placed again: {after:?}"
    );
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    eprintln!(
        "{} layout: restarted and restored {} entities in {:?}",
        if children { "child" } else { "dev" },
        before.entities,
        back.unwrap()
    );
}

#[test]
fn an_initialised_world_starts_again_after_a_stop_in_the_child_layout() {
    restart(true);
}

#[test]
fn an_initialised_world_starts_again_after_a_stop_in_the_dev_layout() {
    restart(false);
}

#[test]
fn an_edge_that_cannot_bind_fails_the_start() {
    // T4code-18: the edge binds before it reports ready; a bind failure is not "every child ready".
    let dir = tempfile::tempdir().unwrap();
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let mut s = Server::start(&dir.path().join("w"), addr, 60, &[]);
    let ok = wait_for(READY, || s.try_exit().is_some());
    assert!(ok.is_some(), "the supervisor kept running:\n{}", s.tail(60));
    assert_eq!(s.try_exit(), Some(Some(1)), "{}", s.tail(60));
    let log = s.log();
    assert!(!log.contains("every child ready"), "{}", s.tail(60));
    assert!(log.contains("edge bind"), "{}", s.tail(60));
    drop(taken);
}

#[test]
fn a_crash_looping_core_child_stops_the_world_with_a_non_zero_exit() {
    // T4secu-1: a core child that crash-loops is world-wide safe mode, and the supervisor exits non-zero so a
    // service manager restarts the world (wave 2 kept running and exited 0).
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::start(&dir.path().join("w"), free_udp(), 120, &[]);
    s.wait_ready(READY);
    for i in 1..=2 {
        let from = s.log().len();
        common::signal(s.pid_of("auth").unwrap(), "-9");
        wait_recovered(&s, "auth", from, Duration::from_secs(10));
        eprintln!("auth crash {i} recovered");
    }
    common::signal(s.pid_of("auth").unwrap(), "-9");
    let ok = wait_for(Duration::from_secs(20), || s.try_exit().is_some());
    assert!(ok.is_some(), "the world kept running:\n{}", s.tail(60));
    assert_eq!(s.try_exit(), Some(Some(1)), "{}", s.tail(60));
    let log = s.log();
    assert!(log.contains("WORLD-WIDE SAFE MODE"), "{}", s.tail(60));
    assert!(
        log.contains("core child auth crash-loops"),
        "{}",
        s.tail(60)
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&s.stats).unwrap()).unwrap();
    assert!(v["fatal"].is_string(), "{v:#}");
    assert_eq!(recoveries(&v).len(), 2, "{v:#}");
}

#[test]
fn the_self_test_runs_in_a_fresh_private_scratch_directory() {
    // T4secu-12 regression: wave 2 used `<tmp>/vn-selftest-<pid>` via create_dir_all, so a local user could plant
    // a link there. Watch a private TMPDIR while the self-test runs: every directory it creates is 0700, its name
    // is not the predictable one, and nothing is left behind.
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_vn-server"))
        .args(["self-test", "--json"])
        .env("TMPDIR", tmp.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let predictable = format!("vn-selftest-{}", child.id());
    let mut seen: Vec<(String, u32)> = Vec::new();
    let t = Instant::now();
    while child.try_wait().unwrap().is_none() {
        assert!(t.elapsed() < READY, "the self-test did not finish");
        for e in std::fs::read_dir(tmp.path()).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Ok(m) = std::fs::symlink_metadata(e.path())
                && !seen.iter().any(|(n, _)| *n == name)
            {
                seen.push((name, m.permissions().mode() & 0o777));
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!seen.is_empty(), "the scratch world was never seen");
    for (name, mode) in &seen {
        assert_ne!(name, &predictable, "the predictable scratch name is back");
        assert_eq!(*mode, 0o700, "{name} is {mode:o}");
    }
    let left: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().flatten().collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

#[test]
fn killing_the_supervisor_kills_every_child() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::start(&dir.path().join("w"), free_udp(), 60, &[]);
    s.wait_ready(READY);
    let kids: Vec<u32> = children_of(s.pid).into_iter().map(|(p, _)| p).collect();
    assert_eq!(kids.len(), 8);
    s.child.kill().unwrap(); // SIGKILL: no cleanup code runs in the supervisor
    let _ = s.child.wait();
    let t = Instant::now();
    let gone = wait_for(Duration::from_secs(2), || {
        kids.iter().all(|p| !common::alive(*p))
    });
    assert!(
        gone.is_some(),
        "children alive {:?} after the supervisor was killed: {:?}",
        t.elapsed(),
        kids.iter()
            .filter(|p| common::alive(**p))
            .collect::<Vec<_>>()
    );
}
