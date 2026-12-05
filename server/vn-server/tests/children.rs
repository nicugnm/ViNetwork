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

/// One worker kill: `victim` must host entities; the same set must come back within the sim RTO with no avatar
/// placed by the replacement. Returns the time to the restored census.
fn kill_worker(s: &Server, victim: &str, before: &common::Census, round: u32) -> Duration {
    let now = s.census().unwrap();
    let hosted = now.entities_of(victim).unwrap_or(0);
    assert!(
        hosted > 0,
        "round {round}: {victim} hosts no entity, a kill of it tests nothing (W3code-6): {now:?}"
    );
    let old = s.pid_of(victim).unwrap();
    let from = s.log().len();
    let t0 = Instant::now();
    common::signal(old, "-9");
    // The survivor may take the victim's Cells and restore them within one census interval, so no census line need
    // show the loss: the restored set is looked for in the lines after the supervisor saw the exit and recovered.
    wait_recovered(s, victim, from, rto(ChildKind::Sim));
    let mark = s.census_mark();
    let back = s
        .census_matches(before, mark, false, t0, rto(ChildKind::Sim))
        .unwrap_or_else(|| {
            panic!(
                "round {round}: the same {} entities were not back within the sim RTO {:?} after the kill of {victim} \
                 (last {:?}):\n{}",
                before.entities,
                rto(ChildKind::Sim),
                s.census(),
                s.tail(80)
            )
        });
    let after = s.census().unwrap();
    assert!(after.same_set(before), "round {round}: {after:?}");
    // The replacement restored the entities from checkpoints; it spawned no avatar for an existing session.
    assert_eq!(
        after.avatars_of(victim),
        Some(0),
        "round {round}: {after:?}"
    );
    assert_ne!(s.pid_of(victim).unwrap(), old);
    eprintln!(
        "worker kill round {round}: {victim} hosted {hosted}; the same set back after {back:?}"
    );
    back
}

/// After a recovery: one checkpoint interval lets records in flight to the dead process settle, then a steady
/// window of two checkpoint intervals must show every checkpoint batch accepted and no security event (honest
/// clients and honest nodes only). W3code-6: a recovered world must stay durable.
fn steady_and_durable(s: &Server, round: u32) {
    std::thread::sleep(checkpointed());
    let from = s.log().len();
    std::thread::sleep(checkpointed() * 2);
    let log = s.log();
    let window = log.get(from..).unwrap_or_default();
    let refused: Vec<&str> = window
        .lines()
        .filter(|l| l.contains("checkpoint batch refused"))
        .take(5)
        .collect();
    assert!(
        refused.is_empty(),
        "round {round}: checkpoint batches refused after the recovery (the world is no longer durable): {refused:#?}"
    );
    let events: Vec<&str> = common::security_lines(window)
        .into_iter()
        .take(10)
        .collect();
    assert!(
        events.is_empty(),
        "round {round}: security events against honest clients or nodes after the recovery: {events:#?}"
    );
}

/// M1 worker kill and recovery durability (W3code-6, with W3code-1): kill the busiest worker with 12 walking clients
/// connected; the replacement restores exactly the same entities from checkpoints within the sim RTO and places no
/// avatar; afterwards every checkpoint batch is accepted and no security event is raised; once the replacement hosts
/// entities again and checkpointed them, it is killed a second time and everything comes back again. The clients
/// stay in session throughout.
#[test]
fn worker_kills_restore_the_same_entities_twice_and_the_recovered_world_stays_durable() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(&dir.path().join("w"), free_udp(), 240, &[]);
    s.wait_ready(READY);
    let kids = children_of(s.pid);
    // The plan of this world: ca cm store auth mgmt edge sim-0 sim-1 services (front, plugins only when configured).
    let planned = s.planned_children();
    assert_eq!(
        kids.len(),
        planned.len(),
        "planned {planned:?}, running {kids:?}"
    );
    // 12 walking clients, connected through both kills.
    let bots = bots_in_background(&s, 1, 12, 150.0);
    let before = s.stable_census(12, STABLE);
    std::thread::sleep(checkpointed());
    let (victim, _) = s.census().unwrap().busiest().unwrap();
    let back1 = kill_worker(&s, &victim, &before, 1);
    steady_and_durable(&s, 1);
    // The replacement must host entities again, and have checkpointed them, before the second kill.
    let rehosted = wait_for(Duration::from_secs(60), || {
        s.census()
            .and_then(|c| c.entities_of(&victim))
            .is_some_and(|e| e > 0)
    });
    assert!(
        rehosted.is_some(),
        "the replacement {victim} hosts no entity a minute after its recovery: {:?}",
        s.census()
    );
    std::thread::sleep(checkpointed());
    let back2 = kill_worker(&s, &victim, &before, 2);
    steady_and_durable(&s, 2);
    let new = s.pid_of(&victim).unwrap();
    // `vn admin status` lists the children with the supervisor's pids, states and restart counts (T4code-19).
    let ok = wait_for(Duration::from_secs(5), || {
        let st = s.status();
        let names: Vec<&str> = st.children.iter().map(|c| c.name.as_str()).collect();
        planned.iter().all(|n| names.contains(&n.as_str()))
            && st.children.iter().any(|c| {
                c.name == victim && c.state == "ready" && c.pid == Some(new) && c.restarts == 2
            })
            && st
                .children
                .iter()
                .filter(|c| c.name != victim)
                .all(|c| c.state == "ready" && c.restarts == 0 && c.pid.is_some())
            // W3code-10: the child layout's status shows the connected clients and a running world tick.
            && st.sessions == 12
            && st.tick > 0
    });
    let st = s.status();
    assert!(
        ok.is_some(),
        "status: sessions {} tick {} children {:#?}",
        st.sessions,
        st.tick,
        st.children
    );
    let r = bots.join().unwrap();
    assert_eq!(r.connected, 12, "{}", r.to_text());
    assert_eq!(
        r.in_session_at_end,
        12,
        "clients lost their sessions through worker kills: {}",
        r.to_text()
    );
    assert_eq!(r.decode_errors, 0, "{}", r.to_text());
    let late = whole_run_security_lines(&s);
    // Whether the QA7 trigger occurred in this run (a planned migration that moved a Cell holding entities): logged,
    // not asserted (which Cell the cm migrates when depends on timing).
    let migrated_with_entities = s
        .log()
        .lines()
        .filter(|l| l.contains("migrated in at the same continuity") && !l.contains("entities=0"))
        .count();
    let dir_w = s.dir.clone();
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    no_safe_mode(&v);
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 2, "{v:#}");
    for (child, rto_ms, target_ms, cascade) in &rec {
        assert_eq!(child, &victim);
        assert!(!cascade, "a worker restarts alone");
        assert!(
            rto_ms <= target_ms,
            "supervisor RTO {rto_ms} ms over {target_ms} ms"
        );
    }
    // The ca's issuance log (T4secu-14): hash-chained (every hash recomputed), one `issued` record per enrolled
    // NodeId, the replacements included.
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
        issued.len() >= 8,
        "cm store auth edge sim-0 sim-1 and two replacements: {issued:?}"
    );
    eprintln!(
        "worker kills: entities restored in {back1:?} and {back2:?} (target {:?}); supervisor RTOs {:?}; late frames \
         of the fenced leases (repl.stale_lease) in the whole run: {late}; planned migrations of a Cell holding \
         entities: {migrated_with_entities}",
        rto(ChildKind::Sim),
        rec.iter().map(|r| r.1).collect::<Vec<_>>()
    );
}

/// QA7 product failure 1 / QA7 item 3 (wave 8): the two steady windows end ~3 checkpoint intervals after each
/// recovery, but the cell manager then rebalances the survivor's Cells onto the replacement one Cell every 2 s, and a
/// planned migration of a Cell recovered by Resolve raised `repl.resolve_fail` on honest neighbours ~30 s after the
/// recovery, outside both windows. So the whole run — from the supervisor's start to the end of the bots, both kills,
/// recoveries and every rebalancing included — is checked: no security event at all, except the late frames of a
/// killed worker's fenced lease (`repl.stale_lease`, by design right after a kill, as in vn-it `m1_rtj_chaos_bus`),
/// which are counted. Taken before the stop (a shutdown is not part of the run). Returns that count.
fn whole_run_security_lines(s: &Server) -> usize {
    let log = s.log();
    let (late, others): (Vec<&str>, Vec<&str>) = common::security_lines(&log)
        .into_iter()
        .partition(|l| l.contains("repl.stale_lease"));
    let shown: Vec<&str> = others.iter().copied().take(10).collect();
    assert!(
        others.is_empty(),
        "{} security events on honest clients or nodes during the run (both kills and every rebalancing after them): \
         {shown:#?}",
        others.len()
    );
    late.len()
}

/// cm and store: the cascade restarts the children that hold the dead NodeId (cm, store, workers), never the edge
/// (W3code-3); the restarted cm re-grants every fenced Cell and the workers restore the same entities from
/// checkpoints. The clients connected through the kill stay in session (ADR-0001 I5 death table: live sessions
/// continue) and keep their avatars.
fn core_kill(kind: ChildKind) {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(&dir.path().join("w"), free_udp(), 120, &[]);
    s.wait_ready(READY);
    let bots = bots_in_background(&s, 1, 8, 45.0);
    let before = s.stable_census(8, STABLE);
    std::thread::sleep(checkpointed());
    let edge = s.pid_of("edge").unwrap();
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
    // W3code-3: the edge is not part of the cascade, and every client connected through the kill is still in
    // session at the end of its run, none kicked.
    assert_eq!(
        s.pid_of("edge"),
        Some(edge),
        "{}: the edge restarted",
        kind.name()
    );
    let r = bots.join().unwrap();
    assert_eq!(r.connected, 8, "{}", r.to_text());
    assert_eq!(
        r.in_session_at_end,
        8,
        "{}: connected clients lost their sessions (ADR-0001 I5: live sessions continue): {}",
        kind.name(),
        r.to_text()
    );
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
fn cm_kill_restores_every_entity_within_rto_and_keeps_every_session() {
    core_kill(ChildKind::Cm);
}

#[test]
fn store_kill_restores_every_entity_and_keeps_every_session() {
    core_kill(ChildKind::Store);
}

/// ADR-0001 I5 death table, auth: "live sessions continue" (W3code-3). Kills auth with 8 walking clients connected:
/// auth is back within its RTO and alone (the edge is not restarted), the Cells keep ticking (the same set on every
/// census line), the restarted auth restores its session table from its snapshot, so the clients stay in session
/// and keep their avatars, also past the 30 s after which an auth that forgot them would despawn them (the orphan
/// sweep): no avatar is despawned or placed again.
#[test]
fn auth_kill_keeps_every_session_and_its_avatar() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(&dir.path().join("w"), free_udp(), 120, &[]);
    s.wait_ready(READY);
    let bots = bots_in_background(&s, 1, 8, 55.0);
    let before = s.stable_census(8, STABLE);
    // The snapshot is written within a fraction of a second of a change; leave it time to settle.
    std::thread::sleep(Duration::from_secs(2));
    let edge = s.pid_of("edge").unwrap();
    let from = s.log().len();
    let mark = s.census_mark();
    let killed_at = Instant::now();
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
    // 35 s after the kill (past the 30 s linger an auth without the table would close the sessions after) the
    // clients still play with the same avatars.
    if let Some(rest) = Duration::from_secs(35).checked_sub(killed_at.elapsed()) {
        std::thread::sleep(rest);
    }
    let late = s.census().unwrap();
    assert!(
        late.same_set(&before),
        "35 s after the auth kill the avatars changed: {before:?} → {late:?}"
    );
    assert_eq!(
        Server::avatars_spawned(&late),
        Server::avatars_spawned(&before),
        "an avatar was placed again after the auth restart: {before:?} → {late:?}"
    );
    assert_eq!(s.pid_of("edge"), Some(edge), "the edge restarted with auth");
    let r = bots.join().unwrap();
    assert_eq!(r.connected, 8, "{}", r.to_text());
    assert_eq!(
        r.in_session_at_end,
        8,
        "clients lost their sessions through an auth kill (ADR-0001 I5): {}",
        r.to_text()
    );
    let after_log = s.log();
    let events: Vec<&str> = common::security_lines(after_log.get(from..).unwrap_or_default())
        .into_iter()
        .take(10)
        .collect();
    assert!(
        events.is_empty(),
        "security events against honest clients through an auth kill: {events:#?}"
    );
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    no_safe_mode(&v);
    let rec = recoveries(&v);
    assert_eq!(rec.len(), 1, "{v:#}");
    assert_eq!(rec[0].0, "auth");
    assert!(!rec[0].3, "auth restarts alone (W3code-3)");
    assert!(
        rec[0].1 <= rec[0].2,
        "auth RTO {} ms over {} ms",
        rec[0].1,
        rec[0].2
    );
    eprintln!(
        "auth kill: auth ready in {} ms (target {} ms); sessions and avatars kept",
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
    let planned = s.planned_children();
    assert_eq!(kids.len(), planned.len(), "planned {planned:?}");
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

/// `src` re-signed with the world's backup key around a cell-manager image that does not decode: it passes the
/// signature and the checks, and fails in the second half of the restore (W6code-4).
fn with_corrupt_cm_image(world: &std::path::Path, src: &std::path::Path, out: &std::path::Path) {
    use vn_store::archive::{
        ArchiveInput, BackupSigningKey, CmPart, ReadLimits, read_archive, write_archive,
    };
    use vn_store::partition::{PartitionImage, StoreCut};
    let key = BackupSigningKey::load(&world.join("secrets/store/backup.key")).unwrap();
    let c = read_archive(
        std::fs::File::open(src).unwrap(),
        &[key.public()],
        &ReadLimits::default(),
    )
    .unwrap();
    let marks = c.manifest.high_water_marks().unwrap();
    let cut = StoreCut {
        tick: vn_types::Tick::new(c.manifest.store_tick),
        partitions: c
            .partitions
            .iter()
            .enumerate()
            .map(|(i, state)| PartitionImage {
                id: u16::try_from(i).unwrap(),
                state: state.clone(),
            })
            .collect(),
        marks: marks.clone(),
    };
    let cm = CmPart {
        image: b"not a cell-manager image".to_vec(),
        tick: vn_types::Tick::new(c.manifest.cm_tick),
        marks,
    };
    let mut bytes = Vec::new();
    write_archive(
        &mut bytes,
        &ArchiveInput {
            world: c.manifest.world_id(),
            snapshot_time: c.manifest.snapshot_time(),
            store: &cut,
            cm: &cm,
            extra: &c.extra,
        },
        &key,
    )
    .unwrap();
    std::fs::write(out, bytes).unwrap();
}

/// `vn-server restore --profile dev --data-dir <w> --from <archive>`.
fn server_restore(w: &std::path::Path, archive: &std::path::Path) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_vn-server"))
        .args(["restore", "--profile", "dev", "--data-dir"])
        .arg(w)
        .arg("--from")
        .arg(archive)
        .output()
        .unwrap()
}

/// True if `dir` holds a file at any depth.
fn holds_files(dir: &std::path::Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|rd| {
        rd.flatten().any(|e| {
            e.file_type()
                .is_ok_and(|t| !t.is_dir() || holds_files(&e.path()))
        })
    })
}

/// `vn admin backup` over the management socket, then `vn-server restore` into fresh data directories (ADR-0008
/// §D6): a backup taken while 8 clients play holds every checkpointed entity; the restored world starts with exactly
/// that set (recovered from the restored checkpoints, no avatar placed). An unencrypted backup without `plaintext`
/// is refused.
///
/// W6code-4/-5: a restore that fails in its cell-manager half changes no live data and leaves the world refusing to
/// start; the next restore completes. The restored world must then be a working world, not only show the id set: a
/// steady window of two checkpoint intervals with every checkpoint batch accepted and no security event (a world
/// whose store refuses every Cell fails here), new clients join and are placed, and after a stop the world comes
/// back with the restored and the new entities from its own checkpoints.
fn backup_and_restore(children: bool) {
    let layout = if children {
        "child layout"
    } else {
        "dev layout"
    };
    let dir = tempfile::tempdir().unwrap();
    let w = dir.path().join("w");
    let s = Server::start_layout(&w, free_udp(), 120, children, &[]);
    s.wait_ready(READY);
    let bots = bots_in_background(&s, 1, 8, 30.0);
    let before = s.stable_census(8, STABLE);
    std::thread::sleep(checkpointed());
    let mut c =
        vn_mgmt::MgmtClient::connect(&vn_mgmt::default_socket_path(&w), Duration::from_secs(5))
            .unwrap();
    let refused = c.call("backup", serde_json::json!({"plaintext": false}));
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.to_string().contains("plaintext")),
        "{layout}: an unencrypted backup without plaintext: {refused:?}"
    );
    let at_backup = s.census().unwrap();
    let out = c
        .call("backup", serde_json::json!({"plaintext": true}))
        .unwrap_or_else(|e| panic!("{layout}: backup: {e}\n{}", s.tail(60)));
    let file = out["file"].as_str().unwrap().to_owned();
    assert!(
        file.starts_with("vnbak-") && !file.contains('/'),
        "{layout}: {out}"
    );
    let path = w.join("data/backups").join(&file);
    let len = std::fs::metadata(&path).unwrap().len();
    assert_eq!(out["bytes"].as_u64(), Some(len), "{layout}: {out}");
    assert!(out["sha256"].as_str().unwrap().starts_with("sha256:"));
    let r = bots.join().unwrap();
    assert_eq!(r.connected, 8, "{layout}: {}", r.to_text());
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    // The whole data directory is lost; the archive (moved aside) and the world's secrets remain.
    let archive = dir.path().join(&file);
    std::fs::rename(&path, &archive).unwrap();
    std::fs::remove_dir_all(w.join("data")).unwrap();
    // W6code-4: a restore failing in its second half changes no live data and the world refuses to start.
    let corrupt = dir.path().join("corrupt-cm.vnbak");
    with_corrupt_cm_image(&w, &archive, &corrupt);
    let o = server_restore(&w, &corrupt);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{layout}: {err}");
    assert!(err.contains("RESTORE_INCOMPLETE"), "{layout}: {err}");
    for d in ["store", "raft"] {
        assert!(
            !holds_files(&w.join("data").join(d)),
            "{layout}: data/{d} written by a failed restore"
        );
    }
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_vn-server"))
        .args(["run", "--profile", "dev", "--duration", "5", "--data-dir"])
        .arg(&w)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(
        o.status.code(),
        Some(2),
        "{layout}: a half-restored world started: {err}"
    );
    assert!(err.contains("RESTORE_INCOMPLETE"), "{layout}: {err}");
    let o = server_restore(&w, &archive);
    assert!(
        o.status.success(),
        "{layout}: vn-server restore: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let summary = String::from_utf8_lossy(&o.stdout);
    assert!(
        summary.contains("age ") && summary.contains("signed by key"),
        "{summary}"
    );
    assert!(!w.join("data/RESTORE_INCOMPLETE").exists());
    // The restored world starts with the backed-up entities (restored, not placed).
    let s = Server::start_layout(&w, free_udp(), 240, children, &[]);
    s.wait_ready(READY);
    let ok = wait_for(Duration::from_secs(30), || {
        s.census()
            .is_some_and(|c| c.workers == 2 && c.same_set(&at_backup))
    });
    assert!(
        ok.is_some(),
        "{layout}: the restored world does not show the backed-up set {at_backup:?} (before {before:?}), last {:?}:\n{}",
        s.census(),
        s.tail(80)
    );
    assert_eq!(
        Server::avatars_spawned(&s.census().unwrap()),
        0,
        "{layout}: avatars placed instead of restored"
    );
    // W6code-5: the restored world checkpoints. One interval to settle, then two with every batch accepted and no
    // security event; it still holds the restored set.
    std::thread::sleep(checkpointed());
    let from = s.log().len();
    std::thread::sleep(checkpointed() * 2);
    let log = s.log();
    let window = log.get(from..).unwrap_or_default();
    let refused: Vec<&str> = window
        .lines()
        .filter(|l| l.contains("checkpoint batch refused") || l.contains("stale_lease"))
        .take(5)
        .collect();
    assert!(
        refused.is_empty(),
        "{layout}: the restored world does not checkpoint: {refused:#?}\n{}",
        s.tail(40)
    );
    let events: Vec<&str> = common::security_lines(window)
        .into_iter()
        .take(10)
        .collect();
    assert!(
        events.is_empty(),
        "{layout}: security events in the restored world: {events:#?}"
    );
    assert!(
        s.census().is_some_and(|c| c.same_set(&at_backup)),
        "{layout}: the restored set did not hold: {:?}",
        s.census()
    );
    // New clients join the restored world and are placed (their avatars on top of the restored set).
    let r = fleet(s.addr, s.key(), s.world_id(), 101, 4, Scenario::Walk, 6.0);
    assert_eq!(r.connected, 4, "{layout}: {}", r.to_text());
    let grown = s.stable_census(at_backup.entities + 4, STABLE);
    assert!(
        Server::avatars_spawned(&grown) >= 4,
        "{layout}: new clients were not placed: {grown:?}"
    );
    std::thread::sleep(checkpointed());
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    // Safe mode is the supervisor's (child layout); the one-process summary has no `safe_mode` key.
    if children {
        no_safe_mode(&v);
    }
    // Its own checkpoints bring it back: the restored and the new entities.
    let t0 = Instant::now();
    let s = Server::start_layout(&w, free_udp(), 60, children, &[]);
    s.wait_ready(READY);
    let back = s.census_matches(
        &grown,
        0,
        false,
        t0,
        rto(ChildKind::Cm) + Duration::from_secs(10),
    );
    assert!(
        back.is_some(),
        "{layout}: the restored world did not keep its entities over a restart (want {grown:?}, last {:?}):\n{}",
        s.census(),
        s.tail(80)
    );
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
}

#[test]
fn backup_over_mgmt_and_restore_bring_back_every_checkpointed_entity_in_the_child_layout() {
    backup_and_restore(true);
}

#[test]
fn backup_over_mgmt_and_restore_bring_back_every_checkpointed_entity_in_the_dev_layout() {
    backup_and_restore(false);
}
