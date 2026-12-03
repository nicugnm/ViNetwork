// SPDX-License-Identifier: MIT OR Apache-2.0
//! Threat model §9 writer behaviour: schema, catalogue refusal, aggregation, pre-auth sampling, quotas,
//! `log.dropped`, never blocking, per-child files, rotation and the audit chain across rotations and restarts.

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use vn_seclog::{
    Action, Clock, Emitted, SecLog, SecLogConfig, SecLogError, SecurityEvent, Severity, Sink,
    verify_dir,
};

/// Wall and monotonic clocks moved independently by the test.
struct TestClock {
    base: Instant,
    mono_ms: AtomicU64,
    wall_ms: AtomicU64,
}

impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            mono_ms: AtomicU64::new(0),
            wall_ms: AtomicU64::new(1_796_083_200_000),
        })
    }
    fn advance(&self, mono_ms: u64, wall_ms: u64) {
        self.mono_ms.fetch_add(mono_ms, Ordering::SeqCst);
        self.wall_ms.fetch_add(wall_ms, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn wall_ms(&self) -> u64 {
        self.wall_ms.load(Ordering::SeqCst)
    }
    fn mono(&self) -> Instant {
        self.base + Duration::from_millis(self.mono_ms.load(Ordering::SeqCst))
    }
}

fn memory(
    cfg: SecLogConfig,
    clock: Arc<TestClock>,
) -> (SecLog, vn_seclog::WriterThread, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let (log, t) = SecLog::open(cfg, Sink::Memory(lines.clone()), clock).unwrap();
    (log, t, lines)
}

fn records(lines: &Arc<Mutex<Vec<String>>>) -> Vec<Value> {
    lines
        .lock()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn of_type<'a>(recs: &'a [Value], ty: &str) -> Vec<&'a Value> {
    recs.iter().filter(|r| r["type"] == ty).collect()
}

fn kick(session: u64) -> SecurityEvent {
    SecurityEvent::new("val.kick", Action::Kick)
        .rule("ADR-0003 §D8")
        .session(session)
}

/// A floodable (low-severity, non-audit) event: only the ordinary budget writes it.
fn walk(session: u64) -> SecurityEvent {
    SecurityEvent::new("val.move_reject", Action::Reject)
        .rule("V8.vel")
        .session(session)
}

fn login(uid: u64) -> SecurityEvent {
    SecurityEvent::new("mgmt.login", Action::None).detail("uid", uid)
}

#[test]
fn records_follow_the_v1_schema() {
    let clock = TestClock::new();
    let mut cfg = SecLogConfig::new(77, "sim-0", "cell-worker");
    cfg.node = Some(12);
    let (log, _t, lines) = memory(cfg, clock);
    assert_eq!(
        log.emit(
            SecurityEvent::new("val.move_reject", Action::Reject)
                .rule("V8.vel")
                .player(5)
                .session(6)
                .entity(7)
                .tick(900)
                .detail("speed", 81.5)
                .detail_client_text("name", "evil\n{\"type\":\"forged\"}\u{1b}[2J")
        ),
        Emitted::Queued
    );
    log.flush();
    let r = records(&lines);
    assert_eq!(r.len(), 1);
    let r = &r[0];
    for k in [
        "v",
        "id",
        "ts",
        "tick",
        "world",
        "node",
        "child",
        "role",
        "type",
        "sev",
        "action",
        "rule",
        "subject",
        "src",
        "detail",
        "count",
        "window_ms",
    ] {
        assert!(r.get(k).is_some(), "field {k} missing in {r}");
    }
    assert_eq!(r["v"], 1);
    assert_eq!(r["world"], 77);
    assert_eq!(r["node"], 12);
    assert_eq!(r["child"], "sim-0");
    assert_eq!(r["type"], "val.move_reject");
    assert_eq!(r["sev"], "low");
    assert_eq!(r["action"], "reject");
    assert_eq!(r["rule"], "V8.vel");
    assert_eq!(r["tick"], 900);
    assert_eq!(r["subject"]["player"], 5);
    assert_eq!(r["ts"], "2026-12-01T00:00:00.000Z");
    assert_eq!(r["id"].as_str().unwrap().len(), 36);
    // Client text is escaped: one JSON line, no raw control characters, nothing forged.
    let name = r["detail"]["name"].as_str().unwrap();
    assert!(!name.chars().any(char::is_control), "{name:?}");
    assert!(lines.lock().unwrap()[0].lines().count() == 1);
    assert!(r.get("chain").is_none(), "val is not an audit family");
}

#[test]
fn unknown_types_and_missing_rules_are_refused_and_reported_by_log_dropped() {
    let clock = TestClock::new();
    let (log, _t, lines) = memory(SecLogConfig::new(1, "edge", "gateway"), clock);
    assert_eq!(
        log.emit(SecurityEvent::new("val.made_up", Action::None).rule("x")),
        Emitted::UnknownType
    );
    assert_eq!(
        log.emit(SecurityEvent::new("val.kick", Action::Kick)),
        Emitted::MissingRule
    );
    log.flush();
    let r = records(&lines);
    let dropped = of_type(&r, "log.dropped");
    assert_eq!(dropped.len(), 1, "{r:?}");
    assert_eq!(dropped[0]["detail"]["unknown_type"], 1);
    assert_eq!(dropped[0]["detail"]["missing_rule"], 1);
    assert_eq!(dropped[0]["count"], 2);
    assert!(of_type(&r, "val.made_up").is_empty());
    let s = log.stats();
    assert_eq!((s.unknown_type, s.missing_rule), (1, 1));
}

#[test]
fn events_aggregate_per_type_and_subject_over_ten_monotonic_seconds_despite_wall_steps() {
    let clock = TestClock::new();
    let (log, _t, lines) = memory(SecLogConfig::new(1, "edge", "gateway"), clock.clone());
    for _ in 0..50 {
        log.emit(kick(9));
    }
    log.emit(kick(10));
    log.maintain_now();
    let r = records(&lines);
    assert_eq!(
        of_type(&r, "val.kick").len(),
        2,
        "first of each subject at once"
    );
    // The wall clock steps +1.8 s six times (10.8 s) while only 3 s of monotonic time pass: still one window.
    for _ in 0..6 {
        clock.advance(500, 1_800);
        log.maintain_now();
    }
    assert_eq!(of_type(&records(&lines), "val.kick").len(), 2);
    clock.advance(7_100, 0);
    log.maintain_now();
    let r = records(&lines);
    let kicks = of_type(&r, "val.kick");
    assert_eq!(kicks.len(), 3, "{kicks:?}");
    let summary = kicks[2];
    assert_eq!(summary["count"], 49);
    assert_eq!(summary["subject"]["session"], 9);
    assert_eq!(summary["detail"]["aggregate"], true);
    assert!(summary["window_ms"].as_u64().unwrap() >= 10_000);
    assert_eq!(log.stats().aggregated, 49);
}

#[test]
fn pre_auth_events_are_sampled_per_type() {
    let clock = TestClock::new();
    let (log, _t, lines) = memory(SecLogConfig::new(1, "edge", "gateway"), clock.clone());
    for i in 0..100u16 {
        let addr = format!("198.51.100.{}:{}", i % 250, 1000 + i)
            .parse()
            .unwrap();
        log.emit(
            SecurityEvent::new("net.handshake_reject", Action::Reject)
                .rule("T4.token")
                .src(vn_seclog::Src {
                    addr: Some(addr),
                    relay: None,
                })
                .detail("n", u64::from(i)),
        );
    }
    log.maintain_now();
    // 20 pass the per-type sample; with no subject they share one aggregation window: one record now.
    assert_eq!(of_type(&records(&lines), "net.handshake_reject").len(), 1);
    clock.advance(10_000, 10_000);
    log.maintain_now();
    let r = records(&lines);
    let all = of_type(&r, "net.handshake_reject");
    assert_eq!(all.len(), 3, "{all:?}");
    assert_eq!(all[1]["count"], 19);
    assert_eq!(all[1]["detail"]["aggregate"], true);
    assert_eq!(all[2]["count"], 80);
    assert_eq!(all[2]["detail"]["sampled"], true);
    assert_eq!(log.stats().aggregated, 19);
    assert_eq!(log.stats().sampled, 80);
}

/// The ordinary per-second quota, on a floodable type (a `high` type such as `val.kick` falls back to the reserve,
/// see `high_severity_records_fall_back_to_the_reserve_but_leave_the_audit_floor`).
#[test]
fn the_per_second_quota_drops_and_log_dropped_reports_it() {
    let clock = TestClock::new();
    let (log, _t, lines) = memory(SecLogConfig::new(1, "sim-1", "cell-worker"), clock.clone());
    for s in 0..500 {
        log.emit(walk(s + 1));
    }
    log.flush();
    let r = records(&lines);
    assert_eq!(of_type(&r, "val.move_reject").len(), 200);
    let d = of_type(&r, "log.dropped");
    assert_eq!(d.len(), 1);
    assert_eq!(d[0]["detail"]["rate"], 300);
    assert_eq!(d[0]["detail"]["reserve"], 0);
    // A second later the bucket has refilled.
    clock.advance(1_000, 1_000);
    log.emit(walk(9_999));
    log.flush();
    assert_eq!(of_type(&records(&lines), "val.move_reject").len(), 201);
}

/// The ordinary daily byte quota, on a floodable type.
#[test]
fn the_daily_byte_quota_holds_until_a_monotonic_day_passed() {
    let clock = TestClock::new();
    let mut cfg = SecLogConfig::new(1, "sim-1", "cell-worker");
    cfg.max_bytes_per_day = 4_000;
    let (log, _t, lines) = memory(cfg, clock.clone());
    let kick = walk;
    for s in 0..100 {
        log.emit(kick(s + 1));
        clock.advance(20, 20);
    }
    log.flush();
    let r = records(&lines);
    let kicks = of_type(&r, "val.move_reject").len();
    assert!((5..20).contains(&kicks), "{kicks}");
    let total_bytes: usize = lines.lock().unwrap().iter().map(|l| l.len() + 1).sum();
    let dropped = of_type(&r, "log.dropped");
    assert!(!dropped.is_empty());
    let quota: u64 = dropped
        .iter()
        .map(|d| d["detail"]["quota"].as_u64().unwrap())
        .sum();
    assert_eq!(quota as usize, 100 - kicks);
    // log.dropped uses the reserved budget, the rest stays under the quota.
    let dropped_bytes: usize = lines
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.contains("log.dropped"))
        .map(|l| l.len() + 1)
        .sum();
    assert!(total_bytes - dropped_bytes <= 4_000);
    // The wall clock jumping a day does not reset the quota; a monotonic day does.
    clock.advance(0, 86_400_000);
    log.emit(kick(5_000));
    log.flush();
    assert_eq!(of_type(&records(&lines), "val.move_reject").len(), kicks);
    clock.advance(86_400_000, 0);
    log.emit(kick(5_001));
    log.flush();
    assert_eq!(
        of_type(&records(&lines), "val.move_reject").len(),
        kicks + 1
    );
}

/// W6secu-6 (threat model §9 rev 4.2): `rule` is part of the aggregation key. Before the fix the key was (type,
/// subject), so a first `P6.audience` refusal folded a later `P6.signature` and `P6.bind` of the same session into its
/// 10 s window: the forged-signature record never appeared until the window closed, and then only as a count under
/// the audience rule.
#[test]
fn a_first_event_never_hides_a_later_one_with_another_rule() {
    let clock = TestClock::new();
    let (log, _t, lines) = memory(SecLogConfig::new(1, "svc-0", "services"), clock.clone());
    let refused = |rule: &str| {
        SecurityEvent::new("val.attest_invalid", Action::Reject)
            .rule(rule)
            .session(7)
            .player(70)
    };
    log.emit(refused("P6.audience"));
    log.emit(refused("P6.audience"));
    log.emit(refused("P6.signature"));
    log.emit(refused("P6.bind"));
    log.emit(refused("P6.bind"));
    log.maintain_now();
    let r = records(&lines);
    let rules: Vec<&str> = of_type(&r, "val.attest_invalid")
        .iter()
        .map(|r| r["rule"].as_str().unwrap())
        .collect();
    assert_eq!(rules, ["P6.audience", "P6.signature", "P6.bind"]);
    // The repeats are still aggregated, each under its own rule.
    clock.advance(10_000, 10_000);
    log.maintain_now();
    let r = records(&lines);
    let aggregates: Vec<(&str, u64)> = of_type(&r, "val.attest_invalid")
        .iter()
        .filter(|r| r["detail"]["aggregate"] == true)
        .map(|r| (r["rule"].as_str().unwrap(), r["count"].as_u64().unwrap()))
        .collect();
    assert_eq!(aggregates.len(), 2, "{aggregates:?}");
    assert!(aggregates.contains(&("P6.audience", 1)) && aggregates.contains(&("P6.bind", 1)));
    assert_eq!(log.stats().aggregated, 2);
}

/// `high` and `critical` types aggregate only on (type, subject, rule, action): a kick never hides a revocation of
/// the same session under the same rule.
#[test]
fn high_severity_types_aggregate_on_type_subject_rule_and_action() {
    let clock = TestClock::new();
    let (log, _t, lines) = memory(SecLogConfig::new(1, "edge", "gateway"), clock);
    log.emit(kick(9));
    log.emit(kick(9));
    log.emit(
        SecurityEvent::new("val.kick", Action::Revoke)
            .rule("ADR-0003 §D8")
            .session(9),
    );
    log.maintain_now();
    let r = records(&lines);
    let actions: Vec<&str> = of_type(&r, "val.kick")
        .iter()
        .map(|r| r["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["kick", "revoke"]);
    assert_eq!(log.stats().aggregated, 1);
}

/// W6secu-6 (threat model §9 rev 4.2 audit rule): audit records are never aggregated, sampled or rate-dropped; they
/// are written one per event from a reserve that a flood of other types cannot spend. Before the fix 45 logins of one
/// operator in a second were folded into one record plus a count, and logins after a flood of floodable events were
/// rate-dropped with them.
#[test]
fn audit_records_are_never_aggregated_or_starved_by_a_flood() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new();
    let (log, _t) = SecLog::open(
        SecLogConfig::new(1, "mgmt", "mgmt"),
        Sink::Dir(dir.path().into()),
        clock.clone(),
    )
    .unwrap();
    // One operator, one subject, 45 logins within the same second.
    for i in 0..45 {
        assert_eq!(log.emit(login(1000).detail("i", i)), Emitted::Queued);
    }
    log.flush();
    let text = fs::read_to_string(dir.path().join("security-mgmt.jsonl")).unwrap();
    let recs: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let logins = of_type(&recs, "mgmt.login");
    assert_eq!(logins.len(), 45, "one record per audit event");
    assert!(
        logins
            .iter()
            .all(|r| r["count"] == 1 && r["detail"].get("aggregate").is_none())
    );
    assert_eq!(log.stats().aggregated, 0);
    // A flood of floodable events spends the ordinary budget; audit records keep their reserve.
    clock.advance(1_000, 1_000);
    for s in 0..500 {
        log.emit(walk(s + 1));
    }
    for i in 0..30 {
        log.emit(login(2000).detail("i", i));
    }
    log.flush();
    let text = fs::read_to_string(dir.path().join("security-mgmt.jsonl")).unwrap();
    let recs: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(of_type(&recs, "mgmt.login").len(), 75);
    assert_eq!(
        of_type(&recs, "val.move_reject").len(),
        200,
        "the flood itself is capped"
    );
    assert_eq!(log.stats().reserve_dropped, 0);
    // Every audit record is in the chain.
    assert_eq!(verify_dir(dir.path(), "mgmt").unwrap().audit_records, 75);
}

/// Only an exhausted reserve (and ordinary budget) drops an audit record, and `log.dropped` names the type.
#[test]
fn an_exhausted_reserve_drops_audit_records_and_log_dropped_names_the_types() {
    let clock = TestClock::new();
    let mut cfg = SecLogConfig::new(1, "mgmt", "mgmt");
    cfg.reserve_per_s = 5;
    cfg.max_per_s = 1;
    let (log, _t, lines) = memory(cfg, clock);
    for i in 0..20 {
        log.emit(login(1000 + i));
    }
    log.flush();
    let r = records(&lines);
    assert_eq!(
        of_type(&r, "mgmt.login").len(),
        6,
        "5 from the reserve, 1 from the ordinary budget"
    );
    let d = of_type(&r, "log.dropped");
    assert_eq!(d.len(), 1);
    assert_eq!(d[0]["detail"]["reserve"], 14);
    assert_eq!(d[0]["detail"]["reserve_types"]["mgmt.login"], 14);
    assert_eq!(d[0]["count"], 14);
    let st = log.stats();
    assert_eq!((st.reserve_written, st.reserve_dropped), (5, 14));
}

/// `high`/`critical` records of non-audit families fall back to the reserve once the ordinary budget is spent, but
/// leave the reserve's audit floor: a flood of kicks cannot starve the audit records that follow it.
#[test]
fn high_severity_records_fall_back_to_the_reserve_but_leave_the_audit_floor() {
    let clock = TestClock::new();
    let mut cfg = SecLogConfig::new(1, "edge", "gateway");
    cfg.max_per_s = 10;
    let (log, _t, lines) = memory(cfg, clock);
    for s in 0..100 {
        log.emit(kick(s + 1));
    }
    log.flush();
    let r = records(&lines);
    // 10 ordinary + (50 - 10 floor) reserve.
    assert_eq!(of_type(&r, "val.kick").len(), 50);
    let d = of_type(&r, "log.dropped");
    assert_eq!(d.last().unwrap()["detail"]["reserve_types"]["val.kick"], 50);
    // The floor is still there for audit records.
    for i in 0..10 {
        log.emit(login(1000 + i));
    }
    log.flush();
    assert_eq!(of_type(&records(&lines), "mgmt.login").len(), 10);
    // A floodable type never touches the reserve.
    for s in 0..10 {
        log.emit(walk(s + 1));
    }
    log.flush();
    assert_eq!(of_type(&records(&lines), "val.move_reject").len(), 0);
}

#[test]
fn severity_overrides_cannot_lower_high_types() {
    let clock = TestClock::new();
    let mut cfg = SecLogConfig::new(1, "edge", "gateway");
    cfg.severity.insert("val.kick".into(), Severity::Low); // high by default: refused
    cfg.severity
        .insert("val.move_reject".into(), Severity::Info); // low: allowed
    cfg.severity
        .insert("val.reach_reject".into(), Severity::Critical); // raise: allowed
    let (log, _t, lines) = memory(cfg, clock);
    log.emit(kick(1));
    log.emit(SecurityEvent::new("val.move_reject", Action::Reject).rule("V8.path"));
    log.emit(SecurityEvent::new("val.reach_reject", Action::Reject).rule("V5"));
    log.emit(
        SecurityEvent::new("val.hit_reject", Action::Reject)
            .rule("V8")
            .severity(Severity::High),
    );
    log.flush();
    let r = records(&lines);
    assert_eq!(of_type(&r, "val.kick")[0]["sev"], "high");
    assert_eq!(of_type(&r, "val.move_reject")[0]["sev"], "info");
    assert_eq!(of_type(&r, "val.reach_reject")[0]["sev"], "critical");
    assert_eq!(of_type(&r, "val.hit_reject")[0]["sev"], "high");
}

#[test]
fn detail_is_capped_at_one_kilobyte() {
    let clock = TestClock::new();
    let (log, _t, lines) = memory(SecLogConfig::new(1, "edge", "gateway"), clock);
    let mut ev = kick(1);
    for i in 0..20 {
        ev = ev.detail_client_text(&format!("k{i}"), &"x".repeat(300));
    }
    log.emit(ev);
    log.flush();
    let r = records(&lines);
    let d = &of_type(&r, "val.kick")[0]["detail"];
    assert!(d.to_string().len() <= 1024);
    assert_eq!(d["truncated"], true);
}

#[cfg(unix)]
#[test]
fn emit_never_blocks_even_when_the_writer_is_stuck() {
    use std::os::fd::OwnedFd;
    // The writer writes into a pipe nobody reads: once the pipe buffer is full it blocks in write(2).
    let (reader, writer) = std::io::pipe().unwrap();
    let file = fs::File::from(OwnedFd::from(writer));
    let clock = TestClock::new();
    let mut cfg = SecLogConfig::new(1, "edge", "gateway");
    cfg.queue = 8;
    cfg.max_per_s = 1_000_000;
    let (log, t) = SecLog::open(cfg, Sink::File(file), clock).unwrap();
    let big = "y".repeat(250);
    let start = Instant::now();
    let mut full = 0;
    for s in 0..20_000u64 {
        let ev = kick(s + 1).detail_client_text("pad", &big);
        if log.emit(ev) == Emitted::QueueFull {
            full += 1;
        }
    }
    let took = start.elapsed();
    assert!(full > 10_000, "the queue never filled ({full})");
    assert!(took < Duration::from_secs(5), "emit blocked: {took:?}");
    assert_eq!(log.stats().queue_full, full);
    // Unblock the writer so its thread can stop.
    drop(reader);
    drop(t);
}

#[test]
fn per_child_files_rotate_and_the_audit_chain_continues_across_rotations_and_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new();
    let mut cfg = SecLogConfig::new(1, "mgmt", "mgmt");
    cfg.max_file_bytes = 4096;
    cfg.max_files = 50;
    {
        let (log, _t) =
            SecLog::open(cfg.clone(), Sink::Dir(dir.path().into()), clock.clone()).unwrap();
        for i in 0..40u32 {
            log.emit(
                SecurityEvent::new("mgmt.login", Action::None)
                    .detail("uid", 1000 + u64::from(i))
                    .detail("i", u64::from(i)),
            );
            clock.advance(11_000, 11_000); // new window each time: every login written
            log.maintain_now();
        }
        log.flush();
    }
    assert!(dir.path().join("security-mgmt.1.jsonl").exists(), "rotated");
    let rep = verify_dir(dir.path(), "mgmt").unwrap();
    assert_eq!(rep.audit_records, 40);
    assert!(rep.from_genesis);
    // A restart continues the same chain (no second genesis).
    {
        let (log, _t) =
            SecLog::open(cfg.clone(), Sink::Dir(dir.path().into()), clock.clone()).unwrap();
        log.emit(SecurityEvent::new("mgmt.kick", Action::Kick).session(5));
        log.flush();
    }
    let rep2 = verify_dir(dir.path(), "mgmt").unwrap();
    assert_eq!(rep2.audit_records, 41);
    assert!(rep2.from_genesis);
    let genesis = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| fs::read_to_string(e.unwrap().path()).ok())
        .map(|s| s.matches(vn_seclog::chain::ZERO_HASH).count())
        .sum::<usize>();
    assert_eq!(genesis, 1, "exactly one genesis record across all files");

    // Editing any audit record breaks verification.
    let cur = dir.path().join("security-mgmt.jsonl");
    let text = fs::read_to_string(dir.path().join("security-mgmt.1.jsonl")).unwrap();
    let edited = text.replacen("\"uid\":10", "\"uid\":99", 1);
    assert_ne!(text, edited);
    fs::write(dir.path().join("security-mgmt.1.jsonl"), &edited).unwrap();
    assert!(verify_dir(dir.path(), "mgmt").is_err());
    fs::write(dir.path().join("security-mgmt.1.jsonl"), &text).unwrap();
    assert!(verify_dir(dir.path(), "mgmt").is_ok());

    // Cutting the newest record makes the next start fail closed instead of starting a new chain.
    let cur_text = fs::read_to_string(&cur).unwrap();
    let mut kept: Vec<&str> = cur_text.lines().collect();
    kept.pop();
    fs::write(
        &cur,
        kept.join("\n") + if kept.is_empty() { "" } else { "\n" },
    )
    .unwrap();
    match SecLog::open(cfg.clone(), Sink::Dir(dir.path().into()), clock.clone()) {
        Err(SecLogError::Chain(_)) => {}
        other => panic!("expected a broken chain, got {:?}", other.map(|_| ())),
    }
    // Deleting the current file entirely fails closed as well.
    fs::write(&cur, &cur_text).unwrap();
    assert!(SecLog::open(cfg.clone(), Sink::Dir(dir.path().into()), clock.clone()).is_ok());
    fs::remove_file(&cur).unwrap();
    for n in 1..=50 {
        let _ = fs::remove_file(dir.path().join(format!("security-mgmt.{n}.jsonl")));
    }
    assert!(matches!(
        SecLog::open(cfg, Sink::Dir(dir.path().into()), clock),
        Err(SecLogError::Chain(_))
    ));
}

/// The world-wide byte cap (threat model §9) prunes rotated files without breaking the audit chain: the pruner
/// records the newest pruned audit hash as the anchor, so the chain still verifies and the child's writer still opens;
/// an older file removed by anything else is detected. Regression: once `prune_world` deleted the rotated files that
/// held a child's audit records, its writer refused to open ("a security log file was removed or cut"), so the child
/// could never log again, and `verify_dir` accepted a chain whose first file had been deleted by hand.
#[test]
fn pruning_leaves_an_anchor_so_the_chain_verifies_and_the_writer_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new();
    let mut cfg = SecLogConfig::new(1, "ca", "ca");
    cfg.max_file_bytes = 4096;
    cfg.max_files = 50;
    let pad = "p".repeat(200);
    {
        let (log, _t) =
            SecLog::open(cfg.clone(), Sink::Dir(dir.path().into()), clock.clone()).unwrap();
        for i in 0..30u32 {
            log.emit(
                SecurityEvent::new("node.enroll", Action::None)
                    .node(i + 1)
                    .detail("i", u64::from(i)),
            );
        }
        log.flush();
        // Enough non-audit records to rotate every audit record out of the current file.
        for s in 0..60u64 {
            log.emit(kick(s + 1).detail_client_text("pad", &pad));
        }
        log.flush();
    }
    assert!(dir.path().join("security-ca.2.jsonl").exists(), "rotated");
    let r = vn_seclog::prune::prune_world(dir.path(), 0).unwrap();
    assert!(r.deleted >= 2, "{r:?}");
    let rep = verify_dir(dir.path(), "ca").unwrap();
    assert_eq!(rep.audit_records, 0);
    // The writer opens again and continues from the anchor.
    {
        let (log, _t) = SecLog::open(cfg.clone(), Sink::Dir(dir.path().into()), clock.clone())
            .expect("the writer must open after pruning");
        log.emit(SecurityEvent::new("node.enroll", Action::None).node(99));
        log.flush();
    }
    let rep = verify_dir(dir.path(), "ca").unwrap();
    assert_eq!(rep.audit_records, 1);
    assert!(rep.from_anchor && !rep.from_genesis, "{rep:?}");
    // Rotate the record continuing the anchor into a file of its own, then delete that file by hand.
    {
        let (log, _t) =
            SecLog::open(cfg.clone(), Sink::Dir(dir.path().into()), clock.clone()).unwrap();
        for s in 0..60u64 {
            log.emit(kick(1_000 + s).detail_client_text("pad", &pad));
        }
        log.flush();
        log.emit(SecurityEvent::new("node.enroll", Action::None).node(100));
        log.flush();
    }
    assert_eq!(verify_dir(dir.path(), "ca").unwrap().audit_records, 2);
    let first = (1..=50)
        .map(|n| dir.path().join(format!("security-ca.{n}.jsonl")))
        .find(|p| fs::read_to_string(p).is_ok_and(|t| t.contains("\"node\":99")))
        .expect("the record continuing the anchor was rotated out of the current file");
    fs::remove_file(&first).unwrap();
    assert!(
        verify_dir(dir.path(), "ca").is_err(),
        "a hand-deleted oldest file must be detected"
    );
}

#[test]
fn an_inherited_descriptor_continues_the_chain_the_supervisor_seeds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("security-sim-0.jsonl");
    let clock = TestClock::new();
    let open = || {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap()
    };
    let mut cfg = SecLogConfig::new(1, "sim-0", "cell-worker");
    {
        let (log, _t) = SecLog::open(cfg.clone(), Sink::File(open()), clock.clone()).unwrap();
        log.emit(SecurityEvent::new("node.child_exit", Action::None).node(3));
        log.flush();
    }
    let head = verify_dir(dir.path(), "sim-0").unwrap().head;
    cfg.chain_seed = Some(head);
    {
        let (log, _t) = SecLog::open(cfg, Sink::File(open()), clock).unwrap();
        log.emit(SecurityEvent::new("node.enroll", Action::None).node(4));
        log.flush();
    }
    let rep = verify_dir(dir.path(), "sim-0").unwrap();
    assert_eq!(rep.audit_records, 2);
    assert!(rep.from_genesis);
}

/// Regression: child names could contain `.`, so the current file of a child named `sim.1` (`security-sim.1.jsonl`)
/// was indistinguishable from rotated file 1 of child `sim`, and the world-wide pruner deleted it as a rotated file.
#[test]
fn a_child_name_cannot_alias_another_childs_rotated_file() {
    let dir = tempfile::tempdir().unwrap();
    for aliasing in ["sim.1", "edge.2", "a.b"] {
        let cfg = SecLogConfig::new(1, aliasing, "r");
        assert!(
            matches!(
                SecLog::open(cfg, Sink::Dir(dir.path().into()), TestClock::new()),
                Err(SecLogError::ChildName)
            ),
            "{aliasing}"
        );
    }
    assert!(!dir.path().join("security-sim.1.jsonl").exists());
    // The real child names stay valid.
    for ok in [
        "sim-0", "edge", "cm", "store", "auth", "ca", "mgmt", "sim_12",
    ] {
        let cfg = SecLogConfig::new(1, ok, "r");
        assert!(
            SecLog::open(cfg, Sink::Dir(dir.path().into()), TestClock::new()).is_ok(),
            "{ok}"
        );
    }
}

#[test]
fn child_names_cannot_escape_the_log_directory() {
    let dir = tempfile::tempdir().unwrap();
    for bad in ["../x", "a/b", "", ".hidden", "x\0y"] {
        let cfg = SecLogConfig::new(1, bad, "r");
        assert!(matches!(
            SecLog::open(cfg, Sink::Dir(dir.path().into()), TestClock::new()),
            Err(SecLogError::ChildName)
        ));
    }
}
