// SPDX-License-Identifier: MIT OR Apache-2.0
//! The tracing bridge carries every spelling the workspace's emitters use (2026-11-30) into the writer: `r#type`
//! (vn-auth, vn-server, vn-gateway), `ty` (vn-cell-worker), `family` + `event` (vn-egress, vn-kv, vn-assets,
//! vn-cell-manager), both targets (`vn::security`, `security`), and refuses types outside the catalogue.

use std::sync::{Arc, Mutex};

use serde_json::Value;
use tracing_subscriber::layer::SubscriberExt as _;
use vn_seclog::{SecLog, SecLogConfig, SecLogLayer, Sink, SystemClock};

#[test]
fn existing_emitter_spellings_reach_the_writer() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let (log, _t) = SecLog::open(
        SecLogConfig::new(5, "edge", "gateway"),
        Sink::Memory(lines.clone()),
        Arc::new(SystemClock),
    )
    .unwrap();
    let sub = tracing_subscriber::registry().with(SecLogLayer::new(log.clone()));
    tracing::subscriber::with_default(sub, || {
        // vn-gateway security.rs
        tracing::warn!(target: "vn::security", r#type = "val.kick", rule = "ADR-0003 §D8", action = ?"Kick", session = ?Some(17u64), entity = ?Some(65_539u64), "security event");
        // vn-cell-worker events.rs
        tracing::warn!(target: "vn::security", ty = "repl.stale_lease", rule = "A3", tick = 900u64, "security event");
        // vn-egress security.rs (family + event)
        tracing::warn!(target: "vn::security", family = "sbx", event = "egress_refused", principal = "resource:acme", reason = "not allow-listed", origin = "https://evil.example", "egress refused");
        // vn-server supervisor.rs (target "security", action "kill", no rule on a sup event)
        tracing::warn!(target: "security", r#type = "sup.control_flood", action = "kill", child = "sim-1", "child flooded its control channel");
        // vn-server edge (action "drop", net family without rule)
        tracing::warn!(target: "security", r#type = "repl.pair_violation", action = "drop", entity = 77u64, "authority link failed verification");
        // vn-cell-manager (node family extension)
        tracing::warn!(target: "vn::security", family = "node", event = "clock_drift", node = 7u64, detail = "offset 1713588 us", "security event");
        // Not a security target: ignored.
        tracing::warn!(target: "vn::other", r#type = "val.kick", "ignored");
        // Unknown type and a typeless event: refused and counted.
        tracing::warn!(target: "vn::security", r#type = "val.invented", rule = "x", "nope");
        tracing::warn!(target: "security", event = ?"Something", "edge transport security event");
    });
    log.flush();
    let recs: Vec<Value> = lines
        .lock()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let find = |t: &str| {
        recs.iter()
            .find(|r| r["type"] == t)
            .unwrap_or_else(|| panic!("{t} missing in {recs:#?}"))
            .clone()
    };
    let k = find("val.kick");
    assert_eq!(k["action"], "kick");
    assert_eq!(k["rule"], "ADR-0003 §D8");
    assert_eq!(k["subject"]["session"], 17);
    assert_eq!(k["subject"]["entity"], 65_539);
    assert_eq!(k["sev"], "high");
    let s = find("repl.stale_lease");
    assert_eq!(s["tick"], 900);
    let e = find("sbx.egress_refused");
    assert_eq!(
        e["rule"], "unspecified",
        "sbx requires a rule; the bridge marks it"
    );
    assert_eq!(e["detail"]["origin"], "https://evil.example");
    let f = find("sup.control_flood");
    assert_eq!(f["action"], "quarantine");
    assert_eq!(f["detail"]["child"], "sim-1");
    let p = find("repl.pair_violation");
    assert_eq!(p["action"], "reject");
    assert_eq!(p["subject"]["entity"], 77);
    let n = find("node.clock_drift");
    assert_eq!(n["subject"]["node"], 7);
    assert!(n["chain"].is_string(), "node is an audit family");
    assert_eq!(recs.iter().filter(|r| r["type"] == "val.kick").count(), 1);
    assert!(!recs.iter().any(|r| r["type"] == "val.invented"));
    let dropped = find("log.dropped");
    assert_eq!(dropped["detail"]["unknown_type"], 2);
}

/// Every type the bus's own sink emits (vn-bus `TracingSecuritySink`, B4 refusals) reaches the file: none is refused
/// as unknown. Before the `bus.*` extensions were catalogued, 10 of the 13 kinds were dropped as unknown types.
#[test]
fn every_bus_security_event_kind_reaches_the_writer() {
    use vn_bus::{SecurityEvent, SecurityEventKind as K, SecuritySink as _, TracingSecuritySink};
    use vn_types::{NodeId, RoleSet};
    let kinds = [
        K::DecodeError,
        K::StaleLease,
        K::CertRevoked,
        K::CertInvalid,
        K::RoleDenied,
        K::DomainDenied,
        K::Misrouted,
        K::KindViolation,
        K::BodyMismatch,
        K::SessionDenied,
        K::AssignmentDenied,
        K::VersionRegression,
        K::BadResponse,
    ];
    let lines = Arc::new(Mutex::new(Vec::new()));
    let (log, _t) = SecLog::open(
        SecLogConfig::new(5, "cm", "cell-manager"),
        Sink::Memory(lines.clone()),
        Arc::new(SystemClock),
    )
    .unwrap();
    let sub = tracing_subscriber::registry().with(SecLogLayer::new(log.clone()));
    tracing::subscriber::with_default(sub, || {
        for k in kinds {
            TracingSecuritySink.emit(&SecurityEvent::new(
                k,
                "B4",
                Some(NodeId::new(9)),
                RoleSet::EMPTY,
                None,
                "refused",
            ));
        }
    });
    log.flush();
    let recs: Vec<Value> = lines
        .lock()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    for k in kinds {
        let r = recs
            .iter()
            .find(|r| r["type"] == k.as_type())
            .unwrap_or_else(|| panic!("{} was not written: {recs:#?}", k.as_type()));
        assert_eq!(r["subject"]["node"], 9, "{}", k.as_type());
    }
    assert!(
        !recs.iter().any(|r| r["type"] == "log.dropped"),
        "nothing refused: {recs:#?}"
    );
}

/// vn-server's lane reader (`lane.malformed`, target `security`) is carried too.
#[test]
fn lane_malformed_reaches_the_writer() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let (log, _t) = SecLog::open(
        SecLogConfig::new(5, "sup", "supervisor"),
        Sink::Memory(lines.clone()),
        Arc::new(SystemClock),
    )
    .unwrap();
    let sub = tracing_subscriber::registry().with(SecLogLayer::new(log.clone()));
    tracing::subscriber::with_default(sub, || {
        tracing::warn!(target: "security", r#type = "lane.malformed", action = "drop", lane = "sim-0/ctl", count = 3u64, "unreadable lane message dropped");
    });
    log.flush();
    let recs: Vec<Value> = lines
        .lock()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let r = recs
        .iter()
        .find(|r| r["type"] == "lane.malformed")
        .unwrap_or_else(|| panic!("lane.malformed missing: {recs:#?}"));
    assert_eq!(r["action"], "reject");
    assert_eq!(r["detail"]["lane"], "sim-0/ctl");
}

/// Every security event type the workspace emits (literal `r#type`, `ty`, `family` + `event` and `const fn event`
/// values, grepped on 2026-12-01 across vn-auth, vn-ca, vn-mgmt, vn-store, vn-cell-manager, vn-cell-worker,
/// vn-gateway, vn-relay, vn-egress, vn-kv, vn-assets, vn-services and vn-server) is in the catalogue, so the writer
/// never refuses a real event as unknown. Regression (wave 4b): vn-server's supervisor emits
/// `sup.control_malformed` (a child that sends unreadable control messages is killed), which was missing, so that
/// event was dropped and only counted in `log.dropped`.
#[test]
fn every_type_the_workspace_emits_is_catalogued() {
    let emitted = [
        "auth.hook_error",
        "auth.hook_fail_open",
        "auth.issuance_cap",
        "auth.join_denied",
        "auth.quarantine",
        "auth.resume_fail",
        "auth.sessionbind_refused",
        "flt.child_abort",
        "flt.poison",
        "flt.quarantine",
        "flt.quarantine_kick",
        "flt.ring_refused",
        "lane.malformed",
        "mgmt.kick",
        "mgmt.login",
        "mgmt.reload",
        "net.attack_mode",
        "net.cap_exceeded",
        "net.decode_error",
        "net.handshake_reject",
        "node.cert_revoked",
        "node.child_exit",
        "node.clock_drift",
        "node.denied_heartbeat",
        "node.enroll",
        "node.unknown_heartbeat",
        "repl.bounds_fail",
        "repl.pair_violation",
        "repl.resolve_fail",
        "repl.stale_lease",
        "sbx.capability_denied",
        "sbx.egress_refused",
        "sbx.selftest_fail",
        "sup.child_not_reading",
        "sup.control_flood",
        "sup.control_malformed",
        "sup.control_violation",
        "supply.signature_fail",
        "val.attest_invalid",
        "val.attest_replay",
        "val.idl_reject",
        "val.kick",
        "val.move_reject",
        "val.ownership_revoked",
    ];
    let missing: Vec<&str> = emitted
        .iter()
        .copied()
        .filter(|t| vn_seclog::lookup(t).is_none())
        .collect();
    assert!(missing.is_empty(), "not in the catalogue: {missing:?}");

    // And the supervisor's spelling reaches the file.
    let lines = Arc::new(Mutex::new(Vec::new()));
    let (log, _t) = SecLog::open(
        SecLogConfig::new(5, "sup", "supervisor"),
        Sink::Memory(lines.clone()),
        Arc::new(SystemClock),
    )
    .unwrap();
    let sub = tracing_subscriber::registry().with(SecLogLayer::new(log.clone()));
    tracing::subscriber::with_default(sub, || {
        tracing::warn!(target: "security", r#type = "sup.control_malformed", action = "kill", child = "sim-0", count = 16u64, "child sent unreadable control messages");
    });
    log.flush();
    let recs: Vec<Value> = lines
        .lock()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let r = recs
        .iter()
        .find(|r| r["type"] == "sup.control_malformed")
        .unwrap_or_else(|| panic!("sup.control_malformed refused: {recs:#?}"));
    assert_eq!(r["action"], "quarantine");
    assert_eq!(r["detail"]["child"], "sim-0");
}
