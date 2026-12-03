// SPDX-License-Identifier: MIT OR Apache-2.0
//! M2 exit (contracts §6 M2 row): "primitives conformance (P4 split holder, stale copy, P9 hostile resource,
//! replayed/expired, substituted-argument, cross-audience and foreign-gateway receipts)" (contracts §5.3), through the
//! real `vn-server` binary.
//!
//! The fixture resource `tests/vn-it/fixtures/prim` (built with `vn build`) has an attested client->sim event
//! (`deposit`, audience `service:test-prim/vault`), a P4 case event, and two singleton services (`vault`, `other`).
//! A `vn-mock-client` sends the events through the gateway; the sim side calls the services with the event's receipt
//! or a fenced lease and logs one `prim <case> ok|refused <detail>` line per step; the test reads the server log and
//! the world's security-event log (`logs/security/`).
//!
//! | Criterion | Here | State |
//! |---|---|---|
//! | P6 replayed, expired, substituted-argument, cross-audience receipts (and IDL-invalid arguments) | the gateway mints the receipt, `auth` signs the key set, the sim forwards the receipt, the services node verifies it: the valid call runs once, every other case is refused with its rule and a `val.attest_*` / `val.idl_reject` security event | `p6_replayed_expired_substituted_and_cross_audience_receipts_are_refused_in_{one_process,the_child_layout}` |
//! | P6 look-alike event (R0-1: another resource declares the event in its own package with this service's audience) | the hostile `test-evil` (`fixtures/evil`) forwards the receipts the gateway signs for its look-alike to the vault's `receipt=` method (open to dependents): refused `P6.event`, the vault never runs | `p6_a_look_alike_event_of_another_resource_cannot_spend_at_its_receipt_method_in_{one_process,the_child_layout}` |
//! | P6 foreign-gateway receipt | a receipt of the session's previous gateway after the client rebinds to a restarted edge | BLOCKED: needs an edge restart with a client that rebinds (crate level: `vn-receipt --test p6_receipts`, `vn-services --test script_services`) |
//! | P4 fenced operation | the sim acquires a lease on the player's ped (the cell manager's authority), the services node admits the fenced call; a forged epoch, a missing fence and a released lease are refused; after a re-acquire exactly one of the old and the new epoch is admitted | `p4_fenced_calls_are_admitted_only_for_the_live_epoch_in_{one_process,the_child_layout}` |
//! | P4 split holder across two Spaces | — | BLOCKED: M2 has one Space (no Space moves before the M4 placer); crate level: `vn-services --test p4_fenced_leases` |
//! | P4 stale copy | — | BLOCKED end to end for the `Stale` verdict (needs a Space move); every recovered copy *is* re-checked (`arrive_recovered`, see vn-server `scripts::sim`); crate level: `vn-services --test p4_recovered_copy` |
//! | P9 hostile resource | — | BLOCKED: KV is not hosted by `vn-server` yet; crate level: `vn-kv --test fairness` |
//!
//! `#[ignore]`: needs the `vn`, `vn-server` and `vn-mock-client` binaries (`cargo build -p vn-cli -p vn-server
//! -p vn-mock-client -p vn-adapter-mock`). Run: `cargo test -p vn-it --test m2_primitives -- --ignored --nocapture
//! --test-threads 1`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use vn_it::process::{mock_client_binary, probe, vn_binary};
use vn_it::server::{Launch, World, free_udp, wait_for};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

/// `vn build fixtures/<name> --out <out>`.
fn build(name: &str, out: &Path) {
    let vn = vn_binary().unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    let o = Command::new(&vn)
        .arg("build")
        .arg(fixture(name))
        .arg("--out")
        .arg(out)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "vn build fixtures/{name}: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

fn blocked(criterion: &str, missing: &str) -> ! {
    panic!("BLOCKED: {criterion}: {missing}");
}

/// A world with the fixture, started and ready.
fn world(children: bool) -> (tempfile::TempDir, PathBuf, World) {
    world_with(children, false)
}

/// [`world`], with the hostile look-alike resource `test-evil` (`fixtures/evil`) next to `test-prim` if `evil`.
fn world_with(children: bool, evil: bool) -> (tempfile::TempDir, PathBuf, World) {
    let dir = tempfile::tempdir().unwrap();
    let world = dir.path().join("w");
    build("prim", &world.join("resources").join("test-prim"));
    if evil {
        build("evil", &world.join("resources").join("test-evil"));
    }
    let launch = if children {
        Launch::children(150)
    } else {
        Launch::dev(150)
    };
    let mut w =
        World::start(&world, free_udp(), &launch).unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    w.wait_ready(Duration::from_secs(90))
        .unwrap_or_else(|e| panic!("FAIL: {e}\n{}", w.tail(40)));
    let started = wait_for(Duration::from_secs(30), || {
        w.log().contains("prim started")
            && (!evil || w.log().contains("evil started"))
            && w.log()
                .contains("services executor at resources generation")
    });
    assert!(
        started.is_some(),
        "the fixture did not start on the sim and services executors:\n{}",
        w.tail(80)
    );
    (dir, world, w)
}

/// Runs `vn-mock-client` as session `session` with `commands` (`"<frame>:<command>"`), for `frames` frames.
fn client(w: &World, world: &Path, session: &str, frames: &str, commands: &[&str]) -> String {
    let bin = mock_client_binary().unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    let dev = world.join("run/dev");
    let key = std::fs::read_to_string(dev.join("assets-manifest.pub"))
        .unwrap_or_else(|e| panic!("no run/dev/assets-manifest.pub: {e}"));
    let key_file = dev.join("token.key");
    let ca = dev.join("assets-ca.pem");
    let world_id = w.world_id().unwrap_or(0).to_string();
    let addr = w.addr.to_string();
    let mut args: Vec<String> = [
        "--server",
        &addr,
        "--token-key-file",
        key_file.to_str().unwrap(),
        "--world-id",
        &world_id,
        "--session",
        session,
        "--manifest-key",
        key.trim(),
        "--assets-ca",
        ca.to_str().unwrap(),
        "--scenario",
        "idle",
        "--frames",
        frames,
        "--expect-scripts",
        "1",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    for c in commands {
        args.push("--script-command".into());
        args.push((*c).to_owned());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = probe(&bin, &refs, Duration::from_secs(150));
    eprintln!("vn-mock-client exit {:?}:\n{}", out.code, out.output);
    assert_eq!(out.code, Some(0), "vn-mock-client failed");
    out.output
}

/// The `prim <case> <outcome> <detail>` lines of the log for `case`.
fn outcomes(log: &str, case: &str) -> Vec<String> {
    let needle = format!("prim {case} ");
    log.lines()
        .filter_map(|l| l.find(&needle).map(|i| l[i + needle.len()..].to_owned()))
        .collect()
}

fn one(log: &str, case: &str) -> String {
    let o = outcomes(log, case);
    assert_eq!(o.len(), 1, "{case}: expected one outcome line, got {o:?}");
    o.into_iter().next().unwrap()
}

/// Every security-event record of the world's logs (`logs/security/*.jsonl`).
fn security_records(world: &Path) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(world.join("logs/security")) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "jsonl") {
            for l in std::fs::read_to_string(&p).unwrap_or_default().lines() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(l) {
                    out.push(v);
                }
            }
        }
    }
    out
}

#[test]
#[ignore = "needs the vn, vn-server and vn-mock-client binaries; run with --ignored"]
fn p6_replayed_expired_substituted_and_cross_audience_receipts_are_refused_in_one_process() {
    p6(false);
}

#[test]
#[ignore = "needs the vn, vn-server and vn-mock-client binaries; run with --ignored"]
fn p6_replayed_expired_substituted_and_cross_audience_receipts_are_refused_in_the_child_layout() {
    p6(true);
}

fn p6(children: bool) {
    let (_dir, world, w) = world(children);
    // vn-mock-client runs 60 frames/s: one case per second (the attest cap is 2/s), the expiry case last (its handler
    // sleeps 34 s). The fixture's client sends each case only once its ped exists (events the gateway receives before
    // the avatar is placed are dropped), keeping the 1 s spacing for cases that had to wait.
    let commands = [
        "150:dep valid",
        "210:dep replay",
        "270:dep subst",
        "330:dep cross",
        "390:dep invalid",
        "450:dep expire",
    ];
    let _out = client(&w, &world, "7", "1800", &commands);
    let done = wait_for(Duration::from_secs(60), || {
        w.log().contains("prim p6.expired ")
    });
    let log = w.log();
    let (code, _v, _orphans) = w.stop();
    eprintln!("vn-server exit {code:?}");
    assert!(done.is_some(), "the expiry case never finished:\n{log}");
    for item in ["valid", "replay", "subst", "cross", "invalid", "expire"] {
        assert!(
            log.contains(&format!("prim receipt {item} present")),
            "the gateway minted no receipt for the {item} deposit (P6 minting):\n{log}"
        );
    }
    // The valid receipt is spent once; the vault ran for the attested player.
    assert!(one(&log, "p6.valid").starts_with("ok put:"), "{log}");
    assert!(one(&log, "p6.replay.first").starts_with("ok put:"), "{log}");
    // Replayed, substituted-argument, cross-audience, invalid and expired: refused.
    for case in [
        "p6.replay.again",
        "p6.subst",
        "p6.cross",
        "p6.invalid",
        "p6.expired",
    ] {
        let o = one(&log, case);
        assert!(o.starts_with("refused"), "{case}: {o}");
    }
    // The services node recorded why (vn::security → the world's security log).
    let recs = security_records(&world);
    let rules: Vec<String> = recs
        .iter()
        .filter(|r| {
            r["type"]
                .as_str()
                .is_some_and(|t| t.starts_with("val.attest") || t == "val.idl_reject")
        })
        .filter_map(|r| r["rule"].as_str().map(str::to_owned))
        .collect();
    eprintln!("security rules: {rules:?}");
    for rule in ["P6.bind", "P6.audience", "P6.exp", "ADR-0006.8"] {
        assert!(
            rules.iter().any(|r| r == rule),
            "no security event with rule {rule}: {rules:?}"
        );
    }
    assert!(
        rules
            .iter()
            .any(|r| r.contains("single_use") || r.contains("replay")),
        "no replay security event: {rules:?}"
    );
    // The vault ran exactly twice (valid and the first replay call); nothing refused ever ran.
    let puts = log
        .lines()
        .filter(|l| l.contains("vault put ") && l.contains(" ran for "))
        .count();
    assert_eq!(puts, 2, "{log}");
    assert_eq!(log.matches("other put ran").count(), 0, "{log}");
    // The receipt key set reaches every verifier with strictly increasing versions (B11 monotonic types).
    assert!(
        !log.lines()
            .any(|l| l.contains("bus.version_regression") && l.contains("0x2105")),
        "a receipt key set was sent twice at one version"
    );
}

#[test]
#[ignore = "needs the vn, vn-server and vn-mock-client binaries; run with --ignored"]
fn p6_a_look_alike_event_of_another_resource_cannot_spend_at_its_receipt_method_in_one_process() {
    lookalike(false);
}

#[test]
#[ignore = "needs the vn, vn-server and vn-mock-client binaries; run with --ignored"]
fn p6_a_look_alike_event_of_another_resource_cannot_spend_at_its_receipt_method_in_the_child_layout()
 {
    lookalike(true);
}

/// R0-1 (W6secu-3) end to end: the hostile resource `test-evil` declares, in its own package, a look-alike of
/// `test-prim`'s deposit event attested for `test-prim`'s vault. The gateway signs receipts for it (it is a legal
/// event of `test-evil`), and its sim forwards them to the vault's `receipt=` method, which is open to dependents and
/// whose `receipt-bind` the arguments satisfy. The vault refuses every one (`P6.event`: the receipt's event is not
/// the one `put` names) and never runs. Before R0-1, receipts named no declaring resource and verifiers did not check
/// the event, so these spent.
fn lookalike(children: bool) {
    let (_dir, world, w) = world_with(children, true);
    let _out = client(
        &w,
        &world,
        "9",
        "600",
        &["150:evil steal", "270:evil steal"],
    );
    let done = wait_for(Duration::from_secs(30), || {
        w.log().matches("evil p6.lookalike ").count() >= 2
    });
    let log = w.log();
    let (code, _v, _orphans) = w.stop();
    eprintln!("vn-server exit {code:?}");
    let outcomes: Vec<String> = log
        .lines()
        .filter_map(|l| {
            l.find("evil p6.lookalike ")
                .map(|i| l[i + "evil p6.lookalike ".len()..].to_owned())
        })
        .collect();
    eprintln!(
        "look-alike outcomes: {outcomes:?} (both: {})",
        done.is_some()
    );
    assert!(
        log.contains("evil receipt present"),
        "the gateway signed no receipt for the look-alike (it is a legal event of test-evil):\n{log}"
    );
    assert!(
        !outcomes.is_empty(),
        "the look-alike was never spent:\n{log}"
    );
    assert!(
        outcomes.iter().all(|o| o.starts_with("refused")),
        "a look-alike receipt spent at the vault: {outcomes:?}"
    );
    let ran = log
        .lines()
        .filter(|l| l.contains("vault put ") && l.contains(" ran for "))
        .count();
    assert_eq!(ran, 0, "the vault ran for a look-alike receipt:\n{log}");
    let recs = security_records(&world);
    let rules: Vec<String> = recs
        .iter()
        .filter(|r| {
            r["type"]
                .as_str()
                .is_some_and(|t| t.starts_with("val.attest"))
        })
        .filter_map(|r| r["rule"].as_str().map(str::to_owned))
        .collect();
    eprintln!("security rules: {rules:?}");
    assert!(
        rules.iter().any(|r| r == "P6.event"),
        "no security event with rule P6.event: {rules:?}"
    );
}

#[test]
#[ignore = "needs the vn, vn-server and vn-mock-client binaries; run with --ignored"]
fn p4_fenced_calls_are_admitted_only_for_the_live_epoch_in_one_process() {
    p4(false);
}

#[test]
#[ignore = "needs the vn, vn-server and vn-mock-client binaries; run with --ignored"]
fn p4_fenced_calls_are_admitted_only_for_the_live_epoch_in_the_child_layout() {
    p4(true);
}

fn p4(children: bool) {
    let (_dir, world, w) = world(children);
    // Requested at frame 30 (0.5 s), always before the avatar exists (placement takes >= 1.4 s): the fixture's
    // client holds the event until its ped is there, so every run also proves that guard (an event the gateway
    // received earlier would be dropped, `inputs_rejected`, and the case would never start; Q2-regress, wave 5).
    let _out = client(&w, &world, "8", "600", &["30:case 1"]);
    let done = wait_for(Duration::from_secs(30), || {
        w.log().contains("prim p4.split.new ") || w.log().contains("prim p4.reacquire refused")
    });
    let log = w.log();
    let (code, _v, _orphans) = w.stop();
    eprintln!("vn-server exit {code:?}");
    assert!(done.is_some(), "the P4 case never finished:\n{log}");
    assert_eq!(outcomes(&log, "p4.acquire").len(), 1, "{log}");
    assert!(one(&log, "p4.acquire").starts_with("ok"), "{log}");
    assert!(
        one(&log, "p4.fenced").starts_with("ok collected:1"),
        "{log}"
    );
    for case in ["p4.forged", "p4.unfenced", "p4.released", "p4.split.old"] {
        let o = one(&log, case);
        assert!(o.starts_with("refused"), "{case}: {o}");
    }
    assert!(one(&log, "p4.reacquire").starts_with("ok"), "{log}");
    // Of the old and the new epoch, exactly one fenced collect succeeds: the new one.
    assert!(
        one(&log, "p4.split.new").starts_with("ok collected:2"),
        "{log}"
    );
    assert_eq!(log.matches("vault collect ").count(), 2, "{log}");
}

#[test]
#[ignore = "BLOCKED: M2 has one Space; run with --ignored to list it"]
fn p4_split_holder_across_two_spaces_exactly_one_fenced_operation_succeeds() {
    blocked(
        "P4 split holder across two Spaces, end to end",
        "a Space move of a holder component (the M4 placer calls CmBus::placer_moved; M2 has the base Space only). \
         The fenced admission path itself runs end to end in p4_fenced_calls_are_admitted_only_for_the_live_epoch_*. \
         Crate level: vn-services --test p4_fenced_leases, vn-egress --test fenced_owner_backend",
    );
}

#[test]
#[ignore = "BLOCKED: a stale copy needs a Space move; run with --ignored to list it"]
fn p4_a_stale_entity_copy_never_acts() {
    blocked(
        "P4 stale copy, end to end",
        "a lease whose active Space differs from a recovered copy's Space (no Space moves before the M4 placer). \
         vn-server re-checks every recovered copy (Executor::arrive_recovered: Stale despawns, Unavailable keeps it \
         unverified). Crate level: vn-services --test p4_recovered_copy",
    );
}

#[test]
#[ignore = "BLOCKED: needs an edge restart with a rebinding client; run with --ignored to list it"]
fn p6_a_foreign_gateway_receipt_is_refused() {
    blocked(
        "P6 foreign-gateway receipt, end to end",
        "a receipt minted by the session's previous gateway, presented after the client rebound to a restarted edge \
         (vn-mock-client does not rebind). Crate level: vn-receipt --test p6_receipts, vn-services --test \
         script_services",
    );
}

#[test]
#[ignore = "BLOCKED: KV is not hosted by vn-server; run with --ignored to list it"]
fn p9_a_hostile_resource_keeps_checkpoint_and_other_resource_p99_in_budget() {
    blocked(
        "P9 hostile resource, end to end",
        "vn-kv hosted in the store with a FenceAdmission over the lease authority and a vn:kv host in the sim \
         executors. Crate level: vn-kv --test fairness",
    );
}
