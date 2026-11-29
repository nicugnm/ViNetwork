// SPDX-License-Identifier: MIT OR Apache-2.0
//! The VM fault rule (contracts A6, ADR-0004 SR11 M2 gate): a host function panics under Luau; assert the restart,
//! the `entity.arrived{reason = "recovered"}` events, a vanished module sentinel, untouched untainted VMs, entity
//! timers that survive, and suspension on repeats.

mod common;

use core::time::Duration;
use std::rc::Rc;

use common::*;
use vn_runtime_core::error::VnError;
use vn_runtime_core::events::HookName;
use vn_runtime_core::executor::EntryContext;
use vn_runtime_core::host::{CallerContext, ClusterHost, Completer, Hosts, KvHost, KvOp};
use vn_runtime_core::side::VmUnit;
use vn_runtime_core::value::Value;
use vn_types::EntityId;

struct PanicKv;
impl KvHost for PanicKv {
    fn kv(&self, _ctx: &CallerContext, _op: KvOp, _done: Completer) {
        panic!("injected host fault (kv)");
    }
}

struct PanicCluster;
impl ClusterHost for PanicCluster {
    fn publish(&self, _ctx: &CallerContext, _topic: &str, _payload: &Value) -> Result<(), VnError> {
        panic!("injected host fault (cluster)");
    }
}

fn faulty() -> Harness {
    let base = harness();
    let hosts = Hosts {
        kv: Some(Rc::new(PanicKv)),
        cluster: Some(Rc::new(PanicCluster)),
        net: Some(base.fakes.net.clone()),
        ..Hosts::default()
    };
    harness_with(Opts::default(), Some(hosts))
}

const VICTIM: &str = r#"
    local vn = require("@vn/sim")
    local starts = 0            -- the module sentinel: a fresh heap starts at 0 again
    print("loaded")
    vn.on("resource.start", function() starts += 1 print("starts " .. starts) end)
    vn.on("entity.arrived", function(p) print("arrived " .. p.entity .. " " .. p.reason) end)
    vn.timers.on("beat", function(e) print("beat " .. e .. " after " .. starts) end)
    vn.on("player.joined", function()
        vn.timers.every(11, 100, "beat", "")
        vn.kv.get("x")
    end)
    vn.exports.provide("boom", function() vn.cluster.publish("t", {}) return 1 end, { "dependents" })
"#;

const BYSTANDER: &str = r#"
    local vn = require("@vn/sim")
    local seen = 0
    vn.on("player.joined", function() seen += 1 print("bystander " .. seen) end)
    vn.on("player.left", function()
        local ok, e = pcall(function() return require("@gen/victim").boom({}) end)
        print("called boom " .. tostring(ok))
    end)
"#;

fn generation(h: &Harness, r: &str) -> u64 {
    h.exec.generation(&rid(r), &VmUnit::Sim).unwrap()
}

#[test]
fn a_host_panic_taints_and_restarts_only_the_vms_of_the_entry() {
    let h = faulty();
    h.fakes.entities.set(
        &rid("victim"),
        vec![EntityId::new(11).unwrap(), EntityId::new(12).unwrap()],
    );
    h.load("victim", "[capabilities]\nrequest = [\"kv\"]\n", VICTIM)
        .unwrap();
    h.load("bystander", "[dependencies]\nvictim = \"^1\"\n", BYSTANDER)
        .unwrap();
    let (v0, b0) = (generation(&h, "victim"), generation(&h, "bystander"));
    assert_eq!(h.infos("victim"), ["loaded", "starts 1"]);

    h.exec
        .dispatch_hook(HookName::PlayerJoined, Value::Nil, EntryContext::default());

    let restarts = h.exec.restarts();
    assert_eq!(restarts.len(), 1, "{restarts:?}");
    assert_eq!(restarts[0].resource, rid("victim"));
    assert_eq!(restarts[0].recovered, 2);
    assert!(!restarts[0].suspended);
    assert_ne!(generation(&h, "victim"), v0, "a fresh VM generation");
    assert_eq!(
        generation(&h, "bystander"),
        b0,
        "untainted VMs are untouched"
    );
    // Fresh heap (the sentinel restarted at 1), then the recovered arrivals.
    assert_eq!(
        h.infos("victim"),
        [
            "loaded",
            "starts 1",
            "loaded",
            "starts 1",
            "arrived 11 recovered",
            "arrived 12 recovered"
        ]
    );
    assert_eq!(h.infos("bystander"), ["bystander 1"]);
    // Entity timers are entity state: armed by the old VM, they fire into the new one.
    h.step(Duration::from_millis(100));
    assert!(
        h.infos("victim").contains(&"beat 11 after 1".to_owned()),
        "{:#?}",
        h.logs()
    );
    // The bystander keeps its state.
    h.exec
        .dispatch_hook(HookName::PlayerJoined, Value::Nil, EntryContext::default());
    assert!(h.infos("bystander").contains(&"bystander 2".to_owned()));
}

#[test]
fn a_fault_in_a_nested_export_restarts_caller_and_callee() {
    let h = faulty();
    h.load("victim", "[capabilities]\nrequest = [\"kv\"]\n", VICTIM)
        .unwrap();
    h.load("bystander", "[dependencies]\nvictim = \"^1\"\n", BYSTANDER)
        .unwrap();
    let (v0, b0) = (generation(&h, "victim"), generation(&h, "bystander"));
    h.exec
        .dispatch_hook(HookName::PlayerLeft, Value::Nil, EntryContext::default());
    let restarted: Vec<String> = h
        .exec
        .restarts()
        .iter()
        .map(|r| r.resource.to_string())
        .collect();
    assert!(
        restarted.contains(&"victim".to_owned()) && restarted.contains(&"bystander".to_owned()),
        "{restarted:?}"
    );
    assert_ne!(generation(&h, "victim"), v0);
    assert_ne!(
        generation(&h, "bystander"),
        b0,
        "every VM that ran in the faulted entry is replaced"
    );
}

#[test]
fn a_faulted_scope_restarts_every_vm_that_ran_in_it() {
    let h = harness();
    h.load(
        "a",
        "",
        "local vn = require('@vn/sim') vn.on('player.joined', function() end)",
    )
    .unwrap();
    h.load(
        "b",
        "",
        "local vn = require('@vn/sim') vn.on('player.joined', function() end)",
    )
    .unwrap();
    h.load("c", "", "local vn = require('@vn/sim')").unwrap();
    let before = (generation(&h, "a"), generation(&h, "b"));
    h.exec.begin_scope();
    h.exec
        .dispatch_hook(HookName::PlayerJoined, Value::Nil, EntryContext::default());
    // The Cell tick itself faulted (outside any VM): every VM that ran in the scope is replaced.
    let reports = h.exec.end_scope(true);
    assert_eq!(
        reports.len(),
        3,
        "a, b and c all ran player.joined dispatch: {reports:?}"
    );
    assert_ne!((generation(&h, "a"), generation(&h, "b")), before);
    // A clean scope restarts nothing.
    h.exec.begin_scope();
    h.exec
        .dispatch_hook(HookName::PlayerJoined, Value::Nil, EntryContext::default());
    assert!(h.exec.end_scope(false).is_empty());
}

#[test]
fn repeated_faults_suspend_the_resource() {
    let h = faulty();
    h.load("victim", "[capabilities]\nrequest = [\"kv\"]\n", VICTIM)
        .unwrap();
    for _ in 0..3 {
        h.exec
            .dispatch_hook(HookName::PlayerJoined, Value::Nil, EntryContext::default());
    }
    assert!(
        h.exec.is_suspended(&rid("victim")),
        "3 restarts in 60 s suspend"
    );
    assert!(h.exec.restarts().last().unwrap().suspended);
    // Lifting the suspension starts a fresh VM.
    h.exec.resume(&rid("victim")).unwrap();
    assert!(!h.exec.is_suspended(&rid("victim")));
}
