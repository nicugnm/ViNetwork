// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot-reload state rules (contracts §5.6, ADR-0004 §c.3, §j): compile first, `beforeReload` ≤ 64 KB, fresh VM,
//! batched `entity.arrived{reload}`, held events ≤ 500 ms, entity timers kept, VM-local state and timers dropped,
//! capability escalations refused in production.

mod common;

use core::time::Duration;
use std::collections::BTreeSet;

use common::*;
use vn_runtime_core::bundle::Bundle;
use vn_runtime_core::capability::{Approval, Capability};
use vn_runtime_core::executor::{EntryContext, LoadError};
use vn_runtime_core::schema::{Direction, EventSchema, Field, FieldType, RecordSchema};
use vn_runtime_core::side::{Profile, VmUnit};
use vn_runtime_core::value::Value;
use vn_types::{EntityId, PlayerId};

fn buy_event() -> EventSchema {
    EventSchema::new(
        "shop/types.buy",
        Direction::ClientToSim,
        10,
        20,
        256,
        RecordSchema::new(
            "buy",
            vec![Field::new("item", FieldType::String { max_len: 32 })],
        ),
    )
    .unwrap()
}

const V1: &str = r#"
    local vn = require("@vn/sim")
    local Buy = { id = "shop/types.buy" }
    local count = 0
    vn.net.on(Buy, function(player, msg) count += 1 print("v1 buy " .. msg.item .. " by " .. player) end)
    vn.on("resource.beforeReload", function() return tostring(count) end)
    vn.timers.after(100, function() print("v1 local timer") end)
    vn.timers.onFired("beat", function(e) print("v1 beat " .. e) end)
    vn.timers.arm(7, "beat", 200, true, "")
"#;

const V2: &str = r#"
    local vn = require("@vn/sim")
    vn.on("resource.start", function(info)
        local s = vn.lifecycle.reloadState()
        print("v2 start " .. tostring(info.reloaded) .. " " .. tostring(s and buffer.tostring(s)))
    end)
    vn.on("entity.arrived", function(ev) print("v2 arrived " .. ev.entity .. " " .. ev.reason) end)
    vn.net.on({ id = "shop/types.buy" }, function(player, msg) print("v2 buy " .. msg.item .. " by " .. player) end)
    vn.timers.onFired("beat", function(e) print("v2 beat " .. e) end)
"#;

fn buy(h: &Harness, item: &str) {
    h.exec
        .deliver_client_event(
            PlayerId::new(3).unwrap(),
            &rid("shop"),
            "shop/types.buy",
            Value::record([("item", Value::str(item))]),
            EntryContext::default(),
        )
        .unwrap();
}

fn load_v1(h: &Harness) {
    h.exec
        .load(request_with_events(
            manifest("shop", "sim", ""),
            &[("main.luau", V1)],
            vec![buy_event()],
        ))
        .unwrap();
}

fn reload(h: &Harness, src: &str) -> Result<vn_runtime_core::executor::ReloadReport, LoadError> {
    h.exec.reload(
        &rid("shop"),
        manifest("shop", "sim", ""),
        Bundle::new([("main.luau", src)]).unwrap(),
        vec![buy_event()],
    )
}

#[test]
fn reload_carries_state_drops_the_heap_and_keeps_entity_timers() {
    let h = harness();
    h.fakes
        .entities
        .set(&rid("shop"), vec![EntityId::new(7).unwrap()]);
    load_v1(&h);
    buy(&h, "apple");
    buy(&h, "pear");
    let g1 = h.exec.generation(&rid("shop"), &VmUnit::Sim).unwrap();
    let report = reload(&h, V2).unwrap();
    assert!(report.state_carried);
    assert_eq!(report.arrived, 1);
    assert_ne!(h.exec.generation(&rid("shop"), &VmUnit::Sim).unwrap(), g1);
    buy(&h, "plum");
    h.step(Duration::from_millis(250));
    assert_eq!(
        h.infos("shop"),
        [
            "v1 buy apple by 3",
            "v1 buy pear by 3",
            "v2 start true 2",
            "v2 arrived 7 reload",
            "v2 buy plum by 3",
            "v2 beat 7",
        ],
        "the v1 VM-local timer is gone, the entity timer fires into v2"
    );
    h.assert_clean();
}

#[test]
fn a_failed_compile_keeps_the_running_version() {
    let h = harness();
    load_v1(&h);
    let g1 = h.exec.generation(&rid("shop"), &VmUnit::Sim).unwrap();
    let err = reload(&h, "local = broken").unwrap_err();
    assert!(matches!(err, LoadError::Vm(..)), "{err}");
    assert_eq!(h.exec.generation(&rid("shop"), &VmUnit::Sim).unwrap(), g1);
    buy(&h, "fig");
    assert_eq!(h.infos("shop"), ["v1 buy fig by 3"]);
}

#[test]
fn events_are_held_during_a_switch_and_old_ones_dropped() {
    let h = harness();
    load_v1(&h);
    h.exec.hold_events(&rid("shop"));
    buy(&h, "old");
    h.clock.advance(Duration::from_millis(600));
    buy(&h, "new");
    assert!(h.infos("shop").is_empty(), "held, not delivered to v1");
    let report = reload(&h, V2).unwrap();
    assert_eq!(report.delivered, 1);
    assert_eq!(report.dropped, 1, "events older than 500 ms are dropped");
    assert_eq!(h.infos("shop"), ["v2 start true 0", "v2 buy new by 3"]);
}

#[test]
fn oversized_before_reload_state_is_not_carried() {
    let h = harness();
    h.load(
        "shop",
        "",
        "local vn = require('@vn/sim') vn.on('resource.beforeReload', function() return string.rep('x', 70000) end)",
    )
    .unwrap();
    let report = h
        .exec
        .reload(
            &rid("shop"),
            manifest("shop", "sim", ""),
            Bundle::new([(
                "main.luau",
                "print(tostring(require('@vn/sim').lifecycle.reloadState()))",
            )])
            .unwrap(),
            vec![],
        )
        .unwrap();
    assert!(!report.state_carried, "beforeReload returns <= 64 KB");
    assert_eq!(h.infos("shop"), ["nil"]);
}

#[test]
fn production_refuses_capability_escalation_on_reload() {
    let h = harness_with(
        Opts {
            profile: Profile::Production,
            ..Opts::default()
        },
        None,
    );
    let mut req = request(
        manifest("shop", "sim", "[capabilities]\nrequest = [\"kv\"]\n"),
        &[("main.luau", "print('v1')")],
    );
    req.approval = Approval {
        capabilities: BTreeSet::from([Capability::Kv]),
        ..Approval::default()
    };
    h.exec.load(req).unwrap();
    let err = h
        .exec
        .reload(
            &rid("shop"),
            manifest(
                "shop",
                "sim",
                "[capabilities]\nrequest = [\"kv\", \"leases\"]\n",
            ),
            Bundle::new([("main.luau", "print('v2')")]).unwrap(),
            vec![],
        )
        .unwrap_err();
    assert!(matches!(err, LoadError::Reload(..)), "{err}");
    assert_eq!(h.infos("shop"), ["v1"]);
}
