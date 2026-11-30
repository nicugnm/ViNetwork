// SPDX-License-Identifier: MIT OR Apache-2.0
//! Scheduler, coroutines, timers and awaited host calls (ADR-0004 SR5, SR7, SR10) on the virtual clock.

mod common;

use core::time::Duration;

use common::*;
use vn_runtime_core::fakes::CompletionMode;

const MS: Duration = Duration::from_millis(1);

#[test]
fn sleeps_resume_in_time_order() {
    let h = harness();
    h.load(
        "s",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.on("resource.start", function() vn.sleep(300) print("c") end)
        vn.on("resource.start", function() vn.sleep(100) print("a") end)
        vn.on("resource.start", function() vn.sleep(200) print("b") end)
        vn.on("resource.start", function() vn.sleep(0) print("tick") end)
        "#,
    )
    .unwrap();
    assert!(h.infos("s").is_empty());
    h.step(50 * MS);
    assert_eq!(h.infos("s"), ["tick"]);
    h.step(60 * MS);
    assert_eq!(h.infos("s"), ["tick", "a"]);
    h.step(100 * MS);
    assert_eq!(h.infos("s"), ["tick", "a", "b"]);
    h.step(100 * MS);
    assert_eq!(h.infos("s"), ["tick", "a", "b", "c"]);
    h.assert_clean();
}

#[test]
fn sleeps_are_relative_to_the_current_clock() {
    let h = harness();
    h.clock.advance(Duration::from_secs(1000));
    h.load(
        "s",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.on("resource.start", function() vn.sleep(100) print("woke") end)
        "#,
    )
    .unwrap();
    h.step(50 * MS);
    assert!(
        h.infos("s").is_empty(),
        "a sleep armed late must not fire early"
    );
    h.step(60 * MS);
    assert_eq!(h.infos("s"), ["woke"]);
}

#[test]
fn timers_after_tick_and_cancel() {
    let h = harness();
    h.load(
        "t",
        "",
        r#"
        local vn = require("@vn/sim")
        local n = 0
        local sub
        vn.timers.after(50, function() print("once") end)
        sub = vn.timers.tick(10, function(tick)
            n += 1
            print("tick " .. n .. " " .. type(tick))
            if n == 3 then sub:cancel() end
        end)
        local dropped = vn.timers.after(10, function() print("cancelled timer fired") end)
        dropped:cancel()
        dropped:close()
        local ok, e = pcall(vn.timers.tick, 1000, function() end)
        assert(not ok and e.error == "validation", "hz is an IDL u8")
        local ok2, e2 = pcall(vn.timers.tick, 0, function() end)
        assert(not ok2 and e2.error == "validation")
        local ok3, e3 = pcall(vn.timers.every, 0, function() end)
        assert(not ok3 and e3.error == "validation")
        local every = 0
        local evsub
        evsub = vn.timers.every(200, function() every += 1 if every == 2 then evsub:close() end print("every " .. every) end)
        "#,
    )
    .unwrap();
    for _ in 0..10 {
        h.step(100 * MS);
    }
    assert_eq!(
        h.infos("t"),
        [
            "once",
            "tick 1 number",
            // due at the same 200 ms: the timer armed first fires first
            "every 1",
            "tick 2 number",
            "tick 3 number",
            "every 2"
        ]
    );
    h.assert_clean();
}

#[test]
fn entity_timers_fire_by_name_with_payload() {
    let h = harness();
    h.load(
        "e",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.timers.onFired("heal", function(entity, payload) print("heal " .. entity .. " " .. buffer.tostring(payload)) end)
        vn.timers.arm(5, "heal", 100, true, "p1")
        vn.timers.onFired("once", function(entity) print("once " .. entity) end)
        vn.timers.arm(6, "once", 100, false, "")
        local ok, e = pcall(vn.timers.arm, 5, "bad name!", 100, true, "")
        assert(not ok and e.error == "validation", tostring(e))
        local ok2, e2 = pcall(vn.timers.arm, 5, "big", 100, true, string.rep("x", 257))
        assert(not ok2 and e2.error == "validation", "payload is <= 256 B")
        assert(vn.timers.disarm(9, "nothing") == false)
        "#,
    )
    .unwrap();
    h.assert_clean();
    h.step(100 * MS);
    h.step(100 * MS);
    assert_eq!(h.infos("e"), ["heal 5 p1", "once 6", "heal 5 p1"]);
    // They migrate with the entity (handoff): taken out here, the next executor gets them.
    let migrated = h
        .exec
        .take_entity_timers(vn_types::EntityId::new(5).unwrap());
    assert_eq!(migrated.len(), 1);
    assert!(migrated[0].repeat);
    h.step(200 * MS);
    assert_eq!(h.infos("e").len(), 3);
}

#[test]
fn handlers_of_one_delivery_run_as_independent_tasks() {
    let h = harness();
    h.load(
        "s",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.on("resource.start", function()
            print("first starts")
            vn.sleep(10)
            print("first done")
        end)
        vn.on("resource.start", function() print("second runs while the first waits") end)
        "#,
    )
    .unwrap();
    assert_eq!(
        h.infos("s"),
        ["first starts", "second runs while the first waits"]
    );
    h.step(20 * MS);
    assert_eq!(
        h.infos("s"),
        [
            "first starts",
            "second runs while the first waits",
            "first done"
        ]
    );
}

const KV: &str = "[capabilities]\nrequest = [\"kv\"]\n";

#[test]
fn awaited_kv_calls_round_trip() {
    let h = harness();
    h.load(
        "k",
        KV,
        r#"
        local vn = require("@vn/sim")
        vn.on("resource.start", function()
            local id = vn.callId()
            local v = vn.kv.set("greeting", "hello")
            print("set v" .. v)
            assert(vn.callId() == id, "the CallId is stable across awaits")
            local r = vn.kv.get("greeting")
            print("get " .. buffer.tostring(r.value) .. " v" .. r.version)
            local ok, e = pcall(vn.kv.set, "greeting", "x", { ifVersion = 7 })
            print("cas " .. tostring(ok) .. " " .. vn.kind(e) .. " " .. e.error.val)
            local ok2, e2 = pcall(vn.kv.get, string.rep("k", 300))
            print("long " .. tostring(ok2) .. " " .. e2.error)
            local page = vn.kv.list("gree", { limit = 10 })
            print("list " .. #page.keys .. " " .. page.keys[1])
            local ok3, e3 = pcall(vn.kv.get, "x", { of = "other-resource" })
            print("foreign " .. tostring(ok3) .. " " .. vn.kind(e3))
            local ok4, e4 = pcall(vn.kv.list, "", { limit = 5000 })
            print("limit " .. e4.error)
        end)
        "#,
    )
    .unwrap();
    for _ in 0..8 {
        h.step(MS);
    }
    assert_eq!(
        h.infos("k"),
        [
            "set v1",
            "get hello v1",
            "cas false conflict 1",
            "long false validation",
            "list 1 greeting",
            "foreign false not-permitted",
            "limit validation",
        ],
        "{:#?}",
        h.logs()
    );
    assert_eq!(
        h.fakes.kv.peek(&rid("k"), "greeting").as_deref(),
        Some(&b"hello"[..])
    );
    h.assert_clean();
}

#[test]
fn deferred_completions_and_the_20_s_deadline() {
    let h = harness();
    *h.fakes.kv.mode.borrow_mut() = CompletionMode::Deferred;
    h.load(
        "k",
        KV,
        r#"
        local vn = require("@vn/sim")
        vn.on("resource.start", function()
            local v = vn.kv.set("a", "1")
            print("a v" .. v)
            local ok, e = pcall(vn.kv.set, "b", "2")
            print("b " .. tostring(ok) .. " " .. e.error)
        end)
        "#,
    )
    .unwrap();
    h.step(MS);
    assert!(h.infos("k").is_empty(), "the task waits for the store");
    h.fakes.kv.deferred.release();
    h.step(MS);
    assert_eq!(h.infos("k"), ["a v1"]);
    // The second write is never acknowledged: the SR5 deadline wakes the task with a timeout.
    h.step(Duration::from_secs(19));
    assert_eq!(h.infos("k"), ["a v1"]);
    assert_eq!(h.exec.calls_in_flight(), 1);
    h.step(Duration::from_secs(2));
    assert_eq!(h.infos("k"), ["a v1", "b false timeout"]);
    assert_eq!(
        h.exec.calls_in_flight(),
        0,
        "the timed-out host future is cancelled"
    );
    // A late completion goes nowhere, never resumes anything.
    h.fakes.kv.deferred.release();
    h.step(MS);
    assert_eq!(h.infos("k"), ["a v1", "b false timeout"]);
    assert_eq!(h.exec.scheduler_counters().timeouts, 1);
}

#[test]
fn exports_are_synchronous_by_value_calls() {
    let h = harness();
    h.load(
        "x",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.exports.provide("slow", function() vn.sleep(10) return { ok = true, value = "1" } end)
        vn.exports.provide("fast", function(caller, args)
            return { ok = true, value = buffer.tostring(args) .. " from " .. caller }
        end)
        "#,
    )
    .unwrap();
    h.load(
        "y",
        "[dependencies]\nx = \"^1\"\n",
        r#"
        local vn = require("@vn/sim")
        print("fast " .. buffer.tostring(vn.exports.invoke("x", "fast", "2+3")))
        local ok, e = pcall(vn.exports.invoke, "x", "slow", "")
        print("slow " .. tostring(ok) .. " " .. vn.kind(e))
        local ok2, e2 = pcall(vn.exports.invoke, "x", "missing", "")
        print("missing " .. tostring(ok2) .. " " .. vn.kind(e2))
        "#,
    )
    .unwrap();
    assert_eq!(
        h.infos("y"),
        [
            "fast 2+3 from y",
            "slow false other",
            "missing false not-permitted"
        ],
        "{:#?}",
        h.logs()
    );
}
