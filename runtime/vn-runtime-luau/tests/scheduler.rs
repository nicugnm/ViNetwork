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
        vn.on("resource.start", function() vn.wait() print("tick") end)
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
        local id
        vn.timers.after(50, function() print("once") end)
        id = vn.timers.tick(10, function()
            n += 1
            print("tick " .. n)
            if n == 3 then vn.timers.cancel(id) end
        end)
        local dropped = vn.timers.after(10, function() print("cancelled timer fired") end)
        vn.timers.cancel(dropped)
        local ok, e = pcall(vn.timers.tick, 1000, function() end)
        assert(not ok and e.class == "ValidationError")
        "#,
    )
    .unwrap();
    for _ in 0..10 {
        h.step(100 * MS);
    }
    assert_eq!(h.infos("t"), ["once", "tick 1", "tick 2", "tick 3"]);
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
        vn.timers.on("heal", function(entity, payload) print("heal " .. entity .. " " .. payload) end)
        vn.timers.every(5, 100, "heal", "p1")
        local ok, e = pcall(vn.timers.every, 5, 100, "bad name!", "")
        assert(not ok and e.class == "ValidationError")
        local ok2, e2 = pcall(vn.timers.every, 5, 100, "big", string.rep("x", 257))
        assert(not ok2 and e2.class == "ValidationError", "payload is <= 256 B")
        "#,
    )
    .unwrap();
    h.assert_clean();
    h.step(100 * MS);
    h.step(100 * MS);
    assert_eq!(h.infos("e"), ["heal 5 p1", "heal 5 p1"]);
    // They migrate with the entity (handoff): taken out here, the next executor gets them.
    let migrated = h
        .exec
        .take_entity_timers(vn_types::EntityId::new(5).unwrap());
    assert_eq!(migrated.len(), 1);
    h.step(200 * MS);
    assert_eq!(h.infos("e").len(), 2);
}

#[test]
fn spawn_runs_until_the_first_wait() {
    let h = harness();
    h.load(
        "s",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.on("resource.start", function()
            vn.spawn(function(x) print("spawned " .. x) vn.sleep(10) print("spawned done") end, "arg")
            print("after spawn")
        end)
        "#,
    )
    .unwrap();
    assert_eq!(h.infos("s"), ["spawned arg", "after spawn"]);
    h.step(20 * MS);
    assert_eq!(h.infos("s"), ["spawned arg", "after spawn", "spawned done"]);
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
            local w = vn.kv.set("greeting", "hello")
            print("set v" .. w.version)
            assert(vn.callId() == id, "the CallId is stable across awaits")
            local r = vn.kv.get("greeting")
            print("get " .. r.value .. " v" .. r.version)
            local ok, e = pcall(vn.kv.set, "greeting", "x", { ifVersion = 7 })
            print("cas " .. tostring(ok) .. " " .. e.class)
            local ok2, e2 = pcall(vn.kv.get, string.rep("k", 300))
            print("long " .. tostring(ok2) .. " " .. e2.class)
            local page = vn.kv.list("gree", { limit = 10 })
            print("list " .. #page.keys .. " " .. page.keys[1])
            local ok3, e3 = pcall(vn.kv.get, "x", "other-resource")
            print("foreign " .. tostring(ok3) .. " " .. e3.class)
        end)
        "#,
    )
    .unwrap();
    for _ in 0..6 {
        h.step(MS);
    }
    assert_eq!(
        h.infos("k"),
        [
            "set v1",
            "get hello v1",
            "cas false ConflictError",
            "long false ValidationError",
            "list 1 greeting",
            "foreign false CapabilityError",
        ]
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
            local r = vn.kv.set("a", "1")
            print("a v" .. r.version)
            local ok, e = pcall(vn.kv.set, "b", "2")
            print("b " .. tostring(ok) .. " " .. e.class)
        end)
        "#,
    )
    .unwrap();
    h.step(MS);
    assert!(h.infos("k").is_empty(), "the task waits for the store");
    h.fakes.kv.deferred.release();
    h.step(MS);
    assert_eq!(h.infos("k"), ["a v1"]);
    // The second write is never acknowledged: the SR5 deadline wakes the task with TimeoutError.
    h.step(Duration::from_secs(19));
    assert_eq!(h.infos("k"), ["a v1"]);
    h.step(Duration::from_secs(2));
    assert_eq!(h.infos("k"), ["a v1", "b false TimeoutError"]);
    // A late completion is dropped (orphan), never resumes anything.
    h.fakes.kv.deferred.release();
    h.step(MS);
    assert_eq!(h.exec.scheduler_counters().orphan_completions, 1);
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
        vn.exports.provide("slow", function() vn.sleep(10) return 1 end, { "dependents" })
        vn.exports.provide("fast", function(args, caller) return { sum = args.a + args.b, caller = caller } end,
            { "dependents" })
        "#,
    )
    .unwrap();
    h.load(
        "y",
        "[dependencies]\nx = \"^1\"\n",
        r#"
        local vn = require("@vn/sim")
        local x = require("@gen/x")
        local r = x.fast({ a = 2, b = 3 })
        print("fast " .. r.sum .. " from " .. r.caller)
        local ok, e = pcall(x.slow, {})
        print("slow " .. tostring(ok) .. " " .. e.class)
        local ok2, e2 = pcall(x.missing, {})
        print("missing " .. tostring(ok2) .. " " .. e2.class)
        "#,
    )
    .unwrap();
    assert_eq!(
        h.infos("y"),
        [
            "fast 5 from y",
            "slow false ScriptError",
            "missing false NotFoundError"
        ]
    );
}
