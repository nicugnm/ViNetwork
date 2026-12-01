// SPDX-License-Identifier: MIT OR Apache-2.0
//! CPU and memory budget enforcement (contracts §5.10, ADR-0004 §h): interrupt-based kills that `pcall` cannot
//! swallow, the 3-kills-in-60-s suspension, allocator memory limits, monitor counters.

mod common;

use core::time::Duration;
use std::time::Instant;

use common::*;
use vn_runtime_core::events::HookName;
use vn_runtime_core::executor::EntryContext;
use vn_runtime_core::value::Value;

fn counters(h: &Harness, r: &str) -> vn_runtime_core::monitor::ResourceCounters {
    h.exec
        .monitor()
        .into_iter()
        .find(|row| row.resource.as_str() == r)
        .map(|row| row.counters)
        .unwrap_or_default()
}

fn join(h: &Harness) {
    h.exec
        .dispatch_hook(HookName::PlayerJoined, Value::Nil, EntryContext::default());
}

const LIGHT: &str = "[budget]\nclass = \"light\"\n";

const SPINNER: &str = r#"
    local vn = require("@vn/sim")
    local mode = 0
    vn.on("player.joined", function()
        mode += 1
        if mode == 1 then
            while true do end
        elseif mode == 2 then
            -- pcall cannot swallow a kill: every later interrupt fails again.
            while true do pcall(function() while true do end end) end
        elseif mode == 3 then
            while true do xpcall(function() while true do end end, function() while true do end end) end
        else
            print("alive")
        end
    end)
    vn.on("player.left", function() print("left") end)
"#;

/// A kill drops the entry's task, so the rest of that handler never runs; the resource's log says so (Q2-regress,
/// wave 5: handler output lost to kills left no trace in the server log, the kill was only counted).
#[test]
fn a_kill_is_reported_in_the_resource_log() {
    let h = harness();
    h.load("spin", LIGHT, SPINNER).unwrap();
    join(&h);
    assert_eq!(counters(&h, "spin").kills, 1);
    let warned: Vec<String> = h
        .exec
        .logs()
        .into_iter()
        .filter(|(r, l, m)| {
            r.as_str() == "spin"
                && *l == vn_runtime_core::executor::LogLevel::Warn
                && m.starts_with("budget: an entry was killed")
        })
        .map(|(_, _, m)| m)
        .collect();
    assert_eq!(warned.len(), 1, "{:#?}", h.logs());
    assert!(
        warned[0].contains("the rest of that handler did not run"),
        "{warned:?}"
    );
    assert!(
        h.errors().is_empty(),
        "a kill is a warning: {:#?}",
        h.errors()
    );
}

#[test]
fn infinite_loops_are_killed_deterministically_and_repeats_suspend() {
    let h = harness();
    h.load("spin", LIGHT, SPINNER).unwrap();
    join(&h);
    assert_eq!(counters(&h, "spin").kills, 1);
    // The VM survives a kill (it is not tainted): other handlers still run.
    h.exec
        .dispatch_hook(HookName::PlayerLeft, Value::Nil, EntryContext::default());
    assert!(
        h.infos("spin").contains(&"left".to_owned()),
        "{:#?}",
        h.logs()
    );
    join(&h);
    assert_eq!(counters(&h, "spin").kills, 2);
    assert!(!h.exec.is_suspended(&rid("spin")));
    join(&h);
    assert_eq!(counters(&h, "spin").kills, 3);
    assert!(
        h.exec.is_suspended(&rid("spin")),
        "3 kills in 60 s suspend the resource"
    );
    join(&h);
    assert!(
        !h.infos("spin").contains(&"alive".to_owned()),
        "suspended resources run nothing"
    );
}

#[test]
fn kill_cpu_is_accounted_in_fuel_units() {
    let h = harness();
    h.load("spin", LIGHT, SPINNER).unwrap();
    join(&h);
    let c = counters(&h, "spin");
    // Light sim class: per-entry deadline min(4 x 0.25 ms, 8 ms) = 1 ms, i.e. 10,000 checks of 100 ns.
    assert!(c.cpu_peak_entry >= Duration::from_millis(1), "{c:?}");
    assert!(c.cpu_peak_entry < Duration::from_millis(2), "{c:?}");
}

#[test]
fn the_real_watchdog_kills_without_fuel() {
    let h = harness_with(
        Opts {
            fuel: None,
            ..Opts::default()
        },
        None,
    );
    h.load("spin", LIGHT, SPINNER).unwrap();
    let t = Instant::now();
    join(&h);
    assert_eq!(counters(&h, "spin").kills, 1);
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "the watchdog fired late: {:?}",
        t.elapsed()
    );
    join(&h);
    assert_eq!(
        counters(&h, "spin").kills,
        2,
        "pcall cannot swallow the watchdog kill"
    );
}

#[test]
fn coroutines_cannot_hide_a_kill() {
    let h = harness();
    h.load(
        "spin",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.on("player.joined", function()
            while true do
                coroutine.resume(coroutine.create(function() while true do end end))
            end
        end)
        "#,
    )
    .unwrap();
    join(&h);
    assert_eq!(counters(&h, "spin").kills, 1);
}

#[test]
fn heavier_classes_get_more_cpu() {
    let h = harness();
    let src = r#"
        local vn = require("@vn/sim")
        vn.on("player.joined", function()
            local n = 0
            for i = 1, 20000 do n += i end
            print("sum " .. n)
        end)
    "#;
    h.load("light", LIGHT, src).unwrap();
    h.load("heavy", "[budget]\nclass = \"heavy\"\n", src)
        .unwrap();
    join(&h);
    assert_eq!(
        counters(&h, "light").kills,
        1,
        "20,000 iterations exceed the light class's 1 ms"
    );
    assert_eq!(counters(&h, "heavy").kills, 0);
    assert!(
        h.infos("heavy").contains(&"sum 200010000".to_owned()),
        "{:#?}",
        h.logs()
    );
}

#[test]
fn memory_ceilings_are_enforced_by_the_allocator() {
    let h = harness();
    h.load(
        "hog",
        LIGHT,
        r#"
        local vn = require("@vn/sim")
        vn.on("player.joined", function()
            local t = {}
            for i = 1, 64 do t[i] = string.rep("x", 1024 * 1024) .. i end
            print("not reached")
        end)
        vn.on("player.left", function()
            local ok, e = pcall(string.rep, "y", 64 * 1024 * 1024)
            print("caught " .. tostring(ok))
            print("still alive")
        end)
        "#,
    )
    .unwrap();
    join(&h);
    let c = counters(&h, "hog");
    assert_eq!(c.memory_errors, 1, "{c:?} {:#?}", h.logs());
    assert!(
        c.memory_peak <= 16 * 1024 * 1024,
        "light ceiling is 16 MB: {c:?}"
    );
    assert!(!h.infos("hog").contains(&"not reached".to_owned()));
    // A caught allocation failure stays inside the ceiling and the VM keeps working.
    h.exec
        .dispatch_hook(HookName::PlayerLeft, Value::Nil, EntryContext::default());
    assert!(
        h.infos("hog").contains(&"caught false".to_owned()),
        "{:#?}",
        h.logs()
    );
    assert!(h.infos("hog").contains(&"still alive".to_owned()));
}

#[test]
fn monitor_counts_entries_host_calls_and_memory() {
    let h = harness();
    h.load(
        "busy",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.on("player.joined", function()
            vn.log.info("a")
            vn.log.info("b")
            local _ = vn.time.now()
        end)
        "#,
    )
    .unwrap();
    let before = counters(&h, "busy");
    join(&h);
    let after = counters(&h, "busy");
    assert_eq!(after.entries, before.entries + 1);
    assert!(
        after.host_calls >= before.host_calls + 3,
        "{before:?} -> {after:?}"
    );
    assert!(
        after.memory > 0 && after.memory < 4 * 1024 * 1024,
        "{after:?}"
    );
}

/// One builtin call that the interrupt cannot stop (a quadratic plain `string.find`, tens of milliseconds against a
/// 1 ms light deadline).
const STUCK: &str = r#"
    local vn = require("@vn/sim")
    vn.on("player.joined", function()
        local hay = string.rep("a", 60000)
        local needle = string.rep("a", 30000) .. "b"
        string.find(hay, needle, 1, true)
        print("after the builtin")
    end)
"#;

/// T4code-24 / contracts §5.10: an entry that ran far past its deadline inside a builtin is an unenforceable
/// deadline: a kill strike, a VM restart and an escalation reported to the embedder.
#[test]
fn an_entry_stuck_in_a_builtin_escalates() {
    let h = harness_with(
        Opts {
            fuel: None,
            ..Opts::default()
        },
        None,
    );
    let hooked = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen = hooked.clone();
    h.exec
        .set_escalation_hook(move |e| seen.borrow_mut().push(e.clone()));
    h.load("stuck", LIGHT, STUCK).unwrap();
    let before = h
        .exec
        .generation(&rid("stuck"), &vn_runtime_core::side::VmUnit::Sim);
    join(&h);
    let esc = h.exec.escalations();
    assert_eq!(esc.len(), 1, "{esc:?} {:#?}", h.logs());
    assert_eq!(esc[0].resource.as_str(), "stuck");
    assert!(
        esc[0].cpu > esc[0].deadline * vn_runtime_luau::UNENFORCEABLE_FACTOR,
        "{esc:?}"
    );
    assert_eq!(*hooked.borrow(), esc, "the embedder hook saw it");
    assert_eq!(counters(&h, "stuck").kills, 1, "it counts as a kill strike");
    let after = h
        .exec
        .generation(&rid("stuck"), &vn_runtime_core::side::VmUnit::Sim);
    assert_ne!(before, after, "the VM was restarted (A6), its heap dropped");
    assert!(
        !h.infos("stuck").contains(&"after the builtin".to_owned()),
        "the entry was stopped right after the builtin returned"
    );
}

static OVERRUNS: std::sync::Mutex<Vec<vn_runtime_luau::Overrun>> =
    std::sync::Mutex::new(Vec::new());

/// T4code-24: while the executor thread is stuck in one builtin, the watchdog thread reports the overrun to the
/// process hook (the only party that can act then).
#[test]
fn the_watchdog_reports_an_entry_still_stuck_past_the_factor() {
    vn_runtime_luau::set_overrun_hook(|o| {
        if o.resource == "stuck-hook" {
            OVERRUNS.lock().unwrap().push(o.clone());
        }
    });
    let h = harness_with(
        Opts {
            fuel: None,
            ..Opts::default()
        },
        None,
    );
    h.load("stuck-hook", LIGHT, STUCK).unwrap();
    join(&h);
    let seen = OVERRUNS.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].unit, "sim");
    assert!(seen[0].running_for >= seen[0].deadline * vn_runtime_luau::UNENFORCEABLE_FACTOR);
}
