// SPDX-License-Identifier: MIT OR Apache-2.0
//! M2 exit (contracts §6 M2 row) on the real scripting runtime (`vn-runtime-core` executor, `vn-runtime-luau` VMs,
//! the generated binding), through the public embedding API only (`vn_it::runtime`):
//!
//! | Test | Criterion |
//! |---|---|
//! | `a6_a_panic_in_a_host_function_called_from_luau_leaves_no_module_state` | A6 gate: a host function panics under Luau; the VM is discarded and restarted through the reload path, and **no module state** survives: module locals, a `require`d module's table, handler upvalues, globals, the registrations and VM-local timers of the old heap, `beforeReload` state; entity timers and the entity set survive; other VMs keep theirs |
//! | `a6_a_panic_in_an_async_host_continuation_leaves_no_module_state` | the same when the panic happens on a later poll of an `async func`'s host future (from `Executor::pump`, outside the entry that called it) |
//! | `reload_of_a_large_resource_with_1000_entities_carries_state_and_rearrives_every_entity` | contracts §5.6 reload: change → compile → stop → fresh VM → start → batched `entity.arrived{reload}`, `beforeReload` state carried (every build) |
//! | `reload_of_a_large_resource_with_1000_entities_is_under_one_second` | contracts §5.6 "reload < 1 s" on the runtime (timing gate: `ignored` in debug builds, run by the serial release perf step) |
//!
//! The hosts behind the generated traits are the runtime's fakes except the panicking KV host each A6 test injects.
//! The cell-worker side of A6 (a faulted Cell discarded and rehydrated alone) needs the sim executor wired into the
//! cell worker, which does not exist yet (integrator, wave 3): not covered here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use vn_it::runtime::{Embedder, manifest, request, rid};
use vn_runtime_core::events::HookName;
use vn_runtime_core::executor::EntryContext;
use vn_runtime_core::host::{CallerContext, Hosts};
use vn_runtime_core::idl::HostFuture;
use vn_runtime_core::side::{Side, VmUnit};
use vn_runtime_core::value::Value;
use vn_runtime_core::vn_api::kv::kv as vkv;
use vn_types::EntityId;

/// How the injected KV host fails.
#[derive(Clone, Copy)]
enum Fault {
    /// `get` panics when called (inside the entry).
    OnCall,
    /// `get` returns a future that is pending once (and wakes itself), then panics when polled again from
    /// `Executor::pump`.
    OnSecondPoll,
}

struct FaultyKv(Fault);

struct PanicOnSecondPoll {
    polled: bool,
}

impl Future for PanicOnSecondPoll {
    type Output = Result<Option<vkv::Entry>, vkv::KvError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.polled {
            panic!("injected host fault (async kv continuation)");
        }
        self.polled = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl vkv::Host<CallerContext> for FaultyKv {
    fn get(
        &self,
        _ctx: &CallerContext,
        _key: vkv::KvKey,
        _opts: Option<vkv::ReadOpts>,
    ) -> HostFuture<Result<Option<vkv::Entry>, vkv::KvError>> {
        match self.0 {
            Fault::OnCall => panic!("injected host fault (kv.get)"),
            Fault::OnSecondPoll => Box::pin(PanicOnSecondPoll { polled: false }),
        }
    }
    fn set(
        &self,
        _ctx: &CallerContext,
        _key: vkv::KvKey,
        _value: Vec<u8>,
        _opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<vkv::KvVersion, vkv::KvError>> {
        panic!("not used");
    }
    fn delete(
        &self,
        _ctx: &CallerContext,
        _key: vkv::KvKey,
        _opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<bool, vkv::KvError>> {
        panic!("not used");
    }
    fn list(
        &self,
        _ctx: &CallerContext,
        _prefix: vkv::KvKey,
        _opts: Option<vkv::ListOpts>,
    ) -> HostFuture<Result<vkv::Page, vkv::KvError>> {
        panic!("not used");
    }
}

/// Every kind of module state a Luau resource can build up, printed so a fresh heap is visible: module locals, a
/// `require`d module's table, a handler upvalue, a global, a VM-local timer, registrations, `beforeReload` state.
const VICTIM: &str = r#"
    local vn = require("@vn/sim")
    local shared = require("./shared")
    local starts = 0
    local left = 0
    local tally = {}
    pcall(function() _G.leaked = (_G.leaked or 0) + 1 end)
    print("loaded shared=" .. shared.seen .. " global=" .. tostring(_G.leaked))
    vn.on("resource.start", function(info)
        starts += 1
        local s = vn.lifecycle.reloadState()
        print("start " .. starts .. " reloaded=" .. tostring(info.reloaded) .. " state=" ..
            tostring(s and buffer.tostring(s)) .. " shared=" .. shared.seen .. " global=" .. tostring(_G.leaked))
    end)
    vn.on("resource.beforeReload", function() return "carried left=" .. left end)
    vn.on("entity.arrived", function(ev) print("arrived " .. ev.entity .. " " .. ev.reason .. " left=" .. left) end)
    vn.timers.onFired("beat", function(e) print("beat " .. e .. " left=" .. left .. " starts=" .. starts) end)
    vn.on("player.left", function()
        left += 1
        shared.seen += 1
        table.insert(tally, left)
        if left == 2 then
            vn.timers.after(100, function() print("old-vm timer") end)
        end
        print("left " .. left .. " shared " .. shared.seen .. " tally " .. #tally)
    end)
    vn.on("player.joined", function()
        left += 100
        vn.timers.arm(11, "beat", 150, false, "")
        vn.kv.get("x")
        print("after the host call left=" .. left)
    end)
"#;

const SHARED: &str = "local M = { seen = 0 }\nreturn M\n";

const BYSTANDER: &str = r#"
    local vn = require("@vn/sim")
    local seen = 0
    vn.on("player.left", function() seen += 1 print("bystander " .. seen) end)
"#;

fn a6(fault: Fault) {
    let e = Embedder::with_hosts(Side::Sim, Some(100_000_000), |f| {
        let mut h: Hosts = f.hosts();
        h.api.kv_kv = Some(Rc::new(FaultyKv(fault)));
        h
    });
    e.fakes.entities.set(
        &rid("victim"),
        vec![EntityId::new(11).unwrap(), EntityId::new(12).unwrap()],
    );
    e.exec
        .load(request(
            manifest("victim", "sim", "[capabilities]\nrequest = [\"kv\"]\n"),
            &[("main.luau", VICTIM), ("shared.luau", SHARED)],
        ))
        .unwrap();
    e.exec
        .load(request(
            manifest("bystander", "sim", ""),
            &[("main.luau", BYSTANDER)],
        ))
        .unwrap();
    let first_load = e.infos("victim");
    let (v0, b0) = (
        e.exec.generation(&rid("victim"), &VmUnit::Sim).unwrap(),
        e.exec.generation(&rid("bystander"), &VmUnit::Sim).unwrap(),
    );
    for _ in 0..3 {
        e.exec
            .dispatch_hook(HookName::PlayerLeft, Value::Nil, EntryContext::default());
    }
    let before_fault = e.infos("victim");
    // The faulting entry. A panic must never reach the embedder (ADR-0001 I1): catch it here only to report it.
    let escaped = std::panic::catch_unwind(AssertUnwindSafe(|| {
        e.exec
            .dispatch_hook(HookName::PlayerJoined, Value::Nil, EntryContext::default());
        e.step(Duration::from_millis(10));
        e.step(Duration::from_millis(10));
    }))
    .is_err();
    let restarts = e.exec.restarts();
    let v1 = e.exec.generation(&rid("victim"), &VmUnit::Sim);
    let b1 = e.exec.generation(&rid("bystander"), &VmUnit::Sim);
    e.exec
        .dispatch_hook(HookName::PlayerLeft, Value::Nil, EntryContext::default());
    e.step(Duration::from_millis(200));
    let victim = e.infos("victim");
    let bystander = e.infos("bystander");
    eprintln!(
        "panic escaped to the embedder: {escaped}; restarts {restarts:?}; victim generation {v0} -> {v1:?}; bystander \
         {b0} -> {b1:?}\nvictim log: {victim:#?}\nbystander log: {bystander:?}\nerrors: {:#?}",
        e.errors()
    );
    assert!(
        !escaped,
        "the host panic unwound out of the executor into the embedder (ADR-0001 I1 containment)"
    );
    assert_eq!(restarts.len(), 1, "exactly one A6 restart: {restarts:?}");
    assert_eq!(restarts[0].resource, rid("victim"));
    assert_eq!(
        restarts[0].recovered, 2,
        "recovered arrivals for the entity set"
    );
    assert!(!restarts[0].suspended);
    assert_ne!(
        v1,
        Some(v0),
        "a fresh VM generation (the old heap is not reused)"
    );
    assert_eq!(b1, Some(b0), "the bystander VM is untouched");
    // The log after the fault is exactly a fresh module: the same top level and start as the first load (shared
    // module at 0, the same global value), `reloaded=true` with no carried state, recovered arrivals seeing
    // `left=0`, a handler that counts from 1 again, the entity timer firing into the new heap, and no line from the
    // old heap's VM-local timer or from the rest of the faulted entry.
    let after: Vec<String> = victim[before_fault.len()..].to_vec();
    let want: Vec<String> = vec![
        first_load[0].clone(),
        first_load[1].replace("reloaded=false", "reloaded=true"),
        "arrived 11 recovered left=0".into(),
        "arrived 12 recovered left=0".into(),
        "left 1 shared 1 tally 1".into(),
        "beat 11 left=1 starts=1".into(),
    ];
    // The first load: a fresh `require`d module, and whatever the sandbox makes of a global write (it refuses it:
    // globals are read-only, so `global=nil`); the restart must print exactly the same.
    assert_eq!(first_load.len(), 2, "{first_load:?}");
    assert!(
        first_load[0].starts_with("loaded shared=0 global="),
        "{first_load:?}"
    );
    assert_eq!(after, want, "module state survived the A6 restart");
    assert!(!victim.iter().any(|l| l.contains("old-vm timer")));
    assert!(!victim.iter().any(|l| l.contains("after the host call")));
    // Untainted VMs keep their state.
    assert_eq!(bystander.last().map(String::as_str), Some("bystander 4"));
}

#[test]
fn a6_a_panic_in_a_host_function_called_from_luau_leaves_no_module_state() {
    a6(Fault::OnCall);
}

/// The same with the panic on a later poll of the host future, from `Executor::pump` (outside the entry that started
/// the call). Failed earlier in wave 3 (the poll was not contained: "panic escaped to the embedder: true; restarts
/// []"); passes since the runtime contains the poll and taints the VM that started the call.
#[test]
fn a6_a_panic_in_an_async_host_continuation_leaves_no_module_state() {
    a6(Fault::OnSecondPoll);
}

/// A large generated resource: `n` functions of a few lines each, called from the arrival handler.
fn big_module(n: usize, version: u32) -> String {
    let mut s = String::from("local vn = require(\"@vn/sim\")\nlocal M = {}\n");
    for i in 0..n {
        s.push_str(&format!(
            "function M.f{i}(x: number): number\n    local y = x * {i} + {version}\n    if y % 7 == 0 then\n        y += 1\n    end\n    return y\nend\n"
        ));
    }
    s.push_str(&format!(
        "local arrived = 0\nvn.on(\"entity.arrived\", function(ev) arrived += 1 M.f{}(ev.entity) end)\nvn.on(\"resource.start\", function(info) print(\"v{version} start reloaded=\" .. tostring(info.reloaded)) end)\nvn.on(\"resource.beforeReload\", function() return \"arrived=\" .. arrived end)\n",
        n / 2
    ));
    s
}

/// Reloads a ~2,800-line resource with 1,000 entities 20 times (each a changed source, so each compiles) under the
/// real CPU watchdog and asserts what every reload must do: `beforeReload` state carried, a batched
/// `entity.arrived{reload}` for every entity, the new version started, no script error. Returns the sorted times.
fn reload_large_resource() -> Vec<Duration> {
    let e = Embedder::new(Side::Sim, None);
    let entities: Vec<EntityId> = (1..=1000).map(|i| EntityId::new(i).unwrap()).collect();
    e.fakes.entities.set(&rid("big"), entities);
    let n = 400;
    let v0 = big_module(n, 0);
    let lines = v0.lines().count();
    e.exec
        .load(request(manifest("big", "sim", ""), &[("main.luau", &v0)]))
        .unwrap();
    let mut times = Vec::new();
    for version in 1..=20u32 {
        let src = big_module(n, version);
        let t = Instant::now();
        let r = e
            .exec
            .reload(
                &rid("big"),
                manifest("big", "sim", ""),
                vn_runtime_core::bundle::Bundle::new([("main.luau", src.as_str())]).unwrap(),
                Vec::new(),
            )
            .unwrap_or_else(|err| panic!("reload v{version}: {err:?}\n{:#?}", e.logs()));
        times.push(t.elapsed());
        assert!(r.state_carried, "beforeReload state carried");
        assert_eq!(r.arrived, 1000, "batched arrivals for every entity");
    }
    let errors = e.errors();
    times.sort();
    eprintln!(
        "reload: {lines} lines, 1000 entities, 20 reloads: p50 {:?}, max {:?} ({} build); errors {errors:?}",
        times[times.len() / 2],
        times.last().unwrap(),
        if vn_it::stats::optimized() {
            "optimized"
        } else {
            "DEBUG"
        }
    );
    assert!(errors.is_empty(), "{errors:#?}");
    assert!(
        e.infos("big")
            .last()
            .is_some_and(|l| l == "v20 start reloaded=true"),
        "{:?}",
        e.infos("big").last()
    );
    times
}

/// Contracts §5.6 reload semantics, in every build: change → compile → stop → fresh VM → start → batched
/// `entity.arrived{reload}` with the `beforeReload` state carried.
#[test]
fn reload_of_a_large_resource_with_1000_entities_carries_state_and_rearrives_every_entity() {
    reload_large_resource();
}

/// Contracts §5.6 "reload < 1 s" on the runtime: the slowest of the 20 reloads above. Timing gate: `ignored` in debug
/// builds; it runs in the serial release perf step (`sh tests/ci/exit-suites.sh perf`). Run explicitly in a debug
/// build, the gate still applies.
#[cfg_attr(
    debug_assertions,
    ignore = "timing-sensitive perf gate: release builds only, in the serial perf step (sh tests/ci/exit-suites.sh perf)"
)]
#[test]
fn reload_of_a_large_resource_with_1000_entities_is_under_one_second() {
    let times = reload_large_resource();
    let max = *times.last().unwrap();
    assert!(max < Duration::from_secs(1), "reload took {max:?}");
}
