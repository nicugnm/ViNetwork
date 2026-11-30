// SPDX-License-Identifier: MIT OR Apache-2.0
//! The vn-tsc host contract on the production host (ADR-0004 §b, contracts §5.17; tools/vn-tsc/runner): dotted
//! module ids from the bundle root, `__vn_microtask` jobs drained FIFO at the end of the entry (TP3, X13), and the
//! SR11 fault rule for TS-shaped code (the modules below have the shape `vn-tsc` emits; real compiler output is
//! exercised by the vn-tsc differential suite).

mod common;

use core::time::Duration;
use std::rc::Rc;

use common::*;
use vn_runtime_core::events::HookName;
use vn_runtime_core::executor::EntryContext;
use vn_runtime_core::host::{CallerContext, Hosts};
use vn_runtime_core::idl::HostFuture;
use vn_runtime_core::side::VmUnit;
use vn_runtime_core::value::Value;
use vn_runtime_core::vn_api::kv::kv as vkv;

const LUALIB: &str = "local ____lualib = {}\nfunction ____lualib.__TS__ArrayPush(arr, ...) for _, v in { ... } do arr[#arr + 1] = v end return #arr end\nreturn ____lualib\n";
const FMT: &str = "local ____exports = {}\nfunction ____exports.join(a, b) return a .. \"-\" .. b end\nreturn ____exports\n";

const MAIN: &str = r#"
local ____lualib = require("lualib_bundle")
local __TS__ArrayPush = ____lualib.__TS__ArrayPush
local ____fmt = require("lib.fmt")
local vn = require("@vn/sim")
local log = {}
__TS__ArrayPush(log, "a")
__vn_microtask(function()
    print("c")
    __vn_microtask(function() print("d") end)
end)
print("a " .. #log)
print("b " .. ____fmt.join("x", "y"))
vn.on("player.joined", function()
    __vn_microtask(function()
        vn.sleep(5)
        print("awaited in a job")
    end)
    print("handler")
end)
vn.on("player.left", function()
    __vn_microtask(function() vn.kv.get("x") end)
end)
"#;

fn bundle_request(name: &str) -> vn_runtime_core::executor::LoadRequest {
    request(
        manifest(name, "sim", "[capabilities]\nrequest = [\"kv\"]\n"),
        &[
            ("main.luau", MAIN),
            ("lualib_bundle.luau", LUALIB),
            ("lib/fmt.luau", FMT),
        ],
    )
}

#[test]
fn module_ids_and_microtasks_follow_the_vn_tsc_contract() {
    let h = harness();
    h.exec.load(bundle_request("ts")).unwrap();
    h.assert_clean();
    assert_eq!(
        h.infos("ts"),
        ["a 1", "b x-y", "c", "d"],
        "jobs run FIFO after the entry, jobs of jobs too"
    );
    h.exec
        .dispatch_hook(HookName::PlayerJoined, Value::Nil, EntryContext::default());
    assert_eq!(h.infos("ts")[4..], ["handler"]);
    h.step(Duration::from_millis(10));
    assert_eq!(
        h.infos("ts")[4..],
        ["handler", "awaited in a job"],
        "a job can await host calls"
    );
}

struct PanicKv;

impl vkv::Host<CallerContext> for PanicKv {
    fn get(
        &self,
        _ctx: &CallerContext,
        _key: vkv::KvKey,
        _opts: Option<vkv::ReadOpts>,
    ) -> HostFuture<Result<Option<vkv::Entry>, vkv::KvError>> {
        panic!("injected host fault under TS-shaped code");
    }
    fn set(
        &self,
        _ctx: &CallerContext,
        _key: vkv::KvKey,
        _value: Vec<u8>,
        _opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<vkv::KvVersion, vkv::KvError>> {
        panic!("injected host fault under TS-shaped code");
    }
    fn delete(
        &self,
        _ctx: &CallerContext,
        _key: vkv::KvKey,
        _opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<bool, vkv::KvError>> {
        panic!("injected host fault under TS-shaped code");
    }
    fn list(
        &self,
        _ctx: &CallerContext,
        _prefix: vkv::KvKey,
        _opts: Option<vkv::ListOpts>,
    ) -> HostFuture<Result<vkv::Page, vkv::KvError>> {
        panic!("injected host fault under TS-shaped code");
    }
}

#[test]
fn a_host_panic_under_a_ts_job_taints_and_restarts() {
    let mut hosts = Hosts::default();
    hosts.api.kv_kv = Some(Rc::new(PanicKv));
    let h = harness_with(Opts::default(), Some(hosts));
    h.exec.load(bundle_request("ts")).unwrap();
    h.exec
        .load(request(manifest("other", "sim", ""), &[("main.luau", "local n = 0 require('@vn/sim').on('player.left', function() n += 1 print('other ' .. n) end)")]))
        .unwrap();
    let g = h.exec.generation(&rid("ts"), &VmUnit::Sim).unwrap();
    let og = h.exec.generation(&rid("other"), &VmUnit::Sim).unwrap();
    h.exec
        .dispatch_hook(HookName::PlayerLeft, Value::Nil, EntryContext::default());
    assert_ne!(
        h.exec.generation(&rid("ts"), &VmUnit::Sim).unwrap(),
        g,
        "the TS VM was replaced"
    );
    assert_eq!(h.exec.generation(&rid("other"), &VmUnit::Sim).unwrap(), og);
    // The fresh VM ran the module again: its start logs repeat (the old heap is gone).
    assert_eq!(
        h.infos("ts"),
        ["a 1", "b x-y", "c", "d", "a 1", "b x-y", "c", "d"]
    );
    assert_eq!(h.infos("other"), ["other 1"]);
}

#[test]
fn the_real_vn_tsc_lualib_loads_in_the_production_sandbox() {
    // Cross-crate smoke test against vn-tsc's checked-in golden lualib (read at run time; skipped if absent).
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/vn-tsc/test/diff/golden/lualib_bundle.luau");
    let Ok(lualib) = std::fs::read_to_string(&path) else {
        eprintln!("skipped: {} not found", path.display());
        return;
    };
    let h = harness();
    let main = r#"
        local ____lualib = require("lualib_bundle")
        assert(type(____lualib.__TS__AsyncAwaiter) == "function")
        assert(type(____lualib.__TS__ArrayPush) == "function")
        local arr = {}
        ____lualib.__TS__ArrayPush(arr, 1, 2)
        print("lualib ok " .. #arr)
    "#;
    h.exec
        .load(request(
            manifest("tslib", "sim", ""),
            &[("main.luau", main), ("lualib_bundle.luau", lualib.as_str())],
        ))
        .unwrap();
    h.assert_clean();
    assert_eq!(h.infos("tslib"), ["lualib ok 2"]);
}
