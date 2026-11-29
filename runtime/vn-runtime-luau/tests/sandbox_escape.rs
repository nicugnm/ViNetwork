// SPDX-License-Identifier: MIT OR Apache-2.0
//! Sandbox escape attempts (ADR-0004 §h, F04, F07; contracts §5.12, §5.17). Each probe runs as hostile resource
//! code inside a real Luau VM; a probe that escapes fails its `assert`, which fails `resource.start`.

mod common;

use common::*;
use vn_runtime_core::bundle::Bundle;
use vn_runtime_core::executor::LoadError;

fn run_ok(src: &str) -> Harness {
    let h = harness();
    h.load("probe", "", src).unwrap();
    h.assert_clean();
    assert_eq!(
        h.infos("probe").last().map(String::as_str),
        Some("done"),
        "logs: {:#?}",
        h.logs()
    );
    h
}

#[test]
fn dangerous_globals_are_absent() {
    run_ok(
        r#"
        for _, name in { "load", "loadstring", "dofile", "loadfile", "getfenv", "setfenv", "debug", "os", "io",
                         "package", "module", "collectgarbage", "gcinfo", "newproxy" } do
            assert(_G[name] == nil, name .. " must not exist")
        end
        assert(string.dump == nil, "string.dump")
        assert(rawget(_G, "require") == nil, "no global require")
        print("done")
        "#,
    );
}

#[test]
fn builtins_and_globals_are_read_only() {
    run_ok(
        r#"
        local function refused(f, ...) local ok = pcall(f, ...); assert(not ok, "must be refused") end
        refused(function() string.len = nil end)
        refused(function() math.huge = 1 end)
        refused(function() table.insert = print end)
        refused(rawset, string, "x", 1)
        refused(setmetatable, string, {})
        refused(function() getmetatable("").__index = {} end)
        refused(function() getmetatable("").__index.upper = nil end)
        refused(function() _G.x = 1 end)
        refused(rawset, _G, "x", 1)
        refused(setmetatable, _G, {})
        refused(function() coroutine.wrap = nil end)
        -- Module globals are local to the module, and builtins stay intact underneath.
        string = 5
        assert(string == 5)
        assert(("x"):upper() == "X", "the string metatable still works")
        print("done")
        "#,
    );
}

#[test]
fn require_cannot_leave_the_bundle_or_side() {
    let h = harness();
    let src = r#"
        local function refused(spec) local ok, e = pcall(require, spec); assert(not ok, spec); return e end
        refused("os")
        refused("/etc/passwd")
        refused("../../etc/passwd")
        refused("./../../x")
        refused("@self/../x")
        refused("C:\\windows\\system32")
        refused("@vn/client")
        refused("@vn/service")
        refused("@gen/not-a-dependency")
        refused("@plugin/acme-bank")
        refused("./client/ui")
        local lib = require("./lib")
        assert(lib.answer == 42)
        assert(require("@self/lib") == lib, "modules load once")
        local ok, e = pcall(require, "./cycle_a")
        assert(not ok and tostring(e):find("cyclic"), tostring(e))
        print("done")
    "#;
    let req = request(
        manifest("probe", "sim", ""),
        &[
            ("main.luau", src),
            ("lib.luau", "return { answer = 42 }"),
            ("cycle_a.luau", "return require('./cycle_b')"),
            ("cycle_b.luau", "return require('./cycle_a')"),
            ("client/ui.luau", "return 1"),
        ],
    );
    h.exec.load(req).unwrap();
    h.assert_clean();
    assert_eq!(
        h.infos("probe").last().map(String::as_str),
        Some("done"),
        "{:#?}",
        h.logs()
    );
}

#[test]
fn bytecode_is_never_loaded() {
    let h = harness();
    // A module that is Luau bytecode (version byte first) is refused at ingestion, before the compiler.
    let bytecode = "\u{6}\u{3}\u{2}\u{0}";
    let err = h
        .exec
        .load(request(
            manifest("probe", "sim", ""),
            &[("main.luau", bytecode)],
        ))
        .unwrap_err();
    assert!(
        matches!(err, LoadError::Vm(_, ref m) if m.contains("bytecode")),
        "{err}"
    );
    // A control byte first is also refused, and so is a NUL byte anywhere.
    let err = h
        .exec
        .load(request(
            manifest("probe2", "sim", ""),
            &[("main.luau", "print(1)\0")],
        ))
        .unwrap_err();
    assert!(matches!(err, LoadError::Vm(..)), "{err}");
}

#[test]
fn source_nesting_is_capped() {
    let h = harness();
    let deep = format!("local x = {}1{}", "(".repeat(300), ")".repeat(300));
    let err = h
        .exec
        .load(request(
            manifest("probe", "sim", ""),
            &[("main.luau", &deep)],
        ))
        .unwrap_err();
    assert!(
        matches!(err, LoadError::Vm(_, ref m) if m.contains("nesting")),
        "{err}"
    );
    let fine = format!(
        "local x = {}1{} print('done')",
        "(".repeat(100),
        ")".repeat(100)
    );
    h.load("probe2", "", &fine).unwrap();
    h.assert_clean();
}

#[test]
fn syntax_errors_fail_the_load_not_the_host() {
    let h = harness();
    let err = h.load("probe", "", "local = = =").unwrap_err();
    assert!(matches!(err, LoadError::Vm(..)), "{err}");
    // Oversized modules are refused by the bundle (contracts §5.17: 1 MB).
    let big = "-".repeat(1024 * 1024 + 1);
    assert!(Bundle::new([("main.luau", big.as_str())]).is_err());
}

#[test]
fn binding_tables_are_frozen_and_errors_protected() {
    run_ok(
        r#"
        local vn = require("@vn/sim")
        local function refused(f, ...) local ok = pcall(f, ...); assert(not ok, "must be refused") end
        refused(function() vn.kv = {} end)
        refused(function() vn.log.info = nil end)
        refused(setmetatable, vn, {})
        refused(function() vn.timers.after = nil end)
        assert(getmetatable(vn) == nil)
        local ok, e = pcall(vn.durableKey)
        assert(not ok and vn.isError(e) and e.class == "ValidationError", tostring(e))
        assert(table.isfrozen(e) and table.isfrozen(getmetatable(e)))
        refused(rawset, e, "class", "x")
        refused(function() getmetatable(e).__index = {} end)
        refused(setmetatable, e, {})
        refused(function() e.class = "x" end)
        -- Host functions are not reachable through the module.
        for k, v in pairs(vn) do assert(k ~= "host" and k ~= "internal", k) end
        print("done")
        "#,
    );
}

#[test]
fn ungranted_capabilities_do_not_resolve() {
    run_ok(
        r#"
        local vn = require("@vn/sim")
        assert(vn.kv == nil and vn.http == nil and vn.leases == nil and vn.links == nil and vn.locks == nil)
        assert(vn.eval == nil)
        print("done")
        "#,
    );
}

#[test]
fn globals_do_not_leak_between_modules_or_resources() {
    let h = harness();
    h.load(
        "a",
        "",
        "SECRET = 'a-secret' function leak() return SECRET end print('done')",
    )
    .unwrap();
    h.load(
        "b",
        "",
        "assert(SECRET == nil and leak == nil, 'leak across resources') print('done')",
    )
    .unwrap();
    let req = request(
        manifest("c", "sim", ""),
        &[
            (
                "main.luau",
                "SHARED = 1 local m = require('./m') assert(m.seen == nil, 'leak across modules') print('done')",
            ),
            ("m.luau", "return { seen = SHARED }"),
        ],
    );
    h.exec.load(req).unwrap();
    h.assert_clean();
    for r in ["a", "b", "c"] {
        assert_eq!(
            h.infos(r).last().map(String::as_str),
            Some("done"),
            "{r}: {:#?}",
            h.logs()
        );
    }
}

#[test]
fn coroutine_misuse_is_contained() {
    let h = harness();
    h.load(
        "probe",
        "",
        r#"
        local vn = require("@vn/sim")
        -- A raw yield from a handler is not a wait: the task fails, the host survives.
        vn.on("resource.start", function() coroutine.yield() end)
        -- Awaiting inside a script coroutine is refused.
        vn.on("resource.start", function()
            local co = coroutine.wrap(function() vn.sleep(10) end)
            local ok, e = pcall(co)
            assert(not ok and tostring(e):find("own coroutine"), tostring(e))
            print("wrap-refused")
        end)
        -- A task resumed by script code instead of the scheduler fails cleanly.
        local stolen
        vn.on("resource.start", function()
            stolen = coroutine.running()
            vn.sleep(1000)
            print("never")
        end)
        vn.on("resource.start", function()
            local ok, e = coroutine.resume(stolen)
            print("resumed:" .. tostring(ok) .. ":" .. tostring(e))
        end)
        "#,
    )
    .unwrap();
    let logs = h.logs();
    assert!(
        logs.iter().any(|l| l.contains("coroutine.yield outside")),
        "{logs:#?}"
    );
    assert!(
        h.infos("probe").contains(&"wrap-refused".to_owned()),
        "{logs:#?}"
    );
    assert!(
        logs.iter()
            .any(|l| l.contains("resumed:false") && l.contains("resumed by script code")),
        "{logs:#?}"
    );
    h.step(core::time::Duration::from_secs(2));
    assert!(!h.infos("probe").contains(&"never".to_owned()));
}

#[test]
fn hostile_error_objects_do_not_break_the_host() {
    let h = harness();
    h.load(
        "probe",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.on("resource.start", function()
            error(setmetatable({}, { __tostring = function() error("again") end }))
        end)
        vn.on("resource.start", function() error(nil) end)
        vn.on("resource.start", function() error(coroutine.create(print)) end)
        print("done")
        "#,
    )
    .unwrap();
    // Three handler failures are recorded; the loader and the VM survive.
    assert!(h.errors().len() >= 3, "{:#?}", h.logs());
    assert_eq!(h.infos("probe").last().map(String::as_str), Some("done"));
}

#[test]
fn eval_is_gated_text_only_and_pure() {
    // Dev profile: `script.eval` is allowed; production needs first-party provenance (tested in primitives).
    let h = harness();
    h.load(
        "probe",
        "[capabilities]\nrequest = [\"script.eval\"]\n",
        r#"
        local vn = require("@vn/sim")
        local f = vn.eval("return 1 + 2", "sum")
        assert(f() == 3)
        local ok, e = pcall(vn.eval, "\6\3\2\0", "bc")
        assert(not ok and tostring(e):find("bytecode"), tostring(e))
        local ok2 = pcall(vn.eval, "return " .. string.rep("(", 300) .. "1" .. string.rep(")", 300), "deep")
        assert(not ok2, "nesting cap applies to eval")
        local g = vn.eval("return require('@vn/sim')", "escape")
        local ok3 = pcall(g)
        assert(not ok3, "eval'd code gets pure modules only")
        local p = vn.eval("return require('@vn/shared').isError", "pure")
        assert(type(p()) == "function")
        print("done")
        "#,
    )
    .unwrap();
    h.assert_clean();
    assert!(
        h.infos("probe")
            .iter()
            .any(|l| l.starts_with("script.eval sum")),
        "eval is logged"
    );
    assert_eq!(
        h.infos("probe").last().map(String::as_str),
        Some("done"),
        "{:#?}",
        h.logs()
    );
}
