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
        assert(not ok and vn.isError(e) and e.error == "validation", tostring(e))
        assert(table.isfrozen(e) and table.isfrozen(getmetatable(e)))
        refused(rawset, e, "error", "x")
        refused(function() getmetatable(e).__index = {} end)
        refused(function() getmetatable(e).__tostring = print end)
        refused(setmetatable, e, {})
        refused(function() e.error = "x" end)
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
        assert(vn.script == nil and vn.plugins == nil and vn.instances == nil and vn.placement == nil)
        -- The raw host table is never reachable: not through the module, not through a hook.
        assert(rawget(vn, "host") == nil and vn.prelude == nil)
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
        assert(vn.script.eval("sum", "return 1 + 2") == "3")
        local ok, e = pcall(vn.script.eval, "bc", "\6\3\2\0")
        assert(not ok and e.error.tag == "syntax" and e.error.val:find("bytecode"), tostring(e))
        local ok2, e2 = pcall(vn.script.eval, "deep", "return " .. string.rep("(", 300) .. "1" .. string.rep(")", 300))
        assert(not ok2 and e2.error.tag == "syntax", "nesting cap applies to eval")
        local ok3, e3 = pcall(vn.script.eval, "escape", "return require('@vn/sim')")
        assert(not ok3 and e3.error.tag == "runtime", "eval'd code gets pure modules only")
        assert(vn.script.eval("pure", "return require('@vn/shared').isError ~= nil") == "true")
        assert(vn.script.eval("nothing", "local x = 1") == nil)
        local ok4, e4 = pcall(vn.script.eval, "bad name!", "return 1")
        assert(not ok4, "names are checked")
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

#[test]
fn registrations_and_in_flight_calls_are_capped() {
    // Registrations and promise-mode waits live on the Rust heap, outside the VM's allocator limit: both are capped.
    let h = harness();
    h.load(
        "probe",
        "",
        r#"
        local vn = require("@vn/sim")
        local n = 0
        local ok, e = pcall(function()
            for i = 1, 20000 do vn.on("player.joined", function() end) n = i end
        end)
        assert(not ok and e.error == "budget", tostring(e))
        print("registrations " .. n)
        print("done")
        "#,
    )
    .unwrap();
    h.assert_clean();
    assert_eq!(h.infos("probe"), ["registrations 10000", "done"]);

    let text = "[resource]\nname = \"ts\"\nversion = \"1.0.0\"\napi = \"1.0\"\n[sides.sim]\nentry = \"main.ts\"\n";
    let mut req = request(
        vn_runtime_core::manifest::Manifest::parse(text).unwrap(),
        &[],
    );
    req.bundle = Bundle::new([(
        "main.luau",
        r#"
        local vn = require("@vn/sim")
        local n = 0
        local ok, e = pcall(function()
            for i = 1, 5000 do vn.sleep(1000) n = i end
        end)
        assert(not ok and e.error == "budget", tostring(e))
        print("in flight " .. n)
        "#,
    )])
    .unwrap();
    h.exec.load(req).unwrap();
    assert_eq!(h.infos("ts"), ["in flight 1000"]);
}

#[test]
fn generated_glue_in_the_bundle_gets_only_this_vms_host_functions() {
    // A resource's own `gen/<dep>.luau` receives the raw host table: it must hold nothing the module does not
    // already expose (no ungranted interface, no runtime internals).
    let h = harness();
    h.load("dep", "", "").unwrap();
    h.exec
        .load(request(
            manifest("probe", "sim", "[dependencies]\ndep = \"^1\"\n"),
            &[
                (
                    "main.luau",
                    r#"
                    local leaked = require("@gen/dep")
                    local keys = {}
                    for k in leaked.host do table.insert(keys, k) end
                    for _, k in keys do
                        assert(string.find(k, "^vn:") or k == "@sleep" or k == "@call", k)
                        assert(not string.find(k, "^vn:kv/") and not string.find(k, "^vn:http/")
                            and not string.find(k, "^vn:runtime/eval") and not string.find(k, "^vn:leases/"), k)
                    end
                    assert(table.isfrozen(leaked.host), "the host table is frozen")
                    assert(not pcall(function() leaked.host["vn:kv/kv#get"] = print end))
                    assert(table.isfrozen(leaked.prelude), "the prelude is frozen")
                    print("done")
                    "#,
                ),
                (
                    "gen/dep.luau",
                    "return function(host, prelude) return { host = host, prelude = prelude } end",
                ),
            ],
        ))
        .unwrap();
    h.assert_clean();
    assert_eq!(h.infos("probe"), ["done"]);
}

#[test]
fn marshalling_never_runs_metamethods() {
    let h = harness();
    h.load(
        "probe",
        "[capabilities]\nrequest = [\"kv\"]\n",
        r#"
        local vn = require("@vn/sim")
        local hit = false
        local trap = setmetatable({}, {
            __index = function() hit = true return string.rep("x", 1e6) end,
            __len = function() hit = true return 1e9 end,
            __iter = function() hit = true return next, {} end,
        })
        vn.on("resource.start", function()
            local ok, e = pcall(vn.kv.list, "", trap)   -- an empty options record, read raw
            assert(not hit, "a metamethod ran during marshalling")
            local ok2, e2 = pcall(vn.durableKey, trap)  -- an empty list, read raw
            assert(not hit and ok2)
            print("done")
        end)
        "#,
    )
    .unwrap();
    for _ in 0..3 {
        h.step(core::time::Duration::from_millis(1));
    }
    h.assert_clean();
    assert_eq!(h.infos("probe"), ["done"]);
}
