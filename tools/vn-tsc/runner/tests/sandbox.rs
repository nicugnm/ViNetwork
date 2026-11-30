// SPDX-License-Identifier: MIT OR Apache-2.0
//! Escape and exhaustion tests for the runner's Luau environment (the vn-tsc host contract run on
//! untrusted bundles): every attempt must end in an error in `Outcome::error` or a refused bundle,
//! never in a hang, a crash, file access or state shared between runs.

use vn_tsc_runner::{Bundle, BundleError, Limits, Outcome, run};

fn bundle(modules: &[(&str, &str)]) -> Bundle {
    let mut b = Bundle::new();
    for (id, source) in modules {
        b.insert(id, *source).unwrap();
    }
    b
}

fn run_main(source: &str) -> Outcome {
    run(&bundle(&[("main", source)]), "main", &Limits::default()).unwrap()
}

fn run_with(source: &str, limits: &Limits) -> Outcome {
    run(&bundle(&[("main", source)]), "main", limits).unwrap()
}

fn small() -> Limits {
    Limits {
        interrupts: 200_000,
        wall: std::time::Duration::from_secs(10),
        memory_bytes: 8 * 1024 * 1024,
        jobs: 1_000,
        output_lines: 100,
        line_bytes: 1024,
    }
}

fn error_of(outcome: &Outcome) -> &str {
    outcome
        .error
        .as_deref()
        .unwrap_or_else(|| panic!("expected an error, got {outcome:?}"))
}

#[test]
fn require_reaches_only_the_bundle() {
    for id in [
        "../../etc/passwd",
        "/etc/passwd",
        "./main",
        "@self/main",
        "C:\\Windows\\win.ini",
        "",
        "a..b",
    ] {
        let source = format!("require({id:?})");
        let o = run_main(&source);
        assert!(error_of(&o).contains("invalid module id"), "{id}: {o:?}");
    }
    for id in ["nothere", "main.luau", "lualib_bundle"] {
        let o = run_main(&format!("require({id:?})"));
        assert!(error_of(&o).contains("not in the bundle"), "{id}: {o:?}");
    }
    let o = run_main("require(42)");
    assert!(error_of(&o).contains("module id string"), "{o:?}");
}

#[test]
fn dangerous_globals_are_absent() {
    let o = run_main(
        "for _, name in {'loadstring', 'load', 'dofile', 'loadfile', 'getfenv', 'setfenv', 'print', \
         'debug', 'os', 'io', 'package', 'collectgarbage', 'gcinfo'} do \
           out(name .. '=' .. type(_G[name])) \
         end",
    );
    assert_eq!(o.error, None);
    for line in &o.lines {
        assert!(line.ends_with("=nil"), "{line}");
    }
    assert_eq!(o.lines.len(), 13);
}

#[test]
fn contract_libraries_are_present() {
    let o = run_main(
        "for _, name in {'bit32', 'math', 'string', 'table', 'utf8', 'coroutine', 'buffer'} do \
           out(name .. '=' .. type(_G[name])) \
         end",
    );
    assert_eq!(o.error, None);
    assert!(o.lines.iter().all(|l| l.ends_with("=table")), "{o:?}");
}

#[test]
fn builtins_are_read_only() {
    for attempt in [
        "string.rep = nil",
        "math.floor = function() return 0 end",
        "bit32.band = nil",
        "table.insert = nil",
        "getmetatable('').__index = {}",
        "rawset(string, 'x', 1)",
    ] {
        let o = run_main(attempt);
        let e = error_of(&o);
        assert!(
            e.contains("readonly") || e.contains("read-only") || e.contains("protected"),
            "{attempt}: {e}"
        );
    }
}

#[test]
fn runs_share_no_state() {
    let b = bundle(&[
        ("set", "leaked = 'yes'; out(leaked)"),
        ("setg", "_G.alsoLeaked = 1"),
        ("get", "out(tostring(leaked)); out(tostring(alsoLeaked))"),
    ]);
    // a global write lands in the run's own environment; the shared global table is read-only
    let o = run(&b, "set", &Limits::default()).unwrap();
    assert_eq!((o.error, o.lines), (None, vec!["yes".to_owned()]));
    let o = run(&b, "setg", &Limits::default()).unwrap();
    assert!(error_of(&o).contains("readonly"), "{o:?}");
    let o = run(&b, "get", &Limits::default()).unwrap();
    assert_eq!(o.lines, ["nil", "nil"]);
}

#[test]
fn bytecode_is_refused() {
    let mut b = Bundle::new();
    // Luau bytecode starts with its version byte; a chunk of version 6 followed by garbage.
    let err = b.insert("main", vec![6u8, 3, 0, 0, 1, 2, 3]).unwrap_err();
    assert!(matches!(err, BundleError::Binary(_)), "{err}");
    let err = b.insert("main", b"\x1bLuaQ".to_vec()).unwrap_err();
    assert!(matches!(err, BundleError::Binary(_)), "{err}");
}

#[test]
fn infinite_loops_end() {
    for source in [
        "while true do end",
        "repeat until false",
        "local function f() return f() end f()",
        "while true do pcall(function() while true do end end) end",
        "local co = coroutine.wrap(function() while true do end end) co()",
    ] {
        let o = run_with(source, &small());
        let e = error_of(&o);
        assert!(
            e.contains("CPU budget") || e.contains("stack overflow"),
            "{source}: {e}"
        );
    }
}

#[test]
fn memory_is_capped() {
    for source in [
        "local t = {} for i = 1, 1e9 do t[i] = string.rep('x', 1000) .. i end",
        "local s = string.rep('x', 2^30)",
        "local t = {} while true do t = {t} end",
        "local b = buffer.create(2^30)",
    ] {
        let limits = Limits {
            interrupts: 50_000_000,
            ..small()
        };
        let o = run_with(source, &limits);
        let e = error_of(&o);
        assert!(
            e.contains("memory") || e.contains("not enough"),
            "{source}: {e}"
        );
    }
}

#[test]
fn deep_recursion_is_an_error() {
    let o = run_with(
        "local function f(n) return 1 + f(n + 1) end f(0)",
        &Limits {
            interrupts: 50_000_000,
            ..small()
        },
    );
    let e = error_of(&o);
    assert!(
        e.contains("stack overflow") || e.contains("CPU budget"),
        "{e}"
    );
}

#[test]
fn parser_nesting_bomb_is_a_compile_error() {
    let depth = 100_000;
    let source = format!("return {}1{}", "(".repeat(depth), ")".repeat(depth));
    let o = run_main(&source);
    assert!(o.error.is_some(), "{o:?}");
    let source = format!("return {}", "{".repeat(depth));
    let o = run_main(&source);
    assert!(o.error.is_some(), "{o:?}");
}

#[test]
fn microtasks_run_fifo_including_jobs_queued_by_jobs() {
    let o = run_main(
        "__vn_microtask(function() out('j1'); __vn_microtask(function() out('j3') end) end) \
         __vn_microtask(function() out('j2') end) \
         out('sync')",
    );
    assert_eq!(o.error, None);
    assert_eq!(o.lines, ["sync", "j1", "j2", "j3"]);
    assert_eq!(o.jobs_run, 3);
}

#[test]
fn microtask_floods_end() {
    let o = run_with(
        "local function again() __vn_microtask(again) end again()",
        &small(),
    );
    assert!(error_of(&o).contains("microtask budget"), "{o:?}");
    let o = run_with(
        "for i = 1, 10000 do __vn_microtask(function() end) end",
        &small(),
    );
    assert!(error_of(&o).contains("pending jobs"), "{o:?}");
    let o = run_main("__vn_microtask('not a function')");
    assert!(error_of(&o).contains("expects a function"), "{o:?}");
}

#[test]
fn a_failing_job_ends_the_run() {
    let o = run_main(
        "__vn_microtask(function() error('job failed', 0) end) \
         __vn_microtask(function() out('never') end)",
    );
    assert!(error_of(&o).contains("job failed"), "{o:?}");
    assert!(o.lines.is_empty());
}

#[test]
fn output_is_capped_and_typed() {
    let o = run_with("for i = 1, 1000 do out('x') end", &small());
    assert!(error_of(&o).contains("lines"), "{o:?}");
    assert_eq!(o.lines.len(), 100);
    let o = run_with("out(string.rep('x', 5000))", &small());
    assert!(error_of(&o).contains("exceeds"), "{o:?}");
    let o = run_main("out(42)");
    assert!(error_of(&o).contains("expects a string"), "{o:?}");
    let o = run_main("out('\\255\\254')");
    assert_eq!(o.error, None);
    assert_eq!(o.lines, ["<invalid UTF-8 fffe>"]);
}

#[test]
fn hostile_error_values_do_not_escape() {
    for source in [
        "error(setmetatable({}, {__tostring = function() while true do end end}))",
        "error(setmetatable({}, {__tostring = function() error('again') end}))",
        "error(setmetatable({}, {__tostring = function() return {} end}))",
        "error(nil)",
        "error({})",
    ] {
        let o = run_with(source, &small());
        assert!(o.error.is_some(), "{source}: {o:?}");
    }
}

#[test]
fn yielding_out_of_the_entry_is_an_error() {
    let o = run_main("coroutine.yield(1)");
    assert!(o.error.is_some(), "{o:?}");
    let o = run_main("__vn_microtask(function() coroutine.yield() end)");
    assert!(o.error.is_some(), "{o:?}");
}

#[test]
fn modules_load_once_and_cycles_are_refused() {
    let b = bundle(&[
        (
            "main",
            "local a = require('a'); local a2 = require('a'); out(tostring(rawequal(a, a2))); \
             out(tostring(require('empty')))",
        ),
        ("a", "out('a runs'); return {}"),
        ("empty", "local x = 1"),
        ("c1", "return require('c2')"),
        ("c2", "return require('c1')"),
    ]);
    let o = run(&b, "main", &Limits::default()).unwrap();
    assert_eq!(o.error, None);
    assert_eq!(o.lines, ["a runs", "true", "true"]);
    let o = run(&b, "c1", &Limits::default()).unwrap();
    assert!(error_of(&o).contains("cyclic require"), "{o:?}");
}

#[cfg(unix)]
#[test]
fn from_dir_refuses_symlinks_and_odd_names() {
    let base = std::env::temp_dir().join(format!("vn-tsc-runner-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("ok")).unwrap();
    std::fs::write(base.join("ok/main.luau"), "out('hi')").unwrap();
    std::fs::write(base.join("ok/main.luau.map"), "{}").unwrap();
    let b = Bundle::from_dir(&base.join("ok")).unwrap();
    assert_eq!(b.module_ids().collect::<Vec<_>>(), ["main"]);

    std::fs::create_dir_all(base.join("link")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", base.join("link/x.luau")).unwrap();
    assert!(matches!(
        Bundle::from_dir(&base.join("link")),
        Err(BundleError::NotRegular(_))
    ));

    std::fs::create_dir_all(base.join("dotted/a.b")).unwrap();
    std::fs::write(base.join("dotted/a.b/x.luau"), "return 1").unwrap();
    assert!(matches!(
        Bundle::from_dir(&base.join("dotted")),
        Err(BundleError::BadModuleId(_))
    ));
    let _ = std::fs::remove_dir_all(&base);
}

/// T4code-24: interrupts do not fire inside long C builtins, so a budget that only counts interrupts
/// lets a loop of slow builtins (here a quadratic plain `string.find`, allocation-free) run for
/// minutes. The run must end on the wall clock with the default limits.
#[test]
fn long_builtins_end_on_the_wall_clock() {
    let start = std::time::Instant::now();
    let o = run_main(
        "local hay = string.rep('a', 100000) local needle = string.rep('a', 5000) .. 'b' \
         while true do string.find(hay, needle, 1, true) end",
    );
    let took = start.elapsed();
    let e = error_of(&o);
    assert!(e.contains("wall-clock"), "{e}");
    assert!(took < std::time::Duration::from_secs(20), "took {took:?}");
}

/// T4code-24: one builtin call that alone outlives the deadline (quadratic plain `find`, tens of
/// seconds) cannot be interrupted; `run` must still return on time, abandon the thread and keep the
/// lines written before.
#[test]
fn a_single_stuck_builtin_is_abandoned_on_time() {
    let limits = Limits {
        wall: std::time::Duration::from_millis(500),
        ..Limits::default()
    };
    let start = std::time::Instant::now();
    let o = run_with(
        "out('before') local hay = string.rep('a', 1200000) \
         local needle = string.rep('a', 600000) .. 'b' string.find(hay, needle, 1, true) out('after')",
        &limits,
    );
    let took = start.elapsed();
    let e = error_of(&o);
    assert!(e.contains("abandoned"), "{e}");
    assert_eq!(o.lines, ["before"]);
    assert!(took < std::time::Duration::from_secs(5), "took {took:?}");
}
