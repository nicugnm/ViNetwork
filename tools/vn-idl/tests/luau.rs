// SPDX-License-Identifier: MIT OR Apache-2.0
//! The generated Luau (ADR-0006 §5 "Luau binding", the one binding TS and Luau share) compiles
//! on mlua's Luau, and the glue builds the expected module tables from a mock host table:
//! ungranted capabilities are absent, results unwrap or become values, hooks register tokens,
//! modules are frozen, and generated `@gen` / `@plugin` modules route through `host["@call"]`.

mod common;

use std::sync::{Arc, Mutex};

use mlua::{Function, Lua, MultiValue, Table, Value, Variadic};

fn luau_files(dir: &std::path::Path) -> Vec<(String, String)> {
    common::files_under(dir)
        .into_iter()
        .filter(|p| p.ends_with(".luau"))
        .map(|p| {
            let text = std::fs::read_to_string(dir.join(&p)).unwrap();
            (p, text)
        })
        .collect()
}

#[test]
fn every_generated_luau_file_compiles() {
    let lua = Lua::new();
    let mut n = 0;
    for dir in [
        common::root().join("sdk/types/luau"),
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/acme/luau"),
    ] {
        for (path, text) in luau_files(&dir) {
            if let Err(e) = lua.load(&text).set_name(&path).into_function() {
                panic!("{path} does not compile: {e}");
            }
            n += 1;
        }
    }
    assert!(n >= 12, "only {n} Luau files found");
}

type Calls = Arc<Mutex<Vec<String>>>;

fn load(lua: &Lua, rel: &str) -> Value {
    let path = common::root().join("sdk/types/luau").join(rel);
    let text = std::fs::read_to_string(&path).unwrap();
    lua.load(&text).set_name(rel).eval::<Value>().unwrap()
}

fn record(
    lua: &Lua,
    calls: &Calls,
    name: &'static str,
    ret: fn(&Lua) -> mlua::Result<MultiValue>,
) -> Function {
    let calls = calls.clone();
    lua.create_function(move |lua, args: Variadic<Value>| {
        let shown: Vec<String> = args
            .iter()
            .map(|v| match v {
                Value::Integer(i) => i.to_string(),
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.to_string_lossy(),
                Value::Nil => "nil".into(),
                other => other.type_name().to_string(),
            })
            .collect();
        calls
            .lock()
            .unwrap()
            .push(format!("{name}({})", shown.join(",")));
        ret(lua)
    })
    .unwrap()
}

/// The runtime half of the prelude in yield mode: `take(pending)` returns the mocked result of the
/// call that returned `pending` (here always the leases `acquire` result, or `(true, nil)`).
fn yield_rt(lua: &Lua) -> Table {
    let rt = lua.create_table().unwrap();
    rt.set("mode", "yield").unwrap();
    let take = lua
        .create_function(|lua, pending: i64| {
            if pending == 7 {
                let lease = lua.create_table()?;
                lease.set("key", "door")?;
                lease.set("epoch", 3)?;
                Ok(MultiValue::from_vec(vec![
                    Value::Boolean(true),
                    Value::Table(lease),
                ]))
            } else {
                Ok(MultiValue::from_vec(vec![Value::Boolean(true), Value::Nil]))
            }
        })
        .unwrap();
    rt.set("take", take).unwrap();
    rt
}

fn load_prelude(lua: &Lua, text: &str) -> Table {
    lua.load(text)
        .set_name("prelude.luau")
        .into_function()
        .unwrap()
        .call(yield_rt(lua))
        .unwrap()
}

/// Calls `f(args...)` the way the runtime runs a task: on its own coroutine, resumed once more
/// after an async host call yielded.
fn run_task(lua: &Lua, f: &Function, args: MultiValue) -> mlua::Result<MultiValue> {
    let runner: Function = lua
        .load(
            r#"
            local f = ...
            local co = coroutine.create(f)
            local function step(ok, ...)
                if not ok then error((...), 0) end
                if coroutine.status(co) == "dead" then return ... end
                return step(coroutine.resume(co))
            end
            return function(...) return step(coroutine.resume(co, ...)) end
            "#,
        )
        .into_function()?
        .call(f.clone())?;
    runner.call(args)
}

fn sim_module(granted: &[&'static str]) -> (Lua, Table, Table, Calls) {
    let lua = Lua::new();
    let path = common::root().join("sdk/types/luau/prelude.luau");
    let prelude = load_prelude(&lua, &std::fs::read_to_string(path).unwrap());
    let glue: Function = match load(&lua, "sim.luau") {
        Value::Function(f) => f,
        other => panic!("glue returned {other:?}"),
    };
    let calls: Calls = Arc::default();
    let host = lua.create_table().unwrap();
    for key in granted {
        let f = match *key {
            // async: the raw function starts the call and returns its pending id
            "vn:leases/leases#acquire" => record(&lua, &calls, key, |_| {
                Ok(MultiValue::from_vec(vec![Value::Integer(7)]))
            }),
            "vn:entities/entities#position" => record(&lua, &calls, key, |lua| {
                Ok(MultiValue::from_vec(vec![
                    Value::Boolean(false),
                    Value::String(lua.create_string("not-found")?),
                ]))
            }),
            "vn:runtime/lifecycle#on-start" | "vn:timers/timers#after" => {
                record(&lua, &calls, key, |lua| {
                    Ok(MultiValue::from_vec(vec![Value::Table(
                        lua.create_table()?,
                    )]))
                })
            }
            _ => record(&lua, &calls, key, |_| Ok(MultiValue::new())),
        };
        host.set(*key, f).unwrap();
    }
    let module: Table = glue.call((host, prelude.clone())).unwrap();
    (lua, module, prelude, calls)
}

#[test]
fn glue_binds_only_granted_capabilities() {
    let (_lua, m, _p, calls) = sim_module(&["vn:runtime/log#info", "vn:leases/leases#acquire"]);
    let log: Table = m.get("log").unwrap();
    let info: Function = log.get("info").unwrap();
    info.call::<()>("hello").unwrap();
    assert!(
        log.get::<Value>("debug").unwrap().is_nil(),
        "ungranted member must be absent"
    );
    assert!(
        m.get::<Value>("http").unwrap().is_nil(),
        "ungranted namespace must be absent"
    );
    assert!(m.get::<Value>("kv").unwrap().is_nil());
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        ["vn:runtime/log#info(hello)"]
    );
}

#[test]
fn results_unwrap_or_become_values() {
    let (lua, m, prelude, _calls) =
        sim_module(&["vn:leases/leases#acquire", "vn:entities/entities#position"]);
    // `@vn errors=value`: { ok = true, value = ... }
    let leases: Table = m.get("leases").unwrap();
    let acquire: Function = leases.get("acquire").unwrap();
    assert!(
        acquire
            .call::<Value>(("door", lua.create_table().unwrap()))
            .is_err(),
        "an async call outside a task cannot suspend"
    );
    let out = run_task(
        &lua,
        &acquire,
        MultiValue::from_vec(vec![
            Value::String(lua.create_string("door").unwrap()),
            Value::Table(lua.create_table().unwrap()),
        ]),
    )
    .unwrap();
    let Some(Value::Table(r)) = out.into_iter().next() else {
        panic!("acquire returned no table")
    };
    assert!(r.get::<bool>("ok").unwrap());
    let lease: Table = r.get("value").unwrap();
    assert_eq!(lease.get::<i64>("epoch").unwrap(), 3);
    // default: throw a VnError carrying the WIT error value
    let entities: Table = m.get("entities").unwrap();
    let position: Function = entities.get("position").unwrap();
    assert!(position.call::<Value>(7).is_err());
    let check: Function = lua
        .load("local p, f = ...; local ok, e = pcall(f, 7); return ok, p.isError(e), p.kind(e)")
        .into_function()
        .unwrap();
    let (ok, is_err, kind): (bool, bool, Option<String>) = check.call((prelude, position)).unwrap();
    assert!(!ok && is_err);
    assert_eq!(kind.as_deref(), Some("not-found"));
}

#[test]
fn hooks_register_tokens_and_dispatch() {
    let (lua, m, prelude, calls) = sim_module(&["vn:runtime/lifecycle#on-start"]);
    let script: Function = lua
        .load(
            r#"
            local vn, prelude = ...
            local seen = {}
            vn.on("resource.start", function(info) table.insert(seen, info.reloaded) end)
            local ok = pcall(vn.on, "no.suchHook", function() end)
            -- the runtime delivers through the token the host stored
            prelude.dispatch(1, { reloaded = true })
            return ok, seen[1]
            "#,
        )
        .into_function()
        .unwrap();
    let (ok, reloaded): (bool, bool) = script.call((m, prelude)).unwrap();
    assert!(!ok, "unknown hooks raise");
    assert!(reloaded);
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        ["vn:runtime/lifecycle#on-start(1,nil)"]
    );
}

#[test]
fn modules_are_frozen() {
    let (lua, m, _p, _c) = sim_module(&["vn:runtime/log#info"]);
    let f: Function = lua
        .load("local m = ...; m.log = nil")
        .into_function()
        .unwrap();
    assert!(
        f.call::<()>(m.clone()).is_err(),
        "module table must be frozen"
    );
    let f: Function = lua
        .load("local m = ...; m.log.info = nil")
        .into_function()
        .unwrap();
    assert!(f.call::<()>(m).is_err(), "namespace tables must be frozen");
}

#[test]
fn generated_resource_modules_route_through_call() {
    let lua = Lua::new();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/acme/luau");
    let prelude = load_prelude(
        &lua,
        &std::fs::read_to_string(dir.join("prelude.luau")).unwrap(),
    );
    let glue: Function = lua
        .load(std::fs::read_to_string(dir.join("gen/acme-shop.luau")).unwrap())
        .eval()
        .unwrap();
    let calls: Calls = Arc::default();
    let host = lua.create_table().unwrap();
    host.set(
        "@call",
        record(&lua, &calls, "@call", |_| {
            // the service call is async (this is its pending id), the export synchronous (a
            // truthy `ok`); `take` then reports `(true, nil)`
            Ok(MultiValue::from_vec(vec![Value::Integer(1), Value::Nil]))
        }),
    )
    .unwrap();
    let m: Table = glue.call((host, prelude)).unwrap();
    let schema: Table = m.get("BuyRequest").unwrap();
    assert_eq!(
        schema.get::<String>("id").unwrap(),
        "acme:shop/types.buy-request"
    );
    assert_eq!(schema.get::<String>("kind").unwrap(), "net-event");
    let script: Function = lua
        .load(
            r#"
            local m = ...
            m.shops.keyed("north").restock("north", 5, 2)
            m.catalog.priceHint(9)
            "#,
        )
        .into_function()
        .unwrap();
    run_task(&lua, &script, MultiValue::from_vec(vec![Value::Table(m)])).unwrap();
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        [
            "@call(service,acme:shop/shops#restock,north,nil,north,5,2)",
            "@call(export,acme:shop/catalog#price-hint,nil,nil,9)"
        ]
    );
}
