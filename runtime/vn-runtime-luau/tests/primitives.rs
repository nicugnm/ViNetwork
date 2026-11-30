// SPDX-License-Identifier: MIT OR Apache-2.0
//! The generic primitives through the generated binding (contracts §5.3 P1-P9, §5.12; ADR-0004 §d.2, §h;
//! ADR-0006 §5): grants, allow-lists, caller context, idempotency keys, fences, typed events, exports ACLs,
//! `script.eval` gating (provenance, RES-14), and the per-side module surface. Scripts call the generated SDK
//! (`sdk/types/luau/<side>.d.luau`) exactly.

mod common;

use std::collections::BTreeSet;
use std::rc::Rc;

use common::*;
use vn_runtime_core::capability::{Approval, Capability};
use vn_runtime_core::events::HookName;
use vn_runtime_core::executor::{EntryContext, LoadError};
use vn_runtime_core::fakes::{CompletionMode, Sent};
use vn_runtime_core::host::Receipt;
use vn_runtime_core::idl::Val;
use vn_runtime_core::manifest::ConfigValue;
use vn_runtime_core::provenance::{ProvenanceRecord, PublisherId, SourcePackage};
use vn_runtime_core::schema::{Direction, EventSchema, Field, FieldType, RecordSchema};
use vn_runtime_core::side::{Profile, Side};
use vn_runtime_core::value::Value;
use vn_types::{EntityId, PlayerId, SpaceId, SpaceKind, SpaceRef};

const MS: core::time::Duration = core::time::Duration::from_millis(1);

fn settle(h: &Harness) {
    for _ in 0..5 {
        h.step(MS);
    }
}

#[test]
fn http_goes_through_the_allow_list_with_idempotency_keys() {
    let h = harness();
    h.load(
        "web",
        "[capabilities]\nrequest = [\"http\"]\n[capabilities.http]\ndestinations = [\"api.acme.example\"]\n",
        r#"
        local vn = require("@vn/sim")
        vn.on("resource.start", function()
            local r = vn.http.fetch("https://api.acme.example/orders", {
                method = "post", body = "{}", idempotent = true, idem = "order-1",
                headers = { { name = "Content-Type", value = "application/json" } },
            })
            print("status " .. r.value.status .. " " .. buffer.tostring(r.value.body))
            for _, url in { "https://evil.example/", "http://api.acme.example/", "https://user@api.acme.example/",
                            "https://api.acme.example:8443/" } do
                local refused = vn.http.fetch(url)
                print("refused " .. tostring(refused.ok) .. " " .. refused.error.tag)
            end
            local ok, e = pcall(vn.http.fetch, "https://api.acme.example/", { headers = { { name = "Host", value = "x" } } })
            print("host header " .. tostring(ok) .. " " .. e.error)
            local ok2, e2 = pcall(vn.http.fetch, "https://api.acme.example/", { method = "connect" })
            print("bad method " .. e2.error)
        end)
        "#,
    )
    .unwrap();
    settle(&h);
    assert_eq!(
        h.infos("web"),
        [
            "status 200 ok",
            "refused false destination-denied",
            "refused false destination-denied",
            "refused false destination-denied",
            "refused false destination-denied",
            "host header false denied",
            "bad method validation",
        ],
        "{:#?}",
        h.logs()
    );
    let reqs = h.fakes.http.requests.borrow();
    assert_eq!(reqs.len(), 1, "refused requests never reach egress");
    assert_eq!(reqs[0].0, "https://api.acme.example/orders");
    assert_eq!(
        reqs[0].2, "order-1",
        "the idempotency key travels to egress"
    );
}

fn receipt_ctx() -> EntryContext {
    EntryContext {
        player: Some(PlayerId::new(9).unwrap()),
        receipt: Receipt::new(vec![1, 2, 3]),
        ..EntryContext::default()
    }
}

#[test]
fn plugin_calls_need_per_method_grants_and_carry_context() {
    let h = harness();
    h.fakes.plugins.register(
        "acme-bank",
        "bank",
        "credit",
        Rc::new(|_ctx, args| Ok([b"credited:".as_slice(), args].concat())),
    );
    h.load(
        "heist",
        "[capabilities]\nrequest = [\"plugin:acme-bank/bank#credit\"]\n",
        r#"
        local vn = require("@vn/sim")
        local bank = { plugin = "acme-bank", service = "bank" }
        vn.on("player.joined", function(ev)
            local key = vn.durableKey({ "vault-1", "3", "share", tostring(ev.player) })
            local r = vn.plugins.call(bank, "credit", "2500", { idem = key })
            print("credit " .. buffer.tostring(r))
            local ok, e = pcall(vn.plugins.call, bank, "debit", "1")
            print("debit " .. tostring(ok) .. " " .. vn.kind(e))
            local ok2 = pcall(require, "@plugin/other")
            print("other " .. tostring(ok2))
        end)
        "#,
    )
    .unwrap();
    h.exec.dispatch_hook(
        HookName::PlayerJoined,
        Value::record([
            ("player", Value::Number(9.0)),
            ("session", Value::Number(1.0)),
        ]),
        receipt_ctx(),
    );
    settle(&h);
    assert_eq!(
        h.infos("heist"),
        [
            "credit credited:2500",
            "debit false not-permitted",
            "other false"
        ],
        "{:#?}",
        h.logs()
    );
    let ctxs = h.fakes.plugins.contexts.borrow();
    assert_eq!(
        ctxs.len(),
        1,
        "the refused method never reached the plugin host"
    );
    let (ctx, opts) = &ctxs[0];
    assert_eq!(
        ctx.player(),
        PlayerId::new(9).ok(),
        "P6: the acting player is asserted"
    );
    assert_eq!(
        ctx.receipt().map(|r| r.as_bytes().to_vec()),
        Some(vec![1, 2, 3]),
        "P6: the inbound receipt is forwarded"
    );
    assert_eq!(ctx.resource().as_str(), "heist");
    let idem = opts.as_ref().and_then(|o| o.idem.as_ref()).unwrap();
    assert_eq!(idem.0.len(), 64, "a durable key: {idem:?}");
}

#[test]
fn durable_keys_are_deterministic_and_domain_separated() {
    let h = harness();
    let src = r#"
        local vn = require("@vn/sim")
        print(vn.durableKey({ "lease", "4", "slot" }))
        print(vn.durableKey({ "lease", "4", "slot" }))
        local ok, e = pcall(vn.durableKey, { "lease", 4 })
        print("number part " .. tostring(ok) .. " " .. e.error)
        local parts = {} for i = 1, 17 do parts[i] = "p" end
        local ok2, e2 = pcall(vn.durableKey, parts)
        print("17 parts " .. tostring(ok2) .. " " .. e2.error)
    "#;
    h.load("a", "", src).unwrap();
    h.load("b", "", src).unwrap();
    let a = h.infos("a");
    let b = h.infos("b");
    assert_eq!(a[0], a[1]);
    assert_ne!(a[0], b[0], "keys are domain-separated by resource");
    assert_eq!(
        a[2], "number part false validation",
        "parts are strings (IDL list<string>)"
    );
    assert_eq!(
        a[3], "17 parts false validation",
        "the IDL max-len=16 is enforced"
    );
}

fn layer() -> SpaceRef {
    SpaceRef::new(SpaceId::new(2).unwrap(), SpaceKind::Layer).unwrap()
}

fn arrived(e: u64) -> Value {
    Value::record([
        ("entity", Value::Number(e as f64)),
        ("reason", Value::str("handoff")),
    ])
}

#[test]
fn fenced_kv_writes_are_admitted_only_with_a_current_lease() {
    let h = harness();
    let e = EntityId::new(5).unwrap();
    h.fakes.leases.place(e, layer());
    h.load(
        "vault",
        "[capabilities]\nrequest = [\"leases\", \"kv\"]\n",
        r#"
        local vn = require("@vn/sim")
        vn.on("entity.arrived", function(ev)
            local r = vn.leases.acquire("vault-1", { holder = { entity = ev.entity }, ttlS = 60 })
            print("acquired " .. tostring(r.ok) .. " epoch " .. r.value.epoch)
            local v = vn.kv.set("vault-1", "open", { fence = r.value })
            print("fenced write v" .. v)
            local again = vn.leases.acquire("vault-1", { holder = { entity = ev.entity }, ttlS = 60 })
            print("second acquire " .. tostring(again.ok) .. " " .. again.error.tag)
            vn.leases.release(r.value)
            local ok, err = pcall(vn.kv.set, "vault-1", "again", { fence = r.value })
            print("stale write " .. tostring(ok) .. " " .. vn.kind(err))
            local empty = vn.leases.acquire("k", { holder = { scene = {} }, ttlS = 60 })
            print("empty scene " .. tostring(empty.ok))
            local ok3, e3 = pcall(vn.leases.acquire, "k", { holder = { entity = ev.entity }, ttlS = 60, extra = 1 })
            print("unknown field " .. e3.error)
        end)
        "#,
    )
    .unwrap();
    h.exec.dispatch_hook(
        HookName::EntityArrived,
        arrived(5),
        EntryContext {
            entity: Some(e),
            space: Some(layer()),
            ..EntryContext::default()
        },
    );
    // One pump completes one awaited call.
    settle(&h);
    settle(&h);
    assert_eq!(
        h.infos("vault"),
        [
            "acquired true epoch 1",
            "fenced write v1",
            "second acquire false denied",
            "stale write false stale-lease",
            "empty scene false",
            "unknown field validation",
        ],
        "{:#?}",
        h.logs()
    );
    assert_eq!(
        h.fakes.kv.peek(&rid("vault"), "vault-1").as_deref(),
        Some(&b"open"[..])
    );
}

#[test]
fn kv_namespaces_are_per_resource_and_foreign_ones_need_a_grant() {
    let h = harness();
    h.fakes.kv.put(&rid("prefs"), "theme", b"dark");
    h.fakes.kv.put(&rid("prefs"), "secret", b"s");
    h.load(
        "reader",
        "[capabilities]\nrequest = [\"kv\", \"kv:prefs/theme:r\"]\n",
        r#"
        local vn = require("@vn/sim")
        vn.on("resource.start", function()
            print("own " .. tostring(vn.kv.get("theme")))
            local e = vn.kv.get("theme", { of = "prefs" })
            print("granted " .. buffer.tostring(e.value))
            local ok, err = pcall(vn.kv.get, "secret", { of = "prefs" })
            print("ungranted " .. vn.kind(err))
            local ok2, err2 = pcall(vn.kv.set, "theme", "light", { of = "prefs" })
            print("read-only " .. vn.kind(err2))
            local ok3, err3 = pcall(vn.kv.set, string.rep("k", 257), "v")
            print("long key " .. err3.error)
        end)
        "#,
    )
    .unwrap();
    settle(&h);
    assert_eq!(
        h.infos("reader"),
        [
            "own nil",
            "granted dark",
            "ungranted not-permitted",
            "read-only not-permitted",
            "long key validation",
        ],
        "{:#?}",
        h.logs()
    );
    assert_eq!(
        h.fakes.kv.peek(&rid("prefs"), "theme").as_deref(),
        Some(&b"dark"[..])
    );
}

fn door_event() -> EventSchema {
    EventSchema::new(
        "doors/events.opened",
        Direction::Local,
        0,
        0,
        1024,
        RecordSchema::new(
            "opened",
            vec![Field::new("door", FieldType::Int { min: 0, max: 10 })],
        ),
    )
    .unwrap()
}

#[test]
fn local_events_are_typed_and_need_a_dependency() {
    let h = harness();
    h.exec
        .load(request_with_events(
            manifest("doors", "sim", ""),
            &[(
                "main.luau",
                r#"
                local vn = require("@vn/sim")
                local Opened = { id = "doors/events.opened" }
                vn.events.on(Opened, function(p) print("self heard " .. p.door) end)
                vn.on("player.joined", function()
                    vn.events.emit(Opened, { door = 3 })
                    local ok, e = pcall(vn.events.emit, Opened, { door = 99 })
                    print("invalid " .. e.error)
                    local ok2, e2 = pcall(vn.events.emit, { id = "doors/events.closed" }, {})
                    print("undeclared " .. e2.error)
                    local ok3, e3 = pcall(vn.events.emit, "doors/events.opened", { door = 1 })
                    print("a bare id " .. e3.error)
                end)
                "#,
            )],
            vec![door_event()],
        ))
        .unwrap();
    h.load(
        "alarm",
        "[dependencies]\ndoors = \"^1\"\n",
        "local vn = require('@vn/sim') vn.events.on({ id = 'doors/events.opened' }, function(p) print('alarm ' .. p.door) end)",
    )
    .unwrap();
    h.load(
        "stranger",
        "",
        "local vn = require('@vn/sim') local ok, e = pcall(vn.events.on, { id = 'doors/events.opened' }, function() end) print('stranger ' .. e.error)",
    )
    .unwrap();
    h.exec
        .dispatch_hook(HookName::PlayerJoined, Value::Nil, EntryContext::default());
    assert_eq!(h.infos("alarm"), ["alarm 3"]);
    assert_eq!(
        h.infos("doors"),
        [
            "self heard 3",
            "invalid validation",
            "undeclared not-found",
            "a bare id invalid-arguments",
        ],
        "{:#?}",
        h.logs()
    );
    assert_eq!(h.infos("stranger"), ["stranger not-found"]);
}

fn toast() -> EventSchema {
    EventSchema::new(
        "ui/events.toast",
        Direction::SimToClient,
        100,
        100,
        256,
        RecordSchema::new(
            "toast",
            vec![Field::new("text", FieldType::String { max_len: 64 })],
        ),
    )
    .unwrap()
}

#[test]
fn server_to_client_emits_are_validated_and_never_world_wide() {
    let h = harness();
    h.exec
        .load(request_with_events(
            manifest("ui", "sim", ""),
            &[(
                "main.luau",
                r#"
                local vn = require("@vn/sim")
                local Toast = { id = "ui/events.toast" }
                vn.net.emitTo(3, Toast, { text = "hi" })
                vn.net.emitNear(5, 20, Toast, { text = "near" })
                local cases = {
                    function() vn.net.emitSpace({ id = 1, kind = "base" }, Toast, { text = "all" }) end,
                    function() vn.net.emitNear(5, 5000, Toast, { text = "far" }) end,
                    function() vn.net.emitTo(3, Toast, { text = string.rep("x", 100) }) end,
                    function() vn.net.emitTo(3.5, Toast, { text = "fraction" }) end,
                    function() vn.net.emitTo(3, { id = "ui/events.secret" }, { text = "undeclared" }) end,
                }
                for _, f in cases do local ok, e = pcall(f) print("refused " .. tostring(ok) .. " " .. e.error) end
                "#,
            )],
            vec![toast()],
        ))
        .unwrap();
    assert_eq!(
        h.infos("ui"),
        [
            "refused false denied",
            "refused false validation",
            "refused false validation",
            "refused false validation",
            "refused false not-found",
        ],
        "{:#?}",
        h.logs()
    );
    let sent = h.fakes.net.sent.borrow();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[0].1, Sent::Player(3));
    assert_eq!(sent[1].1, Sent::Near(5, 20.0));
    assert_eq!(sent[0].3.get("text"), &Val::str("hi"));
}

#[test]
fn exports_are_acl_checked_and_need_a_declared_dependency() {
    let h = harness();
    h.load(
        "map",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.exports.provide("route", function(caller, args)
            return { ok = true, value = caller .. ":" .. buffer.tostring(args) .. ":3" }
        end)
        vn.exports.provide("broken", function() return 42 end)
        vn.exports.provide("refuses", function() return { ok = false, error = { tag = "not-permitted" } } end)
        "#,
    )
    .unwrap();
    h.load(
        "app",
        "[dependencies]\nmap = \"^1\"\n",
        r#"
        local vn = require("@vn/sim")
        print("route " .. buffer.tostring(vn.exports.invoke("map", "route", "from=a")))
        local ok, e = pcall(vn.exports.invoke, "map", "broken", "")
        print("broken " .. vn.kind(e))
        local ok2, e2 = pcall(vn.exports.invoke, "map", "refuses", "")
        print("refuses " .. vn.kind(e2))
        local ok3, e3 = pcall(vn.exports.invoke, "map", "route", { f = function() end })
        print("function arg " .. e3.error)
        local cyc = {} cyc.self = cyc
        local ok4, e4 = pcall(vn.exports.invoke, "map", "route", cyc)
        print("cyclic arg " .. e4.error)
        local ok5, e5 = pcall(require, "@gen/map")
        print("no generated module " .. tostring(ok5))
        "#,
    )
    .unwrap();
    h.load(
        "stranger",
        "",
        r#"
        local vn = require("@vn/sim")
        local ok, e = pcall(vn.exports.invoke, "map", "route", "x")
        print("stranger " .. vn.kind(e))
        print("stranger gen " .. tostring((pcall(require, "@gen/map"))))
        "#,
    )
    .unwrap();
    assert_eq!(
        h.infos("app"),
        [
            "route app:from=a:3",
            "broken other",
            "refuses not-permitted",
            "function arg validation",
            "cyclic arg validation",
            "no generated module false",
        ],
        "{:#?}",
        h.logs()
    );
    assert_eq!(
        h.infos("stranger"),
        ["stranger not-permitted", "stranger gen false"]
    );
}

#[test]
fn generated_dependency_modules_come_from_the_resources_own_bundle() {
    let h = harness();
    h.load("map", "", "").unwrap();
    let glue = r#"
        return function(host, prelude)
            return table.freeze({ Stock = prelude.schema("map/types.stock", "component"),
                                  ping = function() return host["@call"]("export", "map/api#ping", nil, nil) end })
        end
    "#;
    h.exec
        .load(request(
            manifest("app", "sim", "[dependencies]\nmap = \"^1\"\n"),
            &[
                (
                    "main.luau",
                    r#"
                    local vn = require("@vn/sim")
                    local map = require("@gen/map")
                    print("schema " .. map.Stock.id)
                    assert(require("@gen/map") == map, "loaded once")
                    local ok, e = pcall(map.ping)
                    print("typed call " .. tostring(ok) .. " " .. e.error)
                    "#,
                ),
                ("gen/map.luau", glue),
            ],
        ))
        .unwrap();
    h.assert_clean();
    assert_eq!(
        h.infos("app"),
        ["schema map/types.stock", "typed call false unavailable"]
    );
}

#[test]
fn a_resource_loads_its_own_generated_schema_module() {
    // Every template and example imports `@gen/<own name>` (ADR-0006 §5); wave 2 refused it unless the resource
    // listed itself as a dependency. A foreign resource's module stays refused.
    let h = harness();
    h.load("other", "", "").unwrap();
    let glue = r#"
        return function(host, prelude)
            return table.freeze({ Hello = prelude.schema("acme:app/types.hello", "net-event") })
        end
    "#;
    h.exec
        .load(request(
            manifest("acme-app", "sim", ""),
            &[
                (
                    "main.luau",
                    r#"
                    local gen = require("@gen/acme-app")
                    print("own " .. gen.Hello.id)
                    print("foreign " .. tostring((pcall(require, "@gen/other"))))
                    "#,
                ),
                ("gen/acme-app.luau", glue),
            ],
        ))
        .unwrap();
    h.assert_clean();
    assert_eq!(
        h.infos("acme-app"),
        ["own acme:app/types.hello", "foreign false"]
    );
}

#[test]
fn config_values_and_overrides() {
    let h = harness();
    let extra = "[config.max_orders]\ntype = \"int\"\ndefault = 10\nmin = 1\nmax = 100\n";
    h.load(
        "a",
        extra,
        "local c = require('@vn/sim').config local v = c.get('max_orders') print(v.tag, v.val, c.get('nope'))",
    )
    .unwrap();
    let mut req = request(
        manifest("b", "sim", extra),
        &[(
            "main.luau",
            "print(require('@vn/sim').config.get('max_orders').val)",
        )],
    );
    req.config.insert("max_orders".into(), ConfigValue::Int(50));
    h.exec.load(req).unwrap();
    assert_eq!(h.infos("a"), ["number 10 nil"]);
    assert_eq!(h.infos("b"), ["50"]);
}

fn production() -> Harness {
    harness_with(
        Opts {
            profile: Profile::Production,
            ..Opts::default()
        },
        None,
    )
}

fn approved(caps: &[Capability]) -> Approval {
    Approval {
        capabilities: caps.iter().cloned().collect::<BTreeSet<_>>(),
        ..Approval::default()
    }
}

#[test]
fn production_eval_needs_first_party_provenance() {
    let h = production();
    let extra = "[capabilities]\nrequest = [\"script.eval\"]\n";
    let src = r#"
        local vn = require('@vn/sim')
        print(tostring(vn.script ~= nil))
        if vn.script then
            local r = vn.script.eval("calc", "return 6 * 7")
            print("eval " .. r)
            local ok, e = pcall(vn.script.eval, "bad", "return (")
            print("syntax " .. e.error.tag)
            local ok2, e2 = pcall(vn.script.eval, "req", "return require('@vn/sim')")
            print("impure " .. e2.error.tag)
        end
    "#;
    let mut third = request(manifest("third", "sim", extra), &[("main.luau", src)]);
    third.approval = approved(&[Capability::ScriptEval]);
    h.exec.load(third).unwrap();
    let mut first = request(manifest("first", "sim", extra), &[("main.luau", src)]);
    first.approval = approved(&[Capability::ScriptEval]);
    first.provenance = Some(ProvenanceRecord {
        operator: PublisherId("operator".into()),
        packages: vec![SourcePackage {
            name: "first".into(),
            publisher: PublisherId("operator".into()),
            digest: [0; 32],
        }],
    });
    h.exec.load(first).unwrap();
    assert_eq!(
        h.infos("third"),
        ["false"],
        "unknown provenance: no eval entry point"
    );
    let infos = h.infos("first");
    assert_eq!(infos[0], "true");
    assert!(infos.contains(&"eval 42".to_owned()), "{infos:?}");
    assert!(infos.contains(&"syntax syntax".to_owned()), "{infos:?}");
    assert!(
        infos.contains(&"impure runtime".to_owned()),
        "eval'd code gets pure modules only: {infos:?}"
    );
    // Unapproved capabilities refuse the load in production.
    let err = h
        .exec
        .load(request(
            manifest("greedy", "sim", "[capabilities]\nrequest = [\"kv\"]\n"),
            &[("main.luau", "")],
        ))
        .unwrap_err();
    assert!(matches!(err, LoadError::Capabilities(..)), "{err}");
}

const DEST: &str = "[capabilities.http]\ndestinations = [\"api.acme.example\"]\n";

#[test]
fn eval_and_http_are_exclusive_across_dependencies() {
    let h = harness();
    // Within one resource the manifest itself is refused; across resources the world policy refuses the load.
    let text = format!(
        "[resource]\nname = \"both\"\nversion = \"1.0.0\"\napi = \"1.0\"\n[sides.sim]\nentry = \"main.luau\"\n\
         [capabilities]\nrequest = [\"script.eval\", \"http\"]\n{DEST}"
    );
    assert!(vn_runtime_core::manifest::Manifest::parse(&text).is_err());
    h.load(
        "fetcher",
        &format!("[capabilities]\nrequest = [\"http\"]\n{DEST}"),
        "",
    )
    .unwrap();
    let err = h
        .load(
            "evaler",
            "[dependencies]\nfetcher = \"^1\"\n[capabilities]\nrequest = [\"script.eval\"]\n",
            "",
        )
        .unwrap_err();
    assert!(
        matches!(err, LoadError::Policy(_)),
        "RES-14 across a dependency: {err}"
    );
}

#[test]
fn each_side_sees_only_its_module_and_primitives() {
    let client = harness_with(
        Opts {
            side: Side::Client,
            ..Opts::default()
        },
        None,
    );
    client
        .load(
            "hud",
            "",
            r#"
            local vn = require("@vn/client")
            assert(vn.kv == nil and vn.http == nil and vn.script == nil and vn.leases == nil and vn.plugins == nil)
            assert(vn.net.emit ~= nil and vn.net.emitTo == nil, "clients emit to the server only")
            assert(vn.timers.after ~= nil and vn.timers.arm == nil, "entity timers are sim-only")
            assert(not pcall(require, "@vn/sim"))
            assert(not pcall(vn.on, "entity.arrived", function() end), "sim hooks do not exist on clients")
            print("done")
            "#,
        )
        .unwrap();
    client.assert_clean();
    assert_eq!(client.infos("hud"), ["done"]);

    let service = harness_with(
        Opts {
            side: Side::Service,
            ..Opts::default()
        },
        None,
    );
    service
        .load(
            "orders",
            "",
            r#"
            local vn = require("@vn/service")
            assert(vn.services.call ~= nil and vn.services.serve ~= nil and vn.timers.arm == nil)
            local ok, e = pcall(vn.on, "entity.arrived", function() end)
            assert(not ok and e.error == "unknown-hook", "sim hooks do not fire on services")
            local ok2, e2 = pcall(vn.on, "connection.request", function() end)
            assert(not ok2 and e2.error == "unknown-hook", "connection hooks need connection.hook")
            print("done")
            "#,
        )
        .unwrap();
    service.assert_clean();
    assert_eq!(service.infos("orders"), ["done"]);
}

#[test]
fn client_events_are_validated_before_dispatch() {
    let h = harness();
    let ev = EventSchema::new(
        "shop/types.buy",
        Direction::ClientToSim,
        2,
        2,
        128,
        RecordSchema::new(
            "buy",
            vec![Field::new("count", FieldType::Int { min: 1, max: 5 })],
        ),
    )
    .unwrap();
    h.exec
        .load(request_with_events(
            manifest("shop", "sim", ""),
            &[(
                "main.luau",
                "local vn = require('@vn/sim') vn.net.on({ id = 'shop/types.buy' }, function(p, m, ctx) print('buy ' .. m.count .. ' ' .. p .. ' ' .. ctx.session) end)",
            )],
            vec![ev],
        ))
        .unwrap();
    let p = PlayerId::new(4).unwrap();
    let send = |n: f64| {
        h.exec.deliver_client_event(
            p,
            &rid("shop"),
            "shop/types.buy",
            Value::record([("count", Value::Number(n))]),
            EntryContext {
                session: vn_types::SessionId::new(7).ok(),
                ..EntryContext::default()
            },
        )
    };
    assert!(send(2.0).is_ok());
    assert!(send(99.0).is_err(), "range-checked at ingest");
    assert!(send(1.5).is_err(), "ints are integral");
    assert!(send(3.0).is_ok());
    assert!(send(3.0).is_err(), "rate-limited (burst 2)");
    assert_eq!(h.infos("shop"), ["buy 2 4 7", "buy 3 4 7"]);
    assert_eq!(h.exec.bus_counters().client_invalid, 2);
}

#[test]
fn res5_a_late_outer_effect_lands_but_nested_fenced_writes_are_refused() {
    // ADR-0004 RES-5: the actor leaves after the outer fenced call was admitted; a later fenced KV write is refused
    // at its own linearization point; the outer effect lands within the deadline.
    let h = harness();
    let e = EntityId::new(5).unwrap();
    h.fakes.leases.place(e, layer());
    *h.fakes.plugins.mode.borrow_mut() = CompletionMode::Deferred;
    h.fakes.plugins.register(
        "acme-bank",
        "bank",
        "credit",
        Rc::new(|_c, _a| Ok(b"ok".to_vec())),
    );
    h.load(
        "vault",
        "[capabilities]\nrequest = [\"leases\", \"kv\", \"plugin:acme-bank/bank#credit\"]\n",
        r#"
        local vn = require("@vn/sim")
        vn.on("entity.arrived", function(ev)
            local lease = vn.leases.acquire("vault-1", { holder = { entity = ev.entity }, ttlS = 60 }).value
            vn.timers.after(2, function()
                local ok, err = pcall(vn.kv.set, "vault-1", "x", { fence = lease })
                print("nested " .. tostring(ok) .. " " .. vn.kind(err))
            end)
            local res = vn.plugins.call({ plugin = "acme-bank", service = "bank" }, "credit", "1", { fence = lease })
            print("outer landed " .. buffer.tostring(res))
        end)
        "#,
    )
    .unwrap();
    h.exec.dispatch_hook(
        HookName::EntityArrived,
        arrived(5),
        EntryContext {
            entity: Some(e),
            space: Some(layer()),
            ..EntryContext::default()
        },
    );
    h.step(MS); // lease granted; the outer call is admitted at the plugin host and parked
    assert_eq!(h.fakes.plugins.deferred.len(), 1);
    let other = SpaceRef::new(SpaceId::new(3).unwrap(), SpaceKind::Layer).unwrap();
    h.fakes.leases.place(e, other); // the actor leaves
    settle(&h);
    assert_eq!(
        h.infos("vault"),
        ["nested false stale-lease"],
        "{:#?}",
        h.logs()
    );
    assert_eq!(h.fakes.plugins.deferred.release(), 1);
    settle(&h);
    assert_eq!(
        h.infos("vault"),
        ["nested false stale-lease", "outer landed ok"]
    );
}
