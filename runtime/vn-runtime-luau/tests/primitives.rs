// SPDX-License-Identifier: MIT OR Apache-2.0
//! The generic primitives through the Luau binding (contracts §5.3 P1-P9, §5.12; ADR-0004 §d.2, §h): grants,
//! allow-lists, caller context, idempotency keys, fences, typed events, exports ACLs, `script.eval` gating
//! (provenance, RES-14), and the per-side module surface.

mod common;

use std::collections::BTreeSet;
use std::rc::Rc;

use common::*;
use vn_runtime_core::capability::{Approval, Capability};
use vn_runtime_core::events::{HookName, NetTarget};
use vn_runtime_core::executor::{EntryContext, LoadError};
use vn_runtime_core::host::Receipt;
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
                method = "POST", body = "{}", idempotent = true, idem = "order-1",
                headers = { ["Content-Type"] = "application/json" },
            })
            print("status " .. r.status)
            for _, url in { "https://evil.example/", "http://api.acme.example/", "https://user@api.acme.example/",
                            "https://api.acme.example:8443/" } do
                local ok, e = pcall(vn.http.fetch, url)
                print("refused " .. tostring(not ok) .. " " .. e.class)
            end
            local ok, e = pcall(vn.http.fetch, "https://api.acme.example/", { headers = { Host = "x" } })
            print("host header " .. e.class)
        end)
        "#,
    )
    .unwrap();
    settle(&h);
    assert_eq!(
        h.infos("web"),
        [
            "status 200",
            "refused true CapabilityError",
            "refused true DeniedError",
            "refused true DeniedError",
            "refused true CapabilityError",
            "host header DeniedError",
        ]
    );
    let reqs = h.fakes.http.requests.borrow();
    assert_eq!(reqs.len(), 1, "refused requests never reach egress");
    assert_eq!(reqs[0].0.host, "api.acme.example");
    assert_eq!(
        reqs[0].1, "order-1",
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
        Rc::new(|_ctx, args| {
            Ok(Value::record([
                ("ok", Value::Bool(true)),
                ("units", args.get("units").cloned().unwrap_or_default()),
            ]))
        }),
    );
    h.load(
        "heist",
        "[capabilities]\nrequest = [\"plugin:acme-bank/bank#credit\"]\n",
        r#"
        local vn = require("@vn/sim")
        local bank = require("@plugin/acme-bank").bank
        vn.on("player.joined", function(_, ctx)
            local key = vn.durableKey("vault-1", 3, "share", ctx.player)
            local r = bank.credit({ units = 2500 }, { idem = key, receipt = ctx.receipt })
            print("credit " .. tostring(r.ok) .. " " .. r.units)
            local ok, e = pcall(bank.debit, { units = 1 })
            print("debit " .. e.class)
            local ok2, e2 = pcall(require, "@plugin/other")
            print("other " .. tostring(ok2))
        end)
        "#,
    )
    .unwrap();
    h.exec
        .dispatch_hook(HookName::PlayerJoined, Value::Nil, receipt_ctx());
    settle(&h);
    assert_eq!(
        h.infos("heist"),
        ["credit true 2500", "debit CapabilityError", "other false"]
    );
    let ctxs = h.fakes.plugins.contexts.borrow();
    assert_eq!(ctxs.len(), 1);
    assert_eq!(
        ctxs[0].player(),
        PlayerId::new(9).ok(),
        "P6: the acting player is asserted"
    );
    assert_eq!(
        ctxs[0].receipt().map(|r| r.as_bytes().to_vec()),
        Some(vec![1, 2, 3])
    );
    assert_eq!(ctxs[0].resource().as_str(), "heist");
    assert!(ctxs[0].idem().as_str().len() <= 64);
}

#[test]
fn durable_keys_are_deterministic_and_domain_separated() {
    let h = harness();
    let src = r#"
        local vn = require("@vn/sim")
        print(vn.durableKey("lease", 4, "slot"))
        print(vn.durableKey("lease", 4, "slot"))
        print(vn.durableKey("lease", 4.0, "slot"))
    "#;
    h.load("a", "", src).unwrap();
    h.load("b", "", src).unwrap();
    let a = h.infos("a");
    let b = h.infos("b");
    assert_eq!(a[0], a[1]);
    assert_eq!(a[0], a[2], "integral numbers have one spelling");
    assert_ne!(a[0], b[0], "keys are domain-separated by resource");
}

fn layer() -> SpaceRef {
    SpaceRef::new(SpaceId::new(2).unwrap(), SpaceKind::Layer).unwrap()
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
        vn.on("entity.arrived", function(p, ctx)
            local r = vn.leases.acquire("vault-1", { holder = { entity = p.entity }, ttlS = 60 })
            print("acquired " .. tostring(r.ok) .. " epoch " .. r.lease.epoch)
            local w = vn.kv.set("vault-1", "open", { fence = r.lease })
            print("fenced write v" .. w.version)
            local again = vn.leases.acquire("vault-1", { holder = { entity = p.entity }, ttlS = 60 })
            print("second acquire " .. tostring(again.ok))
            vn.leases.release(r.lease)
            local ok, err = pcall(vn.kv.set, "vault-1", "again", { fence = r.lease })
            print("stale write " .. tostring(ok) .. " " .. err.class)
            local ok2, err2 = pcall(vn.leases.acquire, "k", { holder = { scene = {} }, ttlS = 60 })
            print("empty scene " .. err2.class)
        end)
        "#,
    )
    .unwrap();
    h.exec.dispatch_hook(
        HookName::EntityArrived,
        Value::record([
            ("entity", Value::Number(5.0)),
            ("reason", Value::str("handoff")),
        ]),
        EntryContext {
            entity: Some(e),
            space: Some(layer()),
            ..EntryContext::default()
        },
    );
    settle(&h);
    assert_eq!(
        h.infos("vault"),
        [
            "acquired true epoch 1",
            "fenced write v1",
            "second acquire false",
            "stale write false StaleLeaseError",
            "empty scene ValidationError",
        ]
    );
    assert_eq!(
        h.fakes.kv.peek(&rid("vault"), "vault-1").as_deref(),
        Some(&b"open"[..])
    );
}

fn door_event() -> EventSchema {
    EventSchema::new(
        "opened",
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
                vn.events.on("opened", function(p) print("self heard " .. p.door) end)
                vn.on("player.joined", function()
                    vn.events.emit("opened", { door = 3 })
                    local ok, e = pcall(vn.events.emit, "opened", { door = 99 })
                    print("invalid " .. e.class)
                    local ok2, e2 = pcall(vn.events.emit, "closed", {})
                    print("undeclared " .. e2.class)
                end)
                "#,
            )],
            vec![door_event()],
        ))
        .unwrap();
    h.load(
        "alarm",
        "[dependencies]\ndoors = \"^1\"\n",
        "local vn = require('@vn/sim') vn.events.on('opened', function(p, owner) print('alarm ' .. owner .. ' ' .. p.door) end, 'doors')",
    )
    .unwrap();
    h.load(
        "stranger",
        "",
        "local vn = require('@vn/sim') local ok, e = pcall(vn.events.on, 'opened', function() end, 'doors') print('stranger ' .. e.class)",
    )
    .unwrap();
    h.exec
        .dispatch_hook(HookName::PlayerJoined, Value::Nil, EntryContext::default());
    assert_eq!(h.infos("alarm"), ["alarm doors 3"]);
    assert_eq!(
        h.infos("doors"),
        [
            "self heard 3",
            "invalid ValidationError",
            "undeclared NotFoundError"
        ]
    );
    assert_eq!(h.infos("stranger"), ["stranger DeniedError"]);
}

fn toast() -> EventSchema {
    EventSchema::new(
        "toast",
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
                vn.net.emitTo(3, "toast", { text = "hi" })
                vn.net.emitNear(5, 20, "toast", { text = "near" })
                local cases = {
                    function() vn.net.emitSpace({ id = 1, kind = "base" }, "toast", { text = "all" }) end,
                    function() vn.net.emitNear(5, 5000, "toast", { text = "far" }) end,
                    function() vn.net.emitTo(3, "toast", { text = string.rep("x", 100) }) end,
                    function() vn.net.emitTo(0, "toast", { text = "zero" }) end,
                    function() vn.net.emitSpace({ id = 1, kind = "layer" }, "toast", { text = "forged" }) end,
                }
                for _, f in cases do local ok, e = pcall(f) print("refused " .. e.class) end
                "#,
            )],
            vec![toast()],
        ))
        .unwrap();
    assert_eq!(
        h.infos("ui"),
        [
            "refused DeniedError",
            "refused ValidationError",
            "refused ValidationError",
            "refused ValidationError",
            "refused ValidationError",
        ]
    );
    let sent = h.fakes.net.sent.borrow();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].1, NetTarget::Player(PlayerId::new(3).unwrap()));
}

#[test]
fn exports_are_acl_checked_and_need_a_declared_dependency() {
    let h = harness();
    h.load(
        "map",
        "",
        r#"
        local vn = require("@vn/sim")
        vn.exports.provide("route", function(a) return { from = a.from, hops = 3 } end, { "dependents" })
        vn.exports.provide("internal", function() return 1 end)
        "#,
    )
    .unwrap();
    h.load(
        "app",
        "[dependencies]\nmap = \"^1\"\n",
        r#"
        local map = require("@gen/map")
        print("hops " .. map.route({ from = "a" }).hops)
        local ok, e = pcall(map.internal, {})
        print("internal " .. e.class)
        local ok2, e2 = pcall(map.route, { f = function() end })
        print("function arg " .. e2.class)
        local cyc = {} cyc.self = cyc
        local ok3, e3 = pcall(map.route, cyc)
        print("cyclic arg " .. e3.class)
        "#,
    )
    .unwrap();
    h.load(
        "stranger",
        "",
        "local ok, e = pcall(require, '@gen/map') print('stranger ' .. tostring(ok))",
    )
    .unwrap();
    assert_eq!(
        h.infos("app"),
        [
            "hops 3",
            "internal DeniedError",
            "function arg ValidationError",
            "cyclic arg ValidationError"
        ]
    );
    assert_eq!(h.infos("stranger"), ["stranger false"]);
}

#[test]
fn config_values_and_overrides() {
    let h = harness();
    let extra = "[config.max_orders]\ntype = \"int\"\ndefault = 10\nmin = 1\nmax = 100\n";
    h.load(
        "a",
        extra,
        "print(require('@vn/sim').config.get('max_orders'), require('@vn/sim').config.get('nope'))",
    )
    .unwrap();
    let mut req = request(
        manifest("b", "sim", extra),
        &[(
            "main.luau",
            "print(require('@vn/sim').config.get('max_orders'))",
        )],
    );
    req.config.insert("max_orders".into(), ConfigValue::Int(50));
    h.exec.load(req).unwrap();
    assert_eq!(h.infos("a"), ["10 nil"]);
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
    let src = "print(tostring(require('@vn/sim').eval ~= nil))";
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
    assert_eq!(h.infos("first"), ["true"]);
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
            assert(vn.side == "client")
            assert(vn.kv == nil and vn.http == nil and vn.eval == nil and vn.net == nil and vn.leases == nil)
            assert(vn.timers.every == nil, "entity timers are sim-only")
            assert(not pcall(require, "@vn/sim"))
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
            assert(vn.side == "service" and vn.services ~= nil and vn.timers.every == nil)
            local ok, e = pcall(vn.on, "entity.arrived", function() end)
            assert(not ok and e.class == "ValidationError", "sim hooks do not fire on services")
            vn.on("connection.request", function() end)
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
        "buy",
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
                "local vn = require('@vn/sim') vn.net.on('buy', function(p, m, ctx) print('buy ' .. m.count .. ' ' .. p .. ' ' .. ctx.player) end)",
            )],
            vec![ev],
        ))
        .unwrap();
    let p = PlayerId::new(4).unwrap();
    let send = |n: f64| {
        h.exec.deliver_client_event(
            p,
            &rid("shop"),
            "buy",
            Value::record([("count", Value::Number(n))]),
            EntryContext::default(),
        )
    };
    assert!(send(2.0).is_ok());
    assert!(send(99.0).is_err(), "range-checked at ingest");
    assert!(send(1.5).is_err(), "ints are integral");
    assert!(send(3.0).is_ok());
    assert!(send(3.0).is_err(), "rate-limited (burst 2)");
    assert_eq!(h.infos("shop"), ["buy 2 4 4", "buy 3 4 4"]);
    assert_eq!(h.exec.bus_counters().client_invalid, 2);
}

#[test]
fn res5_a_late_outer_effect_lands_but_nested_fenced_writes_are_refused() {
    // ADR-0004 RES-5: the actor leaves 1 ms after the outer fenced call was admitted; a nested fenced KV write is
    // refused at its own linearization point; the outer effect lands within the deadline.
    let h = harness();
    let e = EntityId::new(5).unwrap();
    h.fakes.leases.place(e, layer());
    *h.fakes.plugins.mode.borrow_mut() = vn_runtime_core::fakes::CompletionMode::Deferred;
    h.fakes.plugins.register(
        "acme-bank",
        "bank",
        "credit",
        Rc::new(|_c, _a| Ok(Value::record([("ok", Value::Bool(true))]))),
    );
    h.load(
        "vault",
        "[capabilities]\nrequest = [\"leases\", \"kv\", \"plugin:acme-bank/bank#credit\"]\n",
        r#"
        local vn = require("@vn/sim")
        local bank = require("@plugin/acme-bank").bank
        vn.on("entity.arrived", function(p)
            local r = vn.leases.acquire("vault-1", { holder = { entity = p.entity }, ttlS = 60 })
            vn.spawn(function()
                local res = bank.credit({ units = 1 }, { fence = r.lease })
                print("outer landed " .. tostring(res.ok))
            end)
            vn.sleep(1)
            local ok, err = pcall(vn.kv.set, "vault-1", "x", { fence = r.lease })
            print("nested " .. tostring(ok) .. " " .. err.class)
        end)
        "#,
    )
    .unwrap();
    h.exec.dispatch_hook(
        HookName::EntityArrived,
        Value::record([
            ("entity", Value::Number(5.0)),
            ("reason", Value::str("handoff")),
        ]),
        EntryContext {
            entity: Some(e),
            space: Some(layer()),
            ..EntryContext::default()
        },
    );
    h.step(MS); // lease granted; the outer call is admitted at the plugin host and parked
    let other = SpaceRef::new(SpaceId::new(3).unwrap(), SpaceKind::Layer).unwrap();
    h.fakes.leases.place(e, other); // the actor leaves
    settle(&h);
    assert_eq!(h.infos("vault"), ["nested false StaleLeaseError"]);
    assert_eq!(h.fakes.plugins.deferred.release(), 1);
    settle(&h);
    assert_eq!(
        h.infos("vault"),
        ["nested false StaleLeaseError", "outer landed true"]
    );
}
