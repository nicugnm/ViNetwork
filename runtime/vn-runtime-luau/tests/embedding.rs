// SPDX-License-Identifier: MIT OR Apache-2.0
//! The embedding API (`vn_runtime_core::embed`): the module is the generated glue, every host call runs the
//! generated validators before an embedder host, embedders deliver through the generated `Dispatch` traits
//! (sync and async), learn about registrations, and client executors exchange net events with the server.

mod common;

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::cell::RefCell;
use std::rc::Rc;

use common::*;
use vn_runtime_core::executor::EntryContext;
use vn_runtime_core::fakes::Sent;
use vn_runtime_core::host::{CallerContext, Hosts, RegistrationSink};
use vn_runtime_core::idl::{HostFuture, Registration, Val};
use vn_runtime_core::schema::{Direction, EventSchema, Field, FieldType, RecordSchema};
use vn_runtime_core::side::Side;
use vn_runtime_core::value::Value;
use vn_runtime_core::vn_api;
use vn_runtime_core::vn_api::kv::kv as vkv;
use vn_types::ResourceId;

const MS: Duration = Duration::from_millis(1);

/// Polls a future that is expected to be ready (the handlers ran synchronously).
fn ready<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("not ready"),
    }
}

fn keys_of(h: &Harness, resource: &str) -> String {
    h.infos(resource).first().cloned().unwrap_or_default()
}

const KEYS: &str = r#"
    local vn = require("@vn/sim")
    local keys = {}
    for k in vn do table.insert(keys, k) end
    table.sort(keys)
    print(table.concat(keys, ","))
"#;

#[test]
fn the_module_is_the_generated_glue_and_follows_hosts_and_grants() {
    let h = harness();
    h.load("all", "[capabilities]\nrequest = [\"kv\", \"leases\", \"http\"]\n[capabilities.http]\ndestinations = [\"x.example\"]\n", KEYS).unwrap();
    h.load("none", "", KEYS).unwrap();
    // Exactly the generated namespaces (sdk/types/luau/sim.luau), no hand-written extras.
    assert_eq!(
        keys_of(&h, "all"),
        "callId,cluster,commands,config,durableKey,entities,events,exports,http,isError,kind,kv,leases,lifecycle,\
         log,net,on,services,sleep,state,time,timers",
        "plugins needs a plugin:<p>/<svc> grant"
    );
    assert_eq!(
        keys_of(&h, "none"),
        "callId,cluster,commands,config,durableKey,entities,events,exports,isError,kind,lifecycle,log,net,on,\
         services,sleep,state,time,timers",
        "grant-gated interfaces are absent without the grant"
    );
    for gone in ["side", "wait", "spawn", "reloadState", "eval", "natives"] {
        assert!(!keys_of(&h, "all").split(',').any(|k| k == gone), "{gone}");
    }
    // Without an embedder host the interface is absent too.
    let bare = harness_with(Opts::default(), Some(Hosts::default()));
    bare.load("bare", "[capabilities]\nrequest = [\"kv\"]\n", KEYS)
        .unwrap();
    assert_eq!(
        keys_of(&bare, "bare"),
        "callId,cluster,commands,config,durableKey,events,exports,isError,kind,lifecycle,log,net,on,sleep,state,\
         time,timers",
        "only registrations (cluster.subscribe, net.on, state.subscribe) and runtime interfaces remain"
    );
}

/// A KV host that counts what reaches it.
#[derive(Default)]
struct CountingKv {
    seen: RefCell<Vec<String>>,
}

impl vkv::Host<CallerContext> for CountingKv {
    fn get(
        &self,
        _ctx: &CallerContext,
        key: vkv::KvKey,
        _opts: Option<vkv::ReadOpts>,
    ) -> HostFuture<Result<Option<vkv::Entry>, vkv::KvError>> {
        self.seen.borrow_mut().push(key);
        Box::pin(core::future::ready(Ok(None)))
    }
    fn set(
        &self,
        _ctx: &CallerContext,
        key: vkv::KvKey,
        _value: Vec<u8>,
        _opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<vkv::KvVersion, vkv::KvError>> {
        self.seen.borrow_mut().push(key);
        Box::pin(core::future::ready(Ok(vkv::KvVersion(1))))
    }
    fn delete(
        &self,
        _ctx: &CallerContext,
        key: vkv::KvKey,
        _opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<bool, vkv::KvError>> {
        self.seen.borrow_mut().push(key);
        Box::pin(core::future::ready(Ok(true)))
    }
    fn list(
        &self,
        _ctx: &CallerContext,
        prefix: vkv::KvKey,
        _opts: Option<vkv::ListOpts>,
    ) -> HostFuture<Result<vkv::Page, vkv::KvError>> {
        self.seen.borrow_mut().push(prefix);
        Box::pin(core::future::ready(Ok(vkv::Page {
            keys: Vec::new(),
            cursor: None,
        })))
    }
}

#[test]
fn every_host_call_runs_the_generated_validators_before_the_host() {
    let kv = Rc::new(CountingKv::default());
    let mut hosts = Hosts::default();
    hosts.api.kv_kv = Some(kv.clone());
    let h = harness_with(Opts::default(), Some(hosts));
    h.load(
        "v",
        "[capabilities]\nrequest = [\"kv\"]\n",
        r#"
        local vn = require("@vn/sim")
        vn.on("resource.start", function()
            local cases = {
                function() return vn.kv.get(string.rep("k", 257)) end,           -- kv-key max-len=256
                function() return vn.kv.set("k", string.rep("v", 16385)) end,    -- value max-len=16384
                function() return vn.kv.set("k", 42) end,                        -- list<u8> type
                function() return vn.kv.list("", { limit = 0 }) end,             -- range=1..1000
                function() return vn.kv.list("", { limit = 1.5 }) end,           -- integral
                function() return vn.kv.set("k", "v", { ifVersion = -1 }) end,   -- safe-int
                function() return vn.kv.set("k", "v", { idem = string.rep("i", 65) }) end, -- idem-key max-len=64
                function() return vn.kv.get("k", { of = "x", typo = 1 }) end,    -- unknown record field
            }
            for i, f in cases do
                local ok, e = pcall(f)
                print(i .. " " .. tostring(ok) .. " " .. e.error)
            end
            vn.kv.get("fine")
            print("valid call reached the host")
        end)
        "#,
    )
    .unwrap();
    for _ in 0..3 {
        h.step(MS);
    }
    let mut want: Vec<String> = (1..=8).map(|i| format!("{i} false validation")).collect();
    want.push("valid call reached the host".into());
    assert_eq!(h.infos("v"), want, "{:#?}", h.logs());
    assert_eq!(
        *kv.seen.borrow(),
        ["fine"],
        "invalid calls never reach the host"
    );
}

#[derive(Default)]
struct Sink {
    seen: RefCell<Vec<String>>,
}

impl RegistrationSink for Sink {
    fn registered(&self, ctx: &CallerContext, id: u64, reg: &Registration) {
        self.seen.borrow_mut().push(format!(
            "+{} {id} {} {:?}",
            ctx.resource(),
            reg.key,
            reg.arg("name")
        ));
    }
    fn cancelled(&self, resource: &ResourceId, id: u64) {
        self.seen.borrow_mut().push(format!("-{resource} {id}"));
    }
}

#[test]
fn embedders_deliver_through_the_generated_dispatch_traits() {
    use vn_api::players::players_dispatch::{Dispatch as _, PlayerJoined};
    use vn_api::runtime::commands_dispatch::{Dispatch as _, Invocation};
    use vn_api::types::core as vcore;

    let sink = Rc::new(Sink::default());
    let mut hosts = ApiFakesHosts::hosts();
    hosts.registrations = Some(sink.clone());
    let h = harness_with(Opts::default(), Some(hosts));
    let src = r#"
        local vn = require("@vn/sim")
        vn.on("player.joined", function(ev) print("joined " .. ev.player .. " session " .. ev.session) end)
        local sub = vn.commands.register("heal", { help = "heal a player" }, function(inv)
            print("heal " .. table.concat(inv.args, " ") .. " by " .. tostring(inv.player))
        end)
        vn.commands.register("other", {}, function() print("other command") end)
        vn.on("player.left", function() sub:cancel() end)
    "#;
    h.load("a", "", src).unwrap();
    h.load(
        "b",
        "",
        "require('@vn/sim').on('player.joined', function(ev) print('b ' .. ev.player) end)",
    )
    .unwrap();
    // Typed hook: every resource's handlers, in load order.
    h.exec
        .deliver()
        .context(EntryContext::default())
        .on_joined(PlayerJoined {
            player: vcore::PlayerId(4),
            session: vcore::SessionId(2),
        });
    assert_eq!(h.infos("a"), ["joined 4 session 2"]);
    assert_eq!(h.infos("b"), ["b 4"]);
    // Scoped by resource and by registration argument.
    h.exec
        .deliver()
        .to(&rid("a"))
        .matching("name", Val::str("heal"))
        .on_command(Invocation {
            player: Some(vcore::PlayerId(4)),
            args: vec!["7".into(), "full".into()],
        });
    assert_eq!(h.infos("a")[1..], ["heal 7 full by 4"]);
    // The sink saw the registrations; a cancelled subscription is gone for deliveries.
    h.exec.dispatch_hook(
        vn_runtime_core::events::HookName::PlayerLeft,
        Value::Nil,
        EntryContext::default(),
    );
    h.exec
        .deliver()
        .matching("name", Val::str("heal"))
        .on_command(Invocation {
            player: None,
            args: vec![],
        });
    assert_eq!(h.infos("a").len(), 2, "cancelled: {:#?}", h.logs());
    {
        let seen = sink.seen.borrow();
        assert!(
            seen.iter().any(|s| s.starts_with("+a ")
                && s.contains("vn:runtime/commands#register")
                && s.contains("heal")),
            "{seen:?}"
        );
        assert_eq!(
            seen.iter().filter(|s| s.starts_with("-a ")).count(),
            1,
            "{seen:?}"
        );
    }
    // Unloading drops the VM: the sink hears about every subscription it still held (player.joined, other).
    h.exec.unload(&rid("a")).unwrap();
    let seen = sink.seen.borrow();
    let added = seen.iter().filter(|s| s.starts_with("+a ")).count();
    let removed = seen.iter().filter(|s| s.starts_with("-a ")).count();
    assert_eq!((added, removed), (4, 4), "{seen:?}");
}

/// The fakes' host set (shorthand).
struct ApiFakesHosts;

impl ApiFakesHosts {
    fn hosts() -> Hosts {
        vn_runtime_core::fakes::ApiFakes::new().hosts()
    }
}

#[test]
fn async_dispatch_functions_return_the_first_handlers_result() {
    use vn_api::services::services_dispatch::Dispatch as _;
    use vn_api::types::{core as vcore, server as vserver};

    let h = harness_with(
        Opts {
            side: Side::Service,
            ..Opts::default()
        },
        None,
    );
    h.load(
        "orders",
        "",
        r#"
        local vn = require("@vn/service")
        vn.services.serve("main", function(method, args, ctx)
            if method == "fail" then return { ok = false, error = { tag = "not-permitted" } } end
            return { ok = true, value = method .. ":" .. buffer.tostring(args) .. ":" .. ctx.resource }
        end)
        "#,
    )
    .unwrap();
    let ctx = vserver::CallerContext {
        resource: "caller".into(),
        side: vserver::Side::Sim,
        node: 1,
        player: None,
        entity: None,
        space: vserver::SpaceRef {
            id: vserver::SpaceId(1),
            kind: vserver::SpaceKind::Base,
        },
        session: None,
        call_id: vcore::CallId("c".into()),
        idem: vcore::IdemKey("i".into()),
        fence: None,
        receipt: None,
        attested: None,
    };
    let d = h
        .exec
        .deliver()
        .to(&rid("orders"))
        .matching("service", Val::str("main"));
    let r = ready(d.on_call("place".into(), b"x1".to_vec(), ctx.clone()));
    assert_eq!(r, Some(Ok(b"place:x1:caller".to_vec())), "{:#?}", h.logs());
    let r = ready(d.on_call("fail".into(), Vec::new(), ctx.clone()));
    assert_eq!(
        r,
        Some(Err(vn_api::services::call::CallError::NotPermitted))
    );
    let nobody = h
        .exec
        .deliver()
        .to(&rid("orders"))
        .matching("service", Val::str("other"));
    assert_eq!(ready(nobody.on_call("x".into(), Vec::new(), ctx)), None);
}

/// Regression (wave 4): an async dispatch whose handler yields (sleeps, awaits KV or HTTP) completes with that
/// handler's result when it finishes. Before the fix `deliver_async` answered `None` as soon as the handler had
/// started, so a service method that awaited anything was reported as having no handler.
#[test]
fn an_async_dispatch_handler_that_yields_answers_when_it_finishes() {
    use vn_api::services::services_dispatch::Dispatch as _;
    use vn_api::types::{core as vcore, server as vserver};

    let h = harness_with(
        Opts {
            side: Side::Service,
            ..Opts::default()
        },
        None,
    );
    h.load(
        "orders",
        "",
        r#"
        local vn = require("@vn/service")
        vn.services.serve("main", function(method, args, ctx)
            vn.sleep(100)
            return { ok = true, value = "late:" .. method }
        end)
        "#,
    )
    .unwrap();
    let ctx = vserver::CallerContext {
        resource: "caller".into(),
        side: vserver::Side::Sim,
        node: 1,
        player: None,
        entity: None,
        space: vserver::SpaceRef {
            id: vserver::SpaceId(1),
            kind: vserver::SpaceKind::Base,
        },
        session: None,
        call_id: vcore::CallId("c".into()),
        idem: vcore::IdemKey("i".into()),
        fence: None,
        receipt: None,
        attested: None,
    };
    let fut = h
        .exec
        .deliver()
        .to(&rid("orders"))
        .matching("service", Val::str("main"))
        .on_call("place".into(), Vec::new(), ctx);
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        fut.as_mut().poll(&mut cx).is_pending(),
        "the handler is asleep: no answer yet"
    );
    h.clock.advance(150 * MS);
    h.exec.begin_tick();
    h.exec.pump();
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(r) => assert_eq!(r, Some(Ok(b"late:place".to_vec())), "{:#?}", h.logs()),
        Poll::Pending => panic!("not answered after the sleep: {:#?}", h.logs()),
    }
}

fn client_events() -> Vec<EventSchema> {
    vec![
        EventSchema::new(
            "hud/types.notice",
            Direction::SimToClient,
            10,
            10,
            128,
            RecordSchema::new(
                "notice",
                vec![Field::new("text", FieldType::String { max_len: 32 })],
            ),
        )
        .unwrap(),
        EventSchema::new(
            "hud/types.click",
            Direction::ClientToSim,
            1,
            2,
            64,
            RecordSchema::new(
                "click",
                vec![Field::new("button", FieldType::Int { min: 1, max: 3 })],
            ),
        )
        .unwrap(),
    ]
}

#[test]
fn client_executors_receive_server_events_and_emit_within_the_rate() {
    let h = harness_with(
        Opts {
            side: Side::Client,
            ..Opts::default()
        },
        None,
    );
    h.exec
        .load(request_with_events(
            manifest("hud", "client", ""),
            &[(
                "main.luau",
                r#"
                local vn = require("@vn/client")
                local Click = { id = "hud/types.click" }
                vn.net.on({ id = "hud/types.notice" }, function(n)
                    print("notice " .. n.text)
                    for i = 1, 3 do
                        local ok, e = pcall(vn.net.emit, Click, { button = 1 })
                        print("click " .. i .. " " .. tostring(ok) .. (ok and "" or (" " .. e.error)))
                    end
                    local ok, e = pcall(vn.net.emit, Click, { button = 9 })
                    print("invalid " .. e.error)
                end)
                "#,
            )],
            client_events(),
        ))
        .unwrap();
    h.exec
        .deliver_server_event(
            &rid("hud"),
            "hud/types.notice",
            Value::record([("text", Value::str("hello"))]),
        )
        .unwrap();
    h.step(MS);
    assert_eq!(
        h.infos("hud"),
        [
            "notice hello",
            "click 1 true",
            "click 2 true",
            "click 3 false rate-limited",
            "invalid validation"
        ],
        "{:#?}",
        h.logs()
    );
    assert!(
        h.exec
            .deliver_server_event(&rid("hud"), "hud/types.click", Value::Nil)
            .is_err(),
        "a client->sim schema is not a server event"
    );
    assert!(
        h.exec
            .deliver_server_event(
                &rid("hud"),
                "hud/types.notice",
                Value::record([("text", Value::str(&"x".repeat(40)))])
            )
            .is_err(),
        "server events are validated against the declared schema"
    );
    let sent = h.fakes.net.sent.borrow();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(
        sent.iter()
            .all(|s| s.1 == Sent::Server && s.2 == "hud/types.click")
    );
}
