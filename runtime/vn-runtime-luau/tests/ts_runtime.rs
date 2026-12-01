// SPDX-License-Identifier: MIT OR Apache-2.0
//! TypeScript compiled by vn-tsc against the generated typings (`sdk/types/ts`), run on the production Luau host
//! (ADR-0004 §b, D8; ADR-0006 §5 "TS reaches it through vn-tsc"). The fixture `tests/ts/src/sim/main.ts` compiles
//! to `tests/ts/out` (`node tests/ts/build.mjs`; `--check` fails when stale). A `.ts` manifest entry runs in promise
//! mode: `await` on host calls and `sleep` settles from the job queue, host errors reject with the prelude's
//! `VnError`, host promises are thenables.

mod common;

use core::time::Duration;

use common::*;
use vn_runtime_core::bundle::Bundle;
use vn_runtime_core::events::HookName;
use vn_runtime_core::executor::{EntryContext, LoadRequest};
use vn_runtime_core::fakes::Sent;
use vn_runtime_core::idl::Val;
use vn_runtime_core::manifest::Manifest;
use vn_runtime_core::schema::{Direction, EventSchema, Field, FieldType, RecordSchema};
use vn_runtime_core::value::Value;
use vn_types::{PlayerId, SessionId};

const MAIN: &str = include_str!("ts/out/src/sim/main.luau");
const LUALIB: &str = include_str!("ts/out/lualib_bundle.luau");

fn events() -> Vec<EventSchema> {
    vec![
        EventSchema::new(
            "ts-app/types.buy",
            Direction::ClientToSim,
            5,
            5,
            64,
            RecordSchema::new(
                "buy",
                vec![Field::new("count", FieldType::Int { min: 1, max: 10 })],
            ),
        )
        .unwrap(),
        EventSchema::new(
            "ts-app/types.toast",
            Direction::SimToClient,
            10,
            10,
            128,
            RecordSchema::new(
                "toast",
                vec![Field::new("text", FieldType::String { max_len: 64 })],
            ),
        )
        .unwrap(),
    ]
}

fn ts_request() -> LoadRequest {
    let text = "[resource]\nname = \"ts-app\"\nversion = \"1.0.0\"\napi = \"1.0\"\n\
                [sides.sim]\nentry = \"src/sim/main.ts\"\n[capabilities]\nrequest = [\"kv\"]\n";
    let mut req = request(Manifest::parse(text).unwrap(), &[]);
    req.bundle =
        Bundle::new([("src/sim/main.luau", MAIN), ("lualib_bundle.luau", LUALIB)]).unwrap();
    req.events = events();
    req
}

#[test]
fn compiled_typescript_runs_the_generated_sdk_in_promise_mode() {
    let h = harness();
    h.exec.load(ts_request()).unwrap();
    for _ in 0..12 {
        h.step(Duration::from_millis(5));
    }
    h.assert_clean();
    assert_eq!(
        h.infos("ts-app"),
        [
            "module loaded",
            "start reloaded=false",
            "slept",
            "set v1",
            "get hello v1",
            "cas threw true conflict",
            "validation threw true validation",
            "before then",
            "then 1",
        ],
        "{:#?}",
        h.logs()
    );
}

#[test]
fn compiled_typescript_handles_typed_events_and_hooks() {
    let h = harness();
    h.exec.load(ts_request()).unwrap();
    for _ in 0..12 {
        h.step(Duration::from_millis(5));
    }
    let base = h.infos("ts-app").len();
    h.exec
        .deliver_client_event(
            PlayerId::new(4).unwrap(),
            &rid("ts-app"),
            "ts-app/types.buy",
            Value::record([("count", Value::Number(2.0))]),
            EntryContext {
                session: SessionId::new(9).ok(),
                ..EntryContext::default()
            },
        )
        .unwrap();
    h.exec.dispatch_hook(
        HookName::PlayerJoined,
        Value::record([
            ("player", Value::Number(4.0)),
            ("session", Value::Number(9.0)),
        ]),
        EntryContext::default(),
    );
    for _ in 0..10 {
        h.step(Duration::from_millis(5));
    }
    h.assert_clean();
    assert_eq!(
        h.infos("ts-app")[base..],
        ["buy 2 by 4 session 9", "joined 4 ticks>=2 true"],
        "{:#?}",
        h.logs()
    );
    let sent = h.fakes.net.sent.borrow();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1, Sent::Player(4));
    assert_eq!(sent[0].3.get("text"), &Val::str("bought 2"));
}

// ---- TypeScript service sides ---------------------------------------------------------------------------------------

const SERVICE: &str = include_str!("ts/out-service/src/service/orders.luau");
const SERVICE_LUALIB: &str = include_str!("ts/out-service/lualib_bundle.luau");

/// A service executor running the compiled `tests/ts/src/service/orders.ts` (promise mode).
fn ts_service() -> Harness {
    let h = harness_with(
        Opts {
            side: vn_runtime_core::side::Side::Service,
            ..Opts::default()
        },
        None,
    );
    let text = "[resource]\nname = \"ts-svc\"\nversion = \"1.0.0\"\napi = \"1.0\"\n\
                [sides.service.orders]\nentry = \"src/service/orders.ts\"\nplacement = \"singleton\"\n";
    let mut req = request(Manifest::parse(text).unwrap(), &[]);
    req.bundle = Bundle::new([
        ("src/service/orders.luau", SERVICE),
        ("lualib_bundle.luau", SERVICE_LUALIB),
    ])
    .unwrap();
    h.exec.load(req).unwrap();
    h.step(Duration::from_millis(5));
    h.assert_clean();
    h
}

type CallReply = Option<Result<Vec<u8>, vn_runtime_core::vn_api::services::call::CallError>>;

/// `services-dispatch.on-call` of the `orders` service, as the service runtime delivers a turn.
fn ts_call(h: &Harness, method: &str) -> vn_runtime_core::idl::HostFuture<CallReply> {
    use vn_runtime_core::vn_api::services::services_dispatch::Dispatch as _;
    use vn_runtime_core::vn_api::types::{core as vcore, server as vserver};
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
    h.exec
        .deliver()
        .to(&rid("ts-svc"))
        .matching("service", Val::str("orders"))
        .on_call(method.into(), Vec::new(), ctx)
}

fn poll_once<T>(fut: &mut vn_runtime_core::idl::HostFuture<T>) -> core::task::Poll<T> {
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    fut.as_mut().poll(&mut cx)
}

/// Regression (wave 4b): an `async` TypeScript serve handler returns a promise at once. The runtime answered the
/// turn with that promise table instead of waiting for it, so every TypeScript service method that awaited anything
/// (KV, HTTP, a sleep) returned garbage or nothing. It now answers with the value the promise settles to, and a
/// handler that throws answers nothing (as a Luau handler that errors does).
#[test]
fn compiled_typescript_async_service_handlers_answer_when_their_promise_settles() {
    let h = ts_service();
    let mut placed = ts_call(&h, "place");
    assert!(
        poll_once(&mut placed).is_pending(),
        "the handler is awaiting its sleep: no answer yet ({:#?})",
        h.logs()
    );
    let mut failed = ts_call(&h, "fail");
    assert!(poll_once(&mut failed).is_pending());
    for _ in 0..4 {
        h.step(Duration::from_millis(50));
    }
    match poll_once(&mut placed) {
        core::task::Poll::Ready(r) => {
            assert_eq!(r, Some(Ok(b"late:place".to_vec())), "{:#?}", h.logs());
        }
        core::task::Poll::Pending => panic!("not answered after the await: {:#?}", h.logs()),
    }
    match poll_once(&mut failed) {
        core::task::Poll::Ready(r) => assert_eq!(r, None, "a rejected handler answers nothing"),
        core::task::Poll::Pending => panic!("a rejected handler never answered: {:#?}", h.logs()),
    }
    assert_eq!(
        h.infos("ts-svc"),
        ["start place", "start fail", "end place", "end fail"]
    );
}

/// Regression (wave 4b): a TypeScript service turn whose caller gave up (the service runtime drops the turn at its
/// 20 s deadline) still resumed after its `await`, so the rest of the handler ran and committed after the deadline
/// (contracts §5.2 "then no turn commits"). The settlement of an abandoned turn is dropped: nothing after the
/// `await` runs.
#[test]
fn an_abandoned_typescript_service_turn_never_continues_past_an_await() {
    let h = ts_service();
    let mut turn = ts_call(&h, "place");
    assert!(poll_once(&mut turn).is_pending());
    drop(turn); // the caller's deadline passed
    for _ in 0..4 {
        h.step(Duration::from_millis(50));
    }
    assert_eq!(
        h.infos("ts-svc"),
        ["start place"],
        "the abandoned turn ran on: {:#?}",
        h.logs()
    );
    // The service still serves new turns.
    let mut next = ts_call(&h, "next");
    for _ in 0..4 {
        h.step(Duration::from_millis(50));
    }
    match poll_once(&mut next) {
        core::task::Poll::Ready(r) => assert_eq!(r, Some(Ok(b"late:next".to_vec()))),
        core::task::Poll::Pending => panic!("a new turn was not answered: {:#?}", h.logs()),
    }
}

// ---- TypeScript connection hook (J3) ----------------------------------------------------------------------------

const GATE: &str = include_str!("ts/out-service/src/service/gate.luau");

/// Records what a hook's `join.defer` / `join.update` reached (the embedder's pending join).
#[derive(Default)]
struct JoinRec(std::sync::Mutex<Vec<String>>);

impl vn_runtime_core::join::PendingJoinHost for JoinRec {
    fn defer(&self, m: Option<vn_runtime_core::join::Message>) {
        self.0.lock().unwrap().push(format!("defer {m:?}"));
    }
    fn update(&self, m: Option<vn_runtime_core::join::Message>) {
        self.0.lock().unwrap().push(format!("update {m:?}"));
    }
}

/// J3 (ADR-0004 rev 4.2 §d.4.1) from TypeScript: the compiled `connection.onRequest` handler gets the live
/// `pending-join` handle (`join.defer(m)` compiles to `join:defer(m)`), defers at once, awaits 30 s and decides.
#[test]
fn a_typescript_connection_hook_defers_through_the_live_handle_and_decides_later() {
    use vn_runtime_core::join::{Decision, Message, PendingJoinHost};
    let h = harness_with(
        Opts {
            side: vn_runtime_core::side::Side::Service,
            ..Opts::default()
        },
        None,
    );
    let text = "[resource]\nname = \"ts-gate\"\nversion = \"1.0.0\"\napi = \"1.0\"\n[capabilities]\nrequest = \
                [\"connection.hook\"]\n[sides.service.gate]\nentry = \"src/service/gate.ts\"\nplacement = \"singleton\"\n";
    let mut req = request(Manifest::parse(text).unwrap(), &[]);
    req.bundle = Bundle::new([
        ("src/service/gate.luau", GATE),
        ("lualib_bundle.luau", SERVICE_LUALIB),
    ])
    .unwrap();
    req.approval
        .capabilities
        .insert(vn_runtime_core::capability::Capability::ConnectionHook);
    h.exec.load(req).unwrap();
    h.step(Duration::from_millis(5));
    h.assert_clean();

    let ok = std::sync::Arc::new(JoinRec::default());
    let old = std::sync::Arc::new(JoinRec::default());
    let host = |r: &std::sync::Arc<JoinRec>| -> std::sync::Arc<dyn PendingJoinHost> { r.clone() };
    let mut accepted =
        h.exec
            .deliver_join_request(PlayerId::new(7).unwrap(), Vec::new(), "1".into(), host(&ok));
    let mut denied = h.exec.deliver_join_request(
        PlayerId::new(8).unwrap(),
        Vec::new(),
        "0".into(),
        host(&old),
    );
    h.step(Duration::from_millis(5));
    assert!(poll_once(&mut accepted).is_pending(), "{:#?}", h.logs());
    assert_eq!(
        *ok.0.lock().unwrap(),
        [format!(
            "defer {:?}",
            Some(Message::Text("checking player 7".into()))
        )]
    );
    for _ in 0..31 {
        h.step(Duration::from_secs(1));
    }
    match poll_once(&mut accepted) {
        core::task::Poll::Ready(d) => assert_eq!(d, Some(Decision::Accept), "{:#?}", h.logs()),
        core::task::Poll::Pending => panic!("not decided after the await: {:#?}", h.logs()),
    }
    match poll_once(&mut denied) {
        core::task::Poll::Ready(d) => assert_eq!(
            d,
            Some(Decision::Deny(Message::Text(
                "update your client to build 1".into()
            )))
        ),
        core::task::Poll::Pending => panic!("not decided: {:#?}", h.logs()),
    }
    assert_eq!(ok.0.lock().unwrap().len(), 2, "defer then update");
    assert_eq!(h.exec.live_joins(), 0);
    h.assert_clean();
}
