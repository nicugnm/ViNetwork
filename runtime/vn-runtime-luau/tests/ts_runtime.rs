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
