// SPDX-License-Identifier: MIT OR Apache-2.0
//! The client ceiling on natives (contracts §5.12, ADR-0004 §h, ADR-0006 §7): `always` classes resolve,
//! `grantable` ones only with their capability, `never` classes (file system, network, unclassified, ...) never,
//! and there is no raw invoke by hash. Natives are the provisional `require("@vn/natives")` module of client VMs
//! (until the ADR-0006 §7 generator). Native names and classes are mock-adapter test data ([INVENTED]; GTA VI
//! natives are [UNKNOWN], Q-005).

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use common::*;
use vn_runtime_core::ceiling::{NativeClass, NativeDecl, NativeThread};
use vn_runtime_core::error::VnError;
use vn_runtime_core::host::{CallerContext, Hosts, NativeHost};
use vn_runtime_core::side::Side;
use vn_runtime_core::value::Value;

#[derive(Default)]
struct Recorder {
    calls: RefCell<Vec<(String, String)>>,
}

impl NativeHost for Recorder {
    fn invoke(
        &self,
        ctx: &CallerContext,
        native: &NativeDecl,
        _args: &Value,
    ) -> Result<Value, VnError> {
        self.calls
            .borrow_mut()
            .push((ctx.resource().to_string(), native.name.clone()));
        Ok(Value::Number(42.0))
    }
}

fn decl(name: &str, class: NativeClass) -> NativeDecl {
    NativeDecl {
        name: name.into(),
        id: None,
        class,
        thread: NativeThread::Game,
    }
}

const PROBE: &str = r#"
    local vn = require("@vn/client")
    local natives = require("@vn/natives")
    local out = {}
    for _, n in { "MOCK_GET_TIME", "MOCK_SET_OWNED", "MOCK_WRITE_FILE", "MOCK_OPEN_SOCKET", "MOCK_MYSTERY" } do
        if natives.has(n) then
            table.insert(out, n .. "=" .. natives.invoke(n, { 1 }))
        else
            local ok, e = pcall(natives.invoke, n, {})
            assert(not ok and vn.isError(e), tostring(e))
            table.insert(out, n .. ":" .. e.error)
        end
    end
    print(table.concat(out, " "))
"#;

#[test]
fn the_ceiling_filters_natives_per_resource() {
    let rec = Rc::new(Recorder::default());
    let natives = vec![
        decl("MOCK_GET_TIME", NativeClass::Pure),
        decl("MOCK_SET_OWNED", NativeClass::WorldOwnedWrite),
        decl("MOCK_WRITE_FILE", NativeClass::FileSystem),
        decl("MOCK_OPEN_SOCKET", NativeClass::Network),
        decl("MOCK_MYSTERY", NativeClass::Unclassified),
    ];
    let h = harness_with(
        Opts {
            side: Side::Client,
            natives,
            ..Opts::default()
        },
        Some(Hosts {
            natives: Some(rec.clone()),
            ..Hosts::default()
        }),
    );
    h.load("hud", "", PROBE).unwrap();
    h.load(
        "driver",
        "[capabilities]\nrequest = [\"world-owned-write\"]\n",
        PROBE,
    )
    .unwrap();
    h.assert_clean();
    assert_eq!(
        h.infos("hud"),
        [
            "MOCK_GET_TIME=42 MOCK_SET_OWNED:capability MOCK_WRITE_FILE:capability \
          MOCK_OPEN_SOCKET:capability MOCK_MYSTERY:capability"
        ]
    );
    assert_eq!(
        h.infos("driver"),
        [
            "MOCK_GET_TIME=42 MOCK_SET_OWNED=42 MOCK_WRITE_FILE:capability \
          MOCK_OPEN_SOCKET:capability MOCK_MYSTERY:capability"
        ],
        "a grantable class needs its capability; never-classes stay out even for granted resources"
    );
    let calls = rec.calls.borrow();
    assert_eq!(
        calls.len(),
        3,
        "refused natives never reach the adapter: {calls:?}"
    );
}

#[test]
fn server_sides_have_no_natives() {
    let rec = Rc::new(Recorder::default());
    let h = harness_with(
        Opts {
            natives: vec![decl("MOCK_GET_TIME", NativeClass::Pure)],
            ..Opts::default()
        },
        Some(Hosts {
            natives: Some(rec),
            ..Hosts::default()
        }),
    );
    h.load(
        "sim",
        "",
        "print(tostring(require('@vn/sim').natives)) print(tostring((pcall(require, '@vn/natives'))))",
    )
    .unwrap();
    assert_eq!(h.infos("sim"), ["nil", "false"]);
}
