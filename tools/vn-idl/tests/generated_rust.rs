// SPDX-License-Identifier: MIT OR Apache-2.0
//! Compiles the checked-in generated Rust (`sdk/types/rust/vn_api.rs` and the acme golden
//! modules) under the workspace lints and the ADR-0001 §4 I0 deny list, and exercises the
//! generated validators, receipt-bind checkers, codec metadata and capability tables.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
#![allow(clippy::unwrap_used, clippy::panic)] // test assertions only; generated modules stay under deny

#[rustfmt::skip] // generated; golden-tested byte for byte
#[path = "../../../sdk/types/rust/vn_api.rs"]
pub mod vn_api;
#[rustfmt::skip] // generated; golden-tested byte for byte
#[path = "golden/acme/rust/gen/acme-shop.rs"]
pub mod acme_shop;
#[rustfmt::skip] // generated; golden-tested byte for byte
#[path = "golden/acme/rust/gen/acme-heist.rs"]
pub mod acme_heist;
#[rustfmt::skip] // generated; golden-tested byte for byte
#[path = "golden/acme/rust/plugin/acme-bank.rs"]
pub mod acme_bank;

use vn_api::support::{Cx, Schema, Validate};

fn buy(item: u16, count: u8) -> acme_shop::types::BuyRequest {
    acme_shop::types::BuyRequest { item, count }
}

fn open(
    counter: u64,
    zoom: f32,
    note: &str,
    shelves: usize,
    discount: Option<u8>,
) -> acme_shop::types::OpenCounter {
    acme_shop::types::OpenCounter {
        counter: vn_api::types::core::EntityId(counter),
        zoom,
        note: note.to_string(),
        shelves: vec![acme_shop::types::Shelf::Food; shelves],
        discount,
    }
}

#[test]
fn ranges_are_inclusive_and_enforced() {
    for (item, count, ok) in [
        (1, 1, true),
        (500, 10, true),
        (0, 1, false),
        (501, 1, false),
        (1, 0, false),
        (1, 11, false),
    ] {
        let r = buy(item, count).validate();
        assert_eq!(r.is_ok(), ok, "item {item} count {count}: {r:?}");
    }
    let e = buy(501, 1).validate().unwrap_err();
    assert_eq!(e.path, "acme:shop/types.buy-request.item");
    assert_eq!(e.rule, "range");
}

#[test]
fn client_events_reject_nonfinite_and_oversize() {
    assert!(open(7, 1.0, "hi", 4, Some(100)).validate().is_ok());
    for (zoom, rule) in [
        (f32::NAN, "finite"),
        (f32::INFINITY, "finite"),
        (f32::NEG_INFINITY, "finite"),
        (0.49, "range"),
        (4.01, "range"),
    ] {
        let e = open(7, zoom, "", 0, None).validate().unwrap_err();
        assert_eq!(e.rule, rule, "zoom {zoom}");
        assert!(e.path.ends_with(".zoom"));
    }
    // -0 is inside 0.5..4? No: below the minimum.
    assert_eq!(
        open(7, -0.0, "", 0, None).validate().unwrap_err().rule,
        "range"
    );
    // entity-id: 1 <= v <= 2^53 - 1
    assert_eq!(
        open(0, 1.0, "", 0, None).validate().unwrap_err().rule,
        "range"
    );
    assert!(
        open(9_007_199_254_740_991, 1.0, "", 0, None)
            .validate()
            .is_ok()
    );
    assert!(
        open(9_007_199_254_740_992, 1.0, "", 0, None)
            .validate()
            .is_err()
    );
    // max-len: bytes of strings (UTF-8), elements of lists
    assert!(open(7, 1.0, &"a".repeat(32), 0, None).validate().is_ok());
    assert_eq!(
        open(7, 1.0, &"a".repeat(33), 0, None)
            .validate()
            .unwrap_err()
            .rule,
        "max-len"
    );
    assert_eq!(
        open(7, 1.0, &"é".repeat(17), 0, None)
            .validate()
            .unwrap_err()
            .rule,
        "max-len"
    );
    assert_eq!(
        open(7, 1.0, "", 5, None).validate().unwrap_err().rule,
        "max-len"
    );
    // option<u8> with a range
    assert_eq!(
        open(7, 1.0, "", 0, Some(101)).validate().unwrap_err().rule,
        "range"
    );
}

#[test]
fn nonfinite_floats_pass_only_outside_client_input() {
    // A server-side record with a float and no range: finite only for client input.
    let v = vn_api::types::core::Vec3 {
        x: f32::NAN,
        y: 0.0,
        z: 0.0,
    };
    let as_server = v.validate_as("t", false);
    let as_client = v.validate_as("t", true);
    assert!(as_server.is_ok(), "{as_server:?}");
    assert_eq!(as_client.unwrap_err().rule, "finite");
}

#[test]
fn schema_metadata_feeds_codecs() {
    let info = <acme_shop::types::OpenCounter as Schema>::INFO;
    assert_eq!(info.id, "acme:shop/types.open-counter");
    assert_eq!(info.kind, "net-event");
    assert_eq!(info.dir, Some("client->sim"));
    assert_eq!(
        (info.rate_per_s, info.burst, info.max_bytes),
        (Some(2), Some(4), Some(96))
    );
    assert_eq!(info.entity_id_fields, &["counter"]);
    assert_eq!(info.reach_fields, &[("counter", "interact")]);
    assert!(info.ordinal.is_some());
    let buy = <acme_shop::types::BuyRequest as Schema>::INFO;
    assert_eq!(buy.attest_audience, Some("plugin:acme-bank/shop"));
    let stock = <acme_shop::types::Stock as Schema>::INFO;
    assert_eq!(
        (
            stock.kind,
            stock.replicate,
            stock.persist,
            stock.space_change
        ),
        ("component", Some("nearby"), Some(true), Some("keep"))
    );
    let hours = <acme_shop::types::Hours as Schema>::INFO;
    assert_eq!(
        (hours.kind, hours.scope, hours.view),
        ("state", Some("world"), Some(true))
    );
    // ordinals are unique within a package
    let mut ords: Vec<u32> = acme_shop::SCHEMAS
        .iter()
        .filter_map(|s| s.ordinal)
        .collect();
    let n = ords.len();
    ords.sort_unstable();
    ords.dedup();
    assert_eq!(ords.len(), n);
    assert_eq!(n, acme_shop::SCHEMAS.len());
}

#[test]
fn receipt_bind_refuses_altered_arguments() {
    let event = buy(42, 2);
    let ok = acme_bank::types::Purchase { item: 42, count: 2 };
    assert!(acme_bank::shop::check_buy_receipt(&ok, &event).is_ok());
    for (item, count, field) in [(43, 2, "p.item"), (42, 3, "p.count")] {
        let e =
            acme_bank::shop::check_buy_receipt(&acme_bank::types::Purchase { item, count }, &event)
                .unwrap_err();
        assert_eq!(e.rule, "receipt-bind");
        assert!(e.detail.contains(field), "{e}");
    }
    let shop = acme_bank::shop::INFO.functions.first().unwrap();
    assert_eq!(shop.receipt, Some("acme:shop/types.buy-request"));
    assert_eq!(
        shop.receipt_bind,
        &[("p.item", "item"), ("p.count", "count")]
    );
    assert!(shop.mutating && !shop.fenced && shop.errors_as_values);
    let credit = acme_bank::bank::INFO.functions.first().unwrap();
    assert!(credit.fenced && credit.mutating);
    assert_eq!(acme_bank::bank::INFO.kind, "plugin-service");
}

#[test]
fn argument_validators_cover_params() {
    let mut cx = Cx::new("vn:runtime/log#info", false);
    assert!(vn_api::runtime::log::validate_info_args(&mut cx, &"x".repeat(4096)).is_ok());
    let mut cx = Cx::new("vn:runtime/log#info", false);
    let e = vn_api::runtime::log::validate_info_args(&mut cx, &"x".repeat(4097)).unwrap_err();
    assert_eq!(
        (e.rule, e.path.as_str()),
        ("max-len", "vn:runtime/log#info.message")
    );
    let mut cx = Cx::new("acme:shop/catalog#price-hint", false);
    assert!(acme_shop::catalog::validate_price_hint_args(&mut cx, &0).is_err());
}

#[test]
fn capability_tables() {
    let find = |p: &str| {
        vn_api::INTERFACES
            .iter()
            .find(|i| i.path == p)
            .copied()
            .unwrap()
    };
    let http = find("vn:http/http");
    assert!(http.grant && http.server_only);
    assert_eq!(http.exclusive_with, Some("script.eval"));
    let eval = find("vn:runtime/eval");
    assert_eq!(eval.capability, "script.eval");
    assert!(eval.first_party_only && eval.server_only && eval.grant);
    assert!(vn_api::EXCLUSIVE.contains(&("http", "script.eval")));
    let log = find("vn:runtime/log");
    assert!(!log.grant && !log.server_only);
    let mv = find("vn:instances/move");
    assert_eq!(mv.unstable, Some("vn-layers"));
    assert!(
        mv.functions
            .iter()
            .any(|f| f.capability == Some("instances.move.locked"))
    );
    // G2: the client world reaches no server-only interface.
    let client = vn_api::WORLDS.iter().find(|w| w.side == "client").unwrap();
    for item in client.imports.iter().chain(client.exports) {
        assert!(
            !find(item.iface).server_only,
            "{} is server-only",
            item.iface
        );
    }
    // shared is a subset of every side
    let shared = vn_api::WORLDS.iter().find(|w| w.side == "shared").unwrap();
    for side in ["client", "sim", "service"] {
        let w = vn_api::WORLDS.iter().find(|w| w.side == side).unwrap();
        for s in shared.imports {
            assert!(
                w.imports.iter().any(|x| x.iface == s.iface),
                "{} not in {side}",
                s.iface
            );
        }
    }
    assert_eq!(vn_api::TRAIN, "0.2.0");
    assert!(
        vn_api::SCHEMA_HASHES
            .iter()
            .all(|(_, h)| h.starts_with("sha256:"))
    );
}

/// A host implements a generated trait; a new WIT function would break this build (ADR-0006 §5).
/// The context is the runtime's caller context; here the resource name.
#[derive(Default)]
struct Log(std::cell::RefCell<Vec<String>>);

impl vn_api::runtime::log::Host<str> for Log {
    fn debug(&self, ctx: &str, message: String) {
        self.0.borrow_mut().push(format!("{ctx} debug {message}"));
    }
    fn info(&self, ctx: &str, message: String) {
        self.0.borrow_mut().push(format!("{ctx} info {message}"));
    }
    fn warn(&self, ctx: &str, message: String) {
        self.0.borrow_mut().push(format!("{ctx} warn {message}"));
    }
    fn error(&self, ctx: &str, message: String) {
        self.0.borrow_mut().push(format!("{ctx} error {message}"));
    }
}

struct Bank;

impl acme_bank::shop::Plugin for Bank {
    fn buy(
        &mut self,
        ctx: &vn_api::types::server::CallerContext,
        p: acme_bank::types::Purchase,
    ) -> vn_api::support::HostFuture<Result<(), acme_bank::types::BankError>> {
        let attested = ctx.attested.is_some();
        Box::pin(async move {
            if attested && p.count > 0 {
                Ok(())
            } else {
                Err(acme_bank::types::BankError::Other)
            }
        })
    }
}

#[test]
fn traits_are_implementable() {
    let l = Log::default();
    vn_api::runtime::log::Host::info(&l, "res", "hello".into());
    assert_eq!(*l.0.borrow(), vec!["res info hello".to_string()]);
    let _ = Bank;
    // enums parse and print their WIT names; unknown cases are rejected
    assert_eq!(
        vn_api::types::server::SpaceKind::parse("interior").map(|k| k.as_str()),
        Some("interior")
    );
    assert!(vn_api::types::server::SpaceKind::parse("vn-unknown").is_none());
}

// ------------------------------------------------------------------ the binding (bind::*)

use vn_api::bind;
use vn_api::support::{CallError, Deliver, HostFuture, Reply, Val};

/// An entities host that answers positions and refuses unknown entities.
struct Ents;

impl vn_api::entities::entities::Host<str> for Ents {
    fn spawn(
        &self,
        _: &str,
        _: vn_api::entities::entities::EntityKind,
        _: vn_api::types::core::Vec3,
        _: vn_api::entities::entities::SpawnOpts,
    ) -> Result<vn_api::types::core::EntityId, vn_api::entities::entities::EntityError> {
        Ok(vn_api::types::core::EntityId(9))
    }
    fn despawn(
        &self,
        _: &str,
        _: vn_api::types::core::EntityId,
    ) -> Result<(), vn_api::entities::entities::EntityError> {
        Ok(())
    }
    fn exists(&self, _: &str, e: vn_api::types::core::EntityId) -> bool {
        e.0 == 9
    }
    fn is_authority(&self, _: &str, _: vn_api::types::core::EntityId) -> bool {
        true
    }
    fn kind_of(
        &self,
        _: &str,
        _: vn_api::types::core::EntityId,
    ) -> Option<vn_api::entities::entities::EntityKind> {
        Some(vn_api::entities::entities::EntityKind::Ped)
    }
    fn position(
        &self,
        _: &str,
        e: vn_api::types::core::EntityId,
    ) -> Result<vn_api::types::core::Vec3, vn_api::entities::entities::EntityError> {
        if e.0 == 9 {
            Ok(vn_api::types::core::Vec3 {
                x: 1.0,
                y: 2.0,
                z: 3.0,
            })
        } else {
            Err(vn_api::entities::entities::EntityError::NotFound)
        }
    }
    fn set_position(
        &self,
        _: &str,
        _: vn_api::types::core::EntityId,
        _: vn_api::types::core::Vec3,
    ) -> Result<(), vn_api::entities::entities::EntityError> {
        Ok(())
    }
    fn heading(
        &self,
        _: &str,
        _: vn_api::types::core::EntityId,
    ) -> Result<f32, vn_api::entities::entities::EntityError> {
        Ok(90.0)
    }
    fn set_heading(
        &self,
        _: &str,
        _: vn_api::types::core::EntityId,
        _: f32,
    ) -> Result<(), vn_api::entities::entities::EntityError> {
        Ok(())
    }
    fn owner(
        &self,
        _: &str,
        _: vn_api::types::core::EntityId,
    ) -> Option<vn_api::types::core::PlayerId> {
        None
    }
}

fn ents() -> bind::Hosts<str> {
    bind::Hosts {
        entities_entities: Some(std::rc::Rc::new(Ents)),
        ..Default::default()
    }
}

#[test]
fn bind_calls_decode_validate_and_encode() {
    let h = ents();
    // a result function: Ok encodes the record, Err the WIT error value
    match bind::call(&h, "res", "vn:entities/entities#position", &[Val::Num(9.0)]).unwrap() {
        Reply::Result(Ok(v)) => {
            assert_eq!(v.get("x"), &Val::Num(1.0));
            assert_eq!(v.get("z"), &Val::Num(3.0));
        }
        other => panic!("{other:?}"),
    }
    match bind::call(&h, "res", "vn:entities/entities#position", &[Val::Num(5.0)]).unwrap() {
        Reply::Result(Err(e)) => assert_eq!(e, vn_api::support::e_case("not-found", None)),
        other => panic!("{other:?}"),
    }
    // a plain function
    match bind::call(&h, "res", "vn:entities/entities#kind-of", &[Val::Num(9.0)]).unwrap() {
        Reply::Value(v) => assert_eq!(v, Val::str("ped")),
        other => panic!("{other:?}"),
    }
    // entity ids are safe ints >= 1: 0, fractions, NaN and strings never reach the host
    for bad in [
        Val::Num(0.0),
        Val::Num(1.5),
        Val::Num(f64::NAN),
        Val::str("9"),
    ] {
        let e = bind::call(
            &h,
            "res",
            "vn:entities/entities#position",
            std::slice::from_ref(&bad),
        );
        assert!(matches!(e, Err(CallError::Invalid(_))), "{bad:?}: {e:?}");
    }
    // records: unknown fields and wrong enum cases are refused; `range` is enforced
    let pos = Val::map([
        ("x", Val::Num(0.0)),
        ("y", Val::Num(0.0)),
        ("z", Val::Num(0.0)),
    ]);
    let ok = bind::call(
        &h,
        "res",
        "vn:entities/entities#spawn",
        &[
            Val::str("ped"),
            pos.clone(),
            Val::map([("heading", Val::Num(90.0))]),
        ],
    );
    assert!(
        matches!(ok, Ok(Reply::Result(Ok(Val::Num(n)))) if n == 9.0),
        "{ok:?}"
    );
    for (kind, opts) in [
        (Val::str("tank"), Val::map([])),
        (Val::str("ped"), Val::map([("haeding", Val::Num(1.0))])),
        (Val::str("ped"), Val::map([("heading", Val::Num(361.0))])),
        (
            Val::str("ped"),
            Val::map([("model", Val::str(&"m".repeat(65)))]),
        ),
    ] {
        let r = bind::call(
            &h,
            "res",
            "vn:entities/entities#spawn",
            &[kind, pos.clone(), opts],
        );
        assert!(matches!(r, Err(CallError::Invalid(_))), "{r:?}");
    }
    // absent hosts and unknown functions
    assert!(matches!(
        bind::call(&h, "res", "vn:kv/kv#get", &[Val::str("k")]),
        Err(CallError::Unavailable("vn:kv/kv"))
    ));
    assert!(matches!(
        bind::call(&h, "res", "vn:kv/kv#nope", &[]),
        Err(CallError::Unknown(_))
    ));
    assert!(matches!(
        bind::call(&h, "res", "vn:timers/timers#after", &[]),
        Err(CallError::Registration)
    ));
    assert!(h.provides("vn:entities/entities") && !h.provides("vn:kv/kv"));
}

#[test]
fn bind_registrations_are_decoded_and_validated() {
    let r = bind::register("vn:timers/timers#after", &[Val::Num(250.0), Val::Num(3.0)]).unwrap();
    assert_eq!(r.target, "vn:timers/timers-dispatch#on-timer");
    assert_eq!(r.handler, 3);
    assert_eq!(r.arg("ms"), &Val::Num(250.0));
    // `@vn param=ms range=0..86400000`
    assert!(
        bind::register(
            "vn:timers/timers#after",
            &[Val::Num(86_400_001.0), Val::Num(1.0)]
        )
        .is_err()
    );
    let hook = bind::register("vn:runtime/lifecycle#on-start", &[Val::Num(1.0)]).unwrap();
    assert_eq!(hook.hook, Some("resource.start"));
    assert_eq!(hook.target, "vn:runtime/lifecycle-dispatch#on-start");
    let row = bind::function("vn:kv/kv#get").unwrap();
    assert!(row.is_async && row.returns_result && !row.registration);
    assert!(
        bind::FUNCTIONS
            .iter()
            .any(|r| r.key == "vn:entities/entity-hooks#on-spawned" && r.registration)
    );
}

/// A runtime-side `Deliver` that records deliveries.
#[derive(Default)]
struct Rec(std::cell::RefCell<Vec<(String, Vec<Val>)>>);

impl Deliver for Rec {
    fn deliver(&self, target: &'static str, args: Vec<Val>) -> Option<Val> {
        self.0.borrow_mut().push((target.to_string(), args));
        Some(Val::Bytes(b"state".to_vec()))
    }
    fn deliver_async(&self, _: &'static str, _: Vec<Val>) -> HostFuture<Option<Val>> {
        Box::pin(async { None })
    }
}

#[test]
fn dispatch_traits_deliver_typed_values() {
    use vn_api::runtime::lifecycle_dispatch::{Dispatch, StartInfo};
    let r = Rec::default();
    r.on_start(StartInfo { reloaded: true });
    assert_eq!(r.on_before_reload(), Some(Some(b"state".to_vec())));
    let seen = r.0.borrow();
    assert_eq!(seen[0].0, "vn:runtime/lifecycle-dispatch#on-start");
    assert_eq!(seen[0].1, vec![Val::map([("reloaded", Val::Bool(true))])]);
}
