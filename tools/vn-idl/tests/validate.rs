// SPDX-License-Identifier: MIT OR Apache-2.0
//! The IR-driven validator (ADR-0006 §8): it accepts and rejects exactly what the generated
//! boundary corpus says for every `client->*` event of `sdk/api` and the fixtures (§9 exit
//! criterion c), and enforces the marshalling caps.

mod common;

use vn_idl::ir::TypeKind;
use vn_idl::validate::{Limits, Validator, Value};

fn s(v: &str) -> Value {
    Value::Str(v.as_bytes().to_vec())
}

fn rec(fields: &[(&str, Value)]) -> Value {
    Value::Record(
        fields
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect(),
    )
}

/// Every record type path of the non-external packages, with whether it is a client event.
fn records(api: &vn_idl::ir::Api) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for p in api.packages.iter().filter(|p| !p.external) {
        for i in &p.interfaces {
            for t in &i.types {
                if matches!(t.kind, TypeKind::Record { .. }) {
                    let client = t.tags.has("net-event")
                        && t.tags
                            .value("dir")
                            .is_some_and(|d| d.starts_with("client->"));
                    out.push((format!("{}.{}", i.path, t.name), client));
                }
            }
        }
    }
    out
}

fn check_corpus(api: &vn_idl::ir::Api, only_client: bool) -> (usize, usize) {
    let v = Validator::new(api);
    let (mut accepted, mut rejected) = (0, 0);
    let mut wrong = Vec::new();
    for (path, client) in records(api) {
        if only_client && !client {
            continue;
        }
        let corpus = v.boundary_corpus(&path, false);
        assert!(!corpus.is_empty(), "{path}: empty corpus");
        for case in corpus {
            let got = v.validate(&path, &case.value, false);
            if got.is_ok() != case.valid {
                wrong.push(format!(
                    "{path} [{}]: expected valid={}, got {got:?}",
                    case.label, case.valid
                ));
            }
            if case.valid {
                accepted += 1
            } else {
                rejected += 1
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} disagreements:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    (accepted, rejected)
}

#[test]
fn client_events_reject_the_whole_boundary_corpus() {
    let (_, rejected) = check_corpus(&common::sdk_api().api, true);
    assert!(rejected > 10, "sdk/api corpus too small: {rejected}");
    let (_, rejected) = check_corpus(&common::fixtures().api, true);
    assert!(rejected > 40, "fixture corpus too small: {rejected}");
}

#[test]
fn every_record_agrees_with_its_corpus() {
    check_corpus(&common::fixtures().api, false);
    check_corpus(&common::sdk_api().api, false);
}

#[test]
fn corpus_covers_the_adr_boundaries() {
    let loaded = common::fixtures();
    let v = Validator::new(&loaded.api);
    let labels: Vec<String> = v
        .boundary_corpus("acme:shop/types.open-counter", false)
        .into_iter()
        .map(|c| c.label)
        .collect();
    for want in [
        ".zoom min-1",
        ".zoom max+1",
        ".zoom NaN",
        ".zoom +Inf",
        ".zoom -Inf",
        ".zoom -0",
        ".note max-len+1",
        ".note invalid UTF-8",
        ".shelves [0] unknown case",
        "unknown field",
        ".counter min-1 0",
        ".counter missing",
    ] {
        assert!(
            labels.iter().any(|l| l.starts_with(want)),
            "missing `{want}` in {labels:#?}"
        );
    }
}

#[test]
fn shapes_cases_and_names() {
    let loaded = common::fixtures();
    let v = Validator::new(&loaded.api);
    let ok = rec(&[("item", Value::Int(3)), ("count", Value::Int(2))]);
    assert!(
        v.validate("acme:shop/types.buy-request", &ok, false)
            .is_ok()
    );
    // Luau numbers arrive as floats
    let floats = rec(&[("item", Value::Float(3.0)), ("count", Value::Float(2.0))]);
    assert!(
        v.validate("acme:shop/types.buy-request", &floats, false)
            .is_ok()
    );
    let frac = rec(&[("item", Value::Float(3.5)), ("count", Value::Int(2))]);
    assert_eq!(
        v.validate("acme:shop/types.buy-request", &frac, false)
            .unwrap_err()
            .rule,
        "type"
    );
    // camelCase names (as scripts write them) are accepted
    let camel = rec(&[
        ("counter", Value::Int(5)),
        ("zoom", Value::Float(1.0)),
        ("note", s("")),
        ("shelves", Value::List(vec![])),
        ("discount", Value::Int(4)),
    ]);
    assert!(
        v.validate("acme:shop/types.open-counter", &camel, false)
            .is_ok()
    );
    let dup = rec(&[
        ("item", Value::Int(3)),
        ("item", Value::Int(3)),
        ("count", Value::Int(2)),
    ]);
    assert_eq!(
        v.validate("acme:shop/types.buy-request", &dup, false)
            .unwrap_err()
            .rule,
        "shape"
    );
    let e = v
        .validate(
            "acme:shop/types.buy-request",
            &rec(&[("item", Value::Int(3))]),
            false,
        )
        .unwrap_err();
    assert_eq!(
        (e.rule, e.path.as_str()),
        ("shape", "acme:shop/types.buy-request.count")
    );
    assert!(v.validate("acme:nope/x.y", &ok, false).is_err());
}

#[test]
fn arguments_and_results() {
    let loaded = common::fixtures();
    let v = Validator::new(&loaded.api);
    assert!(
        v.validate_args("vn:runtime/log#info", &[s(&"x".repeat(4096))], false)
            .is_ok()
    );
    let e = v
        .validate_args("vn:runtime/log#info", &[s(&"x".repeat(4097))], false)
        .unwrap_err();
    assert_eq!(
        (e.rule, e.path.as_str()),
        ("max-len", "vn:runtime/log#info(message)")
    );
    assert_eq!(
        v.validate_args("vn:runtime/log#info", &[], false)
            .unwrap_err()
            .rule,
        "shape"
    );
    assert!(
        v.validate_args("acme:shop/catalog#price-hint", &[Value::Int(0)], false)
            .is_err()
    );
    assert!(
        v.validate_args("vn:types/core#subscription.cancel", &[], false)
            .is_ok()
    );
    // plugin results (ADR-0006 §8: plugin arguments and results are validated)
    let ok = Value::Case("ok".into(), None);
    let err = Value::Case(
        "err".into(),
        Some(Box::new(Value::Case("insufficient".into(), None))),
    );
    let bad = Value::Case(
        "err".into(),
        Some(Box::new(Value::Case("vn-mint".into(), None))),
    );
    assert!(v.validate_result("acme:bank/shop#buy", &ok).is_ok());
    assert!(v.validate_result("acme:bank/shop#buy", &err).is_ok());
    assert_eq!(
        v.validate_result("acme:bank/shop#buy", &bad)
            .unwrap_err()
            .rule,
        "unknown-case"
    );
}

#[test]
fn marshalling_caps() {
    let loaded = common::fixtures();
    let tiny = Limits {
        max_depth: 64,
        max_values: 8,
        max_bytes: 16,
    };
    let v = Validator::with_limits(&loaded.api, tiny);
    let many = rec(&[("items", Value::List((0..12).map(Value::Int).collect()))]);
    assert_eq!(
        v.validate("acme:shop/types.stock", &many, false)
            .unwrap_err()
            .rule,
        "values"
    );
    let big = rec(&[
        ("counter", Value::Int(5)),
        ("zoom", Value::Float(1.0)),
        ("note", s(&"a".repeat(17))),
        ("shelves", Value::List(vec![])),
    ]);
    assert_eq!(
        v.validate("acme:shop/types.open-counter", &big, false)
            .unwrap_err()
            .rule,
        "size"
    );
    let shallow = Validator::with_limits(
        &loaded.api,
        Limits {
            max_depth: 1,
            ..Limits::default()
        },
    );
    let nested = rec(&[("items", Value::List(vec![Value::Int(1)]))]);
    assert_eq!(
        shallow
            .validate("acme:shop/types.stock", &nested, false)
            .unwrap_err()
            .rule,
        "depth"
    );
    // defaults: ADR-0006 §8 [INVENTED]
    assert_eq!(
        Limits::default(),
        Limits {
            max_depth: 64,
            max_values: 65_536,
            max_bytes: 16 * 1024 * 1024
        }
    );
}

#[test]
fn finiteness_follows_direction() {
    let loaded = common::sdk_api();
    let v = Validator::new(&loaded.api);
    let nan = rec(&[
        ("x", Value::Float(f64::NAN)),
        ("y", Value::Float(0.0)),
        ("z", Value::Float(0.0)),
    ]);
    assert!(v.validate("vn:types/core.vec3", &nan, false).is_ok());
    assert_eq!(
        v.validate("vn:types/core.vec3", &nan, true)
            .unwrap_err()
            .rule,
        "finite"
    );
    let huge = rec(&[
        ("x", Value::Float(1e300)),
        ("y", Value::Float(0.0)),
        ("z", Value::Float(0.0)),
    ]);
    assert_eq!(
        v.validate("vn:types/core.vec3", &huge, false)
            .unwrap_err()
            .rule,
        "type"
    );
}
