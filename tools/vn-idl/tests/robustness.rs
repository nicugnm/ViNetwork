// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hostile-input robustness (ADR-0001 §4 I0; resource schemas are third-party input): the tag
//! parser, the comment pre-pass, the WIT front end, lint, the lock reader and the validator never
//! panic. Seeded, so every run checks the same cases.

mod common;

use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use vn_idl::front::{Source, blank_plain_comments, load};
use vn_idl::tags::{parse_tag_line, split_docs};
use vn_idl::validate::{Validator, Value};

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        rng_seed: RngSeed::Fixed(0x76_6e_69_64_6c),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

const HEIST: &str = include_str!("fixtures/acme/acme-heist.wit");

fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| Value::Int(i128::from(n))),
        any::<f64>().prop_map(Value::Float),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(Value::Str),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
        Just(Value::Opt(None)),
        any::<u32>().prop_map(Value::Handle),
        "[a-z-]{0,12}".prop_map(|c| Value::Case(c, None)),
    ];
    leaf.prop_recursive(6, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::List),
            proptest::collection::vec(("[a-z-]{1,10}", inner.clone()), 0..6)
                .prop_map(Value::Record),
            ("[a-z-]{1,10}", inner.clone()).prop_map(|(c, v)| Value::Case(c, Some(Box::new(v)))),
            inner.clone().prop_map(|v| Value::Opt(Some(Box::new(v)))),
            proptest::collection::vec(inner, 0..4).prop_map(Value::Tuple),
            proptest::collection::vec("[a-z-]{1,8}", 0..4).prop_map(Value::Flags),
        ]
    })
}

proptest! {
    #![proptest_config(config(2048))]

    #[test]
    fn tag_lines_never_panic(line in "\\PC{0,200}") {
        let _ = parse_tag_line(&line);
        let _ = split_docs(Some(&line));
    }

    #[test]
    fn comment_blanking_keeps_offsets(text in "(\\PC|\n|/){0,300}") {
        let out = blank_plain_comments(&text);
        prop_assert_eq!(out.len(), text.len());
        prop_assert_eq!(out.lines().count(), text.lines().count());
        // doc lines survive untouched
        for (a, b) in text.lines().zip(out.lines()) {
            if a.trim_start().starts_with("///") {
                prop_assert_eq!(a, b);
            }
        }
    }
}

proptest! {
    #![proptest_config(config(256))]

    /// Byte-level mutations of a valid schema: the front end returns Ok or Err, never panics,
    /// and lint runs on whatever loads.
    #[test]
    fn mutated_wit_never_panics(edits in proptest::collection::vec((0usize..2000, any::<u8>()), 1..8)) {
        let mut bytes = HEIST.as_bytes().to_vec();
        for (at, b) in edits {
            if !bytes.is_empty() {
                let i = at % bytes.len();
                if let Some(slot) = bytes.get_mut(i) {
                    *slot = b;
                }
            }
        }
        let text = String::from_utf8_lossy(&bytes).to_string();
        if let Ok(loaded) = load(&[Source { name: "m.wit".into(), text, external: false }]) {
            let _ = vn_idl::lint::lint(&loaded);
            let _ = vn_idl::codegen::generate_all(&loaded.api, None);
        }
    }

    #[test]
    fn arbitrary_wit_text_never_panics(text in "\\PC{0,400}") {
        let _ = load(&[Source { name: "a.wit".into(), text, external: false }]);
    }

    #[test]
    fn lock_reader_never_panics(text in "\\PC{0,400}") {
        let _ = vn_idl::diff::Lock::from_json(&text);
    }
}

proptest! {
    #![proptest_config(config(1024))]

    #[test]
    fn validator_never_panics(v in value(), pick in 0usize..64) {
        let loaded = fixtures();
        let validator = Validator::new(&loaded.api);
        let paths = record_paths(&loaded.api);
        if let Some(path) = paths.get(pick % paths.len().max(1)) {
            let _ = validator.validate(path, &v, true);
            let _ = validator.validate(path, &v, false);
        }
        let _ = validator.validate_args("acme:bank/shop#buy", std::slice::from_ref(&v), false);
        let _ = validator.validate_result("acme:bank/shop#buy", &v);
    }
}

fn fixtures() -> &'static vn_idl::front::Loaded {
    static F: std::sync::OnceLock<vn_idl::front::Loaded> = std::sync::OnceLock::new();
    F.get_or_init(common::fixtures)
}

fn record_paths(api: &vn_idl::ir::Api) -> Vec<String> {
    api.packages
        .iter()
        .flat_map(|p| p.interfaces.iter())
        .flat_map(|i| {
            i.types
                .iter()
                .map(move |t| format!("{}.{}", i.path, t.name))
        })
        .collect()
}

#[test]
fn oversized_inputs_are_refused() {
    let big = "x".repeat(vn_idl::MAX_SOURCE_BYTES.saturating_mul(4).saturating_add(1));
    assert!(matches!(
        load(&[Source {
            name: "big.wit".into(),
            text: big,
            external: false
        }]),
        Err(vn_idl::IdlError::Limit(_))
    ));
    let many: Vec<Source> = (0..=vn_idl::MAX_SOURCES)
        .map(|n| Source {
            name: format!("{n}.wit"),
            text: String::new(),
            external: false,
        })
        .collect();
    assert!(matches!(load(&many), Err(vn_idl::IdlError::Limit(_))));
    assert!(load(&[]).is_err());
    let deep = format!(
        "package a:b;\ninterface i {{\n  type t = {}u8{};\n}}\n",
        "list<".repeat(200),
        ">".repeat(200)
    );
    if let Ok(l) = load(&[Source {
        name: "deep.wit".into(),
        text: deep,
        external: false,
    }]) {
        let _ = vn_idl::lint::lint(&l);
        let _ = vn_idl::codegen::generate_all(&l.api, None);
    }
}
