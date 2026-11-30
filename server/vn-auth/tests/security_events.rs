// SPDX-License-Identifier: MIT OR Apache-2.0
//! Every security event `auth` writes uses a type from the normative catalogue (threat model §9: "unknown types
//! refused by the writer"). Scans this crate's sources for `r#type = "…"` on the security target.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

/// threat model §9, families `auth` and `mgmt` (the latter is written by the management role, never by `auth`).
const AUTH_FAMILY: [&str; 8] = [
    "auth.join_denied",
    "auth.token_replay",
    "auth.resume_fail",
    "auth.sessionbind_refused",
    "auth.floor_denied",
    "auth.issuance_cap",
    "auth.hook_error",
    "auth.hook_fail_open",
];

fn emitted_types(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(i) = rest.find("r#type = \"") {
        let after = &rest[i + "r#type = \"".len()..];
        let end = after.find('"').expect("closing quote");
        out.push(after[..end].to_owned());
        rest = &after[end..];
    }
    out
}

#[test]
fn every_security_event_type_is_in_the_catalogue() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut seen = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            let src = std::fs::read_to_string(&path).unwrap();
            for t in emitted_types(&src) {
                assert!(
                    AUTH_FAMILY.contains(&t.as_str()),
                    "{}: security event type {t:?} is not in the threat-model §9 `auth` catalogue",
                    path.display()
                );
                seen.push(t);
            }
        }
    }
    // The scan finds the pipeline's events (it would pass vacuously otherwise).
    for t in [
        "auth.join_denied",
        "auth.resume_fail",
        "auth.sessionbind_refused",
        "auth.hook_error",
    ] {
        assert!(seen.iter().any(|s| s == t), "{t} not found by the scan");
    }
}

#[test]
fn the_scanner_finds_types() {
    assert_eq!(
        emitted_types(r#"warn!(target: X, r#type = "auth.a", x); info!(r#type = "b.c")"#),
        ["auth.a", "b.c"]
    );
}
