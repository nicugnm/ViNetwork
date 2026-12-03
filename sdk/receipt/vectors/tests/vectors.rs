// SPDX-License-Identifier: MIT OR Apache-2.0
//! `sdk/receipt/test/vectors.json` is exactly what [`vn_receipt_vectors::generate`] produces (regenerate with
//! `VN_RECEIPT_VECTORS_BLESS=1 cargo test -p vn-receipt-vectors`), and the vectors cover every verdict the Node
//! verifier must reproduce.

use std::collections::BTreeSet;
use std::path::PathBuf;

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../test/vectors.json")
}

fn text() -> String {
    let mut s = serde_json::to_string_pretty(&vn_receipt_vectors::generate()).unwrap();
    s.push('\n');
    s
}

#[test]
fn checked_in_vectors_are_fresh() {
    let want = text();
    if std::env::var_os("VN_RECEIPT_VECTORS_BLESS").is_some() {
        std::fs::write(path(), &want).unwrap();
    }
    let disk = std::fs::read_to_string(path()).unwrap_or_default();
    assert!(
        disk == want,
        "sdk/receipt/test/vectors.json is stale: run VN_RECEIPT_VECTORS_BLESS=1 cargo test -p vn-receipt-vectors"
    );
}

#[test]
fn every_verdict_is_covered() {
    let v = vn_receipt_vectors::generate();
    let results = |key: &str| -> BTreeSet<String> {
        v[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["result"].as_str().unwrap().to_owned())
            .collect()
    };
    // Everything a stateless verifier can answer (single use and issued-before-start are the backend's).
    let want: BTreeSet<String> = [
        "ok",
        "P6.malformed",
        "P6.keyset",
        "P6.world",
        "P6.signer",
        "P6.signature",
        "P6.bound_gateway",
        "P6.audience",
        "P6.event",
        "P6.player",
        "P6.exp",
        "P6.lifetime",
        "P6.digest",
        "P6.resource",
        "P6.keyset_stale",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(results("receipts"), want);
    let ks: BTreeSet<String> = [
        "ok",
        "malformed",
        "too_many_keys",
        "bad_signature",
        "rollback",
        "stale",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(results("keysets"), ks);
    // Evidence: a pass with a foreign audience, forgeries, an expiry and a foreign package (R0-3).
    let ev: BTreeSet<String> = ["ok", "P6.signature", "P6.player", "P6.exp", "P6.resource"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(results("evidence"), ev);
    // The weak-key forgeries are refused by the reference verifier.
    for (list, name, want) in [
        ("receipts", "weak_key_forgery", "P6.signature"),
        ("keysets", "weak_root_forgery", "bad_signature"),
        ("receipts", "version_1_envelope", "P6.malformed"),
        ("receipts", "foreign_package", "P6.resource"),
        ("receipts", "keyset_stale", "P6.keyset_stale"),
        ("keysets", "stale_11_minutes", "stale"),
        ("keysets", "rollback", "rollback"),
        ("evidence", "evidence_foreign_audience", "ok"),
        ("evidence", "evidence_zero_signature", "P6.signature"),
    ] {
        let c = v[list]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap();
        assert_eq!(c["result"], want, "{name}");
    }
}
