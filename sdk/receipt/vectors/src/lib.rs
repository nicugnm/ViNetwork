// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared P6 receipt test vectors (ADR-0006 §10; contracts §5.3 P6).
//!
//! [`generate`] mints receipts with the gateway [`Minter`], signs key sets with [`KeySet::sign`], crafts the hostile
//! cases (forged weak-key signatures, malformed encodings, tampered fields, an over-long lifetime, a substituted
//! record) and records the reference [`Verifier`]'s verdict for each, so another implementation (the Node owner-backend
//! verifier in `sdk/receipt`) is tested against what the Rust verifier actually answers, not against a description.
//!
//! The verdicts cover everything a stateless verifier checks. Single use (the replay cache) and the
//! "issued before the verifier started" rule are the owner backend's job (see `sdk/receipt/README.md`), so every case
//! runs on a fresh verifier with `persistent_replay = true` and is spent at most once.
//!
//! All inputs are fixed (seeds, clock readings, counters), so the output is byte-for-byte reproducible; the test in
//! `tests/vectors.rs` regenerates it and compares with the checked-in `sdk/receipt/test/vectors.json`.
#![allow(clippy::missing_panics_doc)] // a generator for tests: a failure to build a fixed vector is a bug here

use std::time::Instant;

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Map, Value, json};
use vn_bus::msg::{Receipt, ReceiptKey, ReceiptKeySet, Signature};
use vn_receipt::keyset::MAX_ENCODED;
use vn_receipt::{
    Expect, GatewayKey, KeySet, KeySetError, MintRequest, Minter, ReceiptEnvelope, ReceiptError,
    Verifier, VerifierConfig, WallAndMono, payload_digest,
};
use vn_types::{BoundedString, BoundedVec, NodeId, PlayerId, SessionId, Tick, UnixMillis, WorldId};

/// The world of every vector.
pub const WORLD: u64 = 9;
/// The verifier's audience (an owner backend).
pub const AUDIENCE: &str = "https://backend.example.org";
/// The attested event type.
pub const EVENT: &str = "acme:shop/types.buy-request";
/// The verifier's clock reading for most cases (2027-01-15, Unix ms).
pub const NOW: u64 = 1_800_000_000_000;
/// One hour in ms.
const HOUR: u64 = 3_600_000;
/// Gateways: two honest ones, one the key set does not list, one with a weak (identity) key.
const GW: u32 = 3;
const GW_B: u32 = 4;
const GW_UNKNOWN: u32 = 5;
const GW_WEAK: u32 = 7;
const SESSION: u64 = 77;
const PLAYER: u64 = 5;
/// The compressed Edwards identity point: a weak (small-order) public key.
const IDENTITY: [u8; 32] = {
    let mut k = [0u8; 32];
    k[0] = 1;
    k
};
/// A signature (R = identity, s = 0) that every cofactorless verifier that skips the weak-key check accepts for the
/// identity key and any message; `verify_strict` refuses it.
const FORGED_SIG: [u8; 64] = {
    let mut s = [0u8; 64];
    s[0] = 1;
    s
};

fn root() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}

fn seed(gw: u32) -> [u8; 32] {
    [u8::try_from(gw).unwrap_or(0xff); 32]
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The attested record bytes (any bytes: the verifier only digests them).
fn record() -> Vec<u8> {
    b"\x02\x04item\x01\x07\x05count\x01\x02".to_vec()
}

fn key_set(version: u64) -> KeySet {
    let window = |gateway: u32, key: [u8; 32]| GatewayKey {
        gateway: NodeId::new(gateway),
        key,
        not_before_ms: NOW - HOUR,
        not_after_ms: NOW + HOUR,
    };
    KeySet {
        version,
        keys: vec![
            window(
                GW,
                SigningKey::from_bytes(&seed(GW)).verifying_key().to_bytes(),
            ),
            window(
                GW_B,
                SigningKey::from_bytes(&seed(GW_B))
                    .verifying_key()
                    .to_bytes(),
            ),
            window(GW_WEAK, IDENTITY),
        ],
    }
}

fn keyset_bytes(version: u64) -> Vec<u8> {
    key_set(version).sign(&root()).expect("key set signs")
}

/// A receipt minted by `gw` (its seed key) in `world` for `audience`, issued at `issued` for `lifetime` ms.
fn mint(world: u64, gw: u32, audience: &str, issued: u64, lifetime: u64, seq: u64) -> Vec<u8> {
    let mut m = Minter::resuming(WorldId::new(world), NodeId::new(gw), &seed(gw), seq);
    m.mint(&MintRequest {
        session: SessionId::new(SESSION).expect("session id"),
        player: PlayerId::new(PLAYER).expect("player id"),
        event_type: EVENT,
        audience,
        record: &record(),
        tick: Tick::new(54_000_000),
        now_wall_ms: issued,
        lifetime_ms: lifetime,
    })
    .expect("mint")
}

/// A receipt signed field by field (for what the minter refuses to produce).
struct Craft {
    gateway: u32,
    exp: u64,
    record_signed: Vec<u8>,
    record_carried: Vec<u8>,
    sig: Option<[u8; 64]>,
}

fn craft(c: &Craft) -> Vec<u8> {
    let mut receipt = Receipt {
        world: WorldId::new(WORLD),
        gateway: NodeId::new(c.gateway),
        session: SessionId::new(SESSION).expect("session id"),
        player: PlayerId::new(PLAYER).expect("player id"),
        event_type: BoundedString::from_str_bounded(EVENT).expect("event"),
        audience: BoundedString::from_str_bounded(AUDIENCE).expect("audience"),
        payload_digest: payload_digest(&c.record_signed),
        attest_seq: 900,
        tick: Tick::new(54_000_000),
        exp: UnixMillis::new(c.exp),
        sig: Signature::ZERO,
    };
    receipt.sig = match c.sig {
        Some(s) => Signature(s),
        None => {
            let input = receipt.signing_input().expect("signing input");
            Signature(
                SigningKey::from_bytes(&seed(c.gateway))
                    .sign(&input)
                    .to_bytes(),
            )
        }
    };
    ReceiptEnvelope {
        receipt,
        record: c.record_carried.clone(),
    }
    .encode()
    .expect("envelope")
}

/// What a case expects of the receipt beyond world and audience.
#[derive(Default, Clone)]
struct Exp {
    event_type: Option<&'static str>,
    player: Option<u64>,
    bound_gateway: Option<u32>,
}

fn verify(
    with_keyset: bool,
    envelope: &[u8],
    e: &Exp,
    now: u64,
) -> Result<vn_receipt::Verified, ReceiptError> {
    let mut cfg = VerifierConfig::new(
        WorldId::new(WORLD),
        AUDIENCE,
        root().verifying_key().to_bytes(),
    );
    cfg.persistent_replay = true;
    let mut v = Verifier::new(cfg, Instant::now());
    if with_keyset {
        v.install_keyset(&keyset_bytes(5))
            .expect("the vector key set installs");
    }
    let player = e.player.map(|p| PlayerId::new(p).expect("player id"));
    v.verify(
        envelope,
        &Expect {
            event_type: e.event_type,
            bound_gateway: e.bound_gateway.map(NodeId::new),
            player,
            spend_as: None,
        },
        WallAndMono {
            wall_ms: now,
            mono: Instant::now(),
        },
    )
}

fn receipt_case(name: &str, with_keyset: bool, envelope: &[u8], e: &Exp, now: u64) -> Value {
    let mut expect = Map::new();
    if let Some(t) = e.event_type {
        expect.insert("event_type".into(), json!(t));
    }
    if let Some(p) = e.player {
        expect.insert("player".into(), json!(p));
    }
    if let Some(g) = e.bound_gateway {
        expect.insert("bound_gateway".into(), json!(g));
    }
    let mut case = json!({
        "name": name,
        "keyset": with_keyset,
        "envelope": hex(envelope),
        "now_wall_ms": now.to_string(),
        "expect": Value::Object(expect),
    });
    let verdict = verify(with_keyset, envelope, e, now);
    if let Some(o) = case.as_object_mut() {
        match verdict {
            Ok(v) => {
                o.insert("result".into(), json!("ok"));
                o.insert(
                    "verified".into(),
                    json!({
                        "gateway": v.gateway.get(),
                        "session": v.session.get(),
                        "player": v.player.get(),
                        "event_type": v.event_type,
                        "record": hex(&v.record),
                        "attest_seq": v.attest_seq.to_string(),
                        "exp_ms": v.exp_ms.to_string(),
                    }),
                );
            }
            Err(err) => {
                o.insert("result".into(), json!(err.rule()));
            }
        }
    }
    case
}

fn keyset_rule(e: &KeySetError) -> &'static str {
    match e {
        KeySetError::Malformed => "malformed",
        KeySetError::TooManyKeys => "too_many_keys",
        KeySetError::BadSignature => "bad_signature",
        KeySetError::Rollback { .. } => "rollback",
    }
}

fn keyset_case(name: &str, root_pub: [u8; 32], bytes: &[u8], held: Option<u64>) -> Value {
    let mut cfg = VerifierConfig::new(WorldId::new(WORLD), AUDIENCE, root_pub);
    cfg.persistent_replay = true;
    let mut v = Verifier::new(cfg, Instant::now());
    if let Some(h) = held {
        let first = key_set(h).sign(&root()).expect("signs");
        v.install_keyset(&first).expect("first set installs");
    }
    let mut case = json!({
        "name": name,
        "root": hex(&root_pub),
    });
    if let Some(o) = case.as_object_mut() {
        // Large all-zero inputs are written as a length (`"zeros": n`) to keep the file small.
        if bytes.len() > 4096 && bytes.iter().all(|b| *b == 0) {
            o.insert("zeros".into(), json!(bytes.len()));
        } else {
            o.insert("bytes".into(), json!(hex(bytes)));
        }
    }
    if let (Some(h), Some(o)) = (held, case.as_object_mut()) {
        o.insert("held_version".into(), json!(h.to_string()));
    }
    let verdict = v.install_keyset(bytes);
    let decoded = KeySet::verify(bytes, &root_pub);
    if let Some(o) = case.as_object_mut() {
        match (verdict, decoded) {
            (Ok(version), Ok(set)) => {
                o.insert("result".into(), json!("ok"));
                o.insert("version".into(), json!(version.to_string()));
                let keys: Vec<Value> = set
                    .keys
                    .iter()
                    .map(|k| {
                        json!({
                            "gateway": k.gateway.get(),
                            "key": hex(&k.key),
                            "not_before_ms": k.not_before_ms.to_string(),
                            "not_after_ms": k.not_after_ms.to_string(),
                        })
                    })
                    .collect();
                o.insert("keys".into(), Value::Array(keys));
            }
            (Err(e), _) | (Ok(_), Err(e)) => {
                o.insert("result".into(), json!(keyset_rule(&e)));
            }
        }
    }
    case
}

/// Every vector, as the JSON document `sdk/receipt/test/vectors.json` holds.
pub fn generate() -> Value {
    let root_pub = root().verifying_key().to_bytes();
    let good = mint(WORLD, GW, AUDIENCE, NOW - 1_000, 30_000, 41);
    let mut receipts = vec![
        receipt_case("ok", true, &good, &Exp::default(), NOW),
        receipt_case(
            "ok_with_expectations",
            true,
            &good,
            &Exp {
                event_type: Some(EVENT),
                player: Some(PLAYER),
                bound_gateway: Some(GW),
            },
            NOW,
        ),
        receipt_case(
            "ok_second_gateway",
            true,
            &mint(WORLD, GW_B, AUDIENCE, NOW, 30_000, 7),
            &Exp::default(),
            NOW,
        ),
        receipt_case("no_keyset", false, &good, &Exp::default(), NOW),
        receipt_case(
            "wrong_world",
            true,
            &mint(WORLD + 1, GW, AUDIENCE, NOW, 30_000, 1),
            &Exp::default(),
            NOW,
        ),
        receipt_case(
            "unknown_gateway",
            true,
            &mint(WORLD, GW_UNKNOWN, AUDIENCE, NOW, 30_000, 1),
            &Exp::default(),
            NOW,
        ),
        receipt_case(
            "key_not_yet_valid",
            true,
            &mint(WORLD, GW, AUDIENCE, NOW - 2 * HOUR, 30_000, 1),
            &Exp::default(),
            NOW - 2 * HOUR,
        ),
        receipt_case(
            "key_rotated_out",
            true,
            &mint(WORLD, GW, AUDIENCE, NOW + 2 * HOUR, 30_000, 1),
            &Exp::default(),
            NOW + 2 * HOUR,
        ),
        // Signed one second before the key's last instant, verified 20 s after it: the 30 s grace keeps the key.
        receipt_case(
            "rotation_grace",
            true,
            &mint(WORLD, GW, AUDIENCE, NOW + HOUR - 1_000, 30_000, 2),
            &Exp::default(),
            NOW + HOUR + 20_000,
        ),
        receipt_case(
            "foreign_gateway",
            true,
            &good,
            &Exp {
                bound_gateway: Some(GW_B),
                ..Exp::default()
            },
            NOW,
        ),
        receipt_case(
            "wrong_audience",
            true,
            &mint(WORLD, GW, "plugin:acme-bank/shop", NOW, 30_000, 3),
            &Exp::default(),
            NOW,
        ),
        receipt_case(
            "wrong_audience_service",
            true,
            &mint(WORLD, GW, "service:acme-shop/orders", NOW, 30_000, 3),
            &Exp::default(),
            NOW,
        ),
        receipt_case(
            "wrong_event",
            true,
            &good,
            &Exp {
                event_type: Some("acme:shop/types.open-counter"),
                ..Exp::default()
            },
            NOW,
        ),
        receipt_case(
            "foreign_player",
            true,
            &good,
            &Exp {
                player: Some(PLAYER + 1),
                ..Exp::default()
            },
            NOW,
        ),
        receipt_case(
            "expired",
            true,
            &mint(WORLD, GW, AUDIENCE, NOW - 40_000, 30_000, 4),
            &Exp::default(),
            NOW,
        ),
        receipt_case(
            "expired_within_skew",
            true,
            &mint(WORLD, GW, AUDIENCE, NOW - 31_500, 30_000, 4),
            &Exp::default(),
            NOW,
        ),
        receipt_case(
            "expired_just_past_skew",
            true,
            &mint(WORLD, GW, AUDIENCE, NOW - 32_001, 30_000, 4),
            &Exp::default(),
            NOW,
        ),
        receipt_case(
            "lifetime_too_long",
            true,
            &craft(&Craft {
                gateway: GW,
                exp: NOW + 40_000,
                record_signed: record(),
                record_carried: record(),
                sig: None,
            }),
            &Exp::default(),
            NOW,
        ),
        receipt_case(
            "lifetime_at_the_limit",
            true,
            &craft(&Craft {
                gateway: GW,
                exp: NOW + 32_000,
                record_signed: record(),
                record_carried: record(),
                sig: None,
            }),
            &Exp::default(),
            NOW,
        ),
        receipt_case(
            "digest_mismatch",
            true,
            &craft(&Craft {
                gateway: GW,
                exp: NOW + 10_000,
                record_signed: record(),
                record_carried: b"\x02\x04item\x01\x09\x05count\x01\x02".to_vec(),
                sig: None,
            }),
            &Exp::default(),
            NOW,
        ),
        // The key set lists a weak (identity) key: a signature anyone can make verifies under cofactorless,
        // non-strict Ed25519, and must be refused.
        receipt_case(
            "weak_key_forgery",
            true,
            &craft(&Craft {
                gateway: GW_WEAK,
                exp: NOW + 10_000,
                record_signed: record(),
                record_carried: record(),
                sig: Some(FORGED_SIG),
            }),
            &Exp::default(),
            NOW,
        ),
    ];
    // Tampering and malformed encodings.
    let mut flipped_sig = good.clone();
    if let Some(b) = flipped_sig.get_mut(good.len() - record().len() - 2) {
        *b ^= 0x01;
    }
    receipts.push(receipt_case(
        "bad_signature",
        true,
        &flipped_sig,
        &Exp::default(),
        NOW,
    ));
    // The audience string starts after version(1) world(8) gateway(4) session(8) player(8) event(1 + 27) len(1).
    let audience_at = 1 + 8 + 4 + 8 + 8 + 1 + EVENT.len() + 1;
    let mut tampered = good.clone();
    if let Some(b) = tampered.get_mut(audience_at + 8) {
        *b = b'X';
    }
    receipts.push(receipt_case(
        "tampered_audience",
        true,
        &tampered,
        &Exp::default(),
        NOW,
    ));
    let mut trailing = good.clone();
    trailing.push(0);
    receipts.push(receipt_case(
        "trailing_byte",
        true,
        &trailing,
        &Exp::default(),
        NOW,
    ));
    receipts.push(receipt_case(
        "truncated",
        true,
        good.get(..good.len() - 1).unwrap_or_default(),
        &Exp::default(),
        NOW,
    ));
    let mut v2 = good.clone();
    v2[0] = 2;
    receipts.push(receipt_case(
        "unknown_version",
        true,
        &v2,
        &Exp::default(),
        NOW,
    ));
    receipts.push(receipt_case(
        "oversize",
        true,
        &[1u8; 1025],
        &Exp::default(),
        NOW,
    ));
    let mut zero_session = good.clone();
    zero_session[13..21].fill(0);
    receipts.push(receipt_case(
        "zero_session_id",
        true,
        &zero_session,
        &Exp::default(),
        NOW,
    ));
    let mut big_player = good.clone();
    big_player[21..29].copy_from_slice(&(1u64 << 53).to_le_bytes());
    receipts.push(receipt_case(
        "player_id_above_2_53",
        true,
        &big_player,
        &Exp::default(),
        NOW,
    ));
    // The event type's length (27) re-encoded as a two-byte varint: same value, not canonical.
    let mut noncanonical = good.clone();
    let len_at = 1 + 8 + 4 + 8 + 8;
    noncanonical.splice(len_at..=len_at, [0x9b, 0x00]);
    receipts.push(receipt_case(
        "noncanonical_varint",
        true,
        &noncanonical,
        &Exp::default(),
        NOW,
    ));
    let mut bad_utf8 = good.clone();
    bad_utf8[len_at + 1] = 0xff;
    receipts.push(receipt_case(
        "invalid_utf8",
        true,
        &bad_utf8,
        &Exp::default(),
        NOW,
    ));
    // A record of 769 bytes (one above the attest bound).
    let mut long_record = good
        .get(..good.len() - record().len() - 1)
        .unwrap_or_default()
        .to_vec();
    long_record.extend_from_slice(&[0x81, 0x06]);
    long_record.extend(std::iter::repeat_n(0u8, 769));
    receipts.push(receipt_case(
        "record_too_long",
        true,
        &long_record,
        &Exp::default(),
        NOW,
    ));
    receipts.push(receipt_case("empty", true, &[], &Exp::default(), NOW));

    // Key sets.
    let v5 = keyset_bytes(5);
    let other_root = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
    let mut ks_tampered = v5.clone();
    ks_tampered[8 + 1 + 4] ^= 0x01;
    let mut ks_trailing = v5.clone();
    ks_trailing.push(0);
    let mut ks_count = v5.clone();
    // 1025 keys (varint 0x81 0x08) where the bus bound is 1024.
    ks_count.splice(8..9, [0x81, 0x08]);
    let weak_root_set = {
        let msg = ReceiptKeySet {
            version: 5,
            keys: BoundedVec::new(vec![ReceiptKey {
                gateway: NodeId::new(GW),
                public_key: SigningKey::from_bytes(&seed(GW)).verifying_key().to_bytes(),
                not_before: UnixMillis::new(NOW - HOUR),
                not_after: UnixMillis::new(NOW + HOUR),
            }])
            .expect("one key"),
            sig: Signature(FORGED_SIG),
        };
        vn_types::codec::encode_to_vec(&msg, MAX_ENCODED).expect("encodes")
    };
    let keysets = vec![
        keyset_case("ok", root_pub, &v5, None),
        keyset_case("newer_version", root_pub, &keyset_bytes(6), Some(5)),
        keyset_case("rollback", root_pub, &keyset_bytes(4), Some(5)),
        keyset_case("same_version", root_pub, &v5, Some(5)),
        keyset_case("other_root", other_root, &v5, None),
        keyset_case("tampered_key", root_pub, &ks_tampered, None),
        keyset_case("trailing_byte", root_pub, &ks_trailing, None),
        keyset_case(
            "truncated",
            root_pub,
            v5.get(..v5.len() - 1).unwrap_or_default(),
            None,
        ),
        keyset_case("too_many_keys", root_pub, &ks_count, None),
        keyset_case("oversize", root_pub, &vec![0u8; MAX_ENCODED + 1], None),
        keyset_case("weak_root_forgery", IDENTITY, &weak_root_set, None),
        keyset_case("empty", root_pub, &[], None),
    ];

    // Public keys with ed25519-dalek's verdict: does it decode, and is it weak (small order)?
    let mut candidates: Vec<[u8; 32]> = vec![
        IDENTITY,
        root_pub,
        SigningKey::from_bytes(&seed(GW)).verifying_key().to_bytes(),
        [0; 32],
        [0xff; 32],
    ];
    for h in [
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0200000000000000000000000000000000000000000000000000000000000000",
        "0300000000000000000000000000000000000000000000000000000000000000",
    ] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).expect("hex");
        }
        candidates.push(k);
    }
    let points: Vec<Value> = candidates
        .iter()
        .map(|k| {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(k);
            json!({
                "key": hex(k),
                "decodes": vk.is_ok(),
                "weak": vk.as_ref().is_ok_and(ed25519_dalek::VerifyingKey::is_weak),
            })
        })
        .collect();

    json!({
        "comment": "Generated by `cargo test -p vn-receipt-vectors` (sdk/receipt/vectors); do not edit. Verdicts are \
                    vn_receipt::Verifier's (persistent_replay = true, one fresh verifier per case). Regenerate with \
                    VN_RECEIPT_VECTORS_BLESS=1.",
        "world": WORLD.to_string(),
        "audience": AUDIENCE,
        "root": hex(&root_pub),
        "skew_ms": vn_receipt::DEFAULT_SKEW_MS,
        "max_lifetime_ms": vn_receipt::MAX_LIFETIME_MS,
        "keyset": hex(&v5),
        "receipts": receipts,
        "keysets": keysets,
        "points": points,
    })
}
