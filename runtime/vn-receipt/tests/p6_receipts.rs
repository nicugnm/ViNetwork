// SPDX-License-Identifier: MIT OR Apache-2.0
//! P6 receipt conformance at the verifier (contracts §6 M2 exit: "replayed/expired, substituted-argument,
//! cross-audience and foreign-gateway receipts"; ADR-0006 §8: missing, expired, replayed, foreign-player,
//! wrong-event, cross-audience and foreign-gateway receipts are refused). The substituted-argument case needs the
//! callee's arguments and is in `vn-services` (`tests/script_services.rs`, through a real service executor); here every receipt-level refusal.
//!
//! The clocks are injected: the tests step the wall clock forwards and backwards independently of the monotonic
//! clock (this host's CLOCK_REALTIME steps about +1.8 s every ~31 s, see the wave-4 host note).

use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use vn_receipt::{
    GatewayKey, KeySet, KeySetError, MintRequest, Minter, ReceiptEnvelope, ReceiptError, Spend,
    Verifier, VerifierConfig, WallAndMono,
};
use vn_types::{NodeId, PlayerId, ResourceId, SessionId, Tick, WorldId};

const WORLD: WorldId = WorldId::new(42);
const T0: u64 = 1_800_000_000_000;
const AUD: &str = "plugin:acme-bank/shop";
const EVENT: &str = "acme:shop/types.buy-request";
/// The resource that declares [`EVENT`] (the package rule: `acme:shop` is `acme-shop`).
const RESOURCE: &str = "acme-shop";

struct World {
    root: SigningKey,
    gw_a: Minter,
    gw_b: Minter,
    start: Instant,
}

fn world() -> World {
    World {
        root: SigningKey::from_bytes(&[1; 32]),
        gw_a: Minter::new(WORLD, NodeId::new(10), &[10; 32]),
        gw_b: Minter::new(WORLD, NodeId::new(11), &[11; 32]),
        start: Instant::now(),
    }
}

fn keyset(w: &World, version: u64) -> Vec<u8> {
    KeySet {
        version,
        keys: vec![
            GatewayKey {
                gateway: NodeId::new(10),
                key: w.gw_a.public_key(),
                not_before_ms: T0 - 86_400_000,
                not_after_ms: T0 + 86_400_000,
            },
            GatewayKey {
                gateway: NodeId::new(11),
                key: w.gw_b.public_key(),
                not_before_ms: T0 - 86_400_000,
                not_after_ms: T0 + 86_400_000,
            },
        ],
    }
    .sign(&w.root)
    .unwrap()
}

/// A verifier that has been up for a minute (past the start window), so only the rule under test fires.
fn verifier(w: &World, audience: &str) -> Verifier {
    let mut v = Verifier::new(
        VerifierConfig::new(WORLD, audience, w.root.verifying_key().to_bytes()),
        w.start,
    );
    v.install_keyset(&keyset(w, T0), T0).unwrap();
    v
}

fn at(w: &World, mono_s: u64, wall_ms: u64) -> WallAndMono {
    WallAndMono {
        wall_ms,
        mono: w.start + Duration::from_secs(mono_s),
    }
}

fn mint(
    m: &mut Minter,
    session: u64,
    player: u64,
    audience: &str,
    record: &[u8],
    now: u64,
) -> Vec<u8> {
    m.mint(&MintRequest {
        session: SessionId::new(session).unwrap(),
        player: PlayerId::new(player).unwrap(),
        resource: &ResourceId::new(RESOURCE).unwrap(),
        event_type: EVENT,
        audience,
        record,
        tick: Tick::new(9_000),
        now_wall_ms: now,
        lifetime_ms: 30_000,
    })
    .unwrap()
}

fn expect(gw: u64) -> Spend<'static> {
    Spend {
        event_type: EVENT,
        bound_gateway: Some(NodeId::new(gw as u32)),
        player: None,
        spend_as: None,
    }
}

#[test]
fn a_fresh_receipt_verifies_once_and_its_replay_is_refused() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let r = mint(&mut w.gw_a, 7, 70, AUD, b"\x01\x02", T0 + 60_000);
    let ok = v.verify(&r, &expect(10), at(&w, 60, T0 + 60_100)).unwrap();
    assert_eq!(ok.player, PlayerId::new(70).unwrap());
    assert_eq!(ok.record, b"\x01\x02");
    assert!(!ok.retry);
    assert_eq!(
        v.verify(&r, &expect(10), at(&w, 61, T0 + 61_000)),
        Err(ReceiptError::Replayed)
    );
}

#[test]
fn a_retry_under_the_spending_call_id_is_not_a_replay_but_another_call_id_is() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let r = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 60_000);
    let first = Spend {
        spend_as: Some([1; 16]),
        ..expect(10)
    };
    assert!(!v.verify(&r, &first, at(&w, 60, T0 + 60_000)).unwrap().retry);
    assert!(v.verify(&r, &first, at(&w, 61, T0 + 61_000)).unwrap().retry);
    let other = Spend {
        spend_as: Some([2; 16]),
        ..expect(10)
    };
    assert_eq!(
        v.verify(&r, &other, at(&w, 61, T0 + 61_000)),
        Err(ReceiptError::Replayed)
    );
}

#[test]
fn an_expired_receipt_is_refused_and_a_forward_wall_step_cannot_reopen_a_replay() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let r = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 60_000);
    // 30 s lifetime + 2 s skew: refused 32.001 s after issue.
    assert_eq!(
        v.verify(&r, &expect(10), at(&w, 93, T0 + 92_001)),
        Err(ReceiptError::Expired)
    );
    // Spend a fresh one, then step the wall clock forward by 1.8 s repeatedly while the monotonic clock barely
    // moves: the cache entry is evicted only once the same reading refuses the receipt as expired.
    let r2 = mint(&mut w.gw_a, 8, 80, AUD, b"y", T0 + 100_000);
    v.verify(&r2, &expect(10), at(&w, 100, T0 + 100_000))
        .unwrap();
    let mut wall = T0 + 100_000;
    for _ in 0..40 {
        wall += 1_800;
        let got = v.verify(&r2, &expect(10), at(&w, 101, wall));
        assert!(
            matches!(
                got,
                Err(ReceiptError::Replayed) | Err(ReceiptError::Expired)
            ),
            "at wall +{} ms: {got:?}",
            wall - T0 - 100_000
        );
    }
    // And backwards: a step back never evicts early (a step back of more than the skew makes fresh receipts look
    // longer-lived than 30 s, which refuses them: fail closed).
    let r3 = mint(&mut w.gw_a, 9, 90, AUD, b"z", T0 + 200_000);
    v.verify(&r3, &expect(10), at(&w, 200, T0 + 200_000))
        .unwrap();
    assert_eq!(
        v.verify(&r3, &expect(10), at(&w, 201, T0 + 198_200)),
        Err(ReceiptError::Replayed)
    );
    assert_eq!(
        v.verify(&r3, &expect(10), at(&w, 201, T0 + 190_000)),
        Err(ReceiptError::LifetimeTooLong)
    );
}

#[test]
fn a_receipt_with_a_lifetime_above_thirty_seconds_is_refused() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    // Minted with the wall clock 40 s ahead of the verifier's: exp lies 70 s ahead of the verifier.
    let r = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 100_000);
    assert_eq!(
        v.verify(&r, &expect(10), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::LifetimeTooLong)
    );
}

#[test]
fn a_cross_audience_receipt_is_refused() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let r = mint(
        &mut w.gw_a,
        7,
        70,
        "https://economy.owner.example",
        b"x",
        T0 + 60_000,
    );
    assert_eq!(
        v.verify(&r, &expect(10), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::WrongAudience)
    );
    // The right audience still accepts the same receipt once.
    let mut owner = verifier(&w, "https://economy.owner.example");
    assert!(
        owner
            .verify(&r, &expect(10), at(&w, 60, T0 + 60_000))
            .is_ok()
    );
}

#[test]
fn a_foreign_gateway_receipt_is_refused() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    // Gateway B signs for session 7, which is bound to gateway A (T12).
    let r = mint(&mut w.gw_b, 7, 70, AUD, b"x", T0 + 60_000);
    assert_eq!(
        v.verify(&r, &expect(10), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::ForeignGateway)
    );
    // A gateway not in the key set at all.
    let mut rogue = Minter::new(WORLD, NodeId::new(12), &[12; 32]);
    let r = mint(&mut rogue, 7, 70, AUD, b"x", T0 + 60_000);
    assert_eq!(
        v.verify(&r, &expect(12), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::UnknownGateway)
    );
    // A rogue key claiming gateway A's NodeId.
    let mut forger = Minter::new(WORLD, NodeId::new(10), &[99; 32]);
    let r = mint(&mut forger, 7, 70, AUD, b"x", T0 + 60_000);
    assert_eq!(
        v.verify(&r, &expect(10), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::BadSignature)
    );
}

#[test]
fn wrong_event_foreign_player_tampered_record_and_missing_keyset_are_refused() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let r = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 60_000);
    let wrong_event = Spend {
        event_type: "acme:shop/types.sell-request",
        ..expect(10)
    };
    assert_eq!(
        v.verify(&r, &wrong_event, at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::WrongEvent)
    );
    let foreign = Spend {
        player: Some(PlayerId::new(71).unwrap()),
        ..expect(10)
    };
    assert_eq!(
        v.verify(&r, &foreign, at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::ForeignPlayer)
    );
    // Swap the carried record for another one (the signed digest no longer matches).
    let mut env = ReceiptEnvelope::decode(&r).unwrap();
    env.record = b"y".to_vec();
    assert_eq!(
        v.verify(&env.encode().unwrap(), &expect(10), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::DigestMismatch)
    );
    // Flip any signed field: the signature no longer verifies.
    let mut env = ReceiptEnvelope::decode(&r).unwrap();
    env.receipt.attest_seq += 1;
    assert_eq!(
        v.verify(&env.encode().unwrap(), &expect(10), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::BadSignature)
    );
    let mut fresh = Verifier::new(
        VerifierConfig::new(WORLD, AUD, w.root.verifying_key().to_bytes()),
        w.start,
    );
    assert_eq!(
        fresh.verify(&r, &expect(10), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::NoKeySet)
    );
    assert_eq!(
        v.verify(b"\x01garbage", &expect(10), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::Malformed)
    );
    // Nothing above spent the receipt: its rightful caller still can.
    assert!(v.verify(&r, &expect(10), at(&w, 60, T0 + 60_000)).is_ok());
}

#[test]
fn receipts_issued_before_a_restart_are_refused_unless_the_replay_cache_persists() {
    let mut w = world();
    let r = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0);
    // The verifier restarted 5 s after the receipt was issued (a previous incarnation may have spent it).
    let restarted = Instant::now();
    let mut v = Verifier::new(
        VerifierConfig::new(WORLD, AUD, w.root.verifying_key().to_bytes()),
        restarted,
    );
    v.install_keyset(&keyset(&w, T0), T0).unwrap();
    let now = WallAndMono {
        wall_ms: T0 + 6_000,
        mono: restarted + Duration::from_secs(1),
    };
    assert_eq!(
        v.verify(&r, &expect(10), now),
        Err(ReceiptError::IssuedBeforeStart)
    );
    // A receipt issued 3 s after the restart is fine.
    let r2 = mint(&mut w.gw_a, 8, 80, AUD, b"x", T0 + 8_000);
    let now2 = WallAndMono {
        wall_ms: T0 + 8_100,
        mono: restarted + Duration::from_secs(3),
    };
    assert!(v.verify(&r2, &expect(10), now2).is_ok());
    // With a persistent replay cache the first receipt is accepted.
    let mut cfg = VerifierConfig::new(WORLD, AUD, w.root.verifying_key().to_bytes());
    cfg.persistent_replay = true;
    let mut p = Verifier::new(cfg, restarted);
    p.install_keyset(&keyset(&w, T0), T0).unwrap();
    assert!(p.verify(&r, &expect(10), now).is_ok());
}

#[test]
fn key_sets_cannot_be_rolled_back_or_come_from_another_world_or_root() {
    let w = world();
    let mut v = verifier(&w, AUD);
    assert_eq!(v.install_keyset(&keyset(&w, T0 + 3), T0), Ok(T0 + 3));
    assert_eq!(
        v.install_keyset(&keyset(&w, T0 + 2), T0),
        Err(KeySetError::Rollback {
            got: T0 + 2,
            held: T0 + 3
        })
    );
    // Another world signs with its own attestation root: it never verifies against this world's pinned root.
    let other_world_root = SigningKey::from_bytes(&[2; 32]);
    let other = KeySet {
        version: T0 + 9,
        keys: vec![],
    }
    .sign(&other_world_root)
    .unwrap();
    assert_eq!(v.install_keyset(&other, T0), Err(KeySetError::BadSignature));
    // The bus message auth sends (ReceiptKeySet 0x2105) installs through the same checks.
    let msg = KeySet {
        version: T0 + 4,
        keys: vec![],
    }
    .sign_message(&w.root)
    .unwrap();
    assert_eq!(v.install_keyset_message(&msg, T0), Ok(T0 + 4));
    assert_eq!(
        v.install_keyset_message(&msg, T0),
        Err(KeySetError::Rollback {
            got: T0 + 4,
            held: T0 + 4
        })
    );
}

/// Regression (wave 4): the replay cache used to forget a spent receipt once a forward wall-clock step evicted it,
/// so a later backward step (wall clock corrected back) made the spent receipt verify again: a replay. The eviction
/// watermark keeps it refused whatever the wall clock reads afterwards.
#[test]
fn a_spent_receipt_stays_refused_after_a_forward_then_backward_wall_step() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let r = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 100_000);
    v.verify(&r, &expect(10), at(&w, 100, T0 + 100_000))
        .unwrap();
    // The wall clock jumps 40 s ahead; verifying any other receipt evicts the spent one (expired at that reading).
    let other = mint(&mut w.gw_a, 8, 80, AUD, b"y", T0 + 140_000);
    v.verify(&other, &expect(10), at(&w, 101, T0 + 140_000))
        .unwrap();
    assert_eq!(v.spent(), 1, "the first receipt was evicted");
    // The wall clock is corrected back: the first receipt looks fresh again, but it was spent.
    assert_eq!(
        v.verify(&r, &expect(10), at(&w, 102, T0 + 101_000)),
        Err(ReceiptError::Expired)
    );
    // A receipt issued after the watermark still verifies at the corrected clock.
    let fresh = mint(&mut w.gw_a, 9, 90, AUD, b"z", T0 + 141_000);
    assert!(
        v.verify(&fresh, &expect(10), at(&w, 103, T0 + 141_500))
            .is_ok()
    );
}

#[test]
fn a_full_replay_cache_fails_closed() {
    let mut w = world();
    let mut cfg = VerifierConfig::new(WORLD, AUD, w.root.verifying_key().to_bytes());
    cfg.replay_capacity = 2;
    let mut v = Verifier::new(cfg, w.start);
    v.install_keyset(&keyset(&w, T0), T0).unwrap();
    for s in 1..=2 {
        let r = mint(&mut w.gw_a, s, s, AUD, b"x", T0 + 60_000);
        v.verify(&r, &expect(10), at(&w, 60, T0 + 60_000)).unwrap();
    }
    let r = mint(&mut w.gw_a, 3, 3, AUD, b"x", T0 + 60_000);
    assert_eq!(
        v.verify(&r, &expect(10), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::ReplayCacheFull)
    );
    // Once the first two expire, room is made.
    let r4 = mint(&mut w.gw_a, 4, 4, AUD, b"x", T0 + 100_000);
    assert!(
        v.verify(&r4, &expect(10), at(&w, 100, T0 + 100_000))
            .is_ok()
    );
}

/// Regression (wave 4): single use was keyed on `(session, attest_seq)`, but `attest_seq` is the signing gateway's
/// counter. A session that resumed on another gateway after a gateway loss (T7) got `attest_seq = 1` again from the
/// new gateway, and its honest receipt was refused as a replay for up to 30 s. The real replay is still refused.
#[test]
fn a_session_that_moves_to_another_gateway_is_not_refused_as_a_replay() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let before = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 60_000);
    assert_eq!(
        ReceiptEnvelope::decode(&before).unwrap().receipt.attest_seq,
        1
    );
    v.verify(&before, &expect(10), at(&w, 60, T0 + 60_000))
        .unwrap();
    // Gateway A is lost; session 7 resumes on gateway B, whose counter also starts at 1.
    let after = mint(&mut w.gw_b, 7, 70, AUD, b"x", T0 + 61_000);
    assert_eq!(
        ReceiptEnvelope::decode(&after).unwrap().receipt.attest_seq,
        1
    );
    assert!(
        v.verify(&after, &expect(11), at(&w, 61, T0 + 61_000))
            .is_ok()
    );
    // Each receipt is still single use.
    assert_eq!(
        v.verify(&before, &expect(10), at(&w, 62, T0 + 62_000)),
        Err(ReceiptError::Replayed)
    );
    assert_eq!(
        v.verify(&after, &expect(11), at(&w, 62, T0 + 62_000)),
        Err(ReceiptError::Replayed)
    );
}

/// Regression (wave 4): the minter kept one counter per session and `forget` dropped it, so a session that came
/// back to the same gateway restarted at `attest_seq = 1` and its honest receipt was refused as a replay. The
/// counter is now the gateway's: it never repeats a value, across sessions and across `forget`.
#[test]
fn a_session_that_returns_to_the_same_gateway_never_repeats_an_attest_seq() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let first = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 60_000);
    v.verify(&first, &expect(10), at(&w, 60, T0 + 60_000))
        .unwrap();
    w.gw_a.forget(SessionId::new(7).unwrap());
    let again = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 61_000);
    let seqs = (
        ReceiptEnvelope::decode(&first).unwrap().receipt.attest_seq,
        ReceiptEnvelope::decode(&again).unwrap().receipt.attest_seq,
    );
    assert!(seqs.1 > seqs.0, "{seqs:?}");
    assert!(
        v.verify(&again, &expect(10), at(&w, 61, T0 + 61_000))
            .is_ok()
    );
    // Other sessions share the gateway's counter.
    let other = mint(&mut w.gw_a, 8, 80, AUD, b"x", T0 + 61_000);
    assert_eq!(
        ReceiptEnvelope::decode(&other).unwrap().receipt.attest_seq,
        seqs.1 + 1
    );
    assert_eq!(w.gw_a.last_seq(), seqs.1 + 1);
}

/// A gateway process that restarts under the same NodeId and key (a crash and supervisor restart, the session
/// resuming on it) must not issue `attest_seq` values its previous incarnation already issued: `Minter::new` would
/// start at 1 again and the verifier, which spent `(gateway, session, 1)` seconds ago, refuses the honest receipt
/// as a replay. `Minter::resuming` continues after the previous incarnation's high-water mark.
#[test]
fn a_restarted_gateway_process_resumes_its_attest_seq() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let before = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 60_000);
    v.verify(&before, &expect(10), at(&w, 60, T0 + 60_000))
        .unwrap();
    let high_water = w.gw_a.last_seq();
    // Restarted from scratch: the same (gateway, session, attest_seq) again, refused although the player is honest.
    let mut naive = Minter::new(WORLD, NodeId::new(10), &[10; 32]);
    let repeated = mint(&mut naive, 7, 70, AUD, b"y", T0 + 61_000);
    assert_eq!(
        v.verify(&repeated, &expect(10), at(&w, 61, T0 + 61_000)),
        Err(ReceiptError::Replayed)
    );
    // Resumed after the high-water mark: accepted, and the counter keeps growing.
    let mut resumed = Minter::resuming(WORLD, NodeId::new(10), &[10; 32], high_water);
    let after = mint(&mut resumed, 7, 70, AUD, b"z", T0 + 61_000);
    assert_eq!(
        ReceiptEnvelope::decode(&after).unwrap().receipt.attest_seq,
        high_water + 1
    );
    assert!(
        v.verify(&after, &expect(10), at(&w, 61, T0 + 61_000))
            .is_ok()
    );
}

#[test]
fn the_minter_and_the_bus_agree_on_the_signed_bytes() {
    // The gateway mints over vn_bus::msg::Receipt::signing_input; a verifier with only the public key accepts it.
    let mut w = world();
    let r = mint(&mut w.gw_a, 7, 70, AUD, b"abc", T0);
    let env = ReceiptEnvelope::decode(&r).unwrap();
    let input = env.receipt.signing_input().unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&w.gw_a.public_key()).unwrap();
    vk.verify_strict(
        &input,
        &ed25519_dalek::Signature::from_bytes(&env.receipt.sig.0),
    )
    .unwrap();
    assert_eq!(env.receipt.attest_seq, 1);
    assert_eq!(env.receipt.exp.get(), T0 + 30_000);
    let r2 = mint(&mut w.gw_a, 7, 70, AUD, b"abc", T0);
    assert_eq!(ReceiptEnvelope::decode(&r2).unwrap().receipt.attest_seq, 2);
}

/// Mints like a gateway whose registry put `event_type` under `resource` (an honest gateway never does that for a
/// foreign package; this is a compromised or buggy one, or the attack of W6secu-3 against a v1 verifier).
fn mint_as(m: &mut Minter, resource: &str, event_type: &str, audience: &str, now: u64) -> Vec<u8> {
    m.mint(&MintRequest {
        session: SessionId::new(7).unwrap(),
        player: PlayerId::new(70).unwrap(),
        resource: &ResourceId::new(resource).unwrap(),
        event_type,
        audience,
        record: b"x",
        tick: Tick::new(9_000),
        now_wall_ms: now,
        lifetime_ms: 30_000,
    })
    .unwrap()
}

/// R0-1 (W6secu-3): a correctly signed v2 receipt whose declaring resource is not its event's package is refused
/// `P6.resource` by spend and evidence alike; the same receipt naming the package's resource verifies.
#[test]
fn a_receipt_whose_resource_differs_from_its_package_is_refused() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let thief = mint_as(&mut w.gw_a, "test-thief", EVENT, AUD, T0 + 60_000);
    let now = at(&w, 60, T0 + 60_000);
    assert_eq!(
        v.verify(&thief, &expect(10), now),
        Err(ReceiptError::WrongResource)
    );
    assert_eq!(ReceiptError::WrongResource.rule(), "P6.resource");
    assert_eq!(
        v.evidence(&thief, Some(NodeId::new(10)), None, now),
        Err(ReceiptError::WrongResource)
    );
    assert!(ReceiptError::WrongResource.is_forgery());
    // A versioned or package-less event type has no resource at all.
    for bad in ["acme:shop@1.0.0/types.buy-request", "buy-request"] {
        let r = mint_as(&mut w.gw_a, RESOURCE, bad, AUD, T0 + 60_000);
        assert_eq!(
            v.verify(&r, &Spend::of(bad), now),
            Err(ReceiptError::WrongResource)
        );
    }
    let honest = mint_as(&mut w.gw_a, RESOURCE, EVENT, AUD, T0 + 60_000);
    let ok = v.verify(&honest, &expect(10), now).unwrap();
    assert_eq!(ok.resource, ResourceId::new(RESOURCE).unwrap());
}

/// R2's attack on W6secu-3 at the verifier: resource B declares a look-alike event in its own package with A's
/// audience; A's `receipt=` method names A's event, so B's receipt fails `P6.event` even though audience, player and
/// signature are right.
#[test]
fn a_look_alike_event_of_another_resource_fails_the_event_check() {
    let mut w = world();
    let mut v = verifier(&w, "service:acme-shop/orders");
    let r = mint_as(
        &mut w.gw_a,
        "test-thief",
        "test:thief/types.buy-request",
        "service:acme-shop/orders",
        T0 + 60_000,
    );
    assert_eq!(
        v.verify(&r, &expect(10), at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::WrongEvent)
    );
}

/// R0-1: a version-1 envelope (version byte 1) is `P6.malformed`.
#[test]
fn a_version_1_envelope_is_malformed() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let r = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 60_000);
    let mut v1 = r.clone();
    v1[0] = 1;
    let e = v.verify(&v1, &expect(10), at(&w, 60, T0 + 60_000));
    assert_eq!(e, Err(ReceiptError::Malformed));
    assert_eq!(ReceiptError::Malformed.rule(), "P6.malformed");
}

/// R0-3 (W6secu-2): evidence proves the player without spending. A foreign audience and an already spent receipt
/// pass; nothing is recorded; a hand-built envelope with a zero signature, an expired receipt, a session bound
/// elsewhere and another player fail — and only the forgeries are security events.
#[test]
fn evidence_proves_the_player_without_spending() {
    let mut w = world();
    let mut v = verifier(&w, AUD);
    let now = at(&w, 60, T0 + 60_000);
    let other_audience = mint(
        &mut w.gw_a,
        7,
        70,
        "service:acme-shop/orders",
        b"x",
        T0 + 60_000,
    );
    let ev = v
        .evidence(
            &other_audience,
            Some(NodeId::new(10)),
            Some(PlayerId::new(70).unwrap()),
            now,
        )
        .unwrap();
    assert_eq!(
        (ev.player, ev.session),
        (PlayerId::new(70).unwrap(), SessionId::new(7).unwrap())
    );
    // Evidence records nothing: a receipt for this audience is checked as evidence twice, then still spends once.
    let mine = mint(&mut w.gw_a, 7, 70, AUD, b"x", T0 + 60_000);
    for _ in 0..2 {
        assert!(v.evidence(&mine, Some(NodeId::new(10)), None, now).is_ok());
    }
    assert_eq!(v.spent(), 0);
    v.verify(&mine, &expect(10), now).unwrap();
    // A spent receipt is still evidence of its player (single use is not checked).
    assert!(v.evidence(&mine, Some(NodeId::new(10)), None, now).is_ok());
    // R2's forgery: a hand-built envelope naming another player with a zero signature.
    let mut forged = ReceiptEnvelope::decode(&mine).unwrap();
    forged.receipt.player = PlayerId::new(71).unwrap();
    forged.receipt.sig = vn_bus::msg::Signature::ZERO;
    let forged = forged.encode().unwrap();
    let e = v
        .evidence(
            &forged,
            Some(NodeId::new(10)),
            Some(PlayerId::new(71).unwrap()),
            now,
        )
        .unwrap_err();
    assert_eq!(e, ReceiptError::BadSignature);
    assert!(e.is_forgery());
    // Another player than the asserted one.
    let e = v
        .evidence(
            &mine,
            Some(NodeId::new(10)),
            Some(PlayerId::new(71).unwrap()),
            now,
        )
        .unwrap_err();
    assert_eq!(e, ReceiptError::ForeignPlayer);
    // Expired, or the session now bound to another gateway: refused, not forgeries (counted only).
    let e = v
        .evidence(
            &mine,
            Some(NodeId::new(10)),
            None,
            at(&w, 100, T0 + 100_000),
        )
        .unwrap_err();
    assert_eq!(e, ReceiptError::Expired);
    assert!(!e.is_forgery());
    let e = v
        .evidence(&mine, Some(NodeId::new(11)), None, now)
        .unwrap_err();
    assert_eq!(e, ReceiptError::ForeignGateway);
    assert!(!e.is_forgery());
    // Wave 8 (CA-rulings): UnknownGateway can happen during key-set propagation; counted only, never a forgery.
    assert!(!ReceiptError::UnknownGateway.is_forgery());
}

/// R0-8 (W6secu-11): a key set's version is its signing instant; a validly signed set 11 min old is refused at
/// install, and receipts are refused `P6.keyset_stale` once the installed set ages past 10 min. Before the fix the
/// old set installed and receipts verified under it for ever.
#[test]
fn stale_key_sets_are_refused_at_install_and_at_verification() {
    let mut w = world();
    let root = w.root.verifying_key().to_bytes();
    let mut v = Verifier::new(VerifierConfig::new(WORLD, AUD, root), w.start);
    let now = T0 + 60_000;
    let eleven_min = now - 11 * 60_000;
    assert!(matches!(
        v.install_keyset(&keyset(&w, eleven_min), now),
        Err(KeySetError::Stale { .. })
    ));
    assert_eq!(v.keyset_version(), None);
    // A set signed now installs; while fresh it verifies.
    assert_eq!(v.install_keyset(&keyset(&w, now), now), Ok(now));
    let r = mint(&mut w.gw_a, 7, 70, AUD, b"x", now);
    assert!(v.evidence(&r, None, None, at(&w, 60, now)).is_ok());
    // Ten minutes and a bit later with no newer set: every receipt is refused, even a fresh one.
    let later = now + 600_000 + 2_001 + 1;
    let fresh = mint(&mut w.gw_a, 8, 80, AUD, b"x", later);
    assert_eq!(
        v.verify(&fresh, &expect(10), at(&w, 700, later)),
        Err(ReceiptError::KeySetStale)
    );
    assert_eq!(ReceiptError::KeySetStale.rule(), "P6.keyset_stale");
    assert_eq!(
        v.evidence(&fresh, None, None, at(&w, 700, later)),
        Err(ReceiptError::KeySetStale)
    );
    // A newer set restores it.
    assert_eq!(v.install_keyset(&keyset(&w, later), later), Ok(later));
    assert!(v.verify(&fresh, &expect(10), at(&w, 700, later)).is_ok());
    // An owner may configure up to 1 h, never more.
    let mut cfg = VerifierConfig::new(WORLD, AUD, root);
    cfg.keyset_max_age_ms = u64::MAX;
    let mut long = Verifier::new(cfg, w.start);
    assert!(matches!(
        long.install_keyset(&keyset(&w, now), now + 3_600_000 + 2_001 + 1),
        Err(KeySetError::Stale { .. })
    ));
}
