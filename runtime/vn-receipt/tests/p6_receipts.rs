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
    Expect, GatewayKey, KeySet, KeySetError, MintRequest, Minter, ReceiptEnvelope, ReceiptError,
    Verifier, VerifierConfig, WallAndMono,
};
use vn_types::{NodeId, PlayerId, SessionId, Tick, WorldId};

const WORLD: WorldId = WorldId::new(42);
const T0: u64 = 1_800_000_000_000;
const AUD: &str = "plugin:acme-bank/shop";
const EVENT: &str = "acme:shop/types.buy-request";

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
    v.install_keyset(&keyset(w, 1)).unwrap();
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
        event_type: EVENT,
        audience,
        record,
        tick: Tick::new(9_000),
        now_wall_ms: now,
        lifetime_ms: 30_000,
    })
    .unwrap()
}

fn expect(gw: u64) -> Expect<'static> {
    Expect {
        event_type: Some(EVENT),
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
    let first = Expect {
        spend_as: Some([1; 16]),
        ..expect(10)
    };
    assert!(!v.verify(&r, &first, at(&w, 60, T0 + 60_000)).unwrap().retry);
    assert!(v.verify(&r, &first, at(&w, 61, T0 + 61_000)).unwrap().retry);
    let other = Expect {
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
    let wrong_event = Expect {
        event_type: Some("acme:shop/types.sell-request"),
        ..expect(10)
    };
    assert_eq!(
        v.verify(&r, &wrong_event, at(&w, 60, T0 + 60_000)),
        Err(ReceiptError::WrongEvent)
    );
    let foreign = Expect {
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
    v.install_keyset(&keyset(&w, 1)).unwrap();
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
    p.install_keyset(&keyset(&w, 1)).unwrap();
    assert!(p.verify(&r, &expect(10), now).is_ok());
}

#[test]
fn key_sets_cannot_be_rolled_back_or_come_from_another_world_or_root() {
    let w = world();
    let mut v = verifier(&w, AUD);
    assert_eq!(v.install_keyset(&keyset(&w, 3)), Ok(3));
    assert_eq!(
        v.install_keyset(&keyset(&w, 2)),
        Err(KeySetError::Rollback { got: 2, held: 3 })
    );
    // Another world signs with its own attestation root: it never verifies against this world's pinned root.
    let other_world_root = SigningKey::from_bytes(&[2; 32]);
    let other = KeySet {
        version: 9,
        keys: vec![],
    }
    .sign(&other_world_root)
    .unwrap();
    assert_eq!(v.install_keyset(&other), Err(KeySetError::BadSignature));
    // The bus message auth sends (ReceiptKeySet 0x2105) installs through the same checks.
    let msg = KeySet {
        version: 4,
        keys: vec![],
    }
    .sign_message(&w.root)
    .unwrap();
    assert_eq!(v.install_keyset_message(&msg), Ok(4));
    assert_eq!(
        v.install_keyset_message(&msg),
        Err(KeySetError::Rollback { got: 4, held: 4 })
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
    v.install_keyset(&keyset(&w, 1)).unwrap();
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
