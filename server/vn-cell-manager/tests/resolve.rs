// SPDX-License-Identifier: MIT OR Apache-2.0
//! Resolve acceptance (contracts §3.4 A3 tuple) and A4 arbitration.

mod common;

use common::*;
use proptest::prelude::*;
use vn_cell_manager::resolve::{
    DecisionSigner, Resolve, ResolveRejection, ResolveVerifier, SeenDecisions, VerifiedClaim,
    arbitrate,
};
use vn_types::codec::{decode_exact, encode_to_vec};
use vn_types::{AuthorityEpoch, CellId, EntityId, LeaseEpoch, NodeId, Tick, WorldId};

const E: EntityId = match EntityId::new(42) {
    Ok(e) => e,
    Err(_) => EntityId::MIN,
};
const WINNER: CellId = CellId::new(9);

fn resolve(decision_id: u64) -> Resolve {
    Resolve {
        entity: E,
        epoch: AuthorityEpoch::new(12),
        winner: WINNER,
        winner_lease_epoch: LeaseEpoch::new(3),
        decision_id,
    }
}

fn verifier() -> ResolveVerifier {
    ResolveVerifier::new(signer().verifying_key(), WORLD)
}

#[test]
fn honest_resolve_is_accepted_once() {
    let s = signer().sign_resolve(resolve(7)).unwrap();
    let mut v = verifier();
    assert_eq!(
        v.accept(
            &s,
            E,
            WINNER,
            LeaseEpoch::new(3),
            Some(AuthorityEpoch::new(10))
        ),
        Ok(AuthorityEpoch::new(12))
    );
    // Replay of the same decision id.
    assert_eq!(
        v.accept(&s, E, WINNER, LeaseEpoch::new(3), None),
        Err(ResolveRejection::DecisionSeen)
    );
    // An unseen entity (no last known epoch) accepts a fresh decision.
    let s2 = signer().sign_resolve(resolve(8)).unwrap();
    assert!(v.accept(&s2, E, WINNER, LeaseEpoch::new(3), None).is_ok());
}

#[test]
fn every_field_of_the_tuple_is_checked() {
    let good = signer().sign_resolve(resolve(7)).unwrap();
    let k = LeaseEpoch::new(3);
    let other = EntityId::new(43).unwrap();
    let cases: Vec<(
        &str,
        Result<AuthorityEpoch, ResolveRejection>,
        ResolveRejection,
    )> = vec![
        (
            "entity",
            verifier().accept(&good, other, WINNER, k, None),
            ResolveRejection::EntityMismatch,
        ),
        (
            "winner = sender",
            verifier().accept(&good, E, CellId::new(8), k, None),
            ResolveRejection::WinnerNotSender,
        ),
        (
            "lease current",
            verifier().accept(&good, E, WINNER, LeaseEpoch::new(4), None),
            ResolveRejection::LeaseNotCurrent,
        ),
        (
            "stale lease",
            verifier().accept(&good, E, WINNER, LeaseEpoch::new(2), None),
            ResolveRejection::LeaseNotCurrent,
        ),
        (
            "epoch equal",
            verifier().accept(&good, E, WINNER, k, Some(AuthorityEpoch::new(12))),
            ResolveRejection::EpochNotAhead,
        ),
        (
            "epoch behind",
            verifier().accept(&good, E, WINNER, k, Some(AuthorityEpoch::new(20))),
            ResolveRejection::EpochNotAhead,
        ),
    ];
    for (name, got, want) in cases {
        assert_eq!(got, Err(want), "{name}");
    }
}

#[test]
fn signatures_bind_every_field_and_the_key() {
    let good = signer().sign_resolve(resolve(7)).unwrap();
    let k = LeaseEpoch::new(3);
    // An epoch inflated after signing (a Byzantine carrier editing the Resolve).
    let mut inflated = good;
    inflated.resolve.epoch = AuthorityEpoch::new(1000);
    assert_eq!(
        verifier().accept(&inflated, E, WINNER, k, None),
        Err(ResolveRejection::BadSignature)
    );
    // A redirected winner.
    let mut redirected = good;
    redirected.resolve.winner = CellId::new(8);
    assert_eq!(
        verifier().accept(&redirected, E, CellId::new(8), k, None),
        Err(ResolveRejection::BadSignature)
    );
    // A flipped signature bit.
    let mut flipped = good;
    flipped.signature[17] ^= 1;
    assert_eq!(
        verifier().accept(&flipped, E, WINNER, k, None),
        Err(ResolveRejection::BadSignature)
    );
    // Another world's cell manager: worlds are separated by key (each world has its own CA and cm key, B9).
    let foreign = DecisionSigner::from_secret(&[8; 32], WorldId::new(1))
        .sign_resolve(resolve(7))
        .unwrap();
    assert_eq!(
        verifier().accept(&foreign, E, WINNER, k, None),
        Err(ResolveRejection::BadSignature)
    );
    // A failed Resolve does not burn the decision id: the genuine one is still accepted afterwards.
    let mut v = verifier();
    assert!(v.accept(&inflated, E, WINNER, k, None).is_err());
    assert!(v.accept(&good, E, WINNER, k, None).is_ok());
}

#[test]
fn replay_cache_is_bounded_and_evicted_ids_stay_seen() {
    let mut seen = SeenDecisions::new(4);
    for id in 1..=10 {
        seen.insert(id);
    }
    assert!(seen.watermark() >= 6);
    for id in 1..=10 {
        assert!(seen.contains(id), "{id} must stay seen");
    }
    assert!(!seen.contains(11));
}

#[test]
fn arbitration_picks_the_newest_evidence_never_the_highest_epoch() {
    let claim = |cell: u32, epoch: u32, tick: u64| VerifiedClaim {
        cell: CellId::new(cell),
        node: NodeId::new(cell),
        epoch: AuthorityEpoch::new(epoch),
        evidence_tick: Tick::new(tick),
    };
    // Cell 1 claims a much higher epoch but its evidence is older: cell 2 wins; the epoch is max + 2.
    let (winner, epoch) = arbitrate(&[claim(1, 90, 100), claim(2, 7, 400)])
        .unwrap()
        .unwrap();
    assert_eq!(winner.cell, CellId::new(2));
    assert_eq!(epoch, AuthorityEpoch::new(92));
    // Ties go to the lowest CellId (deterministic on every replica).
    let (winner, _) = arbitrate(&[claim(5, 1, 10), claim(3, 1, 10)])
        .unwrap()
        .unwrap();
    assert_eq!(winner.cell, CellId::new(3));
    assert!(arbitrate(&[]).is_none());
    // Exhausted epochs are an error, not a wrap.
    assert!(arbitrate(&[claim(1, u32::MAX, 1)]).unwrap().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cell_manager_records_and_signs_resolves() {
    let clock = clock();
    let cm = Engines::new().open(clock.clone()).await;
    let n = cm.enroll_node(worker()).await.unwrap();
    cm.define_cell(cell_def(9)).await.unwrap();
    cm.heartbeat(n, 1).unwrap();
    let t = cm.grant_cell(WINNER, n).await.unwrap();
    let r1 = cm
        .record_resolve(E, WINNER, AuthorityEpoch::new(12))
        .await
        .unwrap();
    let r2 = cm
        .record_resolve(E, WINNER, AuthorityEpoch::new(14))
        .await
        .unwrap();
    assert!(
        r2.resolve.decision_id > r1.resolve.decision_id,
        "decision ids are unique and increasing"
    );
    assert_eq!(r1.resolve.winner_lease_epoch, t.lease_epoch);
    let mut v = ResolveVerifier::new(cm.verifying_key(), WORLD);
    assert_eq!(
        v.accept(&r1, E, WINNER, t.lease_epoch, Some(AuthorityEpoch::new(5))),
        Ok(AuthorityEpoch::new(12))
    );
    // The decision is in the ConsensusLog.
    assert!(cm.read(|s| s.decision(r1.resolve.decision_id).is_some()));
    // A winner without a held lease cannot get a Resolve.
    cm.define_cell(cell_def(10)).await.unwrap();
    assert!(
        cm.record_resolve(E, CellId::new(10), AuthorityEpoch::new(16))
            .await
            .is_err()
    );
    // Arbitration through the cell manager: epoch = max verified + 2.
    let claims = [VerifiedClaim {
        cell: WINNER,
        node: n,
        epoch: AuthorityEpoch::new(30),
        evidence_tick: Tick::new(5),
    }];
    let r3 = cm.arbitrate(E, &claims).await.unwrap();
    assert_eq!(r3.resolve.epoch, AuthorityEpoch::new(32));
}

#[test]
fn one_definition_with_vn_repl() {
    // The cm's typed view and the wire Resolve are the same bytes and the same signature (wave-2 reconciliation).
    let s = signer().sign_resolve(resolve(7)).unwrap();
    let wire = s.to_repl();
    assert_eq!(
        encode_to_vec(&s, 256).unwrap(),
        encode_to_vec(&wire, 256).unwrap()
    );
    let public = signer().public_key();
    assert!(vn_repl::authority::ed25519::verify(
        &public,
        &wire.body.digest(),
        &wire.signature
    ));
    assert_eq!(vn_cell_manager::SignedResolve::from_repl(&wire), s);
    // Records are signed the same way, over the vn-repl digest.
    let body = vn_repl::AuthorityRecordBody {
        entity: E,
        epoch: AuthorityEpoch::new(12),
        holder: vn_types::CellLeaseToken {
            cell: WINNER,
            lease_epoch: LeaseEpoch::new(3),
        },
        decision: vn_repl::DecisionId(1 << 63),
        request: vn_repl::FetchId(4),
    };
    let rec = signer().sign_record(body);
    assert!(vn_repl::authority::ed25519::verify(
        &public,
        &body.digest(),
        &rec.signature
    ));
    assert!(verifier().record_signature_ok(&rec));
}

proptest! {
    #[test]
    fn signed_resolve_codec_round_trips(e in 1u64..(1 << 53), ep in any::<u32>(), w in any::<u32>(), l in any::<u32>(), d in any::<u64>()) {
        let r = Resolve {
            entity: EntityId::new(e).unwrap(),
            epoch: AuthorityEpoch::new(ep),
            winner: CellId::new(w),
            winner_lease_epoch: LeaseEpoch::new(l),
            decision_id: d,
        };
        let s = signer().sign_resolve(r).unwrap();
        let bytes = encode_to_vec(&s, 256).unwrap();
        prop_assert_eq!(decode_exact::<vn_cell_manager::SignedResolve>(&bytes).unwrap(), s);
    }

    #[test]
    fn signed_resolve_decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let _ = decode_exact::<vn_cell_manager::SignedResolve>(&bytes);
    }
}
