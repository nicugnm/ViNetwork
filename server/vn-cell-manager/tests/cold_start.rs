// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cold-start recovery (contracts C6; ADR-0008 §D4 r4.1): authority from the committed lease table plus validated
//! batches; pair evidence, else Resolve; **never highest epoch**.

mod common;

use std::collections::BTreeMap;

use common::*;
use proptest::prelude::*;
use vn_cell_manager::cold_start::{
    Candidate, CandidateKind, EntityDecision, IgnoreReason, LinkKind, ResolveReason, plan,
};
use vn_cell_manager::resolve::ResolveVerifier;
use vn_types::{AuthorityEpoch, CellId, EntityId, LeaseEpoch, Tick};

const A: CellId = CellId::new(1);
const B: CellId = CellId::new(2);
const C: CellId = CellId::new(3);

fn e(v: u64) -> EntityId {
    EntityId::new(v).unwrap()
}

fn leases() -> BTreeMap<CellId, LeaseEpoch> {
    [
        (A, LeaseEpoch::new(4)),
        (B, LeaseEpoch::new(4)),
        (C, LeaseEpoch::new(4)),
    ]
    .into_iter()
    .collect()
}

fn cand(cell: CellId, epoch: u32, tick: u64, kind: CandidateKind) -> Candidate {
    Candidate {
        entity: e(7),
        cell,
        lease_epoch: LeaseEpoch::new(3),
        batch_tick: Tick::new(tick),
        epoch: AuthorityEpoch::new(epoch),
        kind,
    }
}

fn record(cell: CellId, epoch: u32, tick: u64, link: LinkKind) -> Candidate {
    cand(cell, epoch, tick, CandidateKind::Record { link })
}

fn offer_link(source: CellId, k: u32, digest: u8) -> LinkKind {
    LinkKind::Offer {
        source,
        epoch: AuthorityEpoch::new(k),
        digest: [digest; 32],
    }
}

fn offer_copy(source: CellId, k: u32, target: CellId, digest: u8, tick: u64) -> Candidate {
    cand(
        source,
        k,
        tick,
        CandidateKind::OfferCopy {
            target,
            digest: [digest; 32],
        },
    )
}

fn no_decisions(_: u64) -> Option<(EntityId, AuthorityEpoch, CellId)> {
    None
}

fn decide(cands: &[Candidate]) -> EntityDecision {
    let p = plan(&leases(), cands, &no_decisions);
    p.decisions[&e(7)]
}

/// FZ-27 reproducer `cold-start-order-dependent` (wave-3 hand-off): an Offer copy and a tombstone of one entity in
/// one batch (same Cell, same tick). Before the fix the contested branch broke the (tick, Cell) tie by iteration
/// order: `Dead` in one order, a contested `Resolve` in the other. The decision must not depend on the order.
#[test]
fn a_tick_and_cell_tie_is_decided_the_same_in_every_order() {
    let copy = Candidate {
        lease_epoch: LeaseEpoch::new(1),
        ..offer_copy(A, 2, C, 9, 261)
    };
    let tomb = Candidate {
        lease_epoch: LeaseEpoch::new(1),
        ..cand(A, 3, 261, CandidateKind::Tombstone)
    };
    let forward = decide(&[copy, tomb]);
    let reversed = decide(&[tomb, copy]);
    assert_eq!(forward, reversed, "order-dependent cold start");
    // The tombstone is the holder's later decision (epoch 3 over the copy's 2): the entity stays despawned.
    assert_eq!(forward, EntityDecision::Dead);
    // Two records of one batch tie on (tick, Cell, epoch): the link kind decides, in every order.
    let held = record(B, 4, 300, LinkKind::Held);
    let fresh = record(B, 4, 300, LinkKind::Fresh);
    assert_eq!(decide(&[held, fresh]), decide(&[fresh, held]));
}

#[test]
fn a_single_record_keeps_its_cell_and_epoch() {
    assert_eq!(
        decide(&[record(A, 5, 100, LinkKind::Held)]),
        EntityDecision::Keep {
            cell: A,
            epoch: AuthorityEpoch::new(5)
        }
    );
}

#[test]
fn completed_handoff_target_wins_by_pair_evidence() {
    // A offered at k = 5 (digest 9); B checkpointed the entity at 6 linked to that Offer; A still rides its copy,
    // and A's even newer batch must not matter (recency is not evidence here).
    let d = decide(&[
        offer_copy(A, 5, B, 9, 900),
        record(B, 6, 300, offer_link(A, 5, 9)),
    ]);
    assert_eq!(
        d,
        EntityDecision::Keep {
            cell: B,
            epoch: AuthorityEpoch::new(6)
        }
    );
}

#[test]
fn stale_source_record_loses_to_the_linked_target_record() {
    // A's last batch predates the Offer (still a record at 5); B holds it at 6 via A's signed Offer at 5.
    let d = decide(&[
        record(A, 5, 100, LinkKind::Held),
        record(B, 6, 200, offer_link(A, 5, 9)),
    ]);
    assert_eq!(
        d,
        EntityDecision::Keep {
            cell: B,
            epoch: AuthorityEpoch::new(6)
        }
    );
}

#[test]
fn chains_resolve_to_the_last_holder() {
    // A → B → C, each step linked; every older holder still shows a record or a copy.
    let d = decide(&[
        record(A, 5, 100, LinkKind::Held),
        offer_copy(B, 6, C, 3, 400),
        record(B, 6, 200, offer_link(A, 5, 9)),
        record(C, 7, 300, offer_link(B, 6, 3)),
    ]);
    assert_eq!(
        d,
        EntityDecision::Keep {
            cell: C,
            epoch: AuthorityEpoch::new(7)
        }
    );
}

#[test]
fn an_offer_copy_alone_restores_at_the_source_with_a_resolve() {
    // B accepted but never checkpointed before the power cut (< C): A restores from its copy, at max verified + 2.
    let d = decide(&[offer_copy(A, 5, B, 9, 100)]);
    assert_eq!(
        d,
        EntityDecision::Resolve {
            cell: A,
            epoch: AuthorityEpoch::new(7),
            reason: ResolveReason::RestoreFromOffer
        }
    );
}

#[test]
fn despawned_after_handoff_stays_dead() {
    // B received at 6 and despawned it (tombstone at 6) while A's copy still rides: the entity stays gone, even
    // though A's batch is newer.
    let d = decide(&[
        offer_copy(A, 5, B, 9, 900),
        cand(B, 6, 300, CandidateKind::Tombstone),
    ]);
    assert_eq!(d, EntityDecision::Dead);
    // A tombstone beats the same Cell's older record.
    let d = decide(&[
        record(A, 5, 100, LinkKind::Held),
        cand(A, 5, 200, CandidateKind::Tombstone),
    ]);
    assert_eq!(d, EntityDecision::Dead);
}

#[test]
fn highest_epoch_never_wins() {
    // Two validated but conflicting claims (no pair link between them): C's epoch is far higher, but its evidence
    // is older. The sweep picks the newest committed evidence (B), and the Resolve epoch is max + 2.
    let d = decide(&[
        record(B, 6, 500, offer_link(A, 5, 9)),
        record(C, 90, 100, LinkKind::Decision { decision_id: 4 }),
    ]);
    assert_eq!(
        d,
        EntityDecision::Resolve {
            cell: B,
            epoch: AuthorityEpoch::new(92),
            reason: ResolveReason::Contested
        }
    );
    // A high epoch with a link to someone else's Offer does not beat a candidate it is not linked to.
    let d = decide(&[
        record(A, 3, 900, LinkKind::Held),
        record(B, 50, 100, offer_link(C, 49, 1)),
    ]);
    assert!(
        matches!(d, EntityDecision::Resolve { cell, .. } if cell == A),
        "{d:?}"
    );
}

#[test]
fn recorded_resolves_beat_everything_below_them() {
    let lookup = |id: u64| (id == 11).then_some((e(7), AuthorityEpoch::new(20), B));
    let cands = [
        record(A, 18, 900, LinkKind::Held),
        record(B, 20, 100, LinkKind::Resolve { decision_id: 11 }),
    ];
    let p = plan(&leases(), &cands, &lookup);
    assert_eq!(
        p.decisions[&e(7)],
        EntityDecision::Keep {
            cell: B,
            epoch: AuthorityEpoch::new(20)
        }
    );
    // An unknown or mismatching Resolve id gives no such power.
    let p = plan(&leases(), &cands, &no_decisions);
    assert!(matches!(
        p.decisions[&e(7)],
        EntityDecision::Resolve {
            reason: ResolveReason::Contested,
            ..
        }
    ));
}

#[test]
fn batches_outside_the_committed_lease_table_are_ignored() {
    let mut rogue = record(CellId::new(99), 5, 100, LinkKind::Held);
    rogue.entity = e(8);
    let mut future = record(A, 5, 100, LinkKind::Held);
    future.entity = e(9);
    future.lease_epoch = LeaseEpoch::new(5); // above the committed epoch 4
    let p = plan(
        &leases(),
        &[rogue, future, record(B, 1, 1, LinkKind::Fresh)],
        &no_decisions,
    );
    assert_eq!(p.ignored.len(), 2);
    assert_eq!(p.ignored[0].1, IgnoreReason::UnknownCell);
    assert_eq!(p.ignored[1].1, IgnoreReason::UncommittedLease);
    assert!(!p.decisions.contains_key(&e(8)) && !p.decisions.contains_key(&e(9)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whole_world_cold_start_flow() {
    // Before the power cut: two Cells, granted at epoch 1.
    let clock = clock();
    let engines = Engines::new();
    {
        let cm = engines.open(clock.clone()).await;
        let n = cm.enroll_node(worker()).await.unwrap();
        cm.define_cell(cell_def(1)).await.unwrap();
        cm.define_cell(cell_def(2)).await.unwrap();
        cm.heartbeat(n, 1).unwrap();
        cm.grant_cell(A, n).await.unwrap();
        cm.grant_cell(B, n).await.unwrap();
        cm.kill().await.unwrap();
    }
    // Power cut: only fsynced state survives. The cell manager comes back and fences every Cell.
    let engines = engines.crash();
    let cm = engines.open(clock.clone()).await;
    assert!(cm.read(|s| s.cells().all(|(_, l)| !l.state.is_held())));
    // New cell-worker children enroll (old NodeIds died with their children) and get every Cell at a new epoch.
    clock.advance(secs(6));
    let n2 = cm.enroll_node(worker()).await.unwrap();
    cm.heartbeat(n2, 1).unwrap();
    let ta = cm.grant_cell(A, n2).await.unwrap();
    let tb = cm.grant_cell(B, n2).await.unwrap();
    assert_eq!(
        (ta.lease_epoch, tb.lease_epoch),
        (LeaseEpoch::new(2), LeaseEpoch::new(2))
    );
    // Candidates from the store's latest batches (written at lease epoch 1): entity 7 handed A → B and checkpointed
    // at B; entity 8 offered A → B but B never checkpointed it.
    let mut cands = vec![
        Candidate {
            lease_epoch: LeaseEpoch::new(1),
            ..offer_copy(A, 5, B, 9, 500)
        },
        Candidate {
            lease_epoch: LeaseEpoch::new(1),
            ..record(B, 6, 400, offer_link(A, 5, 9))
        },
    ];
    let mut lone = Candidate {
        lease_epoch: LeaseEpoch::new(1),
        ..offer_copy(A, 2, B, 4, 500)
    };
    lone.entity = e(8);
    cands.push(lone);
    let plan = cm.plan_cold_start(&cands);
    assert_eq!(
        plan.decisions[&e(7)],
        EntityDecision::Keep {
            cell: B,
            epoch: AuthorityEpoch::new(6)
        }
    );
    assert!(matches!(plan.decisions[&e(8)], EntityDecision::Resolve { cell, .. } if cell == A));
    let out = cm.commit_cold_start(&plan).await.unwrap();
    assert!(out.unplaced.is_empty());
    assert_eq!(out.resolves.len(), 1);
    let r = out.resolves[0];
    assert_eq!(
        (r.resolve.entity, r.resolve.winner, r.resolve.epoch),
        (e(8), A, AuthorityEpoch::new(4))
    );
    assert_eq!(
        r.resolve.winner_lease_epoch, ta.lease_epoch,
        "the Resolve names the winner's new lease epoch"
    );
    // Receivers accept it from A at its current lease epoch.
    let mut v = ResolveVerifier::new(cm.verifying_key(), WORLD);
    assert_eq!(
        v.accept(&r, e(8), A, ta.lease_epoch, None),
        Ok(AuthorityEpoch::new(4))
    );
}

fn arb_kind(cells: u32) -> impl Strategy<Value = CandidateKind> {
    prop_oneof![
        Just(CandidateKind::Record {
            link: LinkKind::Held
        }),
        (1..=cells, any::<u8>()).prop_map(|(t, d)| CandidateKind::OfferCopy {
            target: CellId::new(t),
            digest: [d; 32]
        }),
        Just(CandidateKind::Tombstone),
        (1..=cells, 0u32..20, any::<u8>()).prop_map(|(s, k, d)| CandidateKind::Record {
            link: LinkKind::Offer {
                source: CellId::new(s),
                epoch: AuthorityEpoch::new(k),
                digest: [d; 32]
            }
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// Whatever the (validated) candidates, every entity gets exactly one decision, a winner is always one of its
    /// candidates' Cells, a Keep keeps that candidate's own epoch, and a Resolve epoch exceeds every candidate's.
    #[test]
    fn plan_is_total_and_never_invents_holders(
        raw in proptest::collection::vec((1u32..=3, 0u32..20, 0u64..1000, arb_kind(3), 1u64..4), 0..12)
    ) {
        let cands: Vec<Candidate> = raw.iter().map(|(c, ep, t, k, ent)| Candidate {
            entity: e(*ent),
            cell: CellId::new(*c),
            lease_epoch: LeaseEpoch::new(1),
            batch_tick: Tick::new(*t),
            epoch: AuthorityEpoch::new(*ep),
            kind: *k,
        }).collect();
        let p = plan(&leases(), &cands, &no_decisions);
        for (ent, d) in &p.decisions {
            let mine: Vec<&Candidate> = cands.iter().filter(|c| c.entity == *ent).collect();
            prop_assert!(!mine.is_empty());
            match d {
                EntityDecision::Keep { cell, epoch } => {
                    let is_record = |c: &&&Candidate| matches!(c.kind, CandidateKind::Record { .. });
                    prop_assert!(mine.iter().filter(is_record).any(|c| c.cell == *cell && c.epoch == *epoch), "keep {:?}", d);
                }
                EntityDecision::Resolve { cell, epoch, .. } => {
                    prop_assert!(mine.iter().any(|c| c.cell == *cell));
                    prop_assert!(mine.iter().all(|c| c.epoch < *epoch));
                }
                EntityDecision::Dead => {
                    prop_assert!(mine.iter().any(|c| matches!(c.kind, CandidateKind::Tombstone)) || mine.is_empty());
                }
            }
        }
        let entities: std::collections::BTreeSet<_> = cands.iter().map(|c| c.entity).collect();
        prop_assert_eq!(entities.len(), p.decisions.len());
    }
}
