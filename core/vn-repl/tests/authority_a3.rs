// SPDX-License-Identifier: MIT OR Apache-2.0
//! A3 receiver rules (contracts §3.4, r4.1): pair continuity, the third-party +1 rule with bounds, reachability and
//! decision link, the gap rule answered by cm `AuthorityRecord`s, Resolve, unseen spawns. Includes the M1 "gap test"
//! (≥3 transfers outside a gateway's subscription route correctly on return without a security event) and FZ-7-style
//! property tests with a Byzantine holder.
use std::collections::{HashMap, HashSet};

use proptest::prelude::*;
use sha2::{Digest, Sha256};
use vn_repl::{
    AuthorityChanged, AuthorityContext, AuthorityFetch, AuthorityLink, AuthorityRecord,
    AuthorityRecordBody, AuthorityView, DecisionId, Digest32, OfferHeader, OfferRefusal,
    OfferSigner, Outcome, ReplEventKind, Resolve, ResolveBody, Signature64, SignedOffer,
    ViewConfig,
};
use vn_types::{
    AuthorityEpoch, CellId, CellLeaseToken, EntityId, EntityIdBlock, EntityIdBlockIndex,
    LeaseEpoch, NodeId, Tick, Vec3,
};

fn mac(secret: u64, d: &Digest32) -> Signature64 {
    let mut h = Sha256::new();
    h.update(secret.to_le_bytes());
    h.update(d.0);
    let out: [u8; 32] = h.finalize().into();
    let mut s = [0u8; 64];
    s[..32].copy_from_slice(&out);
    Signature64(s)
}

/// A node's signer: only the harness knows other nodes' secrets.
struct NodeKey(NodeId);
impl OfferSigner for NodeKey {
    fn node(&self) -> NodeId {
        self.0
    }
    fn sign(&self, d: &Digest32) -> Signature64 {
        mac(0x5ec0_0000 + u64::from(self.0.get()), d)
    }
}

const CM_SECRET: u64 = 0xc0ffee;

/// Cells 1..=4 in a row, 100 m each; cell c is held by node c at lease epoch 1.
struct World {
    leases: HashMap<CellId, LeaseEpoch>,
    decisions: HashSet<(DecisionId, EntityId, CellId)>,
    blocks: Vec<EntityIdBlock>,
}

impl World {
    fn new() -> Self {
        Self {
            leases: (1..=4)
                .map(|c| (CellId::new(c), LeaseEpoch::new(1)))
                .collect(),
            decisions: HashSet::new(),
            blocks: vec![EntityIdBlock {
                index: EntityIdBlockIndex::new(1).unwrap(),
                node: NodeId::new(1),
                grant_tick: Tick::new(0),
            }],
        }
    }
    fn token(&self, c: u32) -> CellLeaseToken {
        CellLeaseToken {
            cell: CellId::new(c),
            lease_epoch: self.leases[&CellId::new(c)],
        }
    }
    fn record(&self, e: EntityId, epoch: u32, holder: u32, req: AuthorityFetch) -> AuthorityRecord {
        let body = AuthorityRecordBody {
            entity: e,
            epoch: AuthorityEpoch::new(epoch),
            holder: self.token(holder),
            decision: DecisionId(1000 + u64::from(epoch)),
            request: req.request,
        };
        AuthorityRecord {
            body,
            signature: mac(CM_SECRET, &body.digest()),
        }
    }
    fn resolve(&self, e: EntityId, epoch: u32, winner: u32, decision: u64) -> Resolve {
        let body = ResolveBody {
            entity: e,
            epoch: AuthorityEpoch::new(epoch),
            winner: self.token(winner),
            decision: DecisionId(decision),
        };
        Resolve {
            body,
            signature: mac(CM_SECRET, &body.digest()),
        }
    }
}

impl AuthorityContext for World {
    fn current_lease(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.leases.get(&cell).copied()
    }
    fn lease_holder(&self, cell: CellId) -> Option<NodeId> {
        self.leases
            .contains_key(&cell)
            .then(|| NodeId::new(cell.get()))
    }
    fn in_bounds(&self, cell: CellId, pos: Vec3, margin: f32) -> bool {
        let x0 = (cell.get() as f32 - 1.0) * 100.0;
        pos.x >= x0 - margin
            && pos.x <= x0 + 100.0 + margin
            && pos.y >= -margin
            && pos.y <= 100.0 + margin
    }
    fn verify_offer(&self, o: &SignedOffer) -> bool {
        // The signer must hold the source Cell (node c holds cell c) and the signature must be its key's.
        o.signer == NodeId::new(o.header.source.cell.get())
            && o.signature == NodeKey(o.signer).sign(&o.header.digest())
    }
    fn verify_decision(&self, d: DecisionId, e: EntityId, c: CellId) -> bool {
        self.decisions.contains(&(d, e, c))
    }
    fn verify_cm(&self, d: &Digest32, s: &Signature64) -> bool {
        *s == mac(CM_SECRET, d)
    }
    fn id_block_admits(&self, e: EntityId, node: NodeId, now: Tick) -> bool {
        self.blocks.iter().any(|b| b.admits_unseen(e, node, now))
    }
}

fn ent() -> EntityId {
    EntityId::new(70_000).unwrap() // in block 1 (ids 65536..131071)
}

fn center(c: u32) -> Vec3 {
    Vec3::new((c as f32 - 0.5) * 100.0, 50.0, 0.0)
}

/// The honest transfer `from → to` of `e` at epoch `k` (Offer signed by `from`'s node).
fn transfer(
    w: &World,
    e: EntityId,
    k: u32,
    from: u32,
    to: u32,
    pos: Vec3,
    tick: u64,
) -> AuthorityChanged {
    let offer = OfferHeader {
        entity: e,
        epoch: AuthorityEpoch::new(k),
        source: w.token(from),
        target: CellId::new(to),
        decision: None,
    }
    .sign(&NodeKey(NodeId::new(from)));
    AuthorityChanged {
        entity: e,
        epoch: AuthorityEpoch::new(k + 1),
        holder: w.token(to),
        previous: Some(CellId::new(from)),
        position: pos,
        tick: Tick::new(tick),
        link: AuthorityLink::Offer(offer),
    }
}

fn spawned_view(w: &World) -> AuthorityView {
    let mut v = AuthorityView::new(ViewConfig::default());
    let verdict = v.on_spawn(w, w.token(1), ent(), center(1), Tick::new(1));
    assert_eq!(verdict.outcome, Outcome::Accepted);
    v
}

#[test]
fn honest_chain_is_accepted_without_events() {
    let w = World::new();
    let mut v = spawned_view(&w);
    let mut t = 1;
    for (k, (from, to)) in [(1, 2), (2, 3), (3, 2), (2, 1)].into_iter().enumerate() {
        t += 30;
        let pos = Vec3::new(
            if to > from {
                from as f32 * 100.0 + 35.0
            } else {
                to as f32 * 100.0 - 35.0
            },
            50.0,
            0.0,
        );
        let msg = transfer(&w, ent(), k as u32, from, to, pos, t);
        let verdict = v.on_authority_changed(&w, w.token(to), &msg, Tick::new(t));
        assert_eq!(
            verdict.outcome,
            Outcome::Accepted,
            "{from}→{to}: {verdict:?}"
        );
        assert!(verdict.event.is_none());
        assert_eq!(v.verified(ent()).unwrap().holder.cell, CellId::new(to));
    }
}

/// M1 exit criterion: ≥3 transfers outside the gateway's subscription; on return the gap is resolved by a cm record,
/// routing is correct and no security event is raised.
#[test]
fn gap_test_three_transfers_outside_subscription() {
    let w = World::new();
    let mut v = spawned_view(&w);
    // The gateway sees only cell 1's stream. e goes 1 → 2 → 3 → 2 → 1 (epochs 1, 2, 3, 4).
    let back = transfer(&w, ent(), 3, 2, 1, Vec3::new(65.0, 50.0, 0.0), 400);
    let verdict = v.on_authority_changed(&w, w.token(1), &back, Tick::new(400));
    assert_eq!(verdict.outcome, Outcome::Gap);
    assert!(verdict.event.is_none(), "gaps never raise events");
    let fetch = verdict.fetch.expect("a fetch goes to the cm");
    assert_eq!(fetch.anchor, Some((AuthorityEpoch::ZERO, CellId::new(1))));
    assert!(v.verified(ent()).is_none() && v.is_unknown(ent()));
    assert_eq!(
        v.last_verified(ent()).unwrap().epoch,
        AuthorityEpoch::ZERO,
        "keeps the last verified record"
    );
    // Duplicate gaps are coalesced.
    let again = v.on_authority_changed(&w, w.token(1), &back, Tick::new(401));
    assert!(again.fetch.is_none());
    let rec = w.record(ent(), 4, 1, fetch);
    let verdict = v.on_record(&w, &rec, Tick::new(402));
    assert_eq!(verdict.outcome, Outcome::Accepted);
    assert!(verdict.event.is_none());
    let r = v.verified(ent()).unwrap();
    assert_eq!(
        (r.epoch, r.holder.cell),
        (AuthorityEpoch::new(4), CellId::new(1))
    );
    // Subsequent +1 from cell 1 to 2 works once the holder's stream refreshed the position.
    v.observe(
        ent(),
        w.token(1),
        Some(AuthorityEpoch::new(4)),
        Vec3::new(90.0, 50.0, 0.0),
        2.0,
        Tick::new(403),
        Tick::new(403),
    );
    let next = transfer(&w, ent(), 4, 1, 2, Vec3::new(135.0, 50.0, 0.0), 420);
    assert_eq!(
        v.on_authority_changed(&w, w.token(2), &next, Tick::new(420))
            .outcome,
        Outcome::Accepted
    );
}

#[test]
fn byzantine_plus_one_with_correct_previous_captures_nothing() {
    let w = World::new();
    let byz = 4u32;
    let byz_key = NodeKey(NodeId::new(byz));
    let near4 = Vec3::new(320.0, 50.0, 0.0);
    let cases: Vec<(AuthorityLink, &str)> = vec![
        // Forged Offer "from cell 1" signed with the Byzantine node's key.
        (
            AuthorityLink::Offer(SignedOffer {
                signer: NodeId::new(1),
                ..OfferHeader {
                    entity: ent(),
                    epoch: AuthorityEpoch::ZERO,
                    source: w.token(1),
                    target: CellId::new(byz),
                    decision: None,
                }
                .sign(&byz_key)
            }),
            "forged signature",
        ),
        // A genuine Offer from 1 that names cell 2, replayed by 4.
        (
            match transfer(&w, ent(), 0, 1, 2, near4, 10).link {
                l @ AuthorityLink::Offer(_) => l,
                _ => unreachable!(),
            },
            "replayed offer naming another target",
        ),
        // A made-up decision id.
        (AuthorityLink::Decision(DecisionId(99)), "unknown decision"),
    ];
    for (link, what) in cases {
        let mut v = spawned_view(&w);
        let claim = AuthorityChanged {
            entity: ent(),
            epoch: AuthorityEpoch::new(1),
            holder: w.token(byz),
            previous: Some(CellId::new(1)),
            position: near4,
            tick: Tick::new(10),
            link,
        };
        let verdict = v.on_authority_changed(&w, w.token(byz), &claim, Tick::new(10));
        assert_eq!(verdict.outcome, Outcome::Gap, "{what}");
        assert_eq!(
            verdict.event.map(|e| e.kind),
            Some(ReplEventKind::PairViolation),
            "{what}"
        );
        assert!(v.verified(ent()).is_none());
        // The cm's record refutes nothing about the honest holder; the view returns to cell 1.
        let rec = w.record(ent(), 0, 1, verdict.fetch.unwrap());
        assert_eq!(
            v.on_record(&w, &rec, Tick::new(11)).outcome,
            Outcome::Accepted
        );
        assert_eq!(
            v.verified(ent()).unwrap().holder.cell,
            CellId::new(1),
            "{what}"
        );
    }
}

#[test]
fn epoch_inflation_is_a_gap_and_the_record_refutes_it() {
    let w = World::new();
    let mut v = spawned_view(&w);
    let claim = AuthorityChanged {
        entity: ent(),
        epoch: AuthorityEpoch::new(50),
        holder: w.token(4),
        previous: Some(CellId::new(1)),
        position: center(4),
        tick: Tick::new(10),
        link: AuthorityLink::Decision(DecisionId(1)),
    };
    let verdict = v.on_authority_changed(&w, w.token(4), &claim, Tick::new(10));
    assert_eq!(verdict.outcome, Outcome::Gap);
    assert!(verdict.event.is_none(), "a gap alone raises nothing");
    // The first record older than the claim may have raced an honest handoff (T4code-9): stale, refetched without
    // an event, and nothing is verified yet.
    let rec = w.record(ent(), 0, 1, verdict.fetch.unwrap());
    let verdict = v.on_record(&w, &rec, Tick::new(11));
    assert_eq!(verdict.outcome, Outcome::Gap);
    assert!(
        verdict.event.is_none(),
        "a possibly raced record raises nothing"
    );
    assert!(
        v.verified(ent()).is_none(),
        "nothing verified on a stale record"
    );
    // The refetch's answer still names the old holder: the claim is refuted.
    let rec = w.record(ent(), 0, 1, verdict.fetch.expect("refetched at once"));
    let verdict = v.on_record(&w, &rec, Tick::new(12));
    assert_eq!(verdict.outcome, Outcome::Accepted);
    assert_eq!(
        verdict.event.map(|e| e.kind),
        Some(ReplEventKind::PairViolation),
        "refuted claim"
    );
    assert_eq!(
        v.verified(ent()).unwrap().epoch,
        AuthorityEpoch::ZERO,
        "epoch not inflated"
    );
}

#[test]
fn bounds_reachability_and_staleness_make_gaps() {
    let w = World::new();
    // Claimed position far outside cell 2's dilated bounds.
    let mut v = spawned_view(&w);
    let msg = transfer(&w, ent(), 0, 1, 2, Vec3::new(900.0, 50.0, 0.0), 2);
    let verdict = v.on_authority_changed(&w, w.token(2), &msg, Tick::new(2));
    assert_eq!((verdict.outcome, verdict.event), (Outcome::Gap, None));
    // Unreachable: inside cell 2's bounds but 120 m away after one tick with v_max 30 m/s.
    let mut v = AuthorityView::new(ViewConfig {
        v_max: 30.0,
        ..ViewConfig::default()
    });
    v.on_spawn(
        &w,
        w.token(1),
        ent(),
        Vec3::new(5.0, 50.0, 0.0),
        Tick::new(1),
    );
    let msg = transfer(&w, ent(), 0, 1, 2, Vec3::new(125.0, 50.0, 0.0), 2);
    assert_eq!(
        v.on_authority_changed(&w, w.token(2), &msg, Tick::new(2))
            .outcome,
        Outcome::Gap
    );
    // No update for > 2 s.
    let mut v = spawned_view(&w);
    let msg = transfer(&w, ent(), 0, 1, 2, Vec3::new(130.0, 50.0, 0.0), 200);
    assert_eq!(
        v.on_authority_changed(&w, w.token(2), &msg, Tick::new(200))
            .outcome,
        Outcome::Gap
    );
}

#[test]
fn stale_lease_and_unseen_spawns() {
    let mut w = World::new();
    let mut v = spawned_view(&w);
    let old = w.token(2);
    w.leases.insert(CellId::new(2), LeaseEpoch::new(2));
    let msg = transfer(&w, ent(), 0, 1, 2, Vec3::new(130.0, 50.0, 0.0), 2);
    let verdict = v.on_authority_changed(
        &w,
        old,
        &AuthorityChanged { holder: old, ..msg },
        Tick::new(2),
    );
    assert_eq!(
        verdict.event.map(|e| e.kind),
        Some(ReplEventKind::StaleLease)
    );
    assert_eq!(v.verified(ent()).unwrap().holder.cell, CellId::new(1));
    // A lease newer than the map waits for the map delta.
    let newer = CellLeaseToken {
        cell: CellId::new(3),
        lease_epoch: LeaseEpoch::new(9),
    };
    assert_eq!(
        v.on_spawn(
            &w,
            newer,
            EntityId::new(70_001).unwrap(),
            center(3),
            Tick::new(2)
        )
        .outcome,
        Outcome::WaitForMap
    );
    // Spawn with a foreign id (block 1 belongs to node 1, cell 3 is node 3).
    let verdict = v.on_spawn(
        &w,
        w.token(3),
        EntityId::new(70_002).unwrap(),
        center(3),
        Tick::new(2),
    );
    assert_eq!(
        verdict.event.map(|e| e.kind),
        Some(ReplEventKind::UnseenIdReject)
    );
    // After the issue window + 2 s, even the owner node's spawn is refused as unseen.
    let verdict = v.on_spawn(
        &w,
        w.token(1),
        EntityId::new(70_003).unwrap(),
        center(1),
        Tick::new(12 * 30 + 1),
    );
    assert_eq!(
        verdict.event.map(|e| e.kind),
        Some(ReplEventKind::UnseenIdReject)
    );
}

#[test]
fn resolve_rules() {
    let w = World::new();
    let mut v = spawned_view(&w);
    let res = w.resolve(ent(), 2, 3, 77);
    let msg = AuthorityChanged {
        entity: ent(),
        epoch: AuthorityEpoch::new(2),
        holder: w.token(3),
        previous: Some(CellId::new(1)),
        position: center(3),
        tick: Tick::new(5),
        link: AuthorityLink::Resolve(res),
    };
    assert_eq!(
        v.on_authority_changed(&w, w.token(3), &msg, Tick::new(5))
            .outcome,
        Outcome::Accepted
    );
    // Replay of the same decision fails.
    let verdict = v.on_authority_changed(&w, w.token(3), &msg, Tick::new(6));
    assert_eq!(
        verdict.event.map(|e| e.kind),
        Some(ReplEventKind::ResolveFail)
    );
    // Winner ≠ sender.
    let mut v = spawned_view(&w);
    let stolen = AuthorityChanged {
        holder: w.token(4),
        ..msg
    };
    let verdict = v.on_authority_changed(&w, w.token(4), &stolen, Tick::new(5));
    assert_eq!(
        verdict.event.map(|e| e.kind),
        Some(ReplEventKind::ResolveFail)
    );
    // Forged cm signature.
    let mut forged = w.resolve(ent(), 2, 4, 78);
    forged.signature = mac(1, &forged.body.digest());
    let msg = AuthorityChanged {
        holder: w.token(4),
        link: AuthorityLink::Resolve(forged),
        ..msg
    };
    let verdict = v.on_authority_changed(&w, w.token(4), &msg, Tick::new(5));
    assert_eq!(
        verdict.event.map(|e| e.kind),
        Some(ReplEventKind::ResolveFail)
    );
}

#[test]
fn records_only_answer_own_fetches() {
    let w = World::new();
    let mut v = spawned_view(&w);
    let fake = AuthorityFetch {
        entity: ent(),
        anchor: None,
        request: vn_repl::FetchId(999),
    };
    assert_eq!(
        v.on_record(&w, &w.record(ent(), 7, 4, fake), Tick::new(2))
            .outcome,
        Outcome::Ignored
    );
    assert_eq!(v.verified(ent()).unwrap().holder.cell, CellId::new(1));
}

#[test]
fn target_side_offer_pair_check() {
    let w = World::new();
    let mut v = spawned_view(&w);
    let me = CellId::new(2);
    let good = match transfer(&w, ent(), 0, 1, 2, center(2), 2).link {
        AuthorityLink::Offer(o) => o,
        _ => unreachable!(),
    };
    assert_eq!(
        v.check_offer(&w, w.token(1), &good, me, Tick::new(2)),
        Ok(())
    );
    // Offer sent by someone other than its source.
    assert!(matches!(
        v.check_offer(&w, w.token(3), &good, me, Tick::new(2)),
        Err(OfferRefusal::Invalid(_))
    ));
    // Wrong k (the target's view is at 0): not verified → gap, no event.
    let stale = OfferHeader {
        epoch: AuthorityEpoch::new(5),
        ..good.header
    }
    .sign(&NodeKey(NodeId::new(1)));
    assert!(matches!(
        v.check_offer(&w, w.token(1), &stale, me, Tick::new(2)),
        Err(OfferRefusal::NotVerified(_))
    ));
}

// ---------------------------------------------------------------------------------------------------------------
// FZ-7: random authority sequences with partial observation and a Byzantine holder (cell 4).
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Step {
    /// Honest move to the neighbour on the left/right (among cells 1..=3), observed or not.
    Move { right: bool, observed: bool },
    /// Holder stream refresh, observed or not.
    Refresh { observed: bool },
    /// A Byzantine claim from cell 4.
    Byz {
        epoch_delta: u32,
        previous: u32,
        link_kind: u8,
    },
    /// The cm answers outstanding fetches honestly.
    Answer,
    /// Time passes (ticks).
    Wait(u32),
}

fn arb_step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (any::<bool>(), any::<bool>()).prop_map(|(right, observed)| Step::Move { right, observed }),
        3 => any::<bool>().prop_map(|observed| Step::Refresh { observed }),
        2 => (0u32..4, 1u32..5, 0u8..4).prop_map(|(epoch_delta, previous, link_kind)| Step::Byz { epoch_delta, previous, link_kind }),
        2 => Just(Step::Answer),
        1 => (1u32..90).prop_map(Step::Wait),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, rng_seed: proptest::test_runner::RngSeed::Fixed(0xda03496b), ..ProptestConfig::default() })]

    #[test]
    fn prop_byzantine_never_captures_and_honest_view_converges(steps in proptest::collection::vec(arb_step(), 1..120)) {
        let w = World::new();
        let mut v = spawned_view(&w);
        let mut holder = 1u32;
        let mut epoch = 0u32;
        let mut history: HashMap<u32, u32> = HashMap::from([(0, 1)]);
        let mut t = 1u64;
        let mut fetches: Vec<AuthorityFetch> = Vec::new();
        let mut honest_events = 0usize;
        let mut pos = center(1);
        for step in steps {
            t += 1;
            match step {
                Step::Move { right, observed } => {
                    let to = if right { holder + 1 } else { holder.wrapping_sub(1) };
                    if !(1..=3).contains(&to) { continue; }
                    let target = Vec3::new(if to > holder { holder as f32 * 100.0 + 35.0 } else { to as f32 * 100.0 - 35.0 }, 50.0, 0.0);
                    let msg = transfer(&w, ent(), epoch, holder, to, target, t);
                    holder = to;
                    epoch += 1;
                    pos = target;
                    history.insert(epoch, holder);
                    if observed {
                        let verdict = v.on_authority_changed(&w, w.token(holder), &msg, Tick::new(t));
                        honest_events += usize::from(verdict.event.is_some());
                        fetches.extend(verdict.fetch);
                    }
                }
                Step::Refresh { observed } => {
                    if observed {
                        let verdict = v.observe(ent(), w.token(holder), Some(AuthorityEpoch::new(epoch)), pos, 3.0, Tick::new(t), Tick::new(t));
                        honest_events += usize::from(verdict.event.is_some());
                        fetches.extend(verdict.fetch);
                    }
                }
                Step::Byz { epoch_delta, previous, link_kind } => {
                    let link = match link_kind {
                        0 => AuthorityLink::Decision(DecisionId(5)),
                        1 => AuthorityLink::Offer(OfferHeader {
                            entity: ent(), epoch: AuthorityEpoch::new(epoch), source: w.token(previous.min(4)),
                            target: CellId::new(4), decision: None,
                        }.sign(&NodeKey(NodeId::new(4)))),
                        2 => transfer(&w, ent(), epoch, holder, if holder == 3 { 2 } else { holder + 1 }, center(4), t).link,
                        _ => AuthorityLink::Resolve(Resolve {
                            body: ResolveBody { entity: ent(), epoch: AuthorityEpoch::new(epoch + epoch_delta + 1),
                                winner: w.token(4), decision: DecisionId(t) },
                            signature: Signature64([7; 64]),
                        }),
                    };
                    let claim = AuthorityChanged {
                        entity: ent(), epoch: AuthorityEpoch::new(epoch + epoch_delta), holder: w.token(4),
                        previous: Some(CellId::new(previous.min(4))), position: center(4), tick: Tick::new(t), link,
                    };
                    let verdict = v.on_authority_changed(&w, w.token(4), &claim, Tick::new(t));
                    fetches.extend(verdict.fetch);
                }
                Step::Answer => {
                    v.due_fetches(Tick::new(t), &mut fetches);
                    let mut refetched = Vec::new();
                    for f in fetches.drain(..) {
                        let verdict = v.on_record(&w, &w.record(ent(), epoch, holder, f), Tick::new(t));
                        // A refutation event may only concern a Byzantine claim; it never changes the outcome.
                        prop_assert!(verdict.outcome != Outcome::WaitForMap);
                        // A record older than a pending claim is refetched (T4code-9).
                        refetched.extend(verdict.fetch);
                    }
                    fetches = refetched;
                }
                Step::Wait(n) => t += u64::from(n),
            }
            // Safety: the view never shows the Byzantine cell, and anything verified really held that epoch.
            if let Some(r) = v.verified(ent()) {
                prop_assert_ne!(r.holder.cell, CellId::new(4), "captured by the Byzantine holder");
                prop_assert_eq!(history.get(&r.epoch.get()).copied(), Some(r.holder.cell.get()));
                prop_assert!(r.epoch.get() <= epoch, "epoch inflated");
            }
        }
        prop_assert_eq!(honest_events, 0, "honest traffic raised a security event");
        // Liveness: once the cm answers, the view converges to the truth.
        t += 31;
        v.due_fetches(Tick::new(t), &mut fetches);
        if v.verified(ent()).is_none_or(|r| r.epoch.get() != epoch) && fetches.is_empty() {
            // Force a fetch through an observation from the true holder.
            let verdict = v.observe(ent(), w.token(holder), Some(AuthorityEpoch::new(epoch)), pos, 3.0, Tick::new(t), Tick::new(t));
            fetches.extend(verdict.fetch);
        }
        // The cm answers every fetch, including the refetches a stale record triggers (bounded: T4code-9).
        for _ in 0..4 {
            let mut refetched = Vec::new();
            for f in fetches.drain(..) {
                refetched.extend(v.on_record(&w, &w.record(ent(), epoch, holder, f), Tick::new(t)).fetch);
            }
            fetches = refetched;
        }
        let r = v.verified(ent());
        prop_assert!(r.is_some_and(|r| r.epoch.get() == epoch && r.holder.cell.get() == holder),
            "did not converge: {:?} vs ({epoch}, {holder})", r);
    }
}

#[test]
fn ghosts_of_unseen_entities() {
    let w = World::new();
    let mut v = AuthorityView::new(ViewConfig::default());
    // Fresh id from node 1's block inside cell 1: admitted.
    let fresh = EntityId::new(70_010).unwrap();
    let r = v.on_ghost(
        &w,
        w.token(1),
        fresh,
        AuthorityEpoch::ZERO,
        center(1),
        1.0,
        Tick::new(5),
        Tick::new(5),
    );
    assert_eq!(r.outcome, Outcome::Accepted);
    // An old entity (id from no recent block) seen for the first time: a gap with a fetch, never an event.
    let old = EntityId::new(5).unwrap();
    let r = v.on_ghost(
        &w,
        w.token(2),
        old,
        AuthorityEpoch::new(9),
        center(2),
        1.0,
        Tick::new(5),
        Tick::new(5),
    );
    assert_eq!((r.outcome, r.event), (Outcome::Gap, None));
    assert!(r.fetch.is_some());
    // A ghost from a non-holder of a seen entity: gap.
    let r = v.on_ghost(
        &w,
        w.token(3),
        fresh,
        AuthorityEpoch::ZERO,
        center(1),
        1.0,
        Tick::new(6),
        Tick::new(6),
    );
    assert_eq!((r.outcome, r.event), (Outcome::Gap, None));
}

#[cfg(feature = "ed25519")]
#[test]
fn ed25519_offer_signatures() {
    use vn_repl::authority::ed25519::{Ed25519Signer, verify};
    let w = World::new();
    let s = Ed25519Signer::from_secret(NodeId::new(1), [7u8; 32]);
    let o = OfferHeader {
        entity: ent(),
        epoch: AuthorityEpoch::new(3),
        source: w.token(1),
        target: CellId::new(2),
        decision: None,
    }
    .sign(&s);
    assert!(verify(&s.public(), &o.header.digest(), &o.signature));
    let other = OfferHeader {
        target: CellId::new(3),
        ..o.header
    };
    assert!(!verify(&s.public(), &other.digest(), &o.signature));
    assert!(!verify(&[0u8; 32], &o.header.digest(), &o.signature));
}

/// The Offer digest is SHA-256 over the vn-bus domain tag and the little-endian fields (test vector computed by hand,
/// independently of the codec), so cell workers and the bus agree on what is signed.
#[test]
fn offer_digest_matches_the_bus_definition() {
    let header = OfferHeader {
        entity: EntityId::new(0x0102_0304_0506).unwrap(),
        epoch: AuthorityEpoch::new(7),
        source: CellLeaseToken {
            cell: CellId::new(11),
            lease_epoch: LeaseEpoch::new(3),
        },
        target: CellId::new(12),
        decision: Some(DecisionId(99)),
    };
    let mut h = Sha256::new();
    h.update(b"vn-bus/offer-digest/v1\0");
    h.update(0x0102_0304_0506u64.to_le_bytes());
    h.update(7u32.to_le_bytes());
    h.update(11u32.to_le_bytes());
    h.update(3u32.to_le_bytes());
    h.update(12u32.to_le_bytes());
    h.update([1u8]);
    h.update(99u64.to_le_bytes());
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(header.digest().0, expected);
    let none = OfferHeader {
        decision: None,
        ..header
    };
    let mut h = Sha256::new();
    h.update(b"vn-bus/offer-digest/v1\0");
    h.update(0x0102_0304_0506u64.to_le_bytes());
    h.update(7u32.to_le_bytes());
    h.update(11u32.to_le_bytes());
    h.update(3u32.to_le_bytes());
    h.update(12u32.to_le_bytes());
    h.update([0u8]);
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(none.digest().0, expected);
}

/// T4code-9: a fetch that races an honest handoff. The receiver saw the target's `AuthorityChanged{k+1}` as a gap
/// (here: it missed the source's last update for > 2 s), and the cm walked the chain while the source was still
/// OFFERING, so the record names the source at *k*. That is not a refutation of the honest claim: no event, refetch,
/// and the next answer (the target at *k* + 1) is accepted without an event either.
#[test]
fn a_record_racing_an_honest_handoff_is_refetched_without_an_event() {
    let w = World::new();
    let mut v = spawned_view(&w);
    // Honest 1 → 2 at epoch 1, arriving after the stale window: a gap with a fetch.
    let msg = transfer(&w, ent(), 0, 1, 2, center(2), 200);
    let verdict = v.on_authority_changed(&w, w.token(2), &msg, Tick::new(200));
    assert_eq!(verdict.outcome, Outcome::Gap);
    let f = verdict.fetch.expect("fetch");
    // The raced record: the source at epoch 0.
    let verdict = v.on_record(&w, &w.record(ent(), 0, 1, f), Tick::new(201));
    assert_eq!(verdict.outcome, Outcome::Gap);
    assert!(
        verdict.event.is_none(),
        "no A3.refuted against the honest target"
    );
    // The refetch's answer after the Accept: the target at epoch 1.
    let verdict = v.on_record(
        &w,
        &w.record(ent(), 1, 2, verdict.fetch.unwrap()),
        Tick::new(202),
    );
    assert_eq!(verdict.outcome, Outcome::Accepted);
    assert!(verdict.event.is_none());
    let r = v.verified(ent()).unwrap();
    assert_eq!(
        (r.epoch, r.holder.cell),
        (AuthorityEpoch::new(1), CellId::new(2))
    );
}
