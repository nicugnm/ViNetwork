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
    AuthorityRecordBody, AuthorityView, CommittedLink, DecisionId, Digest32, OfferHeader,
    OfferRefusal, OfferSigner, Outcome, ReplEventKind, Resolve, ResolveBody, Signature64,
    SignedOffer, ViewConfig,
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
    /// `continuity_epoch` per Cell (ADR-0003 §D3 rev 4.2); absent = unknown.
    continuity: HashMap<CellId, LeaseEpoch>,
    decisions: HashSet<(DecisionId, EntityId, CellId)>,
    /// H6-3 decision records: (id, entity, k, source lease, target Cell).
    bindings: HashSet<(DecisionId, EntityId, AuthorityEpoch, CellLeaseToken, CellId)>,
    blocks: Vec<EntityIdBlock>,
}

impl World {
    fn new() -> Self {
        Self {
            leases: (1..=4)
                .map(|c| (CellId::new(c), LeaseEpoch::new(1)))
                .collect(),
            continuity: HashMap::new(),
            decisions: HashSet::new(),
            bindings: HashSet::new(),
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
    fn decision_binds(&self, d: DecisionId, h: &OfferHeader) -> bool {
        self.bindings
            .contains(&(d, h.entity, h.epoch, h.source, h.target.cell))
    }
    fn verify_commit(&self, l: &CommittedLink) -> bool {
        // The signer must hold the source Cell (node c holds cell c at every lease) and the Commit must be its key's.
        l.signer == NodeId::new(l.header.source.cell.get())
            && l.commit == NodeKey(l.signer).sign(&l.header.commit_digest())
    }
    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.continuity.get(&cell).copied()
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
        target: w.token(to),
        decision: None,
        attempt: 1,
    }
    .commit(&NodeKey(NodeId::new(from)));
    AuthorityChanged {
        entity: e,
        epoch: AuthorityEpoch::new(k + 1),
        holder: w.token(to),
        previous: Some(CellId::new(from)),
        position: pos,
        tick: Tick::new(tick),
        link: AuthorityLink::Committed(offer),
    }
}

/// The signed Offer `from → to` of `e` at `k` (what the target checks; third parties never take it as a link).
fn offer_of(w: &World, e: EntityId, k: u32, from: u32, to: u32) -> SignedOffer {
    OfferHeader {
        entity: e,
        epoch: AuthorityEpoch::new(k),
        source: w.token(from),
        target: w.token(to),
        decision: None,
        attempt: 1,
    }
    .sign(&NodeKey(NodeId::new(from)))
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
            AuthorityLink::Committed(CommittedLink {
                signer: NodeId::new(1),
                ..OfferHeader {
                    entity: ent(),
                    epoch: AuthorityEpoch::ZERO,
                    source: w.token(1),
                    target: w.token(byz),
                    decision: None,
                    attempt: 1,
                }
                .commit(&byz_key)
            }),
            "forged signature",
        ),
        // A genuine Offer from 1 that names cell 2, replayed by 4.
        (
            match transfer(&w, ent(), 0, 1, 2, near4, 10).link {
                l @ AuthorityLink::Committed(_) => l,
                _ => unreachable!(),
            },
            "replayed offer naming another target",
        ),
        // A committed link bound to a made-up decision id (H6-3: the binding fails).
        (
            AuthorityLink::Committed(
                OfferHeader {
                    entity: ent(),
                    epoch: AuthorityEpoch::ZERO,
                    source: w.token(1),
                    target: w.token(byz),
                    decision: Some(DecisionId(99)),
                    attempt: 1,
                }
                .commit(&NodeKey(NodeId::new(1))),
            ),
            "unknown decision",
        ),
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
        link: transfer(&w, ent(), 49, 1, 4, center(4), 10).link,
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
    // The same decision presented again by its winner is a restatement (QA7, wave 8): never applied twice, no event.
    let verdict = v.on_authority_changed(&w, w.token(3), &msg, Tick::new(6));
    assert_eq!((verdict.outcome, verdict.event), (Outcome::Unchanged, None));
    assert_eq!(
        v.verified(ent()).map(|r| (r.epoch, r.holder)),
        Some((AuthorityEpoch::new(2), w.token(3)))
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
        claim: None,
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
    let me = w.token(2);
    let good = offer_of(&w, ent(), 0, 1, 2);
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
                        0 => AuthorityLink::Committed(OfferHeader {
                            entity: ent(), epoch: AuthorityEpoch::new(epoch), source: w.token(previous.min(4)),
                            target: w.token(4), decision: Some(DecisionId(5)), attempt: 1,
                        }.commit(&NodeKey(NodeId::new(4)))),
                        1 => AuthorityLink::Committed(OfferHeader {
                            entity: ent(), epoch: AuthorityEpoch::new(epoch), source: w.token(previous.min(4)),
                            target: w.token(4), decision: None, attempt: 1,
                        }.commit(&NodeKey(NodeId::new(4)))),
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
        target: w.token(2),
        decision: None,
        attempt: 1,
    }
    .sign(&s);
    assert!(verify(&s.public(), &o.header.digest(), &o.signature));
    let other = OfferHeader {
        target: w.token(3),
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
        target: CellLeaseToken {
            cell: CellId::new(12),
            lease_epoch: LeaseEpoch::new(5),
        },
        decision: Some(DecisionId(99)),
        attempt: 0x0a0b_0c0d,
    };
    let mut h = Sha256::new();
    h.update(b"vn-bus/offer-digest/v2\0");
    h.update(0x0102_0304_0506u64.to_le_bytes());
    h.update(7u32.to_le_bytes());
    h.update(11u32.to_le_bytes());
    h.update(3u32.to_le_bytes());
    h.update(12u32.to_le_bytes());
    h.update(5u32.to_le_bytes());
    h.update([1u8]);
    h.update(99u64.to_le_bytes());
    h.update(0x0a0b_0c0du32.to_le_bytes());
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(header.digest().0, expected);
    let none = OfferHeader {
        decision: None,
        ..header
    };
    let mut h = Sha256::new();
    h.update(b"vn-bus/offer-digest/v2\0");
    h.update(0x0102_0304_0506u64.to_le_bytes());
    h.update(7u32.to_le_bytes());
    h.update(11u32.to_le_bytes());
    h.update(3u32.to_le_bytes());
    h.update(12u32.to_le_bytes());
    h.update(5u32.to_le_bytes());
    h.update([0u8]);
    h.update(0x0a0b_0c0du32.to_le_bytes());
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(none.digest().0, expected);
    // The Commit digest covers the same header under its own domain (H6-2): never equal to the Offer digest.
    let mut h = Sha256::new();
    h.update(b"vn-bus/offer-commit/v1\0");
    h.update(0x0102_0304_0506u64.to_le_bytes());
    h.update(7u32.to_le_bytes());
    h.update(11u32.to_le_bytes());
    h.update(3u32.to_le_bytes());
    h.update(12u32.to_le_bytes());
    h.update(5u32.to_le_bytes());
    h.update([0u8]);
    h.update(0x0a0b_0c0du32.to_le_bytes());
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(none.commit_digest().0, expected);
    assert_ne!(none.commit_digest(), none.digest());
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

// ---------------------------------------------------------------------------------------------------------------
// ADR-0003 revision 4.2: committed links for third parties (H6-2, trace b1/b2) and continuity (H6-6, H6-11, H6-12)
// ---------------------------------------------------------------------------------------------------------------

/// A view that verified `e` held by Cell `holder` at epoch `holder - 1` (a spawn in Cell 1, then honest handoffs
/// `1 → 2 → … → holder`).
fn view_at(w: &World, holder: u32) -> AuthorityView {
    let mut v = spawned_view(w);
    for h in 2..=holder {
        let t = 10 * u64::from(h);
        let ch = transfer(w, ent(), h - 2, h - 1, h, center(h), t);
        assert_eq!(
            v.on_authority_changed(w, w.token(h), &ch, Tick::new(t))
                .outcome,
            Outcome::Accepted
        );
    }
    v
}

/// b1 (H6-2): Byzantine Z (Cell 4) received A's (Cell 3) Offer, answered Refused, and announces
/// `AuthorityChanged{k+1, Z, previous A}` anyway, with (a) A's Offer signature in the Commit slot and (b) a random
/// signature. A refuser holds no Commit, so both are refused with `repl.pair_violation` by every third party (a
/// gateway's view and Cell B's are the same `AuthorityView`), and no view changes.
#[test]
fn h6_2_refuser_cannot_announce() {
    let w = World::new();
    let k = 2u32; // A = Cell 3 holds e at epoch 2.
    let header = OfferHeader {
        entity: ent(),
        epoch: AuthorityEpoch::new(k),
        source: w.token(3),
        target: w.token(4),
        decision: None,
        attempt: 1,
    };
    let offer = header.sign(&NodeKey(NodeId::new(3)));
    let forged = [
        (
            CommittedLink {
                header,
                signer: offer.signer,
                commit: offer.signature,
            },
            "the Offer signature in the Commit slot",
        ),
        (
            CommittedLink {
                header,
                signer: NodeId::new(3),
                commit: Signature64([0x42; 64]),
            },
            "a random signature",
        ),
    ];
    for (link, what) in forged {
        for observer in ["gateway", "cell B"] {
            let mut v = view_at(&w, 3);
            let before = *v.verified(ent()).unwrap();
            let claim = AuthorityChanged {
                entity: ent(),
                epoch: AuthorityEpoch::new(k + 1),
                holder: w.token(4),
                previous: Some(CellId::new(3)),
                position: Vec3::new(305.0, 50.0, 0.0),
                tick: Tick::new(40),
                link: AuthorityLink::Committed(link),
            };
            let verdict = v.on_authority_changed(&w, w.token(4), &claim, Tick::new(40));
            assert_eq!(
                verdict.event.map(|e| (e.kind, e.rule)),
                Some((ReplEventKind::PairViolation, "A3.link_sig")),
                "{observer}: {what}"
            );
            assert_ne!(verdict.outcome, Outcome::Accepted, "{observer}: {what}");
            assert_eq!(
                v.last_verified(ent()).copied(),
                Some(before),
                "{observer}: {what}: the view changed"
            );
        }
    }
    // The real Commit from A is accepted (the control).
    let mut v = view_at(&w, 3);
    let honest = transfer(&w, ent(), k, 3, 4, Vec3::new(305.0, 50.0, 0.0), 40);
    assert_eq!(
        v.on_authority_changed(&w, w.token(4), &honest, Tick::new(40))
            .outcome,
        Outcome::Accepted
    );
}

/// b2 (H6-2): Z then offers e at k + 1 to B. B's view still names A at k (no committed announcement reached it), so B
/// refuses the Offer (a gap and a fetch, no capture); A stays the only holder in B's view.
#[test]
fn h6_2_refuser_cannot_hand_on() {
    let w = World::new();
    let mut b = view_at(&w, 3); // B = Cell 2; its view: e held by A = Cell 3 at epoch 2.
    let z_offer = OfferHeader {
        entity: ent(),
        epoch: AuthorityEpoch::new(3),
        source: w.token(4),
        target: w.token(2),
        decision: None,
        attempt: 1,
    }
    .sign(&NodeKey(NodeId::new(4)));
    let r = b.check_offer(&w, w.token(4), &z_offer, w.token(2), Tick::new(50));
    assert!(
        matches!(r, Err(OfferRefusal::NotVerified(_))),
        "B accepted Z's hand-on: {r:?}"
    );
    assert_eq!(b.last_verified(ent()).unwrap().holder, w.token(3));
}

/// H6-6 / §3.2 item 6: a committed link naming the target's **earlier lease of the same continuity** (a planned
/// migration between the Commit and the announcement, or a keyframe restating it) serves the successor; the same
/// link after a **fence** of that lease (a replacement replaying its predecessor's link, H6-12 trace x2) is a gap with
/// no event and no view change.
#[test]
fn a_committed_link_serves_only_the_same_continuity() {
    let mut w = World::new();
    let link = transfer(&w, ent(), 2, 3, 4, Vec3::new(305.0, 50.0, 0.0), 40);
    // Cell 4 moved to lease 2 by a planned migration: continuity 1.
    w.leases.insert(CellId::new(4), LeaseEpoch::new(2));
    w.continuity.insert(CellId::new(4), LeaseEpoch::new(1));
    let mut v = view_at(&w, 3);
    let mut claim = link;
    claim.holder = w.token(4);
    assert_eq!(
        v.on_authority_changed(&w, w.token(4), &claim, Tick::new(40))
            .outcome,
        Outcome::Accepted,
        "same continuity"
    );
    // The same, but lease 1 of Cell 4 was fenced: lease 2 starts a new continuity.
    w.continuity.insert(CellId::new(4), LeaseEpoch::new(2));
    let mut v = view_at(&w, 3);
    let before = *v.verified(ent()).unwrap();
    let verdict = v.on_authority_changed(&w, w.token(4), &claim, Tick::new(40));
    assert_eq!(verdict.outcome, Outcome::Gap, "a fenced predecessor's link");
    assert!(verdict.event.is_none(), "a gap, never an event");
    assert_eq!(v.last_verified(ent()).copied(), Some(before));
}

/// H6-11: a committed link whose **source** lease was fenced is dead: it proves nothing on the +1 path (a gap, the
/// receiver fetches; only the sweep carries the entity forward with a Resolve).
#[test]
fn a_dead_source_lease_proves_nothing_on_the_plus_one_path() {
    let mut w = World::new();
    let mut v = view_at(&w, 3);
    let claim = transfer(&w, ent(), 2, 3, 4, Vec3::new(305.0, 50.0, 0.0), 40);
    // Cell 3's lease 1 was fenced (CellFenced raised its continuity at once; no new grant yet).
    w.continuity.insert(CellId::new(3), LeaseEpoch::new(2));
    let verdict = v.on_authority_changed(&w, w.token(4), &claim, Tick::new(40));
    assert_eq!(verdict.outcome, Outcome::Gap);
    assert!(verdict.event.is_none());
    assert_eq!(v.last_verified(ent()).unwrap().holder, w.token(3));
}

/// The bare signed Offer and the bare decision id are no longer links: their old wire tags do not decode.
#[test]
fn bare_offer_and_bare_decision_links_do_not_decode() {
    use vn_types::{Decode, Reader};
    for tag in [0u8, 1] {
        let mut bytes = vec![tag];
        bytes.extend_from_slice(&[0u8; 160]);
        let mut r = Reader::new(&bytes);
        assert!(AuthorityLink::decode(&mut r).is_err(), "tag {tag}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// QA5 P2 (wave 7): a genuine Resolve restated after the receiver verified its epoch is no security event
// ---------------------------------------------------------------------------------------------------------------

fn resolve_change(
    w: &World,
    epoch: u32,
    winner: u32,
    decision: u64,
    tick: u64,
) -> AuthorityChanged {
    AuthorityChanged {
        entity: ent(),
        epoch: AuthorityEpoch::new(epoch),
        holder: w.token(winner),
        previous: None,
        position: center(winner),
        tick: Tick::new(tick),
        link: AuthorityLink::Resolve(w.resolve(ent(), epoch, winner, decision)),
    }
}

/// The m1_rtj_chaos_bus race (`inproc_chaos_target_kill_at_half_c`, Cell 2 lease 2, entity 65537): a replacement
/// Cell with an empty view is offered an entity the sweep restored by Resolve in its neighbour; it refuses, fetches,
/// and the cm's `AuthorityRecord` (epoch E, the winner) arrives **before** the winner's ghost carrying the Resolve
/// announcement at E. The announcement restates the verified record: no `repl.resolve_fail`, nothing changes, and
/// the view keeps following the holder.
#[test]
fn p2_a_resolve_restated_after_the_fetch_answer_is_no_event() {
    let w = World::new();
    let mut v = AuthorityView::new(ViewConfig::default());
    // Cell 3 offers the entity at epoch 4 to Cell 2, which cannot place it: refused, a gap and a fetch.
    let offer = offer_of(&w, ent(), 4, 3, 2);
    let f = match v.check_offer(&w, w.token(3), &offer, w.token(2), Tick::new(100)) {
        Err(OfferRefusal::NotVerified(Some(f))) => f,
        other => panic!("expected a refusal with a fetch, got {other:?}"),
    };
    // The fetch answer: the Resolve's winner, Cell 3, at epoch 4.
    let verdict = v.on_record(&w, &w.record(ent(), 4, 3, f), Tick::new(101));
    assert_eq!(verdict.outcome, Outcome::Accepted);
    // The winner's ghost with its Resolve announcement at 4 arrives afterwards.
    let verdict = v.on_authority_changed(
        &w,
        w.token(3),
        &resolve_change(&w, 4, 3, 4, 102),
        Tick::new(102),
    );
    assert!(
        verdict.event.is_none(),
        "honest restatement raised {:?}",
        verdict.event
    );
    assert_eq!(verdict.outcome, Outcome::Unchanged);
    let r = *v.verified(ent()).unwrap();
    assert_eq!((r.epoch, r.holder), (AuthorityEpoch::new(4), w.token(3)));
    assert_eq!(
        r.position,
        Some(center(3)),
        "the restatement refreshes the position"
    );
    // The view follows the holder's next committed handoff.
    let next = transfer(&w, ent(), 4, 3, 2, Vec3::new(195.0, 50.0, 0.0), 110);
    assert_eq!(
        v.on_authority_changed(&w, w.token(2), &next, Tick::new(110))
            .outcome,
        Outcome::Accepted
    );
    // A replay of the very same decision after the entity moved on is stale (QA7, wave 8: an applied decision restated
    // by its winner is never an event): nothing changes, the view keeps the newer holder.
    let verdict = v.on_authority_changed(
        &w,
        w.token(3),
        &resolve_change(&w, 4, 3, 4, 111),
        Tick::new(111),
    );
    assert_eq!((verdict.outcome, verdict.event), (Outcome::Unchanged, None));
    assert_eq!(v.verified(ent()).unwrap().holder, w.token(2));
}

/// A genuine Resolve overtaken by a later verified transfer (another link, another ordering) is stale: no event and
/// no change. A genuine Resolve at the verified epoch naming another holder is a conflict for the cm: a gap, no
/// event. A forged one is still a failed Resolve.
#[test]
fn p2_a_stale_or_conflicting_resolve_is_a_gap_or_unchanged_never_an_event() {
    let w = World::new();
    let mut v = view_at(&w, 3); // epoch 2 at Cell 3
    let ch = transfer(&w, ent(), 2, 3, 4, Vec3::new(305.0, 50.0, 0.0), 40);
    assert_eq!(
        v.on_authority_changed(&w, w.token(4), &ch, Tick::new(40))
            .outcome,
        Outcome::Accepted
    );
    // Cell 3's Resolve at 2 arrives late.
    let verdict = v.on_authority_changed(
        &w,
        w.token(3),
        &resolve_change(&w, 2, 3, 50, 41),
        Tick::new(41),
    );
    assert_eq!((verdict.outcome, verdict.event), (Outcome::Unchanged, None));
    assert_eq!(v.verified(ent()).unwrap().holder, w.token(4));
    // A Resolve at 3 (the verified epoch) for Cell 2: a conflict between two verified claims, fetched.
    let verdict = v.on_authority_changed(
        &w,
        w.token(2),
        &resolve_change(&w, 3, 2, 51, 42),
        Tick::new(42),
    );
    assert_eq!(verdict.outcome, Outcome::Gap);
    assert!(verdict.event.is_none());
    // A forged Resolve at the verified epoch is still refused with an event.
    let mut forged = resolve_change(&w, 3, 4, 52, 43);
    if let AuthorityLink::Resolve(r) = &mut forged.link {
        r.signature = mac(1, &r.body.digest());
    }
    let verdict = v.on_authority_changed(&w, w.token(4), &forged, Tick::new(43));
    assert_eq!(
        verdict.event.map(|e| e.kind),
        Some(ReplEventKind::ResolveFail)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// QA7 product failure 1 (wave 8): a planned migration of a Cell whose entities came back by Resolve restates that
// Resolve from the next lease of the same continuity; an applied decision restated by its winner is no event
// ---------------------------------------------------------------------------------------------------------------

/// `m1_rebalance_after_recovery`: Cell 4's worker died, the sweep restored the entity in Cell 4's replacement lease 2
/// (continuity 2) with Resolve d3 at epoch 2, and every neighbour applied it from `(4, 2)`. The cell manager then
/// migrates Cell 4 to a fresh worker at lease 3 (same continuity) and the new lease's first Ghost restates the same
/// Resolve. That is a restatement by the winner's continuity, never `repl.resolve_fail`: no event, nothing changes
/// except that the record follows the holder to lease 3 (rev 4.3 re-binding).
#[test]
fn qa7_a_resolve_restated_after_a_planned_migration_is_no_event() {
    let mut w = World::new();
    // The fence of (4, 1) and the replacement grant at lease 2: a new continuity.
    w.leases.insert(CellId::new(4), LeaseEpoch::new(2));
    w.continuity.insert(CellId::new(4), LeaseEpoch::new(2));
    let mut v = AuthorityView::new(ViewConfig::default());
    let res = w.resolve(ent(), 2, 4, 3);
    let first = AuthorityChanged {
        entity: ent(),
        epoch: AuthorityEpoch::new(2),
        holder: w.token(4),
        previous: None,
        position: center(4),
        tick: Tick::new(300),
        link: AuthorityLink::Resolve(res),
    };
    assert_eq!(
        v.on_authority_changed(&w, w.token(4), &first, Tick::new(300))
            .outcome,
        Outcome::Accepted
    );
    // Planned migration of Cell 4: lease 3, continuity still 2.
    w.leases.insert(CellId::new(4), LeaseEpoch::new(3));
    let mut again = first;
    again.holder = w.token(4);
    again.tick = Tick::new(330);
    let verdict = v.on_authority_changed(&w, w.token(4), &again, Tick::new(330));
    assert!(
        verdict.event.is_none(),
        "an honest restatement after a planned migration raised {:?}",
        verdict.event
    );
    assert_eq!(verdict.outcome, Outcome::Unchanged);
    let r = *v.verified(ent()).unwrap();
    assert_eq!(
        (r.epoch, r.holder),
        (AuthorityEpoch::new(2), w.token(4)),
        "the record follows the holder to lease 3"
    );
    // The same restatement from the lease that applied it (a resent announcement) is no event either.
    let mut v = AuthorityView::new(ViewConfig::default());
    w.leases.insert(CellId::new(4), LeaseEpoch::new(2));
    assert_eq!(
        v.on_authority_changed(&w, w.token(4), &first, Tick::new(300))
            .outcome,
        Outcome::Accepted
    );
    let verdict = v.on_authority_changed(&w, w.token(4), &first, Tick::new(301));
    assert_eq!((verdict.outcome, verdict.event), (Outcome::Unchanged, None));
}

/// The replay protection the decision memory gives still holds without an event: an applied decision presented again
/// never re-applies. After the entity moved on, the old Resolve is stale (unchanged view); after the receiver forgot
/// the entity (a despawn, an unsubscription), it is a gap answered by the cell manager, never an accepted record.
/// A Resolve that is not the winner's, or not the cm's, is still a failed Resolve.
#[test]
fn qa7_an_applied_decision_never_re_applies_and_forgeries_still_fail() {
    let w = World::new();
    let mut v = spawned_view(&w);
    let applied = resolve_change(&w, 2, 3, 77, 5);
    assert_eq!(
        v.on_authority_changed(&w, w.token(3), &applied, Tick::new(5))
            .outcome,
        Outcome::Accepted
    );
    // The entity moves on: 3 -> 4 at epoch 2 -> 3.
    let next = transfer(&w, ent(), 2, 3, 4, Vec3::new(305.0, 50.0, 0.0), 10);
    assert_eq!(
        v.on_authority_changed(&w, w.token(4), &next, Tick::new(10))
            .outcome,
        Outcome::Accepted
    );
    let verdict = v.on_authority_changed(&w, w.token(3), &applied, Tick::new(11));
    assert_eq!((verdict.outcome, verdict.event), (Outcome::Unchanged, None));
    assert_eq!(v.verified(ent()).unwrap().holder, w.token(4));
    // The receiver forgets the entity; the old Resolve comes back: a gap with a fetch, nothing accepted.
    v.forget(ent());
    let verdict = v.on_authority_changed(&w, w.token(3), &applied, Tick::new(12));
    assert_eq!(verdict.outcome, Outcome::Gap);
    assert!(verdict.event.is_none());
    assert!(verdict.fetch.is_some(), "the cm decides");
    assert!(v.verified(ent()).is_none());
    // Not the winner (Cell 4 presents Cell 3's Resolve): a failed Resolve.
    let mut v = spawned_view(&w);
    let mut stolen = applied;
    stolen.holder = w.token(4);
    let verdict = v.on_authority_changed(&w, w.token(4), &stolen, Tick::new(5));
    assert_eq!(
        verdict.event.map(|e| e.kind),
        Some(ReplEventKind::ResolveFail)
    );
    // A forged signature on an applied decision id: a failed Resolve.
    let mut v = spawned_view(&w);
    assert_eq!(
        v.on_authority_changed(&w, w.token(3), &applied, Tick::new(5))
            .outcome,
        Outcome::Accepted
    );
    let mut forged = applied;
    if let AuthorityLink::Resolve(r) = &mut forged.link {
        r.signature = mac(1, &r.body.digest());
    }
    let verdict = v.on_authority_changed(&w, w.token(3), &forged, Tick::new(6));
    assert_eq!(
        verdict.event.map(|e| e.kind),
        Some(ReplEventKind::ResolveFail)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// H6-3 (trace b3): a decision binds exactly (entity, k, source lease, target Cell); a decision id is single-use
// ---------------------------------------------------------------------------------------------------------------

/// The transfer `from -> to` of `ent()` at `k` under decision `d`, committed by `from`'s node.
fn decided(w: &World, k: u32, from: u32, to: u32, d: DecisionId, tick: u64) -> AuthorityChanged {
    AuthorityChanged {
        entity: ent(),
        epoch: AuthorityEpoch::new(k + 1),
        holder: w.token(to),
        previous: Some(CellId::new(from)),
        position: center(to),
        tick: Tick::new(tick),
        link: AuthorityLink::Committed(
            OfferHeader {
                entity: ent(),
                epoch: AuthorityEpoch::new(k),
                source: w.token(from),
                target: w.token(to),
                decision: Some(d),
                attempt: 1,
            }
            .commit(&NodeKey(NodeId::new(from))),
        ),
    }
}

/// b3 (ADR-0003 rev 4.2 §3.3): the cm decision d1 moves e at k = 1 from Cell 2 (lease 1) to Cell 4 (a discontinuous
/// move: bounds only, no reachability). After the legitimate transfer, the same announcement replayed changes nothing,
/// and Z (Cell 4) presenting d1 for its own next move (k + 1, to Cell 1) is refused with `repl.pair_violation`
/// (`A3.decision`): d1 binds one transfer. A view at (1, Cell 2) refuses d1 on a transfer to another Cell as well.
/// (The C6 half, a batch record at k + 2 carrying d1, is `recovery_n1::h6_3_decision_bound_to_one_transfer_in_c6`.)
#[test]
fn h6_3_decision_is_single_use() {
    let mut w = World::new();
    let d1 = DecisionId(41);
    w.bindings.insert((
        d1,
        ent(),
        AuthorityEpoch::new(1),
        w.token(2),
        CellId::new(4),
    ));
    let mut v = view_at(&w, 2);
    // Cell 4 is 200 m from Cell 2's last position, unreachable in one tick: only the bound decision admits it.
    let legit = decided(&w, 1, 2, 4, d1, 21);
    let verdict = v.on_authority_changed(&w, w.token(4), &legit, Tick::new(21));
    assert_eq!((verdict.outcome, verdict.event), (Outcome::Accepted, None));
    let held = (AuthorityEpoch::new(2), w.token(4));
    // The replay of the legitimate announcement is not applied again.
    let again = v.on_authority_changed(&w, w.token(4), &legit, Tick::new(22));
    assert_eq!((again.outcome, again.event), (Outcome::Unchanged, None));
    assert_eq!(v.verified(ent()).map(|r| (r.epoch, r.holder)), Some(held));
    // Z reuses d1 for its next move: refused, the view keeps (2, Z).
    let reuse = decided(&w, 2, 4, 1, d1, 23);
    let verdict = v.on_authority_changed(&w, w.token(1), &reuse, Tick::new(23));
    assert_eq!(
        verdict.event.map(|e| (e.kind, e.rule)),
        Some((ReplEventKind::PairViolation, "A3.decision"))
    );
    assert_ne!(verdict.outcome, Outcome::Accepted);
    assert_eq!(
        v.last_verified(ent()).map(|r| (r.epoch, r.holder)),
        Some(held)
    );
    // d1 on the same k and source but another target Cell: refused.
    let mut v2 = view_at(&w, 2);
    let elsewhere = decided(&w, 1, 2, 3, d1, 21);
    let verdict = v2.on_authority_changed(&w, w.token(3), &elsewhere, Tick::new(21));
    assert_eq!(
        verdict.event.map(|e| (e.kind, e.rule)),
        Some((ReplEventKind::PairViolation, "A3.decision"))
    );
    assert_eq!(
        v2.verified(ent()).map(|r| r.holder),
        None,
        "a gap, the view keeps only its last record"
    );
    // The legacy (entity, holder) check would have passed it: the binding is what refuses it.
    w.decisions.insert((d1, ent(), CellId::new(3)));
    let mut v3 = view_at(&w, 2);
    let verdict = v3.on_authority_changed(&w, w.token(3), &elsewhere, Tick::new(21));
    assert_eq!(
        verdict.event.map(|e| e.rule),
        Some("A3.decision"),
        "verify_decision(entity, holder) is never consulted"
    );
}

/// H6-5 (receiver side): the fetch a gap sends carries the claim that caused it — the announcing sender's token, the
/// epoch it claimed and the link it presented — so the cell manager can refute a stale holder with it.
#[test]
fn h6_5_the_fetch_carries_the_claim() {
    let w = World::new();
    let mut v = view_at(&w, 2);
    // Cell 4 announces epoch 3 by Cell 3's committed link: the view knows (1, Cell 2), so it is a gap (Ahead).
    let ch = transfer(&w, ent(), 2, 3, 4, center(4), 40);
    let verdict = v.on_authority_changed(&w, w.token(4), &ch, Tick::new(40));
    assert_eq!(verdict.outcome, Outcome::Gap);
    let f = verdict.fetch.expect("a fetch is due");
    assert_eq!(f.anchor, Some((AuthorityEpoch::new(1), CellId::new(2))));
    assert_eq!(
        f.claim,
        Some(vn_repl::AuthorityClaim {
            holder: w.token(4),
            epoch: AuthorityEpoch::new(3),
            link: ch.link,
        })
    );
    // A gap without a link (a ghost of an unseen entity) sends no claim.
    let mut v = AuthorityView::new(ViewConfig::default());
    let verdict = v.on_ghost(
        &w,
        w.token(3),
        EntityId::new(900_000).unwrap(),
        AuthorityEpoch::new(5),
        center(3),
        0.0,
        Tick::new(41),
        Tick::new(41),
    );
    assert_eq!(verdict.fetch.map(|f| f.claim), Some(None));
}
