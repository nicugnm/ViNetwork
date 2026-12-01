// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-7 (threat model §10, gate M1): authority sequences against a receiver's `AuthorityView` (`vn-repl`; contracts
//! A3, r4.1).
//!
//! The model of `core/vn-repl/tests/authority_a3.rs` (`prop_byzantine_never_captures_and_honest_view_converges`),
//! driven by libFuzzer and with a wider Byzantine repertoire: cells 1..=3 are honest and pass one entity along a
//! row (observed or not by the receiver); cell 4 is Byzantine and sends AuthorityChanged claims with any epoch
//! jump, previous holder and link (its own forged Offer, a replayed honest Offer, an unknown decision, a Resolve with
//! a bad signature), Ghosts, Spawns, stream observations and cm records with forged signatures; the cell manager
//! answers fetches honestly.
//!
//! Oracles: the view never shows the Byzantine cell as holder (no capture without a valid link or record); every
//! verified `(epoch, holder)` really held that epoch ("+1 with the correct previous" and epoch jumps never inflate
//! it); the verified epoch never exceeds the true one; honest traffic raises no security event; and once the cell
//! manager answers, the view converges to the truth.
#![no_main]

use std::collections::{HashMap, HashSet};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vn_fuzz::mac64;
use vn_repl::{
    AuthorityChanged, AuthorityContext, AuthorityFetch, AuthorityLink, AuthorityRecord,
    AuthorityRecordBody, AuthorityView, CommittedLink, DecisionId, Digest32, OfferHeader, OfferSigner,
    Outcome,
    Resolve, ResolveBody, Signature64, SignedOffer, ViewConfig,
};
use vn_types::{
    AuthorityEpoch, CellId, CellLeaseToken, EntityId, EntityIdBlock, EntityIdBlockIndex,
    LeaseEpoch, NodeId, Tick, Vec3,
};

fn mac(secret: u64, d: &Digest32) -> Signature64 {
    Signature64(mac64(secret, &d.0))
}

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
const BYZ: u32 = 4;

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
                index: EntityIdBlockIndex::new(1).expect("block 1"),
                node: NodeId::new(1),
                grant_tick: Tick::new(0),
            }],
        }
    }
    fn token(&self, c: u32) -> CellLeaseToken {
        CellLeaseToken {
            cell: CellId::new(c),
            lease_epoch: self
                .leases
                .get(&CellId::new(c))
                .copied()
                .unwrap_or(LeaseEpoch::new(1)),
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
        o.signer == NodeId::new(o.header.source.cell.get())
            && o.signature == NodeKey(o.signer).sign(&o.header.digest())
    }
    fn verify_decision(&self, d: DecisionId, e: EntityId, c: CellId) -> bool {
        self.decisions.contains(&(d, e, c))
    }
    fn verify_commit(&self, l: &CommittedLink) -> bool {
        l.signer == NodeId::new(l.header.source.cell.get())
            && l.commit == NodeKey(l.signer).sign(&l.header.commit_digest())
    }
    fn verify_cm(&self, d: &Digest32, s: &Signature64) -> bool {
        *s == mac(CM_SECRET, d)
    }
    fn id_block_admits(&self, e: EntityId, node: NodeId, now: Tick) -> bool {
        self.blocks.iter().any(|b| b.admits_unseen(e, node, now))
    }
}

fn ent() -> EntityId {
    EntityId::new(70_000).expect("non-zero") // in block 1 (ids 65536..131071)
}

fn center(c: u32) -> Vec3 {
    Vec3::new((c as f32 - 0.5) * 100.0, 50.0, 0.0)
}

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

#[derive(Arbitrary, Debug)]
enum Step {
    Move {
        right: bool,
        observed: bool,
    },
    Refresh {
        observed: bool,
    },
    Byz {
        epoch_delta: u8,
        previous: u8,
        link_kind: u8,
        pos: u8,
        junk: u64,
    },
    ByzGhost {
        epoch_delta: u8,
        pos: u8,
    },
    ByzSpawn {
        pos: u8,
    },
    ByzObserve {
        epoch_delta: u8,
        pos: u8,
        speed: u8,
    },
    ByzRecord {
        epoch_delta: u8,
        junk: u64,
    },
    Answer,
    Wait(u8),
}

fn byz_pos(p: u8) -> Vec3 {
    // Inside cell 4, at its edges, far outside, or not finite.
    match p % 5 {
        0 => center(BYZ),
        1 => Vec3::new(300.0, 50.0, 0.0),
        2 => Vec3::new(f32::from(p) * 37.0, 50.0, 0.0),
        3 => Vec3::new(-5000.0, 1e9, 0.0),
        _ => Vec3::new(f32::NAN, 0.0, 0.0),
    }
}

fuzz_target!(|steps: Vec<Step>| {
    let w = World::new();
    let mut v = AuthorityView::new(ViewConfig::default());
    if v.on_spawn(&w, w.token(1), ent(), center(1), Tick::new(1))
        .outcome
        != Outcome::Accepted
    {
        panic!("harness: honest spawn refused");
    }
    let mut holder = 1u32;
    let mut epoch = 0u32;
    let mut history: HashMap<u32, u32> = HashMap::from([(0, 1)]);
    let mut t = 1u64;
    let mut fetches: Vec<AuthorityFetch> = Vec::new();
    let mut honest_events = 0usize;
    let mut pos = center(1);
    for step in steps.into_iter().take(160) {
        t += 1;
        match step {
            Step::Move { right, observed } => {
                let to = if right {
                    holder + 1
                } else {
                    holder.wrapping_sub(1)
                };
                if !(1..=3).contains(&to) {
                    continue;
                }
                let target = Vec3::new(
                    if to > holder {
                        holder as f32 * 100.0 + 35.0
                    } else {
                        to as f32 * 100.0 - 35.0
                    },
                    50.0,
                    0.0,
                );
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
                    let verdict = v.observe(
                        ent(),
                        w.token(holder),
                        Some(AuthorityEpoch::new(epoch)),
                        pos,
                        3.0,
                        Tick::new(t),
                        Tick::new(t),
                    );
                    honest_events += usize::from(verdict.event.is_some());
                    fetches.extend(verdict.fetch);
                }
            }
            Step::Byz {
                epoch_delta,
                previous,
                link_kind,
                pos: p,
                junk,
            } => {
                let delta = u32::from(epoch_delta % 6);
                let previous = u32::from(previous % 5);
                let link = match link_kind % 6 {
                    // A committed link bound to a junk decision id (H6-3: no bare decision link exists any more).
                    0 => AuthorityLink::Committed(
                        OfferHeader {
                            entity: ent(),
                            epoch: AuthorityEpoch::new(epoch),
                            source: w.token(previous.clamp(1, 4)),
                            target: w.token(BYZ),
                            decision: Some(DecisionId(junk)),
                            attempt: 1,
                        }
                        .commit(&NodeKey(NodeId::new(previous.clamp(1, 4)))),
                    ),
                    1 => AuthorityLink::Committed(
                        OfferHeader {
                            entity: ent(),
                            epoch: AuthorityEpoch::new(epoch),
                            source: w.token(previous.clamp(1, 4)),
                            target: w.token(BYZ),
                            decision: None,
                            attempt: 1,
                        }
                        .commit(&NodeKey(NodeId::new(BYZ))),
                    ),
                    2 => {
                        transfer(
                            &w,
                            ent(),
                            epoch,
                            holder,
                            if holder == 3 { 2 } else { holder + 1 },
                            center(BYZ),
                            t,
                        )
                        .link
                    }
                    3 => {
                        transfer(
                            &w,
                            ent(),
                            epoch.saturating_sub(1),
                            previous.clamp(1, 3),
                            2,
                            center(2),
                            t,
                        )
                        .link
                    }
                    4 => AuthorityLink::Resolve(Resolve {
                        body: ResolveBody {
                            entity: ent(),
                            epoch: AuthorityEpoch::new(epoch + delta + 1),
                            winner: w.token(BYZ),
                            decision: DecisionId(t),
                        },
                        signature: Signature64([junk as u8; 64]),
                    }),
                    // H6-2 (trace b1): the holder's genuine **Offer** signature in the Commit slot (what a refuser
                    // holds), or a junk one.
                    _ => {
                        let header = OfferHeader {
                            entity: ent(),
                            epoch: AuthorityEpoch::new(epoch),
                            source: w.token(holder),
                            target: w.token(BYZ),
                            decision: None,
                            attempt: 1,
                        };
                        let commit = if junk % 2 == 0 {
                            header.sign(&NodeKey(NodeId::new(holder))).signature
                        } else {
                            Signature64(mac64(junk, &[0u8; 32]))
                        };
                        AuthorityLink::Committed(CommittedLink {
                            header,
                            signer: NodeId::new(holder),
                            commit,
                        })
                    }
                };
                let claim = AuthorityChanged {
                    entity: ent(),
                    epoch: AuthorityEpoch::new(epoch + delta),
                    holder: w.token(BYZ),
                    previous: (previous != 0).then(|| CellId::new(previous)),
                    position: byz_pos(p),
                    tick: Tick::new(t),
                    link,
                };
                let verdict = v.on_authority_changed(&w, w.token(BYZ), &claim, Tick::new(t));
                fetches.extend(verdict.fetch);
            }
            Step::ByzGhost {
                epoch_delta,
                pos: p,
            } => {
                let verdict = v.on_ghost(
                    &w,
                    w.token(BYZ),
                    ent(),
                    AuthorityEpoch::new(epoch + u32::from(epoch_delta % 6)),
                    byz_pos(p),
                    1.0,
                    Tick::new(t),
                    Tick::new(t),
                );
                fetches.extend(verdict.fetch);
            }
            Step::ByzSpawn { pos: p } => {
                let verdict = v.on_spawn(&w, w.token(BYZ), ent(), byz_pos(p), Tick::new(t));
                fetches.extend(verdict.fetch);
            }
            Step::ByzObserve {
                epoch_delta,
                pos: p,
                speed,
            } => {
                let verdict = v.observe(
                    ent(),
                    w.token(BYZ),
                    Some(AuthorityEpoch::new(epoch + u32::from(epoch_delta % 6))),
                    byz_pos(p),
                    f32::from(speed),
                    Tick::new(t),
                    Tick::new(t),
                );
                fetches.extend(verdict.fetch);
            }
            Step::ByzRecord { epoch_delta, junk } => {
                let body = AuthorityRecordBody {
                    entity: ent(),
                    epoch: AuthorityEpoch::new(epoch + u32::from(epoch_delta % 6)),
                    holder: w.token(BYZ),
                    decision: DecisionId(junk),
                    request: fetches
                        .first()
                        .map_or(vn_repl::FetchId(junk), |f| f.request),
                };
                let rec = AuthorityRecord {
                    body,
                    signature: Signature64(mac64(junk, &body.digest().0)),
                };
                let verdict = v.on_record(&w, &rec, Tick::new(t));
                fetches.extend(verdict.fetch);
            }
            Step::Answer => {
                v.due_fetches(Tick::new(t), &mut fetches);
                let mut refetched = Vec::new();
                for f in fetches.drain(..) {
                    let verdict = v.on_record(&w, &w.record(ent(), epoch, holder, f), Tick::new(t));
                    if verdict.outcome == Outcome::WaitForMap {
                        panic!("an honest record answered WaitForMap");
                    }
                    refetched.extend(verdict.fetch);
                }
                fetches = refetched;
            }
            Step::Wait(n) => t += u64::from(n),
        }
        if fetches.len() > 4096 {
            fetches.truncate(4096);
        }
        if let Some(r) = v.verified(ent()) {
            if r.holder.cell == CellId::new(BYZ) {
                panic!("captured by the Byzantine holder: {r:?}");
            }
            if history.get(&r.epoch.get()).copied() != Some(r.holder.cell.get()) {
                panic!(
                    "verified {r:?} never held that epoch (truth: {:?})",
                    history.get(&r.epoch.get())
                );
            }
            if r.epoch.get() > epoch {
                panic!("epoch inflated: verified {} > true {epoch}", r.epoch.get());
            }
        }
    }
    if honest_events != 0 {
        panic!("honest traffic raised {honest_events} security events");
    }
    // Liveness: once the cm answers, the view converges to the truth.
    t += 31;
    v.due_fetches(Tick::new(t), &mut fetches);
    if v.verified(ent()).is_none_or(|r| r.epoch.get() != epoch) && fetches.is_empty() {
        let verdict = v.observe(
            ent(),
            w.token(holder),
            Some(AuthorityEpoch::new(epoch)),
            pos,
            3.0,
            Tick::new(t),
            Tick::new(t),
        );
        fetches.extend(verdict.fetch);
    }
    for _ in 0..4 {
        let mut refetched = Vec::new();
        for f in fetches.drain(..) {
            refetched.extend(
                v.on_record(&w, &w.record(ent(), epoch, holder, f), Tick::new(t))
                    .fetch,
            );
        }
        fetches = refetched;
    }
    let r = v.verified(ent());
    if !r.is_some_and(|r| r.epoch.get() == epoch && r.holder.cell.get() == holder) {
        panic!("did not converge: {r:?} vs ({epoch}, {holder})");
    }
});
