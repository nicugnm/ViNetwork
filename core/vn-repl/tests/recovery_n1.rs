// SPDX-License-Identifier: MIT OR Apache-2.0
//! ADR-0003 revision 4.3 §9.1 (N1-1, trace h1): C6 in two steps. A record new to the batch whose proof is invalid is
//! refused (`BatchError::Link`, a security event) whatever its liveness; a valid proof from a **dead** lease (its
//! source lease below that Cell's `continuity_epoch`) is skipped, not refused, and a carried record is never
//! re-checked.

use vn_repl::checkpoint::{CheckpointEntity, InboundLink, dead_proofs, strip_skipped};
use vn_repl::schema::Kinematics;
use vn_repl::{
    BatchContext, BatchError, BatchRules, CheckpointBatch, CommittedLink, DecisionId, Digest32,
    EntityRecord, OfferHeader, OfferSigner, Signature64, SignedOffer, validate_batch,
};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedVec, CellId, CellLeaseToken, EntityId, LeaseEpoch, NodeId,
    Tick, Vec3,
};

/// The one decision record of these tests (H6-3).
const D1: DecisionId = DecisionId(41);

/// Signs by copying the digest into the signature (verifiable without keys).
struct Signer(u32);
impl OfferSigner for Signer {
    fn node(&self) -> NodeId {
        NodeId::new(self.0)
    }
    fn sign(&self, d: &Digest32) -> Signature64 {
        let mut s = [0u8; 64];
        s[..32].copy_from_slice(&d.0);
        s[32..36].copy_from_slice(&self.0.to_le_bytes());
        Signature64(s)
    }
}

/// Cell n is held by node n at every lease; Cell 1's continuity is `cont1`.
struct Ctx {
    cont1: LeaseEpoch,
}
impl BatchContext for Ctx {
    fn lease_holder(&self, cell: CellId, _le: LeaseEpoch) -> Option<NodeId> {
        Some(NodeId::new(cell.get()))
    }
    fn in_bounds(&self, _c: CellId, pos: Vec3, m: f32) -> bool {
        pos.x.abs() <= 100.0 + m
    }
    fn verify_offer(&self, o: &SignedOffer) -> bool {
        o.signature.0[..32] == o.header.digest().0
            && o.signer == NodeId::new(o.header.source.cell.get())
    }
    // Legacy (entity, holder) check: true for d1, to show C6 no longer consults it (H6-3).
    fn verify_decision(&self, d: DecisionId, _e: EntityId, _c: CellId) -> bool {
        d == D1
    }
    // d1 binds (e, 3, Cell 1 lease 1, Cell 2).
    fn decision_binds(&self, d: DecisionId, h: &OfferHeader) -> bool {
        d == D1
            && h.entity == e()
            && h.epoch == AuthorityEpoch::new(3)
            && h.source
                == (CellLeaseToken {
                    cell: CellId::new(1),
                    lease_epoch: LeaseEpoch::new(1),
                })
            && h.target.cell == CellId::new(2)
    }
    fn verify_cm(&self, _d: &Digest32, _s: &Signature64) -> bool {
        false
    }
    fn id_block_admits(&self, _e: EntityId, _n: NodeId, _at: Tick) -> bool {
        false
    }
    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        (cell == CellId::new(1)).then_some(self.cont1)
    }
    fn verify_commit(&self, l: &CommittedLink) -> bool {
        l.commit.0[..32] == l.header.commit_digest().0
            && l.signer == NodeId::new(l.header.source.cell.get())
    }
}

fn e() -> EntityId {
    EntityId::new(500).unwrap()
}
fn header(target: u32) -> OfferHeader {
    OfferHeader {
        entity: e(),
        epoch: AuthorityEpoch::new(3),
        source: CellLeaseToken {
            cell: CellId::new(1),
            lease_epoch: LeaseEpoch::new(1),
        },
        target: CellLeaseToken {
            cell: CellId::new(target),
            lease_epoch: LeaseEpoch::new(1),
        },
        decision: None,
        attempt: 1,
    }
}
fn record(epoch: u32) -> EntityRecord {
    let mut r = EntityRecord::new(e(), 0, Kinematics::default(), Tick::new(100));
    r.authority_epoch = AuthorityEpoch::new(epoch);
    r
}
fn entity(inbound: InboundLink, lineage: SignedOffer) -> CheckpointEntity {
    CheckpointEntity {
        record: record(4),
        inbound,
        lineage: BoundedVec::new(vec![lineage]).unwrap(),
    }
}
fn batch(tick: u64, entities: Vec<CheckpointEntity>) -> CheckpointBatch {
    CheckpointBatch {
        cell: CellId::new(2),
        auth_space: AuthSpaceId::new(1),
        lease_epoch: LeaseEpoch::new(1),
        tick: Tick::new(tick),
        writer: NodeId::new(2),
        entities: BoundedVec::new(entities).unwrap(),
        offer_copies: BoundedVec::empty(),
        tombstones: BoundedVec::empty(),
    }
}

#[test]
fn n1_1_invalid_proof_still_refused() {
    let r = BatchRules::default();
    // Cell 1's lease 1 is fenced (continuity 2): every proof below fails step 1 and is refused, not skipped.
    let dead = Ctx {
        cont1: LeaseEpoch::new(2),
    };
    let src = Signer(1);
    // (a) a committed link whose Commit signature is wrong.
    let mut bad = header(2).commit(&src);
    bad.commit.0[0] ^= 1;
    let b = batch(
        200,
        vec![entity(InboundLink::Committed(bad), header(2).sign(&src))],
    );
    assert_eq!(
        validate_batch(&b, None, &dead, &r),
        Err(BatchError::Link(e()))
    );
    // (b) a link that names another target Cell.
    let other = header(7).commit(&src);
    let b = batch(
        200,
        vec![entity(InboundLink::Committed(other), header(7).sign(&src))],
    );
    assert_eq!(
        validate_batch(&b, None, &dead, &r),
        Err(BatchError::Link(e()))
    );
    // (c) the Offer signature in the Commit slot (b1): refused.
    let offer = header(2).sign(&src);
    let forged = CommittedLink {
        header: offer.header,
        signer: offer.signer,
        commit: offer.signature,
    };
    let b = batch(200, vec![entity(InboundLink::Committed(forged), offer)]);
    assert_eq!(
        validate_batch(&b, None, &dead, &r),
        Err(BatchError::Link(e()))
    );
}

#[test]
fn n1_1_dead_proof_record_is_skipped_not_refused() {
    let r = BatchRules::default();
    let src = Signer(1);
    let offer = header(2).sign(&src);
    let link = header(2).commit(&src);
    for inbound in [InboundLink::Committed(link), InboundLink::Offer(offer)] {
        let b = batch(200, vec![entity(inbound, offer)]);
        // Source lease alive: accepted, nothing skipped.
        let alive = Ctx {
            cont1: LeaseEpoch::new(1),
        };
        validate_batch(&b, None, &alive, &r).unwrap();
        assert!(dead_proofs(&b, None, &alive).is_empty());
        // Source lease fenced since (continuity 2): step 1 still passes, the record is skipped.
        let dead = Ctx {
            cont1: LeaseEpoch::new(2),
        };
        validate_batch(&b, None, &dead, &r).unwrap();
        assert_eq!(dead_proofs(&b, None, &dead), vec![e()]);
        let mut stored = b.clone();
        strip_skipped(&mut stored, &[e()]);
        assert!(stored.entities.is_empty());
        // A carried record (the same (entity, epoch) in the previous batch) is never re-checked, dead or not.
        let next = batch(350, b.entities.as_slice().to_vec());
        validate_batch(&next, Some(&b), &dead, &r).unwrap();
        assert!(dead_proofs(&next, Some(&b), &dead).is_empty());
    }
}

/// H6-3 (trace b3, the C6 half; ADR-0003 rev 4.2 §3.3): a transfer under a decision is a committed link whose header
/// carries the id, and it proves its epoch only if the decision record binds exactly that (entity, k, source lease,
/// target Cell). The same id on the next transfer (a record at k + 2) is `BatchError::Link`, and a bare decision id is
/// never a link, even where the superseded (entity, holder) check would accept it.
#[test]
fn h6_3_decision_bound_to_one_transfer_in_c6() {
    let r = BatchRules::default();
    let ctx = Ctx {
        cont1: LeaseEpoch::new(1),
    };
    let src = Signer(1);
    let with_d1 = |k: u32| OfferHeader {
        epoch: AuthorityEpoch::new(k),
        decision: Some(D1),
        ..header(2)
    };
    // The bound transfer: accepted.
    let h = with_d1(3);
    let b = batch(
        200,
        vec![entity(InboundLink::Committed(h.commit(&src)), h.sign(&src))],
    );
    validate_batch(&b, None, &ctx, &r).unwrap();
    // The same id on another transfer: the record at k + 2.
    let h4 = with_d1(4);
    let mut reused = entity(InboundLink::Committed(h4.commit(&src)), h4.sign(&src));
    reused.record = record(5);
    assert_eq!(
        validate_batch(&batch(200, vec![reused]), None, &ctx, &r),
        Err(BatchError::Link(e()))
    );
    // A bare decision id.
    let bare = CheckpointEntity {
        record: record(4),
        inbound: InboundLink::Decision(D1),
        lineage: BoundedVec::empty(),
    };
    assert_eq!(
        validate_batch(&batch(200, vec![bare]), None, &ctx, &r),
        Err(BatchError::Link(e()))
    );
}
