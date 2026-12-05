// SPDX-License-Identifier: MIT OR Apache-2.0
//! The cell manager's chain-walk rules (ADR-0003 §D7; rev 4.2 §3.4 H6-4 "proofs in the walk", §3.5 H6-5 "claim in
//! the fetch"; contracts A3 gap rule): sans-IO, so the cell manager's walk and the tests apply the same checks.
//!
//! - A `Holder{k, proof}` or `Offering{k, offer, proof}` answer counts only if `proof` proves epoch *k* for the
//!   answering token ([`check_proof`]): `Fresh` (*k* = 0, the entity's id block granted to that node), a **committed**
//!   link whose header names the answering Cell as target at *k* − 1 (that lease or an earlier one of the same
//!   continuity) and whose source lease is not dead, or a Resolve whose winner is the answering token at *k*. An Offer
//!   proof without the Commit ([`ProofCheck::NeedsCommit`]) counts only with the Commit of that very header, which the
//!   cell manager takes from a `Moved` answer it already holds or asks the source for once. A bare decision id proves
//!   nothing (H6-3).
//! - A `Holder{k}` answer of Cell x is **refuted** ([`commit_refutes`], [`resolve_refutes`]) by a verified Commit that
//!   x signed (under its lease or an earlier one of the same continuity) for the entity at an epoch ≥ *k* — from the
//!   fetch's claim, another answer's proof, or a `Moved` answer — and by a Resolve for the entity above *k* naming
//!   another winner. On a refuting Commit the walk continues at that link's target with `need` = its epoch + 1. A
//!   signed Offer without Commit refutes nothing.

use vn_types::{AuthorityEpoch, CellLeaseToken, EntityId};

use crate::authority::{
    AuthorityContext, CommittedLink, OfferHeader, ResolveBody, is_dead, same_continuity, serves,
};
use crate::checkpoint::InboundLink;

/// What a walk answer's proof establishes for `(entity, epoch, answering token)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofCheck {
    /// It proves that epoch for that token.
    Proven,
    /// A signed Offer proof without the source's Commit (the answering Cell is ARRIVING): it proves the epoch only
    /// together with a verified Commit of exactly this header.
    NeedsCommit(OfferHeader),
    /// A transfer proof whose source lease is dead (below that Cell's `continuity_epoch`): it proves nothing until
    /// the sweep's Resolve re-certifies the holder (H6-11). Not an attack: no event.
    Dead,
    /// It does not prove that epoch for that token (another entity, epoch or target, a bad signature, a Resolve for
    /// another winner, a bare decision id, a bare `Holder` claim): `repl.pair_violation`.
    Invalid,
}

/// H6-4: does `proof` prove `epoch` of `entity` for the answering `holder` token?
///
/// `fresh_ok` answers the Fresh case (the entity's id block was granted to the node that held `holder.cell` at a lease
/// of its present continuity); it is only called for a `Fresh` proof at epoch 0.
pub fn check_proof(
    ctx: &(impl AuthorityContext + ?Sized),
    entity: EntityId,
    epoch: AuthorityEpoch,
    holder: CellLeaseToken,
    proof: &InboundLink,
    fresh_ok: impl FnOnce() -> bool,
) -> ProofCheck {
    // The shape every transfer proof needs: this entity, k − 1 → k, naming the answering Cell (its lease or an earlier
    // one of the same continuity), and a decision id only when the decision binds this very transfer (H6-3).
    let shaped = |h: &OfferHeader| {
        h.entity == entity
            && epoch.is_pair_successor_of(h.epoch)
            && serves(ctx, h.target, holder)
            && h.decision.is_none_or(|d| ctx.decision_binds(d, h))
    };
    match proof {
        InboundLink::Fresh => {
            if epoch == AuthorityEpoch::ZERO && fresh_ok() {
                ProofCheck::Proven
            } else {
                ProofCheck::Invalid
            }
        }
        InboundLink::Committed(l) => {
            if !shaped(&l.header) || !ctx.verify_commit(l) {
                ProofCheck::Invalid
            } else if is_dead(ctx, l.header.source) {
                ProofCheck::Dead
            } else {
                ProofCheck::Proven
            }
        }
        InboundLink::Offer(o) => {
            if !shaped(&o.header) || !ctx.verify_offer(o) {
                ProofCheck::Invalid
            } else if is_dead(ctx, o.header.source) {
                ProofCheck::Dead
            } else {
                ProofCheck::NeedsCommit(o.header)
            }
        }
        InboundLink::Resolve(r) => {
            if r.body.entity == entity
                && r.body.epoch == epoch
                && serves(ctx, r.body.winner, holder)
                && ctx.verify_cm(&r.body.digest(), &r.signature)
            {
                ProofCheck::Proven
            } else {
                ProofCheck::Invalid
            }
        }
        // H6-3: a decision id alone is never a link.
        InboundLink::Decision(_) => ProofCheck::Invalid,
    }
}

/// H6-4: the Commit that completes a [`ProofCheck::NeedsCommit`] proof: a verified committed link of exactly that
/// header. The caller verified `link` (`AuthorityContext::verify_commit`).
pub fn commit_completes(header: &OfferHeader, link: &CommittedLink) -> bool {
    link.header == *header
}

/// H6-5 (a): a verified Commit `link` refutes a `Holder{epoch}` answer of `holder` if that Cell signed it — the
/// holder's lease, or an earlier lease of the same continuity (`continuity` is the Cell's `continuity_epoch`) — for
/// this entity at an epoch at or above the claimed one: the Cell handed the entity on after the epoch it claims to
/// hold. The caller verified `link`.
pub fn commit_refutes(
    continuity: Option<vn_types::LeaseEpoch>,
    entity: EntityId,
    holder: CellLeaseToken,
    epoch: AuthorityEpoch,
    link: &CommittedLink,
) -> bool {
    let h = &link.header;
    h.entity == entity && h.epoch >= epoch && same_continuity(continuity, h.source, holder)
}

/// H6-5 (b): a verified Resolve refutes a `Holder{epoch}` answer of `holder` if it is for this entity, above that
/// epoch, and names another Cell as the winner. The caller verified the cm signature.
pub fn resolve_refutes(
    r: &ResolveBody,
    entity: EntityId,
    holder: CellLeaseToken,
    epoch: AuthorityEpoch,
) -> bool {
    r.entity == entity && r.epoch > epoch && r.winner.cell != holder.cell
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{Digest32, OfferSigner, Resolve, Signature64, SignedOffer};
    use vn_types::{CellId, LeaseEpoch, NodeId, Tick, Vec3};

    struct Key(NodeId);
    impl OfferSigner for Key {
        fn node(&self) -> NodeId {
            self.0
        }
        fn sign(&self, d: &Digest32) -> Signature64 {
            let mut s = [0u8; 64];
            s[..32].copy_from_slice(&d.0);
            s[32] = u8::try_from(self.0.get() & 0xff).unwrap_or(0);
            Signature64(s)
        }
    }

    /// Cell c is held by node c; Cell 3 moved to lease 2 by a planned migration (continuity 1); Cell 4 was fenced at
    /// lease 1 (continuity 2).
    struct Ctx;
    impl AuthorityContext for Ctx {
        fn current_lease(&self, cell: CellId) -> Option<LeaseEpoch> {
            Some(LeaseEpoch::new(if cell.get() >= 3 { 2 } else { 1 }))
        }
        fn lease_holder(&self, cell: CellId) -> Option<NodeId> {
            Some(NodeId::new(cell.get()))
        }
        fn in_bounds(&self, _: CellId, _: Vec3, _: f32) -> bool {
            true
        }
        fn verify_offer(&self, o: &SignedOffer) -> bool {
            o.signer == NodeId::new(o.header.source.cell.get())
                && o.signature == Key(o.signer).sign(&o.header.digest())
        }
        fn verify_cm(&self, d: &Digest32, s: &Signature64) -> bool {
            *s == Key(NodeId::new(99)).sign(d)
        }
        fn verify_commit(&self, l: &CommittedLink) -> bool {
            l.signer == NodeId::new(l.header.source.cell.get())
                && l.commit == Key(l.signer).sign(&l.header.commit_digest())
        }
        fn id_block_admits(&self, _: EntityId, _: NodeId, _: Tick) -> bool {
            false
        }
        fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
            Some(LeaseEpoch::new(match cell.get() {
                4 => 2,
                _ => 1,
            }))
        }
    }

    fn tok(c: u32, l: u32) -> CellLeaseToken {
        CellLeaseToken {
            cell: CellId::new(c),
            lease_epoch: LeaseEpoch::new(l),
        }
    }
    fn e() -> EntityId {
        EntityId::new(7).unwrap()
    }
    fn header(k: u32, from: CellLeaseToken, to: CellLeaseToken) -> OfferHeader {
        OfferHeader {
            entity: e(),
            epoch: AuthorityEpoch::new(k),
            source: from,
            target: to,
            decision: None,
            attempt: 1,
        }
    }
    fn k(n: u32) -> AuthorityEpoch {
        AuthorityEpoch::new(n)
    }

    #[test]
    fn proofs_prove_only_their_epoch_for_their_holder() {
        let c = Ctx;
        let h = header(4, tok(1, 1), tok(2, 1));
        let committed = InboundLink::Committed(h.commit(&Key(NodeId::new(1))));
        assert_eq!(
            check_proof(&c, e(), k(5), tok(2, 1), &committed, || false),
            ProofCheck::Proven
        );
        // Another epoch, another holder, a forged Commit (the Offer signature in the Commit slot).
        assert_eq!(
            check_proof(&c, e(), k(6), tok(2, 1), &committed, || false),
            ProofCheck::Invalid
        );
        assert_eq!(
            check_proof(&c, e(), k(5), tok(3, 2), &committed, || false),
            ProofCheck::Invalid
        );
        let offer = h.sign(&Key(NodeId::new(1)));
        let forged = InboundLink::Committed(CommittedLink {
            header: h,
            signer: offer.signer,
            commit: offer.signature,
        });
        assert_eq!(
            check_proof(&c, e(), k(5), tok(2, 1), &forged, || false),
            ProofCheck::Invalid
        );
        // An uncommitted arrival needs the Commit of that header.
        assert_eq!(
            check_proof(&c, e(), k(5), tok(2, 1), &InboundLink::Offer(offer), || {
                false
            }),
            ProofCheck::NeedsCommit(h)
        );
        assert!(commit_completes(&h, &h.commit(&Key(NodeId::new(1)))));
        // A link naming lease 1 of Cell 3 serves lease 2 (planned migration, same continuity).
        let to3 = header(4, tok(1, 1), tok(3, 1)).commit(&Key(NodeId::new(1)));
        assert_eq!(
            check_proof(
                &c,
                e(),
                k(5),
                tok(3, 2),
                &InboundLink::Committed(to3),
                || false
            ),
            ProofCheck::Proven
        );
        // A Commit signed under Cell 4's fenced lease 1 is dead (no event).
        let dead = header(4, tok(4, 1), tok(2, 1)).commit(&Key(NodeId::new(4)));
        assert_eq!(
            check_proof(
                &c,
                e(),
                k(5),
                tok(2, 1),
                &InboundLink::Committed(dead),
                || false
            ),
            ProofCheck::Dead
        );
        // Fresh only at epoch 0 and only when the id block is that node's.
        assert_eq!(
            check_proof(&c, e(), k(0), tok(2, 1), &InboundLink::Fresh, || true),
            ProofCheck::Proven
        );
        assert_eq!(
            check_proof(&c, e(), k(1), tok(2, 1), &InboundLink::Fresh, || true),
            ProofCheck::Invalid
        );
        assert_eq!(
            check_proof(&c, e(), k(0), tok(2, 1), &InboundLink::Fresh, || false),
            ProofCheck::Invalid
        );
        // A Resolve for that winner at that epoch, signed by the cm; not for another Cell.
        let body = ResolveBody {
            entity: e(),
            epoch: k(8),
            winner: tok(2, 1),
            decision: crate::authority::DecisionId(3),
        };
        let res = Resolve {
            body,
            signature: Key(NodeId::new(99)).sign(&body.digest()),
        };
        assert_eq!(
            check_proof(&c, e(), k(8), tok(2, 1), &InboundLink::Resolve(res), || {
                false
            }),
            ProofCheck::Proven
        );
        assert_eq!(
            check_proof(&c, e(), k(8), tok(1, 1), &InboundLink::Resolve(res), || {
                false
            }),
            ProofCheck::Invalid
        );
        assert_eq!(
            check_proof(
                &c,
                e(),
                k(8),
                tok(2, 1),
                &InboundLink::Decision(crate::authority::DecisionId(3)),
                || true
            ),
            ProofCheck::Invalid,
            "a bare decision id proves nothing (H6-3)"
        );
    }

    #[test]
    fn a_commit_of_the_holder_at_or_above_its_epoch_refutes_it() {
        // Cell 2 (lease 1) handed the entity on at epoch 6: a Holder{6} or Holder{5} answer of Cell 2 is stale.
        let l = header(6, tok(2, 1), tok(1, 1)).commit(&Key(NodeId::new(2)));
        assert!(commit_refutes(
            Some(LeaseEpoch::new(1)),
            e(),
            tok(2, 1),
            k(6),
            &l
        ));
        assert!(commit_refutes(
            Some(LeaseEpoch::new(1)),
            e(),
            tok(2, 1),
            k(5),
            &l
        ));
        // Not a Holder{7} (it came back since), not another Cell, not across a fence.
        assert!(!commit_refutes(
            Some(LeaseEpoch::new(1)),
            e(),
            tok(2, 1),
            k(7),
            &l
        ));
        assert!(!commit_refutes(
            Some(LeaseEpoch::new(1)),
            e(),
            tok(3, 2),
            k(6),
            &l
        ));
        assert!(!commit_refutes(
            Some(LeaseEpoch::new(2)),
            e(),
            tok(2, 2),
            k(6),
            &l
        ));
        // The same continuity (planned migration of Cell 2 to lease 2) still refutes.
        assert!(commit_refutes(
            Some(LeaseEpoch::new(1)),
            e(),
            tok(2, 2),
            k(6),
            &l
        ));
        let r = ResolveBody {
            entity: e(),
            epoch: k(9),
            winner: tok(1, 1),
            decision: crate::authority::DecisionId(1),
        };
        assert!(resolve_refutes(&r, e(), tok(2, 1), k(7)));
        assert!(!resolve_refutes(&r, e(), tok(1, 1), k(7)), "its own winner");
        assert!(!resolve_refutes(&r, e(), tok(2, 1), k(9)), "not above");
    }
}
