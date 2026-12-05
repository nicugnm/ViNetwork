// SPDX-License-Identifier: MIT OR Apache-2.0
//! Equivocation proofs (ADR-0003 revision 4.2 §3.8, H6-8), sans-IO.
//!
//! A source Cell's lease may hand an entity at epoch *k* on **once**. Its signatures make the breach provable:
//!
//! - **P1** two Commits for `(entity, k, source lease)` over different Offers;
//! - **P2** a Commit for attempt *n* and a signed Offer of the same `(entity, k, source lease)` with an attempt above
//!   *n* (a source that committed no longer holds the entity at *k*);
//! - **P3** two different Offers with the same `(source lease, attempt)` (the attempt counter is per lease and
//!   advances with every signed Offer).
//!
//! Two Offers without a Commit and with different attempts are **not** a proof: an honest source retries after a
//! refusal. The cell manager feeds every **verified** link it sees (walk answers, fetch claims, C4 reports, batches at
//! a sweep, escalations, relay answers) into an [`EquivocationIndex`]; a proof deny-lists the signer and fences its
//! Cells (the sweep then decides the entity under a Resolve). Receivers never act on it themselves.

use std::collections::BTreeMap;

use vn_types::{AuthorityEpoch, CellId, EntityId, LeaseEpoch, NodeId, Tick, TickSpan};

use crate::authority::{CommittedLink, Digest32, OfferHeader, SignedOffer};

/// An index entry is dropped this long after its last use (ADR-0003 rev 4.2 §3.8: 60 s).
pub const EQUIVOCATION_TTL: TickSpan = TickSpan::from_secs(60);

/// Most entries per table `[INVENTED]` (≈ the transfers of a minute at D2 scale, ≈62k, with headroom). Above it new
/// links are not indexed (detection is best effort; the sweep's decision does not depend on it).
pub const MAX_EQUIVOCATION_ENTRIES: usize = 1 << 18;

/// A verified signed artefact of a source lease.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Artefact {
    /// A signed Offer (its signature verified).
    Offer(SignedOffer),
    /// A committed link (its Commit verified).
    Commit(CommittedLink),
}

impl Artefact {
    /// The Offer header.
    pub fn header(&self) -> &OfferHeader {
        match self {
            Artefact::Offer(o) => &o.header,
            Artefact::Commit(l) => &l.header,
        }
    }
    /// The signer (the source lease's holder).
    pub fn signer(&self) -> NodeId {
        match self {
            Artefact::Offer(o) => o.signer,
            Artefact::Commit(l) => l.signer,
        }
    }
    fn has_commit(&self) -> bool {
        matches!(self, Artefact::Commit(_))
    }
}

/// Which rule proved the equivocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofKind {
    /// Two Commits, different Offers.
    P1,
    /// A Commit and an Offer with a higher attempt.
    P2,
    /// Two Offers with the same attempt.
    P3,
}

/// A proof against `signer` with both artefacts (the security event carries them).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Equivocation {
    /// The rule.
    pub kind: ProofKind,
    /// The equivocating node.
    pub signer: NodeId,
    /// The artefact seen first.
    pub first: Artefact,
    /// The artefact that completed the proof.
    pub second: Artefact,
}

#[derive(Debug, Clone, Copy)]
struct Seen {
    digest: Digest32,
    evidence: Artefact,
    used: Tick,
}

type TransferKey = (EntityId, AuthorityEpoch, CellId, LeaseEpoch);
type AttemptKey = (CellId, LeaseEpoch, u32);

/// The cell manager's index `(entity, k, source cell, source lease) → {(attempt, digest, has_commit, evidence)}` and
/// `(source lease, attempt) → digest` (P3), pruned [`EQUIVOCATION_TTL`] after the last use.
#[derive(Debug, Clone, Default)]
pub struct EquivocationIndex {
    transfers: BTreeMap<TransferKey, Vec<Seen>>,
    attempts: BTreeMap<AttemptKey, Seen>,
}

impl EquivocationIndex {
    /// An empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Indexed transfers.
    pub fn len(&self) -> usize {
        self.transfers.len()
    }

    /// True if nothing is indexed.
    pub fn is_empty(&self) -> bool {
        self.transfers.is_empty() && self.attempts.is_empty()
    }

    /// Records a **verified** artefact seen at `now`; returns the proof it completes, if any (the first one found).
    pub fn observe(&mut self, a: Artefact, now: Tick) -> Option<Equivocation> {
        let h = *a.header();
        let digest = h.digest();
        let signer = a.signer();
        let proof = |kind, first: Artefact| Equivocation {
            kind,
            signer,
            first,
            second: a,
        };
        // P3: one attempt of a source lease names exactly one Offer.
        let akey = (h.source.cell, h.source.lease_epoch, h.attempt);
        let mut found = None;
        match self.attempts.get_mut(&akey) {
            Some(s) if s.digest != digest => found = Some(proof(ProofKind::P3, s.evidence)),
            Some(s) => {
                s.used = now;
                if a.has_commit() {
                    s.evidence = a;
                }
            }
            None => {
                if self.attempts.len() < MAX_EQUIVOCATION_ENTRIES {
                    self.attempts.insert(
                        akey,
                        Seen {
                            digest,
                            evidence: a,
                            used: now,
                        },
                    );
                }
            }
        }
        let tkey = (h.entity, h.epoch, h.source.cell, h.source.lease_epoch);
        if !self.transfers.contains_key(&tkey) && self.transfers.len() >= MAX_EQUIVOCATION_ENTRIES {
            return found;
        }
        let seen = self.transfers.entry(tkey).or_default();
        for s in seen.iter() {
            if s.digest == digest || found.is_some() {
                continue;
            }
            let other = s.evidence.header();
            if a.has_commit() && s.evidence.has_commit() {
                found = Some(proof(ProofKind::P1, s.evidence));
            } else if (a.has_commit() && other.attempt > h.attempt)
                || (s.evidence.has_commit() && h.attempt > other.attempt)
            {
                // A committed attempt and a later one of the same transfer, in either order.
                found = Some(proof(ProofKind::P2, s.evidence));
            }
        }
        match seen.iter_mut().find(|s| s.digest == digest) {
            Some(s) => {
                s.used = now;
                if a.has_commit() {
                    s.evidence = a;
                }
            }
            None => seen.push(Seen {
                digest,
                evidence: a,
                used: now,
            }),
        }
        found
    }

    /// True if another Offer of the same transfer `(entity, k, source lease)` is indexed (a second target was offered
    /// the entity): with no Commit and different attempts it proves nothing, the relay settles it, and the cell
    /// manager logs `repl.transfer_conflict` (ADR-0003 rev 4.2 §3.8).
    pub fn conflicting(&self, h: &OfferHeader) -> bool {
        let d = h.digest();
        self.transfers
            .get(&(h.entity, h.epoch, h.source.cell, h.source.lease_epoch))
            .is_some_and(|v| v.iter().any(|s| s.digest != d))
    }

    /// The verified Commits indexed for `entity` at epochs ≥ `from`, newest first, at most `max`: the handoffs of the
    /// entity the cell manager has seen (ADR-0003 rev 4.2 §3.5, H6-5: they refute a stale `Holder` in a walk whose fetch
    /// carries no claim).
    pub fn commits_of(
        &self,
        entity: EntityId,
        from: AuthorityEpoch,
        max: usize,
    ) -> Vec<CommittedLink> {
        let start = (entity, from, CellId::new(0), LeaseEpoch::new(0));
        let mut out: Vec<CommittedLink> = self
            .transfers
            .range(start..)
            .take_while(|(k, _)| k.0 == entity)
            .flat_map(|(_, v)| v.iter())
            .filter_map(|s| match s.evidence {
                Artefact::Commit(l) => Some(l),
                Artefact::Offer(_) => None,
            })
            .collect();
        out.sort_by_key(|l| core::cmp::Reverse(l.header.epoch));
        out.truncate(max);
        out
    }

    /// Records a verified signed Offer.
    pub fn observe_offer(&mut self, o: &SignedOffer, now: Tick) -> Option<Equivocation> {
        self.observe(Artefact::Offer(*o), now)
    }

    /// Records a verified committed link.
    pub fn observe_commit(&mut self, l: &CommittedLink, now: Tick) -> Option<Equivocation> {
        self.observe(Artefact::Commit(*l), now)
    }

    /// Drops every entry unused for [`EQUIVOCATION_TTL`].
    pub fn prune(&mut self, now: Tick) {
        let fresh = |s: &Seen| {
            now.checked_since(s.used)
                .is_none_or(|age| age < EQUIVOCATION_TTL)
        };
        self.attempts.retain(|_, s| fresh(s));
        self.transfers.retain(|_, v| {
            v.retain(|s| fresh(s));
            !v.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::authority::{OfferSigner, Signature64};
    use vn_types::CellLeaseToken;

    struct S(u8);
    impl OfferSigner for S {
        fn node(&self) -> NodeId {
            NodeId::new(9)
        }
        fn sign(&self, _d: &Digest32) -> Signature64 {
            Signature64([self.0; 64])
        }
    }

    fn tok(c: u32, l: u32) -> CellLeaseToken {
        CellLeaseToken {
            cell: CellId::new(c),
            lease_epoch: LeaseEpoch::new(l),
        }
    }

    fn offer(target: u32, attempt: u32) -> SignedOffer {
        OfferHeader {
            entity: EntityId::new(5).unwrap(),
            epoch: AuthorityEpoch::new(3),
            source: tok(1, 1),
            target: tok(target, 1),
            decision: None,
            attempt,
        }
        .sign(&S(1))
    }

    fn commit(o: SignedOffer) -> CommittedLink {
        CommittedLink {
            header: o.header,
            signer: o.signer,
            commit: Signature64([2; 64]),
        }
    }

    fn t(n: u64) -> Tick {
        Tick::new(n)
    }

    /// b6 (i): two Commits over different Offers (targets A and B) are P1.
    #[test]
    fn p1_two_commits() {
        let mut ix = EquivocationIndex::new();
        assert!(ix.observe_commit(&commit(offer(2, 1)), t(1)).is_none());
        let p = ix.observe_commit(&commit(offer(3, 2)), t(2)).unwrap();
        assert_eq!(p.kind, ProofKind::P1);
        assert_eq!(p.signer, NodeId::new(9));
    }

    /// b6 (ii): a Commit for attempt 1 and an Offer with attempt 2 (either order) are P2.
    #[test]
    fn p2_commit_then_higher_attempt_either_order() {
        let mut ix = EquivocationIndex::new();
        assert!(ix.observe_commit(&commit(offer(2, 1)), t(1)).is_none());
        assert_eq!(
            ix.observe_offer(&offer(3, 2), t(2)).unwrap().kind,
            ProofKind::P2
        );
        let mut ix = EquivocationIndex::new();
        assert!(ix.observe_offer(&offer(3, 2), t(1)).is_none());
        assert_eq!(
            ix.observe_commit(&commit(offer(2, 1)), t(2)).unwrap().kind,
            ProofKind::P2
        );
    }

    /// b6 (iv): two different Offers with the same attempt are P3.
    #[test]
    fn p3_one_attempt_two_offers() {
        let mut ix = EquivocationIndex::new();
        assert!(ix.observe_offer(&offer(2, 1), t(1)).is_none());
        assert_eq!(
            ix.observe_offer(&offer(3, 1), t(2)).unwrap().kind,
            ProofKind::P3
        );
    }

    /// b6 (iii) and `h6_8_honest_retry_is_not_equivocation`: two bare Offers with different attempts are no proof; an
    /// honest retry (n = 1 refused, n = 2 committed) is none either; the same Offer seen again (and then its Commit)
    /// is none.
    #[test]
    fn honest_retries_and_bare_offers_are_no_proof() {
        let mut ix = EquivocationIndex::new();
        assert!(ix.observe_offer(&offer(2, 1), t(1)).is_none());
        assert!(ix.observe_offer(&offer(3, 2), t(2)).is_none(), "iii");
        let mut ix = EquivocationIndex::new();
        let (o1, o2) = (offer(2, 1), offer(2, 2));
        assert!(ix.observe_offer(&o1, t(1)).is_none());
        assert!(ix.observe_offer(&o2, t(2)).is_none());
        assert!(ix.observe_commit(&commit(o2), t(3)).is_none(), "retry");
        assert!(ix.observe_offer(&o2, t(4)).is_none(), "seen again");
        assert!(ix.observe_offer(&o1, t(5)).is_none());
    }

    /// Entries go 60 s after their last use; a proof needs both artefacts inside the window.
    #[test]
    fn entries_expire() {
        let mut ix = EquivocationIndex::new();
        assert!(ix.observe_offer(&offer(2, 1), t(1)).is_none());
        ix.prune(t(1).saturating_add(EQUIVOCATION_TTL));
        assert!(ix.is_empty());
        assert!(ix.observe_offer(&offer(3, 1), t(2000)).is_none());
    }
}
