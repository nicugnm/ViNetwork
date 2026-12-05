// SPDX-License-Identifier: MIT OR Apache-2.0
//! The recent-transfer journal (contracts C3-C4; ADR-0003 §D7 "Recovery").
//!
//! - **Outgoing** entries keep the signed Offer and an **Offer copy** of the entity state. A copy is retained until
//!   the target's checkpoint acknowledged the entity **and** at least the RTJ retention (12 s) elapsed; it rides in
//!   the source's checkpoint batches until the first batch starting ≥ C after that acknowledgement.
//! - **Incoming** entries keep the source's signed Offer (the inbound link) for the retention and until this Cell's
//!   own checkpoint committed the entity (then the source is told with `ArrivalCheckpointed`).
//! - **Forwarding** entries `entity → (k + 1, target, Offer digest)` live 60 s beyond the RTJ, for stragglers and
//!   the cell manager's chain walk (`AuthorityQuery` answers, ADR-0003 §D7).

use std::collections::BTreeMap;

use vn_repl::checkpoint::Lineage;
use vn_repl::{EntityRecord, InboundLink, OfferCopy, SignedOffer};
use vn_types::{AuthorityEpoch, CellId, EntityId, Tick, TickSpan};

/// An outgoing transfer.
#[derive(Debug, Clone, PartialEq)]
pub struct OutEntry {
    /// The signed Offer.
    pub offer: SignedOffer,
    /// The entity state at the Offer.
    pub copy: EntityRecord,
    /// The source's inbound link for the offered epoch (pair evidence in batches and C4 reports).
    pub inbound: InboundLink,
    /// The source's lineage at the Offer.
    pub lineage: Lineage,
    /// When the Offer was made.
    pub started: Tick,
    /// When Accept/Have arrived.
    pub accepted: Option<Tick>,
    /// The Commit the source signed for this attempt (H6-2), re-sent on a repeated Accept.
    pub commit: Option<vn_repl::Signature64>,
    /// When the target reported its checkpoint containing the entity.
    pub target_checkpointed: Option<Tick>,
}

/// An incoming transfer.
#[derive(Debug, Clone, PartialEq)]
pub struct InEntry {
    /// The source's signed Offer (inbound link).
    pub offer: SignedOffer,
    /// The entity's lineage at arrival (ends with `offer`).
    pub lineage: Lineage,
    /// Arrival tick.
    pub arrived: Tick,
    /// This Cell's checkpoint committed the entity and the source was told.
    pub checkpointed: bool,
    /// The source's Commit, once this Cell held it (H6-2): only such an entry is reported as "passed on" (rev 4.3
    /// §9.2 item 10).
    pub commit: Option<vn_repl::Signature64>,
}

/// A forwarding entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Forward {
    /// The epoch at the target (*k* + 1).
    pub epoch: AuthorityEpoch,
    /// The target Cell.
    pub target: CellId,
    /// The signed Offer (the `Moved{e, k+1, Y, sig}` evidence of the cm chain walk, ADR-0003 §D7).
    pub offer: SignedOffer,
    /// The source's Commit of that Offer (H6-2): `Moved` answers carry the full committed link (rev 4.2 §2.2), so the
    /// entry keeps it for as long as it forwards, independently of the outgoing entry's retention.
    pub commit: Option<vn_repl::Signature64>,
    /// Expiry.
    pub until: Tick,
}

impl Forward {
    /// The committed link this entry forwards by, once the source signed the Commit.
    pub fn link(&self) -> Option<vn_repl::CommittedLink> {
        self.commit.map(|commit| vn_repl::CommittedLink {
            header: self.offer.header,
            signer: self.offer.signer,
            commit,
        })
    }
}

/// One Cell's RTJ.
#[derive(Debug, Clone, Default)]
pub struct Rtj {
    out: BTreeMap<EntityId, OutEntry>,
    inn: BTreeMap<EntityId, InEntry>,
    fwd: BTreeMap<EntityId, Forward>,
}

impl Rtj {
    /// An empty journal.
    pub fn new() -> Self {
        Self::default()
    }
    /// Records an Offer (replaces an older outgoing entry for the same entity).
    pub fn offer(
        &mut self,
        offer: SignedOffer,
        copy: EntityRecord,
        inbound: InboundLink,
        lineage: Lineage,
        now: Tick,
    ) {
        self.out.insert(
            offer.header.entity,
            OutEntry {
                offer,
                copy,
                inbound,
                lineage,
                started: now,
                accepted: None,
                commit: None,
                target_checkpointed: None,
            },
        );
    }
    /// The outgoing entry of an entity.
    pub fn outgoing(&self, e: EntityId) -> Option<&OutEntry> {
        self.out.get(&e)
    }
    /// Marks an Offer accepted and creates the forwarding entry.
    pub fn accepted(&mut self, e: EntityId, now: Tick, forwarding_ttl: TickSpan) {
        if let Some(o) = self.out.get_mut(&e) {
            o.accepted.get_or_insert(now);
            if let Ok(next) = o.offer.header.epoch.pair_successor() {
                self.fwd.insert(
                    e,
                    Forward {
                        epoch: next,
                        target: o.offer.header.target.cell,
                        offer: o.offer,
                        commit: o.commit,
                        until: now.saturating_add(forwarding_ttl),
                    },
                );
            }
        }
    }
    /// The target's checkpoint has the entity at `epoch` (only for an accepted Offer to `target`).
    pub fn target_checkpointed(
        &mut self,
        e: EntityId,
        target: CellId,
        epoch: AuthorityEpoch,
        now: Tick,
    ) -> bool {
        match self.out.get_mut(&e) {
            // `epoch ≥ k + 1`: a target restored by Resolve after a crash holds the entity at a later epoch.
            Some(o)
                if o.accepted.is_some()
                    && o.offer.header.target.cell == target
                    && epoch > o.offer.header.epoch =>
            {
                o.target_checkpointed.get_or_insert(now);
                true
            }
            _ => false,
        }
    }
    /// Records the Commit signed for the outgoing Offer of `e` (H6-2).
    pub fn committed(&mut self, e: EntityId, commit: vn_repl::Signature64) {
        if let Some(o) = self.out.get_mut(&e) {
            o.commit = Some(commit);
            if let Some(f) = self.fwd.get_mut(&e).filter(|f| f.offer == o.offer) {
                f.commit = Some(commit);
            }
        }
    }
    /// The Commit of the outgoing Offer of `e` for `attempt`, if the source signed it.
    pub fn commit_of(
        &self,
        e: EntityId,
        attempt: u32,
    ) -> Option<(SignedOffer, vn_repl::Signature64)> {
        self.out
            .get(&e)
            .filter(|o| o.offer.header.attempt == attempt)
            .and_then(|o| o.commit.map(|c| (o.offer, c)))
    }
    /// Forgets an incoming entry (a cancelled or discarded arrival, a sweep `Drop` or `Discard`).
    pub fn forget_incoming(&mut self, e: EntityId) {
        self.inn.remove(&e);
    }
    /// Records the source's Commit on the incoming entry of `e`.
    pub fn incoming_committed(&mut self, e: EntityId, commit: vn_repl::Signature64) {
        if let Some(i) = self.inn.get_mut(&e) {
            i.commit = Some(commit);
        }
    }
    /// Drops an outgoing entry (refused, or the sweep decided).
    pub fn cancel(&mut self, e: EntityId) -> Option<OutEntry> {
        self.out.remove(&e)
    }
    /// Records an arrival.
    pub fn arrived(&mut self, offer: SignedOffer, lineage: Lineage, now: Tick) {
        self.inn.insert(
            offer.header.entity,
            InEntry {
                offer,
                lineage,
                arrived: now,
                checkpointed: false,
                commit: None,
            },
        );
    }
    /// The incoming entry of an entity.
    pub fn incoming(&self, e: EntityId) -> Option<&InEntry> {
        self.inn.get(&e)
    }
    /// Marks an arrival checkpointed; returns the source to notify if it was not yet notified.
    pub fn arrival_checkpointed(&mut self, e: EntityId, epoch: AuthorityEpoch) -> Option<CellId> {
        let i = self.inn.get_mut(&e)?;
        if i.checkpointed || !epoch.is_pair_successor_of(i.offer.header.epoch) {
            return None;
        }
        i.checkpointed = true;
        Some(i.offer.header.source.cell)
    }
    /// The forwarding entry of an entity.
    pub fn forward(&self, e: EntityId) -> Option<&Forward> {
        self.fwd.get(&e)
    }
    /// Expires entries at `now` (`retention` = C3 RTJ retention).
    pub fn expire(&mut self, now: Tick, retention: TickSpan) {
        let old = |t: Tick| now.checked_since(t).is_some_and(|d| d >= retention);
        self.out
            .retain(|_, o| !(o.target_checkpointed.is_some() && old(o.started)));
        self.inn.retain(|_, i| !(i.checkpointed && old(i.arrived)));
        self.fwd.retain(|_, f| now < f.until);
    }
    /// Offer copies that ride in a batch starting at `batch_tick` (C3: until the first batch ≥ C after the target's
    /// acknowledging checkpoint).
    pub fn copies_for_batch(&self, batch_tick: Tick, c: TickSpan) -> Vec<OfferCopy> {
        self.out
            .values()
            .filter(|o| {
                o.target_checkpointed
                    .is_none_or(|t| batch_tick < t.saturating_add(c))
            })
            .map(|o| OfferCopy {
                offer: o.offer,
                record: o.copy.clone(),
                inbound: o.inbound,
                lineage: o.lineage.clone(),
                commit: o.commit,
            })
            .collect()
    }
    /// Outgoing entries whose target is `cell` (C4).
    pub fn out_naming(&self, cell: CellId) -> impl Iterator<Item = &OutEntry> {
        self.out
            .values()
            .filter(move |o| o.offer.header.target.cell == cell)
    }
    /// All outgoing entries.
    pub fn outgoing_all(&self) -> impl Iterator<Item = &OutEntry> {
        self.out.values()
    }
    /// All incoming entries.
    pub fn incoming_all(&self) -> impl Iterator<Item = &InEntry> {
        self.inn.values()
    }
    /// Number of outgoing, incoming and forwarding entries.
    pub fn sizes(&self) -> (usize, usize, usize) {
        (self.out.len(), self.inn.len(), self.fwd.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_repl::schema::Kinematics;
    use vn_repl::{Digest32, OfferHeader, OfferSigner, Signature64};
    use vn_types::{CellLeaseToken, LeaseEpoch, NodeId};

    struct S;
    impl OfferSigner for S {
        fn node(&self) -> NodeId {
            NodeId::new(1)
        }
        fn sign(&self, _: &Digest32) -> Signature64 {
            Signature64([1; 64])
        }
    }

    fn offer() -> SignedOffer {
        OfferHeader {
            entity: EntityId::new(9).unwrap(),
            epoch: AuthorityEpoch::new(2),
            source: CellLeaseToken {
                cell: CellId::new(1),
                lease_epoch: LeaseEpoch::new(1),
            },
            target: CellLeaseToken {
                cell: CellId::new(2),
                lease_epoch: LeaseEpoch::new(1),
            },
            decision: None,
            attempt: 1,
        }
        .sign(&S)
    }

    #[test]
    fn retention_and_batch_copies() {
        let e = EntityId::new(9).unwrap();
        let c = TickSpan::from_secs(5);
        let ret = TickSpan::from_secs(12);
        let mut r = Rtj::new();
        r.offer(
            offer(),
            EntityRecord::new(e, 0, Kinematics::default(), Tick::new(0)),
            InboundLink::Fresh,
            Lineage::empty(),
            Tick::new(0),
        );
        assert_eq!(r.copies_for_batch(Tick::new(10), c).len(), 1);
        r.accepted(e, Tick::new(3), TickSpan::from_secs(60));
        assert_eq!(r.forward(e).unwrap().epoch, AuthorityEpoch::new(3));
        // Not acknowledged by the target's checkpoint: kept beyond the retention.
        r.expire(Tick::new(1000), ret);
        assert!(r.outgoing(e).is_some());
        assert!(!r.target_checkpointed(e, CellId::new(7), AuthorityEpoch::new(3), Tick::new(100)));
        assert!(!r.target_checkpointed(e, CellId::new(2), AuthorityEpoch::new(2), Tick::new(100)));
        assert!(r.target_checkpointed(e, CellId::new(2), AuthorityEpoch::new(3), Tick::new(100)));
        // Rides until the first batch ≥ C after the acknowledgement.
        assert_eq!(r.copies_for_batch(Tick::new(249), c).len(), 1);
        assert_eq!(r.copies_for_batch(Tick::new(250), c).len(), 0);
        r.expire(Tick::new(1000), ret);
        assert!(r.outgoing(e).is_none());
        r.expire(Tick::new(1803), ret);
        assert!(r.forward(e).is_none(), "forwarding entries live 60 s");
    }
}
