// SPDX-License-Identifier: MIT OR Apache-2.0
//! "Settled before closed" (ADR-0003 revision 4.3 §9.2, N1-2/N1-3), sans-IO.
//!
//! A sweep decision is not over when its actions are acknowledged: its winner can die before any committed batch of
//! it holds the entity, and then the only evidence left is the fenced Cells' batches. So the cell manager keeps an
//! entry per decided entity — `need` (the epoch a batch must show), `watch` (the Cells whose next batches can show
//! it) and `kept` (the fenced leases whose batches named it, which the store keeps) — until a committed batch of a
//! watched Cell shows the entity at `need` or above as a committed record, that Cell's own Offer copy or a
//! tombstone. A fenced lease is closed (`SweepClosed`) only when no entry keeps it. The next sweep, whatever it
//! fences, decides every unsettled entity again with its kept batches as extra evidence ([`Unsettled::extra`]).
//!
//! The same table drives the real cell manager (`vn-cell-manager`) and the simulator's fake.

use std::collections::{BTreeMap, BTreeSet};

use vn_types::{AuthorityEpoch, CellId, EntityId, LeaseEpoch, Tick, TickSpan};

/// A fenced lease `(cell, lease_epoch)` whose batch the store keeps (ordered, unlike `CellLeaseToken`).
pub type KeptLease = (CellId, LeaseEpoch);

use crate::checkpoint::{CheckpointBatch, InboundLink};
use crate::recovery::{SweepDecision, Winner};

/// Most unsettled entries `[INVENTED]` (typically ≈ the entities of one sweep for C + the sweep time). A decision
/// that does not fit pins its kept leases until the next restart sweep (fail safe: evidence is never dropped).
pub const MAX_UNSETTLED: usize = 1 << 20;

/// Age above which `repl.sweep_unsettled_age_max` warns (rev 4.3 §9.2 item 8, `[INVENTED]` 60 s).
pub const UNSETTLED_WARN_AGE: TickSpan = TickSpan::from_secs(60);

/// One open decision (rev 4.3 §9.2 item 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsettledEntry {
    /// The epoch a batch must show the entity at (or above).
    pub need: AuthorityEpoch,
    /// The Cells whose committed batches can settle the entry.
    pub watch: BTreeSet<CellId>,
    /// The fenced leases whose batches named the entity (record or Offer copy): kept by the store until closed.
    pub kept: BTreeSet<KeptLease>,
    /// When the first decision of this entity was made (the gauge's age).
    pub since: Tick,
}

/// The table of decided, not yet settled entities.
#[derive(Debug, Clone, Default)]
pub struct Unsettled {
    entries: BTreeMap<EntityId, UnsettledEntry>,
    /// Kept leases of decisions that did not fit: never closed by settling.
    overflow: BTreeSet<KeptLease>,
}

/// For every entity, the fenced leases whose batch (as read for the sweep) names it as a record or an Offer copy
/// (`read` pairs each batch with the **fenced lease** it was read for; the batch itself may be of an earlier lease).
pub fn naming(read: &[(KeptLease, CheckpointBatch)]) -> BTreeMap<EntityId, BTreeSet<KeptLease>> {
    let mut out: BTreeMap<EntityId, BTreeSet<KeptLease>> = BTreeMap::new();
    for (token, b) in read {
        for e in b
            .entities
            .iter()
            .map(|x| x.record.id)
            .chain(b.offer_copies.iter().map(|c| c.record.id))
        {
            out.entry(e).or_default().insert(*token);
        }
    }
    out
}

/// True if `batch` shows `entity` at `need` or above as a committed record (never an ARRIVING record whose proof is
/// the bare Offer), as the batch Cell's own Offer copy, or as a tombstone (rev 4.3 §9.2 item 3).
pub fn batch_settles(batch: &CheckpointBatch, entity: EntityId, need: AuthorityEpoch) -> bool {
    batch.entities.iter().any(|e| {
        e.record.id == entity
            && e.record.authority_epoch >= need
            && !matches!(e.inbound, InboundLink::Offer(_))
    }) || batch.offer_copies.iter().any(|c| {
        c.record.id == entity
            && c.record.authority_epoch >= need
            && c.offer.header.source.cell == batch.cell
    }) || batch
        .tombstones
        .iter()
        .any(|t| t.entity == entity && t.authority_epoch >= need)
}

impl Unsettled {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if nothing is unsettled (and nothing overflowed).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.overflow.is_empty()
    }

    /// The entry of `entity`.
    pub fn get(&self, entity: EntityId) -> Option<&UnsettledEntry> {
        self.entries.get(&entity)
    }

    /// Every unsettled entity, ascending.
    pub fn entities(&self) -> impl Iterator<Item = EntityId> + '_ {
        self.entries.keys().copied()
    }

    /// Writes the entry of decision `d` (rev 4.3 §9.2 item 2). `kept` = the fenced leases whose batch this sweep read
    /// and that name the entity ([`naming`]); the kept leases of the entry it replaces are added. An entity decided
    /// dead by a tombstone gets no entry (its old entry, if any, goes). False if the table is full: the kept leases
    /// are then pinned for good (the caller logs it; fail safe, evidence is never dropped).
    pub fn record(&mut self, d: &SweepDecision, kept: BTreeSet<KeptLease>, now: Tick) -> bool {
        let old = self.entries.remove(&d.entity);
        if d.dead {
            return true;
        }
        let mut kept = kept;
        if let Some(o) = &old {
            kept.extend(o.kept.iter().copied());
        }
        let (need, watch) = match &d.winner {
            Some(Winner::Keep { cell }) | Some(Winner::Restore { cell, .. }) => {
                // The Resolve's epoch, else the kept holder's reported epoch.
                let need = d.resolve_epoch.unwrap_or_else(|| d.was_of(*cell).epoch);
                (need, BTreeSet::from([*cell]))
            }
            None => {
                // In transit: the Cells whose evidence superseded the batches and both ends of every pending pair.
                // "No holder" is never a reason to close (reports are taken at different instants).
                let mut w: BTreeSet<CellId> = d.witnesses.iter().copied().collect();
                for (cell, offer) in &d.pending {
                    w.insert(*cell);
                    w.insert(offer.header.source.cell);
                }
                (d.max_verified, w)
            }
        };
        let since = old.map_or(now, |o| o.since);
        if self.entries.len() >= MAX_UNSETTLED {
            self.overflow.extend(kept);
            return false;
        }
        self.entries.insert(
            d.entity,
            UnsettledEntry {
                need,
                watch,
                kept,
                since,
            },
        );
        true
    }

    /// A committed batch of `cell` under its **current** lease `lease` (rev 4.3 §9.2 item 3): removes every entry
    /// watching `cell` whose entity the batch shows at `need` or above ([`batch_settles`]). A batch of another Cell or
    /// lease (the predecessor's, read before the current lease wrote) settles nothing. Returns the settled entities.
    pub fn settle(
        &mut self,
        cell: CellId,
        lease: LeaseEpoch,
        batch: &CheckpointBatch,
    ) -> Vec<EntityId> {
        if batch.cell != cell || batch.lease_epoch != lease {
            return Vec::new();
        }
        let done: Vec<EntityId> = self
            .entries
            .iter()
            .filter(|(e, x)| x.watch.contains(&cell) && batch_settles(batch, **e, x.need))
            .map(|(e, _)| *e)
            .collect();
        for e in &done {
            self.entries.remove(e);
        }
        done
    }

    /// Every watched Cell (one read per Cell per settling pass).
    pub fn watched(&self) -> BTreeSet<CellId> {
        self.entries
            .values()
            .flat_map(|x| x.watch.iter().copied())
            .collect()
    }

    /// True if some entry (or an overflowed decision) keeps the fenced lease `token`: it may not be closed.
    pub fn keeps(&self, token: KeptLease) -> bool {
        self.overflow.contains(&token) || self.entries.values().any(|x| x.kept.contains(&token))
    }

    /// Every kept lease.
    pub fn kept_leases(&self) -> BTreeSet<KeptLease> {
        self.entries
            .values()
            .flat_map(|x| x.kept.iter().copied())
            .chain(self.overflow.iter().copied())
            .collect()
    }

    /// The unsettled entities a sweep fencing `fenced` decides again, with the Cells of their kept batches (fenced for
    /// that entity only; `vn_repl::sweep_with`'s `extra`): those whose watched Cell this sweep fences (the winner or a
    /// witness died before a batch of it settled the entry: k1, k4, zW0) and those that watch no Cell. An entry whose
    /// watched Cells are all live is **not** re-decided from its old kept evidence: its live chain may have moved on to a
    /// Cell that did not report (deviation from rev 4.3 §9.2 item 5 "whatever it fences"; found by vn-it
    /// `m1_rtj_chaos_sim`, a stale kept record restored beside the live holder).
    pub fn due(&self, fenced: &BTreeSet<CellId>) -> BTreeMap<EntityId, BTreeSet<CellId>> {
        self.entries
            .iter()
            .filter(|(_, x)| x.watch.is_empty() || x.watch.iter().any(|c| fenced.contains(c)))
            .map(|(e, x)| (*e, x.kept.iter().map(|t| t.0).collect()))
            .collect()
    }

    /// The kept leases of `entities` (the batches a sweep reads for its due entries).
    pub fn kept_leases_of(&self, entities: &BTreeSet<EntityId>) -> BTreeSet<KeptLease> {
        entities
            .iter()
            .filter_map(|e| self.entries.get(e))
            .flat_map(|x| x.kept.iter().copied())
            .collect()
    }

    /// Per unsettled entity, the Cells of its kept batches: they count as fenced **for that entity** in the next sweep
    /// (rev 4.3 §9.2 item 5, `vn_repl::sweep_with`'s `extra`).
    pub fn extra(&self) -> BTreeMap<EntityId, BTreeSet<CellId>> {
        self.entries
            .iter()
            .map(|(e, x)| (*e, x.kept.iter().map(|t| t.0).collect()))
            .collect()
    }

    /// The oldest entry's age at `now` (gauge `repl.sweep_unsettled_age_max`).
    pub fn age_max(&self, now: Tick) -> Option<TickSpan> {
        self.entries
            .values()
            .filter_map(|x| now.checked_since(x.since))
            .max()
    }

    /// Adds kept leases to `entity`'s entry without deciding it again (a later sweep read batches naming it while an
    /// earlier decision of it is still being applied). No entry: nothing (the earlier decision settled: a committed
    /// batch of its winner already holds the entity).
    pub fn keep_more(&mut self, entity: EntityId, kept: BTreeSet<KeptLease>) {
        if let Some(x) = self.entries.get_mut(&entity) {
            x.kept.extend(kept);
        }
    }

    /// Forgets `entity` (its kept leases may close).
    pub fn forget(&mut self, entity: EntityId) {
        self.entries.remove(&entity);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    #[allow(unused_imports)]
    use crate::authority::ResolveBody as _;
    use crate::authority::{Digest32, OfferHeader, OfferSigner, Resolve, ResolveBody, Signature64};
    use crate::checkpoint::{CheckpointEntity, OfferCopy, Tombstone};
    use crate::record::EntityRecord;
    use crate::recovery::ReportedState;
    use crate::schema::Kinematics;
    use crate::{DecisionId, SignedOffer};
    use vn_types::{AuthSpaceId, BoundedVec, NodeId};

    struct S;
    impl OfferSigner for S {
        fn node(&self) -> NodeId {
            NodeId::new(1)
        }
        fn sign(&self, _d: &Digest32) -> Signature64 {
            Signature64([7; 64])
        }
    }

    fn e() -> EntityId {
        EntityId::new(42).unwrap()
    }
    fn tok(c: u32, l: u32) -> KeptLease {
        (CellId::new(c), LeaseEpoch::new(l))
    }
    fn token(c: u32, l: u32) -> vn_types::CellLeaseToken {
        vn_types::CellLeaseToken {
            cell: CellId::new(c),
            lease_epoch: LeaseEpoch::new(l),
        }
    }
    fn rec(epoch: u32) -> EntityRecord {
        let mut r = EntityRecord::new(e(), 0, Kinematics::default(), Tick::new(0));
        r.authority_epoch = AuthorityEpoch::new(epoch);
        r
    }
    fn offer(from: u32, k: u32, to: u32) -> SignedOffer {
        let h = OfferHeader {
            entity: e(),
            epoch: AuthorityEpoch::new(k),
            source: token(from, 1),
            target: token(to, 1),
            decision: None,
            attempt: 1,
        };
        h.sign(&S)
    }
    fn batch(cell: u32, lease: u32) -> CheckpointBatch {
        CheckpointBatch {
            cell: CellId::new(cell),
            auth_space: AuthSpaceId::new(1),
            lease_epoch: LeaseEpoch::new(lease),
            tick: Tick::new(100),
            writer: NodeId::new(1),
            entities: BoundedVec::empty(),
            offer_copies: BoundedVec::empty(),
            tombstones: BoundedVec::empty(),
        }
    }
    fn with_record(mut b: CheckpointBatch, epoch: u32, inbound: InboundLink) -> CheckpointBatch {
        b.entities = BoundedVec::new(vec![CheckpointEntity {
            record: rec(epoch),
            inbound,
            lineage: BoundedVec::empty(),
        }])
        .unwrap();
        b
    }
    fn resolve(epoch: u32, cell: u32, lease: u32) -> InboundLink {
        let body = ResolveBody {
            entity: e(),
            epoch: AuthorityEpoch::new(epoch),
            winner: token(cell, lease),
            decision: DecisionId(1),
        };
        InboundLink::Resolve(Resolve {
            body,
            signature: Signature64([1; 64]),
        })
    }
    fn decision(winner: Option<Winner>, resolve_epoch: Option<u32>) -> SweepDecision {
        SweepDecision {
            entity: e(),
            winner,
            resolve_epoch: resolve_epoch.map(AuthorityEpoch::new),
            losers: Vec::new(),
            discards: Vec::new(),
            pending: Vec::new(),
            contested: false,
            max_verified: AuthorityEpoch::new(5),
            release_copies: Vec::new(),
            copy_source: None,
            was: BTreeMap::new(),
            dead: false,
            witnesses: Vec::new(),
            alert: false,
        }
    }

    /// Rev 4.3 §9.2 item 3: an ARRIVING record (bare Offer) never settles; a record under the Resolve does; a batch of
    /// the predecessor's lease settles nothing; the kept lease closes only then.
    #[test]
    fn an_entry_settles_only_on_a_committed_record_of_the_current_lease() {
        let mut t = Unsettled::new();
        let d = decision(
            Some(Winner::Restore {
                cell: CellId::new(2),
                record: rec(5),
            }),
            Some(7),
        );
        t.record(&d, BTreeSet::from([tok(1, 1)]), Tick::new(10));
        assert!(t.keeps(tok(1, 1)));
        assert_eq!(t.watched(), BTreeSet::from([CellId::new(2)]));
        assert_eq!(t.extra().get(&e()), Some(&BTreeSet::from([CellId::new(1)])));
        // The predecessor's batch (lease 1) read while lease 2 has not written yet: nothing.
        let old = with_record(batch(2, 1), 7, resolve(7, 2, 2));
        assert!(
            t.settle(CellId::new(2), LeaseEpoch::new(2), &old)
                .is_empty()
        );
        // An ARRIVING record at the epoch: nothing (k5 variant).
        let arriving = with_record(batch(2, 2), 7, InboundLink::Offer(offer(1, 6, 2)));
        assert!(
            t.settle(CellId::new(2), LeaseEpoch::new(2), &arriving)
                .is_empty()
        );
        // A record below `need`: nothing.
        let below = with_record(batch(2, 2), 6, resolve(6, 2, 2));
        assert!(
            t.settle(CellId::new(2), LeaseEpoch::new(2), &below)
                .is_empty()
        );
        assert!(t.keeps(tok(1, 1)));
        // The record under the Resolve: settled, the lease may close.
        let good = with_record(batch(2, 2), 7, resolve(7, 2, 2));
        assert_eq!(
            t.settle(CellId::new(2), LeaseEpoch::new(2), &good),
            vec![e()]
        );
        assert!(!t.keeps(tok(1, 1)));
        assert!(t.is_empty());
    }

    /// The winner's own Offer copy (it handed the entity on) and a tombstone settle too; a decision without a holder
    /// watches its witnesses and both ends of a pending pair; a re-decision keeps the old kept leases and age.
    #[test]
    fn copies_tombstones_transit_and_redecisions() {
        let mut t = Unsettled::new();
        let mut d = decision(None, None);
        d.witnesses = vec![CellId::new(4)];
        d.pending = vec![(CellId::new(5), offer(6, 5, 5))];
        t.record(&d, BTreeSet::from([tok(1, 1)]), Tick::new(10));
        let x = t.get(e()).unwrap();
        assert_eq!(x.need, AuthorityEpoch::new(5));
        assert_eq!(
            x.watch,
            BTreeSet::from([CellId::new(4), CellId::new(5), CellId::new(6)])
        );
        // Decided again by a later sweep: the old kept lease stays, the age is the first decision's.
        let mut d2 = decision(
            Some(Winner::Keep {
                cell: CellId::new(4),
            }),
            None,
        );
        d2.was.insert(
            CellId::new(4),
            ReportedState {
                kind: crate::recovery::ReportedKind::Active,
                epoch: AuthorityEpoch::new(6),
                attempt: 0,
            },
        );
        t.record(&d2, BTreeSet::from([tok(3, 2)]), Tick::new(50));
        let x = t.get(e()).unwrap();
        assert_eq!(x.need, AuthorityEpoch::new(6));
        assert_eq!(x.kept, BTreeSet::from([tok(1, 1), tok(3, 2)]));
        assert_eq!(t.age_max(Tick::new(60)), Some(TickSpan::from_ticks(50)));
        // Cell 4's own Offer copy at 6 settles it.
        let mut b = batch(4, 1);
        b.offer_copies = BoundedVec::new(vec![OfferCopy {
            offer: offer(4, 6, 9),
            record: rec(6),
            inbound: InboundLink::Fresh,
            lineage: BoundedVec::empty(),
            commit: None,
        }])
        .unwrap();
        assert_eq!(t.settle(CellId::new(4), LeaseEpoch::new(1), &b), vec![e()]);
        // A tombstone settles; a dead decision removes the entry at once.
        t.record(&d2, BTreeSet::new(), Tick::new(70));
        let mut tb = batch(4, 1);
        tb.tombstones = BoundedVec::new(vec![Tombstone {
            entity: e(),
            authority_epoch: AuthorityEpoch::new(6),
            tick: Tick::new(90),
        }])
        .unwrap();
        assert_eq!(t.settle(CellId::new(4), LeaseEpoch::new(1), &tb), vec![e()]);
        t.record(&d2, BTreeSet::from([tok(1, 1)]), Tick::new(70));
        let mut dead = decision(None, None);
        dead.dead = true;
        t.record(&dead, BTreeSet::from([tok(1, 1)]), Tick::new(80));
        assert!(t.is_empty(), "a tombstone-dead entity keeps nothing");
    }

    /// An entry is decided again only by a sweep that fences a Cell it watches, or when it watches none.
    #[test]
    fn only_entries_whose_watched_cell_is_fenced_are_due() {
        let mut t = Unsettled::new();
        let d = decision(
            Some(Winner::Restore {
                cell: CellId::new(2),
                record: rec(5),
            }),
            Some(7),
        );
        t.record(&d, BTreeSet::from([tok(1, 1)]), Tick::new(10));
        assert!(
            t.due(&BTreeSet::from([CellId::new(3)])).is_empty(),
            "winner live"
        );
        let due = t.due(&BTreeSet::from([CellId::new(2)]));
        assert_eq!(due.get(&e()), Some(&BTreeSet::from([CellId::new(1)])));
        assert_eq!(
            t.kept_leases_of(&due.keys().copied().collect()),
            BTreeSet::from([tok(1, 1)])
        );
        let none = decision(None, None);
        t.record(&none, BTreeSet::from([tok(1, 1)]), Tick::new(20));
        assert_eq!(
            t.due(&BTreeSet::new()).len(),
            1,
            "watching nothing: always due"
        );
    }

    /// `naming` maps each read batch's entities (records and copies, not tombstones) to the fenced lease it was read
    /// for.
    #[test]
    fn naming_maps_entities_to_fenced_leases() {
        let b = with_record(batch(1, 1), 3, InboundLink::Fresh);
        let n = naming(&[(tok(1, 2), b)]);
        assert_eq!(n.get(&e()), Some(&BTreeSet::from([tok(1, 2)])));
    }
}
