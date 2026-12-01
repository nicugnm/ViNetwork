// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reference recovery sweep: one winner per entity from verified evidence (contracts A4, C4-C6; ADR-0003 §D7
//! "Recovery"; ADR-0008 §D4 cold start).
//!
//! The cell manager runs the sweep when it fences Cells (C4: every live worker returns its RTJ entries naming them)
//! and at a cold start (every Cell fenced, evidence only from committed, validated batches). This module is the pure
//! decision function so the cell manager, the simulator and the TLA+ model share one definition.
//!
//! **Evidence** per entity: records and Offer copies in committed batches, live holders (ACTIVE), live sources still
//! OFFERING to a fenced target, live retained Offer copies, and tombstones. Every item is verified evidence (batches
//! passed C6 at write time, Offer copies are signed); a bare report is never evidence (A4).
//!
//! **Pair evidence decides** ("highest epoch wins" is never a rule, A3/C6). Candidate A *supersedes* B when:
//! 1. A's inbound link is B's holder's signed Offer at an epoch ≥ B's, and A is at that epoch + 1 (B's holder gave the
//!    entity away);
//! 2. A's inbound link is a Resolve at A's epoch and B's epoch is lower (the cm already decided);
//! 3. A and B are in the same Cell and A is newer (live state over its batch, a later record over an older copy);
//! 4. a tombstone in Cell X supersedes X's own records and copies at its epoch or below.
//!
//! The unsuperseded holding candidate wins. ADR-0003 §D7's cases fall out: (a) a live holder that received from X
//! supersedes X's entries; (b) X's checkpoint at ≥ *k* + 1 supersedes the source's copy, else the copy restores into
//! X; (c) a live source still OFFERING to X wins unless X's batch proves the Accept; (d)/(e) the same over batches.
//! Several unsuperseded candidates are a **contest** (needs operator attention): the winner is picked by kind
//! (ACTIVE > OFFERING > record > copy) then lowest CellId, and always gets a Resolve.
//!
//! The winner, unless it is a live ACTIVE holder with uncontested evidence, gets `Resolve{epoch = max verified + 2}`.
//!
//! This function trusts its inputs. A4 says a bare report is never evidence, so the cell manager must verify every
//! link a live report carries (Offer signatures against the lease history, Resolves against its own key) before it
//! calls [`sweep`]. Batches were already validated at write time (C6).
//! `vn-cell-manager` (`bus::CmBus`) verifies every LiveReport link before it calls [`sweep`] (contracts A4).

use std::collections::{BTreeMap, BTreeSet};

use vn_types::{
    AuthorityEpoch, BoundedVec, CellId, Decode, DecodeError, Encode, EncodeError, EntityId, Reader,
    Writer,
};

use crate::authority::{Resolve, SignedOffer};
use crate::checkpoint::{CheckpointBatch, InboundLink, Lineage, OfferCopy};
use crate::record::EntityRecord;

/// What a live worker reports for one entity named in its RTJ or held near a fenced Cell (C4).
#[derive(Debug, Clone, PartialEq)]
pub enum LiveState {
    /// The live Cell holds the entity ACTIVE.
    Active {
        /// Its epoch.
        epoch: AuthorityEpoch,
        /// Its inbound link.
        inbound: InboundLink,
        /// Its current record.
        record: EntityRecord,
        /// Its lineage.
        lineage: Lineage,
    },
    /// The live Cell is OFFERING the entity (no Accept yet).
    Offering {
        /// The Offer.
        offer: SignedOffer,
        /// The state at the Offer.
        record: EntityRecord,
        /// The source's inbound link for the offered epoch.
        inbound: InboundLink,
        /// The source's lineage.
        lineage: Lineage,
    },
    /// The live Cell retains an Offer copy whose Offer was accepted.
    AcceptedCopy(OfferCopy),
    /// The live Cell received the entity from the fenced Cell with `offer` and has since passed it on (an incoming
    /// RTJ entry naming X, contracts C4): proof that the entity left X at `offer.header.epoch`.
    Passed {
        /// The fenced Cell's signed Offer naming the reporting Cell.
        offer: SignedOffer,
        /// The lineage at the arrival (ends with `offer`).
        lineage: Lineage,
    },
}

/// One live report.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveReport {
    /// The reporting (live) Cell.
    pub cell: CellId,
    /// The entity.
    pub entity: EntityId,
    /// What it holds.
    pub state: LiveState,
}

impl Encode for LiveState {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            LiveState::Active {
                epoch,
                inbound,
                record,
                lineage,
            } => {
                w.write_u8(0)?;
                epoch.encode(w)?;
                inbound.encode(w)?;
                record.encode(w)?;
                lineage.encode(w)
            }
            LiveState::Offering {
                offer,
                record,
                inbound,
                lineage,
            } => {
                w.write_u8(1)?;
                offer.encode(w)?;
                record.encode(w)?;
                inbound.encode(w)?;
                lineage.encode(w)
            }
            LiveState::AcceptedCopy(c) => {
                w.write_u8(2)?;
                c.encode(w)
            }
            LiveState::Passed { offer, lineage } => {
                w.write_u8(3)?;
                offer.encode(w)?;
                lineage.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for LiveState {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(LiveState::Active {
                epoch: AuthorityEpoch::decode(r)?,
                inbound: InboundLink::decode(r)?,
                record: EntityRecord::decode(r)?,
                lineage: Lineage::decode(r)?,
            }),
            1 => Ok(LiveState::Offering {
                offer: SignedOffer::decode(r)?,
                record: EntityRecord::decode(r)?,
                inbound: InboundLink::decode(r)?,
                lineage: Lineage::decode(r)?,
            }),
            2 => Ok(LiveState::AcceptedCopy(OfferCopy::decode(r)?)),
            3 => Ok(LiveState::Passed {
                offer: SignedOffer::decode(r)?,
                lineage: Lineage::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue { what: "LiveState" }),
        }
    }
}

impl Encode for LiveReport {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.cell.encode(w)?;
        self.entity.encode(w)?;
        self.state.encode(w)
    }
}
impl<'de> Decode<'de> for LiveReport {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            cell: CellId::decode(r)?,
            entity: EntityId::decode(r)?,
            state: LiveState::decode(r)?,
        })
    }
}

impl LiveReport {
    /// Every signed Offer this report relies on (its own Offer, its inbound link and its lineage). A4: the cell
    /// manager verifies each of them before the report counts as evidence ("never a bare report").
    pub fn offers(&self) -> Vec<&SignedOffer> {
        let mut v: Vec<&SignedOffer> = Vec::new();
        let (offer, inbound, lineage) = match &self.state {
            LiveState::Active {
                inbound, lineage, ..
            } => (None, Some(inbound), lineage),
            LiveState::Offering {
                offer,
                inbound,
                lineage,
                ..
            } => (Some(offer), Some(inbound), lineage),
            LiveState::AcceptedCopy(c) => (Some(&c.offer), Some(&c.inbound), &c.lineage),
            LiveState::Passed { offer, lineage } => (Some(offer), None, lineage),
        };
        v.extend(offer);
        if let Some(InboundLink::Offer(o)) = inbound {
            v.push(o);
        }
        v.extend(lineage.iter());
        v
    }
    /// The Resolve this report's inbound link relies on, if any (the cell manager checks its own signature).
    pub fn resolve(&self) -> Option<&Resolve> {
        let inbound = match &self.state {
            LiveState::Active { inbound, .. } | LiveState::Offering { inbound, .. } => inbound,
            LiveState::AcceptedCopy(c) => &c.inbound,
            LiveState::Passed { .. } => return None,
        };
        match inbound {
            InboundLink::Resolve(r) => Some(r),
            _ => None,
        }
    }
}

/// Most `ack_to` Cells of one [`SweepAction::Activate`] `[INVENTED]`.
pub const SWEEP_ACK_TO_MAX: usize = 16;

/// One instruction of a sweep result (A4) for one Cell: the vocabulary the cell manager sends and the cell worker
/// executes (`vn-bus` `SweepResult`, type `0x1010`).
#[derive(Debug, Clone, PartialEq)]
pub enum SweepAction {
    /// Take authority of `record` at the Resolve's epoch and announce it with the Resolve.
    Activate {
        /// The state to restore.
        record: Box<EntityRecord>,
        /// The cm-signed Resolve.
        resolve: Resolve,
        /// Cells whose retained Offer copy this restore used: acknowledge them after the first committed
        /// checkpoint holding the entity (C3), so they release it then and not before.
        ack_to: BoundedVec<CellId, SWEEP_ACK_TO_MAX>,
    },
    /// Drop the entity (another Cell won), if held at an epoch ≤ `upto`. The RTJ is not touched.
    Drop {
        /// The entity.
        entity: EntityId,
        /// The highest verified epoch of the sweep; newer local state is kept.
        upto: AuthorityEpoch,
    },
    /// Release the retained Offer copy of the entity (its fenced target's fate is settled), if at an epoch ≤ `upto`.
    /// Ignored while the Cell still holds the entity OFFERING, so a cell manager sends a `Drop` for the same entity
    /// first.
    ReleaseCopy {
        /// The entity.
        entity: EntityId,
        /// The highest verified epoch of the sweep.
        upto: AuthorityEpoch,
    },
}

impl Encode for SweepAction {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            SweepAction::Activate {
                record,
                resolve,
                ack_to,
            } => {
                w.write_u8(0)?;
                record.encode(w)?;
                resolve.encode(w)?;
                ack_to.encode(w)
            }
            SweepAction::Drop { entity, upto } => {
                w.write_u8(1)?;
                entity.encode(w)?;
                upto.encode(w)
            }
            SweepAction::ReleaseCopy { entity, upto } => {
                w.write_u8(2)?;
                entity.encode(w)?;
                upto.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for SweepAction {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(SweepAction::Activate {
                record: Box::new(EntityRecord::decode(r)?),
                resolve: Resolve::decode(r)?,
                ack_to: BoundedVec::decode(r)?,
            }),
            1 => Ok(SweepAction::Drop {
                entity: EntityId::decode(r)?,
                upto: AuthorityEpoch::decode(r)?,
            }),
            2 => Ok(SweepAction::ReleaseCopy {
                entity: EntityId::decode(r)?,
                upto: AuthorityEpoch::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue {
                what: "SweepAction",
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    // Order = contest preference (lower wins).
    Active = 0,
    Offering = 1,
    Record = 2,
    Copy = 3,
    Tombstone = 4,
    Passed = 5,
}

#[derive(Debug, Clone)]
struct Cand<'a> {
    holder: CellId,
    live: bool,
    kind: Kind,
    epoch: AuthorityEpoch,
    inbound: Option<InboundLink>,
    offer: Option<SignedOffer>,
    record: Option<&'a EntityRecord>,
    lineage: &'a [SignedOffer],
}

/// The sweep's decision for one entity.
#[derive(Debug, Clone, PartialEq)]
pub enum Winner {
    /// A live Cell keeps the entity as it is (no Resolve).
    Keep {
        /// The holder.
        cell: CellId,
    },
    /// A Cell (re)activates the entity from `record` at the Resolve epoch: a fenced Cell's replacement, or a live
    /// source returning from OFFERING or from its retained copy.
    Restore {
        /// The Cell that takes authority.
        cell: CellId,
        /// The state to restore.
        record: EntityRecord,
    },
}

/// The decision for one entity.
#[derive(Debug, Clone, PartialEq)]
pub struct SweepDecision {
    /// The entity.
    pub entity: EntityId,
    /// The winner, or `None` if the entity is dead (an unsuperseded tombstone) or no evidence holds it.
    pub winner: Option<Winner>,
    /// The Resolve epoch (`max verified + 2`) when the winner needs one.
    pub resolve_epoch: Option<AuthorityEpoch>,
    /// Cells that hold or would restore the entity and must drop it.
    pub losers: Vec<CellId>,
    /// More than one unsuperseded candidate: decided by preference, alert the operator (A4).
    pub contested: bool,
    /// The highest verified epoch over all evidence; losers drop only state at or below it.
    pub max_verified: AuthorityEpoch,
    /// Live Cells whose retained Offer copy of the entity (targeting a fenced Cell) is obsolete after this decision
    /// and may be released. Copies whose target is not fenced are never released here: they are the C3 safety net
    /// until that target's checkpoint acknowledges the entity (its death may simply not be detected yet).
    pub release_copies: Vec<CellId>,
    /// When the winner restores from a live Cell's retained Offer copy: that Cell, which the restored Cell must
    /// acknowledge (`ArrivalCheckpointed`) after its first committed checkpoint holding the entity.
    pub copy_source: Option<CellId>,
}

fn supersedes(a: &Cand<'_>, b: &Cand<'_>) -> bool {
    if b.kind == Kind::Passed {
        // Pure evidence: never a holder, nothing to supersede.
        return false;
    }
    // Pair evidence along A's lineage (every link is a signed Offer, checked at write time or by the cm):
    for l in a.lineage.iter().chain(match &a.inbound {
        Some(InboundLink::Offer(o)) => Some(o),
        _ => None,
    }) {
        let src = l.header.source.cell;
        let j = l.header.epoch;
        // (1) B's holder gave the entity away at an epoch ≥ B's: B is history.
        if src == b.holder && j >= b.epoch && a.holder != b.holder {
            return true;
        }
        // (2) B gave it to S at an epoch below j and S gave it on at j: B's copy or Offer is history
        //     (pass-through between S's checkpoints).
        if matches!(b.kind, Kind::Copy | Kind::Offering)
            && b.offer.is_some_and(|bo| bo.header.target.cell == src)
            && b.epoch < j
        {
            return true;
        }
    }
    if matches!(a.kind, Kind::Tombstone) {
        return a.holder == b.holder && b.kind != Kind::Tombstone && b.epoch <= a.epoch;
    }
    if let Some(InboundLink::Resolve(r)) = &a.inbound
        && r.body.epoch == a.epoch
        && b.epoch < a.epoch
    {
        return true;
    }
    if a.holder == b.holder && !std::ptr::eq(a, b) {
        if a.live && !b.live {
            return true;
        }
        if a.live == b.live && matches!(a.kind, Kind::Active | Kind::Record) && a.epoch > b.epoch {
            return true;
        }
    }
    false
}

/// Decides one entity from its candidates. `max_seen` is the cell manager's own highest record for it.
fn decide<'a>(
    entity: EntityId,
    cands: &[Cand<'a>],
    fenced: &BTreeSet<CellId>,
    max_seen: Option<AuthorityEpoch>,
) -> SweepDecision {
    let alive: Vec<&Cand<'a>> = cands
        .iter()
        .filter(|b| {
            !cands
                .iter()
                .any(|a| !std::ptr::eq(a, *b) && supersedes(a, b))
        })
        .collect();
    let max_verified = cands
        .iter()
        .map(|c| c.epoch)
        .chain(max_seen)
        .max()
        .unwrap_or(AuthorityEpoch::ZERO);
    let resolve_epoch = AuthorityEpoch::resolve_after(max_verified).ok();
    // Holding candidates. An accepted live copy whose target is live is history (the target took the entity and
    // reports it), so it never restores; its inbound link still supersedes older evidence above.
    let mut holding: Vec<&Cand<'a>> = alive
        .iter()
        .copied()
        .filter(|c| !matches!(c.kind, Kind::Tombstone | Kind::Passed))
        .filter(|c| !(c.live && c.kind == Kind::Copy && !targets_fenced(c, fenced)))
        .collect();
    holding.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.holder.cmp(&b.holder)));
    let contested = holding.len() > 1;
    let Some(best) = holding.first() else {
        return SweepDecision {
            entity,
            winner: None,
            resolve_epoch: None,
            losers: cands
                .iter()
                .filter(|c| is_loser_kind(c, fenced))
                .map(|c| c.holder)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            contested: false,
            max_verified,
            release_copies: releasable_copies(cands, fenced, None),
            copy_source: None,
        };
    };
    let (winner, needs_resolve) = match best.kind {
        Kind::Active if best.live && !contested => (Winner::Keep { cell: best.holder }, false),
        // A live source OFFERING to a live target: the transfer machine finishes it (Accept or Refused). Rule (c)
        // applies only when the Offer's target is the fenced Cell.
        Kind::Offering if best.live && !targets_fenced(best, fenced) && !contested => {
            (Winner::Keep { cell: best.holder }, false)
        }
        _ => {
            let into = match (best.kind, &best.offer) {
                // A copy restores into its fenced target (rule b), else into its source.
                (Kind::Copy, Some(o)) if fenced.contains(&o.header.target.cell) => {
                    o.header.target.cell
                }
                _ => best.holder,
            };
            match best.record {
                Some(r) => (
                    Winner::Restore {
                        cell: into,
                        record: r.clone(),
                    },
                    true,
                ),
                None => (Winner::Keep { cell: into }, true),
            }
        }
    };
    let winner_cell = match &winner {
        Winner::Keep { cell } | Winner::Restore { cell, .. } => *cell,
    };
    let copy_source =
        (best.kind == Kind::Copy && best.live && best.holder != winner_cell).then_some(best.holder);
    let losers: Vec<CellId> = cands
        .iter()
        .filter(|c| c.holder != winner_cell)
        .filter(|c| is_loser_kind(c, fenced))
        .map(|c| c.holder)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    SweepDecision {
        entity,
        winner: Some(winner),
        resolve_epoch: if needs_resolve { resolve_epoch } else { None },
        losers,
        contested,
        max_verified,
        release_copies: releasable_copies(cands, fenced, copy_source)
            .into_iter()
            .filter(|c| *c != winner_cell)
            .collect(),
        copy_source,
    }
}

/// Live Cells holding an Offer copy (or a live Offer) of the entity that targets a fenced Cell, except `keep`.
fn releasable_copies(
    cands: &[Cand<'_>],
    fenced: &BTreeSet<CellId>,
    keep: Option<CellId>,
) -> Vec<CellId> {
    cands
        .iter()
        .filter(|c| {
            c.live && matches!(c.kind, Kind::Copy | Kind::Offering) && targets_fenced(c, fenced)
        })
        .map(|c| c.holder)
        .filter(|h| Some(*h) != keep)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn targets_fenced(c: &Cand<'_>, fenced: &BTreeSet<CellId>) -> bool {
    c.offer
        .is_some_and(|o| fenced.contains(&o.header.target.cell))
}

/// Candidates whose holder must drop the entity (or release its Offer copy) when it does not win: live holders, live
/// sources and live copy holders, and every fenced Cell (its replacement must not restore it).
fn is_loser_kind(c: &Cand<'_>, fenced: &BTreeSet<CellId>) -> bool {
    if c.kind == Kind::Passed {
        return false;
    }
    matches!(c.kind, Kind::Active | Kind::Offering) || fenced.contains(&c.holder)
}

/// Runs the sweep over the latest committed batches of the `fenced` Cells and the live reports (C4).
///
/// For a cold start pass every Cell as fenced and no live reports. `max_seen` gives the cell manager's own highest
/// recorded epoch per entity. Decisions are returned ascending by EntityId.
pub fn sweep(
    fenced: &BTreeSet<CellId>,
    batches: &[CheckpointBatch],
    live: &[LiveReport],
    max_seen: impl Fn(EntityId) -> Option<AuthorityEpoch>,
) -> Vec<SweepDecision> {
    let mut by_entity: BTreeMap<EntityId, Vec<Cand<'_>>> = BTreeMap::new();
    for b in batches.iter().filter(|b| fenced.contains(&b.cell)) {
        for e in b.entities.iter() {
            by_entity.entry(e.record.id).or_default().push(Cand {
                holder: b.cell,
                live: false,
                kind: Kind::Record,
                epoch: e.record.authority_epoch,
                inbound: Some(e.inbound),
                offer: None,
                record: Some(&e.record),
                lineage: e.lineage.as_slice(),
            });
        }
        for c in b.offer_copies.iter() {
            by_entity.entry(c.record.id).or_default().push(Cand {
                holder: b.cell,
                live: false,
                kind: Kind::Copy,
                epoch: c.record.authority_epoch,
                inbound: Some(c.inbound),
                offer: Some(c.offer),
                record: Some(&c.record),
                lineage: c.lineage.as_slice(),
            });
        }
        for t in b.tombstones.iter() {
            by_entity.entry(t.entity).or_default().push(Cand {
                holder: b.cell,
                live: false,
                kind: Kind::Tombstone,
                epoch: t.authority_epoch,
                inbound: None,
                offer: None,
                record: None,
                lineage: &[],
            });
        }
    }
    for r in live.iter().filter(|r| !fenced.contains(&r.cell)) {
        let c = match &r.state {
            LiveState::Active {
                epoch,
                inbound,
                record,
                lineage,
            } => Cand {
                holder: r.cell,
                live: true,
                kind: Kind::Active,
                epoch: *epoch,
                inbound: Some(*inbound),
                offer: None,
                record: Some(record),
                lineage: lineage.as_slice(),
            },
            LiveState::Offering {
                offer,
                record,
                inbound,
                lineage,
            } => Cand {
                holder: r.cell,
                live: true,
                kind: Kind::Offering,
                epoch: offer.header.epoch,
                inbound: Some(*inbound),
                offer: Some(*offer),
                record: Some(record),
                lineage: lineage.as_slice(),
            },
            LiveState::AcceptedCopy(copy) => Cand {
                holder: r.cell,
                live: true,
                kind: Kind::Copy,
                epoch: copy.offer.header.epoch,
                inbound: Some(copy.inbound),
                offer: Some(copy.offer),
                record: Some(&copy.record),
                lineage: copy.lineage.as_slice(),
            },
            LiveState::Passed { offer, lineage } => Cand {
                holder: r.cell,
                live: true,
                kind: Kind::Passed,
                epoch: offer
                    .header
                    .epoch
                    .pair_successor()
                    .unwrap_or(offer.header.epoch),
                inbound: Some(InboundLink::Offer(*offer)),
                offer: None,
                record: None,
                lineage: lineage.as_slice(),
            },
        };
        by_entity.entry(r.entity).or_default().push(c);
    }
    by_entity
        .into_iter()
        .map(|(e, cands)| decide(e, &cands, fenced, max_seen(e)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{Digest32, OfferHeader, OfferSigner, Signature64};
    use crate::checkpoint::CheckpointEntity;
    use crate::schema::Kinematics;
    use vn_types::{AuthSpaceId, BoundedVec, CellLeaseToken, LeaseEpoch, NodeId, Tick};

    fn ce(record: EntityRecord, inbound: InboundLink) -> CheckpointEntity {
        let lineage = match inbound {
            InboundLink::Offer(o) => BoundedVec::new(vec![o]).unwrap(),
            _ => BoundedVec::empty(),
        };
        CheckpointEntity {
            record,
            inbound,
            lineage,
        }
    }

    struct S;
    impl OfferSigner for S {
        fn node(&self) -> NodeId {
            NodeId::new(1)
        }
        fn sign(&self, _d: &Digest32) -> Signature64 {
            Signature64([0; 64])
        }
    }

    fn e() -> EntityId {
        EntityId::new(7).unwrap()
    }
    fn c(n: u32) -> CellId {
        CellId::new(n)
    }
    fn rec(epoch: u32) -> EntityRecord {
        let mut r = EntityRecord::new(e(), 0, Kinematics::default(), Tick::new(0));
        r.authority_epoch = AuthorityEpoch::new(epoch);
        r
    }
    fn offer(from: u32, k: u32, to: u32) -> SignedOffer {
        OfferHeader {
            entity: e(),
            epoch: AuthorityEpoch::new(k),
            source: CellLeaseToken {
                cell: c(from),
                lease_epoch: LeaseEpoch::new(1),
            },
            target: CellLeaseToken {
                cell: c(to),
                lease_epoch: LeaseEpoch::new(1),
            },
            decision: None,
            attempt: 1,
        }
        .sign(&S)
    }
    fn batch(cell: u32, ents: Vec<CheckpointEntity>, copies: Vec<OfferCopy>) -> CheckpointBatch {
        CheckpointBatch {
            cell: c(cell),
            auth_space: AuthSpaceId::new(1),
            lease_epoch: LeaseEpoch::new(1),
            tick: Tick::new(1),
            writer: NodeId::new(1),
            entities: BoundedVec::new(ents).unwrap(),
            offer_copies: BoundedVec::new(copies).unwrap(),
            tombstones: BoundedVec::empty(),
        }
    }
    fn fenced(cells: &[u32]) -> BTreeSet<CellId> {
        cells.iter().map(|n| c(*n)).collect()
    }

    #[test]
    fn rule_a_live_holder_keeps() {
        // e left X (1) for live Y (2); X's batch still has e at k = 3.
        let b = batch(1, vec![ce(rec(3), InboundLink::Fresh)], vec![]);
        let live = [LiveReport {
            cell: c(2),
            entity: e(),
            state: LiveState::Active {
                epoch: AuthorityEpoch::new(4),
                inbound: InboundLink::Offer(offer(1, 3, 2)),
                record: rec(4),
                lineage: BoundedVec::new(vec![offer(1, 3, 2)]).unwrap(),
            },
        }];
        let d = &sweep(&fenced(&[1]), &[b], &live, |_| None)[0];
        assert_eq!(d.winner, Some(Winner::Keep { cell: c(2) }));
        assert_eq!(d.resolve_epoch, None);
        assert_eq!(d.losers, vec![c(1)]);
        assert!(!d.contested);
    }

    #[test]
    fn rule_b_restore_from_checkpoint_or_copy() {
        // e came to X (1) from live Y (2): X's batch has it at k + 1 → restore from X's checkpoint.
        let copy = OfferCopy {
            offer: offer(2, 3, 1),
            record: rec(3),
            inbound: InboundLink::Fresh,
            lineage: BoundedVec::empty(),
            commit: None,
        };
        let live = [LiveReport {
            cell: c(2),
            entity: e(),
            state: LiveState::AcceptedCopy(copy.clone()),
        }];
        let b = batch(
            1,
            vec![ce(rec(4), InboundLink::Offer(offer(2, 3, 1)))],
            vec![],
        );
        let d = &sweep(&fenced(&[1]), &[b], &live, |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(1),
                record: rec(4)
            })
        );
        assert_eq!(d.resolve_epoch, Some(AuthorityEpoch::new(6)));
        assert_eq!(d.release_copies, vec![c(2)], "Y releases its Offer copy");
        assert!(d.losers.is_empty());
        // X's batch predates the arrival: restore into X from Y's copy.
        let b = batch(1, vec![], vec![]);
        let d = &sweep(&fenced(&[1]), &[b], &live, |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(1),
                record: rec(3)
            })
        );
        assert_eq!(d.resolve_epoch, Some(AuthorityEpoch::new(5)));
    }

    #[test]
    fn rule_c_live_offering_source_wins_without_accept_evidence() {
        let live = [LiveReport {
            cell: c(2),
            entity: e(),
            state: LiveState::Offering {
                offer: offer(2, 3, 1),
                record: rec(3),
                inbound: InboundLink::Fresh,
                lineage: BoundedVec::empty(),
            },
        }];
        let d = &sweep(&fenced(&[1]), &[batch(1, vec![], vec![])], &live, |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(2),
                record: rec(3)
            })
        );
        assert_eq!(d.resolve_epoch, Some(AuthorityEpoch::new(5)));
        // But if X's committed batch proves the Accept, X wins and the source drops.
        let b = batch(
            1,
            vec![ce(rec(4), InboundLink::Offer(offer(2, 3, 1)))],
            vec![],
        );
        let d = &sweep(&fenced(&[1]), &[b], &live, |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(1),
                record: rec(4)
            })
        );
        assert_eq!(d.losers, vec![c(2)]);
    }

    #[test]
    fn cold_start_pair_evidence_beats_stale_records() {
        // Whole-world crash: X (1) has e at 3 as a record, Y (2) has it at 4 linked to X's Offer at 3.
        let bx = batch(1, vec![ce(rec(3), InboundLink::Fresh)], vec![]);
        let by = batch(
            2,
            vec![ce(rec(4), InboundLink::Offer(offer(1, 3, 2)))],
            vec![],
        );
        let d = &sweep(&fenced(&[1, 2]), &[bx.clone(), by], &[], |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(2),
                record: rec(4)
            })
        );
        assert!(!d.contested);
        // A copy in X's batch (target Y fenced, Y's batch predates the arrival) restores into Y.
        let bx2 = batch(
            1,
            vec![],
            vec![OfferCopy {
                offer: offer(1, 3, 2),
                record: rec(3),
                inbound: InboundLink::Fresh,
                lineage: BoundedVec::empty(),
                commit: None,
            }],
        );
        let d = &sweep(
            &fenced(&[1, 2]),
            &[bx2, batch(2, vec![], vec![])],
            &[],
            |_| None,
        )[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(2),
                record: rec(3)
            })
        );
        // Two unlinked records at different epochs are a contest, never "highest epoch wins" silently.
        let bz = batch(3, vec![ce(rec(9), InboundLink::Fresh)], vec![]);
        let d = &sweep(&fenced(&[1, 3]), &[bx, bz], &[], |_| None)[0];
        assert!(d.contested);
        assert_eq!(d.resolve_epoch, Some(AuthorityEpoch::new(11)));
    }

    #[test]
    fn pass_through_chain_is_not_restored_from_a_stale_copy() {
        // Y (2) gave e to X (1) at k = 5 and still holds the accepted copy; X passed it to live Z (3) at 6 before
        // its own checkpoint, then died. Z reports the incoming entry naming X: e left X, nothing is restored.
        let live = [
            LiveReport {
                cell: c(2),
                entity: e(),
                state: LiveState::AcceptedCopy(OfferCopy {
                    offer: offer(2, 5, 1),
                    record: rec(5),
                    inbound: InboundLink::Fresh,
                    lineage: BoundedVec::empty(),
                    commit: None,
                }),
            },
            LiveReport {
                cell: c(3),
                entity: e(),
                state: LiveState::Passed {
                    offer: offer(1, 6, 3),
                    lineage: BoundedVec::new(vec![offer(1, 6, 3)]).unwrap(),
                },
            },
        ];
        let d = &sweep(&fenced(&[1]), &[batch(1, vec![], vec![])], &live, |_| None)[0];
        assert_eq!(d.winner, None, "{d:?}");
        assert_eq!(d.release_copies, vec![c(2)], "Y releases its stale copy");
        assert!(!d.losers.contains(&c(3)));
    }

    #[test]
    fn copies_to_unfenced_targets_are_kept() {
        // X (1) fenced; Y (2) received from X and passed to Z (3), which is dead but not yet fenced. Y's copy to Z
        // is the only evidence left for Z's later sweep: it must not be released.
        let live = [LiveReport {
            cell: c(2),
            entity: e(),
            state: LiveState::AcceptedCopy(OfferCopy {
                offer: offer(2, 2, 3),
                record: rec(2),
                inbound: InboundLink::Offer(offer(1, 1, 2)),
                lineage: BoundedVec::new(vec![offer(1, 1, 2)]).unwrap(),
                commit: None,
            }),
        }];
        let b = batch(1, vec![ce(rec(1), InboundLink::Fresh)], vec![]);
        let d = &sweep(&fenced(&[1]), &[b], &live, |_| None)[0];
        assert_eq!(d.winner, None);
        assert!(d.release_copies.is_empty(), "{d:?}");
        // Later Z is fenced (its batch predates the arrival): Y's copy restores into Z, and Z must acknowledge Y.
        let d = &sweep(&fenced(&[3]), &[batch(3, vec![], vec![])], &live, |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(3),
                record: rec(2)
            })
        );
        assert_eq!(d.copy_source, Some(c(2)));
        assert!(d.release_copies.is_empty());
    }

    #[test]
    fn multi_hop_pass_through_dead_cells_is_seen_through_lineage() {
        // Y (19) gave e to A (14) at 4; A passed it to B (13) at 5; B passed it to live Z (10) at 6. A and B died
        // together (one worker) before checkpointing e. Z's lineage links Y's copy to the living holder downstream.
        let lineage =
            BoundedVec::new(vec![offer(19, 4, 14), offer(14, 5, 13), offer(13, 6, 10)]).unwrap();
        let live = [
            LiveReport {
                cell: c(19),
                entity: e(),
                state: LiveState::AcceptedCopy(OfferCopy {
                    offer: offer(19, 4, 14),
                    record: rec(4),
                    inbound: InboundLink::Fresh,
                    lineage: BoundedVec::empty(),
                    commit: None,
                }),
            },
            LiveReport {
                cell: c(10),
                entity: e(),
                state: LiveState::Passed {
                    offer: offer(13, 6, 10),
                    lineage,
                },
            },
        ];
        let batches = [batch(13, vec![], vec![]), batch(14, vec![], vec![])];
        let d = &sweep(&fenced(&[13, 14]), &batches, &live, |_| None)[0];
        assert_eq!(
            d.winner, None,
            "nothing to restore: e lives downstream of the dead pair"
        );
        assert_eq!(d.release_copies, vec![c(19)]);
    }

    #[test]
    fn tombstone_kills_only_its_own_cell_records() {
        let mut b = batch(1, vec![], vec![]);
        b.tombstones = BoundedVec::new(vec![crate::checkpoint::Tombstone {
            entity: e(),
            authority_epoch: AuthorityEpoch::new(3),
            tick: Tick::new(1),
        }])
        .unwrap();
        let d = &sweep(&fenced(&[1]), &[b], &[], |_| None)[0];
        assert_eq!(d.winner, None);
    }
}
