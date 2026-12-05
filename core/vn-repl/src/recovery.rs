// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reference recovery sweep: one winner per entity from verified evidence (contracts A4, C4-C6; ADR-0003 §D7
//! "Recovery" revisions 4.2 and 4.3; ADR-0008 §D4 cold start).
//!
//! The cell manager runs the sweep when it fences Cells (C4: every live worker returns its RTJ entries naming them)
//! and at a cold start (every Cell fenced, evidence only from committed, validated batches). This module is the pure
//! decision function so the cell manager, the simulator and the TLA+ model share one definition.
//!
//! **Evidence** per entity: records and Offer copies in committed batches, live holders (ACTIVE), live arrivals
//! (ARRIVING), live sources still OFFERING, live retained Offer copies, "passed on" reports carrying the Commit of
//! the link they show, and tombstones. Every item is verified evidence (batches passed C6 at write time, the cell
//! manager verifies every live report before calling [`sweep`]); a bare report is never evidence (A4).
//!
//! **Uncommitted arrivals** (rev 4.2 §3.9 item 2, rev 4.3 §9.3): a candidate whose proof is an Offer without the
//! source's Commit (a live ARRIVING Cell, or a batch record written while ARRIVING) counts as evidence only if one
//! end of the transfer is fenced **and** the source's own evidence shows exactly that Offer outstanding: (source
//! fenced, its batch has that Offer copy) or (arrival in a fenced Cell's batch, the live source reports OFFERING it).
//! With both ends live it is **pending**: neither candidate nor loser; the cell manager's relay settles it. Otherwise
//! it is no evidence, and a live arrival is discarded. The absence of evidence never counts for an arrival.
//!
//! **Pair evidence decides** ("highest epoch wins" is never a rule, A3/C6). Candidate A *supersedes* B when:
//! 1. A's proof or lineage holds a link from B's holder at an epoch ≥ B's, and A is at that epoch + 1 (B's holder
//!    gave the entity away) — counted only if the link is committed, or B is that source's Offer copy or OFFERING
//!    state (H6-7: an uncommitted Offer is no evidence against its source's own record or ACTIVE state);
//! 2. A's inbound link is a Resolve at A's epoch and B's epoch is lower (the cm already decided);
//! 3. A and B are in the same Cell and A is newer (live state over its batch, a later record over an older copy);
//! 4. a tombstone in Cell X supersedes X's own records and copies at its epoch or below;
//! 5. a source's record or ACTIVE state at *k* supersedes a candidate at *k* + 1 whose proof is that source's
//!    uncommitted Offer at *k* (H6-7).
//!
//! The unsuperseded holding candidate wins. Several are a **contest** (needs operator attention), decided by kind —
//! ACTIVE with a complete proof, ARRIVING, OFFERING, record, copy (rev 4.3 §9.2 item 6) — then evidence at or above
//! the cell manager's own latest record for the entity first, then the lowest CellId; the winner always gets a
//! Resolve. Every winner gets `Resolve{epoch = max verified + 2}` except an uncontested live ACTIVE holder whose
//! proof is alive (it names no fenced lease) and a live source OFFERING to a live target (the transfer machine
//! finishes that one).
//!
//! Every action carries `was`, the state the receiving Cell reported (compare-and-set, rev 4.2 §3.9 item 7).
//!
//! This function trusts its inputs: the cell manager verifies every Offer signature, Commit and Resolve a live report
//! carries (`LiveReport::offers`, `LiveReport::commits`, `LiveReport::resolve`) before it calls [`sweep`].

use std::collections::{BTreeMap, BTreeSet, HashSet};

use vn_types::{
    AuthorityEpoch, BoundedVec, CellId, Decode, DecodeError, Encode, EncodeError, EntityId, NodeId,
    Reader, Writer,
};

use crate::authority::{CommittedLink, OfferHeader, Resolve, SignedOffer};
use crate::checkpoint::{CheckpointBatch, InboundLink, Lineage, OfferCopy};
use crate::record::EntityRecord;

/// What a live worker reports for one entity named in its RTJ or held near a fenced Cell (C4).
#[derive(Debug, Clone, PartialEq)]
pub enum LiveState {
    /// The live Cell holds the entity ACTIVE.
    Active {
        /// Its epoch.
        epoch: AuthorityEpoch,
        /// Its proof (committed link, Resolve or fresh; an uncommitted Offer only for a Cell that never held the
        /// Commit, which the sweep treats like an arrival).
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
        /// The source's proof for the offered epoch.
        inbound: InboundLink,
        /// The source's lineage.
        lineage: Lineage,
    },
    /// The live Cell retains an Offer copy whose Offer was accepted (with its Commit).
    AcceptedCopy(OfferCopy),
    /// The live Cell received the entity with the committed `link` from the fenced Cell and has passed it on since (an
    /// incoming RTJ entry naming X whose Commit the Cell held, contracts C4; rev 4.3 §9.2 item 10): proof that the
    /// entity left X at `link.header.epoch`.
    Passed {
        /// The fenced Cell's committed link naming the reporting Cell.
        link: CommittedLink,
        /// The lineage at the arrival (ends with the link's Offer).
        lineage: Lineage,
    },
    /// The live Cell accepted `offer` and has not received its Commit (ARRIVING, rev 4.3 §9.3): reported, never
    /// promoted; the sweep answers it with `Activate` (Resolve) or `Discard`.
    Arriving {
        /// The source's signed Offer.
        offer: SignedOffer,
        /// The arriving state (at *k* + 1).
        record: EntityRecord,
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
            LiveState::Passed { link, lineage } => {
                w.write_u8(3)?;
                link.encode(w)?;
                lineage.encode(w)
            }
            LiveState::Arriving {
                offer,
                record,
                lineage,
            } => {
                w.write_u8(4)?;
                offer.encode(w)?;
                record.encode(w)?;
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
                link: CommittedLink::decode(r)?,
                lineage: Lineage::decode(r)?,
            }),
            4 => Ok(LiveState::Arriving {
                offer: SignedOffer::decode(r)?,
                record: EntityRecord::decode(r)?,
                lineage: Lineage::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue { what: "LiveState" }),
        }
    }
}

impl LiveState {
    /// The entity state this report shows, as the `was` of a compare-and-set action (rev 4.2 §3.9 item 7): an
    /// Offer copy or a "passed on" entry holds nothing (`Absent`).
    pub fn reported(&self) -> ReportedState {
        match self {
            LiveState::Active { epoch, .. } => ReportedState {
                kind: ReportedKind::Active,
                epoch: *epoch,
                attempt: 0,
            },
            LiveState::Offering { offer, .. } => ReportedState {
                kind: ReportedKind::Offering,
                epoch: offer.header.epoch,
                attempt: offer.header.attempt,
            },
            LiveState::Arriving { record, offer, .. } => ReportedState {
                kind: ReportedKind::Arriving,
                epoch: record.authority_epoch,
                attempt: offer.header.attempt,
            },
            LiveState::AcceptedCopy(_) | LiveState::Passed { .. } => ReportedState::ABSENT,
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
    /// Every signed Offer this report relies on (its own Offer, an uncommitted inbound link and its lineage). A4: the
    /// cell manager verifies each of them before the report counts as evidence ("never a bare report").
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
            LiveState::Passed { lineage, .. } => (None, None, lineage),
            LiveState::Arriving { offer, lineage, .. } => (Some(offer), None, lineage),
        };
        v.extend(offer);
        if let Some(InboundLink::Offer(o)) = inbound {
            v.push(o);
        }
        v.extend(lineage.iter());
        v
    }
    /// Every committed link this report relies on (a committed proof, the link of a "passed on" report, the Commit an
    /// accepted copy carries). The cell manager verifies each Commit signature against its lease history.
    pub fn commits(&self) -> Vec<CommittedLink> {
        let mut v = Vec::new();
        let inbound = match &self.state {
            LiveState::Active { inbound, .. } | LiveState::Offering { inbound, .. } => {
                Some(inbound)
            }
            LiveState::AcceptedCopy(c) => {
                if let Some(commit) = c.commit {
                    v.push(CommittedLink {
                        header: c.offer.header,
                        signer: c.offer.signer,
                        commit,
                    });
                }
                Some(&c.inbound)
            }
            LiveState::Passed { link, .. } => {
                v.push(*link);
                None
            }
            LiveState::Arriving { .. } => None,
        };
        if let Some(InboundLink::Committed(l)) = inbound {
            v.push(*l);
        }
        v
    }
    /// The Resolve this report's proof relies on, if any (the cell manager checks its own signature).
    pub fn resolve(&self) -> Option<&Resolve> {
        let inbound = match &self.state {
            LiveState::Active { inbound, .. } | LiveState::Offering { inbound, .. } => inbound,
            LiveState::AcceptedCopy(c) => &c.inbound,
            LiveState::Passed { .. } | LiveState::Arriving { .. } => return None,
        };
        match inbound {
            InboundLink::Resolve(r) => Some(r),
            _ => None,
        }
    }
}

/// The kind of a [`ReportedState`] (wire `kind u8`, N-A4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ReportedKind {
    /// The Cell holds nothing for the entity (a fenced Cell's replacement, a copy holder).
    #[default]
    Absent = 0,
    /// ARRIVING at `epoch` (*k* + 1) for attempt `attempt`.
    Arriving = 1,
    /// ACTIVE at `epoch`.
    Active = 2,
    /// OFFERING at `epoch` (*k*) with attempt `attempt`.
    Offering = 3,
}

/// The state a Cell reported for an entity, carried by every sweep action as its compare-and-set condition (rev 4.2
/// §3.9 item 7; N-A4 `ReportedState = kind u8 ‖ epoch u32 ‖ attempt u32`): the Cell applies the action only if its
/// state for the entity still equals it, else it returns its current report in `SweepAck.nacks`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ReportedState {
    /// The kind.
    pub kind: ReportedKind,
    /// The epoch (0 for `Absent`).
    pub epoch: AuthorityEpoch,
    /// The attempt (0 for `Absent` and `Active`).
    pub attempt: u32,
}

impl ReportedState {
    /// Nothing held.
    pub const ABSENT: ReportedState = ReportedState {
        kind: ReportedKind::Absent,
        epoch: AuthorityEpoch::ZERO,
        attempt: 0,
    };
}

impl Encode for ReportedState {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u8(self.kind as u8)?;
        self.epoch.encode(w)?;
        w.write_u32(self.attempt)
    }
}
impl<'de> Decode<'de> for ReportedState {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let kind = match r.read_u8()? {
            0 => ReportedKind::Absent,
            1 => ReportedKind::Arriving,
            2 => ReportedKind::Active,
            3 => ReportedKind::Offering,
            _ => {
                return Err(DecodeError::InvalidValue {
                    what: "ReportedState",
                });
            }
        };
        Ok(Self {
            kind,
            epoch: AuthorityEpoch::decode(r)?,
            attempt: r.read_u32()?,
        })
    }
}

/// Most `ack_to` Cells of one [`SweepAction::Activate`] `[INVENTED]`.
pub const SWEEP_ACK_TO_MAX: usize = 16;

/// One instruction of a sweep result (A4) for one Cell: the vocabulary the cell manager sends and the cell worker
/// executes (`vn-bus` `SweepResult`, type `0x1010`). Every action is compare-and-set on `was`.
#[derive(Debug, Clone, PartialEq)]
pub enum SweepAction {
    /// Take authority of the entity at the Resolve's epoch and announce it with the Resolve. A Cell that holds the
    /// entity as `was` (a live winner: ACTIVE with a dead proof, ARRIVING, or OFFERING) keeps its own newer state and
    /// only switches its proof; a Cell that holds nothing (`was` = `Absent`, a fenced Cell's replacement) restores
    /// `record`.
    Activate {
        /// The state to restore.
        record: Box<EntityRecord>,
        /// The cm-signed Resolve.
        resolve: Resolve,
        /// Cells whose retained Offer copy this restore used: acknowledge them after the first committed
        /// checkpoint holding the entity (C3), so they release it then and not before.
        ack_to: BoundedVec<CellId, SWEEP_ACK_TO_MAX>,
        /// The state the Cell reported.
        was: ReportedState,
    },
    /// Drop the entity (another Cell won), if held at an epoch ≤ `upto`. Forgets its incoming RTJ entry (rev 4.3
    /// §9.2 item 9).
    Drop {
        /// The entity.
        entity: EntityId,
        /// The highest verified epoch of the sweep; newer local state is kept.
        upto: AuthorityEpoch,
        /// The Cell was OFFERING: it sends `Cancelled` to that Offer's target.
        cancel: bool,
        /// The state the Cell reported.
        was: ReportedState,
    },
    /// Release the retained Offer copy of the entity (its fenced target's fate is settled), if at an epoch ≤ `upto`.
    /// Ignored while the Cell still holds the entity OFFERING, so a cell manager sends a `Drop` for the same entity
    /// first.
    ReleaseCopy {
        /// The entity.
        entity: EntityId,
        /// The highest verified epoch of the sweep.
        upto: AuthorityEpoch,
        /// The state the Cell reported.
        was: ReportedState,
    },
    /// Discard an ARRIVING entity (no tombstone; rev 4.2 §2.1, rev 4.3 §9.3): its arrival lost or was no evidence.
    Discard {
        /// The entity.
        entity: EntityId,
        /// The arrival's attempt.
        attempt: u32,
        /// The state the Cell reported.
        was: ReportedState,
    },
}

impl SweepAction {
    /// The entity the action is about.
    pub fn entity(&self) -> EntityId {
        match self {
            SweepAction::Activate { record, .. } => record.id,
            SweepAction::Drop { entity, .. }
            | SweepAction::ReleaseCopy { entity, .. }
            | SweepAction::Discard { entity, .. } => *entity,
        }
    }
    /// The compare-and-set condition.
    pub fn was(&self) -> ReportedState {
        match self {
            SweepAction::Activate { was, .. }
            | SweepAction::Drop { was, .. }
            | SweepAction::ReleaseCopy { was, .. }
            | SweepAction::Discard { was, .. } => *was,
        }
    }
}

impl Encode for SweepAction {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            SweepAction::Activate {
                record,
                resolve,
                ack_to,
                was,
            } => {
                w.write_u8(0)?;
                record.encode(w)?;
                resolve.encode(w)?;
                ack_to.encode(w)?;
                was.encode(w)
            }
            SweepAction::Drop {
                entity,
                upto,
                cancel,
                was,
            } => {
                w.write_u8(1)?;
                entity.encode(w)?;
                upto.encode(w)?;
                w.write_u8(u8::from(*cancel))?;
                was.encode(w)
            }
            SweepAction::ReleaseCopy { entity, upto, was } => {
                w.write_u8(2)?;
                entity.encode(w)?;
                upto.encode(w)?;
                was.encode(w)
            }
            SweepAction::Discard {
                entity,
                attempt,
                was,
            } => {
                w.write_u8(3)?;
                entity.encode(w)?;
                w.write_u32(*attempt)?;
                was.encode(w)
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
                was: ReportedState::decode(r)?,
            }),
            1 => Ok(SweepAction::Drop {
                entity: EntityId::decode(r)?,
                upto: AuthorityEpoch::decode(r)?,
                cancel: r.read_bool()?,
                was: ReportedState::decode(r)?,
            }),
            2 => Ok(SweepAction::ReleaseCopy {
                entity: EntityId::decode(r)?,
                upto: AuthorityEpoch::decode(r)?,
                was: ReportedState::decode(r)?,
            }),
            3 => Ok(SweepAction::Discard {
                entity: EntityId::decode(r)?,
                attempt: r.read_u32()?,
                was: ReportedState::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue {
                what: "SweepAction",
            }),
        }
    }
}

/// One transfer, as a Commit names it: the Offer header and its signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct LinkKey {
    header: OfferHeader,
    signer: NodeId,
}

impl LinkKey {
    fn of(o: &SignedOffer) -> Self {
        Self {
            header: o.header,
            signer: o.signer,
        }
    }
    fn of_link(l: &CommittedLink) -> Self {
        Self {
            header: l.header,
            signer: l.signer,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    // Order = contest preference (lower wins; rev 4.3 §9.2 item 6).
    Active = 0,
    Arriving = 1,
    Offering = 2,
    Record = 3,
    Copy = 4,
    Tombstone = 5,
    Passed = 6,
}

#[derive(Debug, Clone)]
struct Cand<'a> {
    holder: CellId,
    live: bool,
    kind: Kind,
    epoch: AuthorityEpoch,
    inbound: Option<InboundLink>,
    /// The Cell's own outgoing Offer (OFFERING, copies).
    offer: Option<SignedOffer>,
    record: Option<&'a EntityRecord>,
    lineage: &'a [SignedOffer],
    /// What a live Cell reported (the compare-and-set condition of its action).
    was: ReportedState,
    /// An Offer copy that carries the source's Commit.
    copy_committed: bool,
    /// Evidence from a batch kept by an earlier, unsettled decision (rev 4.3 §9.2 item 5), not from this sweep's own
    /// fenced Cells: losing it is expected (item 6, no operator alert).
    kept: bool,
}

impl Cand<'_> {
    /// The uncommitted Offer this candidate's proof is (an arrival without the source's Commit), if any.
    fn uncommitted(&self, committed: &HashSet<LinkKey>) -> Option<SignedOffer> {
        if !matches!(self.kind, Kind::Active | Kind::Arriving | Kind::Record) {
            return None;
        }
        match self.inbound {
            Some(InboundLink::Offer(o)) if !committed.contains(&LinkKey::of(&o)) => Some(o),
            _ => None,
        }
    }
}

/// The sweep's decision for one entity.
#[derive(Debug, Clone, PartialEq)]
pub enum Winner {
    /// A live Cell keeps the entity as it is (no Resolve).
    Keep {
        /// The holder.
        cell: CellId,
    },
    /// A Cell (re)activates the entity under a Resolve: a fenced Cell's replacement restores `record`; a live winner
    /// (ACTIVE with a dead proof, ARRIVING, OFFERING, or a live source returning from its retained copy) re-certifies
    /// the state it holds (`record` is its reported state, used only if it no longer holds the entity as reported).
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
    /// Cells that hold or would restore the entity and must drop it (`Drop`).
    pub losers: Vec<CellId>,
    /// Live Cells whose arrival of the entity lost or was no evidence: `Discard` (rev 4.3 §9.3).
    pub discards: Vec<CellId>,
    /// Uncommitted arrivals with both ends live (rev 4.2 §3.9 items 2-3): `(arriving Cell, the Offer)`, neither
    /// candidate nor loser; the cell manager relays.
    pub pending: Vec<(CellId, SignedOffer)>,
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
    /// What each live Cell reported for the entity (the `was` of its action; absent = [`ReportedState::ABSENT`]).
    pub was: BTreeMap<CellId, ReportedState>,
    /// The entity is dead: an unsuperseded tombstone decided it (rev 4.3 §9.2 item 2: no unsettled entry).
    pub dead: bool,
    /// Live Cells whose evidence superseded the batches without holding the entity: they reported it passed on or
    /// as an accepted Offer copy (rev 4.3 §9.2 item 2, the `watch` of a decision without a holder).
    pub witnesses: Vec<CellId>,
    /// A contest that needs operator attention (A4): `contested` and some loser is not a batch kept by an earlier
    /// unsettled decision (rev 4.3 §9.2 item 6: a contest against kept batches only is expected).
    pub alert: bool,
}

impl SweepDecision {
    /// The `was` of an action for `cell`.
    pub fn was_of(&self, cell: CellId) -> ReportedState {
        self.was
            .get(&cell)
            .copied()
            .unwrap_or(ReportedState::ABSENT)
    }
    /// The decision's `Drop`, `Discard` and `ReleaseCopy` actions per Cell (the `Activate` needs the cell manager's
    /// Resolve and is built by the caller with [`SweepDecision::was_of`]).
    pub fn plain_actions(&self) -> Vec<(CellId, SweepAction)> {
        let mut out = Vec::new();
        for l in &self.losers {
            let was = self.was_of(*l);
            out.push((
                *l,
                SweepAction::Drop {
                    entity: self.entity,
                    upto: self.max_verified,
                    cancel: was.kind == ReportedKind::Offering,
                    was,
                },
            ));
        }
        for d in &self.discards {
            let was = self.was_of(*d);
            out.push((
                *d,
                SweepAction::Discard {
                    entity: self.entity,
                    attempt: was.attempt,
                    was,
                },
            ));
        }
        for r in &self.release_copies {
            out.push((
                *r,
                SweepAction::ReleaseCopy {
                    entity: self.entity,
                    upto: self.max_verified,
                    was: self.was_of(*r),
                },
            ));
        }
        out
    }
}

/// True if a transfer link's source cell is fenced for this decision (its lease's signatures are dead).
fn names_fenced(inbound: Option<&InboundLink>, fenced: &BTreeSet<CellId>) -> bool {
    inbound
        .and_then(InboundLink::offer_header)
        .is_some_and(|h| fenced.contains(&h.source.cell))
}

fn supersedes(a: &Cand<'_>, b: &Cand<'_>, committed: &HashSet<LinkKey>) -> bool {
    if b.kind == Kind::Passed {
        // Pure evidence: never a holder, nothing to supersede.
        return false;
    }
    // Pair evidence along A's lineage and proof (every element verified at write time or by the cm). A lineage
    // element before the last was committed when its target handed the entity on; the last one is A's own proof,
    // committed only if A holds the Commit or other evidence carries it.
    let own = a.inbound.as_ref().and_then(InboundLink::offer_header);
    let lineage_links = a.lineage.iter().map(|l| (l.header, LinkKey::of(l)));
    let proof_link = match &a.inbound {
        Some(InboundLink::Offer(o)) => Some((o.header, LinkKey::of(o))),
        Some(InboundLink::Committed(l)) => Some((l.header, LinkKey::of_link(l))),
        _ => None,
    };
    for (h, key) in lineage_links.chain(proof_link) {
        let is_proof = own.is_some_and(|p| *p == h);
        let link_committed = !is_proof
            || matches!(a.inbound, Some(InboundLink::Committed(_)))
            || committed.contains(&key);
        let src = h.source.cell;
        let j = h.epoch;
        // (1) B's holder gave the entity away at an epoch ≥ B's: B is history. H6-7: an uncommitted link counts
        //     only against that source's own Offer copy or OFFERING state.
        if src == b.holder
            && j >= b.epoch
            && a.holder != b.holder
            && (link_committed || matches!(b.kind, Kind::Copy | Kind::Offering))
        {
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
    // (5) H6-7: the source's own record or ACTIVE state at k beats an arrival at k + 1 on its uncommitted Offer.
    if matches!(a.kind, Kind::Active | Kind::Record)
        && let Some(o) = b.uncommitted(committed)
        && o.header.source.cell == a.holder
        && o.header.epoch == a.epoch
        && a.holder != b.holder
    {
        return true;
    }
    if a.holder == b.holder && !std::ptr::eq(a, b) {
        if a.live && !b.live {
            return true;
        }
        if a.live == b.live
            && matches!(a.kind, Kind::Active | Kind::Arriving | Kind::Record)
            && a.epoch > b.epoch
        {
            return true;
        }
    }
    false
}

/// What the validity rule (rev 4.2 §3.9 item 2) makes of an uncommitted arrival.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Validity {
    Valid,
    Pending,
    Invalid,
}

fn validity(
    c: &Cand<'_>,
    o: &SignedOffer,
    cands: &[Cand<'_>],
    fenced: &BTreeSet<CellId>,
) -> Validity {
    let src = o.header.source.cell;
    let src_fenced = fenced.contains(&src);
    let arrival_fenced = !c.live;
    if c.live && !src_fenced {
        return Validity::Pending;
    }
    // (source fenced, its batch has exactly that Offer copy)
    let copy_shows = cands
        .iter()
        .any(|b| b.holder == src && !b.live && b.kind == Kind::Copy && b.offer == Some(*o));
    // (arrival in a fenced Cell's batch, the live source reports OFFERING exactly that Offer)
    let offering_shows = cands
        .iter()
        .any(|b| b.holder == src && b.live && b.kind == Kind::Offering && b.offer == Some(*o));
    if (src_fenced && copy_shows) || (arrival_fenced && offering_shows) {
        Validity::Valid
    } else {
        Validity::Invalid
    }
}

/// Decides one entity from its candidates. `max_seen` is the cell manager's own highest record for it.
fn decide<'a>(
    entity: EntityId,
    all: &[Cand<'a>],
    fenced: &BTreeSet<CellId>,
    max_seen: Option<AuthorityEpoch>,
) -> SweepDecision {
    // Commits any evidence carries (a committed proof, a copy with its Commit, a "passed on" link).
    let committed: HashSet<LinkKey> = all
        .iter()
        .filter_map(|c| match &c.inbound {
            Some(InboundLink::Committed(l)) => Some(LinkKey::of_link(l)),
            _ => None,
        })
        .chain(
            all.iter()
                .filter(|c| c.kind == Kind::Copy && c.copy_committed)
                .filter_map(|c| c.offer.as_ref().map(LinkKey::of)),
        )
        .collect();
    let was: BTreeMap<CellId, ReportedState> = all
        .iter()
        .filter(|c| c.live && c.was.kind != ReportedKind::Absent)
        .map(|c| (c.holder, c.was))
        .collect();
    // The validity rule for uncommitted arrivals.
    let mut pending = Vec::new();
    let mut invalid_live = BTreeSet::new();
    let cands: Vec<Cand<'a>> = all
        .iter()
        .filter(|c| match c.uncommitted(&committed) {
            None => true,
            Some(o) => match validity(c, &o, all, fenced) {
                Validity::Valid => true,
                Validity::Pending => {
                    pending.push((c.holder, o));
                    false
                }
                Validity::Invalid => {
                    if c.live {
                        invalid_live.insert(c.holder);
                    }
                    false
                }
            },
        })
        .cloned()
        .collect();
    let pending_cells: BTreeSet<CellId> = pending.iter().map(|(c, _)| *c).collect();
    let alive: Vec<&Cand<'a>> = cands
        .iter()
        .filter(|b| {
            !cands
                .iter()
                .any(|a| !std::ptr::eq(a, *b) && supersedes(a, b, &committed))
        })
        .collect();
    let max_verified = all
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
    // Contest order: kind, then evidence at or above the cm's own latest record first, then the lowest CellId.
    holding.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then(below(a, max_seen).cmp(&below(b, max_seen)))
            .then(a.holder.cmp(&b.holder))
    });
    let contested = holding.len() > 1;
    // Every live arrival that does not win is discarded (an invalid one, or a valid one that lost).
    let discard_of = |winner: Option<CellId>| -> Vec<CellId> {
        all.iter()
            .filter(|c| c.live && c.was.kind == ReportedKind::Arriving)
            .map(|c| c.holder)
            .filter(|h| Some(*h) != winner && !pending_cells.contains(h))
            .chain(invalid_live.iter().copied().filter(|h| Some(*h) != winner))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    // Live Cells that reported the entity passed on or as an accepted copy (the watch of a decision without a holder).
    let witnesses: Vec<CellId> = all
        .iter()
        .filter(|c| c.live && matches!(c.kind, Kind::Passed | Kind::Copy))
        .map(|c| c.holder)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let Some(best) = holding.first() else {
        let discards = discard_of(None);
        // Dead: an unsuperseded tombstone is the surviving evidence.
        let dead = alive.iter().any(|c| c.kind == Kind::Tombstone);
        return SweepDecision {
            dead,
            witnesses,
            alert: false,
            entity,
            winner: None,
            resolve_epoch: None,
            losers: all
                .iter()
                .filter(|c| is_loser_kind(c, fenced))
                .map(|c| c.holder)
                .filter(|h| !pending_cells.contains(h) && !discards.contains(h))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            discards,
            pending,
            contested: false,
            max_verified,
            release_copies: releasable_copies(all, fenced, None),
            copy_source: None,
            was,
        };
    };
    let proof_alive = !names_fenced(best.inbound.as_ref(), fenced);
    let (winner, needs_resolve) = match best.kind {
        Kind::Active if best.live && !contested && proof_alive => {
            (Winner::Keep { cell: best.holder }, false)
        }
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
    let discards = discard_of(Some(winner_cell));
    let losers: Vec<CellId> = all
        .iter()
        .filter(|c| c.holder != winner_cell)
        .filter(|c| is_loser_kind(c, fenced))
        .map(|c| c.holder)
        .filter(|h| !pending_cells.contains(h) && !discards.contains(h))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // Rev 4.3 §9.2 item 6: losing to kept batches only is expected; anything else alerts the operator.
    let alert = contested && holding.iter().skip(1).any(|c| !c.kept);
    SweepDecision {
        dead: false,
        witnesses,
        alert,
        entity,
        winner: Some(winner),
        resolve_epoch: if needs_resolve { resolve_epoch } else { None },
        losers,
        discards,
        pending,
        contested,
        max_verified,
        release_copies: releasable_copies(all, fenced, copy_source)
            .into_iter()
            .filter(|c| *c != winner_cell)
            .collect(),
        copy_source,
        was,
    }
}

/// True if the candidate's evidence is below the cm's own latest record for the entity (sorted after the others).
fn below(c: &Cand<'_>, max_seen: Option<AuthorityEpoch>) -> bool {
    max_seen.is_some_and(|m| c.epoch < m)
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
/// sources, and every fenced Cell (its replacement must not restore it). Live arrivals get `Discard` instead.
fn is_loser_kind(c: &Cand<'_>, fenced: &BTreeSet<CellId>) -> bool {
    if c.kind == Kind::Passed {
        return false;
    }
    (c.live && matches!(c.kind, Kind::Active | Kind::Offering)) || fenced.contains(&c.holder)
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
    sweep_with(fenced, batches, live, max_seen, &BTreeMap::new())
}

/// [`sweep`] with per-entity extra fenced Cells (rev 4.3 §9.2 item 5): an unsettled entity of an earlier decision
/// is decided again with the batches its entry kept (they are in `batches`; their Cells count as fenced **for that
/// entity only**). A batch of a Cell that is neither in `fenced` nor in an entity's extra set is ignored for it.
pub fn sweep_with(
    fenced: &BTreeSet<CellId>,
    batches: &[CheckpointBatch],
    live: &[LiveReport],
    max_seen: impl Fn(EntityId) -> Option<AuthorityEpoch>,
    extra: &BTreeMap<EntityId, BTreeSet<CellId>>,
) -> Vec<SweepDecision> {
    let fenced_for = |e: EntityId, cell: CellId| -> bool {
        fenced.contains(&cell) || extra.get(&e).is_some_and(|x| x.contains(&cell))
    };
    let mut by_entity: BTreeMap<EntityId, Vec<Cand<'_>>> = BTreeMap::new();
    for b in batches {
        for e in b.entities.iter() {
            if !fenced_for(e.record.id, b.cell) {
                continue;
            }
            by_entity.entry(e.record.id).or_default().push(Cand {
                holder: b.cell,
                live: false,
                kind: Kind::Record,
                epoch: e.record.authority_epoch,
                inbound: Some(e.inbound),
                offer: None,
                record: Some(&e.record),
                lineage: e.lineage.as_slice(),
                was: ReportedState::ABSENT,
                copy_committed: false,
                kept: !fenced.contains(&b.cell),
            });
        }
        for c in b.offer_copies.iter() {
            if !fenced_for(c.record.id, b.cell) {
                continue;
            }
            by_entity.entry(c.record.id).or_default().push(Cand {
                holder: b.cell,
                live: false,
                kind: Kind::Copy,
                epoch: c.record.authority_epoch,
                inbound: Some(c.inbound),
                offer: Some(c.offer),
                record: Some(&c.record),
                lineage: c.lineage.as_slice(),
                was: ReportedState::ABSENT,
                copy_committed: c.commit.is_some(),
                kept: !fenced.contains(&b.cell),
            });
        }
        for t in b.tombstones.iter() {
            if !fenced_for(t.entity, b.cell) {
                continue;
            }
            by_entity.entry(t.entity).or_default().push(Cand {
                holder: b.cell,
                live: false,
                kind: Kind::Tombstone,
                epoch: t.authority_epoch,
                inbound: None,
                offer: None,
                record: None,
                lineage: &[],
                was: ReportedState::ABSENT,
                copy_committed: false,
                kept: !fenced.contains(&b.cell),
            });
        }
    }
    // Every report counts, also one from a fenced Cell's **replacement** (same CellId, a later lease): the cell
    // manager only passes reports of Cells the reporter holds now, and a replacement's compare-and-set nack is live
    // evidence that supersedes the fenced batch of its Cell (rule 3).
    for r in live {
        let was = r.state.reported();
        let c = match &r.state {
            LiveState::Active {
                epoch,
                inbound,
                record,
                lineage,
            } => Cand {
                holder: r.cell,
                live: true,
                // An ACTIVE state on an uncommitted Offer is weighed like an arrival.
                kind: if inbound.is_uncommitted() {
                    Kind::Arriving
                } else {
                    Kind::Active
                },
                epoch: *epoch,
                inbound: Some(*inbound),
                offer: None,
                record: Some(record),
                lineage: lineage.as_slice(),
                was,
                copy_committed: false,
                kept: false,
            },
            LiveState::Arriving {
                offer,
                record,
                lineage,
            } => Cand {
                holder: r.cell,
                live: true,
                kind: Kind::Arriving,
                epoch: record.authority_epoch,
                inbound: Some(InboundLink::Offer(*offer)),
                offer: None,
                record: Some(record),
                lineage: lineage.as_slice(),
                was,
                copy_committed: false,
                kept: false,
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
                was,
                copy_committed: false,
                kept: false,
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
                was,
                copy_committed: copy.commit.is_some(),
                kept: false,
            },
            LiveState::Passed { link, lineage } => Cand {
                holder: r.cell,
                live: true,
                kind: Kind::Passed,
                epoch: link
                    .header
                    .epoch
                    .pair_successor()
                    .unwrap_or(link.header.epoch),
                inbound: Some(InboundLink::Committed(*link)),
                offer: None,
                record: None,
                lineage: lineage.as_slice(),
                was,
                copy_committed: false,
                kept: false,
            },
        };
        by_entity.entry(r.entity).or_default().push(c);
    }
    by_entity
        .into_iter()
        .map(|(e, cands)| {
            let mut fenced_e = fenced.clone();
            if let Some(x) = extra.get(&e) {
                fenced_e.extend(x.iter().copied());
            }
            decide(e, &cands, &fenced_e, max_seen(e))
        })
        .collect()
}

/// One step a [`SweepRun`] asks its cell manager to take.
#[derive(Debug, Clone, PartialEq)]
pub enum SweepStep {
    /// Send this action to `cell` (in a `SweepResult`).
    Plain {
        /// The receiving Cell.
        cell: CellId,
        /// The action.
        action: SweepAction,
    },
    /// Record and sign `Resolve{entity, epoch, winner = cell's current lease}` and send
    /// `SweepAction::Activate{record, resolve, ack_to, was}` to `cell`. Emitted only once every live loser of the
    /// entity acknowledged its `Drop`/`Discard` or was fenced (rev 4.2 §3.9 item 7).
    Activate {
        /// The winner Cell.
        cell: CellId,
        /// The entity.
        entity: EntityId,
        /// The state to restore (used only by a Cell that holds nothing).
        record: Box<EntityRecord>,
        /// The Resolve epoch.
        epoch: AuthorityEpoch,
        /// Cells whose copy the restore used.
        ack_to: Vec<CellId>,
        /// The winner's reported state.
        was: ReportedState,
    },
    /// Relay the pending arrival `(cell, offer)`: ask the source, pass on its Commit or tell the target to discard
    /// (rev 4.2 §3.9 item 3).
    Relay {
        /// The arriving Cell.
        cell: CellId,
        /// The Offer it accepted.
        offer: SignedOffer,
    },
    /// An entity was re-decided more than [`SWEEP_REDECIDE_MAX`] times because of `cell`'s nacks (rev 4.3 §9.5 item
    /// 3): raise `repl.sweep_stalled`; from M3 on, fence `cell` into the sweep.
    Stalled {
        /// The entity.
        entity: EntityId,
        /// The nacking Cell.
        cell: CellId,
    },
}

impl SweepStep {
    /// The entity the step is about.
    pub fn entity(&self) -> EntityId {
        match self {
            SweepStep::Plain { action, .. } => action.entity(),
            SweepStep::Activate { entity, .. } | SweepStep::Stalled { entity, .. } => *entity,
            SweepStep::Relay { offer, .. } => offer.header.entity,
        }
    }
}

/// Re-decisions per (sweep, entity, nacking Cell) before `repl.sweep_stalled` (rev 4.3 §9.5 item 3, `[INVENTED]`).
pub const SWEEP_REDECIDE_MAX: u32 = 3;

/// One sweep's decisions and their compare-and-set lifecycle (ADR-0003 rev 4.2 §3.9 item 7, rev 4.3 §9.5), sans-IO:
/// the cell manager (and the simulator's) feeds it acknowledgements, nacks and fences, and executes the
/// [`SweepStep`]s it returns. `Drop`, `Discard` and `ReleaseCopy` go out at once; an entity's `Activate` only after
/// every live loser acknowledged or was fenced; a nack re-decides that entity with the fresh report (and the known
/// outcome of every applied action).
#[derive(Debug, Clone)]
pub struct SweepRun {
    fenced: BTreeSet<CellId>,
    extra: BTreeMap<EntityId, BTreeSet<CellId>>,
    batches: Vec<CheckpointBatch>,
    /// The current evidence per entity (reports updated by acknowledgements and nacks).
    reports: BTreeMap<EntityId, Vec<LiveReport>>,
    /// The current decision per entity.
    decisions: BTreeMap<EntityId, SweepDecision>,
    /// Per entity, the live Cells whose Drop/Discard is not acknowledged yet.
    waiting: BTreeMap<EntityId, BTreeSet<CellId>>,
    /// Activates sent and not acknowledged: (entity, cell) → its Resolve epoch.
    activating: BTreeMap<(EntityId, CellId), AuthorityEpoch>,
    /// Entities whose current decision's Activate was emitted (at most once per decision).
    emitted: BTreeSet<EntityId>,
    redecided: BTreeMap<(EntityId, CellId), u32>,
}

impl SweepRun {
    /// Decides every entity (as [`sweep_with`]) and returns the run with its first steps.
    pub fn start(
        fenced: BTreeSet<CellId>,
        extra: BTreeMap<EntityId, BTreeSet<CellId>>,
        batches: Vec<CheckpointBatch>,
        reports: Vec<LiveReport>,
        max_seen: impl Fn(EntityId) -> Option<AuthorityEpoch>,
    ) -> (Self, Vec<SweepStep>) {
        let decisions = sweep_with(&fenced, &batches, &reports, &max_seen, &extra);
        let mut by_entity: BTreeMap<EntityId, Vec<LiveReport>> = BTreeMap::new();
        for r in reports {
            by_entity.entry(r.entity).or_default().push(r);
        }
        let mut run = Self {
            fenced,
            extra,
            batches,
            reports: by_entity,
            decisions: BTreeMap::new(),
            waiting: BTreeMap::new(),
            activating: BTreeMap::new(),
            emitted: BTreeSet::new(),
            redecided: BTreeMap::new(),
        };
        let mut steps = Vec::new();
        for d in decisions {
            run.adopt(d, &mut steps);
        }
        (run, steps)
    }

    /// Every decision (latest per entity).
    pub fn decisions(&self) -> impl Iterator<Item = &SweepDecision> {
        self.decisions.values()
    }

    /// The fenced Cells of this sweep.
    pub fn fenced(&self) -> &BTreeSet<CellId> {
        &self.fenced
    }

    /// True once no Activate waits for a loser and none is unacknowledged.
    pub fn is_settled(&self) -> bool {
        self.waiting.values().all(BTreeSet::is_empty) && self.activating.is_empty()
    }

    fn adopt(&mut self, d: SweepDecision, steps: &mut Vec<SweepStep>) {
        let e = d.entity;
        let mut waiting = BTreeSet::new();
        for (cell, action) in d.plain_actions() {
            if matches!(
                action,
                SweepAction::Drop { .. } | SweepAction::Discard { .. }
            ) && !self.fenced.contains(&cell)
            {
                // A Cell in `extra` only lent its **kept** batch (an earlier lease) as evidence; its current lease is
                // live and may hold the entity (an earlier run restored it there), so its Drop/Discard is awaited like
                // any live loser's before the winner is activated (rev 4.2 §3.9 item 7, rev 4.3 §9.2 item 5).
                waiting.insert(cell);
            }
            steps.push(SweepStep::Plain { cell, action });
        }
        for (cell, offer) in &d.pending {
            steps.push(SweepStep::Relay {
                cell: *cell,
                offer: *offer,
            });
        }
        self.waiting.insert(e, waiting);
        self.decisions.insert(e, d);
        self.emitted.remove(&e);
        self.release(e, steps);
    }

    /// Emits the entity's Activate once no live loser is waiting.
    fn release(&mut self, e: EntityId, steps: &mut Vec<SweepStep>) {
        if self.waiting.get(&e).is_some_and(|w| !w.is_empty()) {
            return;
        }
        let Some(d) = self.decisions.get(&e) else {
            return;
        };
        if let (Some(Winner::Restore { cell, record }), Some(epoch)) = (&d.winner, d.resolve_epoch)
            && !self.emitted.contains(&e)
        {
            self.emitted.insert(e);
            self.activating.insert((e, *cell), epoch);
            steps.push(SweepStep::Activate {
                cell: *cell,
                entity: e,
                record: Box::new(record.clone()),
                epoch,
                ack_to: d.copy_source.into_iter().collect(),
                was: d.was_of(*cell),
            });
        }
    }

    /// `cell` applied `action` (its acknowledgement did not nack the entity).
    pub fn on_applied(&mut self, cell: CellId, action: &SweepAction) -> Vec<SweepStep> {
        let e = action.entity();
        let mut steps = Vec::new();
        let reports = self.reports.entry(e).or_default();
        match action {
            SweepAction::Drop { .. } | SweepAction::Discard { .. } => {
                // The Cell holds nothing for e any more (its copy, if any, is still evidence).
                reports.retain(|r| r.cell != cell || matches!(r.state, LiveState::AcceptedCopy(_)));
                if let Some(w) = self.waiting.get_mut(&e) {
                    w.remove(&cell);
                }
                self.release(e, &mut steps);
            }
            SweepAction::ReleaseCopy { .. } => {
                reports
                    .retain(|r| r.cell != cell || !matches!(r.state, LiveState::AcceptedCopy(_)));
            }
            SweepAction::Activate {
                record, resolve, ..
            } => {
                self.activating.remove(&(e, cell));
                reports.retain(|r| r.cell != cell || matches!(r.state, LiveState::AcceptedCopy(_)));
                let mut record = (**record).clone();
                record.authority_epoch = resolve.body.epoch;
                reports.push(LiveReport {
                    cell,
                    entity: e,
                    state: LiveState::Active {
                        epoch: resolve.body.epoch,
                        inbound: InboundLink::Resolve(*resolve),
                        record,
                        lineage: Lineage::empty(),
                    },
                });
            }
        }
        steps
    }

    /// `cell` did not apply its action for `entity` (its state differed from `was`): re-decide the entity with the
    /// fresh `nacks` (rev 4.2 §3.9 item 7). Returns the new steps, and `Stalled` above [`SWEEP_REDECIDE_MAX`].
    pub fn on_nack(
        &mut self,
        cell: CellId,
        entity: EntityId,
        nacks: Vec<LiveReport>,
        max_seen: impl Fn(EntityId) -> Option<AuthorityEpoch>,
    ) -> Vec<SweepStep> {
        let mut steps = Vec::new();
        if !self.decisions.contains_key(&entity) {
            // Withdrawn (a later sweep decides it) or no longer decided here: nothing to re-decide.
            return steps;
        }
        let n = self.redecided.entry((entity, cell)).or_insert(0);
        *n = n.saturating_add(1);
        if *n > SWEEP_REDECIDE_MAX {
            steps.push(SweepStep::Stalled { entity, cell });
        }
        self.activating.remove(&(entity, cell));
        let reports = self.reports.entry(entity).or_default();
        reports.retain(|r| r.cell != cell);
        reports.extend(
            nacks
                .into_iter()
                .filter(|r| r.entity == entity && r.cell == cell),
        );
        self.redecide(entity, &max_seen, &mut steps);
        steps
    }

    /// A later sweep decides `entity` again (rev 4.3 §9.2 item 5): this run forgets it, so an Activate it has not
    /// emitted yet never is, and late acknowledgements for it change nothing. Returns true if the run knew it.
    pub fn withdraw(&mut self, entity: EntityId) -> bool {
        let known = self.decisions.remove(&entity).is_some();
        self.waiting.remove(&entity);
        self.emitted.remove(&entity);
        self.activating.retain(|(e, _), _| *e != entity);
        self.reports.remove(&entity);
        known
    }

    /// The current decision for `entity`, if this run decides it.
    pub fn decision(&self, entity: EntityId) -> Option<&SweepDecision> {
        self.decisions.get(&entity)
    }

    /// The Cell an emitted, not yet acknowledged `Activate` of `entity` goes to, if any. A later sweep must not decide
    /// such an entity again while that Cell is live: the Activate may still apply there (its `was` can be ABSENT,
    /// which a restored Cell still matches), so a second winner would make two holders (rev 4.3 §9.2 item 5 withdraws
    /// only what cannot apply any more: an Activate not sent, or one to a Cell the later sweep fences).
    pub fn activating_cell(&self, entity: EntityId) -> Option<CellId> {
        self.activating
            .keys()
            .find(|(e, _)| *e == entity)
            .map(|(_, c)| *c)
    }

    /// The entities this (new) run decided that must stay with an **earlier** run instead (rev 4.3 §9.2 item 5 as
    /// built; ADR-0003 rev 4.4, accepted provisionally): an earlier run's emitted, unacknowledged `Activate` for the
    /// entity is out to a Cell this run does not fence. That frame cannot be recalled and still applies where its
    /// compare-and-set matches (its `was` can be ABSENT, which a restored Cell matches), so a second winner would make
    /// two holders. The caller withdraws them from this run and merges their kept leases into the unsettled entry. An
    /// Activate to a Cell this run fences cannot apply any more and keeps nothing.
    pub fn kept_by_sent_activates<'a>(
        &self,
        earlier: impl IntoIterator<Item = &'a SweepRun>,
    ) -> BTreeSet<EntityId> {
        let earlier: Vec<&SweepRun> = earlier.into_iter().collect();
        self.decisions
            .keys()
            .copied()
            .filter(|e| {
                earlier.iter().any(|r| {
                    r.activating_cell(*e)
                        .is_some_and(|c| !self.fenced.contains(&c))
                })
            })
            .collect()
    }

    /// `cell` was fenced while the run waited for it: it no longer blocks an Activate.
    pub fn on_fenced(&mut self, cell: CellId) -> Vec<SweepStep> {
        let mut steps = Vec::new();
        let entities: Vec<EntityId> = self.waiting.keys().copied().collect();
        for e in entities {
            if let Some(w) = self.waiting.get_mut(&e)
                && w.remove(&cell)
            {
                self.release(e, &mut steps);
            }
        }
        self.activating.retain(|(_, c), _| *c != cell);
        steps
    }

    fn redecide(
        &mut self,
        e: EntityId,
        max_seen: &impl Fn(EntityId) -> Option<AuthorityEpoch>,
        steps: &mut Vec<SweepStep>,
    ) {
        let reports = self.reports.get(&e).cloned().unwrap_or_default();
        let batches: Vec<CheckpointBatch> = self.batches.clone();
        let extra: BTreeMap<EntityId, BTreeSet<CellId>> = self
            .extra
            .get(&e)
            .map(|x| BTreeMap::from([(e, x.clone())]))
            .unwrap_or_default();
        let decided = sweep_with(&self.fenced, &batches, &reports, max_seen, &extra)
            .into_iter()
            .find(|d| d.entity == e);
        match decided {
            Some(d) => {
                // Live winners that already activated keep their Activate (re-sent only if the winner changes).
                let keep: Vec<(EntityId, CellId)> = self
                    .activating
                    .keys()
                    .filter(|(x, _)| *x == e)
                    .copied()
                    .collect();
                for k in keep {
                    self.activating.remove(&k);
                }
                self.adopt(d, steps);
            }
            None => {
                self.decisions.remove(&e);
                self.waiting.remove(&e);
                self.emitted.remove(&e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{Digest32, OfferHeader, OfferSigner, Signature64};
    use crate::checkpoint::CheckpointEntity;
    #[allow(unused_imports)]
    use crate::recovery::{ReportedKind, ReportedState};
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
    /// The committed link of `offer(from, k, to)` (the source's Commit, H6-2).
    fn link(from: u32, k: u32, to: u32) -> CommittedLink {
        offer(from, k, to).header.commit(&S)
    }
    fn committed(from: u32, k: u32, to: u32) -> InboundLink {
        InboundLink::Committed(link(from, k, to))
    }
    fn active(
        cell: u32,
        epoch: u32,
        inbound: InboundLink,
        lineage: Vec<SignedOffer>,
    ) -> LiveReport {
        LiveReport {
            cell: c(cell),
            entity: e(),
            state: LiveState::Active {
                epoch: AuthorityEpoch::new(epoch),
                inbound,
                record: rec(epoch),
                lineage: BoundedVec::new(lineage).unwrap(),
            },
        }
    }
    fn arriving(cell: u32, o: SignedOffer) -> LiveReport {
        LiveReport {
            cell: c(cell),
            entity: e(),
            state: LiveState::Arriving {
                offer: o,
                record: rec(o.header.epoch.get() + 1),
                lineage: BoundedVec::new(vec![o]).unwrap(),
            },
        }
    }
    fn copy(o: SignedOffer, commit: bool) -> OfferCopy {
        OfferCopy {
            offer: o,
            record: rec(o.header.epoch.get()),
            inbound: InboundLink::Fresh,
            lineage: BoundedVec::empty(),
            commit: commit.then(|| o.header.commit(&S).commit),
        }
    }

    #[test]
    fn rule_a_live_holder_keeps_and_a_dead_proof_is_resolved() {
        // e left X (1) for live Y (2) with the Commit; X's batch still has e at k = 3. Y's proof names the fenced
        // lease, so Y keeps e but is re-certified by a Resolve (rev 4.2 §3.9 item 7), in place (`was` = Active).
        let b = batch(1, vec![ce(rec(3), InboundLink::Fresh)], vec![]);
        let live = [active(2, 4, committed(1, 3, 2), vec![offer(1, 3, 2)])];
        let d = &sweep(&fenced(&[1]), &[b], &live, |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(2),
                record: rec(4)
            })
        );
        assert_eq!(d.resolve_epoch, Some(AuthorityEpoch::new(6)));
        assert_eq!(d.losers, vec![c(1)]);
        assert_eq!(d.was_of(c(2)).kind, ReportedKind::Active);
        assert!(!d.contested);
        // A holder whose proof is alive (it came from a live Cell, 5) and that the fenced batch names keeps e as it
        // is, without a Resolve; the fenced Cell's replacement drops.
        let b = batch(1, vec![], vec![copy(offer(1, 2, 5), true)]);
        let live = [active(
            2,
            4,
            committed(5, 3, 2),
            vec![offer(1, 2, 5), offer(5, 3, 2)],
        )];
        let d = &sweep(&fenced(&[1]), &[b], &live, |_| None)[0];
        assert_eq!(d.winner, Some(Winner::Keep { cell: c(2) }), "{d:?}");
        assert_eq!(d.resolve_epoch, None);
    }

    #[test]
    fn an_arrival_whose_fenced_source_kept_the_offer_copy_is_activated() {
        // Rev 4.3 §9.3 / n1_p_arrival_survives_source_crash: X (1) offers e to Y (2), Y accepts (ARRIVING), X dies
        // before it commits. X's batch has the Offer copy: Y's arrival is valid, wins as ARRIVING and gets a Resolve.
        let o = offer(1, 3, 2);
        let b = batch(1, vec![], vec![copy(o, false)]);
        let live = [arriving(2, o)];
        let d = &sweep(&fenced(&[1]), &[b], &live, |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(2),
                record: rec(4)
            })
        );
        assert_eq!(d.resolve_epoch, Some(AuthorityEpoch::new(6)));
        assert_eq!(
            d.was_of(c(2)),
            ReportedState {
                kind: ReportedKind::Arriving,
                epoch: AuthorityEpoch::new(4),
                attempt: 1
            }
        );
        assert!(d.discards.is_empty());
        assert_eq!(d.losers, vec![c(1)], "X's replacement restores nothing");
        // X's batch is older than the Offer (a record at k): the arrival is no evidence; X's replacement restores e
        // and Y discards its arrival. The absence of the copy never counts for the arrival.
        let b = batch(1, vec![ce(rec(3), InboundLink::Fresh)], vec![]);
        let d = &sweep(&fenced(&[1]), &[b], &live, |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(1),
                record: rec(3)
            })
        );
        assert_eq!(d.discards, vec![c(2)]);
        assert!(d.losers.is_empty());
        let actions = d.plain_actions();
        assert!(matches!(
            actions.as_slice(),
            [(cell, SweepAction::Discard { attempt: 1, was, .. })]
                if *cell == c(2) && was.kind == ReportedKind::Arriving
        ));
        // No batch at all from X: still no evidence for the arrival.
        let d = &sweep(&fenced(&[1]), &[], &live, |_| None)[0];
        assert_eq!(d.winner, None);
        assert_eq!(d.discards, vec![c(2)]);
    }

    #[test]
    fn an_arrival_with_both_ends_live_is_pending() {
        // h6_10 (x1): e is named in B's (3) last batch; A (1) offers e to Z (2); B is killed; A reports OFFERING, Z
        // ARRIVING. The pair is pending: no Drop for A, no Discard for Z; the relay settles it.
        let o = offer(1, 5, 2);
        let named = || batch(3, vec![ce(rec(4), InboundLink::Fresh)], vec![]);
        let live = [
            LiveReport {
                cell: c(1),
                entity: e(),
                state: LiveState::Offering {
                    offer: o,
                    record: rec(5),
                    inbound: committed(3, 4, 1),
                    lineage: BoundedVec::new(vec![offer(3, 4, 1)]).unwrap(),
                },
            },
            arriving(2, o),
        ];
        let d = &sweep(&fenced(&[3]), &[named()], &live, |_| None)[0];
        assert_eq!(d.pending, vec![(c(2), o)]);
        assert!(d.discards.is_empty());
        assert!(
            !d.losers.contains(&c(1)) && !d.losers.contains(&c(2)),
            "{d:?}"
        );
        // A got its Refused and is ACTIVE again: still no Drop for A, Z stays pending.
        let live = [
            active(1, 5, committed(3, 4, 1), vec![offer(3, 4, 1)]),
            arriving(2, o),
        ];
        let d = &sweep(&fenced(&[3]), &[named()], &live, |_| None)[0];
        assert!(!d.losers.contains(&c(1)));
        assert_eq!(d.pending, vec![(c(2), o)]);
    }

    #[test]
    fn plain_actions_carry_was_and_cancel() {
        // X (1) fenced with e at k + 1 written ARRIVING; the live source Y (2) still reports OFFERING exactly that
        // Offer: X's batch proves the Accept (rule c), so Y drops and cancels its Offer.
        let o = offer(2, 3, 1);
        let live = [LiveReport {
            cell: c(2),
            entity: e(),
            state: LiveState::Offering {
                offer: o,
                record: rec(3),
                inbound: InboundLink::Fresh,
                lineage: BoundedVec::empty(),
            },
        }];
        let b = batch(1, vec![ce(rec(4), InboundLink::Offer(o))], vec![]);
        let d = &sweep(&fenced(&[1]), &[b], &live, |_| None)[0];
        let actions = d.plain_actions();
        assert!(actions.iter().any(|(cell, a)| *cell == c(2)
            && matches!(a, SweepAction::Drop { cancel: true, was, .. }
                if was.kind == ReportedKind::Offering && was.attempt == 1)));
    }

    #[test]
    fn sweep_actions_round_trip() {
        use vn_types::codec::{decode_exact, encode_to_vec};
        let was = ReportedState {
            kind: ReportedKind::Arriving,
            epoch: AuthorityEpoch::new(4),
            attempt: 7,
        };
        for a in [
            SweepAction::Drop {
                entity: e(),
                upto: AuthorityEpoch::new(3),
                cancel: true,
                was,
            },
            SweepAction::Discard {
                entity: e(),
                attempt: 7,
                was,
            },
            SweepAction::ReleaseCopy {
                entity: e(),
                upto: AuthorityEpoch::new(3),
                was: ReportedState::ABSENT,
            },
        ] {
            let bytes = encode_to_vec(&a, 256).unwrap();
            assert_eq!(decode_exact::<SweepAction>(&bytes).unwrap(), a);
        }
        let r = arriving(2, offer(1, 3, 2));
        let bytes = encode_to_vec(&r, 4096).unwrap();
        assert_eq!(decode_exact::<LiveReport>(&bytes).unwrap(), r);
    }

    #[test]
    fn rule_b_restore_from_checkpoint_or_copy() {
        // e came to X (1) from live Y (2), committed: X's batch has it at k + 1 → restore from X's checkpoint (the
        // record was written ARRIVING; Y's copy carries the Commit, so the arrival is committed by evidence).
        let copy = copy(offer(2, 3, 1), true);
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
        // Whole-world crash: X (1) has e at 3 as a record, Y (2) has it at 4 with X's committed link at 3.
        let bx = batch(1, vec![ce(rec(3), InboundLink::Fresh)], vec![]);
        let by = batch(2, vec![ce(rec(4), committed(1, 3, 2))], vec![]);
        let d = &sweep(&fenced(&[1, 2]), &[bx.clone(), by], &[], |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(2),
                record: rec(4)
            })
        );
        assert!(!d.contested);
        // H6-7 (h6_7_cold_start_bare_offer): Y's record holds only the bare Offer (written ARRIVING, Y refused or
        // never got the Commit) and X's batch has e at k: the bare Offer is no evidence against its source.
        let by = batch(
            2,
            vec![ce(rec(4), InboundLink::Offer(offer(1, 3, 2)))],
            vec![],
        );
        let d = &sweep(&fenced(&[1, 2]), &[bx.clone(), by], &[], |_| None)[0];
        assert_eq!(
            d.winner,
            Some(Winner::Restore {
                cell: c(1),
                record: rec(3)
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
                state: LiveState::AcceptedCopy(copy(offer(2, 5, 1), true)),
            },
            LiveReport {
                cell: c(3),
                entity: e(),
                state: LiveState::Passed {
                    link: link(1, 6, 3),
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
                inbound: committed(1, 1, 2),
                lineage: BoundedVec::new(vec![offer(1, 1, 2)]).unwrap(),
                commit: Some(offer(2, 2, 3).header.commit(&S).commit),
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
                state: LiveState::AcceptedCopy(copy(offer(19, 4, 14), true)),
            },
            LiveReport {
                cell: c(10),
                entity: e(),
                state: LiveState::Passed {
                    link: link(13, 6, 10),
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

    /// Rev 4.2 §3.9 item 7: a live loser's `Discard` goes out first, the winner's `Activate` only after the loser
    /// acknowledged it, and exactly once (a late or repeated acknowledgement emits nothing).
    #[test]
    fn a_kept_batch_cell_s_live_lease_is_awaited_like_any_live_loser() {
        // Rev 4.3 §9.2 item 5 (found by vn-it m1_rtj_chaos_sim, seed 2141106825688608726): Cell 1 lent its kept batch
        // (extra) and its live replacement holds e ACTIVE under an earlier Resolve; the fenced Cell 9's batch wins with
        // a newer Resolve. Cell 1's Drop must be acknowledged before Cell 9's Activate goes out (else two ACTIVE).
        let res = |epoch: u32, cell: u32| {
            let body = crate::authority::ResolveBody {
                entity: e(),
                epoch: AuthorityEpoch::new(epoch),
                winner: CellLeaseToken {
                    cell: c(cell),
                    lease_epoch: LeaseEpoch::new(1),
                },
                decision: crate::authority::DecisionId(epoch.into()),
            };
            InboundLink::Resolve(crate::authority::Resolve {
                body,
                signature: Signature64([0; 64]),
            })
        };
        let kept = batch(1, vec![ce(rec(1), InboundLink::Fresh)], vec![]);
        let fenced_batch = batch(9, vec![ce(rec(5), res(5, 9))], vec![]);
        let live = active(1, 3, res(3, 1), vec![]);
        let extra = BTreeMap::from([(e(), BTreeSet::from([c(1)]))]);
        let (mut run, steps) = SweepRun::start(
            fenced(&[9]),
            extra,
            vec![kept, fenced_batch],
            vec![live],
            |_| None,
        );
        let drop = steps.iter().find_map(|s| match s {
            SweepStep::Plain { cell, action } if *cell == c(1) => Some(action.clone()),
            _ => None,
        });
        let drop = drop.expect("Cell 1 drops e");
        assert!(
            !steps
                .iter()
                .any(|s| matches!(s, SweepStep::Activate { .. })),
            "no Activate while Cell 1's live lease may hold e: {steps:?}"
        );
        let next = run.on_applied(c(1), &drop);
        assert!(
            next.iter()
                .any(|s| matches!(s, SweepStep::Activate { cell, .. } if *cell == c(9))),
            "{next:?}"
        );
    }

    #[test]
    fn sweep_run_gates_the_activate_on_live_losers_and_emits_it_once() {
        let b = batch(1, vec![ce(rec(3), InboundLink::Fresh)], vec![]);
        let o = offer(1, 3, 2);
        let (mut run, steps) = SweepRun::start(
            fenced(&[1]),
            BTreeMap::new(),
            vec![b],
            vec![arriving(2, o)],
            |_| None,
        );
        assert!(
            steps
                .iter()
                .all(|s| !matches!(s, SweepStep::Activate { .. })),
            "{steps:?}"
        );
        let discard = steps
            .iter()
            .find_map(|s| match s {
                SweepStep::Plain { cell, action } if *cell == c(2) => Some(action.clone()),
                _ => None,
            })
            .unwrap();
        assert!(matches!(discard, SweepAction::Discard { .. }));
        let steps = run.on_applied(c(2), &discard);
        assert!(
            matches!(steps.as_slice(), [SweepStep::Activate { cell, .. }] if *cell == c(1)),
            "{steps:?}"
        );
        assert!(run.on_applied(c(2), &discard).is_empty(), "emitted once");
        assert!(!run.is_settled(), "the Activate is not acknowledged yet");
    }

    /// Rev 4.3 §9.2 item 5 as built (A5; ADR-0003 rev 4.4, accepted provisionally): run 1 emitted its Activate of e to
    /// Cell 1 (not acknowledged yet). A later sweep that decides e again keeps its hands off e while that Activate can
    /// still apply — it fences an unrelated Cell (3), so e stays with run 1 — but takes e when it fences Cell 1 itself
    /// (the Activate cannot apply any more), and once run 1 withdrew e. Before A5's rule the later run activated a
    /// second winner beside the Activate in flight (vn-it `m1_rtj_chaos_sim` duplicate).
    #[test]
    fn an_already_sent_activate_keeps_its_entity_with_its_run() {
        let b1 = batch(1, vec![ce(rec(3), InboundLink::Fresh)], vec![]);
        let o = offer(1, 3, 2);
        let (mut run1, steps) = SweepRun::start(
            fenced(&[1]),
            BTreeMap::new(),
            vec![b1.clone()],
            vec![arriving(2, o)],
            |_| None,
        );
        let discard = steps
            .iter()
            .find_map(|s| match s {
                SweepStep::Plain { cell, action } if *cell == c(2) => Some(action.clone()),
                _ => None,
            })
            .unwrap();
        let sent = run1.on_applied(c(2), &discard);
        assert!(matches!(sent.as_slice(), [SweepStep::Activate { cell, .. }] if *cell == c(1)));
        assert_eq!(run1.activating_cell(e()), Some(c(1)));
        // A later sweep fencing Cell 3, whose batch also names e: e is not decided again.
        let b3 = batch(3, vec![ce(rec(3), InboundLink::Fresh)], vec![]);
        let (run2, _) = SweepRun::start(
            fenced(&[3]),
            BTreeMap::new(),
            vec![b3.clone()],
            vec![],
            |_| None,
        );
        assert!(
            run2.decision(e()).is_some(),
            "the later run decides e on its own evidence"
        );
        assert_eq!(
            run2.kept_by_sent_activates([&run1]),
            BTreeSet::from([e()]),
            "the Activate out to Cell 1 keeps e with run 1"
        );
        // A later sweep that fences Cell 1 itself: the Activate cannot apply; e is decided again.
        let (run3, _) = SweepRun::start(
            fenced(&[1, 3]),
            BTreeMap::new(),
            vec![b1, b3.clone()],
            vec![],
            |_| None,
        );
        assert!(run3.kept_by_sent_activates([&run1]).is_empty());
        // Run 1 withdrew e: nothing is out any more.
        run1.withdraw(e());
        let (run4, _) = SweepRun::start(fenced(&[3]), BTreeMap::new(), vec![b3], vec![], |_| None);
        assert!(run4.kept_by_sent_activates([&run1]).is_empty());
    }

    /// Rev 4.2 §3.9 item 7 (`h6_9_cas_nack`, rule level): the loser nacks with a fresh report (it got the Commit after
    /// it reported ARRIVING): the entity is decided again on it, and the Cell wins with a Resolve, in place.
    #[test]
    fn sweep_run_nack_redecides_with_the_fresh_report() {
        let b = batch(1, vec![ce(rec(3), InboundLink::Fresh)], vec![]);
        let o = offer(1, 3, 2);
        let (mut run, _) = SweepRun::start(
            fenced(&[1]),
            BTreeMap::new(),
            vec![b],
            vec![arriving(2, o)],
            |_| None,
        );
        let steps = run.on_nack(
            c(2),
            e(),
            vec![active(2, 4, committed(1, 3, 2), vec![o])],
            |_| None,
        );
        assert!(
            steps
                .iter()
                .any(|s| matches!(s, SweepStep::Activate { cell, was, .. }
                if *cell == c(2) && was.kind == ReportedKind::Active)),
            "{steps:?}"
        );
    }
}
