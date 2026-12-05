// SPDX-License-Identifier: MIT OR Apache-2.0
//! Checkpoint batches and their write-time validation (contracts C1-C6; ADR-0008 §D4).
//!
//! One batch per Cell per C = 5 s: `{CellId, AuthSpaceId, lease_epoch, tick, entities[], offer_copies[],
//! tombstones[]}`; an entity carries `{EntityId, authority_epoch, position, inbound link, components}` (here: the
//! whole [`EntityRecord`] plus its [`InboundLink`]).
//!
//! [`validate_batch`] is the reference implementation of the C6 checks `store` runs before accepting a batch from the
//! current lease holder (the fence-floor and `(lease_epoch, tick)` ordering are the store's own state):
//!
//! - every entity position lies in the writer Cell's leased bounds dilated as in A3;
//! - an entity new to the Cell (or at a new epoch) carries its inbound link at exactly *k* + 1: the predecessor's
//!   signed Offer at *k* naming this Cell, a cm decision id, a Resolve at that epoch, or a fresh id from a block
//!   granted to the writer's node within its issue window;
//! - Offer copies are signed by this Cell as source, under a lease epoch it held, to another Cell, once per entity;
//!   tombstones name only entities the previous batch held (or already tombstoned, since tombstones ride for 3C),
//!   once each and never next to a live record of the same entity.
//!
//! This is the **one** C6 implementation (wave 2): `vn-store` runs it after its own fence-floor, stamp and lease
//! checks, the simulator's fake store runs it unchanged.

use std::collections::{HashMap, HashSet};

use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedVec, CellId, CheckpointStamp, Decode, DecodeError, Encode,
    EncodeError, EntityId, LeaseEpoch, NodeId, Reader, Tick, TickSpan, Vec3, Writer,
};

use crate::authority::{CommittedLink, DecisionId, Digest32, Resolve, Signature64, SignedOffer};
use crate::record::EntityRecord;

/// Most entity records per batch. `[INVENTED]`.
pub const MAX_BATCH_ENTITIES: usize = 16_384;
/// Most Offer copies per batch. `[INVENTED]`.
pub const MAX_BATCH_OFFER_COPIES: usize = 4096;
/// Most tombstones per batch. `[INVENTED]`.
pub const MAX_BATCH_TOMBSTONES: usize = 16_384;
/// Hard cap on one encoded batch (ADR-0008 §D4: ≤8 MiB).
pub const MAX_BATCH_BYTES: usize = 8 << 20;
/// Most hops of pair evidence carried with an entity. `[INVENTED]`: covers C + RTJ retention at ≈1 Cell per second.
pub const MAX_LINEAGE: usize = 16;

/// The signed Offers that brought an entity to its current holder, oldest first, ending with its inbound Offer
/// (empty after a spawn, a Resolve or a decision). It is pair evidence that survives the death of every Cell it
/// names: the sweep uses it to see that an entity passed *through* dead Cells between their checkpoints.
pub type Lineage = BoundedVec<SignedOffer, MAX_LINEAGE>;

/// Appends `offer` to `lineage`, keeping the newest [`MAX_LINEAGE`] links.
pub fn extend_lineage(lineage: &[SignedOffer], offer: SignedOffer) -> Lineage {
    let mut v: Vec<SignedOffer> = lineage.to_vec();
    v.push(offer);
    let start = v.len().saturating_sub(MAX_LINEAGE);
    let tail: Vec<SignedOffer> = v.into_iter().skip(start).collect();
    BoundedVec::new(tail).unwrap_or_default()
}

/// The evidence that established an entity's current epoch in its Cell (the brief's `Proof`, ADR-0003 rev 4.2 §2.1).
///
/// `Offer` is the brief's `Proof::Offer{.., LinkSig::Offer}`: an **uncommitted** arrival (ARRIVING; a batch record
/// with it is an ARRIVING record, never "settled", rev 4.3 §9.2). `Committed` is `Proof::Offer{.., LinkSig::Commit}`:
/// the same transfer once the target holds the source's Commit (the per-entity Commit in checkpoints).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InboundLink {
    /// Spawned here from the writer node's id block (epoch 0).
    Fresh,
    /// Accepted from the predecessor's signed Offer at *k* (epoch *k* + 1), its Commit not held (ARRIVING).
    Offer(SignedOffer),
    /// A cm decision (Space change, teleport).
    Decision(DecisionId),
    /// A cm Resolve (recovery).
    Resolve(Resolve),
    /// Accepted from the predecessor's Offer at *k* and committed by it: the committed link (epoch *k* + 1).
    Committed(CommittedLink),
}

impl InboundLink {
    /// The Offer header of a transfer proof (`Offer` or `Committed`).
    pub fn offer_header(&self) -> Option<&crate::authority::OfferHeader> {
        match self {
            InboundLink::Offer(o) => Some(&o.header),
            InboundLink::Committed(l) => Some(&l.header),
            _ => None,
        }
    }
    /// True for a transfer proof without the source's Commit (an ARRIVING arrival, rev 4.2 §3.2).
    pub fn is_uncommitted(&self) -> bool {
        matches!(self, InboundLink::Offer(_))
    }
    /// The committed link, if this proof is one.
    pub fn committed(&self) -> Option<&CommittedLink> {
        match self {
            InboundLink::Committed(l) => Some(l),
            _ => None,
        }
    }
    /// True if `offer` (a lineage element) is the transfer this proof names: the same header and signer (the
    /// committed form keeps no Offer signature).
    pub fn names(&self, offer: &SignedOffer) -> bool {
        match self {
            InboundLink::Offer(o) => o == offer,
            InboundLink::Committed(l) => l.header == offer.header && l.signer == offer.signer,
            _ => false,
        }
    }
}

impl Encode for InboundLink {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            InboundLink::Fresh => w.write_u8(0),
            InboundLink::Offer(o) => {
                w.write_u8(1)?;
                o.encode(w)
            }
            InboundLink::Decision(d) => {
                w.write_u8(2)?;
                d.encode(w)
            }
            InboundLink::Resolve(r) => {
                w.write_u8(3)?;
                r.encode(w)
            }
            InboundLink::Committed(l) => {
                w.write_u8(4)?;
                l.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for InboundLink {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(InboundLink::Fresh),
            1 => Ok(InboundLink::Offer(SignedOffer::decode(r)?)),
            2 => Ok(InboundLink::Decision(DecisionId::decode(r)?)),
            3 => Ok(InboundLink::Resolve(Resolve::decode(r)?)),
            4 => Ok(InboundLink::Committed(CommittedLink::decode(r)?)),
            _ => Err(DecodeError::InvalidValue {
                what: "InboundLink",
            }),
        }
    }
}

/// One checkpointed entity.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckpointEntity {
    /// The record (id, authority epoch, position, components, owner, …).
    pub record: EntityRecord,
    /// Its inbound link.
    pub inbound: InboundLink,
    /// Its lineage (ends with the inbound Offer, if any).
    pub lineage: Lineage,
}

impl Encode for CheckpointEntity {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.record.encode(w)?;
        self.inbound.encode(w)?;
        self.lineage.encode(w)
    }
}
impl<'de> Decode<'de> for CheckpointEntity {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            record: EntityRecord::decode(r)?,
            inbound: InboundLink::decode(r)?,
            lineage: Lineage::decode(r)?,
        })
    }
}

/// A retained Offer copy riding in the source's batch (contracts C3).
#[derive(Debug, Clone, PartialEq)]
pub struct OfferCopy {
    /// The signed Offer.
    pub offer: SignedOffer,
    /// The entity state at the Offer (epoch *k*).
    pub record: EntityRecord,
    /// The source's inbound link for epoch *k* (pair evidence for the sweep; validated like an entity's link).
    pub inbound: InboundLink,
    /// The source's lineage at the Offer.
    pub lineage: Lineage,
    /// The source's Commit of this Offer, once it signed it (ADR-0003 rev 4.2 §2.1, H6-2; batch schema 2): a
    /// successor of the same continuity re-sends it on a repeated Accept, the sweep reads it as the committed link.
    pub commit: Option<Signature64>,
}

impl Encode for OfferCopy {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.offer.encode(w)?;
        self.record.encode(w)?;
        self.inbound.encode(w)?;
        self.lineage.encode(w)?;
        self.commit.encode(w)
    }
}
impl<'de> Decode<'de> for OfferCopy {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            offer: SignedOffer::decode(r)?,
            record: EntityRecord::decode(r)?,
            inbound: InboundLink::decode(r)?,
            lineage: Lineage::decode(r)?,
            commit: Option::<Signature64>::decode(r)?,
        })
    }
}

/// A despawn tombstone `{EntityId, authority_epoch}`, kept for 3C (contracts C3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tombstone {
    /// The entity.
    pub entity: EntityId,
    /// Its epoch at despawn.
    pub authority_epoch: AuthorityEpoch,
    /// The despawn tick (drives the 3C retention).
    pub tick: Tick,
}

impl Encode for Tombstone {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        self.authority_epoch.encode(w)?;
        self.tick.encode(w)
    }
}
impl<'de> Decode<'de> for Tombstone {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity: EntityId::decode(r)?,
            authority_epoch: AuthorityEpoch::decode(r)?,
            tick: Tick::decode(r)?,
        })
    }
}

/// One Cell's checkpoint batch.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckpointBatch {
    /// The Cell.
    pub cell: CellId,
    /// Its authority space.
    pub auth_space: AuthSpaceId,
    /// The writer's lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// The batch tick.
    pub tick: Tick,
    /// The writer node (must hold the lease).
    pub writer: NodeId,
    /// Entity records.
    pub entities: BoundedVec<CheckpointEntity, MAX_BATCH_ENTITIES>,
    /// Retained Offer copies.
    pub offer_copies: BoundedVec<OfferCopy, MAX_BATCH_OFFER_COPIES>,
    /// Tombstones.
    pub tombstones: BoundedVec<Tombstone, MAX_BATCH_TOMBSTONES>,
}

impl CheckpointBatch {
    /// `(lease_epoch, tick)`: a write applies only if it exceeds the stored stamp (ADR-0008 §D4).
    pub fn stamp(&self) -> CheckpointStamp {
        CheckpointStamp {
            lease_epoch: self.lease_epoch,
            tick: self.tick,
        }
    }
    /// The record of `entity`, if present.
    pub fn entity(&self, entity: EntityId) -> Option<&CheckpointEntity> {
        self.entities.iter().find(|e| e.record.id == entity)
    }
}

impl Encode for CheckpointBatch {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.cell.encode(w)?;
        self.auth_space.encode(w)?;
        self.lease_epoch.encode(w)?;
        self.tick.encode(w)?;
        self.writer.encode(w)?;
        self.entities.encode(w)?;
        self.offer_copies.encode(w)?;
        self.tombstones.encode(w)
    }
}
impl<'de> Decode<'de> for CheckpointBatch {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            cell: CellId::decode(r)?,
            auth_space: AuthSpaceId::decode(r)?,
            lease_epoch: LeaseEpoch::decode(r)?,
            tick: Tick::decode(r)?,
            writer: NodeId::decode(r)?,
            entities: BoundedVec::decode(r)?,
            offer_copies: BoundedVec::decode(r)?,
            tombstones: BoundedVec::decode(r)?,
        })
    }
}

/// What the store consults to validate a batch (lease table, signed membership, cm keys, id-block grants).
pub trait BatchContext {
    /// The node holding `(cell, lease_epoch)` in the lease table.
    fn lease_holder(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<NodeId>;
    /// True if `pos` lies in `cell`'s leased bounds dilated by `margin` metres.
    fn in_bounds(&self, cell: CellId, pos: Vec3, margin: f32) -> bool;
    /// Verifies an Offer signature (signer held the source lease).
    fn verify_offer(&self, offer: &SignedOffer) -> bool;
    /// Superseded by [`Self::decision_binds`] (ADR-0003 rev 4.2 §3.3, H6-3); never consulted by [`validate_batch`]. Kept
    /// with a failing default so existing implementations still compile.
    fn verify_decision(&self, decision: DecisionId, entity: EntityId, cell: CellId) -> bool {
        let _ = (decision, entity, cell);
        false
    }
    /// H6-3: true only if the cm's decision record `decision` binds exactly `header.entity`, `header.epoch`,
    /// `header.source` and `header.target.cell` (see `AuthorityContext::decision_binds`). Fails closed by default.
    fn decision_binds(&self, decision: DecisionId, header: &crate::authority::OfferHeader) -> bool {
        let _ = (decision, header);
        false
    }
    /// Verifies a cell-manager signature.
    fn verify_cm(&self, digest: &Digest32, signature: &Signature64) -> bool;
    /// True if `entity` comes from a block granted to `node` that could issue it at `at`.
    fn id_block_admits(&self, entity: EntityId, node: NodeId, at: Tick) -> bool;
    /// `cell`'s `continuity_epoch` (ADR-0003 §D3 rev 4.2; see `AuthorityContext::continuity_epoch`). `None` if unknown.
    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        let _ = cell;
        None
    }
    /// Verifies a committed link: `link.signer` held `link.header.source` and the Commit signature verifies over
    /// [`crate::authority::OfferHeader::commit_digest`] (ADR-0003 rev 4.2 §2.1). Fails closed by default.
    fn verify_commit(&self, link: &CommittedLink) -> bool {
        let _ = link;
        false
    }
}

/// True if a transfer proof's **source** lease is dead: below that Cell's `continuity_epoch` in `ctx` (ADR-0003 rev 4.2
/// §3.9 item 4; rev 4.3 §9.1). Fresh, decision and Resolve proofs are never dead.
pub fn proof_is_dead(ctx: &impl BatchContext, link: &InboundLink) -> bool {
    link.offer_header().is_some_and(|h| {
        ctx.continuity_epoch(h.source.cell)
            .is_some_and(|c| h.source.lease_epoch < c)
    })
}

/// Tunables of [`validate_batch`] (`[INVENTED]`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchRules {
    /// Dilation of the leased bounds for records (m): H at the fastest class (125 m at 250 m/s).
    pub dilation_m: f32,
    /// Dilation for Offer copies (m): the entity has crossed past H when the Offer is made.
    pub offer_copy_dilation_m: f32,
    /// A fresh entity must have been spawned at most this long before the batch tick.
    pub fresh_max_age: TickSpan,
}

impl Default for BatchRules {
    fn default() -> Self {
        Self {
            dilation_m: 125.0,
            offer_copy_dilation_m: 250.0,
            fresh_max_age: TickSpan::from_secs(15),
        }
    }
}

/// Why a batch was refused (→ `repl` security event, the cell manager may fence the Cell).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BatchError {
    /// The writer does not hold `(cell, lease_epoch)`.
    #[error("writer does not hold the lease")]
    NotHolder,
    /// The batch is for another Cell than the previous one, or its stamp does not advance.
    #[error("batch header inconsistent with the previous batch")]
    Header,
    /// An entity position is outside the dilated bounds.
    #[error("entity {0} outside the writer's dilated bounds")]
    Bounds(EntityId),
    /// An entity new to the Cell (or at a new epoch) lacks a valid inbound link.
    #[error("entity {0} has no valid inbound link at its epoch")]
    Link(EntityId),
    /// An entity appears twice.
    #[error("entity {0} appears twice")]
    Duplicate(EntityId),
    /// A tombstone names an entity the previous batch did not hold.
    #[error("tombstone for {0} not held by the previous batch")]
    Tombstone(EntityId),
    /// An Offer copy is not this Cell's or is inconsistent with its record.
    #[error("invalid offer copy for {0}")]
    OfferCopy(EntityId),
}

impl BatchError {
    /// The `repl` event type this refusal maps to.
    pub const fn event_kind(&self) -> crate::authority::ReplEventKind {
        use crate::authority::ReplEventKind;
        match self {
            BatchError::Bounds(_) => ReplEventKind::BoundsFail,
            BatchError::NotHolder => ReplEventKind::StaleLease,
            _ => ReplEventKind::PairViolation,
        }
    }
}

/// Checks that `link` proves `record.authority_epoch` in `cell` written by `writer` at `batch_tick`.
pub fn link_proves(
    ctx: &impl BatchContext,
    rules: &BatchRules,
    cell: CellId,
    writer: NodeId,
    batch_tick: Tick,
    record: &EntityRecord,
    link: &InboundLink,
) -> bool {
    let epoch = record.authority_epoch;
    match link {
        InboundLink::Fresh => {
            epoch == AuthorityEpoch::ZERO
                && record.spawned_at <= batch_tick
                && batch_tick
                    .checked_since(record.spawned_at)
                    .is_some_and(|age| age <= rules.fresh_max_age)
                && ctx.id_block_admits(record.id, writer, record.spawned_at)
        }
        InboundLink::Offer(o) => {
            o.header.entity == record.id
                && o.header.target.cell == cell
                && epoch.is_pair_successor_of(o.header.epoch)
                && o.header
                    .decision
                    .is_none_or(|d| ctx.decision_binds(d, &o.header))
                && ctx.verify_offer(o)
        }
        InboundLink::Committed(l) => {
            l.header.entity == record.id
                && l.header.target.cell == cell
                && epoch.is_pair_successor_of(l.header.epoch)
                && l.header
                    .decision
                    .is_none_or(|d| ctx.decision_binds(d, &l.header))
                && ctx.verify_commit(l)
        }
        // H6-3 (ADR-0003 rev 4.2 §3.3): a decision id alone is never a link; a transfer under a decision is a committed
        // link whose header carries the id and whose decision record binds exactly that transfer.
        InboundLink::Decision(_) => false,
        InboundLink::Resolve(r) => {
            r.body.entity == record.id
                && r.body.epoch == epoch
                && r.body.winner.cell == cell
                && ctx.verify_cm(&r.body.digest(), &r.signature)
        }
    }
}

/// Checks a lineage: every link verifies, links chain (each target is the next source, epochs consecutive), all
/// name `entity`, the chain ends at `cell`, and its last link is the inbound Offer (empty unless inbound is an Offer).
pub fn lineage_ok(
    ctx: &impl BatchContext,
    cell: CellId,
    entity: EntityId,
    inbound: &InboundLink,
    lineage: &[SignedOffer],
) -> bool {
    match (inbound, lineage.last()) {
        (InboundLink::Offer(_) | InboundLink::Committed(_), Some(last)) if inbound.names(last) => {}
        (InboundLink::Offer(_) | InboundLink::Committed(_), _) => return false,
        (_, None) => return true,
        (_, Some(_)) => return false,
    }
    let chained = lineage.windows(2).all(|w| match (w.first(), w.get(1)) {
        (Some(a), Some(b)) => {
            a.header.target.cell == b.header.source.cell
                && b.header.epoch.is_pair_successor_of(a.header.epoch)
        }
        _ => false,
    });
    chained
        && lineage.last().is_some_and(|l| l.header.target.cell == cell)
        && lineage
            .iter()
            .all(|l| l.header.entity == entity && ctx.verify_offer(l))
}

/// Which C6 condition an Offer copy of `batch` fails, in the order [`validate_batch`] checks them, or `None` if it
/// passes them all (W6code-16: a refused copy of an honest Cell must name its cause in the store's log). Diagnostic
/// only: the decision is [`validate_batch`]'s.
pub fn explain_offer_copy(
    batch: &CheckpointBatch,
    previous: Option<&CheckpointBatch>,
    ctx: &impl BatchContext,
    rules: &BatchRules,
    copy: &OfferCopy,
) -> Option<&'static str> {
    let h = &copy.offer.header;
    let id = copy.record.id;
    let k = copy.record.authority_epoch;
    let carried = previous.is_some_and(|p| {
        p.entities
            .iter()
            .any(|e| e.record.id == id && e.record.authority_epoch == k)
            || p.offer_copies
                .iter()
                .any(|c| c.record.id == id && c.record.authority_epoch == k)
    });
    if h.source.cell != batch.cell || h.target.cell == batch.cell {
        return Some("not this Cell's own Offer to another Cell");
    }
    if h.source.lease_epoch > batch.lease_epoch {
        return Some("source lease above the batch's lease");
    }
    if h.entity != id || h.epoch != k {
        return Some("header does not match the copied record (entity, epoch)");
    }
    if !ctx.verify_offer(&copy.offer) {
        return Some("Offer signature does not verify against the lease history");
    }
    if !ctx.in_bounds(batch.cell, copy.record.kin.pos, rules.offer_copy_dilation_m) {
        return Some("copied record outside the Cell's bounds dilated by 2 x H");
    }
    if carried {
        return None;
    }
    if !link_proves(
        ctx,
        rules,
        batch.cell,
        batch.writer,
        batch.tick,
        &copy.record,
        &copy.inbound,
    ) {
        return Some(match &copy.inbound {
            InboundLink::Fresh => "not carried; Fresh proof fails (epoch, age or id block)",
            InboundLink::Offer(_) => "not carried; inbound Offer does not prove the epoch here",
            InboundLink::Committed(_) => {
                "not carried; committed link does not prove the epoch here"
            }
            InboundLink::Decision(_) => "not carried; a decision id alone is never a link (H6-3)",
            InboundLink::Resolve(_) => "not carried; Resolve does not prove the epoch here",
        });
    }
    if !lineage_ok(ctx, batch.cell, id, &copy.inbound, &copy.lineage) {
        return Some("not carried; lineage does not chain to the inbound link");
    }
    None
}

/// Most records and Offer copies one write may skip for a dead proof (rev 4.3 §9.1 item 2, `[INVENTED]` cap); above it
/// the store answers `Unavailable` and stores nothing.
pub const MAX_SKIPPED: usize = 4096;

/// True if `(entity, epoch)` is carried from the Cell's previous batch: a record there, or that Cell's own Offer copy
/// at that epoch (rev 4.3 §9.1, N-A7 "CarriedByEpoch"). A carried record is never re-checked.
fn carried_from(
    previous: Option<&CheckpointBatch>,
    entity: EntityId,
    epoch: AuthorityEpoch,
) -> bool {
    previous.is_some_and(|p| {
        p.entities
            .iter()
            .any(|e| e.record.id == entity && e.record.authority_epoch == epoch)
            || p.offer_copies
                .iter()
                .any(|c| c.record.id == entity && c.record.authority_epoch == epoch)
    })
}

/// The liveness step of C6 (ADR-0003 rev 4.3 §9.1, N1-1; run after [`validate_batch`] accepted the batch): every
/// record and Offer copy that is **not carried** and whose proof comes from a dead lease (its source lease below that
/// Cell's `continuity_epoch`, see [`proof_is_dead`]). The store leaves them out ([`strip_skipped`]), commits the rest,
/// and names them in its answer (`WriteOutcome::Applied{skipped}`); no security event. Ascending, deduplicated.
pub fn dead_proofs(
    batch: &CheckpointBatch,
    previous: Option<&CheckpointBatch>,
    ctx: &impl BatchContext,
) -> Vec<EntityId> {
    let mut out: Vec<EntityId> = batch
        .entities
        .iter()
        .filter(|e| !carried_from(previous, e.record.id, e.record.authority_epoch))
        .filter(|e| proof_is_dead(ctx, &e.inbound))
        .map(|e| e.record.id)
        .chain(
            batch
                .offer_copies
                .iter()
                .filter(|c| !carried_from(previous, c.record.id, c.record.authority_epoch))
                .filter(|c| proof_is_dead(ctx, &c.inbound))
                .map(|c| c.record.id),
        )
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Removes the records and Offer copies of `skipped` entities from `batch` (deterministic: the store applies the
/// stripped batch inside its replicated command; rev 4.3 §9.1 item 2).
pub fn strip_skipped(batch: &mut CheckpointBatch, skipped: &[EntityId]) {
    if skipped.is_empty() {
        return;
    }
    let skip: HashSet<EntityId> = skipped.iter().copied().collect();
    let entities: Vec<CheckpointEntity> = batch
        .entities
        .iter()
        .filter(|e| !skip.contains(&e.record.id))
        .cloned()
        .collect();
    let copies: Vec<OfferCopy> = batch
        .offer_copies
        .iter()
        .filter(|c| !skip.contains(&c.record.id))
        .cloned()
        .collect();
    batch.entities = BoundedVec::new(entities).unwrap_or_default();
    batch.offer_copies = BoundedVec::new(copies).unwrap_or_default();
}

/// The C6 write-time validation of `batch` given the Cell's previous committed batch.
///
/// Step 1 of rev 4.3 §9.1: everything except liveness (a failure is a refusal and a `repl` security event). The
/// liveness step is [`dead_proofs`].
pub fn validate_batch(
    batch: &CheckpointBatch,
    previous: Option<&CheckpointBatch>,
    ctx: &impl BatchContext,
    rules: &BatchRules,
) -> Result<(), BatchError> {
    if ctx.lease_holder(batch.cell, batch.lease_epoch) != Some(batch.writer) {
        return Err(BatchError::NotHolder);
    }
    if let Some(p) = previous
        && (p.cell != batch.cell || batch.stamp() <= p.stamp())
    {
        return Err(BatchError::Header);
    }
    let prev_epochs: HashMap<EntityId, AuthorityEpoch> = previous
        .map(|p| {
            p.entities
                .iter()
                .map(|e| (e.record.id, e.record.authority_epoch))
                .collect()
        })
        .unwrap_or_default();
    let mut seen = HashSet::with_capacity(batch.entities.len());
    for e in batch.entities.iter() {
        let r = &e.record;
        if !seen.insert(r.id) {
            return Err(BatchError::Duplicate(r.id));
        }
        if !ctx.in_bounds(batch.cell, r.kin.pos, rules.dilation_m) {
            return Err(BatchError::Bounds(r.id));
        }
        let carried = prev_epochs.get(&r.id) == Some(&r.authority_epoch)
            || carried_from(previous, r.id, r.authority_epoch);
        if !carried
            && !(link_proves(
                ctx,
                rules,
                batch.cell,
                batch.writer,
                batch.tick,
                r,
                &e.inbound,
            ) && lineage_ok(ctx, batch.cell, r.id, &e.inbound, &e.lineage))
        {
            return Err(BatchError::Link(r.id));
        }
    }
    let prev_copies: HashMap<EntityId, AuthorityEpoch> = previous
        .map(|p| {
            p.offer_copies
                .iter()
                .map(|c| (c.record.id, c.record.authority_epoch))
                .collect()
        })
        .unwrap_or_default();
    let mut copied = HashSet::with_capacity(batch.offer_copies.len());
    for c in batch.offer_copies.iter() {
        let h = &c.offer.header;
        let id = c.record.id;
        let k = c.record.authority_epoch;
        if !copied.insert(id) {
            return Err(BatchError::Duplicate(id));
        }
        let carried = prev_epochs.get(&id) == Some(&k) || prev_copies.get(&id) == Some(&k);
        // This Cell's own Offer, under a lease epoch it held, to another Cell.
        let ok = h.source.cell == batch.cell
            && h.target.cell != batch.cell
            && h.source.lease_epoch <= batch.lease_epoch
            && h.entity == id
            && h.epoch == k
            && ctx.verify_offer(&c.offer)
            // The source's Commit, once it signed one, must verify (rev 4.2 §2.3; rev 4.3 §9.1 "Commit if present").
            && c.commit.is_none_or(|commit| {
                ctx.verify_commit(&CommittedLink {
                    header: c.offer.header,
                    signer: c.offer.signer,
                    commit,
                })
            })
            && ctx.in_bounds(batch.cell, c.record.kin.pos, rules.offer_copy_dilation_m)
            && (carried
                || (link_proves(
                    ctx,
                    rules,
                    batch.cell,
                    batch.writer,
                    batch.tick,
                    &c.record,
                    &c.inbound,
                ) && lineage_ok(ctx, batch.cell, id, &c.inbound, &c.lineage)));
        if !ok {
            return Err(BatchError::OfferCopy(id));
        }
    }
    let prev_tombs: HashSet<EntityId> = previous
        .map(|p| p.tombstones.iter().map(|t| t.entity).collect())
        .unwrap_or_default();
    let mut tombed = HashSet::with_capacity(batch.tombstones.len());
    for t in batch.tombstones.iter() {
        // A tombstone beside a record or an Offer copy of the same entity is contradictory evidence (an honest Cell
        // cancels the copy when it despawns): refused, so cold start never has to choose between them (FZ-27).
        if !tombed.insert(t.entity) || seen.contains(&t.entity) || copied.contains(&t.entity) {
            return Err(BatchError::Duplicate(t.entity));
        }
        if !(prev_epochs.contains_key(&t.entity) || prev_tombs.contains(&t.entity)) {
            return Err(BatchError::Tombstone(t.entity));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{OfferHeader, OfferSigner};
    use crate::schema::Kinematics;
    use vn_types::CellLeaseToken;
    use vn_types::codec::{decode_exact, encode_to_vec};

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

    struct Signer;
    impl OfferSigner for Signer {
        fn node(&self) -> NodeId {
            NodeId::new(1)
        }
        fn sign(&self, d: &Digest32) -> Signature64 {
            let mut s = [0u8; 64];
            s[..32].copy_from_slice(&d.0);
            Signature64(s)
        }
    }

    struct Ctx;
    impl BatchContext for Ctx {
        fn lease_holder(&self, cell: CellId, le: LeaseEpoch) -> Option<NodeId> {
            (le == LeaseEpoch::new(1)).then_some(NodeId::new(cell.get()))
        }
        fn in_bounds(&self, _c: CellId, pos: Vec3, m: f32) -> bool {
            pos.x.abs() <= 100.0 + m
        }
        fn verify_offer(&self, o: &SignedOffer) -> bool {
            o.signature.0[..32] == o.header.digest().0
        }
        fn verify_decision(&self, _d: DecisionId, _e: EntityId, _c: CellId) -> bool {
            false
        }
        fn verify_cm(&self, _d: &Digest32, _s: &Signature64) -> bool {
            false
        }
        fn id_block_admits(&self, e: EntityId, n: NodeId, _at: Tick) -> bool {
            e.get() < 100 && n == NodeId::new(2)
        }
    }

    fn rec(id: u64, x: f32, epoch: u32) -> EntityRecord {
        let mut r = EntityRecord::new(
            EntityId::new(id).unwrap(),
            0,
            Kinematics {
                pos: Vec3::new(x, 0.0, 0.0),
                ..Default::default()
            },
            Tick::new(100),
        );
        r.authority_epoch = AuthorityEpoch::new(epoch);
        r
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

    fn offer(id: u64, k: u32, target: u32) -> SignedOffer {
        OfferHeader {
            entity: EntityId::new(id).unwrap(),
            epoch: AuthorityEpoch::new(k),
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
        .sign(&Signer)
    }

    #[test]
    fn accepts_fresh_carried_and_linked() {
        let b1 = batch(
            200,
            vec![
                ce(rec(5, 0.0, 0), InboundLink::Fresh),
                ce(rec(500, 10.0, 4), InboundLink::Offer(offer(500, 3, 2))),
            ],
        );
        validate_batch(&b1, None, &Ctx, &BatchRules::default()).unwrap();
        // Entity 5 was despawned: its tombstone replaces its record (never both, C3).
        let kept: Vec<CheckpointEntity> = b1
            .entities
            .iter()
            .filter(|e| e.record.id != EntityId::new(5).unwrap())
            .cloned()
            .collect();
        let mut b2 = batch(350, kept);
        b2.tombstones = BoundedVec::new(vec![Tombstone {
            entity: EntityId::new(5).unwrap(),
            authority_epoch: AuthorityEpoch::ZERO,
            tick: Tick::new(300),
        }])
        .unwrap();
        validate_batch(&b2, Some(&b1), &Ctx, &BatchRules::default()).unwrap();
        let bytes = encode_to_vec(&b2, MAX_BATCH_BYTES).unwrap();
        assert_eq!(decode_exact::<CheckpointBatch>(&bytes).unwrap(), b2);
        // A tombstone next to a live record of the same entity is refused.
        let mut b3 = batch(400, b1.entities.as_slice().to_vec());
        b3.tombstones = b2.tombstones.clone();
        assert_eq!(
            validate_batch(&b3, Some(&b1), &Ctx, &BatchRules::default()),
            Err(BatchError::Duplicate(EntityId::new(5).unwrap()))
        );
    }

    /// FZ-27 (wave-3 hand-off): a batch that both retains an Offer copy of an entity and tombstones it is refused;
    /// before, it was accepted and cold start had to break the tie between the two.
    #[test]
    fn a_tombstone_beside_an_offer_copy_of_the_same_entity_is_refused() {
        let r = BatchRules::default();
        let e = EntityId::new(500).unwrap();
        let b1 = batch(
            200,
            vec![ce(rec(500, 10.0, 4), InboundLink::Offer(offer(500, 3, 2)))],
        );
        validate_batch(&b1, None, &Ctx, &r).unwrap();
        // Cell 2 offers 500 at k = 4 to Cell 3 and keeps the copy (carried from b1 at epoch 4).
        let out = OfferHeader {
            entity: e,
            epoch: AuthorityEpoch::new(4),
            source: CellLeaseToken {
                cell: CellId::new(2),
                lease_epoch: LeaseEpoch::new(1),
            },
            target: CellLeaseToken {
                cell: CellId::new(3),
                lease_epoch: LeaseEpoch::new(1),
            },
            decision: None,
            attempt: 1,
        }
        .sign(&Signer);
        let copy = OfferCopy {
            offer: out,
            record: rec(500, 10.0, 4),
            inbound: InboundLink::Offer(offer(500, 3, 2)),
            lineage: BoundedVec::new(vec![offer(500, 3, 2)]).unwrap(),
            commit: None,
        };
        let mut b2 = batch(300, vec![]);
        b2.offer_copies = BoundedVec::new(vec![copy]).unwrap();
        validate_batch(&b2, Some(&b1), &Ctx, &r).unwrap();
        b2.tombstones = BoundedVec::new(vec![Tombstone {
            entity: e,
            authority_epoch: AuthorityEpoch::new(4),
            tick: Tick::new(290),
        }])
        .unwrap();
        assert_eq!(
            validate_batch(&b2, Some(&b1), &Ctx, &r),
            Err(BatchError::Duplicate(e))
        );
    }

    #[test]
    fn refuses_poisoned_batches() {
        let r = BatchRules::default();
        // Out of bounds.
        let b = batch(200, vec![ce(rec(5, 9000.0, 0), InboundLink::Fresh)]);
        assert_eq!(
            validate_batch(&b, None, &Ctx, &r),
            Err(BatchError::Bounds(EntityId::new(5).unwrap()))
        );
        // Foreign id claimed fresh.
        let b = batch(200, vec![ce(rec(5000, 0.0, 0), InboundLink::Fresh)]);
        assert!(matches!(
            validate_batch(&b, None, &Ctx, &r),
            Err(BatchError::Link(_))
        ));
        // Inflated epoch: link at k = 3 but record claims 9.
        let b = batch(
            200,
            vec![ce(rec(500, 0.0, 9), InboundLink::Offer(offer(500, 3, 2)))],
        );
        assert!(matches!(
            validate_batch(&b, None, &Ctx, &r),
            Err(BatchError::Link(_))
        ));
        // Offer naming another target.
        let b = batch(
            200,
            vec![ce(rec(500, 0.0, 4), InboundLink::Offer(offer(500, 3, 7)))],
        );
        assert!(matches!(
            validate_batch(&b, None, &Ctx, &r),
            Err(BatchError::Link(_))
        ));
        // Foreign tombstone.
        let mut b = batch(200, vec![]);
        b.tombstones = BoundedVec::new(vec![Tombstone {
            entity: EntityId::new(77).unwrap(),
            authority_epoch: AuthorityEpoch::ZERO,
            tick: Tick::new(1),
        }])
        .unwrap();
        assert!(matches!(
            validate_batch(&b, None, &Ctx, &r),
            Err(BatchError::Tombstone(_))
        ));
        // Wrong writer.
        let mut b = batch(200, vec![]);
        b.writer = NodeId::new(9);
        assert_eq!(
            validate_batch(&b, None, &Ctx, &r),
            Err(BatchError::NotHolder)
        );
        // Stamp must advance.
        let b1 = batch(200, vec![]);
        assert_eq!(
            validate_batch(&b1, Some(&b1), &Ctx, &r),
            Err(BatchError::Header)
        );
    }
}
