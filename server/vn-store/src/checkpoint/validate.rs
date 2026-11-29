// SPDX-License-Identifier: MIT OR Apache-2.0
//! Write-time validation of checkpoint batches (contracts C6; ADR-0008 §D4; threat model T-44, FZ-27).
//!
//! Batches are writer-chosen, so the store checks every record against the cell manager's lease table as it follows
//! it, before the batch is proposed to Raft. A failing batch is refused with a `repl` security event and captures
//! nothing, now or at the next cold start:
//!
//! 1. the writer is the current lease holder of the Cell at the batch's `lease_epoch`, in the right authority space;
//! 2. the batch stamp `(lease_epoch, tick)` exceeds the Cell's stored one, and its tick is not in the future;
//! 3. every position lies in the writer's leased bounds dilated as in A3;
//! 4. an entity absent from the Cell's previous batch carries its inbound link at exactly *k* + 1 (signed Offer
//!    naming this Cell, a cm decision id, or a Resolve) or is fresh from an id block granted to the writer's node
//!    within its issue window; `Held` is accepted only for an entity the previous batch held at the same epoch;
//! 5. an Offer copy names an Offer this Cell signed to another Cell, and either was retained from the previous
//!    batch or carries an inbound link proving the Cell held the entity at the offered epoch (rule 4 again);
//! 6. a tombstone names only an entity the Cell's previous batch held (record or retained tombstone) at that epoch.
//!
//! The checks are deterministic in their inputs; signature checks are delegated to a [`LinkVerifier`] (the store
//! child holds the signed membership with the child certificate keys; ADR-0002 §D9).

use std::collections::{BTreeMap, BTreeSet};

use vn_types::{
    AuthSpaceId, AuthorityEpoch, CellId, ENTITY_ID_BLOCK_ACCEPT_GRACE, EntityId, EntityIdBlock,
    LeaseEpoch, NodeId, Tick, TickSpan,
};

use super::schema::{Aabb, CHECKPOINT_INTERVAL, CheckpointBatch, InboundLink, SignedOffer};

/// Largest forward clock skew accepted on a batch tick `[INVENTED]` (B8 drift budget, rounded up).
pub const MAX_FUTURE_SKEW: TickSpan = TickSpan::from_secs(1);

/// The store's view of one Cell lease (from the cell manager's partition map, B4).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LeaseView {
    /// Holder node.
    pub holder: NodeId,
    /// Current lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// Authority space of the Cell.
    pub auth_space: AuthSpaceId,
    /// Leased bounds.
    pub bounds: Aabb,
    /// A3 dilation in metres (hysteresis H; 300 m in approach strips).
    pub dilation_m: f32,
}

/// EntityId block grants as the store follows them.
pub trait IdBlocks: Send + Sync {
    /// The grant of the block containing `entity`, if known.
    fn block_for(&self, entity: EntityId) -> Option<EntityIdBlock>;
}

impl IdBlocks for BTreeMap<u64, EntityIdBlock> {
    fn block_for(&self, entity: EntityId) -> Option<EntityIdBlock> {
        self.get(&vn_types::EntityIdBlockIndex::of(entity).get())
            .copied()
    }
}

/// Verifies inbound links. Implementations check signatures against the signed membership and decision ids
/// against the cm's signed decision stream.
pub trait LinkVerifier: Send + Sync {
    /// The source's signature over the Offer digest is valid for the source Cell's holder at that lease epoch.
    fn offer_signed(&self, offer: &SignedOffer) -> bool;
    /// `decision_id` is a cm decision moving `entity` into `into` at `epoch`.
    fn decision(
        &self,
        entity: EntityId,
        decision_id: u64,
        into: CellId,
        epoch: AuthorityEpoch,
    ) -> bool;
    /// `decision_id` is a cm Resolve naming `winner` for `entity` at `epoch`.
    fn resolve(
        &self,
        entity: EntityId,
        decision_id: u64,
        winner: CellId,
        epoch: AuthorityEpoch,
    ) -> bool;
}

/// Why a batch was refused. Each maps to a `repl` security event (threat model §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Rejection {
    /// No lease is known for the Cell, or the writer is not its holder at that epoch (`stale_lease`).
    #[error("writer is not the current lease holder")]
    NotHolder,
    /// The batch names another authority space than the lease.
    #[error("authority space mismatch")]
    WrongAuthSpace,
    /// The lease epoch is below the Cell's fence floor (`stale_lease`).
    #[error("lease epoch below the fence floor {floor:?}")]
    Fenced {
        /// The floor.
        floor: LeaseEpoch,
    },
    /// The stamp does not exceed the stored one.
    #[error("stamp does not exceed the stored checkpoint")]
    StaleStamp,
    /// The batch tick lies in the future.
    #[error("batch tick in the future")]
    FutureTick,
    /// A position outside the dilated leased bounds (`bounds_fail`).
    #[error("entity {0:?} outside the dilated leased bounds")]
    OutOfBounds(EntityId),
    /// The same entity appears twice (records, Offer copies or tombstones).
    #[error("entity {0:?} appears twice")]
    Duplicate(EntityId),
    /// `Held` for an entity the previous batch did not hold at that epoch (`pair_violation`).
    #[error("entity {0:?} claimed as held without being held")]
    NotHeld(EntityId),
    /// The record epoch is not the link's epoch (`pair_violation`).
    #[error("entity {0:?} epoch does not follow its link")]
    EpochMismatch(EntityId),
    /// The inbound link does not verify (`pair_violation`).
    #[error("entity {0:?} has an invalid inbound link")]
    InvalidLink(EntityId),
    /// A fresh id not from a block granted to the writer within its window (`unseen_id_reject`).
    #[error("entity {0:?} is not a fresh id of the writer's node")]
    ForeignId(EntityId),
    /// An Offer copy for an Offer this Cell could not have sent (`pair_violation`).
    #[error("entity {0:?} has a foreign Offer copy")]
    ForeignOffer(EntityId),
    /// A tombstone for an entity this Cell did not hold (`pair_violation`).
    #[error("entity {0:?} has a foreign tombstone")]
    ForeignTombstone(EntityId),
}

impl Rejection {
    /// The `repl` security event name (threat model §9).
    pub const fn event(self) -> &'static str {
        match self {
            Self::NotHolder
            | Self::Fenced { .. }
            | Self::StaleStamp
            | Self::WrongAuthSpace
            | Self::FutureTick => "stale_lease",
            Self::OutOfBounds(_) => "bounds_fail",
            Self::ForeignId(_) => "unseen_id_reject",
            Self::Duplicate(_)
            | Self::NotHeld(_)
            | Self::EpochMismatch(_)
            | Self::InvalidLink(_)
            | Self::ForeignOffer(_)
            | Self::ForeignTombstone(_) => "pair_violation",
        }
    }
}

/// Everything validation needs besides the batch.
pub struct ValidationInput<'a> {
    /// The authenticated sender node (B4: from the link's certificate).
    pub writer: NodeId,
    /// The lease the store follows for the batch's Cell.
    pub lease: Option<&'a LeaseView>,
    /// The Cell's fence floor.
    pub floor: Option<LeaseEpoch>,
    /// The Cell's previous (latest stored) batch.
    pub prev: Option<&'a CheckpointBatch>,
    /// Id block grants.
    pub ids: &'a dyn IdBlocks,
    /// Link verification.
    pub links: &'a dyn LinkVerifier,
    /// The store leader's current tick.
    pub now: Tick,
}

fn fresh_ok(
    block: Option<EntityIdBlock>,
    entity: EntityId,
    writer: NodeId,
    batch_tick: Tick,
) -> bool {
    match block {
        Some(b) => {
            // Issued within the window, checkpointed at most one interval (+ grace) after it closed.
            let latest = b
                .issue_deadline()
                .saturating_add(CHECKPOINT_INTERVAL)
                .saturating_add(ENTITY_ID_BLOCK_ACCEPT_GRACE);
            b.node == writer
                && b.contains(entity)
                && batch_tick >= b.grant_tick
                && batch_tick < latest
        }
        None => false,
    }
}

struct Context<'a> {
    batch: &'a CheckpointBatch,
    input: &'a ValidationInput<'a>,
    prev_held: BTreeMap<EntityId, AuthorityEpoch>,
}

impl Context<'_> {
    /// Checks that this Cell legitimately holds `entity` at `epoch` through `link` (C6 rule 4).
    fn check_link(
        &self,
        entity: EntityId,
        epoch: AuthorityEpoch,
        link: &InboundLink,
    ) -> Result<(), Rejection> {
        let cell = self.batch.cell;
        match link {
            InboundLink::Held => {
                if self.prev_held.get(&entity) != Some(&epoch) {
                    return Err(Rejection::NotHeld(entity));
                }
            }
            InboundLink::Fresh => {
                // A fresh id is new to the world: never held here before, epoch 0, from the writer's block.
                if self.prev_held.contains_key(&entity) || epoch != AuthorityEpoch::ZERO {
                    return Err(Rejection::EpochMismatch(entity));
                }
                if !fresh_ok(
                    self.input.ids.block_for(entity),
                    entity,
                    self.input.writer,
                    self.batch.tick,
                ) {
                    return Err(Rejection::ForeignId(entity));
                }
            }
            InboundLink::Offer(offer) => {
                let t = &offer.terms;
                if t.entity != entity || t.target != cell || t.source.cell == cell {
                    return Err(Rejection::InvalidLink(entity));
                }
                if !epoch.is_pair_successor_of(t.epoch) {
                    return Err(Rejection::EpochMismatch(entity));
                }
                if !self.input.links.offer_signed(offer) {
                    return Err(Rejection::InvalidLink(entity));
                }
            }
            InboundLink::Decision { decision_id } => {
                if !self.input.links.decision(entity, *decision_id, cell, epoch) {
                    return Err(Rejection::InvalidLink(entity));
                }
            }
            InboundLink::Resolve { decision_id } => {
                if !self.input.links.resolve(entity, *decision_id, cell, epoch) {
                    return Err(Rejection::InvalidLink(entity));
                }
            }
        }
        Ok(())
    }
}

/// Validates `batch` (contracts C6). `Ok(())` means it may be proposed.
pub fn validate_batch(
    batch: &CheckpointBatch,
    input: &ValidationInput<'_>,
) -> Result<(), Rejection> {
    let lease = input.lease.ok_or(Rejection::NotHolder)?;
    if lease.holder != input.writer || lease.lease_epoch != batch.lease_epoch {
        return Err(Rejection::NotHolder);
    }
    if lease.auth_space != batch.auth_space {
        return Err(Rejection::WrongAuthSpace);
    }
    if let Some(floor) = input.floor
        && batch.lease_epoch < floor
    {
        return Err(Rejection::Fenced { floor });
    }
    if let Some(prev) = input.prev
        && batch.stamp() <= prev.stamp()
    {
        return Err(Rejection::StaleStamp);
    }
    if batch.tick > input.now.saturating_add(MAX_FUTURE_SKEW) {
        return Err(Rejection::FutureTick);
    }

    // The previous batch's holdings: records, retained tombstones and retained Offer copies.
    let mut ctx = Context {
        batch,
        input,
        prev_held: BTreeMap::new(),
    };
    let mut prev_tombs: BTreeMap<EntityId, AuthorityEpoch> = BTreeMap::new();
    let mut prev_offers: BTreeSet<SignedOfferKey> = BTreeSet::new();
    if let Some(prev) = input.prev {
        for r in &prev.entities {
            ctx.prev_held.insert(r.entity, r.authority_epoch);
        }
        for t in &prev.tombstones {
            prev_tombs.insert(t.entity, t.authority_epoch);
        }
        for o in &prev.offer_copies {
            prev_offers.insert(SignedOfferKey::of(&o.offer));
        }
    }

    let bounds = lease.bounds.dilated(lease.dilation_m);
    let mut seen: BTreeSet<EntityId> = BTreeSet::new();
    for r in &batch.entities {
        if !seen.insert(r.entity) {
            return Err(Rejection::Duplicate(r.entity));
        }
        if !bounds.contains(r.position) {
            return Err(Rejection::OutOfBounds(r.entity));
        }
        ctx.check_link(r.entity, r.authority_epoch, &r.link)?;
    }

    let mut offered: BTreeSet<EntityId> = BTreeSet::new();
    for o in &batch.offer_copies {
        let t = &o.offer.terms;
        if !offered.insert(t.entity) {
            return Err(Rejection::Duplicate(t.entity));
        }
        // This Cell's own Offer, under a lease epoch it held, to another Cell, with a valid signature.
        if t.source.cell != batch.cell
            || t.target == batch.cell
            || t.source.lease_epoch > batch.lease_epoch
        {
            return Err(Rejection::ForeignOffer(t.entity));
        }
        if !input.links.offer_signed(&o.offer) {
            return Err(Rejection::ForeignOffer(t.entity));
        }
        // Retained from the previous batch, or proven held at k by its inbound link.
        if !prev_offers.contains(&SignedOfferKey::of(&o.offer)) {
            ctx.check_link(t.entity, t.epoch, &o.inbound)
                .map_err(|_| Rejection::ForeignOffer(t.entity))?;
        }
    }

    let mut tombed: BTreeSet<EntityId> = BTreeSet::new();
    for t in &batch.tombstones {
        if !tombed.insert(t.entity) || seen.contains(&t.entity) {
            return Err(Rejection::Duplicate(t.entity));
        }
        let was_held = ctx.prev_held.get(&t.entity) == Some(&t.authority_epoch);
        let retained = prev_tombs.get(&t.entity) == Some(&t.authority_epoch);
        if !(was_held || retained) {
            return Err(Rejection::ForeignTombstone(t.entity));
        }
    }
    Ok(())
}

/// Identity of a signed Offer for set membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SignedOfferKey([u8; 32]);

impl SignedOfferKey {
    fn of(o: &SignedOffer) -> Self {
        Self(o.terms.digest())
    }
}
