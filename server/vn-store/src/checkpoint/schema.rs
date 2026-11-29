// SPDX-License-Identifier: MIT OR Apache-2.0
//! The checkpoint batch schema (ADR-0008 §D4; contracts C1-C3, C6) with its bounded, panic-free codec.
//!
//! `{CellId, AuthSpaceId, lease_epoch, tick, entities[], offer_copies[], tombstones[]}`; an entity carries
//! `{EntityId, authority_epoch, position, inbound link, components}`.
//!
//! Provisional home (reported): ADR-0008 §D4 makes this a fuzz-decoded `vn-proto` schema. `vn-proto` is being
//! written in parallel this wave, so the schema lives here until it can move; its message type id is
//! `[INVENTED]` pending the `vn-proto` registry. The Offer digest layout is equally provisional until `vn-repl`
//! defines the Offer (contracts A3 "signature … over the Offer digest (entity, k, source cell and lease_epoch,
//! target cell, decision id)").

use vn_types::codec::{self, Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedBytes, BoundedVec, CellId, CellLeaseToken, CheckpointStamp,
    EntityId, LeaseEpoch, MessageType, SchemaVersion, Tick, TickSpan, Vec3, Versioned,
};

/// C1: one checkpoint per Cell per C = 5 s `[INVENTED]`.
pub const CHECKPOINT_INTERVAL: TickSpan = TickSpan::from_secs(5);
/// Tombstones ride for 3C (contracts C3).
pub const TOMBSTONE_RETENTION: TickSpan = TickSpan::from_secs(15);
/// C2 planning load: ≤4 KB per player per interval `[INVENTED]`.
pub const PLAYER_BUDGET_BYTES: usize = 4096;
/// ADR-0008 §D4: one batch is ≤8 MiB `[INVENTED]`.
pub const MAX_BATCH_BYTES: usize = 8 << 20;
/// Records per batch `[INVENTED]`: 8 MiB / 4 KB ≈ 2,048 players plus non-player entities.
pub const MAX_ENTITIES: usize = 16_384;
/// Retained Offer copies per batch `[INVENTED]`.
pub const MAX_OFFER_COPIES: usize = 4_096;
/// Tombstones per batch `[INVENTED]`.
pub const MAX_TOMBSTONES: usize = 16_384;
/// Component bytes per entity record or Offer copy `[INVENTED]`.
pub const MAX_COMPONENT_BYTES: usize = 64 << 10;
/// Message type of [`CheckpointBatch`] `[INVENTED]` (pending the `vn-proto` registry).
pub const CHECKPOINT_BATCH_TYPE: MessageType = MessageType::new(0x7101);

/// Axis-aligned leased bounds of a Cell (a k-d leaf clipped to its Region, ADR-0003 §D1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Aabb {
    /// Minimum corner.
    pub min: Vec3,
    /// Maximum corner.
    pub max: Vec3,
}

impl Aabb {
    /// A box from two finite corners with `min ≤ max` on every axis.
    pub fn new(min: Vec3, max: Vec3) -> Option<Self> {
        let ok = min.is_finite()
            && max.is_finite()
            && min.x <= max.x
            && min.y <= max.y
            && min.z <= max.z;
        ok.then_some(Self { min, max })
    }
    /// True if `p` lies inside (inclusive). Non-finite points are never inside.
    pub fn contains(&self, p: Vec3) -> bool {
        p.is_finite()
            && p.x >= self.min.x
            && p.x <= self.max.x
            && p.y >= self.min.y
            && p.y <= self.max.y
            && p.z >= self.min.z
            && p.z <= self.max.z
    }
    /// The box grown by `h` metres on every side (A3 dilation: hysteresis H, 300 m in approach strips).
    pub fn dilated(&self, h: f32) -> Self {
        let h = if h.is_finite() && h > 0.0 { h } else { 0.0 };
        Self {
            min: Vec3::new(self.min.x - h, self.min.y - h, self.min.z - h),
            max: Vec3::new(self.max.x + h, self.max.y + h, self.max.z + h),
        }
    }
}

impl Encode for Aabb {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.min.encode(w)?;
        self.max.encode(w)
    }
}
impl<'de> Decode<'de> for Aabb {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let min = Vec3::decode(r)?;
        let max = Vec3::decode(r)?;
        Aabb::new(min, max).ok_or(DecodeError::InvalidValue { what: "Aabb" })
    }
}

/// The terms of an authority Offer, signed by the source (contracts A3 pair continuity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OfferTerms {
    /// The entity.
    pub entity: EntityId,
    /// The entity's epoch *k* at the source.
    pub epoch: AuthorityEpoch,
    /// The source Cell and its lease epoch.
    pub source: CellLeaseToken,
    /// The target Cell.
    pub target: CellId,
    /// The placer decision id for discontinuous moves; 0 for a plain handoff.
    pub decision_id: u64,
}

impl OfferTerms {
    /// The Offer digest: BLAKE3 in derive-key mode over the canonical encoding `[INVENTED]` layout.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("vinetwork 2026-11 offer digest v1");
        h.update(&self.entity.get().to_le_bytes());
        h.update(&self.epoch.get().to_le_bytes());
        h.update(&self.source.cell.get().to_le_bytes());
        h.update(&self.source.lease_epoch.get().to_le_bytes());
        h.update(&self.target.get().to_le_bytes());
        h.update(&self.decision_id.to_le_bytes());
        *h.finalize().as_bytes()
    }
}

impl Encode for OfferTerms {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        self.epoch.encode(w)?;
        self.source.encode(w)?;
        self.target.encode(w)?;
        w.write_u64(self.decision_id)
    }
}
impl<'de> Decode<'de> for OfferTerms {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity: EntityId::decode(r)?,
            epoch: AuthorityEpoch::decode(r)?,
            source: CellLeaseToken::decode(r)?,
            target: CellId::decode(r)?,
            decision_id: r.read_u64()?,
        })
    }
}

/// An Offer with the source's signature over [`OfferTerms::digest`] (its certificate key; Ed25519).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignedOffer {
    /// What was offered.
    pub terms: OfferTerms,
    /// Signature over the digest.
    pub signature: [u8; 64],
}

impl Encode for SignedOffer {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.terms.encode(w)?;
        self.signature.encode(w)
    }
}
impl<'de> Decode<'de> for SignedOffer {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            terms: OfferTerms::decode(r)?,
            signature: <[u8; 64]>::decode(r)?,
        })
    }
}

/// How an entity record came to this Cell (contracts C6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InboundLink {
    /// Held at the same epoch in this Cell's previous batch.
    Held,
    /// Created here from an id block granted to the writer's node (epoch 0).
    Fresh,
    /// Arrived by a handoff: the source's signed Offer at *k*; the record is at *k* + 1.
    Offer(SignedOffer),
    /// Arrived by a discontinuous move: a cell-manager decision id (PlaceDecision, teleport epoch).
    Decision {
        /// The decision id from the cm's signed decision stream.
        decision_id: u64,
    },
    /// Placed here by a cell-manager `Resolve`; the record carries the Resolve's epoch.
    Resolve {
        /// The Resolve's decision id.
        decision_id: u64,
    },
}

impl Encode for InboundLink {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::Held => w.write_u8(0),
            Self::Fresh => w.write_u8(1),
            Self::Offer(o) => {
                w.write_u8(2)?;
                o.encode(w)
            }
            Self::Decision { decision_id } => {
                w.write_u8(3)?;
                w.write_u64(*decision_id)
            }
            Self::Resolve { decision_id } => {
                w.write_u8(4)?;
                w.write_u64(*decision_id)
            }
        }
    }
}
impl<'de> Decode<'de> for InboundLink {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(Self::Held),
            1 => Ok(Self::Fresh),
            2 => Ok(Self::Offer(SignedOffer::decode(r)?)),
            3 => Ok(Self::Decision {
                decision_id: r.read_u64()?,
            }),
            4 => Ok(Self::Resolve {
                decision_id: r.read_u64()?,
            }),
            _ => Err(DecodeError::InvalidValue {
                what: "InboundLink",
            }),
        }
    }
}

/// One checkpointed entity.
#[derive(Debug, Clone, PartialEq)]
pub struct EntityRecord {
    /// The entity.
    pub entity: EntityId,
    /// Its authority epoch in this Cell.
    pub authority_epoch: AuthorityEpoch,
    /// Its position (finite; checked against the dilated leased bounds).
    pub position: Vec3,
    /// How it arrived.
    pub link: InboundLink,
    /// Opaque component, timer and link state (owned by the cell worker's schema).
    pub components: BoundedBytes<MAX_COMPONENT_BYTES>,
}

impl Encode for EntityRecord {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        self.authority_epoch.encode(w)?;
        self.position.encode(w)?;
        self.link.encode(w)?;
        self.components.encode(w)
    }
}
impl<'de> Decode<'de> for EntityRecord {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity: EntityId::decode(r)?,
            authority_epoch: AuthorityEpoch::decode(r)?,
            position: Vec3::decode(r)?,
            link: InboundLink::decode(r)?,
            components: BoundedBytes::decode(r)?,
        })
    }
}

/// A retained outgoing Offer copy (contracts C3): rides until the target's acknowledging checkpoint is ≥ C old.
///
/// It carries how this Cell obtained the entity at the offered epoch *k* (`inbound`), because a Cell can sign any
/// Offer with its own key: without proof that it held the entity at *k*, a Byzantine writer could plant an Offer
/// copy for an entity it never held and capture it at the next cold start (T-44). `[INVENTED]` field, not in
/// ADR-0008 §D4's list; reported.
#[derive(Debug, Clone, PartialEq)]
pub struct OfferCopy {
    /// The signed Offer this Cell sent.
    pub offer: SignedOffer,
    /// How this Cell held the entity at the offered epoch (same rules as a record's link).
    pub inbound: InboundLink,
    /// The entity state as offered.
    pub state: BoundedBytes<MAX_COMPONENT_BYTES>,
}

impl Encode for OfferCopy {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.offer.encode(w)?;
        self.inbound.encode(w)?;
        self.state.encode(w)
    }
}
impl<'de> Decode<'de> for OfferCopy {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            offer: SignedOffer::decode(r)?,
            inbound: InboundLink::decode(r)?,
            state: BoundedBytes::decode(r)?,
        })
    }
}

/// A despawn tombstone `{EntityId, authority_epoch}` kept for 3C (contracts C3), with its despawn tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tombstone {
    /// The despawned entity.
    pub entity: EntityId,
    /// Its epoch at despawn.
    pub authority_epoch: AuthorityEpoch,
    /// Despawn tick (retention is measured from it).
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
    /// The writing Cell.
    pub cell: CellId,
    /// Its authority space.
    pub auth_space: AuthSpaceId,
    /// The writer's lease epoch on the Cell.
    pub lease_epoch: LeaseEpoch,
    /// The tick the batch was cut at.
    pub tick: Tick,
    /// Entity records.
    pub entities: BoundedVec<EntityRecord, MAX_ENTITIES>,
    /// Retained Offer copies.
    pub offer_copies: BoundedVec<OfferCopy, MAX_OFFER_COPIES>,
    /// Despawn tombstones.
    pub tombstones: BoundedVec<Tombstone, MAX_TOMBSTONES>,
}

impl CheckpointBatch {
    /// The `(lease_epoch, tick)` stamp the fence floor orders by (ADR-0008 §D4).
    pub fn stamp(&self) -> CheckpointStamp {
        CheckpointStamp {
            lease_epoch: self.lease_epoch,
            tick: self.tick,
        }
    }
    /// The writer's fencing token.
    pub fn token(&self) -> CellLeaseToken {
        CellLeaseToken {
            cell: self.cell,
            lease_epoch: self.lease_epoch,
        }
    }
    /// Encodes the batch (≤ [`MAX_BATCH_BYTES`]).
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        codec::encode_versioned(self)
    }
    /// Decodes a batch at the current schema version (bounded, panic-free; refuses trailing bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        codec::decode_versioned(Self::VERSION, bytes)
    }
}

impl Encode for CheckpointBatch {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.cell.encode(w)?;
        self.auth_space.encode(w)?;
        self.lease_epoch.encode(w)?;
        self.tick.encode(w)?;
        self.entities.encode(w)?;
        self.offer_copies.encode(w)?;
        self.tombstones.encode(w)
    }
}

impl Versioned for CheckpointBatch {
    const TYPE: MessageType = CHECKPOINT_BATCH_TYPE;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = MAX_BATCH_BYTES;

    fn decode_body(_version: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        // Version 1 is the first; N−1 (0) never existed, so both accepted versions share this layout.
        Ok(Self {
            cell: CellId::decode(r)?,
            auth_space: AuthSpaceId::decode(r)?,
            lease_epoch: LeaseEpoch::decode(r)?,
            tick: Tick::decode(r)?,
            entities: BoundedVec::decode(r)?,
            offer_copies: BoundedVec::decode(r)?,
            tombstones: BoundedVec::decode(r)?,
        })
    }
}
