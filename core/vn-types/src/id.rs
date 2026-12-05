// SPDX-License-Identifier: MIT OR Apache-2.0
//! Identifier types (contracts rev 3 §2.5) with validated constructors.
//!
//! | Type | Width / range | Allocated by | Visible to |
//! |---|---|---|---|
//! | [`WorldId`] | u64, random | `vn world init` | everyone |
//! | [`RegionId`], [`LayerGroupId`] | u16 | region data | server scripts |
//! | [`LayerIndex`] | u8, 0 = base | placer | internal |
//! | [`SpaceId`] | 1 ≤ id < 2^53, base = 1 | cell manager | server scripts (via [`SpaceRef`]) |
//! | [`AuthSpaceId`], [`CellId`] | u64, u32 | cell manager | internal |
//! | [`InteriorId`] | u32 | map data / adapter | server scripts |
//! | [`EntityId`] | 1 ≤ id < 2^53, time-scoped blocks of 2^16 | cell manager | server scripts |
//! | [`WireEntityId`] | 1 ≤ id < 2^53, keyed permutation of EntityId | gateways | clients |
//! | [`PlayerId`] | 1 ≤ id < 2^53, random | `auth` | server scripts, own client |
//! | [`SessionId`] | 1 ≤ id < 2^53, monotonic | `auth` at `/join` | scripts, own client |
//! | [`ClientSlot`] | 9-bit slot + 3-bit generation | gateway | wire |
//! | [`NodeId`] | u32 | cell manager at enrollment | internal |
//!
//! All 53-bit ids are bounded so they survive a round trip through an IEEE-754 double (Luau and TypeScript
//! numbers). Zero is reserved in every 53-bit space: contracts §2.5 states `1 ≤ id` for EntityId and `base = 1` for
//! SpaceId; applying the same rule to PlayerId (ADR-0008 §D3 derives `1 + …`) and SessionId is `[INVENTED]`
//! consistency, so `0` can never be confused with "unset".
//!
//! [`EntityId`] and [`WireEntityId`] are distinct types on purpose: a gateway must translate every id before it
//! reaches a client (ADR-0002 §D5), and the type system keeps the two from being mixed up.

use core::fmt;
use core::num::NonZeroU64;

use crate::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use crate::time::{Tick, TickSpan};

/// Exclusive upper bound of every 53-bit id space (`2^53`).
pub const ID53_LIMIT: u64 = 1 << 53;
/// Largest valid value in a 53-bit id space (`2^53 − 1`).
pub const ID53_MAX: u64 = ID53_LIMIT - 1;

/// An id failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdError {
    /// Zero is reserved in this id space.
    #[error("{kind} must not be zero")]
    Zero {
        /// Name of the id type.
        kind: &'static str,
    },
    /// The value is above the id space's maximum.
    #[error("{kind} {value} exceeds the maximum {max}")]
    OutOfRange {
        /// Name of the id type.
        kind: &'static str,
        /// Rejected value.
        value: u64,
        /// Largest valid value.
        max: u64,
    },
    /// The value is well-formed but inconsistent with a related field.
    #[error("{kind}: {reason}")]
    Inconsistent {
        /// Name of the id type.
        kind: &'static str,
        /// What is inconsistent.
        reason: &'static str,
    },
}

macro_rules! id53 {
    ($(#[$meta:meta])* $name:ident, $kind:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct $name(NonZeroU64);

        impl $name {
            /// The smallest valid id (1).
            pub const MIN: Self = Self(NonZeroU64::MIN);
            /// The largest valid id (2^53 − 1).
            pub const MAX: Self = match NonZeroU64::new(ID53_MAX) {
                Some(v) => Self(v),
                None => Self(NonZeroU64::MIN),
            };

            /// Validates `value`: `1 ≤ value < 2^53`.
            pub const fn new(value: u64) -> Result<Self, IdError> {
                if value > ID53_MAX {
                    return Err(IdError::OutOfRange { kind: $kind, value, max: ID53_MAX });
                }
                match NonZeroU64::new(value) {
                    Some(v) => Ok(Self(v)),
                    None => Err(IdError::Zero { kind: $kind }),
                }
            }

            /// The raw value.
            pub const fn get(self) -> u64 {
                self.0.get()
            }
        }

        impl TryFrom<u64> for $name {
            type Error = IdError;
            fn try_from(value: u64) -> Result<Self, IdError> {
                Self::new(value)
            }
        }
        impl From<$name> for u64 {
            fn from(id: $name) -> u64 {
                id.get()
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($kind, "({})"), self.get())
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.get())
            }
        }
        impl Encode for $name {
            fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
                w.write_u64(self.get())
            }
        }
        impl<'de> Decode<'de> for $name {
            fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
                Ok(Self::new(r.read_u64()?)?)
            }
        }
        #[cfg(feature = "serde")]
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_u64(self.get())
            }
        }
        #[cfg(feature = "serde")]
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let raw = <u64 as serde::Deserialize>::deserialize(d)?;
                Self::new(raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

macro_rules! id_plain {
    ($(#[$meta:meta])* $name:ident, $ty:ty, $kind:literal, $write:ident, $read:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct $name($ty);

        impl $name {
            /// Wraps a raw value; every value of the underlying width is valid.
            pub const fn new(value: $ty) -> Self {
                Self(value)
            }
            /// The raw value.
            pub const fn get(self) -> $ty {
                self.0
            }
        }

        impl From<$ty> for $name {
            fn from(value: $ty) -> Self {
                Self(value)
            }
        }
        impl From<$name> for $ty {
            fn from(id: $name) -> $ty {
                id.0
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($kind, "({})"), self.0)
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
        impl Encode for $name {
            fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
                w.$write(self.0)
            }
        }
        impl<'de> Decode<'de> for $name {
            fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
                Ok(Self(r.$read()?))
            }
        }
        #[cfg(feature = "serde")]
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                serde::Serialize::serialize(&self.0, s)
            }
        }
        #[cfg(feature = "serde")]
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                <$ty as serde::Deserialize>::deserialize(d).map(Self)
            }
        }
    };
}

id53!(
    /// A networked entity (contracts §2.5): `1 ≤ id < 2^53`, issued from time-scoped [`EntityIdBlock`]s, never reused
    /// (also across restore, S6), stable across handoff, Space changes and reconnect. Never sent to clients: gateways
    /// translate it to a [`WireEntityId`].
    EntityId,
    "EntityId"
);
id53!(
    /// The client-visible form of an [`EntityId`]: a keyed Feistel permutation computed by gateways (contracts §2.5,
    /// ADR-0002 §D5). `1 ≤ id < 2^53`.
    WireEntityId,
    "WireEntityId"
);
id53!(
    /// A player of one world (contracts §2.5): random-looking, assigned by `auth` at the first join per
    /// (account, world), unlinkable across worlds. `1 ≤ id < 2^53`.
    PlayerId,
    "PlayerId"
);
id53!(
    /// One session (contracts §2.5): monotonic, issued by `auth` at `/join`; also the netcode client id
    /// (ADR-0002 §D3). `1 ≤ id < 2^53`.
    SessionId,
    "SessionId"
);
id53!(
    /// A logical Space (contracts §2.1, §2.5): what scripts, placer, locks and scopes see. `1 ≤ id < 2^53`; the base
    /// Space is [`SpaceId::BASE`] (1); never reused.
    SpaceId,
    "SpaceId"
);

impl SpaceId {
    /// The world-wide base Space (contracts §2.5: "base = 1").
    pub const BASE: SpaceId = SpaceId(NonZeroU64::MIN);

    /// True for the base Space.
    pub const fn is_base(self) -> bool {
        self.get() == 1
    }
}

id_plain!(
    /// One persistent world (contracts §0, §2.5): random u64 chosen by `vn world init`.
    WorldId,
    u64,
    "WorldId",
    write_u64,
    read_u64
);
id_plain!(
    /// An authority space (contracts §2.1, §2.5): internal unit of cell leases, partition keys and checkpoints
    /// (a Region-layer, shared-interior copy or Instance). Never reused; never sent to clients (L10).
    AuthSpaceId,
    u64,
    "AuthSpaceId",
    write_u64,
    read_u64
);
id_plain!(
    /// A Cell (contracts §2.1, §2.5): load-driven leaf of one authority space; never reused; never sent to clients.
    CellId,
    u32,
    "CellId",
    write_u32,
    read_u32
);
id_plain!(
    /// A node (one `vn-server` process with a certificate; contracts §2.1, §2.5), assigned at enrollment.
    NodeId,
    u32,
    "NodeId",
    write_u32,
    read_u32
);
id_plain!(
    /// A Region (contracts §2.1, §2.5): static map polygon in one County; stable (R1, G6).
    RegionId,
    u16,
    "RegionId",
    write_u16,
    read_u16
);
id_plain!(
    /// A layer group (contracts §2.1 G1-G7): Regions that open and drain layers together.
    LayerGroupId,
    u16,
    "LayerGroupId",
    write_u16,
    read_u16
);
id_plain!(
    /// A static interior (contracts §2.1, §2.5), from map data or the adapter.
    InteriorId,
    u32,
    "InteriorId",
    write_u32,
    read_u32
);
id_plain!(
    /// Layer index *i* within a layer group (contracts §2.1, §2.5): u8, `0` = base layer, reused after drain.
    /// Internal only: never sent to clients or scripts (L10).
    LayerIndex,
    u8,
    "LayerIndex",
    write_u8,
    read_u8
);

impl LayerIndex {
    /// The permanent base layer 0.
    pub const BASE: LayerIndex = LayerIndex(0);

    /// True for layer 0.
    pub const fn is_base(self) -> bool {
        self.0 == 0
    }
}

// ---------------------------------------------------------------------------------------------------------------
// SpaceRef (contracts L10, ADR-0003 §D1)
// ---------------------------------------------------------------------------------------------------------------

/// The kind of a Space as server scripts see it (contracts L10: `"base" | "layer" | "interior" | "instance"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpaceKind {
    /// The world-wide base Space (all base layers).
    Base,
    /// A layer Space (group *g*, layer *i* ≥ 1).
    Layer,
    /// A shared-interior copy.
    Interior,
    /// A script- or operator-created Instance.
    Instance,
}

impl SpaceKind {
    /// The script-facing name.
    pub const fn as_str(self) -> &'static str {
        match self {
            SpaceKind::Base => "base",
            SpaceKind::Layer => "layer",
            SpaceKind::Interior => "interior",
            SpaceKind::Instance => "instance",
        }
    }
    const fn to_u8(self) -> u8 {
        match self {
            SpaceKind::Base => 0,
            SpaceKind::Layer => 1,
            SpaceKind::Interior => 2,
            SpaceKind::Instance => 3,
        }
    }
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(SpaceKind::Base),
            1 => Some(SpaceKind::Layer),
            2 => Some(SpaceKind::Interior),
            3 => Some(SpaceKind::Instance),
            _ => None,
        }
    }
}

impl fmt::Display for SpaceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A Space handle for server scripts (contracts L10): `SpaceRef {id, kind}`. Clients never receive one.
///
/// Invariant: `kind == Base` exactly when `id == SpaceId::BASE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpaceRef {
    id: SpaceId,
    kind: SpaceKind,
}

impl SpaceRef {
    /// The base Space.
    pub const BASE: SpaceRef = SpaceRef {
        id: SpaceId::BASE,
        kind: SpaceKind::Base,
    };

    /// Validates the base invariant.
    pub const fn new(id: SpaceId, kind: SpaceKind) -> Result<Self, IdError> {
        let is_base_kind = matches!(kind, SpaceKind::Base);
        if is_base_kind != id.is_base() {
            return Err(IdError::Inconsistent {
                kind: "SpaceRef",
                reason: "kind is base exactly when the id is SpaceId::BASE",
            });
        }
        Ok(Self { id, kind })
    }
    /// The Space id.
    pub const fn id(self) -> SpaceId {
        self.id
    }
    /// The Space kind.
    pub const fn kind(self) -> SpaceKind {
        self.kind
    }
}

impl Encode for SpaceRef {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.id.encode(w)?;
        w.write_u8(self.kind.to_u8())
    }
}
impl<'de> Decode<'de> for SpaceRef {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let id = SpaceId::decode(r)?;
        let kind = SpaceKind::from_u8(r.read_u8()?)
            .ok_or(DecodeError::InvalidValue { what: "SpaceKind" })?;
        Ok(Self::new(id, kind)?)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ClientSlot (contracts §2.5: 9 bits + 3-bit generation; wire u16 with the top 7 bits 0)
// ---------------------------------------------------------------------------------------------------------------

/// A per-connection entity slot in a client's view (contracts §2.5; ADR-0002 §D5 `slot 9b, gen 3b`).
///
/// The slot (0..512) is reused; the 3-bit generation distinguishes successive occupants.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientSlot {
    slot: u16,
    generation: u8,
}

impl ClientSlot {
    /// Number of slots per connection (9 bits).
    pub const SLOTS: u16 = 1 << 9;
    /// Number of generations (3 bits).
    pub const GENERATIONS: u8 = 1 << 3;

    /// Validates `slot < 512` and `generation < 8`.
    pub const fn new(slot: u16, generation: u8) -> Result<Self, IdError> {
        if slot >= Self::SLOTS {
            return Err(IdError::OutOfRange {
                kind: "ClientSlot.slot",
                value: slot as u64,
                max: (Self::SLOTS - 1) as u64,
            });
        }
        if generation >= Self::GENERATIONS {
            return Err(IdError::OutOfRange {
                kind: "ClientSlot.generation",
                value: generation as u64,
                max: (Self::GENERATIONS - 1) as u64,
            });
        }
        Ok(Self { slot, generation })
    }
    /// The 9-bit slot.
    pub const fn slot(self) -> u16 {
        self.slot
    }
    /// The 3-bit generation.
    pub const fn generation(self) -> u8 {
        self.generation
    }
    /// The same slot with the next generation (wrapping within 3 bits).
    pub const fn next_generation(self) -> Self {
        Self {
            slot: self.slot,
            generation: (self.generation.wrapping_add(1)) & 0x07,
        }
    }
    /// Packs into 12 bits: `slot | generation << 9`.
    pub const fn pack12(self) -> u16 {
        self.slot | ((self.generation as u16) << 9)
    }
    /// Unpacks 12 bits; the top 4 bits of `raw` must be zero.
    pub const fn from_pack12(raw: u16) -> Result<Self, IdError> {
        if raw >> 12 != 0 {
            return Err(IdError::OutOfRange {
                kind: "ClientSlot.packed",
                value: raw as u64,
                max: 0x0FFF,
            });
        }
        Self::new(raw & 0x01FF, ((raw >> 9) & 0x07) as u8)
    }
    /// Validates a slot carried alone as a wire u16 (top 7 bits must be zero, contracts §2.5).
    pub const fn slot_from_wire(raw: u16) -> Result<u16, IdError> {
        if raw >> 9 != 0 {
            return Err(IdError::OutOfRange {
                kind: "ClientSlot.slot",
                value: raw as u64,
                max: (Self::SLOTS - 1) as u64,
            });
        }
        Ok(raw)
    }
}

impl fmt::Debug for ClientSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientSlot({}/{})", self.slot, self.generation)
    }
}
impl Encode for ClientSlot {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u16(self.pack12())
    }
}
impl<'de> Decode<'de> for ClientSlot {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self::from_pack12(r.read_u16()?)?)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// EntityId blocks (contracts §2.5, A3; ADR-0003 §D3)
// ---------------------------------------------------------------------------------------------------------------

/// log2 of the EntityId block size (contracts §2.5: blocks of 2^16 ids).
pub const ENTITY_ID_BLOCK_BITS: u32 = 16;
/// Ids per block.
pub const ENTITY_ID_BLOCK_SIZE: u64 = 1 << ENTITY_ID_BLOCK_BITS;
/// Number of blocks in the 53-bit EntityId space (2^37).
pub const ENTITY_ID_BLOCK_COUNT: u64 = ID53_LIMIT >> ENTITY_ID_BLOCK_BITS;
/// A block issues ids for at most 10 s after its grant tick (contracts §2.5, `[INVENTED]`).
pub const ENTITY_ID_BLOCK_ISSUE_WINDOW: TickSpan = TickSpan::from_secs(10);
/// Receivers accept an unseen id until the issue window plus 2 s (contracts §3.4 A3, `[INVENTED]`).
pub const ENTITY_ID_BLOCK_ACCEPT_GRACE: TickSpan = TickSpan::from_secs(2);

/// Index of an EntityId block: block *k* covers ids `[k·2^16, (k+1)·2^16)`, except that block 0 starts at 1.
///
/// The cell manager persists the high-water block index in the ConsensusLog before granting (ADR-0003 §D3) and
/// restore advances it (S6), so indices are never reused.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct EntityIdBlockIndex(u64);

impl EntityIdBlockIndex {
    /// The first block.
    pub const FIRST: EntityIdBlockIndex = EntityIdBlockIndex(0);

    /// Validates `index < 2^37`.
    pub const fn new(index: u64) -> Result<Self, IdError> {
        if index >= ENTITY_ID_BLOCK_COUNT {
            return Err(IdError::OutOfRange {
                kind: "EntityIdBlockIndex",
                value: index,
                max: ENTITY_ID_BLOCK_COUNT - 1,
            });
        }
        Ok(Self(index))
    }
    /// The raw index.
    pub const fn get(self) -> u64 {
        self.0
    }
    /// The block containing `id`.
    pub const fn of(id: EntityId) -> Self {
        Self(id.get() >> ENTITY_ID_BLOCK_BITS)
    }
    /// The following block, or `None` when the id space is exhausted.
    pub const fn next(self) -> Option<Self> {
        match Self::new(self.0.saturating_add(1)) {
            Ok(v) => Some(v),
            Err(_) => None,
        }
    }
    /// The first raw id of the block (1 for block 0).
    const fn first_raw(self) -> u64 {
        let base = self.0 << ENTITY_ID_BLOCK_BITS;
        if base == 0 { 1 } else { base }
    }
    /// The last raw id of the block.
    const fn last_raw(self) -> u64 {
        (self.0 << ENTITY_ID_BLOCK_BITS) | (ENTITY_ID_BLOCK_SIZE - 1)
    }
    /// True if `id` lies in this block.
    pub const fn contains(self, id: EntityId) -> bool {
        Self::of(id).0 == self.0
    }
}

impl fmt::Debug for EntityIdBlockIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EntityIdBlockIndex({})", self.0)
    }
}
impl Encode for EntityIdBlockIndex {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u64(self.0)
    }
}
impl<'de> Decode<'de> for EntityIdBlockIndex {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self::new(r.read_u64()?)?)
    }
}

/// A time-scoped EntityId block granted to one node (contracts §2.5; carried by `EntityIdBlockGrant` on the bus).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntityIdBlock {
    /// Which block.
    pub index: EntityIdBlockIndex,
    /// The node the block was granted to.
    pub node: NodeId,
    /// The tick the cell manager recorded with the grant.
    pub grant_tick: Tick,
}

impl EntityIdBlock {
    /// True if `id` belongs to this block.
    pub const fn contains(&self, id: EntityId) -> bool {
        self.index.contains(id)
    }
    /// The first tick at which the block may no longer issue ids.
    pub const fn issue_deadline(&self) -> Tick {
        self.grant_tick.saturating_add(ENTITY_ID_BLOCK_ISSUE_WINDOW)
    }
    /// True while the holder may still issue ids from this block (`now < grant_tick + 10 s`).
    pub fn may_issue_at(&self, now: Tick) -> bool {
        now < self.issue_deadline()
    }
    /// Receiver-side check for a Spawn or Ghost of an **unseen** entity (contracts §3.4 A3): the id must come from a
    /// block granted to the sender's node, and the message must arrive within the issue window plus 2 s.
    /// The position-inside-bounds half of the rule is checked by the receiver against the partition map.
    pub fn admits_unseen(&self, id: EntityId, sender: NodeId, now: Tick) -> bool {
        let deadline = self
            .issue_deadline()
            .saturating_add(ENTITY_ID_BLOCK_ACCEPT_GRACE);
        self.node == sender && self.contains(id) && now < deadline
    }
}

impl Encode for EntityIdBlock {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.index.encode(w)?;
        self.node.encode(w)?;
        self.grant_tick.encode(w)
    }
}
impl<'de> Decode<'de> for EntityIdBlock {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            index: EntityIdBlockIndex::decode(r)?,
            node: NodeId::decode(r)?,
            grant_tick: Tick::decode(r)?,
        })
    }
}

/// Why an [`EntityIdAllocator`] could not issue an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdAllocError {
    /// Every id of the block was issued; request a new block.
    #[error("EntityId block exhausted")]
    Exhausted,
    /// The block's issue window closed; request a new block.
    #[error("EntityId block issue window closed at {deadline}")]
    WindowClosed {
        /// The first tick at which issuing was no longer allowed.
        deadline: Tick,
    },
}

/// Issues ids from one [`EntityIdBlock`] in increasing order, honouring the issue window.
#[derive(Debug, Clone)]
pub struct EntityIdAllocator {
    block: EntityIdBlock,
    next: u64,
}

impl EntityIdAllocator {
    /// Starts issuing from the first id of `block`.
    pub const fn new(block: EntityIdBlock) -> Self {
        Self {
            next: block.index.first_raw(),
            block,
        }
    }
    /// The block being issued from.
    pub const fn block(&self) -> &EntityIdBlock {
        &self.block
    }
    /// Ids left in the block.
    pub const fn remaining(&self) -> u64 {
        let last = self.block.index.last_raw();
        // `checked_sub` is `None` exactly when `next > last` (block exhausted).
        match last.checked_sub(self.next) {
            Some(gap) => gap.saturating_add(1),
            None => 0,
        }
    }
    /// Issues the next id at tick `now`.
    pub fn issue(&mut self, now: Tick) -> Result<EntityId, IdAllocError> {
        if !self.block.may_issue_at(now) {
            return Err(IdAllocError::WindowClosed {
                deadline: self.block.issue_deadline(),
            });
        }
        if self.next > self.block.index.last_raw() {
            return Err(IdAllocError::Exhausted);
        }
        let id = EntityId::new(self.next).map_err(|_| IdAllocError::Exhausted)?;
        self.next = self.next.saturating_add(1);
        Ok(id)
    }
}

/// Domain tag for deriving a [`HostId`] (ADR-0014 §D1): `SHA-256("vn-host/1" || WorldId LE || host_pubkey)[..16]`.
pub const HOST_ID_DOMAIN: &[u8] = b"vn-host/1";

/// Identity of one supervisor tree of one world (`[u8; 16]`, never all-zero; ADR-0014 §D1).
///
/// Derived from the host's Ed25519 key and the world id; never configured or overridden.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostId([u8; 16]);

impl HostId {
    /// Validates `bytes`: all-zero is refused.
    pub const fn new(bytes: [u8; 16]) -> Result<Self, IdError> {
        let [
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
        ] = bytes;
        if (b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7 | b8 | b9 | b10 | b11 | b12 | b13 | b14 | b15)
            == 0
        {
            return Err(IdError::Zero { kind: "HostId" });
        }
        Ok(Self(bytes))
    }

    /// Takes the first 16 bytes of a 32-byte SHA-256 digest (ADR-0014 §D1).
    pub const fn from_digest_prefix(digest: &[u8; 32]) -> Result<Self, IdError> {
        let [
            d0,
            d1,
            d2,
            d3,
            d4,
            d5,
            d6,
            d7,
            d8,
            d9,
            d10,
            d11,
            d12,
            d13,
            d14,
            d15,
            ..,
        ] = *digest;
        Self::new([
            d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15,
        ])
    }

    /// The raw 16 bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HostId({self})")
    }
}

impl core::str::FromStr for HostId {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let b = s.as_bytes();
        if b.len() != 32 {
            return Err(IdError::Inconsistent {
                kind: "HostId",
                reason: "must be 32 hex characters",
            });
        }
        let hex_val = |c: u8| -> Option<u8> {
            match c {
                b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
                b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
                b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10)),
                _ => None,
            }
        };
        let mut out = [0u8; 16];
        for (i, dst) in out.iter_mut().enumerate() {
            let hi = b
                .get(i.saturating_mul(2))
                .copied()
                .and_then(hex_val)
                .ok_or(IdError::Inconsistent {
                    kind: "HostId",
                    reason: "invalid hex digit",
                })?;
            let lo = b
                .get(i.saturating_mul(2).saturating_add(1))
                .copied()
                .and_then(hex_val)
                .ok_or(IdError::Inconsistent {
                    kind: "HostId",
                    reason: "invalid hex digit",
                })?;
            *dst = (hi << 4) | lo;
        }
        Self::new(out)
    }
}

impl Encode for HostId {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.0.encode(w)
    }
}

impl<'de> Decode<'de> for HostId {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let arr = <[u8; 16]>::decode(r)?;
        Self::new(arr).map_err(DecodeError::InvalidId)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for HostId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for HostId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{decode_exact, encode_to_vec};

    #[test]
    fn host_id_validation_hex_and_codec() {
        assert_eq!(HostId::new([0; 16]), Err(IdError::Zero { kind: "HostId" }));
        let raw = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let h = HostId::new(raw).unwrap();
        assert_eq!(h.to_string(), "0123456789abcdeffedcba9876543210");
        assert_eq!(h.to_string().parse::<HostId>(), Ok(h));
        assert!(
            "00000000000000000000000000000000"
                .parse::<HostId>()
                .is_err()
        );
        assert!("0123".parse::<HostId>().is_err());
        assert!(
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
                .parse::<HostId>()
                .is_err()
        );
        let enc = encode_to_vec(&h, 16).unwrap();
        assert_eq!(decode_exact::<HostId>(&enc), Ok(h));
        assert!(decode_exact::<HostId>(&[0u8; 16]).is_err());
    }

    #[test]
    fn id53_bounds() {
        assert_eq!(EntityId::new(0), Err(IdError::Zero { kind: "EntityId" }));
        assert_eq!(EntityId::new(1).unwrap().get(), 1);
        assert_eq!(EntityId::new(ID53_MAX).unwrap().get(), ID53_MAX);
        assert!(matches!(
            EntityId::new(ID53_LIMIT),
            Err(IdError::OutOfRange { value, .. }) if value == ID53_LIMIT
        ));
        assert_eq!(EntityId::MAX.get(), ID53_MAX);
        assert_eq!(EntityId::MIN.get(), 1);
        assert_eq!(format!("{:?}", PlayerId::new(5).unwrap()), "PlayerId(5)");
        assert_eq!(SessionId::try_from(7u64).unwrap().to_string(), "7");
        // Every 53-bit id is exactly representable as an f64.
        assert_eq!(EntityId::MAX.get() as f64 as u64, ID53_MAX);
    }

    #[test]
    fn id_decode_validates() {
        let zero = 0u64.to_le_bytes();
        assert!(matches!(
            decode_exact::<EntityId>(&zero),
            Err(DecodeError::InvalidId(IdError::Zero { .. }))
        ));
        let big = ID53_LIMIT.to_le_bytes();
        assert!(matches!(
            decode_exact::<SpaceId>(&big),
            Err(DecodeError::InvalidId(IdError::OutOfRange { .. }))
        ));
        let id = WireEntityId::new(42).unwrap();
        assert_eq!(
            decode_exact::<WireEntityId>(&encode_to_vec(&id, 8).unwrap()),
            Ok(id)
        );
    }

    #[test]
    fn space_ref_invariant() {
        assert!(SpaceId::BASE.is_base());
        assert_eq!(SpaceRef::BASE.id(), SpaceId::BASE);
        assert!(SpaceRef::new(SpaceId::BASE, SpaceKind::Layer).is_err());
        assert!(SpaceRef::new(SpaceId::new(2).unwrap(), SpaceKind::Base).is_err());
        let r = SpaceRef::new(SpaceId::new(9).unwrap(), SpaceKind::Instance).unwrap();
        assert_eq!(
            decode_exact::<SpaceRef>(&encode_to_vec(&r, 16).unwrap()),
            Ok(r)
        );
        // Invalid kind byte and inconsistent pair are refused on decode.
        let mut bad = encode_to_vec(&r, 16).unwrap();
        *bad.last_mut().unwrap() = 9;
        assert!(decode_exact::<SpaceRef>(&bad).is_err());
        let mut base_as_layer = encode_to_vec(&SpaceRef::BASE, 16).unwrap();
        *base_as_layer.last_mut().unwrap() = 1;
        assert!(matches!(
            decode_exact::<SpaceRef>(&base_as_layer),
            Err(DecodeError::InvalidId(IdError::Inconsistent { .. }))
        ));
        assert_eq!(SpaceKind::Interior.to_string(), "interior");
        assert!(LayerIndex::BASE.is_base());
        assert!(!LayerIndex::new(3).is_base());
    }

    #[test]
    fn client_slot_packing() {
        let s = ClientSlot::new(511, 7).unwrap();
        assert_eq!(s.pack12(), 0x0FFF);
        assert_eq!(ClientSlot::from_pack12(0x0FFF), Ok(s));
        assert!(ClientSlot::new(512, 0).is_err());
        assert!(ClientSlot::new(0, 8).is_err());
        assert!(ClientSlot::from_pack12(0x1000).is_err());
        assert_eq!(s.next_generation().generation(), 0);
        assert_eq!(ClientSlot::slot_from_wire(0x01FF), Ok(0x01FF));
        assert!(ClientSlot::slot_from_wire(0x0200).is_err());
        let enc = encode_to_vec(&s, 2).unwrap();
        assert_eq!(decode_exact::<ClientSlot>(&enc), Ok(s));
        assert!(decode_exact::<ClientSlot>(&0xF000u16.to_le_bytes()).is_err());
    }

    #[test]
    fn block_ranges() {
        let b0 = EntityIdBlockIndex::FIRST;
        assert_eq!(b0.first_raw(), 1);
        assert_eq!(b0.last_raw(), ENTITY_ID_BLOCK_SIZE - 1);
        let b1 = b0.next().unwrap();
        assert_eq!(b1.first_raw(), ENTITY_ID_BLOCK_SIZE);
        let last = EntityIdBlockIndex::new(ENTITY_ID_BLOCK_COUNT - 1).unwrap();
        assert_eq!(last.last_raw(), ID53_MAX);
        assert_eq!(last.next(), None);
        assert!(EntityIdBlockIndex::new(ENTITY_ID_BLOCK_COUNT).is_err());
        let id = EntityId::new(ENTITY_ID_BLOCK_SIZE + 5).unwrap();
        assert_eq!(EntityIdBlockIndex::of(id), b1);
        assert!(b1.contains(id));
        assert!(!b0.contains(id));
    }

    #[test]
    fn allocator_honours_window_and_size() {
        let block = EntityIdBlock {
            index: EntityIdBlockIndex::FIRST,
            node: NodeId::new(3),
            grant_tick: Tick::new(1000),
        };
        let mut a = EntityIdAllocator::new(block);
        assert_eq!(a.remaining(), ENTITY_ID_BLOCK_SIZE - 1);
        assert_eq!(a.issue(Tick::new(1000)).unwrap().get(), 1);
        assert_eq!(a.issue(Tick::new(1299)).unwrap().get(), 2);
        assert_eq!(
            a.issue(Tick::new(1300)),
            Err(IdAllocError::WindowClosed {
                deadline: Tick::new(1300)
            })
        );
        // Exhaustion.
        let mut a = EntityIdAllocator::new(EntityIdBlock {
            index: EntityIdBlockIndex::new(ENTITY_ID_BLOCK_COUNT - 1).unwrap(),
            ..block
        });
        let mut n = 0u64;
        while a.issue(Tick::new(1000)).is_ok() {
            n += 1;
        }
        assert_eq!(n, ENTITY_ID_BLOCK_SIZE);
        assert_eq!(a.issue(Tick::new(1000)), Err(IdAllocError::Exhausted));
        assert_eq!(a.remaining(), 0);
    }

    #[test]
    fn unseen_id_rule() {
        let block = EntityIdBlock {
            index: EntityIdBlockIndex::new(2).unwrap(),
            node: NodeId::new(7),
            grant_tick: Tick::new(0),
        };
        let id = EntityId::new(2 * ENTITY_ID_BLOCK_SIZE + 1).unwrap();
        assert!(block.admits_unseen(id, NodeId::new(7), Tick::new(359)));
        assert!(!block.admits_unseen(id, NodeId::new(7), Tick::new(360)));
        assert!(!block.admits_unseen(id, NodeId::new(8), Tick::new(10)));
        let other = EntityId::new(5).unwrap();
        assert!(!block.admits_unseen(other, NodeId::new(7), Tick::new(10)));
        let enc = encode_to_vec(&block, 64).unwrap();
        assert_eq!(decode_exact::<EntityIdBlock>(&enc), Ok(block));
    }
}
