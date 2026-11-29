// SPDX-License-Identifier: MIT OR Apache-2.0
//! Checkpoint traffic between cell workers and `store` (contracts C1-C6; ADR-0008 §D4).
//!
//! The bus checks that the writer is a `cell-worker` presenting its **current** lease and that the batch names the
//! same `(cell, lease_epoch)` as the frame. Fence floors and write-time validation (bounds, inbound links, fresh ids,
//! tombstones) are `vn-store`'s (C6).
//!
//! ADR-0008 §D4 calls the batch "a fuzz-decoded `vn-proto` schema"; `vn-proto` is still a placeholder, so the schema
//! lives here for now (NEEDS: move with the rest of the catalogue if `vn-proto` becomes its home).
// TODO(M2): KV requests (P9, ADR-0008 §D7) join this module when `vn-kv` lands.

use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedBytes, BoundedString, BoundedVec, CellId, Decode,
    DecodeError, Encode, EncodeError, EntityId, LeaseEpoch, Reader, Tick, Vec3, Writer,
};

use super::authority::Offer;
use super::common::InboundLink;
use crate::authz::{CELL_WORKER, STORE};

/// Entity records per batch: ≤65,536 `[INVENTED]`.
pub const CHECKPOINT_MAX_ENTITIES: usize = 65_536;
/// Offer copies per batch: ≤4,096 `[INVENTED]`.
pub const CHECKPOINT_MAX_OFFERS: usize = 4096;
/// Tombstones per batch: ≤65,536 `[INVENTED]`.
pub const CHECKPOINT_MAX_TOMBSTONES: usize = 65_536;
/// Opaque components per checkpointed entity: ≤64 KiB `[INVENTED]`.
pub const CHECKPOINT_COMPONENTS_MAX: usize = 64 * 1024;
/// A batch is ≤8 MiB (ADR-0008 §D4 `[INVENTED]`).
pub const CHECKPOINT_BATCH_MAX: usize = 8 * 1024 * 1024;

wire_struct! {
    /// One checkpointed entity `{EntityId, authority_epoch, position, inbound link, components}`.
    pub struct CheckpointEntity {
        /// The entity.
        pub entity: EntityId,
        /// Its authority epoch.
        pub authority_epoch: AuthorityEpoch,
        /// Position (C6 bounds check).
        pub position: Vec3,
        /// Inbound link for an entity absent from the Cell's previous batch (C6).
        pub inbound: Option<InboundLink>,
        /// Components (opaque).
        pub components: BoundedBytes<CHECKPOINT_COMPONENTS_MAX>,
    }
}

wire_struct! {
    /// A despawn tombstone `{EntityId, authority_epoch}`, kept 3C (C3).
    pub struct Tombstone {
        /// The entity.
        pub entity: EntityId,
        /// Its epoch at despawn.
        pub authority_epoch: AuthorityEpoch,
    }
}

wire_struct! {
    /// `{CellId, AuthSpaceId, lease_epoch, tick, entities[], offer_copies[], tombstones[]}` (ADR-0008 §D4).
    pub struct CheckpointBatch {
        /// The Cell.
        pub cell: CellId,
        /// Its authority space.
        pub auth_space: AuthSpaceId,
        /// The writer's lease epoch.
        pub lease_epoch: LeaseEpoch,
        /// Tick of the batch.
        pub tick: Tick,
        /// Entity records.
        pub entities: BoundedVec<CheckpointEntity, CHECKPOINT_MAX_ENTITIES>,
        /// Retained Offer copies (C3).
        pub offer_copies: BoundedVec<Offer, CHECKPOINT_MAX_OFFERS>,
        /// Tombstones (C3).
        pub tombstones: BoundedVec<Tombstone, CHECKPOINT_MAX_TOMBSTONES>,
    }
}

wire_struct! {
    /// `CheckpointWrite` (ADR-0008 §D4).
    pub struct CheckpointWrite {
        /// The batch; `(cell, lease_epoch)` MUST equal the frame's token.
        pub batch: CheckpointBatch,
    }
}
bus_message!(CheckpointWrite {
    ty: 0x1301,
    max: CHECKPOINT_BATCH_MAX,
    plane: Data,
    kind: request(CheckpointWriteResult),
    from: CELL_WORKER,
    to: STORE,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "C1; C6 batch only from the current lease holder; ADR-0008 §D4",
});

/// The store's verdict on a batch.
#[derive(Debug, Clone, PartialEq)]
pub enum WriteOutcome {
    /// Applied and durable.
    Applied,
    /// Refused by the fence floor (`Fenced`).
    Fenced {
        /// The floor.
        floor: LeaseEpoch,
    },
    /// Refused by write-time validation (`Invalid`, a `repl` security event at the store).
    Invalid {
        /// Reason.
        reason: BoundedString<256>,
    },
}

impl Encode for WriteOutcome {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            WriteOutcome::Applied => w.write_u8(0),
            WriteOutcome::Fenced { floor } => {
                w.write_u8(1)?;
                floor.encode(w)
            }
            WriteOutcome::Invalid { reason } => {
                w.write_u8(2)?;
                reason.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for WriteOutcome {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(WriteOutcome::Applied),
            1 => Ok(WriteOutcome::Fenced {
                floor: LeaseEpoch::decode(r)?,
            }),
            2 => Ok(WriteOutcome::Invalid {
                reason: BoundedString::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue {
                what: "WriteOutcome",
            }),
        }
    }
}

wire_struct! {
    /// The store's answer to a `CheckpointWrite`.
    pub struct CheckpointWriteResult {
        /// The Cell.
        pub cell: CellId,
        /// The batch tick.
        pub tick: Tick,
        /// Outcome.
        pub outcome: WriteOutcome,
    }
}
bus_message!(CheckpointWriteResult {
    ty: 0x1302,
    max: 300,
    plane: Data,
    kind: response,
    from: STORE,
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0008 §D4",
});

wire_struct! {
    /// `CheckpointRecover{cell, lease_epoch}`: raises floor[cell] and returns the last batch in one apply; the
    /// recovering worker presents its **new** lease.
    pub struct CheckpointRecover {
        /// The Cell (equals the header token's cell).
        pub cell: CellId,
        /// The new lease epoch (equals the header token's).
        pub lease_epoch: LeaseEpoch,
    }
}
bus_message!(CheckpointRecover {
    ty: 0x1303,
    max: 16,
    plane: Data,
    kind: request(CheckpointRecovered),
    from: CELL_WORKER,
    to: STORE,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0008 §D4 fence floor; C6 cold start",
});

wire_struct! {
    /// The last batch of the Cell, if any.
    pub struct CheckpointRecovered {
        /// The Cell.
        pub cell: CellId,
        /// The batch.
        pub batch: Option<CheckpointBatch>,
    }
}
bus_message!(CheckpointRecovered {
    ty: 0x1304,
    max: CHECKPOINT_BATCH_MAX + 16,
    plane: Data,
    kind: response,
    from: STORE,
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0008 §D4",
});
