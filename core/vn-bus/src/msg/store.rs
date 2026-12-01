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
    BoundedString, CellId, CheckpointStamp, Decode, DecodeError, Encode, EncodeError, LeaseEpoch,
    Reader, Tick, Writer,
};

use crate::authz::{CELL_MANAGER, CELL_WORKER, STORE};

// One definition (wave 2): the batch schema is `vn-repl`'s (with lineage and the writer node), validated by the
// store with `vn_repl::validate_batch` (C6).
pub use vn_repl::checkpoint::{
    CheckpointBatch, CheckpointEntity, MAX_BATCH_BYTES, MAX_BATCH_ENTITIES, MAX_BATCH_OFFER_COPIES,
    MAX_BATCH_TOMBSTONES, OfferCopy, Tombstone,
};

/// A batch is ≤8 MiB (ADR-0008 §D4 `[INVENTED]`).
pub const CHECKPOINT_BATCH_MAX: usize = MAX_BATCH_BYTES;

wire_struct! {
    /// `CheckpointWrite` (ADR-0008 §D4).
    pub struct CheckpointWrite {
        /// The batch; `(cell, lease_epoch)` MUST equal the frame's token.
        pub batch: CheckpointBatch,
    }
}
bus_message!(CheckpointWrite v2 breaking {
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
    /// `(lease_epoch, tick)` does not exceed the stored batch.
    Stale {
        /// The stored stamp.
        stored: CheckpointStamp,
    },
    /// The store could not commit now (Raft or storage failure); the writer keeps its Offer copies and retries (C3).
    Unavailable,
}

impl Encode for WriteOutcome {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            WriteOutcome::Applied => w.write_u8(0),
            WriteOutcome::Stale { stored } => {
                w.write_u8(3)?;
                stored.encode(w)
            }
            WriteOutcome::Unavailable => w.write_u8(4),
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
            3 => Ok(WriteOutcome::Stale {
                stored: CheckpointStamp::decode(r)?,
            }),
            4 => Ok(WriteOutcome::Unavailable),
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
bus_message!(CheckpointRecovered v2 breaking {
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

wire_struct! {
    /// The cell manager reads a fenced Cell's last committed batch (C4 `CellFenced.named`, the A4 sweep's batch
    /// evidence). Unlike `CheckpointRecover` it does not raise the fence floor.
    pub struct CheckpointLatest {
        /// The Cell.
        pub cell: CellId,
    }
}
bus_message!(CheckpointLatest {
    ty: 0x1305,
    max: 8,
    plane: Control,
    kind: request(CheckpointLatestResult),
    from: CELL_MANAGER,
    to: STORE,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "C4; ADR-0003 §D7 sweep over committed checkpoints; ADR-0008 §D4",
});

wire_struct! {
    /// The Cell's last committed batch and fence floor, if any.
    pub struct CheckpointLatestResult {
        /// The Cell.
        pub cell: CellId,
        /// The fence floor.
        pub floor: Option<LeaseEpoch>,
        /// The batch.
        pub batch: Option<CheckpointBatch>,
    }
}
bus_message!(CheckpointLatestResult v2 breaking {
    ty: 0x1306,
    max: CHECKPOINT_BATCH_MAX + 32,
    plane: Control,
    kind: response,
    from: STORE,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0008 §D4",
});
