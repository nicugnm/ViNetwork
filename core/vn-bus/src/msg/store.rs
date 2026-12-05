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
    BoundedString, BoundedVec, CellId, CheckpointStamp, Decode, DecodeError, Encode, EncodeError,
    EntityId, LeaseEpoch, Reader, Tick, Writer,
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

/// Most records and Offer copies one write may skip for a dead proof (ADR-0003 rev 4.3 §9.1 item 2, `[INVENTED]`).
pub const WRITE_SKIPPED_MAX: usize = vn_repl::checkpoint::MAX_SKIPPED;

/// The store's verdict on a batch (schema 2: ADR-0003 rev 4.3 §9.1 `Applied{skipped}`, rev 4.2 §2.3 `Recovering`).
#[derive(Debug, Clone, PartialEq)]
pub enum WriteOutcome {
    /// Applied and durable, without the records and Offer copies of `skipped`, whose proof came from a dead lease
    /// (C6 liveness step, N1-1; no security event). The writer removes them from its in-flight batch.
    Applied {
        /// The entities left out (ascending).
        skipped: BoundedVec<EntityId, WRITE_SKIPPED_MAX>,
    },
    /// The lease is not open yet: a fenced Cell's replacement writes nothing before its sweep result (H6-12b,
    /// `CheckpointOpen`). Transient: the writer retries at its next interval.
    Recovering,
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
            WriteOutcome::Applied { skipped } => {
                w.write_u8(0)?;
                skipped.encode(w)
            }
            WriteOutcome::Recovering => w.write_u8(5),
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
            0 => Ok(WriteOutcome::Applied {
                skipped: BoundedVec::decode(r)?,
            }),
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
            5 => Ok(WriteOutcome::Recovering),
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
impl WriteOutcome {
    /// `Applied` with nothing skipped.
    pub fn applied() -> Self {
        WriteOutcome::Applied {
            skipped: BoundedVec::empty(),
        }
    }
    /// True for `Applied` (with or without skips).
    pub fn is_applied(&self) -> bool {
        matches!(self, WriteOutcome::Applied { .. })
    }
}

/// Largest `CheckpointWriteResult` body: cell, tick, tag, the skipped list (length prefix + ids), slack.
const WRITE_RESULT_MAX: usize = 4 + 8 + 1 + 5 + WRITE_SKIPPED_MAX * 8 + 256;

bus_message!(CheckpointWriteResult v2 breaking {
    ty: 0x1302,
    max: WRITE_RESULT_MAX,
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
    /// The cell manager reads a Cell's newest committed batch **at or below** `lease_epoch` (C4 `CellFenced.named`,
    /// the A4 sweep's batch evidence, rev 4.3 §9.2 settling). With `fenced == false` it does not raise the fence
    /// floor. With `fenced == true` (the sweep's read of a fenced lease, ADR-0003 rev 4.2 §2.3 & rev 4.4) the store
    /// first records the lease as fenced in one replicated command: `floor[cell]` is raised to `max(floor, lease_epoch
    /// + 1)` (refusing late writes at `<= lease_epoch` from a live fenced holder), the batch is **kept** until
    /// `SweepClosed{cell, lease_epoch}`, and writes under any later lease are refused `Recovering` until
    /// `CheckpointOpen` (H6-12b).
    pub struct CheckpointLatest {
        /// The Cell.
        pub cell: CellId,
        /// The lease whose batch is read (the fenced lease; the current one when settling).
        pub lease_epoch: LeaseEpoch,
        /// Record the lease as fenced (keep its batch, close the gate) before reading.
        pub fenced: bool,
    }
}
bus_message!(CheckpointLatest v2 breaking {
    ty: 0x1305,
    max: 16,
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

wire_struct! {
    /// `CheckpointOpen{cell, lease_epoch}` (ADR-0003 rev 4.2 §2.3, H6-12b): the cell manager opens a fenced Cell's
    /// replacement lease for writes; it sends it with that Cell's sweep result. A lease above no fenced lease is open
    /// from its grant (first grant, planned migration, intact resume).
    pub struct CheckpointOpen {
        /// The Cell.
        pub cell: CellId,
        /// The lease opened (writes under it and later leases are accepted again).
        pub lease_epoch: LeaseEpoch,
    }
}
bus_message!(CheckpointOpen {
    ty: 0x1307,
    max: 16,
    plane: Control,
    kind: request(CheckpointControlAck),
    from: CELL_MANAGER,
    to: STORE,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0003 rev 4.2 §2.3 store gate (H6-12b); ADR-0008 §D4",
});

wire_struct! {
    /// `SweepClosed{cell, lease_epoch}` (ADR-0003 rev 4.3 §9.2 item 4): no unsettled decision needs the fenced
    /// lease's batch any more; the store drops it (once no other fenced lease of the Cell needs the same batch).
    pub struct SweepClosed {
        /// The Cell.
        pub cell: CellId,
        /// The fenced lease closed.
        pub lease_epoch: LeaseEpoch,
    }
}
bus_message!(SweepClosed {
    ty: 0x1308,
    max: 16,
    plane: Control,
    kind: request(CheckpointControlAck),
    from: CELL_MANAGER,
    to: STORE,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0003 rev 4.3 §9.2 settled before closed; ADR-0008 §D4",
});

wire_struct! {
    /// The store's answer to `CheckpointOpen` and `SweepClosed`: the command is durable (replicated).
    pub struct CheckpointControlAck {
        /// The Cell.
        pub cell: CellId,
        /// The lease the command named.
        pub lease_epoch: LeaseEpoch,
    }
}
bus_message!(CheckpointControlAck {
    ty: 0x1309,
    max: 16,
    plane: Control,
    kind: response,
    from: STORE,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0003 rev 4.2 §2.3; rev 4.3 §9.2",
});
