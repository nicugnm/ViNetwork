// SPDX-License-Identifier: MIT OR Apache-2.0
//! The replicated checkpoint state of one store partition (ADR-0008 §D4).
//!
//! Commands are deterministic; validation that needs signatures or the followed lease table runs at the leader
//! before proposing ([`super::validate`]), and the apply step re-checks what can race:
//!
//! - **Fence floor.** `Recover{cell, lease_epoch}` raises `floor[cell]` to `lease_epoch` and returns the last batch
//!   in one apply. `Write` applies only if `lease_epoch ≥ floor`, `(lease_epoch, tick)` exceeds the stored stamp and
//!   the batch was validated against the stored batch it replaces (`prev`); otherwise `Fenced`, `Stale` or
//!   `Conflict`. A zombie Cell's late write never replaces its successor's recovery point.
//! - **Retention.** One latest batch per Cell; `Retire` drops a retired Cell's batch (the caller waits 3C after its
//!   last Offer copy was acknowledged, ADR-0008 §D3).

use std::collections::BTreeMap;
use std::sync::Arc;

use openraft::type_config::alias::LogIdOf;
use vn_types::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use vn_types::{BoundedBytes, CellId, CheckpointStamp, LeaseEpoch, NodeId};

use super::schema::{CheckpointBatch, MAX_BATCH_BYTES, decode_batch, encode_batch};
use crate::partition::StoreConfig;
use crate::storage::{StateMachineCore, StorageError};

/// Largest encoded command `[INVENTED]`: a batch plus framing.
pub const MAX_COMMAND_BYTES: usize = MAX_BATCH_BYTES + 1024;
/// Largest encoded state of one partition `[INVENTED]` (≈12.5 MB per partition at 50k, ADR-0008 §D3).
pub const MAX_STATE_BYTES: usize = 1 << 30;
/// Most Cells per partition state `[INVENTED]`.
pub const MAX_CELLS: usize = 1 << 20;

/// A replicated store command.
#[derive(Debug, Clone, PartialEq)]
pub enum StoreCommand {
    /// `CheckpointWrite`: a validated batch from `writer`, validated against the stored stamp `prev`.
    Write {
        /// The authenticated writer node.
        writer: NodeId,
        /// The stored stamp the leader validated against (`None`: no stored batch).
        prev: Option<CheckpointStamp>,
        /// The encoded batch.
        batch: BoundedBytes<MAX_BATCH_BYTES>,
    },
    /// `CheckpointRecover{cell, lease_epoch}`: raise the floor and return the last batch.
    Recover {
        /// The Cell.
        cell: CellId,
        /// The new holder's lease epoch.
        lease_epoch: LeaseEpoch,
    },
    /// Drop a retired Cell's state.
    Retire {
        /// The Cell.
        cell: CellId,
    },
    /// A session, identity or lock record command (ADR-0008 §D3).
    Record(crate::records::RecordCommand),
    /// Installs one Cell's restored state (ADR-0008 §D6 restore into a fresh data directory): the advanced fence
    /// floor and the latest batch. Applies only to a Cell without any state (`Conflict` otherwise), so it can never
    /// replace live checkpoints.
    RestoreCell {
        /// The Cell.
        cell: CellId,
        /// The advanced fence floor.
        floor: LeaseEpoch,
        /// The batch's writer (when there is a batch).
        writer: NodeId,
        /// The encoded latest batch.
        batch: Option<BoundedBytes<MAX_BATCH_BYTES>>,
    },
}

/// The response to a [`StoreCommand`].
#[derive(Debug, Clone, PartialEq, Default)]
pub enum StoreResponse {
    /// Nothing to report (blank and membership entries, `Retire`).
    #[default]
    Ok,
    /// The batch is durable at this log index (the checkpoint acknowledgement C3 waits for).
    Ack {
        /// The stored stamp.
        stamp: CheckpointStamp,
        /// Raft log index of the write.
        index: u64,
    },
    /// The lease epoch is below the floor.
    Fenced {
        /// The floor.
        floor: LeaseEpoch,
    },
    /// The stamp does not exceed the stored one.
    Stale {
        /// The stored stamp.
        stored: CheckpointStamp,
    },
    /// The stored batch changed since validation; validate again.
    Conflict,
    /// The batch failed to decode at apply (never happens for validated batches).
    Undecodable,
    /// `Recover` result: the floor and the last batch, if any.
    Recovered {
        /// The floor after the command.
        floor: LeaseEpoch,
        /// The encoded last batch.
        batch: Option<BoundedBytes<MAX_BATCH_BYTES>>,
    },
    /// A record command's outcome.
    Record(crate::records::RecordOutcome),
}

impl Encode for StoreCommand {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::Write {
                writer,
                prev,
                batch,
            } => {
                w.write_u8(1)?;
                writer.encode(w)?;
                prev.encode(w)?;
                batch.encode(w)
            }
            Self::Recover { cell, lease_epoch } => {
                w.write_u8(2)?;
                cell.encode(w)?;
                lease_epoch.encode(w)
            }
            Self::Retire { cell } => {
                w.write_u8(3)?;
                cell.encode(w)
            }
            Self::Record(c) => {
                w.write_u8(4)?;
                c.encode(w)
            }
            Self::RestoreCell {
                cell,
                floor,
                writer,
                batch,
            } => {
                w.write_u8(5)?;
                cell.encode(w)?;
                floor.encode(w)?;
                writer.encode(w)?;
                batch.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for StoreCommand {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            1 => Ok(Self::Write {
                writer: NodeId::decode(r)?,
                prev: Option::decode(r)?,
                batch: BoundedBytes::decode(r)?,
            }),
            2 => Ok(Self::Recover {
                cell: CellId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
            }),
            3 => Ok(Self::Retire {
                cell: CellId::decode(r)?,
            }),
            4 => Ok(Self::Record(crate::records::RecordCommand::decode(r)?)),
            5 => Ok(Self::RestoreCell {
                cell: CellId::decode(r)?,
                floor: LeaseEpoch::decode(r)?,
                writer: NodeId::decode(r)?,
                batch: Option::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue {
                what: "StoreCommand",
            }),
        }
    }
}
impl std::fmt::Display for StoreCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Write { writer, batch, .. } => {
                write!(f, "CheckpointWrite(writer={writer}, {} B)", batch.len())
            }
            Self::Recover { cell, lease_epoch } => {
                write!(f, "CheckpointRecover({cell}, {lease_epoch})")
            }
            Self::Retire { cell } => write!(f, "Retire({cell})"),
            Self::Record(_) => write!(f, "Record"),
            Self::RestoreCell { cell, floor, .. } => write!(f, "RestoreCell({cell}, {floor})"),
        }
    }
}
vn_storage::serde_via_codec!(StoreCommand, MAX_COMMAND_BYTES);

impl Encode for StoreResponse {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::Ok => w.write_u8(0),
            Self::Ack { stamp, index } => {
                w.write_u8(1)?;
                stamp.encode(w)?;
                w.write_u64(*index)
            }
            Self::Fenced { floor } => {
                w.write_u8(2)?;
                floor.encode(w)
            }
            Self::Stale { stored } => {
                w.write_u8(3)?;
                stored.encode(w)
            }
            Self::Conflict => w.write_u8(4),
            Self::Undecodable => w.write_u8(5),
            Self::Recovered { floor, batch } => {
                w.write_u8(6)?;
                floor.encode(w)?;
                batch.encode(w)
            }
            Self::Record(o) => {
                w.write_u8(7)?;
                w.write_u8(o.to_u8())
            }
        }
    }
}
impl<'de> Decode<'de> for StoreResponse {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Ack {
                stamp: CheckpointStamp::decode(r)?,
                index: r.read_u64()?,
            }),
            2 => Ok(Self::Fenced {
                floor: LeaseEpoch::decode(r)?,
            }),
            3 => Ok(Self::Stale {
                stored: CheckpointStamp::decode(r)?,
            }),
            4 => Ok(Self::Conflict),
            5 => Ok(Self::Undecodable),
            6 => Ok(Self::Recovered {
                floor: LeaseEpoch::decode(r)?,
                batch: Option::decode(r)?,
            }),
            7 => crate::records::RecordOutcome::from_u8(r.read_u8()?)
                .map(Self::Record)
                .ok_or(DecodeError::InvalidValue {
                    what: "RecordOutcome",
                }),
            _ => Err(DecodeError::InvalidValue {
                what: "StoreResponse",
            }),
        }
    }
}
vn_storage::serde_via_codec!(StoreResponse, MAX_COMMAND_BYTES);

/// The latest committed batch of one Cell.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredBatch {
    /// The writer node.
    pub writer: NodeId,
    /// Raft log index of the write (commit order; "newest committed checkpoint" in recovery rule (d)).
    pub index: u64,
    /// The decoded batch.
    pub batch: Arc<CheckpointBatch>,
}

/// State of one Cell in a partition.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CellCheckpoint {
    /// Fence floor (ADR-0008 §D4).
    pub floor: Option<LeaseEpoch>,
    /// Latest batch.
    pub latest: Option<StoredBatch>,
}

/// The checkpoint state of one partition.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CheckpointCore {
    cells: BTreeMap<CellId, CellCheckpoint>,
    records: crate::records::FrameworkRecords,
}

impl CheckpointCore {
    /// An empty partition.
    pub fn new() -> Self {
        Self::default()
    }
    /// The state of `cell`.
    pub fn cell(&self, cell: CellId) -> Option<&CellCheckpoint> {
        self.cells.get(&cell)
    }
    /// Every Cell's state, in Cell order.
    pub fn cells(&self) -> impl Iterator<Item = (&CellId, &CellCheckpoint)> {
        self.cells.iter()
    }
    /// The session, identity and lock records of this partition.
    pub fn records(&self) -> &crate::records::FrameworkRecords {
        &self.records
    }
    /// True if the partition holds no Cell state and no record (a fresh data directory).
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty() && self.records.counts() == (0, 0, 0)
    }

    /// Applies one command at log index `index` (deterministic).
    pub fn apply_command(&mut self, index: u64, cmd: &StoreCommand) -> StoreResponse {
        match cmd {
            StoreCommand::Write {
                writer,
                prev,
                batch,
            } => {
                let Ok(decoded) = decode_batch(batch.as_slice()) else {
                    return StoreResponse::Undecodable;
                };
                let slot = self.cells.entry(decoded.cell).or_default();
                if let Some(floor) = slot.floor
                    && decoded.lease_epoch < floor
                {
                    return StoreResponse::Fenced { floor };
                }
                let stored = slot.latest.as_ref().map(|s| s.batch.stamp());
                if let Some(stored) = stored
                    && decoded.stamp() <= stored
                {
                    return StoreResponse::Stale { stored };
                }
                if stored != *prev {
                    return StoreResponse::Conflict;
                }
                let stamp = decoded.stamp();
                slot.latest = Some(StoredBatch {
                    writer: *writer,
                    index,
                    batch: Arc::new(decoded),
                });
                StoreResponse::Ack { stamp, index }
            }
            StoreCommand::Recover { cell, lease_epoch } => {
                let slot = self.cells.entry(*cell).or_default();
                let floor = match slot.floor {
                    Some(f) if f > *lease_epoch => f,
                    _ => *lease_epoch,
                };
                slot.floor = Some(floor);
                let batch = slot
                    .latest
                    .as_ref()
                    .and_then(|s| encode_batch(&s.batch).ok())
                    .and_then(|b| BoundedBytes::new(b).ok());
                StoreResponse::Recovered { floor, batch }
            }
            StoreCommand::Retire { cell } => {
                self.cells.remove(cell);
                StoreResponse::Ok
            }
            StoreCommand::Record(c) => StoreResponse::Record(self.records.apply(c)),
            StoreCommand::RestoreCell {
                cell,
                floor,
                writer,
                batch,
            } => {
                if self.cells.contains_key(cell) {
                    return StoreResponse::Conflict;
                }
                if self.cells.len() >= MAX_CELLS {
                    return StoreResponse::Conflict;
                }
                let latest = match batch {
                    None => None,
                    Some(b) => match decode_batch(b.as_slice()) {
                        Ok(d) if d.cell == *cell => Some(StoredBatch {
                            writer: *writer,
                            index,
                            batch: Arc::new(d),
                        }),
                        _ => return StoreResponse::Undecodable,
                    },
                };
                self.cells.insert(
                    *cell,
                    CellCheckpoint {
                        floor: Some(*floor),
                        latest,
                    },
                );
                StoreResponse::Ok
            }
        }
    }

    /// Raises `marks` to every id and epoch this partition holds (backup manifests, ADR-0008 §D6): lease epochs and
    /// fence floors, CellIds, the EntityId blocks of every entity, offer copy and tombstone, writer NodeIds, authority
    /// spaces and SessionIds.
    pub fn raise_marks(&self, marks: &mut crate::backup::HighWaterMarks) {
        use crate::backup::Counter;
        let block = |e: vn_types::EntityId| vn_types::EntityIdBlockIndex::of(e).get();
        for (cell, slot) in &self.cells {
            marks.raise(Counter::CellId, u64::from(cell.get()));
            if let Some(f) = slot.floor {
                marks.raise(Counter::LeaseEpoch, u64::from(f.get()));
            }
            let Some(s) = &slot.latest else { continue };
            let b = &s.batch;
            marks.raise(Counter::LeaseEpoch, u64::from(b.lease_epoch.get()));
            marks.raise(Counter::NodeId, u64::from(s.writer.get()));
            marks.raise(Counter::NodeId, u64::from(b.writer.get()));
            marks.raise(Counter::AuthSpaceId, b.auth_space.get());
            for e in b.entities.iter() {
                marks.raise(Counter::EntityIdBlock, block(e.record.id));
            }
            for o in b.offer_copies.iter() {
                marks.raise(Counter::EntityIdBlock, block(o.record.id));
            }
            for t in b.tombstones.iter() {
                marks.raise(Counter::EntityIdBlock, block(t.entity));
            }
        }
        if let Some(s) = self.records.max_session() {
            marks.raise(Counter::SessionId, s.get());
        }
    }
}

/// State format 2 adds the framework records; format 1 (checkpoints only) still decodes.
const STATE_FORMAT: u8 = 2;
const STATE_FORMAT_V1: u8 = 1;

impl Encode for CheckpointCore {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u8(STATE_FORMAT)?;
        w.write_seq_len(self.cells.len(), MAX_CELLS)?;
        for (cell, st) in &self.cells {
            cell.encode(w)?;
            st.floor.encode(w)?;
            match &st.latest {
                None => w.write_u8(0)?,
                Some(s) => {
                    w.write_u8(1)?;
                    s.writer.encode(w)?;
                    w.write_u64(s.index)?;
                    let bytes = encode_batch(&s.batch)?;
                    w.write_bytes(&bytes, MAX_BATCH_BYTES)?;
                }
            }
        }
        self.records.encode(w)
    }
}

impl<'de> Decode<'de> for CheckpointCore {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let format = r.read_u8()?;
        if format != STATE_FORMAT && format != STATE_FORMAT_V1 {
            return Err(DecodeError::InvalidValue {
                what: "CheckpointCore format",
            });
        }
        let n = r.read_seq_len(MAX_CELLS)?;
        let mut cells = BTreeMap::new();
        for _ in 0..n {
            let cell = CellId::decode(r)?;
            let floor = Option::<LeaseEpoch>::decode(r)?;
            let latest = match r.read_u8()? {
                0 => None,
                1 => {
                    let writer = NodeId::decode(r)?;
                    let index = r.read_u64()?;
                    let bytes = r.read_bytes(MAX_BATCH_BYTES)?;
                    let batch = decode_batch(bytes)?;
                    Some(StoredBatch {
                        writer,
                        index,
                        batch: Arc::new(batch),
                    })
                }
                _ => {
                    return Err(DecodeError::InvalidValue {
                        what: "CheckpointCore slot",
                    });
                }
            };
            if cells
                .insert(cell, CellCheckpoint { floor, latest })
                .is_some()
            {
                return Err(DecodeError::InvalidValue {
                    what: "CheckpointCore duplicate cell",
                });
            }
        }
        let records = if format == STATE_FORMAT {
            crate::records::FrameworkRecords::decode(r)?
        } else {
            crate::records::FrameworkRecords::default()
        };
        Ok(Self { cells, records })
    }
}

impl StateMachineCore<StoreConfig> for CheckpointCore {
    fn apply(&mut self, log_id: &LogIdOf<StoreConfig>, command: &StoreCommand) -> StoreResponse {
        self.apply_command(log_id.index, command)
    }
    fn empty_response(&self) -> StoreResponse {
        StoreResponse::Ok
    }
    fn encode_state(&self) -> Result<Vec<u8>, StorageError> {
        vn_types::codec::encode_to_vec(self, MAX_STATE_BYTES)
            .map_err(|e| StorageError::Encode(e.to_string()))
    }
    fn restore_state(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
        *self = vn_types::codec::decode_exact(bytes)
            .map_err(|e| StorageError::Decode(e.to_string()))?;
        Ok(())
    }
    fn command_bytes(command: &StoreCommand) -> usize {
        match command {
            StoreCommand::Write { batch, .. } => batch.len(),
            StoreCommand::RestoreCell { batch, .. } => batch.as_ref().map_or(16, |b| b.len()),
            _ => 16,
        }
    }
}
