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
//! - **Kept batches (ADR-0003 rev 4.3 §9.2, N1-2/N1-3).** `Fence{cell, L}` (the cell manager's sweep read of the
//!   fenced lease L) pins L: the newest batch at a lease ≤ L is **kept** when a later lease's write replaces it, until
//!   `Close{cell, L}` (`SweepClosed`). A Cell fenced again before its first sweep closed keeps both batches. Reads by
//!   lease ([`CheckpointCore::latest_at`]) see kept batches; `Recover` still returns the newest batch.
//! - **Gate (ADR-0003 rev 4.2 §2.3, H6-12b).** `Fence{cell, L}` also closes writes under every lease above L until
//!   `Open{cell, L'}` with L' > L (`CheckpointOpen`, sent with the sweep result): a fenced Cell's replacement cannot
//!   overwrite the evidence before its sweep decided. A lease above no fence is open from its grant.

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
/// Most fenced leases per Cell whose batches are kept at once `[INVENTED]` (rev 4.3 §9.2; a Byzantine winner that
/// never checkpoints pins one batch per fenced lease, ≤8 MiB each, §9.9). A write that would keep one more is
/// refused `Recovering` (fail closed: the evidence is never dropped) until the cell manager closes a lease.
pub const MAX_KEPT_PER_CELL: usize = 8;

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
    /// The cell manager's sweep read of a fenced lease (rev 4.2 §2.3, rev 4.3 §9.2): pin `lease_epoch` (keep its
    /// batch until `Close`) and close writes under later leases until `Open`.
    Fence {
        /// The Cell.
        cell: CellId,
        /// The fenced lease.
        lease_epoch: LeaseEpoch,
    },
    /// `CheckpointOpen`: writes under `lease_epoch` (and later) are accepted again if it is above every fence.
    Open {
        /// The Cell.
        cell: CellId,
        /// The opened lease.
        lease_epoch: LeaseEpoch,
    },
    /// `SweepClosed`: unpin `lease_epoch`; kept batches no pinned lease needs are dropped.
    Close {
        /// The Cell.
        cell: CellId,
        /// The closed lease.
        lease_epoch: LeaseEpoch,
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
    /// The write's lease is not open (rev 4.2 §2.3 gate), or keeping the replaced batch would exceed
    /// [`MAX_KEPT_PER_CELL`].
    Recovering,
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
            Self::Fence { cell, lease_epoch } => {
                w.write_u8(6)?;
                cell.encode(w)?;
                lease_epoch.encode(w)
            }
            Self::Open { cell, lease_epoch } => {
                w.write_u8(7)?;
                cell.encode(w)?;
                lease_epoch.encode(w)
            }
            Self::Close { cell, lease_epoch } => {
                w.write_u8(8)?;
                cell.encode(w)?;
                lease_epoch.encode(w)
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
            6 => Ok(Self::Fence {
                cell: CellId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
            }),
            7 => Ok(Self::Open {
                cell: CellId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
            }),
            8 => Ok(Self::Close {
                cell: CellId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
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
            Self::Fence { cell, lease_epoch } => write!(f, "Fence({cell}, {lease_epoch})"),
            Self::Open { cell, lease_epoch } => write!(f, "Open({cell}, {lease_epoch})"),
            Self::Close { cell, lease_epoch } => write!(f, "Close({cell}, {lease_epoch})"),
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
            Self::Recovering => w.write_u8(8),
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
            8 => Ok(Self::Recovering),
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
    /// Fenced leases not closed yet (rev 4.3 §9.2): the newest batch at a lease ≤ each is kept.
    pub pinned: std::collections::BTreeSet<LeaseEpoch>,
    /// Batches replaced by a later lease's write and kept for a pinned lease, by the batch's own lease epoch.
    pub kept: BTreeMap<LeaseEpoch, StoredBatch>,
    /// Writes under a lease above this are refused `Recovering` until opened (rev 4.2 §2.3, H6-12b).
    pub gate: Option<LeaseEpoch>,
}

impl CellCheckpoint {
    /// The newest stored batch at a lease ≤ `lease_epoch` (the latest, or a kept one).
    pub fn latest_at(&self, lease_epoch: LeaseEpoch) -> Option<&StoredBatch> {
        self.latest
            .iter()
            .chain(self.kept.values())
            .filter(|s| s.batch.lease_epoch <= lease_epoch)
            .max_by_key(|s| s.batch.stamp())
    }

    /// True if a pinned lease needs a batch of lease `p` once a batch of lease `newer` (> `p`) exists: some pinned
    /// lease L with p ≤ L < newer (that batch is the newest at ≤ L).
    fn needed(&self, p: LeaseEpoch, newer: LeaseEpoch) -> bool {
        self.pinned.range(p..newer).next().is_some()
    }

    /// Drops kept batches no pinned lease needs any more.
    fn prune_kept(&mut self) {
        let leases: Vec<LeaseEpoch> = self.kept.keys().copied().collect();
        for (i, p) in leases.iter().enumerate() {
            // The next newer stored batch: the next kept one, else the latest.
            let newer = leases
                .get(i.saturating_add(1))
                .copied()
                .or_else(|| self.latest.as_ref().map(|s| s.batch.lease_epoch))
                .unwrap_or(LeaseEpoch::new(u32::MAX));
            if !self.needed(*p, newer) {
                self.kept.remove(p);
            }
        }
    }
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
                if slot.gate.is_some_and(|g| decoded.lease_epoch > g) {
                    return StoreResponse::Recovering;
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
                let new_lease = decoded.lease_epoch;
                // Rev 4.3 §9.2: a batch replaced by a later lease's write is kept while a pinned lease needs it.
                let keep = slot.latest.as_ref().and_then(|old| {
                    let p = old.batch.lease_epoch;
                    (p < new_lease && slot.needed(p, new_lease)).then_some(p)
                });
                if keep.is_some() && slot.kept.len() >= MAX_KEPT_PER_CELL {
                    return StoreResponse::Recovering;
                }
                let old = slot.latest.replace(StoredBatch {
                    writer: *writer,
                    index,
                    batch: Arc::new(decoded),
                });
                if let (Some(p), Some(old)) = (keep, old) {
                    slot.kept.insert(p, old);
                }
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
                        ..CellCheckpoint::default()
                    },
                );
                StoreResponse::Ok
            }
            StoreCommand::Fence { cell, lease_epoch } => {
                if !self.cells.contains_key(cell) && self.cells.len() >= MAX_CELLS {
                    return StoreResponse::Conflict;
                }
                let slot = self.cells.entry(*cell).or_default();
                if slot.pinned.len() >= MAX_KEPT_PER_CELL.saturating_mul(2)
                    && !slot.pinned.contains(lease_epoch)
                {
                    return StoreResponse::Recovering;
                }
                slot.pinned.insert(*lease_epoch);
                slot.gate = Some(slot.gate.map_or(*lease_epoch, |g| g.max(*lease_epoch)));
                // ADR-0003 rev 4.4 (CA-rulings wave 8): `Fence{L}` also refuses later writes at `<= L`
                // (floor >= L + 1), because a fenced holder may still be alive and the store's lease view can lag.
                let floor = LeaseEpoch::new(lease_epoch.get().saturating_add(1));
                slot.floor = Some(slot.floor.map_or(floor, |f| f.max(floor)));
                StoreResponse::Ok
            }
            StoreCommand::Open { cell, lease_epoch } => {
                if let Some(slot) = self.cells.get_mut(cell)
                    && slot.gate.is_some_and(|g| *lease_epoch > g)
                {
                    slot.gate = None;
                }
                StoreResponse::Ok
            }
            StoreCommand::Close { cell, lease_epoch } => {
                if let Some(slot) = self.cells.get_mut(cell) {
                    slot.pinned.remove(lease_epoch);
                    slot.prune_kept();
                }
                StoreResponse::Ok
            }
        }
    }

    /// The newest committed batch of `cell` at a lease ≤ `lease_epoch` (kept batches included; rev 4.3 §9.2).
    pub fn latest_at(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<&StoredBatch> {
        self.cells.get(&cell)?.latest_at(lease_epoch)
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
            for l in slot.pinned.iter().chain(slot.gate.iter()) {
                marks.raise(Counter::LeaseEpoch, u64::from(l.get()));
            }
            for s in slot.latest.iter().chain(slot.kept.values()) {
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
        }
        if let Some(s) = self.records.max_session() {
            marks.raise(Counter::SessionId, s.get());
        }
    }
}

/// State format 3 adds kept batches, pinned leases and the gate (ADR-0003 rev 4.3 §9.2, rev 4.2 §2.3); format 2 adds
/// the framework records; formats 1 and 2 still decode.
const STATE_FORMAT: u8 = 3;
const STATE_FORMAT_V2: u8 = 2;
const STATE_FORMAT_V1: u8 = 1;

fn encode_stored(s: &StoredBatch, w: &mut Writer) -> Result<(), EncodeError> {
    s.writer.encode(w)?;
    w.write_u64(s.index)?;
    let bytes = encode_batch(&s.batch)?;
    w.write_bytes(&bytes, MAX_BATCH_BYTES)
}

fn decode_stored(r: &mut Reader<'_>) -> Result<StoredBatch, DecodeError> {
    let writer = NodeId::decode(r)?;
    let index = r.read_u64()?;
    let bytes = r.read_bytes(MAX_BATCH_BYTES)?;
    let batch = decode_batch(bytes)?;
    Ok(StoredBatch {
        writer,
        index,
        batch: Arc::new(batch),
    })
}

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
                    encode_stored(s, w)?;
                }
            }
            st.gate.encode(w)?;
            w.write_seq_len(st.pinned.len(), MAX_KEPT_PER_CELL.saturating_mul(2))?;
            for l in &st.pinned {
                l.encode(w)?;
            }
            w.write_seq_len(st.kept.len(), MAX_KEPT_PER_CELL)?;
            for (l, s) in &st.kept {
                l.encode(w)?;
                encode_stored(s, w)?;
            }
        }
        self.records.encode(w)
    }
}

impl<'de> Decode<'de> for CheckpointCore {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let format = r.read_u8()?;
        if format != STATE_FORMAT && format != STATE_FORMAT_V2 && format != STATE_FORMAT_V1 {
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
                1 => Some(decode_stored(r)?),
                _ => {
                    return Err(DecodeError::InvalidValue {
                        what: "CheckpointCore slot",
                    });
                }
            };
            let mut slot = CellCheckpoint {
                floor,
                latest,
                ..CellCheckpoint::default()
            };
            if format == STATE_FORMAT {
                slot.gate = Option::<LeaseEpoch>::decode(r)?;
                let pinned = r.read_seq_len(MAX_KEPT_PER_CELL.saturating_mul(2))?;
                for _ in 0..pinned {
                    slot.pinned.insert(LeaseEpoch::decode(r)?);
                }
                let kept = r.read_seq_len(MAX_KEPT_PER_CELL)?;
                for _ in 0..kept {
                    let l = LeaseEpoch::decode(r)?;
                    let s = decode_stored(r)?;
                    if s.batch.cell != cell || s.batch.lease_epoch != l {
                        return Err(DecodeError::InvalidValue {
                            what: "CheckpointCore kept batch",
                        });
                    }
                    slot.kept.insert(l, s);
                }
            }
            if cells.insert(cell, slot).is_some() {
                return Err(DecodeError::InvalidValue {
                    what: "CheckpointCore duplicate cell",
                });
            }
        }
        let records = if format == STATE_FORMAT_V1 {
            crate::records::FrameworkRecords::default()
        } else {
            crate::records::FrameworkRecords::decode(r)?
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

#[cfg(test)]
mod rev44_tests {
    use super::*;
    use vn_types::{AuthSpaceId, BoundedVec, Tick};

    fn empty_batch(
        cell: CellId,
        lease_epoch: LeaseEpoch,
        tick: Tick,
        writer: NodeId,
    ) -> CheckpointBatch {
        CheckpointBatch {
            cell,
            auth_space: AuthSpaceId::new(1),
            lease_epoch,
            tick,
            writer,
            entities: BoundedVec::empty(),
            offer_copies: BoundedVec::empty(),
            tombstones: BoundedVec::empty(),
        }
    }

    /// ADR-0003 rev 4.4 (CA-rulings wave 8): `Fence{L}` raises the store floor to `>= L + 1` so later writes at
    /// `<= L` are refused as `Fenced`, even if the store's bus lease view lags behind a fenced live holder.
    #[test]
    fn fence_raises_store_floor_and_refuses_writes_at_or_below_fenced_lease() {
        let mut core = CheckpointCore::default();
        let cell = CellId::new(7);
        let l3 = LeaseEpoch::new(3);
        let l4 = LeaseEpoch::new(4);

        assert_eq!(
            core.apply_command(
                1,
                &StoreCommand::Fence {
                    cell,
                    lease_epoch: l3
                }
            ),
            StoreResponse::Ok
        );
        assert_eq!(core.cells.get(&cell).and_then(|s| s.floor), Some(l4));

        // A write at the fenced lease L = 3 is immediately refused as Fenced (floor = 4).
        let stale = empty_batch(cell, l3, Tick::new(10), NodeId::new(1));
        let bytes = BoundedBytes::new(encode_batch(&stale).unwrap()).unwrap();
        assert_eq!(
            core.apply_command(
                2,
                &StoreCommand::Write {
                    writer: NodeId::new(1),
                    prev: None,
                    batch: bytes,
                }
            ),
            StoreResponse::Fenced { floor: l4 }
        );

        // A write at the successor lease L = 4 is gated (Recovering) until Open{4}, never Fenced, and succeeds once Open.
        let next = empty_batch(cell, l4, Tick::new(20), NodeId::new(2));
        let next_bytes = BoundedBytes::new(encode_batch(&next).unwrap()).unwrap();
        assert_eq!(
            core.apply_command(
                3,
                &StoreCommand::Write {
                    writer: NodeId::new(2),
                    prev: None,
                    batch: next_bytes.clone(),
                }
            ),
            StoreResponse::Recovering
        );
        assert_eq!(
            core.apply_command(
                4,
                &StoreCommand::Open {
                    cell,
                    lease_epoch: l4
                }
            ),
            StoreResponse::Ok
        );
        assert!(matches!(
            core.apply_command(
                5,
                &StoreCommand::Write {
                    writer: NodeId::new(2),
                    prev: None,
                    batch: next_bytes,
                }
            ),
            StoreResponse::Ack { .. }
        ));
    }
}
