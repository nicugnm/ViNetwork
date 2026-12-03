// SPDX-License-Identifier: MIT OR Apache-2.0
//! The ConsensusLog state machine (contracts §5.4; ADR-0003 §D3).
//!
//! It holds what the log holds: grants, revocations and expiries of cell and partition leases, the partition map,
//! node enrollment and deny-listing, **high-water marks** (EntityId blocks, decision ids, NodeIds) and decision
//! records; never renewals (those are node sessions, [`crate::session`]). Every command is deterministic: the
//! leader stamps time into it, and preconditions that depend on time or liveness (the 6 s reassignment rule) are
//! checked by the leader before proposing.
//!
//! **Ids never go backwards.** An EntityId block grant is a committed log entry whose apply raises the high-water
//! mark; the grant is handed out only after the apply, i.e. after the entry is durable (one voter: fsynced), so the
//! mark is persisted before any id of the block can be issued (ADR-0003 §D3 "high-water mark logged first"). A
//! restore raises the floors through [`CmCommand::AdvanceFloors`] (S6).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use openraft::type_config::alias::LogIdOf;
use tokio::sync::watch;
use vn_types::codec::{self, Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedVec, CellId, CellLeaseToken, ENTITY_ID_BLOCK_ACCEPT_GRACE,
    ENTITY_ID_BLOCK_COUNT, EntityId, EntityIdBlock, EntityIdBlockIndex, ID53_MAX, LayerIndex,
    LeaseEpoch, NodeId, RegionId, Role, RoleSet, Tick, TickSpan, UnixMillis, WorldId,
};

use crate::manager::CmConfig;
use crate::partition_map::{Bounds, CellEntry, PartitionEntry, PartitionMap, SharedMap};
use crate::storage::{StateMachineCore, StorageError};

/// Most Cells `[INVENTED]`.
pub const MAX_CELLS: usize = 1 << 20;
/// Most keyed-service partitions `[INVENTED]` cap (§5.4 default P = 1024).
pub const MAX_SERVICE_PARTITIONS: u16 = 4096;
/// Most enrolled nodes kept `[INVENTED]` (deny-listed NodeIds are kept so they are never reused).
pub const MAX_NODES: usize = 1 << 20;
/// Recent id-block grants kept for validation `[INVENTED]` (50 blocks/s cap × 20 min).
pub const MAX_ID_GRANTS: usize = 65_536;
/// Decision records kept `[INVENTED]` (cold-start link verification).
pub const MAX_DECISIONS: usize = 65_536;
/// Largest encoded command.
pub const MAX_COMMAND_BYTES: usize = 64 << 10;
/// Largest encoded state `[INVENTED]`.
pub const MAX_STATE_BYTES: usize = 512 << 20;
/// Checkpoint interval C (contracts C1), used for the id-block relevance window.
pub const CHECKPOINT_INTERVAL: TickSpan = TickSpan::from_secs(5);
/// Most partitions of the fenced-lease authority `[INVENTED]` cap (P4, §5.4; default P = 1024).
pub const MAX_FENCE_PARTITIONS: u16 = 4096;
/// Largest fenced-lease journal record (the authority's record cap, 2 KiB `[INVENTED]`).
pub const MAX_FENCE_RECORD: usize = 2048;
/// Most journal records kept per authority partition `[INVENTED]` (compaction keeps a partition far below it).
pub const MAX_FENCE_RECORDS_PER_PARTITION: usize = 16_384;
/// Most journal bytes kept per authority partition `[INVENTED]`.
pub const MAX_FENCE_PARTITION_BYTES: usize = 1 << 20;
/// Most journal bytes kept over all authority partitions `[INVENTED]` (≈ 200k live leases of ≈600 B; the state
/// must stay well below [`MAX_STATE_BYTES`]).
pub const MAX_FENCE_BYTES: usize = 128 << 20;
/// Most sequence numbers one [`CmCommand::FenceTrim`] drops (keeps the command below [`MAX_COMMAND_BYTES`]).
pub const MAX_FENCE_TRIM: usize = 4096;

/// One partition of the fenced-lease authority (`vn.leases/authority`, contracts P4, §5.4): its lease and its
/// journal. The authority runs in the cell manager's own process (§5.4 "the single authority"), so the lease has no
/// holder node: every grant bumps the epoch, and an append is committed only under the current epoch, so an
/// authority that lost the partition (a refused append, a restart) can never commit again.
///
/// The records are opaque bytes the authority writes (its own `[INVENTED]` layout); this state machine only keeps
/// them in order, bounded, and drops the ones the authority's compaction names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FencePartition {
    /// The current lease epoch (0 = never granted).
    pub lease_epoch: LeaseEpoch,
    /// The next record's sequence number.
    next_seq: u64,
    /// Records `(seq, bytes)` in log order (strictly increasing `seq`).
    records: VecDeque<(u64, Vec<u8>)>,
    /// Total record bytes.
    bytes: usize,
}

impl FencePartition {
    /// The journal records in log order, with their sequence numbers.
    pub fn records(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.records.iter().map(|(s, r)| (*s, r.as_slice()))
    }
    /// Number of records.
    pub fn len(&self) -> usize {
        self.records.len()
    }
    /// True if the journal is empty.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    /// Total record bytes.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

/// The lease key of a Cell: (region, layer, cell). CellIds are never reused, so `cell` alone is unique; region
/// and layer make the authority space of the key explicit (Region-layer (R, i), contracts §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CellKey {
    /// Region.
    pub region: RegionId,
    /// Layer index (0 = base).
    pub layer: LayerIndex,
    /// Cell.
    pub cell: CellId,
}

impl Encode for CellKey {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.region.encode(w)?;
        self.layer.encode(w)?;
        self.cell.encode(w)
    }
}
impl<'de> Decode<'de> for CellKey {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            region: RegionId::decode(r)?,
            layer: LayerIndex::decode(r)?,
            cell: CellId::decode(r)?,
        })
    }
}

/// A static Cell definition (M1-M3 static partition from `seed_splits`, ADR-0003 §D4).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CellDef {
    /// Lease key.
    pub key: CellKey,
    /// Authority space (Region-layer).
    pub auth_space: AuthSpaceId,
    /// Leased bounds.
    pub bounds: Bounds,
    /// A3 dilation in metres (hysteresis H; 300 m in approach strips).
    pub dilation_m: f32,
}

impl Encode for CellDef {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.key.encode(w)?;
        self.auth_space.encode(w)?;
        self.bounds.encode(w)?;
        w.write_f32_finite(self.dilation_m)
    }
}
impl<'de> Decode<'de> for CellDef {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let key = CellKey::decode(r)?;
        let auth_space = AuthSpaceId::decode(r)?;
        let bounds = Bounds::decode(r)?;
        let dilation_m = r.read_f32_finite()?;
        if !(0.0..=10_000.0).contains(&dilation_m) {
            return Err(DecodeError::InvalidValue { what: "dilation" });
        }
        Ok(Self {
            key,
            auth_space,
            bounds,
            dilation_m,
        })
    }
}

/// Logged lease states (ADR-0003 §D3: `GRANTED → ACTIVE → REVOKING → RELEASED` or `ACTIVE → EXPIRED → FENCED`).
/// `ACTIVE` is `Granted` plus a live node session (not logged); `Expired` is fenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    /// Never granted.
    Vacant,
    /// Granted to the holder.
    Granted,
    /// A planned migration is revoking it; the holder still holds it until released.
    Revoking,
    /// Released by the holder.
    Released,
    /// Expired (holder session lost, deny-listed, or cell-manager restart): fenced.
    Expired,
    /// Released by a **settled planned drain** (ADR-0003 §D3 rev 4.2): the holder's final checkpoint is complete and
    /// continuous, so the next `GrantMigrated` keeps `continuity_epoch` (no sweep). Any other grant, and a cell-manager
    /// restart (which sweeps it like `Released`), raises the continuity.
    Migrated,
}

impl LeaseState {
    const fn code(self) -> u8 {
        match self {
            Self::Vacant => 0,
            Self::Granted => 1,
            Self::Revoking => 2,
            Self::Released => 3,
            Self::Expired => 4,
            Self::Migrated => 5,
        }
    }
    const fn from_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Vacant),
            1 => Some(Self::Granted),
            2 => Some(Self::Revoking),
            3 => Some(Self::Released),
            4 => Some(Self::Expired),
            5 => Some(Self::Migrated),
            _ => None,
        }
    }
    /// True while a holder holds the lease.
    pub const fn is_held(self) -> bool {
        matches!(self, Self::Granted | Self::Revoking)
    }
}

impl Encode for LeaseState {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u8(self.code())
    }
}
impl<'de> Decode<'de> for LeaseState {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Self::from_code(r.read_u8()?).ok_or(DecodeError::InvalidValue { what: "LeaseState" })
    }
}

/// One Cell lease (ADR-0003 §D3 `{CellId, AuthSpaceId, interior, bounds, holder NodeId, lease_epoch}`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CellLease {
    /// Definition.
    pub def: CellDef,
    /// Holder (last holder once released or expired).
    pub holder: Option<NodeId>,
    /// Current lease epoch (per lease; never decreases).
    pub lease_epoch: LeaseEpoch,
    /// The lease epoch since which the Cell's state is continuous (ADR-0003 §D3 rev 4.2, H6-11): set to the new
    /// epoch by every grant except `GrantMigrated` (a settled planned migration keeps it). Signatures under a lease
    /// below it are dead. Never above `lease_epoch`.
    pub continuity_epoch: LeaseEpoch,
    /// State.
    pub state: LeaseState,
    /// Tick of the last state change.
    pub since: Tick,
}

/// One keyed-service partition lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionLease {
    /// Holder.
    pub holder: Option<NodeId>,
    /// Lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// State.
    pub state: LeaseState,
}

/// An enrolled node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeRecord {
    /// Roles (fixed for the certificate lifetime, B11).
    pub roles: RoleSet,
    /// Enrollment tick.
    pub enrolled: Tick,
    /// Deny-listed (child exit or revocation, B11): never reused, never granted again.
    pub denied: bool,
}

/// A cell-manager decision of the signed decision stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    /// `Resolve{entity, epoch, winner, winner lease_epoch}` (A4).
    Resolve {
        /// Entity.
        entity: EntityId,
        /// Resolved epoch (max verified + 2).
        epoch: AuthorityEpoch,
        /// Winning Cell.
        winner: CellId,
        /// The winner's lease epoch.
        winner_lease_epoch: LeaseEpoch,
    },
}

/// A recorded decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionRecord {
    /// Decision id (monotonic, < 2^53, never reused).
    pub id: u64,
    /// Tick recorded.
    pub tick: Tick,
    /// What was decided.
    pub kind: DecisionKind,
}

/// World identity and clock origin (the tick epoch t0 lives in the log, contracts §2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorldInfo {
    /// World.
    pub world: WorldId,
    /// Tick origin.
    pub t0: UnixMillis,
    /// Keyed-service partition count P (fixed at first deploy).
    pub service_partitions: u16,
}

/// Why a command was refused (deterministically).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// `InitWorld` not yet applied.
    #[error("world not initialized")]
    NotInitialized,
    /// `InitWorld` applied already.
    #[error("world already initialized")]
    AlreadyInitialized,
    /// Unknown node.
    #[error("unknown node")]
    UnknownNode,
    /// Deny-listed node.
    #[error("node is deny-listed")]
    NodeDenied,
    /// The node's roles do not allow this (B11 role table).
    #[error("role not allowed")]
    WrongRole,
    /// Unknown Cell.
    #[error("unknown cell")]
    UnknownCell,
    /// The Cell is defined already.
    #[error("cell already defined")]
    CellExists,
    /// The lease is held.
    #[error("lease is held")]
    LeaseHeld,
    /// The lease epoch did not match (stale request or concurrent change).
    #[error("lease epoch mismatch")]
    EpochMismatch,
    /// A counter's id space is exhausted.
    #[error("id space exhausted")]
    Exhausted,
    /// Unknown partition.
    #[error("unknown partition")]
    UnknownPartition,
    /// Capacity limit.
    #[error("capacity limit reached")]
    Capacity,
    /// Invalid argument.
    #[error("invalid argument")]
    Invalid,
}

impl Refusal {
    const fn code(self) -> u8 {
        match self {
            Self::NotInitialized => 1,
            Self::AlreadyInitialized => 2,
            Self::UnknownNode => 3,
            Self::NodeDenied => 4,
            Self::WrongRole => 5,
            Self::UnknownCell => 6,
            Self::CellExists => 7,
            Self::LeaseHeld => 8,
            Self::EpochMismatch => 9,
            Self::Exhausted => 10,
            Self::UnknownPartition => 11,
            Self::Capacity => 12,
            Self::Invalid => 13,
        }
    }
    const fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Self::NotInitialized,
            2 => Self::AlreadyInitialized,
            3 => Self::UnknownNode,
            4 => Self::NodeDenied,
            5 => Self::WrongRole,
            6 => Self::UnknownCell,
            7 => Self::CellExists,
            8 => Self::LeaseHeld,
            9 => Self::EpochMismatch,
            10 => Self::Exhausted,
            11 => Self::UnknownPartition,
            12 => Self::Capacity,
            13 => Self::Invalid,
            _ => return None,
        })
    }
}

/// Restore floors (S6): counters never issue below them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Floors {
    /// Next EntityId block index is ≥ this.
    pub entity_block: u64,
    /// Next decision id is ≥ this.
    pub decision: u64,
    /// Next NodeId is ≥ this.
    pub node: u32,
    /// Every lease grant issues an epoch ≥ this.
    pub lease_epoch: u32,
}

/// A ConsensusLog command (leader-stamped, deterministic).
#[derive(Debug, Clone, PartialEq)]
pub enum CmCommand {
    /// Initializes the world (first start only).
    InitWorld {
        /// World id.
        world: WorldId,
        /// Tick origin.
        t0: UnixMillis,
        /// Keyed-service partition count.
        service_partitions: u16,
    },
    /// Enrolls a node (B11) and allocates its NodeId.
    EnrollNode {
        /// Roles of the node (one trust domain, TD1).
        roles: RoleSet,
        /// Leader tick.
        tick: Tick,
    },
    /// Deny-lists a node (child exit, revocation): its leases expire, its NodeId is never reused.
    DenyNode {
        /// The node.
        node: NodeId,
        /// Leader tick.
        tick: Tick,
    },
    /// Defines a static Cell.
    DefineCell {
        /// Definition.
        def: CellDef,
    },
    /// Grants a Cell lease to `node` at the next epoch, if the current epoch is `expect` and nobody holds it.
    GrantCell {
        /// Cell.
        cell: CellId,
        /// New holder (a `cell-worker` node).
        node: NodeId,
        /// The epoch the leader saw (compare-and-set).
        expect: LeaseEpoch,
        /// Leader tick.
        tick: Tick,
    },
    /// Starts a planned revocation (migration).
    RevokeCell {
        /// Cell.
        cell: CellId,
        /// The holder's epoch.
        lease_epoch: LeaseEpoch,
        /// Leader tick.
        tick: Tick,
    },
    /// The holder released the Cell.
    ReleaseCell {
        /// Cell.
        cell: CellId,
        /// The holder's epoch.
        lease_epoch: LeaseEpoch,
        /// Leader tick.
        tick: Tick,
    },
    /// The holder released the Cell after a **settled** planned drain (ADR-0003 §D3 rev 4.2): state `Migrated`, so
    /// the next `GrantMigrated` keeps the continuity.
    ReleaseMigrated {
        /// Cell.
        cell: CellId,
        /// The holder's epoch.
        lease_epoch: LeaseEpoch,
        /// Leader tick.
        tick: Tick,
    },
    /// Grants a `Migrated` Cell to `node` at the next epoch **keeping `continuity_epoch`** (a planned migration: the
    /// new holder restores the final checkpoint as it is), if the current epoch is `expect`.
    GrantMigrated {
        /// Cell.
        cell: CellId,
        /// New holder (a `cell-worker` node).
        node: NodeId,
        /// The epoch the leader saw (compare-and-set).
        expect: LeaseEpoch,
        /// Leader tick.
        tick: Tick,
    },
    /// The node's session expired: every lease it holds expires (fenced).
    ExpireNode {
        /// The node.
        node: NodeId,
        /// Leader tick.
        tick: Tick,
    },
    /// Grants a keyed-service partition lease.
    GrantPartition {
        /// Partition.
        partition: u16,
        /// New holder (a `services` node).
        node: NodeId,
        /// The epoch the leader saw.
        expect: LeaseEpoch,
    },
    /// Grants the next EntityId block to `node` (high-water mark raised in the same apply).
    GrantIdBlock {
        /// The creating node.
        node: NodeId,
        /// Grant tick (recorded with the grant, §2.5).
        tick: Tick,
    },
    /// Records a `Resolve` decision (A4) and allocates its decision id.
    RecordResolve {
        /// Entity.
        entity: EntityId,
        /// Resolved epoch.
        epoch: AuthorityEpoch,
        /// Winning Cell.
        winner: CellId,
        /// Its current lease epoch.
        winner_lease_epoch: LeaseEpoch,
        /// Leader tick.
        tick: Tick,
    },
    /// Fences every held lease (cell-manager restart, whole-world cold start; ADR-0003 §D13, ADR-0008 §D4).
    FenceAll {
        /// Leader tick.
        tick: Tick,
    },
    /// Raises restore floors (S6).
    AdvanceFloors {
        /// New floors (each only raises).
        floors: Floors,
    },
    /// Drops id grants and decisions recorded before `before` (leader-proposed retention).
    Prune {
        /// Cut-off tick.
        before: Tick,
    },
    /// Cluster time high-water mark (W3code-1): no process ticks beyond `tick` before a later mark is logged, so a
    /// restarted world resumes its timeline at the mark and no tick is ever issued twice. Raises only.
    ClockMark {
        /// The promised high-water tick.
        tick: Tick,
    },
    /// Defines a Cell restored from a backup (ADR-0008 §D6): fenced (`Expired`, no holder) at `lease_epoch`, so the
    /// cell manager sweeps it at its next start and grants it in Recover mode from the restored checkpoints. Only
    /// for a Cell that does not exist yet (a restore runs into a fresh data directory).
    RestoreCell {
        /// The Cell's definition.
        def: CellDef,
        /// Its lease epoch at the cut (grants issue above it and above the advanced floor).
        lease_epoch: LeaseEpoch,
        /// Leader tick.
        tick: Tick,
    },
    /// Re-records an EntityId block grant of a restored backup (ADR-0008 §D6): restored checkpoints cite it (C6
    /// `Fresh` links, A3 unseen ids). Only below the restore floor (it was granted before the cut); never issues.
    RestoreIdGrant {
        /// The grant as the image recorded it.
        block: EntityIdBlock,
    },
    /// Re-records a Resolve decision of a restored backup (restored checkpoints and A3 chains cite its id). Only
    /// below the restore floor.
    RestoreDecision {
        /// Decision id.
        id: u64,
        /// Tick recorded.
        tick: Tick,
        /// Entity.
        entity: EntityId,
        /// Resolved epoch.
        epoch: AuthorityEpoch,
        /// Winning Cell.
        winner: CellId,
        /// The winner's lease epoch then.
        winner_lease_epoch: LeaseEpoch,
    },
    /// Grants fenced-lease authority partitions to the authority in this process (P4, §5.4): `only` one partition,
    /// or all of them; each granted partition's lease epoch is bumped (above the restore floor). `partitions` (P) is
    /// fixed by the first grant; a grant naming another P is refused.
    FenceGrant {
        /// P of the authority.
        partitions: u16,
        /// One partition, or every partition.
        only: Option<u16>,
    },
    /// Appends one record to partition `partition`'s journal **only if** its lease epoch is still `lease_epoch` (the
    /// conditional append of the authority's `JournalSink`).
    FenceAppend {
        /// Partition.
        partition: u16,
        /// The partition lease epoch the write is conditional on.
        lease_epoch: LeaseEpoch,
        /// The record (opaque, ≤ [`MAX_FENCE_RECORD`]).
        record: Vec<u8>,
    },
    /// Drops records the authority's compaction found obsolete, under the same condition as [`Self::FenceAppend`].
    FenceTrim {
        /// Partition.
        partition: u16,
        /// The partition lease epoch the trim is conditional on.
        lease_epoch: LeaseEpoch,
        /// Sequence numbers to drop (≤ [`MAX_FENCE_TRIM`]; unknown ones are ignored).
        drop: Vec<u64>,
    },
    /// Re-records a journal record of a restored backup (ADR-0008 §D6) into a partition never granted in this data
    /// directory. The restored epochs lie below the restore floor, so they are never minted again.
    FenceRestore {
        /// P of the authority.
        partitions: u16,
        /// Partition.
        partition: u16,
        /// The record.
        record: Vec<u8>,
    },
    /// A sweep fenced `(cell, lease_epoch)` and read its batch (ADR-0003 rev 4.3 §9.2 item 7): the lease stays open
    /// (its batch kept at the store) until [`CmCommand::SweepClosed`]. After a restart the cm sweeps it again.
    SweepFenced {
        /// Cell.
        cell: CellId,
        /// The fenced lease.
        lease_epoch: LeaseEpoch,
    },
    /// The store acknowledged `SweepClosed{cell, lease_epoch}`: no unsettled decision needs that batch.
    SweepClosed {
        /// Cell.
        cell: CellId,
        /// The closed lease.
        lease_epoch: LeaseEpoch,
    },
}

/// The response to a [`CmCommand`].
#[derive(Debug, Clone, PartialEq, Default)]
pub enum CmResponse {
    /// Done.
    #[default]
    Ok,
    /// The enrolled node.
    Node(NodeId),
    /// The granted Cell lease.
    Lease(CellLeaseToken),
    /// The granted partition lease.
    Partition {
        /// Partition.
        partition: u16,
        /// Epoch.
        lease_epoch: LeaseEpoch,
    },
    /// The granted EntityId block.
    Block(EntityIdBlock),
    /// The recorded decision id.
    Decision(u64),
    /// Leases fenced by the command.
    Fenced {
        /// Cell leases fenced.
        cells: u32,
        /// Partition leases fenced.
        partitions: u32,
    },
    /// Refused.
    Refused(Refusal),
    /// The sequence number of an appended fenced-lease journal record.
    FenceSeq(u64),
}

// ----------------------------------------------------------------------------------------------------------------
// Codec
// ----------------------------------------------------------------------------------------------------------------

impl Encode for Floors {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u64(self.entity_block)?;
        w.write_u64(self.decision)?;
        w.write_u32(self.node)?;
        w.write_u32(self.lease_epoch)
    }
}
impl<'de> Decode<'de> for Floors {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity_block: r.read_u64()?,
            decision: r.read_u64()?,
            node: r.read_u32()?,
            lease_epoch: r.read_u32()?,
        })
    }
}

impl Encode for CmCommand {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::InitWorld {
                world,
                t0,
                service_partitions,
            } => {
                w.write_u8(1)?;
                world.encode(w)?;
                t0.encode(w)?;
                w.write_u16(*service_partitions)
            }
            Self::EnrollNode { roles, tick } => {
                w.write_u8(2)?;
                roles.encode(w)?;
                tick.encode(w)
            }
            Self::DenyNode { node, tick } => {
                w.write_u8(3)?;
                node.encode(w)?;
                tick.encode(w)
            }
            Self::DefineCell { def } => {
                w.write_u8(4)?;
                def.encode(w)
            }
            Self::GrantCell {
                cell,
                node,
                expect,
                tick,
            } => {
                w.write_u8(5)?;
                cell.encode(w)?;
                node.encode(w)?;
                expect.encode(w)?;
                tick.encode(w)
            }
            Self::RevokeCell {
                cell,
                lease_epoch,
                tick,
            } => {
                w.write_u8(6)?;
                cell.encode(w)?;
                lease_epoch.encode(w)?;
                tick.encode(w)
            }
            Self::ReleaseCell {
                cell,
                lease_epoch,
                tick,
            } => {
                w.write_u8(7)?;
                cell.encode(w)?;
                lease_epoch.encode(w)?;
                tick.encode(w)
            }
            Self::ExpireNode { node, tick } => {
                w.write_u8(8)?;
                node.encode(w)?;
                tick.encode(w)
            }
            Self::GrantPartition {
                partition,
                node,
                expect,
            } => {
                w.write_u8(9)?;
                w.write_u16(*partition)?;
                node.encode(w)?;
                expect.encode(w)
            }
            Self::GrantIdBlock { node, tick } => {
                w.write_u8(10)?;
                node.encode(w)?;
                tick.encode(w)
            }
            Self::RecordResolve {
                entity,
                epoch,
                winner,
                winner_lease_epoch,
                tick,
            } => {
                w.write_u8(11)?;
                entity.encode(w)?;
                epoch.encode(w)?;
                winner.encode(w)?;
                winner_lease_epoch.encode(w)?;
                tick.encode(w)
            }
            Self::FenceAll { tick } => {
                w.write_u8(12)?;
                tick.encode(w)
            }
            Self::AdvanceFloors { floors } => {
                w.write_u8(13)?;
                floors.encode(w)
            }
            Self::Prune { before } => {
                w.write_u8(14)?;
                before.encode(w)
            }
            Self::ClockMark { tick } => {
                w.write_u8(15)?;
                tick.encode(w)
            }
            Self::RestoreCell {
                def,
                lease_epoch,
                tick,
            } => {
                w.write_u8(16)?;
                def.encode(w)?;
                lease_epoch.encode(w)?;
                tick.encode(w)
            }
            Self::RestoreIdGrant { block } => {
                w.write_u8(17)?;
                block.encode(w)
            }
            Self::RestoreDecision {
                id,
                tick,
                entity,
                epoch,
                winner,
                winner_lease_epoch,
            } => {
                w.write_u8(18)?;
                w.write_u64(*id)?;
                tick.encode(w)?;
                entity.encode(w)?;
                epoch.encode(w)?;
                winner.encode(w)?;
                winner_lease_epoch.encode(w)
            }
            Self::FenceGrant { partitions, only } => {
                w.write_u8(19)?;
                w.write_u16(*partitions)?;
                only.encode(w)
            }
            Self::FenceAppend {
                partition,
                lease_epoch,
                record,
            } => {
                w.write_u8(20)?;
                w.write_u16(*partition)?;
                lease_epoch.encode(w)?;
                w.write_bytes(record, MAX_FENCE_RECORD)
            }
            Self::FenceTrim {
                partition,
                lease_epoch,
                drop,
            } => {
                w.write_u8(21)?;
                w.write_u16(*partition)?;
                lease_epoch.encode(w)?;
                w.write_seq_len(drop.len(), MAX_FENCE_TRIM)?;
                for s in drop {
                    w.write_u64(*s)?;
                }
                Ok(())
            }
            Self::FenceRestore {
                partitions,
                partition,
                record,
            } => {
                w.write_u8(22)?;
                w.write_u16(*partitions)?;
                w.write_u16(*partition)?;
                w.write_bytes(record, MAX_FENCE_RECORD)
            }
            Self::ReleaseMigrated {
                cell,
                lease_epoch,
                tick,
            } => {
                w.write_u8(23)?;
                cell.encode(w)?;
                lease_epoch.encode(w)?;
                tick.encode(w)
            }
            Self::GrantMigrated {
                cell,
                node,
                expect,
                tick,
            } => {
                w.write_u8(24)?;
                cell.encode(w)?;
                node.encode(w)?;
                expect.encode(w)?;
                tick.encode(w)
            }
            Self::SweepFenced { cell, lease_epoch } => {
                w.write_u8(25)?;
                cell.encode(w)?;
                lease_epoch.encode(w)
            }
            Self::SweepClosed { cell, lease_epoch } => {
                w.write_u8(26)?;
                cell.encode(w)?;
                lease_epoch.encode(w)
            }
        }
    }
}

impl<'de> Decode<'de> for CmCommand {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(match r.read_u8()? {
            1 => Self::InitWorld {
                world: WorldId::decode(r)?,
                t0: UnixMillis::decode(r)?,
                service_partitions: r.read_u16()?,
            },
            2 => Self::EnrollNode {
                roles: RoleSet::decode(r)?,
                tick: Tick::decode(r)?,
            },
            3 => Self::DenyNode {
                node: NodeId::decode(r)?,
                tick: Tick::decode(r)?,
            },
            4 => Self::DefineCell {
                def: CellDef::decode(r)?,
            },
            5 => Self::GrantCell {
                cell: CellId::decode(r)?,
                node: NodeId::decode(r)?,
                expect: LeaseEpoch::decode(r)?,
                tick: Tick::decode(r)?,
            },
            6 => Self::RevokeCell {
                cell: CellId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
                tick: Tick::decode(r)?,
            },
            7 => Self::ReleaseCell {
                cell: CellId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
                tick: Tick::decode(r)?,
            },
            8 => Self::ExpireNode {
                node: NodeId::decode(r)?,
                tick: Tick::decode(r)?,
            },
            9 => Self::GrantPartition {
                partition: r.read_u16()?,
                node: NodeId::decode(r)?,
                expect: LeaseEpoch::decode(r)?,
            },
            10 => Self::GrantIdBlock {
                node: NodeId::decode(r)?,
                tick: Tick::decode(r)?,
            },
            11 => Self::RecordResolve {
                entity: EntityId::decode(r)?,
                epoch: AuthorityEpoch::decode(r)?,
                winner: CellId::decode(r)?,
                winner_lease_epoch: LeaseEpoch::decode(r)?,
                tick: Tick::decode(r)?,
            },
            12 => Self::FenceAll {
                tick: Tick::decode(r)?,
            },
            13 => Self::AdvanceFloors {
                floors: Floors::decode(r)?,
            },
            14 => Self::Prune {
                before: Tick::decode(r)?,
            },
            15 => Self::ClockMark {
                tick: Tick::decode(r)?,
            },
            16 => Self::RestoreCell {
                def: CellDef::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
                tick: Tick::decode(r)?,
            },
            17 => Self::RestoreIdGrant {
                block: EntityIdBlock::decode(r)?,
            },
            18 => Self::RestoreDecision {
                id: r.read_u64()?,
                tick: Tick::decode(r)?,
                entity: EntityId::decode(r)?,
                epoch: AuthorityEpoch::decode(r)?,
                winner: CellId::decode(r)?,
                winner_lease_epoch: LeaseEpoch::decode(r)?,
            },
            19 => Self::FenceGrant {
                partitions: r.read_u16()?,
                only: Option::<u16>::decode(r)?,
            },
            20 => Self::FenceAppend {
                partition: r.read_u16()?,
                lease_epoch: LeaseEpoch::decode(r)?,
                record: r.read_bytes(MAX_FENCE_RECORD)?.to_vec(),
            },
            21 => {
                let partition = r.read_u16()?;
                let lease_epoch = LeaseEpoch::decode(r)?;
                let n = r.read_seq_len(MAX_FENCE_TRIM)?;
                let mut drop = Vec::with_capacity(n.min(r.remaining()));
                for _ in 0..n {
                    drop.push(r.read_u64()?);
                }
                Self::FenceTrim {
                    partition,
                    lease_epoch,
                    drop,
                }
            }
            22 => Self::FenceRestore {
                partitions: r.read_u16()?,
                partition: r.read_u16()?,
                record: r.read_bytes(MAX_FENCE_RECORD)?.to_vec(),
            },
            23 => Self::ReleaseMigrated {
                cell: CellId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
                tick: Tick::decode(r)?,
            },
            24 => Self::GrantMigrated {
                cell: CellId::decode(r)?,
                node: NodeId::decode(r)?,
                expect: LeaseEpoch::decode(r)?,
                tick: Tick::decode(r)?,
            },
            25 => Self::SweepFenced {
                cell: CellId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
            },
            26 => Self::SweepClosed {
                cell: CellId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
            },
            _ => return Err(DecodeError::InvalidValue { what: "CmCommand" }),
        })
    }
}

impl std::fmt::Display for CmCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Debug carries no secrets; the log line names the command.
        write!(f, "{self:?}")
    }
}

impl Encode for CmResponse {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::Ok => w.write_u8(0),
            Self::Node(n) => {
                w.write_u8(1)?;
                n.encode(w)
            }
            Self::Lease(t) => {
                w.write_u8(2)?;
                t.encode(w)
            }
            Self::Partition {
                partition,
                lease_epoch,
            } => {
                w.write_u8(3)?;
                w.write_u16(*partition)?;
                lease_epoch.encode(w)
            }
            Self::Block(b) => {
                w.write_u8(4)?;
                b.encode(w)
            }
            Self::Decision(id) => {
                w.write_u8(5)?;
                w.write_u64(*id)
            }
            Self::Fenced { cells, partitions } => {
                w.write_u8(6)?;
                w.write_u32(*cells)?;
                w.write_u32(*partitions)
            }
            Self::Refused(why) => {
                w.write_u8(7)?;
                w.write_u8(why.code())
            }
            Self::FenceSeq(seq) => {
                w.write_u8(8)?;
                w.write_u64(*seq)
            }
        }
    }
}

impl<'de> Decode<'de> for CmResponse {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(match r.read_u8()? {
            0 => Self::Ok,
            1 => Self::Node(NodeId::decode(r)?),
            2 => Self::Lease(CellLeaseToken::decode(r)?),
            3 => Self::Partition {
                partition: r.read_u16()?,
                lease_epoch: LeaseEpoch::decode(r)?,
            },
            4 => Self::Block(EntityIdBlock::decode(r)?),
            5 => Self::Decision(r.read_u64()?),
            6 => Self::Fenced {
                cells: r.read_u32()?,
                partitions: r.read_u32()?,
            },
            7 => Self::Refused(
                Refusal::from_code(r.read_u8()?)
                    .ok_or(DecodeError::InvalidValue { what: "Refusal" })?,
            ),
            8 => Self::FenceSeq(r.read_u64()?),
            _ => return Err(DecodeError::InvalidValue { what: "CmResponse" }),
        })
    }
}

vn_storage::serde_via_codec!(CmCommand, MAX_COMMAND_BYTES);
vn_storage::serde_via_codec!(CmResponse, MAX_COMMAND_BYTES);

// ----------------------------------------------------------------------------------------------------------------
// State
// ----------------------------------------------------------------------------------------------------------------

/// The ConsensusLog state.
#[derive(Debug, Default)]
pub struct ConsensusState {
    world: Option<WorldInfo>,
    nodes: BTreeMap<NodeId, NodeRecord>,
    /// Last issued NodeId (0 = none).
    last_node: u32,
    cells: BTreeMap<CellId, CellLease>,
    partitions: Vec<PartitionLease>,
    /// Last granted EntityId block index (`None` = none yet): the high-water mark.
    last_block: Option<u64>,
    id_grants: VecDeque<EntityIdBlock>,
    /// Last issued decision id (0 = none).
    last_decision: u64,
    decisions: BTreeMap<u64, DecisionRecord>,
    floors: Floors,
    map_version: u64,
    /// Number of `FenceAll` commands applied (restarts and cold starts).
    fence_generation: u64,
    /// Cluster time high-water mark (W3code-1; `Tick::ZERO` = none logged yet).
    clock_mark: Tick,
    /// The fenced-lease authority's partitions (P4; empty until the first [`CmCommand::FenceGrant`]).
    fence: Vec<FencePartition>,
    /// Total journal bytes over `fence` (derived).
    fence_bytes: usize,
    /// Fenced leases whose sweep read a batch and that are not closed yet (ADR-0003 rev 4.3 §9.2 item 7).
    sweep_open: std::collections::BTreeSet<(CellId, LeaseEpoch)>,
    // ---- not replicated state ----
    publisher: Option<watch::Sender<SharedMap>>,
    published_version: Option<u64>,
}

impl PartialEq for ConsensusState {
    fn eq(&self, o: &Self) -> bool {
        self.world == o.world
            && self.nodes == o.nodes
            && self.last_node == o.last_node
            && self.cells == o.cells
            && self.partitions == o.partitions
            && self.last_block == o.last_block
            && self.id_grants == o.id_grants
            && self.last_decision == o.last_decision
            && self.decisions == o.decisions
            && self.floors == o.floors
            && self.map_version == o.map_version
            && self.fence_generation == o.fence_generation
            && self.sweep_open == o.sweep_open
            && self.clock_mark == o.clock_mark
            && self.fence == o.fence
    }
}

impl ConsensusState {
    /// An empty state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Fenced leases a sweep read and that are not closed yet (ADR-0003 rev 4.3 §9.2 item 7).
    pub fn sweep_open(&self) -> impl Iterator<Item = &(CellId, LeaseEpoch)> {
        self.sweep_open.iter()
    }

    /// An empty state that publishes its partition map on `publisher`.
    pub fn with_publisher(publisher: watch::Sender<SharedMap>) -> Self {
        Self {
            publisher: Some(publisher),
            ..Self::default()
        }
    }

    /// World info, once initialized.
    pub fn world(&self) -> Option<WorldInfo> {
        self.world
    }
    /// A node record.
    pub fn node(&self, node: NodeId) -> Option<&NodeRecord> {
        self.nodes.get(&node)
    }
    /// Every node.
    pub fn nodes(&self) -> impl Iterator<Item = (&NodeId, &NodeRecord)> {
        self.nodes.iter()
    }
    /// A Cell lease.
    pub fn cell(&self, cell: CellId) -> Option<&CellLease> {
        self.cells.get(&cell)
    }
    /// Every Cell lease, in CellId order.
    pub fn cells(&self) -> impl Iterator<Item = (&CellId, &CellLease)> {
        self.cells.iter()
    }
    /// A partition lease.
    pub fn partition(&self, p: u16) -> Option<&PartitionLease> {
        self.partitions.get(usize::from(p))
    }
    /// The EntityId block high-water mark (last granted index).
    pub fn id_high_water(&self) -> Option<u64> {
        self.last_block
    }
    /// The grant of the block containing `entity`, if still recorded.
    pub fn id_block_of(&self, entity: EntityId) -> Option<EntityIdBlock> {
        let idx = EntityIdBlockIndex::of(entity);
        self.id_grants
            .iter()
            .rev()
            .find(|b| b.index == idx)
            .copied()
    }
    /// Recent id-block grants, oldest first.
    pub fn id_grants(&self) -> impl Iterator<Item = &EntityIdBlock> {
        self.id_grants.iter()
    }
    /// A recorded decision.
    pub fn decision(&self, id: u64) -> Option<&DecisionRecord> {
        self.decisions.get(&id)
    }
    /// Every recorded decision, in id order.
    pub fn decisions(&self) -> impl Iterator<Item = &DecisionRecord> {
        self.decisions.values()
    }
    /// The last issued decision id.
    pub fn last_decision(&self) -> u64 {
        self.last_decision
    }
    /// The last issued NodeId.
    pub fn last_node(&self) -> u32 {
        self.last_node
    }
    /// Restore floors.
    pub fn floors(&self) -> Floors {
        self.floors
    }
    /// The partition map version.
    pub fn map_version(&self) -> u64 {
        self.map_version
    }
    /// Number of applied `FenceAll` commands.
    pub fn fence_generation(&self) -> u64 {
        self.fence_generation
    }
    /// The cluster time high-water mark (`Tick::ZERO` if none was logged: a new world or an older log).
    pub fn clock_mark(&self) -> Tick {
        self.clock_mark
    }
    /// P of the fenced-lease authority (0 until its first grant).
    pub fn fence_partition_count(&self) -> u16 {
        u16::try_from(self.fence.len()).unwrap_or(u16::MAX)
    }
    /// A fenced-lease authority partition.
    pub fn fence_partition(&self, p: u16) -> Option<&FencePartition> {
        self.fence.get(usize::from(p))
    }
    /// Every fenced-lease authority partition, in partition order.
    pub fn fence_partitions(&self) -> impl Iterator<Item = &FencePartition> {
        self.fence.iter()
    }
    /// Total fenced-lease journal bytes.
    pub fn fence_bytes(&self) -> usize {
        self.fence_bytes
    }
    /// The largest tick any logged record carries (enrollments, lease changes, id grants, decisions, the clock
    /// mark): the lower bound of a restarted world's timeline when its log predates clock marks.
    pub fn max_logged_tick(&self) -> Tick {
        let nodes = self.nodes.values().map(|n| n.enrolled);
        let cells = self.cells.values().map(|l| l.since);
        let grants = self.id_grants.iter().map(|b| b.grant_tick);
        let decisions = self.decisions.values().map(|d| d.tick);
        nodes
            .chain(cells)
            .chain(grants)
            .chain(decisions)
            .fold(self.clock_mark, Tick::max)
    }

    /// Every id high-water mark and epoch maximum this state holds, restore floors included (backup manifests,
    /// ADR-0008 §D6).
    pub fn backup_marks(&self) -> CmMarks {
        let lease_epoch = self
            .cells
            .values()
            .map(|l| l.lease_epoch.get())
            .chain(self.partitions.iter().map(|p| p.lease_epoch.get()))
            // Fenced-lease epochs are `partition lease epoch × 2^21 + n`: a restore floor above every authority
            // partition's epoch makes every epoch minted after the restore exceed every epoch minted before.
            .chain(self.fence.iter().map(|p| p.lease_epoch.get()))
            .fold(self.floors.lease_epoch, u32::max);
        CmMarks {
            entity_id_block: self
                .last_block
                .unwrap_or(0)
                .max(self.floors.entity_block.saturating_sub(1)),
            decision_id: self
                .last_decision
                .max(self.floors.decision.saturating_sub(1)),
            node_id: self.last_node.max(self.floors.node.saturating_sub(1)),
            lease_epoch,
            cell_id: self.cells.keys().map(|c| c.get()).max().unwrap_or(0),
            auth_space_id: self
                .cells
                .values()
                .map(|l| l.def.auth_space.get())
                .max()
                .unwrap_or(0),
        }
    }
}

/// The cell manager's id high-water marks and epoch maxima (named like the store's backup counters; B2 keeps this
/// crate from naming the store's types).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CmMarks {
    /// Last granted EntityId block index.
    pub entity_id_block: u64,
    /// Last issued decision id.
    pub decision_id: u64,
    /// Last issued NodeId.
    pub node_id: u32,
    /// Largest lease epoch (Cells, keyed-service partitions, the restore floor).
    pub lease_epoch: u32,
    /// Largest CellId.
    pub cell_id: u32,
    /// Largest authority space.
    pub auth_space_id: u64,
}

impl ConsensusState {
    /// The partition map as of now.
    pub fn partition_map(&self) -> PartitionMap {
        PartitionMap {
            version: self.map_version,
            cells: self
                .cells
                .values()
                .map(|l| CellEntry {
                    key: l.def.key,
                    auth_space: l.def.auth_space,
                    bounds: l.def.bounds,
                    dilation_m: l.def.dilation_m,
                    holder: if l.state.is_held() { l.holder } else { None },
                    lease_epoch: l.lease_epoch,
                    continuity_epoch: l.continuity_epoch,
                    state: l.state,
                })
                .collect(),
            partitions: self
                .partitions
                .iter()
                .map(|p| PartitionEntry {
                    holder: if p.state.is_held() { p.holder } else { None },
                    lease_epoch: p.lease_epoch,
                    state: p.state,
                })
                .collect(),
        }
    }

    fn bump_map(&mut self) {
        self.map_version = self.map_version.saturating_add(1);
    }

    fn check_node(&self, node: NodeId, roles: &[Role]) -> Result<(), Refusal> {
        let rec = self.nodes.get(&node).ok_or(Refusal::UnknownNode)?;
        if rec.denied {
            return Err(Refusal::NodeDenied);
        }
        if !roles.iter().any(|r| rec.roles.contains(*r)) {
            return Err(Refusal::WrongRole);
        }
        Ok(())
    }

    /// The authority's partition table at P = `partitions` (created by the first grant or restore; P never changes).
    fn fence_table(&mut self, partitions: u16) -> Result<(), Refusal> {
        if partitions == 0 || partitions > MAX_FENCE_PARTITIONS {
            return Err(Refusal::Invalid);
        }
        if self.fence.is_empty() {
            self.fence = vec![FencePartition::default(); usize::from(partitions)];
        } else if self.fence.len() != usize::from(partitions) {
            // P is fixed at first deploy (changing it is a migration, contracts §2.5).
            return Err(Refusal::Invalid);
        }
        Ok(())
    }

    fn next_lease_epoch(&self, current: LeaseEpoch) -> Result<LeaseEpoch, Refusal> {
        let next = current.checked_next().map_err(|_| Refusal::Exhausted)?;
        Ok(if next.get() < self.floors.lease_epoch {
            LeaseEpoch::new(self.floors.lease_epoch)
        } else {
            next
        })
    }

    fn expire_where(
        &mut self,
        tick: Tick,
        mut pred: impl FnMut(Option<NodeId>) -> bool,
    ) -> (u32, u32) {
        let mut cells = 0u32;
        for l in self.cells.values_mut() {
            if l.state.is_held() && pred(l.holder) {
                l.state = LeaseState::Expired;
                l.since = tick;
                cells = cells.saturating_add(1);
            }
        }
        let mut parts = 0u32;
        for p in &mut self.partitions {
            if p.state.is_held() && pred(p.holder) {
                p.state = LeaseState::Expired;
                parts = parts.saturating_add(1);
            }
        }
        if cells > 0 || parts > 0 {
            self.bump_map();
        }
        (cells, parts)
    }

    fn apply_inner(&mut self, cmd: &CmCommand) -> Result<CmResponse, Refusal> {
        if self.world.is_none() && !matches!(cmd, CmCommand::InitWorld { .. }) {
            return Err(Refusal::NotInitialized);
        }
        match *cmd {
            CmCommand::InitWorld {
                world,
                t0,
                service_partitions,
            } => {
                if self.world.is_some() {
                    return Err(Refusal::AlreadyInitialized);
                }
                if service_partitions == 0 || service_partitions > MAX_SERVICE_PARTITIONS {
                    return Err(Refusal::Invalid);
                }
                self.world = Some(WorldInfo {
                    world,
                    t0,
                    service_partitions,
                });
                self.partitions = vec![
                    PartitionLease {
                        holder: None,
                        lease_epoch: LeaseEpoch::ZERO,
                        state: LeaseState::Vacant,
                    };
                    usize::from(service_partitions)
                ];
                self.bump_map();
                Ok(CmResponse::Ok)
            }
            CmCommand::EnrollNode { roles, tick } => {
                if roles.is_empty() || roles.domain().is_err() {
                    return Err(Refusal::Invalid);
                }
                if self.nodes.len() >= MAX_NODES {
                    return Err(Refusal::Capacity);
                }
                let next = self
                    .last_node
                    .max(self.floors.node.saturating_sub(1))
                    .checked_add(1)
                    .ok_or(Refusal::Exhausted)?;
                let node = NodeId::new(next);
                self.last_node = next;
                self.nodes.insert(
                    node,
                    NodeRecord {
                        roles,
                        enrolled: tick,
                        denied: false,
                    },
                );
                Ok(CmResponse::Node(node))
            }
            CmCommand::DenyNode { node, tick } => {
                let rec = self.nodes.get_mut(&node).ok_or(Refusal::UnknownNode)?;
                rec.denied = true;
                let (cells, partitions) = self.expire_where(tick, |h| h == Some(node));
                Ok(CmResponse::Fenced { cells, partitions })
            }
            CmCommand::DefineCell { def } => {
                if self.cells.contains_key(&def.key.cell) {
                    return Err(Refusal::CellExists);
                }
                if self.cells.len() >= MAX_CELLS {
                    return Err(Refusal::Capacity);
                }
                self.cells.insert(
                    def.key.cell,
                    CellLease {
                        def,
                        holder: None,
                        lease_epoch: LeaseEpoch::ZERO,
                        continuity_epoch: LeaseEpoch::ZERO,
                        state: LeaseState::Vacant,
                        since: Tick::ZERO,
                    },
                );
                self.bump_map();
                Ok(CmResponse::Ok)
            }
            CmCommand::RestoreCell {
                def,
                lease_epoch,
                tick,
            } => {
                if self.cells.contains_key(&def.key.cell) {
                    return Err(Refusal::CellExists);
                }
                if self.cells.len() >= MAX_CELLS {
                    return Err(Refusal::Capacity);
                }
                self.cells.insert(
                    def.key.cell,
                    CellLease {
                        def,
                        holder: None,
                        lease_epoch,
                        // Restored state is not continuous with anything live: the next grant starts a new continuity.
                        continuity_epoch: lease_epoch,
                        state: LeaseState::Expired,
                        since: tick,
                    },
                );
                self.bump_map();
                Ok(CmResponse::Ok)
            }
            CmCommand::RestoreIdGrant { block } => {
                if block.index.get() >= self.floors.entity_block {
                    return Err(Refusal::Invalid);
                }
                if !self.id_grants.iter().any(|b| b.index == block.index) {
                    self.id_grants.push_back(block);
                    while self.id_grants.len() > MAX_ID_GRANTS {
                        self.id_grants.pop_front();
                    }
                }
                Ok(CmResponse::Ok)
            }
            CmCommand::RestoreDecision {
                id,
                tick,
                entity,
                epoch,
                winner,
                winner_lease_epoch,
            } => {
                if id == 0 || id >= self.floors.decision {
                    return Err(Refusal::Invalid);
                }
                self.decisions.entry(id).or_insert(DecisionRecord {
                    id,
                    tick,
                    kind: DecisionKind::Resolve {
                        entity,
                        epoch,
                        winner,
                        winner_lease_epoch,
                    },
                });
                while self.decisions.len() > MAX_DECISIONS {
                    self.decisions.pop_first();
                }
                Ok(CmResponse::Ok)
            }
            CmCommand::GrantCell {
                cell,
                node,
                expect,
                tick,
            }
            | CmCommand::GrantMigrated {
                cell,
                node,
                expect,
                tick,
            } => {
                self.check_node(node, &[Role::CellWorker])?;
                let current = *self.cells.get(&cell).ok_or(Refusal::UnknownCell)?;
                if current.state.is_held() {
                    return Err(Refusal::LeaseHeld);
                }
                if current.lease_epoch != expect {
                    return Err(Refusal::EpochMismatch);
                }
                // A planned migration keeps the continuity only from a settled drain (`Migrated`); every other grant
                // (first grant, after a fence, after an unsettled release, after a cm restart) starts a new one.
                let migrated = matches!(cmd, CmCommand::GrantMigrated { .. });
                if migrated && current.state != LeaseState::Migrated {
                    return Err(Refusal::Invalid);
                }
                let epoch = self.next_lease_epoch(current.lease_epoch)?;
                if let Some(l) = self.cells.get_mut(&cell) {
                    l.holder = Some(node);
                    l.lease_epoch = epoch;
                    if !migrated || l.continuity_epoch == LeaseEpoch::ZERO {
                        l.continuity_epoch = epoch;
                    }
                    l.state = LeaseState::Granted;
                    l.since = tick;
                }
                self.bump_map();
                Ok(CmResponse::Lease(CellLeaseToken {
                    cell,
                    lease_epoch: epoch,
                }))
            }
            CmCommand::RevokeCell {
                cell,
                lease_epoch,
                tick,
            }
            | CmCommand::ReleaseCell {
                cell,
                lease_epoch,
                tick,
            }
            | CmCommand::ReleaseMigrated {
                cell,
                lease_epoch,
                tick,
            } => {
                let l = self.cells.get_mut(&cell).ok_or(Refusal::UnknownCell)?;
                if l.lease_epoch != lease_epoch || !l.state.is_held() {
                    return Err(Refusal::EpochMismatch);
                }
                l.state = match cmd {
                    CmCommand::RevokeCell { .. } => LeaseState::Revoking,
                    CmCommand::ReleaseMigrated { .. } => LeaseState::Migrated,
                    _ => LeaseState::Released,
                };
                l.since = tick;
                self.bump_map();
                Ok(CmResponse::Ok)
            }
            CmCommand::ExpireNode { node, tick } => {
                let (cells, partitions) = self.expire_where(tick, |h| h == Some(node));
                Ok(CmResponse::Fenced { cells, partitions })
            }
            CmCommand::GrantPartition {
                partition,
                node,
                expect,
            } => {
                self.check_node(node, &[Role::Services])?;
                let current = *self
                    .partitions
                    .get(usize::from(partition))
                    .ok_or(Refusal::UnknownPartition)?;
                if current.state.is_held() {
                    return Err(Refusal::LeaseHeld);
                }
                if current.lease_epoch != expect {
                    return Err(Refusal::EpochMismatch);
                }
                let epoch = self.next_lease_epoch(current.lease_epoch)?;
                if let Some(p) = self.partitions.get_mut(usize::from(partition)) {
                    *p = PartitionLease {
                        holder: Some(node),
                        lease_epoch: epoch,
                        state: LeaseState::Granted,
                    };
                }
                self.bump_map();
                Ok(CmResponse::Partition {
                    partition,
                    lease_epoch: epoch,
                })
            }
            CmCommand::GrantIdBlock { node, tick } => {
                self.check_node(node, &[Role::CellWorker, Role::Services])?;
                let next = match self.last_block {
                    None => 0,
                    Some(last) => last.checked_add(1).ok_or(Refusal::Exhausted)?,
                }
                .max(self.floors.entity_block);
                if next >= ENTITY_ID_BLOCK_COUNT {
                    return Err(Refusal::Exhausted);
                }
                let index = EntityIdBlockIndex::new(next).map_err(|_| Refusal::Exhausted)?;
                let block = EntityIdBlock {
                    index,
                    node,
                    grant_tick: tick,
                };
                self.last_block = Some(next);
                self.id_grants.push_back(block);
                while self.id_grants.len() > MAX_ID_GRANTS {
                    self.id_grants.pop_front();
                }
                Ok(CmResponse::Block(block))
            }
            CmCommand::RecordResolve {
                entity,
                epoch,
                winner,
                winner_lease_epoch,
                tick,
            } => {
                let l = self.cells.get(&winner).ok_or(Refusal::UnknownCell)?;
                if !l.state.is_held() || l.lease_epoch != winner_lease_epoch {
                    return Err(Refusal::EpochMismatch);
                }
                let id = self
                    .last_decision
                    .max(self.floors.decision.saturating_sub(1))
                    .checked_add(1)
                    .filter(|id| *id <= ID53_MAX)
                    .ok_or(Refusal::Exhausted)?;
                self.last_decision = id;
                self.decisions.insert(
                    id,
                    DecisionRecord {
                        id,
                        tick,
                        kind: DecisionKind::Resolve {
                            entity,
                            epoch,
                            winner,
                            winner_lease_epoch,
                        },
                    },
                );
                while self.decisions.len() > MAX_DECISIONS {
                    self.decisions.pop_first();
                }
                Ok(CmResponse::Decision(id))
            }
            CmCommand::FenceAll { tick } => {
                let (cells, partitions) = self.expire_where(tick, |_| true);
                self.fence_generation = self.fence_generation.saturating_add(1);
                Ok(CmResponse::Fenced { cells, partitions })
            }
            CmCommand::AdvanceFloors { floors } => {
                self.floors.entity_block = self.floors.entity_block.max(floors.entity_block);
                self.floors.decision = self.floors.decision.max(floors.decision);
                self.floors.node = self.floors.node.max(floors.node);
                self.floors.lease_epoch = self.floors.lease_epoch.max(floors.lease_epoch);
                Ok(CmResponse::Ok)
            }
            CmCommand::ClockMark { tick } => {
                self.clock_mark = self.clock_mark.max(tick);
                Ok(CmResponse::Ok)
            }
            CmCommand::FenceGrant { partitions, only } => {
                if only.is_some_and(|p| p >= partitions) {
                    return Err(Refusal::UnknownPartition);
                }
                self.fence_table(partitions)?;
                let targets: Vec<usize> = match only {
                    Some(p) => vec![usize::from(p)],
                    None => (0..self.fence.len()).collect(),
                };
                let mut epochs = Vec::with_capacity(targets.len());
                for i in &targets {
                    let cur = self.fence.get(*i).ok_or(Refusal::UnknownPartition)?;
                    epochs.push(self.next_lease_epoch(cur.lease_epoch)?);
                }
                for (i, e) in targets.iter().zip(&epochs) {
                    if let Some(p) = self.fence.get_mut(*i) {
                        p.lease_epoch = *e;
                    }
                }
                Ok(match (only, epochs.first()) {
                    (Some(partition), Some(lease_epoch)) => CmResponse::Partition {
                        partition,
                        lease_epoch: *lease_epoch,
                    },
                    _ => CmResponse::Ok,
                })
            }
            CmCommand::FenceAppend {
                partition,
                lease_epoch,
                ref record,
            } => {
                if record.is_empty() || record.len() > MAX_FENCE_RECORD {
                    return Err(Refusal::Invalid);
                }
                let total = self.fence_bytes;
                let p = self
                    .fence
                    .get_mut(usize::from(partition))
                    .ok_or(Refusal::UnknownPartition)?;
                if p.lease_epoch == LeaseEpoch::ZERO || p.lease_epoch != lease_epoch {
                    return Err(Refusal::EpochMismatch);
                }
                let bytes = p.bytes.saturating_add(record.len());
                if p.records.len() >= MAX_FENCE_RECORDS_PER_PARTITION
                    || bytes > MAX_FENCE_PARTITION_BYTES
                    || total.saturating_add(record.len()) > MAX_FENCE_BYTES
                {
                    return Err(Refusal::Capacity);
                }
                let seq = p.next_seq;
                p.next_seq = seq.checked_add(1).ok_or(Refusal::Exhausted)?;
                p.records.push_back((seq, record.clone()));
                p.bytes = bytes;
                self.fence_bytes = total.saturating_add(record.len());
                Ok(CmResponse::FenceSeq(seq))
            }
            CmCommand::FenceTrim {
                partition,
                lease_epoch,
                ref drop,
            } => {
                if drop.len() > MAX_FENCE_TRIM {
                    return Err(Refusal::Invalid);
                }
                let p = self
                    .fence
                    .get_mut(usize::from(partition))
                    .ok_or(Refusal::UnknownPartition)?;
                if p.lease_epoch == LeaseEpoch::ZERO || p.lease_epoch != lease_epoch {
                    return Err(Refusal::EpochMismatch);
                }
                let drop: std::collections::BTreeSet<u64> = drop.iter().copied().collect();
                let before = p.bytes;
                p.records.retain(|(s, _)| !drop.contains(s));
                p.bytes = p.records.iter().map(|(_, r)| r.len()).sum();
                self.fence_bytes = self
                    .fence_bytes
                    .saturating_sub(before.saturating_sub(p.bytes));
                Ok(CmResponse::Ok)
            }
            CmCommand::FenceRestore {
                partitions,
                partition,
                ref record,
            } => {
                if record.is_empty() || record.len() > MAX_FENCE_RECORD {
                    return Err(Refusal::Invalid);
                }
                if partition >= partitions {
                    return Err(Refusal::UnknownPartition);
                }
                self.fence_table(partitions)?;
                let total = self.fence_bytes;
                let p = self
                    .fence
                    .get_mut(usize::from(partition))
                    .ok_or(Refusal::UnknownPartition)?;
                if p.lease_epoch != LeaseEpoch::ZERO {
                    // Only into a partition never granted here (a restore runs into a fresh data directory).
                    return Err(Refusal::LeaseHeld);
                }
                let bytes = p.bytes.saturating_add(record.len());
                if p.records.len() >= MAX_FENCE_RECORDS_PER_PARTITION
                    || bytes > MAX_FENCE_PARTITION_BYTES
                    || total.saturating_add(record.len()) > MAX_FENCE_BYTES
                {
                    return Err(Refusal::Capacity);
                }
                let seq = p.next_seq;
                p.next_seq = seq.checked_add(1).ok_or(Refusal::Exhausted)?;
                p.records.push_back((seq, record.clone()));
                p.bytes = bytes;
                self.fence_bytes = total.saturating_add(record.len());
                Ok(CmResponse::FenceSeq(seq))
            }
            CmCommand::Prune { before } => {
                // An id grant stays as long as an unseen id or a fresh checkpoint record may cite it.
                let keep = |b: &EntityIdBlock| {
                    before
                        < b.issue_deadline()
                            .saturating_add(ENTITY_ID_BLOCK_ACCEPT_GRACE)
                            .saturating_add(CHECKPOINT_INTERVAL)
                };
                self.id_grants.retain(keep);
                self.decisions.retain(|_, d| d.tick >= before);
                Ok(CmResponse::Ok)
            }
            CmCommand::SweepFenced { cell, lease_epoch } => {
                if self.sweep_open.len() >= MAX_SWEEP_OPEN
                    && !self.sweep_open.contains(&(cell, lease_epoch))
                {
                    return Err(Refusal::Capacity);
                }
                self.sweep_open.insert((cell, lease_epoch));
                Ok(CmResponse::Ok)
            }
            CmCommand::SweepClosed { cell, lease_epoch } => {
                self.sweep_open.remove(&(cell, lease_epoch));
                Ok(CmResponse::Ok)
            }
        }
    }

    /// Applies one command (deterministic; refusals are responses, never panics).
    pub fn apply_command(&mut self, cmd: &CmCommand) -> CmResponse {
        match self.apply_inner(cmd) {
            Ok(r) => r,
            Err(why) => {
                tracing::debug!(command = %cmd, refusal = %why, "consensus command refused");
                CmResponse::Refused(why)
            }
        }
    }

    /// Publishes the partition map if it changed since the last publication.
    pub fn publish(&mut self) {
        if self.published_version == Some(self.map_version) {
            return;
        }
        if let Some(tx) = &self.publisher {
            let map = Arc::new(self.partition_map());
            tx.send_replace(map);
            tracing::debug!(version = self.map_version, "partition map published");
        }
        self.published_version = Some(self.map_version);
    }
}

// ----------------------------------------------------------------------------------------------------------------
// Snapshot encoding (logical record stream)
// ----------------------------------------------------------------------------------------------------------------

/// Snapshot format: 5 adds the open sweep leases (ADR-0003 rev 4.3 §9.2 item 7); 4 adds each Cell's `continuity_epoch` (ADR-0003 rev 4.2, H6-11); 3 added the fenced-lease
/// authority journal (P4, wave 5); 2 added the cluster time mark (W3code-1). Format 1-3 snapshots still restore
/// (mark zero; no journal; every Cell's continuity = its lease epoch, so nothing signed under an earlier lease is
/// taken as continuous).
const STATE_FORMAT: u8 = 5;
const STATE_FORMAT_V4: u8 = 4;
const STATE_FORMAT_V3: u8 = 3;
const STATE_FORMAT_V2: u8 = 2;
const STATE_FORMAT_V1: u8 = 1;
/// Most open sweep leases in the log `[INVENTED]` (fenced leases awaiting `SweepClosed`; a few per crash).
pub const MAX_SWEEP_OPEN: usize = 65_536;

impl Encode for ConsensusState {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.encode_format(w, STATE_FORMAT)
    }
}

impl ConsensusState {
    /// Encodes in snapshot `format` (the current one, or an older one for the restore tests of old formats).
    fn encode_format(&self, w: &mut Writer, format: u8) -> Result<(), EncodeError> {
        w.write_u8(format)?;
        match &self.world {
            None => w.write_u8(0)?,
            Some(wi) => {
                w.write_u8(1)?;
                wi.world.encode(w)?;
                wi.t0.encode(w)?;
                w.write_u16(wi.service_partitions)?;
            }
        }
        w.write_seq_len(self.nodes.len(), MAX_NODES)?;
        for (id, n) in &self.nodes {
            id.encode(w)?;
            n.roles.encode(w)?;
            n.enrolled.encode(w)?;
            w.write_bool(n.denied)?;
        }
        w.write_u32(self.last_node)?;
        w.write_seq_len(self.cells.len(), MAX_CELLS)?;
        for l in self.cells.values() {
            l.def.encode(w)?;
            l.holder.encode(w)?;
            l.lease_epoch.encode(w)?;
            l.state.encode(w)?;
            l.since.encode(w)?;
            if format >= STATE_FORMAT_V4 {
                l.continuity_epoch.encode(w)?;
            }
        }
        w.write_seq_len(self.partitions.len(), usize::from(MAX_SERVICE_PARTITIONS))?;
        for p in &self.partitions {
            p.holder.encode(w)?;
            p.lease_epoch.encode(w)?;
            p.state.encode(w)?;
        }
        self.last_block.encode(w)?;
        w.write_seq_len(self.id_grants.len(), MAX_ID_GRANTS)?;
        for b in &self.id_grants {
            b.encode(w)?;
        }
        w.write_u64(self.last_decision)?;
        w.write_seq_len(self.decisions.len(), MAX_DECISIONS)?;
        for d in self.decisions.values() {
            w.write_u64(d.id)?;
            d.tick.encode(w)?;
            match d.kind {
                DecisionKind::Resolve {
                    entity,
                    epoch,
                    winner,
                    winner_lease_epoch,
                } => {
                    w.write_u8(1)?;
                    entity.encode(w)?;
                    epoch.encode(w)?;
                    winner.encode(w)?;
                    winner_lease_epoch.encode(w)?;
                }
            }
        }
        self.floors.encode(w)?;
        w.write_u64(self.map_version)?;
        w.write_u64(self.fence_generation)?;
        if format >= STATE_FORMAT_V2 {
            self.clock_mark.encode(w)?;
        }
        if format < STATE_FORMAT_V3 {
            return Ok(());
        }
        w.write_seq_len(self.fence.len(), usize::from(MAX_FENCE_PARTITIONS))?;
        for p in &self.fence {
            p.lease_epoch.encode(w)?;
            w.write_u64(p.next_seq)?;
            w.write_seq_len(p.records.len(), MAX_FENCE_RECORDS_PER_PARTITION)?;
            for (seq, rec) in &p.records {
                w.write_u64(*seq)?;
                w.write_bytes(rec, MAX_FENCE_RECORD)?;
            }
        }
        if format < STATE_FORMAT {
            return Ok(());
        }
        // Format 5: the open sweep leases (ADR-0003 rev 4.3 §9.2 item 7).
        w.write_seq_len(self.sweep_open.len(), MAX_SWEEP_OPEN)?;
        for (c, e) in &self.sweep_open {
            c.encode(w)?;
            e.encode(w)?;
        }
        Ok(())
    }
}

impl ConsensusState {
    /// Decodes the fenced-lease journal (format 3): per partition its lease epoch, next sequence number and records.
    fn decode_fence(r: &mut Reader<'_>) -> Result<(Vec<FencePartition>, usize), DecodeError> {
        let n = r.read_seq_len(usize::from(MAX_FENCE_PARTITIONS))?;
        let mut fence = Vec::with_capacity(n.min(r.remaining()));
        let mut total = 0usize;
        for _ in 0..n {
            let lease_epoch = LeaseEpoch::decode(r)?;
            let next_seq = r.read_u64()?;
            let k = r.read_seq_len(MAX_FENCE_RECORDS_PER_PARTITION)?;
            let mut records = VecDeque::with_capacity(k.min(r.remaining()));
            let mut bytes = 0usize;
            for _ in 0..k {
                let seq = r.read_u64()?;
                let rec = r.read_bytes(MAX_FENCE_RECORD)?.to_vec();
                bytes = bytes.saturating_add(rec.len());
                records.push_back((seq, rec));
            }
            total = total.saturating_add(bytes);
            fence.push(FencePartition {
                lease_epoch,
                next_seq,
                records,
                bytes,
            });
        }
        Ok((fence, total))
    }

    fn decode_state(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let format = r.read_u8()?;
        if ![
            STATE_FORMAT,
            STATE_FORMAT_V4,
            STATE_FORMAT_V3,
            STATE_FORMAT_V2,
            STATE_FORMAT_V1,
        ]
        .contains(&format)
        {
            return Err(DecodeError::InvalidValue {
                what: "ConsensusState format",
            });
        }
        let world = match r.read_u8()? {
            0 => None,
            1 => Some(WorldInfo {
                world: WorldId::decode(r)?,
                t0: UnixMillis::decode(r)?,
                service_partitions: r.read_u16()?,
            }),
            _ => return Err(DecodeError::InvalidValue { what: "world" }),
        };
        let mut nodes = BTreeMap::new();
        for _ in 0..r.read_seq_len(MAX_NODES)? {
            let id = NodeId::decode(r)?;
            let rec = NodeRecord {
                roles: RoleSet::decode(r)?,
                enrolled: Tick::decode(r)?,
                denied: r.read_bool()?,
            };
            if nodes.insert(id, rec).is_some() {
                return Err(DecodeError::InvalidValue {
                    what: "duplicate node",
                });
            }
        }
        let last_node = r.read_u32()?;
        let mut cells = BTreeMap::new();
        for _ in 0..r.read_seq_len(MAX_CELLS)? {
            let def = CellDef::decode(r)?;
            let holder = Option::decode(r)?;
            let lease_epoch = LeaseEpoch::decode(r)?;
            let state = LeaseState::decode(r)?;
            let since = Tick::decode(r)?;
            let continuity_epoch = if format >= STATE_FORMAT_V4 {
                LeaseEpoch::decode(r)?
            } else {
                lease_epoch
            };
            let l = CellLease {
                def,
                holder,
                lease_epoch,
                continuity_epoch,
                state,
                since,
            };
            if cells.insert(l.def.key.cell, l).is_some() {
                return Err(DecodeError::InvalidValue {
                    what: "duplicate cell",
                });
            }
        }
        let n = r.read_seq_len(usize::from(MAX_SERVICE_PARTITIONS))?;
        let mut partitions = Vec::with_capacity(n.min(r.remaining()));
        for _ in 0..n {
            partitions.push(PartitionLease {
                holder: Option::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
                state: LeaseState::decode(r)?,
            });
        }
        let last_block = Option::<u64>::decode(r)?;
        let n = r.read_seq_len(MAX_ID_GRANTS)?;
        let mut id_grants = VecDeque::with_capacity(n.min(r.remaining()));
        for _ in 0..n {
            id_grants.push_back(EntityIdBlock::decode(r)?);
        }
        let last_decision = r.read_u64()?;
        let mut decisions = BTreeMap::new();
        for _ in 0..r.read_seq_len(MAX_DECISIONS)? {
            let id = r.read_u64()?;
            let tick = Tick::decode(r)?;
            let kind = match r.read_u8()? {
                1 => DecisionKind::Resolve {
                    entity: EntityId::decode(r)?,
                    epoch: AuthorityEpoch::decode(r)?,
                    winner: CellId::decode(r)?,
                    winner_lease_epoch: LeaseEpoch::decode(r)?,
                },
                _ => {
                    return Err(DecodeError::InvalidValue {
                        what: "decision kind",
                    });
                }
            };
            decisions.insert(id, DecisionRecord { id, tick, kind });
        }
        let floors = Floors::decode(r)?;
        let map_version = r.read_u64()?;
        let fence_generation = r.read_u64()?;
        let clock_mark = if format == STATE_FORMAT_V1 {
            Tick::ZERO
        } else {
            Tick::decode(r)?
        };
        let (fence, fence_bytes) = if format >= STATE_FORMAT_V3 {
            Self::decode_fence(r)?
        } else {
            (Vec::new(), 0)
        };
        let mut sweep_open = std::collections::BTreeSet::new();
        if format >= STATE_FORMAT {
            let n = r.read_seq_len(MAX_SWEEP_OPEN)?;
            for _ in 0..n {
                sweep_open.insert((CellId::decode(r)?, LeaseEpoch::decode(r)?));
            }
        }
        let state = Self {
            world,
            nodes,
            last_node,
            cells,
            partitions,
            last_block,
            id_grants,
            last_decision,
            decisions,
            floors,
            map_version,
            fence_generation,
            clock_mark,
            fence,
            fence_bytes,
            sweep_open,
            publisher: None,
            published_version: None,
        };
        state.check_reachable()?;
        Ok(state)
    }

    /// Refuses a decoded state that no sequence of commands can produce (H3secu-1, FZ-12). Snapshots (a Raft
    /// `InstallSnapshot`, a restored backup image, the state machine's own durable file) bypass
    /// [`ConsensusState::apply_command`]'s validation, so decode enforces the invariants the commands keep:
    ///
    /// - every enrolled node id is ≤ `last_node` (else the next `EnrollNode` reissues an id and overwrites that node);
    /// - every EntityId block grant is unique and was either issued (≤ `last_block`) or restored below the entity-block
    ///   floor (else the next `GrantIdBlock` hands a granted block to a second node: duplicate EntityIds);
    /// - every decision id is ≥ 1 and either issued (≤ `last_decision`) or restored below the decision floor;
    /// - every held Cell or partition lease (Granted, Revoking) belongs to an enrolled node that is not deny-listed
    ///   (`DenyNode` expires a node's held leases; nodes are never removed).
    fn check_reachable(&self) -> Result<(), DecodeError> {
        let refuse = |what: &'static str| Err(DecodeError::InvalidValue { what });
        if self.nodes.keys().any(|n| n.get() > self.last_node) {
            return refuse("node above last_node");
        }
        let mut blocks = std::collections::HashSet::with_capacity(self.id_grants.len());
        for b in &self.id_grants {
            let i = b.index.get();
            let issued = self.last_block.is_some_and(|l| i <= l);
            let restored = i < self.floors.entity_block;
            if !blocks.insert(i) || !(issued || restored) {
                return refuse("id grant");
            }
        }
        let decision_ok =
            |id: u64| id > 0 && (id <= self.last_decision || id < self.floors.decision);
        if self.decisions.keys().any(|id| !decision_ok(*id)) {
            return refuse("decision id");
        }
        let holder_ok = |state: LeaseState, holder: Option<NodeId>| {
            !state.is_held()
                || holder
                    .and_then(|h| self.nodes.get(&h))
                    .is_some_and(|n| !n.denied)
        };
        if self.cells.values().any(|l| !holder_ok(l.state, l.holder)) {
            return refuse("held cell without an enrolled, admitted holder");
        }
        // A continuity above the lease it dates is reachable by no command (grants set it to the new epoch or keep it).
        if self
            .cells
            .values()
            .any(|l| l.continuity_epoch > l.lease_epoch)
        {
            return refuse("cell continuity above its lease epoch");
        }
        if self
            .partitions
            .iter()
            .any(|p| !holder_ok(p.state, p.holder))
        {
            return refuse("held partition without an enrolled, admitted holder");
        }
        // The fenced-lease journal (P4): what FenceAppend/FenceRestore/FenceTrim keep. Records are non-empty and
        // bounded, sequence numbers strictly increase and lie below the partition's next one, per-partition and
        // total sizes stay within their caps.
        if self.fence.len() > usize::from(MAX_FENCE_PARTITIONS) {
            return refuse("fence partitions");
        }
        let mut total = 0usize;
        for p in &self.fence {
            let mut last: Option<u64> = None;
            let mut bytes = 0usize;
            for (seq, rec) in &p.records {
                if rec.is_empty() || last.is_some_and(|l| *seq <= l) || *seq >= p.next_seq {
                    return refuse("fence journal record");
                }
                last = Some(*seq);
                bytes = bytes.saturating_add(rec.len());
            }
            if bytes != p.bytes
                || bytes > MAX_FENCE_PARTITION_BYTES
                || p.records.len() > MAX_FENCE_RECORDS_PER_PARTITION
            {
                return refuse("fence journal size");
            }
            total = total.saturating_add(bytes);
        }
        if total != self.fence_bytes || total > MAX_FENCE_BYTES {
            return refuse("fence journal total size");
        }
        Ok(())
    }
}

impl StateMachineCore<CmConfig> for ConsensusState {
    fn apply(&mut self, _log_id: &LogIdOf<CmConfig>, command: &CmCommand) -> CmResponse {
        self.apply_command(command)
    }
    fn empty_response(&self) -> CmResponse {
        CmResponse::Ok
    }
    fn encode_state(&self) -> Result<Vec<u8>, StorageError> {
        codec::encode_to_vec(self, MAX_STATE_BYTES).map_err(|e| StorageError::Encode(e.to_string()))
    }
    fn restore_state(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
        let mut r = Reader::new(bytes);
        let mut decoded =
            Self::decode_state(&mut r).map_err(|e| StorageError::Decode(e.to_string()))?;
        r.finish()
            .map_err(|e| StorageError::Decode(e.to_string()))?;
        decoded.publisher = self.publisher.take();
        *self = decoded;
        Ok(())
    }
    fn after_apply(&mut self) {
        self.publish();
    }
}

/// Encodes a list of decision ids (helper for bounded bus messages).
pub type DecisionIds = BoundedVec<u64, 4096>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use vn_types::Vec3;

    use super::*;

    fn cell_def(cell: u32) -> CellDef {
        CellDef {
            key: CellKey {
                region: RegionId::new(1),
                layer: LayerIndex::BASE,
                cell: CellId::new(cell),
            },
            auth_space: AuthSpaceId::new(100),
            bounds: Bounds::new(Vec3::new(0.0, 0.0, -100.0), Vec3::new(256.0, 256.0, 500.0))
                .unwrap(),
            dilation_m: 10.0,
        }
    }

    /// A world with one worker holding Cell 1 and one EntityId block: a state the commands produce.
    fn reachable() -> ConsensusState {
        let mut s = ConsensusState::new();
        let run = |s: &mut ConsensusState, c: CmCommand| {
            assert!(
                !matches!(s.apply_command(&c), CmResponse::Refused(_)),
                "{c:?} refused"
            );
        };
        run(
            &mut s,
            CmCommand::InitWorld {
                world: WorldId::new(7),
                t0: UnixMillis::new(1),
                service_partitions: 4,
            },
        );
        run(
            &mut s,
            CmCommand::EnrollNode {
                roles: RoleSet::single(Role::CellWorker),
                tick: Tick::new(1),
            },
        );
        let node = *s.nodes.keys().next().unwrap();
        run(&mut s, CmCommand::DefineCell { def: cell_def(1) });
        run(
            &mut s,
            CmCommand::GrantCell {
                cell: CellId::new(1),
                node,
                expect: LeaseEpoch::ZERO,
                tick: Tick::new(2),
            },
        );
        run(
            &mut s,
            CmCommand::GrantIdBlock {
                node,
                tick: Tick::new(3),
            },
        );
        s
    }

    fn restore(s: &ConsensusState) -> Result<(), StorageError> {
        let bytes = <ConsensusState as StateMachineCore<CmConfig>>::encode_state(s).unwrap();
        let mut fresh = ConsensusState::new();
        <ConsensusState as StateMachineCore<CmConfig>>::restore_state(&mut fresh, &bytes)
    }

    /// H3secu-1 (FZ-12 reproducers `restore-duplicate-id-grants`, `restore-held-by-unknown-node`,
    /// `restore-granted-to-denied-node`): a snapshot bypasses `apply_command`, so before the fix it restored states no
    /// command sequence produces. Each one below would let the next command hand out an id or a lease twice.
    #[test]
    fn restore_refuses_states_no_command_sequence_produces() {
        let ok = reachable();
        restore(&ok).expect("a reachable state restores");

        // Two grants of one EntityId block (the next GrantIdBlock with no high-water mark reissues it).
        let mut s = reachable();
        let first = *s.id_grants.front().unwrap();
        s.id_grants.push_back(EntityIdBlock {
            node: NodeId::new(99),
            ..first
        });
        assert!(restore(&s).is_err(), "duplicate id-block grant");
        // A grant above the high-water mark and not below the restore floor.
        let mut s = reachable();
        s.last_block = None;
        assert!(restore(&s).is_err(), "grant never issued");

        // A held Cell of a node that never enrolled.
        let mut s = reachable();
        s.cells.get_mut(&CellId::new(1)).unwrap().holder = Some(NodeId::new(4_000_000));
        assert!(restore(&s).is_err(), "held cell of an unknown node");
        // A held Cell of a deny-listed node (DenyNode expires every held lease of the node).
        let mut s = reachable();
        let holder = s.cells[&CellId::new(1)].holder.unwrap();
        s.nodes.get_mut(&holder).unwrap().denied = true;
        assert!(restore(&s).is_err(), "cell granted to a deny-listed node");

        // A node above last_node (the next EnrollNode reuses its id and overwrites its roles).
        let mut s = reachable();
        s.last_node = 0;
        assert!(restore(&s).is_err(), "node above last_node");

        // A decision id never issued and not below the floor, and decision id 0.
        let mut s = reachable();
        let d = DecisionRecord {
            id: 5,
            tick: Tick::new(4),
            kind: DecisionKind::Resolve {
                entity: EntityId::new(1).unwrap(),
                epoch: AuthorityEpoch::new(2),
                winner: CellId::new(1),
                winner_lease_epoch: LeaseEpoch::new(1),
            },
        };
        s.decisions.insert(5, d);
        assert!(restore(&s).is_err(), "decision id above last_decision");
        s.last_decision = 5;
        restore(&s).expect("an issued decision restores");
        s.decisions.insert(0, DecisionRecord { id: 0, ..d });
        assert!(restore(&s).is_err(), "decision id 0");
    }

    fn run_ok(s: &mut ConsensusState, c: CmCommand) -> CmResponse {
        let r = s.apply_command(&c);
        assert!(!matches!(r, CmResponse::Refused(_)), "{c:?} refused: {r:?}");
        r
    }

    /// ADR-0003 §D3 rev 4.2 (`continuity_epoch`): a first grant starts a continuity; a settled planned migration
    /// (`ReleaseMigrated` → `GrantMigrated`) keeps it; any other grant (after a release that was no settled drain, or
    /// after a fence) starts a new one; `GrantMigrated` is refused unless the Cell is `Migrated`; and the value survives
    /// a snapshot.
    #[test]
    fn continuity_survives_planned_migrations_only() {
        let mut s = reachable();
        let node = *s.nodes.keys().next().unwrap();
        let c1 = CellId::new(1);
        let lease = |s: &ConsensusState| {
            let l = s.cell(c1).unwrap();
            (l.lease_epoch.get(), l.continuity_epoch.get(), l.state)
        };
        assert_eq!(lease(&s), (1, 1, LeaseState::Granted), "first grant");
        let grant_migrated = |s: &mut ConsensusState, expect: u32| {
            s.apply_command(&CmCommand::GrantMigrated {
                cell: c1,
                node,
                expect: LeaseEpoch::new(expect),
                tick: Tick::new(9),
            })
        };
        assert!(
            matches!(grant_migrated(&mut s, 1), CmResponse::Refused(_)),
            "held"
        );
        run_ok(
            &mut s,
            CmCommand::ReleaseMigrated {
                cell: c1,
                lease_epoch: LeaseEpoch::new(1),
                tick: Tick::new(4),
            },
        );
        assert_eq!(lease(&s), (1, 1, LeaseState::Migrated));
        assert!(!matches!(grant_migrated(&mut s, 1), CmResponse::Refused(_)));
        assert_eq!(lease(&s), (2, 1, LeaseState::Granted), "planned migration");
        restore(&s).expect("restores");
        let bytes = <ConsensusState as StateMachineCore<CmConfig>>::encode_state(&s).unwrap();
        let mut back = ConsensusState::new();
        <ConsensusState as StateMachineCore<CmConfig>>::restore_state(&mut back, &bytes).unwrap();
        assert_eq!(lease(&back), (2, 1, LeaseState::Granted), "snapshot");
        // An unsettled release: the next grant is a new continuity, and GrantMigrated is refused.
        run_ok(
            &mut s,
            CmCommand::ReleaseCell {
                cell: c1,
                lease_epoch: LeaseEpoch::new(2),
                tick: Tick::new(5),
            },
        );
        assert!(matches!(
            grant_migrated(&mut s, 2),
            CmResponse::Refused(Refusal::Invalid)
        ));
        run_ok(
            &mut s,
            CmCommand::GrantCell {
                cell: c1,
                node,
                expect: LeaseEpoch::new(2),
                tick: Tick::new(6),
            },
        );
        assert_eq!(lease(&s), (3, 3, LeaseState::Granted), "after a release");
        // A fence (node session lost): the next grant is a new continuity too.
        run_ok(
            &mut s,
            CmCommand::ExpireNode {
                node,
                tick: Tick::new(7),
            },
        );
        run_ok(
            &mut s,
            CmCommand::GrantCell {
                cell: c1,
                node,
                expect: LeaseEpoch::new(3),
                tick: Tick::new(8),
            },
        );
        assert_eq!(lease(&s), (4, 4, LeaseState::Granted), "after a fence");
    }

    /// P4 journal (wave 5): the append is conditional on the partition's current lease epoch, every grant bumps it
    /// (above the restore floor), P is fixed by the first grant, the caps hold, and trims and restores keep the
    /// rules.
    #[test]
    fn the_fence_journal_appends_only_under_the_current_partition_epoch() {
        let mut s = reachable();
        let append = |p: u16, e: u32, r: &[u8]| CmCommand::FenceAppend {
            partition: p,
            lease_epoch: LeaseEpoch::new(e),
            record: r.to_vec(),
        };
        // Nothing granted yet: no partition exists.
        assert_eq!(
            s.apply_command(&append(0, 1, b"x")),
            CmResponse::Refused(Refusal::UnknownPartition)
        );
        run_ok(
            &mut s,
            CmCommand::FenceGrant {
                partitions: 4,
                only: None,
            },
        );
        assert_eq!(s.fence_partition_count(), 4);
        assert_eq!(
            s.apply_command(&append(1, 1, b"grant")),
            CmResponse::FenceSeq(0)
        );
        assert_eq!(
            s.apply_command(&append(1, 2, b"x")),
            CmResponse::Refused(Refusal::EpochMismatch)
        );
        // A re-grant of partition 1 bumps it; the old epoch can no longer commit, the new one can.
        assert_eq!(
            run_ok(
                &mut s,
                CmCommand::FenceGrant {
                    partitions: 4,
                    only: Some(1),
                },
            ),
            CmResponse::Partition {
                partition: 1,
                lease_epoch: LeaseEpoch::new(2),
            }
        );
        assert_eq!(
            s.apply_command(&append(1, 1, b"late")),
            CmResponse::Refused(Refusal::EpochMismatch)
        );
        assert_eq!(
            s.apply_command(&append(1, 2, b"next")),
            CmResponse::FenceSeq(1)
        );
        // P is fixed; partitions out of range and empty or oversized records are refused.
        for bad in [
            CmCommand::FenceGrant {
                partitions: 8,
                only: None,
            },
            CmCommand::FenceGrant {
                partitions: 4,
                only: Some(4),
            },
            append(1, 2, b""),
            append(1, 2, &[0u8; MAX_FENCE_RECORD + 1]),
        ] {
            assert!(
                matches!(s.apply_command(&bad), CmResponse::Refused(_)),
                "{bad:?}"
            );
        }
        // Trim under the current epoch drops the named records only.
        assert_eq!(
            s.apply_command(&CmCommand::FenceTrim {
                partition: 1,
                lease_epoch: LeaseEpoch::new(1),
                drop: vec![0],
            }),
            CmResponse::Refused(Refusal::EpochMismatch)
        );
        run_ok(
            &mut s,
            CmCommand::FenceTrim {
                partition: 1,
                lease_epoch: LeaseEpoch::new(2),
                drop: vec![0, 77],
            },
        );
        let p1 = s.fence_partition(1).unwrap();
        assert_eq!(
            p1.records()
                .map(|(q, r)| (q, r.to_vec()))
                .collect::<Vec<_>>(),
            vec![(1, b"next".to_vec())]
        );
        assert_eq!((p1.bytes(), s.fence_bytes()), (4, 4));
        // The restore floor lifts every later grant; a restore writes only into never-granted partitions.
        run_ok(
            &mut s,
            CmCommand::AdvanceFloors {
                floors: Floors {
                    lease_epoch: 10,
                    ..Floors::default()
                },
            },
        );
        run_ok(
            &mut s,
            CmCommand::FenceGrant {
                partitions: 4,
                only: None,
            },
        );
        assert!(s.fence_partitions().all(|p| p.lease_epoch.get() >= 10));
        assert_eq!(
            s.apply_command(&CmCommand::FenceRestore {
                partitions: 4,
                partition: 0,
                record: b"r".to_vec(),
            }),
            CmResponse::Refused(Refusal::LeaseHeld)
        );
        // The marks of a backup include the authority's epochs (restore floors above them).
        assert!(s.backup_marks().lease_epoch >= 10);
        // The journal survives a snapshot round trip.
        let bytes = <ConsensusState as StateMachineCore<CmConfig>>::encode_state(&s).unwrap();
        let mut back = ConsensusState::new();
        <ConsensusState as StateMachineCore<CmConfig>>::restore_state(&mut back, &bytes).unwrap();
        assert!(back == s);
    }

    /// Snapshots of format 2 (before the journal) still restore, with an empty journal; decoded journals that no
    /// command sequence produces are refused (H3secu-1 extended to the journal).
    #[test]
    fn fence_journal_snapshots_restore_old_formats_and_refuse_unreachable_journals() {
        let s = reachable();
        let bytes = <ConsensusState as StateMachineCore<CmConfig>>::encode_state(&s).unwrap();
        assert_eq!(bytes[0], STATE_FORMAT);
        // Formats 2 and 3 (no continuity per Cell; 2 without the journal) still restore: every Cell's continuity is
        // its lease epoch, which is what `reachable()` granted (a first grant starts a continuity).
        for old in [STATE_FORMAT_V3, STATE_FORMAT_V2] {
            let mut w = Writer::new(4096);
            s.encode_format(&mut w, old).unwrap();
            let mut back = ConsensusState::new();
            <ConsensusState as StateMachineCore<CmConfig>>::restore_state(&mut back, w.as_slice())
                .unwrap();
            assert!(
                back == s && back.fence_partition_count() == 0,
                "format {old}"
            );
        }

        let mut s = reachable();
        run_ok(
            &mut s,
            CmCommand::FenceGrant {
                partitions: 2,
                only: None,
            },
        );
        for r in [b"a".as_slice(), b"bb", b"ccc"] {
            run_ok(
                &mut s,
                CmCommand::FenceAppend {
                    partition: 0,
                    lease_epoch: LeaseEpoch::new(1),
                    record: r.to_vec(),
                },
            );
        }
        restore(&s).expect("a reachable journal restores");
        let good = <ConsensusState as StateMachineCore<CmConfig>>::encode_state(&s).unwrap();
        let tamper = |f: &dyn Fn(&mut ConsensusState)| {
            let mut t = ConsensusState::new();
            <ConsensusState as StateMachineCore<CmConfig>>::restore_state(&mut t, &good).unwrap();
            f(&mut t);
            restore(&t)
        };
        assert!(
            tamper(&|t| t.fence[0].records[1].0 = 0).is_err(),
            "sequence not increasing"
        );
        assert!(
            tamper(&|t| t.fence[0].next_seq = 2).is_err(),
            "sequence at or above next_seq"
        );
        assert!(
            tamper(&|t| t.fence[0].records[0].1.clear()).is_err(),
            "empty record"
        );
    }
}
