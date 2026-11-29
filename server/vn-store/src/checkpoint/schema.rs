// SPDX-License-Identifier: MIT OR Apache-2.0
//! The checkpoint batch schema (ADR-0008 §D4; contracts C1-C3, C6).
//!
//! **One definition (wave 2):** the batch is `vn_repl::CheckpointBatch`, the same value the cell worker builds and
//! `vn-bus` carries in `CheckpointWrite` (type `0x1301`): `{CellId, AuthSpaceId, lease_epoch, tick, writer,
//! entities[], offer_copies[], tombstones[]}`, an entity being `{record, inbound link, lineage}`. The store keeps
//! the canonical encoding (`vn_types` codec) in its Raft log and state machine.

use vn_types::codec::{DecodeError, EncodeError};
use vn_types::{TickSpan, Vec3};

pub use vn_repl::authority::{OfferHeader, SignedOffer};
pub use vn_repl::checkpoint::{
    CheckpointBatch, CheckpointEntity, InboundLink, Lineage, MAX_BATCH_BYTES, OfferCopy,
    Tombstone,
};
pub use vn_repl::record::EntityRecord;

/// C1: one checkpoint per Cell per C = 5 s `[INVENTED]`.
pub const CHECKPOINT_INTERVAL: TickSpan = TickSpan::from_secs(5);
/// Tombstones ride for 3C (contracts C3).
pub const TOMBSTONE_RETENTION: TickSpan = TickSpan::from_secs(15);
/// C2 planning load: ≤4 KB per player per interval `[INVENTED]`.
pub const PLAYER_BUDGET_BYTES: usize = 4096;

/// The canonical encoding of a batch (what the Raft log stores).
pub fn encode_batch(batch: &CheckpointBatch) -> Result<Vec<u8>, EncodeError> {
    vn_types::codec::encode_to_vec(batch, MAX_BATCH_BYTES)
}

/// Decodes a batch (bounded, panic-free; trailing bytes refused).
pub fn decode_batch(bytes: &[u8]) -> Result<CheckpointBatch, DecodeError> {
    if bytes.len() > MAX_BATCH_BYTES {
        return Err(DecodeError::LengthExceeded {
            len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            max: MAX_BATCH_BYTES,
        });
    }
    vn_types::codec::decode_exact(bytes)
}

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
