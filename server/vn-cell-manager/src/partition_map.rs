// SPDX-License-Identifier: MIT OR Apache-2.0
//! The replicated partition map (ADR-0003 §D3): Cell leases (holder, lease epoch, bounds) and keyed-service
//! partition holders, with a version that increases with every change and never goes backwards (it is replicated
//! state, so it survives restarts).
//!
//! Publication: after every applied batch that changed the map, the state machine publishes a new immutable
//! snapshot on a `tokio::sync::watch` channel; gateways, cell workers and the store subscribe through the bus.
//! TODO(M3): versioned deltas and the signed decision stream to remote subscribers (ADR-0003 §D3); M1 publishes
//! whole snapshots in process.

use std::sync::Arc;

use vn_types::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use vn_types::{AuthSpaceId, CellLeaseToken, LeaseEpoch, NodeId, Vec3};

use crate::state::{CellKey, LeaseState};

/// Axis-aligned leased bounds of a Cell (a k-d leaf, ADR-0003 §D1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bounds {
    /// Minimum corner.
    pub min: Vec3,
    /// Maximum corner.
    pub max: Vec3,
}

impl Bounds {
    /// Bounds from finite corners with `min ≤ max` on every axis.
    pub fn new(min: Vec3, max: Vec3) -> Option<Self> {
        let ok = min.is_finite()
            && max.is_finite()
            && min.x <= max.x
            && min.y <= max.y
            && min.z <= max.z;
        ok.then_some(Self { min, max })
    }
    /// True if `p` lies inside (inclusive).
    pub fn contains(&self, p: Vec3) -> bool {
        p.is_finite()
            && (self.min.x..=self.max.x).contains(&p.x)
            && (self.min.y..=self.max.y).contains(&p.y)
            && (self.min.z..=self.max.z).contains(&p.z)
    }
}

impl Encode for Bounds {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.min.encode(w)?;
        self.max.encode(w)
    }
}
impl<'de> Decode<'de> for Bounds {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let min = Vec3::decode(r)?;
        let max = Vec3::decode(r)?;
        Bounds::new(min, max).ok_or(DecodeError::InvalidValue { what: "Bounds" })
    }
}

/// One Cell in the map.
#[derive(Debug, Clone, PartialEq)]
pub struct CellEntry {
    /// (region, layer, cell).
    pub key: CellKey,
    /// Authority space.
    pub auth_space: AuthSpaceId,
    /// Leased bounds.
    pub bounds: Bounds,
    /// A3 dilation (m).
    pub dilation_m: f32,
    /// Current holder, if the lease is granted.
    pub holder: Option<NodeId>,
    /// Current lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// The lease epoch since which the Cell's state is continuous (ADR-0003 §D3 rev 4.2).
    pub continuity_epoch: LeaseEpoch,
    /// Logged lease state.
    pub state: LeaseState,
}

impl CellEntry {
    /// The holder's fencing token, while the lease is granted.
    pub fn token(&self) -> Option<CellLeaseToken> {
        matches!(self.state, LeaseState::Granted | LeaseState::Revoking).then_some(CellLeaseToken {
            cell: self.key.cell,
            lease_epoch: self.lease_epoch,
        })
    }
}

/// One keyed-service partition in the map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionEntry {
    /// Holder (a `services` node).
    pub holder: Option<NodeId>,
    /// Lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// Logged lease state.
    pub state: LeaseState,
}

/// An immutable published map.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PartitionMap {
    /// Monotonic version.
    pub version: u64,
    /// Cells in key order.
    pub cells: Vec<CellEntry>,
    /// Keyed-service partitions, indexed by partition number.
    pub partitions: Vec<PartitionEntry>,
}

impl PartitionMap {
    /// The entry of `cell`.
    pub fn cell(&self, cell: vn_types::CellId) -> Option<&CellEntry> {
        self.cells.iter().find(|c| c.key.cell == cell)
    }
}

/// A shared, cheaply cloned map snapshot.
pub type SharedMap = Arc<PartitionMap>;
