// SPDX-License-Identifier: MIT OR Apache-2.0
//! The gateway's copy of the replicated partition map: Cell leases with bounds (ADR-0003 rev 4 §D3), used for Cell
//! stream subscriptions, the A3 bounds check and routing.
//!
//! Local shim of the cell manager's versioned map deltas (the bus message is `vn-bus`'s; NEEDS: an exported
//! partition-map type). Only Cells of Spaces the gateway's clients are in matter; M1 has the base Space only.

use std::collections::HashMap;

use vn_types::{AuthSpaceId, CellId, LeaseEpoch, NodeId, SpaceId, Vec3};

use crate::types::Aabb2;

/// One Cell lease as the gateway sees it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CellInfo {
    /// The Cell.
    pub cell: CellId,
    /// The logical Space its authority space belongs to (base = 1).
    pub space: SpaceId,
    /// The authority space.
    pub auth_space: AuthSpaceId,
    /// Leased bounds.
    pub bounds: Aabb2,
    /// Current lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// Holder node.
    pub holder: NodeId,
}

/// How a sender's `(cell, lease_epoch)` compares with the map (contracts B7, A3 "(cell, lease_epoch) is current").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseCheck {
    /// Matches the map.
    Current,
    /// Older than the map: the sender was fenced.
    Stale,
    /// Newer than the map: wait for the map delta (≤1 s, ADR-0002 §D9).
    Newer,
    /// The Cell is not in the map.
    Unknown,
}

/// A versioned map delta.
#[derive(Debug, Clone, PartialEq)]
pub struct PartitionUpdate {
    /// Map version after this delta (strictly increasing).
    pub version: u64,
    /// Cells added or re-leased.
    pub upsert: Vec<CellInfo>,
    /// Cells released.
    pub remove: Vec<CellId>,
}

/// The partition map copy.
#[derive(Debug, Default, Clone)]
pub struct PartitionView {
    version: u64,
    cells: HashMap<CellId, CellInfo>,
    /// Continuity epoch per Cell (ADR-0003 §D3 rev 4.2): defaults to the Cell's `lease_epoch` unless a planned
    /// migration preserves an earlier continuity.
    continuity: HashMap<CellId, LeaseEpoch>,
}

impl PartitionView {
    /// An empty map at version 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current version.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Records the `continuity_epoch` of `cell` (from `PartitionMapDelta` / `CellLeaseGrant`).
    pub fn set_continuity(&mut self, cell: CellId, continuity_epoch: LeaseEpoch) {
        self.continuity.insert(cell, continuity_epoch);
    }

    /// The `continuity_epoch` of `cell`, if known (clamped to its current `lease_epoch`).
    pub fn continuity(&self, cell: CellId) -> Option<LeaseEpoch> {
        let cur = self.cells.get(&cell).map(|c| c.lease_epoch);
        match (self.continuity.get(&cell).copied(), cur) {
            (Some(c), Some(l)) => Some(c.min(l)),
            (Some(c), None) => Some(c),
            (None, Some(l)) => Some(l),
            (None, None) => None,
        }
    }

    /// Applies a delta; refuses versions that do not increase (the bus already checks the cell-manager role and
    /// monotonic versions, ADR-0002 §D9 row 8; this is the receiver's own guard).
    pub fn apply(&mut self, u: &PartitionUpdate) -> bool {
        if u.version <= self.version {
            return false;
        }
        for c in &u.remove {
            self.cells.remove(c);
            self.continuity.remove(c);
        }
        for c in &u.upsert {
            self.cells.insert(c.cell, *c);
        }
        self.version = u.version;
        true
    }

    /// A Cell's lease.
    pub fn get(&self, cell: CellId) -> Option<&CellInfo> {
        self.cells.get(&cell)
    }

    /// Classifies a sender's fencing token.
    pub fn lease(&self, cell: CellId, lease_epoch: LeaseEpoch) -> LeaseCheck {
        match self.cells.get(&cell) {
            None => LeaseCheck::Unknown,
            Some(c) if c.lease_epoch == lease_epoch => LeaseCheck::Current,
            Some(c) if lease_epoch < c.lease_epoch => LeaseCheck::Stale,
            Some(_) => LeaseCheck::Newer,
        }
    }

    /// Cells of `space` whose bounds touch the circle (`pos`, `radius`).
    pub fn cells_near(
        &self,
        space: SpaceId,
        pos: Vec3,
        radius: f32,
    ) -> impl Iterator<Item = &CellInfo> + '_ {
        self.cells
            .values()
            .filter(move |c| c.space == space && c.bounds.intersects_circle(pos, radius))
    }

    /// The Cell of `space` containing `pos`, if any.
    pub fn cell_at(&self, space: SpaceId, pos: Vec3) -> Option<&CellInfo> {
        self.cells
            .values()
            .find(|c| c.space == space && c.bounds.contains(pos))
    }

    /// Number of Cells.
    pub fn len(&self) -> usize {
        self.cells.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A grid of `n × n` Cells of `size` metres in the base Space, Cell ids 1.., lease epoch 1, holder node = id.
    pub(crate) fn grid(n: u32, size: f32) -> PartitionView {
        let mut v = PartitionView::new();
        let mut upsert = Vec::new();
        for i in 0..n {
            for j in 0..n {
                let id = i * n + j + 1;
                upsert.push(CellInfo {
                    cell: CellId::new(id),
                    space: SpaceId::BASE,
                    auth_space: AuthSpaceId::new(1),
                    bounds: Aabb2::new(
                        i as f32 * size,
                        j as f32 * size,
                        (i + 1) as f32 * size,
                        (j + 1) as f32 * size,
                    )
                    .unwrap(),
                    lease_epoch: LeaseEpoch::new(1),
                    holder: NodeId::new(id),
                });
            }
        }
        assert!(v.apply(&PartitionUpdate {
            version: 1,
            upsert,
            remove: vec![]
        }));
        v
    }

    #[test]
    fn lookup_and_versions() {
        let mut v = grid(4, 256.0);
        assert_eq!(v.len(), 16);
        assert_eq!(
            v.cell_at(SpaceId::BASE, Vec3::new(300.0, 10.0, 0.0))
                .unwrap()
                .cell,
            CellId::new(5)
        );
        assert_eq!(
            v.cells_near(SpaceId::BASE, Vec3::new(256.0, 256.0, 0.0), 10.0)
                .count(),
            4
        );
        assert_eq!(
            v.lease(CellId::new(5), LeaseEpoch::new(1)),
            LeaseCheck::Current
        );
        assert_eq!(
            v.lease(CellId::new(5), LeaseEpoch::new(0)),
            LeaseCheck::Stale
        );
        assert_eq!(
            v.lease(CellId::new(5), LeaseEpoch::new(2)),
            LeaseCheck::Newer
        );
        assert_eq!(
            v.lease(CellId::new(99), LeaseEpoch::new(1)),
            LeaseCheck::Unknown
        );
        assert!(!v.apply(&PartitionUpdate {
            version: 1,
            upsert: vec![],
            remove: vec![CellId::new(5)]
        }));
        assert!(v.apply(&PartitionUpdate {
            version: 2,
            upsert: vec![],
            remove: vec![CellId::new(5)]
        }));
        assert!(v.get(CellId::new(5)).is_none());
    }
}
