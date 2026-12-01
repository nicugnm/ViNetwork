// SPDX-License-Identifier: MIT OR Apache-2.0
//! A receiver's mirror of the replicated partition map (ADR-0003 §D3), fed from `PartitionMapDelta` and
//! `CellLeaseGrant`, implementing [`LeaseView`] for the receive pipeline (B4) and answering "who holds Cell X"
//! for routing. Every non-cm role (cell workers, the store, gateways) keeps one; the cell manager implements
//! [`LeaseView`] over its own committed table instead.
//!
//! The cell manager lists **held** leases only (`GRANTED`/`REVOKING`): a fenced or released Cell is
//! `MapChange::CellRemoved`, so a zombie's frames find no current lease (A3, B4).

use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

use vn_types::{AuthSpaceId, CellId, InteriorId, LeaseEpoch, NodeId};

use crate::authz::{LeaseHolder, LeaseView};
use crate::msg::{Aabb, CellLeaseGrant, MapChange, PartitionMapDelta};

/// Most Cells a mirror holds `[INVENTED]` (static Cells at 50k are a few thousand; ADR-0003 §D12).
pub const MAX_MIRROR_CELLS: usize = 1 << 20;

/// One Cell lease as the mirror knows it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MirrorCell {
    /// Holder node.
    pub holder: NodeId,
    /// Lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// The lease epoch since which the Cell's state is continuous (ADR-0003 §D3 rev 4.2).
    pub continuity_epoch: LeaseEpoch,
    /// Authority space.
    pub auth_space: AuthSpaceId,
    /// Interior, if any.
    pub interior: Option<InteriorId>,
    /// Leased bounds.
    pub bounds: Aabb,
}

/// Why a delta was not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MapGap {
    /// The delta applies to another version than the mirror's (a lost delta; at-most-once links). The mirror keeps
    /// its state; the next full delta (`base_version = 0`) repairs it.
    #[error("delta base {base} does not match mirror version {have}")]
    BaseMismatch {
        /// The delta's base.
        base: u64,
        /// The mirror's version.
        have: u64,
    },
    /// The delta does not advance the version.
    #[error("delta version {got} does not advance {have}")]
    Stale {
        /// The delta's version.
        got: u64,
        /// The mirror's version.
        have: u64,
    },
}

#[derive(Debug, Default)]
struct State {
    version: u64,
    cells: HashMap<CellId, MirrorCell>,
    partitions: HashMap<u16, LeaseHolder>,
    /// Per Cell, the highest lease epoch a `CellFenced` named here: every signature under it is dead (H6-11) even
    /// before the grant that follows the fence reaches this mirror.
    fenced: HashMap<CellId, LeaseEpoch>,
}

/// The partition-map mirror. Shared behind an `Arc` by the bus (as its [`LeaseView`]) and the role.
#[derive(Debug, Default)]
pub struct MapMirror {
    state: RwLock<State>,
}

impl MapMirror {
    /// An empty mirror at version 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies a delta. `base_version = 0` is a full map (replace everything); otherwise it must equal the mirror's
    /// version. Returns the changes applied, so the role can mirror them into its own views. After a successful
    /// apply the role calls `Bus::lease_view_changed`.
    pub fn apply(&self, d: &PartitionMapDelta) -> Result<Vec<MapChange>, MapGap> {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if d.version <= st.version {
            return Err(MapGap::Stale {
                got: d.version,
                have: st.version,
            });
        }
        let full = d.base_version == 0;
        if !full && d.base_version != st.version {
            return Err(MapGap::BaseMismatch {
                base: d.base_version,
                have: st.version,
            });
        }
        let mut applied = Vec::with_capacity(d.changes.len());
        if full {
            // Cells absent from a full map are no longer held.
            let listed: std::collections::HashSet<CellId> = d
                .changes
                .iter()
                .filter_map(|c| match c {
                    MapChange::CellLease { cell, .. } => Some(*cell),
                    _ => None,
                })
                .collect();
            let gone: Vec<CellId> = st
                .cells
                .keys()
                .filter(|c| !listed.contains(c))
                .copied()
                .collect();
            for cell in gone {
                st.cells.remove(&cell);
                applied.push(MapChange::CellRemoved { cell });
            }
        }
        for c in d.changes.iter() {
            match c {
                MapChange::CellLease {
                    cell,
                    auth_space,
                    interior,
                    bounds,
                    holder,
                    lease_epoch,
                    continuity_epoch,
                } => {
                    let new = MirrorCell {
                        holder: *holder,
                        lease_epoch: *lease_epoch,
                        continuity_epoch: (*continuity_epoch).min(*lease_epoch),
                        auth_space: *auth_space,
                        interior: *interior,
                        bounds: *bounds,
                    };
                    // Lease epochs never go backwards for a Cell (A3).
                    if st
                        .cells
                        .get(cell)
                        .is_some_and(|o| o.lease_epoch > *lease_epoch)
                    {
                        continue;
                    }
                    if st.cells.len() >= MAX_MIRROR_CELLS && !st.cells.contains_key(cell) {
                        continue;
                    }
                    if st.cells.insert(*cell, new) != Some(new) {
                        applied.push(c.clone());
                    }
                }
                MapChange::CellRemoved { cell } => {
                    if st.cells.remove(cell).is_some() {
                        applied.push(c.clone());
                    }
                }
                MapChange::Partition {
                    partition,
                    holder,
                    lease_epoch,
                } => {
                    st.partitions.insert(
                        *partition,
                        LeaseHolder {
                            holder: *holder,
                            lease_epoch: *lease_epoch,
                        },
                    );
                    applied.push(c.clone());
                }
            }
        }
        st.version = d.version;
        Ok(applied)
    }

    /// Records a lease grant addressed to this node (it may arrive before the map delta that lists it).
    pub fn grant(&self, g: &CellLeaseGrant) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if st
            .cells
            .get(&g.cell)
            .is_some_and(|o| o.lease_epoch > g.lease_epoch)
        {
            return;
        }
        st.cells.insert(
            g.cell,
            MirrorCell {
                holder: g.holder,
                lease_epoch: g.lease_epoch,
                continuity_epoch: g.continuity_epoch.min(g.lease_epoch),
                auth_space: g.auth_space,
                interior: g.interior,
                bounds: g.bounds,
            },
        );
    }

    /// Forgets `cell`'s lease if it is still at `lease_epoch` (a local fence: `CellFenced`), and raises the Cell's
    /// continuity above it at once (ADR-0003 rev 4.2 §D7, H6-11: "fencing kills the lease's signatures"; receivers do
    /// not wait for the grant that follows).
    pub fn remove(&self, cell: CellId, lease_epoch: LeaseEpoch) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if st
            .cells
            .get(&cell)
            .is_some_and(|o| o.lease_epoch <= lease_epoch)
        {
            st.cells.remove(&cell);
        }
        if st.fenced.len() < MAX_MIRROR_CELLS || st.fenced.contains_key(&cell) {
            let f = st.fenced.entry(cell).or_insert(lease_epoch);
            *f = (*f).max(lease_epoch);
        }
    }

    /// `cell`'s `continuity_epoch` as this mirror knows it: the current lease's, raised above every lease a
    /// `CellFenced` named here. `None` if the mirror knows neither.
    pub fn continuity(&self, cell: CellId) -> Option<LeaseEpoch> {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let fenced = st
            .fenced
            .get(&cell)
            .map(|f| LeaseEpoch::new(f.get().saturating_add(1)));
        let mapped = st.cells.get(&cell).map(|c| c.continuity_epoch);
        match (mapped, fenced) {
            (Some(m), Some(f)) => Some(m.max(f)),
            (m, f) => m.or(f),
        }
    }

    /// `cell`'s lease.
    pub fn cell(&self, cell: CellId) -> Option<MirrorCell> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .cells
            .get(&cell)
            .copied()
    }

    /// Every held Cell, unordered.
    pub fn cells(&self) -> Vec<(CellId, MirrorCell)> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .cells
            .iter()
            .map(|(c, m)| (*c, *m))
            .collect()
    }

    /// The keyed-service partition holder.
    pub fn partition(&self, partition: u16) -> Option<LeaseHolder> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .partitions
            .get(&partition)
            .copied()
    }

    /// The mirror's map version.
    pub fn version(&self) -> u64 {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .version
    }
}

impl LeaseView for MapMirror {
    fn cell_lease(&self, cell: CellId) -> Option<LeaseHolder> {
        self.cell(cell).map(|c| LeaseHolder {
            holder: c.holder,
            lease_epoch: c.lease_epoch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_types::{BoundedVec, Vec3};

    fn bounds() -> Aabb {
        Aabb::new(Vec3::ZERO, Vec3::new(64.0, 64.0, 100.0)).unwrap()
    }
    fn lease(cell: u32, holder: u32, epoch: u32) -> MapChange {
        MapChange::CellLease {
            cell: CellId::new(cell),
            auth_space: AuthSpaceId::new(1),
            interior: None,
            bounds: bounds(),
            holder: NodeId::new(holder),
            lease_epoch: LeaseEpoch::new(epoch),
            continuity_epoch: LeaseEpoch::new(1),
        }
    }
    fn delta(version: u64, base: u64, changes: Vec<MapChange>) -> PartitionMapDelta {
        PartitionMapDelta {
            version,
            base_version: base,
            changes: BoundedVec::new(changes).unwrap(),
        }
    }

    #[test]
    fn full_and_incremental_deltas() {
        let m = MapMirror::new();
        m.apply(&delta(3, 0, vec![lease(1, 10, 1), lease(2, 11, 1)]))
            .unwrap();
        assert_eq!(
            m.cell_lease(CellId::new(1)).unwrap().holder,
            NodeId::new(10)
        );
        // Incremental on the right base.
        m.apply(&delta(
            4,
            3,
            vec![MapChange::CellRemoved {
                cell: CellId::new(2),
            }],
        ))
        .unwrap();
        assert!(m.cell(CellId::new(2)).is_none());
        // A lost delta: base mismatch keeps the state.
        assert_eq!(
            m.apply(&delta(9, 7, vec![lease(3, 12, 1)])),
            Err(MapGap::BaseMismatch { base: 7, have: 4 })
        );
        assert_eq!(
            m.apply(&delta(4, 0, vec![])),
            Err(MapGap::Stale { got: 4, have: 4 })
        );
        // A full map repairs it and drops unlisted Cells.
        let applied = m.apply(&delta(10, 0, vec![lease(3, 12, 2)])).unwrap();
        assert!(applied.contains(&MapChange::CellRemoved {
            cell: CellId::new(1)
        }));
        assert_eq!(
            m.cell_lease(CellId::new(3)).unwrap().lease_epoch,
            LeaseEpoch::new(2)
        );
        // Epochs never go backwards.
        m.apply(&delta(11, 10, vec![lease(3, 13, 1)])).unwrap();
        assert_eq!(
            m.cell_lease(CellId::new(3)).unwrap().holder,
            NodeId::new(12)
        );
        assert_eq!(m.version(), 11);
    }
}

#[cfg(test)]
mod continuity_tests {
    use super::*;
    use vn_types::{BoundedVec, Vec3};

    fn lease(cell: u32, epoch: u32, continuity: u32) -> MapChange {
        MapChange::CellLease {
            cell: CellId::new(cell),
            auth_space: AuthSpaceId::new(1),
            interior: None,
            bounds: Aabb::new(Vec3::ZERO, Vec3::new(64.0, 64.0, 100.0)).unwrap(),
            holder: NodeId::new(9),
            lease_epoch: LeaseEpoch::new(epoch),
            continuity_epoch: LeaseEpoch::new(continuity),
        }
    }

    /// ADR-0003 rev 4.2 (H6-11): the map carries each lease's continuity; a planned migration keeps it, and a
    /// `CellFenced` raises it above the fenced lease at once (before the grant that follows), and a later delta never
    /// lowers it again.
    #[test]
    fn continuity_follows_the_map_and_a_fence_raises_it_at_once() {
        let m = MapMirror::new();
        let d = |v: u64, c: Vec<MapChange>| PartitionMapDelta {
            version: v,
            base_version: 0,
            changes: BoundedVec::new(c).unwrap(),
        };
        m.apply(&d(1, vec![lease(7, 2, 1)])).unwrap();
        assert_eq!(m.continuity(CellId::new(7)), Some(LeaseEpoch::new(1)));
        // Planned migration: lease 3, same continuity.
        m.apply(&d(2, vec![lease(7, 3, 1)])).unwrap();
        assert_eq!(m.continuity(CellId::new(7)), Some(LeaseEpoch::new(1)));
        // A fence of lease 3: everything signed under ≤ 3 is dead now, also while the Cell is not in the map.
        m.remove(CellId::new(7), LeaseEpoch::new(3));
        assert!(m.cell(CellId::new(7)).is_none());
        assert_eq!(m.continuity(CellId::new(7)), Some(LeaseEpoch::new(4)));
        // The grant after the fence (continuity = the new lease) and a stale delta repeating the old continuity.
        m.apply(&d(3, vec![lease(7, 4, 4)])).unwrap();
        assert_eq!(m.continuity(CellId::new(7)), Some(LeaseEpoch::new(4)));
        m.apply(&d(4, vec![lease(7, 4, 1)])).unwrap();
        assert_eq!(
            m.continuity(CellId::new(7)),
            Some(LeaseEpoch::new(4)),
            "a fence is never undone by a map entry"
        );
        assert_eq!(m.continuity(CellId::new(8)), None);
    }

    #[test]
    fn a_continuity_above_its_lease_does_not_decode() {
        use vn_types::{Decode, Encode, Reader, Writer};
        let mut w = Writer::new(128);
        lease(7, 2, 3).encode(&mut w).unwrap();
        let mut r = Reader::new(w.as_slice());
        assert!(MapChange::decode(&mut r).is_err());
    }
}
