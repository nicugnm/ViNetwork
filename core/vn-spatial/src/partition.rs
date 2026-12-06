// SPDX-License-Identifier: MIT OR Apache-2.0
//! Static Cells, the partition map and point → Cell lookup (contracts §2.1 R2, §2.5; ADR-0003 §D1, §D3, §D4).
//!
//! - A **Cell** is a k-d leaf of one authority space, clipped to its Region (R2: Region borders are Cell borders).
//!   M1-M3 use a **static** partition from the seed (ADR-0003 §D4): each Region's bounding box is split at the midpoint
//!   of its longer axis until no edge exceeds the Region's `cell_edge_m`, never below `min_edge_m`; leaves that do not
//!   touch the Region polygon are dropped.
//! - The **partition key** is `(AuthSpaceId, interior, cell path)`; M1 has no per-layer interiors, so `interior` is 0.
//! - The **partition map** holds Cells, their leases and the **layer table**. M1 has only layer 0: every Region's base
//!   layer (R, 0) is one authority space, and all base layers form the base Space ([`SpaceId::BASE`]).
//!   `// TODO(M4): layer Spaces (g, i ≥ 1), lazy Region-layers and DRAINING (ADR-0003 §D3, §D5).`
//!   `// TODO(M4): dynamic split/merge (ADR-0003 §D4).`
//! - CellIds and AuthSpaceIds are allocated by the cell manager and never reused (§2.5); this module takes them from a
//!   [`PartitionIds`] source so the cell manager keeps that authority.

use std::collections::BTreeMap;
use std::sync::Arc;

use vn_types::{
    AuthSpaceId, CellId, LayerGroupId, LayerIndex, LeaseEpoch, NodeId, RegionId, SpaceId,
};

use crate::geom::{Aabb, Vec2, edges};
use crate::world::{BucketGrid, Region, WorldMap};

/// Deepest k-d path. `[INVENTED]`: 48 halvings of a 1,000 km box is far below 1 mm.
pub const MAX_CELL_DEPTH: u8 = 48;
/// Most Cells one Region may be split into by the static seed. `[INVENTED]` data bound.
pub const MAX_CELLS_PER_REGION: usize = 65_536;

/// A k-d path: `depth` halvings, bit *i* of `bits` = 1 for the upper half at depth *i*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CellPath {
    depth: u8,
    bits: u64,
}

impl CellPath {
    /// The root (the whole Region).
    pub const ROOT: CellPath = CellPath { depth: 0, bits: 0 };

    /// A path from raw parts; `bits` above `depth` must be zero and `depth ≤ MAX_CELL_DEPTH`.
    pub fn new(depth: u8, bits: u64) -> Option<Self> {
        if depth > MAX_CELL_DEPTH {
            return None;
        }
        let mask = 1u64
            .checked_shl(u32::from(depth))
            .map_or(u64::MAX, |v| v.wrapping_sub(1));
        if bits & !mask != 0 {
            return None;
        }
        Some(Self { depth, bits })
    }
    /// Depth.
    pub const fn depth(self) -> u8 {
        self.depth
    }
    /// Raw bits.
    pub const fn bits(self) -> u64 {
        self.bits
    }
    fn child(self, upper: bool) -> Option<Self> {
        if self.depth >= MAX_CELL_DEPTH {
            return None;
        }
        let bit = if upper { 1u64 << self.depth } else { 0 };
        Some(Self {
            depth: self.depth.saturating_add(1),
            bits: self.bits | bit,
        })
    }
}

/// The partition key of a Cell (ADR-0003 §D1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartitionKey {
    /// The authority space.
    pub space: AuthSpaceId,
    /// 0, or the InteriorId of a `per_layer` interior (M1: always 0).
    pub interior: u32,
    /// The k-d path inside the Region.
    pub path: CellPath,
}

/// A planned leaf of the static partition.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LeafPlan {
    /// The Region.
    pub region: RegionId,
    /// The k-d path.
    pub path: CellPath,
    /// The leaf box (unclipped; the effective area is box ∩ Region polygon).
    pub bounds: Aabb,
}

#[derive(Debug, Clone, PartialEq)]
enum KdNode {
    Split {
        x_axis: bool,
        at: f64,
        lo: u32,
        hi: u32,
    },
    Leaf {
        leaf: Option<u32>,
    },
}

/// A k-d tree over one Region's bounding box.
#[derive(Debug, Clone, PartialEq)]
struct KdTree {
    nodes: Vec<KdNode>,
}

impl KdTree {
    /// Index into the leaf list for `p`, if `p` falls into a kept leaf.
    fn leaf_at(&self, p: Vec2) -> Option<u32> {
        let mut idx = 0usize;
        // Depth is bounded by MAX_CELL_DEPTH, so this loop terminates; the guard bounds it regardless.
        for _ in 0..=usize::from(MAX_CELL_DEPTH) {
            match self.nodes.get(idx)? {
                KdNode::Leaf { leaf } => return *leaf,
                KdNode::Split { x_axis, at, lo, hi } => {
                    let v = if *x_axis { p.x } else { p.y };
                    idx = if v < *at { *lo as usize } else { *hi as usize };
                }
            }
        }
        None
    }
}

/// The static partition of one Region.
#[derive(Debug, Clone, PartialEq)]
pub struct RegionPlan {
    tree: KdTree,
    /// Kept leaves, in tree order.
    pub leaves: Vec<LeafPlan>,
}

/// Why the static partition could not be planned.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum PartitionError {
    /// A Region would need more than [`MAX_CELLS_PER_REGION`] Cells.
    #[error("Region {0} needs too many Cells")]
    TooManyCells(u16),
    /// The k-d tree exceeded [`MAX_CELL_DEPTH`] or u32 node indices.
    #[error("Region {0}: partition too deep")]
    TooDeep(u16),
    /// A Cell id is unknown to the map.
    #[error("unknown Cell {0}")]
    UnknownCell(CellId),
    /// A lease update would move a Cell's lease epoch backwards.
    #[error("lease epoch for Cell {cell} would go backwards ({current} → {proposed})")]
    LeaseBackwards {
        /// The Cell.
        cell: CellId,
        /// Current epoch.
        current: LeaseEpoch,
        /// Proposed epoch.
        proposed: LeaseEpoch,
    },
    /// The id source returned an id already in use.
    #[error("id source reused an id")]
    IdReused,
}

/// Plans the static partition of one Region (ADR-0003 §D4).
pub fn plan_region(region: &Region, min_edge_m: f64) -> Result<RegionPlan, PartitionError> {
    let rid = region.id.get();
    let mut nodes: Vec<KdNode> = Vec::new();
    let mut leaves: Vec<LeafPlan> = Vec::new();
    // Explicit stack of (node index, box, path).
    let root = region.polygon.bbox();
    nodes.push(KdNode::Leaf { leaf: None });
    let mut stack = vec![(0usize, root, CellPath::ROOT)];
    while let Some((idx, b, path)) = stack.pop() {
        let w = b.width();
        let h = b.height();
        let x_axis = w >= h;
        let longer = if x_axis { w } else { h };
        let half = longer * 0.5;
        let split = longer > region.cell_edge_m && half >= min_edge_m;
        if split {
            let (Some(lo_path), Some(hi_path)) = (path.child(false), path.child(true)) else {
                return Err(PartitionError::TooDeep(rid));
            };
            let at = if x_axis {
                b.min.x + half
            } else {
                b.min.y + half
            };
            let (lo_box, hi_box) = if x_axis {
                (
                    Aabb {
                        min: b.min,
                        max: Vec2::new(at, b.max.y),
                    },
                    Aabb {
                        min: Vec2::new(at, b.min.y),
                        max: b.max,
                    },
                )
            } else {
                (
                    Aabb {
                        min: b.min,
                        max: Vec2::new(b.max.x, at),
                    },
                    Aabb {
                        min: Vec2::new(b.min.x, at),
                        max: b.max,
                    },
                )
            };
            let lo = u32::try_from(nodes.len()).map_err(|_| PartitionError::TooDeep(rid))?;
            nodes.push(KdNode::Leaf { leaf: None });
            let hi = u32::try_from(nodes.len()).map_err(|_| PartitionError::TooDeep(rid))?;
            nodes.push(KdNode::Leaf { leaf: None });
            if nodes.len() > MAX_CELLS_PER_REGION.saturating_mul(4) {
                return Err(PartitionError::TooManyCells(rid));
            }
            if let Some(n) = nodes.get_mut(idx) {
                *n = KdNode::Split { x_axis, at, lo, hi };
            }
            // Push hi first so lo is processed first (stable, deterministic order).
            stack.push((hi as usize, hi_box, hi_path));
            stack.push((lo as usize, lo_box, lo_path));
        } else if region.polygon.intersects_box(&b) {
            let leaf =
                u32::try_from(leaves.len()).map_err(|_| PartitionError::TooManyCells(rid))?;
            if leaves.len() >= MAX_CELLS_PER_REGION {
                return Err(PartitionError::TooManyCells(rid));
            }
            leaves.push(LeafPlan {
                region: region.id,
                path,
                bounds: b,
            });
            if let Some(n) = nodes.get_mut(idx) {
                *n = KdNode::Leaf { leaf: Some(leaf) };
            }
        }
    }
    Ok(RegionPlan {
        tree: KdTree { nodes },
        leaves,
    })
}

/// Source of never-reused ids (the cell manager in production; [`SequentialIds`] in tests and the dev profile).
pub trait PartitionIds {
    /// A fresh AuthSpaceId for Region-layer `(region, layer)`.
    fn auth_space(&mut self, region: RegionId, layer: LayerIndex) -> AuthSpaceId;
    /// A fresh CellId.
    fn cell(&mut self) -> CellId;
}

/// Sequential ids starting at the given values.
#[derive(Debug, Clone)]
pub struct SequentialIds {
    /// Next AuthSpaceId.
    pub next_auth_space: u64,
    /// Next CellId.
    pub next_cell: u32,
}

impl Default for SequentialIds {
    fn default() -> Self {
        Self {
            next_auth_space: 1,
            next_cell: 1,
        }
    }
}

impl PartitionIds for SequentialIds {
    fn auth_space(&mut self, _region: RegionId, _layer: LayerIndex) -> AuthSpaceId {
        let id = AuthSpaceId::new(self.next_auth_space);
        self.next_auth_space = self.next_auth_space.saturating_add(1);
        id
    }
    fn cell(&mut self) -> CellId {
        let id = CellId::new(self.next_cell);
        self.next_cell = self.next_cell.saturating_add(1);
        id
    }
}

/// A Cell lease as the partition map replicates it (ADR-0003 §D3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CellLease {
    /// The holder node.
    pub holder: NodeId,
    /// The lease epoch.
    pub lease_epoch: LeaseEpoch,
}

/// One Cell in the partition map.
#[derive(Debug, Clone, PartialEq)]
pub struct CellEntry {
    /// The Cell.
    pub id: CellId,
    /// Its partition key.
    pub key: PartitionKey,
    /// The Region (R2).
    pub region: RegionId,
    /// The layer index of its authority space.
    pub layer: LayerIndex,
    /// The logical Space it belongs to.
    pub space: SpaceId,
    /// The leaf box (unclipped).
    pub bounds: Aabb,
    /// The current lease, if granted.
    pub lease: Option<CellLease>,
}

/// State of a layer in the layer table (ADR-0003 §D3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LayerState {
    /// Accepting arrivals.
    Open,
    /// Draining (M4).
    Draining,
}

/// One layer of a group in the layer table.
#[derive(Debug, Clone, PartialEq)]
pub struct LayerEntry {
    /// Layer index *i*.
    pub index: LayerIndex,
    /// The logical Space (base Space for layer 0).
    pub space: SpaceId,
    /// Open or draining.
    pub state: LayerState,
    /// `(RegionId, AuthSpaceId)` per member Region.
    pub regions: Vec<(RegionId, AuthSpaceId)>,
}

/// The replicated partition map: Cells, leases and the layer table (ADR-0003 §D3). M1: base Space only.
#[derive(Debug, Clone)]
pub struct PartitionMap {
    world: Arc<WorldMap>,
    version: u64,
    cells: BTreeMap<CellId, CellEntry>,
    layers: BTreeMap<LayerGroupId, Vec<LayerEntry>>,
    base_auth: BTreeMap<RegionId, AuthSpaceId>,
    trees: BTreeMap<AuthSpaceId, (KdTree, Vec<CellId>)>,
    base_grid: BucketGrid,
    /// True once any dynamic Cell split, merge, or non-base layer Cell has been applied (M4).
    dynamic_topology: bool,
}

impl PartitionMap {
    /// Plans the static partition of every Region's base layer and assigns ids from `ids`.
    pub fn build_static(
        world: Arc<WorldMap>,
        ids: &mut impl PartitionIds,
    ) -> Result<Self, PartitionError> {
        let min_edge = world.cell_seed().min_edge_m;
        let mut cells = BTreeMap::new();
        let mut layers: BTreeMap<LayerGroupId, Vec<LayerEntry>> = BTreeMap::new();
        let mut base_auth = BTreeMap::new();
        let mut trees = BTreeMap::new();
        let mut base_grid = BucketGrid::new(world.bounds(), min_edge.max(32.0));
        for region in world.regions() {
            let plan = plan_region(region, min_edge)?;
            let auth = ids.auth_space(region.id, LayerIndex::BASE);
            if trees.contains_key(&auth) {
                return Err(PartitionError::IdReused);
            }
            let mut leaf_cells = Vec::with_capacity(plan.leaves.len());
            for leaf in &plan.leaves {
                let id = ids.cell();
                if cells.contains_key(&id) {
                    return Err(PartitionError::IdReused);
                }
                base_grid.insert(&leaf.bounds, id.get());
                cells.insert(
                    id,
                    CellEntry {
                        id,
                        key: PartitionKey {
                            space: auth,
                            interior: 0,
                            path: leaf.path,
                        },
                        region: region.id,
                        layer: LayerIndex::BASE,
                        space: SpaceId::BASE,
                        bounds: leaf.bounds,
                        lease: None,
                    },
                );
                leaf_cells.push(id);
            }
            trees.insert(auth, (plan.tree, leaf_cells));
            base_auth.insert(region.id, auth);
            let entry = layers.entry(region.group).or_default();
            if entry.is_empty() {
                entry.push(LayerEntry {
                    index: LayerIndex::BASE,
                    space: SpaceId::BASE,
                    state: LayerState::Open,
                    regions: Vec::new(),
                });
            }
            if let Some(l0) = entry.first_mut() {
                l0.regions.push((region.id, auth));
            }
        }
        Ok(Self {
            world,
            version: 1,
            cells,
            layers,
            base_auth,
            trees,
            base_grid,
            dynamic_topology: false,
        })
    }

    /// The world map this partition was built from.
    pub fn world(&self) -> &WorldMap {
        &self.world
    }
    /// Monotonic version, bumped by every change (receivers apply versioned deltas, B11 "monotonic version").
    pub fn version(&self) -> u64 {
        self.version
    }
    /// A Cell.
    pub fn cell(&self, id: CellId) -> Option<&CellEntry> {
        self.cells.get(&id)
    }
    /// All Cells, ascending by id.
    pub fn cells(&self) -> impl Iterator<Item = &CellEntry> {
        self.cells.values()
    }
    /// The layer table.
    pub fn layer_table(&self) -> &BTreeMap<LayerGroupId, Vec<LayerEntry>> {
        &self.layers
    }
    /// The base-layer authority space of a Region.
    pub fn base_auth_space(&self, region: RegionId) -> Option<AuthSpaceId> {
        self.base_auth.get(&region).copied()
    }

    /// The Cell of `space` containing `p`. Uses the k-d tree fast path for unmodified static maps, and resolves
    /// dynamically split/merged/layered Cells (preferring leased cells and higher `CellId` generation during
    /// overlapping split/merge transitions) once dynamic topology is active (M4).
    pub fn cell_at(&self, space: SpaceId, p: Vec2) -> Option<CellId> {
        if !p.is_valid() {
            return None;
        }
        if !self.dynamic_topology && space.is_base() {
            let region = self.world.region_at(p)?;
            let auth = self.base_auth.get(&region.id)?;
            let (tree, leaf_cells) = self.trees.get(auth)?;
            let leaf = tree.leaf_at(p)?;
            return leaf_cells.get(leaf as usize).copied();
        }
        let mut best: Option<(bool, bool, u32, CellId)> = None;
        let consider = |entry: &CellEntry, best: &mut Option<(bool, bool, u32, CellId)>| {
            if entry.space != space {
                return;
            }
            let half = entry.bounds.contains_half_open(p);
            if !half && !entry.bounds.contains_closed(p) {
                return;
            }
            let key = (entry.lease.is_some(), half, entry.id.get(), entry.id);
            if best.is_none_or(|b| (key.0, key.1, key.2) > (b.0, b.1, b.2)) {
                *best = Some(key);
            }
        };
        if space.is_base() {
            let query = Aabb { min: p, max: p };
            self.base_grid.for_each_in(&query, |raw| {
                if let Some(entry) = self.cells.get(&CellId::new(raw)) {
                    consider(entry, &mut best);
                }
            });
        } else {
            for entry in self.cells.values() {
                consider(entry, &mut best);
            }
        }
        best.map(|(_, _, _, id)| id)
    }

    /// Cells of `space` whose leaf box lies within `radius` of `p` (ascending, deduplicated).
    pub fn cells_near(&self, space: SpaceId, p: Vec2, radius: f64, out: &mut Vec<CellId>) {
        out.clear();
        if !p.is_valid() {
            return;
        }
        let r = if radius.is_finite() && radius > 0.0 {
            radius
        } else {
            0.0
        };
        let r2 = r * r;
        if space.is_base() {
            let query = Aabb {
                min: Vec2::new(p.x - r, p.y - r),
                max: Vec2::new(p.x + r, p.y + r),
            };
            self.base_grid.for_each_in(&query, |raw| {
                let id = CellId::new(raw);
                if self
                    .cells
                    .get(&id)
                    .is_some_and(|c| c.space == space && c.bounds.distance_squared(p) <= r2)
                {
                    out.push(id);
                }
            });
        } else {
            for c in self.cells.values() {
                if c.space == space && c.bounds.distance_squared(p) <= r2 {
                    out.push(c.id);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
    }

    /// A lower bound of the distance from `p` to Cell `id`'s effective area (leaf box ∩ Region polygon); 0 inside.
    pub fn distance_to_cell(&self, id: CellId, p: Vec2) -> Option<f64> {
        let c = self.cells.get(&id)?;
        let box_d = c.bounds.distance_squared(p).sqrt();
        let region = self.world.region(c.region)?;
        let poly_d = if region.polygon.contains(p) {
            0.0
        } else {
            edges(region.polygon.vertices())
                .map(|(a, b)| point_segment_distance(p, a, b))
                .fold(f64::INFINITY, f64::min)
        };
        Some(box_d.max(poly_d))
    }

    /// True if `p` lies inside Cell `id`'s box dilated by `margin` metres (the A3 "dilated bounds" check).
    pub fn in_dilated_bounds(&self, id: CellId, p: Vec2, margin: f64) -> bool {
        self.cells
            .get(&id)
            .is_some_and(|c| c.bounds.dilated(margin).contains_closed(p))
    }

    /// The current lease of a Cell.
    pub fn lease(&self, id: CellId) -> Option<CellLease> {
        self.cells.get(&id).and_then(|c| c.lease)
    }

    /// Records a lease grant. Epochs never go backwards; an equal epoch with another holder is refused.
    pub fn set_lease(&mut self, id: CellId, lease: CellLease) -> Result<(), PartitionError> {
        let c = self
            .cells
            .get_mut(&id)
            .ok_or(PartitionError::UnknownCell(id))?;
        if let Some(cur) = c.lease
            && (lease.lease_epoch < cur.lease_epoch
                || (lease.lease_epoch == cur.lease_epoch && lease != cur))
        {
            return Err(PartitionError::LeaseBackwards {
                cell: id,
                current: cur.lease_epoch,
                proposed: lease.lease_epoch,
            });
        }
        c.lease = Some(lease);
        self.version = self.version.saturating_add(1);
        Ok(())
    }

    /// Removes a lease (revoked or expired) and bumps the version.
    pub fn clear_lease(&mut self, id: CellId) -> Result<(), PartitionError> {
        let c = self
            .cells
            .get_mut(&id)
            .ok_or(PartitionError::UnknownCell(id))?;
        c.lease = None;
        self.version = self.version.saturating_add(1);
        Ok(())
    }

    /// Inserts or updates a dynamically created Cell (from a live M4 split, merge, or dynamic Layer open),
    /// preserving any existing lease recorded on `id`.
    pub fn upsert_dynamic_cell(&mut self, id: CellId, auth_space: AuthSpaceId, bounds: Aabb) {
        if let Some(existing) = self.cells.get_mut(&id) {
            if existing.key.space == auth_space && existing.bounds == bounds {
                return;
            }
            existing.key.space = auth_space;
            existing.bounds = bounds;
            if existing.space.is_base() {
                self.base_grid.insert(&bounds, id.get());
            }
            self.dynamic_topology = true;
            self.version = self.version.saturating_add(1);
            return;
        }
        let layer_raw = u8::try_from(auth_space.get() >> 32).unwrap_or(0);
        let layer = LayerIndex::new(layer_raw);
        let space = if layer.is_base() {
            SpaceId::BASE
        } else {
            SpaceId::new(auth_space.get()).unwrap_or(SpaceId::BASE)
        };
        let base_id = auth_space.get() & 0xFFFF_FFFF;
        let center = Vec2::new(
            (bounds.min.x + bounds.max.x) * 0.5,
            (bounds.min.y + bounds.max.y) * 0.5,
        );
        let region = self
            .base_auth
            .iter()
            .find_map(|(&r, &a)| (a.get() == base_id).then_some(r))
            .or_else(|| self.world.region_at(center).map(|r| r.id))
            .or_else(|| self.world.regions().first().map(|r| r.id))
            .unwrap_or(RegionId::new(1));
        if space.is_base() {
            self.base_grid.insert(&bounds, id.get());
        }
        self.cells.insert(
            id,
            CellEntry {
                id,
                key: PartitionKey {
                    space: auth_space,
                    interior: 0,
                    path: CellPath::ROOT,
                },
                region,
                layer,
                space,
                bounds,
                lease: None,
            },
        );
        self.dynamic_topology = true;
        self.version = self.version.saturating_add(1);
    }

    /// Removes a retired dynamic Cell from the map and bumps the version (M4 split/merge/layer-close cleanup).
    pub fn remove_cell(&mut self, id: CellId) -> bool {
        if self.cells.remove(&id).is_some() {
            self.dynamic_topology = true;
            self.version = self.version.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// True if a strictly newer leased Cell (`other.id > id`) in the same [`SpaceId`] overlaps `id`'s interior with
    /// positive 2D area (indicating `id` is a retiring M4 split/merge parent draining its entities).
    ///
    /// Always returns `false` in `O(1)` when no dynamic topology change has been applied.
    pub fn is_superseded(&self, id: CellId) -> bool {
        if !self.dynamic_topology {
            return false;
        }
        let Some(oe) = self.cells.get(&id) else {
            return false;
        };
        let overlaps = |c: &CellEntry| -> bool {
            if c.id.get() <= id.get() || c.space != oe.space || c.lease.is_none() {
                return false;
            }
            let ox = oe.bounds.max.x.min(c.bounds.max.x) - oe.bounds.min.x.max(c.bounds.min.x);
            let oy = oe.bounds.max.y.min(c.bounds.max.y) - oe.bounds.min.y.max(c.bounds.min.y);
            ox > 1e-6 && oy > 1e-6
        };
        if oe.space.is_base() {
            let mut found = false;
            self.base_grid.for_each_in(&oe.bounds, |raw| {
                if !found
                    && let Some(c) = self.cells.get(&CellId::new(raw))
                    && overlaps(c)
                {
                    found = true;
                }
            });
            found
        } else {
            self.cells.values().any(overlaps)
        }
    }
}

fn point_segment_distance(p: Vec2, a: Vec2, b: Vec2) -> f64 {
    let abx = b.x - a.x;
    let aby = b.y - a.y;
    let len2 = abx * abx + aby * aby;
    if len2 <= 0.0 {
        return p.distance_squared(a).sqrt();
    }
    let t = (((p.x - a.x) * abx + (p.y - a.y) * aby) / len2).clamp(0.0, 1.0);
    p.distance_squared(Vec2::new(a.x + t * abx, a.y + t * aby))
        .sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::world::tests::sample;

    fn map() -> PartitionMap {
        let w = Arc::new(WorldMap::build(&sample()).unwrap());
        PartitionMap::build_static(w, &mut SequentialIds::default()).unwrap()
    }

    #[test]
    fn static_partition_covers_regions() {
        let m = map();
        // 1 km Regions at 256 m target edge → 4×4 leaves each, 3 Regions.
        assert_eq!(m.cells().count(), 48);
        for c in m.cells() {
            assert!(c.bounds.width() <= 256.0 + 1e-9 && c.bounds.height() <= 256.0 + 1e-9);
            assert!(c.bounds.width() >= 64.0);
            assert_eq!(c.space, SpaceId::BASE);
        }
        // Every sample point maps to the Cell whose half-open box contains it.
        for ix in 0..60 {
            for iy in 0..20 {
                let p = Vec2::new(ix as f64 * 50.0 + 0.5, iy as f64 * 50.0 + 0.5);
                let id = m.cell_at(SpaceId::BASE, p).unwrap();
                let c = m.cell(id).unwrap();
                assert!(c.bounds.contains_closed(p));
                assert_eq!(m.world().region_at(p).unwrap().id, c.region);
                assert_eq!(m.distance_to_cell(id, p), Some(0.0));
            }
        }
        assert!(m.cell_at(SpaceId::BASE, Vec2::new(-10.0, 0.0)).is_none());
        assert!(
            m.cell_at(SpaceId::new(5).unwrap(), Vec2::new(10.0, 10.0))
                .is_none()
        );
        let table = m.layer_table();
        assert_eq!(table.len(), 2);
        assert!(table.values().all(|l| l.len() == 1 && l[0].index.is_base()));
    }

    #[test]
    fn non_rectangular_region_drops_outside_leaves() {
        let mut d = sample();
        // A triangle Region: half of its bbox leaves are outside.
        d.regions.push(crate::world::RegionData {
            id: 9,
            name: "tri".into(),
            county: "East".into(),
            polygon: vec![[0.0, 2000.0], [1024.0, 2000.0], [0.0, 3024.0]],
            cell_edge_m: None,
        });
        let w = Arc::new(WorldMap::build(&d).unwrap());
        let m = PartitionMap::build_static(w, &mut SequentialIds::default()).unwrap();
        let tri: Vec<_> = m.cells().filter(|c| c.region == RegionId::new(9)).collect();
        assert!(tri.len() < 16 && tri.len() >= 8, "{}", tri.len());
        let p = Vec2::new(100.0, 2100.0);
        let c = m.cell_at(SpaceId::BASE, p).unwrap();
        assert_eq!(m.cell(c).unwrap().region, RegionId::new(9));
        // Outside the triangle but inside its bbox: no Region, no Cell.
        assert!(m.cell_at(SpaceId::BASE, Vec2::new(900.0, 2900.0)).is_none());
        let d_out = m.distance_to_cell(c, Vec2::new(-50.0, 2100.0)).unwrap();
        assert!((d_out - 50.0).abs() < 1e-6);
    }

    #[test]
    fn neighbours_and_leases() {
        let mut m = map();
        let p = Vec2::new(256.0, 256.0);
        let mut out = Vec::new();
        m.cells_near(SpaceId::BASE, p, 10.0, &mut out);
        assert_eq!(out.len(), 4);
        m.cells_near(SpaceId::BASE, Vec2::new(1000.0, 500.0), 1.0, &mut out);
        let regions: std::collections::BTreeSet<_> =
            out.iter().map(|c| m.cell(*c).unwrap().region).collect();
        assert_eq!(
            regions.len(),
            2,
            "neighbours cross Region borders inside the Space"
        );
        let id = out[0];
        let l1 = CellLease {
            holder: NodeId::new(1),
            lease_epoch: LeaseEpoch::new(1),
        };
        m.set_lease(id, l1).unwrap();
        let v = m.version();
        assert!(
            m.set_lease(
                id,
                CellLease {
                    holder: NodeId::new(2),
                    ..l1
                }
            )
            .is_err()
        );
        assert!(
            m.set_lease(
                id,
                CellLease {
                    holder: NodeId::new(2),
                    lease_epoch: LeaseEpoch::ZERO
                }
            )
            .is_err()
        );
        m.set_lease(
            id,
            CellLease {
                holder: NodeId::new(2),
                lease_epoch: LeaseEpoch::new(2),
            },
        )
        .unwrap();
        assert!(m.version() > v);
        assert_eq!(m.lease(id).unwrap().holder, NodeId::new(2));
        assert!(
            m.in_dilated_bounds(id, Vec2::new(-5.0, -5.0), 0.0)
                == m.cell(id)
                    .unwrap()
                    .bounds
                    .contains_closed(Vec2::new(-5.0, -5.0))
        );
    }

    #[test]
    fn cell_path_bounds() {
        assert!(CellPath::new(3, 0b111).is_some());
        assert!(CellPath::new(3, 0b1000).is_none());
        assert!(CellPath::new(MAX_CELL_DEPTH + 1, 0).is_none());
    }

    #[test]
    fn dynamic_split_and_layer_isolation_resolve_and_bypass_hysteresis_only_on_overlap() {
        let mut m = map();
        let parent = m.cell_at(SpaceId::BASE, Vec2::new(10.0, 10.0)).unwrap();
        let pe = m.cell(parent).unwrap().clone();
        let mid_x = (pe.bounds.min.x + pe.bounds.max.x) * 0.5;
        let left_b = Aabb::new(pe.bounds.min, Vec2::new(mid_x, pe.bounds.max.y)).unwrap();
        let right_b = Aabb::new(Vec2::new(mid_x, pe.bounds.min.y), pe.bounds.max).unwrap();
        let lease = CellLease {
            holder: NodeId::new(1),
            lease_epoch: LeaseEpoch::new(1),
        };
        m.set_lease(parent, lease).unwrap();

        let left = CellId::new(1000);
        let right = CellId::new(1001);
        m.upsert_dynamic_cell(left, pe.key.space, left_b);
        m.upsert_dynamic_cell(right, pe.key.space, right_b);
        m.set_lease(left, lease).unwrap();
        m.set_lease(right, lease).unwrap();

        // While parent and split children are all leased, cell_at prefers the higher-id child generation.
        let p_left = Vec2::new(pe.bounds.min.x + 10.0, pe.bounds.min.y + 10.0);
        let p_right = Vec2::new(mid_x + 10.0, pe.bounds.min.y + 10.0);
        assert_eq!(m.cell_at(SpaceId::BASE, p_left), Some(left));
        assert_eq!(m.cell_at(SpaceId::BASE, p_right), Some(right));

        // Overlapping split replacement bypasses border hysteresis so entities drain out of `parent` via RTJ.
        assert_eq!(
            crate::ghost::handoff_target(&m, SpaceId::BASE, parent, p_left, 32.0),
            Some(left)
        );
        // Adjacent non-overlapping siblings still respect hysteresis (10 m <= 32 m).
        assert_eq!(
            crate::ghost::handoff_target(&m, SpaceId::BASE, left, p_right, 32.0),
            None
        );
        // Cascading split regression: once `left` itself is superseded by `left_a`/`left_b`, an entity owned by
        // `left` that drifted 10 m (< 32 m hysteresis) across the cut into non-overlapping sibling `right` MUST
        // hand off immediately to `right` instead of stranding inside retiring `left` until lease revocation!
        let mid_y = (left_b.min.y + left_b.max.y) * 0.5;
        let left_a = CellId::new(1002);
        let left_b_id = CellId::new(1003);
        m.upsert_dynamic_cell(
            left_a,
            pe.key.space,
            Aabb::new(left_b.min, Vec2::new(left_b.max.x, mid_y)).unwrap(),
        );
        m.upsert_dynamic_cell(
            left_b_id,
            pe.key.space,
            Aabb::new(Vec2::new(left_b.min.x, mid_y), left_b.max).unwrap(),
        );
        m.set_lease(left_a, lease).unwrap();
        m.set_lease(left_b_id, lease).unwrap();
        assert!(m.is_superseded(left));
        assert!(!m.is_superseded(right));
        assert_eq!(
            crate::ghost::handoff_target(&m, SpaceId::BASE, left, p_right, 32.0),
            Some(right)
        );
        assert_eq!(
            crate::ghost::handoff_target(&m, SpaceId::BASE, left, p_left, 32.0),
            Some(left_a)
        );

        // Dynamic Layer 1 cell is strictly isolated to its non-base SpaceId (L10).
        let l1_auth = AuthSpaceId::new((1_u64 << 32) | (pe.key.space.get() & 0xFFFF_FFFF));
        let l1_space = SpaceId::new(l1_auth.get()).unwrap();
        let l1_cell = CellId::new(2000);
        m.upsert_dynamic_cell(l1_cell, l1_auth, pe.bounds);
        m.set_lease(l1_cell, lease).unwrap();
        assert_eq!(m.cell_at(l1_space, p_left), Some(l1_cell));
        assert_eq!(m.cell_at(SpaceId::BASE, p_left), Some(left_a));
        let mut near = Vec::new();
        m.cells_near(l1_space, p_left, 100.0, &mut near);
        assert_eq!(near, vec![l1_cell]);
    }
}
