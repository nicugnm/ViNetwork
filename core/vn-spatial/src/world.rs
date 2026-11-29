// SPDX-License-Identifier: MIT OR Apache-2.0
//! Regions, counties and layer groups from data (contracts §2.1 R1-R5, G1-G7; ADR-0003 §D1).
//!
//! Everything here comes from operator data (`data/<world>/regions.toml`; the repo ships only `data/mockworld`, R5).
//! No GTA VI geography is encoded in this crate: a County is an opaque label, Regions are polygons the data declares.
//!
//! [`WorldData`] is the plain, serde-friendly input; [`WorldMap::build`] validates it once and builds the lookup
//! structures. Validation covers the subset of the CI validator (ADR-0003 §D1) that M1 needs:
//!
//! - polygons are simple, finite and bounded ([`crate::geom`]);
//! - Region and group ids are unique; names and county labels are bounded and non-empty;
//! - **R1 (overlap half):** no two Region interiors overlap. Coverage of a playable area is checked separately by
//!   [`WorldMap::check_coverage`], because the playable area is itself data;
//! - **G1:** every Region is in exactly one group; an undeclared Region becomes its own implicit group;
//! - groups are connected sets of Regions and `1 ≤ l_max ≤ 16` (ADR-0003 §D5);
//! - **G7** ([`WorldMap::check_g7`]) is a mockworld rule, so it is a separate check.
//!
//! Not yet validated (later milestones): G4 chokepoint edges and approach strips (`l_max > 1` only matters with layers,
//! M4), V9 group-meeting limit, "no land point where ≥4 Regions meet", seams crossing highways, spawn distances.
//! `// TODO(M4): G4/V9 validator checks (contracts §2.1 G4, §2.3 V9; ADR-0003 §D1 CI validator).`

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use vn_types::{LayerGroupId, RegionId};

use crate::geom::{Aabb, GeomError, Polygon, Vec2, edges, segments_intersect};

/// Maximum number of Regions in one world. `[INVENTED]` data bound.
pub const MAX_REGIONS: usize = 4096;
/// Maximum number of declared layer groups. `[INVENTED]` data bound.
pub const MAX_GROUPS: usize = 4096;
/// Maximum byte length of a Region name, group name or county label. `[INVENTED]` data bound.
pub const MAX_LABEL_LEN: usize = 64;
/// Largest `l_max` a group may declare (ADR-0003 §D5: "`l_max` 16").
pub const MAX_L_MAX: u8 = 16;
/// Default approach-strip width when a group declares none (contracts G4: "250 m, whichever is longer").
pub const DEFAULT_APPROACH_STRIP_M: f64 = 250.0;

/// One `[[region]]` entry of the map data.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RegionData {
    /// Stable Region id (R1, G6).
    pub id: u16,
    /// Human-readable name.
    pub name: String,
    /// The County label (contracts §2.1: a gameplay/lore label, not a runtime unit).
    pub county: String,
    /// Polygon vertices `[x, y]` in metres, implicitly closed.
    pub polygon: Vec<[f64; 2]>,
    /// Optional target Cell edge for the static partition of this Region (metres); defaults to
    /// [`CellSeedData::cell_edge_m`].
    #[cfg_attr(feature = "serde", serde(default))]
    pub cell_edge_m: Option<f64>,
}

/// One `[[layer_group]]` entry of the map data (contracts G1).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LayerGroupData {
    /// Stable group id.
    pub id: u16,
    /// Human-readable name.
    pub name: String,
    /// Member Regions.
    pub regions: Vec<u16>,
    /// Maximum layer count (1 = base only).
    pub l_max: u8,
    /// Layering preset name (policy data owned by gameplay-designer; opaque here).
    #[cfg_attr(feature = "serde", serde(default))]
    pub preset: Option<String>,
    /// Approach-strip width in metres (contracts G4).
    #[cfg_attr(feature = "serde", serde(default))]
    pub approach_strip_m: Option<f64>,
}

/// Static partition seed (ADR-0003 §D4 `seed_splits`): Cells are k-d leaves no larger than `cell_edge_m`.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CellSeedData {
    /// Target maximum Cell edge (m). `[INVENTED]` default 512 m.
    pub cell_edge_m: f64,
    /// Minimum Cell edge (m): ADR-0003 §D4 says 128 m in production and 64 m in tests.
    pub min_edge_m: f64,
}

impl Default for CellSeedData {
    fn default() -> Self {
        Self {
            cell_edge_m: 512.0,
            min_edge_m: 128.0,
        }
    }
}

/// The whole map-data input.
#[derive(Debug, Clone, PartialEq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct WorldData {
    /// `[[region]]` entries.
    #[cfg_attr(feature = "serde", serde(rename = "region", default))]
    pub regions: Vec<RegionData>,
    /// `[[layer_group]]` entries.
    #[cfg_attr(feature = "serde", serde(rename = "layer_group", default))]
    pub layer_groups: Vec<LayerGroupData>,
    /// Static Cell seed.
    #[cfg_attr(feature = "serde", serde(default))]
    pub cells: CellSeedData,
}

/// Map data failed validation. Every variant names the offending id so the operator can fix the data.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum MapError {
    /// No Regions were declared.
    #[error("the map declares no Regions")]
    Empty,
    /// Too many Regions or groups.
    #[error("too many {what}: {count} (max {max})")]
    TooMany {
        /// What overflowed.
        what: &'static str,
        /// How many were declared.
        count: usize,
        /// The bound.
        max: usize,
    },
    /// A Region id appears twice.
    #[error("Region {0} declared twice")]
    DuplicateRegion(u16),
    /// A group id appears twice.
    #[error("layer group {0} declared twice")]
    DuplicateGroup(u16),
    /// A label is empty or longer than [`MAX_LABEL_LEN`].
    #[error("Region or group {id}: {what} must be 1..={MAX_LABEL_LEN} bytes")]
    BadLabel {
        /// The Region or group id.
        id: u16,
        /// Which label.
        what: &'static str,
    },
    /// A Region polygon is invalid.
    #[error("Region {id}: {source}")]
    BadPolygon {
        /// The Region.
        id: u16,
        /// Why.
        source: GeomError,
    },
    /// Two Regions overlap (R1).
    #[error("Regions {0} and {1} overlap (R1)")]
    Overlap(u16, u16),
    /// A group names an undeclared Region.
    #[error("layer group {group} names unknown Region {region}")]
    UnknownRegion {
        /// The group.
        group: u16,
        /// The missing Region.
        region: u16,
    },
    /// A Region is in two groups (G1).
    #[error("Region {region} is in groups {first} and {second} (G1)")]
    RegionInTwoGroups {
        /// The Region.
        region: u16,
        /// The first group.
        first: u16,
        /// The second group.
        second: u16,
    },
    /// A group is empty.
    #[error("layer group {0} has no Regions")]
    EmptyGroup(u16),
    /// A group's Regions are not connected.
    #[error("layer group {0} is not a connected set of Regions (G1)")]
    Disconnected(u16),
    /// `l_max` is outside `1..=16`.
    #[error("layer group {group}: l_max {l_max} outside 1..={MAX_L_MAX}")]
    BadLMax {
        /// The group.
        group: u16,
        /// The declared value.
        l_max: u8,
    },
    /// A numeric parameter is out of range.
    #[error("{what} out of range: {value}")]
    BadParameter {
        /// Which parameter.
        what: &'static str,
        /// The value.
        value: f64,
    },
    /// No free group id was left for an implicit group.
    #[error("no free LayerGroupId for the implicit group of Region {0}")]
    NoFreeGroupId(u16),
    /// G7 failed (mockworld must have ≥2 groups including a multi-Region one).
    #[error("G7: the map needs at least two layer groups, one of them with several Regions")]
    G7,
}

/// A validated Region.
#[derive(Debug, Clone, PartialEq)]
pub struct Region {
    /// The id.
    pub id: RegionId,
    /// The name.
    pub name: String,
    /// The County label.
    pub county: String,
    /// The polygon.
    pub polygon: Polygon,
    /// The group this Region belongs to (G1).
    pub group: LayerGroupId,
    /// Target Cell edge for the static partition.
    pub cell_edge_m: f64,
}

/// A validated layer group.
#[derive(Debug, Clone, PartialEq)]
pub struct LayerGroup {
    /// The id.
    pub id: LayerGroupId,
    /// The name (implicit groups are named after their Region).
    pub name: String,
    /// Member Regions, ascending.
    pub regions: Vec<RegionId>,
    /// Maximum layer count.
    pub l_max: u8,
    /// Preset name.
    pub preset: Option<String>,
    /// Approach-strip width (m).
    pub approach_strip_m: f64,
    /// True if the data did not declare this group (G1: "an undeclared Region is its own group").
    pub implicit: bool,
}

/// Result of [`WorldMap::check_coverage`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CoverageReport {
    /// Sample points tested.
    pub samples: u64,
    /// Sample points inside no Region (R1 violation if the area is playable).
    pub uncovered: Vec<Vec2>,
    /// Sample points inside more than one Region (should be impossible after [`WorldMap::build`]).
    pub multiply_covered: Vec<Vec2>,
}

/// Maximum number of example points a [`CoverageReport`] keeps per list.
const COVERAGE_EXAMPLES: usize = 64;

/// A uniform grid over the world bounds listing candidate items per bucket (broad phase for polygon lookups).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BucketGrid {
    origin: Vec2,
    bucket: f64,
    nx: usize,
    ny: usize,
    buckets: Vec<Vec<u32>>,
}

/// Grids never exceed this many buckets per axis. `[INVENTED]`.
const MAX_GRID_AXIS: usize = 512;

impl BucketGrid {
    pub(crate) fn new(bounds: Aabb, min_bucket: f64) -> Self {
        let extent = bounds.width().max(bounds.height()).max(1.0);
        let axis_max = MAX_GRID_AXIS as f64;
        let bucket = (extent / axis_max).max(min_bucket).max(1.0);
        let nx = axis_cells(bounds.width(), bucket);
        let ny = axis_cells(bounds.height(), bucket);
        let total = nx.saturating_mul(ny);
        Self {
            origin: bounds.min,
            bucket,
            nx,
            ny,
            buckets: vec![Vec::new(); total],
        }
    }

    fn coord(&self, v: f64, origin: f64, n: usize) -> Option<usize> {
        let f = ((v - origin) / self.bucket).floor();
        if !f.is_finite() || f < 0.0 {
            return None;
        }
        // `as` saturates for floats; the bound check below rejects the saturated value.
        let i = f as usize;
        if i < n { Some(i) } else { None }
    }

    fn clamp_coord(&self, v: f64, origin: f64, n: usize) -> usize {
        let f = ((v - origin) / self.bucket).floor();
        let max = n.saturating_sub(1);
        if !f.is_finite() || f <= 0.0 {
            0
        } else {
            (f as usize).min(max)
        }
    }

    pub(crate) fn insert(&mut self, b: &Aabb, item: u32) {
        let x0 = self.clamp_coord(b.min.x, self.origin.x, self.nx);
        let x1 = self.clamp_coord(b.max.x, self.origin.x, self.nx);
        let y0 = self.clamp_coord(b.min.y, self.origin.y, self.ny);
        let y1 = self.clamp_coord(b.max.y, self.origin.y, self.ny);
        for y in y0..=y1 {
            for x in x0..=x1 {
                let idx = y.saturating_mul(self.nx).saturating_add(x);
                if let Some(bucket) = self.buckets.get_mut(idx) {
                    bucket.push(item);
                }
            }
        }
    }

    /// Candidates for a point (empty outside the grid).
    pub(crate) fn at(&self, p: Vec2) -> &[u32] {
        let (Some(x), Some(y)) = (
            self.coord(p.x, self.origin.x, self.nx),
            self.coord(p.y, self.origin.y, self.ny),
        ) else {
            return &[];
        };
        let idx = y.saturating_mul(self.nx).saturating_add(x);
        self.buckets.get(idx).map_or(&[], Vec::as_slice)
    }

    /// Calls `f` for every candidate whose bucket overlaps `b` (may repeat items across buckets).
    pub(crate) fn for_each_in(&self, b: &Aabb, mut f: impl FnMut(u32)) {
        let x0 = self.clamp_coord(b.min.x, self.origin.x, self.nx);
        let x1 = self.clamp_coord(b.max.x, self.origin.x, self.nx);
        let y0 = self.clamp_coord(b.min.y, self.origin.y, self.ny);
        let y1 = self.clamp_coord(b.max.y, self.origin.y, self.ny);
        for y in y0..=y1 {
            for x in x0..=x1 {
                let idx = y.saturating_mul(self.nx).saturating_add(x);
                if let Some(bucket) = self.buckets.get(idx) {
                    for &item in bucket {
                        f(item);
                    }
                }
            }
        }
    }
}

fn axis_cells(extent: f64, bucket: f64) -> usize {
    let n = (extent / bucket).ceil();
    if !n.is_finite() || n < 1.0 {
        1
    } else {
        (n as usize).clamp(1, MAX_GRID_AXIS.saturating_add(1))
    }
}

/// The validated, indexed world map.
#[derive(Debug, Clone, PartialEq)]
pub struct WorldMap {
    regions: Vec<Region>,
    by_id: BTreeMap<RegionId, usize>,
    groups: BTreeMap<LayerGroupId, LayerGroup>,
    bounds: Aabb,
    grid: BucketGrid,
    cell_seed: CellSeedData,
}

fn check_label(id: u16, what: &'static str, s: &str) -> Result<(), MapError> {
    if s.is_empty() || s.len() > MAX_LABEL_LEN {
        return Err(MapError::BadLabel { id, what });
    }
    Ok(())
}

fn polygons_touch(a: &Polygon, b: &Polygon) -> bool {
    if !a.bbox().intersects(&b.bbox()) {
        return false;
    }
    edges(a.vertices())
        .any(|(p, q)| edges(b.vertices()).any(|(r, s)| segments_intersect(p, q, r, s)))
}

impl WorldMap {
    /// Validates `data` and builds the map.
    pub fn build(data: &WorldData) -> Result<Self, MapError> {
        if data.regions.is_empty() {
            return Err(MapError::Empty);
        }
        if data.regions.len() > MAX_REGIONS {
            return Err(MapError::TooMany {
                what: "Regions",
                count: data.regions.len(),
                max: MAX_REGIONS,
            });
        }
        if data.layer_groups.len() > MAX_GROUPS {
            return Err(MapError::TooMany {
                what: "layer groups",
                count: data.layer_groups.len(),
                max: MAX_GROUPS,
            });
        }
        let seed = data.cells;
        if !(seed.min_edge_m.is_finite() && seed.min_edge_m >= 1.0) {
            return Err(MapError::BadParameter {
                what: "cells.min_edge_m",
                value: seed.min_edge_m,
            });
        }
        if !(seed.cell_edge_m.is_finite() && seed.cell_edge_m >= seed.min_edge_m) {
            return Err(MapError::BadParameter {
                what: "cells.cell_edge_m",
                value: seed.cell_edge_m,
            });
        }

        // Regions.
        let mut regions: Vec<Region> = Vec::with_capacity(data.regions.len());
        let mut by_id = BTreeMap::new();
        for rd in &data.regions {
            check_label(rd.id, "name", &rd.name)?;
            check_label(rd.id, "county", &rd.county)?;
            let rid = RegionId::new(rd.id);
            if by_id.contains_key(&rid) {
                return Err(MapError::DuplicateRegion(rd.id));
            }
            let verts: Vec<Vec2> = rd.polygon.iter().map(|[x, y]| Vec2::new(*x, *y)).collect();
            let polygon =
                Polygon::new(verts).map_err(|source| MapError::BadPolygon { id: rd.id, source })?;
            let cell_edge_m = rd.cell_edge_m.unwrap_or(seed.cell_edge_m);
            if !(cell_edge_m.is_finite() && cell_edge_m >= seed.min_edge_m) {
                return Err(MapError::BadParameter {
                    what: "region.cell_edge_m",
                    value: cell_edge_m,
                });
            }
            by_id.insert(rid, regions.len());
            regions.push(Region {
                id: rid,
                name: rd.name.clone(),
                county: rd.county.clone(),
                polygon,
                group: LayerGroupId::new(0),
                cell_edge_m,
            });
        }

        // R1 overlap half: sweep by min.x, compare only bbox-overlapping pairs.
        let mut order: Vec<usize> = (0..regions.len()).collect();
        order.sort_by(|&a, &b| {
            let ka = regions.get(a).map_or(0.0, |r| r.polygon.bbox().min.x);
            let kb = regions.get(b).map_or(0.0, |r| r.polygon.bbox().min.x);
            ka.total_cmp(&kb)
        });
        for (pos, &i) in order.iter().enumerate() {
            let Some(ri) = regions.get(i) else { continue };
            let max_x = ri.polygon.bbox().max.x;
            for &j in order.iter().skip(pos.saturating_add(1)) {
                let Some(rj) = regions.get(j) else { continue };
                if rj.polygon.bbox().min.x > max_x {
                    break;
                }
                if ri.polygon.interiors_overlap(&rj.polygon) {
                    let (a, b) = (ri.id.get().min(rj.id.get()), ri.id.get().max(rj.id.get()));
                    return Err(MapError::Overlap(a, b));
                }
            }
        }

        // Groups (G1).
        let mut groups: BTreeMap<LayerGroupId, LayerGroup> = BTreeMap::new();
        let mut member_of: BTreeMap<RegionId, LayerGroupId> = BTreeMap::new();
        for gd in &data.layer_groups {
            check_label(gd.id, "name", &gd.name)?;
            let gid = LayerGroupId::new(gd.id);
            if groups.contains_key(&gid) {
                return Err(MapError::DuplicateGroup(gd.id));
            }
            if gd.regions.is_empty() {
                return Err(MapError::EmptyGroup(gd.id));
            }
            if gd.l_max == 0 || gd.l_max > MAX_L_MAX {
                return Err(MapError::BadLMax {
                    group: gd.id,
                    l_max: gd.l_max,
                });
            }
            let strip = gd.approach_strip_m.unwrap_or(DEFAULT_APPROACH_STRIP_M);
            if !(strip.is_finite() && (0.0..=10_000.0).contains(&strip)) {
                return Err(MapError::BadParameter {
                    what: "layer_group.approach_strip_m",
                    value: strip,
                });
            }
            if let Some(p) = &gd.preset {
                check_label(gd.id, "preset", p)?;
            }
            let mut members = BTreeSet::new();
            for &r in &gd.regions {
                let rid = RegionId::new(r);
                if !by_id.contains_key(&rid) {
                    return Err(MapError::UnknownRegion {
                        group: gd.id,
                        region: r,
                    });
                }
                if let Some(first) = member_of.get(&rid)
                    && *first != gid
                {
                    return Err(MapError::RegionInTwoGroups {
                        region: r,
                        first: first.get(),
                        second: gd.id,
                    });
                }
                member_of.insert(rid, gid);
                members.insert(rid);
            }
            groups.insert(
                gid,
                LayerGroup {
                    id: gid,
                    name: gd.name.clone(),
                    regions: members.into_iter().collect(),
                    l_max: gd.l_max,
                    preset: gd.preset.clone(),
                    approach_strip_m: strip,
                    implicit: false,
                },
            );
        }
        // Implicit groups: ascending RegionId, smallest free LayerGroupId [INVENTED deterministic rule].
        let mut next_free: u32 = 0;
        let ids: Vec<RegionId> = by_id.keys().copied().collect();
        for rid in ids {
            if member_of.contains_key(&rid) {
                continue;
            }
            loop {
                let candidate =
                    u16::try_from(next_free).map_err(|_| MapError::NoFreeGroupId(rid.get()))?;
                next_free = next_free.saturating_add(1);
                let gid = LayerGroupId::new(candidate);
                if let std::collections::btree_map::Entry::Vacant(slot) = groups.entry(gid) {
                    let name = by_id
                        .get(&rid)
                        .and_then(|&i| regions.get(i))
                        .map_or_else(String::new, |r| r.name.clone());
                    slot.insert(LayerGroup {
                        id: gid,
                        name,
                        regions: vec![rid],
                        l_max: 1,
                        preset: None,
                        approach_strip_m: DEFAULT_APPROACH_STRIP_M,
                        implicit: true,
                    });
                    member_of.insert(rid, gid);
                    break;
                }
            }
        }
        for r in &mut regions {
            if let Some(g) = member_of.get(&r.id) {
                r.group = *g;
            }
        }
        // Connectivity of each group.
        for g in groups.values() {
            if g.regions.len() < 2 {
                continue;
            }
            let polys: Vec<&Polygon> = g
                .regions
                .iter()
                .filter_map(|rid| by_id.get(rid).and_then(|&i| regions.get(i)))
                .map(|r| &r.polygon)
                .collect();
            let mut seen = vec![false; polys.len()];
            let mut queue = VecDeque::from([0usize]);
            if let Some(s) = seen.get_mut(0) {
                *s = true;
            }
            while let Some(i) = queue.pop_front() {
                let Some(pi) = polys.get(i) else { continue };
                for (j, pj) in polys.iter().enumerate() {
                    if seen.get(j).copied().unwrap_or(true) {
                        continue;
                    }
                    if polygons_touch(pi, pj) {
                        if let Some(s) = seen.get_mut(j) {
                            *s = true;
                        }
                        queue.push_back(j);
                    }
                }
            }
            if seen.iter().any(|s| !s) {
                return Err(MapError::Disconnected(g.id.get()));
            }
        }

        // Bounds and lookup grid.
        let mut bounds = regions
            .first()
            .map(|r| r.polygon.bbox())
            .ok_or(MapError::Empty)?;
        for r in &regions {
            bounds = bounds.union(&r.polygon.bbox());
        }
        let mut grid = BucketGrid::new(bounds, 64.0);
        for (i, r) in regions.iter().enumerate() {
            let item = u32::try_from(i).map_err(|_| MapError::TooMany {
                what: "Regions",
                count: i,
                max: MAX_REGIONS,
            })?;
            grid.insert(&r.polygon.bbox(), item);
        }
        Ok(Self {
            regions,
            by_id,
            groups,
            bounds,
            grid,
            cell_seed: seed,
        })
    }

    /// The Region containing `p` (half-open boundary rule), or `None` outside every Region.
    pub fn region_at(&self, p: Vec2) -> Option<&Region> {
        if !p.is_valid() {
            return None;
        }
        self.grid
            .at(p)
            .iter()
            .filter_map(|&i| self.regions.get(i as usize))
            .find(|r| r.polygon.contains(p))
    }

    /// A Region by id.
    pub fn region(&self, id: RegionId) -> Option<&Region> {
        self.by_id.get(&id).and_then(|&i| self.regions.get(i))
    }

    /// All Regions, in declaration order.
    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    /// A group by id.
    pub fn group(&self, id: LayerGroupId) -> Option<&LayerGroup> {
        self.groups.get(&id)
    }

    /// All groups, ascending by id.
    pub fn groups(&self) -> impl Iterator<Item = &LayerGroup> {
        self.groups.values()
    }

    /// The County label of the Region containing `p`.
    pub fn county_at(&self, p: Vec2) -> Option<&str> {
        self.region_at(p).map(|r| r.county.as_str())
    }

    /// The bounding box of every Region.
    pub fn bounds(&self) -> Aabb {
        self.bounds
    }

    /// The static Cell seed.
    pub fn cell_seed(&self) -> CellSeedData {
        self.cell_seed
    }

    /// Regions whose bounding boxes intersect `b` (deduplicated, ascending index).
    pub fn regions_near(&self, b: &Aabb) -> Vec<&Region> {
        let mut idx = Vec::new();
        self.grid.for_each_in(b, |i| idx.push(i));
        idx.sort_unstable();
        idx.dedup();
        idx.into_iter()
            .filter_map(|i| self.regions.get(i as usize))
            .filter(|r| r.polygon.bbox().intersects(b))
            .collect()
    }

    /// G7: at least two groups, at least one with several Regions (mockworld rule).
    pub fn check_g7(&self) -> Result<(), MapError> {
        if self.groups.len() >= 2 && self.groups.values().any(|g| g.regions.len() >= 2) {
            Ok(())
        } else {
            Err(MapError::G7)
        }
    }

    /// Samples `area` on a `step`-metre lattice and reports points in no Region or in several (R1 coverage half).
    ///
    /// Costs `(area / step)²` point lookups; the CI validator picks the step. At most 2^24 samples are taken.
    pub fn check_coverage(&self, area: Aabb, step: f64) -> CoverageReport {
        let mut rep = CoverageReport::default();
        if !(step.is_finite() && step > 0.0) {
            return rep;
        }
        let nx = (area.width() / step).floor();
        let ny = (area.height() / step).floor();
        if !(nx.is_finite() && ny.is_finite()) || nx * ny > 16_777_216.0 {
            return rep;
        }
        let (nx, ny) = (nx as u64, ny as u64);
        for iy in 0..=ny {
            for ix in 0..=nx {
                let p = Vec2::new(area.min.x + ix as f64 * step, area.min.y + iy as f64 * step);
                rep.samples = rep.samples.saturating_add(1);
                let count = self
                    .grid
                    .at(p)
                    .iter()
                    .filter_map(|&i| self.regions.get(i as usize))
                    .filter(|r| r.polygon.contains(p))
                    .count();
                if count == 0 && rep.uncovered.len() < COVERAGE_EXAMPLES {
                    rep.uncovered.push(p);
                } else if count > 1 && rep.multiply_covered.len() < COVERAGE_EXAMPLES {
                    rep.multiply_covered.push(p);
                }
            }
        }
        rep
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn rect(id: u16, county: &str, x0: f64, y0: f64, x1: f64, y1: f64) -> RegionData {
        RegionData {
            id,
            name: format!("r{id}"),
            county: county.to_owned(),
            polygon: vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1]],
            cell_edge_m: None,
        }
    }

    /// A 3×1 strip of 1 km Regions: 1 and 2 form a group, 3 is implicit.
    pub(crate) fn sample() -> WorldData {
        WorldData {
            regions: vec![
                rect(1, "North", 0.0, 0.0, 1000.0, 1000.0),
                rect(2, "North", 1000.0, 0.0, 2000.0, 1000.0),
                rect(3, "South", 2000.0, 0.0, 3000.0, 1000.0),
            ],
            layer_groups: vec![LayerGroupData {
                id: 7,
                name: "metro".into(),
                regions: vec![1, 2],
                l_max: 4,
                preset: None,
                approach_strip_m: None,
            }],
            cells: CellSeedData {
                cell_edge_m: 256.0,
                min_edge_m: 64.0,
            },
        }
    }

    #[test]
    fn builds_and_looks_up() {
        let m = WorldMap::build(&sample()).unwrap();
        assert_eq!(
            m.region_at(Vec2::new(500.0, 500.0)).unwrap().id,
            RegionId::new(1)
        );
        assert_eq!(
            m.region_at(Vec2::new(1000.0, 500.0)).unwrap().id,
            RegionId::new(2)
        );
        assert_eq!(
            m.region_at(Vec2::new(2999.0, 999.0)).unwrap().id,
            RegionId::new(3)
        );
        assert!(m.region_at(Vec2::new(-1.0, 500.0)).is_none());
        assert!(m.region_at(Vec2::new(f64::NAN, 1.0)).is_none());
        assert_eq!(m.county_at(Vec2::new(2500.0, 10.0)), Some("South"));
        let g = m.group(LayerGroupId::new(7)).unwrap();
        assert_eq!(g.regions, vec![RegionId::new(1), RegionId::new(2)]);
        // Region 3 gets the smallest free id (0).
        let implicit = m.group(LayerGroupId::new(0)).unwrap();
        assert!(implicit.implicit);
        assert_eq!(
            m.region(RegionId::new(3)).unwrap().group,
            LayerGroupId::new(0)
        );
        m.check_g7().unwrap();
        let cov = m.check_coverage(m.bounds(), 50.0);
        assert!(cov.multiply_covered.is_empty());
        // The far right and top edges are outside every half-open Region.
        assert!(cov.uncovered.iter().all(|p| p.x >= 3000.0 || p.y >= 1000.0));
    }

    #[test]
    fn rejects_bad_data() {
        let mut d = sample();
        d.regions.push(rect(4, "X", 500.0, 500.0, 1500.0, 1500.0));
        assert!(matches!(WorldMap::build(&d), Err(MapError::Overlap(_, _))));

        let mut d = sample();
        d.regions.push(rect(1, "X", 5000.0, 0.0, 6000.0, 1000.0));
        assert_eq!(WorldMap::build(&d), Err(MapError::DuplicateRegion(1)));

        let mut d = sample();
        d.layer_groups.push(LayerGroupData {
            id: 8,
            name: "dup".into(),
            regions: vec![2],
            l_max: 1,
            preset: None,
            approach_strip_m: None,
        });
        assert!(matches!(
            WorldMap::build(&d),
            Err(MapError::RegionInTwoGroups { .. })
        ));

        let mut d = sample();
        d.layer_groups[0].regions = vec![1, 3];
        d.regions[2] = rect(3, "South", 5000.0, 0.0, 6000.0, 1000.0);
        assert_eq!(WorldMap::build(&d), Err(MapError::Disconnected(7)));

        let mut d = sample();
        d.layer_groups[0].l_max = 0;
        assert!(matches!(WorldMap::build(&d), Err(MapError::BadLMax { .. })));

        let mut d = sample();
        d.layer_groups[0].regions.push(99);
        assert!(matches!(
            WorldMap::build(&d),
            Err(MapError::UnknownRegion { .. })
        ));

        let mut d = sample();
        d.regions[0].county = String::new();
        assert!(matches!(
            WorldMap::build(&d),
            Err(MapError::BadLabel { .. })
        ));

        assert_eq!(WorldMap::build(&WorldData::default()), Err(MapError::Empty));

        let single = WorldData {
            regions: vec![rect(1, "A", 0.0, 0.0, 10.0, 10.0)],
            ..WorldData::default()
        };
        assert_eq!(
            WorldMap::build(&single).unwrap().check_g7(),
            Err(MapError::G7)
        );
    }
}
