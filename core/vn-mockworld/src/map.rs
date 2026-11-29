// SPDX-License-Identifier: MIT OR Apache-2.0
//! The synthetic map: data model, TOML loader and structural checks.
//!
//! File format: `data/mockworld/regions.toml` (ADR-0003 rev 4 §D1 names `[[region]]`, `[[layer_group]]`,
//! `[[chokepoint]]`, `[[venue]]`; this crate adds `[[county]]`, `[[water]]`, `[[road]]`, `[[corridor]]` and
//! `[[spawn]]`). Loading performs *structural* checks (ids unique and in range, references resolve, polygons
//! simple, coordinates finite and inside the world); the *policy* rules (R1 tiling, G4, G7, V9, R3 ...) live in
//! [`crate::validate`] so a CI run can report all of them at once.
//!
//! Map files are operator data, not network input, but loading still never panics: every failure is a
//! [`MapError`], file size and element counts are bounded.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path as FsPath;

use serde::Deserialize;
use vn_types::{LayerGroupId, RegionId};

use crate::geom::{Aabb, GeomError, P2, Polygon, Segment, V3};

/// The built-in mock world, embedded at compile time from `data/mockworld/regions.toml`.
pub const BUILTIN_MAP_TOML: &str = include_str!("../../../data/mockworld/regions.toml");

/// Largest map file [`MockMap::load`] reads (bytes) [INVENTED].
pub const MAX_MAP_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Largest element count per table (regions, roads, ...) [INVENTED].
pub const MAX_ELEMENTS: usize = 16_384;
/// Region ids and declared group ids must be below this; implicit groups (G1) use `IMPLICIT_GROUP_BASE | region`.
pub const IMPLICIT_GROUP_BASE: u16 = 0x8000;

/// Why a map failed to load.
#[derive(Debug, thiserror::Error)]
pub enum MapError {
    /// Reading the file failed.
    #[error("cannot read map file: {0}")]
    Io(#[from] std::io::Error),
    /// The file is larger than [`MAX_MAP_FILE_BYTES`].
    #[error("map file is {0} bytes, larger than the limit {MAX_MAP_FILE_BYTES}")]
    TooLarge(u64),
    /// TOML syntax or schema error.
    #[error("map TOML error: {0}")]
    Toml(String),
    /// A structural rule failed.
    #[error("map structure: {0}")]
    Invalid(String),
}

fn invalid(msg: impl Into<String>) -> MapError {
    MapError::Invalid(msg.into())
}

// ---------------------------------------------------------------------------------------------------------------
// Raw (file) schema
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMap {
    world: RawWorld,
    #[serde(default)]
    county: Vec<RawCounty>,
    #[serde(default)]
    region: Vec<RawRegion>,
    #[serde(default)]
    layer_group: Vec<RawGroup>,
    #[serde(default)]
    chokepoint: Vec<RawChokepoint>,
    #[serde(default)]
    water: Vec<RawWater>,
    #[serde(default)]
    road: Vec<RawRoad>,
    #[serde(default)]
    corridor: Vec<RawCorridor>,
    #[serde(default)]
    spawn: Vec<RawSpawn>,
    #[serde(default)]
    venue: Vec<RawVenue>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWorld {
    name: String,
    schema: u32,
    synthetic: bool,
    min: [f64; 2],
    max: [f64; 2],
    #[serde(default)]
    ground_z: f64,
    ceiling_z: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCounty {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRegion {
    id: u16,
    name: String,
    county: String,
    density: Density,
    #[serde(default)]
    expected_peak_share: Option<f64>,
    polygon: Vec<[f64; 2]>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroup {
    id: u16,
    name: String,
    regions: Vec<u16>,
    l_max: u8,
    preset: String,
    approach_strip_m: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChokepoint {
    id: String,
    kind: ChokepointKind,
    a: [f64; 2],
    b: [f64; 2],
    length_m: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWater {
    id: String,
    polygon: Vec<[f64; 2]>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoad {
    id: String,
    class: RoadClass,
    speed_mps: f64,
    #[serde(default)]
    closed: bool,
    points: Vec<[f64; 2]>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCorridor {
    id: String,
    kind: CorridorKind,
    speed_mps: f64,
    #[serde(default)]
    altitude_m: f64,
    #[serde(default)]
    closed: bool,
    points: Vec<[f64; 2]>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSpawn {
    id: String,
    kind: SpawnKind,
    pos: [f64; 3],
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVenue {
    id: String,
    pos: [f64; 2],
    radius_m: f64,
}

// ---------------------------------------------------------------------------------------------------------------
// Validated model
// ---------------------------------------------------------------------------------------------------------------

/// World-level metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct WorldInfo {
    /// Map name.
    pub name: String,
    /// File schema version (this loader reads 1).
    pub schema: u32,
    /// Must be `true`: the repo ships only synthetic data (contracts R5).
    pub synthetic: bool,
    /// Playable horizontal extent.
    pub bounds: Aabb,
    /// Ground height (the mock world is flat).
    pub ground_z: f64,
    /// Highest playable altitude.
    pub ceiling_z: f64,
}

/// A County: a label on Regions, not a runtime unit (contracts §2.1).
#[derive(Debug, Clone, PartialEq)]
pub struct County {
    /// Stable id.
    pub id: String,
    /// Display name.
    pub name: String,
}

/// Coarse density class of a Region (drives nothing in the framework; used by scenarios and docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Density {
    /// Dense district (metro).
    Dense,
    /// Urban.
    Urban,
    /// Suburban.
    Suburban,
    /// Rural or wild land.
    Rural,
    /// Open sea.
    Sea,
}

/// A Region: static polygon in one County; the authority shard (contracts §2.1).
#[derive(Debug, Clone, PartialEq)]
pub struct Region {
    /// Stable id (R1).
    pub id: RegionId,
    /// Display name.
    pub name: String,
    /// County id.
    pub county: String,
    /// Density class.
    pub density: Density,
    /// Planning share of the world's peak population (R3).
    pub expected_peak_share: Option<f64>,
    /// The polygon.
    pub polygon: Polygon,
}

/// A layer group (G1-G7).
#[derive(Debug, Clone, PartialEq)]
pub struct LayerGroup {
    /// Stable id.
    pub id: LayerGroupId,
    /// Name.
    pub name: String,
    /// Member Regions (sorted).
    pub regions: Vec<RegionId>,
    /// Maximum layer count (1 = never layered).
    pub l_max: u8,
    /// Layer-policy preset name (values owned by gameplay-designer data, contracts §2.2).
    pub preset: String,
    /// Approach strip width (G4).
    pub approach_strip_m: f64,
    /// True for a group synthesised for an undeclared Region (G1).
    pub implicit: bool,
}

/// Chokepoint kind (G4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChokepointKind {
    /// Bridge.
    Bridge,
    /// Causeway.
    Causeway,
    /// Tunnel.
    Tunnel,
    /// Fence or wall with gates.
    Fence,
    /// Water.
    Water,
    /// Authored low-density land.
    Sparse,
}

/// A chokepoint segment lying on a group edge.
#[derive(Debug, Clone, PartialEq)]
pub struct Chokepoint {
    /// Id.
    pub id: String,
    /// Kind.
    pub kind: ChokepointKind,
    /// The part of the group edge it covers.
    pub segment: Segment,
    /// Physical length (bridge span, tunnel bore, channel width).
    pub length_m: f64,
}

/// A water polygon (sea, channel).
#[derive(Debug, Clone, PartialEq)]
pub struct Water {
    /// Id.
    pub id: String,
    /// Polygon.
    pub polygon: Polygon,
}

/// Road class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoadClass {
    /// City street (ADR-0003 N1: 20 m/s).
    Street,
    /// Arterial (40 m/s).
    Arterial,
    /// Expressway (70 m/s).
    Expressway,
}

/// A road polyline at ground level.
#[derive(Debug, Clone, PartialEq)]
pub struct Road {
    /// Id.
    pub id: String,
    /// Class.
    pub class: RoadClass,
    /// Design speed.
    pub speed_mps: f64,
    /// The last point joins the first.
    pub closed: bool,
    /// Vertices.
    pub points: Vec<P2>,
}

/// Corridor kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CorridorKind {
    /// Air corridor at `altitude_m`.
    Air,
    /// Pedestrian corridor at ground level.
    Pedestrian,
}

/// An air or pedestrian corridor.
#[derive(Debug, Clone, PartialEq)]
pub struct Corridor {
    /// Id.
    pub id: String,
    /// Kind.
    pub kind: CorridorKind,
    /// Design speed.
    pub speed_mps: f64,
    /// Height above ground (air corridors).
    pub altitude_m: f64,
    /// The last point joins the first.
    pub closed: bool,
    /// Vertices.
    pub points: Vec<P2>,
}

/// Spawn kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpawnKind {
    /// Pedestrian.
    Ped,
    /// Road vehicle.
    Vehicle,
    /// Aircraft.
    Aircraft,
}

/// A spawn point.
#[derive(Debug, Clone, PartialEq)]
pub struct Spawn {
    /// Id.
    pub id: String,
    /// Kind.
    pub kind: SpawnKind,
    /// Position.
    pub pos: V3,
}

/// A venue (crowd gathering point).
#[derive(Debug, Clone, PartialEq)]
pub struct Venue {
    /// Id.
    pub id: String,
    /// Centre.
    pub pos: P2,
    /// Radius.
    pub radius_m: f64,
}

/// A piece of border between Regions of two different layer groups (a copy seam candidate, G4).
#[derive(Debug, Clone, PartialEq)]
pub struct GroupEdge {
    /// Group on one side.
    pub group_a: LayerGroupId,
    /// Group on the other side.
    pub group_b: LayerGroupId,
    /// Region on side a.
    pub region_a: RegionId,
    /// Region on side b.
    pub region_b: RegionId,
    /// The shared border segment.
    pub segment: Segment,
}

/// A loaded, structurally valid map.
#[derive(Debug, Clone, PartialEq)]
pub struct MockMap {
    /// World metadata.
    pub world: WorldInfo,
    /// Counties.
    pub counties: Vec<County>,
    /// Regions, sorted by id.
    pub regions: Vec<Region>,
    /// Layer groups, declared first then implicit, sorted by id.
    pub groups: Vec<LayerGroup>,
    /// Chokepoints.
    pub chokepoints: Vec<Chokepoint>,
    /// Water polygons.
    pub water: Vec<Water>,
    /// Roads.
    pub roads: Vec<Road>,
    /// Corridors.
    pub corridors: Vec<Corridor>,
    /// Spawn points.
    pub spawns: Vec<Spawn>,
    /// Venues.
    pub venues: Vec<Venue>,
    region_group: BTreeMap<RegionId, LayerGroupId>,
    group_edges: Vec<GroupEdge>,
}

/// Tolerance for "on the same border" when extracting shared edges (m).
pub const EDGE_EPS_M: f64 = 0.5;

fn p2(a: [f64; 2]) -> P2 {
    P2::new(a[0], a[1])
}

fn points(raw: &[[f64; 2]]) -> Vec<P2> {
    raw.iter().copied().map(p2).collect()
}

fn check_count(what: &str, n: usize) -> Result<(), MapError> {
    if n > MAX_ELEMENTS {
        return Err(invalid(format!(
            "{n} {what} entries exceed the limit {MAX_ELEMENTS}"
        )));
    }
    Ok(())
}

fn polygon(what: &str, raw: &[[f64; 2]]) -> Result<Polygon, MapError> {
    Polygon::new(points(raw)).map_err(|e: GeomError| invalid(format!("{what}: {e}")))
}

fn unique<'a>(what: &str, ids: impl Iterator<Item = &'a str>) -> Result<(), MapError> {
    let mut seen = BTreeSet::new();
    for id in ids {
        if id.is_empty() || id.len() > 128 {
            return Err(invalid(format!("{what} id {id:?} must be 1..=128 bytes")));
        }
        if !seen.insert(id) {
            return Err(invalid(format!("duplicate {what} id {id:?}")));
        }
    }
    Ok(())
}

fn finite_positive(what: &str, v: f64) -> Result<(), MapError> {
    if v.is_finite() && v > 0.0 {
        Ok(())
    } else {
        Err(invalid(format!("{what} must be finite and > 0, got {v}")))
    }
}

impl MockMap {
    /// Parses and structurally checks a map from TOML text.
    pub fn parse(text: &str) -> Result<Self, MapError> {
        let len = u64::try_from(text.len()).unwrap_or(u64::MAX);
        if len > MAX_MAP_FILE_BYTES {
            return Err(MapError::TooLarge(len));
        }
        let raw: RawMap = toml::from_str(text).map_err(|e| MapError::Toml(e.to_string()))?;
        Self::from_raw(raw)
    }

    /// Reads and parses a map file (bounded size).
    pub fn load(path: &FsPath) -> Result<Self, MapError> {
        let meta = std::fs::metadata(path)?;
        if meta.len() > MAX_MAP_FILE_BYTES {
            return Err(MapError::TooLarge(meta.len()));
        }
        let text = std::fs::read_to_string(path)?;
        Self::parse(&text)
    }

    /// The built-in synthetic mock world.
    pub fn builtin() -> Result<Self, MapError> {
        Self::parse(BUILTIN_MAP_TOML)
    }

    fn from_raw(raw: RawMap) -> Result<Self, MapError> {
        let w = &raw.world;
        if w.schema != 1 {
            return Err(invalid(format!("unsupported schema {}", w.schema)));
        }
        if !w.synthetic {
            return Err(invalid(
                "world.synthetic must be true: the repo ships only synthetic map data (contracts R5)",
            ));
        }
        let (min, max) = (p2(w.min), p2(w.max));
        if !(min.is_finite() && max.is_finite() && max.x > min.x && max.y > min.y) {
            return Err(invalid("world bounds must be finite with max > min"));
        }
        if !(w.ground_z.is_finite() && w.ceiling_z.is_finite() && w.ceiling_z > w.ground_z) {
            return Err(invalid("world ceiling_z must be finite and above ground_z"));
        }
        let bounds = Aabb { min, max };
        let world = WorldInfo {
            name: w.name.clone(),
            schema: w.schema,
            synthetic: w.synthetic,
            bounds,
            ground_z: w.ground_z,
            ceiling_z: w.ceiling_z,
        };
        let in_world = |what: &str, p: P2| -> Result<(), MapError> {
            if bounds.contains(p, EDGE_EPS_M) {
                Ok(())
            } else {
                Err(invalid(format!(
                    "{what}: point ({}, {}) outside the world",
                    p.x, p.y
                )))
            }
        };

        for (what, n) in [
            ("county", raw.county.len()),
            ("region", raw.region.len()),
            ("layer_group", raw.layer_group.len()),
            ("chokepoint", raw.chokepoint.len()),
            ("water", raw.water.len()),
            ("road", raw.road.len()),
            ("corridor", raw.corridor.len()),
            ("spawn", raw.spawn.len()),
            ("venue", raw.venue.len()),
        ] {
            check_count(what, n)?;
        }

        // Counties.
        unique("county", raw.county.iter().map(|c| c.id.as_str()))?;
        let counties: Vec<County> = raw
            .county
            .iter()
            .map(|c| County {
                id: c.id.clone(),
                name: c.name.clone(),
            })
            .collect();
        let county_ids: BTreeSet<&str> = counties.iter().map(|c| c.id.as_str()).collect();

        // Regions.
        if raw.region.is_empty() {
            return Err(invalid("a map needs at least one region"));
        }
        let mut regions = Vec::with_capacity(raw.region.len());
        let mut region_ids = BTreeSet::new();
        for r in &raw.region {
            if r.id >= IMPLICIT_GROUP_BASE {
                return Err(invalid(format!(
                    "region id {} must be below {IMPLICIT_GROUP_BASE:#x}",
                    r.id
                )));
            }
            if !region_ids.insert(r.id) {
                return Err(invalid(format!("duplicate region id {}", r.id)));
            }
            if !county_ids.contains(r.county.as_str()) {
                return Err(invalid(format!(
                    "region {} names unknown county {:?}",
                    r.id, r.county
                )));
            }
            if let Some(s) = r.expected_peak_share
                && !(s.is_finite() && (0.0..=1.0).contains(&s))
            {
                return Err(invalid(format!(
                    "region {} expected_peak_share must be in [0, 1]",
                    r.id
                )));
            }
            let poly = polygon(&format!("region {}", r.id), &r.polygon)?;
            for p in poly.points() {
                in_world(&format!("region {}", r.id), *p)?;
            }
            regions.push(Region {
                id: RegionId::new(r.id),
                name: r.name.clone(),
                county: r.county.clone(),
                density: r.density,
                expected_peak_share: r.expected_peak_share,
                polygon: poly,
            });
        }
        regions.sort_by_key(|r| r.id);

        // Layer groups (declared, then implicit per G1).
        let mut groups = Vec::new();
        let mut region_group = BTreeMap::new();
        let mut group_ids = BTreeSet::new();
        for g in &raw.layer_group {
            if g.id >= IMPLICIT_GROUP_BASE {
                return Err(invalid(format!(
                    "layer_group id {} must be below {IMPLICIT_GROUP_BASE:#x}",
                    g.id
                )));
            }
            if !group_ids.insert(g.id) {
                return Err(invalid(format!("duplicate layer_group id {}", g.id)));
            }
            if g.regions.is_empty() {
                return Err(invalid(format!("layer_group {} has no regions", g.id)));
            }
            if g.l_max == 0 {
                return Err(invalid(format!("layer_group {} l_max must be >= 1", g.id)));
            }
            finite_positive(
                &format!("layer_group {} approach_strip_m", g.id),
                g.approach_strip_m,
            )?;
            let mut members = Vec::with_capacity(g.regions.len());
            for &rid in &g.regions {
                if !region_ids.contains(&rid) {
                    return Err(invalid(format!(
                        "layer_group {} names unknown region {rid}",
                        g.id
                    )));
                }
                // G1: every Region is in exactly one group.
                if region_group
                    .insert(RegionId::new(rid), LayerGroupId::new(g.id))
                    .is_some()
                {
                    return Err(invalid(format!(
                        "region {rid} is in more than one layer_group (G1)"
                    )));
                }
                members.push(RegionId::new(rid));
            }
            members.sort();
            groups.push(LayerGroup {
                id: LayerGroupId::new(g.id),
                name: g.name.clone(),
                regions: members,
                l_max: g.l_max,
                preset: g.preset.clone(),
                approach_strip_m: g.approach_strip_m,
                implicit: false,
            });
        }
        for r in &regions {
            if let std::collections::btree_map::Entry::Vacant(slot) = region_group.entry(r.id) {
                let gid = LayerGroupId::new(IMPLICIT_GROUP_BASE | r.id.get());
                slot.insert(gid);
                groups.push(LayerGroup {
                    id: gid,
                    name: format!("region-{}", r.id),
                    regions: vec![r.id],
                    l_max: 1,
                    preset: "default".to_owned(),
                    approach_strip_m: 250.0,
                    implicit: true,
                });
            }
        }
        groups.sort_by_key(|g| g.id);

        // Chokepoints.
        unique("chokepoint", raw.chokepoint.iter().map(|c| c.id.as_str()))?;
        let mut chokepoints = Vec::with_capacity(raw.chokepoint.len());
        for c in &raw.chokepoint {
            let seg = Segment::new(p2(c.a), p2(c.b));
            in_world(&format!("chokepoint {}", c.id), seg.a)?;
            in_world(&format!("chokepoint {}", c.id), seg.b)?;
            if seg.length() <= EDGE_EPS_M {
                return Err(invalid(format!("chokepoint {} has zero length", c.id)));
            }
            finite_positive(&format!("chokepoint {} length_m", c.id), c.length_m)?;
            chokepoints.push(Chokepoint {
                id: c.id.clone(),
                kind: c.kind,
                segment: seg,
                length_m: c.length_m,
            });
        }

        // Water.
        unique("water", raw.water.iter().map(|c| c.id.as_str()))?;
        let mut water = Vec::with_capacity(raw.water.len());
        for wtr in &raw.water {
            let poly = polygon(&format!("water {}", wtr.id), &wtr.polygon)?;
            water.push(Water {
                id: wtr.id.clone(),
                polygon: poly,
            });
        }

        // Roads and corridors.
        let check_line = |what: &str, pts: &[P2], closed: bool| -> Result<(), MapError> {
            let need = if closed { 3 } else { 2 };
            if pts.len() < need || pts.len() > crate::geom::MAX_POLYGON_VERTICES {
                return Err(invalid(format!(
                    "{what}: needs {need}..={} points",
                    crate::geom::MAX_POLYGON_VERTICES
                )));
            }
            for p in pts {
                if !p.is_finite() {
                    return Err(invalid(format!("{what}: non-finite point")));
                }
                in_world(what, *p)?;
            }
            for pair in pts.windows(2) {
                if let [a, b] = pair
                    && a.dist(*b) < 1.0
                {
                    return Err(invalid(format!(
                        "{what}: consecutive points closer than 1 m"
                    )));
                }
            }
            Ok(())
        };
        unique("road", raw.road.iter().map(|c| c.id.as_str()))?;
        let mut roads = Vec::with_capacity(raw.road.len());
        for r in &raw.road {
            let pts = points(&r.points);
            check_line(&format!("road {}", r.id), &pts, r.closed)?;
            finite_positive(&format!("road {} speed_mps", r.id), r.speed_mps)?;
            roads.push(Road {
                id: r.id.clone(),
                class: r.class,
                speed_mps: r.speed_mps,
                closed: r.closed,
                points: pts,
            });
        }
        unique("corridor", raw.corridor.iter().map(|c| c.id.as_str()))?;
        let mut corridors = Vec::with_capacity(raw.corridor.len());
        for c in &raw.corridor {
            let pts = points(&c.points);
            check_line(&format!("corridor {}", c.id), &pts, c.closed)?;
            finite_positive(&format!("corridor {} speed_mps", c.id), c.speed_mps)?;
            let alt_ok = match c.kind {
                CorridorKind::Air => {
                    c.altitude_m.is_finite()
                        && c.altitude_m > 0.0
                        && world.ground_z + c.altitude_m <= world.ceiling_z
                }
                CorridorKind::Pedestrian => c.altitude_m == 0.0,
            };
            if !alt_ok {
                return Err(invalid(format!(
                    "corridor {}: altitude_m must be in (0, ceiling] for air and 0 for pedestrian",
                    c.id
                )));
            }
            corridors.push(Corridor {
                id: c.id.clone(),
                kind: c.kind,
                speed_mps: c.speed_mps,
                altitude_m: c.altitude_m,
                closed: c.closed,
                points: pts,
            });
        }

        // Spawns and venues.
        unique("spawn", raw.spawn.iter().map(|c| c.id.as_str()))?;
        let mut spawns = Vec::with_capacity(raw.spawn.len());
        for s in &raw.spawn {
            let pos = V3::new(s.pos[0], s.pos[1], s.pos[2]);
            if !(pos.x.is_finite() && pos.y.is_finite() && pos.z.is_finite()) {
                return Err(invalid(format!("spawn {}: non-finite position", s.id)));
            }
            in_world(&format!("spawn {}", s.id), pos.xy())?;
            spawns.push(Spawn {
                id: s.id.clone(),
                kind: s.kind,
                pos,
            });
        }
        unique("venue", raw.venue.iter().map(|c| c.id.as_str()))?;
        let mut venues = Vec::with_capacity(raw.venue.len());
        for v in &raw.venue {
            let pos = p2(v.pos);
            in_world(&format!("venue {}", v.id), pos)?;
            finite_positive(&format!("venue {} radius_m", v.id), v.radius_m)?;
            venues.push(Venue {
                id: v.id.clone(),
                pos,
                radius_m: v.radius_m,
            });
        }

        let mut map = MockMap {
            world,
            counties,
            regions,
            groups,
            chokepoints,
            water,
            roads,
            corridors,
            spawns,
            venues,
            region_group,
            group_edges: Vec::new(),
        };
        map.group_edges = map.compute_group_edges();
        Ok(map)
    }

    fn compute_group_edges(&self) -> Vec<GroupEdge> {
        let mut out = Vec::new();
        for (i, ra) in self.regions.iter().enumerate() {
            for rb in self.regions.iter().skip(i + 1) {
                let (Some(ga), Some(gb)) = (self.group_of(ra.id), self.group_of(rb.id)) else {
                    continue;
                };
                if ga == gb {
                    continue;
                }
                for ea in ra.polygon.edges() {
                    for eb in rb.polygon.edges() {
                        if let Some(seg) = ea.collinear_overlap(&eb, EDGE_EPS_M) {
                            out.push(GroupEdge {
                                group_a: ga,
                                group_b: gb,
                                region_a: ra.id,
                                region_b: rb.id,
                                segment: seg,
                            });
                        }
                    }
                }
            }
        }
        out
    }

    /// The Region containing `p` (aircraft and boats belong to the Region below, ADR-0003 §D1).
    #[must_use]
    pub fn region_at(&self, p: P2) -> Option<&Region> {
        self.regions.iter().find(|r| r.polygon.contains(p))
    }

    /// A Region by id.
    #[must_use]
    pub fn region(&self, id: RegionId) -> Option<&Region> {
        self.regions
            .binary_search_by_key(&id, |r| r.id)
            .ok()
            .and_then(|i| self.regions.get(i))
    }

    /// The group a Region belongs to.
    #[must_use]
    pub fn group_of(&self, region: RegionId) -> Option<LayerGroupId> {
        self.region_group.get(&region).copied()
    }

    /// A group by id.
    #[must_use]
    pub fn group(&self, id: LayerGroupId) -> Option<&LayerGroup> {
        self.groups
            .binary_search_by_key(&id, |g| g.id)
            .ok()
            .and_then(|i| self.groups.get(i))
    }

    /// All borders between Regions of different groups.
    #[must_use]
    pub fn group_edges(&self) -> &[GroupEdge] {
        &self.group_edges
    }

    /// True if `p` is in a water polygon.
    #[must_use]
    pub fn is_water(&self, p: P2) -> bool {
        self.water.iter().any(|w| w.polygon.contains(p))
    }

    /// True if a ped can stand at `p`: inside the world and not in water.
    #[must_use]
    pub fn is_walkable(&self, p: P2) -> bool {
        self.world.bounds.contains(p, 0.0) && !self.is_water(p)
    }

    /// Distance from `p` to the nearest group edge (`f64::INFINITY` if the map has none).
    #[must_use]
    pub fn distance_to_group_edge(&self, p: P2) -> f64 {
        self.group_edges
            .iter()
            .map(|e| e.segment.distance_to(p))
            .fold(f64::INFINITY, f64::min)
    }

    /// Spawn points of one kind.
    pub fn spawns_of(&self, kind: SpawnKind) -> impl Iterator<Item = &Spawn> {
        self.spawns.iter().filter(move |s| s.kind == kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_loads() {
        let m = MockMap::builtin().unwrap();
        assert_eq!(m.world.name, "mockworld");
        assert!(m.world.synthetic);
        assert!(m.counties.len() >= 3);
        assert!(m.regions.len() >= 8);
        assert_eq!(m.groups.len(), 6);
        assert!(!m.group_edges().is_empty());
        let r = m.region_at(P2::new(150.0, 100.0)).unwrap();
        assert_eq!(r.id, RegionId::new(5));
        assert_eq!(m.group_of(r.id), Some(LayerGroupId::new(1)));
        assert!(m.is_water(P2::new(0.0, 1700.0)));
        assert!(m.is_walkable(P2::new(0.0, 0.0)));
        assert!(!m.is_walkable(P2::new(9000.0, 0.0)));
    }

    #[test]
    fn implicit_groups_for_undeclared_regions() {
        let text = BUILTIN_MAP_TOML.replace(
            "[[layer_group]]\nid = 6\nname = \"east-bay\"\nregions = [14]\nl_max = 1\npreset = \"rural\"\napproach_strip_m = 250.0\n",
            "",
        );
        assert_ne!(text, BUILTIN_MAP_TOML, "fixture edit must apply");
        let m = MockMap::parse(&text).unwrap();
        let g = m.group_of(RegionId::new(14)).unwrap();
        assert_eq!(g, LayerGroupId::new(IMPLICIT_GROUP_BASE | 14));
        assert!(m.group(g).unwrap().implicit);
    }

    #[test]
    fn structural_errors_are_errors_not_panics() {
        let cases = [
            ("synthetic = true", "synthetic = false"),
            ("county = \"vesper\"", "county = \"nowhere\""),
            ("regions = [9, 10]", "regions = [9, 10, 1]"),
            ("l_max = 2", "l_max = 0"),
            ("radius_m = 100.0", "radius_m = -1.0"),
            ("schema = 1", "schema = 2"),
            ("[[region]]\nid = 2\n", "[[region]]\nid = 1\n"),
        ];
        for (from, to) in cases {
            let text = BUILTIN_MAP_TOML.replacen(from, to, 1);
            assert_ne!(text, BUILTIN_MAP_TOML, "fixture edit {from:?} must apply");
            assert!(
                matches!(MockMap::parse(&text), Err(MapError::Invalid(_))),
                "{from:?} -> {to:?} must be rejected"
            );
        }
        assert!(matches!(
            MockMap::parse("not toml ["),
            Err(MapError::Toml(_))
        ));
        assert!(matches!(
            MockMap::parse(&BUILTIN_MAP_TOML.replace("[world]", "[world]\nextra = 1")),
            Err(MapError::Toml(_))
        ));
    }
}
