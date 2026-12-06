// SPDX-License-Identifier: MIT OR Apache-2.0
//! The world map of a cluster of one and the framework's default avatar placement.
//!
//! Every process builds the same static partition map from the same [`MapSpec`] (deterministic Cell ids), so the
//! cell manager, the cell workers and the edge agree on Cells and on the workers' kinematic quantisation without a
//! message. The map is framework data, not game data: a square of regions split into static k-d Cells (ADR-0003
//! §D3). Real worlds supply their own region polygons (`TODO(M2)`: map data from the resource system).
//!
//! **Default placement** `[INVENTED]` (until scripts exist, M2 `player.spawn`): a bound session's avatar is spawned
//! next to one of the configured spawn points, chosen by a hash of the SessionId, with a small deterministic offset.
//! The defaults put the points on Cell corners so moving clients cross Cell borders (and workers) early.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use vn_cell_worker::WorkerConfig;
use vn_spatial::{CellSeedData, PartitionMap, RegionData, SequentialIds, WorldData, WorldMap};
use vn_types::{CellId, SessionId, SpaceId, Vec3};

/// Map and placement settings (`world.toml` `[map]`). Every default is `[INVENTED]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MapSpec {
    /// Half the side of the square world, centred on the origin (m). At most 10,000 m: the gateway's default
    /// wire quantisation covers ±10,485 m.
    pub half_extent_m: f64,
    /// Static Cell edge (m).
    pub cell_edge_m: f64,
    /// Regions per side (each a square of the world; region ids from 1).
    pub regions_per_side: u16,
    /// Avatar spawn points `[x, y, z]` (m).
    pub spawn_points: Vec<[f32; 3]>,
    /// Largest horizontal offset from the spawn point (m).
    pub spawn_jitter_m: f32,
    /// Archetype of avatars (`kind << 24 | model`, the client core's reading of `Spawn.archetype`, `[INVENTED]`).
    pub avatar_archetype: u32,
}

impl Default for MapSpec {
    fn default() -> Self {
        Self {
            half_extent_m: 8192.0,
            cell_edge_m: 2048.0,
            regions_per_side: 2,
            // Corners of 2,048 m Cells around the origin: each shared by four Cells.
            spawn_points: vec![
                [0.0, 0.0, 0.0],
                [2048.0, 0.0, 0.0],
                [0.0, 2048.0, 0.0],
                [-2048.0, 0.0, 0.0],
                [0.0, -2048.0, 0.0],
            ],
            spawn_jitter_m: 24.0,
            // kind 1 (ped) in the top byte, model 1 (vn_client_core::msgs::make_archetype(1, 1)).
            avatar_archetype: (1 << 24) | 1,
        }
    }
}

/// The map could not be built.
#[derive(Debug, thiserror::Error)]
pub enum WorldError {
    /// Invalid settings.
    #[error("map settings: {0}")]
    Spec(&'static str),
    /// The region data was refused.
    #[error("world map: {0}")]
    Map(#[from] vn_spatial::MapError),
    /// The partition could not be built.
    #[error("partition: {0}")]
    Partition(#[from] vn_spatial::PartitionError),
    /// The quantisation range does not cover the map.
    #[error("quantisation: {0:?}")]
    Quant(vn_repl::schema::QuantError),
}

/// The built world: map, worker configuration (shared quantisation) and placement.
#[derive(Debug, Clone)]
pub struct World {
    spec: MapSpec,
    map: PartitionMap,
    worker: WorkerConfig,
}

impl MapSpec {
    fn validate(&self) -> Result<(), WorldError> {
        if !(self.half_extent_m.is_finite() && (256.0..=10_000.0).contains(&self.half_extent_m)) {
            return Err(WorldError::Spec("half_extent_m must be in [256, 10000]"));
        }
        if !(self.cell_edge_m.is_finite()
            && self.cell_edge_m >= 128.0
            && self.cell_edge_m <= self.half_extent_m * 2.0)
        {
            return Err(WorldError::Spec(
                "cell_edge_m must be ≥128 and at most the world side",
            ));
        }
        if self.regions_per_side == 0 || self.regions_per_side > 16 {
            return Err(WorldError::Spec("regions_per_side must be in [1, 16]"));
        }
        if self.spawn_points.is_empty() || self.spawn_points.len() > 1024 {
            return Err(WorldError::Spec("1 to 1024 spawn points"));
        }
        let lim = self.half_extent_m as f32;
        for p in &self.spawn_points {
            if !p.iter().all(|v| v.is_finite()) || p[0].abs() >= lim || p[1].abs() >= lim {
                return Err(WorldError::Spec("spawn points must lie inside the world"));
            }
        }
        if !(self.spawn_jitter_m.is_finite() && (0.0..=256.0).contains(&self.spawn_jitter_m)) {
            return Err(WorldError::Spec("spawn_jitter_m must be in [0, 256]"));
        }
        Ok(())
    }

    /// The region data of the map.
    pub fn world_data(&self) -> WorldData {
        let n = self.regions_per_side;
        let side = self.half_extent_m * 2.0 / f64::from(n);
        let mut regions = Vec::new();
        for ix in 0..n {
            for iy in 0..n {
                let x0 = -self.half_extent_m + f64::from(ix) * side;
                let y0 = -self.half_extent_m + f64::from(iy) * side;
                regions.push(RegionData {
                    id: ix * n + iy + 1,
                    name: format!("r{ix}_{iy}"),
                    county: format!("c{ix}"),
                    polygon: vec![
                        [x0, y0],
                        [x0 + side, y0],
                        [x0 + side, y0 + side],
                        [x0, y0 + side],
                    ],
                    cell_edge_m: None,
                });
            }
        }
        WorldData {
            regions,
            layer_groups: Vec::new(),
            cells: CellSeedData {
                cell_edge_m: self.cell_edge_m,
                min_edge_m: 64.0,
            },
        }
    }
}

impl World {
    /// Builds the world from `spec`.
    pub fn build(spec: MapSpec) -> Result<Self, WorldError> {
        spec.validate()?;
        let wm = WorldMap::build(&spec.world_data())?;
        let map = PartitionMap::build_static(Arc::new(wm), &mut SequentialIds::default())?;
        let b = map.world().bounds();
        // The workers' quantisation origin sits 1 km outside the map (as the cluster seam tests do).
        #[allow(clippy::cast_possible_truncation)]
        let worker = WorkerConfig::new(b.min.x as f32 - 1000.0, b.min.y as f32 - 1000.0)
            .map_err(WorldError::Quant)?;
        Ok(Self { spec, map, worker })
    }

    /// The settings.
    pub fn spec(&self) -> &MapSpec {
        &self.spec
    }
    /// The partition map.
    pub fn map(&self) -> &PartitionMap {
        &self.map
    }
    /// The worker configuration every cell worker and the edge's stream decoder use.
    pub fn worker_config(&self) -> &WorkerConfig {
        &self.worker
    }
    /// Number of Cells.
    pub fn cell_count(&self) -> usize {
        self.map.cells().count()
    }

    /// Where `session`'s avatar is placed (deterministic per session).
    pub fn placement(&self, session: SessionId) -> Vec3 {
        let h = splitmix(session.get());
        let n = self.spec.spawn_points.len().max(1);
        let i = usize::try_from(h % (n as u64)).unwrap_or(0);
        let p = self
            .spec
            .spawn_points
            .get(i)
            .copied()
            .unwrap_or([0.0, 0.0, 0.0]);
        let h2 = splitmix(h);
        #[allow(clippy::cast_precision_loss)]
        let a = (h2 & 0xFFFF) as f32 / 65_536.0 * core::f32::consts::TAU;
        #[allow(clippy::cast_precision_loss)]
        let r = 3.0
            + ((h2 >> 16) & 0xFFFF) as f32 / 65_536.0 * (self.spec.spawn_jitter_m - 3.0).max(0.0);
        Vec3::new(p[0] + r * a.cos(), p[1] + r * a.sin(), p[2])
    }

    /// The Cell containing `p` in the base Space.
    pub fn cell_at(&self, p: Vec3) -> Option<CellId> {
        self.map.cell_at(
            SpaceId::BASE,
            vn_spatial::Vec2::new(f64::from(p.x), f64::from(p.y)),
        )
    }

    /// The live base-layer Cell containing `p` from `mirror` (honouring dynamic M4 Cell splits and merges by
    /// preferring half-open containment and the highest `CellId` generation), falling back to the static map
    /// before the first `PartitionMapDelta` arrives.
    pub fn live_cell_at(&self, mirror: &vn_bus::MapMirror, p: Vec3) -> Option<CellId> {
        if !p.x.is_finite() || !p.y.is_finite() {
            return None;
        }
        let mut best: Option<(bool, u32, CellId)> = None;
        for (cid, mc) in mirror.cells() {
            // Base layer only (`auth_space >> 32 == 0`).
            if (mc.auth_space.get() >> 32) != 0 {
                continue;
            }
            let lo = mc.bounds.min();
            let hi = mc.bounds.max();
            let half = p.x >= lo.x && p.x < hi.x && p.y >= lo.y && p.y < hi.y;
            let closed = half || (p.x >= lo.x && p.x <= hi.x && p.y >= lo.y && p.y <= hi.y);
            if !closed {
                continue;
            }
            let key = (half, cid.get(), cid);
            if best.is_none_or(|b| (key.0, key.1) > (b.0, b.1)) {
                best = Some(key);
            }
        }
        best.map(|(_, _, id)| id).or_else(|| self.cell_at(p))
    }
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_world_builds_deterministically_with_corner_spawns() {
        let a = World::build(MapSpec::default()).unwrap();
        let b = World::build(MapSpec::default()).unwrap();
        assert_eq!(a.cell_count(), 64);
        let ids_a: Vec<CellId> = a.map().cells().map(|c| c.id).collect();
        let ids_b: Vec<CellId> = b.map().cells().map(|c| c.id).collect();
        assert_eq!(ids_a, ids_b, "every process derives the same Cell ids");
        // Avatars around the origin corner land in four different Cells.
        let mut cells = std::collections::BTreeSet::new();
        for s in 1..4000u64 {
            let p = a.placement(SessionId::new(s).unwrap());
            assert!(p.x.abs() < 8192.0 && p.y.abs() < 8192.0);
            cells.insert(a.cell_at(p).unwrap());
        }
        assert!(
            cells.len() >= 12,
            "placements spread over corner Cells: {}",
            cells.len()
        );
        assert_eq!(
            a.placement(SessionId::new(77).unwrap()),
            b.placement(SessionId::new(77).unwrap())
        );
    }

    #[test]
    fn invalid_specs_are_refused() {
        let bad = [
            MapSpec {
                half_extent_m: 20_000.0,
                ..MapSpec::default()
            },
            MapSpec {
                cell_edge_m: 10.0,
                ..MapSpec::default()
            },
            MapSpec {
                spawn_points: vec![],
                ..MapSpec::default()
            },
            MapSpec {
                spawn_points: vec![[9000.0, 0.0, 0.0]],
                ..MapSpec::default()
            },
            MapSpec {
                spawn_jitter_m: f32::NAN,
                ..MapSpec::default()
            },
        ];
        for s in bad {
            assert!(World::build(s).is_err());
        }
    }
}
