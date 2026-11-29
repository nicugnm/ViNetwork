// SPDX-License-Identifier: MIT OR Apache-2.0
//! Property tests: R1 (one Region per point), R2 (Cells inside their Region), lookup consistency, interest caps.
use std::sync::Arc;

use proptest::prelude::*;
use vn_spatial::{
    Candidate, CellSeedData, InterestDiff, InterestPolicy, InterestSet, LayerGroupData,
    PartitionMap, RegionData, SequentialIds, Vec2, Viewer, WorldData, WorldMap,
};
use vn_types::{SpaceId, Tick, Vec3};

/// A grid world of `nx × ny` Regions with jittered shared vertical borders (non-rectangular polygons).
fn grid_world(nx: u16, ny: u16, edge: f64, jitter: &[f64]) -> WorldData {
    let mut regions = Vec::new();
    let j = |i: usize| jitter.get(i % jitter.len().max(1)).copied().unwrap_or(0.0);
    for ix in 0..nx {
        for iy in 0..ny {
            let x0 = f64::from(ix) * edge;
            let x1 = x0 + edge;
            let y0 = f64::from(iy) * edge;
            let y1 = y0 + edge;
            // Mid-points of the vertical borders move by the same jitter on both sides of a seam.
            let left_mid = if ix == 0 {
                x0
            } else {
                x0 + j(usize::from(ix) * 7 + usize::from(iy))
            };
            let right_mid = if ix + 1 == nx {
                x1
            } else {
                x1 + j(usize::from(ix + 1) * 7 + usize::from(iy))
            };
            let ym = (y0 + y1) * 0.5;
            regions.push(RegionData {
                id: ix * ny + iy + 1,
                name: format!("r{ix}_{iy}"),
                county: if ix < nx / 2 {
                    "West".into()
                } else {
                    "East".into()
                },
                polygon: vec![
                    [x0, y0],
                    [x1, y0],
                    [right_mid, ym],
                    [x1, y1],
                    [x0, y1],
                    [left_mid, ym],
                ],
                cell_edge_m: None,
            });
        }
    }
    WorldData {
        regions,
        layer_groups: vec![LayerGroupData {
            id: 100,
            name: "core".into(),
            regions: vec![1, 2],
            l_max: 2,
            preset: None,
            approach_strip_m: None,
        }],
        cells: CellSeedData {
            cell_edge_m: 200.0,
            min_edge_m: 64.0,
        },
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, rng_seed: proptest::test_runner::RngSeed::Fixed(0x456d9ccf), ..ProptestConfig::default() })]

    #[test]
    fn lookup_is_consistent(
        jitter in proptest::collection::vec(-150.0f64..150.0, 1..8),
        pts in proptest::collection::vec((0.0f64..1600.0, 0.0f64..1200.0), 1..200),
    ) {
        let data = grid_world(4, 3, 400.0, &jitter);
        let world = Arc::new(WorldMap::build(&data).unwrap());
        world.check_g7().unwrap();
        let map = PartitionMap::build_static(world.clone(), &mut SequentialIds::default()).unwrap();
        for (x, y) in pts {
            let p = Vec2::new(x, y);
            let owners: Vec<_> = world.regions().iter().filter(|r| r.polygon.contains(p)).collect();
            prop_assert!(owners.len() <= 1, "R1: {p:?} in {} Regions", owners.len());
            let region = world.region_at(p);
            prop_assert_eq!(region.map(|r| r.id), owners.first().map(|r| r.id));
            match (region, map.cell_at(SpaceId::BASE, p)) {
                (Some(r), Some(c)) => {
                    let cell = map.cell(c).unwrap();
                    prop_assert_eq!(cell.region, r.id, "R2");
                    prop_assert!(cell.bounds.contains_closed(p));
                    prop_assert_eq!(map.distance_to_cell(c, p), Some(0.0));
                }
                (None, None) => {}
                (r, c) => prop_assert!(false, "region {r:?} but cell {c:?}"),
            }
        }
    }

    #[test]
    fn interest_respects_k_and_is_deterministic(
        k in 1u16..200,
        pts in proptest::collection::vec((-600.0f32..600.0, -600.0f32..600.0, -20.0f32..20.0), 0..300),
    ) {
        let policy = InterestPolicy::default();
        let cands: Vec<Candidate<u32>> = pts
            .iter()
            .enumerate()
            .map(|(i, (x, y, v))| Candidate {
                id: i as u32,
                pos: Vec3::new(*x, *y, 0.0),
                v_d: Vec3::new(*v, 0.0, 0.0),
                interacting: i % 11 == 0,
                proxy: false,
            })
            .collect();
        let viewer = Viewer { pos: Vec3::ZERO, v_d: Vec3::ZERO, consistent_since: None, class_k: k };
        let mut a = InterestSet::new();
        let mut b = InterestSet::new();
        let (mut da, mut db) = (InterestDiff::default(), InterestDiff::default());
        a.update(&policy, &viewer, Tick::new(5), &cands, &mut da);
        b.update(&policy, &viewer, Tick::new(5), &cands, &mut db);
        prop_assert_eq!(&da, &db);
        prop_assert!(a.len() <= policy.k_for(k));
        // Everything within the collision envelope fits first when it is within K.
        let envelope: Vec<_> = cands.iter().filter(|c| c.pos.distance_squared(Vec3::ZERO) <= 900.0).collect();
        if envelope.len() <= policy.k_for(k) {
            for c in envelope {
                prop_assert!(a.get(c.id).is_some(), "must-spawn {} missing", c.id);
            }
        }
    }
}
