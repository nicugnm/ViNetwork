// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot paths of vn-spatial: point → Cell lookup (every owner update), ghost targets (every entity tick) and the
//! interest update (every client frame).
use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use vn_spatial::{
    Candidate, GhostPolicy, InterestDiff, InterestPolicy, InterestSet, PartitionMap, RegionData,
    SequentialIds, Vec2, Viewer, WorldData, WorldMap, ghost_targets,
};
use vn_types::{SpaceId, Tick, Vec3};

fn grid_world(n: u16, edge: f64) -> WorldData {
    let mut regions = Vec::new();
    for i in 0..n {
        for j in 0..n {
            let (x0, y0) = (f64::from(i) * edge, f64::from(j) * edge);
            regions.push(RegionData {
                id: i * n + j + 1,
                name: format!("r{i}_{j}"),
                county: "bench".into(),
                polygon: vec![
                    [x0, y0],
                    [x0 + edge, y0],
                    [x0 + edge, y0 + edge],
                    [x0, y0 + edge],
                ],
                cell_edge_m: None,
            });
        }
    }
    WorldData {
        regions,
        layer_groups: Vec::new(),
        cells: Default::default(),
    }
}

fn bench(c: &mut Criterion) {
    let world = Arc::new(WorldMap::build(&grid_world(8, 2000.0)).unwrap());
    let map = PartitionMap::build_static(world, &mut SequentialIds::default()).unwrap();
    let mut seed = 0x9e37_79b9_u32;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    let points: Vec<Vec2> = (0..1024)
        .map(|_| Vec2::new(f64::from(rnd() % 16_000), f64::from(rnd() % 16_000)))
        .collect();
    c.bench_function("cell_at (64 Regions, 1024 Cells)", |b| {
        let mut i = 0usize;
        b.iter(|| {
            i = (i + 1) % points.len();
            black_box(map.cell_at(SpaceId::BASE, points[i]))
        })
    });
    let gp = GhostPolicy::default();
    c.bench_function("ghost_targets", |b| {
        let mut out = Vec::new();
        let mut i = 0usize;
        b.iter(|| {
            i = (i + 1) % points.len();
            let p = points[i];
            let owner = map.cell_at(SpaceId::BASE, p).unwrap();
            ghost_targets(
                &map,
                SpaceId::BASE,
                owner,
                p,
                gp.ghost_width(20.0),
                &mut out,
            );
            black_box(out.len())
        })
    });
    let cands: Vec<Candidate<u32>> = (0..2000)
        .map(|i| Candidate {
            id: i,
            pos: Vec3::new(
                (rnd() % 900) as f32 - 450.0,
                (rnd() % 900) as f32 - 450.0,
                0.0,
            ),
            v_d: Vec3::new((rnd() % 20) as f32 - 10.0, 0.0, 0.0),
            interacting: i % 97 == 0,
            proxy: false,
        })
        .collect();
    let policy = InterestPolicy::default();
    let viewer = Viewer {
        pos: Vec3::ZERO,
        v_d: Vec3::new(5.0, 0.0, 0.0),
        consistent_since: Some(Tick::ZERO),
        class_k: 128,
    };
    c.bench_function("interest update (2000 candidates, K=128)", |b| {
        let mut set = InterestSet::new();
        let mut diff = InterestDiff::default();
        let mut t = 0u64;
        b.iter(|| {
            t += 1;
            set.update(&policy, &viewer, Tick::new(t), &cands, &mut diff);
            black_box(diff.entered.len())
        })
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
