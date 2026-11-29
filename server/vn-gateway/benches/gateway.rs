// SPDX-License-Identifier: MIT OR Apache-2.0
//! Gateway hot paths (ADR-0003 rev 4 §D12: ≈400 µs CPU per client-second at 5,000 clients per 16 cores).
//!
//! - `interest/select_1000`: one 4 Hz selection for one client over 1,000 candidates (K = 128);
//! - `frame/build_128`: one 20 Hz frame for one client with 128 visible entities at the 32 KB/s budget.

use std::collections::HashSet;
use std::hint::black_box;
use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use vn_gateway::encode::AbsoluteEncoder;
use vn_gateway::frame::{OutQueues, Shares, build_frame};
use vn_gateway::interest::{Candidate, ClientView, InterestConfig, Viewer};
use vn_gateway::mirror::{EntityFlags, Mirror, SpawnIn};
use vn_gateway::partition::{CellInfo, PartitionUpdate, PartitionView};
use vn_gateway::types::Aabb2;
use vn_gateway::wireid::WireIdPermutation;
use vn_types::{
    AuthSpaceId, AuthorityEpoch, CellId, CellLeaseToken, EntityId, LeaseEpoch, NodeId, SpaceId,
    Tick, Vec3, WireTick,
};

fn candidates(n: u64) -> Vec<Candidate> {
    (0..n)
        .map(|i| {
            let r = 5.0 + i as f32 * (600.0 / n as f32);
            let a = i as f32 * 2.399_963;
            Candidate {
                entity: EntityId::new(i + 2).unwrap(),
                space: SpaceId::BASE,
                position: Vec3::new(r * a.cos(), r * a.sin(), 0.0),
                velocity: Vec3::new(1.0, 0.5, 0.0),
                flags: EntityFlags::default(),
            }
        })
        .collect()
}

fn viewer() -> Viewer {
    Viewer {
        entity: None,
        space: SpaceId::BASE,
        position: Vec3::ZERO,
        velocity: Vec3::new(3.0, 0.0, 0.0),
        forward: Some(Vec3::new(1.0, 0.0, 0.0)),
        capsule: true,
        k_class: 128,
        interacting: HashSet::new(),
    }
}

fn benches(c: &mut Criterion) {
    let cfg = InterestConfig {
        spawn_base: 1.0e6,
        spawn_max: 1.0e6,
        ..InterestConfig::default()
    };
    let cands = candidates(1000);
    let v = viewer();
    let t0 = Instant::now();
    // Steady state: the view is already populated, so this measures re-selection (the common case).
    let mut view = ClientView::new();
    let _ = view.update(&v, cands.iter().copied(), &cfg, t0);
    let mut step = 0u64;
    c.bench_function("interest/select_1000", |b| {
        b.iter(|| {
            step += 1;
            let now = t0 + Duration::from_millis(250 * step);
            black_box(view.update(&v, black_box(cands.iter().copied()), &cfg, now))
        })
    });
    c.bench_function("interest/select_1000_cold", |b| {
        b.iter(|| {
            let mut fresh = ClientView::new();
            black_box(fresh.update(&v, black_box(cands.iter().copied()), &cfg, t0))
        })
    });

    // Frame: a mirror with the same 1,000 entities in one big Cell, the view selecting 128.
    let mut p = PartitionView::new();
    p.apply(&PartitionUpdate {
        version: 1,
        upsert: vec![CellInfo {
            cell: CellId::new(1),
            space: SpaceId::BASE,
            auth_space: AuthSpaceId::new(1),
            bounds: Aabb2::new(-1000.0, -1000.0, 1000.0, 1000.0).unwrap(),
            lease_epoch: LeaseEpoch::new(1),
            holder: NodeId::new(1),
        }],
        remove: vec![],
    });
    let tok = CellLeaseToken {
        cell: CellId::new(1),
        lease_epoch: LeaseEpoch::new(1),
    };
    let mut mirror = Mirror::new(10_000);
    for cand in &cands {
        let s = SpawnIn {
            entity: cand.entity,
            epoch: AuthorityEpoch::new(1),
            archetype: 1,
            position: cand.position,
            velocity: cand.velocity,
            heading: 0,
            flags: cand.flags,
            controller: None,
            owner: None,
        };
        let _ = mirror.spawn(&p, tok, Tick::new(1), &s, None, t0);
    }
    let mut fview = ClientView::new();
    let _ = fview.update(&v, cands.iter().copied(), &cfg, t0);
    let mut queues = OutQueues::new(64 * 1024);
    let shares = Shares::default();
    let mut frame_no = 0u64;
    c.bench_function("frame/build_128", |b| {
        b.iter(|| {
            frame_no += 1;
            let now = t0 + Duration::from_millis(50 * frame_no);
            black_box(build_frame(
                &mut fview,
                &mirror,
                &mut queues,
                1638,
                &shares,
                WireTick::new(1),
                &AbsoluteEncoder,
                now,
            ))
        })
    });
    c.bench_function("mirror/near_425m", |b| {
        b.iter(|| black_box(mirror.near(SpaceId::BASE, Vec3::ZERO, 425.0).count()))
    });
    let wire = WireIdPermutation::new([5u8; 32]);
    c.bench_function("wireid/to_wire", |b| {
        b.iter(|| black_box(wire.to_wire(black_box(EntityId::new(123_456_789).unwrap()))))
    });
}

criterion_group!(gateway_benches, benches);
criterion_main!(gateway_benches);
