// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cell-worker hot path: the 30 Hz tick under load (contracts §6 M1 gate: 200 bots at tick p99 < 15 ms).
//!
//! Runs the testkit cluster (in-memory bus, store and cell-manager fakes) with 200 owned, moving entities on 3
//! workers and 64 Cells; measures one cluster step (all workers) with criterion and prints the per-worker tick
//! p50/p99 over a 20 s run. Debug builds are not representative; run with `cargo bench`.
use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use vn_cell_worker::testkit::{Sim, SimConfig, grid_world};

fn cluster(entities: usize) -> Sim {
    Sim::new(SimConfig {
        seed: 42,
        workers: 3,
        world: grid_world(2, 2, 256.0, 64.0),
        entities,
        speed: 8.0,
        turn_every: 300,
        tweak: None,
    })
}

fn bench(c: &mut Criterion) {
    let mut sim = cluster(200);
    sim.run(30 * 2);
    c.bench_function("cluster step (3 workers, 64 Cells, 200 entities)", |b| {
        b.iter(|| {
            sim.step();
            black_box(sim.now)
        })
    });
    let mut sim = cluster(200);
    sim.run(30 * 2);
    sim.tick_ns.clear();
    sim.run(30 * 20);
    println!(
        "worker tick over 20 s, 200 entities: p50 {:.1} µs, p99 {:.1} µs, max {:.1} µs ({} ticks); violations {}",
        sim.tick_percentile_us(50.0),
        sim.tick_percentile_us(99.0),
        sim.tick_percentile_us(100.0),
        sim.tick_ns.len(),
        sim.violations.len()
    );
}

criterion_group!(benches, bench);
criterion_main!(benches);
