// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cluster time on the tick path (W3code-1): every tick (and every bus frame a role stamps) reads its
//! [`TickClock`]. A cluster clock reads a shared, correctable timeline behind a mutex; this bench measures what that
//! costs against the fixed mapping it replaced, and what one heartbeat correction costs.

use std::hint::black_box;
use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use vn_cell_worker::driver::{TickClock, host_sample};
use vn_types::Tick;
use vn_types::time::{ClusterClock, Timeline};

fn clocks(c: &mut Criterion) {
    let fixed = TickClock::anchored(Instant::now(), Duration::from_secs(3_600));
    let reference = ClusterClock::new(Timeline::new(Instant::now(), Duration::from_secs(3_600)));
    let epoch = reference.epoch(host_sample()).expect("epoch");
    let derived = TickClock::from_epoch(epoch, host_sample());

    let mut g = c.benchmark_group("tick_clock");
    g.bench_function("fixed_now", |b| b.iter(|| black_box(fixed.now())));
    g.bench_function("cluster_now", |b| b.iter(|| black_box(derived.now())));
    g.bench_function("cluster_start_of", |b| {
        let t = derived.now();
        b.iter(|| black_box(derived.start_of(black_box(Tick::new(t.get() + 30)))))
    });
    g.bench_function("observe_reference_in_sync", |b| {
        b.iter(|| {
            let sent = Instant::now();
            let tick = reference.now();
            black_box(derived.observe_reference(tick, sent, Instant::now()))
        })
    });
    g.bench_function("host_sample", |b| b.iter(|| black_box(host_sample())));
    g.finish();
}

criterion_group!(benches, clocks);
criterion_main!(benches);
