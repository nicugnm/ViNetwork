// SPDX-License-Identifier: MIT OR Apache-2.0
//! B8: per-node tick offset (warn at 5 ms) and drift refusal (>1,000 ppm refuses new leases; contracts §3.3 B8,
//! ADR-0003 §D3), measured from heartbeats against the cell manager's monotonic clock.

mod common;

use std::time::Duration;

use common::*;
use vn_cell_manager::CmError;
use vn_cell_manager::session::Clock as _;
use vn_types::{CellId, Tick};

/// Splits a world-timeline position (µs) into the (tick, phase) a heartbeat carries.
fn position(us: i64) -> (Tick, i32) {
    let d = Duration::from_micros(u64::try_from(us).unwrap());
    let tick = Tick::from_elapsed(d);
    let phase = us - i64::try_from(tick.start_offset().as_micros()).unwrap();
    (tick, i32::try_from(phase).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drifting_nodes_are_refused_leases_until_they_recover() {
    let clock = clock();
    let cm = Engines::new().open(clock.clone()).await;
    let n = cm.enroll_node(worker()).await.unwrap();
    cm.define_cell(cell_def(1)).await.unwrap();
    let mut seq = Seq(0);
    cm.heartbeat(n, seq.next()).unwrap();

    // In sync, then a constant 6 ms offset: warned about, never refused.
    let base = cm.world_us(clock.now());
    let (t, p) = position(base + 6_000);
    let v = cm.observe_clock(n, t, p);
    assert_eq!(v.offset_us, 6_000);
    assert!(v.warn_offset);
    assert!(!cm.is_drifting(n));

    // 10 s later the node is 20 ms further ahead: 2,000 ppm.
    clock.advance(secs(10));
    cm.heartbeat(n, seq.next()).unwrap();
    let (t, p) = position(cm.world_us(clock.now()) + 26_000);
    let v = cm.observe_clock(n, t, p);
    let ppm = v.drift_ppm.unwrap();
    assert!((ppm - 2_000.0).abs() < 5.0, "{ppm}");
    assert!(cm.is_drifting(n));
    assert!(matches!(
        cm.grant_cell(CellId::new(1), n).await,
        Err(CmError::ClockDrift(x)) if x == n
    ));

    // The next window runs at the cm's rate again: the node may hold leases.
    clock.advance(secs(10));
    cm.heartbeat(n, seq.next()).unwrap();
    let (t, p) = position(cm.world_us(clock.now()) + 26_000);
    let v = cm.observe_clock(n, t, p);
    assert!(v.drift_ppm.unwrap().abs() < 5.0);
    assert!(!cm.is_drifting(n));
    cm.grant_cell(CellId::new(1), n).await.unwrap();
}
