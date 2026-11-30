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

    // One heartbeat per second; over the next ~12 s the node gains 2 ms per second: 2,000 ppm. The cm measures
    // drift between minimum-delay bucket estimates ≥ 10 s apart (T4code-22), so it is seen once a bucket completes.
    let mut ahead = 6_000i64;
    let mut seen = None;
    for _ in 0..16 {
        clock.advance(secs(1));
        ahead += 2_000;
        cm.heartbeat(n, seq.next()).unwrap();
        let (t, p) = position(cm.world_us(clock.now()) + ahead);
        if let Some(ppm) = cm.observe_clock(n, t, p).drift_ppm {
            seen.get_or_insert(ppm);
        }
    }
    let ppm = seen.expect("a drift window completed");
    assert!((ppm - 2_000.0).abs() < 5.0, "{ppm}");
    assert!(cm.is_drifting(n));
    assert!(matches!(
        cm.grant_cell(CellId::new(1), n).await,
        Err(CmError::ClockDrift(x)) if x == n
    ));

    // The next windows run at the cm's rate again: the node may hold leases.
    let mut last = None;
    for _ in 0..16 {
        clock.advance(secs(1));
        cm.heartbeat(n, seq.next()).unwrap();
        let (t, p) = position(cm.world_us(clock.now()) + ahead);
        if let Some(ppm) = cm.observe_clock(n, t, p).drift_ppm {
            last = Some(ppm);
        }
    }
    assert!(last.expect("a window completed").abs() < 5.0);
    assert!(!cm.is_drifting(n));
    cm.grant_cell(CellId::new(1), n).await.unwrap();
}

/// A clock whose wall time steps forward on every read (a slow first boot: time passes between the cell manager's
/// start and the moment it logs t0).
#[derive(Debug)]
struct SlowBoot {
    inner: vn_cell_manager::session::ManualClock,
}

impl vn_cell_manager::session::Clock for SlowBoot {
    fn now(&self) -> std::time::Instant {
        self.inner.now()
    }
    fn wall(&self) -> vn_types::UnixMillis {
        self.inner.advance(Duration::from_millis(250));
        self.inner.wall()
    }
}

/// T4code-22 regression (anchor): on a first boot the B8 timeline was anchored before t0 existed, so `wall − t0`
/// saturated to 0 and the cm's position ran ahead of the true `t − t0` by however long InitWorld took; every node
/// then read as behind. The cm's position must match the world timeline from its own wall clock and t0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_b8_timeline_is_anchored_after_t0_is_logged() {
    use vn_cell_manager::manager::CellManager;
    use vn_cell_manager::session::{Clock, ManualClock};
    use vn_cell_manager::storage::{MemEngine, TagKey};
    let clock = std::sync::Arc::new(SlowBoot {
        inner: ManualClock::new(vn_types::UnixMillis::new(1_800_000_000_000)),
    });
    let cm = CellManager::open_engines(
        std::sync::Arc::new(MemEngine::new()),
        std::sync::Arc::new(MemEngine::new()),
        TagKey::insecure_test_key(),
        signer(),
        options(),
        clock.clone(),
    )
    .await
    .unwrap();
    let t0 = cm.world().unwrap().t0;
    let at = clock.now();
    let truth = i64::try_from(clock.inner.wall().saturating_since(t0).as_micros()).unwrap();
    let ours = cm.world_us(at);
    assert!(
        (ours - truth).abs() <= 1_000,
        "cm timeline {ours} µs vs t − t0 = {truth} µs"
    );
}
