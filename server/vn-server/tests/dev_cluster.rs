// SPDX-License-Identifier: MIT OR Apache-2.0
//! The dev profile in one process, end to end: cm (openraft, redb), store, auth, the gateway over real vn-net UDP
//! and two cell workers on the in-process bus (serialize always), with real clients (vn-client-core over vn-net)
//! moving across Cells. Checks the M1 path: bind → placement → ownership grant → owner updates validated by the
//! Cell → snapshots back, and the tick budget.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::atomic::Ordering;

use vn_mockworld::Scenario;
use vn_server::config::{Overrides, Profile};

const BOTS: usize = 16;

#[test]
fn dev_cluster_serves_real_clients_across_cells() {
    let dir = tempfile::tempdir().unwrap();
    let addr = common::free_udp();
    let cfg = vn_server::config::resolve(
        dir.path(),
        &Overrides {
            profile: Some(Profile::Dev),
            bind: Some(addr),
            workers: Some(2),
            ..Overrides::default()
        },
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();
    let c = rt.block_on(vn_server::dev::start(&cfg)).unwrap();
    // Every Cell leased before the clients arrive.
    let t = std::time::Instant::now();
    while c.leased_cells() < c.world_map.cell_count() && t.elapsed().as_secs() < 20 {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(
        c.leased_cells(),
        c.world_map.cell_count(),
        "every Cell leased"
    );
    let r = common::fleet(
        c.addr,
        c.token_key,
        c.world.get(),
        1,
        BOTS,
        Scenario::Drive,
        12.0,
    );
    let s = vn_server::summary::Summary::of_dev(&c);
    let text = format!("{}\n{}", r.to_text(), s.line());
    let n = BOTS as u64;
    assert_eq!(r.connected, BOTS, "{text}");
    assert_eq!(r.in_session_at_end, BOTS, "{text}");
    assert_eq!(r.decode_errors, 0, "{text}");
    // ~30 Hz per bot; a debug build shares the CPU with the bots, so only a third of that is required.
    assert!(r.owner_updates > n * 30 * 4, "{text}");
    assert!(r.records_in > 0 && r.snapshots_in > 0, "{text}");
    let avatars: u64 = s.workers.iter().map(|w| w.avatars).sum();
    assert_eq!(avatars, n, "{text}");
    assert_eq!(s.sessions_bound, BOTS, "{text}");
    assert!(s.batches > 0 && s.frames > 0, "{text}");
    assert_eq!(s.bad_records, 0, "{text}");
    let changes: u64 = s.workers.iter().map(|w| w.cell_changes).sum();
    assert!(changes > 0, "driving clients cross Cell borders: {text}");
    // The M1 gate: worker tick (poll + simulate + send) p99 < 15 ms, in an optimised build. A debug build with
    // the bots in the same process is only held to 60 ms.
    let gate = if cfg!(debug_assertions) {
        60_000
    } else {
        15_000
    };
    assert!(s.tick_p99_us < gate, "{text}");
    let overruns: u64 = c
        .workers
        .iter()
        .map(|(_, w)| w.overruns.load(Ordering::Relaxed))
        .sum();
    eprintln!("{text}\noverruns {overruns}");
    c.shutdown();
}
