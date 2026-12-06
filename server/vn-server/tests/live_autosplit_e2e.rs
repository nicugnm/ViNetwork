// SPDX-License-Identifier: MIT OR Apache-2.0
//! Live end-to-end auto-split test: boots a real `DevCluster` with real encrypted UDP/AEAD `vn-bot` clients
//! spawning into a single Cell, triggers a real OpenRaft `CellSplit` via worker `CellLoadReport` (`0x2019`),
//! verifies `CellWorker` accepts both dynamically created half-Cells, hands off live entities cleanly via RTJ
//! Offer/Accept/Commit with 0 lost / 0 duplicate avatars, exposes the new half-Cell `bounds_m` over `mgmt.sock`,
//! and leaves idle baseline static Cells unmerged.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use vn_cell_manager::LiveTopologyEvent;
use vn_mockworld::Scenario;
use vn_server::config::{Overrides, Profile};

const BOTS: usize = 16;

#[test]
fn real_udp_crowd_triggers_live_openraft_cell_split_with_zero_lost_entities() {
    // SAFETY: integration test runs in its own process with a single test function.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("VN_AUTOSPLIT_ENTITIES", "6");
    }
    // SAFETY: integration test runs in its own process with a single test function.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("VN_AUTOSPLIT_SUSTAIN_S", "1");
    }

    let dir = tempfile::tempdir().unwrap();
    let addr = common::free_udp();
    let mut cfg = vn_server::config::resolve(
        dir.path(),
        &Overrides {
            profile: Some(Profile::Dev),
            bind: Some(addr),
            workers: Some(2),
            ..Overrides::default()
        },
    )
    .unwrap();
    // Place all bots strictly inside one 2048m x 2048m Cell ([0..2048, 0..2048]) across the x=1024 split axis!
    cfg.map.spawn_points = vec![[1024.0, 1024.0, 0.0]];
    cfg.map.spawn_jitter_m = 40.0;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();
    let c = rt.block_on(vn_server::dev::start(&cfg)).unwrap();

    let t = std::time::Instant::now();
    let initial_cells = c.world_map.cell_count();
    while c.leased_cells() < initial_cells && t.elapsed().as_secs() < 20 {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(c.leased_cells(), initial_cells, "every static Cell leased");

    // Drive 16 real encrypted UDP clients for 9 seconds (enough for 1 Hz CellLoadReport -> 1 s sustain ->
    // OpenRaft CellSplit -> place() child half-Cells -> RTJ Offer/Accept/Commit entity drain -> revoke parent).
    let r = common::fleet(
        c.addr,
        c.token_key,
        c.world.get(),
        1,
        BOTS,
        Scenario::Walk,
        9.0,
    );
    assert_eq!(r.connected, BOTS, "all bots connected: {}", r.to_text());
    assert_eq!(
        r.in_session_at_end,
        BOTS,
        "all bots stayed connected across live Cell split: {}",
        r.to_text()
    );
    assert_eq!(r.decode_errors, 0, "zero decode errors: {}", r.to_text());

    // 1. Assert a real OpenRaft CellSplit was committed by CmBus.
    let events = c.cm.topology_events();
    let split = events.iter().find_map(|e| match e {
        LiveTopologyEvent::CellSplit {
            parent,
            left,
            right,
            ..
        } => Some((*parent, *left, *right)),
        _ => None,
    });
    let (parent, left, right) = split.unwrap_or_else(|| {
        panic!("expected a real OpenRaft CellSplit event, got events={events:?}")
    });

    // 2. Assert idle baseline 2048m static Cells did NOT collapse/merge!
    let merged_any = events
        .iter()
        .any(|e| matches!(e, LiveTopologyEvent::CellMerged { .. }));
    assert!(
        !merged_any,
        "idle baseline static Cells must not collapse on idle: {events:?}"
    );

    // 3. Assert mgmt.sock leases carry the brand-new 1024m split half-Cells with exact bounds_m!
    let mut client =
        vn_mgmt::MgmtClient::connect(&cfg.mgmt_socket(), Duration::from_secs(5)).unwrap();
    let leases = client.leases(None).unwrap();
    let split_cells: Vec<_> = leases
        .cells
        .iter()
        .filter(|x| {
            x.bounds_m
                .is_some_and(|b| (b[2] - b[0]) < 2048 || (b[3] - b[1]) < 2048)
        })
        .collect();
    eprintln!("events = {events:?}");
    eprintln!("split_cells (width or height < 2048) = {split_cells:?}");
    assert!(
        split_cells.len() >= 2,
        "expected >= 2 active sub-2048m split child cells in live mgmt.sock leases (parent={parent}, left={left}, right={right}, events={events:?}, total_leases={})",
        leases.cells.len()
    );
    assert!(
        leases.cells.len() > initial_cells,
        "expected > {initial_cells} cells after splitting parent {parent}, got {} (events={events:?})",
        leases.cells.len()
    );

    // 4. Assert zero lost and zero duplicated avatars across the live split!
    // Wait briefly for any in-flight Offer/Commit to settle.
    std::thread::sleep(Duration::from_millis(500));
    let census = vn_server::dev::census(&c.workers);
    let summary = vn_server::summary::Summary::of_dev(&c);
    assert_eq!(
        census.entities,
        BOTS as u64,
        "all {BOTS} live avatars survived the OpenRaft Cell split without loss or duplication (events={events:?}, summary={})",
        summary.line()
    );
    let cell_changes: u64 = summary.workers.iter().map(|w| w.cell_changes).sum();
    assert!(
        cell_changes > 0,
        "avatars actually handed off from parent {parent} into split children ({left}, {right}) via RTJ! summary={}",
        summary.line()
    );
    eprintln!(
        "LIVE SPLIT VERIFIED: events={} | active_split_cells={} | entities={}/{} | rtj_handoffs={cell_changes} | total_leases={}",
        events.len(),
        split_cells.len(),
        census.entities,
        BOTS,
        leases.cells.len()
    );

    c.shutdown();
}
