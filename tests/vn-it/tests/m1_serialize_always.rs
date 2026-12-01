// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 exit (contracts §6): "serialize-always green" (contracts §3.3 B5: "CI runs `bus.serialize = always` with ≥2
//! workers and the child layout"; B1, B4).
//!
//! The in-process bus has no owned-value fast path yet (vn-bus `inproc`: every message is encoded by the sender and
//! decoded and authorized by the receiver), so serialize-always *is* the in-process mode. This test runs one
//! scenario with ≥2 workers, the cell manager, the store and the gateway on it and checks:
//!
//! - every link is in-process and every frame crossed as bytes: frames received match frames sent up to the few
//!   still in flight when the live counters are read, nothing malformed, nothing denied;
//! - every message family of the scenario was exercised: leases and the map, id blocks, heartbeats, Offers and
//!   Accepts (transfers), checkpoints (store writes), Cell streams (deltas, RESYNC keyframes) and `ClientBatch`;
//! - the outcome equals the same scenario over UDS with mTLS (parity): per client, the same sequence of authority
//!   Cells and epochs; 0 duplicate, 0 lost, 0 misroute, 0 honest reject on both.
//!
//! The "child layout" half of B5 needs the `vn-server` supervisor (see `m1_process.rs`: blocked until it lands).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::Ordering;
use std::time::Duration;

use vn_bus::TransportKind;
use vn_cell_worker::testkit::grid_world;
use vn_it::cluster::{Cluster, ClusterOptions, Mode, Route, TICK, wait_live};
use vn_types::{AuthorityEpoch, CellId, Vec3};

type Paths = Vec<Vec<(CellId, AuthorityEpoch)>>;

async fn scenario(mode: Mode) -> Paths {
    let mut o = ClusterOptions::new(mode, grid_world(4, 1, 64.0, 64.0), 2);
    o.gateway = true;
    let mut c = Cluster::new(o).await;
    let cells: Vec<CellId> = [32.0f32, 96.0, 160.0, 224.0]
        .iter()
        .map(|x| c.cell_at(*x, 32.0).unwrap())
        .collect();
    let nodes = c.worker_nodes();
    wait_live(&mut c, &nodes).await;
    for (i, cell) in cells.iter().enumerate() {
        c.grant(*cell, nodes[i % 2]).await;
    }
    c.gateway.as_mut().unwrap().subscribe(cells.clone());
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| c
            .gateway
            .as_ref()
            .unwrap()
            .stats
            .keyframes
            >= 4)
            .await
    );
    // Six clients: lanes cross every border; speeds 8-18 m/s; all routed through the gateway on the bus.
    for i in 0..6u32 {
        let cell = cells[(i % 4) as usize];
        let x = 20.0 + 64.0 * (i % 4) as f32;
        c.spawn_client(
            cell,
            Vec3::new(x, 8.0 + 9.0 * i as f32, 0.0),
            (30.0, 226.0),
            8.0 + 2.0 * i as f32,
            Route::Gateway,
        )
        .await;
    }
    let mut paths: Paths = vec![Vec::new(); c.clients.len()];
    // Two checkpoint intervals and more.
    for _ in 0..(15 * 30) {
        c.run_for(TICK, true).await;
        for (i, cl) in c.clients.iter().enumerate() {
            if let (Some(cell), Some(k)) = (c.cell_of(cl.entity), c.epoch_of(cl.entity))
                && paths[i].last() != Some(&(cell, k))
            {
                paths[i].push((cell, k));
            }
        }
    }
    // The final census once in-flight handoffs settled: a client may be mid-transfer at the last tick (wave-3: an
    // instantaneous census counted an OFFERING entity as lost in 1 of 8 release runs).
    let (lost, dup) = c.settled_census(Duration::from_secs(2)).await;
    let bus = c.bus_totals();
    let kinds: Vec<TransportKind> = c
        .nodes
        .values()
        .flat_map(|n| n.bus.links())
        .map(|l| l.transport())
        .collect();
    let written = c.store_stats.written.load(Ordering::Relaxed);
    let g = c.gateway.as_ref().unwrap();
    eprintln!(
        "{mode:?}: links {} ({:?}), frames sent/received {}/{}, bytes {}/{}, malformed {}, denied {}, backpressure {}; transfers {}; store batches {written}; gateway deltas {} keyframes {}; ClientBatch routed {}; corrections {}",
        kinds.len(),
        kinds.first(),
        bus.frames_sent,
        bus.frames_received,
        bus.bytes_sent,
        bus.bytes_received,
        bus.malformed,
        bus.denied,
        bus.backpressure,
        c.transfers,
        g.stats.deltas,
        g.stats.keyframes,
        c.routes.via_gateway,
        c.routes.corrections
    );
    let expect = if mode == Mode::InProc {
        TransportKind::InProcess
    } else {
        TransportKind::Uds
    };
    assert!(kinds.iter().all(|k| *k == expect), "{kinds:?}");
    if mode == Mode::InProc {
        // The cluster is live while the counters are read: a few frames may still be in a channel. Every frame was
        // encoded (bytes counted on send) and decoded (bytes counted on receive, nothing malformed); at most a
        // handful in flight.
        assert!(bus.bytes_sent > 0 && bus.frames_received > 0);
        let in_flight = bus.frames_sent.saturating_sub(bus.frames_received);
        assert!(
            bus.frames_received <= bus.frames_sent && in_flight <= 64,
            "frames sent {} received {} ({in_flight} unaccounted)",
            bus.frames_sent,
            bus.frames_received
        );
    }
    assert_eq!(bus.malformed, 0);
    assert_eq!(bus.denied, 0);
    assert!(c.transfers >= 6, "transfers {}", c.transfers);
    assert!(written >= 8, "checkpoints written {written}");
    assert!(g.stats.deltas > 0 && g.stats.keyframes >= 4 && c.routes.via_gateway > 0);
    assert!(c.duplicates.is_empty(), "{:?}", c.duplicates);
    assert!(
        lost.is_empty() && dup.is_empty(),
        "lost {lost:?} dup {dup:?}"
    );
    assert_eq!(
        c.routes.misrouted, 0,
        "{:?}; misroutes {:#?}",
        c.routes, c.misroutes
    );
    assert_eq!(c.routes.corrections, 0, "honest movement was rejected");
    assert!(c.live_bus_events().is_empty());
    assert!(g.events.is_empty(), "{:?}", g.events);
    c.shutdown().await;
    paths
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serialize_always_inproc_matches_uds_mtls() {
    let a = scenario(Mode::InProc).await;
    if cfg!(unix) {
        let b = scenario(Mode::Uds).await;
        for (i, (pa, pb)) in a.iter().zip(&b).enumerate() {
            // The run may end mid-transfer on one side: compare the common prefix, which must be long.
            let n = pa.len().min(pb.len());
            eprintln!("client {i}: InProc {pa:?}\n          Uds    {pb:?}");
            assert!(n >= 2, "client {i} never moved Cells");
            assert_eq!(
                pa[..n],
                pb[..n],
                "client {i}: authority path differs between transports"
            );
            assert!(pa.len().abs_diff(pb.len()) <= 1);
        }
    }
}
