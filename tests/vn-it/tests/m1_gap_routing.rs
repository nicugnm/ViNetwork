// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 exit (contracts §6): "an entity with ≥3 transfers outside a gateway's subscription routes correctly on return
//! without a security event" (contracts A3 gap rule; ADR-0003 §D7 fetch; ADR-0002 §D9).
//!
//! Four Cells in a row on two workers (C1, C3 on A; C2, C4 on B), so every transfer crosses the bus. The gateway
//! subscribes to C1 only. An owned entity spawns in C1, walks C1→C2→C3→C4, turns and walks back to C1: six
//! transfers, four of them (C2→C3, C3→C4, C4→C3, C3→C2) between Cells the gateway never sees. On return the
//! gateway's view meets `AuthorityChanged{k+6, previous C2}` after last knowing k: a gap. It must keep the owner's
//! updates (≤2 s), fetch from the cell manager (the real chain walk over the bus), accept the cm-signed
//! `AuthorityRecord`, and route the waiting and following updates to C1's holder, which applies them. No security
//! event anywhere: the gateway's view, every live bus, every worker.
//!
//! While the entity is outside C1 the gateway cannot route its updates (it does not subscribe there); the test
//! then delivers them to the hosting worker itself, as a gateway subscribed there would.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use vn_cell_worker::testkit::grid_world;
use vn_it::cluster::{Cluster, ClusterOptions, Mode, Route, wait_live};
use vn_types::{AuthorityEpoch, CellId, EntityId, Vec3};

async fn gap_routing(mode: Mode) {
    let mut o = ClusterOptions::new(mode, grid_world(4, 1, 64.0, 64.0), 2);
    o.gateway = true;
    let mut c = Cluster::new(o).await;
    let cells: Vec<CellId> = [32.0f32, 96.0, 160.0, 224.0]
        .iter()
        .map(|x| c.cell_at(*x, 32.0).unwrap())
        .collect();
    let (c1, c2, c3, c4) = (cells[0], cells[1], cells[2], cells[3]);
    let nodes = c.worker_nodes();
    let (a, b) = (nodes[0], nodes[1]);
    wait_live(&mut c, &[a, b]).await;
    c.grant(c1, a).await;
    c.grant(c2, b).await;
    c.grant(c3, a).await;
    c.grant(c4, b).await;

    c.gateway.as_mut().unwrap().subscribe([c1]);
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| c
            .gateway
            .as_ref()
            .unwrap()
            .stats
            .keyframes
            >= 1)
            .await,
        "no RESYNC keyframe from C1's holder"
    );

    let e: EntityId = c
        .spawn_client(
            c1,
            Vec3::new(20.0, 32.0, 0.0),
            (12.0, 228.0),
            25.0,
            Route::Auto,
        )
        .await;
    c.halt_clients();
    // The gateway admits the fresh spawn (A3 unseen-Spawn rule: id block granted to C1's holder).
    assert!(
        c.run_until(Duration::from_secs(5), false, |c| {
            let g = c.gateway.as_ref().unwrap();
            g.view.verified(e).is_some() && g.stream_of(e) == Some(c1)
        })
        .await,
        "gateway never verified the spawn: {:?} last break {:?} events {:?}",
        c.gateway.as_ref().unwrap().stats,
        c.gateway.as_ref().unwrap().last_break,
        c.gateway.as_ref().unwrap().events
    );
    let k0 = c.gateway.as_ref().unwrap().view.verified(e).unwrap().epoch;
    assert_eq!(k0, AuthorityEpoch::ZERO);
    for cl in &mut c.clients {
        cl.moving = true;
        cl.target = Vec3::new(cl.speed, 0.0, 0.0);
    }

    // Walk out and back. `Route::Auto`: through the gateway while it has the entity on C1's stream (or is resolving
    // a gap for it, when it buffers); directly while the entity is elsewhere.
    let mut path: Vec<CellId> = vec![c1];
    let mut epochs: Vec<AuthorityEpoch> = vec![k0];
    let mut outside_transfers = 0u32;
    let mut returned_at: Option<Instant> = None;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut turned = false;
    let mut flips: Vec<(u64, bool)> = Vec::new();
    let mut ticks: Vec<u64> = Vec::new();
    while Instant::now() < deadline {
        let in_view = c.gateway.as_ref().unwrap().stream_of(e).is_some();
        if flips.last().map(|x: &(u64, bool)| x.1) != Some(in_view) && flips.len() < 64 {
            flips.push((c.clock.now().get(), in_view));
        }
        c.run_for(vn_it::cluster::TICK, true).await;
        if let Some(cell) = c.cell_of(e)
            && path.last() != Some(&cell)
        {
            ticks.push(c.clock.now().get());
            let from = *path.last().unwrap();
            if from != c1 && cell != c1 {
                outside_transfers += 1;
            }
            path.push(cell);
            epochs.push(c.epoch_of(e).unwrap());
            if cell == c4 {
                turned = true;
            }
            if cell == c1 && turned {
                returned_at = Some(Instant::now());
                break;
            }
        }
    }
    eprintln!(
        "{mode:?}: path {path:?} epochs {epochs:?} outside transfers {outside_transfers} at ticks {ticks:?} on C1's stream (tick, bool) {flips:?}"
    );
    let back = returned_at.unwrap_or_else(|| {
        panic!(
            "the entity never came back to C1: break {:?} first rejects {:?} routes {:?} record {:?} client {:?} gateway {:?} bindings {:?} bus {:?} events {:?}",
            c.gateway.as_ref().unwrap().last_break,
            c.worker_events(&[]).iter().take(3).map(|e| e.tick).collect::<Vec<_>>(),
            c.routes,
            c.record_of(e).map(|r| (r.kin.pos, r.owner_seq, r.owner, r.ownership_epoch)),
            (c.clients[0].pos, c.clients[0].seq, c.clients[0].ownership),
            c.gateway.as_ref().unwrap().stats,
            c.workers.values().map(|w| w.b.stats()).collect::<Vec<_>>(),
            c.bus_totals(),
            c.worker_events(&[]).iter().map(|e| (e.ty, e.rule)).collect::<Vec<_>>()
        )
    });
    assert!(
        outside_transfers >= 3,
        "need ≥3 transfers outside the subscription, got {outside_transfers} ({path:?})"
    );
    let k_back = *epochs.last().unwrap();
    assert!(
        k_back.get() >= k0.get() + 5,
        "epoch jump {k0:?} → {k_back:?}"
    );

    // Keep moving inside C1 (the lane turns at x = 12) and let the gap resolve.
    c.clients[0].lane = (12.0, 50.0);
    let routed_before = c.routes.via_gateway;
    let resolved = c
        .run_until(Duration::from_secs(8), true, |c| {
            let g = c.gateway.as_ref().unwrap();
            g.resolved_gaps
                .iter()
                .any(|(x, k, cell)| *x == e && *k == k_back && *cell == c1)
                && g.view.verified(e).is_some_and(|r| r.epoch == k_back)
                && c.routes.via_gateway > routed_before + 30
        })
        .await;
    let g = c.gateway.as_ref().unwrap();
    eprintln!(
        "{mode:?}: gap resolved {:?} after return; gateway {:?}; routes {:?}",
        back.elapsed(),
        g.stats,
        c.routes
    );
    assert!(
        resolved,
        "gap not resolved / not routed: {:?}",
        g.resolved_gaps
    );
    assert!(
        g.stats.gaps >= 1,
        "the return must be a gap for this gateway"
    );
    assert!(g.stats.fetches >= 1 && g.stats.records_accepted >= 1);
    assert!(
        g.stats.routed_after_gap >= 1 && g.stats.expired == 0,
        "updates that waited for the gap's answer were routed, none expired: {:?}",
        g.stats
    );
    assert_eq!(
        c.routes.misrouted, 0,
        "every gateway-routed update reached a holder: {:#?}",
        c.misroutes
    );
    // The updates the gateway routed after the gap are applied at C1: the record follows the client.
    let sent_seq = c.clients[0].seq;
    let rec = c.record_of(e).unwrap();
    assert_eq!(c.cell_of(e), Some(c1));
    assert!(
        sent_seq.wrapping_sub(rec.owner_seq) < 10,
        "C1 applies the gateway's updates (sent seq {sent_seq}, applied {})",
        rec.owner_seq
    );
    assert!(
        (rec.kin.pos.x - c.clients[0].pos.x).abs() < 5.0,
        "position follows the client: {:?} vs {:?}",
        rec.kin.pos,
        c.clients[0].pos
    );

    // No security event anywhere.
    assert!(g.events.is_empty(), "gateway A3 events: {:?}", g.events);
    let bus = c.live_bus_events();
    assert!(bus.is_empty(), "bus security events: {bus:?}");
    let worker = c.worker_events(&[]);
    let security: Vec<_> = worker
        .iter()
        .filter(|e| e.ty.starts_with("repl.") || e.ty.starts_with("flt."))
        .collect();
    assert!(security.is_empty(), "worker security events: {security:?}");
    // An honest client is never rejected either (no V8 reject, no revoke, no kick).
    assert!(
        worker.is_empty(),
        "honest movement rejected: {:?}",
        worker
            .iter()
            .map(|e| (e.ty, e.rule, e.tick.get()))
            .collect::<Vec<_>>()
    );
    eprintln!(
        "{mode:?}: worker events (type, rule, tick, cell): {:?}",
        worker
            .iter()
            .map(|e| (e.ty, e.rule, e.tick.get(), e.cell))
            .collect::<Vec<_>>()
    );
    let _ = (c2, c3);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_entity_with_transfers_outside_the_subscription_routes_on_return() {
    gap_routing(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_entity_with_transfers_outside_the_subscription_routes_on_return() {
    gap_routing(Mode::Uds).await;
}
