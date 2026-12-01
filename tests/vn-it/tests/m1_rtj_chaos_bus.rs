// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 exit (contracts §6): "RTJ chaos: 0 duplicate, 0 lost" on the **real** bus, cell manager and store (contracts
//! C3-C6, A4; ADR-0003 §D7, §D15).
//!
//! Three Cells in a row on three workers (every handoff crosses the bus), twelve owned entities bouncing across
//! all three at 10-25 m/s, so transfers never stop. Each seeded run picks one failure:
//!
//! - **crash**: a random worker dies (links close); the cell manager detects it by TTL, fences its Cell, collects
//!   the C4 reports, sweeps, and re-grants the Cell to the supervisor's replacement worker;
//! - **reported exit**: the same, but the supervisor reports the exit (`CmBus::on_child_exit`), so fencing is
//!   immediate (B11);
//! - **target kill after arrival**: wait for an arrival, then kill the target's worker a random fraction of
//!   C = 5 s later (the C5 chaos point; 0.5C and 0.9C are the named cases).
//!
//! Every tick is checked for a duplicate (two ACTIVE copies); after recovery every entity exists exactly once.
//! All entities exist for more than C before any failure, so all are protected (RES-16 does not apply).
//!
//! Knobs: `VN_IT_CHAOS_RUNS` (the ignored soak's run count, default 20).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use vn_cell_worker::testkit::{Rng, grid_world};
use vn_it::cluster::{Cluster, ClusterOptions, Mode, Route, TICK, wait_live};
use vn_it::env_u64;
use vn_types::{CellId, EntityId, NodeId, Vec3};

#[derive(Debug, Clone, Copy, PartialEq)]
enum Failure {
    Crash,
    ReportedExit,
    TargetKill(f64),
}

#[derive(Debug, Default)]
struct Outcome {
    transfers: u64,
    refuted: usize,
    reports_refused: u64,
}

async fn chaos_run(mode: Mode, seed: u64, forced: Option<Failure>) -> Outcome {
    vn_it::init_log();
    let mut rng = Rng::new(seed);
    let mut c = Cluster::new(ClusterOptions::new(mode, grid_world(3, 1, 64.0, 64.0), 3)).await;
    let cells: Vec<CellId> = [32.0f32, 96.0, 160.0]
        .iter()
        .map(|x| c.cell_at(*x, 32.0).unwrap())
        .collect();
    let nodes = c.worker_nodes();
    wait_live(&mut c, &nodes).await;
    for (cell, node) in cells.iter().zip(&nodes) {
        c.grant(*cell, *node).await;
    }
    for i in 0..12usize {
        let cell = cells[i % 3];
        let x = 20.0 + 64.0 * (i % 3) as f32 + rng.range_f32(0.0, 20.0);
        let y = 6.0 + 4.5 * i as f32;
        let speed = rng.range_f32(10.0, 25.0);
        c.spawn_client(
            cell,
            Vec3::new(x, y, 0.0),
            (14.0, 170.0),
            speed,
            Route::Direct,
        )
        .await;
    }
    // Longer than C: every entity is checkpointed (and many have moved Cells) before the failure.
    c.run_for(Duration::from_secs(7), true).await;
    let failure = forced.unwrap_or(match rng.below(3) {
        0 => Failure::Crash,
        1 => Failure::ReportedExit,
        _ => Failure::TargetKill(f64::from(rng.range_f32(0.1, 0.95))),
    });
    let transfers0 = c.transfers;

    // Pick the victim.
    let victim: NodeId = match failure {
        Failure::Crash | Failure::ReportedExit => {
            c.run_for(
                Duration::from_millis(u64::from(rng.range_f32(0.0, 3000.0) as u32)),
                true,
            )
            .await;
            // The worker hosting the most entities right now (a crash that matters).
            *nodes
                .iter()
                .max_by_key(|n| {
                    c.clients
                        .iter()
                        .filter(|x| c.holders(x.entity).iter().any(|(h, _, _)| h == *n))
                        .count()
                })
                .unwrap()
        }
        Failure::TargetKill(frac) => {
            let mut last: Vec<Option<CellId>> =
                c.clients.iter().map(|x| c.cell_of(x.entity)).collect();
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut target = None;
            while target.is_none() && Instant::now() < deadline {
                c.run_for(TICK, true).await;
                for (i, cl) in c.clients.iter().enumerate() {
                    // An arrival is a new ACTIVE Cell after the last one seen. A committed handoff passes through a
                    // step with no ACTIVE holder (the source let go at the Accept, the target is ARRIVING until the
                    // Commit, ADR-0003 rev 4.2 H6-2), so the last ACTIVE Cell is kept across such steps.
                    let Some(now) = c.cell_of(cl.entity) else {
                        continue;
                    };
                    if last[i].is_some_and(|l| l != now) {
                        target = Some(now);
                    }
                    last[i] = Some(now);
                }
            }
            let cell = target.expect("no arrival within 15 s");
            let node = c.holder_node(cell).unwrap();
            c.run_for(Duration::from_secs_f64(5.0 * frac), true).await;
            node
        }
    };
    let entities: Vec<EntityId> = c.clients.iter().map(|x| x.entity).collect();
    let in_flight = entities.iter().filter(|e| c.holders(**e).len() > 1).count();
    let on_victim = entities
        .iter()
        .filter(|e| c.holders(**e).iter().any(|(n, _, _)| *n == victim))
        .count();
    let t_fail = Instant::now();
    match failure {
        Failure::ReportedExit => c.reported_exit(victim).await,
        _ => c.crash(victim),
    }
    // The supervisor respawns the child under a new NodeId.
    c.run_for(
        Duration::from_millis(u64::from(rng.range_f32(200.0, 1500.0) as u32)),
        true,
    )
    .await;
    let fresh = c.add_worker().await;
    wait_live(&mut c, &[fresh]).await;
    let recovered = c
        .run_until(Duration::from_secs(30), true, |c| {
            cells.iter().all(|cell| c.holder_node(*cell).is_some())
                && c.cm_bus.pending_sweeps() == 0
                && c.cm_bus.owed_cells().is_empty()
                && {
                    let (lost, dup) = c.census();
                    lost.is_empty() && dup.is_empty()
                }
        })
        .await;
    let rto = t_fail.elapsed();
    c.run_for(Duration::from_secs(2), true).await;
    let (lost, dup) = c.settled_census(Duration::from_secs(2)).await;
    let st = c.cm_bus.stats();
    let refuted: Vec<_> = c
        .worker_events(&[])
        .into_iter()
        .filter(|e| e.rule == "A3.refuted")
        .collect();
    let other: Vec<_> = c
        .worker_events(&[])
        .into_iter()
        .filter(|e| {
            (e.ty.starts_with("repl.") || e.ty.starts_with("flt.")) && e.rule != "A3.refuted"
        })
        .collect();
    eprintln!(
        "{mode:?} seed {seed}: {failure:?} of {victim} ({on_victim} entities on it, {in_flight} in flight) → recovered {recovered} in {rto:?}; transfers {} (after failure {}); sweeps {} resolves {} reports {}/{} refused; lost {lost:?} dup {dup:?}; duplicates seen {}; A3.refuted {}; other security {:?}; honest rejects corrected {}",
        c.transfers,
        c.transfers - transfers0,
        st.sweeps_finished.load(Ordering::Relaxed),
        st.resolves.load(Ordering::Relaxed),
        st.reports_accepted.load(Ordering::Relaxed),
        st.reports_refused.load(Ordering::Relaxed),
        c.duplicates.len(),
        refuted.len(),
        other.iter().map(|e| (e.ty, e.rule)).collect::<Vec<_>>(),
        c.routes.corrections
    );
    assert!(
        c.duplicates.is_empty(),
        "duplicate authority: {:?}",
        c.duplicates
    );
    assert!(
        recovered,
        "not recovered within 30 s: lost {lost:?} dup {dup:?}"
    );
    assert!(
        lost.is_empty() && dup.is_empty(),
        "lost {lost:?} dup {dup:?}"
    );
    // Wave 2 only reported these two (known failures then): honest C4 reports refused by `CmBus::report_ok`
    // (T4code-8) and A3.refuted on honest handoffs (T4code-9). Both are fixed in wave 3, so both are asserted.
    assert_eq!(
        st.reports_refused.load(Ordering::Relaxed),
        0,
        "honest C4 reports refused"
    );
    assert!(
        refuted.is_empty(),
        "A3.refuted on honest traffic: {refuted:?}"
    );
    // Reported, not asserted (gray zone, routed to the network architect): `repl.stale_lease` events on live Cells
    // for frames the dead node sent before it was fenced, and bus events on live nodes.
    let bus = c.live_bus_events();
    eprintln!(
        "{mode:?} seed {seed}: bus security events on live nodes: {}",
        bus.len()
    );
    assert!(
        other.iter().all(|e| e.ty == "repl.stale_lease"),
        "worker security events other than late frames of the fenced lease: {other:?}"
    );
    let out = Outcome {
        transfers: c.transfers,
        refuted: refuted.len(),
        reports_refused: st.reports_refused.load(Ordering::Relaxed),
    };
    c.shutdown().await;
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_chaos_target_kill_at_half_c() {
    chaos_run(Mode::InProc, 11, Some(Failure::TargetKill(0.5))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_chaos_target_kill_at_nine_tenths_c() {
    chaos_run(Mode::InProc, 12, Some(Failure::TargetKill(0.9))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_chaos_random_seed_21() {
    chaos_run(Mode::InProc, 21, None).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_chaos_reported_exit() {
    chaos_run(Mode::Uds, 13, Some(Failure::ReportedExit)).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_chaos_ttl_crash() {
    chaos_run(Mode::Uds, 14, Some(Failure::Crash)).await;
}

/// Many randomized runs (`VN_IT_CHAOS_RUNS`, default 20), alternating transports. Minutes of wall time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "soak: ~30 s of wall time per run (run with --ignored; VN_IT_CHAOS_RUNS)"]
async fn bus_chaos_many_randomized_runs() {
    let runs = env_u64("VN_IT_CHAOS_RUNS").unwrap_or(20);
    let mut transfers = 0;
    let mut refuted = 0;
    let mut refused = 0;
    for i in 0..runs {
        let mode = if i % 2 == 0 { Mode::InProc } else { Mode::Uds };
        let o = chaos_run(mode, 1000 + i, None).await;
        transfers += o.transfers;
        refuted += o.refuted;
        refused += o.reports_refused;
    }
    eprintln!(
        "bus chaos: {runs} runs, {transfers} transfers, 0 duplicate, 0 lost; A3.refuted events {refuted}; refused C4 reports {refused}"
    );
}

/// Honest C4 reports must all be accepted (A4: the sweep uses every verified report). Wave 2 failed this
/// (T4code-8: `CmBus::report_ok` refused every honest `LiveState::Passed` report and logged each as a cm
/// `repl.pair_violation`); fixed in wave 3. Deterministic: entities pass C1 → C2 → C3, then the worker holding C1
/// exits (reported); C2's incoming RTJ entries from C1 are `Passed` reports.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honest_passed_reports_are_all_accepted() {
    vn_it::init_log();
    let mut c = Cluster::new(ClusterOptions::new(
        Mode::InProc,
        grid_world(3, 1, 64.0, 64.0),
        3,
    ))
    .await;
    let cells: Vec<CellId> = [32.0f32, 96.0, 160.0]
        .iter()
        .map(|x| c.cell_at(*x, 32.0).unwrap())
        .collect();
    let nodes = c.worker_nodes();
    wait_live(&mut c, &nodes).await;
    for (cell, node) in cells.iter().zip(&nodes) {
        c.grant(*cell, *node).await;
    }
    for i in 0..4u32 {
        c.spawn_client(
            cells[0],
            Vec3::new(20.0, 10.0 + 12.0 * i as f32, 0.0),
            (14.0, 176.0),
            20.0,
            Route::Direct,
        )
        .await;
    }
    let ids: Vec<EntityId> = c.clients.iter().map(|x| x.entity).collect();
    let passed = c
        .run_until(Duration::from_secs(20), true, |c| {
            ids.iter().all(|e| c.cell_of(*e) == Some(cells[2]))
        })
        .await;
    assert!(passed, "entities never reached C3");
    c.halt_clients();
    // Let C2 receive C3's Accepts (C2 no longer hosts them; its incoming entries from C1 stay ≥12 s).
    c.run_for(Duration::from_secs(1), false).await;
    let rtj_in: usize = c.workers[&nodes[1]]
        .w
        .cell(cells[1])
        .map_or(0, |x| x.rtj().sizes().1);
    eprintln!("C2 incoming RTJ entries before the exit: {rtj_in}");
    c.reported_exit(nodes[0]).await;
    let fresh = c.add_worker().await;
    wait_live(&mut c, &[fresh]).await;
    let done = c
        .run_until(Duration::from_secs(15), false, |c| {
            c.holder_node(cells[0]).is_some() && c.cm_bus.pending_sweeps() == 0
        })
        .await;
    let (lost, dup) = c.settled_census(Duration::from_secs(2)).await;
    let st = c.cm_bus.stats();
    eprintln!(
        "Passed reproduction: recovered {done}; reports accepted {} refused {}; lost {lost:?} dup {dup:?}",
        st.reports_accepted.load(Ordering::Relaxed),
        st.reports_refused.load(Ordering::Relaxed)
    );
    assert!(lost.is_empty() && dup.is_empty());
    assert_eq!(
        st.reports_refused.load(Ordering::Relaxed),
        0,
        "honest Passed reports refused"
    );
    c.shutdown().await;
}
