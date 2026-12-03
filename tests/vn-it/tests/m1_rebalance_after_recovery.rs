// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 recovery durability on the **real** bus, cell manager and store: a planned migration (the cell manager's
//! rebalancing, T4code-12) of a Cell whose entities came back through a crash recovery must not raise a security
//! event on honest nodes (contracts A3: honest traffic never raises `repl.resolve_fail`; threat model §9, severity
//! High in the `vn-seclog` catalogue).
//!
//! Found by QA7-exit (wave 7) in the vn-server `children` worker-kill test: after the replacement worker joined, the
//! cm migrated Cells from the survivor to it one by one, and ~35 ms after each `migrated in at the same continuity:
//! final checkpoint restored as it is ... entities=N` with N > 0, every neighbouring Cell logged
//! `repl.resolve_fail` / `A3.resolve` naming the migrated Cell's new lease as the sender. That test only passes when
//! the migration of the Cell holding an entity falls outside its two steady windows (F2 saw it inside one).
//!
//! Scenario: four Cells in a row on two workers (automatic placement), two owned entities per Cell parked 6 m from
//! each Cell border (so both neighbours follow them), the worker holding the highest CellId exits (reported, B11),
//! the survivor recovers its Cells by sweep (the recovered entities carry the cm's `Resolve`), then a fresh worker
//! joins and the cell manager rebalances: it migrates the highest CellIds first, i.e. Cells whose entities were
//! recovered. Asserted: the migrations happened (not vacuous), 0 lost / 0 duplicated, and no `repl.*` security event
//! on live workers other than the late frames of the fenced lease (`repl.stale_lease`, as `m1_rtj_chaos_bus`).
//!
//! KNOWN FAILURE (wave 7, QA7-exit): both transports fail deterministically (victim held Cells 2 and 4, 4 Resolves,
//! migrations of Cells 4 and 3 at the same continuity, then `repl.resolve_fail` / `A3.resolve` at Cells 2 and 3 for
//! the migrated Cell 4's entities, sender `(Cell 4, lease 3)`). Owner: server-engineer (authority: `vn-repl`
//! `AuthorityView::on_resolve`, `vn-cell-worker` migrate-in). The tests are `#[ignore]` and named `known_failure_`
//! until the fix lands (run: `sh tests/ci/exit-suites.sh known`); then the prefix and the `ignore` go.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::Ordering;
use std::time::Duration;

use vn_cell_worker::testkit::grid_world;
use vn_it::cluster::{Cluster, ClusterOptions, Mode, Route, wait_live};
use vn_types::{CellId, NodeId, Vec3};

const CELL: f32 = 64.0;

async fn rebalance_after_recovery(mode: Mode) {
    vn_it::init_log();
    let mut o = ClusterOptions::new(mode, grid_world(4, 1, 64.0, 64.0), 2);
    o.auto_place = true;
    let mut c = Cluster::new(o).await;
    let cells: Vec<CellId> = (0..4u8)
        .map(|i| c.cell_at(CELL * f32::from(i) + CELL / 2.0, 32.0).unwrap())
        .collect();
    let nodes = c.worker_nodes();
    wait_live(&mut c, &nodes).await;
    // Automatic placement: least loaded live worker, once no worker joined for `place_settle`.
    let placed = c
        .run_until(Duration::from_secs(20), false, |c| {
            cells.iter().all(|cell| c.holder_node(*cell).is_some())
        })
        .await;
    assert!(placed, "the cell manager placed not every Cell within 20 s");
    for (i, cell) in cells.iter().enumerate() {
        let x0 = CELL * i as f32;
        for x in [x0 + 6.0, x0 + CELL - 6.0] {
            c.spawn_client(
                *cell,
                Vec3::new(x, 32.0, 0.0),
                (x - 2.0, x + 2.0),
                1.0,
                Route::Direct,
            )
            .await;
        }
    }
    // Longer than C: every entity is checkpointed before the failure.
    c.run_for(Duration::from_secs(7), true).await;

    // The worker holding the highest CellId: rebalancing migrates the highest CellIds first, so the first migrated
    // Cell is one the survivor recovered.
    let top = *cells.iter().max().unwrap();
    let victim: NodeId = c.holder_node(top).unwrap();
    let survivor: NodeId = *nodes.iter().find(|n| **n != victim).unwrap();
    let victims_cells: Vec<CellId> = cells
        .iter()
        .copied()
        .filter(|cell| c.holder_node(*cell) == Some(victim))
        .collect();
    let resolves0 = c.cm_bus.stats().resolves.load(Ordering::Relaxed);
    c.reported_exit(victim).await;
    let recovered = c
        .run_until(Duration::from_secs(30), true, |c| {
            cells
                .iter()
                .all(|cell| c.holder_node(*cell) == Some(survivor))
                && c.cm_bus.pending_sweeps() == 0
                && c.cm_bus.owed_cells().is_empty()
                && {
                    let (lost, dup) = c.census();
                    lost.is_empty() && dup.is_empty()
                }
        })
        .await;
    let (lost, dup) = c.census();
    assert!(
        recovered,
        "{mode:?}: the survivor did not recover {victims_cells:?} within 30 s: lost {lost:?} dup {dup:?}"
    );
    let resolves = c.cm_bus.stats().resolves.load(Ordering::Relaxed) - resolves0;
    assert!(
        resolves > 0,
        "{mode:?}: the sweep issued no Resolve, the scenario proves nothing"
    );
    let before: Vec<String> = c
        .worker_events(&[])
        .iter()
        .map(|e| format!("{} {}", e.ty, e.rule))
        .collect();
    c.run_for(Duration::from_secs(2), true).await;

    // The supervisor's replacement joins; the cell manager rebalances 4/0 -> 3/1 -> 2/2.
    let migrations0 = c.cm_bus.stats().migrations.load(Ordering::Relaxed);
    let fresh = c.add_worker().await;
    wait_live(&mut c, &[fresh]).await;
    let balanced = c
        .run_until(Duration::from_secs(40), true, |c| {
            cells
                .iter()
                .filter(|cell| c.holder_node(**cell) == Some(fresh))
                .count()
                >= 2
                && c.cm_bus.migrations().is_empty()
        })
        .await;
    // Announcements after the last migration settle.
    c.run_for(Duration::from_secs(3), true).await;
    let st = c.cm_bus.stats();
    let migrations = st.migrations.load(Ordering::Relaxed) - migrations0;
    let continuous = st.migrations_continuous.load(Ordering::Relaxed);
    let moved: Vec<CellId> = cells
        .iter()
        .copied()
        .filter(|cell| c.holder_node(*cell) == Some(fresh))
        .collect();
    let (lost, dup) = c.settled_census(Duration::from_secs(2)).await;
    let repl: Vec<_> = c
        .worker_events(&[])
        .into_iter()
        .filter(|e| e.ty.starts_with("repl.") && e.ty != "repl.stale_lease")
        .collect();
    eprintln!(
        "{mode:?}: victim {victim} held {victims_cells:?}; resolves {resolves}; events before the join {before:?}; \
         migrations {migrations} (continuous {continuous}); moved to {fresh}: {moved:?}; lost {lost:?} dup {dup:?}; \
         repl events {repl:#?}"
    );
    assert!(
        balanced && migrations >= 1,
        "{mode:?}: the cell manager did not rebalance onto the fresh worker within 40 s (migrations {migrations}, \
         moved {moved:?}): the scenario proves nothing"
    );
    assert!(
        moved.iter().any(|cell| victims_cells.contains(cell)),
        "{mode:?}: no recovered Cell was migrated ({moved:?} vs {victims_cells:?}): the scenario proves nothing"
    );
    assert!(
        lost.is_empty() && dup.is_empty(),
        "{mode:?}: lost {lost:?} dup {dup:?}"
    );
    assert!(
        repl.is_empty(),
        "{mode:?}: security events on honest nodes after a planned migration of recovered Cells: {repl:#?}"
    );
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "KNOWN FAILURE (wave 7): repl.resolve_fail on honest receivers after a planned migration; run with --ignored"]
async fn known_failure_inproc_a_planned_migration_of_recovered_cells_raises_no_security_event() {
    rebalance_after_recovery(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "KNOWN FAILURE (wave 7): repl.resolve_fail on honest receivers after a planned migration; run with --ignored"]
async fn known_failure_uds_a_planned_migration_of_recovered_cells_raises_no_security_event() {
    rebalance_after_recovery(Mode::Uds).await;
}
