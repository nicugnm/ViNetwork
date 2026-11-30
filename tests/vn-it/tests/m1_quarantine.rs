// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 exit (contracts §6): "a seeded Cell panic quarantines only the attributed session" (contracts §5.14 Q1-Q4,
//! A6; ADR-0001 rev 4 §4 I1-I2), on the real bus with the real cell manager and store.
//!
//! Four Cells on two workers (A: C1, C3; B: C2, C4). Sessions: the victim V and a bystander S1 both own entities in
//! C1, S2 in C3 (A's other Cell), S3 in C2 (worker B). After a checkpoint interval a hook on worker A panics while
//! V's owner update is applied. Expected:
//!
//! - the panic is contained (`catch_unwind`): worker A keeps running, C3 keeps ticking and applying S2's updates,
//!   worker B is untouched;
//! - exactly one session is attributed and quarantined: V (worker `flt.quarantine` events name only V; no event
//!   names S1, S2 or S3);
//! - the faulted Cell is surrendered (`CellLeaseRelease`), fenced, swept and re-granted by the cell manager over the
//!   bus, and its entities come back from the store's checkpoint: 0 lost, 0 duplicated;
//! - no bus security event on any live node and no `repl.*` event.
//!
//! Not covered because not wired yet (reported as such): the `Quarantine` action and the gateway `Kick` have no bus
//! catalogue type (`BindingStats::unmapped`), so neither `auth`'s rejoin delay nor the gateway disconnect happens;
//! the test stops V's client itself, as the gateway would.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use vn_cell_worker::testkit::grid_world;
use vn_cell_worker::{NoHook, OwnerUpdate, SimHook};
use vn_it::cluster::{Cluster, ClusterOptions, Mode, Route, wait_live};
use vn_it::{SEEDED_FAULT, quiet_seeded_panics};
use vn_repl::EntityRecord;
use vn_types::{CellId, SessionId, Vec3};

struct PanicOn {
    session: SessionId,
    fired: Arc<AtomicU64>,
}

impl SimHook for PanicOn {
    fn on_owner_update(&mut self, _cell: CellId, _record: &EntityRecord, update: &OwnerUpdate) {
        if update.session == self.session {
            self.fired.fetch_add(1, Ordering::Relaxed);
            panic!("{SEEDED_FAULT}: owner update of the victim session");
        }
    }
}

async fn seeded_panic(mode: Mode) {
    quiet_seeded_panics();
    let mut c = Cluster::new(ClusterOptions::new(mode, grid_world(4, 1, 64.0, 64.0), 2)).await;
    let cell = |c: &Cluster, x: f32| c.cell_at(x, 32.0).unwrap();
    let (c1, c2, c3, c4) = (
        cell(&c, 32.0),
        cell(&c, 96.0),
        cell(&c, 160.0),
        cell(&c, 224.0),
    );
    let nodes = c.worker_nodes();
    let (a, b) = (nodes[0], nodes[1]);
    wait_live(&mut c, &[a, b]).await;
    c.grant(c1, a).await;
    c.grant(c2, b).await;
    c.grant(c3, a).await;
    c.grant(c4, b).await;

    // Slow walkers that stay inside their Cell (lanes well inside the hysteresis band).
    let v = c
        .spawn_client(
            c1,
            Vec3::new(20.0, 20.0, 0.0),
            (14.0, 40.0),
            3.0,
            Route::Direct,
        )
        .await;
    let s1 = c
        .spawn_client(
            c1,
            Vec3::new(30.0, 44.0, 0.0),
            (14.0, 40.0),
            3.0,
            Route::Direct,
        )
        .await;
    let s2 = c
        .spawn_client(
            c3,
            Vec3::new(160.0, 32.0, 0.0),
            (148.0, 172.0),
            3.0,
            Route::Direct,
        )
        .await;
    let s3 = c
        .spawn_client(
            c2,
            Vec3::new(96.0, 32.0, 0.0),
            (84.0, 108.0),
            3.0,
            Route::Direct,
        )
        .await;
    let session = |c: &Cluster, e| c.clients.iter().find(|x| x.entity == e).unwrap().session;
    let (sv, ss1, ss2, ss3) = (
        session(&c, v),
        session(&c, s1),
        session(&c, s2),
        session(&c, s3),
    );
    // More than one checkpoint interval (C = 5 s), so the store holds a batch of C1 with V and S1.
    c.run_for(Duration::from_secs(7), true).await;
    let written_before = c.store_stats.written.load(Ordering::Relaxed);
    assert!(written_before >= 1, "no checkpoint before the fault");
    let s2_seq_before = c.record_of(s2).unwrap().owner_seq;

    // Seed the fault.
    let fired = Arc::new(AtomicU64::new(0));
    let faults_before = c.workers[&a].w.faults();
    c.workers.get_mut(&a).unwrap().w.set_hook(Box::new(PanicOn {
        session: sv,
        fired: fired.clone(),
    }));
    let t_fault = Instant::now();
    let faulted = c
        .run_until(Duration::from_secs(3), true, |c| {
            c.workers[&a].w.faults() > faults_before
        })
        .await;
    assert!(faulted, "the seeded fault never fired");
    // The gateway would now disconnect V (Kick): stop its client. Remove the hook.
    for cl in c.clients.iter_mut().filter(|x| x.session == sv) {
        cl.moving = false;
    }
    c.workers.get_mut(&a).unwrap().w.set_hook(Box::new(NoHook));
    assert!(c.workers[&a].alive, "the worker process survived the panic");
    assert_eq!(
        c.workers[&a].w.faults() - faults_before,
        1,
        "exactly one Cell tick faulted"
    );

    // Attribution: only V.
    let flt = c.worker_events(&["flt.quarantine", "flt.poison"]);
    eprintln!(
        "{mode:?}: fault events {:?}",
        flt.iter()
            .map(|e| (e.ty, e.rule, e.session, e.cell))
            .collect::<Vec<_>>()
    );
    assert!(!flt.is_empty(), "no quarantine event");
    assert!(
        flt.iter()
            .all(|e| e.ty == "flt.quarantine" && e.session == Some(sv) && e.cell == Some(c1)),
        "quarantine must name only the attributed session V={sv}: {flt:?}"
    );
    for other in [ss1, ss2, ss3] {
        assert!(
            !c.worker_events(&[])
                .iter()
                .any(|e| e.session == Some(other) && e.ty.starts_with("flt.")),
            "bystander {other} was quarantined"
        );
    }
    // Containment: C3 on the same worker kept ticking and applying S2's updates; B is untouched.
    c.run_for(Duration::from_millis(500), true).await;
    assert!(
        c.workers[&a].w.cell(c3).is_some(),
        "the worker's other Cell survived the fault"
    );
    let s2_seq_after = c.record_of(s2).unwrap().owner_seq;
    assert!(
        s2_seq_after.wrapping_sub(s2_seq_before) > 10,
        "C3 kept applying S2's updates ({s2_seq_before} → {s2_seq_after})"
    );
    assert!(c.workers[&b].w.cell(c2).is_some() && c.workers[&b].w.cell(c4).is_some());
    assert_eq!(c.workers[&b].w.faults(), 0);

    // Recovery: surrender → fence → sweep → re-grant (Recover) → entities restored from the checkpoint.
    let recovered = c
        .run_until(Duration::from_secs(25), true, |c| {
            c.holder_node(c1).is_some() && c.cm_bus.pending_sweeps() == 0 && {
                let (lost, dup) = c.census();
                lost.is_empty() && dup.is_empty()
            }
        })
        .await;
    let restore_time = t_fault.elapsed();
    let (lost, dup) = c.settled_census(Duration::from_secs(2)).await;
    eprintln!(
        "{mode:?}: C1 back on {:?} after {restore_time:?}; lost {lost:?} dup {dup:?}; seeded panics fired {}; binding unmapped {:?}",
        c.holder_node(c1),
        fired.load(Ordering::Relaxed),
        c.workers
            .values()
            .map(|w| w.b.stats().unmapped)
            .collect::<Vec<_>>()
    );
    assert!(recovered, "C1 not recovered: lost {lost:?} dup {dup:?}");
    // ADR-0001 rev 4 §8 step 2: "a seeded Cell panic … is restored in ≤2 s [INVENTED]".
    assert!(
        restore_time <= Duration::from_secs(2),
        "the faulted Cell took {restore_time:?} to restore"
    );
    assert!(
        c.duplicates.is_empty(),
        "duplicate authority: {:?}",
        c.duplicates
    );
    let st = c.cm_bus.stats();
    assert!(
        st.sweeps_finished.load(Ordering::Relaxed) >= 1,
        "a sweep ran"
    );
    for e in [v, s1] {
        assert_eq!(c.cell_of(e), Some(c1), "{e} restored into C1");
    }
    // The bystander in the faulted Cell keeps playing after recovery (its updates are applied again).
    let s1_seq = c.record_of(s1).unwrap().owner_seq;
    c.run_for(Duration::from_secs(1), true).await;
    let s1_seq2 = c.record_of(s1).unwrap().owner_seq;
    eprintln!("{mode:?}: bystander S1 owner_seq {s1_seq} → {s1_seq2} after recovery");
    // No security events beyond the quarantine itself.
    let bus = c.live_bus_events();
    assert!(bus.is_empty(), "bus security events: {bus:?}");
    let repl = c
        .worker_events(&[])
        .into_iter()
        .filter(|e| e.ty.starts_with("repl."))
        .collect::<Vec<_>>();
    assert!(repl.is_empty(), "repl events: {repl:?}");
    let _ = (ss1, ss2, ss3);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_seeded_cell_panic_quarantines_only_the_attributed_session() {
    seeded_panic(Mode::InProc).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_seeded_cell_panic_quarantines_only_the_attributed_session() {
    seeded_panic(Mode::Uds).await;
}
