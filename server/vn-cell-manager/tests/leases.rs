// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cell leases: grant, renew (heartbeats), expire (TTL), fence (contracts §5.4, A3, A5; ADR-0003 §D3, §D13).

mod common;

use std::collections::BTreeSet;

use common::*;
use vn_cell_manager::manager::CmError;
use vn_cell_manager::state::{LeaseState, Refusal};
use vn_types::{CellId, CellLeaseToken, LeaseEpoch};

const C1: CellId = CellId::new(1);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_renew_expire_and_fence() {
    let clock = clock();
    let engines = Engines::new();
    let cm = engines.open(clock.clone()).await;
    let a = cm.enroll_node(worker()).await.unwrap();
    let b = cm.enroll_node(worker()).await.unwrap();
    assert_ne!(a, b);
    cm.define_cell(cell_def(1)).await.unwrap();
    let (mut sa, mut sb) = (Seq(0), Seq(0));

    // No live session, no lease.
    assert!(matches!(cm.grant_cell(C1, a).await, Err(CmError::NotLive(n)) if n == a));

    // Grant.
    cm.heartbeat(a, sa.next()).unwrap();
    let t1 = cm.grant_cell(C1, a).await.unwrap();
    assert_eq!(
        t1,
        CellLeaseToken {
            cell: C1,
            lease_epoch: LeaseEpoch::new(1)
        }
    );
    assert_eq!(cm.check_lease(t1).unwrap(), a);
    assert_eq!(cm.check_lease_linearizable(t1).await.unwrap(), a);
    assert_eq!(cm.heartbeat(a, sa.next()).unwrap().cells, vec![t1]);

    // Renew: heartbeats every 3 s keep the lease live well past the 5 s TTL.
    for _ in 0..4 {
        clock.advance(secs(3));
        cm.heartbeat(a, sa.next()).unwrap();
        assert!(cm.check_lease(t1).is_ok());
        assert!(cm.sweep().await.unwrap().is_empty());
    }

    // Expire: no heartbeat for 5.5 s. The fence check fails at once; the sweep logs the expiry.
    clock.advance(ms(5_500));
    assert!(matches!(cm.check_lease(t1), Err(CmError::Fenced(t)) if t == t1));
    assert_eq!(cm.sweep().await.unwrap(), vec![a]);
    assert_eq!(cm.read(|s| s.cell(C1).unwrap().state), LeaseState::Expired);
    assert_eq!(cm.partition_map().cell(C1).unwrap().holder, None);

    // The old holder comes back: its acknowledgement lists no Cell (it is fenced).
    assert!(cm.heartbeat(a, sa.next()).unwrap().cells.is_empty());

    // Reassignment waits ≥ 6 s after the old holder's last acknowledged heartbeat.
    let b_first = sb.next();
    cm.heartbeat(b, b_first).unwrap();
    // a heartbeated just now (it is alive but fenced): the wait restarts from that acknowledgement.
    match cm.grant_cell(C1, b).await {
        Err(CmError::NotYetReassignable { wait }) => {
            assert!(wait <= secs(6) && wait > secs(5), "{wait:?}")
        }
        other => panic!("expected NotYetReassignable, got {other:?}"),
    }
    clock.advance(secs(6));
    cm.heartbeat(b, sb.next()).unwrap();
    let t2 = cm.grant_cell(C1, b).await.unwrap();
    assert_eq!(t2.lease_epoch, LeaseEpoch::new(2));

    // Fence: the old token is refused, the new one accepted; nobody can grab a held lease.
    assert!(matches!(cm.check_lease(t1), Err(CmError::Fenced(_))));
    assert_eq!(cm.check_lease(t2).unwrap(), b);
    cm.heartbeat(a, sa.next()).unwrap();
    assert!(matches!(
        cm.grant_cell(C1, a).await,
        Err(CmError::Refused(Refusal::LeaseHeld))
    ));
    // Epochs only grow.
    assert!(t2.lease_epoch > t1.lease_epoch);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn planned_release_needs_no_wait_and_bumps_the_epoch() {
    let clock = clock();
    let cm = Engines::new().open(clock.clone()).await;
    let a = cm.enroll_node(worker()).await.unwrap();
    let b = cm.enroll_node(worker()).await.unwrap();
    cm.define_cell(cell_def(1)).await.unwrap();
    cm.heartbeat(a, 1).unwrap();
    cm.heartbeat(b, 1).unwrap();
    let t1 = cm.grant_cell(C1, a).await.unwrap();
    cm.revoke_cell(t1).await.unwrap();
    // Still held while revoking (the holder ships its snapshot).
    assert_eq!(cm.check_lease(t1).unwrap(), a);
    cm.release_cell(t1).await.unwrap();
    assert!(cm.check_lease(t1).is_err());
    let t2 = cm.grant_cell(C1, b).await.unwrap();
    assert_eq!(t2.lease_epoch, LeaseEpoch::new(2));
    // Revoking with a stale epoch is refused.
    assert!(matches!(
        cm.revoke_cell(t1).await,
        Err(CmError::Refused(Refusal::EpochMismatch))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_listed_nodes_are_fenced_and_ignored() {
    let clock = clock();
    let cm = Engines::new().open(clock.clone()).await;
    let a = cm.enroll_node(worker()).await.unwrap();
    cm.define_cell(cell_def(1)).await.unwrap();
    cm.heartbeat(a, 1).unwrap();
    let t = cm.grant_cell(C1, a).await.unwrap();
    cm.deny_node(a).await.unwrap();
    assert!(cm.check_lease(t).is_err());
    assert!(matches!(
        cm.heartbeat(a, 2),
        Err(CmError::Refused(Refusal::NodeDenied))
    ));
    // A new enrollment never reuses the NodeId.
    let a2 = cm.enroll_node(worker()).await.unwrap();
    assert!(a2.get() > a.get());
    // Replayed heartbeats and unknown nodes are refused.
    cm.heartbeat(a2, 5).unwrap();
    assert!(matches!(cm.heartbeat(a2, 5), Err(CmError::Heartbeat(_))));
    assert!(matches!(
        cm.heartbeat(node(999), 1),
        Err(CmError::Refused(Refusal::UnknownNode))
    ));
    // Roles are enforced: a services node cannot hold a Cell.
    let s = cm.enroll_node(services()).await.unwrap();
    cm.heartbeat(s, 1).unwrap();
    assert!(matches!(
        cm.grant_cell(C1, s).await,
        Err(CmError::Refused(Refusal::WrongRole))
    ));
    // ... but can hold a keyed-service partition.
    assert_eq!(cm.grant_partition(3, s).await.unwrap(), LeaseEpoch::new(1));
    assert_eq!(
        cm.heartbeat(s, 2).unwrap().partitions,
        vec![(3, LeaseEpoch::new(1))]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_fences_everything_and_regrants_intact_holders_at_plus_one() {
    let clock = clock();
    let engines = Engines::new();
    let (a, b, t1, t2) = {
        let cm = engines.open(clock.clone()).await;
        let a = cm.enroll_node(worker()).await.unwrap();
        let b = cm.enroll_node(worker()).await.unwrap();
        cm.define_cell(cell_def(1)).await.unwrap();
        cm.define_cell(cell_def(2)).await.unwrap();
        cm.heartbeat(a, 1).unwrap();
        cm.heartbeat(b, 1).unwrap();
        let t1 = cm.grant_cell(C1, a).await.unwrap();
        let t2 = cm.grant_cell(CellId::new(2), b).await.unwrap();
        cm.shutdown().await.unwrap();
        (a, b, t1, t2)
    };
    // The supervisor restarts the cell manager: log replay, every held lease fenced.
    let cm = engines.open(clock.clone()).await;
    assert!(cm.check_lease(t1).is_err() && cm.check_lease(t2).is_err());
    assert_eq!(cm.read(|s| s.fence_generation()), 1);
    cm.heartbeat(a, 10).unwrap();
    cm.heartbeat(b, 10).unwrap();
    // A4: the intact holder resumes at lease_epoch + 1 without waiting.
    let r1 = cm
        .regrant_after_restart(C1, a, t1.lease_epoch)
        .await
        .unwrap();
    assert_eq!(r1.lease_epoch, LeaseEpoch::new(t1.lease_epoch.get() + 1));
    // Anyone else waits 6 s from the restart (old holders fence themselves at 4 s).
    assert!(matches!(
        cm.grant_cell(CellId::new(2), a).await,
        Err(CmError::NotYetReassignable { .. })
    ));
    // A stale re-grant claim is refused.
    assert!(
        cm.regrant_after_restart(CellId::new(2), a, t2.lease_epoch)
            .await
            .is_err()
    );
    clock.advance(secs(6));
    cm.heartbeat(a, 11).unwrap();
    let moved = cm.grant_cell(CellId::new(2), a).await.unwrap();
    assert_eq!(moved.lease_epoch, LeaseEpoch::new(t2.lease_epoch.get() + 1));
}

/// F1 NEEDS (wave-3 hand-off): after a cell-manager restart, the Cells of a node the supervisor reports as exited
/// (`CmBus::on_child_exit`: deny-listed, then exited) are reassignable at once. Before, the restart counted as the
/// node's last acknowledgement, so they waited 6 s from the restart and a cm or store kill restored entities about
/// 8.5 s later instead of about 2.5 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_restart_an_exited_holders_cells_are_reassignable_at_once() {
    let clock = clock();
    let engines = Engines::new();
    let (a, b) = {
        let cm = engines.open(clock.clone()).await;
        let a = cm.enroll_node(worker()).await.unwrap();
        let b = cm.enroll_node(worker()).await.unwrap();
        cm.define_cell(cell_def(1)).await.unwrap();
        cm.heartbeat(a, 1).unwrap();
        cm.heartbeat(b, 1).unwrap();
        cm.grant_cell(C1, a).await.unwrap();
        cm.shutdown().await.unwrap();
        (a, b)
    };
    let cm = engines.open(clock.clone()).await;
    cm.heartbeat(b, 10).unwrap();
    // The supervisor reports that a's process exited (what `CmBus::on_child_exit` does).
    cm.deny_node(a).await.unwrap();
    cm.node_exited(a);
    let t = cm.grant_cell(C1, b).await.expect("reassignable at once");
    assert!(cm.check_lease(t).is_ok());
    // A node deny-listed without an exit report still waits for the 6 s rule.
    let c = cm.enroll_node(worker()).await.unwrap();
    cm.define_cell(cell_def(2)).await.unwrap();
    cm.heartbeat(c, 1).unwrap();
    cm.grant_cell(CellId::new(2), c).await.unwrap();
    clock.advance(secs(1));
    cm.heartbeat(b, 11).unwrap();
    cm.deny_node(c).await.unwrap();
    assert!(matches!(
        cm.grant_cell(CellId::new(2), b).await,
        Err(CmError::NotYetReassignable { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partition_map_is_published_and_its_version_never_goes_back() {
    let clock = clock();
    let engines = Engines::new();
    let v_before_restart = {
        let cm = engines.open(clock.clone()).await;
        let mut rx = cm.subscribe_map();
        let a = cm.enroll_node(worker()).await.unwrap();
        cm.define_cell(cell_def(1)).await.unwrap();
        cm.heartbeat(a, 1).unwrap();
        let v0 = cm.partition_map().version;
        let t = cm.grant_cell(C1, a).await.unwrap();
        rx.changed().await.unwrap();
        let map = cm.partition_map();
        assert!(map.version > v0);
        let entry = map.cell(C1).unwrap();
        assert_eq!((entry.holder, entry.token()), (Some(a), Some(t)));
        assert_eq!(map.partitions.len(), 16);
        let v = map.version;
        cm.shutdown().await.unwrap();
        v
    };
    let cm = engines.open(clock).await;
    let map = cm.partition_map();
    assert!(
        map.version > v_before_restart,
        "restart fenced the lease: the version moved forward"
    );
    assert_eq!(map.cell(C1).unwrap().holder, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_voter_with_membership_plumbing() {
    let cm = Engines::new().open(clock()).await;
    assert_eq!(cm.voters(), BTreeSet::from([1]));
    // M3 growth path exists; with the M1 network a learner is never reached, so it is removed again.
    cm.add_learner(2, "node-2").await.unwrap();
    cm.change_membership(BTreeSet::from([1]), false)
        .await
        .unwrap();
    assert_eq!(cm.voters(), BTreeSet::from([1]));
}
