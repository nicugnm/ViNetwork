// SPDX-License-Identifier: MIT OR Apache-2.0
//! Netcode chaos on the owner-update path (ADR-0003 §D15 S11 "2%/5% loss + 30 ms jitter"; ADR-0003 §D8 V8;
//! contracts §5.2 at-most-once): honest clients whose updates reach the Cell with loss, jitter and reordering.
//!
//! Twelve clients cross four Cells on two real workers (real bus, cell manager and store). The client → Cell path
//! (what the gateway forwards) is impaired per condition; the server sees the updates at their delayed receive
//! ticks. Measured per condition: updates dropped/delayed/reordered, V8 rejects answered by a Correction (the
//! harness applies Corrections, which have no bus type yet), ownership revocations, transfers.
//!
//! Asserted in every condition: 0 duplicate, 0 lost. Reported (not asserted, the tolerated reject rate is not
//! specified): V8 rejects, Corrections, revocations. The ownership property "an honest client on an S11 link keeps
//! its avatar" is `s11_honest_clients_keep_ownership`, a timing-sensitive perf gate (the serial release step):
//!
//! - Wave 2 failed it: 2% / 5% loss and 5% reordering gave hundreds of `V8.vel` rejects in 20 s for 12 clients and
//!   5-9 of the 12 lost ownership through the failure ladder (Δt came from server receive ticks).
//! - Wave 3 (T4code-10): Δt from the owner's `owner_seq` send clock, and a revocation is re-granted after 2 s.
//! - The harness answers each reject like a client answering the server's Correction (snap to the last accepted
//!   position and velocity), so part of a reject count may be correction feedback; the trigger is the loss.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use vn_cell_worker::testkit::grid_world;
use vn_it::cluster::{Cluster, ClusterOptions, Impair, Mode, Route, wait_live};
use vn_types::{CellId, Vec3};

#[derive(Debug, Clone, Copy)]
struct Row {
    sent: u64,
    rejects: usize,
    revoked: usize,
    transfers: u64,
}

async fn condition(label: &str, impair: Option<Impair>) -> Row {
    let mut c = Cluster::new(ClusterOptions::new(
        Mode::InProc,
        grid_world(4, 1, 64.0, 64.0),
        2,
    ))
    .await;
    c.impair = impair;
    let cells: Vec<CellId> = [32.0f32, 96.0, 160.0, 224.0]
        .iter()
        .map(|x| c.cell_at(*x, 32.0).unwrap())
        .collect();
    let nodes = c.worker_nodes();
    wait_live(&mut c, &nodes).await;
    for (i, cell) in cells.iter().enumerate() {
        c.grant(*cell, nodes[i % 2]).await;
    }
    for i in 0..12u32 {
        let x = 20.0 + 64.0 * (i % 4) as f32;
        c.spawn_client(
            cells[(i % 4) as usize],
            Vec3::new(x, 4.0 + 5.0 * i as f32, 0.0),
            (30.0, 226.0),
            6.0 + (i % 4) as f32 * 5.0,
            Route::Direct,
        )
        .await;
    }
    c.run_for(Duration::from_secs(20), true).await;
    let rejects = c.worker_events(&["val.move_reject"]);
    let revoked = c.worker_events(&["val.ownership_revoked", "val.kick"]);
    let mut rules: std::collections::BTreeMap<&str, usize> = Default::default();
    for e in &rejects {
        *rules.entry(e.rule).or_default() += 1;
    }
    eprintln!(
        "{label}: updates sent {} (dropped {}, delayed {}, reordered {}); V8 rejects {} by rule {rules:?}; corrections applied {}; revocations/kicks {}; transfers {}",
        c.routes.sent,
        c.impaired.dropped,
        c.impaired.delayed,
        c.impaired.reordered,
        rejects.len(),
        c.routes.corrections,
        revoked.len(),
        c.transfers
    );
    assert!(
        c.duplicates.is_empty(),
        "{label}: duplicates {:?}",
        c.duplicates
    );
    let (lost, dup) = c.settled_census(Duration::from_secs(2)).await;
    assert!(
        lost.is_empty() && dup.is_empty(),
        "{label}: lost {lost:?} dup {dup:?}"
    );
    let row = Row {
        sent: c.routes.sent,
        rejects: rejects.len(),
        revoked: revoked.len(),
        transfers: c.transfers,
    };
    c.shutdown().await;
    row
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ideal_link_baseline() {
    let r = condition("ideal", None).await;
    assert_eq!(r.rejects, 0, "honest client rejected on an ideal link");
    assert_eq!(r.revoked, 0);
    assert!(r.transfers > 0 && r.sent > 0);
}

const S11_2: Impair = Impair {
    loss: 0.02,
    jitter_ticks: 1,
    reorder: 0.0,
    reorder_ticks: 0,
};
const S11_5: Impair = Impair {
    loss: 0.05,
    jitter_ticks: 1,
    reorder: 0.0,
    reorder_ticks: 0,
};

// Safety under impairment (run in CI): 0 duplicate and 0 lost are asserted inside `condition`; rejects and
// revocations are printed for the report.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s11_two_percent_loss_30ms_jitter_is_safe() {
    condition("S11 2% loss + 30 ms jitter", Some(S11_2)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s11_five_percent_loss_30ms_jitter_is_safe() {
    condition("S11 5% loss + 30 ms jitter", Some(S11_5)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jitter_only_30ms_is_safe() {
    condition(
        "30 ms jitter only",
        Some(Impair {
            loss: 0.0,
            jitter_ticks: 1,
            reorder: 0.0,
            reorder_ticks: 0,
        }),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loss_only_5_percent_is_safe() {
    condition(
        "5% loss only",
        Some(Impair {
            loss: 0.05,
            jitter_ticks: 0,
            reorder: 0.0,
            reorder_ticks: 0,
        }),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reorder_five_percent_by_100ms_is_safe() {
    condition(
        "5% reordered by 100 ms (+30 ms jitter)",
        Some(Impair {
            loss: 0.0,
            jitter_ticks: 1,
            reorder: 0.05,
            reorder_ticks: 3,
        }),
    )
    .await;
}

/// An honest client on an S11 link keeps its avatar: 0 revocations and kicks (ADR-0003 §D8 V8; wave-2 known
/// failure, fixed by T4code-10). Timing-sensitive: `ignored` in debug builds, run in the serial release perf step.
#[cfg_attr(
    debug_assertions,
    ignore = "timing-sensitive perf gate: release builds only, in the serial perf step (sh tests/ci/exit-suites.sh perf)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s11_honest_clients_keep_ownership() {
    let r = condition("S11 2% loss + 30 ms jitter (ownership)", Some(S11_2)).await;
    assert_eq!(
        r.revoked, 0,
        "honest clients lost their avatar on an S11 link"
    );
}
