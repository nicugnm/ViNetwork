// SPDX-License-Identifier: MIT OR Apache-2.0
//! EntityId blocks are never reused (contracts §2.5, S6; ADR-0003 §D3): across clean restarts, process kills,
//! kills in the middle of a durable write, and restores (floors).

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::*;
use vn_cell_manager::manager::CellManager;
use vn_cell_manager::state::Floors;
use vn_cell_manager::storage::faulty::{FaultPlan, FaultyBackend, SplitMix64};
use vn_cell_manager::storage::{DataLayout, Engine, EngineOptions, RedbEngine, TagKey};
use vn_types::{ENTITY_ID_BLOCK_SIZE, EntityIdAllocator, NodeId, Tick};

async fn grant_n(cm: &CellManager, node: NodeId, seq: &mut Seq, n: usize) -> Vec<u64> {
    let mut out = Vec::new();
    for _ in 0..n {
        cm.heartbeat(node, seq.next()).unwrap();
        out.push(cm.grant_id_block(node).await.unwrap().index.get());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocks_are_never_reused_across_clean_restarts_on_redb() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    let clock = clock();
    let mut all = Vec::new();
    for round in 0..3 {
        let cm = CellManager::open(
            &layout,
            TagKey::insecure_test_key(),
            signer(),
            options(),
            clock.clone(),
        )
        .await
        .unwrap();
        let node = cm.enroll_node(worker()).await.unwrap();
        let mut seq = Seq(0);
        let got = grant_n(&cm, node, &mut seq, 4).await;
        // Every block of this round lies above every block of earlier rounds.
        if let Some(prev_max) = all.iter().max() {
            assert!(
                got.iter().all(|b| b > prev_max),
                "round {round}: {got:?} vs max {prev_max}"
            );
        }
        all.extend(got);
        cm.shutdown().await.unwrap();
    }
    let distinct: BTreeSet<_> = all.iter().collect();
    assert_eq!(
        distinct.len(),
        all.len(),
        "a block index was reused: {all:?}"
    );
    assert_eq!(all, (0..12).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocks_are_never_reused_after_a_process_kill() {
    let clock = clock();
    let mut engines = Engines::new();
    let mut acknowledged: Vec<u64> = Vec::new();
    for _ in 0..3 {
        let cm = engines.open(clock.clone()).await;
        let node = cm.enroll_node(worker()).await.unwrap();
        let mut seq = Seq(0);
        let got = grant_n(&cm, node, &mut seq, 5).await;
        if let Some(prev_max) = acknowledged.iter().max() {
            assert!(
                got.iter().all(|b| b > prev_max),
                "{got:?} reuses an acknowledged block (max {prev_max})"
            );
        }
        acknowledged.extend(got);
        // Kill: no durable point, no clean close; only what was fsynced survives.
        cm.kill().await.unwrap();
        engines = engines.crash();
    }
    // Ids issued from distinct blocks are distinct (the allocator works per block).
    let mut ids = BTreeSet::new();
    for idx in &acknowledged {
        let block = vn_types::EntityIdBlock {
            index: vn_types::EntityIdBlockIndex::new(*idx).unwrap(),
            node: node(1),
            grant_tick: Tick::ZERO,
        };
        let mut alloc = EntityIdAllocator::new(block);
        for _ in 0..3 {
            assert!(ids.insert(alloc.issue(Tick::ZERO).unwrap()));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocks_are_never_reused_when_killed_mid_write() {
    // redb on the fault-injecting backend: the kill lands at a random backend operation, often inside the durable
    // commit of a grant. Blocks the API acknowledged must never be granted again after the crash image reopens.
    let runs: u64 = std::env::var("VN_CM_CRASH_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24);
    let opts = EngineOptions {
        cache_bytes: 1 << 20,
        relaxed_durability: false,
    };
    let mut total_acked = 0usize;
    for seed in 0..runs {
        let mut rng = SplitMix64::new(seed.wrapping_mul(0x2545_f491_4f6c_dd1d).wrapping_add(3));
        let log_b = FaultyBackend::new(FaultPlan {
            kill_after_ops: Some(40 + rng.below(160)),
            fail_sync_number: None,
        });
        let sm_b = FaultyBackend::new(FaultPlan::default());
        let clock = clock();
        let mut acked: Vec<u64> = Vec::new();
        {
            let log: Arc<dyn Engine> =
                match RedbEngine::open_with_backend(log_b.clone(), "log", opts) {
                    Ok(e) => Arc::new(e),
                    Err(_) => continue,
                };
            let sm: Arc<dyn Engine> =
                Arc::new(RedbEngine::open_with_backend(sm_b.clone(), "sm", opts).unwrap());
            if let Ok(cm) = CellManager::open_engines(
                log,
                sm,
                TagKey::insecure_test_key(),
                signer(),
                options(),
                clock.clone(),
            )
            .await
            {
                if let Ok(node) = cm.enroll_node(worker()).await {
                    let mut seq = Seq(0);
                    for _ in 0..40 {
                        if cm.heartbeat(node, seq.next()).is_err() {
                            break;
                        }
                        match cm.grant_id_block(node).await {
                            Ok(b) => acked.push(b.index.get()),
                            Err(_) => break,
                        }
                    }
                }
                let _ = cm.kill().await;
            }
        }
        // The power cut: durable bytes plus a torn subset of unsynced writes, on both files.
        log_b.kill();
        sm_b.kill();
        let log2: Arc<dyn Engine> = Arc::new(
            RedbEngine::open_with_backend(
                FaultyBackend::from_image(log_b.crash_image(seed), FaultPlan::default()),
                "log",
                opts,
            )
            .unwrap_or_else(|e| panic!("seed {seed}: log image does not reopen: {e}")),
        );
        let sm2: Arc<dyn Engine> = Arc::new(
            RedbEngine::open_with_backend(
                FaultyBackend::from_image(sm_b.crash_image(seed ^ 1), FaultPlan::default()),
                "sm",
                opts,
            )
            .unwrap_or_else(|e| panic!("seed {seed}: sm image does not reopen: {e}")),
        );
        let cm = CellManager::open_engines(
            log2,
            sm2,
            TagKey::insecure_test_key(),
            signer(),
            options(),
            clock.clone(),
        )
        .await
        .unwrap_or_else(|e| panic!("seed {seed}: cell manager does not recover: {e}"));
        let node = cm.enroll_node(worker()).await.unwrap();
        let mut seq = Seq(0);
        let after = grant_n(&cm, node, &mut seq, 3).await;
        if let Some(max) = acked.iter().max() {
            assert!(
                after.iter().all(|b| b > max),
                "seed {seed}: reused a block: acked {acked:?}, after {after:?}"
            );
        }
        total_acked += acked.len();
        cm.kill().await.unwrap();
    }
    eprintln!("mid-write kill runs: {runs}, acknowledged blocks before the kills: {total_acked}");
    assert!(total_acked > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_floors_push_blocks_and_decisions_past_the_cut() {
    let clock = clock();
    let cm = Engines::new().open(clock.clone()).await;
    let n = cm.enroll_node(worker()).await.unwrap();
    let mut seq = Seq(0);
    assert_eq!(grant_n(&cm, n, &mut seq, 1).await, vec![0]);
    cm.advance_floors(Floors {
        entity_block: 5_000,
        decision: 9_000,
        node: 70,
        lease_epoch: 40,
    })
    .await
    .unwrap();
    assert_eq!(grant_n(&cm, n, &mut seq, 1).await, vec![5_000]);
    // A lower floor never lowers anything.
    cm.advance_floors(Floors {
        entity_block: 10,
        ..Floors::default()
    })
    .await
    .unwrap();
    assert_eq!(grant_n(&cm, n, &mut seq, 1).await, vec![5_001]);
    // NodeIds and lease epochs respect their floors too.
    let n2 = cm.enroll_node(worker()).await.unwrap();
    assert!(n2.get() >= 70);
    cm.define_cell(cell_def(1)).await.unwrap();
    cm.heartbeat(n2, 1).unwrap();
    let t = cm.grant_cell(vn_types::CellId::new(1), n2).await.unwrap();
    assert_eq!(t.lease_epoch.get(), 40);
    // Block 5,001 covers ids [5001·2^16, 5002·2^16).
    assert_eq!(cm.read(|s| s.id_high_water()), Some(5_001));
    let _ = ENTITY_ID_BLOCK_SIZE;
}
