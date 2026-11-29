// SPDX-License-Identifier: MIT OR Apache-2.0
//! P9 conformance: "a hostile resource at its limits keeps checkpoint and other-resource p99 in budget"
//! (contracts §5.3 P9; ADR-0008 §D7 Fairness; threat model T-26).
//!
//! 1. Deterministic, in batches: the real scheduler and the real core on the in-memory engine.
//! 2. Wall clock: the real service (committer thread, 2 ms window) on the in-memory engine; and, ignored by
//!    default, on redb in a temporary directory (real fsync).

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use vn_kv::fair::{Cost, FairQueue, Lane};
use vn_kv::{KvCore, KvError, KvLimits, KvService, NoLeaseAuthority, SystemClock, WriteRequest};
use vn_storage::{Engine, MemEngine, TagKey, WriteBatch};
use vn_types::ResourceId;

enum Item {
    Kv(WriteRequest, usize),
    Checkpoint(usize, usize),
}

impl Cost for Item {
    fn cost(&self) -> usize {
        match self {
            Item::Kv(w, _) => w.cost(),
            Item::Checkpoint(_, bytes) => *bytes,
        }
    }
}

fn pct(v: &mut [u64], p: f64) -> u64 {
    v.sort_unstable();
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i]
}

#[test]
fn hostile_resources_at_their_limits_in_batches() {
    let limits = test_limits();
    let engine = Arc::new(MemEngine::new());
    let mut core = KvCore::open(engine, TagKey::insecure_test_key(), limits.clone()).unwrap();
    let mut q: FairQueue<ResourceId, Item> = FairQueue::new(limits.lane_cap, limits.max_pending);
    let hostile: Vec<ResourceId> = (0..20).map(|i| r(&format!("hostile{i}"))).collect();
    let polite = r("polite");
    let mut polite_wait = Vec::new();
    let mut ckpt_wait = Vec::new();
    let mut served: HashMap<ResourceId, usize> = HashMap::new();
    let mut max_kv_share = 0usize;
    let rounds = 300usize;
    let value = vec![0xAB; limits.max_value];
    for round in 0..rounds {
        for (i, h) in hostile.iter().enumerate() {
            // Keep every hostile flow at its pending cap, with the largest values, on a rotating key set.
            let mut n = 0u32;
            while q
                .push_kv(
                    h.clone(),
                    Item::Kv(
                        set(h.as_str(), &(n % 64).to_le_bytes(), &value, T0 + i as u64),
                        round,
                    ),
                )
                .is_ok()
            {
                n += 1;
            }
        }
        q.push_kv(
            polite.clone(),
            Item::Kv(
                set("polite", &(round as u32).to_le_bytes(), b"small", T0),
                round,
            ),
        )
        .unwrap();
        q.push_priority(Lane::Checkpoint, Item::Checkpoint(round, 1 << 20))
            .unwrap_or_else(|_| panic!());
        let batch = q.pop_batch(limits.batch_bytes);
        if !batch.priority.is_empty() {
            max_kv_share = max_kv_share.max(batch.kv_bytes);
        }
        let mut extra = WriteBatch::new();
        for (_, item) in &batch.priority {
            if let Item::Checkpoint(enq, bytes) = item {
                ckpt_wait.push((round - enq) as u64);
                extra.put(
                    vn_storage::Table::new("ckpt"),
                    enq.to_le_bytes().to_vec(),
                    vec![0u8; *bytes],
                );
            }
        }
        let mut writes = Vec::new();
        for (k, item) in batch.kv {
            if let Item::Kv(w, enq) = item {
                *served.entry(k.clone()).or_default() += w.cost();
                if k == polite {
                    polite_wait.push((round - enq) as u64);
                }
                writes.push(w);
            }
        }
        let applied = core.apply(extra, &writes, T0 + 1000);
        assert!(applied.commit.is_ok());
        for res in applied.results {
            assert!(res.is_ok(), "{res:?}");
        }
    }
    // Checkpoints: always in the batch they were queued for.
    assert!(
        ckpt_wait.iter().all(|w| *w == 0),
        "checkpoint waited: {:?}",
        ckpt_wait.iter().max()
    );
    // KV took at most half of every batch that had checkpoint work.
    assert!(
        max_kv_share <= limits.batch_bytes / 2,
        "kv share {max_kv_share}"
    );
    // The polite resource is served within one batch at p99.
    let p99 = pct(&mut polite_wait, 0.99);
    let max = *polite_wait.iter().max().unwrap();
    println!(
        "batches: {rounds}, polite wait p99 = {p99} batches (max {max}), checkpoint wait max = 0, kv share max = {max_kv_share} B"
    );
    assert!(p99 <= 1 && max <= 2, "polite p99 {p99} max {max}");
    // Hostile flows split the KV share evenly (within one item plus one quantum).
    let hs: Vec<usize> = hostile.iter().map(|h| served[h]).collect();
    let spread = hs.iter().max().unwrap() - hs.iter().min().unwrap();
    assert!(
        spread <= 2 * (limits.max_value + 64 + 8 + vn_kv::fair::QUANTUM),
        "spread {spread}: {hs:?}"
    );
}

struct Measured {
    polite: Vec<u64>,
    checkpoint: Vec<u64>,
    hostile_ok: u64,
    hostile_limited: u64,
}

async fn hostile_run(engine: Arc<dyn Engine>, hostile_n: usize, run_for: Duration) -> Measured {
    let svc = Arc::new(
        KvService::open(
            engine,
            TagKey::insecure_test_key(),
            KvLimits::default(),
            Arc::new(SystemClock::default()),
            Arc::new(NoLeaseAuthority),
        )
        .unwrap(),
    );
    let stop_at = Instant::now() + run_for;
    let mut tasks = Vec::new();
    // Each hostile resource runs 8 concurrent writers, so it sits at its rate limit and pending cap; values are
    // the largest allowed, on a 4-key working set (the in-memory test engine copies its map on every durable
    // commit, so a large working set would measure that copy instead of the scheduler).
    for i in 0..hostile_n {
        for lane in 0..8u32 {
            let svc = svc.clone();
            tasks.push(tokio::spawn(async move {
                let name = format!("hostile{i}");
                let me = p(&name);
                let value = vec![0xCD; 16 * 1024];
                let (mut ok, mut limited, mut n) = (0u64, 0u64, lane);
                while Instant::now() < stop_at {
                    let now = vn_types::UnixMillis::now().get();
                    match svc
                        .write(&me, set(&name, &(n % 4).to_le_bytes(), &value, now))
                        .await
                    {
                        Ok(_) => ok += 1,
                        Err(KvError::RateLimited { retry_after_ms }) => {
                            limited += 1;
                            tokio::time::sleep(Duration::from_millis(retry_after_ms.max(1))).await;
                        }
                        Err(e) => panic!("hostile write failed: {e:?}"),
                    }
                    n = n.wrapping_add(8);
                }
                (ok, limited)
            }));
        }
    }
    let polite = {
        let svc = svc.clone();
        tokio::spawn(async move {
            let me = p("polite");
            let mut lat = Vec::new();
            let mut i = 0u32;
            while Instant::now() < stop_at {
                let t = Instant::now();
                svc.write(
                    &me,
                    set(
                        "polite",
                        &i.to_le_bytes(),
                        b"v",
                        vn_types::UnixMillis::now().get(),
                    ),
                )
                .await
                .unwrap();
                lat.push(t.elapsed().as_micros() as u64);
                i += 1;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            lat
        })
    };
    let checkpoint = {
        let svc = svc.clone();
        tokio::spawn(async move {
            let mut lat = Vec::new();
            let mut i = 0u32;
            while Instant::now() < stop_at {
                let mut b = WriteBatch::new();
                b.put(
                    vn_storage::Table::new("ckpt"),
                    i.to_le_bytes().to_vec(),
                    vec![0u8; 512 * 1024],
                );
                let t = Instant::now();
                svc.submit_priority(Lane::Checkpoint, b).await.unwrap();
                lat.push(t.elapsed().as_micros() as u64);
                i += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            lat
        })
    };
    let (mut hostile_ok, mut hostile_limited) = (0, 0);
    for t in tasks {
        let (o, l) = t.await.unwrap();
        hostile_ok += o;
        hostile_limited += l;
    }
    let m = Measured {
        polite: polite.await.unwrap(),
        checkpoint: checkpoint.await.unwrap(),
        hostile_ok,
        hostile_limited,
    };
    svc.shutdown();
    m
}

fn report(label: &str, mut m: Measured) -> (u64, u64) {
    let (pp50, pp99) = (pct(&mut m.polite, 0.5), pct(&mut m.polite, 0.99));
    let (cp50, cp99) = (pct(&mut m.checkpoint, 0.5), pct(&mut m.checkpoint, 0.99));
    println!(
        "{label}: polite KV ack p50 {:.2} ms p99 {:.2} ms (n={}); checkpoint ack p50 {:.2} ms p99 {:.2} ms (n={}); \
         hostile writes acked {} refused-at-limit {}",
        pp50 as f64 / 1000.0,
        pp99 as f64 / 1000.0,
        m.polite.len(),
        cp50 as f64 / 1000.0,
        cp99 as f64 / 1000.0,
        m.checkpoint.len(),
        m.hostile_ok,
        m.hostile_limited
    );
    (pp99, cp99)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_resources_at_their_limits_wall_clock_mem() {
    let m = hostile_run(Arc::new(MemEngine::new()), 20, Duration::from_secs(2)).await;
    assert!(
        m.hostile_limited > 0,
        "the hostile resources never reached their limits"
    );
    let (pp99, cp99) = report("mem engine, 20 hostile resources", m);
    // ADR-0008 §D2 budgets (one voter): KV ack p99 ≤ 20 ms, checkpoint ack p99 ≤ 50 ms. They are asserted as such
    // in optimised builds; an unoptimised build spends most of each batch in envelope hashing and the test engine's
    // map copy (not in the scheduler, which the batch test above checks exactly), so debug builds get 3× slack to
    // keep the gate deterministic under parallel test load.
    let slack = if cfg!(debug_assertions) { 3 } else { 1 };
    assert!(pp99 <= 20_000 * slack, "polite KV ack p99 {pp99} µs");
    assert!(cp99 <= 50_000 * slack, "checkpoint ack p99 {cp99} µs");
}

/// Real fsync on redb (2PC + quick-repair). Ignored by default (disk-dependent); run with `--ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "disk-dependent timing; run explicitly and report the numbers"]
async fn hostile_resources_at_their_limits_wall_clock_redb() {
    let dir = tempfile::tempdir().unwrap();
    let engine = vn_storage::RedbEngine::open(
        &dir.path().join("kv.redb"),
        vn_storage::EngineOptions::default(),
    )
    .unwrap();
    let m = hostile_run(Arc::new(engine), 20, Duration::from_secs(5)).await;
    let (pp99, cp99) = report("redb engine (fsync), 20 hostile resources", m);
    assert!(
        pp99 <= 250_000 && cp99 <= 250_000,
        "pathological latency: {pp99} / {cp99} µs"
    );
}
