// SPDX-License-Identifier: MIT OR Apache-2.0
//! Store crash consistency (ADR-0008 §D10 M1 crash suite, scaled for CI).
//!
//! Each run opens redb on the fault-injecting backend, performs a random mix of durable and deferred commits of
//! enveloped records (log appends and checkpoint-sized values), kills the "process" after a random number of
//! backend operations (mid-commit included), builds the crash image (durable bytes plus a random subset of unsynced
//! writes, torn at 4 KiB), reopens it and checks:
//! - the database opens (repair) and every record's envelope tag verifies (0 undetected corruptions);
//! - every acknowledged durable commit survived (0 acknowledged writes lost); a key may only hold its last
//!   acknowledged value or a value of a later, unacknowledged commit.
//!
//! `VN_CRASH_RUNS` raises the run count (the M1 gate asks for 10,000).

use std::collections::BTreeMap;

use vn_store::storage::envelope::{self, RecordKind, Scope};
use vn_store::storage::faulty::{FaultPlan, FaultyBackend, SplitMix64};
use vn_store::storage::{
    Durability, Engine, EngineOptions, Order, RedbEngine, StorageError, Table, TagKey, WriteBatch,
};

const T: Table = Table::new("crash");
const DOMAIN: u64 = 77;

fn seal(key: &[u8], payload: &[u8]) -> Vec<u8> {
    envelope::seal(
        &TagKey::insecure_test_key(),
        Scope {
            domain: DOMAIN,
            table: T.name(),
            key,
        },
        RecordKind::Generic,
        payload,
    )
    .unwrap()
}

fn open_checked(key: &[u8], value: &[u8]) -> Result<Vec<u8>, StorageError> {
    envelope::open(
        &TagKey::insecure_test_key(),
        Scope {
            domain: DOMAIN,
            table: T.name(),
            key,
        },
        RecordKind::Generic,
        value,
    )
    .map(<[u8]>::to_vec)
}

/// Per key: the last acknowledged durable value (None = deleted or never written) and every value written after it
/// by commits that were not acknowledged durably.
#[derive(Default, Clone)]
struct Expect {
    acked: Option<Vec<u8>>,
    acked_known: bool,
    later: Vec<Option<Vec<u8>>>,
}

fn run_once(seed: u64) -> (u64, u64) {
    let mut rng = SplitMix64::new(seed);
    let kill_after = 20 + rng.below(400);
    let backend = FaultyBackend::new(FaultPlan {
        kill_after_ops: Some(kill_after),
        fail_sync_number: None,
    });
    let opts = EngineOptions {
        cache_bytes: 1 << 20,
        relaxed_durability: false,
    };
    let engine = match RedbEngine::open_with_backend(backend.clone(), "crash", opts) {
        Ok(e) => e,
        // Killed while creating the database: nothing was acknowledged.
        Err(_) => return (0, 0),
    };
    let mut model: BTreeMap<Vec<u8>, Expect> = BTreeMap::new();
    let mut acked_commits = 0u64;
    for step in 0..200u64 {
        let mut batch = WriteBatch::new();
        let mut touched: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        for _ in 0..(1 + rng.below(4)) {
            let key = format!("k{:02}", rng.below(24)).into_bytes();
            if rng.below(8) == 0 {
                batch.delete(T, key.clone());
                touched.push((key, None));
            } else {
                // Mix small records with page-spanning ones (checkpoint-like), so tearing matters.
                let len = if rng.coin() {
                    16 + rng.below(64)
                } else {
                    3000 + rng.below(9000)
                };
                let payload: Vec<u8> = (0..len)
                    .map(|i| (i as u8) ^ (step as u8) ^ (seed as u8))
                    .collect();
                let sealed = seal(&key, &payload);
                batch.put(T, key.clone(), sealed);
                touched.push((key, Some(payload)));
            }
        }
        let durable = rng.below(4) != 0;
        let result = engine.commit(
            batch,
            if durable {
                Durability::Immediate
            } else {
                Durability::Deferred
            },
        );
        if result.is_ok() && durable {
            // A durable commit also persists every earlier (successful) deferred commit (redb K2).
            for e in model.values_mut() {
                if let Some(last) = e.later.pop() {
                    e.acked = last;
                    e.acked_known = true;
                    e.later.clear();
                }
            }
            for (k, v) in &touched {
                let e = model.entry(k.clone()).or_default();
                e.acked = v.clone();
                e.acked_known = true;
                e.later.clear();
            }
            acked_commits += 1;
        } else {
            // Deferred (durable only with a later durable commit) or failed (the run ends; maybe durable).
            for (k, v) in &touched {
                model.entry(k.clone()).or_default().later.push(v.clone());
            }
        }
        if result.is_err() {
            break;
        }
    }
    drop(engine);
    assert!(
        backend.is_dead() || backend.mutating_ops() <= kill_after,
        "seed {seed}: backend state"
    );

    let image = backend.crash_image(seed ^ 0xdead_beef);
    let reopened = RedbEngine::open_with_backend(
        FaultyBackend::from_image(image, FaultPlan::default()),
        "reopen",
        opts,
    )
    .unwrap_or_else(|e| panic!("seed {seed}: crash image does not reopen: {e}"));
    let rows = reopened
        .scan(T, b"", b"\xff", Order::Ascending, usize::MAX)
        .unwrap();
    let mut found: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (k, v) in rows {
        let payload = open_checked(&k, &v)
            .unwrap_or_else(|e| panic!("seed {seed}: undetected/visible corruption: {e}"));
        found.insert(k, payload);
    }
    for (k, e) in &model {
        let got = found.get(k).cloned();
        let ok = (e.acked_known && got == e.acked)
            || e.later.contains(&got)
            // A key first written by deferred commits only may be absent.
            || (!e.acked_known && got.is_none());
        assert!(
            ok,
            "seed {seed}: key {} lost an acknowledged write (got {:?} bytes, acked {:?} bytes, {} later)",
            String::from_utf8_lossy(k),
            got.as_ref().map(Vec::len),
            e.acked.as_ref().map(Vec::len),
            e.later.len()
        );
    }
    (acked_commits, found.len() as u64)
}

#[test]
fn kill_mid_write_loses_no_acknowledged_commit_and_never_corrupts() {
    let runs: u64 = std::env::var("VN_CRASH_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let mut acked = 0u64;
    let mut records = 0u64;
    for seed in 0..runs {
        let (a, r) = run_once(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1));
        acked += a;
        records += r;
    }
    eprintln!(
        "crash suite: {runs} kill runs, {acked} acknowledged durable commits, {records} records verified after reopen"
    );
    assert!(acked > runs, "the suite must exercise acknowledged commits");
}

#[test]
fn fsync_failure_fail_stops_the_engine() {
    let backend = FaultyBackend::new(FaultPlan::default());
    let engine =
        RedbEngine::open_with_backend(backend.clone(), "fsync", EngineOptions::default()).unwrap();
    backend.fail_next_sync();
    let mut failed = false;
    for i in 0..10u8 {
        let mut b = WriteBatch::new();
        b.put(T, vec![i], seal(&[i], b"v"));
        if engine.commit(b, Durability::Immediate).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "the injected fsync failure must surface");
    assert!(engine.is_failed());
    let mut b = WriteBatch::new();
    b.put(T, vec![99], seal(&[99], b"v"));
    assert!(matches!(
        engine.commit(b, Durability::Immediate),
        Err(StorageError::FailStopped(_))
    ));
    assert!(matches!(
        engine.get(T, &[0]),
        Err(StorageError::FailStopped(_))
    ));
}

#[test]
fn power_cut_keeps_exactly_the_durable_commits() {
    // A clean power cut (no torn writes): the durable image holds every Immediate commit and none of the trailing
    // deferred ones.
    let backend = FaultyBackend::new(FaultPlan::default());
    let engine =
        RedbEngine::open_with_backend(backend.clone(), "cut", EngineOptions::default()).unwrap();
    for i in 0..20u8 {
        let mut b = WriteBatch::new();
        b.put(T, vec![i], seal(&[i], &[i; 100]));
        engine.commit(b, Durability::Immediate).unwrap();
    }
    let mut b = WriteBatch::new();
    b.put(T, vec![200], seal(&[200], b"deferred"));
    engine.commit(b, Durability::Deferred).unwrap();
    // The power cut happens now: no clean close (dropping the engine would flush durably).
    let image = backend.durable_image();
    backend.kill();
    drop(engine);
    let reopened = RedbEngine::open_with_backend(
        FaultyBackend::from_image(image, FaultPlan::default()),
        "r",
        EngineOptions::default(),
    )
    .unwrap();
    for i in 0..20u8 {
        let v = reopened.get(T, &[i]).unwrap().expect("durable commit lost");
        assert_eq!(open_checked(&[i], &v).unwrap(), vec![i; 100]);
    }
    assert_eq!(
        reopened.get(T, &[200]).unwrap(),
        None,
        "a deferred commit must not survive a power cut alone"
    );
}
