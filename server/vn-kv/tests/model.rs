// SPDX-License-Identifier: MIT OR Apache-2.0
//! Model-based property test of the KV core (ADR-0008 §D10 M2: "CAS and fenced-write races, `Expired` never
//! double-applies (proptest against a model)").

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::*;
use proptest::prelude::*;
use vn_kv::dedupe::call_time_ms;
use vn_kv::{IfVersion, KvCore, KvError, KvLimits, KvWrite, Outcome, WriteRequest};
use vn_storage::{MemEngine, TagKey, WriteBatch};
use vn_types::{FenceEpoch, FencedLease, LeaseKey};

const NS: [&str; 3] = ["a", "ab", "b"];

#[derive(Debug, Clone)]
enum Op {
    Set {
        ns: usize,
        key: u8,
        len: usize,
        cas: u8,
        fence: Option<u64>,
    },
    Delete {
        ns: usize,
        key: u8,
        cas: u8,
    },
    Retry(usize),
}

fn arb_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        5 => (0..NS.len(), 0u8..6, 0usize..64, 0u8..4, proptest::option::of(0u64..6))
            .prop_map(|(ns, key, len, cas, fence)| Op::Set { ns, key, len, cas, fence }),
        2 => (0..NS.len(), 0u8..6, 0u8..4).prop_map(|(ns, key, cas)| Op::Delete { ns, key, cas }),
        3 => (0usize..64).prop_map(Op::Retry),
    ]
}

#[derive(Default, Clone)]
struct Model {
    data: BTreeMap<(usize, u8), (u64, usize)>,
    floor: BTreeMap<usize, u64>,
    last_version: u64,
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn core_matches_model(
        ops in proptest::collection::vec(arb_op(), 1..80),
        batch_sizes in proptest::collection::vec(1usize..8, 1..40),
        dedupe_cap in prop_oneof![Just(4usize), Just(200_000usize)],
    ) {
        let limits = KvLimits { dedupe_entries: dedupe_cap, ..test_limits() };
        let engine = Arc::new(MemEngine::new());
        let mut core = KvCore::open(engine, TagKey::insecure_test_key(), limits).unwrap();
        let mut model = Model::default();
        // Every request built so far (retries pick one) and the outcome of its first applied attempt.
        let mut issued: Vec<(WriteRequest, Option<Outcome>, (usize, u8))> = Vec::new();
        let mut t = T0 - 10_000;
        let mut next_op = ops.iter();
        let mut done = false;
        for size in batch_sizes.iter().cycle() {
            if done {
                break;
            }
            // Build one batch against the model as it stands before the batch, so CAS versions are live and
            // writes earlier in the same batch race them.
            let mut chunk: Vec<(WriteRequest, (usize, u8))> = Vec::new();
            while chunk.len() < *size {
                let Some(op) = next_op.next() else {
                    done = true;
                    break;
                };
                t += 1;
                let built = match op {
                    Op::Set { ns, key, len, cas: c, fence } => {
                        let mut w = set(NS[*ns], &[*key], &vec![*key; *len], t);
                        w.if_version = cas_of(&model, *c, (*ns, *key));
                        w.fence = fence.map(|e| FencedLease {
                            resource: r(NS[*ns]),
                            key: LeaseKey::new("L").unwrap(),
                            epoch: FenceEpoch::new(e),
                        });
                        (w, (*ns, *key))
                    }
                    Op::Delete { ns, key, cas: c } => {
                        let mut w = del(NS[*ns], &[*key], t);
                        w.if_version = cas_of(&model, *c, (*ns, *key));
                        (w, (*ns, *key))
                    }
                    Op::Retry(i) => {
                        let pool: Vec<(WriteRequest, (usize, u8))> = issued
                            .iter()
                            .map(|(w, _, s)| (w.clone(), *s))
                            .chain(chunk.iter().cloned())
                            .collect();
                        if pool.is_empty() {
                            continue;
                        }
                        pool[i % pool.len()].clone()
                    }
                };
                chunk.push(built);
            }
            if chunk.is_empty() {
                continue;
            }
            let writes: Vec<WriteRequest> = chunk.iter().map(|(w, _)| w.clone()).collect();
            let applied = core.apply(WriteBatch::new(), &writes, T0);
            prop_assert!(applied.commit.is_ok());
            for ((w, slot), res) in chunk.iter().zip(applied.results) {
                let prior = issued.iter().find(|(x, _, _)| x.call_id == w.call_id).and_then(|(_, o, _)| *o);
                if prior.is_some() {
                    // P3: a retry of an applied call is deduplicated (same outcome) or refused Expired; never re-applied.
                    match res {
                        Ok(o) => prop_assert_eq!(Some(o), prior),
                        Err(KvError::Expired) => {}
                        Err(e) => prop_assert!(false, "retry of an applied call: {:?}", e),
                    }
                    continue;
                }
                // The model step is committed only when the core applied the call (a refusal changes nothing).
                let mut trial = model.clone();
                let expect = model_apply(&mut trial, w, *slot);
                match (&res, &expect) {
                    (Ok(got), Ok(want)) => {
                        prop_assert_eq!(got, want);
                        model = trial;
                    }
                    (Err(KvError::CasMismatch { current: a }), Err(KvError::CasMismatch { current: b })) => prop_assert_eq!(a, b),
                    (Err(KvError::StaleLease { floor: a }), Err(KvError::StaleLease { floor: b })) => prop_assert_eq!(a, b),
                    // P3 / ADR-0008 §D7: once the table evicted entries, any call at or below the watermark is refused
                    // `Expired` whether or not it ever applied (the core cannot know). The watermark only rises, so the
                    // final one bounds the one in force when the call was refused.
                    (Err(KvError::Expired), _) => {
                        prop_assert!(dedupe_cap < 200_000, "Expired without eviction for {:?}", w);
                        let wm = core.usage(&w.namespace).watermark_ms;
                        prop_assert!(call_time_ms(&w.call_id) <= wm, "Expired above the watermark {} for {:?}", wm, w);
                    }
                    _ => prop_assert!(false, "core {:?} vs model {:?} for {:?}", res, expect, w),
                }
                if let Some(entry) = issued.iter_mut().find(|(x, _, _)| x.call_id == w.call_id) {
                    if entry.1.is_none() {
                        entry.1 = res.ok();
                    }
                } else {
                    issued.push((w.clone(), res.ok(), *slot));
                }
            }
        }
        // Final state equals the model, per namespace, and usage matches.
        let reader = core.reader();
        for (ni, ns) in NS.iter().enumerate() {
            let got: Vec<(u8, u64, usize)> = reader.export(&r(ns)).unwrap().into_iter().map(|(k, e)| (k[0], e.version, e.value.len())).collect();
            let want: Vec<(u8, u64, usize)> = model.data.iter().filter(|((n, _), _)| *n == ni).map(|((_, k), (v, l))| (*k, *v, *l)).collect();
            prop_assert_eq!(&got, &want, "namespace {}", ns);
            let u = core.usage(&r(ns));
            prop_assert_eq!(u.keys, want.len() as u64);
            prop_assert_eq!(u.bytes, want.iter().map(|(_, _, l)| 64 + 1 + *l as u64).sum::<u64>());
        }
    }
}

fn cas_of(m: &Model, c: u8, slot: (usize, u8)) -> Option<IfVersion> {
    match c {
        0 | 1 => None,
        2 => Some(IfVersion::Absent),
        // The live version when the batch was built (a write earlier in the same batch makes it stale).
        _ => Some(IfVersion::Is(m.data.get(&slot).map_or(1, |(v, _)| *v))),
    }
}

fn model_apply(m: &mut Model, w: &WriteRequest, slot: (usize, u8)) -> Result<Outcome, KvError> {
    let cur = m.data.get(&slot).copied();
    let mut new_floor = None;
    if let Some(f) = &w.fence {
        let floor = m.floor.get(&slot.0).copied().unwrap_or(0);
        if f.epoch.get() < floor {
            return Err(KvError::StaleLease { floor });
        }
        new_floor = Some(f.epoch.get().max(floor));
    }
    match (w.if_version, cur) {
        (Some(IfVersion::Absent), Some((v, _))) => {
            return Err(KvError::CasMismatch { current: Some(v) });
        }
        (Some(IfVersion::Is(want)), c) if c.map(|(v, _)| v) != Some(want) => {
            return Err(KvError::CasMismatch {
                current: c.map(|(v, _)| v),
            });
        }
        _ => {}
    }
    if let Some(f) = new_floor {
        m.floor.insert(slot.0, f);
    }
    match &w.write {
        KvWrite::Set { value, .. } => {
            m.last_version += 1;
            m.data.insert(slot, (m.last_version, value.len()));
            Ok(Outcome::Set {
                version: m.last_version,
            })
        }
        KvWrite::Delete { .. } => Ok(Outcome::Deleted {
            existed: m.data.remove(&slot).is_some(),
        }),
    }
}
