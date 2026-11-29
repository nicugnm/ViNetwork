// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot-path benchmarks for vn-kv: the group-commit scheduler (priority lanes + DRR over 64 resources), one KV
//! batch through the deterministic core on the in-memory engine (dedupe, quotas, envelopes), envelope-verified
//! reads, and the bounded wire codec of a 1 KiB set.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use vn_bus::msg::CallId;
use vn_kv::fair::{Cost, FairQueue, Lane};
use vn_kv::{KvCore, KvLimits, KvOp, KvRequest, KvWrite, WriteRequest};
use vn_storage::{MemEngine, TagKey, WriteBatch};
use vn_types::ResourceId;
use vn_types::codec::{decode_exact, encode_to_vec};

/// 2026-11-29T00:00:00Z.
const T0: u64 = 1_764_374_400_000;

struct Item(usize);
impl Cost for Item {
    fn cost(&self) -> usize {
        self.0
    }
}

fn cid(ms: u64, n: u64) -> CallId {
    let mut rand = [0u8; 10];
    rand[3..10].copy_from_slice(&n.to_le_bytes()[..7]);
    CallId::from_parts(ms, rand)
}

fn names(n: usize) -> Vec<ResourceId> {
    (0..n)
        .map(|i| ResourceId::new(&format!("res-{i}")).unwrap())
        .collect()
}

fn scheduler(c: &mut Criterion) {
    let resources = names(64);
    let mut g = c.benchmark_group("fair");
    g.throughput(Throughput::Elements(64 * 64 + 16));
    g.bench_function("push 64x64 kv + 16 checkpoints, pop 4 MiB batches", |b| {
        b.iter_batched(
            || (),
            |()| {
                let mut q: FairQueue<ResourceId, Item> = FairQueue::new(1024, 64);
                for _ in 0..16 {
                    q.push_priority(Lane::Checkpoint, Item(64 * 1024)).unwrap();
                }
                for r in &resources {
                    for _ in 0..64 {
                        q.push_kv(r.clone(), Item(1024 + 64)).unwrap();
                    }
                }
                let mut taken = 0usize;
                while !q.is_empty() {
                    let batch = q.pop_batch(4 << 20);
                    taken += batch.priority.len() + batch.kv.len();
                }
                black_box(taken)
            },
            BatchSize::SmallInput,
        )
    });
    g.finish();
}

fn core_apply(c: &mut Criterion) {
    let resources = names(8);
    let mut g = c.benchmark_group("core");
    for batch_len in [16usize, 256] {
        g.throughput(Throughput::Elements(batch_len as u64));
        g.bench_function(
            format!("apply {batch_len} sets of 1 KiB (mem engine)"),
            |b| {
                let engine = Arc::new(MemEngine::new());
                let mut core =
                    KvCore::open(engine, TagKey::insecure_test_key(), KvLimits::default()).unwrap();
                let mut n = 0u64;
                b.iter_batched(
                    || {
                        (0..batch_len)
                            .map(|i| {
                                n += 1;
                                WriteRequest {
                                    namespace: resources[i % resources.len()].clone(),
                                    write: KvWrite::Set {
                                        key: format!("k{}", n % 5000).into_bytes(),
                                        value: vec![7u8; 1024],
                                    },
                                    if_version: None,
                                    fence: None,
                                    call_id: cid(T0 - 1000 + (n / 1000), n),
                                }
                            })
                            .collect::<Vec<_>>()
                    },
                    |writes| {
                        let applied = core.apply(WriteBatch::new(), &writes, T0);
                        assert!(applied.commit.is_ok());
                        black_box(applied.results.len())
                    },
                    BatchSize::SmallInput,
                )
            },
        );
    }
    g.finish();
}

fn reads(c: &mut Criterion) {
    let ns = ResourceId::new("shop").unwrap();
    let engine = Arc::new(MemEngine::new());
    let mut core = KvCore::open(engine, TagKey::insecure_test_key(), KvLimits::default()).unwrap();
    let writes: Vec<WriteRequest> = (0..1000u64)
        .map(|i| WriteRequest {
            namespace: ns.clone(),
            write: KvWrite::Set {
                key: format!("item/{i:04}").into_bytes(),
                value: vec![1u8; 256],
            },
            if_version: None,
            fence: None,
            call_id: cid(T0 - 10, i + 1),
        })
        .collect();
    assert!(core.apply(WriteBatch::new(), &writes, T0).commit.is_ok());
    let reader = core.reader();
    let mut g = c.benchmark_group("read");
    g.bench_function("get 256 B (envelope verified)", |b| {
        b.iter(|| reader.get(black_box(&ns), black_box(b"item/0500")).unwrap())
    });
    g.bench_function("list page of 100", |b| {
        b.iter(|| reader.list(black_box(&ns), b"item/", None, 100).unwrap())
    });
    g.finish();
}

fn codec(c: &mut Criterion) {
    let req = KvRequest {
        call_id: cid(T0, 1),
        namespace: ResourceId::new("shop").unwrap(),
        op: KvOp::Set {
            key: b"player/42/cart".to_vec(),
            value: vec![9u8; 1024],
            if_version: None,
            fence: None,
        },
    };
    let bytes = encode_to_vec(&req, 64 * 1024).unwrap();
    let mut g = c.benchmark_group("proto");
    g.throughput(Throughput::Bytes(bytes.len() as u64));
    g.bench_function("encode set 1 KiB", |b| {
        b.iter(|| encode_to_vec(black_box(&req), 64 * 1024).unwrap())
    });
    g.bench_function("decode set 1 KiB", |b| {
        b.iter(|| decode_exact::<KvRequest>(black_box(&bytes)).unwrap())
    });
    g.finish();
}

criterion_group!(benches, scheduler, core_apply, reads, codec);
criterion_main!(benches);
