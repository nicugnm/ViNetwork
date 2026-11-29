// SPDX-License-Identifier: MIT OR Apache-2.0
//! Criterion benches for the store hot paths (ADR-0008 §D10: envelope, apply, checkpoint validation, engine
//! commit). Sizes follow C2: a Cell with 500 players at ≤4 KB each is a ≈2 MB batch.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use vn_repl::{DecisionId, Digest32, Kinematics, Signature64};
use vn_store::checkpoint::{
    Aabb, CheckpointBatch, CheckpointCore, CheckpointEntity, EntityRecord, IdBlocks, InboundLink,
    LeaseHistory, LeaseView, Lineage, LinkVerifier, StoreCommand, ValidationInput, decode_batch,
    encode_batch, validate_batch,
};
use vn_store::storage::envelope::{self, RecordKind, Scope};
use vn_store::storage::{Durability, Engine, MemEngine, Table, TagKey, WriteBatch};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedBytes, BoundedVec, CellId, EntityId, EntityIdBlock,
    LeaseEpoch, NodeId, Tick, Vec3,
};

struct AllLinks;
impl LinkVerifier for AllLinks {
    fn node_signed(&self, _: NodeId, _: &Digest32, _: &Signature64) -> bool {
        true
    }
    fn cm_signed(&self, _: &Digest32, _: &Signature64) -> bool {
        true
    }
    fn decision(&self, _: DecisionId, _: EntityId, _: CellId) -> bool {
        true
    }
}
struct NoHistory;
impl LeaseHistory for NoHistory {
    fn holder_at(&self, _: CellId, _: LeaseEpoch) -> Option<NodeId> {
        None
    }
}
struct NoBlocks;
impl IdBlocks for NoBlocks {
    fn block_for(&self, _: EntityId) -> Option<EntityIdBlock> {
        None
    }
}

/// `n` entities with `fields` component fields each (≈5 B per field): 800 fields ≈ 4 KB per entity (C2).
fn batch(n: usize, fields: usize, tick: u64, link: InboundLink) -> CheckpointBatch {
    let entities = (0..n)
        .map(|i| {
            let mut record = EntityRecord::new(
                EntityId::new(1 + i as u64).unwrap(),
                1,
                Kinematics {
                    pos: Vec3::new((i % 200) as f32, (i / 200) as f32, 1.0),
                    ..Default::default()
                },
                Tick::new(1),
            );
            record.authority_epoch = AuthorityEpoch::new(3);
            let comps = (0..fields.div_ceil(64).min(64))
                .map(|c| vn_repl::ComponentValue {
                    id: c as u16,
                    version: 1,
                    values: BoundedVec::new(vec![(i % 251) as u32; 64]).unwrap(),
                    last_writer: None,
                })
                .collect();
            record.components = BoundedVec::new(comps).unwrap();
            CheckpointEntity {
                record,
                inbound: link,
                lineage: Lineage::empty(),
            }
        })
        .collect();
    CheckpointBatch {
        cell: CellId::new(1),
        auth_space: AuthSpaceId::new(1),
        lease_epoch: LeaseEpoch::new(1),
        tick: Tick::new(tick),
        writer: NodeId::new(3),
        entities: BoundedVec::new(entities).unwrap(),
        offer_copies: BoundedVec::empty(),
        tombstones: BoundedVec::empty(),
    }
}

fn bench_envelope(c: &mut Criterion) {
    let key = TagKey::insecure_test_key();
    let mut g = c.benchmark_group("envelope");
    for size in [1024usize, 64 << 10, 2 << 20] {
        let payload = vec![0xa5u8; size];
        let scope = Scope {
            domain: 1,
            table: "raft_log",
            key: b"0123456789abcdef",
        };
        let sealed = envelope::seal(&key, scope, RecordKind::LogEntry, &payload).unwrap();
        g.throughput(Throughput::Bytes(size as u64));
        g.bench_with_input(BenchmarkId::new("seal", size), &payload, |b, p| {
            b.iter(|| envelope::seal(&key, scope, RecordKind::LogEntry, black_box(p)).unwrap())
        });
        g.bench_with_input(BenchmarkId::new("open", size), &sealed, |b, s| {
            b.iter(|| {
                envelope::open(&key, scope, RecordKind::LogEntry, black_box(s))
                    .unwrap()
                    .len()
            })
        });
    }
    g.finish();
}

fn bench_checkpoint(c: &mut Criterion) {
    let mut g = c.benchmark_group("checkpoint");
    // 500 entities × 4 KB ≈ 2 MB: one busy Cell's batch (C2 planning load).
    let prev = batch(500, 800, 100, InboundLink::Fresh);
    let next = batch(500, 800, 250, InboundLink::Fresh);
    let bytes = encode_batch(&next).unwrap();
    g.throughput(Throughput::Bytes(bytes.len() as u64));
    g.bench_function("encode_500x4KB", |b| {
        b.iter(|| encode_batch(black_box(&next)).unwrap().len())
    });
    g.bench_function("decode_500x4KB", |b| {
        b.iter(|| decode_batch(black_box(&bytes)).unwrap())
    });
    let lease = LeaseView {
        holder: NodeId::new(3),
        lease_epoch: LeaseEpoch::new(1),
        auth_space: AuthSpaceId::new(1),
        bounds: Aabb::new(Vec3::new(0.0, 0.0, -10.0), Vec3::new(256.0, 256.0, 100.0)).unwrap(),
        dilation_m: 10.0,
    };
    g.bench_function("validate_500", |b| {
        b.iter(|| {
            let input = ValidationInput {
                writer: NodeId::new(3),
                lease: Some(&lease),
                floor: None,
                prev: Some(&prev),
                ids: &NoBlocks,
                history: &NoHistory,
                links: &AllLinks,
                now: Tick::new(10_000),
            };
            validate_batch(black_box(&next), &input).unwrap()
        })
    });
    let cmd = StoreCommand::Write {
        writer: NodeId::new(3),
        prev: None,
        batch: BoundedBytes::new(bytes.clone()).unwrap(),
    };
    g.bench_function("apply_write_500x4KB", |b| {
        b.iter_batched(
            CheckpointCore::new,
            |mut core| core.apply_command(1, black_box(&cmd)),
            criterion::BatchSize::LargeInput,
        )
    });
    g.finish();
}

fn bench_engine(c: &mut Criterion) {
    // In-memory engine: the batching and copying cost of the engine layer, without fsync (fsync is N0's job).
    let engine = MemEngine::new();
    let t = Table::new("bench");
    let mut i = 0u64;
    c.bench_function("mem_engine_commit_4KB", |b| {
        b.iter(|| {
            i = i.wrapping_add(1);
            let mut wb = WriteBatch::new();
            wb.put(t, i.to_be_bytes().to_vec(), vec![0u8; 4096]);
            engine.commit(wb, Durability::Deferred).unwrap()
        })
    });
}

fn bench_group_commit(c: &mut Criterion) {
    // The group-commit log writer (ADR-0008 §D2 "batcher"): 16 groups (the store's partitions) each append one
    // 1 KiB entry concurrently; the writer merges them into one Immediate commit. MemEngine: the batching, channel
    // and wake-up cost without fsync (fsync latency is N0's measurement).
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let engine: std::sync::Arc<dyn Engine> = std::sync::Arc::new(MemEngine::new());
    let writer = rt.block_on(async {
        vn_store::storage::LogWriter::spawn(
            engine,
            vn_store::storage::GroupCommitConfig {
                max_delay: std::time::Duration::from_micros(200),
                ..vn_store::storage::GroupCommitConfig::default()
            },
        )
    });
    let t = Table::new("bench_log");
    let mut g = c.benchmark_group("group_commit");
    g.throughput(Throughput::Elements(16));
    let mut i = 0u64;
    g.bench_function("16_groups_x_1KB", |b| {
        b.iter(|| {
            i = i.wrapping_add(1);
            rt.block_on(async {
                let mut tasks = Vec::with_capacity(16);
                for grp in 0..16u64 {
                    let w = writer.clone();
                    let mut wb = WriteBatch::new();
                    // One key per group, overwritten: MemEngine's durable commit copies its whole map, so a
                    // growing table would measure the copy, not the writer.
                    let mut value = vec![0u8; 1024];
                    value[..8].copy_from_slice(&i.to_be_bytes());
                    wb.put(t, grp.to_be_bytes().to_vec(), value);
                    tasks.push(tokio::spawn(async move { w.commit(wb).await }));
                }
                for task in tasks {
                    task.await.unwrap().unwrap();
                }
            })
        })
    });
    g.finish();
    let s = writer.stats();
    let commits = s.commits.load(std::sync::atomic::Ordering::Relaxed).max(1);
    eprintln!(
        "group_commit: {} requests in {} commits (avg {:.1}/commit, max {})",
        s.requests.load(std::sync::atomic::Ordering::Relaxed),
        commits,
        s.requests.load(std::sync::atomic::Ordering::Relaxed) as f64 / commits as f64,
        s.max_batch.load(std::sync::atomic::Ordering::Relaxed)
    );
}

criterion_group!(
    benches,
    bench_envelope,
    bench_checkpoint,
    bench_engine,
    bench_group_commit
);
criterion_main!(benches);
