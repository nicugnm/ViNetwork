// SPDX-License-Identifier: MIT OR Apache-2.0
//! Criterion benches for the store hot paths (ADR-0008 §D10: envelope, apply, checkpoint validation, engine
//! commit). Sizes follow C2: a Cell with 500 players at ≤4 KB each is a ≈2 MB batch.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use vn_store::checkpoint::{
    Aabb, CheckpointBatch, CheckpointCore, EntityRecord, IdBlocks, InboundLink, LeaseView,
    LinkVerifier, SignedOffer, StoreCommand, ValidationInput, validate_batch,
};
use vn_store::storage::envelope::{self, RecordKind, Scope};
use vn_store::storage::{Durability, Engine, MemEngine, Table, TagKey, WriteBatch};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedBytes, BoundedVec, CellId, EntityId, EntityIdBlock,
    LeaseEpoch, NodeId, Tick, Vec3,
};

struct AllLinks;
impl LinkVerifier for AllLinks {
    fn offer_signed(&self, _: &SignedOffer) -> bool {
        true
    }
    fn decision(&self, _: EntityId, _: u64, _: CellId, _: AuthorityEpoch) -> bool {
        true
    }
    fn resolve(&self, _: EntityId, _: u64, _: CellId, _: AuthorityEpoch) -> bool {
        true
    }
}
struct NoBlocks;
impl IdBlocks for NoBlocks {
    fn block_for(&self, _: EntityId) -> Option<EntityIdBlock> {
        None
    }
}

fn batch(n: usize, component_bytes: usize, tick: u64, link: InboundLink) -> CheckpointBatch {
    let entities = (0..n)
        .map(|i| EntityRecord {
            entity: EntityId::new(1 + i as u64).unwrap(),
            authority_epoch: AuthorityEpoch::new(3),
            position: Vec3::new((i % 200) as f32, (i / 200) as f32, 1.0),
            link,
            components: BoundedBytes::new(vec![(i % 251) as u8; component_bytes]).unwrap(),
        })
        .collect();
    CheckpointBatch {
        cell: CellId::new(1),
        auth_space: AuthSpaceId::new(1),
        lease_epoch: LeaseEpoch::new(1),
        tick: Tick::new(tick),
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
    let prev = batch(500, 4000, 100, InboundLink::Fresh);
    let next = batch(500, 4000, 250, InboundLink::Held);
    let bytes = next.to_bytes().unwrap();
    g.throughput(Throughput::Bytes(bytes.len() as u64));
    g.bench_function("encode_500x4KB", |b| {
        b.iter(|| black_box(&next).to_bytes().unwrap().len())
    });
    g.bench_function("decode_500x4KB", |b| {
        b.iter(|| CheckpointBatch::from_bytes(black_box(&bytes)).unwrap())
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

criterion_group!(benches, bench_envelope, bench_checkpoint, bench_engine);
criterion_main!(benches);
