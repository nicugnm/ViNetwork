// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot-path benchmarks for vn-bus: frame encode/decode of the biggest steady-state messages, the per-frame
//! authorization pipeline before body decode, and an in-process send→receive round trip (serialize-always).

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use vn_bus::authz::{check_kind, check_lease, check_receiver, check_sender};
use vn_bus::frame::{DEFAULT_MAX_FRAME_LEN, RpcMeta, SendMeta, decode_frame, encode_message};
use vn_bus::msg::{Accept, CellDelta, rule_for};
use vn_bus::testing::{
    RecordingSink, StaticViews, sample_authority_changed, sample_messages, sample_token,
};
use vn_bus::{AuthzViews, Bus, BusConfig, BusMessage, PeerIdentity, inproc};
use vn_types::{
    AuthorityEpoch, BoundedBytes, BoundedVec, CellId, EntityId, LeaseEpoch, NodeId, Role, RoleSet,
    Tick,
};

fn delta(records: usize) -> CellDelta {
    CellDelta {
        tick: Tick::new(1000),
        records: BoundedBytes::new(vec![0x5a; records]).unwrap(),
        authority: BoundedVec::new(
            (0..8)
                .map(|i| sample_authority_changed(100 + i, CellId::new(1), CellId::new(2)))
                .collect(),
        )
        .unwrap(),
    }
}

fn codec(c: &mut Criterion) {
    let meta = SendMeta::at(Tick::new(1000)).with_lease(sample_token(1, 2));
    let mut g = c.benchmark_group("frame");
    for size in [1024usize, 16 * 1024, 64 * 1024] {
        let d = delta(size);
        let frame = encode_message(&d, &meta, RpcMeta::None, DEFAULT_MAX_FRAME_LEN).unwrap();
        g.throughput(Throughput::Bytes(u64::try_from(frame.len()).unwrap()));
        g.bench_function(format!("encode CellDelta {size} B"), |b| {
            b.iter(|| {
                encode_message(black_box(&d), &meta, RpcMeta::None, DEFAULT_MAX_FRAME_LEN).unwrap()
            })
        });
        g.bench_function(format!("decode CellDelta {size} B"), |b| {
            b.iter(|| {
                let f = decode_frame(black_box(&frame), DEFAULT_MAX_FRAME_LEN).unwrap();
                BusMessage::decode(f.header.ty, f.header.ver, f.body).unwrap()
            })
        });
    }
    g.finish();

    let mut g = c.benchmark_group("catalogue");
    let samples = sample_messages();
    let bodies: Vec<_> = samples.iter().map(|m| m.encode_body().unwrap()).collect();
    let total: usize = bodies.iter().map(Vec::len).sum();
    g.throughput(Throughput::Bytes(u64::try_from(total).unwrap()));
    g.bench_function("decode one of every type", |b| {
        b.iter(|| {
            for (m, body) in samples.iter().zip(&bodies) {
                black_box(BusMessage::decode(m.message_type(), m.version(), body).unwrap());
            }
        })
    });
    g.finish();
}

fn authz(c: &mut Criterion) {
    let world = vn_bus::testing::SAMPLE_WORLD;
    let sender =
        PeerIdentity::for_roles(world, NodeId::new(10), RoleSet::single(Role::CellWorker)).unwrap();
    let local =
        PeerIdentity::for_roles(world, NodeId::new(20), RoleSet::single(Role::Gateway)).unwrap();
    let views = StaticViews::new();
    views.set_lease(CellId::new(1), NodeId::new(10), LeaseEpoch::new(2));
    let meta = SendMeta::at(Tick::new(1000)).with_lease(sample_token(1, 2));
    let frame = encode_message(
        &delta(16 * 1024),
        &meta,
        RpcMeta::None,
        DEFAULT_MAX_FRAME_LEN,
    )
    .unwrap();
    c.bench_function(
        "authz/header pipeline (CellDelta, before body decode)",
        |b| {
            b.iter(|| {
                let f = decode_frame(black_box(&frame), DEFAULT_MAX_FRAME_LEN).unwrap();
                let rule = rule_for(f.header.ty).unwrap();
                check_kind(rule, &f.header.rpc, f.header.lease.is_some()).unwrap();
                check_sender(rule, &sender).unwrap();
                check_receiver(rule, &local).unwrap();
                black_box(check_lease(&views, f.header.lease.unwrap(), sender.node()))
            })
        },
    );
}

fn inproc_round_trip(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let world = vn_bus::testing::SAMPLE_WORLD;
    let views = Arc::new(StaticViews::new());
    views.set_lease(CellId::new(1), NodeId::new(10), LeaseEpoch::new(2));
    let mk = |node, role| {
        Bus::new(
            PeerIdentity::for_roles(world, NodeId::new(node), RoleSet::single(role)).unwrap(),
            BusConfig::default(),
            AuthzViews::from_one(views.clone()),
            Arc::new(RecordingSink::new()),
        )
    };
    let a = mk(10, Role::CellWorker);
    let b = mk(11, Role::CellWorker);
    let mut inbox = b.take_inbox().unwrap();
    let (link, _peer) = rt.block_on(async { inproc::connect(&a, &b).unwrap() });
    let meta = SendMeta::at(Tick::new(1)).with_lease(sample_token(1, 2));
    let msg = Accept {
        entity: EntityId::new(1).unwrap(),
        epoch: AuthorityEpoch::new(1),
    };
    const BATCH: u64 = 1000;
    let mut g = c.benchmark_group("inproc");
    g.throughput(Throughput::Elements(BATCH));
    g.bench_function("send→authorize→receive 1000 Accepts", |bench| {
        bench.iter(|| {
            rt.block_on(async {
                for _ in 0..BATCH {
                    link.send(&msg, meta).await.unwrap();
                }
                for _ in 0..BATCH {
                    black_box(inbox.recv().await.unwrap());
                }
            })
        })
    });
    g.finish();
}

criterion_group!(benches, codec, authz, inproc_round_trip);
criterion_main!(benches);
