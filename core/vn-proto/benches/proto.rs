// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot-path decode benchmarks: encrypted header parse and full VNP packet walk (ADR-0002 §D11 gate inputs).
#![allow(missing_docs)]

use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use vn_proto::channel::{ChannelId, Direction};
use vn_proto::netcode::{self, PacketType, Receiver};
use vn_proto::vnp::{self, Chunk, PacketWriter, ReliableChunk, VnpHeader};

fn bench(c: &mut Criterion) {
    let mut pkt = Vec::new();
    netcode::write_encrypted_header(&mut pkt, PacketType::Payload, 123_456, None);
    pkt.extend_from_slice(&[0u8; 1200 + 16]);
    c.bench_function("parse_encrypted_1200", |b| {
        b.iter(|| netcode::parse_encrypted(black_box(&pkt), Receiver::Server))
    });

    let data = [7u8; 100];
    let mut w = PacketWriter::new(&VnpHeader::default(), Direction::ServerToClient).unwrap();
    for i in 0..10u16 {
        let ch = Chunk::Reliable(ReliableChunk {
            channel: ChannelId::State,
            msg_seq: i,
            fragment: None,
            data: &data,
        });
        assert!(w.push(&ch).unwrap());
    }
    let payload = w.finish();
    c.bench_function("vnp_walk_10_reliable", |b| {
        b.iter(|| {
            let (_, it) =
                vnp::parse_packet(black_box(&payload), Direction::ServerToClient).unwrap();
            it.filter(|c| c.is_ok()).count()
        })
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
