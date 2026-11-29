// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot-path benchmarks for vn-net (ADR-0002 §D11 inputs; F11 says ≈458 ns per 1,200 B ChaCha20-Poly1305 on a
//! dev box): packet seal/open, key derivation, private-token open (the per-request AEAD), and a VNP
//! connection's build/receive of a full payload.
#![allow(missing_docs, clippy::unwrap_used)]

use std::hint::black_box;
use std::time::Instant;

use criterion::{Criterion, criterion_group, criterion_main};
use rand::SeedableRng;
use rand::rngs::StdRng;
use vn_net::conn::{Connection, ConnectionConfig};
use vn_net::crypto::{self, ConnectTokenParams, Key};
use vn_net::packet::{open_packet, seal_packet};
use vn_proto::fragment::NoGlobalCap;
use vn_proto::netcode::{self, AddressList, PacketType, Receiver};
use vn_proto::{ChannelId, PROTOCOL_ID};

fn bench(c: &mut Criterion) {
    let key = Key::from_bytes([7; 32]);
    let payload = [0xA5u8; 1200];
    let pkt = seal_packet(
        &key,
        PROTOCOL_ID,
        PacketType::Payload,
        123_456,
        None,
        &payload,
    )
    .unwrap();
    c.bench_function("seal_payload_1200", |b| {
        b.iter(|| {
            seal_packet(
                &key,
                PROTOCOL_ID,
                PacketType::Payload,
                black_box(9),
                None,
                black_box(&payload),
            )
        })
    });
    c.bench_function("parse_and_open_payload_1200", |b| {
        b.iter(|| {
            let p = netcode::parse_encrypted(black_box(&pkt), Receiver::Server).unwrap();
            open_packet(&key, PROTOCOL_ID, &p).map(|b| b.as_slice().len())
        })
    });
    c.bench_function("hchacha20_derive", |b| {
        b.iter(|| {
            crypto::derive_connection_key(
                black_box(&[1; 32]),
                black_box(&[2; 8]),
                black_box(&[3; 8]),
            )
        })
    });

    let params = ConnectTokenParams {
        protocol_id: PROTOCOL_ID,
        create_timestamp: 1,
        expire_timestamp: 31,
        timeout_seconds: 10,
        client_id: 5,
        server_addresses: AddressList::new(vec!["127.0.0.1:40000".parse().unwrap()]).unwrap(),
        user_data: [0; 256],
    };
    let tok = crypto::generate_connect_token(&key, &params, &mut StdRng::seed_from_u64(1)).unwrap();
    let keys = [key.clone()];
    c.bench_function("open_private_token", |b| {
        b.iter(|| {
            crypto::open_private_token(
                &keys,
                PROTOCOL_ID,
                31,
                &tok.nonce,
                black_box(&tok.encrypted_private),
            )
            .is_ok()
        })
    });

    c.bench_function("conn_reliable_roundtrip_10x100B", |b| {
        let t0 = Instant::now();
        b.iter(|| {
            let mut s = Connection::new(ConnectionConfig::server());
            let mut cl = Connection::new(ConnectionConfig::client());
            for i in 0..10u8 {
                s.send_reliable(ChannelId::State, &[i; 100]).unwrap();
            }
            let p = s.poll_packet(t0, 0).unwrap();
            cl.on_packet(t0, 0, &p, &mut NoGlobalCap).unwrap();
            let mut n = 0;
            while cl.poll_event().is_some() {
                n += 1;
            }
            n
        })
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
