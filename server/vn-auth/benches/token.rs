// SPDX-License-Identifier: MIT OR Apache-2.0
//! Connect-token hot paths (contracts §5.7 T7: reconnect bursts ≥5,000 issuances/s; ADR-0002 §D3: ≥2,000
//! handshakes/s per gateway, each opening one private token).

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use vn_auth::token::{ConnectTokenIssuer, TokenIssuerConfig, TokenRequest};
use vn_types::{SessionId, UnixMillis, WorldId};

fn bench(c: &mut Criterion) {
    let now = UnixMillis::new(1_764_400_000_000);
    let issuer =
        ConnectTokenIssuer::new(WorldId::new(1), TokenIssuerConfig::default(), now).unwrap();
    let addr = "198.51.100.1:40000".parse().unwrap();
    let req = TokenRequest {
        session: SessionId::new(42).unwrap(),
        public_addresses: vec![addr, addr, addr],
        internal_addresses: vec![addr, addr, addr],
        proto_minor: 0,
    };
    c.bench_function("connect_token_issue", |b| {
        b.iter(|| black_box(issuer.issue(black_box(&req), now).unwrap()))
    });
    let token = issuer.issue(&req, now).unwrap();
    c.bench_function("connect_token_open", |b| {
        b.iter(|| black_box(issuer.open(black_box(&token.bytes[..]), now).unwrap()))
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
