// SPDX-License-Identifier: MIT OR Apache-2.0
//! `front`'s per-request hot path (ADR-0002 §D3: `/join` bursts ≥5,000 issuances/s): strict body parsing,
//! response rendering and the per-source limiter. Run: `cargo bench -p vn-front --bench parse`.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use vn_front::api::{b64, parse_join, parse_resume, render_join};
use vn_front::rate::SourceLimiter;
use vn_front::{Admission, JoinReply};

fn join_body() -> Vec<u8> {
    format!(
        r#"{{"provider":"device-key","proof":"{}","nonce":"{}","resume_key":"{}","build":"vn-client/1.0.0"}}"#,
        b64(&[7; 96]),
        b64(&[2; 32]),
        b64(&[3; 32])
    )
    .into_bytes()
}

fn oidc_body() -> Vec<u8> {
    // A ~1.2 KB RS256 ID token's worth of proof bytes.
    format!(
        r#"{{"provider":"oidc","proof":"{}","nonce":"{}","resume_key":"{}","build":"vn-client/1.0.0"}}"#,
        b64(&[b'x'; 1200]),
        b64(&[2; 32]),
        b64(&[3; 32])
    )
    .into_bytes()
}

fn resume_body() -> Vec<u8> {
    format!(
        r#"{{"ticket":"{}","next_key":"{}","nonce":"{}","signature":"{}"}}"#,
        b64(&[1; 121]),
        b64(&[2; 32]),
        b64(&[3; 32]),
        b64(&[4; 64])
    )
    .into_bytes()
}

fn bench(c: &mut Criterion) {
    let join = join_body();
    let oidc = oidc_body();
    let resume = resume_body();
    c.bench_function("front/parse_join_device_key", |b| {
        b.iter(|| parse_join(black_box(&join)).unwrap())
    });
    c.bench_function("front/parse_join_oidc_1200b", |b| {
        b.iter(|| parse_join(black_box(&oidc)).unwrap())
    });
    c.bench_function("front/parse_resume", |b| {
        b.iter(|| parse_resume(black_box(&resume)).unwrap())
    });
    let admitted = JoinReply::Admitted(Admission {
        session: 1 << 40,
        player: 1 << 41,
        connect_token: vec![9; 2048],
        resume_ticket: vec![8; 121],
        ticket_id: [7; 16],
        ticket_expires_ms: 1_800_000_000_000,
    });
    c.bench_function("front/render_admission_to_json", |b| {
        b.iter(|| serde_json::to_vec(&render_join(black_box(&admitted)).body).unwrap())
    });
    // 100k tracked sources, each request from another source (the table's worst steady state).
    let mut limiter = SourceLimiter::new(20, 2, 100_000);
    let t0 = tokio::time::Instant::now();
    let mut i: u32 = 0;
    c.bench_function("front/source_limiter_allow_100k_sources", |b| {
        b.iter(|| {
            i = i.wrapping_add(1) % 100_000;
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | i));
            let _ = limiter.allow(black_box(ip), t0 + Duration::from_millis(u64::from(i)));
        })
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
