// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot-path benchmarks for vn-egress: the per-hop checks that run before any socket exists (strict URL parsing,
//! redirect resolution, the whole-answer address rule, allow-list lookup).

use std::hint::black_box;
use std::net::IpAddr;

use criterion::{Criterion, criterion_group, criterion_main};
use vn_egress::addr::{AddressRule, Approval, Cidr};
use vn_egress::policy::{Destination, PrincipalPolicy};
use vn_egress::url;

fn parsing(c: &mut Criterion) {
    let mut g = c.benchmark_group("url");
    let plain = "https://api.example.com/v1/players/42/inventory?expand=items&limit=50";
    g.bench_function("parse typical", |b| {
        b.iter(|| url::parse(black_box(plain)).unwrap())
    });
    let hostile = "https://api.example.com:443@0x7f.1/%2e%2e/latest/meta-data";
    g.bench_function("parse hostile (refused)", |b| {
        b.iter(|| url::parse(black_box(hostile)).is_err())
    });
    let base = url::parse(plain).unwrap();
    g.bench_function("resolve relative Location", |b| {
        b.iter(|| {
            url::resolve_location(black_box(&base), black_box("../v2/players/42?x=1")).unwrap()
        })
    });
    g.finish();
}

fn addresses(c: &mut Criterion) {
    let rule = AddressRule {
        extra_denied: vec![
            Cidr::new("203.0.113.0".parse().unwrap(), 24).unwrap(),
            Cidr::new("2001:db8:aa::".parse().unwrap(), 48).unwrap(),
        ],
    };
    let answer: Vec<IpAddr> = [
        "93.184.215.14",
        "151.101.1.69",
        "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
        "151.101.65.69",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect();
    let rebinding: Vec<IpAddr> = ["93.184.215.14", "::ffff:169.254.169.254"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let mut g = c.benchmark_group("addr");
    g.bench_function("check 4-address public answer", |b| {
        b.iter(|| {
            rule.check_answer(black_box(&answer), Approval::default())
                .unwrap()
        })
    });
    g.bench_function("check mapped-metadata answer (refused)", |b| {
        b.iter(|| {
            rule.check_answer(black_box(&rebinding), Approval::default())
                .is_err()
        })
    });
    g.finish();
}

fn allow_list(c: &mut Criterion) {
    let dests: Vec<Destination> = (0..32)
        .map(|i| Destination::parse(&format!("https://svc{i}.example.com")).unwrap())
        .collect();
    let pp = PrincipalPolicy::allow(dests);
    let hit = url::parse("https://svc31.example.com/x").unwrap().origin;
    let miss = url::parse("https://evil.example/x").unwrap().origin;
    let mut g = c.benchmark_group("policy");
    g.bench_function("allow-list lookup (32 origins, hit)", |b| {
        b.iter(|| pp.destination(black_box(&hit)).is_some())
    });
    g.bench_function("allow-list lookup (32 origins, miss)", |b| {
        b.iter(|| pp.destination(black_box(&miss)).is_none())
    });
    g.finish();
}

criterion_group!(benches, parsing, addresses, allow_list);
criterion_main!(benches);
