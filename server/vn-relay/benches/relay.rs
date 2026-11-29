// SPDX-License-Identifier: MIT OR Apache-2.0
//! Relay hot paths (ADR-0002 rev 4 §D11 gate: relay ≥1 Mpps per 8 cores).

use std::hint::black_box;
use std::net::SocketAddr;
use std::time::Instant;

use criterion::{Criterion, criterion_group, criterion_main};
use vn_relay::classify::{NetcodeType, build, classify};
use vn_relay::link::{Direction, LinkKind, LinkOpener, LinkSealer};
use vn_relay::relay::Downstream;
use vn_relay::{
    GatewaySelectKey, LinkKey, ListenerSlot, Relay, RelayConfig, RelayId, RelayKeys, RouteTicket,
    RouteTicketKey,
};
use vn_types::{NodeId, SessionId, WorldId};

const W: WorldId = WorldId::new(1);
const UNIX_MS: u64 = 1_800_000_000_000;

fn relay(now: Instant) -> Relay {
    let mut r = Relay::new(
        RelayConfig::new(RelayId(1), W),
        RelayKeys {
            route: RouteTicketKey::new(&[1; 32]),
            select: GatewaySelectKey::new([2; 32]),
            membership: None,
            allow_map: None,
        },
        now,
    );
    r.set_live_gateways((1..=10).map(NodeId::new).collect());
    r
}

fn benches(c: &mut Criterion) {
    let payload = build::session(NetcodeType::Payload, 1234, 600);
    let request = build::request(UNIX_MS / 1000 + 30, [7; 24]);
    c.bench_function("classify/payload", |b| {
        b.iter(|| classify(black_box(&payload), UNIX_MS / 1000, 45))
    });
    c.bench_function("classify/request", |b| {
        b.iter(|| classify(black_box(&request), UNIX_MS / 1000, 45))
    });
    // T7 gateway choice per connection request (vn_net::select: one HMAC per live gateway, then a sort).
    let sel = GatewaySelectKey::new([2; 32]);
    let live: Vec<NodeId> = (1..=10).map(NodeId::new).collect();
    c.bench_function("select/gateway_of_10", |b| {
        b.iter(|| sel.select(black_box(&[7; 24]), 1, black_box(&live)))
    });

    // Established flow: the per-packet forwarding decision.
    let now = Instant::now();
    let mut r = relay(now);
    let src: SocketAddr = "203.0.113.9:4000".parse().unwrap();
    let _ = r.on_client_datagram(ListenerSlot(0), src, &request, now, UNIX_MS);
    let gw = r.flows().get(&src).unwrap().gateway;
    let _ = r.on_downstream(
        &Downstream {
            gateway: gw,
            dst: src,
            validated: true,
            close: false,
            len: 40,
        },
        now,
    );
    c.bench_function("relay/upstream_established_payload", |b| {
        b.iter(|| {
            let v = r.on_client_datagram(ListenerSlot(0), src, black_box(&payload), now, UNIX_MS);
            black_box(matches!(v, vn_relay::Verdict::Forward(_)))
        })
    });
    c.bench_function("relay/downstream_established", |b| {
        b.iter(|| {
            r.on_downstream(
                black_box(&Downstream {
                    gateway: gw,
                    dst: src,
                    validated: false,
                    close: false,
                    len: 1200,
                }),
                now,
            )
        })
    });

    // REBIND: ticket open + sketch + history + flow (sequence increases each iteration).
    let route = RouteTicketKey::new(&[1; 32]);
    let ticket = route.seal(&RouteTicket {
        world_id: W,
        gateway_id: NodeId::new(3),
        session_id: SessionId::new(42).unwrap(),
        conn_tag: 1,
        generation: 0,
        expiry_unix_s: u32::MAX,
    });
    let mut seq = 1u64;
    let mut r2 = relay(now);
    // A fresh source per iteration so the per-source bucket never short-circuits: this measures the ticket open
    // (XChaCha20-Poly1305) plus the attempt sketch, which then drops all but 4 per 5 s for this (session, gen).
    c.bench_function("relay/rebind_ticket_open_and_sketch", |b| {
        b.iter(|| {
            seq += 1;
            let ip = u32::try_from(seq % 0xFFFF_FF00).unwrap_or(1).to_be_bytes();
            let src = SocketAddr::from((ip, 5000));
            let dg = build::rebind(&ticket, seq, seq);
            let forwarded = matches!(
                r2.on_client_datagram(ListenerSlot(0), src, &dg, now, UNIX_MS),
                vn_relay::Verdict::Forward(_)
            );
            black_box(forwarded)
        })
    });

    // Link frames.
    let key = LinkKey::from_bytes([9; 32]);
    let mut sealer = LinkSealer::new(&key, Direction::RelayToGateway, RelayId(1));
    let mut out = Vec::with_capacity(1300);
    let inner = vec![0u8; 1100];
    c.bench_function("link/seal_1100B", |b| {
        b.iter(|| {
            sealer.seal(
                LinkKind::DataUp,
                ListenerSlot(0),
                0,
                Some(src),
                black_box(&inner),
                &mut out,
            )
        })
    });
    let mut s2 = LinkSealer::new(&key, Direction::RelayToGateway, RelayId(1));
    let frames: Vec<Vec<u8>> = (0..1024)
        .map(|_| {
            let mut f = Vec::new();
            s2.seal(
                LinkKind::DataUp,
                ListenerSlot(0),
                0,
                Some(src),
                &inner,
                &mut f,
            )
            .unwrap();
            f
        })
        .collect();
    c.bench_function("link/open_1100B", |b| {
        b.iter_batched(
            || LinkOpener::new(&key, Direction::RelayToGateway, RelayId(1)),
            |mut o| {
                for f in frames.iter().take(64) {
                    let _ = black_box(o.open(f, src));
                }
            },
            criterion::BatchSize::SmallInput,
        )
    });
}

criterion_group!(relay_benches, benches);
criterion_main!(relay_benches);
