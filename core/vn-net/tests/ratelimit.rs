// SPDX-License-Identifier: MIT OR Apache-2.0
//! Rate limits and inbound caps (contracts §5.11; ADR-0002 §D10 items 2 and 4; threat model T-15, Attack B in
//! miniature).
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use vn_net::{DisconnectReason, SecurityKind, ServerEvent};
use vn_proto::netcode::{self, PacketType};
use vn_proto::vnp::{InputChunk, PacketWriter};
use vn_proto::{Chunk, Direction, PROTOCOL_ID};

#[test]
fn per_ip_request_bucket_limits_challenges() {
    let mut w = World::new(vn_net::sim::LinkConfig::default(), 41);
    let now = w.now;
    // 100 distinct valid tokens from one IP in one instant: the 4/s, burst-16 bucket admits 16.
    let ip_port = |p: u16| SocketAddr::from(([10, 9, 9, 9], p));
    for i in 0..100u64 {
        let tok = token_for(&token_key(), 300 + i, vec![server_addr()], i);
        let req = netcode::write_connection_request(
            PROTOCOL_ID,
            tok.expire_timestamp,
            &tok.nonce,
            &tok.encrypted_private,
            &[i as u8; 8],
        );
        w.server
            .handle_datagram(now, ip_port(1000 + i as u16), &req);
    }
    let (tx, _) = drain_server(&mut w.server);
    assert_eq!(tx.len(), 16);
    assert_eq!(w.server.stats().dropped_rate, 84);
    // One second later the bucket admitted 4 more.
    let later = now + Duration::from_secs(1);
    for i in 100..110u64 {
        let tok = token_for(&token_key(), 300 + i, vec![server_addr()], i);
        let req = netcode::write_connection_request(
            PROTOCOL_ID,
            tok.expire_timestamp,
            &tok.nonce,
            &tok.encrypted_private,
            &[i as u8; 8],
        );
        w.server
            .handle_datagram(later, ip_port(1000 + i as u16), &req);
    }
    let (tx, _) = drain_server(&mut w.server);
    assert_eq!(tx.len(), 4);
}

#[test]
fn responses_are_never_larger_than_requests() {
    let mut w = World::new(vn_net::sim::LinkConfig::default(), 42);
    let now = w.now;
    let tok = token_for(&token_key(), 400, vec![server_addr()], 42);
    let req = netcode::write_connection_request(
        PROTOCOL_ID,
        tok.expire_timestamp,
        &tok.nonce,
        &tok.encrypted_private,
        &[1; 8],
    );
    w.server.handle_datagram(now, client_addr(1), &req);
    let (tx, _) = drain_server(&mut w.server);
    assert_eq!(tx.len(), 1);
    assert!(
        tx[0].data.len() < req.len(),
        "challenge {} B < request {} B",
        tx[0].data.len(),
        req.len()
    );
}

fn input_packet() -> Vec<u8> {
    let mut pw = PacketWriter::new(&Default::default(), Direction::ClientToServer).unwrap();
    pw.push(&Chunk::Input(InputChunk::default())).unwrap();
    pw.finish()
}

#[test]
fn sustained_flood_is_dropped_then_kicked_after_10s() {
    let mut w = World::new(vn_net::sim::LinkConfig::default(), 43);
    let t0 = w.now;
    let tok = token_for(&token_key(), 401, vec![server_addr()], 43);
    let mut s = raw_handshake(&mut w.server, t0, client_addr(1), &tok, [8; 8]);
    drain_server(&mut w.server);
    // 200 authenticated packets per second (> 60 pps): drops start once the 2 s burst is spent.
    let mut kicked_at = None;
    let mut all = Vec::new();
    for i in 0..(12 * 200u64) {
        let now = t0 + Duration::from_millis(5 * i);
        let p = s.seal(PacketType::Payload, &input_packet());
        w.server.handle_datagram(now, client_addr(1), &p);
        if i % 10 == 0 {
            w.server.update(now);
        }
        let (_, ev) = drain_server(&mut w.server);
        all.extend(ev);
        if all.iter().any(|e| {
            matches!(
                e,
                ServerEvent::Disconnected {
                    reason: DisconnectReason::CapExceeded,
                    ..
                }
            )
        }) {
            kicked_at = Some(now - t0);
            break;
        }
    }
    assert!(
        all.iter()
            .any(|e| matches!(e, ServerEvent::Security(s) if s.kind == SecurityKind::CapExceeded))
    );
    let k = kicked_at.expect("kicked");
    assert!(w.server.stats().dropped_caps > 0);
    assert!(
        k >= Duration::from_secs(10) && k <= Duration::from_millis(11_000),
        "kicked after {k:?}"
    );
}

#[test]
fn spoofed_garbage_to_an_established_tuple_never_kicks_the_victim() {
    let mut w = World::new(vn_net::sim::LinkConfig::default(), 44);
    let t0 = w.now;
    let tok = token_for(&token_key(), 402, vec![server_addr()], 44);
    let mut s = raw_handshake(&mut w.server, t0, client_addr(1), &tok, [9; 8]);
    drain_server(&mut w.server);
    // 2,000 pps of unauthenticated payload-shaped garbage from the victim's tuple for 15 s, while the
    // victim sends a keep-alive every 100 ms.
    for ms in 0..15_000u64 {
        let now = t0 + Duration::from_millis(ms);
        for j in 0..2u64 {
            let mut g = vec![0x25u8, (ms & 0xFF) as u8, j as u8];
            g.extend_from_slice(&[0xEE; 40]);
            w.server.handle_datagram(now, client_addr(1), &g);
        }
        if ms % 100 == 0 {
            let k = s.seal(PacketType::KeepAlive, &[0; 8]);
            w.server.handle_datagram(now, client_addr(1), &k);
            w.server.update(now);
        }
        drain_server(&mut w.server);
    }
    assert_eq!(
        w.server.connected_clients(),
        1,
        "garbage is dropped pre- or at AEAD, never charged to caps"
    );
    assert!(
        w.server.stats().dropped_auth > 20_000,
        "{:?}",
        w.server.stats()
    );
    assert_eq!(w.server.stats().dropped_caps, 0);
}

#[test]
fn owner_input_cap_drops_excess() {
    let mut w = World::new(vn_net::sim::LinkConfig::default(), 45);
    let t0 = w.now;
    let tok = token_for(&token_key(), 403, vec![server_addr()], 45);
    let mut s = raw_handshake(&mut w.server, t0, client_addr(1), &tok, [10; 8]);
    drain_server(&mut w.server);
    // OWNER chunks of 1,000 B at 50/s = 50 KB/s against the 8 KB/s OWNER/INPUT cap (and 16 KB/s overall).
    let rec = vec![0u8; 1000];
    let mut accepted = 0;
    for i in 0..100u64 {
        let now = t0 + Duration::from_millis(20 * i);
        let mut pw = PacketWriter::new(&Default::default(), Direction::ClientToServer).unwrap();
        pw.push(&Chunk::Owner(vn_proto::vnp::OwnerChunk {
            count: 1,
            records: &rec,
        }))
        .unwrap();
        let p = s.seal(PacketType::Payload, &pw.finish());
        w.server.handle_datagram(now, client_addr(1), &p);
        let (_, ev) = drain_server(&mut w.server);
        accepted += ev
            .iter()
            .filter(|e| matches!(e, ServerEvent::Chunk { .. }))
            .count();
    }
    // 2 s burst (16 KB) + 2 s × 8 KB/s ≈ 32 records at most.
    assert!(accepted <= 34, "accepted {accepted}");
    assert!(accepted >= 16, "accepted {accepted}");
    assert!(w.server.stats().dropped_caps > 0);
}
