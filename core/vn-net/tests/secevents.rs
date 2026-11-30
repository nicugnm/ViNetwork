// SPDX-License-Identifier: MIT OR Apache-2.0
//! Security-event flood control (threat model §9: "aggregate per (type, subject) per 10 s"; T4secu-8): the first
//! occurrence per (kind, session) is emitted at once, the rest of the window as one event with a count.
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
use vn_net::sim::LinkConfig;
use vn_net::{SecurityEvent, SecurityKind, ServerEvent};

fn security(events: &[ServerEvent]) -> Vec<SecurityEvent> {
    events
        .iter()
        .filter_map(|e| match e {
            ServerEvent::Security(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn handshake_rejects_are_aggregated_per_session_per_10_s() {
    let mut w = World::new(LinkConfig::ideal(Duration::from_millis(5)), 41);
    let tok = token_for(&token_key(), 300, vec![server_addr()], 41);
    let owner: SocketAddr = "10.5.0.1:8000".parse().unwrap();
    let now = w.now;
    raw_handshake(&mut w.server, now, owner, &tok, [1; 8]);
    let _ = drain_server(&mut w.server);
    let req = vn_proto::netcode::write_connection_request(
        vn_proto::PROTOCOL_ID,
        tok.expire_timestamp,
        &tok.nonce,
        &tok.encrypted_private,
        &[2; 8],
    );
    // 100 thieves (distinct sources, so no per-IP bucket hides them) present the owner's token.
    for i in 0..100u8 {
        w.server
            .handle_datagram(now, SocketAddr::from(([10, 6, 0, i], 8001)), &req);
    }
    let (_, ev) = drain_server(&mut w.server);
    let first = security(&ev);
    assert_eq!(first.len(), 1, "one event at once: {first:?}");
    assert_eq!(
        (
            first[0].kind,
            first[0].session,
            first[0].count,
            first[0].window_ms
        ),
        (SecurityKind::HandshakeReject, Some(300), 1, 0)
    );
    // The window closes: one aggregate for the other 99.
    let mut later = Vec::new();
    for _ in 0..11 {
        w.now += Duration::from_secs(1);
        let now = w.now;
        w.server.update(now);
        let (_, ev) = drain_server(&mut w.server);
        later.extend(security(&ev));
    }
    let agg: Vec<_> = later
        .iter()
        .filter(|e| e.kind == SecurityKind::HandshakeReject)
        .collect();
    assert_eq!(agg.len(), 1, "{later:?}");
    assert_eq!((agg[0].count, agg[0].window_ms), (99, 10_000));
    assert_eq!(w.server.stats().security_aggregated, 99);
}
