// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hostile-input properties of the endpoints (ADR-0001 §4 I0; threat model FZ-1, FZ-2, FZ-3 in property form;
//! the continuous fuzz targets come later): no panic, no session without a completed handshake, no response
//! larger than the request that caused it.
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
use proptest::prelude::*;
use vn_net::{Client, ServerEvent};
use vn_proto::PROTOCOL_ID;
use vn_proto::netcode::{self, PacketType};
use vn_proto::vnr;

fn src(p: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, (p % 251) as u8], 1024 + p % 60_000))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, .. ProptestConfig::default() })]

    #[test]
    fn random_datagrams_never_panic_or_answer(dgrams in proptest::collection::vec((any::<u16>(), proptest::collection::vec(any::<u8>(), 0..1400)), 0..64)) {
        let mut w = World::new(Default::default(), 1);
        let now = w.now;
        for (p, d) in &dgrams {
            w.server.handle_datagram(now, src(*p), d);
        }
        w.server.update(now + Duration::from_millis(10));
        let (tx, ev) = drain_server(&mut w.server);
        prop_assert!(tx.is_empty(), "random bytes are never answered");
        let connected = ev.iter().any(|e| matches!(e, ServerEvent::Connected { .. }));
        prop_assert!(!connected);
        prop_assert_eq!(w.server.connected_clients(), 0);
    }

    #[test]
    fn mutated_requests_rebinds_and_payloads(flips in proptest::collection::vec((0usize..1100, any::<u8>()), 1..8), cut in 0usize..40, kind in 0u8..3) {
        let mut w = World::new(Default::default(), 2);
        let now = w.now;
        let tok = token_for(&token_key(), 900, vec![server_addr()], 2);
        // A connected raw session to aim REBINDs and payloads at.
        let mut s = raw_handshake(&mut w.server, now, client_addr(1), &tok, [1; 8]);
        drain_server(&mut w.server);
        let tok2 = token_for(&token_key(), 901, vec![server_addr()], 3);
        let mut d = match kind {
            0 => netcode::write_connection_request(PROTOCOL_ID, tok2.expire_timestamp, &tok2.nonce, &tok2.encrypted_private, &[2; 8]).to_vec(),
            1 => {
                let ka = s.seal(PacketType::KeepAlive, &[0; 8]);
                vnr::write_rebind(&[7; 74], 5, &ka).unwrap().to_vec()
            }
            _ => s.seal(PacketType::Payload, &[0u8; 64]),
        };
        for (i, b) in flips {
            let n = d.len();
            d[i % n] ^= b | 1;
        }
        if cut % 3 == 0 { d.truncate(d.len().saturating_sub(cut)); }
        if cut % 3 == 1 { d.extend(std::iter::repeat_n(0xAB, cut)); }
        let len = d.len();
        w.server.handle_datagram(now, src(7), &d);
        w.server.handle_datagram(now, client_addr(1), &d);
        w.server.update(now + Duration::from_millis(10));
        let (tx, ev) = drain_server(&mut w.server);
        // Only the original session exists; nothing else connected.
        prop_assert!(w.server.connected_clients() <= 1);
        let connected = ev.iter().any(|e| matches!(e, ServerEvent::Connected { .. }));
        prop_assert!(!connected);
        // Anything sent to the spoofed source is smaller than what it sent.
        for t in tx.iter().filter(|t| t.to == src(7)) {
            prop_assert!(t.data.len() < len, "{} B answer to a {} B datagram", t.data.len(), len);
        }
    }

    #[test]
    fn client_never_panics_on_hostile_server_bytes(dgrams in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..1300), 0..64)) {
        let mut c = Client::new(client_config(1));
        let t0 = std::time::Instant::now();
        c.connect(t0, token_for(&token_key(), 902, vec![server_addr()], 4)).unwrap();
        c.update(t0);
        for d in &dgrams {
            c.handle_datagram(t0, server_addr(), d);
        }
        c.update(t0 + Duration::from_millis(100));
        prop_assert!(!c.state().is_error() || c.state() == vn_net::ClientState::RequestTimedOut);
        prop_assert_ne!(c.state(), vn_net::ClientState::Connected);
    }
}
