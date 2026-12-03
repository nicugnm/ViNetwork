// SPDX-License-Identifier: MIT OR Apache-2.0
//! Handshake tests (ADR-0002 §D1, §D3, §D4; netcode 1.03; contracts §5.7; threat model FZ-2): happy path,
//! expired / replayed / tampered tokens, wrong keys, restart rule, VN-E1 failover, denial, replay window.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

mod common;

use std::time::Duration;

use common::*;
use vn_net::sim::LinkConfig;
use vn_net::{ClientEvent, ClientState, DisconnectReason, SecurityKind, ServerEvent};
use vn_proto::netcode::{self, PacketType};
use vn_proto::{ChannelId, PROTOCOL_ID};

const MS: Duration = Duration::from_millis(10);

fn lan() -> LinkConfig {
    LinkConfig::ideal(Duration::from_millis(5))
}

#[test]
fn happy_path_connects_and_exchanges_messages() {
    let mut w = World::new(lan(), 1);
    let c = w.add_client(1, token_for(&token_key(), 42, vec![server_addr()], 1));
    assert!(
        w.run_until(Duration::from_secs(2), MS, |w| w.clients[0].client.state()
            == ClientState::Connected)
    );
    let id = w.connected_ids()[0];
    assert_eq!(w.server.session_id(id), Some(42));
    // Server user data arrives intact (no privileges in it, T4).
    let ud = w
        .server_events
        .iter()
        .find_map(|e| match e {
            ServerEvent::Connected { user_data, .. } => Some(user_data.clone()),
            _ => None,
        })
        .unwrap();
    let vu = vn_proto::netcode::VnUserData::decode(&ud).unwrap();
    assert_eq!(vu.session_id.get(), 42);
    assert_eq!(vu.world_id.get(), WORLD_ID);

    w.clients[c]
        .client
        .send(ChannelId::Control, b"hello")
        .unwrap();
    w.server.send(id, ChannelId::Control, b"welcome").unwrap();
    w.run(Duration::from_millis(200), MS);
    assert!(w.server_events.iter().any(|e| matches!(e,
        ServerEvent::Message { channel: ChannelId::Control, data, .. } if data == b"hello")));
    assert!(w.clients[c].events.iter().any(|e| matches!(e,
        ClientEvent::Message { channel: ChannelId::Control, data } if data == b"welcome")));

    // Graceful disconnect reaches the server.
    let now = w.now;
    w.clients[c].client.disconnect(now);
    w.run(Duration::from_millis(100), MS);
    assert!(w.server_events.iter().any(|e| matches!(
        e,
        ServerEvent::Disconnected {
            reason: DisconnectReason::PeerDisconnected,
            ..
        }
    )));
    assert_eq!(w.server.connected_clients(), 0);
}

#[test]
fn keepalives_hold_an_idle_connection_and_silence_times_out() {
    let mut w = World::new(lan(), 2);
    w.add_client(2, token_for(&token_key(), 7, vec![server_addr()], 2));
    w.run(Duration::from_secs(1), MS);
    assert_eq!(w.clients[0].client.state(), ClientState::Connected);
    w.run(Duration::from_secs(15), MS);
    assert_eq!(
        w.clients[0].client.state(),
        ClientState::Connected,
        "keep-alives keep it up"
    );
    assert_eq!(w.server.connected_clients(), 1);
    // Cut the link both ways: both sides time out after the token's 10 s.
    let nat = w.clients[0].nat;
    let down = LinkConfig {
        down: true,
        ..lan()
    };
    w.net.set_link(nat, server_addr(), down);
    w.net.set_link(server_addr(), nat, down);
    w.run(Duration::from_secs(11), MS);
    assert_eq!(w.clients[0].client.state(), ClientState::ConnectionTimedOut);
    assert!(w.server_events.iter().any(|e| matches!(
        e,
        ServerEvent::Disconnected {
            reason: DisconnectReason::TimedOut,
            ..
        }
    )));
}

#[test]
fn expired_token_is_ignored() {
    let mut w = World::new(lan(), 3);
    // Issued well after the start, but already expired by the time it is used (life 30 s, used at +40 s).
    let tok = token_at(&token_key(), 9, vec![server_addr()], 3, START_UNIX + 1, 30);
    w.run(Duration::from_secs(40), Duration::from_millis(100));
    w.add_client(3, tok);
    w.run(Duration::from_secs(3), MS);
    assert_eq!(w.server.connected_clients(), 0);
    assert!(w.server.stats().dropped_expired > 0);
    assert!(w.clients[0].client.state().is_error());
}

#[test]
fn token_issued_before_server_start_is_ignored() {
    // netcode 1.03 restart rule: expire − max lifetime ≤ start → ignore (a pre-restart token cannot be replayed).
    let mut w = World::new(lan(), 4);
    let tok = token_at(&token_key(), 9, vec![server_addr()], 4, START_UNIX - 5, 30);
    w.add_client(4, tok);
    w.run(Duration::from_secs(1), MS);
    assert_eq!(w.server.connected_clients(), 0);
    assert!(w.server.stats().dropped_token_time > 0);
    // A token with an expiry further out than the deployment's max lifetime is refused too.
    let mut w = World::new(lan(), 4);
    let tok = token_at(&token_key(), 9, vec![server_addr()], 4, START_UNIX + 1, 300);
    w.add_client(4, tok);
    w.run(Duration::from_secs(1), MS);
    assert_eq!(w.server.connected_clients(), 0);
    assert!(w.server.stats().dropped_token_time > 0);
}

#[test]
fn tampered_token_is_ignored_without_response() {
    let mut w = World::new(lan(), 5);
    let mut tok = token_for(&token_key(), 9, vec![server_addr()], 5);
    tok.encrypted_private[100] ^= 0x01;
    w.add_client(5, tok);
    w.run(Duration::from_secs(1), MS);
    assert_eq!(w.server.connected_clients(), 0);
    assert!(w.server.stats().dropped_token_auth > 0);
    assert_eq!(
        w.server.stats().datagrams_out,
        0,
        "nothing is sent for an unauthenticated request"
    );
    // Changing the clear expiry breaks the AD binding the same way.
    let mut w = World::new(lan(), 5);
    let mut tok = token_for(&token_key(), 9, vec![server_addr()], 5);
    tok.expire_timestamp -= 1;
    w.add_client(5, tok);
    w.run(Duration::from_secs(1), MS);
    assert_eq!(w.server.connected_clients(), 0);
    assert_eq!(w.server.stats().datagrams_out, 0);
}

#[test]
fn token_under_wrong_key_and_packets_under_wrong_keys_are_dropped() {
    // A token sealed under another world's key.
    let mut w = World::new(lan(), 6);
    w.add_client(
        6,
        token_for(
            &vn_net::Key::from_bytes([0x99; 32]),
            9,
            vec![server_addr()],
            6,
        ),
    );
    w.run(Duration::from_secs(1), MS);
    assert_eq!(w.server.connected_clients(), 0);
    assert!(w.server.stats().dropped_token_auth > 0);

    // Packets on an established tuple under a wrong key: dropped before they touch the connection.
    let mut w = World::new(lan(), 6);
    let now = w.now;
    let tok = token_for(&token_key(), 10, vec![server_addr()], 6);
    let mut sess = raw_handshake(&mut w.server, now, client_addr(1), &tok, [1; 8]);
    drain_server(&mut w.server);
    let before = w.server.stats().dropped_auth;
    let real = sess.c2s.clone();
    sess.c2s = vn_net::Key::from_bytes([0x55; 32]);
    let forged = sess.seal(PacketType::Payload, &[0u8; 8]);
    w.server.handle_datagram(now, client_addr(1), &forged);
    assert_eq!(w.server.stats().dropped_auth, before + 1);
    // Forged keys from the right root but the wrong server nonce (another attempt's keys) fail too.
    let other = vn_net::crypto::derive_connection_key(&tok.client_to_server_key, &[1; 8], &[0; 8]);
    sess.c2s = other;
    let forged = sess.seal(PacketType::KeepAlive, &[0u8; 8]);
    w.server.handle_datagram(now, client_addr(1), &forged);
    assert_eq!(w.server.stats().dropped_auth, before + 2);
    sess.c2s = real;
    let ok = sess.seal(PacketType::KeepAlive, &[0u8; 8]);
    w.server.handle_datagram(now, client_addr(1), &ok);
    assert_eq!(w.server.stats().dropped_auth, before + 2);
    assert_eq!(w.server.connected_clients(), 1);
}

/// T3 at run time (W6code-9): the gateway takes `auth`'s rotated accept set without a restart. A token under the
/// next key is refused until the key arrives, accepted after; once the old key leaves the set, a token under it is
/// refused while the connected client stays; an empty or oversized set is refused and changes nothing.
#[test]
fn connect_token_keys_are_replaced_at_run_time() {
    let next = vn_net::Key::from_bytes([0x42; 32]);
    let mut w = World::new(lan(), 7);
    w.add_client(7, token_for(&next, 70, vec![server_addr()], 7));
    w.run(Duration::from_secs(1), MS);
    assert_eq!(w.server.connected_clients(), 0, "not in the set yet");
    w.server
        .set_connect_token_keys(vec![token_key(), next.clone()])
        .unwrap();
    w.add_client(8, token_for(&next, 71, vec![server_addr()], 8));
    w.run(Duration::from_secs(1), MS);
    assert_eq!(
        w.server.connected_clients(),
        2,
        "the added key opens: the waiting client's retry and a new one"
    );
    w.server.set_connect_token_keys(vec![next.clone()]).unwrap();
    w.add_client(9, token_for(&token_key(), 72, vec![server_addr()], 9));
    w.run(Duration::from_secs(1), MS);
    assert_eq!(
        w.server.connected_clients(),
        2,
        "the destroyed key no longer opens; the connected clients stay"
    );
    assert!(w.server.set_connect_token_keys(Vec::new()).is_err());
    assert!(
        w.server
            .set_connect_token_keys(vec![next.clone(); vn_net::MAX_CONNECT_TOKEN_KEYS + 1])
            .is_err()
    );
    w.add_client(10, token_for(&next, 73, vec![server_addr()], 10));
    w.run(Duration::from_secs(1), MS);
    assert_eq!(
        w.server.connected_clients(),
        3,
        "a refused update kept the set"
    );
}

#[test]
fn replayed_token_is_refused_and_flagged() {
    let mut w = World::new(lan(), 7);
    let tok = token_for(&token_key(), 11, vec![server_addr()], 7);
    w.add_client(7, tok.clone());
    assert!(
        w.run_until(Duration::from_secs(2), MS, |w| w.server.connected_clients()
            == 1)
    );
    // A thief replays the same token from another address while the owner is connected.
    w.add_client(8, tok.clone());
    w.run(Duration::from_secs(1), MS);
    assert_eq!(w.server.connected_clients(), 1);
    assert_ne!(w.clients[1].client.state(), ClientState::Connected);
    assert!(w.server_events.iter().any(|e| matches!(e,
        ServerEvent::Security(s) if s.kind == SecurityKind::HandshakeReject)));
    // After the owner leaves, the consumed token still admits nothing (one token = one session).
    let now = w.now;
    w.clients[0].client.disconnect(now);
    w.run(Duration::from_millis(200), MS);
    w.add_client(9, tok);
    w.run(Duration::from_secs(1), MS);
    assert_eq!(w.server.connected_clients(), 0);
    assert!(w.server.stats().dropped_history > 0);
}

#[test]
fn duplicated_requests_produce_one_session() {
    let link = LinkConfig {
        duplicate_permille: 1000,
        ..lan()
    };
    let mut w = World::new(link, 8);
    w.add_client(10, token_for(&token_key(), 12, vec![server_addr()], 8));
    w.run(Duration::from_secs(1), MS);
    assert_eq!(w.server.connected_clients(), 1);
    assert_eq!(w.connected_ids().len(), 1);
    assert_eq!(w.clients[0].client.state(), ClientState::Connected);
}

#[test]
fn vn_e1_second_address_connects_after_first_is_silent() {
    // The token lists three addresses (three relay slots); this server answers on the second and third.
    let a0: std::net::SocketAddr = "10.0.0.9:40000".parse().unwrap();
    let a1 = server_addr();
    let a2: std::net::SocketAddr = "10.0.0.1:40002".parse().unwrap();
    let mut cfg = server_config();
    cfg.public_addresses = vec![a1, a2];
    let mut w = World::with_config(lan(), 9, cfg);
    w.add_client(11, token_for(&token_key(), 13, vec![a0, a1, a2], 9));
    // Address 0 never answers: the client moves to address 1 after 2 s (§D3) with a fresh salt.
    w.run(Duration::from_millis(1900), MS);
    assert_eq!(w.clients[0].client.state(), ClientState::SendingRequest);
    assert!(
        w.run_until(Duration::from_secs(1), MS, |w| w.clients[0].client.state()
            == ClientState::Connected)
    );
    assert_eq!(w.clients[0].client.server_addr(), Some(a1));
}

#[test]
fn full_server_denies() {
    let mut cfg = server_config();
    cfg.max_clients = 1;
    let mut w = World::with_config(lan(), 10, cfg);
    w.add_client(12, token_for(&token_key(), 20, vec![server_addr()], 10));
    w.run(Duration::from_millis(500), MS);
    w.add_client(13, token_for(&token_key(), 21, vec![server_addr()], 11));
    w.run(Duration::from_millis(500), MS);
    assert_eq!(w.clients[1].client.state(), ClientState::Denied);
    assert!(w.server.stats().denied_sent > 0);
}

#[test]
fn replay_window_drops_replayed_packets() {
    let mut w = World::new(lan(), 11);
    let now = w.now;
    let tok = token_for(&token_key(), 30, vec![server_addr()], 12);
    let mut sess = raw_handshake(&mut w.server, now, client_addr(1), &tok, [2; 8]);
    drain_server(&mut w.server);
    // A reliable CONTROL message, delivered twice: the second copy is dropped by the replay window.
    let mut pw =
        vn_proto::vnp::PacketWriter::new(&Default::default(), vn_proto::Direction::ClientToServer)
            .unwrap();
    pw.push(&vn_proto::Chunk::Reliable(vn_proto::vnp::ReliableChunk {
        channel: ChannelId::Control,
        msg_seq: 0,
        fragment: None,
        data: b"once",
    }))
    .unwrap();
    let pkt = sess.seal(PacketType::Payload, &pw.finish());
    w.server.handle_datagram(now, client_addr(1), &pkt);
    w.server.handle_datagram(now, client_addr(1), &pkt);
    let (_, events) = drain_server(&mut w.server);
    let n = events
        .iter()
        .filter(|e| matches!(e, ServerEvent::Message { data, .. } if data == b"once"))
        .count();
    assert_eq!(n, 1);
    assert_eq!(w.server.stats().dropped_replay, 1);
    // A sequence older than the 256-entry window is dropped even if never seen.
    sess.seq = 1000;
    let k = sess.seal(PacketType::KeepAlive, &[0; 8]);
    w.server.handle_datagram(now, client_addr(1), &k);
    sess.seq = 500;
    let old = sess.seal(PacketType::KeepAlive, &[0; 8]);
    w.server.handle_datagram(now, client_addr(1), &old);
    assert_eq!(w.server.stats().dropped_replay, 2);
}

#[test]
fn foreign_protocol_id_is_bound_by_the_token() {
    let mut w = World::new(lan(), 12);
    let tok = token_for(&token_key(), 40, vec![server_addr()], 13);
    // Rewriting the clear protocol id is refused at parse; the AD would refuse it anyway.
    let req = netcode::write_connection_request(
        PROTOCOL_ID ^ 0xFF,
        tok.expire_timestamp,
        &tok.nonce,
        &tok.encrypted_private,
        &[0; 8],
    );
    let now = w.now;
    w.server.handle_datagram(now, client_addr(1), &req);
    assert_eq!(w.server.stats().datagrams_out, 0);
    assert!(w.server.stats().dropped_malformed > 0);
}
