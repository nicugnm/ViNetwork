// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cross-crate seam: a connect token issued by `vn-auth` completes the netcode handshake at `vn-net`'s server (the
//! gateway's transport) and its user data decodes as `vn-proto`'s `VnUserData` (wave-1 hand-off: with the old
//! `"VINETWK1"` protocol id no token ever opened at the gateway). Also: `auth`'s T7 gateway rank score is the one
//! relays rank with (`vn_net::select`), so token address *j* reaches the gateway `auth` expects.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_auth::token::{ConnectTokenIssuer, TokenIssuerConfig, TokenRequest, VN_PROTOCOL_ID};
use vn_net::crypto::Key;
use vn_net::sim::{LinkConfig, SimNetwork};
use vn_net::{Client, ClientConfig, ClientState, Server, ServerConfig, ServerEvent};
use vn_proto::netcode::VnUserData;
use vn_types::{SessionId, UnixMillis, WorldId};

const NOW_S: u64 = 1_800_000_000;
const WORLD: WorldId = WorldId::new(0xABCD);

fn gateway_addr() -> SocketAddr {
    "10.0.0.1:40000".parse().unwrap()
}

fn issue(iss: &ConnectTokenIssuer, session: u64, now_s: u64) -> Vec<u8> {
    let t = iss
        .issue(
            &TokenRequest {
                session: SessionId::new(session).unwrap(),
                public_addresses: vec![gateway_addr()],
                internal_addresses: vec![gateway_addr()],
                proto_minor: 0,
            },
            UnixMillis::new(now_s * 1000),
        )
        .unwrap();
    t.bytes.to_vec()
}

/// Runs one client against one server over an ideal simulated link; returns the server's events.
fn handshake(server: &mut Server, token: &[u8], t0: Instant) -> (ClientState, Vec<ServerEvent>) {
    let mut client = Client::new(ClientConfig::new(vn_proto::PROTOCOL_ID));
    client.connect_bytes(t0, token).unwrap();
    let mut net = SimNetwork::new(7, LinkConfig::ideal(Duration::from_millis(5)));
    let nat: SocketAddr = "10.9.0.1:55000".parse().unwrap();
    let mut events = Vec::new();
    let mut now = t0;
    for _ in 0..200 {
        now += Duration::from_millis(10);
        for d in net.deliver(now) {
            if d.to == gateway_addr() {
                server.handle_datagram(now, d.from, &d.data);
            } else {
                client.handle_datagram(now, d.from, &d.data);
            }
        }
        server.update(now);
        while let Some(t) = server.poll_transmit() {
            net.send(now, gateway_addr(), t.to, t.data);
        }
        while let Some(e) = server.poll_event() {
            events.push(e);
        }
        client.update(now);
        while let Some(t) = client.poll_transmit() {
            net.send(now, nat, t.to, t.data);
        }
    }
    (client.state(), events)
}

fn gateway(iss: &ConnectTokenIssuer, t0: Instant) -> Server {
    let keys: Vec<Key> = iss
        .keys()
        .export_accept_set()
        .into_iter()
        .map(|(_, k)| Key::from_bytes(*k))
        .collect();
    let mut cfg = ServerConfig::new(vn_proto::PROTOCOL_ID, keys, vec![gateway_addr()]);
    cfg.rng_seed = Some([1; 32]);
    // Started one second before the token was issued: the netcode 1.03 restart rule wants the token's issue time
    // after the server start, and the expiry ceiling wants the expiry within the lifetime (plus skew) of now.
    Server::new(cfg, t0, NOW_S - 1).unwrap()
}

#[test]
fn auth_token_opens_at_the_vn_net_gateway() {
    assert_eq!(VN_PROTOCOL_ID, vn_proto::PROTOCOL_ID);
    let iss = ConnectTokenIssuer::new(
        WORLD,
        TokenIssuerConfig::default(),
        UnixMillis::new(NOW_S * 1000),
    )
    .unwrap();
    let t0 = Instant::now();
    let mut server = gateway(&iss, t0);
    let token = issue(&iss, 4242, NOW_S);
    let (state, events) = handshake(&mut server, &token, t0);
    assert_eq!(state, ClientState::Connected);
    let (session, ud) = events
        .iter()
        .find_map(|e| match e {
            ServerEvent::Connected {
                session, user_data, ..
            } => Some((*session, user_data.clone())),
            _ => None,
        })
        .expect("connected");
    assert_eq!(session, 4242);
    let ud = VnUserData::decode(&ud).unwrap();
    assert_eq!(ud.world_id, WORLD);
    assert_eq!(ud.session_id, SessionId::new(4242).unwrap());
    // And the user data is byte-identical to vn-auth's own TokenUserData encoding.
    let mine = vn_auth::token::TokenUserData::decode(&ud.encode()).unwrap();
    assert_eq!(mine.session, ud.session_id);
}

#[test]
fn token_from_another_issuer_never_connects() {
    let now = UnixMillis::new(NOW_S * 1000);
    let a = ConnectTokenIssuer::new(WORLD, TokenIssuerConfig::default(), now).unwrap();
    let b = ConnectTokenIssuer::new(WORLD, TokenIssuerConfig::default(), now).unwrap();
    let t0 = Instant::now();
    let mut server = gateway(&a, t0);
    let (state, events) = handshake(&mut server, &issue(&b, 7, NOW_S), t0);
    assert_ne!(state, ClientState::Connected);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ServerEvent::Connected { .. }))
    );
    assert!(server.stats().dropped_token_auth > 0);
}

#[test]
fn auth_gateway_rank_score_is_the_relays_definition() {
    use vn_auth::keys::{GatewayRank, Key as AuthKey, KeyGeneration, gateway_rank_score};
    // The vn_net::select known answer, computed independently with Python's `hmac` (2026-11-29).
    let raw = [0x42u8; 32];
    let k = AuthKey::<GatewayRank>::from_bytes(raw, KeyGeneration(1));
    let d = gateway_rank_score(&k, &[7u8; 24], 0x0102_0304);
    let hex: String = d.iter().map(|x| format!("{x:02x}")).collect();
    assert_eq!(
        hex,
        "1732be5b9f67238b1cdb8f2fd8db20b834f998031d1f9aec248956f2c61f990f"
    );
    // Same digest as vn-net's (the relay's) for any input; the relay ranks by ascending digest.
    let net = Key::from_bytes(raw);
    for g in [1u32, 2, 900, u32::MAX] {
        for n in [[0u8; 24], [9u8; 24]] {
            assert_eq!(
                gateway_rank_score(&k, &n, g),
                vn_net::select::gateway_rank_digest(&net, &n, g)
            );
        }
    }
    let live = [11u32, 12, 13, 14];
    let nonce = [5u8; 24];
    let lowest = live
        .iter()
        .copied()
        .min_by_key(|g| gateway_rank_score(&k, &nonce, *g));
    assert_eq!(
        vn_net::select::select_gateway(&net, &nonce, 0, live.iter().copied()),
        lowest
    );
}
