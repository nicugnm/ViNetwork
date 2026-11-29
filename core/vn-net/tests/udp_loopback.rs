// SPDX-License-Identifier: MIT OR Apache-2.0
//! Handshake and messages over real tokio UDP sockets on loopback (no external network).
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use vn_net::udp::{UdpClient, UdpServer};
use vn_net::{ClientEvent, ClientState, ServerEvent};
use vn_proto::{ChannelId, PROTOCOL_ID};

#[tokio::test(flavor = "current_thread")]
async fn loopback_handshake_and_messages() {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut cfg = server_config();
    // Bind first to learn the port, then answer for it.
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    cfg.public_addresses = vec![addr];
    // netcode 1.03 restart rule: only tokens issued after the server's start second are accepted, so the
    // token is issued for the next second (within the 2 s clock-skew allowance of the expiry ceiling).
    let mut server = UdpServer::bind(addr, cfg, unix).await.unwrap();
    let tok = token_at(&token_key(), 500, vec![addr], 50, unix + 1, 30);
    let mut client = UdpClient::bind("127.0.0.1:0".parse().unwrap(), client_config(50))
        .await
        .unwrap();
    client
        .client()
        .connect(std::time::Instant::now(), tok)
        .unwrap();

    let mut server_id = None;
    let mut got_server_msg = false;
    let mut got_client_msg = false;
    for _ in 0..300 {
        client.step(Duration::from_millis(2)).await.unwrap();
        server.step(Duration::from_millis(2)).await.unwrap();
        while let Some(e) = server.server().poll_event() {
            match e {
                ServerEvent::Connected {
                    client: id,
                    session,
                    ..
                } => {
                    assert_eq!(session, 500);
                    server_id = Some(id);
                    server
                        .server()
                        .send(id, ChannelId::Control, b"from server")
                        .unwrap();
                }
                ServerEvent::Message { data, .. } if data == b"from client" => {
                    got_client_msg = true
                }
                _ => {}
            }
        }
        while let Some(e) = client.client().poll_event() {
            match e {
                ClientEvent::Connected { .. } => client
                    .client()
                    .send(ChannelId::Control, b"from client")
                    .unwrap(),
                ClientEvent::Message { data, .. } if data == b"from server" => {
                    got_server_msg = true
                }
                _ => {}
            }
        }
        if got_server_msg && got_client_msg {
            break;
        }
    }
    assert!(server_id.is_some());
    assert_eq!(client.client().state(), ClientState::Connected);
    assert!(got_server_msg && got_client_msg);
    let _ = PROTOCOL_ID;
}
