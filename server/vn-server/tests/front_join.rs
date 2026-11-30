// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `/join` front in the live world (M2: contracts §3.1 `front`, §5.20 J1, T4): `vn-server`'s dev profile with
//! `[front] bind` serves HTTPS `/v1/join` over `auth`'s `JoinService`. A client proves a device key, gets a connect
//! token, connects through the real edge (vn-client-core over vn-net), and `auth` binds the session only after the
//! token's private MAC (recovered by the edge from the connection request) and the Hello build match the `/join`
//! record. Refusals: a dev token naming a `/join` SessionId, and a `/join` token whose Hello build differs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vn_bot::fleet::FleetConfig;
use vn_bot::vnnet::{Target, Tokens, VnNetConfig, VnNetReport, run_vn_net};
use vn_mockworld::{MockMap, Scenario};
use vn_server::config::{Overrides, Profile};

/// A minimal HTTPS POST (HTTP/1.1, `Connection: close`) to the dev front; returns (status, JSON body).
async fn post(
    addr: std::net::SocketAddr,
    ca_pem: &str,
    path: &str,
    body: Option<&serde_json::Value>,
) -> (u16, serde_json::Value) {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap())
        .unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    req.push_str(&body);
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    let text = String::from_utf8_lossy(&out).to_string();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let json = text
        .split_once("\r\n\r\n")
        .and_then(|(_, b)| serde_json::from_str(b).ok())
        .unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// `/v1/join/nonce` then a device-key `/v1/join` with `build`; returns the admission.
async fn device_join(
    addr: std::net::SocketAddr,
    ca: &str,
    world: vn_types::WorldId,
    build: &str,
) -> serde_json::Value {
    let (st, n) = post(addr, ca, "/v1/join/nonce", None).await;
    assert_eq!(st, 200, "{n}");
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(n["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let device = SigningKey::from_bytes(&rand::random());
    let resume = SigningKey::from_bytes(&rand::random());
    let rk = resume.verifying_key().to_bytes();
    let msg = vn_auth::identity::device_key_message(&vn_auth::nonce::AuthNonce(nonce), world, &rk);
    let mut proof = device.verifying_key().to_bytes().to_vec();
    proof.extend_from_slice(&device.sign(&msg).to_bytes());
    let body = serde_json::json!({
        "provider": "device-key",
        "proof": b64(&proof),
        "nonce": b64(&nonce),
        "resume_key": b64(&rk),
        "build": build,
    });
    let (st, a) = post(addr, ca, "/v1/join", Some(&body)).await;
    assert_eq!(st, 200, "{a}");
    assert_eq!(a["status"], "admitted", "{a}");
    a
}

fn run_bots(server: std::net::SocketAddr, tokens: Tokens, n: usize, secs: f64) -> VnNetReport {
    let cfg = VnNetConfig {
        fleet: FleetConfig {
            bots: n,
            scenario: Scenario::Walk,
            seed: 3,
            map: Arc::new(MockMap::builtin().unwrap()),
        },
        duration_s: secs,
        fps: 60,
        threads: 1,
        target: Target::Udp {
            server,
            tokens,
            spread_sources: false,
        },
    };
    run_vn_net(&cfg).unwrap()
}

#[test]
fn a_device_key_join_through_front_binds_only_with_its_token_mac_and_build() {
    let dir = tempfile::tempdir().unwrap();
    // A dev world with a front (and the default identity providers: device-key, dev loopback).
    std::fs::write(
        dir.path().join("world.toml"),
        "format = 1\n[world]\nid = \"00000000000a11ce\"\nname = \"front\"\nprofile = \"dev\"\ncreated_unix_ms = 0\n\
         [front]\nbind = \"127.0.0.1:0\"\n",
    )
    .unwrap();
    let addr = common::free_udp();
    let cfg = vn_server::config::resolve(
        dir.path(),
        &Overrides {
            profile: Some(Profile::Dev),
            bind: Some(addr),
            workers: Some(1),
            ..Overrides::default()
        },
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();
    let c = rt.block_on(vn_server::dev::start(&cfg)).unwrap();
    let front = c.front.as_ref().expect("[front] bind starts the front");
    let ca = front.dev_ca_pem.clone().unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("run/dev/front-ca.pem")).unwrap(),
        ca
    );
    let t = std::time::Instant::now();
    while c.leased_cells() < c.world_map.cell_count() && t.elapsed().as_secs() < 20 {
        std::thread::sleep(Duration::from_millis(100));
    }
    // vn-bot's clients announce build 0 at Hello.
    let good = rt.block_on(device_join(front.addr, &ca, c.world, "0"));
    let session = good["session"].as_u64().unwrap();
    let player = good["player"].as_u64().unwrap();
    assert!(session >= vn_server::front::SESSION_FLOOR, "{good}");
    let token = URL_SAFE_NO_PAD
        .decode(good["connect_token"].as_str().unwrap())
        .unwrap();
    let r = run_bots(
        c.addr,
        Tokens::Given(Arc::new(vec![(session, token)])),
        1,
        4.0,
    );
    assert_eq!(r.connected, 1, "{r:?}");
    assert_eq!(r.in_session_at_end, 1, "the /join session bound: {r:?}");
    let bound = c.auth.sessions(16);
    let b = bound
        .iter()
        .find(|(s, _)| s.get() == session)
        .unwrap_or_else(|| panic!("session {session} not in auth's table: {bound:?}"));
    assert_eq!(b.1.player.get(), player, "the PlayerId is JoinService's");

    // A token whose Hello build differs from the /join record is refused (T4).
    let other = rt.block_on(device_join(front.addr, &ca, c.world, "77"));
    let s2 = other["session"].as_u64().unwrap();
    let t2 = URL_SAFE_NO_PAD
        .decode(other["connect_token"].as_str().unwrap())
        .unwrap();
    let r = run_bots(c.addr, Tokens::Given(Arc::new(vec![(s2, t2)])), 1, 3.0);
    assert_eq!(
        r.in_session_at_end, 0,
        "a mismatched Hello build never binds: {r:?}"
    );
    assert!(c.auth.sessions(64).iter().all(|(s, _)| s.get() != s2));

    // A dev token claiming a /join SessionId is refused even in the dev profile.
    let r = run_bots(
        c.addr,
        Tokens::DevKey {
            key: c.token_key,
            world: c.world.get(),
            first_session: vn_server::front::SESSION_FLOOR + 999,
        },
        1,
        3.0,
    );
    assert_eq!(r.in_session_at_end, 0, "{r:?}");
    // Ordinary dev tokens still bind.
    let r = run_bots(
        c.addr,
        Tokens::DevKey {
            key: c.token_key,
            world: c.world.get(),
            first_session: 5,
        },
        1,
        3.0,
    );
    assert_eq!(r.in_session_at_end, 1, "{r:?}");
    c.shutdown();
}
