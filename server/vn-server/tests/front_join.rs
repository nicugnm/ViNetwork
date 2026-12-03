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

/// One device's `/join` with given keys (the same `device` is the same account): (status, body).
async fn device_join_with(
    addr: std::net::SocketAddr,
    ca: &str,
    world: vn_types::WorldId,
    device: &SigningKey,
    resume: &SigningKey,
) -> (u16, serde_json::Value) {
    device_join_build(addr, ca, world, device, resume, "0").await
}

/// [`device_join_with`] announcing `build`.
async fn device_join_build(
    addr: std::net::SocketAddr,
    ca: &str,
    world: vn_types::WorldId,
    device: &SigningKey,
    resume: &SigningKey,
    build: &str,
) -> (u16, serde_json::Value) {
    let (st, n) = post(addr, ca, "/v1/join/nonce", None).await;
    assert_eq!(st, 200, "{n}");
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(n["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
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
    post(addr, ca, "/v1/join", Some(&body)).await
}

/// A built `gate` resource (the layout `vn build` writes) whose service side runs `script`, requesting
/// `connection.hook` (the dev profile approves what a manifest requests), in `<world>/resources/gate/`.
fn write_hook_resource(world: &std::path::Path, script: &str) {
    use sha2::Digest as _;
    let sha = |b: &[u8]| {
        let d = sha2::Sha256::digest(b);
        let mut s = String::from("sha256:");
        for x in d {
            s.push_str(&format!("{x:02x}"));
        }
        s
    };
    let manifest = "[resource]\nname = \"gate\"\nversion = \"0.1.0\"\napi = \"0.2\"\n[capabilities]\n\
                    request = [\"connection.hook\"]\n[sides.service.gate]\nentry = \"gate.luau\"\n\
                    placement = \"singleton\"\n";
    let dir = world.join("resources").join("gate");
    std::fs::create_dir_all(dir.join("service")).unwrap();
    std::fs::write(dir.join("vn-resource.toml"), manifest).unwrap();
    std::fs::write(dir.join("service/gate.luau"), script).unwrap();
    let rec = serde_json::json!({
        "format": "vn-bundle/1",
        "resource": "gate",
        "manifest": {"path": "vn-resource.toml", "sha256": sha(manifest.as_bytes())},
        "sides": {"service": {"entry": "gate.luau", "files": [
            {"path": "service/gate.luau", "sha256": sha(script.as_bytes())}
        ]}},
        "files": [],
    });
    std::fs::write(dir.join("bundle.json"), serde_json::to_vec(&rec).unwrap()).unwrap();
}

/// The owner's gate: accepts build "0", denies build "77" with a message, throws on build "boom".
const GATE: &str = r#"
local vn = require("@vn/service")
vn.connection.onRequest(function(player, claims, build, join)
    if build == "77" then
        return { tag = "deny", val = { tag = "text", val = "update your client" } }
    end
    if build == "boom" then
        error("owner bug")
    end
    return { tag = "accept" }
end)
"#;

/// P1 (wave 5, QA5-exit; J3, ADR-0004 rev 4.2 §d.4.1): with a `connection.hook` resource in the world the owner's
/// handler decides every join through `front` (accept, deny with its message), and a handler that throws fails closed
/// (`retry`, the default policy). The tests above cover the other half: a world without such a resource has no hook,
/// and its joins are admitted (before the fix they were all denied with `retry` or left `pending`).
#[test]
fn a_configured_hook_decides_joins_through_front_and_a_failing_one_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("world.toml"),
        "format = 1\n[world]\nid = \"00000000000d11ce\"\nname = \"front-hook\"\nprofile = \"dev\"\n\
         created_unix_ms = 0\n[front]\nbind = \"127.0.0.1:0\"\n[connection]\nhook = \"gate\"\n",
    )
    .unwrap();
    write_hook_resource(dir.path(), GATE);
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
    let world = c.world;
    let key = || SigningKey::from_bytes(&rand::random());
    let join = |build: &str| {
        rt.block_on(device_join_build(
            front.addr,
            &ca,
            world,
            &key(),
            &key(),
            build,
        ))
    };
    let ok = join("0");
    assert_eq!(
        (ok.0, ok.1["status"].as_str()),
        (200, Some("admitted")),
        "the hook accepts: {}",
        ok.1
    );
    let no = join("77");
    assert_eq!(
        (
            no.1["status"].as_str(),
            no.1["reason"].as_str(),
            no.1["message"].as_str()
        ),
        (Some("denied"), Some("denied"), Some("update your client")),
        "the owner's denial and message: {} {}",
        no.0,
        no.1
    );
    let boom = join("boom");
    assert_eq!(
        (boom.0, boom.1["status"].as_str(), boom.1["reason"].as_str()),
        (503, Some("denied"), Some("retry")),
        "a throwing handler of a configured hook fails closed: {}",
        boom.1
    );
    c.shutdown();
}

/// A proof-of-possession `/v1/resume` of `admission` signed by `resume`, rotating to `next` (T5).
async fn resume_with(
    addr: std::net::SocketAddr,
    ca: &str,
    world: vn_types::WorldId,
    admission: &serde_json::Value,
    resume: &SigningKey,
    next: &SigningKey,
) -> (u16, serde_json::Value) {
    let (st, n) = post(addr, ca, "/v1/resume/nonce", None).await;
    assert_eq!(st, 200, "{n}");
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(n["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let ticket_id: [u8; 16] = URL_SAFE_NO_PAD
        .decode(admission["ticket_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let nk = next.verifying_key().to_bytes();
    let msg =
        vn_auth::resume::resume_message(&ticket_id, world, &vn_auth::nonce::AuthNonce(nonce), &nk);
    let body = serde_json::json!({
        "ticket": admission["resume_ticket"],
        "next_key": b64(&nk),
        "nonce": b64(&nonce),
        "signature": b64(&resume.sign(&msg).to_bytes()),
    });
    post(addr, ca, "/v1/resume", Some(&body)).await
}

fn token_of(a: &serde_json::Value) -> (u64, Vec<u8>) {
    (
        a["session"].as_u64().unwrap(),
        URL_SAFE_NO_PAD
            .decode(a["connect_token"].as_str().unwrap())
            .unwrap(),
    )
}

/// One `/join` client playing for `secs` in the background.
fn play(
    server: std::net::SocketAddr,
    a: &serde_json::Value,
    secs: f64,
) -> std::thread::JoinHandle<VnNetReport> {
    let t = token_of(a);
    std::thread::spawn(move || run_bots(server, Tokens::Given(Arc::new(vec![t])), 1, secs))
}

fn wait_until(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let t = std::time::Instant::now();
    while t.elapsed() < limit {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    f()
}

fn admitted(r: &(u16, serde_json::Value), status: &str) -> serde_json::Value {
    assert_eq!(
        (r.0, r.1["status"].as_str()),
        (200, Some(status)),
        "{}",
        r.1
    );
    r.1.clone()
}

fn sum(
    c: &vn_server::dev::DevCluster,
    f: impl Fn(&vn_server::roles::worker::WorkerStats) -> u64,
) -> u64 {
    c.workers.iter().map(|(_, w)| f(w)).sum()
}

/// W3secu-1 (with T4code-21, T4secu-4): `JoinService`'s session lifecycle is wired to the live gateway.
///
/// - a connected session survives far beyond the gateway liveness TTL plus the linger (30 s + 30 s): the gateway's
///   live reports keep it ACTIVE in `JoinService` and in `auth`'s table;
/// - one account joining a third time (cap 2) supersedes its oldest session, whose connection the gateway closes
///   (evicted), while the newer two play on;
/// - a proof-of-possession `/resume` closes the resumed session's old connection, and the client binds again with
///   the new token (same SessionId, no second avatar);
/// - clients that disconnect end their sessions: after the linger `JoinService` frees every capacity slot, `auth`'s
///   table is empty and every avatar is despawned.
#[test]
fn join_sessions_follow_the_gateway_supersede_resume_and_disconnect() {
    use std::sync::atomic::Ordering::Relaxed;
    // Warnings and the auth / edge lifecycle lines go to the test output (diagnosis of a failed run).
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "warn,vn_net=info,vn_server::roles::auth=info,vn_server::edge=info",
        ))
        .with_test_writer()
        .try_init();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("world.toml"),
        "format = 1\n[world]\nid = \"00000000000b11ce\"\nname = \"front\"\nprofile = \"dev\"\ncreated_unix_ms = 0\n\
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
    let join = front.join.clone();
    let t = std::time::Instant::now();
    while c.leased_cells() < c.world_map.cell_count() && t.elapsed().as_secs() < 20 {
        std::thread::sleep(Duration::from_millis(100));
    }
    let world = c.world;
    let state_in_auth = |s: u64| {
        c.auth
            .sessions(1024)
            .iter()
            .find(|(x, _)| x.get() == s)
            .map(|(_, b)| b.state)
    };
    let active = |s: u64| state_in_auth(s) == Some(vn_bus::msg::SessionState::Active);
    let key = || SigningKey::from_bytes(&rand::random());

    // Account A joins twice (its cap of 2) and both connections play for 80 s.
    let dev_a = key();
    let a1 = admitted(
        &rt.block_on(device_join_with(front.addr, &ca, world, &dev_a, &key())),
        "admitted",
    );
    let a2 = admitted(
        &rt.block_on(device_join_with(front.addr, &ca, world, &dev_a, &key())),
        "admitted",
    );
    let (s1, s2) = (
        a1["session"].as_u64().unwrap(),
        a2["session"].as_u64().unwrap(),
    );
    let p1 = play(c.addr, &a1, 80.0);
    let p2 = play(c.addr, &a2, 80.0);
    // Account B joins once and plays; it resumes later.
    let (rb, rb_next) = (key(), key());
    let b1 = admitted(
        &rt.block_on(device_join_with(front.addr, &ca, world, &key(), &rb)),
        "admitted",
    );
    let sb = b1["session"].as_u64().unwrap();
    let pb = play(c.addr, &b1, 120.0);
    assert!(
        wait_until(Duration::from_secs(15), || active(s1)
            && active(s2)
            && active(sb)),
        "the three sessions did not bind: {:?}",
        c.auth.sessions(16)
    );

    // Account A's third join waits until its two tokens expired (T8: 2 unexpired tokens per account), then
    // supersedes the oldest session: that connection is evicted at the gateway.
    std::thread::sleep(Duration::from_secs(32));
    let a3 = admitted(
        &rt.block_on(device_join_with(front.addr, &ca, world, &dev_a, &key())),
        "admitted",
    );
    let p3 = play(c.addr, &a3, 20.0);
    let first = p1.join().unwrap();
    assert_eq!(first.connected, 1, "{first:?}");
    assert_eq!(
        first.in_session_at_end, 0,
        "the superseded session's connection was not closed (W3secu-1): {first:?}"
    );
    assert_ne!(state_in_auth(s1), Some(vn_bus::msg::SessionState::Active));
    let third = p3.join().unwrap();
    assert_eq!(third.in_session_at_end, 1, "{third:?}");
    // The second session played on for its whole 80 s run: past the 30 s liveness TTL and the 30 s linger.
    let second = p2.join().unwrap();
    assert_eq!(
        second.in_session_at_end, 1,
        "a quiet /join session lost its connection: {second:?}"
    );

    // Account B (connected for about 100 s now) resumes with proof of possession: its old connection closes, and
    // the new token binds the same session without a second avatar.
    assert!(
        join.bound_gateway(vn_types::SessionId::new(sb).unwrap())
            .is_some(),
        "JoinService dropped a live session after the gateway TTL (W3secu-1)"
    );
    assert!(
        active(sb),
        "auth dropped a live session: {:?}",
        state_in_auth(sb)
    );
    let b2 = admitted(
        &rt.block_on(resume_with(front.addr, &ca, world, &b1, &rb, &rb_next)),
        "resumed",
    );
    assert_eq!(
        b2["session"].as_u64(),
        Some(sb),
        "a resume keeps the SessionId"
    );
    // The client reconnects with the new token at once (it is valid for 30 s).
    let avatars = sum(&c, |w| w.avatars.load(Relaxed));
    let resumed = play(c.addr, &b2, 6.0);
    let old = pb.join().unwrap();
    assert_eq!(
        old.in_session_at_end, 0,
        "the resumed session's old connection was not closed (W3secu-1): {old:?}"
    );
    let again = resumed.join().unwrap();
    assert_eq!(
        again.in_session_at_end,
        1,
        "the resumed token binds: {again:?}; transport {:?}",
        c.edge.transport()
    );
    assert_eq!(
        sum(&c, |w| w.avatars.load(Relaxed)),
        avatars,
        "a resumed session got a second avatar"
    );

    // Every client has disconnected now: within the linger (30 s) plus the end confirmation and margins every
    // session ends, JoinService frees every capacity slot and the avatars are despawned.
    let gone = wait_until(Duration::from_secs(60), || {
        join.load().0 == 0 && c.auth.is_empty() && sum(&c, |w| w.entities.load(Relaxed)) == 0
    });
    assert!(
        gone,
        "disconnected sessions did not end: JoinService load {:?}, auth {:?}, entities {}",
        join.load(),
        c.auth.sessions(16),
        sum(&c, |w| w.entities.load(Relaxed))
    );
    c.shutdown();
}

/// The front as a production-layout child (edge domain, ADR-0001 I5): `[front] bind` starts a `front` child that
/// serves `/join` over HTTPS and reaches `auth` over its auth lane; the edge accepts `auth`'s connect-token key. A
/// `/join` client binds and plays; an `auth` kill keeps it in session (W3code-3) and the front reaches the new auth
/// (a second join is admitted and binds); a `front` kill restarts the front alone and joins work again.
#[cfg(target_os = "linux")]
#[test]
fn the_front_child_serves_join_and_survives_auth_and_front_kills() {
    let dir = tempfile::tempdir().unwrap();
    let w = dir.path().join("w");
    std::fs::create_dir_all(&w).unwrap();
    std::fs::write(
        w.join("world.toml"),
        "format = 1\n[world]\nid = \"00000000000c11ce\"\nname = \"front-child\"\nprofile = \"dev\"\n\
         created_unix_ms = 0\n[front]\nbind = \"127.0.0.1:0\"\n",
    )
    .unwrap();
    let s = common::Server::start(&w, common::free_udp(), 150, &[]);
    s.wait_ready(Duration::from_secs(90));
    let names: Vec<String> = common::children_of(s.pid)
        .into_iter()
        .map(|(_, c)| c)
        .collect();
    assert!(
        names.iter().any(|c| c.contains("--kind front ")),
        "no front child: {names:?}"
    );
    let read = |f: &str| std::fs::read_to_string(w.join("run/front").join(f));
    let origin = common::wait_for(Duration::from_secs(20), || read("front.origin").is_ok());
    assert!(
        origin.is_some(),
        "the front child wrote no origin:\n{}",
        s.tail(60)
    );
    let origin = read("front.origin").unwrap();
    let front: std::net::SocketAddr = origin
        .trim()
        .trim_start_matches("https://")
        .parse()
        .unwrap();
    let ca = read("front-ca.pem").unwrap();
    let world = vn_types::WorldId::new(s.world_id());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let key = || SigningKey::from_bytes(&rand::random());
    let join = |rt: &tokio::runtime::Runtime| {
        admitted(
            &rt.block_on(device_join_with(front, &ca, world, &key(), &key())),
            "admitted",
        )
    };
    // A /join client plays through an auth kill.
    let a = join(&rt);
    let p = play(s.addr, &a, 45.0);
    let before = s.stable_census(1, Duration::from_secs(30));
    std::thread::sleep(Duration::from_secs(2));
    let edge = s.pid_of("edge").unwrap();
    let from = s.log().len();
    common::signal(s.pid_of("auth").unwrap(), "-9");
    let ok = common::wait_for(Duration::from_secs(10), || {
        s.log()
            .get(from..)
            .is_some_and(|l| l.contains("recovered child=auth "))
    });
    assert!(ok.is_some(), "auth not recovered:\n{}", s.tail(80));
    // The front reaches the new auth: a second /join is admitted and binds.
    let b = join(&rt);
    let rb = run_bots(s.addr, Tokens::Given(Arc::new(vec![token_of(&b)])), 1, 5.0);
    assert_eq!(
        rb.in_session_at_end, 1,
        "a /join after the auth restart: {rb:?}"
    );
    let ra = p.join().unwrap();
    assert_eq!(
        ra.in_session_at_end, 1,
        "the /join session did not survive the auth kill (W3code-3): {ra:?}"
    );
    let after = s.census().unwrap();
    assert!(
        after.entities >= before.entities,
        "avatars lost through the auth kill: {before:?} → {after:?}"
    );
    assert_eq!(s.pid_of("edge"), Some(edge), "the edge restarted with auth");
    // A front kill: the front restarts alone and serves joins again.
    let from = s.log().len();
    common::signal(s.pid_of("front").unwrap(), "-9");
    let ok = common::wait_for(Duration::from_secs(10), || {
        s.log()
            .get(from..)
            .is_some_and(|l| l.contains("recovered child=front "))
    });
    assert!(ok.is_some(), "front not recovered:\n{}", s.tail(80));
    let origin = common::wait_for(Duration::from_secs(10), || {
        read("front.origin")
            .ok()
            .and_then(|o| {
                o.trim()
                    .trim_start_matches("https://")
                    .parse::<std::net::SocketAddr>()
                    .ok()
            })
            .is_some()
    });
    assert!(origin.is_some());
    let front2: std::net::SocketAddr = read("front.origin")
        .unwrap()
        .trim()
        .trim_start_matches("https://")
        .parse()
        .unwrap();
    let ca2 = read("front-ca.pem").unwrap();
    let c = admitted(
        &rt.block_on(device_join_with(front2, &ca2, world, &key(), &key())),
        "admitted",
    );
    let rc = run_bots(s.addr, Tokens::Given(Arc::new(vec![token_of(&c)])), 1, 4.0);
    assert_eq!(
        rc.in_session_at_end, 1,
        "a /join after the front restart: {rc:?}"
    );
    let (code, v) = s.stop();
    assert_eq!(code, Some(0), "{v:#}");
    let rec = common::recoveries(&v);
    assert_eq!(rec.len(), 2, "{v:#}");
    for (child, rto_ms, target_ms, cascade) in &rec {
        assert!(child == "auth" || child == "front", "{rec:?}");
        assert!(!cascade, "{child} restarts alone");
        assert!(
            rto_ms <= target_ms,
            "{child}: RTO {rto_ms} ms over {target_ms} ms"
        );
    }
}
