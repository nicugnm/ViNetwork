// SPDX-License-Identifier: MIT OR Apache-2.0
//! `front`'s caps against hostile clients (contracts §3.1 "TLS, framing, size caps", §5.15; ADR-0002 §D2.6; threat
//! model FZ-16): malformed framing, routes, media types and bodies are refused before anything reaches `auth`;
//! per-source request and connection caps; slow and idle connections are cut; TLS offers only `http/1.1`; the
//! certificate is replaceable; upstream failures and overload answer 503 at once; shutdown drains.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::{Harness, Https, auth, client_tls, front_api, raw, relaxed, test_cert, tls_connect};
use http::{Method, StatusCode};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vn_front::{
    AuthUpstream, BoxFuture, ForwardMeta, ForwardedJoin, ForwardedResume, FrontConfig, IssuedNonce,
    JoinReply, NonceKind, ResumeReply, UpstreamError,
};

async fn with_auth(cfg: FrontConfig) -> Harness {
    let (svc, _) = auth(|_| {}, None);
    Harness::with_auth(cfg, front_api(&svc)).await
}

fn status_of(resp: &str) -> &str {
    resp.split(' ').nth(1).unwrap_or("")
}

#[tokio::test]
async fn malformed_framing_routes_and_bodies_never_reach_auth() {
    let h = with_auth(relaxed()).await;
    let close = "Host: front.test\r\nConnection: close\r\n";
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "GET is not served",
            format!("GET /v1/join HTTP/1.1\r\n{close}\r\n").into_bytes(),
            "405",
        ),
        (
            "unknown path",
            format!("POST /v1/admin HTTP/1.1\r\n{close}Content-Length: 0\r\n\r\n").into_bytes(),
            "404",
        ),
        (
            "query strings are refused",
            format!("POST /v1/join/nonce?x=1 HTTP/1.1\r\n{close}Content-Length: 0\r\n\r\n")
                .into_bytes(),
            "400",
        ),
        (
            "body routes need application/json",
            format!(
                "POST /v1/join HTTP/1.1\r\n{close}Content-Type: text/plain\r\nContent-Length: 2\r\n\r\n{{}}"
            )
            .into_bytes(),
            "415",
        ),
        (
            "oversized Content-Length is refused before reading",
            format!(
                "POST /v1/join HTTP/1.1\r\n{close}Content-Type: application/json\r\nContent-Length: 1000000\r\n\r\n"
            )
            .into_bytes(),
            "413",
        ),
        (
            "a nonce request carries no body",
            format!("POST /v1/join/nonce HTTP/1.1\r\n{close}Content-Length: 2\r\n\r\n{{}}")
                .into_bytes(),
            "400",
        ),
        (
            "malformed JSON",
            format!(
                "POST /v1/join HTTP/1.1\r\n{close}Content-Type: application/json\r\nContent-Length: 5\r\n\r\n{{\"a\":"
            )
            .into_bytes(),
            "400",
        ),
        (
            "too many headers",
            {
                let mut s = format!("POST /v1/join/nonce HTTP/1.1\r\n{close}");
                for i in 0..100 {
                    s.push_str(&format!("X-Pad-{i}: x\r\n"));
                }
                s.push_str("\r\n");
                s.into_bytes()
            },
            "431",
        ),
        (
            "request head over 8 KiB",
            format!(
                "POST /v1/join/nonce HTTP/1.1\r\n{close}X-Pad: {}\r\n\r\n",
                "a".repeat(9000)
            )
            .into_bytes(),
            "431",
        ),
    ];
    for (what, bytes, want) in cases {
        let resp = raw(&h, &bytes).await;
        assert_eq!(status_of(&resp), want, "{what}: {resp}");
    }
    // A chunked body over the cap is cut while streaming.
    let mut chunked = format!(
        "POST /v1/join HTTP/1.1\r\n{close}Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for _ in 0..3 {
        chunked.extend_from_slice(b"2000\r\n");
        chunked.extend_from_slice(&[b' '; 0x2000]);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let resp = raw(&h, &chunked).await;
    assert_eq!(status_of(&resp), "413", "{resp}");
    // Strict bodies: unknown fields, wrong lengths, padding.
    let mut c = h.connect().await;
    for body in [
        json!({"join_id": "AAAAAAAAAAAAAAAAAAAAAA", "admin": true}),
        json!({"join_id": "AAAA"}),
        json!({"join_id": "AAAAAAAAAAAAAAAAAAAAAA=="}),
        json!([]),
    ] {
        let r = c.post("/v1/join/poll", &body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}: {r:?}");
        assert_eq!(r.body["reason"], "bad_request");
    }
    assert_eq!(h.forwarded(), 0, "nothing malformed reached auth");
    // The connection still serves a valid request afterwards.
    let r = c.post_empty("/v1/join/nonce").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(h.forwarded(), 1);
}

#[tokio::test]
async fn host_allow_list_refuses_other_names() {
    let mut cfg = relaxed();
    cfg.allowed_hosts = vec!["front.test".into()];
    let h = with_auth(cfg).await;
    let resp = raw(
        &h,
        b"POST /v1/join/nonce HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert_eq!(status_of(&resp), "421", "{resp}");
    let resp = raw(
        &h,
        b"POST /v1/join/nonce HTTP/1.1\r\nHost: front.test:443\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert_eq!(status_of(&resp), "200", "{resp}");
}

#[tokio::test]
async fn per_source_request_rate_answers_429_with_retry_after() {
    let mut cfg = relaxed();
    cfg.limits.per_source_burst = 3;
    cfg.limits.per_source_rate = 1;
    let h = with_auth(cfg).await;
    let mut c = h.connect().await;
    for _ in 0..3 {
        assert_eq!(c.post_empty("/v1/join/nonce").await.status, StatusCode::OK);
    }
    let r = c.post_empty("/v1/join/nonce").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{r:?}");
    assert_eq!(r.body["reason"], "rate_limited");
    let retry: u64 = r.headers[http::header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=2).contains(&retry), "{retry}");
    assert_eq!(h.forwarded(), 3);
    assert_eq!(h.front.stats().rate_limited.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn per_source_and_global_connection_caps_close_before_tls() {
    let mut cfg = relaxed();
    cfg.limits.per_source_connections = 2;
    let h = with_auth(cfg).await;
    let a = h.tls_stream().await.unwrap();
    let _b = h.tls_stream().await.unwrap();
    assert!(
        h.tls_stream().await.is_err(),
        "third connection from one source"
    );
    assert!(h.front.stats().refused.load(Ordering::Relaxed) >= 1);
    drop(a);
    // Once one closes, a new one fits.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if h.tls_stream().await.is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "slot never freed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut cfg = relaxed();
    cfg.limits.max_connections = 1;
    let g = with_auth(cfg).await;
    let _one = g.tls_stream().await.unwrap();
    assert!(g.tls_stream().await.is_err(), "global cap");
}

#[tokio::test]
async fn idle_slow_and_old_connections_are_cut() {
    // A TCP connection that never starts TLS.
    let mut cfg = relaxed();
    cfg.limits.tls_handshake = Duration::from_millis(300);
    cfg.limits.header_read = Duration::from_millis(300);
    cfg.limits.body_read = Duration::from_millis(300);
    let h = with_auth(cfg).await;
    let t = Instant::now();
    let mut tcp = TcpStream::connect(h.addr).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(3), tcp.read(&mut buf))
        .await
        .expect("closed by the TLS deadline")
        .unwrap_or(0);
    assert_eq!(n, 0);
    assert!(t.elapsed() >= Duration::from_millis(250));
    // A TLS connection that never sends a request head (also the keep-alive idle bound).
    let t = Instant::now();
    let mut s = h.tls_stream().await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out))
        .await
        .expect("closed by the header deadline")
        .ok();
    assert!(t.elapsed() >= Duration::from_millis(250));
    // A body that trickles in.
    let mut s = h.tls_stream().await.unwrap();
    s.write_all(
        b"POST /v1/join HTTP/1.1\r\nHost: front.test\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"pr",
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    let resp = String::from_utf8_lossy(&out);
    assert_eq!(status_of(&resp), "408", "{resp}");
    assert_eq!(h.forwarded(), 0);

    // A connection past its lifetime is closed gracefully.
    let mut cfg = relaxed();
    cfg.limits.connection_lifetime = Duration::from_millis(400);
    let h = with_auth(cfg).await;
    let mut c = h.connect().await;
    assert_eq!(c.post_empty("/v1/join/nonce").await.status, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(
        c.request(Method::POST, "/v1/join/nonce", None, Vec::new())
            .await
            .is_err(),
        "closed after its lifetime"
    );
}

#[tokio::test]
async fn tls_offers_only_http1_and_the_certificate_is_replaceable() {
    let h = with_auth(relaxed()).await;
    // A client offering only TLS-ALPN-01's protocol gets no handshake (T11: no acme-tls/1 on serving paths).
    let acme = client_tls(&[&h.cert.der], &[b"acme-tls/1"]);
    assert!(tls_connect(h.addr, acme).await.is_err());
    // A client without ALPN is served over HTTP/1.1.
    let plain = client_tls(&[&h.cert.der], &[]);
    let mut c = Https::connect(h.addr, plain).await.unwrap();
    assert_eq!(c.post_empty("/v1/join/nonce").await.status, StatusCode::OK);
    // Renewal: new handshakes present the new certificate.
    let next = test_cert();
    let both = client_tls(&[&h.cert.der, &next.der], &[b"http/1.1"]);
    let s = tls_connect(h.addr, both.clone()).await.unwrap();
    assert_eq!(s.get_ref().1.peer_certificates().unwrap()[0], h.cert.der);
    h.front.set_certificate(
        vn_front::tls::load_pem(next.chain_pem.as_bytes(), next.key_pem.as_bytes()).unwrap(),
    );
    let s = tls_connect(h.addr, both).await.unwrap();
    assert_eq!(s.get_ref().1.peer_certificates().unwrap()[0], next.der);
    // A client that only trusts the old certificate no longer connects.
    assert!(tls_connect(h.addr, h.tls.clone()).await.is_err());
}

/// An `auth` that is down.
struct Down;
/// An `auth` that never answers.
struct Stuck;

impl AuthUpstream for Down {
    fn nonce(
        &self,
        _: ForwardMeta,
        _: NonceKind,
    ) -> BoxFuture<'_, Result<IssuedNonce, UpstreamError>> {
        Box::pin(async { Err(UpstreamError("link down".into())) })
    }
    fn join(
        &self,
        _: ForwardMeta,
        _: ForwardedJoin,
        _: Duration,
    ) -> BoxFuture<'_, Result<JoinReply, UpstreamError>> {
        Box::pin(async { Err(UpstreamError("link down".into())) })
    }
    fn poll(
        &self,
        _: ForwardMeta,
        _: [u8; 16],
        _: Duration,
    ) -> BoxFuture<'_, Result<JoinReply, UpstreamError>> {
        Box::pin(async { Err(UpstreamError("link down".into())) })
    }
    fn resume(
        &self,
        _: ForwardMeta,
        _: ForwardedResume,
    ) -> BoxFuture<'_, Result<ResumeReply, UpstreamError>> {
        Box::pin(async { Err(UpstreamError("link down".into())) })
    }
}

impl AuthUpstream for Stuck {
    fn nonce(
        &self,
        _: ForwardMeta,
        _: NonceKind,
    ) -> BoxFuture<'_, Result<IssuedNonce, UpstreamError>> {
        Box::pin(core::future::pending())
    }
    fn join(
        &self,
        _: ForwardMeta,
        _: ForwardedJoin,
        _: Duration,
    ) -> BoxFuture<'_, Result<JoinReply, UpstreamError>> {
        Box::pin(core::future::pending())
    }
    fn poll(
        &self,
        _: ForwardMeta,
        _: [u8; 16],
        _: Duration,
    ) -> BoxFuture<'_, Result<JoinReply, UpstreamError>> {
        Box::pin(core::future::pending())
    }
    fn resume(
        &self,
        _: ForwardMeta,
        _: ForwardedResume,
    ) -> BoxFuture<'_, Result<ResumeReply, UpstreamError>> {
        Box::pin(core::future::pending())
    }
}

#[tokio::test]
async fn upstream_failure_timeout_and_overload_answer_503() {
    let h = Harness::start(relaxed(), Arc::new(Down)).await;
    let mut c = h.connect().await;
    let r = c.post_empty("/v1/join/nonce").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{r:?}");
    assert_eq!(r.body["reason"], "unavailable");
    assert_eq!(r.headers[http::header::RETRY_AFTER], "5");

    let mut cfg = relaxed();
    cfg.limits.upstream_margin = Duration::from_millis(300);
    cfg.limits.max_in_flight = 1;
    let h = Harness::start(cfg, Arc::new(Stuck)).await;
    let (addr, tls) = (h.addr, h.tls.clone());
    let first = tokio::spawn(async move {
        let mut c = Https::connect(addr, tls).await.unwrap();
        let t = Instant::now();
        let r = c.post_empty("/v1/join/nonce").await;
        (r, t.elapsed())
    });
    // While the first request holds the only upstream slot, the next is refused at once.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = h.connect().await;
    let r = c.post_empty("/v1/resume/nonce").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{r:?}");
    assert_eq!(r.body["reason"], "busy");
    assert_eq!(r.headers[http::header::RETRY_AFTER], "1");
    // The stuck one ends at its deadline.
    let (r, took) = first.await.unwrap();
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{r:?}");
    assert_eq!(r.body["reason"], "unavailable");
    assert!(
        took >= Duration::from_millis(250) && took < Duration::from_secs(3),
        "{took:?}"
    );
}

#[tokio::test]
async fn shutdown_drains_and_stops_accepting() {
    let mut h = with_auth(relaxed()).await;
    let mut idle = h.connect().await;
    assert_eq!(
        idle.post_empty("/v1/join/nonce").await.status,
        StatusCode::OK
    );
    let t = Instant::now();
    tokio::time::timeout(Duration::from_secs(5), h.stop())
        .await
        .expect("serve returned")
        .unwrap();
    assert!(t.elapsed() < Duration::from_secs(5));
    assert!(h.tls_stream().await.is_err(), "no longer listening");
    assert!(
        idle.request(Method::POST, "/v1/join/nonce", None, Vec::new())
            .await
            .is_err()
    );
}
