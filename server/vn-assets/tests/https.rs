// SPDX-License-Identifier: MIT OR Apache-2.0
//! The HTTPS listener over real TLS on loopback: serving, ALPN refusal, connection caps, timeouts, certificate
//! rotation and graceful shutdown (ADR-0002 §D2.6 limits).

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::*;
use http::Request;
use http_body_util::Empty;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use vn_assets::service::{BLOB_PREFIX, MANIFEST_PREFIX};
use vn_assets::{AssetLimits, CertResolver, Digest, TrustedKeys, verify_envelope};

fn fast_limits() -> AssetLimits {
    AssetLimits {
        header_read: Duration::from_millis(300),
        tls_handshake: Duration::from_millis(500),
        ..AssetLimits::default()
    }
}

#[tokio::test]
async fn serves_verified_files_over_https() {
    let w = world();
    let pki = pki(&[NAME]);
    let run = serve(w.service.clone(), &pki, fast_limits()).await;
    let r = request(
        run.addr,
        &pki.roots,
        get(&format!("{MANIFEST_PREFIX}{}", w.signed.digest.hex())),
    )
    .await;
    assert_eq!(r.status, 200);
    let trusted = TrustedKeys::new().with(signer().verifying_key());
    let m = verify_envelope(
        &r.body,
        &trusted,
        &AssetLimits::default(),
        Some(w.signed.digest),
    )
    .unwrap();
    for f in m.manifest.files() {
        let r = request(
            run.addr,
            &pki.roots,
            get(&format!("{BLOB_PREFIX}{}", f.digest.hex())),
        )
        .await;
        assert_eq!(r.status, 200, "{}", f.path);
        assert!(f.digest.matches(&r.body), "{}", f.path);
        assert_eq!(r.headers.get("x-content-type-options").unwrap(), "nosniff");
    }
    let head = Request::builder()
        .method("HEAD")
        .uri(format!(
            "{BLOB_PREFIX}{}",
            m.manifest.files()[0].digest.hex()
        ))
        .header("host", NAME)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let h = request(run.addr, &pki.roots, head).await;
    assert_eq!(h.status, 200);
    assert!(h.body.is_empty());
    assert_eq!(
        h.headers.get("content-length").unwrap().to_str().unwrap(),
        m.manifest.files()[0].size.to_string()
    );
    let missing = request(
        run.addr,
        &pki.roots,
        get(&format!("{BLOB_PREFIX}{}", Digest::of(b"?").hex())),
    )
    .await;
    assert_eq!(missing.status, 404);
    let post = Request::builder()
        .method("POST")
        .uri(format!(
            "{BLOB_PREFIX}{}",
            m.manifest.files()[0].digest.hex()
        ))
        .header("host", NAME)
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(request(run.addr, &pki.roots, post).await.status, 405);
    run.stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), run.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn request_bodies_are_refused() {
    let w = world();
    let pki = pki(&[NAME]);
    let run = serve(w.service.clone(), &pki, fast_limits()).await;
    let mut tls = tls_connect(run.addr, client_config(&pki.roots, &[b"http/1.1"]))
        .await
        .unwrap();
    let path = format!("{BLOB_PREFIX}{}", w.signed.manifest.files()[0].digest.hex());
    tls.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {NAME}\r\nContent-Length: 5\r\n\r\nhello").as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(text.starts_with("HTTP/1.1 400"), "{text}");
}

#[tokio::test]
async fn alpn_other_than_http11_is_refused() {
    let w = world();
    let pki = pki(&[NAME]);
    let run = serve(w.service.clone(), &pki, fast_limits()).await;
    // ADR-0002 §D2.6: serving paths never answer TLS-ALPN-01.
    let e = tls_connect(run.addr, client_config(&pki.roots, &[b"acme-tls/1"])).await;
    assert!(e.is_err(), "acme-tls/1 must be refused");
    let e = tls_connect(run.addr, client_config(&pki.roots, &[b"h2"])).await;
    assert!(e.is_err(), "h2 is not offered");
    // No ALPN at all is fine (plain HTTP/1.1 clients).
    assert!(
        tls_connect(run.addr, client_config(&pki.roots, &[]))
            .await
            .is_ok()
    );
    assert!(
        run.server
            .stats()
            .tls_failures
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 2
    );
}

#[tokio::test]
async fn per_source_connection_cap() {
    let w = world();
    let pki = pki(&[NAME]);
    let limits = AssetLimits {
        per_source_connections: 3,
        header_read: Duration::from_secs(10),
        ..fast_limits()
    };
    let run = serve(w.service.clone(), &pki, limits).await;
    let cfg = client_config(&pki.roots, &[b"http/1.1"]);
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(tls_connect(run.addr, cfg.clone()).await.unwrap());
    }
    // The fourth from the same source is closed before TLS.
    assert!(tls_connect(run.addr, cfg.clone()).await.is_err());
    assert!(
        run.server
            .stats()
            .refused
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    // Closing one frees a slot.
    drop(held.pop());
    let mut ok = false;
    for _ in 0..50 {
        if tls_connect(run.addr, cfg.clone()).await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ok, "slot not released");
}

#[tokio::test]
async fn global_connection_cap() {
    let w = world();
    let pki = pki(&[NAME]);
    let limits = AssetLimits {
        max_connections: 2,
        header_read: Duration::from_secs(10),
        ..fast_limits()
    };
    let run = serve(w.service.clone(), &pki, limits).await;
    let cfg = client_config(&pki.roots, &[b"http/1.1"]);
    let _a = tls_connect(run.addr, cfg.clone()).await.unwrap();
    let _b = tls_connect(run.addr, cfg.clone()).await.unwrap();
    assert!(tls_connect(run.addr, cfg.clone()).await.is_err());
}

#[tokio::test]
async fn silent_and_slow_clients_are_cut() {
    let w = world();
    let pki = pki(&[NAME]);
    let run = serve(w.service.clone(), &pki, fast_limits()).await;
    // A TCP connection that never starts TLS is dropped after the handshake deadline.
    let mut raw = tokio::net::TcpStream::connect(run.addr).await.unwrap();
    let mut b = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), raw.read(&mut b))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "closed without data");
    // A TLS connection that never sends a request head is closed after the header deadline (also the idle limit).
    let mut tls = tls_connect(run.addr, client_config(&pki.roots, &[b"http/1.1"]))
        .await
        .unwrap();
    let start = std::time::Instant::now();
    let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut b))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0);
    assert!(
        start.elapsed() >= Duration::from_millis(250),
        "{:?}",
        start.elapsed()
    );
    // A head larger than the cap is refused.
    let mut tls = tls_connect(run.addr, client_config(&pki.roots, &[b"http/1.1"]))
        .await
        .unwrap();
    let big = format!(
        "GET / HTTP/1.1\r\nHost: {NAME}\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(16 * 1024)
    );
    let _ = tls.write_all(big.as_bytes()).await;
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(
        n == 0 || text.starts_with("HTTP/1.1 431") || text.starts_with("HTTP/1.1 400"),
        "{text}"
    );
}

#[tokio::test]
async fn certificate_rotation_applies_to_new_handshakes() {
    let w = world();
    let first = pki(&[NAME]);
    let run = serve(w.service.clone(), &first, fast_limits()).await;
    assert!(
        tls_connect(run.addr, client_config(&first.roots, &[b"http/1.1"]))
            .await
            .is_ok()
    );
    let second = pki(&[NAME]);
    run.resolver
        .set(CertResolver::certified_key(second.chain.clone(), second.key.clone_key()).unwrap());
    assert!(
        tls_connect(run.addr, client_config(&first.roots, &[b"http/1.1"]))
            .await
            .is_err()
    );
    assert!(
        tls_connect(run.addr, client_config(&second.roots, &[b"http/1.1"]))
            .await
            .is_ok()
    );
    // A key that does not match its certificate is refused when building the certified key.
    assert!(CertResolver::certified_key(first.chain.clone(), second.key.clone_key()).is_err());
}

#[tokio::test]
async fn shutdown_drains_and_stops_accepting() {
    let w = world();
    let pki = pki(&[NAME]);
    let limits = AssetLimits {
        header_read: Duration::from_secs(10),
        ..fast_limits()
    };
    let run = serve(w.service.clone(), &pki, limits).await;
    let _idle = tls_connect(run.addr, client_config(&pki.roots, &[b"http/1.1"]))
        .await
        .unwrap();
    run.stop.send(true).unwrap();
    // The idle keep-alive connection is closed gracefully, so serve() returns well before the drain grace.
    tokio::time::timeout(Duration::from_secs(5), run.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(tokio::net::TcpStream::connect(run.addr).await.is_err());
}
