// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `front` HTTPS listener (rustls + hyper 1 HTTP/1.1) and its routing to [`AuthUpstream`].
//!
//! Caps, each failing at once (nothing queues without bound); defaults in [`FrontLimits`] are `[INVENTED]` unless
//! ADR-0002 §D2.6 names them:
//!
//! - **connections:** a global cap and ≤8 per source (IPv4 address; IPv6 /64); over a cap the TCP connection is
//!   closed before any TLS work; a TLS handshake deadline; a connection lifetime;
//! - **HTTP:** request head ≤ 8 KiB and ≤ 64 headers; a header-read deadline that is also the 30 s keep-alive idle
//!   limit; `POST` only; exact paths, no query; `Content-Type: application/json` on body routes; bodies ≤ 16 KiB
//!   (refused from `Content-Length` before reading, and capped while streaming) within a body deadline; an optional
//!   `Host` allow-list;
//! - **forwarding:** a per-source request bucket; at most [`FrontLimits::max_in_flight`] requests at `auth` at once
//!   (503 beyond); each upstream call has a deadline (its wait plus a margin);
//! - **responses:** JSON with `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
//!   `Referrer-Policy: no-referrer`; no CORS headers (browsers cannot call `front` cross-origin).
//!
//! The source address is the TCP peer. Behind a web relay it would be the PROXY v2 address (TODO(M3), T11).
//!
//! **Logging.** Refusals before forwarding are pre-authentication noise: they are counted in [`FrontStats`] (for
//! metrics) and traced at debug level, never written as security events, so a flood cannot flood the security log
//! (threat model §9 flood control). `auth` writes the security events for what it refuses.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::api::{self, Rendered, front_error};
use crate::limits::FrontLimits;
use crate::rate::{SourceLimiter, source_key};
use crate::upstream::{AuthUpstream, ForwardMeta, NonceKind, UpstreamError};

/// How long a draining connection may take to finish after shutdown `[INVENTED]`.
pub const DRAIN_GRACE: Duration = Duration::from_secs(10);

/// The routes `front` serves (`POST`, except `GET /v1/receipt-keys`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `/v1/join/nonce`.
    JoinNonce,
    /// `/v1/join`.
    Join,
    /// `/v1/join/poll`.
    JoinPoll,
    /// `/v1/resume/nonce`.
    ResumeNonce,
    /// `/v1/resume`.
    Resume,
    /// `GET /v1/receipt-keys`: the signed receipt key set for owner backends (P6).
    ReceiptKeys,
}

impl Route {
    /// The route of an exact path.
    pub fn of(path: &str) -> Option<Self> {
        match path {
            "/v1/join/nonce" => Some(Self::JoinNonce),
            "/v1/join" => Some(Self::Join),
            "/v1/join/poll" => Some(Self::JoinPoll),
            "/v1/resume/nonce" => Some(Self::ResumeNonce),
            "/v1/resume" => Some(Self::Resume),
            "/v1/receipt-keys" => Some(Self::ReceiptKeys),
            _ => None,
        }
    }

    const fn has_body(self) -> bool {
        matches!(self, Self::Join | Self::JoinPoll | Self::Resume)
    }
}

/// `front` configuration.
#[derive(Debug, Clone, Default)]
pub struct FrontConfig {
    /// Limits.
    pub limits: FrontLimits,
    /// Accepted `Host` names (lowercase, no port); empty accepts any.
    pub allowed_hosts: Vec<String>,
}

/// Counters.
#[derive(Debug, Default)]
pub struct FrontStats {
    /// Connections accepted.
    pub accepted: AtomicU64,
    /// Connections closed at once by a cap.
    pub refused: AtomicU64,
    /// TLS handshakes that failed or timed out.
    pub tls_failures: AtomicU64,
    /// Requests received.
    pub requests: AtomicU64,
    /// Requests refused by `front` itself (shape, caps, rate).
    pub rejected: AtomicU64,
    /// Requests refused by the per-source rate.
    pub rate_limited: AtomicU64,
    /// Requests forwarded to `auth`.
    pub forwarded: AtomicU64,
    /// Upstream failures or timeouts.
    pub upstream_errors: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn after(d: Duration) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(d).unwrap_or(now)
}

struct SourceGuard {
    table: Arc<Mutex<HashMap<IpAddr, u32>>>,
    key: IpAddr,
    _global: OwnedSemaphorePermit,
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        let mut t = lock(&self.table);
        if let Some(n) = t.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                t.remove(&self.key);
            }
        }
    }
}

/// The `front` HTTPS server.
pub struct FrontServer {
    upstream: Arc<dyn AuthUpstream>,
    tls: tokio_rustls::TlsAcceptor,
    cfg: FrontConfig,
    global: Arc<Semaphore>,
    sources: Arc<Mutex<HashMap<IpAddr, u32>>>,
    limiter: Mutex<SourceLimiter>,
    in_flight: Arc<Semaphore>,
    stats: Arc<FrontStats>,
}

impl core::fmt::Debug for FrontServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FrontServer")
            .field("limits", &self.cfg.limits)
            .finish_non_exhaustive()
    }
}

fn render(r: Rendered) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&r.body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = r.status;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Some(s) = r.retry_after
        && let Ok(v) = HeaderValue::from_str(&s.to_string())
    {
        h.insert(header::RETRY_AFTER, v);
    }
    if r.status == StatusCode::METHOD_NOT_ALLOWED {
        h.insert(header::ALLOW, HeaderValue::from_static("POST"));
    }
    resp
}

fn is_json(req: &Request<Incoming>) -> bool {
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            let media = v.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/json")
        })
}

fn host_of(req: &Request<Incoming>) -> Option<String> {
    let raw = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| req.uri().host().map(str::to_owned))?;
    // Strip a port; keep IPv6 literals in brackets intact.
    let host = if raw.starts_with('[') {
        raw.split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        raw.split(':').next().unwrap_or("").to_owned()
    };
    Some(host.to_ascii_lowercase())
}

impl FrontServer {
    /// A server forwarding to `upstream`, presenting `tls`.
    pub fn new(
        upstream: Arc<dyn AuthUpstream>,
        tls: Arc<rustls::ServerConfig>,
        cfg: FrontConfig,
    ) -> Self {
        let l = &cfg.limits;
        Self {
            upstream,
            tls: tokio_rustls::TlsAcceptor::from(tls),
            global: Arc::new(Semaphore::new(l.max_connections.max(1))),
            sources: Arc::new(Mutex::new(HashMap::new())),
            limiter: Mutex::new(SourceLimiter::new(
                l.per_source_burst,
                l.per_source_rate,
                l.max_tracked_sources,
            )),
            in_flight: Arc::new(Semaphore::new(l.max_in_flight.max(1))),
            stats: Arc::new(FrontStats::default()),
            cfg,
        }
    }

    /// Counters.
    pub fn stats(&self) -> &Arc<FrontStats> {
        &self.stats
    }

    fn admit(&self, peer: SocketAddr) -> Option<SourceGuard> {
        let global = self.global.clone().try_acquire_owned().ok()?;
        let key = source_key(peer.ip());
        let mut t = lock(&self.sources);
        let open = t.get(&key).copied().unwrap_or(0);
        if open >= self.cfg.limits.per_source_connections {
            // Never leaves an entry behind: the table only holds sources with open connections.
            return None;
        }
        t.insert(key, open.saturating_add(1));
        drop(t);
        Some(SourceGuard {
            table: self.sources.clone(),
            key,
            _global: global,
        })
    }

    /// Accepts connections on `listener` until `shutdown` turns true (or its sender is dropped), then drains.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let local = listener.local_addr()?;
        tracing::info!(addr = %local, "front HTTPS listening");
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => match accepted {
                    Ok((tcp, peer)) => {
                        let Some(guard) = self.admit(peer) else {
                            self.stats.refused.fetch_add(1, Ordering::Relaxed);
                            tracing::debug!(peer = %source_key(peer.ip()), "front connection refused by a cap");
                            drop(tcp);
                            continue;
                        };
                        let this = self.clone();
                        let rx = shutdown.clone();
                        tasks.spawn(async move { this.connection(tcp, peer, guard, rx).await });
                    }
                    Err(e) => {
                        // EMFILE and friends: back off instead of spinning.
                        tracing::warn!(error = %e, "front accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
        drop(listener);
        tracing::info!(addr = %local, open = tasks.len(), "front HTTPS draining");
        let drained =
            tokio::time::timeout(DRAIN_GRACE.saturating_add(Duration::from_secs(1)), async {
                while tasks.join_next().await.is_some() {}
            })
            .await;
        if drained.is_err() {
            tasks.abort_all();
        }
        Ok(())
    }

    async fn connection(
        self: Arc<Self>,
        tcp: TcpStream,
        peer: SocketAddr,
        guard: SourceGuard,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let _guard = guard;
        let _ = tcp.set_nodelay(true);
        let limits = self.cfg.limits.clone();
        let tls = match tokio::time::timeout(limits.tls_handshake, self.tls.accept(tcp)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                self.stats.tls_failures.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(peer = %source_key(peer.ip()), error = %e, "front TLS handshake failed");
                return;
            }
            Err(_) => {
                self.stats.tls_failures.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(peer = %source_key(peer.ip()), "front TLS handshake timed out");
                return;
            }
        };
        self.stats.accepted.fetch_add(1, Ordering::Relaxed);
        let this = self.clone();
        let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
            let this = this.clone();
            async move { Ok::<Response<Full<Bytes>>, Infallible>(render(this.handle(req, peer).await)) }
        });
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(limits.header_read)
            .max_buf_size(limits.max_request_head.max(8192))
            .max_headers(limits.max_request_headers)
            .keep_alive(true);
        let conn = builder.serve_connection(TokioIo::new(tls), svc);
        tokio::pin!(conn);
        let lifetime = tokio::time::sleep(limits.connection_lifetime);
        tokio::pin!(lifetime);
        let mut draining = false;
        // Armed only while draining; until then a far-off placeholder deadline.
        let hard_stop = tokio::time::sleep(Duration::from_secs(365 * 86_400));
        tokio::pin!(hard_stop);
        loop {
            tokio::select! {
                r = conn.as_mut() => {
                    if let Err(e) = r {
                        tracing::debug!(peer = %source_key(peer.ip()), error = %e, "front connection ended with an error");
                    }
                    return;
                }
                changed = shutdown.changed(), if !draining => {
                    if changed.is_err() || *shutdown.borrow() {
                        draining = true;
                        conn.as_mut().graceful_shutdown();
                        hard_stop.as_mut().reset(after(DRAIN_GRACE));
                    }
                }
                () = &mut lifetime, if !draining => {
                    draining = true;
                    conn.as_mut().graceful_shutdown();
                    hard_stop.as_mut().reset(after(DRAIN_GRACE));
                }
                () = &mut hard_stop, if draining => {
                    tracing::debug!(peer = %source_key(peer.ip()), "front connection cut after the drain grace");
                    return;
                }
            }
        }
    }

    fn reject(&self, status: StatusCode, reason: &'static str, peer: SocketAddr) -> Rendered {
        self.stats.rejected.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(peer = %source_key(peer.ip()), %status, reason, "front request refused");
        front_error(status, reason)
    }

    fn upstream_failed(&self, e: &UpstreamError) -> Rendered {
        self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(error = %e, "front: auth upstream failed");
        let mut r = front_error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        r.retry_after = Some(5);
        r
    }

    async fn read_body(&self, req: Request<Incoming>, peer: SocketAddr) -> Result<Bytes, Rendered> {
        let max = self.cfg.limits.max_body;
        if let Some(len) = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            && len > u64::try_from(max).unwrap_or(u64::MAX)
        {
            return Err(self.reject(StatusCode::PAYLOAD_TOO_LARGE, "too_large", peer));
        }
        let limited = Limited::new(req.into_body(), max);
        match tokio::time::timeout(self.cfg.limits.body_read, limited.collect()).await {
            Ok(Ok(c)) => Ok(c.to_bytes()),
            Ok(Err(e))
                if e.downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some() =>
            {
                Err(self.reject(StatusCode::PAYLOAD_TOO_LARGE, "too_large", peer))
            }
            Ok(Err(_)) => Err(self.reject(StatusCode::BAD_REQUEST, "bad_request", peer)),
            Err(_) => Err(self.reject(StatusCode::REQUEST_TIMEOUT, "timeout", peer)),
        }
    }

    /// Handles one request (routing, caps, parsing, forwarding).
    pub async fn handle(&self, req: Request<Incoming>, peer: SocketAddr) -> Rendered {
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        if let Err(wait) = lock(&self.limiter).allow(peer.ip(), tokio::time::Instant::now()) {
            self.stats.rate_limited.fetch_add(1, Ordering::Relaxed);
            let mut r = self.reject(StatusCode::TOO_MANY_REQUESTS, "rate_limited", peer);
            r.retry_after = Some(wait.as_secs().saturating_add(1));
            return r;
        }
        let Some(route) = Route::of(req.uri().path()) else {
            return self.reject(StatusCode::NOT_FOUND, "not_found", peer);
        };
        let method = if route == Route::ReceiptKeys {
            Method::GET
        } else {
            Method::POST
        };
        if req.method() != method {
            return self.reject(StatusCode::METHOD_NOT_ALLOWED, "method", peer);
        }
        if req.uri().query().is_some() {
            return self.reject(StatusCode::BAD_REQUEST, "bad_request", peer);
        }
        if !self.cfg.allowed_hosts.is_empty() {
            let ok = host_of(&req).is_some_and(|h| self.cfg.allowed_hosts.contains(&h));
            if !ok {
                return self.reject(StatusCode::MISDIRECTED_REQUEST, "host", peer);
            }
        }
        if route.has_body() && !is_json(&req) {
            return self.reject(StatusCode::UNSUPPORTED_MEDIA_TYPE, "content_type", peer);
        }
        let body = match self.read_body(req, peer).await {
            Ok(b) => b,
            Err(r) => return r,
        };
        if !route.has_body() && !body.is_empty() {
            return self.reject(StatusCode::BAD_REQUEST, "bad_request", peer);
        }
        // Parse before taking an upstream slot: malformed requests never reach `auth`.
        enum Parsed {
            Nonce(NonceKind),
            Join(crate::upstream::ForwardedJoin),
            Poll([u8; 16]),
            Resume(crate::upstream::ForwardedResume),
            ReceiptKeys,
        }
        let parsed = match route {
            Route::JoinNonce => Ok(Parsed::Nonce(NonceKind::Join)),
            Route::ResumeNonce => Ok(Parsed::Nonce(NonceKind::Resume)),
            Route::Join => api::parse_join(&body).map(Parsed::Join),
            Route::JoinPoll => api::parse_poll(&body).map(Parsed::Poll),
            Route::Resume => api::parse_resume(&body).map(Parsed::Resume),
            Route::ReceiptKeys => Ok(Parsed::ReceiptKeys),
        };
        let parsed = match parsed {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!(peer = %source_key(peer.ip()), field = e.0, "front: malformed body");
                return self.reject(StatusCode::BAD_REQUEST, "bad_request", peer);
            }
        };
        let Ok(_permit) = self.in_flight.clone().try_acquire_owned() else {
            let mut r = self.reject(StatusCode::SERVICE_UNAVAILABLE, "busy", peer);
            r.retry_after = Some(1);
            return r;
        };
        self.stats.forwarded.fetch_add(1, Ordering::Relaxed);
        let meta = ForwardMeta { peer: peer.ip() };
        let l = &self.cfg.limits;
        let deadline = |wait: Duration| wait.saturating_add(l.upstream_margin);
        let timed_out = || UpstreamError("timed out".into());
        match parsed {
            Parsed::Nonce(kind) => {
                match tokio::time::timeout(
                    deadline(Duration::ZERO),
                    self.upstream.nonce(meta, kind),
                )
                .await
                .unwrap_or_else(|_| Err(timed_out()))
                {
                    Ok(n) => api::render_nonce(&n),
                    Err(e) => self.upstream_failed(&e),
                }
            }
            Parsed::Join(j) => {
                match tokio::time::timeout(
                    deadline(l.join_wait),
                    self.upstream.join(meta, j, l.join_wait),
                )
                .await
                .unwrap_or_else(|_| Err(timed_out()))
                {
                    Ok(r) => api::render_join(&r),
                    Err(e) => self.upstream_failed(&e),
                }
            }
            Parsed::Poll(id) => {
                match tokio::time::timeout(
                    deadline(l.poll_wait),
                    self.upstream.poll(meta, id, l.poll_wait),
                )
                .await
                .unwrap_or_else(|_| Err(timed_out()))
                {
                    Ok(r) => api::render_join(&r),
                    Err(e) => self.upstream_failed(&e),
                }
            }
            Parsed::Resume(r) => {
                match tokio::time::timeout(deadline(Duration::ZERO), self.upstream.resume(meta, r))
                    .await
                    .unwrap_or_else(|_| Err(timed_out()))
                {
                    Ok(r) => api::render_resume(&r),
                    Err(e) => self.upstream_failed(&e),
                }
            }
            Parsed::ReceiptKeys => {
                match tokio::time::timeout(deadline(Duration::ZERO), self.upstream.receipt_keys())
                    .await
                    .unwrap_or_else(|_| Err(timed_out()))
                {
                    Ok(signed) => api::render_receipt_keys(&signed),
                    Err(e) => self.upstream_failed(&e),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::{
        BoxFuture, ForwardedJoin, ForwardedResume, IssuedNonce, JoinReply, ResumeReply,
    };

    struct Never;
    impl AuthUpstream for Never {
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

    fn server(per_source: u32, global: usize) -> FrontServer {
        let c = rcgen::generate_simple_self_signed(vec!["front.test".to_owned()]).unwrap();
        let key = crate::tls::load_pem(
            c.cert.pem().as_bytes(),
            c.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        let tls = crate::tls::server_config(Arc::new(crate::tls::CertResolver::new(key))).unwrap();
        let mut cfg = FrontConfig::default();
        cfg.limits.per_source_connections = per_source;
        cfg.limits.max_connections = global;
        FrontServer::new(Arc::new(Never), tls, cfg)
    }

    #[test]
    fn the_connection_table_holds_only_sources_with_open_connections() {
        let peer: SocketAddr = "203.0.113.7:5000".parse().unwrap();
        let same_64: SocketAddr = "[2001:db8:1:2::1]:1".parse().unwrap();
        let other_64: SocketAddr = "[2001:db8:1:2:ffff::9]:2".parse().unwrap();
        // A refusing cap leaves nothing behind.
        let s = server(0, 16);
        assert!(s.admit(peer).is_none());
        assert!(lock(&s.sources).is_empty());
        // Per-source counting (IPv6 by /64), released on drop.
        let s = server(1, 16);
        let a = s.admit(peer).unwrap();
        assert!(s.admit(peer).is_none());
        let b = s.admit(same_64).unwrap();
        assert!(s.admit(other_64).is_none(), "same /64 as b");
        assert_eq!(lock(&s.sources).len(), 2);
        drop(a);
        drop(b);
        assert!(lock(&s.sources).is_empty());
        assert!(s.admit(peer).is_some());
        // The global cap, independent of sources.
        let s = server(8, 1);
        let _one = s.admit(peer).unwrap();
        assert!(s.admit("198.51.100.1:1".parse().unwrap()).is_none());
        assert_eq!(lock(&s.sources).len(), 1);
    }

    #[test]
    fn routes_are_exact() {
        assert_eq!(Route::of("/v1/join"), Some(Route::Join));
        assert_eq!(Route::of("/v1/resume"), Some(Route::Resume));
        // Wave 5 (P6): the signed receipt key set for owner backends, without a body.
        assert_eq!(Route::of("/v1/receipt-keys"), Some(Route::ReceiptKeys));
        assert!(!Route::ReceiptKeys.has_body());
        let r = crate::api::render_receipt_keys(&[1, 2, 3]);
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body["format"], "vn-receipt-keyset/1");
        assert_eq!(r.body["signed"], "AQID");
        for p in [
            "/v1/join/",
            "//v1/join",
            "/v1/JOIN",
            "/v1/join/nonce/x",
            "",
            "/",
        ] {
            assert_eq!(Route::of(p), None, "{p}");
        }
    }
}
