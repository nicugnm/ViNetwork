// SPDX-License-Identifier: MIT OR Apache-2.0
//! The HTTPS listener for assets (rustls, ring provider; hyper 1 HTTP/1.1).
//!
//! In a cluster TLS terminates at `front`, which forwards parsed requests to `assets` over the bus (contracts §3.1,
//! ADR-0002 §D2.6); without web relays "`front` serves 443 itself". This listener is the serving component for that
//! case and for the dev profile: `front` (or `vn-server`) mounts it with the world's HTTPS certificate.
//!
//! Caps, all failing at once (nothing queues without bound); the defaults in [`AssetLimits`] are `[INVENTED]`:
//!
//! - **connections**: a global cap and ≤8 per source (IPv4 address; IPv6 /64, since one host owns a whole /64)
//!   (ADR-0002 §D2.6); over a cap the TCP connection is closed before any TLS work;
//! - **TLS**: TLS 1.3 only (the workspace builds rustls without TLS 1.2), ALPN `http/1.1` only, so a ClientHello
//!   offering only `acme-tls/1` is refused (ADR-0002 §D2.6: no TLS-ALPN-01 on serving paths); a handshake deadline;
//! - **HTTP**: request head ≤ 8 KiB and ≤ 64 headers; a header-read deadline that also bounds keep-alive idle time
//!   (30 s); a connection lifetime after which the connection is closed gracefully;
//! - **shutdown**: a watch channel stops accepting and drains connections gracefully, then cuts them after a grace
//!   period.
//!
//! The source address is the TCP peer. Behind a web relay it would be the PROXY v2 address (M3, `front`).

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http::header;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::limits::AssetLimits;
use crate::service::{AssetRequest, AssetService};

/// How long a draining connection may take to finish after shutdown `[INVENTED]`.
pub const DRAIN_GRACE: Duration = Duration::from_secs(10);

fn after(d: Duration) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(d).unwrap_or(now)
}

/// The certificate the listener presents; replaceable at runtime (ACME or operator PKI renewals).
#[derive(Debug)]
pub struct CertResolver {
    current: RwLock<Arc<CertifiedKey>>,
}

impl CertResolver {
    /// A resolver presenting `key`.
    pub fn new(key: CertifiedKey) -> Self {
        Self {
            current: RwLock::new(Arc::new(key)),
        }
    }

    /// Builds a certified key from a DER chain (leaf first) and its private key, checking they match.
    pub fn certified_key(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<CertifiedKey, rustls::Error> {
        CertifiedKey::from_der(chain, key, &rustls::crypto::ring::default_provider())
    }

    /// Replaces the certificate; new handshakes use it.
    pub fn set(&self, key: CertifiedKey) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(key);
        tracing::info!("assets HTTPS certificate replaced");
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.current
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }
}

/// The rustls server configuration: ring provider, safe default versions (TLS 1.3 in this workspace), no client
/// authentication, ALPN `http/1.1` only.
pub fn server_config(
    resolver: Arc<CertResolver>,
) -> Result<Arc<rustls::ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// The key a per-source cap counts under: the IPv4 address, or the IPv6 /64 (IPv4-mapped IPv6 counts as IPv4).
pub fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                let mut seg = [0u16; 8];
                for (o, i) in seg.iter_mut().zip(s.iter()).take(4) {
                    *o = *i;
                }
                IpAddr::V6(std::net::Ipv6Addr::from(seg))
            }
        },
    }
}

/// Listener counters.
#[derive(Debug, Default)]
pub struct HttpsStats {
    /// Connections accepted and served.
    pub accepted: AtomicU64,
    /// Connections closed at once by a cap.
    pub refused: AtomicU64,
    /// TLS handshakes that failed or timed out.
    pub tls_failures: AtomicU64,
}

struct SourceGuard {
    table: Arc<Mutex<HashMap<IpAddr, u32>>>,
    key: IpAddr,
    _global: OwnedSemaphorePermit,
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        let mut t = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = t.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                t.remove(&self.key);
            }
        }
    }
}

/// The HTTPS listener.
pub struct HttpsServer {
    service: Arc<AssetService>,
    tls: tokio_rustls::TlsAcceptor,
    limits: AssetLimits,
    global: Arc<Semaphore>,
    sources: Arc<Mutex<HashMap<IpAddr, u32>>>,
    stats: Arc<HttpsStats>,
}

impl std::fmt::Debug for HttpsServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsServer").finish_non_exhaustive()
    }
}

fn to_asset_request(req: &Request<Incoming>) -> AssetRequest {
    let h = req.headers();
    let announced_len = h
        .get(header::CONTENT_LENGTH)
        .is_some_and(|v| v.as_bytes() != b"0");
    AssetRequest {
        method: req.method().clone(),
        path: req.uri().path().to_owned(),
        if_none_match: h
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        has_body: announced_len || h.contains_key(header::TRANSFER_ENCODING),
    }
}

impl HttpsServer {
    /// A listener serving `service` with `tls`.
    pub fn new(
        service: Arc<AssetService>,
        tls: Arc<rustls::ServerConfig>,
        limits: AssetLimits,
    ) -> Self {
        Self {
            service,
            tls: tokio_rustls::TlsAcceptor::from(tls),
            global: Arc::new(Semaphore::new(limits.max_connections.max(1))),
            limits,
            sources: Arc::new(Mutex::new(HashMap::new())),
            stats: Arc::new(HttpsStats::default()),
        }
    }

    /// Counters.
    pub fn stats(&self) -> &Arc<HttpsStats> {
        &self.stats
    }

    fn admit(&self, peer: SocketAddr) -> Option<SourceGuard> {
        let global = self.global.clone().try_acquire_owned().ok()?;
        let key = source_key(peer.ip());
        let mut t = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let n = t.entry(key).or_insert(0);
        if *n >= self.limits.per_source_connections {
            return None;
        }
        *n = n.saturating_add(1);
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
        tracing::info!(addr = %local, "assets HTTPS listening");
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
                            tracing::debug!(peer = %source_key(peer.ip()), "assets connection refused by a cap");
                            drop(tcp);
                            continue;
                        };
                        let this = self.clone();
                        let rx = shutdown.clone();
                        tasks.spawn(async move { this.connection(tcp, peer, guard, rx).await });
                    }
                    Err(e) => {
                        // EMFILE and friends: back off instead of spinning.
                        tracing::warn!(error = %e, "assets accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
        drop(listener);
        tracing::info!(addr = %local, open = tasks.len(), "assets HTTPS draining");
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
        &self,
        tcp: TcpStream,
        peer: SocketAddr,
        guard: SourceGuard,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let _guard = guard;
        let _ = tcp.set_nodelay(true);
        let tls = match tokio::time::timeout(self.limits.tls_handshake, self.tls.accept(tcp)).await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                self.stats.tls_failures.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(peer = %source_key(peer.ip()), error = %e, "assets TLS handshake failed");
                return;
            }
            Err(_) => {
                self.stats.tls_failures.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(peer = %source_key(peer.ip()), "assets TLS handshake timed out");
                return;
            }
        };
        self.stats.accepted.fetch_add(1, Ordering::Relaxed);
        let service = self.service.clone();
        let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
            let service = service.clone();
            async move {
                let r = service.handle(&to_asset_request(&req)).await;
                let mut resp = Response::new(Full::new(r.body));
                *resp.status_mut() = r.status;
                *resp.headers_mut() = r.headers;
                Ok::<Response<Full<Bytes>>, Infallible>(resp)
            }
        });
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(self.limits.header_read)
            .max_buf_size(self.limits.max_request_head.max(8192))
            .max_headers(self.limits.max_request_headers)
            .keep_alive(true);
        let conn = builder.serve_connection(TokioIo::new(tls), svc);
        tokio::pin!(conn);
        let lifetime = tokio::time::sleep(self.limits.connection_lifetime);
        tokio::pin!(lifetime);
        let mut draining = false;
        // Armed only while draining; until then a far-off placeholder deadline.
        let hard_stop = tokio::time::sleep(Duration::from_secs(365 * 86_400));
        tokio::pin!(hard_stop);
        loop {
            tokio::select! {
                r = conn.as_mut() => {
                    if let Err(e) = r {
                        tracing::debug!(peer = %source_key(peer.ip()), error = %e, "assets connection ended with an error");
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
                    tracing::debug!(peer = %source_key(peer.ip()), "assets connection cut after the drain grace");
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_keys() {
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(source_key(v4), v4);
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        assert_eq!(source_key(mapped), v4);
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(source_key(a), source_key(b));
        assert_ne!(source_key(a), source_key(c));
        assert_eq!(source_key(a), "2001:db8:1:2::".parse::<IpAddr>().unwrap());
    }
}
