// SPDX-License-Identifier: MIT OR Apache-2.0
//! The request handler: routes, integrity-checked reads, caching and response headers.
//!
//! It takes an already-parsed [`AssetRequest`], so the same code serves requests that `front` parsed and forwarded
//! over the bus (contracts §3.1, ADR-0002 §D2.6) and requests from this crate's own HTTPS listener ([`crate::https`]).
//!
//! Routes `[INVENTED]` (GET and HEAD only; any request body is refused):
//!
//! | Path | Body | Caching |
//! |---|---|---|
//! | `/v1/blobs/sha256/<64 hex>` | the blob, verified against the digest | `public, max-age=31536000, immutable`; ETag `"sha256-<hex>"` |
//! | `/v1/manifests/sha256/<64 hex>` | the canonical DSSE envelope whose payload has that digest | `no-cache` (signatures may rotate); ETag = envelope SHA-256 |
//!
//! Every response carries `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none';
//! sandbox`, and blobs `Content-Disposition: attachment` with `application/octet-stream`: resource files are
//! third-party content served from the world's HTTPS origin, which `/join` shares (`front`), so a browser must never
//! render them as a page of that origin.
//!
//! Disk reads are bounded by a semaphore and fail at once with 503 when it is exhausted; only verified bytes enter
//! the memory cache.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use tokio::sync::Semaphore;

use crate::cache::ByteLru;
use crate::digest::Digest;
use crate::store::{AssetStore, StoreError};

/// Path prefix of blobs.
pub const BLOB_PREFIX: &str = "/v1/blobs/sha256/";
/// Path prefix of manifests.
pub const MANIFEST_PREFIX: &str = "/v1/manifests/sha256/";

/// A parsed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetRequest {
    /// Method.
    pub method: Method,
    /// URI path (no query).
    pub path: String,
    /// `If-None-Match`, if sent.
    pub if_none_match: Option<String>,
    /// True when the request carries (or announces) a body.
    pub has_body: bool,
}

impl AssetRequest {
    /// A bodiless GET of `path`.
    pub fn get(path: impl Into<String>) -> Self {
        Self {
            method: Method::GET,
            path: path.into(),
            if_none_match: None,
            has_body: false,
        }
    }
}

/// A response.
#[derive(Debug, Clone)]
pub struct AssetResponse {
    /// Status.
    pub status: StatusCode,
    /// Headers.
    pub headers: HeaderMap,
    /// Body (empty for HEAD, 304 and errors without text).
    pub body: Bytes,
}

/// Counters for metrics.
#[derive(Debug, Default)]
pub struct AssetStats {
    /// Requests handled.
    pub requests: AtomicU64,
    /// Served from the memory cache.
    pub cache_hits: AtomicU64,
    /// Read from disk (and verified).
    pub disk_reads: AtomicU64,
    /// Body bytes served.
    pub bytes_served: AtomicU64,
    /// 304 responses.
    pub not_modified: AtomicU64,
    /// 404 responses.
    pub not_found: AtomicU64,
    /// 503 responses because disk reads were exhausted.
    pub busy: AtomicU64,
    /// Integrity failures (never served).
    pub integrity_failures: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Blob,
    Manifest,
}

/// Why an object could not be served.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ServeError {
    /// Unknown digest.
    #[error("not found")]
    NotFound,
    /// Disk reads are exhausted; retry.
    #[error("busy")]
    Busy,
    /// The stored object failed verification (quarantined) or is no longer trusted.
    #[error("integrity failure")]
    Integrity,
    /// I/O or task failure.
    #[error("internal error")]
    Internal,
}

/// The handler.
pub struct AssetService {
    store: Arc<AssetStore>,
    cache: Mutex<ByteLru<(Kind, Digest)>>,
    reads: Arc<Semaphore>,
    stats: AssetStats,
}

impl std::fmt::Debug for AssetService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssetService").finish_non_exhaustive()
    }
}

fn hv(s: &'static str) -> HeaderValue {
    HeaderValue::from_static(s)
}

fn base_headers(h: &mut HeaderMap) {
    h.insert(header::X_CONTENT_TYPE_OPTIONS, hv("nosniff"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        hv("default-src 'none'; sandbox"),
    );
    h.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        hv("cross-origin"),
    );
}

fn text(status: StatusCode, msg: &'static str) -> AssetResponse {
    let mut headers = HeaderMap::new();
    base_headers(&mut headers);
    headers.insert(header::CONTENT_TYPE, hv("text/plain; charset=utf-8"));
    headers.insert(header::CACHE_CONTROL, hv("no-store"));
    AssetResponse {
        status,
        headers,
        body: Bytes::from_static(msg.as_bytes()),
    }
}

/// RFC 9110 §13.1.2: `If-None-Match` uses the weak comparison; `*` matches any current representation.
fn none_match(header: &str, etag: &str) -> bool {
    header
        .split(',')
        .map(str::trim)
        .any(|t| t == "*" || t.strip_prefix("W/").unwrap_or(t) == etag)
}

impl AssetService {
    /// A handler over `store`.
    pub fn new(store: Arc<AssetStore>) -> Self {
        let l = store.limits().clone();
        Self {
            cache: Mutex::new(ByteLru::new(l.cache_bytes, l.cache_max_item)),
            reads: Arc::new(Semaphore::new(l.disk_reads.max(1))),
            store,
            stats: AssetStats::default(),
        }
    }

    /// The store.
    pub fn store(&self) -> &Arc<AssetStore> {
        &self.store
    }

    /// Metrics counters.
    pub fn stats(&self) -> &AssetStats {
        &self.stats
    }

    /// Drops cached copies of `d` (after a collection or a key rotation).
    pub fn invalidate(&self, d: &Digest) {
        let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        c.remove(&(Kind::Blob, *d));
        c.remove(&(Kind::Manifest, *d));
    }

    async fn load(&self, kind: Kind, d: Digest) -> Result<Bytes, ServeError> {
        if let Some(b) = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(kind, d))
        {
            self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(b);
        }
        let Ok(permit) = self.reads.clone().try_acquire_owned() else {
            self.stats.busy.fetch_add(1, Ordering::Relaxed);
            return Err(ServeError::Busy);
        };
        let store = self.store.clone();
        let read = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match kind {
                Kind::Blob => store.read_blob(&d),
                Kind::Manifest => store.read_manifest(&d).map(|m| m.envelope),
            }
        })
        .await;
        self.stats.disk_reads.fetch_add(1, Ordering::Relaxed);
        let bytes = match read {
            Ok(Ok(b)) => Bytes::from(b),
            Ok(Err(StoreError::NotFound)) => return Err(ServeError::NotFound),
            Ok(Err(StoreError::Corrupt(_) | StoreError::Manifest(_) | StoreError::TooLarge)) => {
                self.stats
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(ServeError::Integrity);
            }
            Ok(Err(e)) => {
                tracing::error!(digest = %d, error = %e, "asset read failed");
                return Err(ServeError::Internal);
            }
            Err(e) => {
                tracing::error!(digest = %d, error = %e, "asset read task failed");
                return Err(ServeError::Internal);
            }
        };
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((kind, d), bytes.clone());
        Ok(bytes)
    }

    /// A verified blob.
    pub async fn blob(&self, d: &Digest) -> Result<Bytes, ServeError> {
        self.load(Kind::Blob, *d).await
    }

    /// A verified manifest envelope.
    pub async fn manifest(&self, d: &Digest) -> Result<Bytes, ServeError> {
        self.load(Kind::Manifest, *d).await
    }

    /// Handles one request.
    pub async fn handle(&self, req: &AssetRequest) -> AssetResponse {
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        let resp = self.route(req).await;
        tracing::debug!(
            method = %req.method,
            path = %req.path.chars().take(128).collect::<String>(),
            status = resp.status.as_u16(),
            bytes = resp.body.len(),
            "asset request"
        );
        resp
    }

    async fn route(&self, req: &AssetRequest) -> AssetResponse {
        if req.method != Method::GET && req.method != Method::HEAD {
            let mut r = text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
            r.headers.insert(header::ALLOW, hv("GET, HEAD"));
            return r;
        }
        if req.has_body {
            return text(StatusCode::BAD_REQUEST, "request bodies are not accepted\n");
        }
        let (kind, hex) = if let Some(h) = req.path.strip_prefix(BLOB_PREFIX) {
            (Kind::Blob, h)
        } else if let Some(h) = req.path.strip_prefix(MANIFEST_PREFIX) {
            (Kind::Manifest, h)
        } else {
            self.stats.not_found.fetch_add(1, Ordering::Relaxed);
            return text(StatusCode::NOT_FOUND, "not found\n");
        };
        let Some(d) = Digest::from_hex(hex) else {
            return text(StatusCode::BAD_REQUEST, "malformed digest\n");
        };
        let body = match self.load(kind, d).await {
            Ok(b) => b,
            Err(ServeError::NotFound) => {
                self.stats.not_found.fetch_add(1, Ordering::Relaxed);
                return text(StatusCode::NOT_FOUND, "not found\n");
            }
            Err(ServeError::Busy) => {
                let mut r = text(StatusCode::SERVICE_UNAVAILABLE, "busy\n");
                r.headers.insert(header::RETRY_AFTER, hv("1"));
                return r;
            }
            Err(ServeError::Integrity) => {
                return text(StatusCode::INTERNAL_SERVER_ERROR, "integrity failure\n");
            }
            Err(ServeError::Internal) => {
                return text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n");
            }
        };
        let mut headers = HeaderMap::new();
        base_headers(&mut headers);
        let etag = match kind {
            Kind::Blob => {
                headers.insert(header::CONTENT_TYPE, hv("application/octet-stream"));
                headers.insert(header::CONTENT_DISPOSITION, hv("attachment"));
                headers.insert(
                    header::CACHE_CONTROL,
                    hv("public, max-age=31536000, immutable"),
                );
                format!("\"sha256-{}\"", d.hex())
            }
            Kind::Manifest => {
                headers.insert(header::CONTENT_TYPE, hv("application/json"));
                headers.insert(header::CACHE_CONTROL, hv("no-cache"));
                format!("\"sha256-{}\"", Digest::of(&body).hex())
            }
        };
        if let Ok(v) = HeaderValue::from_str(&etag) {
            headers.insert(header::ETAG, v);
        }
        if req
            .if_none_match
            .as_deref()
            .is_some_and(|h| none_match(h, &etag))
        {
            self.stats.not_modified.fetch_add(1, Ordering::Relaxed);
            headers.remove(header::CONTENT_TYPE);
            return AssetResponse {
                status: StatusCode::NOT_MODIFIED,
                headers,
                body: Bytes::new(),
            };
        }
        if req.method == Method::HEAD {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
            return AssetResponse {
                status: StatusCode::OK,
                headers,
                body: Bytes::new(),
            };
        }
        self.stats.bytes_served.fetch_add(
            u64::try_from(body.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        AssetResponse {
            status: StatusCode::OK,
            headers,
            body,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_none_match_parsing() {
        let e = "\"sha256-ab\"";
        assert!(none_match("\"sha256-ab\"", e));
        assert!(none_match("W/\"sha256-ab\"", e));
        assert!(none_match("\"x\", \"sha256-ab\"", e));
        assert!(none_match("*", e));
        assert!(!none_match("\"sha256-ac\"", e));
        assert!(!none_match("sha256-ab", e));
        assert!(!none_match("", e));
    }
}
