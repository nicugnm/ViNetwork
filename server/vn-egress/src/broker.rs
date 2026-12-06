// SPDX-License-Identifier: MIT OR Apache-2.0
//! The outbound HTTP broker (contracts §5.3 P7, §5.12, TD3; threat model T-23, F-6; ADR-0008 §D8 (b)).
//!
//! Per hop, in this order:
//!
//! 1. parse the URL strictly ([`crate::url`]) and require its exact origin in the principal's allow-list;
//! 2. resolve the name **once** (IP literals skip DNS) and check **every** address of the answer
//!    ([`crate::addr`]); one refused address refuses the hop;
//! 3. connect only to a checked address (the pinned address; the connector never sees a name);
//! 4. for HTTPS terminate TLS here (rustls, ring provider, webpki or operator roots), with SNI = the allow-listed
//!    name and the certificate verified for it, then send `Host` = that same name (F-6: SNI = Host = name);
//! 5. send the request with hop-by-hop and framework headers stripped or refused, the hop's credential injected
//!    (never caller-chosen), and read the response under header, body and time caps;
//! 6. a redirect is followed only if the first destination allows it, and the next hop runs all of the above again
//!    (allow-list, DNS, address check, pinned connect); HTTPS → HTTP is refused; caller `Authorization` and
//!    `Cookie` headers are dropped when the origin changes.
//!
//! Admission: per-principal token bucket and in-flight cap, a world-wide in-flight cap and a response-byte budget,
//! all failing at once (nothing queues without bound). Delivery is at-most-once (contracts §5.2): the only retry
//! is one reconnect for calls marked idempotent that carry an `Idempotency-Key`, and only when no connection
//! could be opened.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use vn_bus::msg::Actor;
use vn_types::{EntityId, FencedLease, SpaceRef};

use crate::addr::{AddrClass, Approval};
use crate::credential::{CredentialStore, base64};
use crate::net::{BoxFuture, Connector, Resolver, SystemResolver, TcpConnector};
use crate::policy::{
    Destination, EgressPolicy, MAX_REQUEST_BODY, MAX_TIMEOUT, Principal, PrincipalPolicy, RawGrant,
};
use crate::security;
use crate::url::{self, Host, Scheme, Target, UrlError};

/// Broker-wide limits `[INVENTED]` defaults.
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    /// Requests in flight across all principals.
    pub global_in_flight: usize,
    /// Response bytes all in-flight requests may reserve together (each reserves its destination's cap).
    pub response_budget_bytes: usize,
    /// TCP connect timeout per address.
    pub connect_timeout: Duration,
    /// DNS timeout per hop.
    pub dns_timeout: Duration,
    /// TLS handshake timeout.
    pub tls_timeout: Duration,
    /// Addresses tried per hop.
    pub max_connect_attempts: usize,
    /// Caller headers per request.
    pub max_request_headers: usize,
    /// Caller header bytes per request (names plus values).
    pub max_request_header_bytes: usize,
    /// hyper's read buffer, which caps the response head (≥ 8 KiB, hyper's minimum).
    pub max_response_head_bytes: usize,
    /// Largest `VN-Receipt` payload.
    pub max_receipt_bytes: usize,
    /// Trust roots for HTTPS; `None` = the Mozilla set from `webpki-roots`.
    pub roots: Option<rustls::RootCertStore>,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            global_in_flight: 256,
            response_budget_bytes: 64 << 20,
            connect_timeout: Duration::from_secs(5),
            dns_timeout: Duration::from_secs(3),
            tls_timeout: Duration::from_secs(5),
            max_connect_attempts: 3,
            max_request_headers: 64,
            max_request_header_bytes: 16 << 10,
            max_response_head_bytes: 64 << 10,
            max_receipt_bytes: 2048,
            roots: None,
        }
    }
}

/// The bound caller: the principal the bus verified against assignment (TD5), the acting player or entity and the
/// actor's Space (both from the sender's caller context, bound to its assignment by the receiving bus).
///
/// A fenced call (P4) is admitted for an **entity** in a **Space**: the lease authority checks that the entity is a
/// member of the lease's holder component and that the Space is the lease's active Space. A caller without both is
/// refused by the admission (`vn_services::fence_host::admit_fenced` is the reference mapping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// Resource or plugin.
    pub principal: Principal,
    /// Acting player or entity (needed for fenced calls, P4).
    pub actor: Option<Actor>,
    /// The acting entity's Space (needed for fenced calls, P4).
    pub space: Option<SpaceRef>,
}

impl Caller {
    /// A caller without an actor.
    pub fn new(principal: Principal) -> Self {
        Self {
            principal,
            actor: None,
            space: None,
        }
    }

    /// A caller acting through `entity` in `space` (fenced calls).
    pub fn acting(principal: Principal, entity: EntityId, space: SpaceRef) -> Self {
        Self {
            principal,
            actor: Some(Actor::Entity(entity)),
            space: Some(space),
        }
    }
}

/// An HTTP request from a resource or plugin.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// Method (CONNECT, TRACE and extension methods are refused).
    pub method: Method,
    /// Absolute URL.
    pub url: String,
    /// Caller headers.
    pub headers: Vec<(String, Vec<u8>)>,
    /// Body (≤ [`MAX_REQUEST_BODY`]).
    pub body: Bytes,
    /// Caller deadline (clamped to the destination's and to [`MAX_TIMEOUT`]).
    pub timeout: Option<Duration>,
    /// Marked idempotent in the IDL (P3); enables the single reconnect retry when a key is present.
    pub idempotent: bool,
    /// `Idempotency-Key` (P3).
    pub idempotency_key: Option<String>,
    /// `fence: lease` (P4); admitted by `egress` as the receiving host before any byte is sent.
    pub fence: Option<FencedLease>,
    /// A gateway receipt to forward as `VN-Receipt` (P6), verified by the owner backend.
    pub receipt: Option<Bytes>,
}

impl HttpRequest {
    /// A bodiless GET.
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: Method::GET,
            url: url.into(),
            headers: Vec::new(),
            body: Bytes::new(),
            timeout: None,
            idempotent: false,
            idempotency_key: None,
            fence: None,
            receipt: None,
        }
    }

    /// Builds a request from standard method string (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`),
    /// headers, and owned body bytes. Refuses unsupported methods with [`EgressError::BadMethod`].
    pub fn from_parts(
        method: &str,
        url: impl Into<String>,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
    ) -> Result<Self, EgressError> {
        let m = match method {
            "GET" => Method::GET,
            "HEAD" => Method::HEAD,
            "POST" => Method::POST,
            "PUT" => Method::PUT,
            "PATCH" => Method::PATCH,
            "DELETE" => Method::DELETE,
            _ => return Err(EgressError::BadMethod),
        };
        Ok(Self {
            method: m,
            url: url.into(),
            headers,
            body: Bytes::from(body),
            timeout: None,
            idempotent: false,
            idempotency_key: None,
            fence: None,
            receipt: None,
        })
    }

    /// Attaches an optional gateway receipt payload (`VN-Receipt`; P6).
    pub fn set_receipt(&mut self, receipt: Option<Vec<u8>>) {
        self.receipt = receipt.map(Bytes::from);
    }
}

/// A response returned to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// End-to-end headers (hop-by-hop ones removed).
    pub headers: Vec<(String, Vec<u8>)>,
    /// Body (≤ the destination's cap).
    pub body: Bytes,
    /// The URL of the hop that produced this response.
    pub url: String,
    /// Redirect hops followed.
    pub redirects: u8,
}

/// The lease authority's admission check for fenced calls (P4; requested by the receiving host).
pub trait FenceAdmission: Send + Sync + 'static {
    /// Admits `lease` for `caller`, or refuses it.
    fn admit<'a>(&'a self, caller: &'a Caller, lease: &'a FencedLease) -> BoxFuture<'a, bool>;
}

/// Refuses every fenced call: the default of [`EgressBroker::new`]. The embedder passes an admission backed by the
/// lease authority to [`EgressBroker::with_seams`] (`vn_services::fence_host::admit_fenced` for the caller's acting
/// entity and Space).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoLeaseAuthority;

impl FenceAdmission for NoLeaseAuthority {
    fn admit<'a>(&'a self, _caller: &'a Caller, _lease: &'a FencedLease) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
}

/// Why a request was refused or failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EgressError {
    /// The principal has no egress policy.
    #[error("no http capability")]
    NoCapability,
    /// The origin is not allow-listed for the principal.
    #[error("destination {origin} is not allow-listed")]
    NotAllowed {
        /// The refused origin.
        origin: String,
    },
    /// The URL failed strict parsing.
    #[error("bad URL: {0}")]
    Url(#[from] UrlError),
    /// Plain HTTP without the world switch, or an HTTPS → HTTP redirect.
    #[error("plain http refused")]
    PlainHttp,
    /// A resolved or literal address is in a refused class.
    #[error("address {ip} refused ({class})")]
    DeniedAddress {
        /// The address.
        ip: IpAddr,
        /// Its class.
        class: AddrClass,
    },
    /// DNS failed or returned nothing.
    #[error("dns: {0}")]
    Dns(String),
    /// No checked address accepted a connection.
    #[error("connect: {0}")]
    Connect(String),
    /// TLS failed (handshake, certificate, name).
    #[error("tls: {0}")]
    Tls(String),
    /// The call deadline passed.
    #[error("deadline exceeded")]
    Timeout,
    /// The request body is above [`MAX_REQUEST_BODY`].
    #[error("request body too large")]
    RequestTooLarge,
    /// The response body exceeded the destination's cap.
    #[error("response body too large")]
    ResponseTooLarge,
    /// A caller header is malformed or the headers exceed their caps.
    #[error("bad request header: {0}")]
    BadHeader(&'static str),
    /// A caller header is reserved for the framework or the injected credential.
    #[error("header {0} is reserved")]
    ReservedHeader(String),
    /// The method is not allowed.
    #[error("method not allowed")]
    BadMethod,
    /// More redirects than the destination allows.
    #[error("too many redirects")]
    TooManyRedirects,
    /// A redirect `Location` was missing or malformed.
    #[error("bad redirect: {0}")]
    BadRedirect(&'static str),
    /// The principal exceeded its rate; retry after the given time.
    #[error("rate limited; retry after {retry_after_ms} ms")]
    RateLimited {
        /// Milliseconds until a token is available.
        retry_after_ms: u64,
    },
    /// An in-flight cap or the response budget is exhausted.
    #[error("egress busy")]
    Busy,
    /// The lease authority refused the fence (P4).
    #[error("stale lease")]
    StaleLease,
    /// Raw sockets are for plugins with a declared `host:port` grant only (TD3, F-6).
    #[error("raw connections are not permitted for this principal")]
    NotPermitted,
    /// The peer violated HTTP.
    #[error("http: {0}")]
    Protocol(String),
}

impl EgressError {
    /// True for refusals that are security events (`sbx.egress_refused`).
    pub fn is_security_event(&self) -> bool {
        matches!(
            self,
            Self::NotAllowed { .. }
                | Self::Url(_)
                | Self::PlainHttp
                | Self::DeniedAddress { .. }
                | Self::ReservedHeader(_)
                | Self::NotPermitted
                | Self::NoCapability
                | Self::BadRedirect(_)
        )
    }
    fn reason(&self) -> &'static str {
        match self {
            Self::NoCapability => "no_capability",
            Self::NotAllowed { .. } => "not_allow_listed",
            Self::Url(_) => "bad_url",
            Self::PlainHttp => "plain_http",
            Self::DeniedAddress { .. } => "denied_address",
            Self::ReservedHeader(_) => "reserved_header",
            Self::NotPermitted => "raw_socket",
            Self::BadRedirect(_) => "bad_redirect",
            _ => "other",
        }
    }
}

#[derive(Debug)]
struct Bucket {
    milli_tokens: u64,
    last: Instant,
}

/// Caller headers the framework owns (refused when a caller sets them).
const RESERVED: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "expect",
    "idempotency-key",
    "vn-receipt",
    "vn-fence",
];

/// Response headers never returned to callers (hop-by-hop).
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Headers dropped from caller headers when a redirect changes origin.
const CROSS_ORIGIN_STRIP: &[&str] = &["authorization", "cookie"];

struct InFlightGuard {
    broker: Arc<Shared>,
    principal: Principal,
    _global: OwnedSemaphorePermit,
    _bytes: OwnedSemaphorePermit,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut map = self
            .broker
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.principal) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.principal);
            }
        }
    }
}

struct Shared {
    in_flight: Mutex<HashMap<Principal, u32>>,
}

/// Aborts a spawned connection driver when the exchange ends.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The `egress` broker.
pub struct EgressBroker {
    config: BrokerConfig,
    policy: RwLock<Arc<EgressPolicy>>,
    credentials: RwLock<Arc<CredentialStore>>,
    resolver: Arc<dyn Resolver>,
    connector: Arc<dyn Connector>,
    fence: Arc<dyn FenceAdmission>,
    tls: tokio_rustls::TlsConnector,
    buckets: Mutex<HashMap<Principal, Bucket>>,
    shared: Arc<Shared>,
    global: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
}

impl fmt::Debug for EgressBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressBroker")
            .field("global_in_flight", &self.config.global_in_flight)
            .finish_non_exhaustive()
    }
}

/// The broker could not be built.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// rustls refused the configuration.
    #[error("tls config: {0}")]
    Tls(#[from] rustls::Error),
}

/// 1 KiB units for the response-byte budget semaphore.
fn kib(bytes: usize) -> u32 {
    u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX)
}

impl EgressBroker {
    /// A broker with the system resolver and plain TCP connector.
    pub fn new(
        config: BrokerConfig,
        policy: EgressPolicy,
        credentials: CredentialStore,
    ) -> Result<Self, BuildError> {
        Self::with_seams(
            config,
            policy,
            credentials,
            Arc::new(SystemResolver),
            Arc::new(TcpConnector),
            Arc::new(NoLeaseAuthority),
        )
    }

    /// A broker with explicit resolver, connector and lease-authority seams (tests, `vn-server` wiring).
    pub fn with_seams(
        config: BrokerConfig,
        policy: EgressPolicy,
        credentials: CredentialStore,
        resolver: Arc<dyn Resolver>,
        connector: Arc<dyn Connector>,
        fence: Arc<dyn FenceAdmission>,
    ) -> Result<Self, BuildError> {
        let roots = config
            .roots
            .clone()
            .unwrap_or_else(|| rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            });
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let budget = config.response_budget_bytes.div_ceil(1024);
        Ok(Self {
            global: Arc::new(Semaphore::new(config.global_in_flight)),
            bytes: Arc::new(Semaphore::new(budget.min(Semaphore::MAX_PERMITS))),
            config,
            policy: RwLock::new(Arc::new(policy)),
            credentials: RwLock::new(Arc::new(credentials)),
            resolver,
            connector,
            fence,
            tls: tokio_rustls::TlsConnector::from(Arc::new(tls)),
            buckets: Mutex::new(HashMap::new()),
            shared: Arc::new(Shared {
                in_flight: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Replaces the policy (config reload); in-flight calls keep the policy they started with.
    pub fn set_policy(&self, policy: EgressPolicy) {
        *self.policy.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(policy);
    }

    /// Replaces the credential store (secret rotation).
    pub fn set_credentials(&self, credentials: CredentialStore) {
        *self
            .credentials
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(credentials);
    }

    fn snapshot(&self) -> (Arc<EgressPolicy>, Arc<CredentialStore>) {
        (
            self.policy
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            self.credentials
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }

    fn refuse<T>(
        principal: &Principal,
        origin: &dyn fmt::Display,
        e: EgressError,
    ) -> Result<T, EgressError> {
        if e.is_security_event() {
            security::egress_refused(principal, e.reason(), origin);
        } else {
            tracing::debug!(principal = %principal, origin = %origin, error = %e, "egress call failed");
        }
        Err(e)
    }

    /// Takes one token from the principal's bucket.
    fn take_token(&self, principal: &Principal, p: &PrincipalPolicy) -> Result<(), EgressError> {
        let now = Instant::now();
        let cap = u64::from(p.burst).saturating_mul(1000);
        let rate = u64::from(p.rate_per_s); // milli-tokens per millisecond
        let mut map = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let b = map.entry(principal.clone()).or_insert(Bucket {
            milli_tokens: cap,
            last: now,
        });
        let elapsed =
            u64::try_from(now.saturating_duration_since(b.last).as_millis()).unwrap_or(u64::MAX);
        b.milli_tokens = b
            .milli_tokens
            .saturating_add(elapsed.saturating_mul(rate))
            .min(cap);
        b.last = now;
        if b.milli_tokens >= 1000 {
            b.milli_tokens = b.milli_tokens.saturating_sub(1000);
            Ok(())
        } else {
            let missing = 1000u64.saturating_sub(b.milli_tokens);
            Err(EgressError::RateLimited {
                retry_after_ms: missing.div_ceil(rate.max(1)),
            })
        }
    }

    fn admit(
        &self,
        principal: &Principal,
        p: &PrincipalPolicy,
        response_cap: usize,
    ) -> Result<InFlightGuard, EgressError> {
        self.take_token(principal, p)?;
        let global = self
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| EgressError::Busy)?;
        let bytes = self
            .bytes
            .clone()
            .try_acquire_many_owned(kib(response_cap).max(1))
            .map_err(|_| EgressError::Busy)?;
        let mut map = self
            .shared
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let n = map.entry(principal.clone()).or_insert(0);
        if *n >= p.max_in_flight {
            return Err(EgressError::Busy);
        }
        *n = n.saturating_add(1);
        drop(map);
        Ok(InFlightGuard {
            broker: self.shared.clone(),
            principal: principal.clone(),
            _global: global,
            _bytes: bytes,
        })
    }

    /// Performs one HTTP call for `caller` (P7).
    pub async fn fetch(
        &self,
        caller: &Caller,
        req: HttpRequest,
    ) -> Result<HttpResponse, EgressError> {
        let principal = &caller.principal;
        let (policy, creds) = self.snapshot();
        let first = match url::parse(&req.url) {
            Ok(t) => t,
            Err(e) => return Self::refuse(principal, &"<unparsed>", e.into()),
        };
        let Some(pp) = policy.get(principal) else {
            return Self::refuse(principal, &first.origin, EgressError::NoCapability);
        };
        let Some(dest) = pp.destination(&first.origin).cloned() else {
            let origin = first.origin.to_string();
            return Self::refuse(principal, &first.origin, EgressError::NotAllowed { origin });
        };
        if let Err(e) = self.validate(&req, &policy, &creds, principal, &first) {
            return Self::refuse(principal, &first.origin, e);
        }
        let _guard = self.admit(principal, pp, dest.max_response_bytes)?;
        if let Some(lease) = &req.fence
            && (!fence_matches(principal, lease) || !self.fence.admit(caller, lease).await)
        {
            return Self::refuse(principal, &first.origin, EgressError::StaleLease);
        }
        let budget = req
            .timeout
            .unwrap_or(dest.timeout)
            .min(dest.timeout)
            .min(MAX_TIMEOUT);
        let deadline = Instant::now()
            .checked_add(budget)
            .unwrap_or_else(Instant::now);
        match tokio::time::timeout_at(
            deadline,
            self.run(caller, &policy, &creds, pp, &dest, first.clone(), req),
        )
        .await
        {
            Ok(Ok(r)) => Ok(r),
            Ok(Err((origin, e))) => Self::refuse(principal, &origin, e),
            Err(_) => Self::refuse(principal, &first.origin, EgressError::Timeout),
        }
    }

    fn validate(
        &self,
        req: &HttpRequest,
        policy: &EgressPolicy,
        creds: &CredentialStore,
        principal: &Principal,
        first: &Target,
    ) -> Result<(), EgressError> {
        if !matches!(
            req.method,
            Method::GET
                | Method::HEAD
                | Method::POST
                | Method::PUT
                | Method::PATCH
                | Method::DELETE
                | Method::OPTIONS
        ) {
            return Err(EgressError::BadMethod);
        }
        if req.body.len() > MAX_REQUEST_BODY {
            return Err(EgressError::RequestTooLarge);
        }
        if first.origin.scheme == Scheme::Http && !policy.allow_plain_http {
            return Err(EgressError::PlainHttp);
        }
        if req.headers.len() > self.config.max_request_headers {
            return Err(EgressError::BadHeader("too many headers"));
        }
        let total = req.headers.iter().fold(0usize, |acc, (n, v)| {
            acc.saturating_add(n.len()).saturating_add(v.len())
        });
        if total > self.config.max_request_header_bytes {
            return Err(EgressError::BadHeader("headers too large"));
        }
        let cred_header = creds.get(principal, &first.origin).map(|c| c.header_name());
        for (name, value) in &req.headers {
            let n = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| EgressError::BadHeader("name"))?;
            if RESERVED.contains(&n.as_str())
                || n.as_str().starts_with("proxy-")
                || cred_header.as_ref() == Some(&n)
            {
                return Err(EgressError::ReservedHeader(n.as_str().to_owned()));
            }
            HeaderValue::from_bytes(value).map_err(|_| EgressError::BadHeader("value"))?;
        }
        if let Some(k) = &req.idempotency_key
            && (k.is_empty() || k.len() > 255 || !k.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(EgressError::BadHeader("idempotency key"));
        }
        if req
            .receipt
            .as_ref()
            .is_some_and(|r| r.len() > self.config.max_receipt_bytes)
        {
            return Err(EgressError::BadHeader("receipt too large"));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run(
        &self,
        caller: &Caller,
        policy: &EgressPolicy,
        creds: &CredentialStore,
        pp: &PrincipalPolicy,
        first_dest: &Destination,
        first: Target,
        req: HttpRequest,
    ) -> Result<HttpResponse, (String, EgressError)> {
        let principal = &caller.principal;
        let mut target = first;
        let mut method = req.method.clone();
        let mut body = req.body.clone();
        let mut headers = req.headers.clone();
        let mut hops: u8 = 0;
        loop {
            let origin_str = target.origin.to_string();
            let fail = |e: EgressError| (origin_str.clone(), e);
            let dest = pp.destination(&target.origin).ok_or_else(|| {
                fail(EgressError::NotAllowed {
                    origin: origin_str.clone(),
                })
            })?;
            if target.origin.scheme == Scheme::Http && !policy.allow_plain_http {
                return Err(fail(EgressError::PlainHttp));
            }
            let approval = if principal.is_plugin() {
                dest.approval
            } else {
                Approval::default()
            };
            let addrs = self
                .resolve_checked(policy, &target.origin.host, target.origin.port, approval)
                .await
                .map_err(fail)?;
            let request = self
                .build_request(
                    caller,
                    creds,
                    &target,
                    &method,
                    &headers,
                    body.clone(),
                    &req,
                )
                .map_err(fail)?;
            let retry = req.idempotent && req.idempotency_key.is_some();
            let (status, resp_headers, resp_body) = self
                .exchange(&target, &addrs, request, dest.max_response_bytes, retry)
                .await
                .map_err(fail)?;
            let is_redirect = matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308);
            if !is_redirect || first_dest.max_redirects == 0 {
                return Ok(HttpResponse {
                    status: status.as_u16(),
                    headers: filter_response_headers(&resp_headers),
                    body: resp_body,
                    url: target.to_string(),
                    redirects: hops,
                });
            }
            if hops >= first_dest.max_redirects {
                return Err(fail(EgressError::TooManyRedirects));
            }
            let location = resp_headers
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| fail(EgressError::BadRedirect("missing or non-ASCII Location")))?;
            let next = url::resolve_location(&target, location)
                .map_err(|_| fail(EgressError::BadRedirect("Location fails strict parsing")))?;
            if target.origin.scheme == Scheme::Https && next.origin.scheme == Scheme::Http {
                return Err(fail(EgressError::PlainHttp));
            }
            match status.as_u16() {
                303 => {
                    if method != Method::HEAD {
                        method = Method::GET;
                    }
                    body = Bytes::new();
                }
                301 | 302 if method == Method::POST => {
                    method = Method::GET;
                    body = Bytes::new();
                }
                _ => {}
            }
            if next.origin != target.origin {
                headers.retain(|(n, _)| {
                    !CROSS_ORIGIN_STRIP.contains(&n.to_ascii_lowercase().as_str())
                });
            }
            hops = hops.saturating_add(1);
            tracing::debug!(principal = %principal, from = %target.origin, to = %next.origin, hops, "following redirect");
            target = next;
        }
    }

    /// Resolves (or takes the literal) and checks every address.
    async fn resolve_checked(
        &self,
        policy: &EgressPolicy,
        host: &Host,
        port: u16,
        approval: Approval,
    ) -> Result<Vec<IpAddr>, EgressError> {
        let answer = match host {
            Host::V4(_) | Host::V6(_) => host.ip().into_iter().collect::<Vec<_>>(),
            Host::Name(name) => {
                match tokio::time::timeout(
                    self.config.dns_timeout,
                    self.resolver.resolve(name, port),
                )
                .await
                {
                    Err(_) => return Err(EgressError::Dns("timeout".into())),
                    Ok(Err(e)) => return Err(EgressError::Dns(e.kind().to_string())),
                    Ok(Ok(a)) => a,
                }
            }
        };
        if answer.is_empty() {
            return Err(EgressError::Dns("empty answer".into()));
        }
        if answer.len() > crate::net::MAX_ANSWER {
            return Err(EgressError::Dns("answer too large".into()));
        }
        policy
            .address_rule
            .check_answer(&answer, approval)
            .map_err(|(ip, class)| EgressError::DeniedAddress { ip, class })
    }

    /// Connects to the first checked address that accepts.
    async fn connect_checked(&self, addrs: &[IpAddr], port: u16) -> Result<TcpStream, EgressError> {
        let mut last = String::from("no address");
        for ip in addrs.iter().take(self.config.max_connect_attempts.max(1)) {
            let sa = SocketAddr::new(*ip, port);
            match tokio::time::timeout(self.config.connect_timeout, self.connector.connect(sa))
                .await
            {
                Ok(Ok(s)) => return Ok(s),
                Ok(Err(e)) => last = e.kind().to_string(),
                Err(_) => last = "connect timeout".into(),
            }
        }
        Err(EgressError::Connect(last))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_request(
        &self,
        caller: &Caller,
        creds: &CredentialStore,
        target: &Target,
        method: &Method,
        headers: &[(String, Vec<u8>)],
        body: Bytes,
        req: &HttpRequest,
    ) -> Result<Request<Full<Bytes>>, EgressError> {
        let mut b = Request::builder()
            .method(method.clone())
            .uri(target.path_and_query.as_str());
        let map = b.headers_mut().ok_or(EgressError::BadHeader("builder"))?;
        let host = HeaderValue::from_str(&target.origin.host_header())
            .map_err(|_| EgressError::BadHeader("host"))?;
        map.insert(header::HOST, host);
        for (n, v) in headers {
            let n =
                HeaderName::from_bytes(n.as_bytes()).map_err(|_| EgressError::BadHeader("name"))?;
            let v = HeaderValue::from_bytes(v).map_err(|_| EgressError::BadHeader("value"))?;
            map.append(n, v);
        }
        if let Some(c) = creds.get(&caller.principal, &target.origin) {
            let v = c
                .header_value()
                .ok_or(EgressError::BadHeader("credential"))?;
            map.insert(c.header_name(), v);
        }
        if let Some(k) = &req.idempotency_key {
            let v =
                HeaderValue::from_str(k).map_err(|_| EgressError::BadHeader("idempotency key"))?;
            map.insert(HeaderName::from_static("idempotency-key"), v);
        }
        if let Some(lease) = &req.fence {
            let v = HeaderValue::from_str(&fence_header(lease))
                .map_err(|_| EgressError::BadHeader("fence"))?;
            map.insert(HeaderName::from_static("vn-fence"), v);
        }
        if let Some(r) = &req.receipt {
            let v = HeaderValue::from_str(&base64(r, true))
                .map_err(|_| EgressError::BadHeader("receipt"))?;
            map.insert(HeaderName::from_static("vn-receipt"), v);
        }
        b.body(Full::new(body))
            .map_err(|_| EgressError::BadHeader("request"))
    }

    async fn exchange(
        &self,
        target: &Target,
        addrs: &[IpAddr],
        request: Request<Full<Bytes>>,
        cap: usize,
        retry: bool,
    ) -> Result<(StatusCode, HeaderMap, Bytes), EgressError> {
        // The only retry (contracts §5.2): no connection could be opened, so no byte of the request was sent.
        let stream = match self.connect_checked(addrs, target.origin.port).await {
            Ok(s) => s,
            Err(EgressError::Connect(_)) if retry => {
                tracing::debug!(origin = %target.origin, "retrying idempotent call once");
                self.connect_checked(addrs, target.origin.port).await?
            }
            Err(e) => return Err(e),
        };
        match target.origin.scheme {
            Scheme::Http => self.send(stream, request, cap).await,
            Scheme::Https => {
                let name = match &target.origin.host {
                    Host::Name(n) => ServerName::try_from(n.clone())
                        .map_err(|_| EgressError::Tls("server name".into()))?,
                    Host::V4(a) => ServerName::IpAddress(IpAddr::V4(*a).into()),
                    Host::V6(a) => ServerName::IpAddress(IpAddr::V6(*a).into()),
                };
                let tls =
                    tokio::time::timeout(self.config.tls_timeout, self.tls.connect(name, stream))
                        .await
                        .map_err(|_| EgressError::Tls("handshake timeout".into()))?
                        .map_err(|e| EgressError::Tls(e.to_string()))?;
                self.send(tls, request, cap).await
            }
        }
    }

    async fn send<S>(
        &self,
        io: S,
        request: Request<Full<Bytes>>,
        cap: usize,
    ) -> Result<(StatusCode, HeaderMap, Bytes), EgressError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(self.config.max_response_head_bytes.max(8192))
            .handshake::<_, Full<Bytes>>(TokioIo::new(io))
            .await
            .map_err(|e| EgressError::Protocol(e.to_string()))?;
        let _driver = AbortOnDrop(tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!(error = %e, "egress connection ended with an error");
            }
        }));
        let resp = sender
            .send_request(request)
            .await
            .map_err(|e| EgressError::Protocol(e.to_string()))?;
        let (parts, body) = resp.into_parts();
        if let Some(len) = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            && len > u64::try_from(cap).unwrap_or(u64::MAX)
        {
            return Err(EgressError::ResponseTooLarge);
        }
        let collected = Limited::new(body, cap).collect().await.map_err(|e| {
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                EgressError::ResponseTooLarge
            } else {
                EgressError::Protocol(e.to_string())
            }
        })?;
        Ok((parts.status, parts.headers, collected.to_bytes()))
    }

    /// Opens a checked TCP connection for a plugin's declared `host:port` grant (ADR-0008 §D8 (a), F-6). Resources
    /// never get a descriptor (TD3): their only path is [`EgressBroker::fetch`].
    pub async fn connect_raw(
        &self,
        caller: &Caller,
        host_port: &str,
    ) -> Result<TcpStream, EgressError> {
        let principal = &caller.principal;
        if !principal.is_plugin() {
            return Self::refuse(
                principal,
                &host_port.chars().take(80).collect::<String>(),
                EgressError::NotPermitted,
            );
        }
        let (policy, _) = self.snapshot();
        let parsed = match RawGrant::parse(host_port, Approval::default()) {
            Ok(g) => g,
            Err(_) => {
                return Self::refuse(principal, &"<unparsed>", EgressError::Url(UrlError::Host));
            }
        };
        let shown = format!("{}:{}", parsed.host, parsed.port);
        let Some(pp) = policy.get(principal) else {
            return Self::refuse(principal, &shown, EgressError::NoCapability);
        };
        let Some(grant) = pp.raw_grant(&parsed.host, parsed.port) else {
            return Self::refuse(
                principal,
                &shown,
                EgressError::NotAllowed {
                    origin: shown.clone(),
                },
            );
        };
        let _guard = self.admit(principal, pp, 0)?;
        let work = async {
            let addrs = self
                .resolve_checked(&policy, &grant.host, grant.port, grant.approval)
                .await?;
            self.connect_checked(&addrs, grant.port).await
        };
        match tokio::time::timeout(MAX_TIMEOUT, work).await {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(e)) => Self::refuse(principal, &shown, e),
            Err(_) => Self::refuse(principal, &shown, EgressError::Timeout),
        }
    }
}

/// A fence names the resource whose lease it is; only that resource may present it (lease keys are scoped to one
/// resource, contracts §2.5).
fn fence_matches(principal: &Principal, lease: &FencedLease) -> bool {
    matches!(principal, Principal::Resource(r) if *r == lease.resource)
}

/// `VN-Fence` header value `[INVENTED]`: `<resource>/<percent-encoded key>;epoch=<n>`.
pub fn fence_header(lease: &FencedLease) -> String {
    let mut key = String::with_capacity(lease.key.as_str().len());
    for b in lease.key.as_str().bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            key.push(char::from(b));
        } else {
            key.push_str(&format!("%{b:02X}"));
        }
    }
    format!("{}/{key};epoch={}", lease.resource, lease.epoch.get())
}

fn filter_response_headers(h: &HeaderMap) -> Vec<(String, Vec<u8>)> {
    h.iter()
        .filter(|(n, _)| !HOP_BY_HOP.contains(&n.as_str()))
        .map(|(n, v)| (n.as_str().to_owned(), v.as_bytes().to_vec()))
        .collect()
}
