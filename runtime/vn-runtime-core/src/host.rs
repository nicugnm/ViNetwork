// SPDX-License-Identifier: MIT OR Apache-2.0
//! What the embedding provides to the runtime: the caller context, the host set, clocks, completions and the
//! entity directory (contracts §5.3 P3-P9, ADR-0004 §d.2, ADR-0006 §5).
//!
//! The primitives' host traits are **generated** from `sdk/api` (`vn_api::<pkg>::<iface>::Host<CallerContext>`, one
//! trait per interface, implemented by the server and the client core); [`Hosts::api`] holds them. The generated
//! binding decodes and validates every request *before* it reaches a host, the runtime's guards ([`crate::guard`])
//! check namespaces, destinations and per-method grants, and the runtime attaches the [`CallerContext`]; the host then
//! applies its own authority checks. Hosts never trust the runtime's word for anything a receiver must bind (TD5):
//! the receiving host (`store` for KV, the plugin host or service runtime for calls, `egress` for HTTP) requests
//! fenced-lease admission for the TD5-bound actor (P4), and receipts are verified outside the script domain (P6).
//!
//! Async functions return a `HostFuture` ([`crate::calls`]; [`crate::calls::oneshot`] bridges callback-style hosts),
//! completed from any thread. Executors hold no secrets and create no sockets (TD3): these traits are the only way
//! out.

use core::fmt;
use core::time::Duration;
use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use vn_types::{EntityId, FencedLease, NodeId, PlayerId, ResourceId, SessionId, SpaceRef};

use crate::capability::EffectiveCaps;
use crate::error::{ErrorKind, VnError};
use crate::idem::{CallId, IdemKey};
use crate::idl::ApiHosts;
use crate::limits::{HTTP_BODY_MAX_BYTES, HTTP_MAX_HEADERS, HTTP_URL_MAX_BYTES};
use crate::scheduler::PendingId;
use crate::side::Side;
use crate::value::Value;

// ------------------------------------------------------------------------------------------------------------------
// Caller context (P6)
// ------------------------------------------------------------------------------------------------------------------

/// A trace id carried across handoffs, Space changes and retries (`vn trace entity <id>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceId(pub u128);

/// An opaque gateway receipt plus its attested event record (≤1024 B, ADR-0006 §3a).
#[derive(Clone, PartialEq, Eq)]
pub struct Receipt(Vec<u8>);

impl Receipt {
    /// Maximum size.
    pub const MAX_LEN: usize = 1024;
    /// Wraps receipt bytes.
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() <= Self::MAX_LEN).then_some(Self(bytes))
    }
    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Receipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Receipt({} bytes)", self.0.len())
    }
}

/// A receipt the host verified (P6): the verified player and event. Only receipt verifiers (the plugin host, the
/// service runtime, owner backends with the SDK verifier) construct one; scripts have no constructor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    /// The verified player.
    pub player: PlayerId,
    /// The attested event type.
    pub event_type: String,
    /// The canonical encoding of the attested record.
    pub event: Vec<u8>,
}

/// The caller context the runtime asserts on every host call (P6 "asserted"). Fields are private: hosts read them,
/// only the runtime builds them, and no script API can set them.
#[derive(Debug, Clone, PartialEq)]
pub struct CallerContext {
    resource: ResourceId,
    side: Side,
    node: NodeId,
    player: Option<PlayerId>,
    entity: Option<EntityId>,
    space: Option<SpaceRef>,
    session: Option<SessionId>,
    call_id: CallId,
    trace: TraceId,
    idem: IdemKey,
    fence: Option<FencedLease>,
    receipt: Option<Receipt>,
    attested: Option<Attested>,
}

impl CallerContext {
    /// Builds a context for a call of `resource` on `side` at `node` (runtime-internal; hosts and tests use it too).
    pub fn new(
        resource: ResourceId,
        side: Side,
        node: NodeId,
        call_id: CallId,
        trace: TraceId,
    ) -> Self {
        Self {
            resource,
            side,
            node,
            player: None,
            entity: None,
            space: None,
            session: None,
            idem: IdemKey::from_call(call_id),
            call_id,
            trace,
            fence: None,
            receipt: None,
            attested: None,
        }
    }
    /// The acting player (the root of the causal chain).
    pub fn with_player(mut self, p: Option<PlayerId>, session: Option<SessionId>) -> Self {
        self.player = p;
        self.session = session;
        self
    }
    /// The acting entity and its Space.
    pub fn with_entity(mut self, e: Option<EntityId>, space: Option<SpaceRef>) -> Self {
        self.entity = e;
        self.space = space;
        self
    }
    /// An explicit idempotency key (default: the CallId).
    pub fn with_idem(mut self, idem: IdemKey) -> Self {
        self.idem = idem;
        self
    }
    /// A fence (P4).
    pub fn with_fence(mut self, f: Option<FencedLease>) -> Self {
        self.fence = f;
        self
    }
    /// The inbound receipt, forwarded on nested calls (P6).
    pub fn with_receipt(mut self, r: Option<Receipt>) -> Self {
        self.receipt = r;
        self
    }
    /// The host-verified attestation.
    pub fn with_attested(mut self, a: Option<Attested>) -> Self {
        self.attested = a;
        self
    }
    /// Calling resource.
    pub fn resource(&self) -> &ResourceId {
        &self.resource
    }
    /// Calling side.
    pub fn side(&self) -> Side {
        self.side
    }
    /// Calling node.
    pub fn node(&self) -> NodeId {
        self.node
    }
    /// Acting player.
    pub fn player(&self) -> Option<PlayerId> {
        self.player
    }
    /// Acting entity.
    pub fn entity(&self) -> Option<EntityId> {
        self.entity
    }
    /// The acting entity's Space.
    pub fn space(&self) -> Option<SpaceRef> {
        self.space
    }
    /// The triggering session (attribution, §5.14 Q1).
    pub fn session(&self) -> Option<SessionId> {
        self.session
    }
    /// CallId (stable across retries).
    pub fn call_id(&self) -> CallId {
        self.call_id
    }
    /// Trace.
    pub fn trace(&self) -> TraceId {
        self.trace
    }
    /// Idempotency key.
    pub fn idem(&self) -> &IdemKey {
        &self.idem
    }
    /// Fence.
    pub fn fence(&self) -> Option<&FencedLease> {
        self.fence.as_ref()
    }
    /// Receipt.
    pub fn receipt(&self) -> Option<&Receipt> {
        self.receipt.as_ref()
    }
    /// Attestation.
    pub fn attested(&self) -> Option<&Attested> {
        self.attested.as_ref()
    }
}

// ------------------------------------------------------------------------------------------------------------------
// Completions
// ------------------------------------------------------------------------------------------------------------------

/// Where hosts deliver results. Thread-safe so hosts may complete from I/O threads.
pub trait CompletionSink: Send + Sync {
    /// Delivers one result.
    fn push(&self, pending: PendingId, result: Result<Value, VnError>);
}

/// One delivered host result.
pub type Completion = (PendingId, Result<Value, VnError>);

/// The executor's completion queue.
#[derive(Debug, Clone, Default)]
pub struct CompletionQueue {
    inner: Arc<Mutex<VecDeque<Completion>>>,
}

impl CompletionQueue {
    /// An empty queue.
    pub fn new() -> Self {
        Self::default()
    }
    /// Takes everything delivered so far, in arrival order.
    pub fn drain(&self) -> Vec<Completion> {
        let mut q = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.drain(..).collect()
    }
}

impl CompletionSink for CompletionQueue {
    fn push(&self, pending: PendingId, result: Result<Value, VnError>) {
        let mut q = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.push_back((pending, result));
    }
}

/// Completes one pending call exactly once (dropping it without completing leaves the caller to its deadline).
pub struct Completer {
    pending: PendingId,
    sink: Arc<dyn CompletionSink>,
}

impl fmt::Debug for Completer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Completer({:?})", self.pending)
    }
}

impl Completer {
    /// A completer for `pending`.
    pub fn new(pending: PendingId, sink: Arc<dyn CompletionSink>) -> Self {
        Self { pending, sink }
    }
    /// The call.
    pub fn pending(&self) -> PendingId {
        self.pending
    }
    /// Delivers the result.
    pub fn complete(self, result: Result<Value, VnError>) {
        self.sink.push(self.pending, result);
    }
}

/// Allocates [`PendingId`]s for one executor.
#[derive(Debug, Clone, Default)]
pub struct PendingIds(Rc<Cell<u64>>);

impl PendingIds {
    /// A fresh allocator.
    pub fn new() -> Self {
        Self::default()
    }
    /// The next id.
    pub fn next(&self) -> PendingId {
        let n = self.0.get().wrapping_add(1);
        self.0.set(n);
        PendingId(n)
    }
}

// ------------------------------------------------------------------------------------------------------------------
// Clock
// ------------------------------------------------------------------------------------------------------------------

/// Executor time: a monotonic clock for budgets and timers, the tick number, and the wall clock (SR9:
/// `vn.time.now()` is tick time, `vn.time.wall()` the wall clock).
pub trait Clock {
    /// Monotonic time since an arbitrary origin.
    fn mono(&self) -> Duration;
    /// Wall clock, Unix milliseconds.
    fn wall_ms(&self) -> u64;
    /// The current tick.
    fn tick(&self) -> u64;
}

/// The real clock.
#[derive(Debug)]
pub struct SystemClock {
    origin: std::time::Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self {
            origin: std::time::Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn mono(&self) -> Duration {
        self.origin.elapsed()
    }
    fn wall_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
    fn tick(&self) -> u64 {
        // 30 Hz ticks since the origin (the server supplies the world tick in production).
        u64::try_from(self.mono().as_millis().saturating_mul(30) / 1000).unwrap_or(u64::MAX)
    }
}

/// A virtual clock (ADR-0004 §j test mode): time moves only when told.
#[derive(Debug, Default)]
pub struct ManualClock {
    mono: Cell<Duration>,
    wall_ms: Cell<u64>,
}

impl ManualClock {
    /// A clock at zero with a fixed wall origin.
    pub fn new(wall_origin_ms: u64) -> Self {
        Self {
            mono: Cell::new(Duration::ZERO),
            wall_ms: Cell::new(wall_origin_ms),
        }
    }
    /// Moves time forward.
    pub fn advance(&self, d: Duration) {
        self.mono.set(self.mono.get().saturating_add(d));
        let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        self.wall_ms.set(self.wall_ms.get().saturating_add(ms));
    }
}

impl Clock for ManualClock {
    fn mono(&self) -> Duration {
        self.mono.get()
    }
    fn wall_ms(&self) -> u64 {
        self.wall_ms.get()
    }
    fn tick(&self) -> u64 {
        u64::try_from(self.mono.get().as_millis().saturating_mul(30) / 1000).unwrap_or(u64::MAX)
    }
}

// ------------------------------------------------------------------------------------------------------------------
// P7 HTTP via egress
// ------------------------------------------------------------------------------------------------------------------

/// HTTP methods scripts may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// GET
    Get,
    /// HEAD
    Head,
    /// POST
    Post,
    /// PUT
    Put,
    /// PATCH
    Patch,
    /// DELETE
    Delete,
}

impl HttpMethod {
    /// Parses a method name.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "GET" => Some(HttpMethod::Get),
            "HEAD" => Some(HttpMethod::Head),
            "POST" => Some(HttpMethod::Post),
            "PUT" => Some(HttpMethod::Put),
            "PATCH" => Some(HttpMethod::Patch),
            "DELETE" => Some(HttpMethod::Delete),
            _ => None,
        }
    }
}

/// A validated `http.fetch` request (P7). `egress` resolves the host, validates the address (private, loopback,
/// link-local, multicast, cluster and store ranges refused, incl. mapped IPv6 forms) and connects to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Method.
    pub method: HttpMethod,
    /// Host (an allow-listed destination).
    pub host: String,
    /// Port.
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
    /// Headers (validated names and values; hop-by-hop and framing headers refused).
    pub headers: Vec<(String, String)>,
    /// Body (≤1 MB).
    pub body: Vec<u8>,
    /// Marked idempotent: egress may retry with `Idempotency-Key: <idem>`; otherwise at-most-once.
    pub idempotent: bool,
}

const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "idempotency-key",
    "expect",
];

/// Validates an `https://` URL against the caller's destination allow-list: `(host, port, path)`.
///
/// Refusals are [`ErrorKind::Capability`] (destination not allowed) or [`ErrorKind::Denied`] (not https, userinfo);
/// malformed URLs are [`ErrorKind::Validation`].
pub fn parse_destination(
    caps: &EffectiveCaps,
    url: &str,
) -> Result<(String, u16, String), VnError> {
    if url.len() > HTTP_URL_MAX_BYTES {
        return Err(VnError::validation("url too long"));
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| VnError::denied("only https:// URLs are allowed"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..).unwrap_or("/")),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err(VnError::denied("userinfo in URLs is refused"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse::<u16>()
                .map_err(|_| VnError::validation("bad port"))?,
        ),
        None => (authority, 443),
    };
    if !caps.allows_http(host, port) {
        return Err(VnError::capability(format!(
            "http destination {host}:{port}"
        )));
    }
    if path
        .bytes()
        .any(|c| c.is_ascii_control() || c == b' ' || c == b'#')
    {
        return Err(VnError::validation("bad path"));
    }
    Ok((host.to_owned(), port, path.to_owned()))
}

/// Validates one request header: a token name, no hop-by-hop or framing header (egress sets those), a value
/// without CR, LF or NUL.
pub fn check_header(name: &str, value: &str) -> Result<(), VnError> {
    let lower = name.to_ascii_lowercase();
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return Err(VnError::validation("bad header name"));
    }
    if FORBIDDEN_HEADERS.contains(&lower.as_str()) {
        return Err(VnError::denied(format!("header {name} is set by egress")));
    }
    if value.len() > 4096 || value.bytes().any(|c| c == b'\r' || c == b'\n' || c == 0) {
        return Err(VnError::validation("bad header value"));
    }
    Ok(())
}

impl HttpRequest {
    /// Validates a request from script arguments against the caller's destination allow-list. Only `https://`.
    pub fn build(
        caps: &EffectiveCaps,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        idempotent: bool,
    ) -> Result<Self, VnError> {
        let method =
            HttpMethod::parse(method).ok_or_else(|| VnError::validation("unsupported method"))?;
        let (host, port, path) = parse_destination(caps, url)?;
        if headers.len() > HTTP_MAX_HEADERS {
            return Err(VnError::validation("too many headers"));
        }
        for (k, v) in &headers {
            check_header(k, v)?;
        }
        if body.len() > HTTP_BODY_MAX_BYTES {
            return Err(VnError::validation("body over 1 MB"));
        }
        Ok(Self {
            method,
            host,
            port,
            path,
            headers,
            body,
            idempotent,
        })
    }
}

// ------------------------------------------------------------------------------------------------------------------
// Natives, entities and the host set
// ------------------------------------------------------------------------------------------------------------------

/// Client natives (contracts §5.12, ADR-0006 §7): invoked by name at the adapter safe point. The VM only ever sees
/// natives that passed the client ceiling for its capabilities ([`crate::ceiling::NativeTable`]); the host gets the
/// declaration it resolved, never a raw hash from script code.
pub trait NativeHost {
    /// Invokes `native` with marshalled arguments (synchronous; the adapter runs on the game thread).
    fn invoke(
        &self,
        ctx: &CallerContext,
        native: &crate::ceiling::NativeDecl,
        args: &Value,
    ) -> Result<Value, VnError>;
}

/// Entities of this executor that carry a resource's components (for `entity.arrived{recovered|reload}`).
pub trait EntityDirectory {
    /// The entities, in ascending id order.
    fn entities_with_components_of(&self, resource: &ResourceId) -> Vec<EntityId>;
}

/// The P4 verdict on a recovered entity copy ([`LeaseRecheck`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecheckVerdict {
    /// No live fenced lease names the entity with another active Space: scripts may run on this copy.
    MayRun,
    /// A live lease names the entity with another active Space: this copy is stale and must not act.
    Stale,
    /// The authority could not answer for every lease (a failover in progress): the copy must not run scripts yet
    /// and is re-checked later (fail closed).
    Unavailable,
}

/// The entity-lease re-check of contracts §5.3 P4: "on `entity.arrived{reason: "recovered"}` the runtime re-checks an
/// entity lease before scripts run and despawns a stale copy". Implemented by the embedder over the lease authority
/// (`vn_services::fence_host::AuthorityRecheck`); used by [`crate::executor::Executor::arrive_recovered`].
pub trait LeaseRecheck {
    /// May the copy of `entity` restored into `space` run scripts?
    fn recheck(&self, entity: EntityId, space: SpaceRef) -> crate::idl::HostFuture<RecheckVerdict>;
}

/// An entity directory with no entities.
#[derive(Debug, Default)]
pub struct NoEntities;

impl EntityDirectory for NoEntities {
    fn entities_with_components_of(&self, _resource: &ResourceId) -> Vec<EntityId> {
        Vec::new()
    }
}

/// Told about script registrations the embedder must route to (state and cluster subscriptions, commands, area
/// sets, connection hooks, service entries ...). Optional: deliveries work without it (the executor matches
/// registrations itself), but upstream subscriptions need it.
pub trait RegistrationSink {
    /// A VM registered `reg` (decoded and validated by the generated binding) as subscription `id`.
    fn registered(&self, ctx: &CallerContext, id: u64, reg: &crate::idl::Registration);
    /// Subscription `id` of `resource` was cancelled (by the script, a VM restart, a reload or an unload).
    fn cancelled(&self, resource: &ResourceId, id: u64);
}

/// Every host an executor's VMs may use (the embedding's half of the binding).
///
/// - [`Hosts::api`]: one optional host per generated interface (`vn_api::<pkg>::<iface>::Host<CallerContext>`). For
///   each VM the executor keeps only interfaces its side imports, whose capability the resource holds (explicit
///   `@vn capability=` interfaces need a grant, ADR-0006 §1 profile) and whose `@unstable` feature its manifest
///   enables; KV, HTTP, plugins and net get a runtime guard in front ([`crate::guard`]). An interface without a
///   host is absent from the script module, so its API does not resolve. The runtime-internal interfaces
///   ([`crate::idl::RUNTIME_INTERFACES`]) are always the runtime's own.
/// - [`Hosts::natives`]: client natives under the ceiling (`require("@vn/natives")`, until the natives generator of
///   ADR-0006 §7 lands).
/// - [`Hosts::registrations`]: optional notification of script registrations.
#[derive(Clone, Default)]
pub struct Hosts {
    /// The generated interfaces the embedder implements.
    pub api: ApiHosts,
    /// Client natives (client executors only).
    pub natives: Option<Rc<dyn NativeHost>>,
    /// Registration notifications.
    pub registrations: Option<Rc<dyn RegistrationSink>>,
}

impl fmt::Debug for Hosts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hosts")
            .field("api", &self.api)
            .field("natives", &self.natives.is_some())
            .field("registrations", &self.registrations.is_some())
            .finish()
    }
}

/// Builds a "not available" error for a host that is not wired (e.g. KV disabled by the owner).
pub fn unavailable(what: &str) -> VnError {
    VnError::new(
        ErrorKind::Unavailable,
        format!("{what} is not available on this node"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Capability, HttpDestination};

    #[test]
    fn http_requests_are_allow_listed() {
        let caps = EffectiveCaps::from_caps(Side::Service, [Capability::Http])
            .with_http_destinations([HttpDestination::parse("api.example.com").unwrap()]);
        let ok = HttpRequest::build(
            &caps,
            "POST",
            "https://api.example.com/v1/x?y=1",
            vec![("X-Trace".into(), "1".into())],
            b"{}".to_vec(),
            true,
        )
        .unwrap();
        assert_eq!(
            (ok.host.as_str(), ok.port, ok.path.as_str()),
            ("api.example.com", 443, "/v1/x?y=1")
        );
        for (m, url) in [
            ("GET", "http://api.example.com/"),
            ("GET", "https://evil.example.com/"),
            ("GET", "https://api.example.com:8443/"),
            ("GET", "https://user@api.example.com/"),
            ("GET", "https://api.example.com.evil.example/"),
            ("CONNECT", "https://api.example.com/"),
            ("GET", "https://api.example.com/a b"),
        ] {
            assert!(
                HttpRequest::build(&caps, m, url, vec![], vec![], false).is_err(),
                "{m} {url}"
            );
        }
        for h in ["Host", "Idempotency-Key", "Transfer-Encoding", "bad header"] {
            assert!(
                HttpRequest::build(
                    &caps,
                    "GET",
                    "https://api.example.com/",
                    vec![(h.into(), "x".into())],
                    vec![],
                    false
                )
                .is_err(),
                "{h}"
            );
        }
        assert!(
            HttpRequest::build(
                &caps,
                "GET",
                "https://api.example.com/",
                vec![("X-A".into(), "a\r\nB: c".into())],
                vec![],
                false
            )
            .is_err()
        );
    }

    #[test]
    fn completions_flow_through_the_queue() {
        let q = CompletionQueue::new();
        let sink: Arc<dyn CompletionSink> = Arc::new(q.clone());
        let ids = PendingIds::new();
        let (a, b) = (ids.next(), ids.next());
        Completer::new(b, sink.clone()).complete(Ok(Value::Nil));
        Completer::new(a, sink).complete(Err(VnError::denied("no")));
        let got = q.drain();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, b, "arrival order");
        assert!(q.drain().is_empty());
    }
}
