// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-side interfaces for the primitives the server implements (contracts §5.3 P3-P9, ADR-0004 §d.2).
//!
//! The runtime validates every request *before* it reaches a host (sizes, grants, destination allow-lists, link caps)
//! and attaches the caller context; the host then applies its own authority checks. Hosts never trust the runtime's
//! word for anything a receiver must bind (TD5): the receiving host (`store` for KV, the plugin host or service runtime
//! for calls, `egress` for HTTP) requests fenced-lease admission for the TD5-bound actor (P4), and receipts are
//! verified outside the script domain (P6).
//!
//! Every async host call completes through a [`Completer`]: the host may complete immediately or later, from any
//! thread; the executor drains completions into the scheduler. Executors hold no secrets and create no sockets (TD3):
//! these traits are the only way out.

use core::fmt;
use core::time::Duration;
use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use vn_types::{
    EntityId, FencedLease, LeaseKey, NodeId, PlayerId, ResourceId, SessionId, SpaceRef,
};

use crate::capability::EffectiveCaps;
use crate::error::{ErrorKind, VnError};
use crate::idem::{CallId, IdemKey};
use crate::limits::{
    HTTP_BODY_MAX_BYTES, HTTP_MAX_HEADERS, HTTP_URL_MAX_BYTES, KV_KEY_MAX_BYTES, KV_LIST_MAX_LIMIT,
    KV_VALUE_MAX_BYTES, LEASE_MAX_TTL, LINK_MAX_MEMBERS, LINK_MAX_TTL,
};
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
// P9 KV
// ------------------------------------------------------------------------------------------------------------------

/// A validated KV key (≤256 B UTF-8, no control characters).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KvKey(String);

impl KvKey {
    /// Validates a key.
    pub fn new(k: &str) -> Result<Self, VnError> {
        if k.is_empty() || k.len() > KV_KEY_MAX_BYTES || k.chars().any(char::is_control) {
            return Err(VnError::validation(format!(
                "kv keys are 1..={KV_KEY_MAX_BYTES} bytes, no control characters"
            )));
        }
        Ok(Self(k.to_owned()))
    }
    /// The key.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Options of `kv.set`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KvSetOpts {
    /// Compare-and-set on this version.
    pub if_version: Option<u64>,
}

/// One KV operation (P9). The namespace is the calling resource's unless `owner` names another resource that
/// granted `kv:<owner>/<prefix>:r|rw`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvOp {
    /// `kv.get(k)` → `{ value, version }` or nil.
    Get {
        /// Namespace.
        owner: ResourceId,
        /// Key.
        key: KvKey,
    },
    /// `kv.set(k, v, opts)` → `{ version }`.
    Set {
        /// Namespace.
        owner: ResourceId,
        /// Key.
        key: KvKey,
        /// Value bytes (≤16 KB).
        value: Vec<u8>,
        /// Options.
        opts: KvSetOpts,
    },
    /// `kv.delete(k)`.
    Delete {
        /// Namespace.
        owner: ResourceId,
        /// Key.
        key: KvKey,
    },
    /// `kv.list(prefix, { cursor, limit })` → `{ keys, cursor? }`.
    List {
        /// Namespace.
        owner: ResourceId,
        /// Prefix.
        prefix: String,
        /// Resume after this key.
        cursor: Option<KvKey>,
        /// Page size (≤1000).
        limit: u32,
    },
}

impl KvOp {
    /// Validates an op against the caller's grants (own namespace needs `kv`; others need `kv:<owner>/...`).
    pub fn check(&self, caller: &ResourceId, caps: &EffectiveCaps) -> Result<(), VnError> {
        let (owner, key, write) = match self {
            KvOp::Get { owner, key } => (owner, key.as_str(), false),
            KvOp::Set {
                owner, key, value, ..
            } => {
                if value.len() > KV_VALUE_MAX_BYTES {
                    return Err(VnError::validation(format!(
                        "kv values are ≤{KV_VALUE_MAX_BYTES} bytes"
                    )));
                }
                (owner, key.as_str(), true)
            }
            KvOp::Delete { owner, key } => (owner, key.as_str(), true),
            KvOp::List {
                owner,
                prefix,
                limit,
                ..
            } => {
                if *limit == 0 || *limit > KV_LIST_MAX_LIMIT {
                    return Err(VnError::validation(format!(
                        "list limit is 1..={KV_LIST_MAX_LIMIT}"
                    )));
                }
                if prefix.len() > KV_KEY_MAX_BYTES {
                    return Err(VnError::validation("prefix too long"));
                }
                (owner, prefix.as_str(), false)
            }
        };
        let ok = if owner == caller {
            caps.has(&crate::capability::Capability::Kv)
        } else {
            caps.allows_foreign_kv(owner, key, write)
        };
        if ok {
            Ok(())
        } else {
            Err(VnError::capability(format!("kv on {owner}")))
        }
    }
}

/// P9 KV, implemented by `store` (vn-kv). Fenced writes (`ctx.fence()`) are admitted by the store at the lease
/// authority, atomically with the write; KV rejects stale epochs.
pub trait KvHost {
    /// Runs one op.
    fn kv(&self, ctx: &CallerContext, op: KvOp, done: Completer);
}

// ------------------------------------------------------------------------------------------------------------------
// P4 leases
// ------------------------------------------------------------------------------------------------------------------

/// The holder of a fenced lease: exactly one engagement component (P4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseHolder {
    /// A scene of the members present in the caller's Space.
    Scene(Vec<EntityId>),
    /// One entity with its attachment group.
    Entity(EntityId),
}

/// `leases.acquire` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcquireOpts {
    /// Holder.
    pub holder: LeaseHolder,
    /// TTL.
    pub ttl: Duration,
    /// Cooldown after release or expiry (world-scoped).
    pub cooldown: Option<Duration>,
}

impl AcquireOpts {
    /// Validates the options.
    pub fn check(&self) -> Result<(), VnError> {
        if self.ttl.is_zero() || self.ttl > LEASE_MAX_TTL {
            return Err(VnError::validation("ttlS out of range"));
        }
        if let LeaseHolder::Scene(m) = &self.holder
            && (m.is_empty() || m.len() > LINK_MAX_MEMBERS)
        {
            return Err(VnError::validation(format!(
                "a scene holder has 1..={LINK_MAX_MEMBERS} members"
            )));
        }
        Ok(())
    }
}

/// One lease operation (P4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseOp {
    /// `leases.acquire(key, opts)` → `Lease{key, epoch}` or `Denied{until}`.
    Acquire {
        /// Key under the resource prefix.
        key: LeaseKey,
        /// Options.
        opts: AcquireOpts,
    },
    /// `lease.renew()` (fenced).
    Renew(FencedLease),
    /// `lease.release()` (fenced).
    Release(FencedLease),
    /// `leases.view(key)`.
    View(LeaseKey),
}

/// P4, implemented by the lease authority client in the server (the cell manager is the single authority).
pub trait LeaseHost {
    /// Runs one op.
    fn lease(&self, ctx: &CallerContext, op: LeaseOp, done: Completer);
}

// ------------------------------------------------------------------------------------------------------------------
// P5 links and locks
// ------------------------------------------------------------------------------------------------------------------

/// A link kind (P5): `scene`, `party`, `interaction` or `custom:<k>`; `attach` and `combat` are framework-only.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkKind(String);

impl LinkKind {
    /// Validates a script-settable kind.
    pub fn new(s: &str) -> Result<Self, VnError> {
        let ok = matches!(s, "scene" | "party" | "interaction")
            || s.strip_prefix("custom:").is_some_and(|k| {
                !k.is_empty()
                    && k.len() <= 64
                    && k.bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            });
        if ok {
            Ok(Self(s.to_owned()))
        } else if matches!(s, "attach" | "combat") {
            Err(VnError::denied(format!("{s} links are framework-only")))
        } else {
            Err(VnError::validation(format!("unknown link kind {s:?}")))
        }
    }
    /// The kind.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One link or lock operation (P5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkOp {
    /// `links.set(kind, members, { ttlS })`.
    SetLink {
        /// Kind.
        kind: LinkKind,
        /// Members (≤64).
        members: Vec<EntityId>,
        /// TTL (≤2 h).
        ttl: Duration,
    },
    /// `locks.set(e, kind, { ttlS, pauseOffline, restoreOnReconnect })`.
    SetLock {
        /// Entity.
        entity: EntityId,
        /// Kind.
        kind: LinkKind,
        /// TTL.
        ttl: Duration,
        /// Pause while the player is offline.
        pause_offline: bool,
        /// Restore on reconnect.
        restore_on_reconnect: bool,
    },
}

impl LinkOp {
    /// Validates caps on members and TTLs.
    pub fn check(&self) -> Result<(), VnError> {
        match self {
            LinkOp::SetLink { members, ttl, .. } => {
                if members.len() < 2 || members.len() > LINK_MAX_MEMBERS {
                    return Err(VnError::validation(format!(
                        "links have 2..={LINK_MAX_MEMBERS} members"
                    )));
                }
                let mut sorted = members.clone();
                sorted.sort();
                sorted.dedup();
                if sorted.len() != members.len() {
                    return Err(VnError::validation("duplicate members"));
                }
                if ttl.is_zero() || *ttl > LINK_MAX_TTL {
                    return Err(VnError::validation("link ttl is (0, 2 h]"));
                }
            }
            LinkOp::SetLock { ttl, .. } => {
                if ttl.is_zero() || *ttl > LINK_MAX_TTL {
                    return Err(VnError::validation("lock ttl is (0, 2 h]"));
                }
            }
        }
        Ok(())
    }
}

/// P5, implemented by the placer client (per-target rate limits and `links.others` checks are the host's).
pub trait LinkHost {
    /// Runs one op.
    fn link(&self, ctx: &CallerContext, op: LinkOp, done: Completer);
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
        if headers.len() > HTTP_MAX_HEADERS {
            return Err(VnError::validation("too many headers"));
        }
        for (k, v) in &headers {
            let lower = k.to_ascii_lowercase();
            if k.is_empty()
                || k.len() > 64
                || !k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            {
                return Err(VnError::validation("bad header name"));
            }
            if FORBIDDEN_HEADERS.contains(&lower.as_str()) {
                return Err(VnError::denied(format!("header {k} is set by egress")));
            }
            if v.len() > 4096 || v.bytes().any(|c| c == b'\r' || c == b'\n' || c == 0) {
                return Err(VnError::validation("bad header value"));
            }
        }
        if body.len() > HTTP_BODY_MAX_BYTES {
            return Err(VnError::validation("body over 1 MB"));
        }
        Ok(Self {
            method,
            host: host.to_owned(),
            port,
            path: path.to_owned(),
            headers,
            body,
            idempotent,
        })
    }
}

/// P7, implemented by `egress` (the only component that opens internet connections, TD3).
pub trait HttpHost {
    /// Sends a request; completes with `{ status, headers, body }`.
    fn fetch(&self, ctx: &CallerContext, req: HttpRequest, done: Completer);
}

// ------------------------------------------------------------------------------------------------------------------
// P8 plugins and resource services
// ------------------------------------------------------------------------------------------------------------------

/// A plugin method call (P8). Needs `plugin:<plugin>/<service>[#<method>]`; at-least-once under one CallId (SR5).
#[derive(Debug, Clone, PartialEq)]
pub struct PluginCall {
    /// Plugin id.
    pub plugin: String,
    /// Service.
    pub service: String,
    /// Method.
    pub method: String,
    /// Arguments (validated by the plugin host's generated validators).
    pub args: Value,
}

impl PluginCall {
    /// Checks the grant.
    pub fn check(&self, caps: &EffectiveCaps) -> Result<(), VnError> {
        if caps.allows_plugin(&self.plugin, &self.service, &self.method) {
            Ok(())
        } else {
            Err(VnError::capability(format!(
                "plugin:{}/{}#{}",
                self.plugin, self.service, self.method
            )))
        }
    }
}

/// P8, implemented by the plugin host (it verifies receipts, checks `receipt-bind` and requests fence admission).
pub trait PluginHost {
    /// Calls a plugin method.
    fn call(&self, ctx: &CallerContext, call: PluginCall, done: Completer);
}

/// A resource service call (`services.keyed(S, key)`, `services.singleton(S)`): at-least-once, one CallId, the 20 s
/// deadline, `callers` ACL checked by the service runtime.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceCall {
    /// Target resource.
    pub resource: ResourceId,
    /// Service.
    pub service: String,
    /// Method.
    pub method: String,
    /// Partition key (keyed services).
    pub key: Option<Value>,
    /// Arguments.
    pub args: Value,
}

/// Resource services, implemented by the service runtime (vn-services).
pub trait ServiceHost {
    /// Calls a service method.
    fn call(&self, ctx: &CallerContext, call: ServiceCall, done: Completer);
}

// ------------------------------------------------------------------------------------------------------------------
// Net and cluster
// ------------------------------------------------------------------------------------------------------------------

/// Server → client delivery (gateways encode and route; the bus already validated and rate-limited it).
pub trait NetHost {
    /// Sends an event to a target.
    fn emit(
        &self,
        ctx: &CallerContext,
        target: &crate::events::NetTarget,
        event: &str,
        payload: &Value,
    ) -> Result<(), VnError>;
}

/// `cluster.publish` (at-most-once, rate-limited).
pub trait ClusterHost {
    /// Publishes a message.
    fn publish(&self, ctx: &CallerContext, topic: &str, payload: &Value) -> Result<(), VnError>;
}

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

/// An entity directory with no entities.
#[derive(Debug, Default)]
pub struct NoEntities;

impl EntityDirectory for NoEntities {
    fn entities_with_components_of(&self, _resource: &ResourceId) -> Vec<EntityId> {
        Vec::new()
    }
}

/// Every host a VM may use. A capability that is not granted has no host here, so its API cannot resolve.
#[derive(Clone, Default)]
pub struct Hosts {
    /// P9.
    pub kv: Option<Rc<dyn KvHost>>,
    /// P4.
    pub leases: Option<Rc<dyn LeaseHost>>,
    /// P5.
    pub links: Option<Rc<dyn LinkHost>>,
    /// P7.
    pub http: Option<Rc<dyn HttpHost>>,
    /// P8.
    pub plugins: Option<Rc<dyn PluginHost>>,
    /// Resource services.
    pub services: Option<Rc<dyn ServiceHost>>,
    /// Server → client.
    pub net: Option<Rc<dyn NetHost>>,
    /// Cluster messages.
    pub cluster: Option<Rc<dyn ClusterHost>>,
    /// Client natives (client executors only).
    pub natives: Option<Rc<dyn NativeHost>>,
}

impl fmt::Debug for Hosts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hosts")
            .field("kv", &self.kv.is_some())
            .field("leases", &self.leases.is_some())
            .field("links", &self.links.is_some())
            .field("http", &self.http.is_some())
            .field("plugins", &self.plugins.is_some())
            .field("services", &self.services.is_some())
            .field("net", &self.net.is_some())
            .field("cluster", &self.cluster.is_some())
            .field("natives", &self.natives.is_some())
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
    fn kv_ops_check_grants_and_sizes() {
        let me = ResourceId::new("me").unwrap();
        let other = ResourceId::new("other").unwrap();
        let caps = EffectiveCaps::from_caps(
            Side::Sim,
            [
                Capability::Kv,
                Capability::parse("kv:other/prefs/:r").unwrap(),
            ],
        );
        let k = |s: &str| KvKey::new(s).unwrap();
        assert!(
            KvOp::Get {
                owner: me.clone(),
                key: k("a")
            }
            .check(&me, &caps)
            .is_ok()
        );
        assert!(
            KvOp::Get {
                owner: other.clone(),
                key: k("prefs/x")
            }
            .check(&me, &caps)
            .is_ok()
        );
        assert!(
            KvOp::Get {
                owner: other.clone(),
                key: k("secret")
            }
            .check(&me, &caps)
            .is_err()
        );
        assert!(
            KvOp::Delete {
                owner: other.clone(),
                key: k("prefs/x")
            }
            .check(&me, &caps)
            .is_err()
        );
        assert!(
            KvOp::Set {
                owner: me.clone(),
                key: k("a"),
                value: vec![0; KV_VALUE_MAX_BYTES + 1],
                opts: KvSetOpts::default()
            }
            .check(&me, &caps)
            .is_err()
        );
        assert!(
            KvOp::List {
                owner: me.clone(),
                prefix: String::new(),
                cursor: None,
                limit: 0
            }
            .check(&me, &caps)
            .is_err()
        );
        assert!(KvKey::new(&"k".repeat(257)).is_err());
        assert!(KvKey::new("a\nb").is_err());
        let none = EffectiveCaps::none(Side::Sim);
        assert_eq!(
            KvOp::Get {
                owner: me.clone(),
                key: k("a")
            }
            .check(&me, &none)
            .unwrap_err()
            .kind(),
            ErrorKind::Capability
        );
    }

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
    fn link_kinds_and_caps() {
        assert!(LinkKind::new("scene").is_ok());
        assert!(LinkKind::new("custom:duel").is_ok());
        assert_eq!(
            LinkKind::new("attach").unwrap_err().kind(),
            ErrorKind::Denied
        );
        assert!(LinkKind::new("custom:").is_err());
        let e = |n| EntityId::new(n).unwrap();
        let kind = LinkKind::new("party").unwrap();
        let ok = LinkOp::SetLink {
            kind: kind.clone(),
            members: vec![e(1), e(2)],
            ttl: Duration::from_secs(60),
        };
        assert!(ok.check().is_ok());
        let dup = LinkOp::SetLink {
            kind: kind.clone(),
            members: vec![e(1), e(1)],
            ttl: Duration::from_secs(60),
        };
        assert!(dup.check().is_err());
        let long = LinkOp::SetLink {
            kind,
            members: vec![e(1), e(2)],
            ttl: LINK_MAX_TTL + Duration::from_secs(1),
        };
        assert!(long.check().is_err());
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
