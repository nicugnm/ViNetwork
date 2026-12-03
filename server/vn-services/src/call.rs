// SPDX-License-Identifier: MIT OR Apache-2.0
//! Service calls (contracts rev 3 §5.2 "Resource service call: at-least-once, one CallId; 20 s deadline, then no
//! turn commits; one turn per key; retried until the deadline; dedupe on CallId (P3)"; §5.3 P6 caller context;
//! §2.5 CallId = UUIDv7 `[INVENTED]`).

use std::time::Instant;

use thiserror::Error;
use vn_types::{EntityId, FencedLease, LeaseEpoch, NodeId, PlayerId, SessionId, SpaceRef};

use crate::partition::{PartitionId, ServiceName};

/// The call deadline (contracts §5.2, `[INVENTED]`).
pub const CALL_DEADLINE_SECS: u64 = 20;
/// Largest arguments `[INVENTED]` (P9-sized values; services are not a bulk channel).
pub const MAX_ARGS: usize = 64 * 1024;
/// Largest method name.
pub const MAX_METHOD: usize = 64;

/// A call id: an RFC 9562 UUIDv7, stable across retries (P3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallId([u8; 16]);

impl CallId {
    /// Validates a UUIDv7 (version nibble 7, variant `10`).
    pub fn parse(bytes: [u8; 16]) -> Option<Self> {
        let version = bytes.get(6).map(|b| b >> 4);
        let variant = bytes.get(8).map(|b| b >> 6);
        (version == Some(7) && variant == Some(0b10)).then_some(Self(bytes))
    }

    /// Builds a UUIDv7 from a Unix-ms timestamp and 10 random bytes.
    pub fn v7(unix_ms: u64, random: [u8; 10]) -> Self {
        let mut b = [0u8; 16];
        let ts = unix_ms.to_be_bytes();
        for (dst, src) in b.iter_mut().zip(ts.iter().skip(2)) {
            *dst = *src;
        }
        for (dst, src) in b.iter_mut().skip(6).zip(random.iter()) {
            *dst = *src;
        }
        if let Some(x) = b.get_mut(6) {
            *x = (*x & 0x0F) | 0x70;
        }
        if let Some(x) = b.get_mut(8) {
            *x = (*x & 0x3F) | 0x80;
        }
        Self(b)
    }

    /// The bytes.
    pub fn bytes(&self) -> [u8; 16] {
        self.0
    }
}

/// Who may call a method (ADR-0006: "methods declare allowed callers").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallerKind {
    /// A sim executor (cell worker).
    Sim,
    /// Another service.
    Service,
    /// A client event routed by its gateway (`client->service`).
    Client,
    /// A native plugin.
    Plugin,
    /// The management API.
    Mgmt,
}

impl CallerKind {
    fn bit(self) -> u8 {
        match self {
            CallerKind::Sim => 1,
            CallerKind::Service => 2,
            CallerKind::Client => 4,
            CallerKind::Plugin => 8,
            CallerKind::Mgmt => 16,
        }
    }
}

/// A set of caller kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Callers(u8);

impl Callers {
    /// The kinds listed.
    pub fn of(kinds: &[CallerKind]) -> Self {
        Self(kinds.iter().fold(0u8, |a, k| a | k.bit()))
    }

    /// True if `k` may call.
    pub fn allows(self, k: CallerKind) -> bool {
        self.0 & k.bit() != 0
    }
}

/// Asserted caller context (P6). The receiver binds it to assignment (TD5). Script services pass the acting player
/// to the handler only with that player's verified receipt (contracts P6: a service child asserts a player only with
/// that player's receipt ≤30 s old, else the call is service-originated; F-5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerContext {
    /// Kind.
    pub kind: CallerKind,
    /// The calling node (bus identity).
    pub node: NodeId,
    /// The calling resource, if any.
    pub resource: Option<String>,
    /// The acting player, if any.
    pub player: Option<PlayerId>,
    /// The acting session, if any.
    pub session: Option<SessionId>,
    /// The acting entity, if any (the TD5-bound actor of fenced calls, P4).
    pub entity: Option<EntityId>,
    /// The acting entity's Space, as bound by the sender's assignment.
    pub space: Option<SpaceRef>,
}

/// One call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCall {
    /// Idempotency key (stable across retries).
    pub call_id: CallId,
    /// Service.
    pub service: ServiceName,
    /// Method.
    pub method: String,
    /// Activation key.
    pub key: Vec<u8>,
    /// Arguments (opaque; the IDL validators run before dispatch at M2).
    pub args: Vec<u8>,
    /// Caller.
    pub caller: CallerContext,
    /// The partition the sender's map routed to.
    pub partition: PartitionId,
    /// The lease epoch the sender's map holds for it (B7).
    pub lease_epoch: LeaseEpoch,
    /// Absolute deadline; no turn commits after it.
    pub deadline: Instant,
    /// `fence: lease` for `fenced` methods (P4): the service runtime requests admission before invoking.
    pub fence: Option<FencedLease>,
    /// A gateway receipt envelope (receipt plus attested record) for `receipt=` methods (P6).
    pub receipt: Option<Vec<u8>>,
    /// The caller's attempt number under this CallId (0: the first send). A retry (≥1) of a CallId the host does not
    /// know is refused ([`ServiceError::UnknownRetry`]): its first attempt may have run before a restart or a
    /// handoff (P3 "never twice", runtime-architect ruling wave 5; no wall clock involved).
    pub attempt: u32,
    /// The caller's owner idempotency key (`ServiceCall.idem`, contracts P3 revision 4.4), present only when it differs
    /// from the CallId: claimed durably, scoped to (calling resource, target service, key), as the last check before
    /// the turn. `None`: the CallId is the key (in-memory dedupe only).
    pub idem: Option<String>,
}

/// Why a call failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ServiceError {
    /// Service not registered on this host.
    #[error("unknown service")]
    UnknownService,
    /// Method not declared.
    #[error("unknown method")]
    UnknownMethod,
    /// Caller kind not allowed for the method.
    #[error("caller not allowed")]
    CallerNotAllowed,
    /// This node does not hold the partition; refresh the map and retry.
    #[error("not the partition holder")]
    NotHolder {
        /// Partition.
        partition: PartitionId,
    },
    /// The sender's lease epoch does not match the held one (B7).
    #[error("stale lease epoch")]
    StaleLease,
    /// The routed partition does not match the key.
    #[error("partition does not match the key")]
    WrongPartition,
    /// The deadline passed; nothing committed.
    #[error("deadline exceeded")]
    DeadlineExceeded,
    /// The key's mailbox is full.
    #[error("overloaded")]
    Overloaded,
    /// The turn panicked; the activation was discarded (I1). The caller retries with the same CallId.
    #[error("turn faulted")]
    Faulted,
    /// Key, method or arguments above their caps.
    #[error("too large")]
    TooLarge,
    /// An application error from the handler (≤256 B).
    #[error("application error: {0}")]
    App(String),
    /// A `receipt=` method's receipt is missing or refused, or a bound argument differs from the attested event
    /// (P6); `rule` names the failed check (`P6.single_use`, `P6.bind` ...).
    #[error("receipt rejected ({rule})")]
    ReceiptRejected {
        /// The failed check.
        rule: &'static str,
    },
    /// A `fenced` method's lease was refused at the lease authority (P4: stale epoch, non-member, wrong Space).
    #[error("fence refused")]
    FenceRefused,
    /// The CallId is at or below the dedupe eviction watermark and no longer remembered: it may already have run,
    /// so it is refused, never applied twice (P3, ADR-0008 §D7). Not retryable.
    #[error("call id behind the dedupe watermark")]
    BehindDedupeWatermark,
    /// The arguments do not validate against the method's IDL types (ADR-0006 §8): refused before the turn and before
    /// `receipt-bind` (`receipt-bind` is only sound on validated values). Not retryable.
    #[error("invalid arguments")]
    InvalidArguments,
    /// A retry (attempt ≥1) of a CallId this host does not know: the first attempt may have run on a previous
    /// incarnation or partition holder, so it is refused, never run (P3). Not retryable.
    #[error("retry of an unknown call")]
    UnknownRetry,
    /// The call's owner idempotency key was already claimed within its horizon (P3 revision 4.4; `svc.idem_replay`):
    /// the effect may have happened, so the call is refused, never run twice. Not retryable (`call-error.duplicate`).
    #[error("duplicate owner idempotency key")]
    Duplicate,
    /// The calling resource is over its owner-key claim rate, or its key table is full (`svc.idem_full`): refused at
    /// once, not run. Not retryable (scripts see `unavailable`).
    #[error("owner idempotency keys unavailable for the calling resource")]
    IdemUnavailable,
}

/// The UUIDv7 Unix-ms time of a CallId.
pub(crate) fn call_ms(id: &CallId) -> u64 {
    let mut b = [0u8; 8];
    for (dst, src) in b.iter_mut().skip(2).zip(id.bytes().iter()) {
        *dst = *src;
    }
    u64::from_be_bytes(b)
}

/// The in-memory CallId dedupe of a service host (P3): completed results kept for `ttl`, at most `capacity`, oldest
/// evicted first. Every eviction raises a watermark to the evicted CallId's UUIDv7 time; a call at or below it that
/// is not remembered is refused ([`ServiceError::BehindDedupeWatermark`]) instead of running a second time (ADR-0008
/// §D7). Before wave 4b the hosts evicted without a watermark, so under load (more than `capacity` completions within
/// one 20 s deadline) a retry of an evicted call ran again.
#[derive(Debug)]
pub(crate) struct Dedupe {
    map: std::collections::HashMap<CallId, CallResult>,
    order: std::collections::VecDeque<(CallId, Instant)>,
    watermark_ms: u64,
    capacity: usize,
    ttl: std::time::Duration,
}

impl Dedupe {
    pub(crate) fn new(capacity: usize, ttl: std::time::Duration) -> Self {
        Self {
            map: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
            watermark_ms: 0,
            capacity: capacity.max(1),
            ttl,
        }
    }

    /// The remembered result of `id`.
    pub(crate) fn get(&self, id: &CallId) -> Option<&CallResult> {
        self.map.get(id)
    }

    /// True if the table cannot take `extra` more results without evicting one (P3: a full table refuses new calls
    /// instead of evicting a remembered result, runtime-architect ruling wave 5).
    pub(crate) fn full_with(&self, extra: usize) -> bool {
        self.map.len().saturating_add(extra) >= self.capacity
    }

    /// True if `id` is not remembered and at or below the eviction watermark.
    pub(crate) fn behind(&self, id: &CallId) -> bool {
        self.watermark_ms > 0 && !self.map.contains_key(id) && call_ms(id) <= self.watermark_ms
    }

    fn evict_oldest(&mut self) {
        if let Some((old, _)) = self.order.pop_front() {
            self.map.remove(&old);
            self.watermark_ms = self.watermark_ms.max(call_ms(&old));
        }
    }

    /// Remembers a completed call.
    pub(crate) fn insert(&mut self, id: CallId, result: CallResult, now: Instant) {
        if self.map.contains_key(&id) {
            return;
        }
        while self.map.len() >= self.capacity && !self.order.is_empty() {
            self.evict_oldest();
        }
        self.map.insert(id, result);
        self.order.push_back((id, now));
    }

    /// Forgets results older than the TTL.
    pub(crate) fn expire(&mut self, now: Instant) {
        while self
            .order
            .front()
            .is_some_and(|(_, at)| now.saturating_duration_since(*at) >= self.ttl)
        {
            self.evict_oldest();
        }
    }

    /// Remembered calls and the watermark (UUIDv7 ms).
    pub(crate) fn state(&self) -> (usize, u64) {
        (self.map.len(), self.watermark_ms)
    }
}

impl ServiceError {
    /// True if the caller should retry (same CallId) until the deadline.
    pub fn retryable(&self) -> bool {
        matches!(
            self,
            ServiceError::NotHolder { .. }
                | ServiceError::StaleLease
                | ServiceError::Overloaded
                | ServiceError::Faulted
        )
    }
}

/// The result of a call.
pub type CallResult = Result<Vec<u8>, ServiceError>;

/// A finished call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    /// The call.
    pub call_id: CallId,
    /// Its result.
    pub result: CallResult,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v7() {
        let id = CallId::v7(0x0123_4567_89AB, [0xFF; 10]);
        let b = id.bytes();
        assert_eq!(&b[..6], &[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB]);
        assert_eq!(b[6] >> 4, 7);
        assert_eq!(b[8] >> 6, 0b10);
        assert_eq!(CallId::parse(b), Some(id));
        let mut bad = b;
        bad[6] = 0x40;
        assert_eq!(CallId::parse(bad), None);
    }

    #[test]
    fn callers() {
        let c = Callers::of(&[CallerKind::Sim, CallerKind::Mgmt]);
        assert!(c.allows(CallerKind::Sim) && c.allows(CallerKind::Mgmt));
        assert!(!c.allows(CallerKind::Client));
        assert!(ServiceError::Faulted.retryable());
        assert!(!ServiceError::CallerNotAllowed.retryable());
    }
}
