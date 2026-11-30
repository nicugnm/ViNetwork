// SPDX-License-Identifier: MIT OR Apache-2.0
//! Types shared by the server and client endpoints: datagrams to send, security events and their flood control,
//! disconnect reasons.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_proto::fragment::ReassemblyBudget;

use crate::limit::{BucketConfig, TokenBucket};

/// A datagram to send.
#[derive(Clone, PartialEq, Eq)]
pub struct Transmit {
    /// Destination.
    pub to: SocketAddr,
    /// Bytes (a complete netcode or VNR datagram).
    pub data: Vec<u8>,
}

impl core::fmt::Debug for Transmit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Transmit")
            .field("to", &self.to)
            .field("len", &self.data.len())
            .finish()
    }
}

/// Security event kinds of the threat model's `net` family (`spec/threat-model.md` §8 event schema).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityKind {
    /// A token that authenticated was refused (consumed token presented again, client id already connected).
    HandshakeReject,
    /// A REBIND with a valid ticket was refused (stale sequence, rate, unknown session, wrong tag/generation).
    RebindReject,
    /// A pending candidate was superseded by a newer REBIND.
    RebindSupersede,
    /// A PATH response did not promote (mismatch, rate limit).
    PathPromoteFail,
    /// Inbound caps exceeded for the sustained window (§5.11): kicked.
    CapExceeded,
    /// An authenticated packet failed to decode or violated channel rules: disconnected.
    DecodeError,
}

impl SecurityKind {
    /// Stable event name (`net.<name>`).
    pub const fn name(self) -> &'static str {
        match self {
            SecurityKind::HandshakeReject => "net.handshake_reject",
            SecurityKind::RebindReject => "net.rebind_reject",
            SecurityKind::RebindSupersede => "net.rebind_supersede",
            SecurityKind::PathPromoteFail => "net.path_promote_fail",
            SecurityKind::CapExceeded => "net.cap_exceeded",
            SecurityKind::DecodeError => "net.decode_error",
        }
    }

    /// Raised before the session's packet key authenticated the datagram: the connect token or route ticket is
    /// authentic, but the source may be spoofed and the datagram a replay of one somebody observed. These draw from
    /// their own budget, so they can never starve the events of authenticated sessions (T4secu-8).
    pub const fn is_pre_auth(self) -> bool {
        matches!(
            self,
            SecurityKind::HandshakeReject | SecurityKind::RebindReject
        )
    }
}

/// A security event. Emitted only **after** validation (a token or key was proven), never for unauthenticated
/// garbage, so spoofed floods cannot flood the security log (§D10 item 4). Flood control
/// ([`SecurityAggregator`], threat model §9): the first occurrence per (kind, session) in a window is emitted at
/// once; later ones in the same window are folded into one aggregate event at the window's end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEvent {
    /// Kind.
    pub kind: SecurityKind,
    /// Session (netcode client id) when known.
    pub session: Option<u64>,
    /// Source address of the offending datagram (the last one, for an aggregate).
    pub addr: SocketAddr,
    /// Short machine-readable detail (the last one, for an aggregate).
    pub detail: &'static str,
    /// Occurrences this event stands for: 1 for a first occurrence, n for an aggregate (threat model §9 `count`).
    pub count: u32,
    /// 0 for a first occurrence; the aggregation window for an aggregate (threat model §9 `window_ms`).
    pub window_ms: u32,
}

/// Flood-control settings of a [`SecurityAggregator`]. Every default is `[INVENTED]` within threat model §9
/// ("aggregate per (type, subject) per 10 s, pre-auth events sampled per type; ≤200 events/s per child").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityFloodConfig {
    /// Aggregation window per (kind, session) (10 s).
    pub window: Duration,
    /// Open windows at most **per class** (pre-authentication, session); occurrences of further keys of that class
    /// are counted as suppressed (4,096). Per class, so a pre-authentication flood of many sessions cannot fill the
    /// table that session events need.
    pub max_keys: usize,
    /// Events per second of kinds raised after session authentication (200).
    pub session_per_sec: u64,
    /// Events per second of pre-authentication kinds ([`SecurityKind::is_pre_auth`]) (50).
    pub pre_auth_per_sec: u64,
}

impl Default for SecurityFloodConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(10),
            max_keys: 4096,
            session_per_sec: 200,
            pre_auth_per_sec: 50,
        }
    }
}

/// Counters of a [`SecurityAggregator`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecurityFloodStats {
    /// Occurrences folded into an aggregate.
    pub aggregated: u64,
    /// Occurrences lost: their class budget was empty when they (or their aggregate) were due, or the key table
    /// was full.
    pub suppressed: u64,
}

type FloodKey = (SecurityKind, Option<u64>);

#[derive(Debug, Clone, Copy)]
struct FloodWindow {
    /// Occurrences not yet emitted (folded, or a first occurrence the budget held back).
    pending: u32,
    addr: SocketAddr,
    detail: &'static str,
}

/// Per-(kind, session) aggregation with separate budgets for pre-authentication and session events (threat model
/// §9; T4secu-8). Bounded: at most `max_keys` open windows per class and `2 × max_keys` ready events.
#[derive(Debug)]
pub struct SecurityAggregator {
    cfg: SecurityFloodConfig,
    open: HashMap<FloodKey, FloodWindow>,
    /// Open windows of pre-authentication kinds (the rest are session kinds).
    open_pre_auth: usize,
    order: VecDeque<(Instant, FloodKey)>,
    ready: VecDeque<SecurityEvent>,
    session_budget: TokenBucket,
    pre_auth_budget: TokenBucket,
    stats: SecurityFloodStats,
}

impl SecurityAggregator {
    /// An aggregator with `cfg`.
    pub fn new(cfg: SecurityFloodConfig) -> Self {
        let bucket = |n: u64| TokenBucket::new(BucketConfig::new(n, n.max(1)));
        Self {
            cfg,
            open: HashMap::new(),
            open_pre_auth: 0,
            order: VecDeque::new(),
            ready: VecDeque::new(),
            session_budget: bucket(cfg.session_per_sec),
            pre_auth_budget: bucket(cfg.pre_auth_per_sec),
            stats: SecurityFloodStats::default(),
        }
    }

    /// Counters.
    pub fn stats(&self) -> SecurityFloodStats {
        self.stats
    }

    /// Open aggregation windows.
    pub fn open_windows(&self) -> usize {
        self.open.len()
    }

    fn window_ms(&self) -> u32 {
        u32::try_from(self.cfg.window.as_millis()).unwrap_or(u32::MAX)
    }

    fn take_budget(&mut self, now: Instant, kind: SecurityKind) -> bool {
        if kind.is_pre_auth() {
            self.pre_auth_budget.try_take(now, 1)
        } else {
            self.session_budget.try_take(now, 1)
        }
    }

    fn push_ready(&mut self, e: SecurityEvent) {
        if self.ready.len() >= self.cfg.max_keys.max(1).saturating_mul(2) {
            self.stats.suppressed = self.stats.suppressed.saturating_add(u64::from(e.count));
            return;
        }
        self.ready.push_back(e);
    }

    /// Closes every window older than the aggregation window, queueing its aggregate.
    fn expire(&mut self, now: Instant) {
        while let Some(&(opened, key)) = self.order.front() {
            if now.saturating_duration_since(opened) < self.cfg.window {
                break;
            }
            self.order.pop_front();
            let Some(w) = self.open.remove(&key) else {
                continue;
            };
            if key.0.is_pre_auth() {
                self.open_pre_auth = self.open_pre_auth.saturating_sub(1);
            }
            if w.pending == 0 {
                continue;
            }
            if self.take_budget(now, key.0) {
                let window_ms = self.window_ms();
                self.push_ready(SecurityEvent {
                    kind: key.0,
                    session: key.1,
                    addr: w.addr,
                    detail: w.detail,
                    count: w.pending,
                    window_ms,
                });
            } else {
                self.stats.suppressed = self.stats.suppressed.saturating_add(u64::from(w.pending));
            }
        }
    }

    /// Records one occurrence. Take what became due with [`SecurityAggregator::poll`].
    pub fn record(
        &mut self,
        now: Instant,
        kind: SecurityKind,
        session: Option<u64>,
        addr: SocketAddr,
        detail: &'static str,
    ) {
        self.expire(now);
        let key = (kind, session);
        if let Some(w) = self.open.get_mut(&key) {
            w.pending = w.pending.saturating_add(1);
            w.addr = addr;
            w.detail = detail;
            self.stats.aggregated = self.stats.aggregated.saturating_add(1);
            return;
        }
        let open_of_class = if kind.is_pre_auth() {
            self.open_pre_auth
        } else {
            self.open.len().saturating_sub(self.open_pre_auth)
        };
        if open_of_class >= self.cfg.max_keys {
            self.stats.suppressed = self.stats.suppressed.saturating_add(1);
            return;
        }
        let first = self.take_budget(now, kind);
        self.open.insert(
            key,
            FloodWindow {
                // A first occurrence the budget held back is reported with the window's aggregate.
                pending: u32::from(!first),
                addr,
                detail,
            },
        );
        self.order.push_back((now, key));
        if kind.is_pre_auth() {
            self.open_pre_auth = self.open_pre_auth.saturating_add(1);
        }
        if first {
            self.push_ready(SecurityEvent {
                kind,
                session,
                addr,
                detail,
                count: 1,
                window_ms: 0,
            });
        }
    }

    /// The next event due at `now` (first occurrences, then aggregates of closed windows).
    pub fn poll(&mut self, now: Instant) -> Option<SecurityEvent> {
        self.expire(now);
        self.ready.pop_front()
    }
}

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisconnectReason {
    /// No packet for the token's timeout (10 s).
    TimedOut,
    /// The peer sent a disconnect.
    PeerDisconnected,
    /// The local application disconnected it.
    Local,
    /// Inbound caps exceeded for 10 s (§5.11).
    CapExceeded,
    /// Protocol violation (malformed VNP, window, reassembly).
    ProtocolViolation,
    /// The peer did not drain or overflowed bounded queues.
    Overloaded,
    /// Kicked as the largest consumer under gateway-wide reassembly pressure (§D6).
    ReassemblyPressure,
}

/// The gateway-wide reassembly budget (§D6: 64 MB, sheds the newest, then kicks the largest consumers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalReassemblyBudget {
    used: usize,
    cap: usize,
    shed: u64,
}

impl GlobalReassemblyBudget {
    /// A budget of `cap` bytes.
    pub const fn new(cap: usize) -> Self {
        Self {
            used: 0,
            cap,
            shed: 0,
        }
    }

    /// Bytes in use.
    pub const fn used(&self) -> usize {
        self.used
    }

    /// Fragments shed so far.
    pub const fn shed_count(&self) -> u64 {
        self.shed
    }
}

impl ReassemblyBudget for GlobalReassemblyBudget {
    fn try_charge(&mut self, bytes: usize) -> bool {
        match self.used.checked_add(bytes) {
            Some(n) if n <= self.cap => {
                self.used = n;
                true
            }
            _ => {
                self.shed = self.shed.saturating_add(1);
                false
            }
        }
    }

    fn release(&mut self, bytes: usize) {
        self.used = self.used.saturating_sub(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(i: u16) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, 1], i))
    }

    fn drain(a: &mut SecurityAggregator, now: Instant) -> Vec<SecurityEvent> {
        std::iter::from_fn(|| a.poll(now)).collect()
    }

    #[test]
    fn one_event_then_one_aggregate_per_kind_and_session_per_window() {
        let t0 = Instant::now();
        let mut a = SecurityAggregator::new(SecurityFloodConfig::default());
        for i in 0..5_000u16 {
            a.record(t0, SecurityKind::RebindReject, Some(7), addr(i), "x");
        }
        let first = drain(&mut a, t0);
        assert_eq!(first.len(), 1);
        assert_eq!((first[0].count, first[0].window_ms), (1, 0));
        // Nothing more until the window closes.
        assert!(drain(&mut a, t0 + Duration::from_secs(9)).is_empty());
        let agg = drain(&mut a, t0 + Duration::from_secs(10));
        assert_eq!(agg.len(), 1);
        assert_eq!(
            (agg[0].kind, agg[0].session, agg[0].count, agg[0].window_ms),
            (SecurityKind::RebindReject, Some(7), 4_999, 10_000)
        );
        assert_eq!(agg[0].addr, addr(4_999));
        assert_eq!(a.stats().aggregated, 4_999);
        assert_eq!(a.open_windows(), 0);
    }

    #[test]
    fn pre_auth_floods_never_starve_session_events() {
        let t0 = Instant::now();
        let mut a = SecurityAggregator::new(SecurityFloodConfig::default());
        // Pre-auth events of 10,000 distinct sessions in one instant: the pre-auth budget empties.
        for s in 0..10_000u64 {
            a.record(t0, SecurityKind::HandshakeReject, Some(s), addr(1), "x");
        }
        a.record(t0, SecurityKind::CapExceeded, Some(1), addr(2), "caps");
        let out = drain(&mut a, t0);
        assert!(
            out.iter().any(|e| e.kind == SecurityKind::CapExceeded),
            "a session event is still emitted during a pre-auth flood"
        );
        let pre = out
            .iter()
            .filter(|e| e.kind == SecurityKind::HandshakeReject)
            .count();
        assert!(pre <= 50, "pre-auth events bounded by their budget: {pre}");
        assert!(a.open_windows() <= 4096 + 1);
        assert!(a.stats().suppressed > 0);
    }

    #[test]
    fn held_back_first_occurrence_is_reported_with_the_aggregate() {
        let t0 = Instant::now();
        let mut a = SecurityAggregator::new(SecurityFloodConfig {
            pre_auth_per_sec: 1,
            ..SecurityFloodConfig::default()
        });
        a.record(t0, SecurityKind::RebindReject, Some(1), addr(1), "x");
        a.record(t0, SecurityKind::RebindReject, Some(2), addr(1), "x");
        let now = drain(&mut a, t0);
        assert_eq!(now.len(), 1, "budget of one");
        let later = drain(&mut a, t0 + Duration::from_secs(10));
        assert_eq!(later.len(), 1);
        assert_eq!((later[0].session, later[0].count), (Some(2), 1));
    }
}
