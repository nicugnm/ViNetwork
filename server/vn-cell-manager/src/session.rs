// SPDX-License-Identifier: MIT OR Apache-2.0
//! Node sessions and heartbeats (contracts §5.4; ADR-0003 §D3, §D13).
//!
//! - A **1 s heartbeat** renews all of a node's leases; **TTL 5 s**; a node unacknowledged for **4 s** fences
//!   itself; reassignment only **≥ 6 s** after the last acknowledged heartbeat `[INVENTED]` values.
//! - Sessions live in the leader's memory and are **never logged** ("never renewals", §5.4); only grants,
//!   revocations and expiries are. After a cell-manager restart every session is unknown, so the restart instant
//!   counts as every node's last acknowledgement: nothing is reassigned until 6 s after the restart, by which time
//!   every old holder has fenced itself (4 s).
//! - A node whose **process exited** (the supervisor's report, B11) can no longer act on a lease, so its Cells are
//!   reassignable at once, also right after a cell-manager restart ([`NodeSessions::exited`]). A node removed for
//!   any other reason (deny-listed while possibly alive) keeps its last acknowledgement for the 6 s rule.
//! - Leases use **local monotonic time** (B8); [`Clock`] makes it injectable so tests are deterministic.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use vn_types::{NodeId, UnixMillis};

/// Heartbeat period (§5.4 `[INVENTED]`).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
/// Lease TTL without an acknowledged heartbeat (§5.4 `[INVENTED]`).
pub const LEASE_TTL: Duration = Duration::from_secs(5);
/// A node unacknowledged this long fences itself (§5.4 `[INVENTED]`).
pub const SELF_FENCE_AFTER: Duration = Duration::from_secs(4);
/// Earliest reassignment after the last acknowledged heartbeat (§5.4 `[INVENTED]`).
pub const REASSIGN_AFTER: Duration = Duration::from_secs(6);
/// Most concurrent node sessions `[INVENTED]` (≈200 at 50k, ADR-0003 §D3, with ×20 headroom).
pub const MAX_SESSIONS: usize = 4096;

/// A node-side rule, provided for cell workers and tests: true once the node must fence itself.
pub fn must_self_fence(last_ack: Instant, now: Instant) -> bool {
    now.saturating_duration_since(last_ack) >= SELF_FENCE_AFTER
}

/// Monotonic and wall time.
pub trait Clock: Send + Sync + std::fmt::Debug + 'static {
    /// Local monotonic time (leases, B8).
    fn now(&self) -> Instant;
    /// Wall-clock time: t0 (display), expiries. Never ticks (W3code-1: ticks run on the cluster timeline, local
    /// monotonic time from the logged clock mark or the adopted epoch).
    fn wall(&self) -> UnixMillis;
}

/// The host clocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn wall(&self) -> UnixMillis {
        UnixMillis::from_system_time(SystemTime::now()).unwrap_or(UnixMillis::EPOCH)
    }
}

/// A manually advanced clock for deterministic tests.
#[derive(Debug)]
pub struct ManualClock {
    base: Instant,
    wall_base: UnixMillis,
    offset: Mutex<Duration>,
    /// Wall-clock steps (ms, signed) that the monotonic clock does not see.
    wall_step: Mutex<i64>,
}

impl ManualClock {
    /// A clock starting at wall time `wall`.
    pub fn new(wall: UnixMillis) -> Self {
        Self {
            base: Instant::now(),
            wall_base: wall,
            offset: Mutex::new(Duration::ZERO),
            wall_step: Mutex::new(0),
        }
    }
    /// Steps only the wall clock by `ms` (negative: back), as NTP or a hypervisor does (W3code-1 tests).
    pub fn step_wall(&self, ms: i64) {
        let mut s = self
            .wall_step
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *s = s.saturating_add(ms);
    }
    /// Advances both clocks by `d`.
    pub fn advance(&self, d: Duration) {
        let mut o = self.offset.lock().unwrap_or_else(PoisonError::into_inner);
        *o = o.saturating_add(d);
    }
    fn offset(&self) -> Duration {
        *self.offset.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Monotonic time advanced so far.
    pub fn elapsed(&self) -> Duration {
        self.offset()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        self.base.checked_add(self.offset()).unwrap_or(self.base)
    }
    fn wall(&self) -> UnixMillis {
        let w = self.wall_base.saturating_add(self.offset());
        let step = *self
            .wall_step
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        UnixMillis::new(w.get().saturating_add_signed(step))
    }
}

/// Why a heartbeat was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeartbeatError {
    /// The sequence number did not increase (replay or reordering).
    #[error("heartbeat sequence {got} not above {last}")]
    Replayed {
        /// Received.
        got: u64,
        /// Last accepted.
        last: u64,
    },
    /// Too many sessions.
    #[error("session table full")]
    Full,
}

#[derive(Debug, Clone, Copy)]
struct Session {
    last_ack: Instant,
    last_seq: u64,
}

/// Leader-local node sessions.
#[derive(Debug)]
pub struct NodeSessions {
    started_at: Instant,
    sessions: BTreeMap<NodeId, Session>,
    /// Last acknowledgements of removed nodes (bounded by [`MAX_SESSIONS`]; the oldest NodeId goes first).
    gone: BTreeMap<NodeId, Instant>,
    /// Nodes whose process is known to have exited (bounded by [`MAX_SESSIONS`]).
    exited: BTreeSet<NodeId>,
}

impl NodeSessions {
    /// An empty table for a cell manager that started at `started_at`.
    pub fn new(started_at: Instant) -> Self {
        Self {
            started_at,
            sessions: BTreeMap::new(),
            gone: BTreeMap::new(),
            exited: BTreeSet::new(),
        }
    }

    /// Records an acknowledged heartbeat from `node` with sequence `seq` at `now`.
    pub fn heartbeat(
        &mut self,
        node: NodeId,
        seq: u64,
        now: Instant,
    ) -> Result<(), HeartbeatError> {
        if let Some(s) = self.sessions.get_mut(&node) {
            if seq <= s.last_seq {
                return Err(HeartbeatError::Replayed {
                    got: seq,
                    last: s.last_seq,
                });
            }
            s.last_seq = seq;
            s.last_ack = now;
            return Ok(());
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(HeartbeatError::Full);
        }
        self.gone.remove(&node);
        self.sessions.insert(
            node,
            Session {
                last_ack: now,
                last_seq: seq,
            },
        );
        Ok(())
    }

    /// The last acknowledgement of `node` (also of a removed node); the cell manager's start if it never
    /// heartbeated since.
    pub fn last_ack(&self, node: NodeId) -> Instant {
        self.sessions.get(&node).map_or_else(
            || self.gone.get(&node).copied().unwrap_or(self.started_at),
            |s| s.last_ack,
        )
    }

    /// True while `node`'s leases are renewed (`now − last_ack ≤ TTL`).
    pub fn is_live(&self, node: NodeId, now: Instant) -> bool {
        self.sessions
            .get(&node)
            .is_some_and(|s| now.saturating_duration_since(s.last_ack) <= LEASE_TTL)
    }

    /// True once `node`'s leases may be given to another node: its process exited, or `now − last_ack ≥ 6 s`.
    pub fn may_reassign(&self, node: NodeId, now: Instant) -> bool {
        self.exited.contains(&node)
            || now.saturating_duration_since(self.last_ack(node)) >= REASSIGN_AFTER
    }

    /// Nodes in `candidates` whose TTL ran out at `now` (never acknowledged since the start counts from the start).
    pub fn expired<'a>(
        &self,
        candidates: impl IntoIterator<Item = &'a NodeId>,
        now: Instant,
    ) -> Vec<NodeId> {
        candidates
            .into_iter()
            .filter(|n| now.saturating_duration_since(self.last_ack(**n)) > LEASE_TTL)
            .copied()
            .collect()
    }

    /// Forgets `node`'s session (deny-listed or expired). Its last acknowledgement is kept for the reassignment
    /// rule: a deny-listed node may still be running until it fences itself.
    pub fn remove(&mut self, node: NodeId) {
        if let Some(s) = self.sessions.remove(&node) {
            if self.gone.len() >= MAX_SESSIONS {
                self.gone.pop_first();
            }
            self.gone.insert(node, s.last_ack);
        }
    }

    /// `node`'s process exited (the supervisor saw it, B11): its session ends and its leases are reassignable at
    /// once, whenever this cell manager started.
    pub fn exited(&mut self, node: NodeId) {
        self.remove(node);
        if self.exited.len() >= MAX_SESSIONS {
            self.exited.pop_first();
        }
        self.exited.insert(node);
    }

    /// Number of sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// True if there are no sessions.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_self_fence_and_reassign_order() {
        // The node fences itself (4 s) before its lease expires (5 s) before anyone else may get it (6 s).
        let t0 = Instant::now();
        let mut s = NodeSessions::new(t0);
        let n = NodeId::new(7);
        s.heartbeat(n, 1, t0).unwrap();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        assert!(s.is_live(n, at(5)));
        assert!(!s.is_live(n, at(5) + Duration::from_millis(1)));
        assert!(must_self_fence(t0, at(4)));
        assert!(!s.may_reassign(n, at(5)));
        assert!(s.may_reassign(n, at(6)));
    }

    /// F1 NEEDS (wave-3 hand-off): after a cell-manager restart, a node the supervisor reported as exited was only
    /// reassignable 6 s after the restart (no session, so the restart counted as its last acknowledgement); the
    /// cm/store-kill entity restore waited for it. Its process is gone, so its Cells are reassignable at once.
    #[test]
    fn an_exited_node_is_reassignable_at_once_even_right_after_a_restart() {
        let t0 = Instant::now();
        let mut s = NodeSessions::new(t0);
        let n = NodeId::new(9);
        assert!(!s.may_reassign(n, t0 + Duration::from_secs(1)));
        s.exited(n);
        assert!(s.may_reassign(n, t0));
        assert!(!s.is_live(n, t0));
    }

    /// A node removed while possibly alive (deny-listed) keeps its last acknowledgement: before, removing the session
    /// made the cell manager's start its last acknowledgement, so a long-running cell manager reassigned its Cells at
    /// once, before the node had fenced itself (4 s).
    #[test]
    fn a_removed_node_keeps_its_last_ack_for_reassignment() {
        let t0 = Instant::now();
        let mut s = NodeSessions::new(t0);
        let n = NodeId::new(4);
        let ack = t0 + Duration::from_secs(100);
        s.heartbeat(n, 1, ack).unwrap();
        s.remove(n);
        assert!(!s.may_reassign(n, ack + Duration::from_secs(1)));
        assert!(s.may_reassign(n, ack + REASSIGN_AFTER));
        // A later session of the same node starts over.
        s.heartbeat(n, 2, ack + Duration::from_secs(2)).unwrap();
        assert_eq!(s.last_ack(n), ack + Duration::from_secs(2));
    }

    #[test]
    fn replayed_heartbeats_are_refused() {
        let t0 = Instant::now();
        let mut s = NodeSessions::new(t0);
        let n = NodeId::new(1);
        s.heartbeat(n, 5, t0).unwrap();
        assert_eq!(
            s.heartbeat(n, 5, t0),
            Err(HeartbeatError::Replayed { got: 5, last: 5 })
        );
        assert_eq!(
            s.heartbeat(n, 4, t0),
            Err(HeartbeatError::Replayed { got: 4, last: 5 })
        );
        s.heartbeat(n, 6, t0).unwrap();
    }

    #[test]
    fn restart_counts_as_last_ack() {
        let t0 = Instant::now();
        let s = NodeSessions::new(t0);
        let n = NodeId::new(3);
        assert!(!s.may_reassign(n, t0 + Duration::from_secs(5)));
        assert!(s.may_reassign(n, t0 + Duration::from_secs(6)));
        assert_eq!(
            s.expired([&n], t0 + Duration::from_secs(5)),
            Vec::<NodeId>::new()
        );
        assert_eq!(s.expired([&n], t0 + Duration::from_secs(6)), vec![n]);
    }
}
