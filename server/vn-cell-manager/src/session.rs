// SPDX-License-Identifier: MIT OR Apache-2.0
//! Node sessions and heartbeats (contracts §5.4; ADR-0003 §D3, §D13).
//!
//! - A **1 s heartbeat** renews all of a node's leases; **TTL 5 s**; a node unacknowledged for **4 s** fences
//!   itself; reassignment only **≥ 6 s** after the last acknowledged heartbeat `[INVENTED]` values.
//! - Sessions live in the leader's memory and are **never logged** ("never renewals", §5.4); only grants,
//!   revocations and expiries are. After a cell-manager restart every session is unknown, so the restart instant
//!   counts as every node's last acknowledgement: nothing is reassigned until 6 s after the restart, by which time
//!   every old holder has fenced itself (4 s).
//! - Leases use **local monotonic time** (B8); [`Clock`] makes it injectable so tests are deterministic.

use std::collections::BTreeMap;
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
    /// Wall-clock time (ticks are derived from it and the world's t0).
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
}

impl ManualClock {
    /// A clock starting at wall time `wall`.
    pub fn new(wall: UnixMillis) -> Self {
        Self {
            base: Instant::now(),
            wall_base: wall,
            offset: Mutex::new(Duration::ZERO),
        }
    }
    /// Advances both clocks by `d`.
    pub fn advance(&self, d: Duration) {
        let mut o = self.offset.lock().unwrap_or_else(PoisonError::into_inner);
        *o = o.saturating_add(d);
    }
    fn offset(&self) -> Duration {
        *self.offset.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        self.base.checked_add(self.offset()).unwrap_or(self.base)
    }
    fn wall(&self) -> UnixMillis {
        self.wall_base.saturating_add(self.offset())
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
}

impl NodeSessions {
    /// An empty table for a cell manager that started at `started_at`.
    pub fn new(started_at: Instant) -> Self {
        Self {
            started_at,
            sessions: BTreeMap::new(),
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
        self.sessions.insert(
            node,
            Session {
                last_ack: now,
                last_seq: seq,
            },
        );
        Ok(())
    }

    /// The last acknowledgement of `node`; the cell manager's start if it never heartbeated since.
    pub fn last_ack(&self, node: NodeId) -> Instant {
        self.sessions
            .get(&node)
            .map_or(self.started_at, |s| s.last_ack)
    }

    /// True while `node`'s leases are renewed (`now − last_ack ≤ TTL`).
    pub fn is_live(&self, node: NodeId, now: Instant) -> bool {
        self.sessions
            .get(&node)
            .is_some_and(|s| now.saturating_duration_since(s.last_ack) <= LEASE_TTL)
    }

    /// True once `node`'s leases may be given to another node (`now − last_ack ≥ 6 s`).
    pub fn may_reassign(&self, node: NodeId, now: Instant) -> bool {
        now.saturating_duration_since(self.last_ack(node)) >= REASSIGN_AFTER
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

    /// Forgets `node` (deny-listed or expired).
    pub fn remove(&mut self, node: NodeId) {
        self.sessions.remove(&node);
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
