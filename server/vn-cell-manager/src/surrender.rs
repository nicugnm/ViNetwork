// SPDX-License-Identifier: MIT OR Apache-2.0
//! # Lease surrenders the cell manager owes the log (W6code-2)
//!
//! A worker gives a Cell lease back with one `CellLeaseRelease` (a drained Cell, settled or not, or a FAULTED one,
//! ADR-0001 I1, ADR-0003 §D3) and drops the Cell at once. Until the release is in the log the cell manager still
//! names that worker as the holder, so a surrender that is dropped on the floor leaves the Cell with no simulation
//! and no checkpoint for as long as the worker lives. This table makes sure none is: every surrender the bus admits
//! (it came from the current holder, at the current epoch: rule `lease: required`) is recorded here **before** any
//! work is attempted, applied by one task at a time per Cell, and retried with a capped backoff until the log takes
//! it or the lease is no longer the one surrendered (released, fenced or re-granted meanwhile).
//!
//! Bounds: one entry per Cell (a Cell has one holder and one lease epoch at a time, so a repeated surrender of the
//! same lease changes nothing, and a surrender of a newer lease replaces the older entry). The table is therefore
//! never larger than the lease table; no per-message budget applies (the old request budget, when exhausted, dropped
//! surrenders silently).
//!
//! `[INVENTED]` values: first retry after 200 ms, doubling to at most 5 s.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use vn_bus::msg::ReleaseReason;
use vn_types::{CellId, CellLeaseToken, NodeId};

/// First retry of a surrender the log did not take (`[INVENTED]`).
pub const SURRENDER_RETRY_MIN: Duration = Duration::from_millis(200);
/// Longest wait between two retries (`[INVENTED]`).
pub const SURRENDER_RETRY_MAX: Duration = Duration::from_secs(5);

/// One surrendered lease the log has not taken yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Surrender {
    /// The surrendered lease.
    pub token: CellLeaseToken,
    /// The holder that surrendered it.
    pub node: NodeId,
    /// Why (a settled drain migrates at the same continuity; anything else is swept).
    pub reason: ReleaseReason,
    /// Failed attempts so far.
    pub attempts: u32,
    inflight: bool,
    next_try: Instant,
}

/// What [`Surrenders::offer`] did with a surrender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offered {
    /// Recorded: apply it now.
    New,
    /// The same lease is already recorded (a repeated frame): nothing to do.
    Duplicate,
    /// An older lease of the Cell is recorded: this one is newer, so it replaced it (apply it now).
    Replaced,
    /// A newer lease of the Cell is recorded: this one is older and ignored.
    Older,
}

/// The surrenders not yet in the log, by Cell (see the module docs).
#[derive(Debug, Default)]
pub struct Surrenders {
    pending: BTreeMap<CellId, Surrender>,
}

impl Surrenders {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the surrender of `token` by `node` at `now`.
    pub fn offer(
        &mut self,
        token: CellLeaseToken,
        node: NodeId,
        reason: ReleaseReason,
        now: Instant,
    ) -> Offered {
        let fresh = Surrender {
            token,
            node,
            reason,
            attempts: 0,
            inflight: false,
            next_try: now,
        };
        match self.pending.get_mut(&token.cell) {
            None => {
                self.pending.insert(token.cell, fresh);
                Offered::New
            }
            Some(s) if s.token == token => Offered::Duplicate,
            Some(s) if s.token.lease_epoch < token.lease_epoch => {
                *s = fresh;
                Offered::Replaced
            }
            Some(_) => Offered::Older,
        }
    }

    /// Starts an attempt for `cell` if one is pending, none is running and its retry is due at `now`; returns it.
    pub fn start(&mut self, cell: CellId, now: Instant) -> Option<Surrender> {
        let s = self.pending.get_mut(&cell)?;
        if s.inflight || s.next_try > now {
            return None;
        }
        s.inflight = true;
        Some(*s)
    }

    /// The surrender of `token` is in the log, or moot (the lease moved on): forget it.
    pub fn done(&mut self, token: CellLeaseToken) {
        if self
            .pending
            .get(&token.cell)
            .is_some_and(|s| s.token == token)
        {
            self.pending.remove(&token.cell);
        }
    }

    /// The attempt for `token` failed at `now`: retried after a backoff (returned).
    pub fn failed(&mut self, token: CellLeaseToken, now: Instant) -> Option<Duration> {
        let s = self
            .pending
            .get_mut(&token.cell)
            .filter(|s| s.token == token)?;
        s.inflight = false;
        s.attempts = s.attempts.saturating_add(1);
        let wait = backoff(s.attempts);
        s.next_try = now.checked_add(wait).unwrap_or(now);
        Some(wait)
    }

    /// Cells whose next attempt is due at `now` (pending, not running).
    pub fn due(&self, now: Instant) -> Vec<CellId> {
        self.pending
            .iter()
            .filter(|(_, s)| !s.inflight && s.next_try <= now)
            .map(|(c, _)| *c)
            .collect()
    }

    /// True if the surrender of `token` is pending (recorded, not yet in the log).
    pub fn pending(&self, token: CellLeaseToken) -> bool {
        self.pending
            .get(&token.cell)
            .is_some_and(|s| s.token == token)
    }

    /// Number of pending surrenders.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// True if none is pending.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// The wait before retry number `attempts` (1-based): 200 ms doubling, capped at 5 s.
fn backoff(attempts: u32) -> Duration {
    let factor = 1u32
        .checked_shl(attempts.saturating_sub(1).min(16))
        .unwrap_or(u32::MAX);
    SURRENDER_RETRY_MIN
        .checked_mul(factor)
        .unwrap_or(SURRENDER_RETRY_MAX)
        .min(SURRENDER_RETRY_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_types::LeaseEpoch;

    fn tok(cell: u32, epoch: u32) -> CellLeaseToken {
        CellLeaseToken {
            cell: CellId::new(cell),
            lease_epoch: LeaseEpoch::new(epoch),
        }
    }

    #[test]
    fn a_surrender_is_kept_until_done_and_retried_with_a_capped_backoff() {
        let t0 = Instant::now();
        let n = NodeId::new(7);
        let mut s = Surrenders::new();
        assert_eq!(
            s.offer(tok(1, 3), n, ReleaseReason::Faulted, t0),
            Offered::New
        );
        // A repeated frame while it is pending changes nothing (no second attempt).
        assert_eq!(
            s.offer(tok(1, 3), n, ReleaseReason::Faulted, t0),
            Offered::Duplicate
        );
        let a = s.start(CellId::new(1), t0).unwrap();
        assert_eq!((a.token, a.node, a.attempts), (tok(1, 3), n, 0));
        assert!(
            s.start(CellId::new(1), t0).is_none(),
            "one attempt at a time"
        );
        assert!(s.due(t0).is_empty());
        // The log refused it: retried after 200 ms, 400 ms, ... at most 5 s; never forgotten.
        let mut now = t0;
        let mut waits = Vec::new();
        for _ in 0..8 {
            let w = s.failed(tok(1, 3), now).unwrap();
            waits.push(w.as_millis());
            assert!(
                s.start(CellId::new(1), now).is_none(),
                "not before its retry"
            );
            now += w;
            assert_eq!(s.due(now), vec![CellId::new(1)]);
            assert!(s.start(CellId::new(1), now).is_some());
        }
        assert_eq!(waits, [200, 400, 800, 1600, 3200, 5000, 5000, 5000]);
        assert!(s.pending(tok(1, 3)));
        s.done(tok(1, 3));
        assert!(s.is_empty());
    }

    #[test]
    fn one_entry_per_cell_newest_lease_wins() {
        let t0 = Instant::now();
        let mut s = Surrenders::new();
        let (a, b) = (NodeId::new(1), NodeId::new(2));
        assert_eq!(
            s.offer(tok(4, 2), a, ReleaseReason::Migrated, t0),
            Offered::New
        );
        assert_eq!(
            s.offer(tok(4, 5), b, ReleaseReason::Released, t0),
            Offered::Replaced
        );
        assert_eq!(
            s.offer(tok(4, 2), a, ReleaseReason::Migrated, t0),
            Offered::Older
        );
        assert_eq!(s.len(), 1);
        // A stale `done`/`failed` for the replaced lease does not touch the newer entry.
        s.done(tok(4, 2));
        assert!(s.failed(tok(4, 2), t0).is_none());
        assert!(s.pending(tok(4, 5)));
        let x = s.start(CellId::new(4), t0).unwrap();
        assert_eq!((x.node, x.reason), (b, ReleaseReason::Released));
        // Bounded by the Cells: a thousand repeats of a hundred surrenders keep a hundred entries.
        for _ in 0..1000 {
            for c in 100..200u32 {
                s.offer(tok(c, 1), a, ReleaseReason::Faulted, t0);
            }
        }
        assert_eq!(s.len(), 101);
    }
}
