// SPDX-License-Identifier: MIT OR Apache-2.0
//! Per-node clock checks (contracts §3.3 B8; ADR-0003 §D3 "Clocks (B8): drift ≤1,000 ppm; per-node tick offset (warn
//! at 5 ms)").
//!
//! Every `NodeHeartbeat` carries the node's tick and its sub-tick phase, i.e. the node's position on the world
//! timeline `t − t0` (contracts §2.5). The cell manager compares it with its own position, taken from its **local
//! monotonic** clock anchored once to the logged t0 (so a wall-clock step on the cm host is not mistaken for drift):
//!
//! - **offset** = node − cm in µs. Above [`OFFSET_WARN_US`] the cell manager warns (rate-limited); an offset never
//!   refuses anything ("refuse leases only on drift").
//! - **drift** = the slope of the offset over ≥ [`DRIFT_WINDOW`] of local monotonic time, in ppm. Above
//!   [`MAX_DRIFT_PPM`] the node is refused new leases until a later window measures it within bounds again, because
//!   lease safety (4 s self-fence vs 6 s reassignment, §5.4) assumes both clocks run at the same rate.
//!
//! **Minimum-delay filter (T4code-22).** A heartbeat that waited in a queue (a loaded or debug-build cm) arrives with
//! the node's position from its send time, so its offset reads lower by the delay; one late sample at a window edge
//! read as 45,000 ppm of drift for an honest idle worker. Delays are never negative, so the least-delayed sample of a
//! [`BUCKET`] (the one with the **largest** offset) is the estimate of that bucket, and drift is the slope between the
//! oldest and the newest bucket estimates ≥ [`DRIFT_WINDOW`] apart. Offset warnings use the same estimate.
//!
//! The heartbeat's one-way delay is not subtracted `[ASSUMED]`: in a cluster of one it is UDS microseconds, far
//! below the 5 ms warning. `TODO(M3)`: subtract half the measured RTT on cross-host links.
//!
//! Sans-IO: every function takes the local instant and both positions, so tests are deterministic.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use vn_types::NodeId;

/// Offset magnitude above which the cell manager warns (B8: 5 ms).
pub const OFFSET_WARN_US: i64 = 5_000;
/// Rate drift above which a node is refused new leases (B8: 1,000 ppm `[INVENTED]` in the contract).
pub const MAX_DRIFT_PPM: f64 = 1_000.0;
/// Shortest window over which drift is measured `[INVENTED]`: with ≤1 ms sampling jitter it resolves 100 ppm.
pub const DRIFT_WINDOW: Duration = Duration::from_secs(10);
/// Least time between two offset warnings for one node `[INVENTED]`.
pub const WARN_EVERY: Duration = Duration::from_secs(30);
/// Most nodes tracked (the node-session cap).
pub const MAX_TRACKED: usize = crate::session::MAX_SESSIONS;
/// Width of one minimum-delay bucket `[INVENTED]` (heartbeats every ~1 s give a few samples per bucket).
pub const BUCKET: Duration = Duration::from_secs(2);
/// Buckets kept: the drift window plus two.
const MAX_BUCKETS: usize = (DRIFT_WINDOW.as_secs() / BUCKET.as_secs()) as usize + 2;

/// The least-delayed sample of one bucket.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Best {
    start: Instant,
    offset_us: i64,
    at: Instant,
}

/// One node's clock as the cell manager measures it.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeClock {
    /// The newest raw offset node − cm in µs.
    pub offset_us: i64,
    /// The minimum-delay estimate of the offset (the current bucket's largest offset), in µs.
    pub best_offset_us: i64,
    /// The drift over the last completed window, in ppm (`None` until one window completed).
    pub drift_ppm: Option<f64>,
    /// True while the last completed window measured drift above [`MAX_DRIFT_PPM`].
    pub drifting: bool,
    buckets: VecDeque<Best>,
    last_warn: Option<Instant>,
    /// True once a bucket completed (offset warnings wait for it, ADR-0012 F5).
    primed: bool,
}

/// What one sample showed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClockVerdict {
    /// The offset node − cm in µs.
    pub offset_us: i64,
    /// Drift of the window this sample completed, if it completed one.
    pub drift_ppm: Option<f64>,
    /// Warn about the offset now (rate-limited).
    pub warn_offset: bool,
    /// The node's drift state changed with this sample (`Some(true)`: now drifting; `Some(false)`: recovered).
    pub drift_changed: Option<bool>,
}

/// Clock state of every node with a session.
#[derive(Debug, Default)]
pub struct ClockBook {
    nodes: BTreeMap<NodeId, NodeClock>,
}

impl ClockBook {
    /// An empty book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one sample: the node says it is at `node_us` on the world timeline, the cell manager is at `cm_us`,
    /// measured at local instant `at`.
    pub fn observe(&mut self, node: NodeId, node_us: i64, cm_us: i64, at: Instant) -> ClockVerdict {
        let offset_us = node_us.saturating_sub(cm_us);
        if !self.nodes.contains_key(&node) && self.nodes.len() >= MAX_TRACKED {
            // Bounded: an untracked node is simply not drift-checked (its leases are still TTL-bound).
            return ClockVerdict {
                offset_us,
                drift_ppm: None,
                warn_offset: false,
                drift_changed: None,
            };
        }
        let c = self.nodes.entry(node).or_insert(NodeClock {
            offset_us,
            best_offset_us: offset_us,
            drift_ppm: None,
            drifting: false,
            buckets: VecDeque::new(),
            last_warn: None,
            primed: false,
        });
        c.offset_us = offset_us;
        let mut verdict = ClockVerdict {
            offset_us,
            drift_ppm: None,
            warn_offset: false,
            drift_changed: None,
        };
        // Minimum-delay filter: the largest offset of the current bucket. A sample after the bucket's width opens
        // the next bucket and completes this one.
        let open = c
            .buckets
            .back()
            .is_some_and(|b| at.saturating_duration_since(b.start) < BUCKET);
        let mut completed = None;
        match c.buckets.back_mut() {
            Some(b) if open => {
                if offset_us > b.offset_us {
                    b.offset_us = offset_us;
                    b.at = at;
                }
            }
            _ => {
                completed = c.buckets.back().copied();
                c.buckets.push_back(Best {
                    start: at,
                    offset_us,
                    at,
                });
                while c.buckets.len() > MAX_BUCKETS {
                    c.buckets.pop_front();
                }
            }
        }
        // The offset estimate: the last completed bucket's (the open one may hold only a late sample so far).
        if let Some(b) = completed {
            c.best_offset_us = b.offset_us;
            c.primed = true;
        } else if c.buckets.len() == 1
            && let Some(b) = c.buckets.back()
        {
            c.best_offset_us = b.offset_us;
        }
        // Drift: the just-completed bucket against the window's first bucket, once ≥ DRIFT_WINDOW apart.
        if let (Some(first), Some(last)) = (c.buckets.front().copied(), completed)
            && last.start > first.start
            && last.at.saturating_duration_since(first.at) >= DRIFT_WINDOW
        {
            let elapsed_us = last.at.saturating_duration_since(first.at).as_secs_f64() * 1e6;
            #[allow(clippy::cast_precision_loss)] // µs offsets far below 2^52
            let moved = last.offset_us.saturating_sub(first.offset_us) as f64;
            let ppm = moved / elapsed_us * 1e6;
            let drifting = ppm.abs() > MAX_DRIFT_PPM;
            if drifting != c.drifting {
                verdict.drift_changed = Some(drifting);
            }
            c.drifting = drifting;
            c.drift_ppm = Some(ppm);
            verdict.drift_ppm = Some(ppm);
            // The next window starts at this measurement's bucket.
            while c.buckets.front().is_some_and(|b| b.start < last.start) {
                c.buckets.pop_front();
            }
        }
        // ADR-0012 F5: no warning from an unprimed first bucket. A node's first samples (a replacement's first
        // heartbeat, queued behind its start-up) carry one-way delay the minimum-delay filter has not seen past yet;
        // the warning waits for the first completed bucket's estimate.
        if c.primed
            && c.best_offset_us.saturating_abs() > OFFSET_WARN_US
            && c.last_warn
                .is_none_or(|w| at.saturating_duration_since(w) >= WARN_EVERY)
        {
            c.last_warn = Some(at);
            verdict.warn_offset = true;
        }
        verdict
    }

    /// True while `node` measured drift above [`MAX_DRIFT_PPM`] (refused new leases).
    pub fn is_drifting(&self, node: NodeId) -> bool {
        self.nodes.get(&node).is_some_and(|c| c.drifting)
    }

    /// The node's clock state.
    pub fn get(&self, node: NodeId) -> Option<&NodeClock> {
        self.nodes.get(&node)
    }

    /// Forgets a node (its session ended).
    pub fn remove(&mut self, node: NodeId) {
        self.nodes.remove(&node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: NodeId = NodeId::new(7);

    fn s(t: Instant, secs: u64) -> Instant {
        t + Duration::from_secs(secs)
    }

    /// One heartbeat per second for `secs` seconds from `from`, the node's offset growing by `ppm`, starting at
    /// `offset0` µs. Returns the verdicts.
    fn beats(
        b: &mut ClockBook,
        t: Instant,
        from: u64,
        secs: u64,
        offset0: i64,
        ppm: i64,
    ) -> Vec<ClockVerdict> {
        (from..from + secs)
            .map(|i| {
                let cm_us = i64::try_from(i).unwrap() * 1_000_000;
                let offset = offset0 + ppm * i64::try_from(i - from).unwrap();
                b.observe(N, cm_us + offset, cm_us, s(t, i))
            })
            .collect()
    }

    #[test]
    fn offsets_warn_at_5ms_but_never_refuse() {
        let mut b = ClockBook::new();
        let t = Instant::now();
        let v = b.observe(N, 1_000_000 + 4_000, 1_000_000, t);
        assert_eq!(v.offset_us, 4_000);
        assert!(!v.warn_offset);
        let v = b.observe(N, 2_000_000 + 6_000, 2_000_000, s(t, 1));
        assert!(
            !v.warn_offset,
            "the first bucket is not complete yet (ADR-0012 F5)"
        );
        let v = b.observe(N, 3_000_000 + 6_000, 3_000_000, s(t, 2));
        assert!(v.warn_offset, "above 5 ms warns once a bucket completed");
        // Rate-limited.
        let v = b.observe(N, 4_000_000 + 6_000, 4_000_000, s(t, 3));
        assert!(!v.warn_offset);
        // A constant 6 ms offset is not drift, and an offset never refuses.
        let vs = beats(&mut b, t, 4, 25, 6_000, 0);
        let ppm: Vec<f64> = vs.iter().filter_map(|v| v.drift_ppm).collect();
        assert!(!ppm.is_empty(), "a window completed");
        assert!(ppm.iter().all(|p| p.abs() < 1.0), "{ppm:?}");
        assert!(!b.is_drifting(N));
        // 182 ppm: within bounds.
        let vs = beats(&mut b, t, 29, 26, 6_000, 182);
        assert!(
            vs.iter()
                .filter_map(|v| v.drift_ppm)
                .any(|p| (p - 182.0).abs() < 2.0)
        );
        assert!(!b.is_drifting(N));
    }

    #[test]
    fn drift_above_1000_ppm_refuses_and_recovers() {
        let mut b = ClockBook::new();
        let t = Instant::now();
        // The node gains 1.5 ms per second: 1,500 ppm.
        let vs = beats(&mut b, t, 0, 16, 0, 1_500);
        let v = vs.iter().find(|v| v.drift_changed.is_some()).unwrap();
        assert_eq!(v.drift_changed, Some(true));
        assert!((v.drift_ppm.unwrap() - 1_500.0).abs() < 1.0);
        assert!(b.is_drifting(N));
        // 500 ppm over the next window: within bounds again.
        let vs = beats(&mut b, t, 16, 16, 24_000, 500);
        assert!(vs.iter().any(|v| v.drift_changed == Some(false)));
        assert!(!b.is_drifting(N));
        // Slow clocks drift too.
        let vs = beats(&mut b, t, 32, 16, 32_000, -1_500);
        assert!(vs.iter().any(|v| v.drift_changed == Some(true)));
        b.remove(N);
        assert!(!b.is_drifting(N));
    }

    /// ADR-0012 F5 (E5: `offset_us=-7433` at a replacement worker's first heartbeat, 13 ms after its start): a late
    /// first sample alone never warns; once the first bucket completes, the minimum-delay estimate (≈0 here) decides.
    #[test]
    fn an_unprimed_first_bucket_never_warns() {
        let mut b = ClockBook::new();
        let t = Instant::now();
        let v = b.observe(N, 1_000_000 - 7_433, 1_000_000, t);
        assert_eq!(v.offset_us, -7_433);
        assert!(!v.warn_offset, "a single late first sample");
        let vs = beats(&mut b, t, 1, 12, -40, 0);
        assert!(vs.iter().all(|v| !v.warn_offset), "on-time samples follow");
        assert!(b.get(N).unwrap().best_offset_us.abs() < 100);
        // A real offset is still reported, once primed.
        let mut b = ClockBook::new();
        let vs = beats(&mut b, t, 0, 4, 9_000, 0);
        assert!(!vs[0].warn_offset && !vs[1].warn_offset);
        assert!(
            vs.iter().any(|v| v.warn_offset),
            "a persistent 9 ms offset warns"
        );
    }

    #[test]
    fn short_windows_do_not_measure() {
        let mut b = ClockBook::new();
        let t = Instant::now();
        let vs = beats(&mut b, t, 0, 9, 0, 100_000);
        assert!(vs.iter().all(|v| v.drift_ppm.is_none()));
        assert!(!b.is_drifting(N));
    }

    /// T4code-22 regression: an honest idle worker whose heartbeats sometimes wait ~450 ms in the cm's queue (a
    /// loaded or debug-build cm) is not drifting. With single-sample windows, the late beat that closed a window read
    /// as about −43,000 ppm and refused the worker new leases (the reviewer saw 45,372 ppm).
    #[test]
    fn delayed_heartbeats_are_not_drift() {
        let mut b = ClockBook::new();
        let t = Instant::now();
        let mut worst: f64 = 0.0;
        for i in 0..=60u64 {
            // The node is exactly on time; the cm sees some beats 450 ms late (offset = −delay), including the beats
            // at 10 s, 30 s and 50 s that close single-sample windows.
            let late = (i % 10 == 0 && i % 20 != 0) || i % 7 == 3;
            let delay_us: i64 = if late { 450_000 } else { 300 };
            let node_us = i64::try_from(i).unwrap() * 1_000_000;
            let cm_us = node_us + delay_us;
            let at = s(t, i) + Duration::from_micros(u64::try_from(delay_us).unwrap());
            let v = b.observe(N, node_us, cm_us, at);
            if let Some(p) = v.drift_ppm {
                worst = worst.max(p.abs());
            }
            assert!(!b.is_drifting(N), "beat {i}: {v:?}");
        }
        assert!(worst < 100.0, "worst drift {worst} ppm");
        // The offset estimate is a bucket's least-delayed sample, not a late one.
        assert!(b.get(N).unwrap().best_offset_us.abs() < 1_000);
    }
}
