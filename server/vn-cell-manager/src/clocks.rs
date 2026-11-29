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
//! The heartbeat's one-way delay is not subtracted `[ASSUMED]`: in a cluster of one it is UDS microseconds, far
//! below the 5 ms warning. `TODO(M3)`: subtract half the measured RTT on cross-host links.
//!
//! Sans-IO: every function takes the local instant and both positions, so tests are deterministic.

use std::collections::BTreeMap;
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

/// One node's clock as the cell manager measures it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NodeClock {
    /// The newest offset node − cm in µs.
    pub offset_us: i64,
    /// The drift over the last completed window, in ppm (`None` until one window completed).
    pub drift_ppm: Option<f64>,
    /// True while the last completed window measured drift above [`MAX_DRIFT_PPM`].
    pub drifting: bool,
    window_start: Instant,
    window_offset_us: i64,
    last_warn: Option<Instant>,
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
            drift_ppm: None,
            drifting: false,
            window_start: at,
            window_offset_us: offset_us,
            last_warn: None,
        });
        c.offset_us = offset_us;
        let mut verdict = ClockVerdict {
            offset_us,
            drift_ppm: None,
            warn_offset: false,
            drift_changed: None,
        };
        let elapsed = at.saturating_duration_since(c.window_start);
        if elapsed >= DRIFT_WINDOW {
            let elapsed_us = elapsed.as_secs_f64() * 1e6;
            #[allow(clippy::cast_precision_loss)] // µs offsets far below 2^52
            let moved = offset_us.saturating_sub(c.window_offset_us) as f64;
            let ppm = moved / elapsed_us * 1e6;
            let drifting = ppm.abs() > MAX_DRIFT_PPM;
            if drifting != c.drifting {
                verdict.drift_changed = Some(drifting);
            }
            c.drifting = drifting;
            c.drift_ppm = Some(ppm);
            c.window_start = at;
            c.window_offset_us = offset_us;
            verdict.drift_ppm = Some(ppm);
        }
        if offset_us.saturating_abs() > OFFSET_WARN_US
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

    #[test]
    fn offsets_warn_at_5ms_but_never_refuse() {
        let mut b = ClockBook::new();
        let t = Instant::now();
        let v = b.observe(N, 1_000_000 + 4_000, 1_000_000, t);
        assert_eq!(v.offset_us, 4_000);
        assert!(!v.warn_offset);
        let v = b.observe(N, 2_000_000 + 6_000, 2_000_000, t + Duration::from_secs(1));
        assert!(v.warn_offset, "above 5 ms warns");
        // Rate-limited.
        let v = b.observe(N, 3_000_000 + 6_000, 3_000_000, t + Duration::from_secs(2));
        assert!(!v.warn_offset);
        // 2 ms over 11 s is ≈182 ppm: within bounds.
        let v = b.observe(
            N,
            12_000_000 + 6_000,
            12_000_000,
            t + Duration::from_secs(11),
        );
        assert!((v.drift_ppm.unwrap() - 181.8).abs() < 1.0);
        assert!(!b.is_drifting(N));
        // A constant offset is not drift.
        let v = b.observe(
            N,
            30_000_000 + 6_000,
            30_000_000,
            t + Duration::from_secs(29),
        );
        assert!(v.drift_ppm.unwrap().abs() < 1.0);
    }

    #[test]
    fn drift_above_1000_ppm_refuses_and_recovers() {
        let mut b = ClockBook::new();
        let t = Instant::now();
        b.observe(N, 0, 0, t);
        // 10 s of cm time, the node gained 15 ms: 1,500 ppm.
        let v = b.observe(N, 10_015_000, 10_000_000, t + Duration::from_secs(10));
        assert_eq!(v.drift_changed, Some(true));
        assert!((v.drift_ppm.unwrap() - 1_500.0).abs() < 1.0);
        assert!(b.is_drifting(N));
        // 500 ppm over the next window: within bounds again.
        let v = b.observe(N, 20_020_000, 20_000_000, t + Duration::from_secs(20));
        assert_eq!(v.drift_changed, Some(false));
        assert!(!b.is_drifting(N));
        // Slow clocks drift too.
        let v = b.observe(N, 29_000_000, 30_000_000, t + Duration::from_secs(30));
        assert_eq!(v.drift_changed, Some(true));
        b.remove(N);
        assert!(!b.is_drifting(N));
    }

    #[test]
    fn short_windows_do_not_measure() {
        let mut b = ClockBook::new();
        let t = Instant::now();
        b.observe(N, 0, 0, t);
        let v = b.observe(N, 1_000_000, 0, t + Duration::from_secs(1));
        assert_eq!(v.drift_ppm, None);
        assert!(!b.is_drifting(N));
    }
}
