// SPDX-License-Identifier: MIT OR Apache-2.0
//! The REBIND attempt sketch (ADR-0002 rev 4 §D2.5 step 1; contracts T9): a count-min sketch over
//! `(session_id, gen)` in 5 s windows, ≈512 KB `[INVENTED]`, that drops tickets above 4 per 5 s **before**
//! forwarding, so one ticket sprayed from any number of spoofed sources costs the gateway at most four AEAD opens
//! per window.
//!
//! Count-min never under-counts, so the limit can only be *stricter* than intended (a collision with a busy key);
//! with 4 rows × 65,536 counters and a random per-process hash key that is negligible below ≈64k concurrent keys.
//! Windows are tumbling (cleared every window); a burst straddling a boundary can see up to 2 × limit, which the
//! gateway's own per-session bucket (≤6 attempts per 5 s, §D2.5 step 2) absorbs.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash};
use std::time::{Duration, Instant};

/// Rows of the sketch.
pub const DEPTH: usize = 4;

/// A count-min sketch with tumbling windows.
#[derive(Debug)]
pub struct AttemptSketch {
    rows: Vec<u16>,
    width_mask: usize,
    width: usize,
    hasher: RandomState,
    window: Duration,
    window_start: Instant,
    limit: u16,
}

impl AttemptSketch {
    /// `2^width_bits` counters per row (clamped to 8..=20), `limit` attempts per `window`.
    pub fn new(width_bits: u32, window: Duration, limit: u16, now: Instant) -> Self {
        let width = 1usize << width_bits.clamp(8, 20);
        Self {
            rows: vec![0; width.saturating_mul(DEPTH)],
            width_mask: width.saturating_sub(1),
            width,
            hasher: RandomState::new(),
            window,
            window_start: now,
            limit,
        }
    }

    fn roll(&mut self, now: Instant) {
        if now.saturating_duration_since(self.window_start) >= self.window {
            self.rows.fill(0);
            self.window_start = now;
        }
    }

    /// Counts one attempt for `key` and returns `true` if it is within the limit (forward it), `false` if it is
    /// over (drop it).
    pub fn admit<K: Hash>(&mut self, key: &K, now: Instant) -> bool {
        self.roll(now);
        let h = self.hasher.hash_one(key);
        let h1 = usize::try_from(h).unwrap_or(0);
        let h2 = usize::try_from(h.rotate_left(32) | 1).unwrap_or(1);
        let mut min = u16::MAX;
        for row in 0..DEPTH {
            let col = h1.wrapping_add(row.wrapping_mul(h2)) & self.width_mask;
            let idx = row.saturating_mul(self.width).saturating_add(col);
            if let Some(c) = self.rows.get_mut(idx) {
                *c = c.saturating_add(1);
                min = min.min(*c);
            }
        }
        min <= self.limit
    }

    /// Memory held by the counters, in bytes.
    pub fn memory_bytes(&self) -> usize {
        self.rows.len().saturating_mul(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_per_window_then_drop_then_reset() {
        let t0 = Instant::now();
        let mut s = AttemptSketch::new(16, Duration::from_secs(5), 4, t0);
        assert_eq!(s.memory_bytes(), 512 * 1024);
        let key = (42u64, 7u16);
        for _ in 0..4 {
            assert!(s.admit(&key, t0));
        }
        assert!(!s.admit(&key, t0 + Duration::from_secs(1)));
        assert!(!s.admit(&key, t0 + Duration::from_millis(4999)));
        // Other keys are unaffected.
        assert!(s.admit(&(43u64, 7u16), t0));
        // A new window resets.
        assert!(s.admit(&key, t0 + Duration::from_secs(5)));
    }
}
