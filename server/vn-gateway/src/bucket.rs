// SPDX-License-Identifier: MIT OR Apache-2.0
//! Token buckets for inbound caps and rates (contracts §5.11; ADR-0006 `rate`/`burst`).
//!
//! The relay has an identical primitive; role crates may not depend on each other (contracts B2), so this small
//! copy lives here until a shared home in `core/` exists (NEEDS).

use std::time::{Duration, Instant};

/// A refill rate and burst, in tokens.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rate {
    /// Tokens per second.
    pub per_sec: f64,
    /// Capacity.
    pub burst: f64,
}

impl Rate {
    /// `per_sec` tokens per second, capacity `burst`.
    pub const fn new(per_sec: f64, burst: f64) -> Self {
        Self { per_sec, burst }
    }

    /// `per_sec` with a burst of `secs` seconds' worth (§5.11 "2 s burst").
    pub fn with_burst_secs(per_sec: f64, secs: f64) -> Self {
        Self {
            per_sec,
            burst: per_sec * secs,
        }
    }

    /// `count` per `window` with burst `count`.
    pub fn per_window(count: f64, window: Duration) -> Self {
        let s = window.as_secs_f64();
        Self {
            per_sec: if s > 0.0 { count / s } else { count },
            burst: count,
        }
    }
}

/// One token bucket; the rate is passed per call.
#[derive(Debug, Clone, Copy)]
pub struct TokenBucket {
    tokens: f64,
    last: Option<Instant>,
}

impl TokenBucket {
    /// A full bucket.
    pub fn full(rate: Rate) -> Self {
        Self {
            tokens: rate.burst,
            last: None,
        }
    }

    /// An empty bucket that starts refilling at `now`.
    pub fn empty(now: Instant) -> Self {
        Self {
            tokens: 0.0,
            last: Some(now),
        }
    }

    fn refill(&mut self, rate: Rate, now: Instant) {
        if let Some(last) = self.last {
            let dt = now.saturating_duration_since(last).as_secs_f64();
            self.tokens = (self.tokens + dt * rate.per_sec).min(rate.burst);
        }
        self.last = Some(now);
    }

    /// Takes `cost` tokens if available.
    pub fn try_take(&mut self, rate: Rate, cost: f64, now: Instant) -> bool {
        self.refill(rate, now);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }

    /// Tokens available at `now`.
    pub fn available(&mut self, rate: Rate, now: Instant) -> f64 {
        self.refill(rate, now);
        self.tokens
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refill_and_burst() {
        let r = Rate::with_burst_secs(60.0, 2.0);
        assert!((r.burst - 120.0).abs() < 1e-9);
        let t = Instant::now();
        let mut b = TokenBucket::full(r);
        assert!(b.try_take(r, 120.0, t));
        assert!(!b.try_take(r, 1.0, t));
        assert!(b.try_take(r, 6.0, t + Duration::from_millis(100)));
        let mut e = TokenBucket::empty(t);
        assert!(!e.try_take(r, 1.0, t));
        assert!(e.try_take(r, 1.0, t + Duration::from_millis(20)));
    }
}
