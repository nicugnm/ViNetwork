// SPDX-License-Identifier: MIT OR Apache-2.0
//! Integer token buckets (milli-tokens), driven by a monotonic millisecond clock.

use crate::limits::RateSpec;

/// One bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenBucket {
    milli: u64,
    last_ms: u64,
    spec: RateSpec,
}

impl TokenBucket {
    /// A full bucket at `now_ms`.
    pub fn new(spec: RateSpec, now_ms: u64) -> Self {
        Self {
            milli: u64::from(spec.burst).saturating_mul(1000),
            last_ms: now_ms,
            spec,
        }
    }

    fn refill(&mut self, now_ms: u64) {
        let elapsed = now_ms.saturating_sub(self.last_ms);
        // per_s tokens per second = per_s milli-tokens per millisecond.
        let cap = u64::from(self.spec.burst).saturating_mul(1000);
        self.milli = self
            .milli
            .saturating_add(elapsed.saturating_mul(u64::from(self.spec.per_s)))
            .min(cap);
        self.last_ms = self.last_ms.max(now_ms);
    }

    /// Takes one token, or returns the milliseconds until one is available.
    pub fn take(&mut self, now_ms: u64) -> Result<(), u64> {
        self.refill(now_ms);
        if self.milli >= 1000 {
            self.milli = self.milli.saturating_sub(1000);
            Ok(())
        } else {
            let missing = 1000u64.saturating_sub(self.milli);
            Err(missing.div_ceil(u64::from(self.spec.per_s).max(1)))
        }
    }

    /// Returns one token (a call refused after taking it, e.g. by the pending cap).
    pub fn give_back(&mut self) {
        let cap = u64::from(self.spec.burst).saturating_mul(1000);
        self.milli = self.milli.saturating_add(1000).min(cap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_sustained_rate() {
        let spec = RateSpec {
            per_s: 200,
            burst: 400,
        };
        let mut b = TokenBucket::new(spec, 0);
        for _ in 0..400 {
            b.take(0).unwrap();
        }
        let wait = b.take(0).unwrap_err();
        assert_eq!(wait, 5); // 1 token at 0.2 tokens/ms
        assert!(b.take(4).is_err());
        assert!(b.take(5).is_ok());
        // One second later: 200 more.
        let mut n = 0;
        while b.take(1005).is_ok() {
            n += 1;
        }
        assert_eq!(n, 200);
    }

    #[test]
    fn clock_going_backwards_is_harmless() {
        let mut b = TokenBucket::new(RateSpec { per_s: 1, burst: 1 }, 1000);
        b.take(1000).unwrap();
        assert!(b.take(10).is_err());
        assert!(b.take(2000).is_ok());
    }
}
