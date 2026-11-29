// SPDX-License-Identifier: MIT OR Apache-2.0
//! Token buckets and fixed-memory per-source limiters (ADR-0002 rev 4 §D10.2: per-IP buckets 4/s, burst 16
//! `[INVENTED]`; §D2.5 per-source REBIND bucket).
//!
//! [`HashedBuckets`] never allocates per source: a keyed hash of the source picks one of a fixed number of
//! buckets, so a spoofed flood from millions of addresses costs the same memory as one source. Collisions merge
//! sources into one bucket, which only ever makes the limiter *stricter* for the colliding sources (cheapest-first
//! admission prefers that over unbounded state). The hash key is random per process ([`RandomState`]), so an
//! attacker cannot aim collisions at a victim.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash};
use std::time::{Duration, Instant};

/// A refill rate and a burst size, in tokens.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rate {
    /// Tokens added per second.
    pub per_sec: f64,
    /// Bucket capacity.
    pub burst: f64,
}

impl Rate {
    /// A rate of `per_sec` tokens per second with capacity `burst`.
    pub const fn new(per_sec: f64, burst: f64) -> Self {
        Self { per_sec, burst }
    }

    /// "`count` per `window`" with a burst of `count` (e.g. T9's "3 per 5 s").
    pub fn per_window(count: f64, window: Duration) -> Self {
        let secs = window.as_secs_f64();
        let per_sec = if secs > 0.0 { count / secs } else { count };
        Self {
            per_sec,
            burst: count,
        }
    }
}

/// One token bucket. The rate is passed to every call so tables of buckets do not store it per entry.
#[derive(Debug, Clone, Copy)]
pub struct TokenBucket {
    tokens: f64,
    last: Option<Instant>,
}

impl TokenBucket {
    /// A full bucket (a new source starts with its burst).
    pub fn full(rate: Rate) -> Self {
        Self {
            tokens: rate.burst,
            last: None,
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

    /// Takes `cost` tokens even if that drives the bucket negative (used to charge work that was already done,
    /// e.g. bytes received); returns whether the bucket was in credit before.
    pub fn charge(&mut self, rate: Rate, cost: f64, now: Instant) -> bool {
        self.refill(rate, now);
        let ok = self.tokens >= cost;
        // Floor at -burst so a long excess does not need an equally long recovery.
        self.tokens = (self.tokens - cost).max(-rate.burst);
        ok
    }

    /// Tokens currently available (after refilling to `now`).
    pub fn available(&mut self, rate: Rate, now: Instant) -> f64 {
        self.refill(rate, now);
        self.tokens
    }
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    tokens: f32,
    /// Milliseconds since the table's epoch; `u64::MAX` = never used (full).
    last_ms: u64,
}

/// A fixed-size table of token buckets indexed by a keyed hash of the source.
#[derive(Debug)]
pub struct HashedBuckets {
    slots: Vec<Slot>,
    mask: usize,
    hasher: RandomState,
    epoch: Instant,
    rate: Rate,
}

impl HashedBuckets {
    /// A table of `2^bits` buckets (clamped to 4..=24 bits) sharing `rate`.
    pub fn new(bits: u32, rate: Rate, epoch: Instant) -> Self {
        let bits = bits.clamp(4, 24);
        let len = 1usize << bits;
        Self {
            slots: vec![
                Slot {
                    tokens: 0.0,
                    last_ms: u64::MAX,
                };
                len
            ],
            mask: len.saturating_sub(1),
            hasher: RandomState::new(),
            epoch,
            rate,
        }
    }

    /// The shared rate.
    pub fn rate(&self) -> Rate {
        self.rate
    }

    /// Takes one token for `key`.
    pub fn try_take<K: Hash>(&mut self, key: &K, now: Instant) -> bool {
        self.try_take_n(key, 1.0, now)
    }

    /// Takes `cost` tokens for `key`.
    pub fn try_take_n<K: Hash>(&mut self, key: &K, cost: f64, now: Instant) -> bool {
        let idx = usize::try_from(self.hasher.hash_one(key)).unwrap_or(0) & self.mask;
        let now_ms = u64::try_from(now.saturating_duration_since(self.epoch).as_millis())
            .unwrap_or(u64::MAX - 1);
        let rate = self.rate;
        let Some(slot) = self.slots.get_mut(idx) else {
            return false;
        };
        let mut tokens = if slot.last_ms == u64::MAX {
            rate.burst
        } else {
            let dt_ms = now_ms.saturating_sub(slot.last_ms);
            // u64 → f64 loses precision only beyond 2^53 ms (285k years).
            #[allow(clippy::cast_precision_loss)]
            let dt = dt_ms as f64 / 1000.0;
            (f64::from(slot.tokens) + dt * rate.per_sec).min(rate.burst)
        };
        let ok = tokens >= cost;
        if ok {
            tokens -= cost;
        }
        #[allow(clippy::cast_possible_truncation)]
        {
            slot.tokens = tokens as f32;
        }
        slot.last_ms = now_ms;
        ok
    }

    /// Memory held by the table, in bytes.
    pub fn memory_bytes(&self) -> usize {
        self.slots
            .len()
            .saturating_mul(core::mem::size_of::<Slot>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills_and_caps() {
        let rate = Rate::new(4.0, 16.0);
        let t0 = Instant::now();
        let mut b = TokenBucket::full(rate);
        for _ in 0..16 {
            assert!(b.try_take(rate, 1.0, t0));
        }
        assert!(!b.try_take(rate, 1.0, t0));
        // 250 ms later exactly one token is back.
        assert!(b.try_take(rate, 1.0, t0 + Duration::from_millis(250)));
        assert!(!b.try_take(rate, 1.0, t0 + Duration::from_millis(250)));
        // A long pause refills only to the burst.
        let later = t0 + Duration::from_secs(3600);
        assert!((b.available(rate, later) - 16.0).abs() < 1e-9);
    }

    #[test]
    fn per_window_rate() {
        let r = Rate::per_window(3.0, Duration::from_secs(5));
        assert!((r.per_sec - 0.6).abs() < 1e-12);
        assert!((r.burst - 3.0).abs() < 1e-12);
    }

    #[test]
    fn hashed_buckets_limit_one_source_not_others() {
        let t0 = Instant::now();
        let mut hb = HashedBuckets::new(16, Rate::new(4.0, 16.0), t0);
        let a = "10.0.0.1";
        let mut ok = 0;
        for _ in 0..100 {
            if hb.try_take(&a, t0) {
                ok += 1;
            }
        }
        assert_eq!(ok, 16);
        // Another source is (almost surely) in another slot and still has its burst.
        let mut other_ok = 0;
        for i in 0..50u32 {
            if hb.try_take(&("10.0.1.", i), t0) {
                other_ok += 1;
            }
        }
        assert!(other_ok >= 49, "{other_ok}");
        assert_eq!(hb.memory_bytes(), 65_536 * 16);
    }

    #[test]
    fn charge_goes_negative_but_floors() {
        let rate = Rate::new(1.0, 2.0);
        let t0 = Instant::now();
        let mut b = TokenBucket::full(rate);
        assert!(b.charge(rate, 1.0, t0));
        assert!(b.charge(rate, 1.0, t0));
        assert!(!b.charge(rate, 10.0, t0));
        assert!((b.available(rate, t0) + 2.0).abs() < 1e-9);
    }
}
