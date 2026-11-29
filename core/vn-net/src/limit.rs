// SPDX-License-Identifier: MIT OR Apache-2.0
//! Rate limits and inbound caps (contracts §5.11; ADR-0002 rev 4 §D10 item 2, §D2.5 steps 2-4).
//!
//! - [`TokenBucket`]: integer token bucket (milli-token resolution, deterministic, no floats).
//! - [`HashedBuckets`]: a fixed table of buckets indexed by a keyed hash of the source IP. It allocates nothing
//!   per source, so pre-validation traffic creates no state (§D10 item 4: "pre-validation failures only drain
//!   buckets, never create entries"). Collisions share a bucket; the key is random per process, so an attacker
//!   cannot aim at a victim's bucket.
//! - [`InboundCaps`]: the per-client caps of §5.11 (≤ 60 pps, ≤ 16 KB/s with a 2 s burst, OWNER/INPUT ≤ 8 KB/s;
//!   10 s of sustained excess → kick and security event). Only **authenticated** packets are charged, so a
//!   spoofer cannot get a victim kicked. [`InboundCaps::pre_auth`] is an optional pre-AEAD bucket that only
//!   drops; the M1 server does not use it per tuple, because spoofed garbage would drain it and starve the flow.

use std::hash::{BuildHasher, Hash};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Rate and burst of a bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketConfig {
    /// Refill rate in milli-tokens per second (so fractional rates such as 6 per 5 s are exact).
    pub milli_rate_per_sec: u64,
    /// Capacity in tokens.
    pub burst: u64,
}

impl BucketConfig {
    /// `rate` tokens per second with `burst` capacity.
    pub const fn new(rate_per_sec: u64, burst: u64) -> Self {
        Self {
            milli_rate_per_sec: rate_per_sec.saturating_mul(MILLI),
            burst,
        }
    }

    /// `tokens` per `period` with `burst` capacity (e.g. T9: 3 per 5 s).
    pub const fn per_period(tokens: u64, period: Duration, burst: u64) -> Self {
        let ms = period.as_millis() as u64;
        let ms = if ms == 0 { 1 } else { ms };
        let milli_rate_per_sec = match tokens
            .saturating_mul(MILLI)
            .saturating_mul(MILLI)
            .checked_div(ms)
        {
            Some(v) => v,
            None => 0,
        };
        Self {
            milli_rate_per_sec,
            burst,
        }
    }
}

const MILLI: u64 = 1000;

/// An integer token bucket. Starts full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBucket {
    cfg: BucketConfig,
    milli_tokens: u64,
    last: Option<Instant>,
}

impl TokenBucket {
    /// A full bucket.
    pub fn new(cfg: BucketConfig) -> Self {
        Self {
            cfg,
            milli_tokens: cfg.burst.saturating_mul(MILLI),
            last: None,
        }
    }

    /// The configuration.
    pub const fn config(&self) -> BucketConfig {
        self.cfg
    }

    /// Changes rate and burst, keeping the current fill (clamped).
    pub fn reconfigure(&mut self, cfg: BucketConfig) {
        self.cfg = cfg;
        self.milli_tokens = self.milli_tokens.min(cfg.burst.saturating_mul(MILLI));
    }

    fn refill(&mut self, now: Instant) {
        if let Some(last) = self.last {
            let us =
                u64::try_from(now.saturating_duration_since(last).as_micros()).unwrap_or(u64::MAX);
            // milli-tokens added = µs × milli-rate / 10^6.
            let add = us.saturating_mul(self.cfg.milli_rate_per_sec) / (MILLI * MILLI);
            let cap = self.cfg.burst.saturating_mul(MILLI);
            self.milli_tokens = self.milli_tokens.saturating_add(add).min(cap);
        }
        if self.last.is_none_or(|l| now > l) {
            self.last = Some(now);
        }
    }

    /// Takes `n` tokens if available.
    pub fn try_take(&mut self, now: Instant, n: u64) -> bool {
        self.refill(now);
        let need = n.saturating_mul(MILLI);
        if self.milli_tokens >= need {
            self.milli_tokens = self.milli_tokens.saturating_sub(need);
            true
        } else {
            false
        }
    }

    /// Whole tokens available now.
    pub fn available(&mut self, now: Instant) -> u64 {
        self.refill(now);
        self.milli_tokens / MILLI
    }

    /// Refills to capacity.
    pub fn reset(&mut self) {
        self.milli_tokens = self.cfg.burst.saturating_mul(MILLI);
    }
}

/// A fixed table of buckets keyed by a hash of the source IP (no per-source allocation).
#[derive(Debug)]
pub struct HashedBuckets {
    buckets: Vec<TokenBucket>,
    hasher: std::collections::hash_map::RandomState,
}

impl HashedBuckets {
    /// `slots` buckets (at least 1) with `cfg` each.
    pub fn new(slots: usize, cfg: BucketConfig) -> Self {
        Self {
            buckets: vec![TokenBucket::new(cfg); slots.max(1)],
            hasher: std::collections::hash_map::RandomState::new(),
        }
    }

    fn slot(&self, ip: &IpAddr) -> usize {
        let h = self.hasher.hash_one(ip);
        h.checked_rem(self.buckets.len() as u64).unwrap_or(0) as usize
    }

    /// Takes one token for `key`'s bucket.
    pub fn try_take<K: Hash>(&mut self, now: Instant, key: &K) -> bool {
        let h = self.hasher.hash_one(key);
        let i = h.checked_rem(self.buckets.len() as u64).unwrap_or(0) as usize;
        self.buckets.get_mut(i).is_some_and(|b| b.try_take(now, 1))
    }

    /// Takes one token for `ip`'s bucket.
    pub fn try_take_ip(&mut self, now: Instant, ip: &IpAddr) -> bool {
        let i = self.slot(ip);
        self.buckets.get_mut(i).is_some_and(|b| b.try_take(now, 1))
    }
}

/// Per-client inbound caps (contracts §5.11; all values `[INVENTED]` defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundCapsConfig {
    /// Packets per second.
    pub max_pps: u64,
    /// Bytes per second.
    pub max_bytes_per_sec: u64,
    /// OWNER/INPUT bytes per second.
    pub max_owner_input_bytes_per_sec: u64,
    /// Burst window in seconds (bucket capacity = rate × burst).
    pub burst_secs: u64,
    /// Sustained excess that kicks.
    pub kick_after: Duration,
    /// Gap without excess that ends an excess episode.
    pub excess_gap: Duration,
    /// Pre-AEAD packet rate multiplier (drops only, never kicks).
    pub pre_auth_multiplier: u64,
}

impl Default for InboundCapsConfig {
    fn default() -> Self {
        Self {
            max_pps: 60,
            max_bytes_per_sec: 16 * 1024,
            max_owner_input_bytes_per_sec: 8 * 1024,
            burst_secs: 2,
            kick_after: Duration::from_secs(10),
            excess_gap: Duration::from_secs(1),
            pre_auth_multiplier: 4,
        }
    }
}

/// What to do with an inbound packet or chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapVerdict {
    /// Within caps.
    Accept,
    /// Over cap: drop it.
    Drop,
    /// Over cap for longer than `kick_after`: drop it and disconnect the client with a security event.
    Kick,
}

/// Per-client inbound caps.
#[derive(Debug, Clone)]
pub struct InboundCaps {
    cfg: InboundCapsConfig,
    pre_auth: TokenBucket,
    packets: TokenBucket,
    bytes: TokenBucket,
    owner_input: TokenBucket,
    excess_since: Option<Instant>,
    last_excess: Option<Instant>,
}

impl InboundCaps {
    /// Caps with `cfg`.
    pub fn new(cfg: InboundCapsConfig) -> Self {
        let b = cfg.burst_secs.max(1);
        Self {
            cfg,
            pre_auth: TokenBucket::new(BucketConfig::new(
                cfg.max_pps.saturating_mul(cfg.pre_auth_multiplier),
                cfg.max_pps
                    .saturating_mul(cfg.pre_auth_multiplier)
                    .saturating_mul(b),
            )),
            packets: TokenBucket::new(BucketConfig::new(
                cfg.max_pps,
                cfg.max_pps.saturating_mul(b),
            )),
            bytes: TokenBucket::new(BucketConfig::new(
                cfg.max_bytes_per_sec,
                cfg.max_bytes_per_sec.saturating_mul(b),
            )),
            owner_input: TokenBucket::new(BucketConfig::new(
                cfg.max_owner_input_bytes_per_sec,
                cfg.max_owner_input_bytes_per_sec.saturating_mul(b),
            )),
            excess_since: None,
            last_excess: None,
        }
    }

    /// Cheap pre-AEAD check for a datagram addressed to this client's tuple. Only drops.
    pub fn pre_auth(&mut self, now: Instant) -> bool {
        self.pre_auth.try_take(now, 1)
    }

    fn verdict(&mut self, now: Instant, ok: bool) -> CapVerdict {
        if ok {
            if self
                .last_excess
                .is_some_and(|l| now.saturating_duration_since(l) >= self.cfg.excess_gap)
            {
                self.excess_since = None;
                self.last_excess = None;
            }
            return CapVerdict::Accept;
        }
        let since = match self.excess_since {
            Some(s)
                if self
                    .last_excess
                    .is_some_and(|l| now.saturating_duration_since(l) < self.cfg.excess_gap) =>
            {
                s
            }
            _ => {
                self.excess_since = Some(now);
                now
            }
        };
        self.last_excess = Some(now);
        if now.saturating_duration_since(since) >= self.cfg.kick_after {
            CapVerdict::Kick
        } else {
            CapVerdict::Drop
        }
    }

    /// Charges an authenticated packet of `bytes` (datagram size).
    pub fn on_packet(&mut self, now: Instant, bytes: usize) -> CapVerdict {
        let ok = self.packets.try_take(now, 1) && self.bytes.try_take(now, bytes as u64);
        self.verdict(now, ok)
    }

    /// Charges OWNER/INPUT bytes of an authenticated packet.
    pub fn on_owner_input(&mut self, now: Instant, bytes: usize) -> CapVerdict {
        let ok = self.owner_input.try_take(now, bytes as u64);
        self.verdict(now, ok)
    }

    /// True while an excess episode is in progress.
    pub fn in_excess(&self) -> bool {
        self.excess_since.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills_deterministically() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(BucketConfig::new(4, 16));
        for _ in 0..16 {
            assert!(b.try_take(t0, 1));
        }
        assert!(!b.try_take(t0, 1));
        assert!(!b.try_take(t0 + Duration::from_millis(249), 1));
        assert!(b.try_take(t0 + Duration::from_millis(250), 1));
        assert_eq!(b.available(t0 + Duration::from_secs(100)), 16);
    }

    #[test]
    fn fractional_rates() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(BucketConfig::per_period(3, Duration::from_secs(5), 3));
        for _ in 0..3 {
            assert!(b.try_take(t0, 1));
        }
        assert!(!b.try_take(t0 + Duration::from_millis(1600), 1));
        assert!(b.try_take(t0 + Duration::from_millis(1667), 1));
    }

    #[test]
    fn hashed_buckets_isolate_sources_mostly() {
        let t0 = Instant::now();
        let mut hb = HashedBuckets::new(1024, BucketConfig::new(4, 16));
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        for _ in 0..16 {
            assert!(hb.try_take_ip(t0, &a));
        }
        assert!(!hb.try_take_ip(t0, &a));
    }

    #[test]
    fn caps_drop_then_kick_after_sustained_excess() {
        let t0 = Instant::now();
        let mut c = InboundCaps::new(InboundCapsConfig::default());
        // 2 s burst of 60 pps = 120 packets accepted at once, then drops.
        let mut accepted = 0;
        for _ in 0..200 {
            if c.on_packet(t0, 100) == CapVerdict::Accept {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 120);
        // Keep flooding at 1 kpps for 10 s: drops, then a kick.
        let mut kicked_at = None;
        for ms in 0..11_000u64 {
            let v = c.on_packet(t0 + Duration::from_millis(ms), 100);
            if v == CapVerdict::Kick {
                kicked_at = Some(ms);
                break;
            }
        }
        let k = kicked_at.expect("sustained excess must kick");
        assert!((9_990..=10_010).contains(&k), "kicked at {k} ms");
    }

    #[test]
    fn brief_excess_does_not_kick() {
        let t0 = Instant::now();
        let mut c = InboundCaps::new(InboundCapsConfig::default());
        for _ in 0..130 {
            c.on_packet(t0, 10);
        }
        assert!(c.in_excess());
        // Well-behaved for 2 s: the episode ends.
        for i in 0..40u64 {
            assert_eq!(
                c.on_packet(t0 + Duration::from_millis(1100 + i * 50), 10),
                CapVerdict::Accept
            );
        }
        assert!(!c.in_excess());
    }

    #[test]
    fn owner_input_cap() {
        let t0 = Instant::now();
        let mut c = InboundCaps::new(InboundCapsConfig::default());
        assert_eq!(c.on_owner_input(t0, 16 * 1024), CapVerdict::Accept);
        assert_eq!(c.on_owner_input(t0, 1), CapVerdict::Drop);
    }
}
