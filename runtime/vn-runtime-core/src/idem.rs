// SPDX-License-Identifier: MIT OR Apache-2.0
//! Idempotency (P3): CallIds, durable keys, the bounded dedupe table, and the token bucket used by every rate limit.
//!
//! - **CallId**: UUIDv7 `[INVENTED]` (contracts §2.5), allocated by the runtime at the first attempt and stable across
//!   retries. The generator is seeded by the host (the server's RNG in production, a fixed seed in ADR-0004 §j test
//!   mode), so test runs are reproducible.
//! - **`vn.durableKey(...parts)`** → `IdemKey`: a deterministic digest of length-prefixed parts; `durableKey(lease.key,
//!   lease.epoch, slot)` gives at-most-once per lease and slot.
//! - **Dedupe** ≥24 h within a bounded table; a call older than the eviction watermark is refused, never re-applied
//!   (contracts P3, ADR-0008 §D7).

use core::fmt;
use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};

use sha2::{Digest, Sha256};

/// A CallId (UUIDv7, canonical text form).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallId(u128);

impl CallId {
    /// The 128 bits.
    pub fn as_u128(self) -> u128 {
        self.0
    }
    /// The embedded Unix milliseconds of the first attempt.
    pub fn unix_ms(self) -> u64 {
        u64::try_from(self.0 >> 80).unwrap_or(0)
    }
    /// Parses the canonical form.
    pub fn parse(s: &str) -> Option<Self> {
        let hex: String = s.chars().filter(|c| *c != '-').collect();
        if s.len() != 36 || hex.len() != 32 {
            return None;
        }
        u128::from_str_radix(&hex, 16).ok().map(CallId)
    }
}

impl fmt::Display for CallId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let h = format!("{:032x}", self.0);
        let part = |a: usize, b: usize| h.get(a..b).unwrap_or("");
        write!(
            f,
            "{}-{}-{}-{}-{}",
            part(0, 8),
            part(8, 12),
            part(12, 16),
            part(16, 20),
            part(20, 32)
        )
    }
}

/// A deterministic CallId generator (splitmix64 over a host-supplied seed).
#[derive(Debug, Clone)]
pub struct CallIdGen {
    state: u64,
}

impl CallIdGen {
    /// A generator from a seed.
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// A new CallId at wall time `unix_ms`.
    pub fn next(&mut self, unix_ms: u64) -> CallId {
        let ms = u128::from(unix_ms & 0xFFFF_FFFF_FFFF);
        let rand_a = u128::from(self.next_u64() & 0x0FFF);
        let rand_b = u128::from(self.next_u64() & 0x3FFF_FFFF_FFFF_FFFF);
        CallId((ms << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b)
    }
}

/// An idempotency key (`idem-key`, ≤64 bytes, printable ASCII).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdemKey(String);

impl IdemKey {
    /// Maximum length (ADR-0006 §3a `@vn max-len=64`).
    pub const MAX_LEN: usize = 64;
    /// Validates a key.
    pub fn new(s: &str) -> Option<Self> {
        (!s.is_empty() && s.len() <= Self::MAX_LEN && s.bytes().all(|c| c.is_ascii_graphic()))
            .then(|| Self(s.to_owned()))
    }
    /// The CallId as a key (the default `idem`).
    pub fn from_call(id: CallId) -> Self {
        Self(id.to_string())
    }
    /// The key.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IdemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `vn.durableKey(...parts)`: `"dk1:" ‖ hex(SHA-256(resource ‖ parts))[..60]`, each part length-prefixed (u32 BE) so
/// `("ab","c")` and `("a","bc")` differ. The resource name scopes keys per resource.
pub fn durable_key(resource: &str, parts: &[&[u8]]) -> IdemKey {
    let mut h = Sha256::new();
    h.update(b"vn.durableKey.v1");
    for p in core::iter::once(resource.as_bytes()).chain(parts.iter().copied()) {
        let len = u32::try_from(p.len()).unwrap_or(u32::MAX);
        h.update(len.to_be_bytes());
        h.update(p);
    }
    let digest = h.finalize();
    let mut s = String::with_capacity(64);
    s.push_str("dk1:");
    for b in digest.iter().take(30) {
        s.push_str(&format!("{b:02x}"));
    }
    IdemKey(s)
}

/// Outcome of a dedupe lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dedupe<V> {
    /// First time: apply and record.
    New,
    /// Seen: return the stored result, do not re-apply.
    Replay(V),
    /// Older than the eviction watermark: refused (never applied twice).
    BehindWatermark,
}

/// A bounded dedupe table keyed by idempotency key (P3).
#[derive(Debug, Clone)]
pub struct DedupeTable<V> {
    capacity: usize,
    retention: Duration,
    entries: BTreeMap<IdemKey, (Duration, V)>,
    order: VecDeque<(Duration, IdemKey)>,
    watermark: Option<Duration>,
}

impl<V: Clone> DedupeTable<V> {
    /// A table with a capacity and a retention (≥ [`crate::limits::DEDUPE_RETENTION`] in production).
    pub fn new(capacity: usize, retention: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            retention,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            watermark: None,
        }
    }
    /// Looks a call up. `first_attempt` is the time of the call's first attempt (a CallId's timestamp).
    pub fn check(&mut self, key: &IdemKey, first_attempt: Duration, now: Duration) -> Dedupe<V> {
        self.expire(now);
        if let Some((_, v)) = self.entries.get(key) {
            return Dedupe::Replay(v.clone());
        }
        if self.watermark.is_some_and(|w| first_attempt <= w) {
            return Dedupe::BehindWatermark;
        }
        Dedupe::New
    }
    /// Records an applied call's result.
    pub fn record(&mut self, key: IdemKey, value: V, now: Duration) {
        if self.entries.insert(key.clone(), (now, value)).is_none() {
            self.order.push_back((now, key));
        }
        while self.entries.len() > self.capacity {
            self.evict_one();
        }
    }
    fn evict_one(&mut self) {
        if let Some((t, k)) = self.order.pop_front() {
            self.entries.remove(&k);
            self.watermark = Some(self.watermark.map_or(t, |w| w.max(t)));
        }
    }
    fn expire(&mut self, now: Duration) {
        while self
            .order
            .front()
            .is_some_and(|(t, _)| now.saturating_sub(*t) > self.retention)
        {
            self.evict_one();
        }
    }
    /// Entries held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// A token bucket: `rate` tokens per second, `burst` tokens deep. Integer arithmetic in milli-tokens.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate_per_s: u64,
    capacity_milli: u64,
    tokens_milli: u64,
    last: Duration,
}

impl TokenBucket {
    /// A full bucket.
    pub fn new(rate_per_s: u32, burst: u32, now: Duration) -> Self {
        let capacity_milli = u64::from(burst.max(1)).saturating_mul(1000);
        Self {
            rate_per_s: u64::from(rate_per_s),
            capacity_milli,
            tokens_milli: capacity_milli,
            last: now,
        }
    }
    /// Takes `n` tokens at `now`, or refuses without taking any.
    pub fn try_take(&mut self, n: u32, now: Duration) -> bool {
        let elapsed_ms =
            u64::try_from(now.saturating_sub(self.last).as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms > 0 {
            self.tokens_milli = self
                .tokens_milli
                .saturating_add(elapsed_ms.saturating_mul(self.rate_per_s))
                .min(self.capacity_milli);
            self.last = now;
        }
        let need = u64::from(n).saturating_mul(1000);
        if self.tokens_milli >= need {
            self.tokens_milli = self.tokens_milli.saturating_sub(need);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_ids_are_uuidv7_and_reproducible() {
        let mut a = CallIdGen::new(42);
        let mut b = CallIdGen::new(42);
        let x = a.next(1_764_000_000_000);
        assert_eq!(x, b.next(1_764_000_000_000));
        let s = x.to_string();
        assert_eq!(s.len(), 36);
        assert_eq!(s.as_bytes()[14], b'7', "version nibble");
        assert!(
            matches!(s.as_bytes()[19], b'8' | b'9' | b'a' | b'b'),
            "variant"
        );
        assert_eq!(x.unix_ms(), 1_764_000_000_000);
        assert_eq!(CallId::parse(&s), Some(x));
        assert_ne!(a.next(1), b.next(2));
        assert!(IdemKey::new(&s).is_some());
    }

    #[test]
    fn durable_keys_are_deterministic_and_unambiguous() {
        let k1 = durable_key("heist", &[b"vault-1", b"7", b"share"]);
        assert_eq!(k1, durable_key("heist", &[b"vault-1", b"7", b"share"]));
        assert_ne!(k1, durable_key("heist", &[b"vault-17", b"", b"share"]));
        assert_ne!(k1, durable_key("other", &[b"vault-1", b"7", b"share"]));
        assert_eq!(k1.as_str().len(), 64);
        assert!(IdemKey::new(k1.as_str()).is_some());
        assert!(IdemKey::new("").is_none());
        assert!(IdemKey::new(&"x".repeat(65)).is_none());
        assert!(IdemKey::new("has space").is_none());
    }

    #[test]
    fn dedupe_replays_and_refuses_behind_watermark() {
        let s = Duration::from_secs;
        let mut t: DedupeTable<u32> = DedupeTable::new(2, s(100));
        let (a, b, c) = (
            IdemKey::new("a").unwrap(),
            IdemKey::new("b").unwrap(),
            IdemKey::new("c").unwrap(),
        );
        assert_eq!(t.check(&a, s(1), s(1)), Dedupe::New);
        t.record(a.clone(), 1, s(1));
        assert_eq!(t.check(&a, s(1), s(2)), Dedupe::Replay(1));
        t.record(b.clone(), 2, s(2));
        t.record(c.clone(), 3, s(3)); // evicts a, watermark = 1 s
        assert_eq!(t.check(&a, s(1), s(4)), Dedupe::BehindWatermark);
        // A genuinely new call (first attempt after the watermark) is fine.
        assert_eq!(
            t.check(&IdemKey::new("d").unwrap(), s(4), s(4)),
            Dedupe::New
        );
        // Retention expiry also raises the watermark.
        assert_eq!(t.check(&b, s(2), s(200)), Dedupe::BehindWatermark);
        assert!(t.is_empty());
    }

    #[test]
    fn token_bucket() {
        let ms = Duration::from_millis;
        let mut b = TokenBucket::new(10, 2, ms(0));
        assert!(b.try_take(1, ms(0)));
        assert!(b.try_take(1, ms(0)));
        assert!(!b.try_take(1, ms(0)));
        assert!(!b.try_take(1, ms(50)), "half a token");
        assert!(b.try_take(1, ms(100)));
        assert!(b.try_take(2, ms(10_000)));
        assert!(!b.try_take(3, ms(20_000)), "burst caps the bucket");
    }
}
