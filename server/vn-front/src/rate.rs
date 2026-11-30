// SPDX-License-Identifier: MIT OR Apache-2.0
//! Per-source request limiting at `front` (contracts §5.15 portable DoS features; ADR-0002 §D2.6). Coarse and cheap:
//! it runs before any parsing or forwarding. `auth` applies the real T8 caps (per account and per IP) again.
//!
//! Sources are keyed like connections: the IPv4 address, or the IPv6 /64 (IPv4-mapped IPv6 counts as IPv4). The
//! table is bounded; when full, idle (full) buckets are pruned, and if it is still full a new source is refused
//! (fail closed) until buckets refill.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

/// The key a per-source cap counts under: the IPv4 address, or the IPv6 /64.
pub fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                let mut seg = [0u16; 8];
                for (o, i) in seg.iter_mut().zip(s.iter()).take(4) {
                    *o = *i;
                }
                IpAddr::V6(std::net::Ipv6Addr::from(seg))
            }
        },
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Tokens in thousandths.
    milli: u64,
    at: Instant,
}

/// A bounded table of token buckets.
#[derive(Debug)]
pub struct SourceLimiter {
    burst_milli: u64,
    rate_milli_per_s: u64,
    max: usize,
    buckets: HashMap<IpAddr, Bucket>,
}

impl SourceLimiter {
    /// `burst` requests at once, `rate` per second sustained, at most `max` sources tracked.
    pub fn new(burst: u32, rate: u32, max: usize) -> Self {
        Self {
            burst_milli: u64::from(burst.max(1)).saturating_mul(1000),
            rate_milli_per_s: u64::from(rate).saturating_mul(1000),
            max,
            buckets: HashMap::new(),
        }
    }

    fn refill(&self, b: &mut Bucket, now: Instant) {
        let elapsed = now.saturating_duration_since(b.at);
        let add = u64::try_from(
            elapsed
                .as_millis()
                .saturating_mul(u128::from(self.rate_milli_per_s))
                / 1000,
        )
        .unwrap_or(u64::MAX);
        b.milli = b.milli.saturating_add(add).min(self.burst_milli);
        b.at = now;
    }

    /// Takes one request token for `ip` at `now`; `Err(retry_after)` if the source is over its rate.
    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let key = source_key(ip);
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.max {
            let (burst, rate) = (self.burst_milli, self.rate_milli_per_s);
            self.buckets.retain(|_, b| {
                let elapsed = now.saturating_duration_since(b.at);
                let add =
                    u64::try_from(elapsed.as_millis().saturating_mul(u128::from(rate)) / 1000)
                        .unwrap_or(u64::MAX);
                b.milli.saturating_add(add) < burst
            });
            if self.buckets.len() >= self.max {
                return Err(Duration::from_secs(1));
            }
        }
        let mut b = self.buckets.get(&key).copied().unwrap_or(Bucket {
            milli: self.burst_milli,
            at: now,
        });
        self.refill(&mut b, now);
        let r = if b.milli >= 1000 {
            b.milli = b.milli.saturating_sub(1000);
            Ok(())
        } else {
            let missing = 1000u64.saturating_sub(b.milli);
            let ms = if self.rate_milli_per_s == 0 {
                60_000
            } else {
                missing.saturating_mul(1000).div_ceil(self.rate_milli_per_s)
            };
            Err(Duration::from_millis(ms))
        };
        self.buckets.insert(key, b);
        r
    }

    /// Tracked sources.
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    /// True if no source is tracked.
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_keys() {
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(source_key(v4), v4);
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        assert_eq!(source_key(mapped), v4);
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(source_key(a), source_key(b));
        assert_ne!(source_key(a), source_key(c));
    }

    #[test]
    fn burst_then_rate() {
        let t0 = Instant::now();
        let mut l = SourceLimiter::new(3, 2, 10);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        for _ in 0..3 {
            l.allow(ip, t0).unwrap();
        }
        let wait = l.allow(ip, t0).unwrap_err();
        assert_eq!(wait, Duration::from_millis(500));
        assert!(l.allow(ip, t0 + Duration::from_millis(500)).is_ok());
        assert!(l.allow(ip, t0 + Duration::from_millis(500)).is_err());
        // Another source is independent.
        assert!(l.allow("203.0.113.8".parse().unwrap(), t0).is_ok());
    }

    #[test]
    fn bounded_and_fail_closed() {
        let t0 = Instant::now();
        let mut l = SourceLimiter::new(1, 1, 2);
        l.allow("10.0.0.1".parse().unwrap(), t0).unwrap();
        l.allow("10.0.0.2".parse().unwrap(), t0).unwrap();
        assert!(
            l.allow("10.0.0.3".parse().unwrap(), t0).is_err(),
            "table full of busy sources"
        );
        // After the buckets refill, idle sources are pruned and the newcomer fits.
        assert!(
            l.allow("10.0.0.3".parse().unwrap(), t0 + Duration::from_secs(2))
                .is_ok()
        );
        assert!(l.len() <= 2);
    }
}
