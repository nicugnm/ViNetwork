// SPDX-License-Identifier: MIT OR Apache-2.0
//! Issuance caps (contracts rev 3 §5.7 T8; ADR-0002 §D3 "Issuance" `[INVENTED]` values):
//! ≤2 unexpired tokens per (account, world); ≤6 `/join` per account and ≤30 per IP per minute.
//!
//! Tables are bounded; when a table is full even after dropping stale entries, new keys are refused (fail closed,
//! `auth.issuance_cap`), existing keys keep working. IPv6 clients are keyed by their /64 `[INVENTED]` so one host
//! cannot rotate addresses inside its prefix to escape the per-IP cap.
//!
//! TODO(M2): the reserved share for accounts with history and per-carrying-relay caps (T8, T11; ADR-0007).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use vn_types::UnixMillis;

use crate::accounts::AccountId;

/// Rate window.
pub const WINDOW: Duration = Duration::from_secs(60);

/// Issuance limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceLimits {
    /// Unexpired tokens per account (T8: 2).
    pub tokens_per_account: usize,
    /// `/join` per account per minute (6).
    pub joins_per_account: u32,
    /// `/join` per IP (IPv6: per /64) per minute (30).
    pub joins_per_ip: u32,
    /// Bound on tracked accounts and IPs each `[INVENTED]`.
    pub max_tracked: usize,
}

impl Default for IssuanceLimits {
    fn default() -> Self {
        Self {
            tokens_per_account: 2,
            joins_per_account: 6,
            joins_per_ip: 30,
            max_tracked: 200_000,
        }
    }
}

/// Why a join was rate-limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Limited {
    /// Per-IP `/join` rate.
    #[error("too many joins from this address")]
    Ip {
        /// When to retry.
        retry_after: Duration,
    },
    /// Per-account `/join` rate.
    #[error("too many joins for this account")]
    Account {
        /// When to retry.
        retry_after: Duration,
    },
    /// The account already holds the maximum of unexpired tokens.
    #[error("too many unexpired tokens for this account")]
    Tokens {
        /// When the oldest token expires.
        retry_after: Duration,
    },
    /// A tracking table is full (fail closed).
    #[error("issuance tracking full")]
    Saturated,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    start: UnixMillis,
    count: u32,
}

impl Window {
    fn hit(&mut self, now: UnixMillis, limit: u32) -> Result<(), Duration> {
        if now >= self.start.saturating_add(WINDOW) {
            self.start = now;
            self.count = 0;
        }
        if self.count >= limit {
            return Err(self.start.saturating_add(WINDOW).saturating_since(now));
        }
        self.count = self.count.saturating_add(1);
        Ok(())
    }
    fn stale(&self, now: UnixMillis) -> bool {
        now >= self.start.saturating_add(WINDOW)
    }
}

#[derive(Debug, Clone, Default)]
struct AccountState {
    window: Option<Window>,
    tokens: Vec<UnixMillis>,
}

/// IP key: an IPv4 address or an IPv6 /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpKey {
    /// IPv4 (and IPv4-mapped IPv6).
    V4([u8; 4]),
    /// IPv6 /64 prefix.
    V6Prefix([u8; 8]),
}

impl IpKey {
    /// Keys an address.
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => IpKey::V4(v4.octets()),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpKey::V4(v4.octets()),
                None => {
                    let o = v6.octets();
                    let mut p = [0u8; 8];
                    if let Some(src) = o.get(..8) {
                        p.copy_from_slice(src);
                    }
                    IpKey::V6Prefix(p)
                }
            },
        }
    }
}

/// The T8 guard.
#[derive(Debug)]
pub struct IssuanceGuard {
    limits: IssuanceLimits,
    accounts: HashMap<AccountId, AccountState>,
    ips: HashMap<IpKey, Window>,
}

impl IssuanceGuard {
    /// A guard with `limits`.
    pub fn new(limits: IssuanceLimits) -> Self {
        Self {
            limits,
            accounts: HashMap::new(),
            ips: HashMap::new(),
        }
    }

    fn make_room_ips(&mut self, now: UnixMillis) -> bool {
        if self.ips.len() < self.limits.max_tracked {
            return true;
        }
        self.ips.retain(|_, w| !w.stale(now));
        self.ips.len() < self.limits.max_tracked
    }

    fn make_room_accounts(&mut self, now: UnixMillis) -> bool {
        if self.accounts.len() < self.limits.max_tracked {
            return true;
        }
        self.accounts.retain(|_, a| {
            a.tokens.retain(|exp| now < *exp);
            !(a.tokens.is_empty() && a.window.is_none_or(|w| w.stale(now)))
        });
        self.accounts.len() < self.limits.max_tracked
    }

    /// Counts a `/join` attempt from `ip` before identity verification (cheapest check first).
    pub fn check_ip(&mut self, ip: IpAddr, now: UnixMillis) -> Result<(), Limited> {
        let key = IpKey::of(ip);
        if !self.ips.contains_key(&key) && !self.make_room_ips(now) {
            return Err(Limited::Saturated);
        }
        let w = self.ips.entry(key).or_insert(Window {
            start: now,
            count: 0,
        });
        w.hit(now, self.limits.joins_per_ip)
            .map_err(|retry_after| Limited::Ip { retry_after })
    }

    /// Counts a `/join` for `account` after identity verification and checks its unexpired tokens.
    pub fn check_account(&mut self, account: &AccountId, now: UnixMillis) -> Result<(), Limited> {
        if !self.accounts.contains_key(account) && !self.make_room_accounts(now) {
            return Err(Limited::Saturated);
        }
        let limits = self.limits;
        let a = self.accounts.entry(*account).or_default();
        let w = a.window.get_or_insert(Window {
            start: now,
            count: 0,
        });
        w.hit(now, limits.joins_per_account)
            .map_err(|retry_after| Limited::Account { retry_after })?;
        a.tokens.retain(|exp| now < *exp);
        if a.tokens.len() >= limits.tokens_per_account {
            let oldest = a.tokens.iter().min().copied().unwrap_or(now);
            return Err(Limited::Tokens {
                retry_after: oldest.saturating_since(now),
            });
        }
        Ok(())
    }

    /// Counts a `/resume` for `account` against the per-account attempt rate only. A resume replaces its
    /// session's token (the previous one can no longer bind, T4), so it does not count against the unexpired-token
    /// cap and is not recorded with [`IssuanceGuard::record_token`].
    pub fn check_account_rate(
        &mut self,
        account: &AccountId,
        now: UnixMillis,
    ) -> Result<(), Limited> {
        if !self.accounts.contains_key(account) && !self.make_room_accounts(now) {
            return Err(Limited::Saturated);
        }
        let limits = self.limits;
        let a = self.accounts.entry(*account).or_default();
        let w = a.window.get_or_insert(Window {
            start: now,
            count: 0,
        });
        w.hit(now, limits.joins_per_account)
            .map_err(|retry_after| Limited::Account { retry_after })
    }

    /// Records an issued token for `account`.
    pub fn record_token(&mut self, account: &AccountId, expires: UnixMillis, now: UnixMillis) {
        let max = self.limits.tokens_per_account;
        let a = self.accounts.entry(*account).or_default();
        a.tokens.retain(|exp| now < *exp);
        if a.tokens.len() < max {
            a.tokens.push(expires);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: UnixMillis = UnixMillis::new(10_000_000);

    #[test]
    fn per_ip_and_prefix() {
        let mut g = IssuanceGuard::new(IssuanceLimits::default());
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        for _ in 0..30 {
            g.check_ip(ip, T0).unwrap();
        }
        assert!(matches!(g.check_ip(ip, T0), Err(Limited::Ip { .. })));
        assert!(g.check_ip(ip, T0.saturating_add(WINDOW)).is_ok());
        // Same /64 counts together; another /64 does not.
        for i in 0..30u16 {
            g.check_ip(
                IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, 1, 0, 0, 0, i)),
                T0,
            )
            .unwrap();
        }
        assert!(
            g.check_ip("2001:db8:1:1::ffff".parse().unwrap(), T0)
                .is_err()
        );
        assert!(g.check_ip("2001:db8:1:2::1".parse().unwrap(), T0).is_ok());
        assert_eq!(
            IpKey::of("::ffff:203.0.113.9".parse().unwrap()),
            IpKey::of(ip)
        );
    }

    #[test]
    fn per_account_rate_and_tokens() {
        let mut g = IssuanceGuard::new(IssuanceLimits::default());
        let a = AccountId([1; 16]);
        g.check_account(&a, T0).unwrap();
        g.record_token(&a, T0.saturating_add(Duration::from_secs(30)), T0);
        g.check_account(&a, T0).unwrap();
        g.record_token(&a, T0.saturating_add(Duration::from_secs(30)), T0);
        assert!(
            matches!(g.check_account(&a, T0), Err(Limited::Tokens { .. })),
            "≤2 unexpired tokens"
        );
        let t30 = T0.saturating_add(Duration::from_secs(30));
        g.check_account(&a, t30).unwrap();
        g.check_account(&a, t30).unwrap();
        g.check_account(&a, t30).unwrap();
        assert!(
            matches!(g.check_account(&a, t30), Err(Limited::Account { .. })),
            "≤6 joins per minute"
        );
    }

    #[test]
    fn bounded_tables_fail_closed() {
        let mut g = IssuanceGuard::new(IssuanceLimits {
            max_tracked: 2,
            ..IssuanceLimits::default()
        });
        g.check_ip("192.0.2.1".parse().unwrap(), T0).unwrap();
        g.check_ip("192.0.2.2".parse().unwrap(), T0).unwrap();
        assert_eq!(
            g.check_ip("192.0.2.3".parse().unwrap(), T0),
            Err(Limited::Saturated)
        );
        assert!(
            g.check_ip("192.0.2.1".parse().unwrap(), T0).is_ok(),
            "known keys keep working"
        );
        assert!(
            g.check_ip("192.0.2.3".parse().unwrap(), T0.saturating_add(WINDOW))
                .is_ok()
        );
    }
}
