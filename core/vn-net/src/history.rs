// SPDX-License-Identifier: MIT OR Apache-2.0
//! Connect token history (netcode 1.03 "Connect Token History") with the **VN-E1** extension (ADR-0002 rev 4
//! §D1, §D2.3; contracts §5.7 T7: "≤3 pending entries per token").
//!
//! - Keyed by the private connect token's tag (16 bytes, unforgeable without the key).
//! - netcode: one *pending* entry per token admits only the same source address, port and client salt within
//!   `timeout` of its creation; *consumed* admits nothing; a full history refuses new tokens and **never evicts
//!   an unexpired entry**; expired entries may be reused.
//! - VN-E1: up to `entries_per_token` (3) pending sub-entries per token, **one per token address index** *j*
//!   (the relay listener slot the request arrived on), each exactly a netcode pending entry. The first
//!   CONNECTED consumes all. With `entries_per_token = 1` this is netcode exactly.
//!
//! Memory is bounded by `capacity` tokens (default sizing rule: ≥ 2 × issuance rate × lifetime, T8).

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_proto::netcode::{CLIENT_SALT_BYTES, MAC_BYTES};

/// Maximum VN-E1 sub-entries per token.
pub const MAX_ENTRIES_PER_TOKEN: usize = 3;

/// The history key: the tag of the encrypted private connect token.
pub type TokenTag = [u8; MAC_BYTES];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pending {
    address_index: u8,
    from: SocketAddr,
    salt: [u8; CLIENT_SALT_BYTES],
    created: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    expire_timestamp: u64,
    consumed: bool,
    pending: [Option<Pending>; MAX_ENTRIES_PER_TOKEN],
}

/// Why a request was refused by the history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryRefusal {
    /// The token already connected (consumed).
    Consumed,
    /// A pending entry for this address index exists with another source or salt, or it timed out.
    PendingMismatch,
    /// All sub-entries of the token are used (VN-E1 cap).
    TooManyEntries,
    /// The history is full of unexpired tokens.
    Full,
}

/// Outcome of [`TokenHistory::admit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// A new pending entry was created.
    New,
    /// An existing pending entry admitted a retransmission.
    Retransmit,
}

/// The connect token history.
#[derive(Debug)]
pub struct TokenHistory {
    entries: HashMap<TokenTag, Entry>,
    by_expiry: BTreeSet<(u64, TokenTag)>,
    capacity: usize,
    per_token: usize,
}

impl TokenHistory {
    /// A history for `capacity` tokens with `entries_per_token` sub-entries (clamped to 1..=3).
    pub fn new(capacity: usize, entries_per_token: usize) -> Self {
        Self {
            entries: HashMap::new(),
            by_expiry: BTreeSet::new(),
            capacity: capacity.max(1),
            per_token: entries_per_token.clamp(1, MAX_ENTRIES_PER_TOKEN),
        }
    }

    /// Tokens held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Fill ratio in percent (alert at 50%, T8).
    pub fn fill_percent(&self) -> u8 {
        let pct = self
            .entries
            .len()
            .saturating_mul(100)
            .checked_div(self.capacity)
            .unwrap_or(100);
        u8::try_from(pct.min(100)).unwrap_or(100)
    }

    /// Removes every entry whose token expired at or before `unix_now`.
    pub fn purge_expired(&mut self, unix_now: u64) -> usize {
        let mut n = 0usize;
        while let Some(&(exp, tag)) = self.by_expiry.first() {
            if exp > unix_now {
                break;
            }
            self.by_expiry.pop_first();
            self.entries.remove(&tag);
            n = n.saturating_add(1);
        }
        n
    }

    /// Applies the admission rule for a request presenting `tag` from `from` with `salt` on token address
    /// `address_index`.
    #[allow(clippy::too_many_arguments)]
    pub fn admit(
        &mut self,
        tag: &TokenTag,
        expire_timestamp: u64,
        address_index: u8,
        from: SocketAddr,
        salt: &[u8; CLIENT_SALT_BYTES],
        now: Instant,
        unix_now: u64,
        timeout: Option<Duration>,
    ) -> Result<Admission, HistoryRefusal> {
        if let Some(e) = self.entries.get_mut(tag) {
            if e.consumed {
                return Err(HistoryRefusal::Consumed);
            }
            if let Some(p) = e
                .pending
                .iter()
                .flatten()
                .find(|p| p.address_index == address_index)
            {
                let fresh = timeout.is_none_or(|t| now.saturating_duration_since(p.created) < t);
                return if p.from == from && &p.salt == salt && fresh {
                    Ok(Admission::Retransmit)
                } else {
                    Err(HistoryRefusal::PendingMismatch)
                };
            }
            let used = e.pending.iter().flatten().count();
            if used >= self.per_token {
                return Err(HistoryRefusal::TooManyEntries);
            }
            if let Some(slot) = e.pending.iter_mut().find(|p| p.is_none()) {
                *slot = Some(Pending {
                    address_index,
                    from,
                    salt: *salt,
                    created: now,
                });
                return Ok(Admission::New);
            }
            return Err(HistoryRefusal::TooManyEntries);
        }
        if self.entries.len() >= self.capacity {
            self.purge_expired(unix_now);
        }
        if self.entries.len() >= self.capacity {
            return Err(HistoryRefusal::Full);
        }
        let mut pending = [None; MAX_ENTRIES_PER_TOKEN];
        if let Some(first) = pending.first_mut() {
            *first = Some(Pending {
                address_index,
                from,
                salt: *salt,
                created: now,
            });
        }
        self.entries.insert(
            *tag,
            Entry {
                expire_timestamp,
                consumed: false,
                pending,
            },
        );
        self.by_expiry.insert((expire_timestamp, *tag));
        Ok(Admission::New)
    }

    /// Marks the token consumed (first CONNECTED consumes all sub-entries).
    pub fn consume(&mut self, tag: &TokenTag) {
        if let Some(e) = self.entries.get_mut(tag) {
            e.consumed = true;
            e.pending = [None; MAX_ENTRIES_PER_TOKEN];
        }
    }

    /// True when the token is consumed.
    pub fn is_consumed(&self, tag: &TokenTag) -> bool {
        self.entries.get(tag).is_some_and(|e| e.consumed)
    }

    /// Expiry of a held token.
    pub fn expiry(&self, tag: &TokenTag) -> Option<u64> {
        self.entries.get(tag).map(|e| e.expire_timestamp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn a(p: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, 1], p))
    }

    #[test]
    fn netcode_semantics_with_one_entry() {
        let mut h = TokenHistory::new(4, 1);
        let t0 = Instant::now();
        let to = Some(Duration::from_secs(10));
        let tag = [1; 16];
        assert_eq!(
            h.admit(&tag, 100, 0, a(1), &[1; 8], t0, 50, to),
            Ok(Admission::New)
        );
        assert_eq!(
            h.admit(&tag, 100, 0, a(1), &[1; 8], t0, 50, to),
            Ok(Admission::Retransmit)
        );
        // different source, different salt, other address index (VN-E1 off), after timeout
        assert_eq!(
            h.admit(&tag, 100, 0, a(2), &[1; 8], t0, 50, to),
            Err(HistoryRefusal::PendingMismatch)
        );
        assert_eq!(
            h.admit(&tag, 100, 0, a(1), &[2; 8], t0, 50, to),
            Err(HistoryRefusal::PendingMismatch)
        );
        assert_eq!(
            h.admit(&tag, 100, 1, a(1), &[1; 8], t0, 50, to),
            Err(HistoryRefusal::TooManyEntries)
        );
        assert_eq!(
            h.admit(
                &tag,
                100,
                0,
                a(1),
                &[1; 8],
                t0 + Duration::from_secs(10),
                60,
                to
            ),
            Err(HistoryRefusal::PendingMismatch)
        );
        h.consume(&tag);
        assert_eq!(
            h.admit(&tag, 100, 0, a(1), &[1; 8], t0, 50, to),
            Err(HistoryRefusal::Consumed)
        );
    }

    #[test]
    fn vn_e1_three_addresses_then_consume_all() {
        let mut h = TokenHistory::new(4, 3);
        let t0 = Instant::now();
        let tag = [2; 16];
        for j in 0..3u8 {
            assert_eq!(
                h.admit(&tag, 100, j, a(u16::from(j)), &[j; 8], t0, 50, None),
                Ok(Admission::New)
            );
        }
        assert_eq!(
            h.admit(&tag, 100, 3, a(9), &[9; 8], t0, 50, None),
            Err(HistoryRefusal::TooManyEntries)
        );
        h.consume(&tag);
        for j in 0..3u8 {
            assert_eq!(
                h.admit(&tag, 100, j, a(u16::from(j)), &[j; 8], t0, 50, None),
                Err(HistoryRefusal::Consumed)
            );
        }
    }

    #[test]
    fn full_history_never_evicts_unexpired() {
        let mut h = TokenHistory::new(2, 1);
        let t0 = Instant::now();
        h.admit(&[1; 16], 100, 0, a(1), &[0; 8], t0, 50, None)
            .unwrap();
        h.consume(&[1; 16]);
        h.admit(&[2; 16], 200, 0, a(2), &[0; 8], t0, 50, None)
            .unwrap();
        // A flood of new tokens cannot push out the consumed one.
        for i in 3..100u8 {
            assert_eq!(
                h.admit(&[i; 16], 300, 0, a(3), &[0; 8], t0, 50, None),
                Err(HistoryRefusal::Full)
            );
        }
        assert!(h.is_consumed(&[1; 16]));
        // Once token 1 expired, its entry is reusable.
        assert_eq!(
            h.admit(&[50; 16], 300, 0, a(3), &[0; 8], t0, 100, None),
            Ok(Admission::New)
        );
        assert_eq!(h.len(), 2);
    }

    proptest! {
        /// A consumed token never admits anything again, from any source, while it is held.
        #[test]
        fn consumed_is_final(ops in proptest::collection::vec((0u8..4, 0u8..3, 0u16..4, 0u8..3, any::<bool>()), 0..200)) {
            let mut h = TokenHistory::new(16, 3);
            let t0 = Instant::now();
            let mut consumed = std::collections::HashSet::new();
            for (tok, j, port, salt, consume) in ops {
                let tag = [tok; 16];
                let r = h.admit(&tag, 1000, j, a(port), &[salt; 8], t0, 10, Some(Duration::from_secs(10)));
                if consumed.contains(&tok) {
                    prop_assert_eq!(r, Err(HistoryRefusal::Consumed));
                }
                if consume && r.is_ok() {
                    h.consume(&tag);
                    consumed.insert(tok);
                }
                prop_assert!(h.len() <= 16);
            }
        }
    }
}
