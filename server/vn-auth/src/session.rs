// SPDX-License-Identifier: MIT OR Apache-2.0
//! Sessions (contracts rev 3 §2.5 SessionId; §5.7 T4, T12; ADR-0002 §D3/§D4 SessionBind).
//!
//! - SessionIds are monotonic, `1 ≤ id < 2^53`, and never repeat across `auth` restarts: the allocator returns
//!   `max(last + 1, unix_ms × 1024)` `[INVENTED]`, so a restarted `auth` starts above anything issued before as long
//!   as issuance averaged below ≈1 million per second, and lasts until ≈2248 (2^53 / 1024 ms).
//!   TODO(M1-integration): also persist the high-water mark in the store (S6 restores advance it).
//! - **T4:** `Hello`/`SessionBind` is checked against the `/join` record (the token MAC), so a token minted by a
//!   compromised gateway cannot bind.
//! - **T12:** exactly one gateway per session; a later bind is refused *without* a security event.

use std::collections::HashMap;

use vn_types::{ID53_MAX, PlayerId, SessionId, UnixMillis};

use crate::accounts::AccountId;
use crate::netcode::MAC_BYTES;

/// Monotonic SessionId allocator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIdAllocator {
    last: u64,
}

/// SessionIds are exhausted (year ≈2248) or the clock is absurd.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("SessionId space exhausted")]
pub struct SessionIdsExhausted;

impl SessionIdAllocator {
    /// Starts above `floor` (a persisted high-water mark, or 0).
    pub const fn new(floor: u64) -> Self {
        Self { last: floor }
    }

    /// The last issued id (persist it as the high-water mark).
    pub const fn high_water(&self) -> u64 {
        self.last
    }

    /// Issues the next id.
    pub fn next(&mut self, now: UnixMillis) -> Result<SessionId, SessionIdsExhausted> {
        let clock = now.get().saturating_mul(1024);
        let next = self.last.saturating_add(1).max(clock);
        if next > ID53_MAX {
            return Err(SessionIdsExhausted);
        }
        self.last = next;
        SessionId::new(next).map_err(|_| SessionIdsExhausted)
    }
}

/// A gateway's id within the world.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GatewayId(pub u32);

/// What `auth` keeps per session (ADR-0008 §D3: metadata only; no IP, no key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// Session.
    pub session: SessionId,
    /// Player.
    pub player: PlayerId,
    /// Account (auth-internal).
    pub account: AccountId,
    /// Client build.
    pub build: String,
    /// Created (UTC).
    pub created: UnixMillis,
    /// The connect token's private MAC (T4 check at SessionBind).
    pub token_mac: [u8; MAC_BYTES],
    /// The bound gateway (T12), once bound.
    pub gateway: Option<GatewayId>,
}

/// Why a SessionBind was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BindError {
    /// Unknown session (never issued or ended): security event (a gateway asserted a session `auth` never made).
    #[error("unknown session")]
    Unknown,
    /// Token MAC differs from the `/join` record (T4): security event.
    #[error("token does not match the join record")]
    Mismatch,
    /// Already bound to a gateway (T12): refused **without** a security event; that gateway frees the slot.
    #[error("session already bound")]
    AlreadyBound,
}

impl BindError {
    /// True if this refusal must raise `auth.sessionbind_refused` as a security event (T12 says the
    /// already-bound case must not).
    pub const fn is_security_event(self) -> bool {
        !matches!(self, BindError::AlreadyBound)
    }
}

/// Session table errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// Table full.
    #[error("session table full")]
    Full,
    /// Duplicate SessionId (allocator misuse).
    #[error("duplicate session id")]
    Duplicate,
}

/// The session table.
#[derive(Debug)]
pub struct SessionTable {
    map: HashMap<SessionId, SessionRecord>,
    max: usize,
}

impl SessionTable {
    /// A table bounded to `max` sessions.
    pub fn new(max: usize) -> Self {
        Self {
            map: HashMap::new(),
            max,
        }
    }

    /// Number of sessions.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Records a new session at `/join`.
    pub fn insert(&mut self, rec: SessionRecord) -> Result<(), SessionError> {
        if self.map.contains_key(&rec.session) {
            return Err(SessionError::Duplicate);
        }
        if self.map.len() >= self.max {
            return Err(SessionError::Full);
        }
        self.map.insert(rec.session, rec);
        Ok(())
    }

    /// Looks up a session.
    pub fn get(&self, s: SessionId) -> Option<&SessionRecord> {
        self.map.get(&s)
    }

    /// Handles `SessionBind{session_id, token_hmac}` from `gateway` (T4, T12).
    pub fn bind(
        &mut self,
        session: SessionId,
        gateway: GatewayId,
        token_mac: &[u8; MAC_BYTES],
    ) -> Result<&SessionRecord, BindError> {
        let rec = self.map.get_mut(&session).ok_or(BindError::Unknown)?;
        if !constant_time_eq(&rec.token_mac, token_mac) {
            return Err(BindError::Mismatch);
        }
        if rec.gateway.is_some() {
            return Err(BindError::AlreadyBound);
        }
        rec.gateway = Some(gateway);
        Ok(rec)
    }

    /// Ends a session (disconnect, kick).
    pub fn end(&mut self, session: SessionId) -> Option<SessionRecord> {
        self.map.remove(&session)
    }

    /// Iterates sessions (management `sessions list`).
    pub fn iter(&self) -> impl Iterator<Item = &SessionRecord> {
        self.map.values()
    }
}

fn constant_time_eq(a: &[u8; MAC_BYTES], b: &[u8; MAC_BYTES]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocator_is_monotonic_across_restarts() {
        let mut a = SessionIdAllocator::new(0);
        let t = UnixMillis::new(1_764_400_000_000);
        let s1 = a.next(t).unwrap();
        let s2 = a.next(t).unwrap();
        assert!(s2 > s1);
        // A restart one second later (fresh allocator, no persisted floor) still issues above s2.
        let mut b = SessionIdAllocator::new(0);
        let s3 = b.next(UnixMillis::new(t.get() + 1000)).unwrap();
        assert!(s3 > s2);
        // A persisted floor wins over a clock that went backwards.
        let mut c = SessionIdAllocator::new(s3.get());
        assert!(c.next(t).unwrap() > s3);
        let mut d = SessionIdAllocator::new(ID53_MAX);
        assert_eq!(d.next(t), Err(SessionIdsExhausted));
        assert!(
            SessionIdAllocator::new(0)
                .next(UnixMillis::new(u64::MAX / 2))
                .is_err()
        );
    }

    fn rec(n: u64) -> SessionRecord {
        SessionRecord {
            session: SessionId::new(n).unwrap(),
            player: PlayerId::new(1).unwrap(),
            account: AccountId([0; 16]),
            build: "1".into(),
            created: UnixMillis::new(0),
            token_mac: [7; 16],
            gateway: None,
        }
    }

    #[test]
    fn first_bind_wins_and_mismatch_is_refused() {
        let mut t = SessionTable::new(4);
        t.insert(rec(1)).unwrap();
        assert_eq!(t.insert(rec(1)), Err(SessionError::Duplicate));
        let s = SessionId::new(1).unwrap();
        assert_eq!(
            t.bind(s, GatewayId(1), &[8; 16]).map(|_| ()),
            Err(BindError::Mismatch)
        );
        assert!(BindError::Mismatch.is_security_event());
        assert!(t.bind(s, GatewayId(1), &[7; 16]).is_ok());
        let again = t.bind(s, GatewayId(2), &[7; 16]).map(|_| ());
        assert_eq!(again, Err(BindError::AlreadyBound));
        assert!(
            !BindError::AlreadyBound.is_security_event(),
            "T12: no security event"
        );
        assert_eq!(t.get(s).unwrap().gateway, Some(GatewayId(1)));
        assert_eq!(
            t.bind(SessionId::new(2).unwrap(), GatewayId(1), &[7; 16])
                .map(|_| ()),
            Err(BindError::Unknown)
        );
        assert!(t.end(s).is_some());
        assert!(t.is_empty());
    }

    #[test]
    fn bounded() {
        let mut t = SessionTable::new(1);
        t.insert(rec(1)).unwrap();
        assert_eq!(t.insert(rec(2)), Err(SessionError::Full));
    }
}
