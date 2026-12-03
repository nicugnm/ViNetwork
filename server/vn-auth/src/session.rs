// SPDX-License-Identifier: MIT OR Apache-2.0
//! Sessions (contracts rev 3 §2.5 SessionId; §5.7 T4, T5, T12; ADR-0002 §D3/§D4 SessionBind; ADR-0003 linger).
//!
//! - SessionIds are monotonic, `1 ≤ id < 2^53`, and never repeat across `auth` restarts: the allocator returns
//!   `max(last + 1, unix_ms × 1024)` `[INVENTED]`, so a restarted `auth` starts above anything issued before as long
//!   as issuance averaged below ≈1 million per second, and lasts until ≈2248 (2^53 / 1024 ms).
//!   TODO(M3): also persist the high-water mark in the store (S6 restores advance it).
//! - **T4:** `Hello`/`SessionBind` is checked against the `/join` record (the token MAC), so a token minted by a
//!   compromised gateway cannot bind.
//! - **T12:** exactly one gateway per session; a later bind is refused *without* a security event.
//!
//! ## Lifecycle (threat model T4secu-4 / T4code-21: sessions end)
//!
//! ```text
//!  /join ──► ISSUED{bind_by} ──SessionBind ok──► ACTIVE(gateway) ──SessionClosed | gateway lost──► LINGER{until}
//!    ▲          │ bind_by passed                    │ kick                                   │ until passed
//!    │          ▼                                   ▼                                        ▼
//!    │        CLOSED ◄─────────────────────────── CLOSED ◄──────────────────────────────── CLOSED
//!    └──── /resume (ACTIVE or LINGER, T5): new token, new resume key, new ticket ──► ISSUED{bind_by}
//! ```
//!
//! - ISSUED expires at the token's expiry plus a bind grace, so a token that is never used frees its slot.
//! - LINGER lasts [`DEFAULT_LINGER`] (ADR-0003: disconnected peds linger 30 s) and keeps the capacity slot.
//! - Every change bumps a table-wide record version, so receivers that keep the highest version per session
//!   (bus `SessionRecord`, ADR-0002 §D9 row 9) converge.

use std::collections::HashMap;
use std::time::Duration;

use vn_types::{ID53_MAX, PlayerId, SessionId, UnixMillis};

use crate::accounts::AccountId;
use crate::netcode::MAC_BYTES;

/// Linger after a disconnect (ADR-0003 §D10 "Disconnected peds linger damageable 30 s").
pub const DEFAULT_LINGER: Duration = Duration::from_secs(30);
/// Time after the token's expiry within which the first SessionBind must arrive `[INVENTED]` (the netcode
/// connection timeout is 10 s).
pub const DEFAULT_BIND_GRACE: Duration = Duration::from_secs(10);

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

/// A gateway's id within the world (the gateway child's bus `NodeId` value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GatewayId(pub u32);

/// Where a session is in its lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPhase {
    /// A token was issued (at `/join` or `/resume`); the first SessionBind must arrive before `bind_by`.
    Issued {
        /// Deadline of the first bind.
        bind_by: UnixMillis,
    },
    /// Bound to [`SessionRecord::gateway`].
    Active,
    /// Disconnected; resumable until `until`.
    Linger {
        /// End of the linger.
        until: UnixMillis,
    },
}

/// What `auth` keeps per session (ADR-0008 §D3: metadata only; no IP, no secret; the resume *public* key only).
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
    /// The current connect token's private MAC (T4 check at SessionBind).
    pub token_mac: [u8; MAC_BYTES],
    /// The bound (ACTIVE) or last bound (LINGER) gateway (T12).
    pub gateway: Option<GatewayId>,
    /// Lifecycle phase.
    pub phase: SessionPhase,
    /// The session's current Ed25519 resume public key (T5; the client holds the private half).
    pub resume_key: [u8; 32],
    /// The id of the only resume ticket that is valid now (single use, T5).
    pub ticket_id: [u8; 16],
    /// Record version of the last change.
    pub version: u64,
}

/// The state published to receivers (bus `SessionRecord.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    /// Bound and active: the gateway's inputs for it are accepted.
    Active,
    /// Disconnected, lingering (resume possible); no gateway's inputs are accepted.
    Linger,
    /// Closed: receivers despawn or finish the linger and forget the session.
    Closed,
}

/// A session change to publish (bus `SessionRecord`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionChange {
    /// The session.
    pub session: SessionId,
    /// Its player.
    pub player: PlayerId,
    /// The bound or last bound gateway, if it ever bound.
    pub gateway: Option<GatewayId>,
    /// New state.
    pub status: SessionStatus,
    /// Record version (receivers keep the highest).
    pub version: u64,
}

/// Why `auth` tells a gateway to drop a session (bus `Evict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictionReason {
    /// Management kick (§5.18, J5).
    Kick,
    /// The client resumed through `/resume` (the new token goes to whichever gateway it reaches).
    Resumed,
    /// The account's session cap was reached and a newer `/join` superseded this session.
    Superseded,
}

/// An instruction for one gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eviction {
    /// The session.
    pub session: SessionId,
    /// The gateway that holds it.
    pub gateway: GatewayId,
    /// Why.
    pub reason: EvictionReason,
}

/// What the integrator must do after a session operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEffect {
    /// Publish this record to every receiver that binds sessions (cell workers, services, store, gateways).
    Record(SessionChange),
    /// Tell the gateway to drop the session.
    Evict(Eviction),
}

/// Why a SessionBind was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BindError {
    /// Unknown session (never issued or ended): security event (a gateway asserted a session `auth` never made).
    #[error("unknown session")]
    Unknown,
    /// Token MAC or Hello build differs from the `/join` record (T4): security event.
    #[error("token or Hello does not match the join record")]
    Mismatch,
    /// Already bound to a gateway, or not waiting for a bind (T12): refused **without** a security event; that
    /// gateway frees the slot.
    #[error("session already bound")]
    AlreadyBound,
    /// The bind deadline passed (a late first attempt): refused without a security event.
    #[error("session bind deadline passed")]
    Expired,
}

impl BindError {
    /// True if this refusal must raise `auth.sessionbind_refused` as a security event (T12 says the
    /// already-bound and late cases must not).
    pub const fn is_security_event(self) -> bool {
        !matches!(self, BindError::AlreadyBound | BindError::Expired)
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

/// Why a resume was refused by the table (before the signature is checked).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ResumeRefusal {
    /// No such session (closed, kicked, expired or never issued).
    #[error("no resumable session")]
    NoSession,
    /// The session is waiting for its first bind (a token is outstanding): nothing to resume.
    #[error("session not active or lingering")]
    NotResumable,
    /// The ticket is not the session's current ticket (already used: replay) or names another key.
    #[error("resume ticket already used or superseded")]
    TicketSpent,
}

/// The session table.
#[derive(Debug)]
pub struct SessionTable {
    map: HashMap<SessionId, SessionRecord>,
    max: usize,
    version: u64,
    /// Bumped on every change, published or not (a holder that persists the table knows when to write it).
    revision: u64,
}

impl SessionTable {
    /// A table bounded to `max` sessions.
    pub fn new(max: usize) -> Self {
        Self {
            map: HashMap::new(),
            max,
            version: 0,
            revision: 0,
        }
    }

    fn next_version(&mut self) -> u64 {
        self.version = self.version.saturating_add(1);
        self.revision = self.revision.wrapping_add(1);
        self.version
    }

    /// Changes so far (every mutation bumps it).
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Takes a session back as it was (its phase, gateway and record version kept): an `auth` restart within one
    /// world boot (W6code-7). Record versions continue above every restored one.
    pub fn restore(&mut self, rec: SessionRecord) -> Result<(), SessionError> {
        if self.map.contains_key(&rec.session) {
            return Err(SessionError::Duplicate);
        }
        if self.map.len() >= self.max {
            return Err(SessionError::Full);
        }
        self.version = self.version.max(rec.version);
        self.revision = self.revision.wrapping_add(1);
        self.map.insert(rec.session, rec);
        Ok(())
    }

    fn change(rec: &SessionRecord, status: SessionStatus) -> SessionChange {
        SessionChange {
            session: rec.session,
            player: rec.player,
            gateway: rec.gateway,
            status,
            version: rec.version,
        }
    }

    /// Number of sessions (every phase).
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Records a new session at `/join` (its phase must be [`SessionPhase::Issued`]).
    pub fn insert(&mut self, mut rec: SessionRecord) -> Result<(), SessionError> {
        if self.map.contains_key(&rec.session) {
            return Err(SessionError::Duplicate);
        }
        if self.map.len() >= self.max {
            return Err(SessionError::Full);
        }
        rec.version = self.next_version();
        self.map.insert(rec.session, rec);
        Ok(())
    }

    /// Looks up a session.
    pub fn get(&self, s: SessionId) -> Option<&SessionRecord> {
        self.map.get(&s)
    }

    /// The gateway whose inputs for `session` are accepted now (bus `SessionView`): only for ACTIVE sessions.
    pub fn bound_gateway(&self, session: SessionId) -> Option<GatewayId> {
        self.map
            .get(&session)
            .filter(|r| r.phase == SessionPhase::Active)
            .and_then(|r| r.gateway)
    }

    /// Handles `SessionBind{session_id, token_hmac}` from `gateway` (T4, T12). On success the session is ACTIVE and
    /// the returned change must be published before the bind is answered.
    pub fn bind(
        &mut self,
        session: SessionId,
        gateway: GatewayId,
        token_mac: &[u8; MAC_BYTES],
        hello_build: &str,
        now: UnixMillis,
    ) -> Result<SessionChange, BindError> {
        let version = self.version.saturating_add(1);
        let rec = self.map.get_mut(&session).ok_or(BindError::Unknown)?;
        // T4: the token's private MAC and the Hello's build must both match the `/join` (or `/resume`) record.
        if !crate::util::ct_eq(&rec.token_mac, token_mac) || rec.build != hello_build {
            return Err(BindError::Mismatch);
        }
        match rec.phase {
            SessionPhase::Issued { bind_by } if now < bind_by => {}
            SessionPhase::Issued { .. } => return Err(BindError::Expired),
            SessionPhase::Active | SessionPhase::Linger { .. } => {
                return Err(BindError::AlreadyBound);
            }
        }
        rec.gateway = Some(gateway);
        rec.phase = SessionPhase::Active;
        rec.version = version;
        self.version = version;
        self.revision = self.revision.wrapping_add(1);
        Ok(Self::change(rec, SessionStatus::Active))
    }

    /// The gateway reports the session closed (bus `SessionClosed`): ACTIVE → LINGER. Ignored unless the session is
    /// ACTIVE on that very gateway (a gateway can only close its own sessions).
    pub fn close(
        &mut self,
        session: SessionId,
        gateway: GatewayId,
        now: UnixMillis,
        linger: Duration,
    ) -> Option<SessionChange> {
        let version = self.version.saturating_add(1);
        let rec = self.map.get_mut(&session)?;
        if rec.phase != SessionPhase::Active || rec.gateway != Some(gateway) {
            return None;
        }
        rec.phase = SessionPhase::Linger {
            until: now.saturating_add(linger),
        };
        rec.version = version;
        self.version = version;
        self.revision = self.revision.wrapping_add(1);
        Some(Self::change(rec, SessionStatus::Linger))
    }

    /// The gateway is gone (link loss, deny-listed node, missed liveness): every session ACTIVE on it lingers, so
    /// its clients can `/resume` to another gateway (ADR-0003 §D11 "Gateway crash").
    pub fn gateway_lost(
        &mut self,
        gateway: GatewayId,
        now: UnixMillis,
        linger: Duration,
    ) -> Vec<SessionChange> {
        let lost: Vec<SessionId> = self
            .map
            .values()
            .filter(|r| r.phase == SessionPhase::Active && r.gateway == Some(gateway))
            .map(|r| r.session)
            .collect();
        lost.into_iter()
            .filter_map(|s| self.close(s, gateway, now, linger))
            .collect()
    }

    /// Reconciles a gateway's live-session report: every session ACTIVE on `gateway` that is not in `live` lingers
    /// (a lost at-most-once `SessionClosed` cannot leave a session ACTIVE forever).
    pub fn reconcile(
        &mut self,
        gateway: GatewayId,
        live: &std::collections::HashSet<SessionId>,
        now: UnixMillis,
        linger: Duration,
    ) -> Vec<SessionChange> {
        let gone: Vec<SessionId> = self
            .map
            .values()
            .filter(|r| {
                r.phase == SessionPhase::Active
                    && r.gateway == Some(gateway)
                    && !live.contains(&r.session)
            })
            .map(|r| r.session)
            .collect();
        gone.into_iter()
            .filter_map(|s| self.close(s, gateway, now, linger))
            .collect()
    }

    /// Checks that `session` may be resumed with the ticket `ticket_id` for resume key `resume_key`.
    pub fn check_resume(
        &self,
        session: SessionId,
        ticket_id: &[u8; 16],
        resume_key: &[u8; 32],
    ) -> Result<&SessionRecord, ResumeRefusal> {
        let rec = self.map.get(&session).ok_or(ResumeRefusal::NoSession)?;
        if !matches!(
            rec.phase,
            SessionPhase::Active | SessionPhase::Linger { .. }
        ) {
            return Err(ResumeRefusal::NotResumable);
        }
        if !crate::util::ct_eq(&rec.ticket_id, ticket_id)
            || !crate::util::ct_eq(&rec.resume_key, resume_key)
        {
            return Err(ResumeRefusal::TicketSpent);
        }
        Ok(rec)
    }

    /// Completes a resume (after [`SessionTable::check_resume`] and the signature check): the session waits for a
    /// bind with the new token, under the next resume key and ticket. Returns the effects: a LINGER record and an
    /// eviction of the old gateway if the session was ACTIVE there.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_resume(
        &mut self,
        session: SessionId,
        expect_ticket: &[u8; 16],
        token_mac: [u8; MAC_BYTES],
        next_key: [u8; 32],
        next_ticket: [u8; 16],
        bind_by: UnixMillis,
    ) -> Result<Vec<SessionEffect>, ResumeRefusal> {
        let version = self.version.saturating_add(1);
        let rec = self.map.get_mut(&session).ok_or(ResumeRefusal::NoSession)?;
        if !crate::util::ct_eq(&rec.ticket_id, expect_ticket) {
            return Err(ResumeRefusal::TicketSpent);
        }
        let mut effects = Vec::new();
        if rec.phase == SessionPhase::Active {
            if let Some(g) = rec.gateway {
                effects.push(SessionEffect::Evict(Eviction {
                    session,
                    gateway: g,
                    reason: EvictionReason::Resumed,
                }));
            }
            rec.version = version;
            self.version = version;
            self.revision = self.revision.wrapping_add(1);
            effects.push(SessionEffect::Record(Self::change(
                rec,
                SessionStatus::Linger,
            )));
        }
        rec.token_mac = token_mac;
        rec.resume_key = next_key;
        rec.ticket_id = next_ticket;
        rec.phase = SessionPhase::Issued { bind_by };
        self.revision = self.revision.wrapping_add(1);
        Ok(effects)
    }

    /// Removes sessions whose bind deadline or linger passed; returns them with their CLOSED records.
    pub fn expire(&mut self, now: UnixMillis) -> Vec<(SessionRecord, SessionChange)> {
        let due: Vec<SessionId> = self
            .map
            .values()
            .filter(|r| match r.phase {
                SessionPhase::Issued { bind_by } => now >= bind_by,
                SessionPhase::Linger { until } => now >= until,
                SessionPhase::Active => false,
            })
            .map(|r| r.session)
            .collect();
        due.into_iter().filter_map(|s| self.end(s)).collect()
    }

    /// Ends a session at once (kick, supersede, uncollected join); returns it with its CLOSED record.
    pub fn end(&mut self, session: SessionId) -> Option<(SessionRecord, SessionChange)> {
        let version = self.next_version();
        let mut rec = self.map.remove(&session)?;
        rec.version = version;
        let change = Self::change(&rec, SessionStatus::Closed);
        Some((rec, change))
    }

    /// Sessions of `account`, oldest first.
    pub fn of_account(&self, account: &AccountId) -> Vec<SessionId> {
        let mut v: Vec<(UnixMillis, SessionId)> = self
            .map
            .values()
            .filter(|r| r.account == *account)
            .map(|r| (r.created, r.session))
            .collect();
        v.sort_unstable();
        v.into_iter().map(|(_, s)| s).collect()
    }

    /// The current record of every published (ACTIVE or LINGER) session, for a receiver that (re)connects.
    pub fn published(&self) -> Vec<SessionChange> {
        self.map
            .values()
            .filter_map(|r| match r.phase {
                SessionPhase::Active => Some(Self::change(r, SessionStatus::Active)),
                SessionPhase::Linger { .. } if r.gateway.is_some() => {
                    Some(Self::change(r, SessionStatus::Linger))
                }
                _ => None,
            })
            .collect()
    }

    /// Iterates sessions (management `sessions list`).
    pub fn iter(&self) -> impl Iterator<Item = &SessionRecord> {
        self.map.values()
    }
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

    const T0: UnixMillis = UnixMillis::new(1_000_000);

    fn rec(n: u64) -> SessionRecord {
        SessionRecord {
            session: SessionId::new(n).unwrap(),
            player: PlayerId::new(1).unwrap(),
            account: AccountId([0; 16]),
            build: "1".into(),
            created: UnixMillis::new(n),
            token_mac: [7; 16],
            gateway: None,
            phase: SessionPhase::Issued {
                bind_by: T0.saturating_add(Duration::from_secs(40)),
            },
            resume_key: [1; 32],
            ticket_id: [2; 16],
            version: 0,
        }
    }

    fn sid(n: u64) -> SessionId {
        SessionId::new(n).unwrap()
    }

    #[test]
    fn first_bind_wins_and_mismatch_is_refused() {
        let mut t = SessionTable::new(4);
        t.insert(rec(1)).unwrap();
        assert_eq!(t.insert(rec(1)), Err(SessionError::Duplicate));
        let s = sid(1);
        assert_eq!(
            t.bind(s, GatewayId(1), &[8; 16], "1", T0).map(|_| ()),
            Err(BindError::Mismatch)
        );
        assert!(BindError::Mismatch.is_security_event());
        let c = t.bind(s, GatewayId(1), &[7; 16], "1", T0).unwrap();
        assert_eq!(c.status, SessionStatus::Active);
        assert_eq!(c.gateway, Some(GatewayId(1)));
        let again = t.bind(s, GatewayId(2), &[7; 16], "1", T0).map(|_| ());
        assert_eq!(again, Err(BindError::AlreadyBound));
        assert!(
            !BindError::AlreadyBound.is_security_event(),
            "T12: no security event"
        );
        assert_eq!(t.bound_gateway(s), Some(GatewayId(1)));
        assert_eq!(
            t.bind(sid(2), GatewayId(1), &[7; 16], "1", T0).map(|_| ()),
            Err(BindError::Unknown)
        );
        assert!(t.end(s).is_some());
        assert!(t.is_empty());
    }

    #[test]
    fn late_first_bind_is_refused_quietly_and_unbound_sessions_expire() {
        let mut t = SessionTable::new(4);
        t.insert(rec(1)).unwrap();
        let late = T0.saturating_add(Duration::from_secs(40));
        assert_eq!(
            t.bind(sid(1), GatewayId(1), &[7; 16], "1", late)
                .map(|_| ()),
            Err(BindError::Expired)
        );
        assert!(!BindError::Expired.is_security_event());
        let gone = t.expire(late);
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].1.status, SessionStatus::Closed);
        assert!(t.is_empty(), "a token never used frees its row (T4secu-4)");
    }

    #[test]
    fn close_lingers_then_ends_and_only_the_bound_gateway_may_close() {
        let mut t = SessionTable::new(4);
        t.insert(rec(1)).unwrap();
        let v_bind = t
            .bind(sid(1), GatewayId(1), &[7; 16], "1", T0)
            .unwrap()
            .version;
        assert_eq!(t.close(sid(1), GatewayId(9), T0, DEFAULT_LINGER), None);
        let c = t.close(sid(1), GatewayId(1), T0, DEFAULT_LINGER).unwrap();
        assert_eq!(c.status, SessionStatus::Linger);
        assert!(c.version > v_bind);
        assert_eq!(
            t.bound_gateway(sid(1)),
            None,
            "no inputs accepted while lingering"
        );
        assert_eq!(t.close(sid(1), GatewayId(1), T0, DEFAULT_LINGER), None);
        assert!(
            t.expire(T0.saturating_add(Duration::from_secs(29)))
                .is_empty()
        );
        let gone = t.expire(T0.saturating_add(DEFAULT_LINGER));
        assert_eq!(gone.len(), 1);
        assert!(gone[0].1.version > c.version);
        assert!(t.is_empty());
    }

    #[test]
    fn gateway_loss_and_reconcile_linger_only_that_gateways_sessions() {
        let mut t = SessionTable::new(8);
        for n in 1..=4 {
            t.insert(rec(n)).unwrap();
        }
        t.bind(sid(1), GatewayId(1), &[7; 16], "1", T0).unwrap();
        t.bind(sid(2), GatewayId(1), &[7; 16], "1", T0).unwrap();
        t.bind(sid(3), GatewayId(2), &[7; 16], "1", T0).unwrap();
        let lost = t.gateway_lost(GatewayId(1), T0, DEFAULT_LINGER);
        assert_eq!(lost.len(), 2);
        assert!(lost.iter().all(|c| c.status == SessionStatus::Linger));
        assert_eq!(t.bound_gateway(sid(3)), Some(GatewayId(2)));
        assert!(matches!(
            t.get(sid(4)).unwrap().phase,
            SessionPhase::Issued { .. }
        ));
        let live = std::collections::HashSet::new();
        let gone = t.reconcile(GatewayId(2), &live, T0, DEFAULT_LINGER);
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].session, sid(3));
        assert_eq!(
            t.published().len(),
            3,
            "three lingering sessions are published"
        );
    }

    #[test]
    fn resume_is_single_use_and_evicts_the_old_gateway() {
        let mut t = SessionTable::new(4);
        t.insert(rec(1)).unwrap();
        t.bind(sid(1), GatewayId(1), &[7; 16], "1", T0).unwrap();
        assert_eq!(
            t.check_resume(sid(1), &[9; 16], &[1; 32]).map(|_| ()),
            Err(ResumeRefusal::TicketSpent)
        );
        assert_eq!(
            t.check_resume(sid(1), &[2; 16], &[9; 32]).map(|_| ()),
            Err(ResumeRefusal::TicketSpent)
        );
        assert!(t.check_resume(sid(1), &[2; 16], &[1; 32]).is_ok());
        let fx = t
            .complete_resume(
                sid(1),
                &[2; 16],
                [8; 16],
                [3; 32],
                [4; 16],
                T0.saturating_add(Duration::from_secs(40)),
            )
            .unwrap();
        assert_eq!(
            fx[0],
            SessionEffect::Evict(Eviction {
                session: sid(1),
                gateway: GatewayId(1),
                reason: EvictionReason::Resumed
            })
        );
        assert!(matches!(fx[1], SessionEffect::Record(c) if c.status == SessionStatus::Linger));
        // The old ticket is spent; the session waits for a bind with the new token.
        assert_eq!(
            t.check_resume(sid(1), &[2; 16], &[1; 32]).map(|_| ()),
            Err(ResumeRefusal::NotResumable)
        );
        assert_eq!(
            t.bind(sid(1), GatewayId(2), &[7; 16], "1", T0).map(|_| ()),
            Err(BindError::Mismatch),
            "the old token no longer binds"
        );
        assert!(t.bind(sid(1), GatewayId(2), &[8; 16], "1", T0).is_ok());
        assert_eq!(t.bound_gateway(sid(1)), Some(GatewayId(2)));
        assert_eq!(
            t.check_resume(sid(1), &[4; 16], &[3; 32])
                .map(|r| r.session),
            Ok(sid(1))
        );
        assert_eq!(
            t.check_resume(sid(2), &[4; 16], &[3; 32]).map(|_| ()),
            Err(ResumeRefusal::NoSession)
        );
    }

    #[test]
    fn bounded() {
        let mut t = SessionTable::new(1);
        t.insert(rec(1)).unwrap();
        assert_eq!(t.insert(rec(2)), Err(SessionError::Full));
        assert_eq!(t.of_account(&AccountId([0; 16])), vec![sid(1)]);
    }
}
