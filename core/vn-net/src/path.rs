// SPDX-License-Identifier: MIT OR Apache-2.0
//! Gateway-side path validation for REBIND (VN-E2; ADR-0002 rev 4 §D2.5 steps 2-5, §D4 "Gateway paths";
//! contracts §5.7 **T9**; threat model T-12, FZ-3).
//!
//! ```text
//! ACTIVE(p) ─REBIND passes step 2→ +CANDIDATE(p') ─higher seq→ CANDIDATE(p'') (supersede)
//! CANDIDATE ─valid echo→ ACTIVE(p'), gen+1 ; ─2 s→ dropped ; ACTIVE ─no path_token echo 2 s→ STALLED ─echo→ ACTIVE
//! ```
//!
//! Invariants (the TLA+ path model's, §D11):
//!
//! 1. Data goes only to the validated (active) path; a candidate receives PATH challenges and nothing else.
//! 2. **Anti-amplification:** bytes sent to a candidate ≤ 3 × bytes authenticated from it (RFC 9000 §8).
//! 3. At most one candidate per session; a REBIND with a higher keep-alive sequence supersedes it.
//! 4. No promotion without an echo of a challenge value sent to that address, from that address; promotions draw
//!    from a bucket of 3 refilled 3 per 5 s.
//!
//! This module is pure state; the server endpoint does the AEAD work and the sending.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_proto::vnp::{PathChunk, PathKind};

use crate::crypto::ct_eq;
use crate::limit::{BucketConfig, TokenBucket};

/// Path validation parameters (all `[INVENTED]` defaults from ADR-0002 §D2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathConfig {
    /// Anti-amplification factor (3, T9).
    pub amplification_factor: u64,
    /// Challenge send times after the candidate is created (0, 250, 750 ms).
    pub challenge_schedule: [Duration; 3],
    /// A candidate without a valid echo is dropped after this (2 s).
    pub candidate_timeout: Duration,
    /// REBIND attempts per session before AEAD work (≤ 6 per 5 s).
    pub attempts: BucketConfig,
    /// Promotions per session (bucket of 3, refilled 3 per 5 s).
    pub promotions: BucketConfig,
    /// Without an echo of a recent `path_token` for this long, the active path is STALLED (2 s).
    pub liveness_timeout: Duration,
    /// Recent path tokens accepted as echoes.
    pub path_token_history: usize,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            amplification_factor: 3,
            challenge_schedule: [
                Duration::ZERO,
                Duration::from_millis(250),
                Duration::from_millis(750),
            ],
            candidate_timeout: Duration::from_secs(2),
            attempts: BucketConfig::per_period(6, Duration::from_secs(5), 6),
            promotions: BucketConfig::per_period(3, Duration::from_secs(5), 3),
            liveness_timeout: Duration::from_secs(2),
            path_token_history: 4,
        }
    }
}

/// Liveness of the active path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    /// Echoes arrive (or liveness is not armed yet).
    Active,
    /// No echo for `liveness_timeout`: keep-alives only.
    Stalled,
}

/// A REBIND refused before or after AEAD work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebindReject {
    /// The keep-alive sequence is not above the last REBIND's.
    OldSequence,
    /// Over the per-session attempt budget.
    RateLimited,
}

/// What a valid REBIND did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebindOutcome {
    /// A new candidate path was created.
    NewCandidate,
    /// A pending candidate on another address was superseded.
    Superseded {
        /// The address that lost its candidacy (its budget is closed).
        previous: SocketAddr,
    },
    /// The REBIND came from the active path; nothing changes.
    FromActive,
}

/// A promotion refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromoteReject {
    /// No candidate, or the echo came from another address.
    NoCandidate,
    /// `rebind_id` or value does not match a challenge sent to this address.
    Mismatch,
    /// The promotion bucket is empty.
    RateLimited,
}

/// A successful promotion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Promotion {
    /// Previous active address.
    pub from: SocketAddr,
    /// New active address.
    pub to: SocketAddr,
    /// New path generation (route tickets carry it).
    pub generation: u16,
}

#[derive(Debug, Clone)]
struct Candidate {
    addr: SocketAddr,
    rebind_id: u64,
    created: Instant,
    values: [u64; 3],
    next_challenge: usize,
    rx_bytes: u64,
    tx_bytes: u64,
}

/// Path state of one session at the gateway.
#[derive(Debug, Clone)]
pub struct PathValidator {
    cfg: PathConfig,
    active: SocketAddr,
    generation: u16,
    candidate: Option<Candidate>,
    last_rebind_seq: Option<u64>,
    attempts: TokenBucket,
    promotions: TokenBucket,
    tokens: VecDeque<u32>,
    last_echo: Option<Instant>,
    armed_at: Option<Instant>,
    liveness: Liveness,
}

impl PathValidator {
    /// A session whose validated path is `active` (the handshake validated it).
    pub fn new(cfg: PathConfig, active: SocketAddr) -> Self {
        Self {
            cfg,
            active,
            generation: 0,
            candidate: None,
            last_rebind_seq: None,
            attempts: TokenBucket::new(cfg.attempts),
            promotions: TokenBucket::new(cfg.promotions),
            tokens: VecDeque::new(),
            last_echo: None,
            armed_at: None,
            liveness: Liveness::Active,
        }
    }

    /// The validated path.
    pub fn active(&self) -> SocketAddr {
        self.active
    }

    /// Path generation.
    pub fn generation(&self) -> u16 {
        self.generation
    }

    /// The candidate address, if any.
    pub fn candidate(&self) -> Option<SocketAddr> {
        self.candidate.as_ref().map(|c| c.addr)
    }

    /// Bytes sent to / authenticated from the current candidate.
    pub fn candidate_bytes(&self) -> Option<(u64, u64)> {
        self.candidate.as_ref().map(|c| (c.tx_bytes, c.rx_bytes))
    }

    /// Liveness of the active path.
    pub fn liveness(&self) -> Liveness {
        self.liveness
    }

    /// Step 2, before any AEAD work: the sequence must be above the last REBIND's and the session within its
    /// attempt budget. Consumes an attempt token only when the sequence check passes.
    pub fn pre_check(&mut self, now: Instant, keep_alive_seq: u64) -> Result<(), RebindReject> {
        if self.last_rebind_seq.is_some_and(|l| keep_alive_seq <= l) {
            return Err(RebindReject::OldSequence);
        }
        if !self.attempts.try_take(now, 1) {
            return Err(RebindReject::RateLimited);
        }
        Ok(())
    }

    /// Step 3, after the keep-alive authenticated (key possession): create or supersede the candidate.
    /// `values` are three fresh 64-bit CSPRNG challenge values; `rx_bytes` is the REBIND's size.
    pub fn on_rebind(
        &mut self,
        now: Instant,
        from: SocketAddr,
        rebind_id: u64,
        keep_alive_seq: u64,
        rx_bytes: usize,
        values: [u64; 3],
    ) -> RebindOutcome {
        self.last_rebind_seq = Some(keep_alive_seq);
        if from == self.active {
            return RebindOutcome::FromActive;
        }
        let previous = self.candidate.as_ref().map(|c| c.addr);
        self.candidate = Some(Candidate {
            addr: from,
            rebind_id,
            created: now,
            values,
            next_challenge: 0,
            rx_bytes: rx_bytes as u64,
            tx_bytes: 0,
        });
        match previous {
            Some(p) => RebindOutcome::Superseded { previous: p },
            None => RebindOutcome::NewCandidate,
        }
    }

    /// Credits authenticated bytes received from `from` to the candidate's budget.
    pub fn on_candidate_rx(&mut self, from: SocketAddr, bytes: usize) {
        if let Some(c) = self.candidate.as_mut()
            && c.addr == from
        {
            c.rx_bytes = c.rx_bytes.saturating_add(bytes as u64);
        }
    }

    /// The next due challenge if sending `datagram_bytes` stays within `tx ≤ 3 × rx`. A due challenge that does
    /// not fit the budget is skipped, never queued.
    pub fn poll_challenge(
        &mut self,
        now: Instant,
        datagram_bytes: usize,
    ) -> Option<(SocketAddr, PathChunk)> {
        let factor = self.cfg.amplification_factor;
        let schedule = self.cfg.challenge_schedule;
        let c = self.candidate.as_mut()?;
        while let Some(&at) = schedule.get(c.next_challenge) {
            if now.saturating_duration_since(c.created) < at {
                return None;
            }
            let i = c.next_challenge;
            c.next_challenge = c.next_challenge.saturating_add(1);
            let after = c.tx_bytes.saturating_add(datagram_bytes as u64);
            if after > c.rx_bytes.saturating_mul(factor) {
                continue;
            }
            c.tx_bytes = after;
            let value = c.values.get(i).copied()?;
            return Some((
                c.addr,
                PathChunk {
                    kind: PathKind::Challenge,
                    rebind_id: c.rebind_id,
                    value,
                },
            ));
        }
        None
    }

    /// Step 4: an AEAD-valid PATH response from `from`.
    pub fn on_response(
        &mut self,
        now: Instant,
        from: SocketAddr,
        chunk: &PathChunk,
    ) -> Result<Promotion, PromoteReject> {
        let c = self
            .candidate
            .as_ref()
            .filter(|c| c.addr == from)
            .ok_or(PromoteReject::NoCandidate)?;
        let sent = c.next_challenge.min(c.values.len());
        let matches = chunk.kind == PathKind::Response
            && chunk.rebind_id == c.rebind_id
            && c.values
                .iter()
                .take(sent)
                .any(|v| ct_eq(&v.to_le_bytes(), &chunk.value.to_le_bytes()));
        if !matches {
            return Err(PromoteReject::Mismatch);
        }
        if !self.promotions.try_take(now, 1) {
            self.candidate = None;
            return Err(PromoteReject::RateLimited);
        }
        let promotion = Promotion {
            from: self.active,
            to: from,
            generation: self.generation.wrapping_add(1),
        };
        self.active = from;
        self.generation = promotion.generation;
        self.candidate = None;
        self.liveness = Liveness::Active;
        self.last_echo = Some(now);
        Ok(promotion)
    }

    /// Drops the candidate if it is at `addr` (another client completed a handshake from that address, T4secu-9).
    /// Returns whether one was dropped.
    pub fn drop_candidate(&mut self, addr: SocketAddr) -> bool {
        if self.candidate.as_ref().is_some_and(|c| c.addr == addr) {
            self.candidate = None;
            return true;
        }
        false
    }

    /// Drops a candidate older than the timeout (the validated path stays, F14). Returns its address.
    pub fn expire(&mut self, now: Instant) -> Option<SocketAddr> {
        let timeout = self.cfg.candidate_timeout;
        if self
            .candidate
            .as_ref()
            .is_some_and(|c| now.saturating_duration_since(c.created) >= timeout)
        {
            return self.candidate.take().map(|c| c.addr);
        }
        None
    }

    /// Records a `path_token` sent in a TIMESYNC on the active path (arms liveness).
    pub fn issue_path_token(&mut self, now: Instant, token: u32) {
        if self.tokens.len() >= self.cfg.path_token_history.max(1) {
            self.tokens.pop_front();
        }
        self.tokens.push_back(token);
        if self.armed_at.is_none() {
            self.armed_at = Some(now);
        }
    }

    /// An echo arrived on the active path. Returns `true` when it matched a recent token.
    pub fn on_echo(&mut self, now: Instant, echo: u32) -> bool {
        let ok = self
            .tokens
            .iter()
            .any(|t| ct_eq(&t.to_le_bytes(), &echo.to_le_bytes()));
        if ok {
            self.last_echo = Some(now);
            self.liveness = Liveness::Active;
        }
        ok
    }

    /// Re-evaluates liveness.
    pub fn update_liveness(&mut self, now: Instant) -> Liveness {
        if let Some(armed) = self.armed_at {
            let since = self.last_echo.map_or(armed, |e| e.max(armed));
            if now.saturating_duration_since(since) >= self.cfg.liveness_timeout {
                self.liveness = Liveness::Stalled;
            }
        }
        self.liveness
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn addr(p: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], p))
    }

    #[test]
    fn challenges_follow_schedule_within_3x() {
        let t0 = Instant::now();
        let mut p = PathValidator::new(PathConfig::default(), addr(1));
        p.pre_check(t0, 10).unwrap();
        assert_eq!(
            p.on_rebind(t0, addr(2), 7, 10, 160, [1, 2, 3]),
            RebindOutcome::NewCandidate
        );
        let (to, c) = p.poll_challenge(t0, 46).unwrap();
        assert_eq!((to, c.value, c.rebind_id), (addr(2), 1, 7));
        assert!(
            p.poll_challenge(t0 + Duration::from_millis(249), 46)
                .is_none()
        );
        assert_eq!(
            p.poll_challenge(t0 + Duration::from_millis(250), 46)
                .unwrap()
                .1
                .value,
            2
        );
        assert_eq!(
            p.poll_challenge(t0 + Duration::from_millis(750), 46)
                .unwrap()
                .1
                .value,
            3
        );
        assert!(p.poll_challenge(t0 + Duration::from_secs(1), 46).is_none());
        let (tx, rx) = p.candidate_bytes().unwrap();
        assert_eq!((tx, rx), (138, 160));
        assert!(tx <= 3 * rx);
    }

    #[test]
    fn budget_skips_oversized_challenges() {
        let t0 = Instant::now();
        let mut p = PathValidator::new(PathConfig::default(), addr(1));
        p.on_rebind(t0, addr(2), 7, 10, 20, [1, 2, 3]);
        // 3 × 20 = 60 B budget: one 46 B challenge fits, the next two do not.
        assert!(p.poll_challenge(t0, 46).is_some());
        assert!(p.poll_challenge(t0 + Duration::from_secs(1), 46).is_none());
        assert_eq!(p.candidate_bytes().unwrap().0, 46);
    }

    #[test]
    fn promotion_rules() {
        let t0 = Instant::now();
        let mut p = PathValidator::new(PathConfig::default(), addr(1));
        p.on_rebind(t0, addr(2), 7, 10, 160, [11, 22, 33]);
        p.poll_challenge(t0, 46).unwrap();
        let resp = |id, v| PathChunk {
            kind: PathKind::Response,
            rebind_id: id,
            value: v,
        };
        // From another address, wrong id, unsent value: refused.
        assert_eq!(
            p.on_response(t0, addr(3), &resp(7, 11)),
            Err(PromoteReject::NoCandidate)
        );
        assert_eq!(
            p.on_response(t0, addr(2), &resp(8, 11)),
            Err(PromoteReject::Mismatch)
        );
        assert_eq!(
            p.on_response(t0, addr(2), &resp(7, 22)),
            Err(PromoteReject::Mismatch)
        );
        let pr = p.on_response(t0, addr(2), &resp(7, 11)).unwrap();
        assert_eq!(
            pr,
            Promotion {
                from: addr(1),
                to: addr(2),
                generation: 1
            }
        );
        assert_eq!(p.active(), addr(2));
        assert!(p.candidate().is_none());
    }

    #[test]
    fn supersede_and_sequence_rules() {
        let t0 = Instant::now();
        let mut p = PathValidator::new(PathConfig::default(), addr(1));
        p.pre_check(t0, 10).unwrap();
        p.on_rebind(t0, addr(2), 1, 10, 160, [1, 2, 3]);
        assert_eq!(p.pre_check(t0, 10), Err(RebindReject::OldSequence));
        assert_eq!(p.pre_check(t0, 9), Err(RebindReject::OldSequence));
        p.pre_check(t0, 11).unwrap();
        assert_eq!(
            p.on_rebind(t0, addr(3), 2, 11, 160, [4, 5, 6]),
            RebindOutcome::Superseded { previous: addr(2) }
        );
        assert_eq!(p.candidate(), Some(addr(3)));
        assert_eq!(
            p.on_rebind(t0, addr(1), 3, 12, 160, [0; 3]),
            RebindOutcome::FromActive
        );
    }

    #[test]
    fn attempt_and_promotion_buckets() {
        let t0 = Instant::now();
        let mut p = PathValidator::new(PathConfig::default(), addr(1));
        for s in 0..6 {
            p.pre_check(t0, s * 2 + 1).unwrap();
            p.on_rebind(t0, addr(2), s, s * 2 + 1, 160, [s; 3]);
        }
        assert_eq!(p.pre_check(t0, 100), Err(RebindReject::RateLimited));
        // Promotions: 3, then refused until refill.
        let mut p = PathValidator::new(PathConfig::default(), addr(1));
        for i in 0..4u16 {
            p.on_rebind(
                t0,
                addr(10 + i),
                u64::from(i),
                u64::from(i) + 1,
                160,
                [9; 3],
            );
            p.poll_challenge(t0, 46).unwrap();
            let r = p.on_response(
                t0,
                addr(10 + i),
                &PathChunk {
                    kind: PathKind::Response,
                    rebind_id: u64::from(i),
                    value: 9,
                },
            );
            if i < 3 {
                assert!(r.is_ok());
            } else {
                assert_eq!(r, Err(PromoteReject::RateLimited));
            }
        }
    }

    #[test]
    fn candidate_expires_and_liveness() {
        let t0 = Instant::now();
        let mut p = PathValidator::new(PathConfig::default(), addr(1));
        p.on_rebind(t0, addr(2), 1, 1, 160, [1; 3]);
        assert_eq!(p.expire(t0 + Duration::from_millis(1999)), None);
        assert_eq!(p.expire(t0 + Duration::from_secs(2)), Some(addr(2)));
        assert_eq!(p.active(), addr(1));
        // Liveness is not armed until a token is issued.
        assert_eq!(
            p.update_liveness(t0 + Duration::from_secs(60)),
            Liveness::Active
        );
        p.issue_path_token(t0, 42);
        assert_eq!(
            p.update_liveness(t0 + Duration::from_millis(1999)),
            Liveness::Active
        );
        assert_eq!(
            p.update_liveness(t0 + Duration::from_secs(2)),
            Liveness::Stalled
        );
        assert!(!p.on_echo(t0 + Duration::from_secs(2), 41));
        assert!(p.on_echo(t0 + Duration::from_secs(2), 42));
        assert_eq!(p.liveness(), Liveness::Active);
    }

    proptest! {
        /// T9 / FZ-3 model check: whatever a spoofer does, bytes to any candidate stay ≤ 3 × bytes from it,
        /// and no promotion happens without echoing a value that was sent to that address.
        #[test]
        fn amplification_bound_holds(ops in proptest::collection::vec((0u8..4, 0u16..4, 0usize..200, 0u64..2000), 0..300)) {
            let t0 = Instant::now();
            let mut p = PathValidator::new(PathConfig::default(), addr(1));
            let mut seq = 1u64;
            let mut sent_to: std::collections::HashMap<SocketAddr, u64> = Default::default();
            let mut rx_from: std::collections::HashMap<SocketAddr, u64> = Default::default();
            for (op, a, n, ms) in ops {
                let now = t0 + Duration::from_millis(ms);
                let from = addr(2 + a);
                match op {
                    0 => {
                        seq += 1;
                        if p.pre_check(now, seq).is_ok() {
                            // A new candidacy starts a new budget.
                            sent_to.insert(from, 0);
                            rx_from.insert(from, 160);
                            p.on_rebind(now, from, seq, seq, 160, [seq, seq + 1, seq + 2]);
                        }
                    }
                    1 => {
                        if p.candidate() == Some(from) {
                            *rx_from.entry(from).or_default() += n as u64;
                        }
                        p.on_candidate_rx(from, n);
                    }
                    2 => {
                        if let Some((to, _)) = p.poll_challenge(now, 46 + n % 20) {
                            *sent_to.entry(to).or_default() += (46 + n % 20) as u64;
                        }
                    }
                    _ => {
                        let guess = PathChunk { kind: PathKind::Response, rebind_id: seq, value: 999_999 };
                        prop_assert!(p.on_response(now, from, &guess).is_err());
                    }
                }
                for (a, tx) in &sent_to {
                    prop_assert!(*tx <= 3 * rx_from.get(a).copied().unwrap_or(0));
                }
            }
            prop_assert_eq!(p.active(), addr(1));
        }
    }
}
