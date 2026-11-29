// SPDX-License-Identifier: MIT OR Apache-2.0
//! Gateway side of REBIND path validation (contracts T9; ADR-0002 rev 4 §D2.5 steps 2-4, §D4 "Gateway paths";
//! threat model FZ-3 gateway part, M1).
//!
//! - **Before any AEAD work** (step 2): the relay's authenticated rebind frame must name a BOUND session with
//!   matching `conn_tag` and `gen`, a keep-alive sequence above the session's last REBIND sequence, and the session
//!   must be within ≤6 attempts per 5 s. Only then does `vn-net` decrypt ticket and keep-alive (key possession).
//! - **One candidate per session** (step 3): a higher sequence supersedes a pending candidate from any relay or
//!   address, closing its budget. The validated path stays active. Challenges (64-bit CSPRNG) go at 0, 250 and
//!   750 ms; bytes to a candidate ≤ 3 × bytes from it; nothing else goes to a candidate.
//! - **Promotion** (step 4) on an AEAD-valid echo from the candidate address: downstream moves, `gen` + 1, a new
//!   route ticket follows on CONTROL. Promotions draw from a per-session bucket of 3, refilled 3 per 5 s. No echo
//!   in 2 s → the candidate is dropped and the validated path stays.
//!
//! TODO(M3): per-path liveness (`path_token` in TIMESYNC, STALLED state) once `vn-net` carries TIMESYNC; Attack F
//! and E′ runs (ADR-0002 §D11).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::bucket::{Rate, TokenBucket};

/// Size of one PATH challenge on the wire (≈46 B, §D2.5).
pub const CHALLENGE_BYTES: u64 = 46;

/// Tunables (`[INVENTED]` defaults from §D2.5).
#[derive(Debug, Clone, Copy)]
pub struct PathConfig {
    /// Pre-AEAD attempts per session.
    pub attempts: Rate,
    /// Promotions per session.
    pub promotions: Rate,
    /// Challenge schedule after the candidate opens.
    pub challenge_at: [Duration; 3],
    /// Candidate lifetime without an echo.
    pub candidate_ttl: Duration,
    /// Downstream bytes per received byte on a candidate.
    pub amplification: u64,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            attempts: Rate::per_window(6.0, Duration::from_secs(5)),
            promotions: Rate::per_window(3.0, Duration::from_secs(5)),
            challenge_at: [
                Duration::ZERO,
                Duration::from_millis(250),
                Duration::from_millis(750),
            ],
            candidate_ttl: Duration::from_secs(2),
            amplification: 3,
        }
    }
}

/// A pending candidate path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidatePath {
    /// Candidate address.
    pub addr: SocketAddr,
    /// The client's rebind id.
    pub rebind_id: u64,
    /// The REBIND's keep-alive sequence.
    pub seq: u64,
    /// The challenge value the client must echo.
    pub value: u64,
    /// Opened at.
    pub opened: Instant,
    /// Challenges sent.
    pub sent: u8,
    /// Bytes received from the candidate.
    pub bytes_in: u64,
    /// Bytes sent to the candidate.
    pub bytes_out: u64,
}

/// A PATH challenge to send (`kind 0, rebind_id, value`) to `addr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge {
    /// Destination (the candidate).
    pub addr: SocketAddr,
    /// Rebind id.
    pub rebind_id: u64,
    /// Value.
    pub value: u64,
}

/// Pre-AEAD refusal reasons (`net.rebind_reject` rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RebindDrop {
    /// `conn_tag` mismatch.
    ConnTag,
    /// `gen` is not the session's current generation.
    Generation,
    /// Sequence not above the last REBIND sequence.
    OldSequence,
    /// Over the per-session attempt bucket.
    Rate,
}

/// What a REBIND did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebindOutcome {
    /// Passed the pre-AEAD checks; `vn-net` must now verify ticket and keep-alive with the session keys, then call
    /// [`PathState::open_candidate`].
    Proceed,
    /// Refused before AEAD.
    Dropped(RebindDrop),
}

/// Promotion result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Promotion {
    /// The candidate is the active path now; the session's generation is `generation`.
    Promoted {
        /// Previous active address.
        from: SocketAddr,
        /// New active address.
        to: SocketAddr,
        /// New generation (issue a route ticket for it).
        generation: u16,
    },
    /// Refused (no matching candidate, wrong address, wrong value, or out of promotions).
    Refused,
}

/// Per-session path state.
#[derive(Debug, Clone)]
pub struct PathState {
    cfg: PathConfig,
    active: SocketAddr,
    generation: u16,
    conn_tag: u64,
    last_seq: Option<u64>,
    candidate: Option<CandidatePath>,
    attempts: TokenBucket,
    promotions: TokenBucket,
    supersedes: u64,
}

impl PathState {
    /// A session whose validated path is `active`, generation 0.
    pub fn new(cfg: PathConfig, active: SocketAddr, conn_tag: u64) -> Self {
        Self {
            attempts: TokenBucket::full(cfg.attempts),
            promotions: TokenBucket::full(cfg.promotions),
            cfg,
            active,
            generation: 0,
            conn_tag,
            last_seq: None,
            candidate: None,
            supersedes: 0,
        }
    }

    /// The validated path.
    pub fn active(&self) -> SocketAddr {
        self.active
    }

    /// Current generation.
    pub fn generation(&self) -> u16 {
        self.generation
    }

    /// The pending candidate.
    pub fn candidate(&self) -> Option<&CandidatePath> {
        self.candidate.as_ref()
    }

    /// Candidates superseded so far.
    pub fn supersedes(&self) -> u64 {
        self.supersedes
    }

    /// Step 2: checks a REBIND's opened ticket fields and clear sequence before any AEAD work.
    pub fn precheck(
        &mut self,
        conn_tag: u64,
        generation: u16,
        seq: u64,
        now: Instant,
    ) -> RebindOutcome {
        if conn_tag != self.conn_tag {
            return RebindOutcome::Dropped(RebindDrop::ConnTag);
        }
        if generation != self.generation {
            return RebindOutcome::Dropped(RebindDrop::Generation);
        }
        if self.last_seq.is_some_and(|l| seq <= l) {
            return RebindOutcome::Dropped(RebindDrop::OldSequence);
        }
        if !self.attempts.try_take(self.cfg.attempts, 1.0, now) {
            return RebindOutcome::Dropped(RebindDrop::Rate);
        }
        RebindOutcome::Proceed
    }

    /// Step 3, after `vn-net` verified ticket and keep-alive: opens (or supersedes) the candidate at `addr` and
    /// returns the first challenge. A REBIND from the active address only refreshes the sequence.
    pub fn open_candidate(
        &mut self,
        addr: SocketAddr,
        rebind_id: u64,
        seq: u64,
        value: u64,
        bytes_in: u64,
        now: Instant,
    ) -> Option<Challenge> {
        self.last_seq = Some(seq);
        if addr == self.active {
            self.candidate = None;
            return None;
        }
        if self.candidate.is_some() {
            self.supersedes = self.supersedes.saturating_add(1);
        }
        let mut c = CandidatePath {
            addr,
            rebind_id,
            seq,
            value,
            opened: now,
            sent: 0,
            bytes_in,
            bytes_out: 0,
        };
        let ch = Self::try_challenge(&mut c, self.cfg.amplification);
        self.candidate = Some(c);
        ch
    }

    fn try_challenge(c: &mut CandidatePath, amp: u64) -> Option<Challenge> {
        let after = c.bytes_out.saturating_add(CHALLENGE_BYTES);
        if after > c.bytes_in.saturating_mul(amp) {
            return None;
        }
        c.bytes_out = after;
        c.sent = c.sent.saturating_add(1);
        Some(Challenge {
            addr: c.addr,
            rebind_id: c.rebind_id,
            value: c.value,
        })
    }

    /// Bytes received from `addr` while it is the candidate (raises its 3× budget).
    pub fn on_candidate_bytes(&mut self, addr: SocketAddr, n: u64) {
        if let Some(c) = self.candidate.as_mut()
            && c.addr == addr
        {
            c.bytes_in = c.bytes_in.saturating_add(n);
        }
    }

    /// Resends challenges on schedule (250 ms, 750 ms) within the 3× budget; drops a candidate after 2 s.
    pub fn poll(&mut self, now: Instant) -> Option<Challenge> {
        let cfg = self.cfg;
        let c = self.candidate.as_mut()?;
        let age = now.saturating_duration_since(c.opened);
        if age >= cfg.candidate_ttl {
            self.candidate = None;
            return None;
        }
        let next = cfg.challenge_at.get(usize::from(c.sent)).copied()?;
        if age >= next {
            return Self::try_challenge(c, cfg.amplification);
        }
        None
    }

    /// Step 4: an AEAD-valid PATH response from `addr` echoing `(rebind_id, value)`.
    pub fn on_response(
        &mut self,
        addr: SocketAddr,
        rebind_id: u64,
        value: u64,
        now: Instant,
    ) -> Promotion {
        let Some(c) = self.candidate else {
            return Promotion::Refused;
        };
        if c.addr != addr || c.rebind_id != rebind_id || c.value != value {
            return Promotion::Refused;
        }
        if now.saturating_duration_since(c.opened) >= self.cfg.candidate_ttl {
            self.candidate = None;
            return Promotion::Refused;
        }
        if !self.promotions.try_take(self.cfg.promotions, 1.0, now) {
            return Promotion::Refused;
        }
        let from = self.active;
        self.active = addr;
        self.generation = self.generation.wrapping_add(1);
        self.candidate = None;
        Promotion::Promoted {
            from,
            to: addr,
            generation: self.generation,
        }
    }

    /// Whether a non-challenge datagram may go to `addr` (only the active path; nothing else to a candidate).
    pub fn may_send_data(&self, addr: SocketAddr) -> bool {
        addr == self.active
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn a(i: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], 1000 + i))
    }

    #[test]
    fn supersede_challenges_and_promotion() {
        let t = Instant::now();
        let mut p = PathState::new(PathConfig::default(), a(0), 42);
        assert_eq!(
            p.precheck(41, 0, 10, t),
            RebindOutcome::Dropped(RebindDrop::ConnTag)
        );
        assert_eq!(
            p.precheck(42, 1, 10, t),
            RebindOutcome::Dropped(RebindDrop::Generation)
        );
        assert_eq!(p.precheck(42, 0, 10, t), RebindOutcome::Proceed);
        let ch = p.open_candidate(a(1), 7, 10, 0xAAAA, 160, t).unwrap();
        assert_eq!(ch.addr, a(1));
        // Older or equal sequence: dropped before AEAD.
        assert_eq!(
            p.precheck(42, 0, 10, t),
            RebindOutcome::Dropped(RebindDrop::OldSequence)
        );
        // A newer REBIND from another address supersedes the candidate.
        assert_eq!(p.precheck(42, 0, 11, t), RebindOutcome::Proceed);
        let ch2 = p.open_candidate(a(2), 8, 11, 0xBBBB, 160, t).unwrap();
        assert_eq!(ch2.addr, a(2));
        assert_eq!(p.supersedes(), 1);
        // The superseded candidate's echo no longer promotes.
        assert_eq!(p.on_response(a(1), 7, 0xAAAA, t), Promotion::Refused);
        // Challenges at 250 and 750 ms, then nothing more (3 × 46 B ≤ 3 × 160 B).
        assert!(p.poll(t + Duration::from_millis(100)).is_none());
        assert!(p.poll(t + Duration::from_millis(250)).is_some());
        assert!(p.poll(t + Duration::from_millis(300)).is_none());
        assert!(p.poll(t + Duration::from_millis(750)).is_some());
        assert!(p.poll(t + Duration::from_millis(1500)).is_none());
        assert!(
            !p.may_send_data(a(2)),
            "nothing but challenges to a candidate"
        );
        // Wrong value or address: refused.
        assert_eq!(p.on_response(a(2), 8, 1, t), Promotion::Refused);
        assert_eq!(p.on_response(a(3), 8, 0xBBBB, t), Promotion::Refused);
        // Valid echo promotes and bumps the generation.
        assert_eq!(
            p.on_response(a(2), 8, 0xBBBB, t + Duration::from_millis(800)),
            Promotion::Promoted {
                from: a(0),
                to: a(2),
                generation: 1
            }
        );
        assert_eq!(p.active(), a(2));
        assert_eq!(
            p.precheck(42, 0, 12, t),
            RebindOutcome::Dropped(RebindDrop::Generation)
        );
    }

    #[test]
    fn no_echo_in_two_seconds_keeps_the_validated_path() {
        let t = Instant::now();
        let mut p = PathState::new(PathConfig::default(), a(0), 1);
        let _ = p.open_candidate(a(5), 1, 1, 9, 160, t);
        assert!(p.poll(t + Duration::from_secs(2)).is_none());
        assert!(p.candidate().is_none());
        assert_eq!(
            p.on_response(a(5), 1, 9, t + Duration::from_secs(2)),
            Promotion::Refused
        );
        assert_eq!(p.active(), a(0));
    }

    #[test]
    fn attempt_and_promotion_buckets() {
        let t = Instant::now();
        let mut p = PathState::new(PathConfig::default(), a(0), 1);
        let mut ok = 0;
        for s in 1..=20 {
            if p.precheck(1, 0, s, t) == RebindOutcome::Proceed {
                ok += 1;
            }
        }
        assert_eq!(ok, 6, "≤6 attempts per 5 s before AEAD");
        // Promotions: 3 per 5 s.
        let mut p = PathState::new(PathConfig::default(), a(0), 1);
        let mut promoted = 0;
        for i in 0..6u16 {
            let _ = p.open_candidate(a(10 + i), u64::from(i), u64::from(i) + 1, 5, 160, t);
            if matches!(
                p.on_response(a(10 + i), u64::from(i), 5, t),
                Promotion::Promoted { .. }
            ) {
                promoted += 1;
            }
        }
        assert_eq!(promoted, 3);
    }

    proptest! {
        // FZ-3 oracle (gateway): tx ≤ 3 × rx on candidates, one candidate at a time, no promotion without echo.
        #[test]
        fn path_invariants(ops in proptest::collection::vec((0u8..4, 1u16..6, 0u64..3, 0u64..400), 1..200)) {
            let t0 = Instant::now();
            let mut p = PathState::new(PathConfig::default(), a(0), 1);
            let mut seq = 0u64;
            let mut gen_before = p.generation();
            for (step, (op, addr, val, n)) in ops.into_iter().enumerate() {
                let now = t0 + Duration::from_millis(step as u64 * 37);
                match op {
                    0 => {
                        seq += 1;
                        if p.precheck(1, p.generation(), seq, now) == RebindOutcome::Proceed {
                            let _ = p.open_candidate(a(addr), u64::from(addr), seq, val, 160, now);
                        }
                    }
                    1 => { let _ = p.poll(now); }
                    2 => p.on_candidate_bytes(a(addr), n),
                    _ => {
                        let cand = p.candidate().copied();
                        let r = p.on_response(a(addr), u64::from(addr), val, now);
                        if let Promotion::Promoted { to, .. } = r {
                            let c = cand.unwrap();
                            prop_assert_eq!(c.addr, to);
                            prop_assert_eq!(c.value, val);
                        }
                    }
                }
                if let Some(c) = p.candidate() {
                    prop_assert!(c.bytes_out <= c.bytes_in * 3);
                    prop_assert!(c.addr != p.active());
                }
                prop_assert!(p.generation() == gen_before || p.generation() == gen_before.wrapping_add(1));
                gen_before = p.generation();
            }
        }
    }
}
