// SPDX-License-Identifier: MIT OR Apache-2.0
//! Inbound per-client caps above the transport (contracts rev 3 §5.11; ADR-0002 rev 4 §D6 inbound limits; threat
//! model §6 "Input rate").
//!
//! Split of duties (wave 2): `vn-net` charges every **authenticated packet** (≤60 pps, ≤16 KB/s, OWNER/INPUT
//! ≤8 KB/s, 2 s burst, kick after 10 s of sustained excess) and owns fragment reassembly with its per-channel,
//! 16 KB and gateway-wide 64 MB limits (`vn_net::limit`, `vn_net::conn`). The gateway adds what only it can see:
//!
//! - message-level rules: a channel the client may not use (BULK, SNAPSHOT, STATE) or a reliable message above
//!   16 KB is a protocol violation (kick at once);
//! - `@vn attest` events ≤2/s, and per-event-type IDL rates counted toward the same 10 s sustained-excess kick.
//!
//! Excess means a message was dropped by a cap. "Sustained" = drops recurring at least once per second for 10 s
//! `[INVENTED]` reading of §5.11.

use std::time::{Duration, Instant};

use crate::bucket::{Rate, TokenBucket};
use crate::types::{ChannelId, client_may_send, reliable};

/// Cap values (all `[INVENTED]` defaults from contracts §5.11).
#[derive(Debug, Clone, Copy)]
pub struct CapConfig {
    /// `@vn attest` events per second.
    pub attest: Rate,
    /// Sustained excess before a kick.
    pub sustain: Duration,
    /// Largest reliable client message.
    pub max_reliable: usize,
}

impl Default for CapConfig {
    fn default() -> Self {
        Self {
            attest: Rate::new(2.0, 2.0),
            sustain: Duration::from_secs(10),
            max_reliable: 16 * 1024,
        }
    }
}

/// Which cap fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapKind {
    /// Attested events.
    Attest,
    /// A reliable message over 16 KB.
    MessageSize,
    /// A channel the client may not send on (BULK, SNAPSHOT, STATE).
    Direction,
    /// Per-event-type IDL rate/burst.
    EventRate,
}

impl CapKind {
    /// The rule string for security events.
    pub fn rule(self) -> &'static str {
        match self {
            CapKind::Attest => "§5.11.attest",
            CapKind::MessageSize => "§5.11.reliable_16KB",
            CapKind::Direction => "ADR-0002.D6.direction",
            CapKind::EventRate => "IDL.rate",
        }
    }
}

/// Verdict for one inbound unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapVerdict {
    /// Within caps.
    Accept,
    /// Dropped by a cap.
    Drop(CapKind),
    /// Dropped, and the excess has been sustained (or the violation is a protocol error): kick the session.
    Kick(CapKind),
}

/// Per-session limiter.
#[derive(Debug, Clone)]
pub struct InboundLimiter {
    cfg: CapConfig,
    attest: TokenBucket,
    streak_start: Option<Instant>,
    last_excess: Option<Instant>,
    drops: u64,
}

impl InboundLimiter {
    /// Full buckets.
    pub fn new(cfg: CapConfig) -> Self {
        Self {
            attest: TokenBucket::full(cfg.attest),
            cfg,
            streak_start: None,
            last_excess: None,
            drops: 0,
        }
    }

    /// Drops counted so far.
    pub fn drops(&self) -> u64 {
        self.drops
    }

    fn excess(&mut self, kind: CapKind, now: Instant) -> CapVerdict {
        self.drops = self.drops.saturating_add(1);
        let continuing = self
            .last_excess
            .is_some_and(|l| now.saturating_duration_since(l) <= Duration::from_secs(1));
        if !continuing {
            self.streak_start = Some(now);
        }
        self.last_excess = Some(now);
        let sustained = self
            .streak_start
            .is_some_and(|s| now.saturating_duration_since(s) >= self.cfg.sustain);
        if sustained {
            CapVerdict::Kick(kind)
        } else {
            CapVerdict::Drop(kind)
        }
    }

    /// One complete message on `channel`: direction and size rules.
    pub fn on_message(&mut self, channel: ChannelId, len: usize, _now: Instant) -> CapVerdict {
        if !client_may_send(channel) {
            // A protocol violation, not a rate excess: kick at once.
            self.drops = self.drops.saturating_add(1);
            return CapVerdict::Kick(CapKind::Direction);
        }
        if reliable(channel) && len > self.cfg.max_reliable {
            self.drops = self.drops.saturating_add(1);
            return CapVerdict::Kick(CapKind::MessageSize);
        }
        CapVerdict::Accept
    }

    /// One `@vn attest` event.
    pub fn on_attest(&mut self, now: Instant) -> CapVerdict {
        if self.attest.try_take(self.cfg.attest, 1.0, now) {
            CapVerdict::Accept
        } else {
            self.excess(CapKind::Attest, now)
        }
    }

    /// Counts an excess decided elsewhere (per-event-type IDL rates) toward the sustained-excess kick.
    pub fn note_excess(&mut self, kind: CapKind, now: Instant) -> CapVerdict {
        self.excess(kind, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direction_and_size_violations_kick() {
        let t0 = Instant::now();
        let mut l = InboundLimiter::new(CapConfig::default());
        assert_eq!(
            l.on_message(ChannelId::Bulk, 10, t0),
            CapVerdict::Kick(CapKind::Direction)
        );
        assert_eq!(
            l.on_message(ChannelId::Snapshot, 10, t0),
            CapVerdict::Kick(CapKind::Direction)
        );
        assert_eq!(
            l.on_message(ChannelId::State, 10, t0),
            CapVerdict::Kick(CapKind::Direction)
        );
        assert_eq!(
            l.on_message(ChannelId::Events, 16 * 1024 + 1, t0),
            CapVerdict::Kick(CapKind::MessageSize)
        );
        assert_eq!(
            l.on_message(ChannelId::Events, 16 * 1024, t0),
            CapVerdict::Accept
        );
        assert_eq!(
            l.on_message(ChannelId::OwnerInput, 1100, t0),
            CapVerdict::Accept
        );
        assert_eq!(l.drops(), 4);
    }

    #[test]
    fn attest_two_per_second() {
        let t0 = Instant::now();
        let mut l = InboundLimiter::new(CapConfig::default());
        assert_eq!(l.on_attest(t0), CapVerdict::Accept);
        assert_eq!(l.on_attest(t0), CapVerdict::Accept);
        assert_eq!(l.on_attest(t0), CapVerdict::Drop(CapKind::Attest));
        assert_eq!(
            l.on_attest(t0 + Duration::from_millis(500)),
            CapVerdict::Accept
        );
    }

    #[test]
    fn sustained_excess_kicks_at_ten_seconds() {
        let t0 = Instant::now();
        let mut l = InboundLimiter::new(CapConfig::default());
        let mut kicked_at = None;
        for ms in (0..12_000u64).step_by(100) {
            if let CapVerdict::Kick(k) =
                l.note_excess(CapKind::EventRate, t0 + Duration::from_millis(ms))
            {
                assert_eq!(k, CapKind::EventRate);
                kicked_at = Some(ms);
                break;
            }
        }
        assert_eq!(kicked_at, Some(10_000));
    }
}
