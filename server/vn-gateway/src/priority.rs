// SPDX-License-Identifier: MIT OR Apache-2.0
//! The priority accumulator (ADR-0003 rev 4 §D9):
//! `p += w_tier × (1 + 0.5·in_frustum + 1.0·interacting + v_d/30 + 2.0·approaching with time-to-contact < 3 s)`;
//! emit by descending `p` within budget; sending resets `p`; nothing starves > 1 s.
//!
//! Tier weights make the base rates come out of the 20 Hz frame clock: an entity is due when `p ≥ 1`, so T0 (w 1.0)
//! is due every frame (20 Hz), T1 (0.5) every 2nd (10 Hz), T2 (0.2) every 5th (4 Hz), T3 proxies (0.05) every 20th
//! (1 Hz); the modifiers raise those rates for what matters more `[INVENTED]` mapping of the tier table.
//!
//! Local shim: the task names `vn-repl` as the accumulator's home; it exports none yet (NEEDS).

use std::time::{Duration, Instant};

/// Interest tiers (ADR-0003 §D9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    /// ≤50 m or interacting: 20 Hz, ~24 slots.
    T0,
    /// 50-150 m: 10 Hz, ~40 slots.
    T1,
    /// 150-400 m and the forward capsule: 4 Hz, ~64 slots.
    T2,
    /// Proxies: 1 Hz.
    T3,
}

impl Tier {
    /// Per-frame weight at the 20 Hz frame clock.
    pub fn weight(self) -> f32 {
        match self {
            Tier::T0 => 1.0,
            Tier::T1 => 0.5,
            Tier::T2 => 0.2,
            Tier::T3 => 0.05,
        }
    }
}

/// What the accumulator reads per entity per frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PriorityInputs {
    /// Tier.
    pub tier: Tier,
    /// Inside the viewer's camera frustum.
    pub in_frustum: bool,
    /// Interacting with the viewer (validated aim, damage in 5 s, same vehicle or party, voice within 30 m).
    pub interacting: bool,
    /// Server-derived speed v_d (m/s).
    pub speed: f32,
    /// Approaching with time-to-contact < 3 s.
    pub approaching: bool,
}

/// The per-frame increment.
pub fn increment(i: &PriorityInputs) -> f32 {
    let speed = if i.speed.is_finite() {
        i.speed.clamp(0.0, 300.0)
    } else {
        0.0
    };
    let mut m = 1.0 + speed / 30.0;
    if i.in_frustum {
        m += 0.5;
    }
    if i.interacting {
        m += 1.0;
    }
    if i.approaching {
        m += 2.0;
    }
    i.tier.weight() * m
}

/// Starvation bound.
pub const STARVE: Duration = Duration::from_secs(1);

/// One entity's accumulator in one client's view.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Accumulator {
    p: f32,
    last_sent: Option<Instant>,
}

impl Accumulator {
    /// Current priority.
    pub fn priority(&self) -> f32 {
        self.p
    }

    /// When the record was last sent.
    pub fn last_sent(&self) -> Option<Instant> {
        self.last_sent
    }

    /// Adds one frame's increment.
    pub fn accrue(&mut self, inputs: &PriorityInputs) {
        self.p = (self.p + increment(inputs)).min(1.0e6);
    }

    /// True if not sent for ≥ 1 s (or never, once it has accrued anything).
    pub fn starving(&self, now: Instant) -> bool {
        match self.last_sent {
            Some(t) => {
                now.saturating_duration_since(t) >= STARVE.saturating_sub(Duration::from_millis(50))
            }
            None => self.p > 0.0,
        }
    }

    /// True if due this frame.
    pub fn due(&self, now: Instant) -> bool {
        // 1e-4 slack: 5 × 0.2 in f32 is 0.99999994.
        self.p >= 1.0 - 1.0e-4 || self.starving(now)
    }

    /// The record went out: reset.
    pub fn sent(&mut self, now: Instant) {
        self.p = 0.0;
        self.last_sent = Some(now);
    }

    /// Ordering key: starving first, then by priority.
    pub fn sort_key(&self, now: Instant) -> (bool, f32) {
        (self.starving(now), self.p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(tier: Tier) -> PriorityInputs {
        PriorityInputs {
            tier,
            in_frustum: false,
            interacting: false,
            speed: 0.0,
            approaching: false,
        }
    }

    #[test]
    fn base_rates_follow_tiers() {
        let t0 = Instant::now();
        for (tier, expect_hz) in [(Tier::T0, 20), (Tier::T1, 10), (Tier::T2, 4), (Tier::T3, 1)] {
            let mut a = Accumulator::default();
            let mut sends = 0;
            for f in 0..200u64 {
                let now = t0 + Duration::from_millis(f * 50);
                a.accrue(&inputs(tier));
                if a.p >= 1.0 - 1e-4 {
                    a.sent(now);
                    sends += 1;
                }
            }
            assert_eq!(sends / 10, expect_hz, "{tier:?}");
        }
    }

    #[test]
    fn modifiers_raise_priority() {
        let base = increment(&inputs(Tier::T2));
        let hot = increment(&PriorityInputs {
            tier: Tier::T2,
            in_frustum: true,
            interacting: true,
            speed: 60.0,
            approaching: true,
        });
        assert!((hot / base - 6.5).abs() < 1e-5);
        assert!(
            increment(&PriorityInputs {
                speed: f32::NAN,
                ..inputs(Tier::T0)
            })
            .is_finite()
        );
    }

    #[test]
    fn starvation() {
        let t0 = Instant::now();
        let mut a = Accumulator::default();
        assert!(!a.due(t0));
        a.accrue(&inputs(Tier::T3));
        assert!(a.due(t0), "never sent and has accrued: due");
        a.sent(t0);
        assert!(!a.due(t0 + Duration::from_millis(500)));
        assert!(a.due(t0 + Duration::from_millis(1000)));
    }
}
