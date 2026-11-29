// SPDX-License-Identifier: MIT OR Apache-2.0
//! The priority accumulator (ADR-0003 §D9).
//!
//! Per (viewer, entity): every tick `p += w_tier × (1 + 0.5·in_frustum + 1.0·interacting + v_d/30 + 2.0·approaching)`,
//! where `approaching` means time-to-contact < 3 s and v_d is the **server-derived** speed (V8). Each frame emits by
//! descending `p` within the byte budget; sending resets `p`; nothing starves longer than 1 s (entries not sent for
//! ≥1 s go first, oldest first). Overload shows as fewer records, never as queueing (ADR-0002 §D7).

use std::collections::HashMap;
use std::hash::Hash;

use vn_types::{TICK_HZ, Tick, TickSpan};

/// Inputs of one accumulation step.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct PriorityFactors {
    /// The tier weight (use [`tier_weight`]).
    pub tier_weight: f32,
    /// Inside the viewer's frustum (client-reported hint; only raises priority, never admits).
    pub in_frustum: bool,
    /// Interacting with the viewer.
    pub interacting: bool,
    /// Server-derived speed (m/s).
    pub v_d: f32,
    /// Approaching with time-to-contact < 3 s.
    pub approaching: bool,
}

/// The per-tick weight of a tier sent at `rate_hz` (`rate / 30`), so a T0 entity at 20 Hz accrues ≈0.67 per tick.
pub fn tier_weight(rate_hz: u32) -> f32 {
    rate_hz as f32 / TICK_HZ as f32
}

impl PriorityFactors {
    /// The increment for one tick.
    pub fn increment(&self) -> f32 {
        let v = if self.v_d.is_finite() {
            self.v_d.max(0.0)
        } else {
            0.0
        };
        let w = if self.tier_weight.is_finite() {
            self.tier_weight.max(0.0)
        } else {
            0.0
        };
        w * (1.0
            + 0.5 * f32::from(u8::from(self.in_frustum))
            + f32::from(u8::from(self.interacting))
            + v / 30.0
            + 2.0 * f32::from(u8::from(self.approaching)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Slot {
    p: f32,
    last_sent: Tick,
}

/// Priority state of one viewer.
#[derive(Debug, Clone)]
pub struct PriorityAccumulator<K> {
    slots: HashMap<K, Slot>,
    starve_after: TickSpan,
    order: Vec<(K, f32, bool, Tick)>,
}

impl<K: Copy + Eq + Hash + Ord> PriorityAccumulator<K> {
    /// An accumulator whose starvation bound is `starve_after` (1 s by ADR-0003 §D9).
    pub fn new(starve_after: TickSpan) -> Self {
        Self {
            slots: HashMap::new(),
            starve_after,
            order: Vec::new(),
        }
    }

    /// Adds an entity (it counts as sent at `now`, so it is not "starved" immediately).
    pub fn insert(&mut self, key: K, now: Tick) {
        self.slots.entry(key).or_insert(Slot {
            p: 0.0,
            last_sent: now,
        });
    }

    /// Removes an entity.
    pub fn remove(&mut self, key: K) {
        self.slots.remove(&key);
    }

    /// Number of tracked entities.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// The current priority.
    pub fn priority(&self, key: K) -> Option<f32> {
        self.slots.get(&key).map(|s| s.p)
    }

    /// One tick of accumulation.
    pub fn accumulate(&mut self, key: K, f: &PriorityFactors) {
        if let Some(s) = self.slots.get_mut(&key) {
            let next = s.p + f.increment();
            s.p = if next.is_finite() {
                next.min(1.0e9)
            } else {
                s.p
            };
        }
    }

    /// Picks what to send at `now` within `budget` bytes: starved entries first (oldest first), then by descending
    /// priority; entries that do not fit are skipped so smaller ones can fill the budget. Picked entries are reset.
    pub fn select(&mut self, now: Tick, budget: u32, cost: impl Fn(K) -> u32, out: &mut Vec<K>) {
        out.clear();
        self.order.clear();
        let starve = self.starve_after;
        self.order.extend(self.slots.iter().map(|(k, s)| {
            let starved = now.checked_since(s.last_sent).is_some_and(|d| d >= starve);
            (*k, s.p, starved, s.last_sent)
        }));
        self.order.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| {
                    if a.2 {
                        a.3.cmp(&b.3)
                    } else {
                        b.1.total_cmp(&a.1)
                    }
                })
                .then(a.0.cmp(&b.0))
        });
        let mut left = budget;
        for (k, _, _, _) in &self.order {
            let c = cost(*k);
            if c <= left {
                left = left.saturating_sub(c);
                out.push(*k);
            }
        }
        for k in out.iter() {
            if let Some(s) = self.slots.get_mut(k) {
                s.p = 0.0;
                s.last_sent = now;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn increment_formula() {
        let f = PriorityFactors {
            tier_weight: 1.0,
            in_frustum: true,
            interacting: true,
            v_d: 30.0,
            approaching: true,
        };
        assert!((f.increment() - 5.5).abs() < 1e-6);
        assert!((tier_weight(20) - 0.6667).abs() < 1e-3);
        let nan = PriorityFactors {
            tier_weight: f32::NAN,
            v_d: f32::INFINITY,
            ..f
        };
        assert_eq!(nan.increment(), 0.0);
    }

    #[test]
    fn budget_and_starvation() {
        let mut acc = PriorityAccumulator::new(TickSpan::from_secs(1));
        for k in 0..10u32 {
            acc.insert(k, Tick::new(0));
        }
        let mut out = Vec::new();
        // Entity 9 is near and interacting; the rest are far.
        for t in 1..=5u64 {
            for k in 0..10u32 {
                let f = PriorityFactors {
                    tier_weight: if k == 9 { 0.67 } else { 0.13 },
                    interacting: k == 9,
                    ..Default::default()
                };
                acc.accumulate(k, &f);
            }
            acc.select(Tick::new(t), 16, |_| 16, &mut out);
            assert_eq!(
                out,
                vec![9],
                "highest priority first within a one-record budget"
            );
        }
        // After 1 s every far entity is starved and goes first, oldest first.
        acc.select(Tick::new(31), 48, |_| 16, &mut out);
        assert_eq!(out.len(), 3);
        assert!(!out.contains(&9));
        // A record that does not fit is skipped, smaller ones fill.
        acc.select(
            Tick::new(32),
            10,
            |k| if k == 0 { 20 } else { 10 },
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_ne!(out[0], 0);
    }
}
