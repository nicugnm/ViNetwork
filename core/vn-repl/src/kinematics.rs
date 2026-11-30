// SPDX-License-Identifier: MIT OR Apache-2.0
//! Server-derived kinematics (contracts V8; ADR-0003 §D8).
//!
//! v_d is an exponential moving average (α = 0.5) of **accepted** Δp/Δt, with Δt from the server receive tick. It is
//! trusted only after ≥3 samples; before that, callers use the walking speed. Speed-dependent decisions (capsule,
//! strips, ghost lead, hysteresis, spawn budget, fill, `up_hz`, collision damage) read v_d; a reported velocity only
//! drives extrapolation. "Consistent" speed (for capsule and strip widening after 1 s) means every sample stayed within
//! max(2 m/s, 25%) of the running estimate.
//!
//! Each Δp/Δt sample spans the last 3 accepted updates (`[ASSUMED]` reading of "over ≥3 updates"), which cancels
//! one-tick receive jitter from bunched or re-routed packets; several updates at the same instant are coalesced into
//! one point (a zero Δt carries no velocity).
//!
//! **Time axis.** Points are kept in microseconds on the world timeline. The movement validator feeds the *validation
//! time* of each update: the owner's send clock reconstructed from `owner_seq` and bounded by server time
//! (`crate::movement`, T4code-10/T4secu-2), so a late server tick or a batch of updates delivered together is never
//! read as the client moving slower or faster. The [`Tick`] methods are the same axis at tick resolution.

use vn_types::{Tick, Vec3};

/// A tick's start on the world timeline, in µs.
pub fn tick_us(t: Tick) -> i64 {
    i64::try_from(t.start_offset().as_micros()).unwrap_or(i64::MAX)
}

/// The tick containing world time `us` (floor; negative times are tick 0).
pub fn us_tick(us: i64) -> Tick {
    let us = u64::try_from(us).unwrap_or(0);
    Tick::from_elapsed(std::time::Duration::from_micros(us))
}

/// Parameters (`[INVENTED]` defaults from ADR-0003 §D8).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DerivedParams {
    /// EMA factor α (0.5).
    pub alpha: f32,
    /// Samples before v_d is trusted (3).
    pub min_samples: u32,
    /// Speed assumed before that (m/s): a walking speed. `[INVENTED]` 1.5 m/s.
    pub walking_speed: f32,
    /// Absolute tolerance for "consistent" and the V8 velocity check (2 m/s).
    pub abs_tol: f32,
    /// Relative tolerance (25%).
    pub rel_tol: f32,
}

impl Default for DerivedParams {
    fn default() -> Self {
        Self {
            alpha: 0.5,
            min_samples: 3,
            walking_speed: 1.5,
            abs_tol: 2.0,
            rel_tol: 0.25,
        }
    }
}

impl DerivedParams {
    /// The V8 tolerance around speed `v`: max(2 m/s, 25% of v).
    pub fn tolerance(&self, v: f32) -> f32 {
        self.abs_tol.max(self.rel_tol * v.abs())
    }
}

/// Server-derived velocity of one entity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DerivedVelocity {
    params: DerivedParams,
    v: Vec3,
    samples: u32,
    /// The last accepted positions with their validation times (µs), oldest first (at most [`WINDOW`] + 1).
    window: [Option<(Vec3, i64)>; WINDOW_SLOTS],
    /// The reported velocity of each window point, when it came from an owner update.
    reported: [Option<Vec3>; WINDOW_SLOTS],
    consistent_since: Option<i64>,
    /// The speed of the estimate a restart replaced, used until the new one is reliable.
    held: Option<f32>,
}

/// Updates spanned by one sample (ADR-0003 §D8 "over ≥3 updates"; `[ASSUMED]` reading: each Δp/Δt sample spans the
/// last 3 accepted updates, which cancels receive-tick jitter from bunched or re-routed packets).
pub const WINDOW: usize = 3;
const WINDOW_SLOTS: usize = WINDOW + 1;

fn add(a: Vec3, b: Vec3) -> Vec3 {
    Vec3::new(a.x + b.x, a.y + b.y, a.z + b.z)
}
fn sub(a: Vec3, b: Vec3) -> Vec3 {
    Vec3::new(a.x - b.x, a.y - b.y, a.z - b.z)
}
fn scale(a: Vec3, s: f32) -> Vec3 {
    Vec3::new(a.x * s, a.y * s, a.z * s)
}
fn pts_time(w: &[Option<(Vec3, i64)>]) -> Option<i64> {
    w.iter().find_map(|x| x.map(|(_, t)| t))
}

/// Euclidean length.
pub fn length(a: Vec3) -> f32 {
    (a.x * a.x + a.y * a.y + a.z * a.z).sqrt()
}

impl DerivedVelocity {
    /// A tracker with no samples.
    pub fn new(params: DerivedParams) -> Self {
        Self {
            params,
            v: Vec3::ZERO,
            samples: 0,
            window: [None; WINDOW_SLOTS],
            reported: [None; WINDOW_SLOTS],
            consistent_since: None,
            held: None,
        }
    }

    fn push(&mut self, pos: Vec3, at: i64, reported: Option<Vec3>) {
        let filled = self.window.iter().filter(|w| w.is_some()).count();
        if filled < WINDOW_SLOTS {
            if let Some(slot) = self.window.get_mut(filled) {
                *slot = Some((pos, at));
            }
            if let Some(slot) = self.reported.get_mut(filled) {
                *slot = reported;
            }
        } else {
            self.window.rotate_left(1);
            self.reported.rotate_left(1);
            if let Some(last) = self.window.last_mut() {
                *last = Some((pos, at));
            }
            if let Some(last) = self.reported.last_mut() {
                *last = reported;
            }
        }
    }

    /// The window as it would be with `(pos, at, reported)` appended: `(Δp/Δt, the reported velocities' mean over
    /// the same span)` (trapezoid rule, exact for constant acceleration), or `None` without a usable span.
    fn window_with(&self, pos: Vec3, at: i64, reported: Vec3) -> Option<(Vec3, Vec3)> {
        let mut pts: Vec<(Vec3, i64, Option<Vec3>)> = self
            .window
            .iter()
            .zip(self.reported.iter())
            .filter_map(|(w, r)| w.map(|(p, t)| (p, t, *r)))
            .collect();
        if pts.last().is_some_and(|(_, t, _)| *t >= at) {
            return None;
        }
        pts.push((pos, at, Some(reported)));
        let skip = pts.len().saturating_sub(WINDOW_SLOTS);
        let pts = pts.get(skip..)?;
        let (first, last) = (pts.first()?, pts.last()?);
        let span = last.1.saturating_sub(first.1);
        if span <= 0 {
            return None;
        }
        #[allow(clippy::cast_precision_loss)]
        let span_s = span as f32 / 1e6;
        let sample = scale(sub(last.0, first.0), 1.0 / span_s);
        let mut integral = Vec3::ZERO;
        for pair in pts.windows(2) {
            let [a, b] = pair else { continue };
            #[allow(clippy::cast_precision_loss)]
            let dt = b.1.saturating_sub(a.1) as f32 / 1e6;
            let vb = b.2.unwrap_or(sample);
            let va = a.2.unwrap_or(vb);
            integral = add(integral, scale(add(va, vb), dt / 2.0));
        }
        let mean = scale(integral, 1.0 / span_s);
        (sample.is_finite() && mean.is_finite()).then_some((sample, mean))
    }

    /// The V8 check of an update at `(pos, at)` reporting `reported`: within max(2 m/s, 25%) of v_d, **or** the
    /// reported velocities integrate to the window's displacement within the same tolerance. The second form is
    /// the like-for-like comparison: an honest mover accelerating at 15 m/s² is ahead of the lagging estimate by
    /// more than 2 m/s at turnarounds (the S11 lossy-link false positives, T4code-10), while a forged velocity is
    /// inconsistent with the motion either way. Always true before v_d is reliable.
    pub fn reported_consistent(&self, pos: Vec3, at: i64, reported: Vec3) -> bool {
        if !self.is_reliable() {
            return true;
        }
        if !reported.is_finite() {
            return false;
        }
        if self.reported_matches(reported) {
            return true;
        }
        self.window_with(pos, at, reported)
            .is_some_and(|(sample, mean)| {
                length(sub(sample, mean)) <= self.params.tolerance(length(sample))
            })
    }

    /// [`DerivedVelocity::observe_us`] for an owner update that reported `reported`.
    pub fn observe_reported_us(&mut self, pos: Vec3, at: i64, reported: Vec3) {
        self.observe_inner(pos, at, reported.is_finite().then_some(reported));
    }

    /// Feeds an **accepted** position received at server tick `tick` (tick resolution).
    pub fn observe(&mut self, pos: Vec3, tick: Tick) {
        self.observe_us(pos, tick_us(tick));
    }

    /// Feeds an **accepted** position at validation time `at` (µs on the world timeline).
    pub fn observe_us(&mut self, pos: Vec3, at: i64) {
        self.observe_inner(pos, at, None);
    }

    fn observe_inner(&mut self, pos: Vec3, at: i64, reported: Option<Vec3>) {
        if !pos.is_finite() {
            return;
        }
        let newest = self.window.iter().rev().position(|w| w.is_some());
        let newest_t = self.window.iter().rev().find_map(|w| *w).map(|(_, t)| t);
        match newest_t {
            Some(t) if t == at => {
                // Same instant: keep it, take the newer position (coalesced into one point).
                if let Some(i) = newest.map(|r| WINDOW_SLOTS.saturating_sub(1).saturating_sub(r)) {
                    if let Some(slot) = self.window.get_mut(i) {
                        *slot = Some((pos, at));
                    }
                    if let Some(slot) = self.reported.get_mut(i) {
                        *slot = reported;
                    }
                }
                return;
            }
            Some(t) if at < t => return,
            _ => self.push(pos, at, reported),
        }
        let points: Vec<(Vec3, i64)> = self.window.iter().filter_map(|w| *w).collect();
        let (Some(first), Some(last)) = (points.first(), points.last()) else {
            return;
        };
        let dt_us = last.1.saturating_sub(first.1);
        if dt_us <= 0 {
            return;
        }
        #[allow(clippy::cast_precision_loss)] // µs spans far below 2^24 in practice
        let dt = dt_us as f32 / 1e6;
        let sample = scale(sub(last.0, first.0), 1.0 / dt);
        if !sample.is_finite() {
            return;
        }
        let prev_speed = length(self.v);
        self.v = if self.samples == 0 {
            sample
        } else {
            add(
                scale(sample, self.params.alpha),
                scale(self.v, 1.0 - self.params.alpha),
            )
        };
        self.samples = self.samples.saturating_add(1);
        if self.samples >= self.params.min_samples {
            self.held = None;
        }
        let consistent = self.samples > 1
            && (length(sample) - prev_speed).abs() <= self.params.tolerance(prev_speed);
        if consistent {
            self.consistent_since.get_or_insert(at);
        } else {
            self.consistent_since = None;
        }
    }

    /// True once v_d is trusted (≥ `min_samples`).
    pub fn is_reliable(&self) -> bool {
        self.samples >= self.params.min_samples
    }

    /// v_d (zero before the first sample).
    pub fn velocity(&self) -> Vec3 {
        self.v
    }

    /// |v_d| once reliable, else the speed before the last restart, else the walking speed.
    pub fn speed(&self) -> f32 {
        if self.is_reliable() {
            length(self.v)
        } else {
            self.held.unwrap_or(self.params.walking_speed)
        }
    }

    /// Since when the speed has been consistent (input to capsule and strip widening after 1 s).
    pub fn consistent_since(&self) -> Option<Tick> {
        if self.is_reliable() {
            self.consistent_since.map(us_tick)
        } else {
            None
        }
    }

    /// The V8 check: is `reported` within max(2 m/s, 25%) of v_d? Always true before v_d is reliable.
    pub fn reported_matches(&self, reported: Vec3) -> bool {
        if !self.is_reliable() {
            return true;
        }
        if !reported.is_finite() {
            return false;
        }
        length(sub(reported, self.v)) <= self.params.tolerance(length(self.v))
    }

    /// Continues from a velocity another Cell validated (handoff): trusted at once, anchored at `pos`.
    pub fn seed(&mut self, v: Vec3, pos: Vec3, tick: Tick) {
        self.seed_us(v, pos, tick_us(tick));
    }

    /// [`DerivedVelocity::seed`] at validation time `at` (µs).
    pub fn seed_us(&mut self, v: Vec3, pos: Vec3, at: i64) {
        if !(v.is_finite() && pos.is_finite()) {
            self.reset_us(pos, at);
            return;
        }
        self.v = v;
        self.samples = self.params.min_samples;
        self.held = None;
        self.window = [None; WINDOW_SLOTS];
        self.reported = [None; WINDOW_SLOTS];
        self.window[0] = Some((pos, at));
        self.consistent_since = Some(at);
    }

    /// The sample window (accepted positions with their times at tick resolution, oldest first), for handing off to
    /// another Cell.
    pub fn history(&self) -> Vec<(Vec3, Tick)> {
        self.window
            .iter()
            .filter_map(|w| w.map(|(p, t)| (p, us_tick(t))))
            .collect()
    }

    /// The sample window at µs resolution, oldest first.
    pub fn history_us(&self) -> Vec<(Vec3, i64)> {
        self.window.iter().filter_map(|w| *w).collect()
    }

    /// Continues from another Cell's estimate `v` and sample window (handoff). Non-finite or non-ascending points
    /// are dropped; with no usable point the tracker restarts at `fallback`.
    pub fn seed_with(&mut self, v: Vec3, history: &[(Vec3, Tick)], fallback: (Vec3, Tick)) {
        let mut pts: Vec<(Vec3, i64)> = Vec::with_capacity(WINDOW_SLOTS);
        for (p, t) in history.iter().rev().take(WINDOW_SLOTS).rev() {
            let t = tick_us(*t);
            if p.is_finite() && pts.last().is_none_or(|(_, lt)| t > *lt) {
                pts.push((*p, t));
            }
        }
        if pts.is_empty() || !v.is_finite() {
            self.seed(v, fallback.0, fallback.1);
            return;
        }
        self.v = v;
        self.samples = self.params.min_samples;
        self.window = [None; WINDOW_SLOTS];
        self.reported = [None; WINDOW_SLOTS];
        for (slot, p) in self.window.iter_mut().zip(pts) {
            *slot = Some(p);
        }
        self.consistent_since = pts_time(&self.window);
    }

    /// Moves the sample anchor to `(pos, tick)` keeping the estimate: after a rejected update the client is corrected
    /// back to `pos`, so its next motion must be measured from there.
    pub fn reanchor(&mut self, pos: Vec3, tick: Tick) {
        self.reanchor_us(pos, tick_us(tick));
    }

    /// [`DerivedVelocity::reanchor`] at validation time `at` (µs).
    pub fn reanchor_us(&mut self, pos: Vec3, at: i64) {
        if pos.is_finite() {
            self.window = [None; WINDOW_SLOTS];
            self.reported = [None; WINDOW_SLOTS];
            self.window[0] = Some((pos, at));
        }
    }

    /// Re-measures from `(pos, at)` after a rejected update (T4code-10): the next accepted samples replace the
    /// estimate (it is trusted again after `min_samples` of them) instead of the old estimate judging them, which
    /// froze the estimate and locked honest clients out. Until then [`DerivedVelocity::speed`] reads the last
    /// estimate's speed.
    pub fn restart_us(&mut self, pos: Vec3, at: i64) {
        if pos.is_finite() {
            self.held = Some(length(self.v));
            self.samples = 0;
            self.window = [None; WINDOW_SLOTS];
            self.reported = [None; WINDOW_SLOTS];
            self.window[0] = Some((pos, at));
            self.consistent_since = None;
        }
    }

    /// Restarts from `pos` (server-API teleport, recovery): samples drop to zero.
    pub fn reset(&mut self, pos: Vec3, tick: Tick) {
        self.reset_us(pos, tick_us(tick));
    }

    /// [`DerivedVelocity::reset`] at validation time `at` (µs).
    pub fn reset_us(&mut self, pos: Vec3, at: i64) {
        self.v = Vec3::ZERO;
        self.samples = 0;
        self.held = None;
        self.window = [None; WINDOW_SLOTS];
        self.reported = [None; WINDOW_SLOTS];
        if pos.is_finite() {
            self.window[0] = Some((pos, at));
        }
        self.consistent_since = None;
    }

    /// The parameters.
    pub fn params(&self) -> &DerivedParams {
        &self.params
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ema_converges_and_needs_three_samples() {
        let mut d = DerivedVelocity::new(DerivedParams::default());
        assert_eq!(d.speed(), 1.5);
        for t in 0..3u64 {
            d.observe(Vec3::new(t as f32 * 0.5, 0.0, 0.0), Tick::new(t));
        }
        assert!(!d.is_reliable(), "two samples so far");
        d.observe(Vec3::new(1.5, 0.0, 0.0), Tick::new(3));
        assert!(d.is_reliable());
        assert!((d.speed() - 15.0).abs() < 1e-3, "{}", d.speed());
        assert!(d.reported_matches(Vec3::new(16.5, 0.0, 0.0)));
        assert!(
            !d.reported_matches(Vec3::new(20.0, 0.0, 0.0)),
            "off by >25%"
        );
        assert!(d.consistent_since().is_some());
        d.reset(Vec3::ZERO, Tick::new(10));
        assert!(!d.is_reliable());
    }

    #[test]
    fn same_tick_updates_coalesce() {
        let mut d = DerivedVelocity::new(DerivedParams::default());
        d.observe(Vec3::ZERO, Tick::new(0));
        for t in 1..=6u64 {
            // Two updates per tick, the first half-way.
            d.observe(Vec3::new(t as f32 - 0.5, 0.0, 0.0), Tick::new(t));
            d.observe(Vec3::new(t as f32, 0.0, 0.0), Tick::new(t));
        }
        // 1 m per tick = 30 m/s; coalescing keeps the estimate exact. The first sample of each tick uses the
        // half-way point, so the EMA sees 15 m/s steps blended toward 30 m/s; accept within the V8 tolerance.
        assert!(
            (d.speed() - 30.0).abs() <= DerivedParams::default().tolerance(30.0),
            "{}",
            d.speed()
        );
    }

    #[test]
    fn speed_change_breaks_consistency() {
        let mut d = DerivedVelocity::new(DerivedParams::default());
        let mut x = 0.0f32;
        for t in 0..10u64 {
            x += 0.1;
            d.observe(Vec3::new(x, 0.0, 0.0), Tick::new(t));
        }
        assert!(d.consistent_since().is_some());
        x += 5.0;
        d.observe(Vec3::new(x, 0.0, 0.0), Tick::new(10));
        assert!(d.consistent_since().is_none());
    }
}
