// SPDX-License-Identifier: MIT OR Apache-2.0
//! Snapshot interpolation for remote entities (ADR-0002 §D7, contracts V8).
//!
//! - [`ServerClock`] maps local time to server time from tick-stamped packets (least-delayed sample in a window).
//! - [`InterpDelay`] starts at 100 ms; once jitter is known it moves to `min(200, 66 + 2 × jitter p95)` ms, at most one
//!   change per 5 s, inside the bounds the server sent in `Welcome` (the server clamps it again for rewind, V8).
//! - [`InterpBuffer`] keeps per-entity samples on the server timeline and samples them at
//!   `render_time = server_now − interp_delay`: linear position and velocity, nlerp rotation; past the newest sample
//!   it extrapolates with the newest velocity for at most 250 ms, then holds.
//!
//! All times are microseconds as `i64` (server time) or `u64` (local monotonic time). Every number tagged
//! `[INVENTED]` comes from ADR-0002 §D7 / contracts V8 defaults.

use std::collections::VecDeque;

use crate::math::{Transform, add, lerp, scale};

/// Server tick rate (contracts §2.5: `floor((t − t0) × 30)`).
pub const TICK_HZ: i64 = 30;
/// Server time of the start of `tick` (µs).
pub fn tick_time_us(tick: u32) -> i64 {
    i64::from(tick).saturating_mul(1_000_000) / TICK_HZ
}

/// Default interpolation delay until jitter is known (ADR-0002 §D7) [INVENTED].
pub const DEFAULT_DELAY_US: i64 = 100_000;
/// Lower bound of the adaptive delay (66 ms) [INVENTED].
pub const MIN_DELAY_US: i64 = 66_000;
/// Upper bound of the adaptive delay (200 ms) [INVENTED].
pub const MAX_DELAY_US: i64 = 200_000;
/// At most one delay change per 5 s (contracts V8) [INVENTED].
pub const DELAY_CHANGE_INTERVAL_US: u64 = 5_000_000;
/// Extrapolation cap (ADR-0002 §D7) [INVENTED].
pub const MAX_EXTRAPOLATION_US: i64 = 250_000;
/// Samples kept per entity (≈1.6 s at 20 Hz).
pub const BUFFER_CAPACITY: usize = 32;
/// Jitter samples needed before adapting, and the window size.
pub const JITTER_WINDOW: usize = 64;
const JITTER_MIN_SAMPLES: usize = 32;
/// Clock samples window (µs of local time).
const CLOCK_WINDOW_US: u64 = 2_000_000;
/// Snap the clock instead of slewing when the error exceeds this.
const CLOCK_SNAP_US: i64 = 250_000;

/// Local → server time mapping.
#[derive(Debug, Clone, Default)]
pub struct ServerClock {
    /// `server_time − local_time` currently in use.
    offset_us: Option<i64>,
    /// (local receive time, observed offset) in the window.
    samples: VecDeque<(u64, i64)>,
}

impl ServerClock {
    /// Feed a packet stamped with server tick `tick`, received at local time `local_us`.
    pub fn observe(&mut self, local_us: u64, tick: u32) {
        let local = i64::try_from(local_us).unwrap_or(i64::MAX);
        let observed = tick_time_us(tick).saturating_sub(local);
        self.samples.push_back((local_us, observed));
        while let Some(&(t, _)) = self.samples.front() {
            if local_us.saturating_sub(t) > CLOCK_WINDOW_US || self.samples.len() > 256 {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        // The least-delayed packet has the largest observed offset.
        let best = self
            .samples
            .iter()
            .map(|&(_, o)| o)
            .max()
            .unwrap_or(observed);
        self.offset_us = Some(match self.offset_us {
            None => best,
            Some(cur) => {
                let err = best.saturating_sub(cur);
                if err.abs() > CLOCK_SNAP_US {
                    best
                } else {
                    cur.saturating_add(err / 8)
                }
            }
        });
    }

    /// Estimated server time at local time `local_us`, once any packet was seen.
    pub fn server_time_us(&self, local_us: u64) -> Option<i64> {
        let local = i64::try_from(local_us).unwrap_or(i64::MAX);
        self.offset_us.map(|o| local.saturating_add(o))
    }

    /// Forget everything (new session).
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Adaptive interpolation delay.
#[derive(Debug, Clone)]
pub struct InterpDelay {
    delay_us: i64,
    fixed: bool,
    min_us: i64,
    max_us: i64,
    last_change_local_us: Option<u64>,
    last_arrival: Option<(u64, i64)>,
    jitter: VecDeque<i64>,
    resolution_us: i64,
}

impl InterpDelay {
    /// Adaptive delay starting at 100 ms.
    pub fn adaptive() -> Self {
        Self {
            delay_us: DEFAULT_DELAY_US,
            fixed: false,
            min_us: MIN_DELAY_US,
            max_us: MAX_DELAY_US,
            last_change_local_us: None,
            last_arrival: None,
            jitter: VecDeque::with_capacity(JITTER_WINDOW),
            resolution_us: 0,
        }
    }

    /// Timestamp resolution of arrivals (µs). The core timestamps datagrams at pump time, so an arrival can look up
    /// to one frame late; that much deviation is measurement noise, not network jitter, and is subtracted.
    /// TODO(M1-integration): vn-net's I/O thread timestamps on receive; then the resolution is ~0.
    pub fn set_resolution_us(&mut self, resolution_us: u32) {
        self.resolution_us = i64::from(resolution_us.min(100_000));
    }

    /// A pinned delay (host configuration), clamped to 0..=1 s.
    pub fn fixed(delay_us: i64) -> Self {
        Self {
            delay_us: delay_us.clamp(0, 1_000_000),
            fixed: true,
            ..Self::adaptive()
        }
    }

    /// Current delay (µs).
    pub fn delay_us(&self) -> i64 {
        self.delay_us
    }

    /// Apply the server's bounds (`Welcome`), intersected with 66..=200 ms.
    pub fn set_bounds(&mut self, min_ms: u16, max_ms: u16) {
        let lo = (i64::from(min_ms) * 1000).max(MIN_DELAY_US);
        let hi = (i64::from(max_ms) * 1000).min(MAX_DELAY_US);
        if lo <= hi {
            self.min_us = lo;
            self.max_us = hi;
            if !self.fixed {
                self.delay_us = self.delay_us.clamp(lo, hi);
            }
        }
    }

    /// Jitter p95 (µs), once enough samples exist.
    pub fn jitter_p95_us(&self) -> Option<i64> {
        if self.jitter.len() < JITTER_MIN_SAMPLES {
            return None;
        }
        let mut v: Vec<i64> = self.jitter.iter().copied().collect();
        v.sort_unstable();
        let idx = (v.len().saturating_mul(95) / 100).min(v.len().saturating_sub(1));
        v.get(idx).copied()
    }

    /// Feed a snapshot arrival; may change the delay (≤ 1 change per 5 s).
    pub fn on_arrival(&mut self, local_us: u64, tick: u32) {
        let server_t = tick_time_us(tick);
        if let Some((prev_local, prev_server)) = self.last_arrival
            && server_t > prev_server
        {
            let d_local = i64::try_from(local_us.saturating_sub(prev_local)).unwrap_or(i64::MAX);
            let d_server = server_t.saturating_sub(prev_server);
            let dev = d_local
                .saturating_sub(d_server)
                .saturating_abs()
                .saturating_sub(self.resolution_us)
                .max(0);
            if self.jitter.len() >= JITTER_WINDOW {
                self.jitter.pop_front();
            }
            self.jitter.push_back(dev);
        }
        if self.last_arrival.is_none_or(|(_, s)| server_t > s) {
            self.last_arrival = Some((local_us, server_t));
        }
        if self.fixed {
            return;
        }
        let Some(p95) = self.jitter_p95_us() else {
            return;
        };
        let may_change = self
            .last_change_local_us
            .is_none_or(|t| local_us.saturating_sub(t) >= DELAY_CHANGE_INTERVAL_US);
        if !may_change {
            return;
        }
        let target = MIN_DELAY_US
            .saturating_add(p95.saturating_mul(2))
            .clamp(self.min_us, self.max_us);
        // Ignore changes below 4 ms to avoid churn.
        if (target - self.delay_us).abs() >= 4_000 {
            self.delay_us = target;
            self.last_change_local_us = Some(local_us);
        }
    }
}

/// How a sample was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleMode {
    /// Between two snapshots.
    Interpolated,
    /// Past the newest snapshot, within the 250 ms cap.
    Extrapolated,
    /// Holding the newest (past the cap) or oldest (before the buffer) snapshot.
    Held,
}

/// Snapshots of one entity on the server timeline.
#[derive(Debug, Clone, Default)]
pub struct InterpBuffer {
    samples: VecDeque<(i64, Transform)>,
}

impl InterpBuffer {
    /// Empty buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of samples held.
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// True when no sample is held.
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Newest sample.
    pub fn newest(&self) -> Option<(i64, Transform)> {
        self.samples.back().copied()
    }

    /// Insert a sample at server time `t_us`, keeping the buffer sorted and bounded. Duplicates (same time) and
    /// samples older than the oldest held one when full are dropped; non-finite transforms never get here (the wire
    /// decoder refuses them). Returns whether it was stored.
    pub fn push(&mut self, t_us: i64, tr: Transform) -> bool {
        if !tr.is_finite() {
            return false;
        }
        let pos = self.samples.partition_point(|&(t, _)| t < t_us);
        if self.samples.get(pos).is_some_and(|&(t, _)| t == t_us) {
            return false;
        }
        if self.samples.len() >= BUFFER_CAPACITY {
            if pos == 0 {
                return false;
            }
            self.samples.pop_front();
            self.samples.insert(pos.saturating_sub(1), (t_us, tr));
        } else {
            self.samples.insert(pos, (t_us, tr));
        }
        true
    }

    /// Drop everything.
    pub fn clear(&mut self) {
        self.samples.clear();
    }

    /// Sample at server time `render_us`.
    pub fn sample(&self, render_us: i64) -> Option<(Transform, SampleMode)> {
        let (first_t, first) = *self.samples.front()?;
        let (last_t, last) = *self.samples.back()?;
        if render_us <= first_t {
            return Some((first, SampleMode::Held));
        }
        if render_us >= last_t {
            let ahead = render_us.saturating_sub(last_t);
            if ahead == 0 {
                return Some((last, SampleMode::Interpolated));
            }
            let dt_us = ahead.min(MAX_EXTRAPOLATION_US);
            let dt = dt_us as f32 * 1.0e-6;
            let t = Transform {
                position: add(last.position, scale(last.velocity, dt)),
                ..last
            };
            let mode = if ahead > MAX_EXTRAPOLATION_US {
                SampleMode::Held
            } else {
                SampleMode::Extrapolated
            };
            return Some((t, mode));
        }
        // first_t < render_us < last_t: find the bracketing pair.
        let hi = self.samples.partition_point(|&(t, _)| t <= render_us);
        let (t1, b) = *self.samples.get(hi)?;
        let (t0, a) = *self.samples.get(hi.checked_sub(1)?)?;
        let span = t1.saturating_sub(t0);
        let f = if span > 0 {
            (render_us.saturating_sub(t0) as f64 / span as f64) as f32
        } else {
            1.0
        };
        Some((
            Transform {
                position: lerp(a.position, b.position, f),
                rotation: a.rotation.nlerp(b.rotation, f),
                velocity: lerp(a.velocity, b.velocity, f),
            },
            SampleMode::Interpolated,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use vn_types::Vec3;

    fn at(x: f32) -> Transform {
        Transform::at(Vec3::new(x, 0.0, 0.0))
    }

    #[test]
    fn interpolates_between_samples() {
        let mut b = InterpBuffer::new();
        assert!(b.sample(0).is_none());
        b.push(0, at(0.0));
        b.push(100_000, at(10.0));
        let (t, m) = b.sample(25_000).unwrap();
        assert_eq!(m, SampleMode::Interpolated);
        assert!((t.position.x - 2.5).abs() < 1e-5);
        assert_eq!(b.sample(-5).unwrap().1, SampleMode::Held);
    }

    #[test]
    fn extrapolates_at_most_250ms_then_holds() {
        let mut b = InterpBuffer::new();
        let mut t = at(0.0);
        t.velocity = Vec3::new(10.0, 0.0, 0.0);
        b.push(0, t);
        let (e, m) = b.sample(100_000).unwrap();
        assert_eq!(m, SampleMode::Extrapolated);
        assert!((e.position.x - 1.0).abs() < 1e-5);
        let (h, m) = b.sample(1_000_000).unwrap();
        assert_eq!(m, SampleMode::Held);
        assert!(
            (h.position.x - 2.5).abs() < 1e-5,
            "capped at 250 ms: {}",
            h.position.x
        );
    }

    #[test]
    fn reorders_and_dedupes() {
        let mut b = InterpBuffer::new();
        assert!(b.push(200, at(2.0)));
        assert!(b.push(100, at(1.0)));
        assert!(!b.push(100, at(9.0)));
        assert_eq!(b.len(), 2);
        let (t, _) = b.sample(150).unwrap();
        assert!((t.position.x - 1.5).abs() < 1e-5);
        let mut nan = at(0.0);
        nan.position.x = f32::NAN;
        assert!(!b.push(300, nan));
    }

    #[test]
    fn bounded_capacity_drops_oldest() {
        let mut b = InterpBuffer::new();
        for i in 0..(BUFFER_CAPACITY as i64 + 10) {
            b.push(i * 50_000, at(i as f32));
        }
        assert_eq!(b.len(), BUFFER_CAPACITY);
        assert!(!b.push(0, at(0.0)), "older than everything held when full");
    }

    #[test]
    fn clock_tracks_least_delayed_packet() {
        let mut c = ServerClock::default();
        assert!(c.server_time_us(0).is_none());
        // Server tick 30 (1.0 s) seen at local 5.0 s with 20 ms latency, later packets with more latency.
        c.observe(5_020_000, 30);
        c.observe(5_100_000, 31); // 66.7 ms late
        let est = c.server_time_us(5_020_000).unwrap();
        assert!((est - 1_000_000).abs() < 1_000, "{est}");
    }

    #[test]
    fn clock_snaps_on_large_error() {
        let mut c = ServerClock::default();
        c.observe(1_000_000, 30);
        c.observe(1_010_000, 30 + 300); // server jumped 10 s
        let est = c.server_time_us(1_010_000).unwrap();
        assert!((est - tick_time_us(330)).abs() < 1_000);
    }

    #[test]
    fn delay_starts_at_100ms_and_adapts_to_jitter() {
        let mut d = InterpDelay::adaptive();
        assert_eq!(d.delay_us(), DEFAULT_DELAY_US);
        // 20 Hz snapshots (every 1.5 ticks ≈ 50 ms) with no jitter → converges to 66 ms after enough samples.
        let mut local = 0u64;
        for i in 0..100u32 {
            let tick = i * 3 / 2;
            local = u64::from(tick) * 1_000_000 / 30;
            d.on_arrival(local, tick);
        }
        assert!(d.delay_us() < DEFAULT_DELAY_US, "{}", d.delay_us());
        assert!(d.delay_us() >= MIN_DELAY_US);
        // Heavy jitter pushes it up, but no more than once per 5 s and never above 200 ms.
        let before = d.delay_us();
        for i in 100..400u32 {
            let tick = i * 3 / 2;
            let jitter = if i % 2 == 0 { 60_000 } else { 0 };
            local = u64::from(tick) * 1_000_000 / 30 + jitter;
            d.on_arrival(local, tick);
        }
        assert!(d.delay_us() > before);
        assert!(d.delay_us() <= MAX_DELAY_US);
        let _ = local;
    }

    #[test]
    fn fixed_delay_never_moves() {
        let mut d = InterpDelay::fixed(120_000);
        for i in 0..200u32 {
            d.on_arrival(u64::from(i) * 77_777, i);
        }
        assert_eq!(d.delay_us(), 120_000);
    }

    proptest! {
        #[test]
        fn interpolation_stays_within_bracket(
            xs in proptest::collection::vec(-1000.0f32..1000.0, 2..=BUFFER_CAPACITY),
            q in 0.0f64..1.0,
        ) {
            let mut b = InterpBuffer::new();
            for (i, x) in xs.iter().enumerate() {
                b.push(i as i64 * 50_000, at(*x));
            }
            let n = b.len() as i64;
            let render = ((n - 1) as f64 * 50_000.0 * q) as i64;
            let (t, mode) = b.sample(render).unwrap();
            prop_assert!(t.is_finite());
            if mode == SampleMode::Interpolated {
                let i = (render / 50_000) as usize;
                let a = xs[i];
                let c = xs.get(i + 1).copied().unwrap_or(a);
                let (lo, hi) = if a < c { (a, c) } else { (c, a) };
                prop_assert!(t.position.x >= lo - 1e-3 && t.position.x <= hi + 1e-3);
            }
        }

        #[test]
        fn push_never_exceeds_capacity(ts in proptest::collection::vec(any::<i64>(), 0..200)) {
            let mut b = InterpBuffer::new();
            for t in ts { b.push(t, at(0.0)); }
            prop_assert!(b.len() <= BUFFER_CAPACITY);
            let v: Vec<i64> = b.samples.iter().map(|s| s.0).collect();
            prop_assert!(v.windows(2).all(|w| w[0] < w[1]));
        }

        #[test]
        fn clock_never_panics(samples in proptest::collection::vec((any::<u64>(), any::<u32>()), 0..100)) {
            let mut c = ServerClock::default();
            let mut d = InterpDelay::adaptive();
            for (l, t) in samples {
                c.observe(l, t);
                d.on_arrival(l, t);
                let _ = c.server_time_us(l);
            }
            prop_assert!(d.delay_us() >= MIN_DELAY_US && d.delay_us() <= MAX_DELAY_US);
        }
    }
}
