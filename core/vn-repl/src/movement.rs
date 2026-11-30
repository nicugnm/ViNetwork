// SPDX-License-Identifier: MIT OR Apache-2.0
//! Movement validation of owner updates (ADR-0003 §D8; contracts V8; threat model §6 "Movement", T-01).
//!
//! The owner client simulates; the authority Cell validates every update before applying it. Rules (values are
//! `validation.toml` `[INVENTED]` defaults; owners may tighten, never loosen without `unsafe_overrides`):
//!
//! | Rule | Check | Rejects |
//! |---|---|---|
//! | `rate` | ≤35 updates per entity per 1 s window (counted on receipt) | update floods |
//! | `single` | one update moves ≤ 2·v_max·Δt + 0.5 m, Δt from the owner's send clock (below) | teleports |
//! | `path` | distance over the trailing 1 s ≤ v_max × 1.10 + 1.0 m | speed hacks |
//! | `ground` | z ≥ the adapter's ground minimum, if it declares one | falling through the map |
//! | `V8.vel` | reported velocity within max(2 m/s, 25%) of v_d (after 3 samples; 200 ms grace after contact or teleport) | velocity forgery |
//!
//! A rejected update is not applied (the server keeps the last accepted position and sends a Correction); the
//! [`FailureLadder`] revokes ownership at 5 failures per 60 s and kicks with a security event at 10.
//!
//! The path budget charges each accepted segment to the 1 s window **in proportion to its time overlap**, so a delayed
//! packet that covers several ticks is not counted as if it happened inside the window.
//!
//! **Δt from the owner's send clock (T4code-10, T4secu-2).** Owner updates carry `owner_seq`, one step per send at
//! the client's update rate. The validator reconstructs the client's send time of each update ([`SendClock`]):
//! Δt = Δseq × the estimated send period, phase-locked gently to the server receive time and **bounded by server
//! time** (the client's clock may run at most [`SEND_CLOCK_LEAD`] ahead of server time, and is pulled forward when it
//! falls more than [`SEND_CLOCK_LAG`] behind). A server tick that ran late, or a burst of updates delivered in one tick
//! after a stall, therefore changes no Δt: lateness and batching are never charged to the client, while a client that
//! inflates `owner_seq` gains no time (its clock is pinned to server time + the lead, and the period estimate follows
//! the real rate). The `single`, `path` and V8 rules all use this axis; the `rate` rule counts server receipts. Vertical-profile, portal,
//! vehicle-class and unoccupied-Δv rules need adapter data: `// TODO(M2): ADR-0003 §D8 vertical/jump profile, portals,
//! per-model-class limits, unoccupied Δv with a collider within 5 m (adapter capabilities).`

use std::collections::VecDeque;

use vn_types::{Tick, TickSpan, Vec3};

use crate::kinematics::{DerivedParams, DerivedVelocity, tick_us};

/// How far the reconstructed owner send clock may run ahead of server receive time (µs) `[INVENTED]`: covers a late
/// anchor update (a stalled tick when the clock started) without letting `owner_seq` inflation buy more than this once.
pub const SEND_CLOCK_LEAD: i64 = 500_000;
/// How far the send clock may fall behind server receive time before it is pulled forward (µs) `[INVENTED]`: a client
/// that paused, or sent far below its announced rate.
pub const SEND_CLOCK_LAG: i64 = 1_000_000;
/// Largest `owner_seq` step taken as continuous (≈3 s at 30 Hz) `[INVENTED]`; beyond it the clock re-anchors.
pub const SEND_CLOCK_MAX_GAP: u16 = 90;
/// Phase gain toward the receive time per update `[INVENTED]` (a P-only loop: the send rate is estimated separately).
const PHASE_GAIN: f64 = 0.05;
/// Largest phase correction per update, as a fraction of the predicted step `[INVENTED]`.
const PHASE_MAX: f64 = 0.10;
/// Receipts kept for the send-rate estimate `[INVENTED]` (≈4 s at 30 Hz).
const RATE_SAMPLES: usize = 128;
/// Shortest baseline of a send-rate estimate (µs) `[INVENTED]`.
const RATE_BASELINE: i64 = 1_000_000;
/// Smoothing of the send-period estimate per update `[INVENTED]`.
const RATE_SMOOTH: f64 = 0.1;

/// The owner's send clock, reconstructed from `owner_seq` (see the module docs).
///
/// The send period is estimated from the long-term receive rate: over a ≥ 2 s baseline, the least-delayed receipt of
/// the oldest and of the newest third (a minimum-delay filter, so a late tick or a burst moves nothing), divided by
/// the sequence span. The phase follows receive time with a small proportional gain.
#[derive(Debug, Clone, PartialEq)]
pub struct SendClock {
    seq: u16,
    /// `seq` unwrapped.
    total: u64,
    /// Validation time of the last accepted update (µs, world timeline).
    vt: i64,
    /// Estimated send period (µs).
    period: f64,
    nominal: f64,
    /// `(unwrapped seq, receive µs)` of accepted updates, oldest first.
    receipts: VecDeque<(u64, i64)>,
}

/// What [`SendClock::time_of`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendTime {
    /// The update's validation time (µs).
    pub at: i64,
    /// The clock re-anchored to server time (a long gap, or the client fell far behind): no velocity continuity.
    pub reanchored: bool,
    /// The sequence step.
    pub step: u16,
}

impl SendClock {
    /// A clock whose last update `seq` was sent at `at` (µs), sending at `up_hz` nominally.
    pub fn new(seq: u16, at: i64, up_hz: u8) -> Self {
        let nominal = 1e6 / f64::from(up_hz.max(1));
        Self {
            seq,
            total: 0,
            vt: at,
            period: nominal,
            nominal,
            receipts: VecDeque::new(),
        }
    }

    /// The estimated send period (µs).
    pub fn period_us(&self) -> f64 {
        self.period
    }

    /// The validation time of the last accepted update (µs).
    pub fn last_us(&self) -> i64 {
        self.vt
    }

    /// The validation time of update `seq` received at `recv` (µs), or `None` if `seq` is not newer than the last.
    /// Does not change the clock ([`SendClock::commit`] does, for accepted updates).
    pub fn time_of(&self, seq: u16, recv: i64) -> Option<SendTime> {
        let d = seq.wrapping_sub(self.seq);
        if d == 0 || d >= 0x8000 {
            return None;
        }
        if d > SEND_CLOCK_MAX_GAP {
            return Some(SendTime {
                at: recv.max(self.vt.saturating_add(1)),
                reanchored: true,
                step: d,
            });
        }
        let step = f64::from(d) * self.period;
        #[allow(clippy::cast_precision_loss)] // µs on the world timeline stay far below 2^52
        let pred = self.vt as f64 + step;
        #[allow(clippy::cast_precision_loss)]
        let err = recv as f64 - pred;
        let corr = (err * PHASE_GAIN).clamp(-step * PHASE_MAX, step * PHASE_MAX);
        #[allow(clippy::cast_possible_truncation)] // bounded by the server-time clamp below
        let mut at = (pred + corr) as i64;
        let mut reanchored = false;
        // Bounded by server time: never more than the lead ahead (no time bought with seq inflation) ...
        at = at.min(recv.saturating_add(SEND_CLOCK_LEAD));
        // ... and re-anchored when far behind (a paused or much slower sender).
        if recv.saturating_sub(at) > SEND_CLOCK_LAG {
            at = recv;
            reanchored = true;
        }
        Some(SendTime {
            at: at.max(self.vt.saturating_add(1)),
            reanchored,
            step: d,
        })
    }

    /// Records the accepted update `seq` (received at `recv`) at validation time `t`.
    pub fn commit(&mut self, seq: u16, recv: i64, t: SendTime) {
        self.seq = seq;
        self.total = self.total.saturating_add(u64::from(t.step));
        self.vt = t.at;
        if t.reanchored {
            self.receipts.clear();
        }
        if self.receipts.len() >= RATE_SAMPLES {
            self.receipts.pop_front();
        }
        self.receipts.push_back((self.total, recv));
        if let Some(p) = self.rate_estimate() {
            self.period += (p - self.period) * RATE_SMOOTH;
        }
    }

    /// The send period over the receipt window, from the least-delayed receipts of its oldest and newest thirds.
    fn rate_estimate(&self) -> Option<f64> {
        let first = self.receipts.front()?;
        let last = self.receipts.back()?;
        if last.1.saturating_sub(first.1) < RATE_BASELINE {
            return None;
        }
        let n = self.receipts.len();
        let third = (n / 3).max(1);
        // Least delay relative to the nominal schedule (a constant shift does not change which sample wins).
        #[allow(clippy::cast_precision_loss)]
        let delay = |(seq, recv): (u64, i64)| recv as f64 - seq as f64 * self.nominal;
        let pick = |it: &mut dyn Iterator<Item = (u64, i64)>| {
            it.min_by(|a, b| delay(*a).total_cmp(&delay(*b)))
        };
        let a = pick(&mut self.receipts.iter().copied().take(third))?;
        let b = pick(&mut self.receipts.iter().copied().skip(n.saturating_sub(third)))?;
        let dseq = b.0.checked_sub(a.0).filter(|d| *d > 0)?;
        #[allow(clippy::cast_precision_loss)]
        let p = b.1.saturating_sub(a.1) as f64 / dseq as f64;
        Some(p.clamp(self.nominal * 0.5, self.nominal * 4.0))
    }
}

/// Validation limits for one entity class.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MovementLimits {
    /// Class speed limit v_max (m/s), from adapter/class data.
    pub v_max: f32,
    /// Path factor (1.10).
    pub path_factor: f32,
    /// Path slack (1.0 m).
    pub path_slack_m: f32,
    /// Single-update factor (2.0).
    pub single_factor: f32,
    /// Single-update slack (0.5 m).
    pub single_slack_m: f32,
    /// Updates per entity per second (35).
    pub max_updates_per_s: u32,
    /// Grace after a validated contact or teleport (200 ms = 6 ticks).
    pub grace: TickSpan,
    /// Ground minimum z, if the adapter declares one.
    pub ground_min_z: Option<f32>,
    /// Derived-velocity parameters.
    pub derived: DerivedParams,
    /// The owner-update rate announced to clients (`Welcome.up_hz`), the send clock's starting period (30 Hz in the
    /// cluster of one, `[INVENTED]` default; the clock adapts to the real rate).
    pub nominal_up_hz: u8,
}

impl MovementLimits {
    /// Defaults for a class with speed limit `v_max`.
    pub fn for_speed(v_max: f32) -> Self {
        Self {
            v_max,
            path_factor: 1.10,
            path_slack_m: 1.0,
            single_factor: 2.0,
            single_slack_m: 0.5,
            max_updates_per_s: 35,
            grace: TickSpan::from_ticks(6),
            ground_min_z: None,
            derived: DerivedParams::default(),
            nominal_up_hz: 30,
        }
    }
    /// The 1 s path budget (m).
    pub fn path_budget(&self) -> f32 {
        self.v_max * self.path_factor + self.path_slack_m
    }
    /// The single-update bound for Δt seconds (m).
    pub fn single_bound(&self, dt_s: f32) -> f32 {
        self.single_factor * self.v_max * dt_s + self.single_slack_m
    }
}

/// Which rule rejected an update (the `rule` field of `val.move_reject`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MoveRule {
    /// Non-finite or otherwise malformed input.
    Malformed,
    /// More than 35 updates per second.
    Rate,
    /// A single update moved too far (teleport).
    Single,
    /// The 1 s path budget was exceeded (speed hack).
    Path,
    /// Below the ground minimum.
    Ground,
    /// Reported velocity disagrees with v_d (V8).
    Velocity,
}

impl MoveRule {
    /// The `validation.toml` / event `rule` key.
    pub const fn as_rule(self) -> &'static str {
        match self {
            MoveRule::Malformed => "D8.malformed",
            MoveRule::Rate => "D8.rate",
            MoveRule::Single => "D8.single",
            MoveRule::Path => "D8.path",
            MoveRule::Ground => "D8.ground",
            MoveRule::Velocity => "V8.vel",
        }
    }
}

/// An accepted update.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MoveAccepted {
    /// Distance moved (m).
    pub distance: f32,
    /// v_d after the update.
    pub v_d: Vec3,
}

/// A path segment on the validation time axis (µs).
#[derive(Debug, Clone, Copy, PartialEq)]
struct Segment {
    start: i64,
    end: i64,
    dist: f32,
}

/// Per-entity movement validator.
#[derive(Debug, Clone)]
pub struct MovementValidator {
    last_pos: Vec3,
    last_tick: Tick,
    /// Validation time of the last accepted update (µs).
    last_vt: i64,
    /// The owner's send clock, once an owner update with a sequence was accepted.
    clock: Option<SendClock>,
    segments: VecDeque<Segment>,
    receipts: VecDeque<Tick>,
    /// Owner-update receipts on the send-clock axis (µs), for the `rate` rule.
    owner_receipts: VecDeque<i64>,
    derived: DerivedVelocity,
    grace_until: Option<Tick>,
    resync: bool,
}

const WINDOW: TickSpan = TickSpan::from_secs(1);
const WINDOW_US: i64 = 1_000_000;
/// Segment history bound: more than 35 accepted updates cannot fit in the window anyway.
const MAX_SEGMENTS: usize = 64;

fn dist(a: Vec3, b: Vec3) -> f32 {
    a.distance_squared(b).sqrt()
}

impl MovementValidator {
    /// Starts from a server-known position (spawn, arrival, teleport, recovery).
    pub fn new(limits: &MovementLimits, pos: Vec3, tick: Tick) -> Self {
        let mut derived = DerivedVelocity::new(limits.derived);
        derived.reset(pos, tick);
        Self {
            last_pos: pos,
            last_tick: tick,
            last_vt: tick_us(tick),
            clock: None,
            segments: VecDeque::new(),
            receipts: VecDeque::new(),
            owner_receipts: VecDeque::new(),
            derived,
            grace_until: None,
            resync: false,
        }
    }

    /// Continues validation after a handoff: the source's last accepted position and receive tick, its v_d and its
    /// sample window ([`DerivedVelocity::history`]), so the target's first samples are not skewed by re-routing.
    pub fn new_moving(
        limits: &MovementLimits,
        pos: Vec3,
        tick: Tick,
        v_d: Vec3,
        history: &[(Vec3, Tick)],
    ) -> Self {
        let mut v = Self::new(limits, pos, tick);
        // The source's window points are on its own send-clock axis at tick resolution; mixing them with this
        // Cell's axis would skew the first sample, so only the estimate continues (anchored here). `history` is
        // kept in the signature for the Offer's estimator data.
        let _ = history;
        v.derived.seed(v_d, pos, tick);
        v
    }

    /// Continues the owner's send clock after a handoff: the source's last accepted `owner_seq` was sent at the
    /// source's receive tick `tick` (the Offer's `state_tick`).
    pub fn continue_clock(&mut self, limits: &MovementLimits, seq: u16) {
        self.clock = Some(SendClock::new(seq, self.last_vt, limits.nominal_up_hz));
    }

    /// The `rate` rule on the owner path: updates per 1 s of the owner's send clock, so a burst delivered after a
    /// server stall is not a flood (the clock is pinned to server time, so a real flood still is).
    fn owner_receipt(&mut self, limits: &MovementLimits, at: i64) -> Result<(), MoveRule> {
        while self
            .owner_receipts
            .front()
            .is_some_and(|t| at.saturating_sub(*t) >= WINDOW_US)
        {
            self.owner_receipts.pop_front();
        }
        if self.owner_receipts.len() >= limits.max_updates_per_s as usize {
            return Err(MoveRule::Rate);
        }
        self.owner_receipts.push_back(at);
        Ok(())
    }

    /// The server receive tick of the last accepted update (an Offer carries it so the target continues the clock).
    pub fn last_tick(&self) -> Tick {
        self.last_tick
    }

    /// After a rejection: the client is corrected to [`MovementValidator::position`] one round trip later, so the
    /// samples spanning its snap-back would read as "almost no motion". The first update accepted afterwards
    /// re-anchors the derived-velocity window at its own position instead of being sampled, and the estimate is
    /// **re-measured** from there (T4code-10): the old estimate no longer judges the client's velocity, which froze
    /// it after one rejection and locked honest clients out. Single and path still apply to every update.
    pub fn reanchor(&mut self, now: Tick) {
        let _ = now;
        self.derived.restart_us(self.last_pos, self.last_vt);
        self.resync = true;
    }

    /// The owner's send clock, if one runs.
    pub fn send_clock(&self) -> Option<&SendClock> {
        self.clock.as_ref()
    }

    /// The last accepted (authoritative) position.
    pub fn position(&self) -> Vec3 {
        self.last_pos
    }

    /// The server-derived velocity tracker.
    pub fn derived(&self) -> &DerivedVelocity {
        &self.derived
    }

    /// A server-API teleport or recovery: restart from `pos` with the V8 grace.
    pub fn teleport(&mut self, limits: &MovementLimits, pos: Vec3, tick: Tick) {
        *self = Self::new(limits, pos, tick);
        self.grace_until = Some(tick.saturating_add(limits.grace));
    }

    /// A validated contact (collision, explosion): opens the V8 grace window.
    pub fn contact(&mut self, limits: &MovementLimits, tick: Tick) {
        self.grace_until = Some(tick.saturating_add(limits.grace));
    }

    fn in_grace(&self, now: Tick) -> bool {
        self.grace_until.is_some_and(|g| now < g)
    }

    /// Path distance charged to the window `(now − 1 s, now]` (validation time, µs), pro rata by time overlap.
    fn window_distance(&self, now: i64) -> f32 {
        let start = now.saturating_sub(WINDOW_US);
        self.segments
            .iter()
            .map(|s| {
                let span = s.end.saturating_sub(s.start).max(1);
                let lo = s.start.max(start);
                let overlap = s.end.saturating_sub(lo).clamp(0, span);
                #[allow(clippy::cast_precision_loss)]
                let f = overlap as f32 / span as f32;
                s.dist * f
            })
            .sum()
    }

    /// Validates an update received at server tick `now`, timed by the receive tick (no owner sequence: server-side
    /// movers and tests). On `Ok` the update is applied to the validator.
    pub fn validate(
        &mut self,
        limits: &MovementLimits,
        pos: Vec3,
        reported_vel: Vec3,
        now: Tick,
    ) -> Result<MoveAccepted, MoveRule> {
        if now < self.last_tick {
            return self.receipt(limits, now).and(Err(MoveRule::Malformed));
        }
        // Same-tick receipts coalesce in the estimator; the single-update bound allows at least one tick.
        let at = tick_us(now).max(self.last_vt);
        self.check(limits, pos, reported_vel, now, at, TICK_US, false, true)
    }

    /// Validates an owner update with sequence `seq`, received at server tick `now`: Δt comes from the owner's send
    /// clock ([`SendClock`]), bounded by server time. A `seq` not newer than the last accepted one is `Malformed`
    /// (callers drop those before validating).
    pub fn validate_owner(
        &mut self,
        limits: &MovementLimits,
        pos: Vec3,
        reported_vel: Vec3,
        now: Tick,
        seq: u16,
    ) -> Result<MoveAccepted, MoveRule> {
        let recv = tick_us(now);
        let first = self.clock.is_none();
        let period = 1_000_000i64
            .checked_div(i64::from(limits.nominal_up_hz.max(1)))
            .unwrap_or(1_000_000);
        let clock = self.clock.take().unwrap_or_else(|| {
            // The first owner update starts the clock one period before its receipt; it carries no velocity
            // continuity with the server-side state the entity started from.
            SendClock::new(
                seq.wrapping_sub(1),
                self.last_vt.max(recv.saturating_sub(period)),
                limits.nominal_up_hz,
            )
        });
        let Some(t) = clock.time_of(seq, recv) else {
            self.clock = (!first).then_some(clock);
            // Counted like any receipt (flood protection), never applied.
            let at = self.owner_receipts.back().copied().unwrap_or(self.last_vt);
            return self.owner_receipt(limits, at).and(Err(MoveRule::Malformed));
        };
        let r = self.owner_receipt(limits, t.at).and_then(|()| {
            self.check(
                limits,
                pos,
                reported_vel,
                now,
                t.at,
                1,
                t.reanchored || first,
                false,
            )
        });
        let mut clock = clock;
        if r.is_ok() {
            clock.commit(seq, recv, t);
        }
        // A rejected first update still starts the clock (its sequence is the reference for the next one).
        self.clock = Some(clock);
        r
    }

    /// The `rate` rule: every receipt counts in the trailing 1 s of server time, accepted or not.
    fn receipt(&mut self, limits: &MovementLimits, now: Tick) -> Result<(), MoveRule> {
        let expired = |t: Tick| now.checked_since(t).is_some_and(|age| age >= WINDOW);
        while self.receipts.front().is_some_and(|t| expired(*t)) {
            self.receipts.pop_front();
        }
        if self.receipts.len() >= limits.max_updates_per_s as usize {
            return Err(MoveRule::Rate);
        }
        self.receipts.push_back(now);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn check(
        &mut self,
        limits: &MovementLimits,
        pos: Vec3,
        reported_vel: Vec3,
        now: Tick,
        at: i64,
        min_dt_us: i64,
        reanchored: bool,
        count_receipt: bool,
    ) -> Result<MoveAccepted, MoveRule> {
        if count_receipt {
            self.receipt(limits, now)?;
        }
        if !pos.is_finite() || !reported_vel.is_finite() {
            return Err(MoveRule::Malformed);
        }
        if limits.ground_min_z.is_some_and(|g| pos.z < g) {
            return Err(MoveRule::Ground);
        }
        let dt_us = at.saturating_sub(self.last_vt).max(min_dt_us).max(1);
        #[allow(clippy::cast_precision_loss)]
        let dt_s = dt_us as f32 / 1e6;
        let d = dist(pos, self.last_pos);
        if d > limits.single_bound(dt_s) {
            return Err(MoveRule::Single);
        }
        let window_start = at.saturating_sub(WINDOW_US);
        while self.segments.front().is_some_and(|s| s.end <= window_start) {
            self.segments.pop_front();
        }
        let start = self.last_vt.min(at.saturating_sub(1));
        let span = at.saturating_sub(start).max(1);
        let lo = start.max(window_start);
        let overlap = at.saturating_sub(lo).clamp(0, span);
        #[allow(clippy::cast_precision_loss)]
        let charged = d * (overlap as f32 / span as f32);
        if self.window_distance(at) + charged > limits.path_budget() {
            return Err(MoveRule::Path);
        }
        if !reanchored
            && !self.in_grace(now)
            && !self.derived.reported_consistent(pos, at, reported_vel)
        {
            return Err(MoveRule::Velocity);
        }
        if self.segments.len() >= MAX_SEGMENTS {
            self.segments.pop_front();
        }
        self.segments.push_back(Segment {
            start,
            end: at,
            dist: d,
        });
        self.last_pos = pos;
        self.last_tick = now;
        self.last_vt = at;
        if self.resync || reanchored {
            self.resync = false;
            self.derived.reanchor_us(pos, at);
        } else {
            self.derived.observe_reported_us(pos, at, reported_vel);
        }
        Ok(MoveAccepted {
            distance: d,
            v_d: self.derived.velocity(),
        })
    }
}

/// One tick in µs (30 Hz).
const TICK_US: i64 = 33_334;

/// What the failure ladder requires after a rejected update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LadderAction {
    /// Reject and correct.
    Correct,
    /// Revoke the session's ownership of the entity (5 failures per 60 s).
    RevokeOwnership,
    /// Kick the session with a security event (10 failures per 60 s).
    Kick,
}

/// Movement-failure counter per (session, entity) over a sliding window.
#[derive(Debug, Clone)]
pub struct FailureLadder {
    failures: VecDeque<Tick>,
    window: TickSpan,
    revoke_at: usize,
    kick_at: usize,
}

impl Default for FailureLadder {
    fn default() -> Self {
        Self {
            failures: VecDeque::new(),
            window: TickSpan::from_secs(60),
            revoke_at: 5,
            kick_at: 10,
        }
    }
}

impl FailureLadder {
    /// Records a failure at `now` and returns the action due.
    pub fn record(&mut self, now: Tick) -> LadderAction {
        let window = self.window;
        while self
            .failures
            .front()
            .is_some_and(|t| now.checked_since(*t).is_some_and(|age| age >= window))
        {
            self.failures.pop_front();
        }
        if self.failures.len() < self.kick_at {
            self.failures.push_back(now);
        }
        let n = self.failures.len();
        if n >= self.kick_at {
            LadderAction::Kick
        } else if n >= self.revoke_at {
            LadderAction::RevokeOwnership
        } else {
            LadderAction::Correct
        }
    }
    /// Failures in the current window.
    pub fn count(&self) -> usize {
        self.failures.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(
        v: &mut MovementValidator,
        l: &MovementLimits,
        steps: &[(u64, f32)],
    ) -> Vec<Result<MoveAccepted, MoveRule>> {
        steps
            .iter()
            .map(|(t, x)| v.validate(l, Vec3::new(*x, 0.0, 0.0), Vec3::ZERO, Tick::new(*t)))
            .collect()
    }

    #[test]
    fn honest_walk_and_drive_pass() {
        let l = MovementLimits::for_speed(7.0);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        for t in 1..=300u64 {
            let x = t as f32 * 6.5 / 30.0;
            let r = v.validate(
                &l,
                Vec3::new(x, 0.0, 0.0),
                Vec3::new(6.5, 0.0, 0.0),
                Tick::new(t),
            );
            assert!(r.is_ok(), "tick {t}: {r:?}");
        }
        assert!((v.derived().speed() - 6.5).abs() < 0.01);
    }

    #[test]
    fn speed_hack_hits_path_budget() {
        let l = MovementLimits::for_speed(7.0);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        // +0.5 m per update above v_max (T-01): 7 m/s + 15 m/s at 30 updates/s. The cheater reports a velocity
        // consistent with its motion, so only the path budget can catch it.
        let mut x = 0.0;
        let mut rejected = None;
        let speed = (7.0 / 30.0 + 0.5) * 30.0;
        for t in 1..=60u64 {
            let nx = x + 7.0 / 30.0 + 0.5;
            let vel = Vec3::new(speed, 0.0, 0.0);
            match v.validate(&l, Vec3::new(nx, 0.0, 0.0), vel, Tick::new(t)) {
                Ok(_) => x = nx,
                Err(rule) => {
                    rejected = Some((t, rule));
                    break;
                }
            }
        }
        let (t, rule) = rejected.expect("speed hack must be rejected");
        assert_eq!(rule, MoveRule::Path);
        assert!(t < 30, "within the first second, got tick {t}");
        // The naive variant that reports no velocity is caught by V8 even earlier.
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        let mut x = 0.0;
        let first_reject = (1..=60u64).find_map(|t| {
            let nx = x + 7.0 / 30.0 + 0.5;
            match v.validate(&l, Vec3::new(nx, 0.0, 0.0), Vec3::ZERO, Tick::new(t)) {
                Ok(_) => {
                    x = nx;
                    None
                }
                Err(r) => Some(r),
            }
        });
        assert_eq!(first_reject, Some(MoveRule::Velocity));
    }

    #[test]
    fn teleport_is_rejected_unless_server_api() {
        let l = MovementLimits::for_speed(7.0);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        let r = run(&mut v, &l, &[(1, 0.2), (2, 50.0)]);
        assert!(r[0].is_ok());
        assert_eq!(r[1], Err(MoveRule::Single));
        assert_eq!(
            v.position(),
            Vec3::new(0.2, 0.0, 0.0),
            "rejected update not applied"
        );
        v.teleport(&l, Vec3::new(500.0, 0.0, 0.0), Tick::new(3));
        assert!(
            v.validate(&l, Vec3::new(500.1, 0.0, 0.0), Vec3::ZERO, Tick::new(4))
                .is_ok()
        );
    }

    #[test]
    fn velocity_forgery_and_grace() {
        let l = MovementLimits::for_speed(70.0);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        for t in 1..=10u64 {
            let x = t as f32 * 20.0 / 30.0;
            v.validate(
                &l,
                Vec3::new(x, 0.0, 0.0),
                Vec3::new(20.0, 0.0, 0.0),
                Tick::new(t),
            )
            .unwrap();
        }
        // Stationary-velocity forgery: reports 200 m/s while moving at 20 m/s.
        let x = 11.0 * 20.0 / 30.0;
        assert_eq!(
            v.validate(
                &l,
                Vec3::new(x, 0.0, 0.0),
                Vec3::new(200.0, 0.0, 0.0),
                Tick::new(11)
            ),
            Err(MoveRule::Velocity)
        );
        v.contact(&l, Tick::new(11));
        assert!(
            v.validate(
                &l,
                Vec3::new(x, 0.0, 0.0),
                Vec3::new(30.0, 0.0, 0.0),
                Tick::new(12)
            )
            .is_ok()
        );
    }

    #[test]
    fn rate_and_ground_and_malformed() {
        let mut l = MovementLimits::for_speed(7.0);
        l.ground_min_z = Some(-10.0);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        let mut rate_hit = false;
        for i in 0..40 {
            if v.validate(&l, Vec3::ZERO, Vec3::ZERO, Tick::new(1 + i / 2)) == Err(MoveRule::Rate) {
                rate_hit = true;
            }
        }
        assert!(rate_hit);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        assert_eq!(
            v.validate(&l, Vec3::new(0.0, 0.0, -20.0), Vec3::ZERO, Tick::new(1)),
            Err(MoveRule::Ground)
        );
        assert_eq!(
            v.validate(&l, Vec3::new(f32::NAN, 0.0, 0.0), Vec3::ZERO, Tick::new(2)),
            Err(MoveRule::Malformed)
        );
    }

    #[test]
    fn delayed_packet_is_not_double_charged() {
        let l = MovementLimits::for_speed(7.0);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        let mut x = 0.0;
        for t in 1..=30u64 {
            x += 6.9 / 30.0;
            v.validate(
                &l,
                Vec3::new(x, 0.0, 0.0),
                Vec3::new(6.9, 0.0, 0.0),
                Tick::new(t),
            )
            .unwrap();
        }
        // A 300 ms stall, then the update covering it.
        x += 6.9 * 0.3;
        assert!(
            v.validate(
                &l,
                Vec3::new(x, 0.0, 0.0),
                Vec3::new(6.9, 0.0, 0.0),
                Tick::new(39)
            )
            .is_ok()
        );
    }

    /// A deterministic owner client for the send-clock tests: moves on x with a speed profile, sends every
    /// `period_us` of its own clock with `seq += 1`; the network delays each update by `base + jitter` (pseudo-random),
    /// drops `loss` of them; the server receives at tick boundaries, and a stall `[from, to)` defers every receipt to
    /// `to`. Updates are applied per tick in arrival order (non-newer sequences dropped, as the Cell does).
    struct Sim {
        period_us: i64,
        base_us: i64,
        jitter_us: i64,
        loss_per_mille: u64,
        stall: Option<(i64, i64)>,
        secs: i64,
        /// Speed (m/s) at client time t (s).
        speed: fn(f64) -> f64,
    }

    fn rng(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// Runs the simulation through `validate_owner` (`owner = true`) or the receive-tick `validate`; returns the
    /// rejections by rule.
    fn simulate(sim: &Sim, owner: bool) -> Vec<MoveRule> {
        simulate_at(sim, owner)
            .into_iter()
            .map(|(_, r)| r)
            .collect()
    }

    /// [`simulate`] with the receive time (µs) of each rejection.
    fn simulate_at(sim: &Sim, owner: bool) -> Vec<(i64, MoveRule)> {
        let l = MovementLimits::for_speed(70.0);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        let mut r = 0x9e37_79b9_7f4a_7c15u64;
        // (receive µs, seq, x, vx)
        let mut arrivals: Vec<(i64, u16, f32, f32)> = Vec::new();
        let (mut x, mut t) = (0.0f64, 0i64);
        let mut seq = 0u16;
        let dt = sim.period_us as f64 / 1e6;
        while t < sim.secs * 1_000_000 {
            t += sim.period_us;
            let v0 = (sim.speed)((t as f64 / 1e6) - dt);
            let v1 = (sim.speed)(t as f64 / 1e6);
            x += (v0 + v1) / 2.0 * dt;
            seq = seq.wrapping_add(1);
            if rng(&mut r) % 1000 < sim.loss_per_mille {
                continue;
            }
            let jitter = if sim.jitter_us > 0 {
                (rng(&mut r) % (sim.jitter_us as u64)) as i64
            } else {
                0
            };
            let mut at = t + sim.base_us + jitter;
            if let Some((a, b)) = sim.stall
                && at >= a
                && at < b
            {
                at = b;
            }
            arrivals.push((at, seq, x as f32, v1 as f32));
        }
        arrivals.sort_by_key(|a| a.0);
        let mut rejects = Vec::new();
        let mut last_seq = 0u16;
        for (at, seq, x, vx) in arrivals {
            let d = seq.wrapping_sub(last_seq);
            if d == 0 || d >= 0x8000 {
                continue;
            }
            last_seq = seq;
            let tick = Tick::new(u64::try_from(at / TICK_US + 1).unwrap());
            let (p, vel) = (Vec3::new(x, 0.0, 0.0), Vec3::new(vx, 0.0, 0.0));
            let res = if owner {
                v.validate_owner(&l, p, vel, tick, seq)
            } else {
                v.validate(&l, p, vel, tick)
            };
            if let Err(rule) = res {
                rejects.push((at, rule));
                v.reanchor(tick);
            }
        }
        rejects
    }

    fn cruise(_: f64) -> f64 {
        25.0
    }

    /// −25 → +25 m/s at 15 m/s² and back every 4 s (turnarounds, the case the reviewers' lossy runs failed on).
    fn shuttle(t: f64) -> f64 {
        let ph = t % 8.0;
        let a = 15.0;
        if ph < 4.0 {
            (-25.0 + a * ph).min(25.0)
        } else {
            (25.0 - a * (ph - 4.0)).max(-25.0)
        }
    }

    /// T4code-10/T4secu-2: a 270 ms server stall delivers 8 updates in one tick. Timed by the receive tick (the
    /// pre-fix rule) the honest driver is rejected; timed by its send clock it is not.
    #[test]
    fn server_lateness_and_batching_are_not_charged_to_the_client() {
        let sim = Sim {
            period_us: 33_333,
            base_us: 20_000,
            jitter_us: 0,
            loss_per_mille: 0,
            stall: Some((3_000_000, 3_270_000)),
            secs: 10,
            speed: cruise,
        };
        let by_receive = simulate(&sim, false);
        assert!(
            !by_receive.is_empty(),
            "receive-tick timing charges the stall to the client"
        );
        let by_send = simulate(&sim, true);
        assert!(by_send.is_empty(), "rejected: {by_send:?}");
    }

    /// The S11 profile of the vn-it edge chaos test (2% loss, 30 ms jitter) on accelerating, turning drivers: no
    /// honest update is rejected.
    #[test]
    fn loss_and_jitter_on_accelerating_movers_are_not_rejected() {
        for loss in [0u64, 20, 50] {
            let sim = Sim {
                period_us: 33_333,
                base_us: 15_000,
                jitter_us: 30_000,
                loss_per_mille: loss,
                stall: None,
                secs: 60,
                speed: shuttle,
            };
            let r = simulate(&sim, true);
            assert!(
                r.is_empty(),
                "loss {loss}‰: {} rejects {:?}",
                r.len(),
                &r[..r.len().min(8)]
            );
        }
    }

    /// A client whose frame pacing sends at 25 Hz although 30 Hz was announced is never rejected; one that sends at
    /// 20 Hz (a 50% mismatch: a deployment whose `Welcome.up_hz` differs from the validator's nominal rate) only
    /// until the send-rate estimate has its 1 s baseline.
    #[test]
    fn a_sender_slower_than_announced_is_tracked() {
        let run = |period_us| {
            simulate_at(
                &Sim {
                    period_us,
                    base_us: 20_000,
                    jitter_us: 10_000,
                    loss_per_mille: 10,
                    stall: None,
                    secs: 30,
                    speed: cruise,
                },
                true,
            )
        };
        let r = run(40_000);
        assert!(r.is_empty(), "25 Hz: {r:?}");
        let r = run(50_000);
        assert!(
            r.iter().all(|(at, _)| *at < 1_500_000),
            "20 Hz after the estimate: {r:?}"
        );
        assert!(r.len() <= 4, "20 Hz: {r:?}");
    }

    /// `owner_seq` inflation buys no speed: a cheater moving at 3× v_max that steps its sequence by 3 per send (so
    /// Δseq × period matches its motion) is pinned to server time and caught; what it gets accepted stays within the
    /// path budget plus the clock's one-off lead.
    #[test]
    fn sequence_inflation_is_bounded_by_server_time() {
        let l = MovementLimits::for_speed(7.0);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        let mut seq = 0u16;
        let mut x = 0.0f32;
        let mut first_reject = None;
        for i in 1..=120u64 {
            seq = seq.wrapping_add(3);
            let nx = x + 3.0 * 6.9 / 30.0;
            match v.validate_owner(
                &l,
                Vec3::new(nx, 0.0, 0.0),
                Vec3::new(20.7, 0.0, 0.0),
                Tick::new(i),
                seq,
            ) {
                Ok(_) => x = nx,
                Err(rule) => {
                    assert!(
                        !matches!(rule, MoveRule::Rate | MoveRule::Malformed),
                        "{rule:?}"
                    );
                    first_reject.get_or_insert(i);
                    // Corrected: the cheater continues from the server's position.
                    x = v.position().x;
                    v.reanchor(Tick::new(i));
                }
            }
        }
        assert!(
            first_reject.is_some_and(|i| i <= 45),
            "caught within 1.5 s: {first_reject:?}"
        );
        // 4 s of real time: at most the path budget per second plus the lead's worth of v_max.
        let bound = 4.0 * l.path_budget() + 7.0 * (SEND_CLOCK_LEAD as f32 / 1e6) + 1.0;
        assert!(
            x <= bound,
            "accepted {x} m, bound {bound} m (attempted {} m)",
            120.0 * 3.0 * 6.9 / 30.0
        );
    }

    /// A paused client (2 s without updates, the game froze) resumes without a rejection.
    #[test]
    fn a_paused_client_resumes() {
        let l = MovementLimits::for_speed(70.0);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        let mut x = 0.0f32;
        for i in 1..=60u16 {
            x += 10.0 / 30.0;
            v.validate_owner(
                &l,
                Vec3::new(x, 0.0, 0.0),
                Vec3::new(10.0, 0.0, 0.0),
                Tick::new(u64::from(i)),
                i,
            )
            .unwrap();
        }
        // Frozen for 2 s, then the next update (seq + 1) a little further on.
        for (k, i) in (61..=90u16).enumerate() {
            x += 10.0 / 30.0;
            let tick = Tick::new(120 + k as u64);
            let r = v.validate_owner(
                &l,
                Vec3::new(x, 0.0, 0.0),
                Vec3::new(10.0, 0.0, 0.0),
                tick,
                i,
            );
            assert!(r.is_ok(), "update {i}: {r:?}");
        }
    }

    /// Duplicate and older sequences are refused without changing the clock (the rate rule still counts them).
    #[test]
    fn stale_sequences_are_malformed() {
        let l = MovementLimits::for_speed(7.0);
        let mut v = MovementValidator::new(&l, Vec3::ZERO, Tick::new(0));
        v.validate_owner(&l, Vec3::new(0.2, 0.0, 0.0), Vec3::ZERO, Tick::new(1), 5)
            .unwrap();
        assert_eq!(
            v.validate_owner(&l, Vec3::new(0.2, 0.0, 0.0), Vec3::ZERO, Tick::new(2), 5),
            Err(MoveRule::Malformed)
        );
        assert_eq!(
            v.validate_owner(&l, Vec3::new(0.2, 0.0, 0.0), Vec3::ZERO, Tick::new(2), 4),
            Err(MoveRule::Malformed)
        );
        assert!(
            v.validate_owner(&l, Vec3::new(0.4, 0.0, 0.0), Vec3::ZERO, Tick::new(2), 6)
                .is_ok()
        );
    }

    #[test]
    fn ladder() {
        let mut f = FailureLadder::default();
        let acts: Vec<_> = (0..10).map(|i| f.record(Tick::new(i))).collect();
        assert_eq!(acts[3], LadderAction::Correct);
        assert_eq!(acts[4], LadderAction::RevokeOwnership);
        assert_eq!(acts[9], LadderAction::Kick);
        assert_eq!(
            f.record(Tick::new(5000)),
            LadderAction::Correct,
            "window slides"
        );
    }
}
