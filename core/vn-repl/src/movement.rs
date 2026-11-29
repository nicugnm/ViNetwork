// SPDX-License-Identifier: MIT OR Apache-2.0
//! Movement validation of owner updates (ADR-0003 §D8; contracts V8; threat model §6 "Movement", T-01).
//!
//! The owner client simulates; the authority Cell validates every update before applying it. Rules (values are
//! `validation.toml` `[INVENTED]` defaults; owners may tighten, never loosen without `unsafe_overrides`):
//!
//! | Rule | Check | Rejects |
//! |---|---|---|
//! | `rate` | ≤35 updates per entity per 1 s window (counted on receipt) | update floods |
//! | `single` | one update moves ≤ 2·v_max·Δt + 0.5 m, Δt from the server receive tick (≥1 tick) | teleports |
//! | `path` | distance over the trailing 1 s ≤ v_max × 1.10 + 1.0 m | speed hacks |
//! | `ground` | z ≥ the adapter's ground minimum, if it declares one | falling through the map |
//! | `V8.vel` | reported velocity within max(2 m/s, 25%) of v_d (after 3 samples; 200 ms grace after contact or teleport) | velocity forgery |
//!
//! A rejected update is not applied (the server keeps the last accepted position and sends a Correction); the
//! [`FailureLadder`] revokes ownership at 5 failures per 60 s and kicks with a security event at 10.
//!
//! The path budget charges each accepted segment to the 1 s window **in proportion to its time overlap**, so a delayed
//! packet that covers several ticks is not counted as if it happened inside the window. Vertical-profile, portal,
//! vehicle-class and unoccupied-Δv rules need adapter data: `// TODO(M2): ADR-0003 §D8 vertical/jump profile, portals,
//! per-model-class limits, unoccupied Δv with a collider within 5 m (adapter capabilities).`

use std::collections::VecDeque;

use vn_types::{TICK_HZ, Tick, TickSpan, Vec3};

use crate::kinematics::{DerivedParams, DerivedVelocity};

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

#[derive(Debug, Clone, Copy, PartialEq)]
struct Segment {
    start: Tick,
    end: Tick,
    dist: f32,
}

/// Per-entity movement validator.
#[derive(Debug, Clone)]
pub struct MovementValidator {
    last_pos: Vec3,
    last_tick: Tick,
    segments: VecDeque<Segment>,
    receipts: VecDeque<Tick>,
    derived: DerivedVelocity,
    grace_until: Option<Tick>,
    resync: bool,
}

const WINDOW: TickSpan = TickSpan::from_secs(1);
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
            segments: VecDeque::new(),
            receipts: VecDeque::new(),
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
        v.derived.seed_with(v_d, history, (pos, tick));
        v
    }

    /// The server receive tick of the last accepted update (an Offer carries it so the target continues the clock).
    pub fn last_tick(&self) -> Tick {
        self.last_tick
    }

    /// After a rejection: the client is corrected to [`MovementValidator::position`] one round trip later, so the
    /// samples spanning its snap-back would read as "almost no motion". The first update accepted afterwards
    /// re-anchors the derived-velocity window at its own position instead of being sampled (the estimate is kept).
    pub fn reanchor(&mut self, now: Tick) {
        self.derived.reanchor(self.last_pos, now);
        self.resync = true;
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

    /// Path distance charged to the window `(now − 1 s, now]`, pro rata by time overlap.
    fn window_distance(&self, now: Tick) -> f32 {
        let start = now.saturating_sub(WINDOW);
        self.segments
            .iter()
            .map(|s| {
                let span = s.end.checked_since(s.start).map_or(0, |d| d.get()).max(1);
                let lo = s.start.max(start);
                let overlap = s.end.checked_since(lo).map_or(0, |d| d.get());
                s.dist * (overlap.min(span) as f32 / span as f32)
            })
            .sum()
    }

    /// Validates an owner update received at server tick `now`. On `Ok` the update is applied to the validator.
    pub fn validate(
        &mut self,
        limits: &MovementLimits,
        pos: Vec3,
        reported_vel: Vec3,
        now: Tick,
    ) -> Result<MoveAccepted, MoveRule> {
        // Rate: count every receipt in the trailing window, accepted or not.
        let window_start = now.saturating_sub(WINDOW);
        let expired = |t: Tick| now.checked_since(t).is_some_and(|age| age >= WINDOW);
        while self.receipts.front().is_some_and(|t| expired(*t)) {
            self.receipts.pop_front();
        }
        if self.receipts.len() >= limits.max_updates_per_s as usize {
            return Err(MoveRule::Rate);
        }
        self.receipts.push_back(now);
        if !pos.is_finite() || !reported_vel.is_finite() || now < self.last_tick {
            return Err(MoveRule::Malformed);
        }
        if limits.ground_min_z.is_some_and(|g| pos.z < g) {
            return Err(MoveRule::Ground);
        }
        let dt_ticks = now
            .checked_since(self.last_tick)
            .map_or(0, |d| d.get())
            .max(1);
        let dt_s = dt_ticks as f32 / TICK_HZ as f32;
        let d = dist(pos, self.last_pos);
        if d > limits.single_bound(dt_s) {
            return Err(MoveRule::Single);
        }
        while self.segments.front().is_some_and(|s| expired(s.end)) {
            self.segments.pop_front();
        }
        let start = self
            .last_tick
            .min(now.saturating_sub(TickSpan::from_ticks(1)));
        let span = now.checked_since(start).map_or(1, |s| s.get()).max(1);
        let lo = start.max(window_start);
        let overlap = now.checked_since(lo).map_or(0, |s| s.get()).min(span);
        let charged = d * (overlap as f32 / span as f32);
        if self.window_distance(now) + charged > limits.path_budget() {
            return Err(MoveRule::Path);
        }
        if !self.in_grace(now) && !self.derived.reported_matches(reported_vel) {
            return Err(MoveRule::Velocity);
        }
        if self.segments.len() >= MAX_SEGMENTS {
            self.segments.pop_front();
        }
        self.segments.push_back(Segment {
            start,
            end: now,
            dist: d,
        });
        self.last_pos = pos;
        self.last_tick = now;
        if self.resync {
            self.resync = false;
            self.derived.reanchor(pos, now);
        } else {
            self.derived.observe(pos, now);
        }
        Ok(MoveAccepted {
            distance: d,
            v_d: self.derived.velocity(),
        })
    }
}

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
