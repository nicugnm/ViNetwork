// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic kinematics for peds, vehicles and aircraft at the server tick rate.
//!
//! Speed classes follow ADR-0003 rev 4: peds ≈1.5 m/s (§D12 capacity row), vehicles at 20 / 40 / 70 m/s and
//! aircraft at 250 m/s (§D15 N1, S5, S6). Accelerations, jog/run speeds and turn floors are [INVENTED] mock
//! values, not game facts: the GTA VI movement model is [UNKNOWN] and lives behind the Game Adapter.
//!
//! Every agent integrates at [`DT`] = 1/30 s ([`vn_types::TICK_HZ`]). Velocity is reported as Δp/Δt of the last
//! tick, the same quantity a server derives (contracts V8), so reported and derived velocity always agree for
//! honest mock clients. Path followers brake ahead of corners and turn-arounds, so speed changes stay within the
//! class acceleration; direction changes at polyline vertices are instantaneous (the mock has no turning radius).

use std::ops::{Add, Sub};

use vn_types::TICK_HZ;

use crate::geom::{P2, V3};
use crate::map::{MockMap, RoadClass};
use crate::rng::Rng;

/// Simulation step (s).
pub const DT: f64 = 1.0 / TICK_HZ as f64;
/// Ticks per simulated second.
pub const TICKS_PER_SECOND: u64 = TICK_HZ as u64;

/// What an agent is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AgentKind {
    /// A pedestrian.
    Ped,
    /// A road vehicle.
    Vehicle,
    /// An aircraft.
    Aircraft,
}

impl AgentKind {
    /// Lower-case name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            AgentKind::Ped => "ped",
            AgentKind::Vehicle => "vehicle",
            AgentKind::Aircraft => "aircraft",
        }
    }
}

/// Speed class: nominal speed, acceleration and the speed held through sharp turns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SpeedClass {
    /// Ped walking, 1.5 m/s.
    Walk,
    /// Ped jogging, 3.5 m/s [INVENTED].
    Jog,
    /// Ped running, 6 m/s [INVENTED].
    Run,
    /// Vehicle on a street, 20 m/s (N1).
    DriveStreet,
    /// Vehicle on an arterial, 40 m/s (N1).
    DriveArterial,
    /// Vehicle on an expressway, 70 m/s (N1, S5).
    DriveExpressway,
    /// Aircraft, 250 m/s (N1, S6).
    Fly,
}

impl SpeedClass {
    /// Every class.
    pub const ALL: [SpeedClass; 7] = [
        SpeedClass::Walk,
        SpeedClass::Jog,
        SpeedClass::Run,
        SpeedClass::DriveStreet,
        SpeedClass::DriveArterial,
        SpeedClass::DriveExpressway,
        SpeedClass::Fly,
    ];

    /// Cruise speed (m/s).
    #[must_use]
    pub const fn nominal_mps(self) -> f64 {
        match self {
            SpeedClass::Walk => 1.5,
            SpeedClass::Jog => 3.5,
            SpeedClass::Run => 6.0,
            SpeedClass::DriveStreet => 20.0,
            SpeedClass::DriveArterial => 40.0,
            SpeedClass::DriveExpressway => 70.0,
            SpeedClass::Fly => 250.0,
        }
    }

    /// The largest speed an honest mock agent of this class ever reaches (m/s). Equal to the nominal speed.
    #[must_use]
    pub const fn v_max_mps(self) -> f64 {
        self.nominal_mps()
    }

    /// Acceleration and braking limit (m/s²) [INVENTED].
    #[must_use]
    pub const fn accel_mps2(self) -> f64 {
        match self {
            SpeedClass::Walk => 1.5,
            SpeedClass::Jog => 2.0,
            SpeedClass::Run => 3.0,
            SpeedClass::DriveStreet => 4.0,
            SpeedClass::DriveArterial => 5.0,
            SpeedClass::DriveExpressway => 6.0,
            SpeedClass::Fly => 12.0,
        }
    }

    /// Speed held through a full turn-around (m/s) [INVENTED]; aircraft never slow below ≈ half cruise.
    #[must_use]
    pub const fn turn_floor_mps(self) -> f64 {
        match self {
            SpeedClass::Walk => 1.0,
            SpeedClass::Jog => 1.5,
            SpeedClass::Run => 2.0,
            SpeedClass::DriveStreet | SpeedClass::DriveArterial | SpeedClass::DriveExpressway => {
                5.0
            }
            SpeedClass::Fly => 120.0,
        }
    }

    /// The agent kind this class moves.
    #[must_use]
    pub const fn kind(self) -> AgentKind {
        match self {
            SpeedClass::Walk | SpeedClass::Jog | SpeedClass::Run => AgentKind::Ped,
            SpeedClass::DriveStreet | SpeedClass::DriveArterial | SpeedClass::DriveExpressway => {
                AgentKind::Vehicle
            }
            SpeedClass::Fly => AgentKind::Aircraft,
        }
    }

    /// Lower-case name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            SpeedClass::Walk => "walk",
            SpeedClass::Jog => "jog",
            SpeedClass::Run => "run",
            SpeedClass::DriveStreet => "drive-street",
            SpeedClass::DriveArterial => "drive-arterial",
            SpeedClass::DriveExpressway => "drive-expressway",
            SpeedClass::Fly => "fly",
        }
    }

    /// The class that drives a road of this class.
    #[must_use]
    pub const fn for_road(class: RoadClass) -> Self {
        match class {
            RoadClass::Street => SpeedClass::DriveStreet,
            RoadClass::Arterial => SpeedClass::DriveArterial,
            RoadClass::Expressway => SpeedClass::DriveExpressway,
        }
    }
}

/// Position and velocity.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Pose {
    /// Position (m).
    pub pos: V3,
    /// Velocity (m/s), Δp/Δt of the last tick.
    pub vel: V3,
}

/// A polyline traversed in one direction, with arc lengths and per-vertex turn factors.
#[derive(Debug, Clone, PartialEq)]
pub struct Path {
    /// Vertices; for closed paths the first vertex is repeated at the end.
    pts: Vec<V3>,
    /// Arc length at each vertex.
    cum: Vec<f64>,
    /// Speed factor in `[0, 1]` at each vertex (1 = straight on, 0 = turn-around).
    turn: Vec<f64>,
    closed: bool,
    length: f64,
    speed_mps: f64,
}

impl Path {
    /// Builds a path; `None` if it has fewer than 2 distinct points or zero length.
    #[must_use]
    pub fn new(points: &[V3], closed: bool, speed_mps: f64) -> Option<Path> {
        let mut pts: Vec<V3> = points.to_vec();
        if closed {
            let first = *pts.first()?;
            if pts.last() != Some(&first) {
                pts.push(first);
            }
        }
        if pts.len() < 2 {
            return None;
        }
        let mut cum = Vec::with_capacity(pts.len());
        let mut acc = 0.0;
        cum.push(0.0);
        for w in pts.windows(2) {
            if let [a, b] = w {
                acc += b.sub(*a).len();
                cum.push(acc);
            }
        }
        if !(acc.is_finite() && acc > 1e-6) {
            return None;
        }
        let dirs: Vec<V3> = pts
            .windows(2)
            .map(|w| match w {
                [a, b] => b.sub(*a).normalized().unwrap_or(V3::ZERO),
                _ => V3::ZERO,
            })
            .collect();
        let n_seg = dirs.len();
        let factor = |d_in: V3, d_out: V3| {
            let c = d_in.dot(d_out).clamp(-1.0, 1.0);
            let h = (1.0 + c) / 2.0;
            h * h
        };
        let mut turn = Vec::with_capacity(pts.len());
        for i in 0..pts.len() {
            let f = if closed {
                // Vertex 0 and vertex n are the same point: incoming = last segment, outgoing = first.
                let d_in = if i == 0 { dirs.last() } else { dirs.get(i - 1) };
                let d_out = if i == n_seg {
                    dirs.first()
                } else {
                    dirs.get(i)
                };
                match (d_in, d_out) {
                    (Some(a), Some(b)) => factor(*a, *b),
                    _ => 1.0,
                }
            } else if i == 0 || i == n_seg {
                0.0
            } else {
                match (dirs.get(i - 1), dirs.get(i)) {
                    (Some(a), Some(b)) => factor(*a, *b),
                    _ => 1.0,
                }
            };
            turn.push(f);
        }
        Some(Path {
            pts,
            cum,
            turn,
            closed,
            length: acc,
            speed_mps,
        })
    }

    /// The same path traversed backwards.
    #[must_use]
    pub fn reversed(&self) -> Path {
        let mut pts = self.pts.clone();
        pts.reverse();
        if self.closed {
            pts.pop();
        }
        // A valid path reversed is valid; fall back to a clone if the impossible happens.
        Path::new(&pts, self.closed, self.speed_mps).unwrap_or_else(|| self.clone())
    }

    /// Total length (m).
    #[must_use]
    pub fn length(&self) -> f64 {
        self.length
    }

    /// True for a loop.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Design speed (m/s).
    #[must_use]
    pub fn speed_mps(&self) -> f64 {
        self.speed_mps
    }

    /// The vertices (closed paths repeat the first at the end).
    #[must_use]
    pub fn points(&self) -> &[V3] {
        &self.pts
    }

    fn clamp_s(&self, s: f64) -> f64 {
        if !s.is_finite() {
            return 0.0;
        }
        if self.closed {
            s.rem_euclid(self.length)
        } else {
            s.clamp(0.0, self.length)
        }
    }

    /// Position and unit direction at arc length `s`.
    #[must_use]
    pub fn sample(&self, s: f64) -> (V3, V3) {
        let s = self.clamp_s(s);
        let j = self
            .cum
            .partition_point(|&c| c <= s)
            .clamp(1, self.pts.len() - 1);
        let (a, b, ca, cb) = match (
            self.pts.get(j - 1),
            self.pts.get(j),
            self.cum.get(j - 1),
            self.cum.get(j),
        ) {
            (Some(a), Some(b), Some(ca), Some(cb)) => (*a, *b, *ca, *cb),
            _ => return (V3::ZERO, V3::ZERO),
        };
        let seg = cb - ca;
        let t = if seg > 1e-12 { (s - ca) / seg } else { 0.0 };
        let dir = b.sub(a).normalized().unwrap_or(V3::ZERO);
        (a.add(b.sub(a).scale(t)), dir)
    }

    /// The next `k` vertices ahead of `s`: (distance, turn factor). Open paths stop at their end.
    fn upcoming(&self, s: f64, k: usize) -> Vec<(f64, f64)> {
        let s = self.clamp_s(s);
        let n = self.pts.len() - 1; // number of segments
        let mut j = self.cum.partition_point(|&c| c <= s);
        let mut lap = 0.0;
        let mut out = Vec::with_capacity(k);
        while out.len() < k {
            if j > n {
                if !self.closed {
                    break;
                }
                j = 1;
                lap += self.length;
            }
            match (self.cum.get(j), self.turn.get(j)) {
                (Some(c), Some(f)) => out.push((c + lap - s, *f)),
                _ => break,
            }
            if !self.closed && j == n {
                break;
            }
            j += 1;
        }
        out
    }
}

/// What a route was built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteKind {
    /// A road of this class.
    Road(RoadClass),
    /// An air corridor.
    Air,
    /// A pedestrian corridor.
    Pedestrian,
}

/// A path and its reverse, so followers only ever move forward along one of them.
#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    /// Name (road or corridor id).
    pub id: String,
    /// Source.
    pub kind: RouteKind,
    /// Forward direction.
    pub fwd: Path,
    /// Reverse direction.
    pub rev: Path,
}

impl Route {
    /// A route from a path.
    #[must_use]
    pub fn new(id: impl Into<String>, kind: RouteKind, fwd: Path) -> Self {
        let rev = fwd.reversed();
        Self {
            id: id.into(),
            kind,
            fwd,
            rev,
        }
    }
    fn dir(&self, reversed: bool) -> &Path {
        if reversed { &self.rev } else { &self.fwd }
    }
}

/// Follows a route; open routes ping-pong between their ends, closed routes loop.
#[derive(Debug, Clone, PartialEq)]
pub struct PathFollow {
    /// Index into the world's routes.
    pub route: usize,
    /// Travelling along the reverse path.
    pub reversed: bool,
    /// Arc length along the current direction's path.
    pub s: f64,
}

/// Walks to random walkable points around a home position.
#[derive(Debug, Clone, PartialEq)]
pub struct Wander {
    /// Centre of the wander disc.
    pub home: P2,
    /// Radius of the wander disc.
    pub radius: f64,
    /// Current target.
    pub target: P2,
    /// Ticks left to stand still.
    pub pause: u32,
}

/// The motion program of an agent.
#[derive(Debug, Clone, PartialEq)]
pub enum Motion {
    /// Follow a road or corridor.
    Path(PathFollow),
    /// Wander around home.
    Wander(Wander),
    /// Jog to a venue, then mill around inside it at walking pace.
    Gather {
        /// The wander state (target inside the venue while approaching).
        wander: Wander,
        /// Venue centre.
        venue: P2,
        /// Venue radius.
        venue_radius: f64,
        /// Reached the venue.
        arrived: bool,
    },
}

/// Longest pause between wander legs (ticks): 5 s [INVENTED].
pub const MAX_PAUSE_TICKS: u64 = 5 * TICK_HZ as u64;
/// Arrival radius for wander targets (m).
const ARRIVE_M: f64 = 0.25;

/// Read-only context for a step.
pub struct StepCtx<'a> {
    /// The map.
    pub map: &'a MockMap,
    /// Routes built from the map's roads and corridors.
    pub routes: &'a [Route],
}

/// One simulated agent.
#[derive(Debug, Clone, PartialEq)]
pub struct Agent {
    id: u32,
    class: SpeedClass,
    pos: V3,
    vel: V3,
    speed: f64,
    motion: Motion,
    rng: Rng,
}

fn approach(current: f64, target: f64, max_delta: f64) -> f64 {
    if current < target {
        (current + max_delta).min(target)
    } else {
        (current - max_delta).max(target)
    }
}

/// Picks a walkable point in the disc, reachable in a straight walkable line from `from`; `from` if none found.
pub(crate) fn pick_walk_target(
    rng: &mut Rng,
    map: &MockMap,
    from: P2,
    home: P2,
    radius: f64,
) -> P2 {
    for _ in 0..8 {
        let (dx, dy) = rng.unit_disc();
        let p = P2::new(home.x + dx * radius, home.y + dy * radius);
        if map.is_walkable(p) && straight_walkable(map, from, p) {
            return p;
        }
    }
    from
}

/// True if 8 evenly spaced points on the segment are walkable.
pub(crate) fn straight_walkable(map: &MockMap, a: P2, b: P2) -> bool {
    (1..=8).all(|i| {
        let t = f64::from(i) / 8.0;
        map.is_walkable(a.add(b.sub(a).scale(t)))
    })
}

impl Agent {
    /// A new agent. `pos` is where it starts; `speed` its initial speed.
    #[must_use]
    pub fn new(id: u32, class: SpeedClass, pos: V3, speed: f64, motion: Motion, rng: Rng) -> Self {
        Self {
            id,
            class,
            pos,
            vel: V3::ZERO,
            speed,
            motion,
            rng,
        }
    }

    /// Agent index.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }
    /// Current speed class (a gathering ped switches from jog to walk on arrival).
    #[must_use]
    pub fn class(&self) -> SpeedClass {
        self.class
    }
    /// What it is.
    #[must_use]
    pub fn kind(&self) -> AgentKind {
        self.class.kind()
    }
    /// Position.
    #[must_use]
    pub fn pos(&self) -> V3 {
        self.pos
    }
    /// Velocity (Δp/Δt of the last tick).
    #[must_use]
    pub fn vel(&self) -> V3 {
        self.vel
    }
    /// Speed along its path or towards its target.
    #[must_use]
    pub fn speed(&self) -> f64 {
        self.speed
    }
    /// Position and velocity.
    #[must_use]
    pub fn pose(&self) -> Pose {
        Pose {
            pos: self.pos,
            vel: self.vel,
        }
    }
    /// The motion program.
    #[must_use]
    pub fn motion(&self) -> &Motion {
        &self.motion
    }

    /// The speed a path follower may have at `s` on `path` (class cruise, braking for the next two vertices).
    pub(crate) fn path_target_speed(class: SpeedClass, path: &Path, s: f64) -> f64 {
        let vc = class.nominal_mps().min(path.speed_mps());
        let floor = class.turn_floor_mps().min(vc);
        let a = class.accel_mps2();
        let mut target = vc;
        for (d, f) in path.upcoming(s, 2) {
            let v_lim = floor + (vc - floor) * f;
            target = target.min((v_lim * v_lim + 2.0 * a * d.max(0.0)).sqrt());
        }
        target
    }

    /// Advances one tick.
    pub fn step(&mut self, ctx: &StepCtx<'_>) {
        let before = self.pos;
        let class = self.class;
        match &mut self.motion {
            Motion::Path(pf) => {
                let Some(route) = ctx.routes.get(pf.route) else {
                    self.vel = V3::ZERO;
                    return;
                };
                let path = route.dir(pf.reversed);
                let target = Self::path_target_speed(class, path, pf.s);
                self.speed = approach(self.speed, target, class.accel_mps2() * DT);
                let mut s = pf.s + self.speed * DT;
                let len = path.length();
                if s >= len {
                    if path.is_closed() {
                        s = s.rem_euclid(len);
                    } else {
                        // Turn around at the end of an open route: continue on the reverse path.
                        pf.reversed = !pf.reversed;
                        s = (s - len).min(len);
                    }
                }
                pf.s = s;
                let (p, _) = route.dir(pf.reversed).sample(s);
                self.pos = p;
            }
            Motion::Wander(w) => {
                self.speed =
                    wander_step(&mut self.pos, self.speed, class, w, &mut self.rng, ctx.map);
            }
            Motion::Gather {
                wander, arrived, ..
            } => {
                // The wander disc is the venue from the start; the first target is inside it.
                let target_before = wander.target;
                self.speed = wander_step(
                    &mut self.pos,
                    self.speed,
                    class,
                    wander,
                    &mut self.rng,
                    ctx.map,
                );
                if !*arrived && wander.target != target_before {
                    // Reached the venue: from now on mill around inside it at walking pace.
                    *arrived = true;
                    self.class = SpeedClass::Walk;
                    self.speed = self.speed.min(SpeedClass::Walk.nominal_mps());
                }
            }
        }
        self.vel = self.pos.sub(before).scale(1.0 / DT);
    }
}

/// One wander tick; returns the new speed. Picks the next target (after a pause) on arrival.
fn wander_step(
    pos: &mut V3,
    speed: f64,
    class: SpeedClass,
    w: &mut Wander,
    rng: &mut Rng,
    map: &MockMap,
) -> f64 {
    if w.pause > 0 {
        w.pause -= 1;
        return 0.0;
    }
    let here = pos.xy();
    let to = w.target.sub(here);
    let d = to.len();
    if d < ARRIVE_M {
        w.pause = u32::try_from(rng.below(MAX_PAUSE_TICKS)).unwrap_or(0);
        w.target = pick_walk_target(rng, map, here, w.home, w.radius);
        return 0.0;
    }
    let a = class.accel_mps2();
    let target_speed = class.nominal_mps().min((2.0 * a * d).sqrt().max(0.2));
    let v = approach(speed, target_speed, a * DT);
    let step = (v * DT).min(d);
    if let Some(u) = to.normalized() {
        *pos = V3::new(here.x + u.x * step, here.y + u.y * step, pos.z);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn straight(len: f64, closed: bool) -> Path {
        let pts = if closed {
            vec![
                V3::new(0.0, 0.0, 0.0),
                V3::new(len, 0.0, 0.0),
                V3::new(len, len, 0.0),
                V3::new(0.0, len, 0.0),
            ]
        } else {
            vec![V3::new(0.0, 0.0, 0.0), V3::new(len, 0.0, 0.0)]
        };
        Path::new(&pts, closed, 1000.0).unwrap()
    }

    #[test]
    fn speed_classes_match_adr_0003() {
        assert_eq!(SpeedClass::Walk.nominal_mps(), 1.5);
        assert_eq!(SpeedClass::DriveStreet.nominal_mps(), 20.0);
        assert_eq!(SpeedClass::DriveArterial.nominal_mps(), 40.0);
        assert_eq!(SpeedClass::DriveExpressway.nominal_mps(), 70.0);
        assert_eq!(SpeedClass::Fly.nominal_mps(), 250.0);
        for c in SpeedClass::ALL {
            assert!(c.turn_floor_mps() <= c.nominal_mps());
            assert!(c.accel_mps2() > 0.0);
        }
        assert_eq!(
            SpeedClass::for_road(RoadClass::Expressway),
            SpeedClass::DriveExpressway
        );
    }

    #[test]
    fn path_geometry() {
        let p = straight(100.0, true);
        assert_eq!(p.length(), 400.0);
        let (pos, dir) = p.sample(150.0);
        assert_eq!(pos, V3::new(100.0, 50.0, 0.0));
        assert_eq!(dir, V3::new(0.0, 1.0, 0.0));
        let (pos, _) = p.sample(410.0);
        assert_eq!(pos, V3::new(10.0, 0.0, 0.0));
        // 90° corners: factor ((1 + 0) / 2)^2 = 0.25.
        assert_eq!(p.upcoming(50.0, 2), vec![(50.0, 0.25), (150.0, 0.25)]);
        assert_eq!(p.upcoming(390.0, 1), vec![(10.0, 0.25)]);
        let o = straight(100.0, false);
        assert_eq!(o.upcoming(30.0, 2), vec![(70.0, 0.0)]);
        let r = o.reversed();
        assert_eq!(r.sample(0.0).0, V3::new(100.0, 0.0, 0.0));
        assert!(Path::new(&[V3::ZERO], false, 1.0).is_none());
        assert!(Path::new(&[V3::ZERO, V3::ZERO], false, 1.0).is_none());
    }

    #[test]
    fn braking_curve_reaches_the_turn_floor() {
        let o = straight(10_000.0, false);
        let c = SpeedClass::DriveExpressway;
        assert_eq!(Agent::path_target_speed(c, &o, 100.0), 70.0);
        let at_end = Agent::path_target_speed(c, &o, 10_000.0 - 1e-9);
        assert!((at_end - c.turn_floor_mps()).abs() < 1e-3, "{at_end}");
        let d = 200.0;
        let v = Agent::path_target_speed(c, &o, 10_000.0 - d);
        assert!((v - (25.0f64 + 2.0 * 6.0 * d).sqrt()).abs() < 1e-9);
    }
}
