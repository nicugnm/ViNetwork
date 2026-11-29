// SPDX-License-Identifier: MIT OR Apache-2.0
//! Scenarios and the deterministic world that runs them.
//!
//! A [`MockWorld`] is fully determined by `(map, scenario, agent count, seed)`: the same inputs give bit-identical
//! trajectories. Agent *i* draws only from its own random stream `(seed, i)` and its spawn depends only on *i*, so
//! adding agents never changes the trajectories of the others (a prefix of a larger run is a smaller run).
//!
//! | Scenario | ADR-0003 rev 4 §D15 | What the agents do |
//! |---|---|---|
//! | `walk` | N1 "walk" | peds wander 250 m around the map's ped spawns at 1.5 m/s |
//! | `drive` | N1 "drive 70 m/s", S5 | vehicles drive the expressways at 70 m/s across Region borders and group edges |
//! | `fly` | N1 "fly 250 m/s", S6 | aircraft fly the air corridors at 250 m/s |
//! | `crowd` | S3 (crowd within 100 m) | peds start 150-450 m from the first venue, jog in, then mill inside it |
//! | `mixed` | S1-like | 60% walk, 30% drive (any road class), 10% fly [INVENTED mix] |

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use vn_types::Tick;

use crate::geom::{P2, V3};
use crate::kinematics::{
    Agent, AgentKind, MAX_PAUSE_TICKS, Motion, Path, PathFollow, Route, RouteKind, SpeedClass,
    StepCtx, Wander, pick_walk_target, straight_walkable,
};
use crate::map::{CorridorKind, MockMap, RoadClass, SpawnKind};
use crate::rng::Rng;

/// Largest agent count a world accepts (bounded memory) [INVENTED].
pub const MAX_AGENTS: usize = 1_000_000;
/// Ped wander radius around home (m) [INVENTED].
pub const WALK_RADIUS_M: f64 = 250.0;
/// Spread of homes around a ped spawn point (m) [INVENTED].
pub const SPAWN_JITTER_M: f64 = 40.0;
/// Crowd start ring, measured outward from the venue edge (m) [INVENTED].
pub const CROWD_RING_M: (f64, f64) = (50.0, 350.0);

/// A scripted scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scenario {
    /// Peds wander around ped spawns.
    Walk,
    /// Vehicles on expressways at 70 m/s.
    Drive,
    /// Aircraft on air corridors at 250 m/s.
    Fly,
    /// Peds gather at a venue.
    CrowdGather,
    /// 60% walk, 30% drive, 10% fly.
    Mixed,
}

impl Scenario {
    /// Every scenario.
    pub const ALL: [Scenario; 5] = [
        Scenario::Walk,
        Scenario::Drive,
        Scenario::Fly,
        Scenario::CrowdGather,
        Scenario::Mixed,
    ];

    /// CLI name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Scenario::Walk => "walk",
            Scenario::Drive => "drive",
            Scenario::Fly => "fly",
            Scenario::CrowdGather => "crowd",
            Scenario::Mixed => "mixed",
        }
    }

    /// One-line description.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Scenario::Walk => "peds wander 250 m around ped spawns at 1.5 m/s",
            Scenario::Drive => {
                "vehicles drive expressways at 70 m/s across Region borders and group edges"
            }
            Scenario::Fly => "aircraft fly air corridors at 250 m/s",
            Scenario::CrowdGather => "peds jog to the first venue and mill inside it",
            Scenario::Mixed => "60% walk, 30% drive (all road classes), 10% fly",
        }
    }
}

impl fmt::Display for Scenario {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Scenario {
    type Err = ScenarioError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.to_ascii_lowercase();
        match lower.as_str() {
            "crowd-gather" | "crowd_gather" | "gather" => return Ok(Scenario::CrowdGather),
            _ => {}
        }
        Scenario::ALL
            .into_iter()
            .find(|sc| sc.name() == lower)
            .ok_or_else(|| ScenarioError::Unknown(s.to_owned()))
    }
}

/// Why a world could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScenarioError {
    /// Unknown scenario name.
    #[error("unknown scenario {0:?} (expected one of walk, drive, fly, crowd, mixed)")]
    Unknown(String),
    /// The map has no spawn of a needed kind.
    #[error("the map has no {0} spawn points")]
    NoSpawns(&'static str),
    /// The map has no route of a needed kind.
    #[error("the map has no {0} routes")]
    NoRoutes(&'static str),
    /// The crowd scenario needs a venue.
    #[error("the map has no venue")]
    NoVenue,
    /// Too many agents.
    #[error("{0} agents requested, the limit is {MAX_AGENTS}")]
    TooManyAgents(usize),
    /// No walkable start position was found near a spawn point.
    #[error("no walkable start position found for agent {0}")]
    NoStart(u32),
}

/// The deterministic world.
#[derive(Debug, Clone)]
pub struct MockWorld {
    map: Arc<MockMap>,
    routes: Vec<Route>,
    agents: Vec<Agent>,
    scenario: Scenario,
    seed: u64,
    tick: u64,
}

/// Routes from the map's roads and corridors, in file order.
#[must_use]
pub fn build_routes(map: &MockMap) -> Vec<Route> {
    let gz = map.world.ground_z;
    let mut out = Vec::new();
    for r in &map.roads {
        let pts: Vec<V3> = r.points.iter().map(|p| V3::from_p2(*p, gz)).collect();
        if let Some(path) = Path::new(&pts, r.closed, r.speed_mps) {
            out.push(Route::new(r.id.clone(), RouteKind::Road(r.class), path));
        }
    }
    for c in &map.corridors {
        let (z, kind) = match c.kind {
            CorridorKind::Air => (gz + c.altitude_m, RouteKind::Air),
            CorridorKind::Pedestrian => (gz, RouteKind::Pedestrian),
        };
        let pts: Vec<V3> = c.points.iter().map(|p| V3::from_p2(*p, z)).collect();
        if let Some(path) = Path::new(&pts, c.closed, c.speed_mps) {
            out.push(Route::new(c.id.clone(), kind, path));
        }
    }
    out
}

struct Builder<'a> {
    map: &'a MockMap,
    routes: &'a [Route],
    ped_spawns: Vec<P2>,
    expressways: Vec<usize>,
    roads: Vec<usize>,
    air: Vec<usize>,
}

impl Builder<'_> {
    fn pick(list: &[usize], i: usize) -> Option<usize> {
        list.get(i % list.len().max(1)).copied()
    }

    fn walker(&self, id: u32, rng: &mut Rng) -> Result<Agent, ScenarioError> {
        let i = id as usize;
        let spawn = self
            .ped_spawns
            .get(i % self.ped_spawns.len().max(1))
            .copied()
            .ok_or(ScenarioError::NoSpawns("ped"))?;
        let mut home = None;
        for _ in 0..16 {
            let (dx, dy) = rng.unit_disc();
            let p = P2::new(spawn.x + dx * SPAWN_JITTER_M, spawn.y + dy * SPAWN_JITTER_M);
            if self.map.is_walkable(p) {
                home = Some(p);
                break;
            }
        }
        let home = match home {
            Some(h) => h,
            None if self.map.is_walkable(spawn) => spawn,
            None => return Err(ScenarioError::NoStart(id)),
        };
        let target = pick_walk_target(rng, self.map, home, home, WALK_RADIUS_M);
        let motion = Motion::Wander(Wander {
            home,
            radius: WALK_RADIUS_M,
            target,
            pause: 0,
        });
        Ok(Agent::new(
            id,
            SpeedClass::Walk,
            V3::from_p2(home, self.map.world.ground_z),
            0.0,
            motion,
            rng.clone(),
        ))
    }

    fn follower(&self, id: u32, route: usize, rng: &mut Rng) -> Result<Agent, ScenarioError> {
        let r = self
            .routes
            .get(route)
            .ok_or(ScenarioError::NoRoutes("any"))?;
        let class = match r.kind {
            RouteKind::Road(c) => SpeedClass::for_road(c),
            RouteKind::Air => SpeedClass::Fly,
            RouteKind::Pedestrian => SpeedClass::Walk,
        };
        let reversed = rng.chance(0.5);
        let path = if reversed { &r.rev } else { &r.fwd };
        let s = rng.range_f64(0.0, path.length());
        let speed = Agent::path_target_speed(class, path, s);
        let (pos, _) = path.sample(s);
        let motion = Motion::Path(PathFollow { route, reversed, s });
        Ok(Agent::new(id, class, pos, speed, motion, rng.clone()))
    }

    fn gatherer(&self, id: u32, rng: &mut Rng) -> Result<Agent, ScenarioError> {
        let venue = self.map.venues.first().ok_or(ScenarioError::NoVenue)?;
        let target = pick_walk_target(rng, self.map, venue.pos, venue.pos, venue.radius_m);
        let (r_in, r_out) = (
            venue.radius_m + CROWD_RING_M.0,
            venue.radius_m + CROWD_RING_M.1,
        );
        let mut start = None;
        for _ in 0..64 {
            let (dx, dy) = rng.unit_disc();
            let p = P2::new(venue.pos.x + dx * r_out, venue.pos.y + dy * r_out);
            if p.dist(venue.pos) >= r_in
                && self.map.is_walkable(p)
                && straight_walkable(self.map, p, target)
            {
                start = Some(p);
                break;
            }
        }
        let start = start.ok_or(ScenarioError::NoStart(id))?;
        let motion = Motion::Gather {
            wander: Wander {
                home: venue.pos,
                radius: venue.radius_m,
                target,
                pause: u32::try_from(rng.below(MAX_PAUSE_TICKS)).unwrap_or(0),
            },
            venue: venue.pos,
            venue_radius: venue.radius_m,
            arrived: false,
        };
        Ok(Agent::new(
            id,
            SpeedClass::Jog,
            V3::from_p2(start, self.map.world.ground_z),
            0.0,
            motion,
            rng.clone(),
        ))
    }

    fn agent(&self, scenario: Scenario, id: u32, seed: u64) -> Result<Agent, ScenarioError> {
        let mut rng = Rng::stream(seed, u64::from(id));
        let i = id as usize;
        match scenario {
            Scenario::Walk => self.walker(id, &mut rng),
            Scenario::Drive => {
                let r = Self::pick(&self.expressways, i)
                    .ok_or(ScenarioError::NoRoutes("expressway"))?;
                self.follower(id, r, &mut rng)
            }
            Scenario::Fly => {
                let r = Self::pick(&self.air, i).ok_or(ScenarioError::NoRoutes("air"))?;
                self.follower(id, r, &mut rng)
            }
            Scenario::CrowdGather => self.gatherer(id, &mut rng),
            Scenario::Mixed => match i % 10 {
                0..=5 => self.walker(id, &mut rng),
                6..=8 => {
                    let r =
                        Self::pick(&self.roads, i / 10).ok_or(ScenarioError::NoRoutes("road"))?;
                    self.follower(id, r, &mut rng)
                }
                _ => {
                    let r = Self::pick(&self.air, i / 10).ok_or(ScenarioError::NoRoutes("air"))?;
                    self.follower(id, r, &mut rng)
                }
            },
        }
    }
}

impl MockWorld {
    /// Builds a world running `scenario` with `agents` agents.
    pub fn new(
        map: Arc<MockMap>,
        scenario: Scenario,
        agents: usize,
        seed: u64,
    ) -> Result<Self, ScenarioError> {
        if agents > MAX_AGENTS {
            return Err(ScenarioError::TooManyAgents(agents));
        }
        let routes = build_routes(&map);
        let by_kind = |pred: &dyn Fn(RouteKind) -> bool| -> Vec<usize> {
            routes
                .iter()
                .enumerate()
                .filter(|(_, r)| pred(r.kind))
                .map(|(i, _)| i)
                .collect()
        };
        let builder = Builder {
            map: &map,
            routes: &routes,
            ped_spawns: map.spawns_of(SpawnKind::Ped).map(|s| s.pos.xy()).collect(),
            expressways: by_kind(&|k| k == RouteKind::Road(RoadClass::Expressway)),
            roads: by_kind(&|k| matches!(k, RouteKind::Road(_))),
            air: by_kind(&|k| k == RouteKind::Air),
        };
        let mut list = Vec::with_capacity(agents);
        for i in 0..agents {
            let id = u32::try_from(i).map_err(|_| ScenarioError::TooManyAgents(agents))?;
            list.push(builder.agent(scenario, id, seed)?);
        }
        Ok(Self {
            map,
            routes,
            agents: list,
            scenario,
            seed,
            tick: 0,
        })
    }

    /// Advances every agent by one tick.
    pub fn step(&mut self) {
        let ctx = StepCtx {
            map: &self.map,
            routes: &self.routes,
        };
        for a in &mut self.agents {
            a.step(&ctx);
        }
        self.tick = self.tick.saturating_add(1);
    }

    /// Advances `ticks` ticks.
    pub fn run(&mut self, ticks: u64) {
        for _ in 0..ticks {
            self.step();
        }
    }

    /// Ticks simulated so far.
    #[must_use]
    pub fn tick(&self) -> Tick {
        Tick::new(self.tick)
    }

    /// Simulated seconds so far.
    #[must_use]
    pub fn elapsed_s(&self) -> f64 {
        self.tick as f64 * crate::kinematics::DT
    }

    /// The agents.
    #[must_use]
    pub fn agents(&self) -> &[Agent] {
        &self.agents
    }

    /// The map.
    #[must_use]
    pub fn map(&self) -> &MockMap {
        &self.map
    }

    /// The routes built from the map.
    #[must_use]
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// The scenario.
    #[must_use]
    pub fn scenario(&self) -> Scenario {
        self.scenario
    }

    /// The seed.
    #[must_use]
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Agents of a kind.
    #[must_use]
    pub fn count_kind(&self, kind: AgentKind) -> usize {
        self.agents.iter().filter(|a| a.kind() == kind).count()
    }

    /// FNV-1a 64 over the tick and every agent's exact position and velocity bits.
    #[must_use]
    pub fn digest(&self) -> u64 {
        let mut h = Fnv64::new();
        h.write_u64(self.tick);
        h.write_u64(self.agents.len() as u64);
        for a in &self.agents {
            let (p, v) = (a.pos(), a.vel());
            for f in [p.x, p.y, p.z, v.x, v.y, v.z] {
                h.write_u64(f.to_bits());
            }
        }
        h.finish()
    }
}

/// FNV-1a, 64-bit (public-domain algorithm; used only as a test digest, not for security).
#[derive(Debug, Clone, Copy)]
pub struct Fnv64(u64);

impl Fnv64 {
    /// A fresh hasher.
    #[must_use]
    pub const fn new() -> Self {
        Self(0xCBF2_9CE4_8422_2325)
    }
    /// Feeds bytes.
    pub fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 ^= u64::from(*b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    /// Feeds a little-endian u64.
    pub fn write_u64(&mut self, v: u64) {
        self.write(&v.to_le_bytes());
    }
    /// The digest.
    #[must_use]
    pub const fn finish(self) -> u64 {
        self.0
    }
}

impl Default for Fnv64 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenario_names_round_trip() {
        for s in Scenario::ALL {
            assert_eq!(s.name().parse::<Scenario>(), Ok(s));
            assert!(!s.description().is_empty());
        }
        assert_eq!(
            "Crowd-Gather".parse::<Scenario>(),
            Ok(Scenario::CrowdGather)
        );
        assert!(matches!(
            "swim".parse::<Scenario>(),
            Err(ScenarioError::Unknown(_))
        ));
    }

    #[test]
    fn fnv_known_answer() {
        // FNV-1a 64 of "a" is 0xaf63dc4c8601ec8c (published test vector).
        let mut h = Fnv64::new();
        h.write(b"a");
        assert_eq!(h.finish(), 0xAF63_DC4C_8601_EC8C);
    }

    #[test]
    fn too_many_agents_is_an_error() {
        let map = Arc::new(MockMap::builtin().unwrap());
        assert_eq!(
            MockWorld::new(map, Scenario::Walk, MAX_AGENTS + 1, 1).err(),
            Some(ScenarioError::TooManyAgents(MAX_AGENTS + 1))
        );
    }

    #[test]
    fn missing_inputs_are_errors() {
        let mut map = MockMap::builtin().unwrap();
        map.venues.clear();
        map.corridors.clear();
        let map = Arc::new(map);
        assert_eq!(
            MockWorld::new(map.clone(), Scenario::CrowdGather, 1, 1).err(),
            Some(ScenarioError::NoVenue)
        );
        assert_eq!(
            MockWorld::new(map, Scenario::Fly, 1, 1).err(),
            Some(ScenarioError::NoRoutes("air"))
        );
    }
}
