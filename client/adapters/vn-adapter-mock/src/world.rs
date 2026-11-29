// SPDX-License-Identifier: MIT OR Apache-2.0
//! The synthetic, deterministic world behind the mock adapter.
//!
//! Everything here is `[INVENTED]` mock behaviour, not a game fact (D1): entities are points with a transform, the
//! local player follows a scripted scenario, locally simulated entities integrate their velocity, network-driven
//! (`REMOTE`) entities move only when the core sets them. There is no wall clock and no global state: the same seed,
//! config and call sequence give bit-identical results (`VN_CAP_DETERMINISTIC`, ADR-0005 §8).
//!
//! With `world=<scenario>` the local player follows agent 0 of a seeded [`vn_mockworld::MockWorld`] over the
//! built-in synthetic map (`data/mockworld`, contracts R5/G7), the same world `vn-bot` and the server tests use. The
//! adapter integrates the agent's velocity rather than copying its position, so a server correction applied by the
//! core persists (as it would in a game). Entities spawned through the ABI stay adapter-local points.

use crate::config::{MAX_COORD, MockConfig};

/// A position or vector (m, m/s); mirrors `vn_vec3`.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Vec3 {
    /// East.
    pub x: f32,
    /// North.
    pub y: f32,
    /// Up.
    pub z: f32,
}

impl Vec3 {
    /// The origin.
    pub const ZERO: Vec3 = Vec3 {
        x: 0.0,
        y: 0.0,
        z: 0.0,
    };
    fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite()
    }
}

/// A rotation quaternion; mirrors `vn_quat`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Quat {
    /// x.
    pub x: f32,
    /// y.
    pub y: f32,
    /// z.
    pub z: f32,
    /// w.
    pub w: f32,
}

impl Quat {
    /// No rotation.
    pub const IDENTITY: Quat = Quat {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 1.0,
    };
    /// Rotation about +z by `yaw` radians.
    pub fn from_yaw(yaw: f32) -> Quat {
        let h = yaw * 0.5;
        Quat {
            x: 0.0,
            y: 0.0,
            z: h.sin(),
            w: h.cos(),
        }
    }
    fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite() && self.w.is_finite()
    }
}

impl Default for Quat {
    fn default() -> Self {
        Self::IDENTITY
    }
}

/// Position, rotation, velocity; mirrors `vn_transform`.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Transform {
    /// Position (m).
    pub position: Vec3,
    /// Rotation.
    pub rotation: Quat,
    /// Velocity (m/s).
    pub velocity: Vec3,
}

impl Transform {
    /// All components finite and the position inside the synthetic map.
    pub fn is_valid(&self) -> bool {
        self.position.is_finite()
            && self.rotation.is_finite()
            && self.velocity.is_finite()
            && self.position.x.abs() <= MAX_COORD
            && self.position.y.abs() <= MAX_COORD
            && self.position.z.abs() <= MAX_COORD
    }
}

/// Entity kinds (values of `VN_ENTITY_KIND_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A character.
    Ped,
    /// A vehicle.
    Vehicle,
    /// A prop.
    Object,
}

impl Kind {
    /// From the ABI value.
    pub fn from_abi(v: u32) -> Option<Kind> {
        match v {
            1 => Some(Kind::Ped),
            2 => Some(Kind::Vehicle),
            3 => Some(Kind::Object),
            _ => None,
        }
    }
    /// To the ABI value.
    pub fn to_abi(self) -> u32 {
        match self {
            Kind::Ped => 1,
            Kind::Vehicle => 2,
            Kind::Object => 3,
        }
    }
}

/// Largest acceleration of the scripted or driven local player (m/s²) [INVENTED; the bot harness uses the same].
pub const LOCAL_ACCEL: f32 = 15.0;

/// How the local player moves each step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    /// Stands still.
    Idle,
    /// Walks along +x at `speed`.
    Line,
    /// Circles at `speed` with `radius`, counter-clockwise.
    Circle,
    /// Seeded random walk: a new heading every `wander_period`.
    Wander,
}

impl Scenario {
    /// From its config name.
    pub fn parse(s: &str) -> Option<Scenario> {
        match s {
            "idle" => Some(Scenario::Idle),
            "line" => Some(Scenario::Line),
            "circle" => Some(Scenario::Circle),
            "wander" => Some(Scenario::Wander),
            _ => None,
        }
    }
}

/// Mock model ids: any non-zero u64 is a valid synthetic model except this reserved one, which is "unknown" so the
/// `VN_E_NOT_FOUND` path is testable [INVENTED].
pub const UNKNOWN_MODEL: u64 = u64::MAX;

/// One entity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Entity {
    /// Kind.
    pub kind: Kind,
    /// Opaque model id.
    pub model: u64,
    /// Current transform.
    pub transform: Transform,
    /// Network-driven (`VN_SPAWN_FLAG_REMOTE`): no local integration.
    pub remote: bool,
    /// The local player's ped.
    pub local_player: bool,
}

#[derive(Debug, Clone)]
struct Slot {
    generation: u32,
    entity: Option<Entity>,
}

/// Errors of world operations (mapped to `vn_status` by the FFI layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorldError {
    /// Bad argument (non-finite, out of map, zero model).
    Invalid,
    /// Unknown or stale handle, unknown model.
    NotFound,
    /// Entity cap reached.
    Limit,
    /// Operation not allowed in this state (despawning the local player).
    State,
}

/// SplitMix64: tiny, seedable, deterministic.
#[derive(Debug, Clone)]
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in [0, 1).
    fn next_f32(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u64 << 24) as f32)
    }
}

/// Per-frame result of [`MockWorld::advance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameInfo {
    /// Frame index (0 for the first frame).
    pub frame_index: u64,
    /// World time after this step (µs).
    pub time_us: u64,
    /// Step length (µs).
    pub dt_us: u32,
}

/// The vn-mockworld scenario driving the local player.
#[derive(Debug, Clone)]
struct Driver {
    world: vn_mockworld::MockWorld,
    acc_us: u64,
}

/// vn-mockworld tick length (µs).
const DRIVER_TICK_US: u64 = 1_000_000 / vn_mockworld::TICKS_PER_SECOND;
/// Most vn-mockworld ticks simulated per adapter step (bounds work for huge `dt`) [INVENTED].
const MAX_DRIVER_TICKS_PER_STEP: u32 = 3_000;

/// Building the world failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldBuildError(pub String);

impl core::fmt::Display for WorldBuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The world.
#[derive(Debug, Clone)]
pub struct MockWorld {
    cfg: MockConfig,
    driver: Option<Driver>,
    rng: Rng,
    frame_index: u64,
    time_us: u64,
    slots: Vec<Slot>,
    free: Vec<u32>,
    live: u32,
    local_player: u64,
    wander_heading: f32,
    wander_next_us: u64,
}

const MAX_GENERATION: u32 = u32::MAX;

impl MockWorld {
    /// A world with the local player at `cfg.spawn`, or, with `cfg.world`, at vn-mockworld agent 0's start.
    pub fn new(seed: u64, cfg: MockConfig) -> Result<MockWorld, WorldBuildError> {
        let mut driver = None;
        let mut spawn_pos = cfg.spawn;
        if let Some(sc) = cfg.world {
            let map = vn_mockworld::MockMap::builtin()
                .map_err(|e| WorldBuildError(format!("vn-mockworld map: {e}")))?;
            let world = vn_mockworld::MockWorld::new(
                std::sync::Arc::new(map),
                sc,
                cfg.world_agents as usize,
                seed,
            )
            .map_err(|e| WorldBuildError(format!("vn-mockworld scenario: {e}")))?;
            let start = world
                .agents()
                .first()
                .map(|a| a.pose().pos)
                .ok_or_else(|| WorldBuildError("vn-mockworld built no agent".into()))?;
            spawn_pos = Vec3 {
                x: start.x as f32,
                y: start.y as f32,
                z: start.z as f32,
            };
            driver = Some(Driver { world, acc_us: 0 });
        }
        let mut w = MockWorld {
            driver,
            rng: Rng(seed),
            frame_index: 0,
            time_us: 0,
            slots: Vec::new(),
            free: Vec::new(),
            live: 0,
            local_player: 0,
            wander_heading: 0.0,
            wander_next_us: 0,
            cfg,
        };
        let spawn = Transform {
            position: spawn_pos,
            ..Transform::default()
        };
        if !spawn.is_valid() {
            return Err(WorldBuildError("spawn outside the mock map bounds".into()));
        }
        // The cap is ≥ 1 (config), so the first insert always succeeds; 0 stays "none" otherwise.
        w.local_player = w
            .insert(Entity {
                kind: Kind::Ped,
                model: 1,
                transform: spawn,
                remote: false,
                local_player: true,
            })
            .unwrap_or(0);
        Ok(w)
    }

    /// The configuration in force.
    pub fn config(&self) -> &MockConfig {
        &self.cfg
    }

    /// Handle of the local player's ped.
    pub fn local_player(&self) -> u64 {
        self.local_player
    }

    /// Live entities (including the local player).
    pub fn live(&self) -> u32 {
        self.live
    }

    /// Frames advanced so far.
    pub fn frame_index(&self) -> u64 {
        self.frame_index
    }

    fn encode(slot: u32, generation: u32) -> u64 {
        (u64::from(generation) << 32) | u64::from(slot).wrapping_add(1)
    }

    fn decode(handle: u64) -> Option<(usize, u32)> {
        let low = (handle & 0xFFFF_FFFF) as u32;
        let generation = (handle >> 32) as u32;
        let slot = low.checked_sub(1)?;
        Some((slot as usize, generation))
    }

    fn insert(&mut self, e: Entity) -> Result<u64, WorldError> {
        if self.live >= self.cfg.max_entities {
            return Err(WorldError::Limit);
        }
        let slot = match self.free.pop() {
            Some(s) => s,
            None => {
                let s = u32::try_from(self.slots.len()).map_err(|_| WorldError::Limit)?;
                self.slots.push(Slot {
                    generation: 1,
                    entity: None,
                });
                s
            }
        };
        let generation = {
            let s = self.slots.get_mut(slot as usize).ok_or(WorldError::Limit)?;
            s.entity = Some(e);
            s.generation
        };
        self.live = self.live.saturating_add(1);
        Ok(Self::encode(slot, generation))
    }

    fn slot_of(&self, handle: u64) -> Option<usize> {
        let (slot, generation) = Self::decode(handle)?;
        let s = self.slots.get(slot)?;
        (s.generation == generation && s.entity.is_some()).then_some(slot)
    }

    /// Look up an entity.
    pub fn get(&self, handle: u64) -> Result<&Entity, WorldError> {
        let slot = self.slot_of(handle).ok_or(WorldError::NotFound)?;
        self.slots
            .get(slot)
            .and_then(|s| s.entity.as_ref())
            .ok_or(WorldError::NotFound)
    }

    fn get_mut(&mut self, handle: u64) -> Result<&mut Entity, WorldError> {
        let slot = self.slot_of(handle).ok_or(WorldError::NotFound)?;
        self.slots
            .get_mut(slot)
            .and_then(|s| s.entity.as_mut())
            .ok_or(WorldError::NotFound)
    }

    /// Spawn an entity.
    pub fn spawn(
        &mut self,
        kind: Kind,
        model: u64,
        t: Transform,
        remote: bool,
    ) -> Result<u64, WorldError> {
        if model == 0 || !t.is_valid() {
            return Err(WorldError::Invalid);
        }
        if model == UNKNOWN_MODEL {
            return Err(WorldError::NotFound);
        }
        self.insert(Entity {
            kind,
            model,
            transform: t,
            remote,
            local_player: false,
        })
    }

    /// Despawn an entity. The handle becomes stale forever (generations only grow; a slot whose generation would
    /// wrap is retired, so handles are never reused, ADR-0005 §3).
    pub fn despawn(&mut self, handle: u64) -> Result<(), WorldError> {
        if handle == self.local_player {
            return Err(WorldError::State);
        }
        let slot = self.slot_of(handle).ok_or(WorldError::NotFound)?;
        let s = self.slots.get_mut(slot).ok_or(WorldError::NotFound)?;
        s.entity = None;
        if s.generation < MAX_GENERATION {
            s.generation = s.generation.saturating_add(1);
            // `slot` came from `slot_of`, so it fits u32 (slots are allocated with `u32::try_from`).
            if let Ok(idx) = u32::try_from(slot) {
                self.free.push(idx);
            }
        }
        self.live = self.live.saturating_sub(1);
        Ok(())
    }

    /// Read a transform.
    pub fn transform(&self, handle: u64) -> Result<Transform, WorldError> {
        Ok(self.get(handle)?.transform)
    }

    /// Place an entity. Placing the local player (the server's placement of the client's avatar) re-anchors its
    /// scripted path there, as a game's local controller continues from wherever the server put the player.
    pub fn set_transform(&mut self, handle: u64, t: Transform) -> Result<(), WorldError> {
        if !t.is_valid() {
            return Err(WorldError::Invalid);
        }
        self.get_mut(handle)?.transform = t;
        if handle == self.local_player {
            self.cfg.spawn = t.position;
        }
        Ok(())
    }

    fn driver_velocity(&mut self, dt_us: u32) -> Option<Vec3> {
        let d = self.driver.as_mut()?;
        d.acc_us = d.acc_us.saturating_add(u64::from(dt_us));
        let mut ticks = 0;
        while d.acc_us >= DRIVER_TICK_US && ticks < MAX_DRIVER_TICKS_PER_STEP {
            d.world.step();
            d.acc_us = d.acc_us.saturating_sub(DRIVER_TICK_US);
            ticks += 1;
        }
        if ticks == MAX_DRIVER_TICKS_PER_STEP {
            d.acc_us = 0; // drop the backlog of a huge step instead of looping on it
        }
        let v = d.world.agents().first()?.pose().vel;
        Some(Vec3 {
            x: v.x as f32,
            y: v.y as f32,
            z: v.z as f32,
        })
    }

    fn scripted_velocity(&mut self, pos: Vec3) -> Vec3 {
        let s = self.cfg.speed;
        match self.cfg.scenario {
            Scenario::Idle => Vec3::ZERO,
            Scenario::Line => Vec3 {
                x: s,
                y: 0.0,
                z: 0.0,
            },
            Scenario::Circle => {
                // Tangent of the circle through `spawn` about centre spawn + (0, r): counter-clockwise.
                let r = self.cfg.radius;
                let cx = self.cfg.spawn.x;
                let cy = self.cfg.spawn.y + r;
                let dx = pos.x - cx;
                let dy = pos.y - cy;
                let len = (dx * dx + dy * dy).sqrt();
                if len < 1e-3 {
                    return Vec3 {
                        x: s,
                        y: 0.0,
                        z: 0.0,
                    };
                }
                // Tangent (dy, -dx) is clockwise; (-dy, dx) counter-clockwise. Pull gently toward the radius.
                let pull = (r - len) / r;
                Vec3 {
                    x: s * (-dy / len + pull * dx / len),
                    y: s * (dx / len + pull * dy / len),
                    z: 0.0,
                }
            }
            Scenario::Wander => {
                if self.time_us >= self.wander_next_us {
                    self.wander_heading = self.rng.next_f32() * core::f32::consts::TAU;
                    let period_us = (self.cfg.wander_period_s * 1.0e6) as u64;
                    self.wander_next_us = self.time_us.saturating_add(period_us.max(1));
                }
                Vec3 {
                    x: s * self.wander_heading.cos(),
                    y: s * self.wander_heading.sin(),
                    z: 0.0,
                }
            }
        }
    }

    /// Advance by `dt_us`: script the local player, integrate locally simulated entities. Returns the info of the
    /// frame that the safe-point callback sees.
    pub fn advance(&mut self, dt_us: u32) -> FrameInfo {
        let dt = dt_us as f32 * 1.0e-6;
        let info = FrameInfo {
            frame_index: self.frame_index,
            time_us: self.time_us.saturating_add(u64::from(dt_us)),
            dt_us,
        };
        let lp = self.local_player;
        let driven = self.driver_velocity(dt_us);
        if let Ok(pos) = self.transform(lp).map(|t| t.position) {
            let v = match driven {
                Some(v) => v,
                None => self.scripted_velocity(pos),
            };
            if let Ok(e) = self.get_mut(lp) {
                // A game controller accelerates (≤ LOCAL_ACCEL); a jump from rest to cruise speed between two
                // owner updates is what the server's movement check (V8) rightly rejects.
                let prev = e.transform.velocity;
                let max = LOCAL_ACCEL * dt;
                let dv = Vec3 {
                    x: v.x - prev.x,
                    y: v.y - prev.y,
                    z: v.z - prev.z,
                };
                let len = (dv.x * dv.x + dv.y * dv.y + dv.z * dv.z).sqrt();
                let k = if len > max && len > 0.0 {
                    max / len
                } else {
                    1.0
                };
                let v = Vec3 {
                    x: prev.x + dv.x * k,
                    y: prev.y + dv.y * k,
                    z: prev.z + dv.z * k,
                };
                e.transform.velocity = v;
                if v.x != 0.0 || v.y != 0.0 {
                    e.transform.rotation = Quat::from_yaw(v.y.atan2(v.x));
                }
            }
        }
        for s in &mut self.slots {
            if let Some(e) = s.entity.as_mut()
                && !e.remote
            {
                let p = &mut e.transform.position;
                let v = e.transform.velocity;
                p.x = (p.x + v.x * dt).clamp(-MAX_COORD, MAX_COORD);
                p.y = (p.y + v.y * dt).clamp(-MAX_COORD, MAX_COORD);
                p.z = (p.z + v.z * dt).clamp(-MAX_COORD, MAX_COORD);
            }
        }
        self.time_us = info.time_us;
        self.frame_index = self.frame_index.saturating_add(1);
        info
    }

    /// FNV-1a digest of the whole world state (determinism checks).
    pub fn digest(&self) -> u64 {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        let mut eat = |bytes: &[u8]| {
            for b in bytes {
                h ^= u64::from(*b);
                h = h.wrapping_mul(0x0100_0000_01B3);
            }
        };
        eat(&self.frame_index.to_le_bytes());
        eat(&self.time_us.to_le_bytes());
        for (i, s) in self.slots.iter().enumerate() {
            if let Some(e) = &s.entity {
                eat(&(i as u64).to_le_bytes());
                eat(&s.generation.to_le_bytes());
                eat(&e.kind.to_abi().to_le_bytes());
                eat(&e.model.to_le_bytes());
                let t = e.transform;
                for f in [
                    t.position.x,
                    t.position.y,
                    t.position.z,
                    t.rotation.x,
                    t.rotation.y,
                    t.rotation.z,
                    t.rotation.w,
                    t.velocity.x,
                    t.velocity.y,
                    t.velocity.z,
                ] {
                    eat(&f.to_bits().to_le_bytes());
                }
            }
        }
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn new_world(seed: u64, cfg: MockConfig) -> MockWorld {
        MockWorld::new(seed, cfg).unwrap()
    }

    fn cfg(scenario: Scenario) -> MockConfig {
        MockConfig {
            scenario,
            ..MockConfig::default()
        }
    }

    #[test]
    fn handles_are_never_reused() {
        let mut w = new_world(1, MockConfig::default());
        let t = Transform::default();
        let a = w.spawn(Kind::Ped, 5, t, true).unwrap();
        w.despawn(a).unwrap();
        let b = w.spawn(Kind::Ped, 5, t, true).unwrap();
        assert_ne!(a, b);
        assert_eq!(w.get(a), Err(WorldError::NotFound));
        assert!(w.get(b).is_ok());
        assert_eq!(w.despawn(w.local_player()), Err(WorldError::State));
        assert_eq!(w.despawn(0), Err(WorldError::NotFound));
        assert_eq!(
            w.spawn(Kind::Ped, UNKNOWN_MODEL, t, true),
            Err(WorldError::NotFound)
        );
        assert_eq!(w.spawn(Kind::Ped, 0, t, true), Err(WorldError::Invalid));
    }

    #[test]
    fn cap_is_enforced() {
        let mut w = new_world(
            1,
            MockConfig {
                max_entities: 2,
                ..MockConfig::default()
            },
        );
        let t = Transform::default();
        assert!(w.spawn(Kind::Object, 2, t, false).is_ok());
        assert_eq!(w.spawn(Kind::Object, 2, t, false), Err(WorldError::Limit));
    }

    #[test]
    fn scenarios_move_the_player() {
        for sc in [Scenario::Line, Scenario::Circle, Scenario::Wander] {
            let mut w = new_world(7, cfg(sc));
            for _ in 0..60 {
                w.advance(16_667);
            }
            let p = w.transform(w.local_player()).unwrap().position;
            assert!(p.x != 0.0 || p.y != 0.0, "{sc:?} did not move");
        }
        let mut w = new_world(7, cfg(Scenario::Idle));
        w.advance(16_667);
        assert_eq!(w.transform(w.local_player()).unwrap().position, Vec3::ZERO);
    }

    #[test]
    fn circle_stays_near_radius() {
        let mut w = new_world(7, cfg(Scenario::Circle));
        for _ in 0..3_000 {
            w.advance(16_667);
        }
        let p = w.transform(w.local_player()).unwrap().position;
        let d = (p.x * p.x + (p.y - 20.0) * (p.y - 20.0)).sqrt();
        assert!((d - 20.0).abs() < 1.0, "distance from centre {d}");
    }

    #[test]
    fn remote_entities_do_not_integrate() {
        let mut w = new_world(1, MockConfig::default());
        let t = Transform {
            velocity: Vec3 {
                x: 10.0,
                y: 0.0,
                z: 0.0,
            },
            ..Transform::default()
        };
        let r = w.spawn(Kind::Vehicle, 9, t, true).unwrap();
        let l = w.spawn(Kind::Vehicle, 9, t, false).unwrap();
        w.advance(1_000_000);
        assert_eq!(w.transform(r).unwrap().position.x, 0.0);
        assert_eq!(w.transform(l).unwrap().position.x, 10.0);
    }

    #[test]
    fn mockworld_walk_drives_the_local_player_deterministically() {
        let run = || {
            let c = MockConfig {
                world: Some(vn_mockworld::Scenario::Walk),
                ..MockConfig::default()
            };
            let mut w = new_world(11, c);
            let start = w.transform(w.local_player()).unwrap().position;
            for _ in 0..600 {
                w.advance(16_667);
            }
            let end = w.transform(w.local_player()).unwrap().position;
            (start, end, w.digest())
        };
        let (start, end, d1) = run();
        let moved = ((end.x - start.x).powi(2) + (end.y - start.y).powi(2)).sqrt();
        assert!(moved > 1.0, "walk scenario moved the player {moved} m");
        assert_ne!(
            start,
            Vec3::ZERO,
            "spawned at a vn-mockworld ped spawn, not the origin"
        );
        assert_eq!(run().2, d1, "deterministic");
    }

    #[test]
    fn mockworld_correction_persists() {
        let c = MockConfig {
            world: Some(vn_mockworld::Scenario::Walk),
            ..MockConfig::default()
        };
        let mut w = new_world(3, c);
        w.advance(16_667);
        let lp = w.local_player();
        let mut t = w.transform(lp).unwrap();
        t.position.x += 50.0; // the core places the player (e.g. server spawn or snap)
        w.set_transform(lp, t).unwrap();
        w.advance(16_667);
        let after = w.transform(lp).unwrap().position;
        assert!(
            (after.x - t.position.x).abs() < 1.0,
            "velocity integration keeps the placement"
        );
    }

    proptest! {
        #[test]
        fn deterministic(seed in any::<u64>(), steps in proptest::collection::vec(0u32..100_000, 1..64)) {
            let run = || {
                let mut w = new_world(seed, cfg(Scenario::Wander));
                let _ = w.spawn(Kind::Ped, 3, Transform::default(), false);
                for dt in &steps { w.advance(*dt); }
                w.digest()
            };
            prop_assert_eq!(run(), run());
        }

        #[test]
        fn stale_or_random_handles_never_panic(h in any::<u64>()) {
            let mut w = new_world(0, MockConfig::default());
            let _ = w.get(h);
            let _ = w.set_transform(h, Transform::default());
            let _ = w.despawn(h);
        }
    }
}
