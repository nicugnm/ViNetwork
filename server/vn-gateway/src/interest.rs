// SPDX-License-Identifier: MIT OR Apache-2.0
//! Per-client interest selection (ADR-0003 rev 4 §D9; contracts L2 K, L10, V1).
//!
//! - **Shape:** circle R = 400 m (horizontal) plus a forward capsule along v_d (v_d × 3 s, ≤600 m, width 60 m)
//!   after 1 s of consistent v_d. Enter at R, leave at R + 25 m, dwell ≥ 2 s.
//! - **Candidates:** the client's Space only (base Space at M1; attached layers, portals and L12 projections are
//!   TODO(M4) per ADR-0003 §D5/§D6); never other layers, copies or Instances. Hidden entities never.
//! - **Tiers:** T0 ≤50 m or interacting, T1 50-150 m, T2 150-400 m and the capsule, T3 proxies (aircraft above
//!   150 m AGL, flagged landmarks) up to 2 km `[INVENTED]`.
//! - **K = min(128, class K)**: at most K entities are visible; when more are eligible the nearest win, with the
//!   collision envelope (within 30 m or time-to-contact ≤ 2 s) and the 2 s dwell first, and a 10 % distance
//!   hysteresis for entities already visible `[INVENTED]`.
//! - **Spawn budget** min(60, 20 + 0.6 × v_d) per second for new entries; the envelope always spawns.
//!
//! The view also owns the client's slot table (`slot 9b, gen 3b`, contracts §2.5): a freed slot's generation
//! advances, and slots are reused oldest-freed first.

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use vn_types::{ClientSlot, EntityId, SpaceId, Vec3};

use crate::bucket::{Rate, TokenBucket};
use crate::idhash::{EntityMap, EntitySet};
use crate::mirror::EntityFlags;
use crate::priority::{Accumulator, PriorityInputs, Tier};

/// Interest tunables (`[INVENTED]` defaults from ADR-0003 §D9).
#[derive(Debug, Clone, Copy)]
pub struct InterestConfig {
    /// Entry radius R.
    pub radius: f32,
    /// Leave at R + this.
    pub leave_margin: f32,
    /// Maximum visible entities (k_ref 128).
    pub k_max: usize,
    /// T0 radius.
    pub t0_radius: f32,
    /// T1 radius.
    pub t1_radius: f32,
    /// Collision-envelope radius.
    pub must_radius: f32,
    /// Collision-envelope time-to-contact.
    pub must_ttc: f32,
    /// "Approaching" for the accumulator.
    pub approach_ttc: f32,
    /// Minimum time in view.
    pub dwell: Duration,
    /// Capsule length = v_d × this, capped by `capsule_max`.
    pub capsule_secs: f32,
    /// Capsule cap.
    pub capsule_max: f32,
    /// Capsule half width.
    pub capsule_half_width: f32,
    /// Spawn budget base (per second).
    pub spawn_base: f32,
    /// Spawn budget per m/s.
    pub spawn_per_speed: f32,
    /// Spawn budget cap.
    pub spawn_max: f32,
    /// Proxy radius.
    pub proxy_radius: f32,
    /// Maximum proxies.
    pub proxy_max: usize,
    /// Distance factor for already-visible entities (hysteresis).
    pub keep_factor: f32,
}

impl Default for InterestConfig {
    fn default() -> Self {
        Self {
            radius: 400.0,
            leave_margin: 25.0,
            k_max: 128,
            t0_radius: 50.0,
            t1_radius: 150.0,
            must_radius: 30.0,
            must_ttc: 2.0,
            approach_ttc: 3.0,
            dwell: Duration::from_secs(2),
            capsule_secs: 3.0,
            capsule_max: 600.0,
            capsule_half_width: 30.0,
            spawn_base: 20.0,
            spawn_per_speed: 0.6,
            spawn_max: 60.0,
            proxy_radius: 2000.0,
            proxy_max: 64,
            keep_factor: 0.9,
        }
    }
}

/// The viewer.
#[derive(Debug, Clone)]
pub struct Viewer {
    /// The viewer's own entity (always visible to itself, in its own slot).
    pub entity: Option<EntityId>,
    /// The viewer's Space.
    pub space: SpaceId,
    /// Position.
    pub position: Vec3,
    /// Server-derived velocity.
    pub velocity: Vec3,
    /// Camera forward (unit, horizontal), from INPUT (≤5 Hz).
    pub forward: Option<Vec3>,
    /// The forward capsule is active (1 s of consistent v_d).
    pub capsule: bool,
    /// The adapter class's K (L2: reported K only clamped to its class).
    pub k_class: usize,
    /// Entities interacting with the viewer (validated aim, damage in 5 s, same vehicle or party, voice ≤30 m).
    pub interacting: HashSet<EntityId>,
}

/// One candidate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Candidate {
    /// Entity.
    pub entity: EntityId,
    /// Space (must equal the viewer's).
    pub space: SpaceId,
    /// Position.
    pub position: Vec3,
    /// Server-derived velocity.
    pub velocity: Vec3,
    /// Flags.
    pub flags: EntityFlags,
}

/// One visible entity in a client's view.
#[derive(Debug, Clone, Copy)]
pub struct Visible {
    /// Entity.
    pub entity: EntityId,
    /// Its slot in this client's view.
    pub slot: ClientSlot,
    /// Current tier.
    pub tier: Tier,
    /// When it entered.
    pub since: Instant,
    /// Priority accumulator.
    pub acc: Accumulator,
    /// Inside the collision envelope.
    pub must: bool,
    /// Accumulator inputs from the last selection.
    pub inputs: PriorityInputs,
    /// Horizontal distance at the last selection.
    pub distance: f32,
}

/// Changes produced by one selection.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InterestDiff {
    /// Entered (spawn on CONTROL).
    pub spawns: Vec<(EntityId, ClientSlot)>,
    /// Left (despawn on CONTROL).
    pub despawns: Vec<(EntityId, ClientSlot)>,
    /// New entries deferred by the spawn budget.
    pub deferred: usize,
}

/// The slot table: 512 slots, 3-bit generations, oldest-freed reuse.
#[derive(Debug, Clone)]
pub struct SlotAllocator {
    gens: Vec<u8>,
    free: VecDeque<u16>,
}

impl Default for SlotAllocator {
    fn default() -> Self {
        Self {
            gens: vec![0; usize::from(ClientSlot::SLOTS)],
            free: (0..ClientSlot::SLOTS).collect(),
        }
    }
}

impl SlotAllocator {
    /// Takes a slot.
    pub fn alloc(&mut self) -> Option<ClientSlot> {
        let s = self.free.pop_front()?;
        let g = self.gens.get(usize::from(s)).copied().unwrap_or(0);
        ClientSlot::new(s, g).ok()
    }

    /// Returns a slot; its generation advances.
    pub fn free(&mut self, slot: ClientSlot) {
        if let Some(g) = self.gens.get_mut(usize::from(slot.slot())) {
            *g = slot.next_generation().generation();
            self.free.push_back(slot.slot());
        }
    }

    /// Free slots.
    pub fn available(&self) -> usize {
        self.free.len()
    }
}

#[derive(Debug, Clone, Copy)]
struct Scored {
    cand: Candidate,
    /// 0 envelope, 1 dwell-protected, 2 interacting, 3 other (lower wins).
    class: u8,
    /// Distance, discounted for entities already visible.
    key: f32,
    tier: Tier,
    must: bool,
    distance: f32,
    inputs: PriorityInputs,
    proxy: bool,
}

/// A client's view.
#[derive(Debug, Clone)]
pub struct ClientView {
    visible: EntityMap<Visible>,
    by_slot: Vec<Option<EntityId>>,
    slots: SlotAllocator,
    spawn_bucket: Option<TokenBucket>,
}

fn time_to_contact(rel_p: Vec3, rel_v: Vec3) -> Option<f32> {
    let d2 = rel_p.x * rel_p.x + rel_p.y * rel_p.y;
    if d2 <= f32::EPSILON {
        return Some(0.0);
    }
    let d = d2.sqrt();
    // Closing speed along the line of sight (positive = approaching).
    let closing = -(rel_p.x * rel_v.x + rel_p.y * rel_v.y) / d;
    (closing > 0.01).then(|| d / closing)
}

impl Default for ClientView {
    fn default() -> Self {
        Self {
            visible: EntityMap::default(),
            by_slot: vec![None; usize::from(ClientSlot::SLOTS)],
            slots: SlotAllocator::default(),
            spawn_bucket: None,
        }
    }
}

impl ClientView {
    /// An empty view.
    pub fn new() -> Self {
        Self::default()
    }

    /// Visible entities.
    pub fn len(&self) -> usize {
        self.visible.len()
    }

    /// True if nothing is visible.
    pub fn is_empty(&self) -> bool {
        self.visible.is_empty()
    }

    /// The entity in `slot` (current generation only).
    pub fn entity_at(&self, slot: ClientSlot) -> Option<EntityId> {
        let e = self
            .by_slot
            .get(usize::from(slot.slot()))
            .copied()
            .flatten()?;
        self.visible
            .get(&e)
            .filter(|v| v.slot == slot)
            .map(|v| v.entity)
    }

    /// The slot of `entity`.
    pub fn slot_of(&self, entity: EntityId) -> Option<ClientSlot> {
        self.visible.get(&entity).map(|v| v.slot)
    }

    /// Visible entries.
    pub fn visible(&self) -> impl Iterator<Item = &Visible> + '_ {
        self.visible.values()
    }

    /// Visible entries, mutable (frame building).
    pub fn visible_mut(&mut self) -> impl Iterator<Item = &mut Visible> + '_ {
        self.visible.values_mut()
    }

    /// Removes everything (Space change: L10 shows it as despawn/spawn).
    pub fn clear(&mut self) -> Vec<(EntityId, ClientSlot)> {
        let out: Vec<_> = self.visible.values().map(|v| (v.entity, v.slot)).collect();
        for (_, s) in &out {
            self.slots.free(*s);
        }
        self.visible.clear();
        self.by_slot.fill(None);
        out
    }

    fn score(
        viewer: &Viewer,
        c: &Candidate,
        visible: Option<&Visible>,
        cfg: &InterestConfig,
        now: Instant,
    ) -> Option<Scored> {
        if c.space != viewer.space || c.flags.hidden {
            return None;
        }
        let is_self = viewer.entity == Some(c.entity);
        let rel = Vec3::new(
            c.position.x - viewer.position.x,
            c.position.y - viewer.position.y,
            0.0,
        );
        let distance = (rel.x * rel.x + rel.y * rel.y).sqrt();
        let limit = if visible.is_some() {
            cfg.radius + cfg.leave_margin
        } else {
            cfg.radius
        };
        let speed =
            (viewer.velocity.x * viewer.velocity.x + viewer.velocity.y * viewer.velocity.y).sqrt();
        let in_capsule = viewer.capsule && speed > 0.5 && {
            let dir = Vec3::new(viewer.velocity.x / speed, viewer.velocity.y / speed, 0.0);
            let along = rel.x * dir.x + rel.y * dir.y;
            let across = (rel.x * dir.y - rel.y * dir.x).abs();
            let len = (speed * cfg.capsule_secs).min(cfg.capsule_max);
            along >= 0.0 && along <= len && across <= cfg.capsule_half_width
        };
        let proxy = c.flags.proxy && !is_self;
        if distance > limit && !in_capsule && !(proxy && distance <= cfg.proxy_radius) {
            return None;
        }
        let rel_v = Vec3::new(
            c.velocity.x - viewer.velocity.x,
            c.velocity.y - viewer.velocity.y,
            0.0,
        );
        let ttc = time_to_contact(rel, rel_v);
        let must = is_self || distance <= cfg.must_radius || ttc.is_some_and(|t| t <= cfg.must_ttc);
        let interacting = viewer.interacting.contains(&c.entity);
        let far_proxy = proxy && distance > limit && !in_capsule;
        let tier = if far_proxy {
            Tier::T3
        } else if is_self || distance <= cfg.t0_radius || interacting {
            Tier::T0
        } else if distance <= cfg.t1_radius {
            Tier::T1
        } else {
            Tier::T2
        };
        let in_frustum = viewer
            .forward
            .is_some_and(|f| distance > 0.0 && (rel.x * f.x + rel.y * f.y) >= 0.5 * distance);
        let c_speed = (c.velocity.x * c.velocity.x
            + c.velocity.y * c.velocity.y
            + c.velocity.z * c.velocity.z)
            .sqrt();
        let inputs = PriorityInputs {
            tier,
            in_frustum,
            interacting,
            speed: c_speed,
            approaching: ttc.is_some_and(|t| t < cfg.approach_ttc),
        };
        let dwell_protected =
            visible.is_some_and(|v| now.saturating_duration_since(v.since) < cfg.dwell);
        let class = if must {
            0
        } else if dwell_protected {
            1
        } else if interacting {
            2
        } else {
            3
        };
        let key = if visible.is_some() {
            distance * cfg.keep_factor
        } else {
            distance
        };
        Some(Scored {
            cand: *c,
            class,
            key,
            tier,
            must,
            distance,
            inputs,
            proxy: far_proxy,
        })
    }

    /// Runs one selection over `candidates` and applies it; returns the spawns and despawns to send.
    pub fn update(
        &mut self,
        viewer: &Viewer,
        candidates: impl Iterator<Item = Candidate>,
        cfg: &InterestConfig,
        now: Instant,
    ) -> InterestDiff {
        let k = cfg.k_max.min(viewer.k_class).max(1);
        let mut near: Vec<Scored> = Vec::new();
        let mut proxies: Vec<Scored> = Vec::new();
        for c in candidates {
            if let Some(s) = Self::score(viewer, &c, self.visible.get(&c.entity), cfg, now) {
                if s.proxy {
                    proxies.push(s);
                } else {
                    near.push(s);
                }
            }
        }
        let by_score = |a: &Scored, b: &Scored| {
            a.class
                .cmp(&b.class)
                .then(a.key.total_cmp(&b.key))
                .then(a.cand.entity.cmp(&b.cand.entity))
        };
        // Everything scored this round for entities already visible (refresh and displacement use it).
        let visible_scored: EntityMap<Scored> = near
            .iter()
            .chain(proxies.iter())
            .filter(|s| self.visible.contains_key(&s.cand.entity))
            .map(|s| (s.cand.entity, *s))
            .collect();
        if near.len() > k {
            near.select_nth_unstable_by(k.saturating_sub(1), by_score);
            near.truncate(k);
        }
        if proxies.len() > cfg.proxy_max {
            proxies.select_nth_unstable_by(cfg.proxy_max.saturating_sub(1), by_score);
            proxies.truncate(cfg.proxy_max);
        }
        let selected_near: EntitySet = near.iter().map(|s| s.cand.entity).collect();
        let selected_proxy: EntitySet = proxies.iter().map(|s| s.cand.entity).collect();
        let mut diff = InterestDiff::default();
        // Spawn budget: min(60, 20 + 0.6 × v_d) per second, burst one second's worth.
        let v_d =
            (viewer.velocity.x * viewer.velocity.x + viewer.velocity.y * viewer.velocity.y).sqrt();
        let per_sec = f64::from((cfg.spawn_base + cfg.spawn_per_speed * v_d).min(cfg.spawn_max));
        let rate = Rate::new(per_sec, per_sec);
        let bucket = self
            .spawn_bucket
            .get_or_insert_with(|| TokenBucket::full(rate));
        // New entries in score order; the envelope always spawns, the rest within the budget.
        let mut new: Vec<&Scored> = near
            .iter()
            .chain(proxies.iter())
            .filter(|s| !self.visible.contains_key(&s.cand.entity))
            .collect();
        new.sort_unstable_by(|a, b| by_score(a, b));
        let mut admitted: Vec<Scored> = Vec::new();
        for s in new {
            if s.must || bucket.try_take(rate, 1.0, now) {
                admitted.push(*s);
            } else {
                diff.deferred = diff.deferred.saturating_add(1);
            }
        }
        // Evictions: out-of-range entries (not scored at all) always leave; displaced near entries (scored but
        // outranked) stay, nearest first, while deferred spawns leave room under K.
        let mut evict: Vec<EntityId> = Vec::new();
        let mut displaced: Vec<(EntityId, f32)> = Vec::new();
        for v in self.visible.values() {
            if selected_near.contains(&v.entity) || selected_proxy.contains(&v.entity) {
                continue;
            }
            match visible_scored.get(&v.entity) {
                Some(s) if !s.proxy => displaced.push((v.entity, s.distance)),
                _ => evict.push(v.entity),
            }
        }
        displaced.sort_unstable_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
        let staying_near = self
            .visible
            .keys()
            .filter(|e| selected_near.contains(e))
            .count();
        let near_admitted = admitted.iter().filter(|s| !s.proxy).count();
        let mut room = k.saturating_sub(staying_near.saturating_add(near_admitted));
        for (e, _) in displaced {
            if room > 0 {
                room = room.saturating_sub(1);
            } else {
                evict.push(e);
            }
        }
        evict.sort_unstable();
        for e in evict {
            if let Some(v) = self.visible.remove(&e) {
                if let Some(x) = self.by_slot.get_mut(usize::from(v.slot.slot())) {
                    *x = None;
                }
                self.slots.free(v.slot);
                diff.despawns.push((e, v.slot));
            }
        }
        // Refresh what stays.
        for (e, s) in &visible_scored {
            if let Some(v) = self.visible.get_mut(e) {
                v.tier = s.tier;
                v.must = s.must;
                v.inputs = s.inputs;
                v.distance = s.distance;
            }
        }
        for s in admitted {
            let Some(slot) = self.slots.alloc() else {
                diff.deferred = diff.deferred.saturating_add(1);
                continue;
            };
            if let Some(x) = self.by_slot.get_mut(usize::from(slot.slot())) {
                *x = Some(s.cand.entity);
            }
            self.visible.insert(
                s.cand.entity,
                Visible {
                    entity: s.cand.entity,
                    slot,
                    tier: s.tier,
                    since: now,
                    acc: Accumulator::default(),
                    must: s.must,
                    inputs: s.inputs,
                    distance: s.distance,
                },
            );
            diff.spawns.push((s.cand.entity, slot));
        }
        diff
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn eid(i: u64) -> EntityId {
        EntityId::new(i).unwrap()
    }

    fn viewer() -> Viewer {
        Viewer {
            entity: Some(eid(1)),
            space: SpaceId::BASE,
            position: Vec3::ZERO,
            velocity: Vec3::ZERO,
            forward: Some(Vec3::new(1.0, 0.0, 0.0)),
            capsule: false,
            k_class: 128,
            interacting: HashSet::new(),
        }
    }

    fn cand(i: u64, x: f32, y: f32) -> Candidate {
        Candidate {
            entity: eid(i),
            space: SpaceId::BASE,
            position: Vec3::new(x, y, 0.0),
            velocity: Vec3::ZERO,
            flags: EntityFlags::default(),
        }
    }

    /// 1,000 candidates on a deterministic spiral out to ~600 m (+ the viewer itself).
    fn thousand() -> Vec<Candidate> {
        let mut v = vec![cand(1, 0.0, 0.0)];
        for i in 0..1000u64 {
            let r = 5.0 + (i as f32) * 0.6;
            let a = (i as f32) * 2.399_963; // golden angle
            v.push(cand(i + 2, r * a.cos(), r * a.sin()));
        }
        v
    }

    fn unlimited_spawns() -> InterestConfig {
        InterestConfig {
            spawn_base: 1.0e6,
            spawn_max: 1.0e6,
            ..InterestConfig::default()
        }
    }

    #[test]
    fn selects_k_nearest_of_1000_candidates() {
        let cfg = unlimited_spawns();
        let t = Instant::now();
        let mut view = ClientView::new();
        let cands = thousand();
        let diff = view.update(&viewer(), cands.iter().copied(), &cfg, t);
        assert_eq!(view.len(), 128);
        assert_eq!(diff.spawns.len(), 128);
        assert!(diff.despawns.is_empty());
        // Exactly the 128 nearest (the viewer itself at distance 0 included).
        let mut by_dist: Vec<(f32, EntityId)> = cands
            .iter()
            .map(|c| (c.position.distance_squared_xy(Vec3::ZERO).sqrt(), c.entity))
            .collect();
        by_dist.sort_by(|a, b| a.0.total_cmp(&b.0));
        for (_, e) in by_dist.iter().take(128) {
            assert!(view.slot_of(*e).is_some(), "{e:?} missing");
        }
        // Tiers follow distance.
        for v in view.visible() {
            let expect = if v.distance <= 50.0 {
                Tier::T0
            } else if v.distance <= 150.0 {
                Tier::T1
            } else {
                Tier::T2
            };
            assert_eq!(v.tier, expect);
            assert!(v.distance <= 400.0);
        }
        // Distinct slots, resolvable both ways.
        let slots: HashSet<u16> = view.visible().map(|v| v.slot.slot()).collect();
        assert_eq!(slots.len(), 128);
        for v in view.visible() {
            assert_eq!(view.entity_at(v.slot), Some(v.entity));
        }
    }

    #[test]
    fn class_k_and_collision_envelope() {
        let cfg = unlimited_spawns();
        let t = Instant::now();
        let mut view = ClientView::new();
        let mut v = viewer();
        v.k_class = 64;
        let mut cands = thousand();
        // A fast car 70 m away driving straight at the viewer: ttc = 70/40 = 1.75 s ≤ 2 s → must be spawned even
        // though 108 nearer entities exist (43 of them inside the 30 m envelope).
        let mut car = cand(5000, 0.0, 70.0);
        car.velocity = Vec3::new(0.0, -40.0, 0.0);
        cands.push(car);
        let _ = view.update(&v, cands.iter().copied(), &cfg, t);
        assert_eq!(view.len(), 64);
        assert!(view.slot_of(eid(5000)).is_some(), "envelope entity spawned");
        let n_envelope = view.visible().filter(|x| x.must).count();
        assert_eq!(n_envelope, 44);
        assert!(view.slot_of(eid(1)).is_some(), "self always visible");
    }

    #[test]
    fn spawn_budget_limits_new_entries_but_not_the_envelope() {
        let cfg = InterestConfig::default(); // 20/s at rest
        let t = Instant::now();
        let mut view = ClientView::new();
        let cands = thousand();
        let d = view.update(&viewer(), cands.iter().copied(), &cfg, t);
        // Within 30 m: the self entity plus the spiral points with r ≤ 30 (i ≤ 41) are envelope.
        let envelope = cands
            .iter()
            .filter(|c| c.position.distance_squared_xy(Vec3::ZERO).sqrt() <= 30.0)
            .count();
        assert_eq!(d.spawns.len(), envelope + 20);
        assert_eq!(d.deferred, 128 - envelope - 20);
        // Over the next seconds the view fills at 20 per second.
        let d2 = view.update(
            &viewer(),
            cands.iter().copied(),
            &cfg,
            t + Duration::from_millis(500),
        );
        assert_eq!(d2.spawns.len(), 10);
        let mut now = t + Duration::from_millis(500);
        for _ in 0..10 {
            now += Duration::from_secs(1);
            let _ = view.update(&viewer(), cands.iter().copied(), &cfg, now);
        }
        assert_eq!(view.len(), 128);
    }

    #[test]
    fn hysteresis_dwell_and_leave_margin() {
        let cfg = unlimited_spawns();
        let t = Instant::now();
        let mut view = ClientView::new();
        let v = viewer();
        // Enters at R.
        let _ = view.update(
            &v,
            [cand(1, 0.0, 0.0), cand(2, 399.0, 0.0), cand(3, 401.0, 0.0)].into_iter(),
            &cfg,
            t,
        );
        assert!(view.slot_of(eid(2)).is_some());
        assert!(view.slot_of(eid(3)).is_none());
        // Moving to 420 m (inside R + 25) keeps it; 426 m drops it.
        let _ = view.update(
            &v,
            [cand(1, 0.0, 0.0), cand(2, 420.0, 0.0)].into_iter(),
            &cfg,
            t + Duration::from_secs(3),
        );
        assert!(view.slot_of(eid(2)).is_some());
        let d = view.update(
            &v,
            [cand(1, 0.0, 0.0), cand(2, 426.0, 0.0)].into_iter(),
            &cfg,
            t + Duration::from_secs(4),
        );
        assert_eq!(d.despawns.len(), 1);
        assert!(view.slot_of(eid(2)).is_none());
        // Dwell: with K = 2, a newly visible far entity is not displaced by a nearer newcomer within 2 s.
        let mut v2 = viewer();
        v2.k_class = 2;
        let mut view = ClientView::new();
        let _ = view.update(
            &v2,
            [cand(1, 0.0, 0.0), cand(10, 300.0, 0.0)].into_iter(),
            &cfg,
            t,
        );
        let _ = view.update(
            &v2,
            [
                cand(1, 0.0, 0.0),
                cand(10, 300.0, 0.0),
                cand(11, 100.0, 0.0),
            ]
            .into_iter(),
            &cfg,
            t + Duration::from_secs(1),
        );
        assert!(view.slot_of(eid(10)).is_some(), "dwell protects it");
        assert!(view.slot_of(eid(11)).is_none());
        let _ = view.update(
            &v2,
            [
                cand(1, 0.0, 0.0),
                cand(10, 300.0, 0.0),
                cand(11, 100.0, 0.0),
            ]
            .into_iter(),
            &cfg,
            t + Duration::from_secs(3),
        );
        assert!(
            view.slot_of(eid(11)).is_some(),
            "after dwell the nearer one wins"
        );
        assert!(view.slot_of(eid(10)).is_none());
    }

    #[test]
    fn other_spaces_hidden_and_capsule() {
        let cfg = unlimited_spawns();
        let t = Instant::now();
        let mut view = ClientView::new();
        let mut other = cand(2, 10.0, 0.0);
        other.space = SpaceId::new(7).unwrap();
        let mut hidden = cand(3, 10.0, 0.0);
        hidden.flags.hidden = true;
        let mut v = viewer();
        v.velocity = Vec3::new(100.0, 0.0, 0.0);
        v.capsule = true;
        // 550 m ahead on the velocity line: in the capsule (≤ min(300, 600) m)? 100 m/s × 3 s = 300 m → no.
        let ahead_far = cand(4, 550.0, 0.0);
        let ahead_in = cand(5, 290.0 + 150.0, 10.0); // 440 m: beyond R + 25 but inside... 300 m capsule → no
        let ahead_ok = cand(6, 280.0, 20.0); // inside R anyway
        let _ = view.update(
            &v,
            [
                cand(1, 0.0, 0.0),
                other,
                hidden,
                ahead_far,
                ahead_in,
                ahead_ok,
            ]
            .into_iter(),
            &cfg,
            t,
        );
        assert!(view.slot_of(eid(2)).is_none(), "other Space never visible");
        assert!(view.slot_of(eid(3)).is_none(), "hidden never visible");
        assert!(view.slot_of(eid(4)).is_none());
        assert!(view.slot_of(eid(5)).is_none());
        assert!(view.slot_of(eid(6)).is_some());
        // 250 m/s aircraft: capsule 600 m; an entity 590 m ahead is visible (T2).
        v.velocity = Vec3::new(250.0, 0.0, 0.0);
        let mut view = ClientView::new();
        let _ = view.update(
            &v,
            [cand(1, 0.0, 0.0), cand(7, 590.0, 5.0)].into_iter(),
            &cfg,
            t,
        );
        assert_eq!(
            view.visible().find(|x| x.entity == eid(7)).map(|x| x.tier),
            Some(Tier::T2)
        );
    }

    #[test]
    fn slot_generations_advance_on_reuse() {
        let mut a = SlotAllocator::default();
        let s = a.alloc().unwrap();
        assert_eq!((s.slot(), s.generation()), (0, 0));
        a.free(s);
        // Oldest-freed reuse: slot 0 comes back only after the other 511.
        for _ in 0..511 {
            let _ = a.alloc().unwrap();
        }
        let again = a.alloc().unwrap();
        assert_eq!((again.slot(), again.generation()), (0, 1));
        assert!(a.alloc().is_none());
    }

    proptest! {
        #[test]
        fn view_invariants(points in proptest::collection::vec((-700.0f32..700.0, -700.0f32..700.0, any::<bool>()), 1..400),
                           k in 1usize..200, steps in 1usize..4) {
            let cfg = InterestConfig::default();
            let t = Instant::now();
            let mut view = ClientView::new();
            let mut v = viewer();
            v.k_class = k;
            for step in 0..steps {
                let cands: Vec<Candidate> = std::iter::once(cand(1, 0.0, 0.0)).chain(points.iter().enumerate().map(|(i, (x, y, proxy))| {
                    let mut c = cand(i as u64 + 2, *x + step as f32 * 10.0, *y);
                    c.flags.proxy = *proxy;
                    c
                })).collect();
                let _ = view.update(&v, cands.iter().copied(), &cfg, t + Duration::from_secs(step as u64 * 3));
                let near = view.visible().filter(|x| x.tier != Tier::T3).count();
                prop_assert!(near <= k.min(128));
                prop_assert!(view.visible().filter(|x| x.tier == Tier::T3).count() <= cfg.proxy_max);
                for x in view.visible() {
                    prop_assert_eq!(view.entity_at(x.slot), Some(x.entity));
                    prop_assert!(x.distance <= cfg.proxy_radius);
                }
            }
        }
    }
}
