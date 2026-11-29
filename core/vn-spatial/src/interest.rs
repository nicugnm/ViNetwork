// SPDX-License-Identifier: MIT OR Apache-2.0
//! Interest queries: candidate grid, shape, tiers, K cap and hysteresis (ADR-0003 §D9; contracts L2, V8).
//!
//! The gateway runs one [`InterestSet`] per client over candidates from the client's Space (M1: the base Space).
//! Rules implemented, with ADR-0003 §D9's `[INVENTED]` defaults in [`InterestPolicy`]:
//!
//! - **Shape:** a sphere of radius R = 400 m, plus a forward capsule along the viewer's *server-derived* velocity v_d
//!   (v_d × 3 s, ≤600 m, beyond R; width 60 m) once v_d has been consistent for 1 s.
//! - **Tiers:** T0 ≤50 m or interacting (20 Hz); T1 50-150 m (10 Hz); T2 150-400 m and the capsule (4 Hz); T3 proxies
//!   (1 Hz, flagged entities beyond R only, outside K).
//! - **K = min(k_max 128, class K)** members; the **collision envelope** (time-to-contact ≤2 s or within 30 m) is
//!   admitted first and MUST be spawned, then interacting entities, then nearest first.
//! - **Hysteresis:** enter at R, leave at R + 25 m, and stay at least the dwell time (2 s) unless the K cap evicts.
//!
//! Visibility policy (V1, V2: same layer, attachments, portals) is applied by the caller when building the candidate
//! list; this module is purely geometric. `// TODO(M4): attachment layers at group edges (V2, V3) as candidates.`

use std::collections::HashMap;
use std::hash::Hash;

use vn_types::{Tick, TickSpan, Vec3};

use crate::geom::Vec2;

/// Replication tier (ADR-0003 §D9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// ≤50 m or interacting: 20 Hz.
    T0,
    /// 50-150 m: 10 Hz.
    T1,
    /// 150-400 m and the forward capsule: 4 Hz.
    T2,
    /// Far proxies: 1 Hz, outside K.
    T3,
}

impl Tier {
    /// Send rate in Hz.
    pub const fn rate_hz(self) -> u32 {
        match self {
            Tier::T0 => 20,
            Tier::T1 => 10,
            Tier::T2 => 4,
            Tier::T3 => 1,
        }
    }
}

/// Interest parameters. Defaults: ADR-0003 §D9 (all `[INVENTED]`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InterestPolicy {
    /// Upper bound of K (128).
    pub k_max: u16,
    /// Interest radius R (m).
    pub radius_m: f32,
    /// Extra radius before a member leaves (m).
    pub leave_margin_m: f32,
    /// Minimum membership time before a member may leave (except by the K cap).
    pub dwell: TickSpan,
    /// T0 radius (m).
    pub t0_radius_m: f32,
    /// T1 radius (m).
    pub t1_radius_m: f32,
    /// Capsule length per unit of speed (s).
    pub capsule_s: f32,
    /// Capsule maximum length (m).
    pub capsule_max_m: f32,
    /// Capsule full width (m).
    pub capsule_width_m: f32,
    /// v_d must be consistent this long before the capsule opens.
    pub capsule_after: TickSpan,
    /// Minimum speed for a capsule (m/s). `[INVENTED]`.
    pub capsule_min_speed: f32,
    /// Collision envelope radius (m).
    pub must_spawn_radius_m: f32,
    /// Collision envelope time-to-contact (s).
    pub must_spawn_ttc_s: f32,
    /// Contact distance used for time-to-contact (m). `[INVENTED]`.
    pub contact_radius_m: f32,
    /// Most T3 proxies per viewer. `[INVENTED]`.
    pub proxy_cap: u16,
}

impl Default for InterestPolicy {
    fn default() -> Self {
        Self {
            k_max: 128,
            radius_m: 400.0,
            leave_margin_m: 25.0,
            dwell: TickSpan::from_secs(2),
            t0_radius_m: 50.0,
            t1_radius_m: 150.0,
            capsule_s: 3.0,
            capsule_max_m: 600.0,
            capsule_width_m: 60.0,
            capsule_after: TickSpan::from_secs(1),
            capsule_min_speed: 1.0,
            must_spawn_radius_m: 30.0,
            must_spawn_ttc_s: 2.0,
            contact_radius_m: 2.0,
            proxy_cap: 64,
        }
    }
}

impl InterestPolicy {
    /// K for a viewer whose adapter class reports `class_k` (contracts L2: reported K is clamped to its class by the
    /// caller; here K = min(k_max, class K), at least 1).
    pub fn k_for(&self, class_k: u16) -> usize {
        usize::from(self.k_max.min(class_k).max(1))
    }
}

/// The viewer of an interest query.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Viewer {
    /// Position.
    pub pos: Vec3,
    /// Server-derived velocity (V8).
    pub v_d: Vec3,
    /// Since when v_d has been consistent (from `vn-repl`'s derived-velocity tracker), if it is.
    pub consistent_since: Option<Tick>,
    /// The adapter class K.
    pub class_k: u16,
}

/// One candidate entity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Candidate<T> {
    /// Entity key.
    pub id: T,
    /// Position.
    pub pos: Vec3,
    /// Server-derived velocity.
    pub v_d: Vec3,
    /// Interacting with the viewer (validated aim, damage in 5 s, same vehicle or party, voice within 30 m).
    pub interacting: bool,
    /// Eligible as a far proxy (aircraft above 150 m AGL or a flagged landmark).
    pub proxy: bool,
}

/// Current membership of one entity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Member {
    /// Tier.
    pub tier: Tier,
    /// Tick it entered.
    pub since: Tick,
    /// Inside the collision envelope this update.
    pub must_spawn: bool,
    /// Distance from the viewer (m).
    pub distance: f32,
    /// Approaching with time-to-contact below 3 s (input to the priority accumulator).
    pub approaching: bool,
}

/// Changes produced by one [`InterestSet::update`], each list ascending by key.
#[derive(Debug, Clone, PartialEq)]
pub struct InterestDiff<T> {
    /// New members.
    pub entered: Vec<(T, Tier)>,
    /// Members that left.
    pub left: Vec<T>,
    /// Members whose tier changed.
    pub retiered: Vec<(T, Tier)>,
}

impl<T> Default for InterestDiff<T> {
    fn default() -> Self {
        Self {
            entered: Vec::new(),
            left: Vec::new(),
            retiered: Vec::new(),
        }
    }
}

impl<T> InterestDiff<T> {
    fn clear(&mut self) {
        self.entered.clear();
        self.left.clear();
        self.retiered.clear();
    }
}

fn sub(a: Vec3, b: Vec3) -> Vec3 {
    Vec3::new(a.x - b.x, a.y - b.y, a.z - b.z)
}
fn dot(a: Vec3, b: Vec3) -> f32 {
    a.x * b.x + a.y * b.y + a.z * b.z
}
fn len(a: Vec3) -> f32 {
    dot(a, a).sqrt()
}

/// Time until `rel_pos` closes to `contact` metres at relative velocity `rel_vel`, if closing.
fn time_to_contact(rel_pos: Vec3, rel_vel: Vec3, contact: f32) -> Option<f32> {
    let d = len(rel_pos);
    if !d.is_finite() {
        return None;
    }
    if d <= contact {
        return Some(0.0);
    }
    let closing = -dot(rel_pos, rel_vel) / d;
    if closing.is_finite() && closing > 0.0 {
        Some((d - contact) / closing)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy)]
struct Scored<T> {
    id: T,
    class: u8,
    key: f32,
    tier: Tier,
    must_spawn: bool,
    distance: f32,
    approaching: bool,
}

/// Per-viewer interest state with hysteresis.
#[derive(Debug, Clone)]
pub struct InterestSet<T> {
    members: HashMap<T, Member>,
    scored: Vec<Scored<T>>,
    proxies: Vec<Scored<T>>,
}

impl<T> Default for InterestSet<T> {
    fn default() -> Self {
        Self {
            members: HashMap::new(),
            scored: Vec::new(),
            proxies: Vec::new(),
        }
    }
}

impl<T: Copy + Eq + Hash + Ord> InterestSet<T> {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current members.
    pub fn members(&self) -> impl Iterator<Item = (T, &Member)> {
        self.members.iter().map(|(k, v)| (*k, v))
    }

    /// Membership of one entity.
    pub fn get(&self, id: T) -> Option<&Member> {
        self.members.get(&id)
    }

    /// Number of members (including T3 proxies).
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Recomputes membership from `candidates` at tick `now`, writing the changes to `diff`.
    ///
    /// Candidates with non-finite positions are ignored. Duplicate ids keep their first occurrence.
    pub fn update(
        &mut self,
        policy: &InterestPolicy,
        viewer: &Viewer,
        now: Tick,
        candidates: &[Candidate<T>],
        diff: &mut InterestDiff<T>,
    ) {
        diff.clear();
        self.scored.clear();
        self.proxies.clear();
        let k = policy.k_for(viewer.class_k);
        let speed = len(viewer.v_d);
        let capsule_on = speed.is_finite()
            && speed >= policy.capsule_min_speed
            && viewer.consistent_since.is_some_and(|s| {
                now.checked_since(s)
                    .is_some_and(|d| d >= policy.capsule_after)
            });
        let axis = if capsule_on {
            Vec3::new(
                viewer.v_d.x / speed,
                viewer.v_d.y / speed,
                viewer.v_d.z / speed,
            )
        } else {
            Vec3::ZERO
        };
        // [ASSUMED] reading of ADR-0003 §D9: the capsule is look-ahead *beyond* the circle, so its forward reach is
        // R + min(v_d × 3 s, 600 m); measured from the viewer it would never leave the circle below 133 m/s.
        let capsule_len = policy.radius_m + (speed * policy.capsule_s).min(policy.capsule_max_m);
        let half_w = policy.capsule_width_m * 0.5;
        let r_enter = policy.radius_m;
        let r_leave = policy.radius_m + policy.leave_margin_m;

        let mut seen: std::collections::HashSet<T> =
            std::collections::HashSet::with_capacity(candidates.len());
        for c in candidates {
            if !c.pos.is_finite() || !seen.insert(c.id) {
                continue;
            }
            let rel = sub(c.pos, viewer.pos);
            let d = len(rel);
            if !d.is_finite() {
                continue;
            }
            let existing = self.members.get(&c.id).copied();
            let in_capsule = |extra: f32| -> bool {
                if !capsule_on {
                    return false;
                }
                let t = dot(rel, axis);
                if t < 0.0 || t > capsule_len + extra {
                    return false;
                }
                let perp2 = (d * d - t * t).max(0.0);
                perp2.sqrt() <= half_w + extra
            };
            let v_rel = sub(c.v_d, viewer.v_d);
            let ttc = if v_rel.is_finite() {
                time_to_contact(rel, v_rel, policy.contact_radius_m)
            } else {
                None
            };
            let must_spawn = d <= policy.must_spawn_radius_m
                || ttc.is_some_and(|t| t <= policy.must_spawn_ttc_s);
            let approaching = ttc.is_some_and(|t| t < 3.0);
            let dwelling = existing.is_some_and(|m| {
                now.checked_since(m.since)
                    .is_none_or(|age| age < policy.dwell)
            });
            let geometric = if existing.is_some() {
                d <= r_leave || in_capsule(policy.leave_margin_m)
            } else {
                d <= r_enter || in_capsule(0.0)
            };
            let eligible = geometric || must_spawn || c.interacting || dwelling;
            if !eligible {
                // Far proxies (T3), outside K.
                if c.proxy {
                    self.proxies.push(Scored {
                        id: c.id,
                        class: 3,
                        key: d,
                        tier: Tier::T3,
                        must_spawn: false,
                        distance: d,
                        approaching: false,
                    });
                }
                continue;
            }
            let tier = if d <= policy.t0_radius_m || c.interacting {
                Tier::T0
            } else if d <= policy.t1_radius_m {
                Tier::T1
            } else {
                Tier::T2
            };
            let (class, key) = if must_spawn {
                (0u8, ttc.unwrap_or(0.0).min(d))
            } else if c.interacting {
                (1, d)
            } else if existing.is_some() {
                // Members are preferred within the leave margin, so the cap does not flap at the boundary.
                (2, d - policy.leave_margin_m)
            } else {
                (2, d)
            };
            self.scored.push(Scored {
                id: c.id,
                class,
                key,
                tier,
                must_spawn,
                distance: d,
                approaching,
            });
        }
        let by_score = |a: &Scored<T>, b: &Scored<T>| {
            a.class
                .cmp(&b.class)
                .then(a.key.total_cmp(&b.key))
                .then(a.id.cmp(&b.id))
        };
        self.scored.sort_by(by_score);
        self.scored.truncate(k);
        self.proxies.sort_by(by_score);
        self.proxies.truncate(usize::from(policy.proxy_cap));

        let mut next: HashMap<T, Member> =
            HashMap::with_capacity(self.scored.len().saturating_add(self.proxies.len()));
        for s in self.scored.iter().chain(self.proxies.iter()) {
            let since = match self.members.get(&s.id) {
                Some(m) => {
                    if m.tier != s.tier {
                        diff.retiered.push((s.id, s.tier));
                    }
                    m.since
                }
                None => {
                    diff.entered.push((s.id, s.tier));
                    now
                }
            };
            next.insert(
                s.id,
                Member {
                    tier: s.tier,
                    since,
                    must_spawn: s.must_spawn,
                    distance: s.distance,
                    approaching: s.approaching,
                },
            );
        }
        for id in self.members.keys() {
            if !next.contains_key(id) {
                diff.left.push(*id);
            }
        }
        self.members = next;
        diff.entered.sort_by_key(|a| a.0);
        diff.retiered.sort_by_key(|a| a.0);
        diff.left.sort();
    }
}

/// A uniform hash grid of entity positions, rebuilt every tick (candidate broad phase).
#[derive(Debug, Clone)]
pub struct EntityGrid<T> {
    bucket: f64,
    cells: HashMap<(i32, i32), Vec<(T, Vec3)>>,
    len: usize,
}

impl<T: Copy> EntityGrid<T> {
    /// A grid with `bucket_m` buckets (clamped to ≥1 m). `[INVENTED]` default in callers: 64 m.
    pub fn new(bucket_m: f64) -> Self {
        let bucket = if bucket_m.is_finite() && bucket_m >= 1.0 {
            bucket_m
        } else {
            64.0
        };
        Self {
            bucket,
            cells: HashMap::new(),
            len: 0,
        }
    }

    fn key(&self, p: Vec2) -> (i32, i32) {
        // f64 → i32 `as` saturates and maps NaN to 0; callers only insert finite positions.
        (
            (p.x / self.bucket).floor() as i32,
            (p.y / self.bucket).floor() as i32,
        )
    }

    /// Removes every entity but keeps allocations.
    pub fn clear(&mut self) {
        for v in self.cells.values_mut() {
            v.clear();
        }
        self.len = 0;
    }

    /// Number of entities.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Inserts an entity; non-finite positions are ignored.
    pub fn insert(&mut self, id: T, pos: Vec3) {
        if !pos.is_finite() {
            return;
        }
        let k = self.key(Vec2::from_vec3(pos));
        self.cells.entry(k).or_default().push((id, pos));
        self.len = self.len.saturating_add(1);
    }

    /// Appends every entity within `radius` (horizontal) of `center` to `out`.
    pub fn query_circle(&self, center: Vec3, radius: f32, out: &mut Vec<(T, Vec3)>) {
        if !center.is_finite() || !(radius.is_finite() && radius >= 0.0) {
            return;
        }
        let c = Vec2::from_vec3(center);
        let r = f64::from(radius);
        let (x0, y0) = self.key(Vec2::new(c.x - r, c.y - r));
        let (x1, y1) = self.key(Vec2::new(c.x + r, c.y + r));
        let r2 = radius * radius;
        for x in x0..=x1 {
            for y in y0..=y1 {
                if let Some(v) = self.cells.get(&(x, y)) {
                    out.extend(
                        v.iter()
                            .filter(|(_, p)| p.distance_squared_xy(center) <= r2)
                            .copied(),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(id: u32, x: f32) -> Candidate<u32> {
        Candidate {
            id,
            pos: Vec3::new(x, 0.0, 0.0),
            v_d: Vec3::ZERO,
            interacting: false,
            proxy: false,
        }
    }

    fn viewer() -> Viewer {
        Viewer {
            pos: Vec3::ZERO,
            v_d: Vec3::ZERO,
            consistent_since: None,
            class_k: 256,
        }
    }

    #[test]
    fn tiers_and_hysteresis() {
        let p = InterestPolicy::default();
        let mut s = InterestSet::new();
        let mut d = InterestDiff::default();
        let cands = [
            cand(1, 10.0),
            cand(2, 100.0),
            cand(3, 300.0),
            cand(4, 410.0),
        ];
        s.update(&p, &viewer(), Tick::new(0), &cands, &mut d);
        assert_eq!(d.entered, vec![(1, Tier::T0), (2, Tier::T1), (3, Tier::T2)]);
        // 4 moves to 401 m: not entered (enter at R). 3 moves to 420 m: stays (leave at R + 25).
        let cands = [
            cand(1, 10.0),
            cand(2, 100.0),
            cand(3, 420.0),
            cand(4, 401.0),
        ];
        s.update(&p, &viewer(), Tick::new(90), &cands, &mut d);
        assert!(d.entered.is_empty() && d.left.is_empty());
        // 3 at 430 m leaves after the dwell.
        let cands = [cand(1, 10.0), cand(2, 60.0), cand(3, 430.0)];
        s.update(&p, &viewer(), Tick::new(120), &cands, &mut d);
        assert_eq!(d.left, vec![3]);
        assert_eq!(d.retiered, vec![]);
        assert_eq!(s.get(2).unwrap().tier, Tier::T1);
    }

    #[test]
    fn dwell_keeps_new_members() {
        let p = InterestPolicy::default();
        let mut s = InterestSet::new();
        let mut d = InterestDiff::default();
        s.update(&p, &viewer(), Tick::new(0), &[cand(1, 390.0)], &mut d);
        s.update(&p, &viewer(), Tick::new(30), &[cand(1, 900.0)], &mut d);
        assert!(d.left.is_empty(), "dwell 2 s");
        s.update(&p, &viewer(), Tick::new(61), &[cand(1, 900.0)], &mut d);
        assert_eq!(d.left, vec![1]);
    }

    #[test]
    fn k_cap_prefers_collision_envelope() {
        let p = InterestPolicy::default();
        let mut s = InterestSet::new();
        let mut d = InterestDiff::default();
        let mut cands: Vec<_> = (0..200).map(|i| cand(i, 40.0 + i as f32)).collect();
        // A fast car 120 m out, closing at 70 m/s: TTC < 2 s, must be spawned despite the cap.
        cands.push(Candidate {
            id: 999,
            pos: Vec3::new(-120.0, 0.0, 0.0),
            v_d: Vec3::new(70.0, 0.0, 0.0),
            interacting: false,
            proxy: false,
        });
        let mut v = viewer();
        v.class_k = 64;
        s.update(&p, &v, Tick::new(0), &cands, &mut d);
        assert_eq!(s.len(), 64);
        let car = s.get(999).unwrap();
        assert!(car.must_spawn && car.approaching);
        assert_eq!(p.k_for(500), 128);
        assert_eq!(p.k_for(0), 1);
    }

    #[test]
    fn capsule_after_consistent_speed() {
        let p = InterestPolicy::default();
        let mut s = InterestSet::new();
        let mut d = InterestDiff::default();
        let mut v = viewer();
        v.v_d = Vec3::new(50.0, 0.0, 0.0);
        let ahead = [cand(1, 540.0), cand(2, -540.0)];
        v.consistent_since = Some(Tick::new(10));
        s.update(&p, &v, Tick::new(20), &ahead, &mut d);
        assert!(s.is_empty(), "capsule needs 1 s of consistent v_d");
        s.update(&p, &v, Tick::new(40), &ahead, &mut d);
        assert_eq!(d.entered, vec![(1, Tier::T2)]);
    }

    #[test]
    fn proxies_outside_k() {
        let p = InterestPolicy::default();
        let mut s = InterestSet::new();
        let mut d = InterestDiff::default();
        let mut far = cand(5, 2000.0);
        far.proxy = true;
        s.update(&p, &viewer(), Tick::new(0), &[far, cand(6, 5.0)], &mut d);
        assert_eq!(s.get(5).unwrap().tier, Tier::T3);
        assert_eq!(s.get(6).unwrap().tier, Tier::T0);
    }

    #[test]
    fn grid_query() {
        let mut g = EntityGrid::new(64.0);
        for i in 0..100u32 {
            g.insert(i, Vec3::new(i as f32 * 10.0, 0.0, 0.0));
        }
        g.insert(1000, Vec3::new(f32::NAN, 0.0, 0.0));
        assert_eq!(g.len(), 100);
        let mut out = Vec::new();
        g.query_circle(Vec3::new(500.0, 0.0, 0.0), 25.0, &mut out);
        let mut ids: Vec<_> = out.iter().map(|(i, _)| *i).collect();
        ids.sort();
        assert_eq!(ids, vec![48, 49, 50, 51, 52]);
        g.clear();
        assert!(g.is_empty());
    }
}
