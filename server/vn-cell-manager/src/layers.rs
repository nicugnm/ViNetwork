// SPDX-License-Identifier: MIT OR Apache-2.0
//! Dynamic layer groups, pressure-driven layer open/drain, and component placement (M4; contracts G1–G7, L0–L12;
//! `instruction/design/layering-policy.md`).
//!
//! - Copy unit = **layer group** (`LayerGroupId`, G1–G5). Base layer (`LayerIndex(0)`) is always open and never drains.
//! - Trigger = **perception pressure** `P = N(150 m) / K_eff` (L2), using adapter-class `K_eff` so sybils cannot force
//!   splits by reporting tiny `K`.
//! - Placement priority order (L3): **hard links > locks > role balance > soft affinity > load**.
//! - Aiming never creates a link (L4). Through-traffic (`speed >= through_speed_mps`, V8) routes to sparsest layer.
//! - Never queues players past `l_max` (L6): degrades gracefully at `P > 1` under interest culling.

use std::collections::{BTreeMap, HashMap};

use vn_types::{LayerGroupId, LayerIndex, PlayerId};

/// Tunable layering policy loaded from `layering.toml` (all numbers are `[INVENTED]` defaults from
/// `instruction/design/layering-policy.md` §A3).
#[derive(Debug, Clone, PartialEq)]
pub struct LayeringPolicy {
    /// Reference visible-set cap `K_ref` (L2).
    pub k_ref: u32,
    /// Minimum `K_eff` floor (defeats sybils reporting tiny `K`).
    pub k_floor: u32,
    /// Open pressure threshold (`p75 P` over group or hotspot).
    pub open_pressure: f64,
    /// Seconds `open_pressure` must hold before opening a new layer.
    pub open_sustain_s: u64,
    /// Fill target fraction per location (`0.8` default).
    pub fill_target: f64,
    /// Extra headroom above `fill_target` reserved for hard links / soft affinity (`0.25` default).
    pub affinity_headroom: f64,
    /// Thin-layer consolidation pressure threshold (`0.3` default).
    pub thin_layer_p: f64,
    /// Server-derived speed (m/s) above which traffic is treated as through-traffic (V8).
    pub through_speed_mps: f32,
    /// Projected post-merge pressure ceiling to begin draining the highest layer (L7).
    pub close_pressure: f64,
    /// Seconds `close_pressure` must hold before transitioning a layer to `Draining`.
    pub close_sustain_s: u64,
    /// Minimum lifetime (s) before a newly opened layer may begin draining (anti-flap).
    pub min_lifetime_s: u64,
    /// Minimum gap (s) between consecutive layer count changes in one group.
    pub group_change_gap_s: u64,
    /// Seconds after entering `Draining` before stragglers become eligible for S3 fade.
    pub s3_after_drain_s: u64,
    /// Hard cap on concurrent layers per group (beyond it accept `P > 1`, never queue).
    pub l_max: u8,
    /// Deferred admission clearance radius in metres (L7).
    pub clearance_m: f32,
    /// Voluntary meeting move cooldown in seconds (L8).
    pub voluntary_cooldown_s: u64,
    /// Predictive approach placement band `[min_m, max_m]` (L5(f): 150–600 m).
    pub approach_min_m: f32,
    /// Outer edge of predictive approach band (m).
    pub approach_max_m: f32,
    /// Maximum players per region-layer before overload avoidance (L6: 1.2 × 5,000 = 6,000).
    pub region_layer_cap: u32,
}

impl Default for LayeringPolicy {
    fn default() -> Self {
        Self {
            k_ref: 128,
            k_floor: 64,
            open_pressure: 1.0,
            open_sustain_s: 60,
            fill_target: 0.8,
            affinity_headroom: 0.25,
            thin_layer_p: 0.3,
            through_speed_mps: 25.0,
            close_pressure: 0.6,
            close_sustain_s: 600,
            min_lifetime_s: 1200,
            group_change_gap_s: 300,
            s3_after_drain_s: 1800,
            l_max: 16,
            clearance_m: 10.0,
            voluntary_cooldown_s: 180,
            approach_min_m: 150.0,
            approach_max_m: 600.0,
            region_layer_cap: 6_000,
        }
    }
}

impl LayeringPolicy {
    /// Non-normative `rp_city` preset (`instruction/design/layering-policy.md` §C1: fewer layers for RP density).
    pub fn rp_city() -> Self {
        Self {
            open_pressure: 2.0,
            open_sustain_s: 180,
            ..Self::default()
        }
    }

    /// Computes effective perception cap `K_eff = clamp(adapter_class_k, k_floor, k_ref)`.
    pub fn effective_k(&self, adapter_class_k: u32) -> u32 {
        adapter_class_k.clamp(self.k_floor, self.k_ref).max(1)
    }

    /// Computes perception pressure `P = visible_entities / K_eff`.
    pub fn pressure(&self, visible_entities: u32, adapter_class_k: u32) -> f64 {
        f64::from(visible_entities) / f64::from(self.effective_k(adapter_class_k))
    }
}

/// Lifecycle state of one layer inside a [`LayerGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerState {
    /// Accepting new placements.
    Open,
    /// No new unlinked placements; waiting for population to drain (S3 fade allowed after `s3_after_drain_s`).
    Draining {
        /// World time (seconds) when draining began.
        since_s: u64,
    },
    /// Empty and retired.
    Closed,
}

/// Space-change moment class (L5, L8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MomentClass {
    /// S0: hidden seam (join, spawn, portal, interior, fast travel, cutscene).
    S0Hidden,
    /// S1: occluded seam (tunnel, garage, stairwell, approach seam).
    S1Occluded,
    /// S2: isolation (no non-component entity within 150 m in either Space for 3 s).
    S2Isolated,
    /// S3: opt-in short fade (emergency or draining stragglers after 30 min).
    S3Fade,
    /// R: responder swap for pull links.
    Responder,
    /// A: aircraft (>300 m AGL or on ground).
    Aircraft,
}

/// Persistent lock holding a player/component to a layer across disconnects (L11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerLock {
    /// Locked target layer.
    pub layer: LayerIndex,
    /// Lock expiry timestamp (world seconds).
    pub expires_s: u64,
    /// Whether offline time pauses expiry countdown (default true; L11).
    pub pause_when_offline: bool,
}

/// Input describing a player/component requesting placement into a [`LayerGroup`].
#[derive(Debug, Clone, Default)]
pub struct PlacementRequest {
    /// Primary player requesting placement.
    pub player: Option<PlayerId>,
    /// Number of players in this connected component (party/vehicle occupants moved atomically).
    pub component_size: u32,
    /// Moment class allowing the move.
    pub moment: Option<MomentClass>,
    /// Hard-linked target layer (party, vehicle, active duel/scene; highest priority L3).
    pub hard_link_layer: Option<LayerIndex>,
    /// Persistent gamemode lock (L11; second priority L3).
    pub lock: Option<LayerLock>,
    /// Role tag for role-balance tie-breaking (third priority L3; e.g. `"medic"`, `"driver"`).
    pub role_tag: Option<String>,
    /// Soft-affinity layers (friends / crew / guild; fourth priority L3).
    pub soft_affinity_layers: Vec<LayerIndex>,
    /// Server-derived travel speed in m/s (V8: through-traffic routes to sparsest layer).
    pub speed_mps: f32,
    /// Distance (m) to nearest hotspot along travel heading, if approaching (`L5(f)` predictive placement).
    pub approaching_hotspot_dist_m: Option<f32>,
    /// Nearest non-component entity clearance at target spawn point (m), for L7 deferred admission.
    pub spawn_clearance_m: Option<f32>,
}

/// Outcome of placing a component into a [`LayerGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacementDecision {
    /// Selected layer index.
    pub layer: LayerIndex,
    /// Why this layer won (telemetry / debugging).
    pub reason: PlacementReason,
    /// True if deferred admission should wait until clearance ≥ `clearance_m` (L7).
    pub defer_admission: bool,
    /// True if triggered as predictive approach placement (`L5(f)`).
    pub predictive_approach: bool,
}

/// Highest L3 rule that determined a [`PlacementDecision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementReason {
    /// Hard link (party, vehicle, active scene).
    HardLink,
    /// Persistent lock (L11).
    Lock,
    /// Role balance (L3).
    RoleBalance,
    /// Soft affinity (crew/friends within `fill_target + affinity_headroom`).
    SoftAffinity,
    /// Through-traffic routed to sparsest open layer (V8).
    ThroughTraffic,
    /// Default load-balanced fill towards `fill_target`.
    LoadFill,
}

/// Layer group transition emitted by [`LayerManager::step_pressure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerTransition {
    /// Opened a new layer.
    Opened {
        /// Group id.
        group: LayerGroupId,
        /// Newly opened layer.
        layer: LayerIndex,
    },
    /// Started draining a layer.
    Draining {
        /// Group id.
        group: LayerGroupId,
        /// Draining layer.
        layer: LayerIndex,
    },
    /// Closed an empty drained layer.
    Closed {
        /// Group id.
        group: LayerGroupId,
        /// Closed layer.
        layer: LayerIndex,
    },
}

#[derive(Debug, Clone)]
struct LayerSlot {
    index: LayerIndex,
    state: LayerState,
    opened_at_s: u64,
    population: u32,
    role_counts: HashMap<String, u32>,
}

#[derive(Debug, Clone)]
struct GroupState {
    layers: BTreeMap<u8, LayerSlot>,
    high_pressure_since_s: Option<u64>,
    low_pressure_since_s: Option<u64>,
    last_change_s: Option<u64>,
}

impl GroupState {
    fn new(now_s: u64) -> Self {
        let mut layers = BTreeMap::new();
        layers.insert(
            0,
            LayerSlot {
                index: LayerIndex::BASE,
                state: LayerState::Open,
                opened_at_s: now_s,
                population: 0,
                role_counts: HashMap::new(),
            },
        );
        Self {
            layers,
            high_pressure_since_s: None,
            low_pressure_since_s: None,
            last_change_s: None,
        }
    }
}

/// Manages all [`LayerGroupId`]s for a world inside `cell-manager` (M4).
#[derive(Debug, Clone)]
pub struct LayerManager {
    policy: LayeringPolicy,
    groups: BTreeMap<LayerGroupId, GroupState>,
    voluntary_last_move_s: HashMap<PlayerId, u64>,
}

impl LayerManager {
    /// Creates a new manager under `policy`.
    pub fn new(policy: LayeringPolicy) -> Self {
        Self {
            policy,
            groups: BTreeMap::new(),
            voluntary_last_move_s: HashMap::new(),
        }
    }

    /// Active policy.
    pub const fn policy(&self) -> &LayeringPolicy {
        &self.policy
    }

    /// Ensures `group` exists with its base layer (`LayerIndex::BASE`).
    pub fn register_group(&mut self, group: LayerGroupId, now_s: u64) {
        self.groups
            .entry(group)
            .or_insert_with(|| GroupState::new(now_s));
    }

    /// Number of currently `Open` layers in `group`.
    pub fn open_layer_count(&self, group: LayerGroupId) -> usize {
        self.groups.get(&group).map_or(0, |g| {
            g.layers
                .values()
                .filter(|l| l.state == LayerState::Open)
                .count()
        })
    }

    /// State of a specific layer in `group`.
    pub fn layer_state(&self, group: LayerGroupId, layer: LayerIndex) -> Option<LayerState> {
        self.groups
            .get(&group)
            .and_then(|g| g.layers.get(&layer.get()))
            .map(|l| l.state)
    }

    /// Population of a specific layer in `group`.
    pub fn layer_population(&self, group: LayerGroupId, layer: LayerIndex) -> u32 {
        self.groups
            .get(&group)
            .and_then(|g| g.layers.get(&layer.get()))
            .map_or(0, |l| l.population)
    }

    /// Updates population and optional role count when players enter or leave a layer.
    pub fn adjust_population(
        &mut self,
        group: LayerGroupId,
        layer: LayerIndex,
        delta: i32,
        role_tag: Option<&str>,
    ) {
        let Some(g) = self.groups.get_mut(&group) else {
            return;
        };
        let Some(slot) = g.layers.get_mut(&layer.get()) else {
            return;
        };
        if delta >= 0 {
            let add = u32::try_from(delta).unwrap_or(0);
            slot.population = slot.population.saturating_add(add);
            if let Some(tag) = role_tag {
                let c = slot.role_counts.entry(tag.to_owned()).or_insert(0);
                *c = c.saturating_add(add);
            }
        } else {
            let sub = delta.unsigned_abs();
            slot.population = slot.population.saturating_sub(sub);
            if let Some(tag) = role_tag
                && let Some(c) = slot.role_counts.get_mut(tag)
            {
                *c = c.saturating_sub(sub);
            }
        }
    }

    /// Evaluates L2 open and L7 drain/close triggers for `group` at world time `now_s`.
    pub fn step_pressure(
        &mut self,
        group: LayerGroupId,
        p75_pressure: f64,
        projected_merge_pressure: f64,
        now_s: u64,
    ) -> Vec<LayerTransition> {
        let mut out = Vec::new();
        let g = self
            .groups
            .entry(group)
            .or_insert_with(|| GroupState::new(now_s));

        // 1. Close any Draining layer whose population has reached 0.
        let mut to_close = Vec::new();
        for (&idx, slot) in &g.layers {
            if idx != 0 && matches!(slot.state, LayerState::Draining { .. }) && slot.population == 0
            {
                to_close.push(idx);
            }
        }
        for idx in to_close {
            if let Some(slot) = g.layers.get_mut(&idx) {
                slot.state = LayerState::Closed;
                out.push(LayerTransition::Closed {
                    group,
                    layer: LayerIndex::new(idx),
                });
            }
        }

        let gap_ok = g
            .last_change_s
            .is_none_or(|t| now_s.saturating_sub(t) >= self.policy.group_change_gap_s);

        // 2. L2 open trigger: p75 P >= open_pressure sustained for open_sustain_s.
        if p75_pressure >= self.policy.open_pressure {
            g.low_pressure_since_s = None;
            let since = *g.high_pressure_since_s.get_or_insert(now_s);
            let open_count = g
                .layers
                .values()
                .filter(|l| l.state == LayerState::Open)
                .count();
            if now_s.saturating_sub(since) >= self.policy.open_sustain_s
                && gap_ok
                && open_count < usize::from(self.policy.l_max)
            {
                // Pick lowest unused or Closed index in 1..l_max.
                if let Some(next_idx) = (1..self.policy.l_max).find(|idx| {
                    g.layers
                        .get(idx)
                        .is_none_or(|l| l.state == LayerState::Closed)
                }) {
                    let layer = LayerIndex::new(next_idx);
                    g.layers.insert(
                        next_idx,
                        LayerSlot {
                            index: layer,
                            state: LayerState::Open,
                            opened_at_s: now_s,
                            population: 0,
                            role_counts: HashMap::new(),
                        },
                    );
                    g.high_pressure_since_s = None;
                    g.last_change_s = Some(now_s);
                    out.push(LayerTransition::Opened { group, layer });
                }
            }
            return out;
        } else {
            g.high_pressure_since_s = None;
        }

        // 3. L7 drain trigger: projected post-merge P <= close_pressure sustained for close_sustain_s,
        //    and highest open non-base layer has lived at least min_lifetime_s.
        if projected_merge_pressure <= self.policy.close_pressure {
            let since = *g.low_pressure_since_s.get_or_insert(now_s);
            if now_s.saturating_sub(since) >= self.policy.close_sustain_s && gap_ok {
                let candidate = g
                    .layers
                    .iter()
                    .rev()
                    .find(|&(&idx, slot)| {
                        idx != 0
                            && slot.state == LayerState::Open
                            && now_s.saturating_sub(slot.opened_at_s) >= self.policy.min_lifetime_s
                    })
                    .map(|(&idx, _)| idx);
                if let Some(idx) = candidate
                    && let Some(slot) = g.layers.get_mut(&idx)
                {
                    slot.state = LayerState::Draining { since_s: now_s };
                    g.low_pressure_since_s = None;
                    g.last_change_s = Some(now_s);
                    out.push(LayerTransition::Draining {
                        group,
                        layer: LayerIndex::new(idx),
                    });
                }
            }
        } else {
            g.low_pressure_since_s = None;
        }

        out
    }

    /// True if a draining layer's stragglers are past `s3_after_drain_s` and eligible for S3 fade (L7).
    pub fn s3_straggler_fade_due(
        &self,
        group: LayerGroupId,
        layer: LayerIndex,
        now_s: u64,
    ) -> bool {
        matches!(
            self.layer_state(group, layer),
            Some(LayerState::Draining { since_s })
                if now_s.saturating_sub(since_s) >= self.policy.s3_after_drain_s
        )
    }

    /// Checks and records an accepted voluntary meeting move (L8: costs the voluntary cooldown).
    pub fn try_voluntary_meeting_move(
        &mut self,
        player: PlayerId,
        group: LayerGroupId,
        target: LayerIndex,
        accepted_by_peer: bool,
        now_s: u64,
    ) -> Result<LayerIndex, &'static str> {
        if !accepted_by_peer {
            return Err("meeting move requires explicit peer acceptance (L8)");
        }
        if let Some(&last) = self.voluntary_last_move_s.get(&player)
            && now_s.saturating_sub(last) < self.policy.voluntary_cooldown_s
        {
            return Err("voluntary meeting move is on cooldown (L8)");
        }
        let Some(LayerState::Open) = self.layer_state(group, target) else {
            return Err("target layer is not open");
        };
        self.voluntary_last_move_s.insert(player, now_s);
        Ok(target)
    }

    /// Places a component into `group` following the strict L3 priority order:
    /// **hard links > locks > role balance > soft affinity > load** (plus V8 through-traffic & L5(f) predictive approach).
    pub fn place_component(
        &mut self,
        group: LayerGroupId,
        req: &PlacementRequest,
        now_s: u64,
    ) -> PlacementDecision {
        let g = self
            .groups
            .entry(group)
            .or_insert_with(|| GroupState::new(now_s));
        let open_layers: Vec<&LayerSlot> = g
            .layers
            .values()
            .filter(|l| l.state == LayerState::Open)
            .collect();

        let defer_admission = req
            .spawn_clearance_m
            .is_some_and(|d| d < self.policy.clearance_m);
        let predictive_approach = req
            .approaching_hotspot_dist_m
            .is_some_and(|d| d >= self.policy.approach_min_m && d <= self.policy.approach_max_m);

        let target_pop = (f64::from(self.policy.region_layer_cap) * self.policy.fill_target) as u32;
        let affinity_pop = (f64::from(self.policy.region_layer_cap)
            * (self.policy.fill_target + self.policy.affinity_headroom).min(1.0))
            as u32;

        // 1. Hard links (party, vehicle, active scene; admits even into Draining layer if still live).
        if let Some(hl) = req.hard_link_layer
            && let Some(slot) = g.layers.get(&hl.get())
            && slot.state != LayerState::Closed
        {
            return PlacementDecision {
                layer: hl,
                reason: PlacementReason::HardLink,
                defer_admission,
                predictive_approach,
            };
        }

        // 2. Persistent locks (L11).
        if let Some(lock) = req.lock
            && now_s < lock.expires_s
            && let Some(slot) = g.layers.get(&lock.layer.get())
            && slot.state != LayerState::Closed
        {
            return PlacementDecision {
                layer: lock.layer,
                reason: PlacementReason::Lock,
                defer_admission,
                predictive_approach,
            };
        }

        // 3. Through-traffic (V8): sparsest open layer.
        if req.speed_mps >= self.policy.through_speed_mps
            && let Some(sparsest) = open_layers
                .iter()
                .min_by_key(|l| (l.population, l.index.get()))
        {
            return PlacementDecision {
                layer: sparsest.index,
                reason: PlacementReason::ThroughTraffic,
                defer_admission,
                predictive_approach,
            };
        }

        // 4. Role balance (L3): pick open layer under cap with fewest holders of `role_tag`.
        if let Some(role) = req.role_tag.as_deref()
            && let Some(best_role) = open_layers
                .iter()
                .filter(|l| l.population.saturating_add(req.component_size) <= affinity_pop)
                .min_by_key(|l| {
                    (
                        l.role_counts.get(role).copied().unwrap_or(0),
                        l.population,
                        l.index.get(),
                    )
                })
        {
            return PlacementDecision {
                layer: best_role.index,
                reason: PlacementReason::RoleBalance,
                defer_admission,
                predictive_approach,
            };
        }

        // 5. Soft affinity (friends/crew within fill_target + affinity_headroom).
        for &aff in &req.soft_affinity_layers {
            if let Some(slot) = g.layers.get(&aff.get())
                && slot.state == LayerState::Open
                && slot.population.saturating_add(req.component_size) <= affinity_pop
            {
                return PlacementDecision {
                    layer: aff,
                    reason: PlacementReason::SoftAffinity,
                    defer_admission,
                    predictive_approach,
                };
            }
        }

        // 6. Default fill-towards-target: fill highest-loaded layer that is still below `fill_target`
        //    (avoids fragmenting players across half-empty copies), else pick least-loaded open layer.
        let chosen = open_layers
            .iter()
            .filter(|l| l.population.saturating_add(req.component_size) <= target_pop)
            .max_by_key(|l| (l.population, core::cmp::Reverse(l.index.get())))
            .or_else(|| {
                open_layers
                    .iter()
                    .min_by_key(|l| (l.population, l.index.get()))
            })
            .map_or(LayerIndex::BASE, |l| l.index);

        PlacementDecision {
            layer: chosen,
            reason: PlacementReason::LoadFill,
            defer_admission,
            predictive_approach,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_lifecycle_open_drain_close_and_l3_placement_order() {
        let policy = LayeringPolicy {
            group_change_gap_s: 10,
            open_sustain_s: 10,
            close_sustain_s: 10,
            min_lifetime_s: 20,
            ..LayeringPolicy::default()
        };
        let mut mgr = LayerManager::new(policy);
        let grp = LayerGroupId::new(1);
        mgr.register_group(grp, 0);
        assert_eq!(mgr.open_layer_count(grp), 1);

        // Sustained high pressure opens Layer 1 after 10 s.
        assert!(mgr.step_pressure(grp, 1.5, 1.5, 0).is_empty());
        let ev = mgr.step_pressure(grp, 1.5, 1.5, 10);
        assert_eq!(
            ev,
            vec![LayerTransition::Opened {
                group: grp,
                layer: LayerIndex::new(1)
            }]
        );
        assert_eq!(mgr.open_layer_count(grp), 2);

        // Hard link beats lock and load; lock beats soft affinity; through-traffic picks sparsest.
        mgr.adjust_population(grp, LayerIndex::BASE, 500, Some("medic"));
        mgr.adjust_population(grp, LayerIndex::new(1), 50, None);

        let dec = mgr.place_component(
            grp,
            &PlacementRequest {
                component_size: 1,
                hard_link_layer: Some(LayerIndex::BASE),
                lock: Some(LayerLock {
                    layer: LayerIndex::new(1),
                    expires_s: 1000,
                    pause_when_offline: true,
                }),
                ..Default::default()
            },
            15,
        );
        assert_eq!(dec.layer, LayerIndex::BASE);
        assert_eq!(dec.reason, PlacementReason::HardLink);

        // Through-traffic at 30 m/s takes sparsest layer (Layer 1).
        let fast = mgr.place_component(
            grp,
            &PlacementRequest {
                component_size: 1,
                speed_mps: 30.0,
                approaching_hotspot_dist_m: Some(250.0),
                ..Default::default()
            },
            15,
        );
        assert_eq!(fast.layer, LayerIndex::new(1));
        assert_eq!(fast.reason, PlacementReason::ThroughTraffic);
        assert!(fast.predictive_approach);

        // Drain after min_lifetime_s (20 s from t=10 => t=30) + close_sustain_s (10 s).
        assert!(mgr.step_pressure(grp, 0.3, 0.3, 30).is_empty());
        let ev = mgr.step_pressure(grp, 0.3, 0.3, 40);
        assert_eq!(
            ev,
            vec![LayerTransition::Draining {
                group: grp,
                layer: LayerIndex::new(1)
            }]
        );

        // Emptying Layer 1 closes it immediately on next step.
        mgr.adjust_population(grp, LayerIndex::new(1), -50, None);
        let ev = mgr.step_pressure(grp, 0.2, 0.2, 41);
        assert_eq!(
            ev,
            vec![LayerTransition::Closed {
                group: grp,
                layer: LayerIndex::new(1)
            }]
        );
        assert_eq!(mgr.open_layer_count(grp), 1);
    }

    #[test]
    fn voluntary_meeting_move_enforces_acceptance_and_cooldown() {
        let mut mgr = LayerManager::new(LayeringPolicy::default());
        let grp = LayerGroupId::new(1);
        mgr.register_group(grp, 0);
        let p = PlayerId::new(7).unwrap();

        assert!(
            mgr.try_voluntary_meeting_move(p, grp, LayerIndex::BASE, false, 10)
                .is_err()
        );
        assert_eq!(
            mgr.try_voluntary_meeting_move(p, grp, LayerIndex::BASE, true, 10),
            Ok(LayerIndex::BASE)
        );
        // Immediate retry blocked by 180 s cooldown.
        assert!(
            mgr.try_voluntary_meeting_move(p, grp, LayerIndex::BASE, true, 100)
                .is_err()
        );
        // Succeeds once cooldown expires.
        assert_eq!(
            mgr.try_voluntary_meeting_move(p, grp, LayerIndex::BASE, true, 190),
            Ok(LayerIndex::BASE)
        );
    }
}
