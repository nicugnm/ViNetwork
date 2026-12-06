// SPDX-License-Identifier: MIT OR Apache-2.0
//! Automatic Cell split and merge controller for compute partitioning within a Region-layer (M4).
//!
//! Splits overloaded Cells along their longest axis (X or Y) once entity count or p99 tick duration exceeds the
//! sustained threshold, and merges adjacent sibling Cells sharing an exact edge once combined load stays below
//! the hysteresis floor.

use std::collections::BTreeMap;

use vn_bus::msg::Aabb;
use vn_types::{AuthSpaceId, CellId, Vec3};

/// Tunable thresholds for automatic Cell split/merge (`[INVENTED]` defaults).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SplitMergePolicy {
    /// Split when entities exceed this count for `split_sustain_s`.
    pub split_entities: u32,
    /// Split when tick p99 (µs) exceeds this ceiling for `split_sustain_s`.
    pub split_tick_p99_us: u32,
    /// Seconds overload must hold before splitting.
    pub split_sustain_s: u64,
    /// Minimum edge length (m) of a resulting child Cell after a split.
    pub min_cell_extent_m: f32,
    /// Optional maximum edge length (m) of a merged Cell; when set to the world's baseline static Cell edge,
    /// idle static Cells never collapse below the configured grid while dynamically split children still merge back.
    pub max_cell_extent_m: Option<f32>,
    /// Merge sibling pair when combined entities stay below this floor for `merge_sustain_s`.
    pub merge_entities: u32,
    /// Merge sibling pair when both tick p99 (µs) stay below this floor for `merge_sustain_s`.
    pub merge_tick_p99_us: u32,
    /// Seconds underload must hold before merging (hysteresis).
    pub merge_sustain_s: u64,
}

impl Default for SplitMergePolicy {
    fn default() -> Self {
        Self {
            split_entities: 400,
            split_tick_p99_us: 10_000,
            split_sustain_s: 15,
            min_cell_extent_m: 64.0,
            max_cell_extent_m: None,
            merge_entities: 150,
            merge_tick_p99_us: 4_000,
            merge_sustain_s: 60,
        }
    }
}

/// Live load sample for one Cell.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CellLoadSample {
    /// Cell id.
    pub cell: CellId,
    /// Authority space.
    pub auth_space: AuthSpaceId,
    /// Current bounds.
    pub bounds: Aabb,
    /// Active entity count.
    pub entities: u32,
    /// Measured tick p99 in µs.
    pub tick_p99_us: u32,
}

/// Planned Cell split or merge action returned by [`AutoSplitController::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CellTopologyAction {
    /// Split `parent` into two disjoint half-cells (`left`, `right`) covering the exact same `Aabb`.
    Split {
        /// Overloaded Cell to split.
        parent: CellId,
        /// Authority space.
        auth_space: AuthSpaceId,
        /// First child bounds.
        left: Aabb,
        /// Second child bounds.
        right: Aabb,
    },
    /// Merge two adjacent sibling Cells (`a`, `b`) into one combined `Aabb`.
    Merge {
        /// Survivor Cell.
        keep: CellId,
        /// Drained sibling Cell to remove.
        remove: CellId,
        /// Authority space.
        auth_space: AuthSpaceId,
        /// Combined bounds.
        combined: Aabb,
    },
}

/// Computes an exact two-way axis split along the longer of X or Y, returning `None` if below `min_extent`.
pub fn split_aabb(bounds: Aabb, min_extent: f32) -> Option<(Aabb, Aabb)> {
    let min = bounds.min();
    let max = bounds.max();
    let dx = max.x - min.x;
    let dy = max.y - min.y;
    if dx >= dy {
        if dx < min_extent * 2.0 {
            return None;
        }
        let mid = min.x + dx * 0.5;
        let left = Aabb::new(min, Vec3::new(mid, max.y, max.z))?;
        let right = Aabb::new(Vec3::new(mid, min.y, min.z), max)?;
        Some((left, right))
    } else {
        if dy < min_extent * 2.0 {
            return None;
        }
        let mid = min.y + dy * 0.5;
        let bottom = Aabb::new(min, Vec3::new(max.x, mid, max.z))?;
        let top = Aabb::new(Vec3::new(min.x, mid, min.z), max)?;
        Some((bottom, top))
    }
}

/// If `a` and `b` share an exact full edge (horizontally or vertically, with matching Z span), returns their union `Aabb`.
pub fn merge_adjacent_aabb(a: Aabb, b: Aabb) -> Option<Aabb> {
    let eps = 1e-3_f32;
    let eq = |x: f32, y: f32| (x - y).abs() <= eps;
    let (amin, amax) = (a.min(), a.max());
    let (bmin, bmax) = (b.min(), b.max());
    if !eq(amin.z, bmin.z) || !eq(amax.z, bmax.z) {
        return None;
    }
    // Share vertical edge (same Y span, touching X).
    if eq(amin.y, bmin.y) && eq(amax.y, bmax.y) {
        if eq(amax.x, bmin.x) {
            return Aabb::new(amin, bmax);
        }
        if eq(bmax.x, amin.x) {
            return Aabb::new(bmin, amax);
        }
    }
    // Share horizontal edge (same X span, touching Y).
    if eq(amin.x, bmin.x) && eq(amax.x, bmax.x) {
        if eq(amax.y, bmin.y) {
            return Aabb::new(amin, bmax);
        }
        if eq(bmax.y, amin.y) {
            return Aabb::new(bmin, amax);
        }
    }
    None
}

/// Stateful hysteresis controller proposing [`CellTopologyAction`] splits and merges.
#[derive(Debug, Clone)]
pub struct AutoSplitController {
    policy: SplitMergePolicy,
    hot_since: BTreeMap<CellId, u64>,
    cold_pair_since: BTreeMap<(CellId, CellId), u64>,
}

impl AutoSplitController {
    /// Creates a new controller with `policy`.
    pub fn new(policy: SplitMergePolicy) -> Self {
        Self {
            policy,
            hot_since: BTreeMap::new(),
            cold_pair_since: BTreeMap::new(),
        }
    }

    /// Evaluates current Cell load samples at world time `now_s` and returns any sustained split/merge plans.
    pub fn evaluate(&mut self, samples: &[CellLoadSample], now_s: u64) -> Vec<CellTopologyAction> {
        let mut actions = Vec::new();
        let mut busy_cells = std::collections::BTreeSet::new();

        // 1. Check split candidates.
        for s in samples {
            let overloaded = s.entities > self.policy.split_entities
                || s.tick_p99_us > self.policy.split_tick_p99_us;
            if overloaded {
                let since = *self.hot_since.entry(s.cell).or_insert(now_s);
                if now_s.saturating_sub(since) >= self.policy.split_sustain_s
                    && let Some((left, right)) = split_aabb(s.bounds, self.policy.min_cell_extent_m)
                {
                    self.hot_since.remove(&s.cell);
                    busy_cells.insert(s.cell);
                    actions.push(CellTopologyAction::Split {
                        parent: s.cell,
                        auth_space: s.auth_space,
                        left,
                        right,
                    });
                }
            } else {
                self.hot_since.remove(&s.cell);
            }
        }

        // 2. Check merge candidates (adjacent pairs in the same AuthSpaceId).
        let mut active_pairs = std::collections::BTreeSet::new();
        for (i, a) in samples.iter().enumerate() {
            if busy_cells.contains(&a.cell) {
                continue;
            }
            for b in samples.get(i.saturating_add(1)..).unwrap_or(&[]) {
                if busy_cells.contains(&b.cell) || a.auth_space != b.auth_space {
                    continue;
                }
                let Some(combined) = merge_adjacent_aabb(a.bounds, b.bounds) else {
                    continue;
                };
                if let Some(max_e) = self.policy.max_cell_extent_m {
                    let cw = combined.max().x - combined.min().x;
                    let ch = combined.max().y - combined.min().y;
                    if cw > max_e + 1e-3 || ch > max_e + 1e-3 {
                        continue;
                    }
                }
                let pair = if a.cell.get() < b.cell.get() {
                    (a.cell, b.cell)
                } else {
                    (b.cell, a.cell)
                };
                let underloaded = a.entities.saturating_add(b.entities)
                    < self.policy.merge_entities
                    && a.tick_p99_us < self.policy.merge_tick_p99_us
                    && b.tick_p99_us < self.policy.merge_tick_p99_us;
                if underloaded {
                    active_pairs.insert(pair);
                    let since = *self.cold_pair_since.entry(pair).or_insert(now_s);
                    if now_s.saturating_sub(since) >= self.policy.merge_sustain_s {
                        self.cold_pair_since.remove(&pair);
                        busy_cells.insert(pair.0);
                        busy_cells.insert(pair.1);
                        actions.push(CellTopologyAction::Merge {
                            keep: pair.0,
                            remove: pair.1,
                            auth_space: a.auth_space,
                            combined,
                        });
                        break;
                    }
                }
            }
        }
        self.cold_pair_since.retain(|k, _| active_pairs.contains(k));
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_overloaded_cell_and_merges_quiet_siblings() {
        let mut ctrl = AutoSplitController::new(SplitMergePolicy::default());
        let space = AuthSpaceId::new(1);
        let root = Aabb::new(Vec3::new(0.0, 0.0, -100.0), Vec3::new(1000.0, 500.0, 500.0)).unwrap();
        let hot = CellLoadSample {
            cell: CellId::new(1),
            auth_space: space,
            bounds: root,
            entities: 600,
            tick_p99_us: 12_000,
        };

        assert!(ctrl.evaluate(&[hot], 0).is_empty());
        let acts = ctrl.evaluate(&[hot], 15);
        assert_eq!(acts.len(), 1);
        let CellTopologyAction::Split {
            parent,
            left,
            right,
            ..
        } = acts[0]
        else {
            panic!("expected Split");
        };
        assert_eq!(parent, CellId::new(1));
        assert_eq!(left.max().x, 500.0);
        assert_eq!(right.min().x, 500.0);

        // Now both children become quiet -> merge back into exact original Aabb after 60 s!
        let quiet = [
            CellLoadSample {
                cell: CellId::new(2),
                auth_space: space,
                bounds: left,
                entities: 40,
                tick_p99_us: 800,
            },
            CellLoadSample {
                cell: CellId::new(3),
                auth_space: space,
                bounds: right,
                entities: 50,
                tick_p99_us: 900,
            },
        ];
        assert!(ctrl.evaluate(&quiet, 20).is_empty());
        let merge = ctrl.evaluate(&quiet, 80);
        assert_eq!(
            merge,
            vec![CellTopologyAction::Merge {
                keep: CellId::new(2),
                remove: CellId::new(3),
                auth_space: space,
                combined: root,
            }]
        );
    }

    #[test]
    fn max_cell_extent_prevents_collapsing_idle_static_baseline_cells() {
        let policy = SplitMergePolicy {
            max_cell_extent_m: Some(2048.0),
            ..SplitMergePolicy::default()
        };
        let mut ctrl = AutoSplitController::new(policy);
        let space = AuthSpaceId::new(1);
        let a = Aabb::new(
            Vec3::new(0.0, 0.0, -100.0),
            Vec3::new(2048.0, 2048.0, 500.0),
        )
        .unwrap();
        let b = Aabb::new(
            Vec3::new(2048.0, 0.0, -100.0),
            Vec3::new(4096.0, 2048.0, 500.0),
        )
        .unwrap();
        let idle_static = vec![
            CellLoadSample {
                cell: CellId::new(1),
                auth_space: space,
                bounds: a,
                entities: 0,
                tick_p99_us: 0,
            },
            CellLoadSample {
                cell: CellId::new(2),
                auth_space: space,
                bounds: b,
                entities: 0,
                tick_p99_us: 0,
            },
        ];
        assert!(ctrl.evaluate(&idle_static, 0).is_empty());
        assert!(
            ctrl.evaluate(&idle_static, 120).is_empty(),
            "baseline 2048m static cells must never merge into 4096m on idle"
        );

        // Split half-cells (1024x2048 each) DO merge back up to 2048x2048 when quiet.
        let h1 = Aabb::new(
            Vec3::new(0.0, 0.0, -100.0),
            Vec3::new(1024.0, 2048.0, 500.0),
        )
        .unwrap();
        let h2 = Aabb::new(
            Vec3::new(1024.0, 0.0, -100.0),
            Vec3::new(2048.0, 2048.0, 500.0),
        )
        .unwrap();
        let split_quiet = vec![
            CellLoadSample {
                cell: CellId::new(10),
                auth_space: space,
                bounds: h1,
                entities: 0,
                tick_p99_us: 0,
            },
            CellLoadSample {
                cell: CellId::new(11),
                auth_space: space,
                bounds: h2,
                entities: 0,
                tick_p99_us: 0,
            },
        ];
        assert!(ctrl.evaluate(&split_quiet, 200).is_empty());
        assert_eq!(ctrl.evaluate(&split_quiet, 270).len(), 1);
    }
}
