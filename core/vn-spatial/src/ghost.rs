// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ghost strips, hysteresis and handoff targets (ADR-0003 §D4, §D6; contracts A3 dilated bounds).
//!
//! Speed-dependent margins use the **server-derived** speed v_d (contracts V8), never a reported velocity:
//!
//! | Quantity | Rule (ADR-0003 §D6) | 0 m/s | 70 m/s | 250 m/s |
//! |---|---|---|---|---|
//! | Hysteresis H | max(32 m, 0.5 s × v_d) | 32 m | 35 m | 125 m |
//! | Ghost lead G | max(100 m, 2 s × v_d) | 100 m | 140 m | 500 m |
//!
//! An entity is ghosted to every other Cell of its Space whose box lies within G of it; authority moves (a handoff)
//! only once it is more than H outside its authority Cell (`crossing past H`). Cells of different Regions of the same
//! Space are ordinary neighbours (ADR-0003 §D6, G3).

use vn_types::{CellId, SpaceId};

use crate::geom::Vec2;
use crate::partition::PartitionMap;

/// Margins for ghosting and handoff. Defaults are ADR-0003 §D6's `[INVENTED]` values.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GhostPolicy {
    /// Minimum ghost lead G (m).
    pub ghost_min_m: f64,
    /// Ghost lead per unit of speed (s).
    pub ghost_lead_s: f64,
    /// Minimum hysteresis H (m).
    pub hysteresis_min_m: f64,
    /// Hysteresis per unit of speed (s).
    pub hysteresis_lead_s: f64,
    /// Extra dilation inside approach strips (contracts A3: 300 m), used by the A3 bounds check.
    pub approach_strip_extra_m: f64,
}

impl Default for GhostPolicy {
    fn default() -> Self {
        Self {
            ghost_min_m: 100.0,
            ghost_lead_s: 2.0,
            hysteresis_min_m: 32.0,
            hysteresis_lead_s: 0.5,
            approach_strip_extra_m: 300.0,
        }
    }
}

fn speed_or_zero(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

impl GhostPolicy {
    /// Ghost lead G for server-derived speed `v_d` (m/s).
    pub fn ghost_width(&self, v_d: f64) -> f64 {
        self.ghost_min_m.max(self.ghost_lead_s * speed_or_zero(v_d))
    }
    /// Hysteresis H for server-derived speed `v_d` (m/s).
    pub fn hysteresis(&self, v_d: f64) -> f64 {
        self.hysteresis_min_m
            .max(self.hysteresis_lead_s * speed_or_zero(v_d))
    }
    /// The A3 bounds dilation for an entity: H, plus the approach-strip allowance if it is in one.
    pub fn a3_dilation(&self, v_d: f64, in_approach_strip: bool) -> f64 {
        let h = self.hysteresis(v_d);
        if in_approach_strip {
            h + self.approach_strip_extra_m
        } else {
            h
        }
    }
}

/// Cells of `space` other than `owner` that must receive a ghost of an entity at `p` (within `ghost_width`).
pub fn ghost_targets(
    map: &PartitionMap,
    space: SpaceId,
    owner: CellId,
    p: Vec2,
    ghost_width: f64,
    out: &mut Vec<CellId>,
) {
    map.cells_near(space, p, ghost_width, out);
    out.retain(|c| *c != owner);
}

/// The Cell that should take authority of an entity at `p` currently held by `owner`, if it crossed past H.
///
/// Returns `None` while the entity is inside `owner` or within `hysteresis` metres of it, or outside every Cell.
pub fn handoff_target(
    map: &PartitionMap,
    space: SpaceId,
    owner: CellId,
    p: Vec2,
    hysteresis: f64,
) -> Option<CellId> {
    let target = map.cell_at(space, p)?;
    if target == owner {
        return None;
    }
    // During an active M4 Cell split or merge transition, a newer replacement Cell (strictly higher CellId)
    // overlaps `owner` with positive interior area; hand off immediately without border hysteresis so entities
    // drain out of the retiring Cell via the standard RTJ Offer/Accept/Commit protocol.
    if target.get() > owner.get()
        && let (Some(oe), Some(te)) = (map.cell(owner), map.cell(target))
    {
        let ox = oe.bounds.max.x.min(te.bounds.max.x) - oe.bounds.min.x.max(te.bounds.min.x);
        let oy = oe.bounds.max.y.min(te.bounds.max.y) - oe.bounds.min.y.max(te.bounds.min.y);
        if ox > 1e-6 && oy > 1e-6 {
            return Some(target);
        }
    }
    let d = map.distance_to_cell(owner, p)?;
    if d > hysteresis { Some(target) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::SequentialIds;
    use crate::world::{WorldMap, tests::sample};
    use std::sync::Arc;

    #[test]
    fn margins_match_adr_table() {
        let g = GhostPolicy::default();
        assert_eq!(g.hysteresis(0.0), 32.0);
        assert_eq!(g.hysteresis(70.0), 35.0);
        assert_eq!(g.hysteresis(250.0), 125.0);
        assert_eq!(g.ghost_width(0.0), 100.0);
        assert_eq!(g.ghost_width(70.0), 140.0);
        assert_eq!(g.ghost_width(250.0), 500.0);
        assert_eq!(g.ghost_width(f64::NAN), 100.0);
        assert_eq!(g.a3_dilation(0.0, true), 332.0);
    }

    #[test]
    fn ghosts_and_handoff_at_border() {
        let w = Arc::new(WorldMap::build(&sample()).unwrap());
        let m = PartitionMap::build_static(w, &mut SequentialIds::default()).unwrap();
        let a = m.cell_at(SpaceId::BASE, Vec2::new(100.0, 100.0)).unwrap();
        let b = m.cell_at(SpaceId::BASE, Vec2::new(300.0, 100.0)).unwrap();
        let mut out = Vec::new();
        // 50 m from the A/B border (x = 256): ghosted to B, not handed off.
        ghost_targets(
            &m,
            SpaceId::BASE,
            a,
            Vec2::new(206.0, 100.0),
            100.0,
            &mut out,
        );
        assert!(out.contains(&b) && !out.contains(&a));
        // Inside B but within H of A: stays.
        assert_eq!(
            handoff_target(&m, SpaceId::BASE, a, Vec2::new(280.0, 100.0), 32.0),
            None
        );
        // Past H: hand off to B.
        assert_eq!(
            handoff_target(&m, SpaceId::BASE, a, Vec2::new(290.0, 100.0), 32.0),
            Some(b)
        );
    }
}
