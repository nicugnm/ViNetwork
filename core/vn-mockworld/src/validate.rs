// SPDX-License-Identifier: MIT OR Apache-2.0
//! The map validator: the policy rules of contracts §2.1 / §2.3 and ADR-0003 rev 4 §D1 that a CI run checks.
//!
//! | Rule id | Source | Check |
//! |---|---|---|
//! | `R1-area`, `R1-cover` | contracts R1 | Regions tile the world: areas sum to the world area and every sample point lies in exactly one Region |
//! | `MEET4` | ADR-0003 §D1 | no land point where ≥ 4 Regions meet |
//! | `R3` (warning) | contracts R3 | a Region's expected peak share ≤ 10% of the world target |
//! | `G4-cover` | contracts G4 | every edge of a group with `l_max > 1` is covered by chokepoints |
//! | `G4-strip` | contracts G4 | approach strip ≥ max(250 m, longest chokepoint on the group's edges) |
//! | `G4-clear` | contracts G4 | spawns and venues keep ≥ 300 m from group edges |
//! | `G7` | contracts G7 | ≥ 2 groups including a multi-Region one |
//! | `V9` | contracts V9 | the interest radius (400 m) never meets more than 4 groups |
//! | `SEAM-ANGLE` | ADR-0003 §D1 | expressways and arterials cross group edges at large angles (≥ 60° [INVENTED]) |
//! | `SPAWN` | this crate | spawns lie in a Region; ped and vehicle spawns not in water |
//!
//! Sampled rules (R1-cover, V9) use a grid offset by a non-round amount so samples avoid exact borders; they are
//! a CI approximation of the exact geometric rule.

use std::collections::BTreeSet;

use crate::geom::{P2, Segment, covered_length};
use crate::map::{MockMap, RoadClass, SpawnKind};

/// One validator finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Rule id (see the module table).
    pub rule: &'static str,
    /// Human-readable detail.
    pub message: String,
}

/// The validator's output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationReport {
    /// Rule violations (a CI failure).
    pub errors: Vec<Finding>,
    /// SHOULD-level findings.
    pub warnings: Vec<Finding>,
}

impl ValidationReport {
    /// True if there are no errors.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
    /// True if an error with this rule id was reported.
    #[must_use]
    pub fn has_error(&self, rule: &str) -> bool {
        self.errors.iter().any(|f| f.rule == rule)
    }
    fn err(&mut self, rule: &'static str, message: String) {
        self.errors.push(Finding { rule, message });
    }
    fn warn(&mut self, rule: &'static str, message: String) {
        self.warnings.push(Finding { rule, message });
    }
}

/// Validator parameters. Defaults are the contracts' numbers (all [INVENTED] budgets).
#[derive(Debug, Clone, PartialEq)]
pub struct ValidateOptions {
    /// Enforce G7 (the repo's mockworld must; other worlds need not).
    pub require_g7: bool,
    /// Sample grid step for R1-cover and V9 (m).
    pub sample_step_m: f64,
    /// Interest radius R (ADR-0003 §D9: 400 m).
    pub interest_radius_m: f64,
    /// V9 limit (4 groups).
    pub max_groups_in_range: usize,
    /// G4 clearance of spawns and venues from group edges (300 m).
    pub spawn_clearance_m: f64,
    /// G4 minimum approach strip (250 m).
    pub min_strip_m: f64,
    /// Minimum angle between a highway and a group edge it crosses (60°, [INVENTED] reading of "large angles").
    pub min_seam_angle_deg: f64,
    /// R3 maximum expected peak share (10%).
    pub r3_max_share: f64,
    /// Uncovered group-edge length tolerated by G4-cover (m).
    pub cover_tolerance_m: f64,
}

impl Default for ValidateOptions {
    fn default() -> Self {
        Self {
            require_g7: true,
            sample_step_m: 100.0,
            interest_radius_m: 400.0,
            max_groups_in_range: 4,
            spawn_clearance_m: 300.0,
            min_strip_m: 250.0,
            min_seam_angle_deg: 60.0,
            r3_max_share: 0.10,
            cover_tolerance_m: 1.0,
        }
    }
}

/// Maximum findings reported per sampled rule (keeps reports readable).
const MAX_SAMPLE_FINDINGS: usize = 8;

/// Runs every rule.
#[must_use]
pub fn validate(map: &MockMap, opts: &ValidateOptions) -> ValidationReport {
    let mut rep = ValidationReport::default();
    check_r1(map, opts, &mut rep);
    check_meet4(map, &mut rep);
    check_r3(map, opts, &mut rep);
    check_g4(map, opts, &mut rep);
    check_g7(map, opts, &mut rep);
    check_v9(map, opts, &mut rep);
    check_seam_angles(map, opts, &mut rep);
    check_spawns(map, &mut rep);
    rep
}

/// Grid sample points over the world, offset so they avoid round-number borders.
fn samples(map: &MockMap, step: f64) -> Vec<P2> {
    let b = map.world.bounds;
    let step = if step.is_finite() && step >= 1.0 {
        step
    } else {
        100.0
    };
    let offset = step * 0.373;
    let mut out = Vec::new();
    let mut y = b.min.y + offset;
    while y < b.max.y {
        let mut x = b.min.x + offset;
        while x < b.max.x {
            out.push(P2::new(x, y));
            x += step;
        }
        y += step;
    }
    out
}

fn check_r1(map: &MockMap, opts: &ValidateOptions, rep: &mut ValidationReport) {
    let world_area = map.world.bounds.area();
    let sum: f64 = map.regions.iter().map(|r| r.polygon.area()).sum();
    if (sum - world_area).abs() > world_area * 1e-9 + 1.0 {
        rep.err(
            "R1-area",
            format!("Region areas sum to {sum:.1} m² but the world is {world_area:.1} m² (gap or overlap)"),
        );
    }
    let mut bad = 0usize;
    for p in samples(map, opts.sample_step_m) {
        let n = map.regions.iter().filter(|r| r.polygon.contains(p)).count();
        if n != 1 {
            bad += 1;
            if bad <= MAX_SAMPLE_FINDINGS {
                rep.err(
                    "R1-cover",
                    format!(
                        "point ({:.1}, {:.1}) lies in {n} Regions (must be exactly 1)",
                        p.x, p.y
                    ),
                );
            }
        }
    }
    if bad > MAX_SAMPLE_FINDINGS {
        rep.err("R1-cover", format!("... {bad} sample points in total"));
    }
}

fn check_meet4(map: &MockMap, rep: &mut ValidationReport) {
    let mut seen: BTreeSet<(i64, i64)> = BTreeSet::new();
    for r in &map.regions {
        for &v in r.polygon.points() {
            // Deduplicate shared vertices at centimetre resolution.
            let key = ((v.x * 100.0).round() as i64, (v.y * 100.0).round() as i64);
            if !seen.insert(key) || map.is_water(v) {
                continue;
            }
            let n = map
                .regions
                .iter()
                .filter(|o| o.polygon.contains_closed(v, 0.01))
                .count();
            if n >= 4 {
                rep.err(
                    "MEET4",
                    format!("{n} Regions meet at land point ({:.1}, {:.1})", v.x, v.y),
                );
            }
        }
    }
}

fn check_r3(map: &MockMap, opts: &ValidateOptions, rep: &mut ValidationReport) {
    for r in &map.regions {
        if let Some(s) = r.expected_peak_share
            && s > opts.r3_max_share
        {
            rep.warn(
                "R3",
                format!(
                    "Region {} ({}) expects {:.1}% of the world peak (SHOULD be ≤ {:.1}%)",
                    r.id,
                    r.name,
                    s * 100.0,
                    opts.r3_max_share * 100.0
                ),
            );
        }
    }
}

/// Chokepoints lying on `edge`, as `(start_m, end_m)` intervals along it plus their physical lengths.
fn chokepoints_on(map: &MockMap, edge: &Segment) -> (Vec<(f64, f64)>, f64) {
    let mut intervals = Vec::new();
    let mut longest = 0.0f64;
    for c in &map.chokepoints {
        if edge
            .collinear_overlap(&c.segment, crate::map::EDGE_EPS_M)
            .is_some()
        {
            intervals.push((edge.project_m(c.segment.a), edge.project_m(c.segment.b)));
            longest = longest.max(c.length_m);
        }
    }
    (intervals, longest)
}

fn check_g4(map: &MockMap, opts: &ValidateOptions, rep: &mut ValidationReport) {
    for g in &map.groups {
        if g.l_max <= 1 {
            continue;
        }
        let mut longest = 0.0f64;
        for e in map
            .group_edges()
            .iter()
            .filter(|e| e.group_a == g.id || e.group_b == g.id)
        {
            let (intervals, l) = chokepoints_on(map, &e.segment);
            longest = longest.max(l);
            let len = e.segment.length();
            let uncovered = len - covered_length(intervals, len);
            if uncovered > opts.cover_tolerance_m {
                rep.err(
                    "G4-cover",
                    format!(
                        "group {} ({}) edge between Regions {} and {} from ({:.0}, {:.0}) to ({:.0}, {:.0}) has {uncovered:.1} m without a chokepoint",
                        g.id, g.name, e.region_a, e.region_b, e.segment.a.x, e.segment.a.y, e.segment.b.x, e.segment.b.y
                    ),
                );
            }
        }
        let need = longest.max(opts.min_strip_m);
        if g.approach_strip_m + 1e-9 < need {
            rep.err(
                "G4-strip",
                format!(
                    "group {} ({}) approach strip {:.0} m is shorter than {need:.0} m (longest chokepoint or 250 m)",
                    g.id, g.name, g.approach_strip_m
                ),
            );
        }
    }
    for s in &map.spawns {
        let d = map.distance_to_group_edge(s.pos.xy());
        if d < opts.spawn_clearance_m {
            rep.err(
                "G4-clear",
                format!(
                    "spawn {} is {d:.0} m from a group edge (needs ≥ {:.0} m)",
                    s.id, opts.spawn_clearance_m
                ),
            );
        }
    }
    for v in &map.venues {
        let d = map.distance_to_group_edge(v.pos) - v.radius_m;
        if d < opts.spawn_clearance_m {
            rep.err(
                "G4-clear",
                format!(
                    "venue {} edge is {d:.0} m from a group edge (needs ≥ {:.0} m)",
                    v.id, opts.spawn_clearance_m
                ),
            );
        }
    }
}

fn check_g7(map: &MockMap, opts: &ValidateOptions, rep: &mut ValidationReport) {
    if !opts.require_g7 {
        return;
    }
    let multi = map.groups.iter().any(|g| g.regions.len() >= 2);
    if map.groups.len() < 2 || !multi {
        rep.err(
            "G7",
            format!(
                "the mockworld needs ≥ 2 layer groups including a multi-Region one (has {} groups, multi-Region: {multi})",
                map.groups.len()
            ),
        );
    }
}

fn check_v9(map: &MockMap, opts: &ValidateOptions, rep: &mut ValidationReport) {
    let mut bad = 0usize;
    for p in samples(map, opts.sample_step_m) {
        let groups: BTreeSet<_> = map
            .regions
            .iter()
            .filter(|r| {
                r.polygon.bbox().contains(p, opts.interest_radius_m)
                    && r.polygon.distance_to(p) <= opts.interest_radius_m
            })
            .filter_map(|r| map.group_of(r.id))
            .collect();
        if groups.len() > opts.max_groups_in_range {
            bad += 1;
            if bad <= MAX_SAMPLE_FINDINGS {
                rep.err(
                    "V9",
                    format!(
                        "the {:.0} m interest radius at ({:.0}, {:.0}) meets {} groups (max {})",
                        opts.interest_radius_m,
                        p.x,
                        p.y,
                        groups.len(),
                        opts.max_groups_in_range
                    ),
                );
            }
        }
    }
}

fn check_seam_angles(map: &MockMap, opts: &ValidateOptions, rep: &mut ValidationReport) {
    for road in map
        .roads
        .iter()
        .filter(|r| matches!(r.class, RoadClass::Expressway | RoadClass::Arterial))
    {
        let pts = &road.points;
        let closing = if road.closed {
            pts.last().copied().zip(pts.first().copied())
        } else {
            None
        };
        let segs = pts
            .windows(2)
            .filter_map(|w| match w {
                [a, b] => Some((*a, *b)),
                _ => None,
            })
            .chain(closing)
            .map(|(a, b)| Segment::new(a, b));
        for seg in segs {
            for e in map.group_edges() {
                if seg.intersection(&e.segment).is_none() {
                    continue;
                }
                if let Some(angle) = seg.crossing_angle_deg(&e.segment)
                    && angle < opts.min_seam_angle_deg
                {
                    rep.err(
                        "SEAM-ANGLE",
                        format!(
                            "road {} crosses the group edge between Regions {} and {} at {angle:.0}° (needs ≥ {:.0}°)",
                            road.id, e.region_a, e.region_b, opts.min_seam_angle_deg
                        ),
                    );
                }
            }
        }
    }
}

fn check_spawns(map: &MockMap, rep: &mut ValidationReport) {
    for s in &map.spawns {
        let p = s.pos.xy();
        if map.region_at(p).is_none() {
            rep.err("SPAWN", format!("spawn {} is in no Region", s.id));
        }
        if matches!(s.kind, SpawnKind::Ped | SpawnKind::Vehicle) && map.is_water(p) {
            rep.err("SPAWN", format!("{:?} spawn {} is in water", s.kind, s.id));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map::BUILTIN_MAP_TOML;

    fn report_for(text: &str) -> ValidationReport {
        let m = MockMap::parse(text).unwrap();
        validate(&m, &ValidateOptions::default())
    }

    #[test]
    fn builtin_map_passes_every_rule() {
        let rep = report_for(BUILTIN_MAP_TOML);
        assert!(rep.is_ok(), "errors: {:#?}", rep.errors);
        assert!(rep.warnings.is_empty(), "warnings: {:#?}", rep.warnings);
    }

    #[test]
    fn gap_in_tiling_fails_r1() {
        // Shrink Region 14 (East Bay) so it no longer reaches x = 8000.
        let text = BUILTIN_MAP_TOML.replace(
            "polygon = [[2200.0, -1700.0], [8000.0, -1700.0], [8000.0, 1700.0], [2200.0, 1700.0]]",
            "polygon = [[2200.0, -1700.0], [7000.0, -1700.0], [7000.0, 1700.0], [2200.0, 1700.0]]",
        );
        assert_ne!(text, BUILTIN_MAP_TOML);
        let rep = report_for(&text);
        assert!(rep.has_error("R1-area"));
        assert!(rep.has_error("R1-cover"));
    }

    #[test]
    fn missing_chokepoint_fails_g4() {
        // Shorten the west channel chokepoint so the west edge north of y = 0 is uncovered.
        let text = BUILTIN_MAP_TOML.replace(
            "a = [-2200.0, -1700.0]\nb = [-2200.0, 1700.0]",
            "a = [-2200.0, -1700.0]\nb = [-2200.0, 0.0]",
        );
        assert_ne!(text, BUILTIN_MAP_TOML);
        let rep = report_for(&text);
        assert!(rep.has_error("G4-cover"), "{:#?}", rep.errors);
    }

    #[test]
    fn short_strip_fails_g4() {
        let text =
            BUILTIN_MAP_TOML.replacen("approach_strip_m = 600.0", "approach_strip_m = 300.0", 1);
        let rep = report_for(&text);
        assert!(rep.has_error("G4-strip"));
    }

    #[test]
    fn spawn_near_edge_fails_g4_clearance() {
        let text =
            BUILTIN_MAP_TOML.replace("pos = [-4400.0, 300.0, 0.0]", "pos = [-2400.0, 300.0, 0.0]");
        let rep = report_for(&text);
        assert!(rep.has_error("G4-clear"));
    }

    #[test]
    fn four_way_land_meeting_fails() {
        // Move the north-row border at x = -700 to x = 0, where the middle row's border already is:
        // (0, 600) becomes a land point where Regions 1, 2, 4 and 5 meet.
        let text = BUILTIN_MAP_TOML
            .replace(
                "polygon = [[-2200.0, 600.0], [-700.0, 600.0], [-700.0, 1700.0], [-2200.0, 1700.0]]",
                "polygon = [[-2200.0, 600.0], [0.0, 600.0], [0.0, 1700.0], [-2200.0, 1700.0]]",
            )
            .replace(
                "polygon = [[-700.0, 600.0], [800.0, 600.0], [800.0, 1700.0], [-700.0, 1700.0]]",
                "polygon = [[0.0, 600.0], [800.0, 600.0], [800.0, 1700.0], [0.0, 1700.0]]",
            );
        let rep = report_for(&text);
        assert!(rep.has_error("MEET4"), "{:#?}", rep.errors);
        assert!(!rep.has_error("R1-area"));
    }

    #[test]
    fn g7_needs_a_multi_region_group() {
        let mut m = MockMap::builtin().unwrap();
        m.groups.retain(|g| g.regions.len() == 1);
        let rep = validate(&m, &ValidateOptions::default());
        assert!(rep.has_error("G7"));
        let rep = validate(
            &m,
            &ValidateOptions {
                require_g7: false,
                ..ValidateOptions::default()
            },
        );
        assert!(!rep.has_error("G7"));
    }

    #[test]
    fn v9_counts_groups_in_range() {
        let m = MockMap::builtin().unwrap();
        let rep = validate(
            &m,
            &ValidateOptions {
                max_groups_in_range: 2,
                ..ValidateOptions::default()
            },
        );
        assert!(
            rep.has_error("V9"),
            "corners where 3 groups meet must exceed a limit of 2"
        );
    }

    #[test]
    fn shallow_seam_angle_fails() {
        let text = BUILTIN_MAP_TOML.replace(
            "points = [[-6000.0, -4000.0], [300.0, -4000.0]]",
            "points = [[-6000.0, -4000.0], [-200.0, -4000.0], [300.0, -1900.0]]",
        );
        let rep = report_for(&text);
        assert!(rep.has_error("SEAM-ANGLE"), "{:#?}", rep.errors);
    }

    #[test]
    fn r3_warns() {
        let text = BUILTIN_MAP_TOML.replacen(
            "expected_peak_share = 0.075",
            "expected_peak_share = 0.2",
            1,
        );
        let rep = report_for(&text);
        assert!(rep.is_ok());
        assert_eq!(rep.warnings.len(), 1);
        assert_eq!(rep.warnings[0].rule, "R3");
    }

    #[test]
    fn spawn_in_water_fails() {
        let text = BUILTIN_MAP_TOML.replace("pos = [50.0, 650.0, 0.0]", "pos = [0.0, 1500.0, 0.0]");
        let rep = report_for(&text);
        assert!(rep.has_error("SPAWN"));
    }
}
