// SPDX-License-Identifier: MIT OR Apache-2.0
//! Scenario coverage: each scenario does what ADR-0003 rev 4 §D15 needs from it on the shipped mockworld.

use std::sync::Arc;

use vn_mockworld::kinematics::Motion;
use vn_mockworld::{
    AgentKind, CrossingTracker, MockMap, MockWorld, P2, Scenario, SpeedClass, TICKS_PER_SECOND,
};

fn map() -> Arc<MockMap> {
    Arc::new(MockMap::builtin().unwrap())
}

/// Runs `secs` simulated seconds and returns the world and its crossing tracker.
fn run(sc: Scenario, n: usize, secs: u64, seed: u64) -> (MockWorld, CrossingTracker) {
    let mut w = MockWorld::new(map(), sc, n, seed).unwrap();
    let mut t = CrossingTracker::new(&w);
    for _ in 0..secs * TICKS_PER_SECOND {
        w.step();
        t.observe(&w);
    }
    (w, t)
}

#[test]
fn walk_peds_wander_inside_the_metro_and_cross_internal_borders() {
    let (w, t) = run(Scenario::Walk, 200, 120, 11);
    assert_eq!(w.count_kind(AgentKind::Ped), 200);
    let tot = t.totals();
    assert_eq!(tot.outside_ticks, 0, "R1: every position is in a Region");
    assert_eq!(
        tot.group_edges, 0,
        "peds on the metro island never cross the water channel"
    );
    assert!(
        tot.internal_borders >= 20,
        "internal border crossings: {}",
        tot.internal_borders
    );
    for i in 0..200 {
        let vmax = t.max_speed(i).unwrap();
        assert!(
            vmax <= SpeedClass::Walk.nominal_mps() + 1e-9,
            "ped {i}: {vmax} m/s"
        );
    }
    let moved = w
        .agents()
        .iter()
        .filter(|a| matches!(a.motion(), Motion::Wander(wd) if a.pos().xy().dist(wd.home) > 1.0))
        .count();
    assert!(moved >= 150, "only {moved} peds left their home");
    assert!(
        t.regions_visited().len() >= 5,
        "visited {:?}",
        t.regions_visited()
    );
}

#[test]
fn drive_vehicles_cross_borders_and_group_edges_at_70_mps() {
    // ADR-0003 §D15 S5: 200 vehicles at 70 m/s across borders and an edge.
    let (w, t) = run(Scenario::Drive, 200, 120, 12);
    assert_eq!(w.count_kind(AgentKind::Vehicle), 200);
    let tot = t.totals();
    assert_eq!(tot.outside_ticks, 0);
    assert_eq!(
        t.agents_with_region_change(),
        200,
        "every vehicle changes Region within 120 s"
    );
    let with_edge = t.agents_with_group_edge();
    assert!(
        with_edge >= 150,
        "only {with_edge}/200 vehicles crossed a group edge"
    );
    assert!(tot.internal_borders > 0 && tot.group_edges > 0, "{tot:?}");
    let mut cruising = 0;
    for i in 0..200 {
        let vmax = t.max_speed(i).unwrap();
        assert!(vmax <= 70.0 + 1e-9, "vehicle {i}: {vmax} m/s");
        if vmax >= 69.9 {
            cruising += 1;
        }
    }
    assert!(
        cruising >= 190,
        "only {cruising}/200 vehicles reached 70 m/s"
    );
}

#[test]
fn fly_aircraft_cross_the_map_at_250_mps() {
    // S6: 50 aircraft at 250 m/s.
    let (w, t) = run(Scenario::Fly, 50, 120, 13);
    assert_eq!(w.count_kind(AgentKind::Aircraft), 50);
    let tot = t.totals();
    assert_eq!(tot.outside_ticks, 0, "aircraft belong to the Region below");
    assert_eq!(t.agents_with_region_change(), 50);
    assert_eq!(t.agents_with_group_edge(), 50);
    let m = w.map();
    for a in w.agents() {
        let z = a.pos().z - m.world.ground_z;
        assert!(z == 300.0 || z == 450.0, "aircraft {} at {z} m", a.id());
    }
    for i in 0..50 {
        let vmax = t.max_speed(i).unwrap();
        assert!(
            (249.9..=250.0 + 1e-9).contains(&vmax),
            "aircraft {i}: {vmax} m/s"
        );
    }
    assert!(
        t.regions_visited().len() >= 10,
        "visited {:?}",
        t.regions_visited()
    );
}

#[test]
fn crowd_gathers_inside_the_venue() {
    // S3-style gathering: everyone ends inside the 100 m venue (≥ 99%), having arrived and slowed to walking.
    let (w, t) = run(Scenario::CrowdGather, 400, 180, 14);
    let venue = &w.map().venues[0];
    let inside = w
        .agents()
        .iter()
        .filter(|a| a.pos().xy().dist(venue.pos) <= venue.radius_m + 0.5)
        .count();
    assert!(inside * 100 >= 400 * 99, "{inside}/400 inside the venue");
    let arrived = w
        .agents()
        .iter()
        .filter(|a| matches!(a.motion(), Motion::Gather { arrived: true, .. }))
        .count();
    assert!(arrived * 100 >= 400 * 99, "{arrived}/400 arrived");
    for (i, a) in w.agents().iter().enumerate() {
        assert!(t.max_speed(i).unwrap() <= SpeedClass::Jog.nominal_mps() + 1e-9);
        if matches!(a.motion(), Motion::Gather { arrived: true, .. }) {
            assert_eq!(a.class(), SpeedClass::Walk);
        }
    }
    // The crowd starts outside the venue.
    let start = MockWorld::new(map(), Scenario::CrowdGather, 400, 14).unwrap();
    assert!(
        start
            .agents()
            .iter()
            .all(|a| a.pos().xy().dist(venue.pos) >= venue.radius_m + 49.0)
    );
}

#[test]
fn mixed_has_the_documented_split() {
    let (w, t) = run(Scenario::Mixed, 200, 30, 15);
    assert_eq!(w.count_kind(AgentKind::Ped), 120);
    assert_eq!(w.count_kind(AgentKind::Vehicle), 60);
    assert_eq!(w.count_kind(AgentKind::Aircraft), 20);
    assert_eq!(t.totals().outside_ticks, 0);
    // Every road class is used.
    let classes: std::collections::BTreeSet<_> = w.agents().iter().map(|a| a.class()).collect();
    for c in [
        SpeedClass::DriveStreet,
        SpeedClass::DriveArterial,
        SpeedClass::DriveExpressway,
        SpeedClass::Fly,
    ] {
        assert!(classes.contains(&c), "{c:?} missing");
    }
}

#[test]
fn scale_thousands_of_agents() {
    // The bot harness drives thousands of agents per process; the world must build and step them quickly.
    let mut w = MockWorld::new(map(), Scenario::Mixed, 5000, 16).unwrap();
    let started = std::time::Instant::now();
    w.run(30);
    let per_tick = started.elapsed() / 30;
    assert_eq!(w.agents().len(), 5000);
    // Generous bound (debug build, shared CI machine): the real budget is checked by the bot's tick histogram.
    assert!(
        per_tick.as_millis() < 500,
        "{per_tick:?} per tick for 5000 agents"
    );
}

#[test]
fn region_lookup_matches_the_layout() {
    let m = map();
    let at = |x, y| m.region_at(P2::new(x, y)).map(|r| r.id.get());
    assert_eq!(at(-1500.0, 1000.0), Some(1));
    assert_eq!(at(0.0, 1000.0), Some(2));
    assert_eq!(at(1500.0, 1000.0), Some(3));
    assert_eq!(at(-1000.0, 0.0), Some(4));
    assert_eq!(at(1000.0, 0.0), Some(5));
    assert_eq!(at(-1500.0, -1000.0), Some(6));
    assert_eq!(at(0.0, -1000.0), Some(7));
    assert_eq!(at(1500.0, -1000.0), Some(8));
    assert_eq!(at(-4000.0, 5000.0), Some(9));
    assert_eq!(at(4000.0, 5000.0), Some(10));
    assert_eq!(at(-5000.0, 0.0), Some(11));
    assert_eq!(at(-4000.0, -5000.0), Some(12));
    assert_eq!(at(4000.0, -5000.0), Some(13));
    assert_eq!(at(5000.0, 0.0), Some(14));
    assert_eq!(at(9000.0, 0.0), None);
}
