// SPDX-License-Identifier: MIT OR Apache-2.0
//! Determinism: the same (map, scenario, agent count, seed) gives the same trajectory, bit for bit.

use std::sync::Arc;

use proptest::prelude::*;
use vn_mockworld::{AgentKind, MockMap, MockWorld, Scenario};

fn map() -> Arc<MockMap> {
    Arc::new(MockMap::builtin().unwrap())
}

#[test]
fn same_seed_same_trajectory_every_tick() {
    let m = map();
    for sc in Scenario::ALL {
        let mut a = MockWorld::new(m.clone(), sc, 60, 0xC0FFEE).unwrap();
        let mut b = MockWorld::new(m.clone(), sc, 60, 0xC0FFEE).unwrap();
        assert_eq!(a.digest(), b.digest(), "{sc}: initial state");
        for t in 0..450 {
            a.step();
            b.step();
            assert_eq!(a.digest(), b.digest(), "{sc}: diverged at tick {t}");
        }
        assert_eq!(a.agents(), b.agents(), "{sc}: full agent state");
    }
}

#[test]
fn different_seed_different_trajectory() {
    let m = map();
    for sc in Scenario::ALL {
        let mut a = MockWorld::new(m.clone(), sc, 40, 1).unwrap();
        let mut b = MockWorld::new(m.clone(), sc, 40, 2).unwrap();
        a.run(90);
        b.run(90);
        assert_ne!(a.digest(), b.digest(), "{sc}");
    }
}

#[test]
fn agents_do_not_depend_on_the_agent_count() {
    // Agent i draws only from stream (seed, i): a smaller run is a prefix of a larger one.
    let m = map();
    for sc in Scenario::ALL {
        let mut small = MockWorld::new(m.clone(), sc, 10, 77).unwrap();
        let mut large = MockWorld::new(m.clone(), sc, 35, 77).unwrap();
        small.run(300);
        large.run(300);
        assert_eq!(small.agents(), &large.agents()[..10], "{sc}");
    }
}

#[test]
fn clone_continues_identically() {
    let m = map();
    let mut a = MockWorld::new(m, Scenario::Mixed, 100, 5).unwrap();
    a.run(100);
    let mut b = a.clone();
    a.run(200);
    b.run(200);
    assert_eq!(a.digest(), b.digest());
}

/// Golden digests: pin the exact trajectories so an unintended change to the generator, kinematics or map data
/// fails CI. Update these values only together with an intentional change (and say so in the commit).
#[test]
fn golden_digests() {
    let m = map();
    let mut got = Vec::new();
    for sc in Scenario::ALL {
        let mut w = MockWorld::new(m.clone(), sc, 50, 42).unwrap();
        w.run(300);
        got.push((sc.name(), w.digest()));
    }
    let expected: &[(&str, u64)] = &GOLDEN;
    assert_eq!(
        got.as_slice(),
        expected,
        "golden digests changed: {got:#x?}"
    );
}

/// Recorded 2026-11-29 on x86_64 Linux, identical in debug and release builds.
const GOLDEN: [(&str, u64); 5] = [
    ("walk", 0x4256_1dd8_7eb7_c085),
    ("drive", 0xd0a2_7e0b_aeeb_8ce9),
    ("fly", 0xb0bd_f6b5_402e_f118),
    ("crowd", 0xc8cb_2e86_fd39_2dfd),
    ("mixed", 0x6d21_7da6_dcfc_529c),
];

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, .. ProptestConfig::default() })]

    /// For arbitrary seeds and sizes: runs are reproducible and honest agents respect their kinematic envelope.
    #[test]
    fn reproducible_and_within_envelope(seed: u64, n in 1usize..30, sc_idx in 0usize..5, ticks in 1u64..240) {
        let m = map();
        let sc = Scenario::ALL[sc_idx];
        let mut a = MockWorld::new(m.clone(), sc, n, seed).unwrap();
        let mut b = MockWorld::new(m.clone(), sc, n, seed).unwrap();
        let bounds = m.world.bounds;
        for _ in 0..ticks {
            a.step();
            b.step();
            for ag in a.agents() {
                let p = ag.pos();
                prop_assert!(bounds.contains(p.xy(), 1e-6), "agent {} left the world: {p:?}", ag.id());
                let v = ag.vel().len();
                // Chords of polyline corners are shorter than the arc, so |Δp/Δt| never exceeds the class speed.
                prop_assert!(v <= ag.class().v_max_mps() * (1.0 + 1e-9) + 1e-9, "agent {} at {v} m/s as {:?}", ag.id(), ag.class());
                if ag.kind() == AgentKind::Ped {
                    prop_assert!(m.is_walkable(p.xy()), "ped {} in water at {p:?}", ag.id());
                }
                if ag.kind() == AgentKind::Aircraft {
                    prop_assert!(p.z > m.world.ground_z && p.z <= m.world.ceiling_z);
                }
            }
        }
        prop_assert_eq!(a.digest(), b.digest());
    }
}
