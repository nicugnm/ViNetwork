// SPDX-License-Identifier: MIT OR Apache-2.0
//! Handoff safety under crashes (contracts C5; ADR-0003 §D15 M1 exit): no duplicate authority, no lost entity.
//!
//! "Lost" means an entity that appeared in some committed checkpoint batch (record or Offer copy) does not exist
//! exactly once after recovery settled. Entities created < C before a crash and never checkpointed may be lost
//! (RES-16) and are not counted: they never reached the store.
#![cfg(feature = "testkit")]

use proptest::prelude::*;
use vn_cell_worker::testkit::{Sim, SimConfig, Violation};
use vn_types::TickSpan;

const SETTLE: u64 = 30 * 30;

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

fn settle_and_check(sim: &mut Sim) {
    sim.run(SETTLE);
    sim.check_no_loss();
    assert!(sim.violations.is_empty(), "{:#?}", sim.violations);
    // Every entity that is ACTIVE is ACTIVE once (the invariant was also checked every tick).
    assert!(sim.active_entities().values().all(|n| *n == 1));
    let _ = Violation::Lost {
        entity: vn_types::EntityId::MIN,
        copies: 0,
    };
}

#[test]
fn single_worker_crash_recovers_every_committed_entity() {
    let mut sim = Sim::new(SimConfig {
        seed: 7,
        ..SimConfig::default()
    });
    sim.run(30 * 20);
    let before = sim.present_entities().len();
    let victim = sim.random_worker().unwrap();
    sim.crash(victim);
    sim.run(30 * 15);
    settle_and_check(&mut sim);
    assert!(sim.cm.stats.sweeps >= 1);
    assert!(
        sim.cm.stats.resolves >= 1,
        "entities of the dead worker were restored by Resolve"
    );
    // Counted as present in any state: with the Commit hop (rev 4.2) an entity may be ARRIVING (its source already
    // removed it) at the instant of the census; `check_no_loss` above already proved each exists exactly once.
    assert_eq!(
        sim.present_entities().len(),
        before,
        "all entities back (all were checkpointed)"
    );
    let bad = sim.events_of(&[
        "repl.pair_violation",
        "repl.resolve_fail",
        "repl.unseen_id_reject",
    ]);
    assert!(bad.is_empty(), "honest recovery raised {bad:?}");
}

/// Kill the target of a handoff at 0.5C and 0.9C after the arrival (contracts C5 chaos points).
#[test]
fn kill_target_at_half_and_nine_tenths_c_after_arrival() {
    for frac in [0.5f64, 0.9] {
        let mut sim = Sim::new(SimConfig {
            seed: 11,
            ..SimConfig::default()
        });
        sim.run(30 * 8);
        // Wait for the next arrival anywhere and remember the target's node.
        let accepts = |s: &Sim| s.counts.get("Accept").copied().unwrap_or(0);
        let a0 = accepts(&sim);
        let mut guard = 0;
        while accepts(&sim) == a0 && guard < 30 * 60 {
            sim.step();
            guard += 1;
        }
        assert!(accepts(&sim) > a0, "no arrival happened");
        // The target is the cell that most recently created an incoming RTJ entry.
        let target = sim
            .workers
            .iter()
            .flat_map(|(n, w)| w.cells().map(move |c| (*n, c)))
            .filter(|(_, c)| c.rtj().sizes().1 > 0)
            .map(|(n, _)| n)
            .next()
            .unwrap();
        let c = sim.config().checkpoint_interval.get() as f64;
        sim.run((c * frac) as u64);
        sim.crash(target);
        sim.run(30 * 15);
        settle_and_check(&mut sim);
    }
}

#[test]
fn whole_world_power_cut_loses_no_checkpointed_entity() {
    let mut sim = Sim::new(SimConfig {
        seed: 23,
        ..SimConfig::default()
    });
    sim.run(30 * 30);
    let committed = sim.store.ever_committed.len();
    assert!(committed > 0);
    sim.cold_start(3);
    sim.run(30 * 10);
    settle_and_check(&mut sim);
    assert_eq!(
        sim.cm.stats.contested, 0,
        "pair evidence decided every entity"
    );
}

#[derive(Debug, Clone)]
enum Chaos {
    Crash { at: u64 },
    CrashRestart { at: u64, after: u64 },
    PowerCut { at: u64 },
}

fn arb_chaos() -> impl Strategy<Value = Chaos> {
    prop_oneof![
        3 => (60u64..1500).prop_map(|at| Chaos::Crash { at }),
        3 => (60u64..1500, 1u64..300).prop_map(|(at, after)| Chaos::CrashRestart { at, after }),
        1 => (300u64..1500).prop_map(|at| Chaos::PowerCut { at }),
    ]
}

proptest! {
    // Each case simulates ≈80 s of a 64-Cell cluster; keep the count moderate for CI (override PROPTEST_CASES).
    // Deterministic by default; `VN_CHAOS_CASES` / `VN_CHAOS_SEED` widen the exploration for soak runs.
    #![proptest_config(ProptestConfig {
        cases: env_u64("VN_CHAOS_CASES").map_or(12, |n| n as u32),
        rng_seed: proptest::test_runner::RngSeed::Fixed(env_u64("VN_CHAOS_SEED").unwrap_or(0x2cd2_8545)),
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_no_duplicate_no_loss_across_random_crash_points(
        seed in 1u64..u64::MAX,
        plan in proptest::collection::vec(arb_chaos(), 1..4),
    ) {
        let mut sim = Sim::new(SimConfig { seed, workers: 4, ..SimConfig::default() });
        let mut events: Vec<(u64, u8, u64)> = plan
            .iter()
            .map(|c| match c {
                Chaos::Crash { at } => (*at, 0, 0),
                Chaos::CrashRestart { at, after } => (*at, 1, *after),
                Chaos::PowerCut { at } => (*at, 2, 0),
            })
            .collect();
        events.sort();
        let mut restarts: Vec<u64> = Vec::new();
        for t in 0..1800u64 {
            for (at, kind, after) in &events {
                if *at == t {
                    match kind {
                        0 | 1 => {
                            // Keep at least one worker alive (a whole-world loss is the PowerCut case).
                            if sim.workers.len() > 1 && let Some(v) = sim.random_worker() {
                                sim.crash(v);
                                if *kind == 1 { restarts.push(t + after); }
                            }
                        }
                        _ => sim.cold_start(3),
                    }
                }
            }
            if restarts.contains(&t) {
                sim.restart_worker();
            }
            sim.step();
            let dup = sim.violations.iter().find(|v| matches!(v, Violation::Duplicate { .. }));
            prop_assert!(dup.is_none(), "duplicate authority: {dup:?}");
        }
        sim.run(SETTLE);
        sim.check_no_loss();
        prop_assert!(sim.violations.is_empty(), "{:?}", sim.violations);
        let _ = TickSpan::ZERO;
    }
}
