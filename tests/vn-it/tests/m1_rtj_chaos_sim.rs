// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 exit (contracts §6): "RTJ chaos: 0 duplicate, 0 lost" over **many** randomized handoff and crash runs
//! (contracts C3-C6; ADR-0003 §D7, §D15), on the deterministic cluster simulator.
//!
//! What is real: every `CellWorker` (A3 handoff machine, RTJ, Offer copies, checkpoints, C4 reports), the receiver
//! views, C6 batch validation (`vn_repl::validate_batch`), the reference sweep (`vn_repl::sweep`), fence floors and
//! lease epochs. What is a fake: bus, store and cell manager (`vn_cell_worker::testkit`). The same properties on the
//! real bus, cell manager and store run in `m1_rtj_chaos_bus.rs` (fewer runs: they take wall time).
//!
//! Wider than the crate's own `sim_chaos` property: random world shapes (4-64 Cells), 3-5 workers, 12-48 entities,
//! speeds up to 20 m/s (more handoffs), and plans mixing crashes, crash-and-restart, whole-world power cuts and the
//! C5 chaos point "kill the target X at a random fraction of C after an arrival" (0.5C and 0.9C are fixed cases).
//! Every tick is checked for a duplicate; after settling, every entity that ever reached the store exists exactly
//! once (entities created < C before a crash and never checkpointed may be lost, RES-16, and are not counted).
//!
//! Knobs: `VN_CHAOS_CASES` (default 24), `VN_CHAOS_SEED`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicU64, Ordering};

use proptest::prelude::*;
use vn_cell_worker::testkit::{Sim, SimConfig, Violation, grid_world};
use vn_it::env_u64;

const SETTLE: u64 = 30 * 30;

#[derive(Debug, Clone)]
enum Chaos {
    Crash {
        at: u64,
    },
    CrashRestart {
        at: u64,
        after: u64,
    },
    PowerCut {
        at: u64,
    },
    /// Wait for the next arrival after `at`, then kill its target `frac` × C later.
    KillTarget {
        at: u64,
        frac: f64,
    },
}

fn arb_chaos() -> impl Strategy<Value = Chaos> {
    prop_oneof![
        3 => (60u64..1400).prop_map(|at| Chaos::Crash { at }),
        3 => (60u64..1400, 1u64..300).prop_map(|(at, after)| Chaos::CrashRestart { at, after }),
        1 => (300u64..1400).prop_map(|at| Chaos::PowerCut { at }),
        3 => (150u64..1200, 0.05f64..0.98).prop_map(|(at, frac)| Chaos::KillTarget { at, frac }),
    ]
}

#[derive(Debug, Clone)]
struct World {
    nx: u16,
    ny: u16,
    edge: f64,
    cell: f64,
}

fn arb_world() -> impl Strategy<Value = World> {
    prop_oneof![
        Just(World {
            nx: 2,
            ny: 2,
            edge: 256.0,
            cell: 64.0
        }),
        Just(World {
            nx: 4,
            ny: 1,
            edge: 128.0,
            cell: 64.0
        }),
        Just(World {
            nx: 2,
            ny: 1,
            edge: 128.0,
            cell: 64.0
        }),
        Just(World {
            nx: 3,
            ny: 3,
            edge: 128.0,
            cell: 128.0
        }),
    ]
}

/// Totals over all cases (printed by the summary test; proptest cases run in this process).
static CASES: AtomicU64 = AtomicU64::new(0);
static CRASHES: AtomicU64 = AtomicU64::new(0);
static POWER_CUTS: AtomicU64 = AtomicU64::new(0);
static TARGET_KILLS: AtomicU64 = AtomicU64::new(0);
static ACCEPTS: AtomicU64 = AtomicU64::new(0);
static SWEEPS: AtomicU64 = AtomicU64::new(0);
static RESOLVES: AtomicU64 = AtomicU64::new(0);
static PROTECTED: AtomicU64 = AtomicU64::new(0);

fn accepts(s: &Sim) -> u64 {
    s.counts.get("Accept").copied().unwrap_or(0)
}

/// The node whose Cell most recently got an incoming RTJ entry (the arrival's target).
fn arrival_target(s: &Sim) -> Option<vn_types::NodeId> {
    s.workers
        .iter()
        .flat_map(|(n, w)| w.cells().map(move |c| (*n, c)))
        .filter(|(_, c)| c.rtj().sizes().1 > 0)
        .map(|(n, _)| n)
        .next()
}

fn run_case(
    seed: u64,
    workers: u32,
    entities: usize,
    speed: f32,
    w: &World,
    plan: &[Chaos],
) -> Result<(), TestCaseError> {
    let mut sim = Sim::new(SimConfig {
        seed,
        workers,
        world: grid_world(w.nx, w.ny, w.edge, w.cell),
        entities,
        speed,
        turn_every: 150,
        tweak: None,
    });
    let c_ticks = sim.config().checkpoint_interval.get();
    let mut events: Vec<(u64, Chaos)> = plan
        .iter()
        .map(|c| match c {
            Chaos::Crash { at }
            | Chaos::CrashRestart { at, .. }
            | Chaos::PowerCut { at }
            | Chaos::KillTarget { at, .. } => (*at, c.clone()),
        })
        .collect();
    events.sort_by_key(|(t, _)| *t);
    let mut restarts: Vec<u64> = Vec::new();
    // Pending "kill the target of the next arrival": (fraction, accepts seen when armed).
    let mut armed: Option<(f64, u64)> = None;
    let mut kill_at: Option<(u64, vn_types::NodeId)> = None;
    for t in 0..1800u64 {
        for (_, c) in events.iter().filter(|(at, _)| *at == t) {
            match c {
                Chaos::Crash { .. } | Chaos::CrashRestart { .. } => {
                    if sim.workers.len() > 1
                        && let Some(v) = sim.random_worker()
                    {
                        sim.crash(v);
                        CRASHES.fetch_add(1, Ordering::Relaxed);
                        if let Chaos::CrashRestart { after, .. } = c {
                            restarts.push(t + after);
                        }
                    }
                }
                Chaos::PowerCut { .. } => {
                    sim.cold_start(workers);
                    POWER_CUTS.fetch_add(1, Ordering::Relaxed);
                }
                Chaos::KillTarget { frac, .. } => armed = Some((*frac, accepts(&sim))),
            }
        }
        if let Some((frac, a0)) = armed
            && accepts(&sim) > a0
        {
            armed = None;
            if let Some(n) = arrival_target(&sim) {
                kill_at = Some((t + (c_ticks as f64 * frac) as u64, n));
            }
        }
        if let Some((at, n)) = kill_at
            && t >= at
        {
            kill_at = None;
            if sim.workers.len() > 1 && sim.workers.contains_key(&n) {
                sim.crash(n);
                TARGET_KILLS.fetch_add(1, Ordering::Relaxed);
                restarts.push(t + 30);
            }
        }
        if restarts.contains(&t) {
            sim.restart_worker();
        }
        sim.step();
        let dup = sim
            .violations
            .iter()
            .find(|v| matches!(v, Violation::Duplicate { .. }));
        prop_assert!(
            dup.is_none(),
            "duplicate authority at tick {t}: {dup:?} (seed {seed}, plan {plan:?})"
        );
    }
    // W6code-15: the bounded oracle (an entity stuck OFFERING/ARRIVING beyond the handoff bound is a failure).
    let loss = vn_it::loss::settle_and_check(
        &mut sim,
        SETTLE,
        vn_cell_worker::testkit::HANDOFF_BOUND.get(),
    );
    prop_assert!(
        loss.is_empty(),
        "seed {seed} world {w:?} workers {workers} entities {entities} plan {plan:?}: {loss:?}"
    );
    sim.check_no_loss();
    prop_assert!(
        sim.violations.is_empty(),
        "seed {seed} world {w:?} workers {workers} entities {entities} plan {plan:?}: {:?}",
        sim.violations
    );
    prop_assert!(sim.active_entities().values().all(|n| *n == 1));
    CASES.fetch_add(1, Ordering::Relaxed);
    ACCEPTS.fetch_add(accepts(&sim), Ordering::Relaxed);
    SWEEPS.fetch_add(sim.cm.stats.sweeps, Ordering::Relaxed);
    RESOLVES.fetch_add(sim.cm.stats.resolves, Ordering::Relaxed);
    PROTECTED.fetch_add(sim.store.ever_committed.len() as u64, Ordering::Relaxed);
    Ok(())
}

fn summary(label: &str) {
    eprintln!(
        "{label}: cases {} | crashes {} | target kills after arrival {} | power cuts {} | handoffs (Accept) {} | sweeps {} | resolves {} | protected entities checked {} | duplicates 0 | lost 0",
        CASES.load(Ordering::Relaxed),
        CRASHES.load(Ordering::Relaxed),
        TARGET_KILLS.load(Ordering::Relaxed),
        POWER_CUTS.load(Ordering::Relaxed),
        ACCEPTS.load(Ordering::Relaxed),
        SWEEPS.load(Ordering::Relaxed),
        RESOLVES.load(Ordering::Relaxed),
        PROTECTED.load(Ordering::Relaxed),
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: env_u64("VN_CHAOS_CASES").map_or(24, |n| n as u32),
        rng_seed: proptest::test_runner::RngSeed::Fixed(env_u64("VN_CHAOS_SEED").unwrap_or(0x6d31_6578)),
        // A failing case is reported with its inputs; shrinking re-runs whole simulations, keep it bounded.
        max_shrink_iters: 32,
        ..ProptestConfig::default()
    })]

    #[test]
    fn sim_randomized_handoff_and_crash_runs_have_no_duplicate_and_no_loss(
        seed in 1u64..u64::MAX,
        workers in 3u32..=5,
        entities in 12usize..=48,
        speed in 6.0f32..20.0,
        world in arb_world(),
        plan in proptest::collection::vec(arb_chaos(), 1..5),
    ) {
        run_case(seed, workers, entities, speed, &world, &plan)?;
        summary("sim chaos (running totals)");
    }
}

/// The two C5 chaos points by name: kill the target X at 0.5C and 0.9C after an arrival, several seeds each.
#[test]
fn sim_kill_target_at_half_and_nine_tenths_c_after_arrival() {
    let mut runs = 0;
    for seed in [3u64, 17, 29, 41] {
        for frac in [0.5f64, 0.9] {
            let w = World {
                nx: 2,
                ny: 2,
                edge: 256.0,
                cell: 64.0,
            };
            run_case(
                seed,
                4,
                32,
                14.0,
                &w,
                &[Chaos::KillTarget { at: 200, frac }],
            )
            .unwrap();
            runs += 1;
        }
    }
    assert_eq!(runs, 8);
    summary("sim 0.5C/0.9C target kills (running totals)");
}
