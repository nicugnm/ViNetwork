// SPDX-License-Identifier: MIT OR Apache-2.0
//! W6code-15: the loss oracle must see an entity stuck in a handoff. `Sim::check_no_loss` counts an entity that no
//! Cell holds ACTIVE as existing while any Cell holds it OFFERING or ARRIVING, so a handoff that never completes passes
//! it; [`vn_it::loss::settle_and_check`] fails it once the handoff is older than its bound.
//!
//! The stuck handoff is made with the simulator's fault hook: from some tick on, every `Commit` (source → target, the
//! last hop of a handoff, ADR-0003 rev 4.2) and every `Escalate` (a target asking the cell manager to resolve) is
//! lost, so a target that accepted an entity keeps it ARRIVING and nothing resolves it.
#![allow(clippy::unwrap_used, clippy::panic)]

use vn_cell_worker::msg::Message;
use vn_cell_worker::testkit::{Fault, Sim, SimConfig};
use vn_it::loss::{LossViolation, census, settle_and_check};

/// 30 s of settling at 30 Hz, as `sim_chaos`.
const SETTLE: u64 = 30 * 30;
/// One handoff, recovery included, may take 10 s `[INVENTED]`.
const BOUND: u64 = 30 * 10;

/// The oracle passes an honest crash recovery (the same scenario as vn-cell-worker `sim_chaos`
/// `single_worker_crash_recovers_every_committed_entity`): not a vacuous oracle that fails everything.
#[test]
fn an_honest_crash_recovery_passes_the_bounded_oracle() {
    let mut sim = Sim::new(SimConfig {
        seed: 7,
        ..SimConfig::default()
    });
    sim.run(30 * 20);
    let victim = sim.random_worker().unwrap();
    sim.crash(victim);
    sim.run(30 * 15);
    let v = settle_and_check(&mut sim, SETTLE, BOUND);
    assert!(v.is_empty(), "{v:#?}");
    assert!(
        !sim.store.ever_committed.is_empty(),
        "nothing was committed: the check proved nothing"
    );
    // Walking entities may be mid-handoff at the last tick (younger than the bound, checked above); never ACTIVE twice.
    assert!(census(&sim).values().all(|(active, _)| *active <= 1));
}

/// A handoff that never completes is a violation (`StuckInHandoff`), although every entity is still "present".
#[test]
fn an_entity_stuck_in_a_handoff_fails_the_oracle() {
    let mut sim = Sim::new(SimConfig {
        seed: 3,
        speed: 12.0,
        ..SimConfig::default()
    });
    sim.run(30 * 10);
    sim.fault = Some(Box::new(|env, _now| {
        if matches!(env.body, Message::Commit { .. } | Message::Escalate { .. }) {
            Fault::Drop
        } else {
            Fault::Deliver
        }
    }));
    let v = settle_and_check(&mut sim, SETTLE, BOUND);
    let stuck: Vec<&LossViolation> = v
        .iter()
        .filter(|x| matches!(x, LossViolation::StuckInHandoff { .. }))
        .collect();
    assert!(
        !stuck.is_empty(),
        "no handoff was stuck although every Commit was lost: {v:#?}"
    );
    for s in &stuck {
        let LossViolation::StuckInHandoff { ticks, .. } = s else {
            unreachable!()
        };
        assert!(*ticks > BOUND, "{s:?}");
    }
    // For the record: what the instant check of the simulator says about the same state.
    let before = sim.violations.len();
    sim.check_no_loss();
    eprintln!(
        "{} stuck handoff(s); Sim::check_no_loss added {} violation(s)",
        stuck.len(),
        sim.violations.len() - before
    );
}
