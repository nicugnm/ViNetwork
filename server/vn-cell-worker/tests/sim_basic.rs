// SPDX-License-Identifier: MIT OR Apache-2.0
//! Honest cluster: handoffs between workers, checkpoints, ghosts and the gateway's A3 view, without crashes.
#![cfg(feature = "testkit")]

use vn_cell_worker::testkit::{Sim, SimConfig};

#[test]
fn honest_cluster_hands_off_without_duplicates_or_events() {
    let mut sim = Sim::new(SimConfig::default());
    let start = sim.clients.len();
    assert!(start >= 20, "spawned {start}");
    sim.run(30 * 60);
    assert!(sim.violations.is_empty(), "{:?}", sim.violations);
    let active = sim.active_entities();
    assert_eq!(active.len(), start, "every entity is ACTIVE somewhere");
    assert!(active.values().all(|n| *n == 1));
    // Real traffic happened: forwarding entries prove completed handoffs, and checkpoints committed.
    let forwards: usize = sim
        .workers
        .values()
        .flat_map(|w| w.cells())
        .map(|c| c.rtj().sizes().2)
        .sum();
    assert!(forwards >= 10, "only {forwards} handoffs in the last 60 s");
    assert!(sim.store.commits > 100, "commits {}", sim.store.commits);
    assert!(
        sim.store.refusals.is_empty(),
        "store refusals: {:?}",
        sim.store.refusals
    );
    // No security events from honest traffic (gaps and fetches never raise one).
    let bad: Vec<_> = sim
        .events
        .iter()
        .filter(|e| e.ty.starts_with("repl.") || e.ty.starts_with("val."))
        .collect();
    assert!(bad.is_empty(), "{bad:?}");
    assert!(sim.gateway.events.is_empty(), "{:?}", sim.gateway.events);
    sim.check_no_loss();
    assert!(sim.violations.is_empty(), "{:?}", sim.violations);
    // The gateway's verified view routes like the cluster: for most entities it shows the true holder.
    let mut right = 0;
    for c in &sim.clients {
        let holders = sim.holders(c.entity);
        if let (Some(r), Some((_, cell, true))) =
            (sim.gateway.view.verified(c.entity), holders.first())
        {
            right += usize::from(r.holder.cell == *cell);
        }
    }
    assert!(
        right * 10 >= start * 8,
        "gateway view correct for {right}/{start}"
    );
}
