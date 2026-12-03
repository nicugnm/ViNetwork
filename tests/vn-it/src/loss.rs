// SPDX-License-Identifier: MIT OR Apache-2.0
//! The bounded "no lost entity" oracle for the deterministic cluster simulator (W6code-15; contracts C5).
//!
//! `vn_cell_worker::testkit::Sim::check_no_loss` counts an entity as existing when no Cell holds it ACTIVE but some
//! Cell holds it OFFERING or ARRIVING, at one instant after settling. An entity stuck in a handoff for ever (an Offer
//! never answered, an Accept never committed) therefore passes as "not lost". This oracle watches the settle phase
//! tick by tick instead:
//!
//! - every ever-committed entity ends ACTIVE at exactly one Cell, or is in a handoff that began less than `bound`
//!   ticks before the end;
//! - no entity is in a handoff (held, but ACTIVE nowhere) for more than `bound` consecutive ticks while the cluster
//!   settles;
//! - an entity held nowhere is lost; two ACTIVE copies are a duplicate.
//!
//! `bound` is the test's statement of how long one handoff may take, recovery included (`[INVENTED]` per test).
//! [`settle_and_check`] is the drop-in replacement for `sim.run(settle); sim.check_no_loss()`.

use std::collections::{BTreeMap, BTreeSet};

use vn_cell_worker::testkit::Sim;
use vn_types::EntityId;

/// What the oracle found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LossViolation {
    /// An ever-committed entity no Cell holds.
    Lost {
        /// The entity.
        entity: EntityId,
    },
    /// More than one ACTIVE copy.
    Duplicate {
        /// The entity.
        entity: EntityId,
        /// ACTIVE copies.
        copies: usize,
    },
    /// Held (OFFERING or ARRIVING) but ACTIVE nowhere for more than the bound.
    StuckInHandoff {
        /// The entity.
        entity: EntityId,
        /// The tick its handoff began (or the watch started).
        since: u64,
        /// For how many ticks it has been in the handoff.
        ticks: u64,
    },
}

/// Per entity some Cell holds: (ACTIVE copies, held in another state somewhere).
#[must_use]
pub fn census(sim: &Sim) -> BTreeMap<EntityId, (usize, bool)> {
    let mut m: BTreeMap<EntityId, (usize, bool)> = BTreeMap::new();
    for w in sim.workers.values() {
        for c in w.cells() {
            for (e, h) in c.entities() {
                let entry = m.entry(*e).or_insert((0, false));
                if h.is_active() {
                    entry.0 += 1;
                } else {
                    entry.1 = true;
                }
            }
        }
    }
    m
}

/// Watches handoffs over the settle phase.
#[derive(Debug, Clone)]
pub struct HandoffWatch {
    bound: u64,
    /// Entities in a handoff now, and since when.
    since: BTreeMap<EntityId, u64>,
    /// Entities that exceeded the bound: (since, longest run in ticks).
    stuck: BTreeMap<EntityId, (u64, u64)>,
}

impl HandoffWatch {
    /// A watch that allows a handoff `bound` ticks.
    #[must_use]
    pub fn new(bound: u64) -> Self {
        Self {
            bound,
            since: BTreeMap::new(),
            stuck: BTreeMap::new(),
        }
    }

    /// Records one tick of `sim` (call after each `step`).
    pub fn observe(&mut self, sim: &Sim) {
        let now = sim.now.get();
        let census = census(sim);
        self.since
            .retain(|e, _| census.get(e).is_some_and(|(active, _)| *active == 0));
        for (e, (active, held)) in &census {
            if *active == 0 && *held {
                let since = *self.since.entry(*e).or_insert(now);
                let ticks = now.saturating_sub(since);
                if ticks > self.bound {
                    let s = self.stuck.entry(*e).or_insert((since, ticks));
                    s.1 = s.1.max(ticks);
                }
            }
        }
    }

    /// The violations after settling: every entity in `committed` ACTIVE exactly once (or in a handoff younger than
    /// the bound), and none stuck while the watch ran.
    #[must_use]
    pub fn finish(&self, sim: &Sim, committed: &BTreeSet<EntityId>) -> Vec<LossViolation> {
        let census = census(sim);
        let mut out = Vec::new();
        for e in committed {
            match census.get(e) {
                None | Some((0, false)) => out.push(LossViolation::Lost { entity: *e }),
                Some((n, _)) if *n > 1 => out.push(LossViolation::Duplicate {
                    entity: *e,
                    copies: *n,
                }),
                _ => {}
            }
        }
        for (e, (since, ticks)) in &self.stuck {
            out.push(LossViolation::StuckInHandoff {
                entity: *e,
                since: *since,
                ticks: *ticks,
            });
        }
        out
    }
}

/// Runs `settle` ticks while watching handoffs, then checks every ever-committed entity (replaces
/// `sim.run(settle); sim.check_no_loss()`).
pub fn settle_and_check(sim: &mut Sim, settle: u64, bound: u64) -> Vec<LossViolation> {
    let mut watch = HandoffWatch::new(bound);
    watch.observe(sim);
    for _ in 0..settle {
        sim.step();
        watch.observe(sim);
    }
    let committed = sim.store.ever_committed.clone();
    watch.finish(sim, &committed)
}
