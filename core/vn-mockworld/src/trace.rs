// SPDX-License-Identifier: MIT OR Apache-2.0
//! Scenario coverage: which Regions agents visit and which borders they cross.
//!
//! A Region change between two Regions of the same layer group is an **internal border** crossing (a Cell
//! handoff, never a Space change, contracts G3); between groups it is a **group edge** crossing (V4). Aircraft are
//! attributed to the Region below them (ADR-0003 §D1).

use std::collections::BTreeSet;

use vn_types::RegionId;

use crate::scenario::MockWorld;

/// Border crossings counted for one agent or a whole run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Crossings {
    /// Every Region change.
    pub region_changes: u64,
    /// Changes inside one layer group (handoffs).
    pub internal_borders: u64,
    /// Changes between layer groups.
    pub group_edges: u64,
    /// Ticks the agent was outside every Region (must stay 0: R1).
    pub outside_ticks: u64,
}

impl Crossings {
    fn add(&mut self, o: Crossings) {
        self.region_changes = self.region_changes.saturating_add(o.region_changes);
        self.internal_borders = self.internal_borders.saturating_add(o.internal_borders);
        self.group_edges = self.group_edges.saturating_add(o.group_edges);
        self.outside_ticks = self.outside_ticks.saturating_add(o.outside_ticks);
    }
}

/// Tracks Region membership of every agent over a run.
#[derive(Debug, Clone)]
pub struct CrossingTracker {
    last: Vec<Option<RegionId>>,
    per_agent: Vec<Crossings>,
    visited: BTreeSet<RegionId>,
    max_speed: Vec<f64>,
}

impl CrossingTracker {
    /// Starts tracking from the world's current state.
    #[must_use]
    pub fn new(world: &MockWorld) -> Self {
        let mut t = Self {
            last: Vec::with_capacity(world.agents().len()),
            per_agent: vec![Crossings::default(); world.agents().len()],
            visited: BTreeSet::new(),
            max_speed: vec![0.0; world.agents().len()],
        };
        for a in world.agents() {
            let r = world.map().region_at(a.pos().xy()).map(|r| r.id);
            if let Some(id) = r {
                t.visited.insert(id);
            }
            t.last.push(r);
        }
        t
    }

    /// Records the world's current state (call after every step).
    pub fn observe(&mut self, world: &MockWorld) {
        let map = world.map();
        for (((a, last), c), vmax) in world
            .agents()
            .iter()
            .zip(self.last.iter_mut())
            .zip(self.per_agent.iter_mut())
            .zip(self.max_speed.iter_mut())
        {
            *vmax = vmax.max(a.vel().len());
            let now = map.region_at(a.pos().xy()).map(|r| r.id);
            match (now, *last) {
                (None, _) => c.outside_ticks = c.outside_ticks.saturating_add(1),
                (Some(n), Some(l)) if n != l => {
                    c.region_changes = c.region_changes.saturating_add(1);
                    if map.group_of(n) == map.group_of(l) {
                        c.internal_borders = c.internal_borders.saturating_add(1);
                    } else {
                        c.group_edges = c.group_edges.saturating_add(1);
                    }
                }
                _ => {}
            }
            if let Some(n) = now {
                self.visited.insert(n);
                *last = Some(n);
            }
        }
    }

    /// Crossings of one agent.
    #[must_use]
    pub fn agent(&self, i: usize) -> Option<Crossings> {
        self.per_agent.get(i).copied()
    }

    /// Highest observed |Δp/Δt| of one agent (m/s).
    #[must_use]
    pub fn max_speed(&self, i: usize) -> Option<f64> {
        self.max_speed.get(i).copied()
    }

    /// Sum over all agents.
    #[must_use]
    pub fn totals(&self) -> Crossings {
        let mut t = Crossings::default();
        for c in &self.per_agent {
            t.add(*c);
        }
        t
    }

    /// Every Region any agent has been in.
    #[must_use]
    pub fn regions_visited(&self) -> &BTreeSet<RegionId> {
        &self.visited
    }

    /// Agents that crossed at least one group edge.
    #[must_use]
    pub fn agents_with_group_edge(&self) -> usize {
        self.per_agent.iter().filter(|c| c.group_edges > 0).count()
    }

    /// Agents that changed Region at least once.
    #[must_use]
    pub fn agents_with_region_change(&self) -> usize {
        self.per_agent
            .iter()
            .filter(|c| c.region_changes > 0)
            .count()
    }
}
