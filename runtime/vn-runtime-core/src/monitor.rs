// SPDX-License-Identifier: MIT OR Apache-2.0
//! The resource monitor (`vn admin top`, ADR-0004 §h): CPU, memory, entries, kills, restarts, errors, host calls and
//! deprecation counts per resource, plus CPU per triggering client session (contracts §5.10 "CPU is also accounted per
//! triggering client", §5.14 Q1 attribution).

use core::time::Duration;
use std::collections::BTreeMap;

use vn_types::{ResourceId, SessionId};

use crate::capability::Capability;

/// Counters of one resource on one executor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceCounters {
    /// Script CPU (including host work charged to it).
    pub cpu: Duration,
    /// Worst single entry.
    pub cpu_peak_entry: Duration,
    /// Entries run.
    pub entries: u64,
    /// Entries that ended with a script error.
    pub errors: u64,
    /// Entries killed by the CPU deadline.
    pub kills: u64,
    /// Entries that hit the memory ceiling.
    pub memory_errors: u64,
    /// Taint restarts (contracts A6).
    pub restarts: u64,
    /// Hot reloads.
    pub reloads: u64,
    /// Host calls made.
    pub host_calls: u64,
    /// Deprecated API uses (ADR-0006 §4.4: logged once per item, counted every time).
    pub deprecations: u64,
    /// Entries deferred or throttled by the aggregate budget.
    pub deferred: u64,
    /// Current VM heap.
    pub memory: usize,
    /// Peak VM heap.
    pub memory_peak: usize,
    /// Whether the resource is suspended on this node.
    pub suspended: bool,
}

/// One row of `vn admin top`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorRow {
    /// The resource.
    pub resource: ResourceId,
    /// Its counters.
    pub counters: ResourceCounters,
    /// Its bound capabilities.
    pub capabilities: Vec<Capability>,
}

/// The monitor of one executor.
#[derive(Debug, Default)]
pub struct ResourceMonitor {
    rows: BTreeMap<ResourceId, ResourceCounters>,
    caps: BTreeMap<ResourceId, Vec<Capability>>,
    by_session: BTreeMap<SessionId, Duration>,
}

impl ResourceMonitor {
    /// An empty monitor.
    pub fn new() -> Self {
        Self::default()
    }
    /// The counters of a resource (created on first use).
    pub fn row(&mut self, id: &ResourceId) -> &mut ResourceCounters {
        self.rows.entry(id.clone()).or_default()
    }
    /// Records the capabilities shown next to the resource.
    pub fn set_capabilities(&mut self, id: &ResourceId, caps: Vec<Capability>) {
        self.caps.insert(id.clone(), caps);
    }
    /// Records one entry.
    pub fn entry(&mut self, id: &ResourceId, cpu: Duration, session: Option<SessionId>) {
        let r = self.row(id);
        r.entries = r.entries.saturating_add(1);
        r.cpu = r.cpu.saturating_add(cpu);
        r.cpu_peak_entry = r.cpu_peak_entry.max(cpu);
        if let Some(s) = session {
            let slot = self.by_session.entry(s).or_default();
            *slot = slot.saturating_add(cpu);
        }
    }
    /// Records the VM heap.
    pub fn memory(&mut self, id: &ResourceId, bytes: usize) {
        let r = self.row(id);
        r.memory = bytes;
        r.memory_peak = r.memory_peak.max(bytes);
    }
    /// CPU attributed to a session.
    pub fn session_cpu(&self, s: SessionId) -> Duration {
        self.by_session.get(&s).copied().unwrap_or_default()
    }
    /// Forgets a session (`player.left`).
    pub fn forget_session(&mut self, s: SessionId) {
        self.by_session.remove(&s);
    }
    /// A snapshot for `vn admin top`, sorted by CPU (descending), then name.
    pub fn snapshot(&self) -> Vec<MonitorRow> {
        let mut rows: Vec<MonitorRow> = self
            .rows
            .iter()
            .map(|(id, c)| MonitorRow {
                resource: id.clone(),
                counters: c.clone(),
                capabilities: self.caps.get(id).cloned().unwrap_or_default(),
            })
            .collect();
        rows.sort_by(|a, b| {
            b.counters
                .cpu
                .cmp(&a.counters.cpu)
                .then_with(|| a.resource.cmp(&b.resource))
        });
        rows
    }
    /// The counters of a resource, if any.
    pub fn get(&self, id: &ResourceId) -> Option<&ResourceCounters> {
        self.rows.get(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_snapshot_order() {
        let mut m = ResourceMonitor::new();
        let (a, b) = (ResourceId::new("a").unwrap(), ResourceId::new("b").unwrap());
        let s = SessionId::new(3).unwrap();
        m.entry(&a, Duration::from_micros(100), Some(s));
        m.entry(&b, Duration::from_micros(500), Some(s));
        m.entry(&b, Duration::from_micros(50), None);
        m.memory(&a, 10);
        m.memory(&a, 5);
        m.set_capabilities(&a, vec![Capability::Kv]);
        let snap = m.snapshot();
        assert_eq!(snap[0].resource, b);
        assert_eq!(snap[0].counters.entries, 2);
        assert_eq!(snap[0].counters.cpu_peak_entry, Duration::from_micros(500));
        assert_eq!(snap[1].counters.memory, 5);
        assert_eq!(snap[1].counters.memory_peak, 10);
        assert_eq!(snap[1].capabilities, vec![Capability::Kv]);
        assert_eq!(m.session_cpu(s), Duration::from_micros(600));
        m.forget_session(s);
        assert_eq!(m.session_cpu(s), Duration::ZERO);
    }
}
