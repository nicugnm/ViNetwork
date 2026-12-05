// SPDX-License-Identifier: MIT OR Apache-2.0
//! Live cluster metrics aggregation, node lifecycle diffing (creation / state / restart / removal),
//! and Prometheus text exposition for `vn-mgmt` (contracts §5.18, ADR-0007 §D10).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::backend::{ChildStatus, LeaseReport, PartitionReport, StatusReport, TopReport};

/// Node lifecycle transition emitted by [`MetricsTracker::observe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NodeLifecycleEvent {
    /// A new child node appeared in the cluster topology.
    Created {
        /// Timestamp (UTC ms).
        at_ms: u64,
        /// Child name (`cm`, `ca`, `edge`, `services`, `sim-0`, ...).
        name: String,
        /// Trust domain (`core`, `edge`, `script`).
        domain: String,
        /// Assigned roles.
        roles: Vec<String>,
        /// OS process id, if running.
        pid: Option<u32>,
        /// Initial state (`starting`, `ready`, ...).
        state: String,
    },
    /// An existing child node changed its lifecycle state (e.g. `starting` -> `ready`).
    StateChanged {
        /// Timestamp (UTC ms).
        at_ms: u64,
        /// Child name.
        name: String,
        /// Previous state.
        from: String,
        /// New state.
        to: String,
        /// Current OS process id.
        pid: Option<u32>,
    },
    /// A child node restarted (restarts counter increased or PID changed).
    Restarted {
        /// Timestamp (UTC ms).
        at_ms: u64,
        /// Child name.
        name: String,
        /// Previous PID.
        old_pid: Option<u32>,
        /// New PID.
        new_pid: Option<u32>,
        /// Total restarts since world boot.
        restarts: u32,
    },
    /// A previously observed child node disappeared from the topology.
    Removed {
        /// Timestamp (UTC ms).
        at_ms: u64,
        /// Child name.
        name: String,
        /// Last known domain.
        domain: String,
    },
}

/// Aggregated live metrics snapshot emitted for dashboards and Prometheus scrapers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterMetricsSnapshot {
    /// Sample timestamp (UTC ms).
    pub at_ms: u64,
    /// World id (16 hex digits).
    pub world: String,
    /// Active profile (`dev` / `production`).
    pub profile: String,
    /// Cluster mode (`cluster-of-one` / `distributed`).
    pub mode: String,
    /// Uptime in seconds.
    pub uptime_s: u64,
    /// Authoritative world tick.
    pub tick: u64,
    /// Live connected player sessions.
    pub sessions: u32,
    /// Configured capacity.
    pub capacity: u32,
    /// Active login reservations.
    pub reservations: u32,
    /// Active login wait-list length.
    pub waitlist: u32,
    /// Total running nodes.
    pub nodes_total: usize,
    /// Nodes currently in `ready` state.
    pub nodes_ready: usize,
    /// Node count per trust domain (`core`, `edge`, `script`).
    pub nodes_by_domain: BTreeMap<String, usize>,
    /// Full child list.
    pub children: Vec<ChildStatus>,
    /// Resource / cell / child top rows, if sampled.
    pub top: Option<TopReport>,
    /// Cell & fenced lease counts, if sampled.
    pub cell_leases: usize,
    /// Keyed-service partition counts, if sampled.
    pub service_partitions: usize,
    /// Lifecycle transitions detected on this sample.
    pub lifecycle_events: Vec<NodeLifecycleEvent>,
}

#[derive(Debug, Clone)]
struct PrevChild {
    domain: String,
    pid: Option<u32>,
    state: String,
    restarts: u32,
}

/// Stateful observer diffing consecutive [`StatusReport`]s to emit node creation, state, restart, and removal events.
#[derive(Debug, Default)]
pub struct MetricsTracker {
    prev_children: BTreeMap<String, PrevChild>,
}

impl MetricsTracker {
    /// Creates an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Observes a fresh management snapshot at `at_ms` and computes lifecycle diffs and summary metrics.
    pub fn observe(
        &mut self,
        at_ms: u64,
        status: &StatusReport,
        top: Option<TopReport>,
        leases: Option<&LeaseReport>,
        partitions: Option<&PartitionReport>,
    ) -> ClusterMetricsSnapshot {
        let mut events = Vec::new();
        let mut next_map = BTreeMap::new();
        let mut by_domain: BTreeMap<String, usize> = BTreeMap::new();
        let mut ready_count = 0_usize;

        for child in &status.children {
            if child.state == "ready" {
                ready_count = ready_count.saturating_add(1);
            }
            let d = by_domain.entry(child.domain.clone()).or_insert(0);
            *d = d.saturating_add(1);

            match self.prev_children.get(&child.name) {
                None => {
                    events.push(NodeLifecycleEvent::Created {
                        at_ms,
                        name: child.name.clone(),
                        domain: child.domain.clone(),
                        roles: child.roles.clone(),
                        pid: child.pid,
                        state: child.state.clone(),
                    });
                }
                Some(prev) => {
                    if child.restarts > prev.restarts
                        || (prev.pid.is_some() && child.pid.is_some() && prev.pid != child.pid)
                    {
                        events.push(NodeLifecycleEvent::Restarted {
                            at_ms,
                            name: child.name.clone(),
                            old_pid: prev.pid,
                            new_pid: child.pid,
                            restarts: child.restarts,
                        });
                    }
                    if prev.state != child.state {
                        events.push(NodeLifecycleEvent::StateChanged {
                            at_ms,
                            name: child.name.clone(),
                            from: prev.state.clone(),
                            to: child.state.clone(),
                            pid: child.pid,
                        });
                    }
                }
            }

            next_map.insert(
                child.name.clone(),
                PrevChild {
                    domain: child.domain.clone(),
                    pid: child.pid,
                    state: child.state.clone(),
                    restarts: child.restarts,
                },
            );
        }

        for (name, prev) in &self.prev_children {
            if !next_map.contains_key(name) {
                events.push(NodeLifecycleEvent::Removed {
                    at_ms,
                    name: name.clone(),
                    domain: prev.domain.clone(),
                });
            }
        }
        self.prev_children = next_map;

        let cell_leases = leases.map_or(0, |l| l.cells.len());
        let service_partitions = partitions.map_or(0, |p| p.services.len());

        ClusterMetricsSnapshot {
            at_ms,
            world: status.world.clone(),
            profile: status.profile.clone(),
            mode: status.mode.clone(),
            uptime_s: status.uptime_s,
            tick: status.tick,
            sessions: status.sessions,
            capacity: status.capacity,
            reservations: status.reservations,
            waitlist: status.waitlist,
            nodes_total: status.children.len(),
            nodes_ready: ready_count,
            nodes_by_domain: by_domain,
            children: status.children.clone(),
            top,
            cell_leases,
            service_partitions,
            lifecycle_events: events,
        }
    }
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Renders a [`ClusterMetricsSnapshot`] in Prometheus text exposition format (ADR-0007 §D10).
pub fn render_prometheus(snap: &ClusterMetricsSnapshot) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("# HELP vn_world_tick Authoritative cluster tick.\n");
    out.push_str("# TYPE vn_world_tick counter\n");
    out.push_str(&format!("vn_world_tick {}\n", snap.tick));

    out.push_str("# HELP vn_world_uptime_seconds World uptime in seconds.\n");
    out.push_str("# TYPE vn_world_uptime_seconds gauge\n");
    out.push_str(&format!("vn_world_uptime_seconds {}\n", snap.uptime_s));

    out.push_str("# HELP vn_world_sessions Live player sessions.\n");
    out.push_str("# TYPE vn_world_sessions gauge\n");
    out.push_str(&format!("vn_world_sessions {}\n", snap.sessions));

    out.push_str("# HELP vn_world_capacity Configured player capacity.\n");
    out.push_str("# TYPE vn_world_capacity gauge\n");
    out.push_str(&format!("vn_world_capacity {}\n", snap.capacity));

    out.push_str("# HELP vn_nodes_total Running cluster child nodes.\n");
    out.push_str("# TYPE vn_nodes_total gauge\n");
    out.push_str(&format!("vn_nodes_total {}\n", snap.nodes_total));

    out.push_str("# HELP vn_nodes_ready Ready cluster child nodes.\n");
    out.push_str("# TYPE vn_nodes_ready gauge\n");
    out.push_str(&format!("vn_nodes_ready {}\n", snap.nodes_ready));

    out.push_str("# HELP vn_cell_leases Active cell leases.\n");
    out.push_str("# TYPE vn_cell_leases gauge\n");
    out.push_str(&format!("vn_cell_leases {}\n", snap.cell_leases));

    out.push_str("# HELP vn_node_ready Node readiness (1=ready, 0=other).\n");
    out.push_str("# TYPE vn_node_ready gauge\n");
    out.push_str("# HELP vn_node_restarts_total Restarts per child node.\n");
    out.push_str("# TYPE vn_node_restarts_total counter\n");
    for c in &snap.children {
        let name = escape_label(&c.name);
        let domain = escape_label(&c.domain);
        let ready = if c.state == "ready" { 1 } else { 0 };
        out.push_str(&format!(
            "vn_node_ready{{name=\"{name}\",domain=\"{domain}\"}} {ready}\n"
        ));
        out.push_str(&format!(
            "vn_node_restarts_total{{name=\"{name}\",domain=\"{domain}\"}} {}\n",
            c.restarts
        ));
    }

    if let Some(top) = &snap.top {
        out.push_str("# HELP vn_top_cpu_permille CPU usage in per-mille of one core.\n");
        out.push_str("# TYPE vn_top_cpu_permille gauge\n");
        out.push_str("# HELP vn_top_mem_bytes Resident/heap memory in bytes.\n");
        out.push_str("# TYPE vn_top_mem_bytes gauge\n");
        out.push_str("# HELP vn_top_tick_p99_us Tick p99 latency in microseconds.\n");
        out.push_str("# TYPE vn_top_tick_p99_us gauge\n");
        for r in &top.rows {
            let kind = escape_label(&r.kind);
            let name = escape_label(&r.name);
            out.push_str(&format!(
                "vn_top_cpu_permille{{kind=\"{kind}\",name=\"{name}\"}} {}\n",
                r.cpu_permille
            ));
            out.push_str(&format!(
                "vn_top_mem_bytes{{kind=\"{kind}\",name=\"{name}\"}} {}\n",
                r.mem_bytes
            ));
            if let Some(p99) = r.tick_p99_us {
                out.push_str(&format!(
                    "vn_top_tick_p99_us{{kind=\"{kind}\",name=\"{name}\"}} {p99}\n"
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_status(children: Vec<ChildStatus>) -> StatusReport {
        StatusReport {
            world: "0000000000000001".into(),
            profile: "dev".into(),
            version: "0.0.0".into(),
            mode: "cluster-of-one".into(),
            public: false,
            uptime_s: 10,
            tick: 300,
            sessions: 42,
            capacity: 10_000,
            reservations: 0,
            waitlist: 0,
            children,
        }
    }

    #[test]
    fn tracker_emits_created_state_restarted_removed_and_prometheus() {
        let mut tracker = MetricsTracker::new();
        let s1 = sample_status(vec![ChildStatus {
            name: "sim-0".into(),
            roles: vec!["cell-worker".into()],
            domain: "script".into(),
            pid: Some(100),
            state: "starting".into(),
            restarts: 0,
        }]);
        let snap1 = tracker.observe(1_000, &s1, None, None, None);
        assert_eq!(snap1.nodes_total, 1);
        assert_eq!(snap1.nodes_ready, 0);
        assert!(matches!(
            snap1.lifecycle_events.as_slice(),
            [NodeLifecycleEvent::Created { name, .. }] if name == "sim-0"
        ));

        // Transition to ready + spawn services node.
        let s2 = sample_status(vec![
            ChildStatus {
                name: "sim-0".into(),
                roles: vec!["cell-worker".into()],
                domain: "script".into(),
                pid: Some(100),
                state: "ready".into(),
                restarts: 0,
            },
            ChildStatus {
                name: "services".into(),
                roles: vec!["services".into()],
                domain: "script".into(),
                pid: Some(101),
                state: "ready".into(),
                restarts: 0,
            },
        ]);
        let snap2 = tracker.observe(2_000, &s2, None, None, None);
        assert_eq!(snap2.nodes_ready, 2);
        assert_eq!(snap2.lifecycle_events.len(), 2);

        // Restart sim-0 and remove services.
        let s3 = sample_status(vec![ChildStatus {
            name: "sim-0".into(),
            roles: vec!["cell-worker".into()],
            domain: "script".into(),
            pid: Some(200),
            state: "ready".into(),
            restarts: 1,
        }]);
        let snap3 = tracker.observe(3_000, &s3, None, None, None);
        assert!(
            snap3
                .lifecycle_events
                .iter()
                .any(|e| matches!(e, NodeLifecycleEvent::Restarted { restarts: 1, .. }))
        );
        assert!(
            snap3.lifecycle_events.iter().any(
                |e| matches!(e, NodeLifecycleEvent::Removed { name, .. } if name == "services")
            )
        );

        let prom = render_prometheus(&snap3);
        assert!(prom.contains("vn_world_sessions 42"));
        assert!(prom.contains("vn_node_restarts_total{name=\"sim-0\",domain=\"script\"} 1"));
    }
}
