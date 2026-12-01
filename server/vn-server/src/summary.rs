// SPDX-License-Identifier: MIT OR Apache-2.0
//! The run summary printed at exit and written by `--stats-out` (the M1 measurements: tick p50/p99/max over every
//! cell worker, Cell changes, sessions, edge counters).

use std::sync::atomic::Ordering;

use serde::Serialize;

use crate::dev::{DevCluster, merged_ticks};

/// Per-worker figures.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerSummary {
    /// Name.
    pub name: String,
    /// Ticks run.
    pub ticks: u64,
    /// Ticks that ended after the next one was due.
    pub overruns: u64,
    /// Tick p50 (µs).
    pub p50_us: u64,
    /// Tick p99 (µs).
    pub p99_us: u64,
    /// Longest tick (µs).
    pub max_us: u64,
    /// Hosted ACTIVE Cells at exit.
    pub cells: u64,
    /// Hosted entities at exit.
    pub entities: u64,
    /// Avatars spawned.
    pub avatars: u64,
    /// Entities seen changing Cells.
    pub cell_changes: u64,
}

/// The whole run.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    /// Uptime (s).
    pub uptime_s: f64,
    /// Ticks of every worker together.
    pub ticks: u64,
    /// Tick p50 (µs) over every worker.
    pub tick_p50_us: u64,
    /// Tick p99 (µs) over every worker.
    pub tick_p99_us: u64,
    /// Tick p99.9 (µs).
    pub tick_p999_us: u64,
    /// Longest tick (µs).
    pub tick_max_us: u64,
    /// Workers.
    pub workers: Vec<WorkerSummary>,
    /// Bound sessions in `auth` at exit.
    pub sessions_bound: usize,
    /// Sessions on the gateway at exit.
    pub gateway_sessions: u64,
    /// Cells leased (edge's map).
    pub cells_leased: usize,
    /// Edge datagrams in / out / send drops.
    pub datagrams: [u64; 3],
    /// Client batches the edge sent to Cells.
    pub batches: u64,
    /// Cell frames the edge applied.
    pub frames: u64,
    /// RESYNC re-subscriptions.
    pub resyncs: u64,
    /// Owner records that did not re-encode.
    pub bad_records: u64,
    /// The transport's token-time and path counters (W3code-2): refused tokens by the time rules, wall-clock steps
    /// seen, replayed REBINDs, aggregated security events.
    pub transport: TransportSummary,
    /// Resources and their scripts (M2).
    pub scripts: ScriptSummary,
}

/// The edge transport's counters a token-clock or path problem shows in (W3code-2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TransportSummary {
    /// Connect tokens refused by the time rules (ceiling, restart rule).
    pub dropped_token_time: u64,
    /// Connect tokens refused as expired.
    pub dropped_expired: u64,
    /// Wall-clock steps against the monotonic clock the gateway saw.
    pub wall_clock_steps: u64,
    /// Replayed REBINDs refused.
    pub rebind_replayed: u64,
    /// Security events aggregated (rate-limited).
    pub security_aggregated: u64,
}

impl TransportSummary {
    /// From the transport's counters.
    pub fn of(s: &vn_net::ServerStats) -> Self {
        Self {
            dropped_token_time: s.dropped_token_time,
            dropped_expired: s.dropped_expired,
            wall_clock_steps: s.wall_clock_steps,
            rebind_replayed: s.rebind_replayed,
            security_aggregated: s.security_aggregated,
        }
    }
}

/// Resources and scripts over every executor of the run.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ScriptSummary {
    /// Resources loaded at exit, start order.
    pub resources: Vec<String>,
    /// The resources generation at exit (1 = no reload).
    pub generation: u64,
    /// `player.joined` deliveries.
    pub joined: u64,
    /// Client → server events delivered to handlers.
    pub events_in: u64,
    /// Client → server events refused by the executors.
    pub events_refused: u64,
    /// Server → client events sent (per session).
    pub events_out: u64,
    /// Server → client events dropped.
    pub events_dropped: u64,
    /// Entities scripts spawned.
    pub spawned: u64,
    /// Script component writes.
    pub component_writes: u64,
    /// Client → sim script events the edge relayed.
    pub edge_events_in: u64,
    /// Server → client script events the edge queued.
    pub edge_events_out: u64,
    /// `ClientDelivery` payloads the edge refused.
    pub edge_deliveries_refused: u64,
}

impl Summary {
    /// The summary of a dev cluster now.
    pub fn of_dev(c: &DevCluster) -> Self {
        let all = merged_ticks(&c.workers);
        let workers = c
            .workers
            .iter()
            .map(|(n, w)| {
                let s = w.ticks.snapshot();
                WorkerSummary {
                    name: n.clone(),
                    ticks: s.count(),
                    overruns: w.overruns.load(Ordering::Relaxed),
                    p50_us: s.quantile_us(0.5),
                    p99_us: s.quantile_us(0.99),
                    max_us: s.max_us(),
                    cells: w.cells.load(Ordering::Relaxed),
                    entities: w.entities.load(Ordering::Relaxed),
                    avatars: w.avatars.load(Ordering::Relaxed),
                    cell_changes: w.cell_changes.load(Ordering::Relaxed),
                }
            })
            .collect();
        let e = &c.edge;
        Self {
            uptime_s: c.uptime().as_secs_f64(),
            ticks: all.as_ref().map_or(0, |s| s.count()),
            tick_p50_us: all.as_ref().map_or(0, |s| s.quantile_us(0.5)),
            tick_p99_us: all.as_ref().map_or(0, |s| s.quantile_us(0.99)),
            tick_p999_us: all.as_ref().map_or(0, |s| s.quantile_us(0.999)),
            tick_max_us: all.as_ref().map_or(0, |s| s.max_us()),
            workers,
            sessions_bound: c.auth.len(),
            gateway_sessions: e.sessions.load(Ordering::Relaxed),
            cells_leased: c.leased_cells(),
            datagrams: [
                e.datagrams_in.load(Ordering::Relaxed),
                e.datagrams_out.load(Ordering::Relaxed),
                e.send_drops.load(Ordering::Relaxed),
            ],
            batches: e.batches.load(Ordering::Relaxed),
            frames: e.frames.load(Ordering::Relaxed),
            resyncs: e.resyncs.load(Ordering::Relaxed),
            bad_records: e.bad_records.load(Ordering::Relaxed),
            transport: TransportSummary::of(&e.transport()),
            scripts: {
                let k = c.scripts.counters();
                let (generation, res) = c.scripts.current();
                ScriptSummary {
                    resources: res.names().iter().map(|n| n.as_str().to_owned()).collect(),
                    generation,
                    joined: k.joined.load(Ordering::Relaxed),
                    events_in: k.events_in.load(Ordering::Relaxed),
                    events_refused: k.events_refused.load(Ordering::Relaxed),
                    events_out: k.events_out.load(Ordering::Relaxed),
                    events_dropped: k.events_dropped.load(Ordering::Relaxed),
                    spawned: k.spawned.load(Ordering::Relaxed),
                    component_writes: k.component_writes.load(Ordering::Relaxed),
                    edge_events_in: e.script_events.load(Ordering::Relaxed),
                    edge_events_out: e.script_events_out.load(Ordering::Relaxed),
                    edge_deliveries_refused: e.deliveries_refused.load(Ordering::Relaxed),
                }
            },
        }
    }

    /// One log line.
    pub fn line(&self) -> String {
        let changes: u64 = self.workers.iter().map(|w| w.cell_changes).sum();
        let avatars: u64 = self.workers.iter().map(|w| w.avatars).sum();
        format!(
            "ticks {} p50 {} us p99 {} us p99.9 {} us max {} us | sessions {} (gateway {}) avatars {} cell changes {} | cells leased {} | edge in {} out {} drops {} batches {} frames {} resyncs {} | scripts {} gen {} joined {} events in {} out {} refused {} spawned {}",
            self.ticks,
            self.tick_p50_us,
            self.tick_p99_us,
            self.tick_p999_us,
            self.tick_max_us,
            self.sessions_bound,
            self.gateway_sessions,
            avatars,
            changes,
            self.cells_leased,
            self.datagrams[0],
            self.datagrams[1],
            self.datagrams[2],
            self.batches,
            self.frames,
            self.resyncs,
            self.scripts.resources.len(),
            self.scripts.generation,
            self.scripts.joined,
            self.scripts.events_in,
            self.scripts.events_out,
            self.scripts.events_refused,
            self.scripts.spawned
        )
    }

    /// JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_owned())
    }
}
