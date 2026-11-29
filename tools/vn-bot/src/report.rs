// SPDX-License-Identifier: MIT OR Apache-2.0
//! The run report: latency, bandwidth, loss and tick histograms, as text or JSON.

use std::fmt::Write as _;

use serde::Serialize;

use crate::fleet::Fleet;
use crate::metrics::{Histogram, Summary};
use crate::refserver::{ServerStats, UpstreamTotals};
use crate::run::MemorySamples;
use crate::simnet::{NetConditions, SimNetStats};

impl Serialize for Summary {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("Summary", 8)?;
        st.serialize_field("count", &self.count)?;
        st.serialize_field("min", &self.min)?;
        st.serialize_field("p50", &self.p50)?;
        st.serialize_field("p90", &self.p90)?;
        st.serialize_field("p99", &self.p99)?;
        st.serialize_field("p999", &self.p999)?;
        st.serialize_field("max", &self.max)?;
        st.serialize_field("mean", &self.mean)?;
        st.end()
    }
}

/// One direction's traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct FlowReport {
    /// Datagrams, all bots.
    pub datagrams: u64,
    /// Bytes, all bots.
    pub bytes: u64,
    /// Bytes per second, all bots.
    pub bytes_per_s: f64,
    /// Bytes per second per bot (mean).
    pub bytes_per_s_per_bot: f64,
    /// Datagrams per second per bot (mean).
    pub datagrams_per_s_per_bot: f64,
}

/// Sequence accounting for one direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct LossReport {
    /// Sequence numbers expected.
    pub expected: u64,
    /// Unique sequence numbers received.
    pub received: u64,
    /// Never received.
    pub lost: u64,
    /// Arrived out of order.
    pub late: u64,
    /// Arrived twice.
    pub duplicates: u64,
    /// lost / expected.
    pub loss_ratio: f64,
}

impl LossReport {
    fn new(expected: u64, received: u64, lost: u64, late: u64, duplicates: u64) -> Self {
        Self {
            expected,
            received,
            lost,
            late,
            duplicates,
            loss_ratio: if expected == 0 {
                0.0
            } else {
                lost as f64 / expected as f64
            },
        }
    }
}

/// Mock-world coverage of the run.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CoverageReport {
    /// Region changes.
    pub region_changes: u64,
    /// Internal-border crossings (handoffs).
    pub internal_borders: u64,
    /// Group-edge crossings.
    pub group_edges: u64,
    /// Bots that crossed at least one group edge.
    pub bots_with_group_edge: usize,
    /// Regions visited.
    pub regions_visited: Vec<u16>,
}

/// The full report.
#[derive(Debug, Clone, Serialize)]
pub struct BotReport {
    /// Tool name.
    pub tool: &'static str,
    /// Tool version.
    pub version: &'static str,
    /// `sim` or `udp-probe`.
    pub transport: String,
    /// Server description.
    pub server: String,
    /// Scenario name.
    pub scenario: String,
    /// Bots.
    pub bots: usize,
    /// Seed.
    pub seed: u64,
    /// Ticks run.
    pub ticks: u64,
    /// Simulated (sim) or measured (udp) seconds of traffic.
    pub duration_s: f64,
    /// Wall-clock seconds the run took.
    pub wall_s: f64,
    /// Ticks that started more than one tick late (udp only).
    pub late_ticks: u64,
    /// Every RTT sample (µs).
    pub rtt_us: Summary,
    /// Per-bot final smoothed RTT (µs), distribution over bots.
    pub srtt_us: Summary,
    /// Per-bot RFC 3550 jitter (µs), distribution over bots.
    pub jitter_us: Summary,
    /// Wall-clock µs per bot tick (world step + encode + receive processing), this process.
    pub bot_tick_us: Summary,
    /// Wall-clock µs per world step.
    pub world_step_us: Summary,
    /// Wall-clock µs per reference-server snapshot tick (sim only; a test double, not vn-server).
    pub server_tick_us: Option<Summary>,
    /// Upstream traffic.
    pub up: FlowReport,
    /// Downstream traffic.
    pub down: FlowReport,
    /// Downstream bytes/s per bot, distribution over bots.
    pub down_bytes_per_s_per_bot: Summary,
    /// Upstream sequence accounting (measured at the server; sim only).
    pub up_loss: Option<LossReport>,
    /// Downstream sequence accounting (measured at the bots).
    pub down_loss: LossReport,
    /// Modelled downstream records received.
    pub records_rx: u64,
    /// Emulator counters (sim only).
    pub net: Option<SimNetStats>,
    /// Emulator conditions (sim only).
    pub conditions: Option<NetConditions>,
    /// Reference-server counters (sim only).
    pub server_stats: Option<ServerStats>,
    /// Mock-world coverage.
    pub coverage: CoverageReport,
    /// Datagrams the bots could not decode.
    pub malformed_rx: u64,
    /// Datagrams for a bot the receiving socket does not serve.
    pub misrouted_rx: u64,
    /// Datagrams that could not be sent.
    pub send_errors: u64,
    /// Resident memory over the run (Linux), for memory-growth soaks.
    pub memory: MemorySamples,
}

/// What the in-process reference server measured.
#[derive(Debug, Clone, Copy)]
pub struct ServerView<'a> {
    /// Counters.
    pub stats: ServerStats,
    /// µs per snapshot tick.
    pub tick_us: &'a Histogram,
    /// Upstream sequence accounting.
    pub upstream: UpstreamTotals,
}

/// Inputs to [`BotReport::build`].
pub struct ReportInputs<'a> {
    /// Transport name.
    pub transport: String,
    /// Server description.
    pub server_label: String,
    /// The fleet after the run.
    pub fleet: &'a Fleet,
    /// Seconds of traffic.
    pub simulated_s: f64,
    /// Wall seconds.
    pub wall_s: f64,
    /// Late ticks.
    pub late_ticks: u64,
    /// Bot tick histogram.
    pub bot_tick: &'a Histogram,
    /// The reference server's view (sim).
    pub server: Option<ServerView<'a>>,
    /// Emulator counters and conditions (sim).
    pub net: Option<(SimNetStats, NetConditions)>,
    /// Send failures.
    pub send_errors: u64,
    /// RSS samples.
    pub memory: &'a MemorySamples,
}

fn flow(datagrams: u64, bytes: u64, secs: f64, bots: usize) -> FlowReport {
    let per = |v: f64| if bots == 0 { 0.0 } else { v / bots as f64 };
    let rate = |v: u64| if secs > 0.0 { v as f64 / secs } else { 0.0 };
    FlowReport {
        datagrams,
        bytes,
        bytes_per_s: rate(bytes),
        bytes_per_s_per_bot: per(rate(bytes)),
        datagrams_per_s_per_bot: per(rate(datagrams)),
    }
}

impl BotReport {
    /// Assembles the report.
    #[must_use]
    pub fn build(i: ReportInputs<'_>) -> Self {
        let f = i.fleet;
        let bots = f.bots();
        let n = bots.len();
        let secs = i.simulated_s;
        let (mut up_d, mut up_b, mut dn_d, mut dn_b, mut records) = (0u64, 0u64, 0u64, 0u64, 0u64);
        let (mut exp, mut rcv, mut lost, mut late, mut dup) = (0u64, 0u64, 0u64, 0u64, 0u64);
        let mut srtt = Histogram::default();
        let mut jitter = Histogram::default();
        let mut down_bps = Histogram::default();
        for b in bots {
            up_d = up_d.saturating_add(b.traffic.up.datagrams);
            up_b = up_b.saturating_add(b.traffic.up.bytes);
            dn_d = dn_d.saturating_add(b.traffic.down.datagrams);
            dn_b = dn_b.saturating_add(b.traffic.down.bytes);
            records = records.saturating_add(b.records);
            exp = exp.saturating_add(b.down.expected());
            rcv = rcv.saturating_add(b.down.received());
            lost = lost.saturating_add(b.down.lost());
            late = late.saturating_add(b.down.late());
            dup = dup.saturating_add(b.down.duplicates());
            if let Some(s) = b.rtt.srtt_us() {
                srtt.record(s as u64);
            }
            if b.rtt.samples() > 1 {
                jitter.record(b.rtt.jitter_us() as u64);
            }
            down_bps.record(b.traffic.down.bytes_per_s(secs) as u64);
        }
        let t = f.tracker();
        let tot = t.totals();
        let world = f.world();
        BotReport {
            tool: "vn-bot",
            version: env!("CARGO_PKG_VERSION"),
            transport: i.transport,
            server: i.server_label,
            scenario: world.scenario().name().to_owned(),
            bots: n,
            seed: world.seed(),
            ticks: f.ticks(),
            duration_s: secs,
            wall_s: i.wall_s,
            late_ticks: i.late_ticks,
            rtt_us: f.rtt_histogram().summary(),
            srtt_us: srtt.summary(),
            jitter_us: jitter.summary(),
            bot_tick_us: i.bot_tick.summary(),
            world_step_us: f.world_step_histogram().summary(),
            server_tick_us: i.server.map(|v| v.tick_us.summary()),
            up: flow(up_d, up_b, secs, n),
            down: flow(dn_d, dn_b, secs, n),
            down_bytes_per_s_per_bot: down_bps.summary(),
            up_loss: i.server.map(|v| {
                let u = v.upstream;
                LossReport::new(u.expected, u.received, u.lost, u.late, u.duplicates)
            }),
            down_loss: LossReport::new(exp, rcv, lost, late, dup),
            records_rx: records,
            net: i.net.map(|(s, _)| s),
            conditions: i.net.map(|(_, c)| c),
            server_stats: i.server.map(|v| v.stats),
            coverage: CoverageReport {
                region_changes: tot.region_changes,
                internal_borders: tot.internal_borders,
                group_edges: tot.group_edges,
                bots_with_group_edge: t.agents_with_group_edge(),
                regions_visited: t.regions_visited().iter().map(|r| r.get()).collect(),
            },
            malformed_rx: f.malformed_rx(),
            misrouted_rx: f.misrouted_rx(),
            send_errors: i.send_errors,
            memory: i.memory.clone(),
        }
    }

    /// Pretty JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Human-readable text.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        let ms = |v: u64| v as f64 / 1000.0;
        let line = |s: &mut String, name: &str, h: &Summary, unit_ms: bool| {
            let f = |v: u64| {
                if unit_ms {
                    format!("{:.2}", ms(v))
                } else {
                    v.to_string()
                }
            };
            let _ = writeln!(
                s,
                "  {name:<22} n={:<8} p50={:<9} p90={:<9} p99={:<9} p99.9={:<9} max={:<9} mean={:.2}{}",
                h.count,
                f(h.p50),
                f(h.p90),
                f(h.p99),
                f(h.p999),
                f(h.max),
                if unit_ms { h.mean / 1000.0 } else { h.mean },
                if unit_ms { " (ms)" } else { "" }
            );
        };
        let _ = writeln!(
            s,
            "vn-bot {}: {} bots, scenario {}, transport {}, server {}, seed {}",
            self.version, self.bots, self.scenario, self.transport, self.server, self.seed
        );
        let _ = writeln!(
            s,
            "  ticks {} ({:.1} s of traffic) in {:.2} s wall ({:.1}x real time); late ticks {}",
            self.ticks,
            self.duration_s,
            self.wall_s,
            if self.wall_s > 0.0 {
                self.duration_s / self.wall_s
            } else {
                0.0
            },
            self.late_ticks
        );
        let _ = writeln!(s, "latency");
        line(&mut s, "rtt", &self.rtt_us, true);
        line(&mut s, "srtt (per bot)", &self.srtt_us, true);
        line(&mut s, "jitter (per bot)", &self.jitter_us, true);
        let _ = writeln!(s, "tick cost (this process)");
        line(&mut s, "bot tick", &self.bot_tick_us, true);
        line(&mut s, "world step", &self.world_step_us, true);
        if let Some(h) = &self.server_tick_us {
            line(&mut s, "reference server tick", h, true);
        }
        let _ = writeln!(s, "bandwidth");
        for (name, fl) in [("up", &self.up), ("down", &self.down)] {
            let _ = writeln!(
                s,
                "  {name:<5} {:>12} B  {:>10} dgrams  {:>10.1} KB/s total  {:>8.2} KB/s/bot  {:>6.1} pps/bot",
                fl.bytes,
                fl.datagrams,
                fl.bytes_per_s / 1024.0,
                fl.bytes_per_s_per_bot / 1024.0,
                fl.datagrams_per_s_per_bot
            );
        }
        line(
            &mut s,
            "down B/s per bot",
            &self.down_bytes_per_s_per_bot,
            false,
        );
        let _ = writeln!(s, "loss");
        if let Some(l) = &self.up_loss {
            let _ = writeln!(
                s,
                "  up    expected {} lost {} ({:.3}%) late {} dup {}",
                l.expected,
                l.lost,
                l.loss_ratio * 100.0,
                l.late,
                l.duplicates
            );
        }
        let l = &self.down_loss;
        let _ = writeln!(
            s,
            "  down  expected {} lost {} ({:.3}%) late {} dup {}",
            l.expected,
            l.lost,
            l.loss_ratio * 100.0,
            l.late,
            l.duplicates
        );
        if let Some(n) = &self.net {
            let _ = writeln!(
                s,
                "  emulator: sent {} dropped {} duplicated {} reordered {} overflow {}",
                n.sent, n.dropped, n.duplicated, n.reordered, n.overflow
            );
        }
        if let Some(st) = &self.server_stats {
            let _ = writeln!(
                s,
                "  reference server: states {} acks {} snapshots {} records {} capped {} malformed {}",
                st.states_rx,
                st.acks_tx,
                st.snapshots_tx,
                st.records_tx,
                st.records_capped,
                st.malformed_rx
            );
        }
        let c = &self.coverage;
        let _ = writeln!(
            s,
            "coverage: {} Region changes ({} internal borders, {} group edges), {} bots crossed a group edge, Regions visited {:?}",
            c.region_changes,
            c.internal_borders,
            c.group_edges,
            c.bots_with_group_edge,
            c.regions_visited
        );
        let m = &self.memory;
        if let (Some(a), Some(b), Some(mx)) = (m.start_kib, m.end_kib, m.max_kib) {
            let _ = writeln!(
                s,
                "memory: RSS {a} KiB at start, {b} KiB at end ({:+} KiB), max {mx} KiB over {} samples{}",
                i128::from(b) - i128::from(a),
                m.samples,
                m.growth_after_warmup_kib()
                    .map(|g| format!("; {g:+} KiB after the first 30 s"))
                    .unwrap_or_default()
            );
        }
        if self.malformed_rx > 0 || self.misrouted_rx > 0 || self.send_errors > 0 {
            let _ = writeln!(
                s,
                "errors: malformed rx {} misrouted rx {} send errors {}",
                self.malformed_rx, self.misrouted_rx, self.send_errors
            );
        }
        s
    }
}
