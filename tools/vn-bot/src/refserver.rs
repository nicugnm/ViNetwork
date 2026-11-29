// SPDX-License-Identifier: MIT OR Apache-2.0
//! The **reference server**: a test double that stands in for a gateway until `vn-server` accepts bots.
//!
//! It is *not* `vn-gateway`. It acknowledges every [`State`] (so bots measure RTT and jitter) and, if enabled,
//! models the downstream volume of ADR-0003 rev 4 §D9/§D12 so bandwidth histograms have a realistic magnitude:
//! every `1 / snapshot_hz` it counts, for each bot, the other bots inside the interest radius R (400 m) up to the
//! visible-set cap K (128), assigns them to tiers by distance (T0 ≤ 50 m at 20 Hz, T1 ≤ 150 m at 10 Hz, T2 ≤ 400 m
//! at 4 Hz) and sends the records due this tick as opaque 16-byte records, capped at the per-client downstream
//! budget (32 KB/s, ADR-0002). The tiering is approximate: candidates are visited cell ring by cell ring and the
//! search stops at K, which favours near entities like the real priority accumulator but does not reproduce it.
//!
//! Hostile input (UDP mode): datagrams are decoded by the bounded probe decoder; bot ids are bounded by
//! `max_bots`; a bot id is bound to the first address that used it and datagrams for it from other addresses are
//! dropped and counted.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::Instant;

use vn_types::Vec3;

use crate::metrics::{Histogram, SeqTracker};
use crate::proto::{
    self, Ack, MAX_DATAGRAM, MAX_RECORDS_PER_DATAGRAM, Probe, RECORD_BYTES, SNAPSHOT_HEADER,
    Snapshot,
};

/// Reference-server parameters (defaults from ADR-0003 §D9 and ADR-0002; all [INVENTED] budgets).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct RefServerConfig {
    /// Snapshot rate (Hz): the T0 rate.
    pub snapshot_hz: u32,
    /// Interest radius R (m).
    pub interest_radius_m: f64,
    /// Visible-set cap K.
    pub k: usize,
    /// Tier outer radii (m) and their divisors of the snapshot rate: T0, T1, T2.
    pub tiers: [(f64, u32); 3],
    /// Model downstream snapshots (false: acks only).
    pub model_downstream: bool,
    /// Downstream budget per client (bytes/s).
    pub down_cap_bps: u32,
    /// Largest accepted bot id + 1.
    pub max_bots: usize,
}

impl Default for RefServerConfig {
    fn default() -> Self {
        Self {
            snapshot_hz: 20,
            interest_radius_m: 400.0,
            k: 128,
            tiers: [(50.0, 1), (150.0, 2), (400.0, 5)],
            model_downstream: true,
            down_cap_bps: 32 * 1024,
            max_bots: 65_536,
        }
    }
}

/// Server-side counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct ServerStats {
    /// Valid states received.
    pub states_rx: u64,
    /// Datagrams that failed to decode or had an unexpected type.
    pub malformed_rx: u64,
    /// States for a bot id ≥ `max_bots`.
    pub rejected_bot_id: u64,
    /// States for a bot id bound to another address.
    pub rejected_address: u64,
    /// Acks sent.
    pub acks_tx: u64,
    /// Snapshot datagrams sent.
    pub snapshots_tx: u64,
    /// Modelled records sent.
    pub records_tx: u64,
    /// Records dropped by the downstream budget.
    pub records_capped: u64,
    /// Snapshot ticks run.
    pub ticks: u64,
}

/// Upstream sequence accounting summed over every bot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct UpstreamTotals {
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
}

#[derive(Debug, Clone)]
struct Slot<A> {
    addr: A,
    pos: Vec3,
    down_seq: u32,
    up: SeqTracker,
}

/// The reference server, generic over the address type (`Endpoint` in simulation, `SocketAddr` over UDP).
#[derive(Debug)]
pub struct RefServer<A> {
    cfg: RefServerConfig,
    slots: Vec<Option<Slot<A>>>,
    active: Vec<u32>,
    stats: ServerStats,
    tick_us: Histogram,
    snap_tick: u64,
}

/// Grid cell size for the interest search (m).
const CELL_M: f64 = 100.0;

fn cell_of(p: Vec3) -> (i32, i32) {
    (
        (f64::from(p.x) / CELL_M).floor() as i32,
        (f64::from(p.y) / CELL_M).floor() as i32,
    )
}

impl<A: Copy + Eq + Hash + std::fmt::Debug> RefServer<A> {
    /// A server with no bots.
    #[must_use]
    pub fn new(cfg: RefServerConfig) -> Self {
        Self {
            cfg,
            slots: Vec::new(),
            active: Vec::new(),
            stats: ServerStats::default(),
            tick_us: Histogram::default(),
            snap_tick: 0,
        }
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &RefServerConfig {
        &self.cfg
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> ServerStats {
        self.stats
    }

    /// Wall-clock µs per snapshot tick (this process's CPU, not a real server's).
    #[must_use]
    pub fn tick_histogram(&self) -> &Histogram {
        &self.tick_us
    }

    /// Upstream loss / reorder / duplicates seen for every bot, merged.
    #[must_use]
    pub fn upstream_totals(&self) -> UpstreamTotals {
        let mut t = UpstreamTotals::default();
        for s in self.slots.iter().flatten() {
            t.expected = t.expected.saturating_add(s.up.expected());
            t.received = t.received.saturating_add(s.up.received());
            t.lost = t.lost.saturating_add(s.up.lost());
            t.late = t.late.saturating_add(s.up.late());
            t.duplicates = t.duplicates.saturating_add(s.up.duplicates());
        }
        t
    }

    /// Bots currently known.
    #[must_use]
    pub fn bots(&self) -> usize {
        self.active.len()
    }

    /// Handles one inbound datagram; replies are appended to `out`.
    pub fn on_datagram(&mut self, now_us: u64, from: A, data: &[u8], out: &mut Vec<(A, Vec<u8>)>) {
        let state = match proto::decode(data) {
            Ok(Probe::State(s)) => s,
            Ok(Probe::Bye { .. }) => return,
            _ => {
                self.stats.malformed_rx = self.stats.malformed_rx.saturating_add(1);
                return;
            }
        };
        let id = state.bot as usize;
        if id >= self.cfg.max_bots {
            self.stats.rejected_bot_id = self.stats.rejected_bot_id.saturating_add(1);
            return;
        }
        if self.slots.len() <= id {
            self.slots.resize_with(id.saturating_add(1), || None);
        }
        let Some(entry) = self.slots.get_mut(id) else {
            return;
        };
        let slot = match entry {
            Some(s) if s.addr != from => {
                self.stats.rejected_address = self.stats.rejected_address.saturating_add(1);
                return;
            }
            Some(s) => s,
            None => {
                self.active.push(state.bot);
                entry.insert(Slot {
                    addr: from,
                    pos: state.pos,
                    down_seq: 0,
                    up: SeqTracker::new(),
                })
            }
        };
        slot.up.on_seq(u64::from(state.seq));
        slot.pos = state.pos;
        let ack = Probe::Ack(Ack {
            bot: state.bot,
            down_seq: slot.down_seq,
            acked_seq: state.seq,
            echo_sent_us: state.sent_us,
            server_recv_us: now_us,
            server_tick: u32::try_from(self.snap_tick).unwrap_or(u32::MAX),
        });
        slot.down_seq = slot.down_seq.wrapping_add(1);
        self.stats.states_rx = self.stats.states_rx.saturating_add(1);
        if let Ok(bytes) = proto::encode(&ack) {
            self.stats.acks_tx = self.stats.acks_tx.saturating_add(1);
            out.push((from, bytes));
        }
    }

    /// Runs one snapshot tick at `now_us`; snapshots are appended to `out`.
    pub fn snapshot_tick(&mut self, now_us: u64, out: &mut Vec<(A, Vec<u8>)>) {
        let started = Instant::now();
        self.stats.ticks = self.stats.ticks.saturating_add(1);
        if self.cfg.model_downstream && !self.active.is_empty() {
            self.emit_snapshots(now_us, out);
        }
        self.snap_tick = self.snap_tick.wrapping_add(1);
        let us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.tick_us.record(us);
    }

    fn emit_snapshots(&mut self, now_us: u64, out: &mut Vec<(A, Vec<u8>)>) {
        // Grid of current positions, in bot-id order (deterministic).
        let mut grid: HashMap<(i32, i32), Vec<(u32, Vec3)>> = HashMap::new();
        let mut order = self.active.clone();
        order.sort_unstable();
        for &b in &order {
            if let Some(Some(s)) = self.slots.get(b as usize) {
                grid.entry(cell_of(s.pos)).or_default().push((b, s.pos));
            }
        }
        let r = self.cfg.interest_radius_m;
        let r2 = r * r;
        let rings = (r / CELL_M).ceil() as i32;
        let hz = self.cfg.snapshot_hz.max(1);
        let budget_bytes = (self.cfg.down_cap_bps / hz) as usize;
        let max_records_budget = budget_bytes.saturating_sub(SNAPSHOT_HEADER) / RECORD_BYTES;
        let tiers = self.cfg.tiers;
        let k = self.cfg.k;
        let tick = self.snap_tick;
        for &b in &order {
            let Some(Some(me)) = self.slots.get(b as usize) else {
                continue;
            };
            let (cx, cy) = cell_of(me.pos);
            let mut visible = 0usize;
            let mut due = 0usize;
            'rings: for ring in 0..=rings {
                for dx in -ring..=ring {
                    for dy in -ring..=ring {
                        if dx.abs() != ring && dy.abs() != ring {
                            continue; // interior cells were visited by smaller rings
                        }
                        let Some(list) = grid.get(&(cx.saturating_add(dx), cy.saturating_add(dy)))
                        else {
                            continue;
                        };
                        for (other, p) in list {
                            if *other == b {
                                continue;
                            }
                            let ddx = f64::from(p.x) - f64::from(me.pos.x);
                            let ddy = f64::from(p.y) - f64::from(me.pos.y);
                            let d2 = ddx * ddx + ddy * ddy;
                            if d2 > r2 {
                                continue;
                            }
                            visible = visible.saturating_add(1);
                            let d = d2.sqrt();
                            let div = tiers
                                .iter()
                                .find(|(outer, _)| d <= *outer)
                                .map_or(tiers[2].1, |(_, div)| *div)
                                .max(1);
                            if tick.is_multiple_of(u64::from(div)) {
                                due = due.saturating_add(1);
                            }
                            if visible >= k {
                                break 'rings;
                            }
                        }
                    }
                }
            }
            let send = due.min(max_records_budget);
            self.stats.records_capped = self
                .stats
                .records_capped
                .saturating_add((due - send) as u64);
            self.stats.records_tx = self.stats.records_tx.saturating_add(send as u64);
            let Some(Some(slot)) = self.slots.get_mut(b as usize) else {
                continue;
            };
            // At least one (possibly empty) snapshot per tick: the fixed downstream send rate (ADR-0002).
            let mut left = send;
            loop {
                let n = left.min(MAX_RECORDS_PER_DATAGRAM);
                let snap = Probe::Snapshot(Snapshot {
                    bot: b,
                    down_seq: slot.down_seq,
                    server_tick: u32::try_from(tick).unwrap_or(u32::MAX),
                    sent_us: now_us,
                    records: u16::try_from(n).unwrap_or(0),
                });
                slot.down_seq = slot.down_seq.wrapping_add(1);
                if let Ok(bytes) = proto::encode(&snap) {
                    debug_assert!(bytes.len() <= MAX_DATAGRAM);
                    self.stats.snapshots_tx = self.stats.snapshots_tx.saturating_add(1);
                    out.push((slot.addr, bytes));
                }
                left -= n;
                if left == 0 {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::State;

    fn state(bot: u32, seq: u32, x: f32) -> Vec<u8> {
        proto::encode(&Probe::State(State {
            bot,
            seq,
            tick: 0,
            sent_us: 1000 + u64::from(seq),
            pos: Vec3::new(x, 0.0, 0.0),
            vel: Vec3::ZERO,
            kind: 0,
        }))
        .unwrap()
    }

    #[test]
    fn acks_echo_send_time() {
        let mut s: RefServer<u8> = RefServer::new(RefServerConfig::default());
        let mut out = Vec::new();
        s.on_datagram(5000, 1, &state(3, 0, 0.0), &mut out);
        assert_eq!(out.len(), 1);
        let (to, bytes) = &out[0];
        assert_eq!(*to, 1);
        match proto::decode(bytes).unwrap() {
            Probe::Ack(a) => {
                assert_eq!(a.bot, 3);
                assert_eq!(a.echo_sent_us, 1000);
                assert_eq!(a.server_recv_us, 5000);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn hostile_inputs_are_counted_not_obeyed() {
        let cfg = RefServerConfig {
            max_bots: 10,
            ..RefServerConfig::default()
        };
        let mut s: RefServer<u8> = RefServer::new(cfg);
        let mut out = Vec::new();
        s.on_datagram(0, 1, b"garbage", &mut out);
        s.on_datagram(0, 1, &state(10, 0, 0.0), &mut out);
        s.on_datagram(0, 1, &state(2, 0, 0.0), &mut out);
        s.on_datagram(0, 9, &state(2, 1, 0.0), &mut out); // bot 2 is bound to address 1
        let st = s.stats();
        assert_eq!(st.malformed_rx, 1);
        assert_eq!(st.rejected_bot_id, 1);
        assert_eq!(st.rejected_address, 1);
        assert_eq!(st.states_rx, 1);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn interest_model_counts_neighbours_and_tiers() {
        let mut s: RefServer<u32> = RefServer::new(RefServerConfig::default());
        let mut out = Vec::new();
        // Bot 0 at x=0; bots 1..=3 at 10 m (T0), 100 m (T1), 300 m (T2); bot 4 at 1000 m (out of range).
        for (b, x) in [
            (0u32, 0.0f32),
            (1, 10.0),
            (2, 100.0),
            (3, 300.0),
            (4, 1000.0),
        ] {
            s.on_datagram(0, b, &state(b, 0, x), &mut out);
        }
        out.clear();
        s.snapshot_tick(0, &mut out); // tick 0: every tier is due
        let records_for = |out: &[(u32, Vec<u8>)], bot: u32| -> u16 {
            out.iter()
                .filter(|(to, _)| *to == bot)
                .map(|(_, b)| match proto::decode(b).unwrap() {
                    Probe::Snapshot(sn) => sn.records,
                    _ => 0,
                })
                .sum()
        };
        assert_eq!(records_for(&out, 0), 3);
        assert_eq!(records_for(&out, 4), 0, "nobody within 400 m of bot 4");
        out.clear();
        s.snapshot_tick(0, &mut out); // tick 1: only T0 (divisor 1) is due
        assert_eq!(records_for(&out, 0), 1);
        assert_eq!(
            out.iter().filter(|(to, _)| *to == 4).count(),
            1,
            "empty snapshots keep the send rate"
        );
    }

    #[test]
    fn crowd_is_capped_by_k_and_budget() {
        let cfg = RefServerConfig::default();
        let mut s: RefServer<u32> = RefServer::new(cfg.clone());
        let mut out = Vec::new();
        for b in 0..300u32 {
            s.on_datagram(0, b, &state(b, 0, (b % 20) as f32), &mut out);
        }
        out.clear();
        s.snapshot_tick(0, &mut out);
        let st = s.stats();
        // Each bot sees K = 128 (all T0), the budget allows (1638 − 26) / 16 = 100 records per tick.
        let per_tick = (cfg.down_cap_bps / cfg.snapshot_hz) as usize;
        let allowed = (per_tick - SNAPSHOT_HEADER) / RECORD_BYTES;
        assert_eq!(st.records_tx, 300 * allowed as u64);
        assert_eq!(st.records_capped, 300 * (128 - allowed) as u64);
        for (_, b) in &out {
            assert!(b.len() <= MAX_DATAGRAM);
        }
    }
}
