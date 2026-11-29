// SPDX-License-Identifier: MIT OR Apache-2.0
//! The bot fleet: N headless bots, each driving one mock-world agent and reporting its pose.
//!
//! Upstream rate (ADR-0002 §D5 pacing): `up_hz` = 30 while the bot has moved faster than 25 m/s for ≥ 1 s,
//! else 20; bot *i*'s sends are offset inside the tick by `hash(i) mod tick` so a fleet does not burst on tick
//! boundaries (ADR-0002 uses `hash(i) mod 50 ms`; one 33 ms tick is the mock's granularity).
//! The fleet is transport-agnostic: [`Fleet::step`] produces datagrams, [`Fleet::on_datagram`] consumes replies.

use std::sync::Arc;
use std::time::Instant;

use vn_mockworld::{AgentKind, CrossingTracker, MockMap, MockWorld, Scenario, ScenarioError};
use vn_types::TICK_HZ;

use crate::metrics::{Histogram, RttEstimator, SeqTracker, Traffic};
use crate::proto::{self, Probe, State};

/// Server-derived speed above which `up_hz` rises to 30 (ADR-0002: 25 m/s for ≥ 1 s).
pub const FAST_MPS: f64 = 25.0;
/// Slow upstream rate (Hz).
pub const UP_HZ_SLOW: u32 = 20;
/// Fast upstream rate (Hz).
pub const UP_HZ_FAST: u32 = 30;

/// µs at the start of simulation tick `tick`.
#[must_use]
pub fn tick_time_us(tick: u64) -> u64 {
    tick.saturating_mul(1_000_000) / u64::from(TICK_HZ)
}

/// Fleet parameters.
#[derive(Debug, Clone)]
pub struct FleetConfig {
    /// Number of bots.
    pub bots: usize,
    /// Scenario each bot's agent runs.
    pub scenario: Scenario,
    /// World and network seed.
    pub seed: u64,
    /// The map.
    pub map: Arc<MockMap>,
}

/// One bot's client-side state and metrics.
#[derive(Debug, Clone)]
pub struct Bot {
    next_seq: u32,
    credit: f64,
    fast_ticks: u32,
    offset_us: u64,
    /// RTT, srtt, jitter.
    pub rtt: RttEstimator,
    /// Downstream sequence tracking (loss, reorder, duplicates).
    pub down: SeqTracker,
    /// Bytes and datagrams.
    pub traffic: Traffic,
    /// Acks received.
    pub acks: u64,
    /// Snapshot datagrams received.
    pub snapshots: u64,
    /// Modelled records received.
    pub records: u64,
}

/// SplitMix-style 64-bit mix, for pacing offsets.
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The fleet.
#[derive(Debug)]
pub struct Fleet {
    world: MockWorld,
    tracker: CrossingTracker,
    bots: Vec<Bot>,
    rtt_us: Histogram,
    world_step_us: Histogram,
    malformed_rx: u64,
    misrouted_rx: u64,
    tick: u64,
}

/// A datagram a bot wants to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    /// Sending bot.
    pub bot: u32,
    /// Send time (µs).
    pub at_us: u64,
    /// Payload.
    pub data: Vec<u8>,
}

impl Fleet {
    /// Builds the fleet and its world.
    pub fn new(cfg: &FleetConfig) -> Result<Self, ScenarioError> {
        let world = MockWorld::new(cfg.map.clone(), cfg.scenario, cfg.bots, cfg.seed)?;
        let tracker = CrossingTracker::new(&world);
        let tick_us = tick_time_us(1);
        let bots = (0..cfg.bots as u64)
            .map(|i| {
                let h = mix(cfg.seed ^ i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
                Bot {
                    next_seq: 0,
                    credit: (h % 1000) as f64 / 1000.0,
                    fast_ticks: 0,
                    offset_us: (h >> 16) % tick_us.max(1),
                    rtt: RttEstimator::new(),
                    down: SeqTracker::new(),
                    traffic: Traffic::default(),
                    acks: 0,
                    snapshots: 0,
                    records: 0,
                }
            })
            .collect();
        Ok(Self {
            world,
            tracker,
            bots,
            rtt_us: Histogram::default(),
            world_step_us: Histogram::default(),
            malformed_rx: 0,
            misrouted_rx: 0,
            tick: 0,
        })
    }

    /// The bots.
    #[must_use]
    pub fn bots(&self) -> &[Bot] {
        &self.bots
    }

    /// The world.
    #[must_use]
    pub fn world(&self) -> &MockWorld {
        &self.world
    }

    /// Border-crossing coverage so far.
    #[must_use]
    pub fn tracker(&self) -> &CrossingTracker {
        &self.tracker
    }

    /// Every RTT sample (µs).
    #[must_use]
    pub fn rtt_histogram(&self) -> &Histogram {
        &self.rtt_us
    }

    /// Wall-clock µs per world step.
    #[must_use]
    pub fn world_step_histogram(&self) -> &Histogram {
        &self.world_step_us
    }

    /// Datagrams that did not decode or were not for a bot.
    #[must_use]
    pub fn malformed_rx(&self) -> u64 {
        self.malformed_rx
    }

    /// Datagrams naming a bot the receiving socket does not serve.
    #[must_use]
    pub fn misrouted_rx(&self) -> u64 {
        self.misrouted_rx
    }

    /// Counts a misrouted datagram (transport-level check).
    pub fn note_misrouted(&mut self) {
        self.misrouted_rx = self.misrouted_rx.saturating_add(1);
    }

    /// Ticks run.
    #[must_use]
    pub fn ticks(&self) -> u64 {
        self.tick
    }

    /// Steps the world one tick (starting at `tick_start_us`) and appends the states due to `out`.
    pub fn step(&mut self, tick_start_us: u64, out: &mut Vec<Outgoing>) {
        let t = Instant::now();
        self.world.step();
        self.tracker.observe(&self.world);
        self.world_step_us
            .record(u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX));
        let wire_tick = u32::try_from(self.world.tick().get() & u64::from(u32::MAX)).unwrap_or(0);
        for (agent, (i, bot)) in self
            .world
            .agents()
            .iter()
            .zip(self.bots.iter_mut().enumerate())
        {
            if agent.vel().len() > FAST_MPS {
                bot.fast_ticks = bot.fast_ticks.saturating_add(1);
            } else {
                bot.fast_ticks = 0;
            }
            let up_hz = if bot.fast_ticks >= TICK_HZ {
                UP_HZ_FAST
            } else {
                UP_HZ_SLOW
            };
            bot.credit += f64::from(up_hz) / f64::from(TICK_HZ);
            if bot.credit < 1.0 {
                continue;
            }
            bot.credit -= 1.0;
            let at_us = tick_start_us.saturating_add(bot.offset_us);
            let kind = match agent.kind() {
                AgentKind::Ped => 0,
                AgentKind::Vehicle => 1,
                AgentKind::Aircraft => 2,
            };
            let Ok(bot_id) = u32::try_from(i) else {
                continue;
            };
            let st = Probe::State(State {
                bot: bot_id,
                seq: bot.next_seq,
                tick: wire_tick,
                sent_us: at_us,
                pos: agent.pos().to_vec3(),
                vel: agent.vel().to_vec3(),
                kind,
            });
            if let Ok(data) = proto::encode(&st) {
                bot.next_seq = bot.next_seq.wrapping_add(1);
                bot.traffic.up.add(data.len());
                out.push(Outgoing {
                    bot: bot_id,
                    at_us,
                    data,
                });
            }
        }
        self.tick = self.tick.saturating_add(1);
    }

    /// Handles a datagram received at `now_us`. `expect_bot`, if given, is the only bot this receive path
    /// serves (a transport check: replies for other bots are counted as misrouted and ignored).
    pub fn on_datagram(
        &mut self,
        now_us: u64,
        expect_bot: Option<&dyn Fn(u32) -> bool>,
        data: &[u8],
    ) {
        let p = match proto::decode(data) {
            Ok(p @ (Probe::Ack(_) | Probe::Snapshot(_))) => p,
            _ => {
                self.malformed_rx = self.malformed_rx.saturating_add(1);
                return;
            }
        };
        let id = proto::bot_of(&p);
        if let Some(ok) = expect_bot
            && !ok(id)
        {
            self.note_misrouted();
            return;
        }
        let Some(bot) = self.bots.get_mut(id as usize) else {
            self.malformed_rx = self.malformed_rx.saturating_add(1);
            return;
        };
        bot.traffic.down.add(data.len());
        match p {
            Probe::Ack(a) => {
                bot.down.on_seq(u64::from(a.down_seq));
                bot.acks = bot.acks.saturating_add(1);
                if let Some(rtt) = now_us.checked_sub(a.echo_sent_us) {
                    bot.rtt.on_rtt(rtt);
                    self.rtt_us.record(rtt);
                }
                // One-way transit with an unknown constant clock offset: only its variation matters (RFC 3550).
                let transit = i64::try_from(a.server_recv_us)
                    .unwrap_or(i64::MAX)
                    .saturating_sub(i64::try_from(a.echo_sent_us).unwrap_or(i64::MAX));
                bot.rtt.on_transit(transit);
            }
            Probe::Snapshot(s) => {
                bot.down.on_seq(u64::from(s.down_seq));
                bot.snapshots = bot.snapshots.saturating_add(1);
                bot.records = bot.records.saturating_add(u64::from(s.records));
            }
            Probe::State(_) | Probe::Bye { .. } => {}
        }
    }

    /// Farewell datagrams (one per bot).
    #[must_use]
    pub fn byes(&self) -> Vec<Outgoing> {
        (0..self.bots.len())
            .filter_map(|i| u32::try_from(i).ok())
            .filter_map(|bot| {
                proto::encode(&Probe::Bye { bot })
                    .ok()
                    .map(|data| Outgoing {
                        bot,
                        at_us: 0,
                        data,
                    })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fleet(n: usize, sc: Scenario) -> Fleet {
        Fleet::new(&FleetConfig {
            bots: n,
            scenario: sc,
            seed: 1,
            map: Arc::new(MockMap::builtin().unwrap()),
        })
        .unwrap()
    }

    #[test]
    fn tick_times() {
        assert_eq!(tick_time_us(0), 0);
        assert_eq!(tick_time_us(30), 1_000_000);
        assert_eq!(tick_time_us(1), 33_333);
    }

    #[test]
    fn walkers_send_at_20_hz_and_fliers_at_30_hz() {
        for (sc, hz) in [(Scenario::Walk, 20u64), (Scenario::Fly, 30)] {
            let mut f = fleet(10, sc);
            let mut out = Vec::new();
            for t in 0..300 {
                f.step(tick_time_us(t), &mut out);
            }
            // 10 s; fliers need 1 s of fast movement before switching to 30 Hz.
            let per_bot = out.len() as u64 / 10;
            let expected = if hz == 30 { 20 + 9 * 30 } else { 10 * 20 };
            assert!(
                per_bot.abs_diff(expected) <= 2,
                "{sc}: {per_bot} sends per bot, expected ≈{expected}"
            );
            for o in &out {
                assert!(o.data.len() <= proto::MAX_DATAGRAM);
            }
        }
    }

    #[test]
    fn acks_produce_rtt_and_snapshots_produce_records() {
        let mut f = fleet(2, Scenario::Walk);
        let ack = proto::encode(&Probe::Ack(proto::Ack {
            bot: 1,
            down_seq: 0,
            acked_seq: 0,
            echo_sent_us: 1_000,
            server_recv_us: 11_000,
            server_tick: 0,
        }))
        .unwrap();
        f.on_datagram(21_000, None, &ack);
        assert_eq!(f.bots()[1].rtt.min_rtt_us(), Some(20_000));
        assert_eq!(f.rtt_histogram().count(), 1);
        let snap = proto::encode(&Probe::Snapshot(proto::Snapshot {
            bot: 1,
            down_seq: 2,
            server_tick: 0,
            sent_us: 0,
            records: 5,
        }))
        .unwrap();
        f.on_datagram(30_000, None, &snap);
        assert_eq!(f.bots()[1].records, 5);
        assert_eq!(f.bots()[1].down.lost(), 1, "down_seq 1 never arrived");
        f.on_datagram(0, None, b"junk");
        f.on_datagram(0, Some(&|b| b == 0), &ack);
        assert_eq!(f.malformed_rx(), 1);
        assert_eq!(f.misrouted_rx(), 1);
    }
}
