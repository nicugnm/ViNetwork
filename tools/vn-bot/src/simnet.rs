// SPDX-License-Identifier: MIT OR Apache-2.0
//! A deterministic in-process network emulator with loss, jitter, reordering and duplication.
//!
//! Every datagram gets a delivery time `send + latency + U[0, jitter]` (plus `reorder_delay` for a `reorder`
//! fraction), is dropped with probability `loss` and duplicated with probability `duplicate` (the copy draws its
//! own delay). Deliveries come out in `(time, send order)` order, so a run is fully determined by its seed and
//! inputs: chaos tests (ADR-0003 §D15 S11: 2%/5% loss + 30 ms jitter) are reproducible bit for bit.
//! The queue is bounded ([`SimNet::with_limit`]); overflow is dropped and counted.

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;

use vn_mockworld::Rng;

/// One direction's impairments.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct LinkConditions {
    /// Fixed one-way latency (µs).
    pub latency_us: u64,
    /// Uniform extra delay in `[0, jitter_us]` (µs).
    pub jitter_us: u64,
    /// Drop probability.
    pub loss: f64,
    /// Duplicate probability.
    pub duplicate: f64,
    /// Probability of an extra `reorder_delay_us`.
    pub reorder: f64,
    /// Extra delay for reordered datagrams (µs).
    pub reorder_delay_us: u64,
}

impl LinkConditions {
    /// A perfect link with a fixed latency.
    #[must_use]
    pub const fn ideal(latency_us: u64) -> Self {
        Self {
            latency_us,
            jitter_us: 0,
            loss: 0.0,
            duplicate: 0.0,
            reorder: 0.0,
            reorder_delay_us: 0,
        }
    }
}

impl Default for LinkConditions {
    fn default() -> Self {
        Self::ideal(0)
    }
}

/// Both directions.
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize)]
pub struct NetConditions {
    /// Bot → server.
    pub up: LinkConditions,
    /// Server → bot.
    pub down: LinkConditions,
}

impl NetConditions {
    /// The same conditions both ways.
    #[must_use]
    pub const fn symmetric(c: LinkConditions) -> Self {
        Self { up: c, down: c }
    }
}

/// A network endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Endpoint {
    /// The (reference) server.
    Server,
    /// Bot `i`.
    Bot(u32),
}

/// What the emulator did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct SimNetStats {
    /// Datagrams handed to `send`.
    pub sent: u64,
    /// Dropped by `loss`.
    pub dropped: u64,
    /// Extra copies created by `duplicate`.
    pub duplicated: u64,
    /// Given the reorder delay.
    pub reordered: u64,
    /// Dropped because the queue was full.
    pub overflow: u64,
    /// Handed out by `pop_due`.
    pub delivered: u64,
}

#[derive(Debug)]
struct InFlight {
    at_us: u64,
    order: u64,
    to: Endpoint,
    from: Endpoint,
    data: Vec<u8>,
}

impl PartialEq for InFlight {
    fn eq(&self, o: &Self) -> bool {
        self.at_us == o.at_us && self.order == o.order
    }
}
impl Eq for InFlight {}
impl PartialOrd for InFlight {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for InFlight {
    fn cmp(&self, o: &Self) -> Ordering {
        (self.at_us, self.order).cmp(&(o.at_us, o.order))
    }
}

/// A delivered datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// Delivery time (µs).
    pub at_us: u64,
    /// Receiver.
    pub to: Endpoint,
    /// Sender.
    pub from: Endpoint,
    /// Payload.
    pub data: Vec<u8>,
}

/// The emulator.
#[derive(Debug)]
pub struct SimNet {
    cond: NetConditions,
    rng: Rng,
    queue: BinaryHeap<Reverse<InFlight>>,
    order: u64,
    limit: usize,
    stats: SimNetStats,
}

/// Default queue bound (datagrams in flight) [INVENTED].
pub const DEFAULT_QUEUE_LIMIT: usize = 4_000_000;

impl SimNet {
    /// An emulator with a seed and the default queue bound.
    #[must_use]
    pub fn new(cond: NetConditions, seed: u64) -> Self {
        Self::with_limit(cond, seed, DEFAULT_QUEUE_LIMIT)
    }

    /// An emulator with an explicit queue bound.
    #[must_use]
    pub fn with_limit(cond: NetConditions, seed: u64, limit: usize) -> Self {
        Self {
            cond,
            rng: Rng::new(seed ^ 0x5EED_5143_4E45_0001),
            queue: BinaryHeap::new(),
            order: 0,
            limit,
            stats: SimNetStats::default(),
        }
    }

    /// Counters so far.
    #[must_use]
    pub fn stats(&self) -> SimNetStats {
        self.stats
    }

    /// The configured conditions.
    #[must_use]
    pub fn conditions(&self) -> NetConditions {
        self.cond
    }

    /// Datagrams in flight.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.queue.len()
    }

    fn delay(&mut self, c: &LinkConditions) -> (u64, bool) {
        let jitter = if c.jitter_us > 0 {
            self.rng.below(c.jitter_us.saturating_add(1))
        } else {
            0
        };
        let reorder = self.rng.chance(c.reorder);
        let extra = if reorder { c.reorder_delay_us } else { 0 };
        (
            c.latency_us.saturating_add(jitter).saturating_add(extra),
            reorder,
        )
    }

    fn enqueue(&mut self, at_us: u64, from: Endpoint, to: Endpoint, data: Vec<u8>) {
        if self.queue.len() >= self.limit {
            self.stats.overflow = self.stats.overflow.saturating_add(1);
            return;
        }
        self.order = self.order.wrapping_add(1);
        self.queue.push(Reverse(InFlight {
            at_us,
            order: self.order,
            to,
            from,
            data,
        }));
    }

    /// Sends a datagram at `now_us`. The direction (and so the conditions) follow from the endpoints.
    pub fn send(&mut self, now_us: u64, from: Endpoint, to: Endpoint, data: Vec<u8>) {
        self.stats.sent = self.stats.sent.saturating_add(1);
        let c = if to == Endpoint::Server {
            self.cond.up
        } else {
            self.cond.down
        };
        if self.rng.chance(c.loss) {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return;
        }
        let dup = self.rng.chance(c.duplicate);
        let (d, reordered) = self.delay(&c);
        if reordered {
            self.stats.reordered = self.stats.reordered.saturating_add(1);
        }
        if dup {
            self.stats.duplicated = self.stats.duplicated.saturating_add(1);
            let (d2, _) = self.delay(&c);
            self.enqueue(now_us.saturating_add(d2), from, to, data.clone());
        }
        self.enqueue(now_us.saturating_add(d), from, to, data);
    }

    /// Time of the next delivery, if any.
    #[must_use]
    pub fn next_due(&self) -> Option<u64> {
        self.queue.peek().map(|Reverse(f)| f.at_us)
    }

    /// The next delivery due at or before `now_us`.
    pub fn pop_due(&mut self, now_us: u64) -> Option<Delivery> {
        if self.next_due()? > now_us {
            return None;
        }
        let Reverse(f) = self.queue.pop()?;
        self.stats.delivered = self.stats.delivered.saturating_add(1);
        Some(Delivery {
            at_us: f.at_us,
            to: f.to,
            from: f.from,
            data: f.data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(net: &mut SimNet) -> Vec<Delivery> {
        let mut out = Vec::new();
        while let Some(d) = net.pop_due(u64::MAX) {
            out.push(d);
        }
        out
    }

    #[test]
    fn ideal_link_is_fifo_with_latency() {
        let mut net = SimNet::new(NetConditions::symmetric(LinkConditions::ideal(20_000)), 1);
        for i in 0..10u8 {
            net.send(
                u64::from(i) * 1000,
                Endpoint::Bot(0),
                Endpoint::Server,
                vec![i],
            );
        }
        assert_eq!(net.pop_due(19_999), None);
        let got = drain(&mut net);
        assert_eq!(got.len(), 10);
        for (i, d) in got.iter().enumerate() {
            assert_eq!(d.data, vec![i as u8]);
            assert_eq!(d.at_us, 20_000 + i as u64 * 1000);
        }
        assert_eq!(net.stats().delivered, 10);
    }

    #[test]
    fn loss_rate_is_close_to_configured() {
        let c = LinkConditions {
            loss: 0.05,
            ..LinkConditions::ideal(1000)
        };
        let mut net = SimNet::new(NetConditions::symmetric(c), 7);
        for i in 0..20_000u64 {
            net.send(i, Endpoint::Server, Endpoint::Bot(1), vec![]);
        }
        let s = net.stats();
        // 5% of 20k = 1000, 6 sigma ≈ 185.
        assert!((815..=1185).contains(&s.dropped), "{s:?}");
        assert_eq!(drain(&mut net).len() as u64, 20_000 - s.dropped);
    }

    #[test]
    fn jitter_reorders_and_duplicates_copy() {
        let c = LinkConditions {
            jitter_us: 30_000,
            duplicate: 0.1,
            ..LinkConditions::ideal(10_000)
        };
        let mut net = SimNet::new(NetConditions::symmetric(c), 3);
        for i in 0..1000u32 {
            net.send(
                u64::from(i) * 1000,
                Endpoint::Bot(0),
                Endpoint::Server,
                i.to_le_bytes().to_vec(),
            );
        }
        let got = drain(&mut net);
        let s = net.stats();
        assert_eq!(got.len() as u64, 1000 + s.duplicated);
        assert!(s.duplicated > 50, "{s:?}");
        let seqs: Vec<u32> = got
            .iter()
            .map(|d| u32::from_le_bytes(d.data.clone().try_into().unwrap()))
            .collect();
        let inversions = seqs.windows(2).filter(|w| w[1] < w[0]).count();
        assert!(
            inversions > 100,
            "30 ms jitter at 1 ms spacing must reorder ({inversions})"
        );
        for d in &got {
            assert!(d.at_us >= 10_000);
        }
    }

    #[test]
    fn same_seed_same_schedule() {
        let c = LinkConditions {
            jitter_us: 5000,
            loss: 0.1,
            duplicate: 0.05,
            reorder: 0.1,
            reorder_delay_us: 50_000,
            latency_us: 1000,
        };
        let run = |seed| {
            let mut net = SimNet::new(NetConditions::symmetric(c), seed);
            for i in 0..500u32 {
                net.send(
                    u64::from(i) * 100,
                    Endpoint::Bot(i % 7),
                    Endpoint::Server,
                    i.to_le_bytes().to_vec(),
                );
            }
            drain(&mut net)
        };
        assert_eq!(run(9), run(9));
        assert_ne!(run(9), run(10));
    }

    #[test]
    fn queue_is_bounded() {
        let mut net = SimNet::with_limit(NetConditions::default(), 1, 3);
        for _ in 0..5 {
            net.send(0, Endpoint::Server, Endpoint::Bot(0), vec![1]);
        }
        assert_eq!(net.in_flight(), 3);
        assert_eq!(net.stats().overflow, 2);
    }
}
