// SPDX-License-Identifier: MIT OR Apache-2.0
//! A deterministic in-memory link simulator for tests: loss, latency, jitter, reordering and duplication per
//! directed link, driven by a seeded RNG and a virtual clock (no sockets, no wall time).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

/// Impairments of one directed link. Probabilities are in per-mille (0..=1000).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinkConfig {
    /// One-way base latency.
    pub latency: Duration,
    /// Uniform extra delay in `[0, jitter]`.
    pub jitter: Duration,
    /// Drop probability (‰).
    pub loss_permille: u32,
    /// Duplication probability (‰).
    pub duplicate_permille: u32,
    /// Probability (‰) that a datagram is held back by `reorder_delay`.
    pub reorder_permille: u32,
    /// Extra delay of reordered datagrams.
    pub reorder_delay: Duration,
    /// Link is cut: everything is dropped.
    pub down: bool,
}

impl LinkConfig {
    /// A perfect link with `latency`.
    pub const fn ideal(latency: Duration) -> Self {
        Self {
            latency,
            jitter: Duration::ZERO,
            loss_permille: 0,
            duplicate_permille: 0,
            reorder_permille: 0,
            reorder_delay: Duration::ZERO,
            down: false,
        }
    }
}

/// A datagram in flight or delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// Source.
    pub from: SocketAddr,
    /// Destination.
    pub to: SocketAddr,
    /// Bytes.
    pub data: Vec<u8>,
}

/// Counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SimStats {
    /// Datagrams sent.
    pub sent: u64,
    /// Dropped by loss or a down link.
    pub dropped: u64,
    /// Extra copies injected.
    pub duplicated: u64,
    /// Held back for reordering.
    pub reordered: u64,
    /// Delivered.
    pub delivered: u64,
    /// Bytes sent per destination (for amplification accounting).
    pub bytes_to: u64,
}

/// The simulated network.
#[derive(Debug)]
pub struct SimNetwork {
    rng: StdRng,
    default: LinkConfig,
    links: HashMap<(SocketAddr, SocketAddr), LinkConfig>,
    queue: BinaryHeap<Reverse<(Instant, u64, usize)>>,
    slots: Vec<Option<Datagram>>,
    free: Vec<usize>,
    order: u64,
    stats: SimStats,
    bytes_to: HashMap<SocketAddr, u64>,
}

impl SimNetwork {
    /// A network whose links default to `default`, with a deterministic `seed`.
    pub fn new(seed: u64, default: LinkConfig) -> Self {
        Self {
            rng: StdRng::seed_from_u64(seed),
            default,
            links: HashMap::new(),
            queue: BinaryHeap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            order: 0,
            stats: SimStats::default(),
            bytes_to: HashMap::new(),
        }
    }

    /// Overrides the directed link `from → to`.
    pub fn set_link(&mut self, from: SocketAddr, to: SocketAddr, cfg: LinkConfig) {
        self.links.insert((from, to), cfg);
    }

    /// Counters.
    pub fn stats(&self) -> SimStats {
        self.stats
    }

    /// Total bytes ever sent to `addr` (including dropped ones).
    pub fn bytes_sent_to(&self, addr: SocketAddr) -> u64 {
        self.bytes_to.get(&addr).copied().unwrap_or(0)
    }

    fn chance(&mut self, permille: u32) -> bool {
        permille > 0 && self.rng.random_range(0..1000u32) < permille
    }

    fn delay(&mut self, cfg: &LinkConfig) -> Duration {
        let jitter_us = u64::try_from(cfg.jitter.as_micros()).unwrap_or(0);
        let extra = if jitter_us > 0 {
            self.rng.random_range(0..=jitter_us)
        } else {
            0
        };
        cfg.latency.saturating_add(Duration::from_micros(extra))
    }

    fn enqueue(&mut self, at: Instant, d: Datagram) {
        let slot = match self.free.pop() {
            Some(i) => {
                if let Some(s) = self.slots.get_mut(i) {
                    *s = Some(d);
                }
                i
            }
            None => {
                self.slots.push(Some(d));
                self.slots.len().saturating_sub(1)
            }
        };
        self.order = self.order.wrapping_add(1);
        self.queue.push(Reverse((at, self.order, slot)));
    }

    /// Sends a datagram at `now`.
    pub fn send(&mut self, now: Instant, from: SocketAddr, to: SocketAddr, data: Vec<u8>) {
        let cfg = self.links.get(&(from, to)).copied().unwrap_or(self.default);
        self.stats.sent = self.stats.sent.saturating_add(1);
        let e = self.bytes_to.entry(to).or_insert(0);
        *e = e.saturating_add(data.len() as u64);
        self.stats.bytes_to = self.stats.bytes_to.saturating_add(data.len() as u64);
        if cfg.down || self.chance(cfg.loss_permille) {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return;
        }
        let copies = if self.chance(cfg.duplicate_permille) {
            self.stats.duplicated = self.stats.duplicated.saturating_add(1);
            2
        } else {
            1
        };
        for _ in 0..copies {
            let mut delay = self.delay(&cfg);
            if self.chance(cfg.reorder_permille) {
                self.stats.reordered = self.stats.reordered.saturating_add(1);
                delay = delay.saturating_add(cfg.reorder_delay);
            }
            let at = now.checked_add(delay).unwrap_or(now);
            self.enqueue(
                at,
                Datagram {
                    from,
                    to,
                    data: data.clone(),
                },
            );
        }
    }

    /// Time of the next delivery.
    pub fn next_delivery(&self) -> Option<Instant> {
        self.queue.peek().map(|Reverse((at, _, _))| *at)
    }

    /// Removes and returns every datagram due at or before `until`, in delivery order.
    pub fn deliver(&mut self, until: Instant) -> Vec<Datagram> {
        let mut out = Vec::new();
        while let Some(Reverse((at, _, slot))) = self.queue.peek().copied() {
            if at > until {
                break;
            }
            self.queue.pop();
            if let Some(d) = self.slots.get_mut(slot).and_then(Option::take) {
                self.free.push(slot);
                self.stats.delivered = self.stats.delivered.saturating_add(1);
                out.push(d);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(p: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], p))
    }

    #[test]
    fn deterministic_loss_dup_reorder() {
        let run = || {
            let t0 = Instant::now();
            let mut n = SimNetwork::new(
                9,
                LinkConfig {
                    latency: Duration::from_millis(10),
                    jitter: Duration::from_millis(5),
                    loss_permille: 200,
                    duplicate_permille: 100,
                    reorder_permille: 100,
                    reorder_delay: Duration::from_millis(30),
                    down: false,
                },
            );
            for i in 0..1000u32 {
                n.send(
                    t0 + Duration::from_millis(u64::from(i)),
                    a(1),
                    a(2),
                    i.to_le_bytes().to_vec(),
                );
            }
            let got: Vec<u32> = n
                .deliver(t0 + Duration::from_secs(10))
                .into_iter()
                .map(|d| u32::from_le_bytes(d.data.try_into().unwrap()))
                .collect();
            (got, n.stats())
        };
        let (g1, s1) = run();
        let (g2, s2) = run();
        let t = Instant::now();
        let _ = t;
        assert_eq!(s1.sent, 1000);
        assert_eq!(s1.dropped, s2.dropped);
        assert_eq!(g1.len(), g2.len());
        assert!(s1.dropped > 150 && s1.dropped < 250, "{s1:?}");
        assert!(s1.duplicated > 0 && s1.reordered > 0);
        assert!(
            g1.windows(2).any(|w| w[0] > w[1]),
            "some reordering expected"
        );
    }
}
