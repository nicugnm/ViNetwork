// SPDX-License-Identifier: MIT OR Apache-2.0
//! Inbound per-client caps (contracts rev 3 §5.11; ADR-0002 rev 4 §D6 inbound limits; threat model §6 "Input rate").
//!
//! - ≤60 pps and ≤16 KB/s per client, 2 s burst; OWNER/INPUT ≤8 KB/s; `@vn attest` events ≤2/s;
//! - 10 s of sustained excess → kick and `net.cap_exceeded` (action kick);
//! - reliable client messages ≤16 KB, no client BULK;
//! - ≤2 reassemblies per channel, 2 s timeout, a gateway-wide reassembly cap (64 MB, ADR-0002 §D6) that sheds the
//!   newest, then names the largest consumers to kick.
//!
//! Excess means a datagram or message was dropped by a cap. "Sustained" = drops recurring at least once per second
//! for 10 s `[INVENTED]` reading of §5.11.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::bucket::{Rate, TokenBucket};
use crate::types::{Channel, ConnId};

/// Cap values (all `[INVENTED]` defaults from contracts §5.11).
#[derive(Debug, Clone, Copy)]
pub struct CapConfig {
    /// Datagrams per second (burst 2 s).
    pub pps: Rate,
    /// Bytes per second (burst 2 s).
    pub bytes: Rate,
    /// OWNER/INPUT bytes per second (burst 2 s).
    pub owner_input: Rate,
    /// `@vn attest` events per second.
    pub attest: Rate,
    /// Sustained excess before a kick.
    pub sustain: Duration,
    /// Largest reliable client message.
    pub max_reliable: usize,
    /// Concurrent reassemblies per channel.
    pub reassemblies_per_channel: usize,
    /// Reassembly timeout.
    pub reassembly_timeout: Duration,
    /// Gateway-wide reassembly bytes.
    pub reassembly_total: usize,
}

impl Default for CapConfig {
    fn default() -> Self {
        Self {
            pps: Rate::with_burst_secs(60.0, 2.0),
            bytes: Rate::with_burst_secs(16.0 * 1024.0, 2.0),
            owner_input: Rate::with_burst_secs(8.0 * 1024.0, 2.0),
            attest: Rate::new(2.0, 2.0),
            sustain: Duration::from_secs(10),
            max_reliable: 16 * 1024,
            reassemblies_per_channel: 2,
            reassembly_timeout: Duration::from_secs(2),
            reassembly_total: 64 * 1024 * 1024,
        }
    }
}

/// Which cap fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapKind {
    /// Datagram rate.
    Pps,
    /// Byte rate.
    Bytes,
    /// OWNER/INPUT byte rate.
    OwnerInput,
    /// Attested events.
    Attest,
    /// A reliable message over 16 KB.
    MessageSize,
    /// A channel the client may not send on (BULK, SNAPSHOT, STATE).
    Direction,
    /// Too many concurrent reassemblies.
    Reassembly,
    /// Per-event-type IDL rate/burst.
    EventRate,
}

impl CapKind {
    /// The rule string for security events.
    pub fn rule(self) -> &'static str {
        match self {
            CapKind::Pps => "§5.11.pps",
            CapKind::Bytes => "§5.11.bytes",
            CapKind::OwnerInput => "§5.11.owner_input",
            CapKind::Attest => "§5.11.attest",
            CapKind::MessageSize => "§5.11.reliable_16KB",
            CapKind::Direction => "ADR-0002.D6.direction",
            CapKind::Reassembly => "§5.11.reassembly",
            CapKind::EventRate => "IDL.rate",
        }
    }
}

/// Verdict for one inbound unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapVerdict {
    /// Within caps.
    Accept,
    /// Dropped by a cap.
    Drop(CapKind),
    /// Dropped, and the excess has been sustained (or the violation is a protocol error): kick the session.
    Kick(CapKind),
}

/// Per-session limiter.
#[derive(Debug, Clone)]
pub struct InboundLimiter {
    cfg: CapConfig,
    pps: TokenBucket,
    bytes: TokenBucket,
    owner: TokenBucket,
    attest: TokenBucket,
    streak_start: Option<Instant>,
    last_excess: Option<Instant>,
    drops: u64,
}

impl InboundLimiter {
    /// Full buckets.
    pub fn new(cfg: CapConfig) -> Self {
        Self {
            pps: TokenBucket::full(cfg.pps),
            bytes: TokenBucket::full(cfg.bytes),
            owner: TokenBucket::full(cfg.owner_input),
            attest: TokenBucket::full(cfg.attest),
            cfg,
            streak_start: None,
            last_excess: None,
            drops: 0,
        }
    }

    /// Drops counted so far.
    pub fn drops(&self) -> u64 {
        self.drops
    }

    fn excess(&mut self, kind: CapKind, now: Instant) -> CapVerdict {
        self.drops = self.drops.saturating_add(1);
        let continuing = self
            .last_excess
            .is_some_and(|l| now.saturating_duration_since(l) <= Duration::from_secs(1));
        if !continuing {
            self.streak_start = Some(now);
        }
        self.last_excess = Some(now);
        let sustained = self
            .streak_start
            .is_some_and(|s| now.saturating_duration_since(s) >= self.cfg.sustain);
        if sustained {
            CapVerdict::Kick(kind)
        } else {
            CapVerdict::Drop(kind)
        }
    }

    /// One received datagram of `len` bytes (called by the transport per datagram).
    pub fn on_datagram(&mut self, len: usize, now: Instant) -> CapVerdict {
        if !self.pps.try_take(self.cfg.pps, 1.0, now) {
            return self.excess(CapKind::Pps, now);
        }
        #[allow(clippy::cast_precision_loss)]
        let l = len as f64;
        if !self.bytes.try_take(self.cfg.bytes, l, now) {
            return self.excess(CapKind::Bytes, now);
        }
        CapVerdict::Accept
    }

    /// One complete message on `channel`: direction and size rules, then the OWNER/INPUT byte cap.
    pub fn on_message(&mut self, channel: Channel, len: usize, now: Instant) -> CapVerdict {
        if !channel.client_may_send() {
            // A protocol violation, not a rate excess: kick at once.
            self.drops = self.drops.saturating_add(1);
            return CapVerdict::Kick(CapKind::Direction);
        }
        if channel.reliable() && len > self.cfg.max_reliable {
            self.drops = self.drops.saturating_add(1);
            return CapVerdict::Kick(CapKind::MessageSize);
        }
        if channel == Channel::OwnerInput {
            #[allow(clippy::cast_precision_loss)]
            let l = len as f64;
            if !self.owner.try_take(self.cfg.owner_input, l, now) {
                return self.excess(CapKind::OwnerInput, now);
            }
        }
        CapVerdict::Accept
    }

    /// One `@vn attest` event.
    pub fn on_attest(&mut self, now: Instant) -> CapVerdict {
        if self.attest.try_take(self.cfg.attest, 1.0, now) {
            CapVerdict::Accept
        } else {
            self.excess(CapKind::Attest, now)
        }
    }

    /// Counts an excess decided elsewhere (per-event-type IDL rates) toward the sustained-excess kick.
    pub fn note_excess(&mut self, kind: CapKind, now: Instant) -> CapVerdict {
        self.excess(kind, now)
    }
}

/// Gateway-wide reassembly accounting (the transport calls it when a fragmented reliable message starts, grows and
/// ends). `vn-net` owns fragment handling; this enforces the §5.11 / §D6 budgets across all sessions.
#[derive(Debug)]
pub struct ReassemblyBudget {
    cfg: CapConfig,
    open: HashMap<(ConnId, Channel, u16), (usize, Instant)>,
    per_conn: HashMap<ConnId, usize>,
    total: usize,
}

/// Why a reassembly was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReassemblyRefusal {
    /// Already two on this channel.
    PerChannel,
    /// The message would exceed 16 KB.
    TooLarge,
    /// The gateway-wide budget is spent (shed the newest).
    GatewayFull,
}

impl ReassemblyBudget {
    /// An empty budget.
    pub fn new(cfg: CapConfig) -> Self {
        Self {
            cfg,
            open: HashMap::new(),
            per_conn: HashMap::new(),
            total: 0,
        }
    }

    /// Bytes held across all sessions.
    pub fn total(&self) -> usize {
        self.total
    }

    /// Adds `bytes` to reassembly `frag_id` of `(conn, channel)`, starting it if new.
    pub fn add(
        &mut self,
        conn: ConnId,
        channel: Channel,
        frag_id: u16,
        bytes: usize,
        now: Instant,
    ) -> Result<(), ReassemblyRefusal> {
        let key = (conn, channel, frag_id);
        let current = self.open.get(&key).map(|(b, _)| *b);
        if current.is_none() {
            let on_channel = self
                .open
                .keys()
                .filter(|(c, ch, _)| *c == conn && *ch == channel)
                .count();
            if on_channel >= self.cfg.reassemblies_per_channel {
                return Err(ReassemblyRefusal::PerChannel);
            }
        }
        let new_len = current.unwrap_or(0).saturating_add(bytes);
        if new_len > self.cfg.max_reliable {
            self.end(conn, channel, frag_id);
            return Err(ReassemblyRefusal::TooLarge);
        }
        if self.total.saturating_add(bytes) > self.cfg.reassembly_total {
            return Err(ReassemblyRefusal::GatewayFull);
        }
        let started = self.open.get(&key).map_or(now, |(_, s)| *s);
        self.open.insert(key, (new_len, started));
        self.total = self.total.saturating_add(bytes);
        let c = self.per_conn.entry(conn).or_insert(0);
        *c = c.saturating_add(bytes);
        Ok(())
    }

    /// A reassembly completed or was abandoned.
    pub fn end(&mut self, conn: ConnId, channel: Channel, frag_id: u16) {
        if let Some((b, _)) = self.open.remove(&(conn, channel, frag_id)) {
            self.total = self.total.saturating_sub(b);
            if let Some(c) = self.per_conn.get_mut(&conn) {
                *c = c.saturating_sub(b);
                if *c == 0 {
                    self.per_conn.remove(&conn);
                }
            }
        }
    }

    /// Drops every reassembly of a closed connection.
    pub fn close(&mut self, conn: ConnId) {
        let keys: Vec<_> = self
            .open
            .keys()
            .filter(|(c, _, _)| *c == conn)
            .copied()
            .collect();
        for (c, ch, f) in keys {
            self.end(c, ch, f);
        }
    }

    /// Expires reassemblies older than the timeout; returns them so the transport can drop their fragments.
    pub fn sweep(&mut self, now: Instant) -> Vec<(ConnId, Channel, u16)> {
        let timeout = self.cfg.reassembly_timeout;
        let expired: Vec<_> = self
            .open
            .iter()
            .filter(|(_, (_, s))| now.saturating_duration_since(*s) > timeout)
            .map(|(k, _)| *k)
            .collect();
        for (c, ch, f) in &expired {
            self.end(*c, *ch, *f);
        }
        expired
    }

    /// The `n` connections holding the most reassembly bytes (kick candidates when the budget stays full).
    pub fn largest_consumers(&self, n: usize) -> Vec<(ConnId, usize)> {
        let mut v: Vec<(ConnId, usize)> = self.per_conn.iter().map(|(c, b)| (*c, *b)).collect();
        v.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pps_and_bytes_caps_then_sustained_kick() {
        let t0 = Instant::now();
        let mut l = InboundLimiter::new(CapConfig::default());
        // Burst: 120 datagrams pass at once, the 121st is dropped.
        for _ in 0..120 {
            assert_eq!(l.on_datagram(100, t0), CapVerdict::Accept);
        }
        assert_eq!(l.on_datagram(100, t0), CapVerdict::Drop(CapKind::Pps));
        // A client flooding at 200 pps for 10 s is kicked at the 10 s mark, not before.
        let mut kicked_at = None;
        for ms in (0..12_000u64).step_by(5) {
            let now = t0 + Duration::from_millis(ms);
            if let CapVerdict::Kick(k) = l.on_datagram(100, now) {
                assert_eq!(k, CapKind::Pps);
                kicked_at = Some(ms);
                break;
            }
        }
        let at = kicked_at.expect("kicked");
        assert!((10_000..=10_100).contains(&at), "{at}");
    }

    #[test]
    fn honest_client_is_never_kicked() {
        // 30 pps × 500 B = 15 KB/s for 60 s: under every cap.
        let t0 = Instant::now();
        let mut l = InboundLimiter::new(CapConfig::default());
        for i in 0..1800u64 {
            let now = t0 + Duration::from_millis(i * 33);
            assert_eq!(l.on_datagram(500, now), CapVerdict::Accept, "at {i}");
            assert_eq!(
                l.on_message(Channel::OwnerInput, 200, now),
                CapVerdict::Accept
            );
        }
        assert_eq!(l.drops(), 0);
    }

    #[test]
    fn byte_cap_and_owner_cap() {
        let t0 = Instant::now();
        let mut l = InboundLimiter::new(CapConfig::default());
        // 32 KB burst of bytes.
        assert_eq!(l.on_datagram(1200, t0), CapVerdict::Accept);
        let mut n = 1;
        while l.on_datagram(1200, t0) == CapVerdict::Accept {
            n += 1;
        }
        assert_eq!(n, 27); // 27 × 1200 = 32,400 ≤ 32,768
        let mut l = InboundLimiter::new(CapConfig::default());
        let mut owner = 0;
        while l.on_message(Channel::OwnerInput, 1000, t0) == CapVerdict::Accept {
            owner += 1;
        }
        assert_eq!(owner, 16); // 16 KB burst
    }

    #[test]
    fn direction_and_size_violations_kick() {
        let t0 = Instant::now();
        let mut l = InboundLimiter::new(CapConfig::default());
        assert_eq!(
            l.on_message(Channel::Bulk, 10, t0),
            CapVerdict::Kick(CapKind::Direction)
        );
        assert_eq!(
            l.on_message(Channel::Snapshot, 10, t0),
            CapVerdict::Kick(CapKind::Direction)
        );
        assert_eq!(
            l.on_message(Channel::Events, 16 * 1024 + 1, t0),
            CapVerdict::Kick(CapKind::MessageSize)
        );
        assert_eq!(
            l.on_message(Channel::Events, 16 * 1024, t0),
            CapVerdict::Accept
        );
    }

    #[test]
    fn attest_two_per_second() {
        let t0 = Instant::now();
        let mut l = InboundLimiter::new(CapConfig::default());
        assert_eq!(l.on_attest(t0), CapVerdict::Accept);
        assert_eq!(l.on_attest(t0), CapVerdict::Accept);
        assert_eq!(l.on_attest(t0), CapVerdict::Drop(CapKind::Attest));
        assert_eq!(
            l.on_attest(t0 + Duration::from_millis(500)),
            CapVerdict::Accept
        );
    }

    #[test]
    fn reassembly_budget() {
        let t0 = Instant::now();
        let cfg = CapConfig {
            reassembly_total: 40_000,
            ..CapConfig::default()
        };
        let mut b = ReassemblyBudget::new(cfg);
        let c1 = ConnId(1);
        assert!(b.add(c1, Channel::Events, 1, 1000, t0).is_ok());
        assert!(b.add(c1, Channel::Events, 2, 1000, t0).is_ok());
        assert_eq!(
            b.add(c1, Channel::Events, 3, 1000, t0),
            Err(ReassemblyRefusal::PerChannel)
        );
        assert!(b.add(c1, Channel::ChatUi, 3, 1000, t0).is_ok());
        assert_eq!(
            b.add(c1, Channel::Events, 1, 16 * 1024, t0),
            Err(ReassemblyRefusal::TooLarge)
        );
        assert_eq!(b.total(), 2000);
        for i in 0..20u64 {
            let _ = b.add(ConnId(100 + i), Channel::Events, 1, 2000, t0);
        }
        assert!(b.total() <= 40_000);
        assert_eq!(
            b.add(ConnId(999), Channel::Events, 1, 2000, t0),
            Err(ReassemblyRefusal::GatewayFull)
        );
        assert_eq!(b.largest_consumers(1).len(), 1);
        let expired = b.sweep(t0 + Duration::from_secs(3));
        assert!(!expired.is_empty());
        assert_eq!(b.total(), 0);
    }
}
