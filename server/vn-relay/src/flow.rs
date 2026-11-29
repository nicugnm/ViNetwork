// SPDX-License-Identifier: MIT OR Apache-2.0
//! The relay's soft flow table (ADR-0002 rev 4 §D2.1, §D2.5, §D4 "Relay, per (session_id, gen)"; contracts T9).
//!
//! `client addr → (gateway, conn tag)`, 30 s idle TTL `[INVENTED]`. Losing the table loses no session (A2): the
//! client REBINDs. Three entry states:
//!
//! | State | Created by | TTL | Downstream budget |
//! |---|---|---|---|
//! | `HalfOpen` | a forwarded connection request | 10 s `[INVENTED]` (netcode timeout) | ≤ 3 × bytes received |
//! | `Provisional` | a REBIND with an authentic ticket; **≤1 per (session, gen)**, a newer keep-alive sequence replaces it | 3 s | ≤ 3 × bytes received |
//! | `Validated` | the gateway's `validated` flag (CONNECTED session or promoted path) | 30 s idle | none |
//!
//! A full table (64k `[INVENTED]`) evicts the **oldest unvalidated** entry; validated flows are never evicted to
//! make room, and nothing a client sends can modify a validated flow (a spoofed request must not redirect a live
//! player, T10).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_types::{NodeId, SessionId};

/// Which listener slot (of the three per gateway group, §D2.1) a datagram arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ListenerSlot(pub u8);

/// The state of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowState {
    /// A connection request was forwarded from this address.
    HalfOpen,
    /// A REBIND candidate path for `(session, generation)` with keep-alive sequence `seq`.
    Provisional {
        /// The session named by the ticket.
        session: SessionId,
        /// The ticket's path generation.
        generation: u16,
        /// The newest forwarded keep-alive sequence.
        seq: u64,
    },
    /// The gateway vouched for the address.
    Validated,
}

/// One flow entry.
#[derive(Debug, Clone, Copy)]
pub struct Flow {
    /// The gateway the address talks to.
    pub gateway: NodeId,
    /// The listener slot downstream datagrams leave from.
    pub listener: ListenerSlot,
    /// State.
    pub state: FlowState,
    /// The gateway's connection tag (from the route ticket; 0 when unknown).
    pub conn_tag: u64,
    /// Bytes received from the address while unvalidated.
    pub bytes_in: u64,
    /// Bytes sent to the address while unvalidated.
    pub bytes_out: u64,
    /// When the entry was created.
    pub created: Instant,
    /// Last datagram in either direction.
    pub last_seen: Instant,
    order: u64,
}

impl Flow {
    /// True once the gateway validated the address.
    pub fn is_validated(&self) -> bool {
        matches!(self.state, FlowState::Validated)
    }
}

/// Table limits and TTLs.
#[derive(Debug, Clone, Copy)]
pub struct FlowLimits {
    /// Maximum entries of any state.
    pub capacity: usize,
    /// Maximum unvalidated entries (half-open + provisional).
    pub unvalidated_capacity: usize,
    /// Idle TTL of validated flows.
    pub idle_ttl: Duration,
    /// TTL of half-open entries.
    pub half_open_ttl: Duration,
    /// TTL of provisional REBIND flows.
    pub provisional_ttl: Duration,
    /// Downstream bytes allowed per received byte while unvalidated (S-QUIC: 3).
    pub amplification: u64,
}

impl Default for FlowLimits {
    fn default() -> Self {
        Self {
            capacity: 65_536,
            unvalidated_capacity: 32_768,
            idle_ttl: Duration::from_secs(30),
            half_open_ttl: Duration::from_secs(10),
            provisional_ttl: Duration::from_secs(3),
            amplification: 3,
        }
    }
}

/// Result of inserting a provisional REBIND flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionalOutcome {
    /// A new provisional flow exists at the source.
    Inserted,
    /// The new sequence replaced an older candidate at `previous` (supersede, T9).
    Superseded {
        /// The replaced candidate's address.
        previous: SocketAddr,
    },
    /// The source already has a validated flow to the same gateway; the REBIND is forwarded on it.
    OnValidated,
    /// The sequence is not newer than the current candidate's: a replay, dropped.
    Replay,
    /// The table is full of validated flows; nothing was inserted.
    Full,
    /// The source has a validated flow to another gateway; a REBIND never redirects a live flow.
    Conflict,
}

/// Why a downstream datagram was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DownstreamRefusal {
    /// No flow for the destination.
    NoFlow,
    /// The flow belongs to another gateway.
    WrongGateway,
    /// Sending would exceed 3 × the bytes received from an unvalidated address.
    Amplification,
}

/// The flow table.
#[derive(Debug)]
pub struct FlowTable {
    flows: HashMap<SocketAddr, Flow>,
    /// Unvalidated entries by insertion order (oldest first) for eviction.
    unvalidated: BTreeMap<u64, SocketAddr>,
    /// `(session, generation)` → the address of its single provisional flow.
    provisional: HashMap<(SessionId, u16), SocketAddr>,
    next_order: u64,
    limits: FlowLimits,
    evictions: u64,
}

impl FlowTable {
    /// An empty table.
    pub fn new(limits: FlowLimits) -> Self {
        Self {
            flows: HashMap::new(),
            unvalidated: BTreeMap::new(),
            provisional: HashMap::new(),
            next_order: 0,
            limits,
            evictions: 0,
        }
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Unvalidated entries.
    pub fn unvalidated_len(&self) -> usize {
        self.unvalidated.len()
    }

    /// Provisional entries.
    pub fn provisional_len(&self) -> usize {
        self.provisional.len()
    }

    /// Entries evicted to make room since creation.
    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    /// The flow at `addr`.
    pub fn get(&self, addr: &SocketAddr) -> Option<&Flow> {
        self.flows.get(addr)
    }

    /// The provisional flow's address for `(session, generation)`.
    pub fn provisional_addr(&self, session: SessionId, generation: u16) -> Option<SocketAddr> {
        self.provisional.get(&(session, generation)).copied()
    }

    fn remove(&mut self, addr: &SocketAddr) -> Option<Flow> {
        let flow = self.flows.remove(addr)?;
        self.unvalidated.remove(&flow.order);
        if let FlowState::Provisional {
            session,
            generation,
            ..
        } = flow.state
            && self.provisional.get(&(session, generation)) == Some(addr)
        {
            self.provisional.remove(&(session, generation));
        }
        Some(flow)
    }

    /// Makes room for one unvalidated entry; false if the table is full of validated flows.
    fn make_room(&mut self) -> bool {
        while self.flows.len() >= self.limits.capacity
            || self.unvalidated.len() >= self.limits.unvalidated_capacity
        {
            let Some((_, oldest)) = self.unvalidated.pop_first() else {
                return false;
            };
            if self.flows.contains_key(&oldest) {
                // `pop_first` already removed the order entry; remove the rest.
                let _ = self.remove(&oldest);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        true
    }

    fn next_order(&mut self) -> u64 {
        let o = self.next_order;
        self.next_order = self.next_order.wrapping_add(1);
        o
    }

    fn insert_unvalidated(&mut self, addr: SocketAddr, mut flow: Flow) {
        flow.order = self.next_order();
        self.unvalidated.insert(flow.order, addr);
        self.flows.insert(addr, flow);
    }

    /// Records a forwarded connection request from `src`. A validated flow at `src` is left untouched (the request
    /// is still forwarded; the gateway decides), so a spoofed request cannot redirect a live player.
    /// Returns false if no entry could be created (table full of validated flows).
    pub fn note_request(
        &mut self,
        src: SocketAddr,
        gateway: NodeId,
        listener: ListenerSlot,
        bytes: u64,
        now: Instant,
    ) -> bool {
        if let Some(existing) = self.flows.get_mut(&src) {
            match existing.state {
                FlowState::Validated => return true,
                FlowState::HalfOpen => {
                    existing.gateway = gateway;
                    existing.listener = listener;
                    existing.bytes_in = existing.bytes_in.saturating_add(bytes);
                    existing.last_seen = now;
                    return true;
                }
                // A request from a candidate address replaces the candidate (the client gave up on REBIND).
                FlowState::Provisional { .. } => {
                    let _ = self.remove(&src);
                }
            }
        }
        if !self.make_room() {
            return false;
        }
        self.insert_unvalidated(
            src,
            Flow {
                gateway,
                listener,
                state: FlowState::HalfOpen,
                conn_tag: 0,
                bytes_in: bytes,
                bytes_out: 0,
                created: now,
                last_seen: now,
                order: 0,
            },
        );
        true
    }

    /// Records an authentic REBIND for `(session, generation)` with keep-alive sequence `seq` from `src`.
    #[allow(clippy::too_many_arguments)]
    pub fn note_rebind(
        &mut self,
        src: SocketAddr,
        session: SessionId,
        generation: u16,
        seq: u64,
        gateway: NodeId,
        conn_tag: u64,
        listener: ListenerSlot,
        bytes: u64,
        now: Instant,
    ) -> ProvisionalOutcome {
        // A validated flow at the source stays as it is.
        if let Some(existing) = self.flows.get_mut(&src)
            && existing.is_validated()
        {
            if existing.gateway != gateway {
                return ProvisionalOutcome::Conflict;
            }
            existing.last_seen = now;
            return ProvisionalOutcome::OnValidated;
        }
        let key = (session, generation);
        let mut previous = None;
        if let Some(prev_addr) = self.provisional.get(&key).copied() {
            let prev_seq = match self.flows.get(&prev_addr).map(|f| f.state) {
                Some(FlowState::Provisional { seq, .. }) => Some(seq),
                _ => None,
            };
            if let Some(prev_seq) = prev_seq
                && seq <= prev_seq
            {
                return ProvisionalOutcome::Replay;
            }
            // Newer sequence: the older candidate's budget closes (supersede).
            let _ = self.remove(&prev_addr);
            if prev_addr != src {
                previous = Some(prev_addr);
            }
        }
        // An unvalidated entry at the source (half-open, or another session's candidate) is replaced.
        if self.flows.contains_key(&src) {
            let _ = self.remove(&src);
        }
        if !self.make_room() {
            return ProvisionalOutcome::Full;
        }
        self.insert_unvalidated(
            src,
            Flow {
                gateway,
                listener,
                state: FlowState::Provisional {
                    session,
                    generation,
                    seq,
                },
                conn_tag,
                bytes_in: bytes,
                bytes_out: 0,
                created: now,
                last_seen: now,
                order: 0,
            },
        );
        self.provisional.insert(key, src);
        match previous {
            Some(previous) => ProvisionalOutcome::Superseded { previous },
            None => ProvisionalOutcome::Inserted,
        }
    }

    /// An upstream datagram of `bytes` from `src`: returns the flow's gateway and refreshes it.
    pub fn upstream(&mut self, src: &SocketAddr, bytes: u64, now: Instant) -> Option<NodeId> {
        let flow = self.flows.get_mut(src)?;
        if !flow.is_validated() {
            flow.bytes_in = flow.bytes_in.saturating_add(bytes);
        }
        flow.last_seen = now;
        Some(flow.gateway)
    }

    /// A downstream datagram of `bytes` from `gateway` to `dst`. `validated` promotes the flow first (the gateway
    /// vouches for the address); `close` removes it after this datagram. Returns the listener slot to send from.
    pub fn downstream(
        &mut self,
        dst: &SocketAddr,
        gateway: NodeId,
        bytes: u64,
        validated: bool,
        close: bool,
        now: Instant,
    ) -> Result<ListenerSlot, DownstreamRefusal> {
        let limits = self.limits;
        let flow = self.flows.get_mut(dst).ok_or(DownstreamRefusal::NoFlow)?;
        if flow.gateway != gateway {
            return Err(DownstreamRefusal::WrongGateway);
        }
        let listener = flow.listener;
        if validated && !flow.is_validated() {
            let order = flow.order;
            let old = flow.state;
            flow.state = FlowState::Validated;
            flow.last_seen = now;
            self.unvalidated.remove(&order);
            if let FlowState::Provisional {
                session,
                generation,
                ..
            } = old
                && self.provisional.get(&(session, generation)) == Some(dst)
            {
                self.provisional.remove(&(session, generation));
            }
        } else if !flow.is_validated() {
            let allowed = flow.bytes_in.saturating_mul(limits.amplification);
            let after = flow.bytes_out.saturating_add(bytes);
            if after > allowed {
                return Err(DownstreamRefusal::Amplification);
            }
            flow.bytes_out = after;
            flow.last_seen = now;
        } else {
            flow.last_seen = now;
        }
        if close {
            let _ = self.remove(dst);
        }
        Ok(listener)
    }

    /// Drops entries past their TTL.
    pub fn sweep(&mut self, now: Instant) -> usize {
        let limits = self.limits;
        let expired: Vec<SocketAddr> = self
            .flows
            .iter()
            .filter(|(_, f)| match f.state {
                FlowState::Validated => {
                    now.saturating_duration_since(f.last_seen) > limits.idle_ttl
                }
                FlowState::HalfOpen => {
                    now.saturating_duration_since(f.last_seen) > limits.half_open_ttl
                }
                FlowState::Provisional { .. } => {
                    now.saturating_duration_since(f.created) > limits.provisional_ttl
                }
            })
            .map(|(a, _)| *a)
            .collect();
        for a in &expired {
            let _ = self.remove(a);
        }
        expired.len()
    }
}

/// Per-session REBIND history beyond a provisional flow's 3 s life: the lowest acceptable generation and the
/// newest forwarded sequence, so each sequence is forwarded once per `(session, gen)` ("replays from any source
/// dropped", §D2.5 step 1) and promoted generations are not reopened.
#[derive(Debug)]
pub struct RebindHistory {
    entries: HashMap<SessionId, HistoryEntry>,
    capacity: usize,
    ttl: Duration,
}

#[derive(Debug, Clone, Copy)]
struct HistoryEntry {
    min_generation: u16,
    generation: u16,
    max_seq: u64,
    last: Instant,
}

/// Verdict of the history check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryVerdict {
    /// Forward it.
    Fresh,
    /// Sequence already forwarded for this `(session, gen)`.
    Replay,
    /// Generation below one the gateway already promoted past.
    StaleGeneration,
}

impl RebindHistory {
    /// `capacity` sessions, entries forgotten `ttl` after their last REBIND.
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            ttl,
        }
    }

    /// Checks and records `(session, generation, seq)`.
    pub fn check(
        &mut self,
        session: SessionId,
        generation: u16,
        seq: u64,
        now: Instant,
    ) -> HistoryVerdict {
        if let Some(e) = self.entries.get_mut(&session) {
            if generation < e.min_generation {
                return HistoryVerdict::StaleGeneration;
            }
            if generation == e.generation && seq <= e.max_seq {
                return HistoryVerdict::Replay;
            }
            if generation > e.generation || seq > e.max_seq {
                if generation > e.generation {
                    e.generation = generation;
                }
                e.max_seq = seq;
            }
            e.last = now;
            return HistoryVerdict::Fresh;
        }
        if self.entries.len() >= self.capacity {
            self.sweep(now);
            if self.entries.len() >= self.capacity {
                // Full of live entries: forward without history (the gateway's own replay window still holds).
                return HistoryVerdict::Fresh;
            }
        }
        self.entries.insert(
            session,
            HistoryEntry {
                min_generation: generation,
                generation,
                max_seq: seq,
                last: now,
            },
        );
        HistoryVerdict::Fresh
    }

    /// The gateway promoted `(session, generation)`: tickets of that and older generations are stale.
    pub fn promoted(&mut self, session: SessionId, generation: u16, now: Instant) {
        let next = generation.saturating_add(1);
        let e = self.entries.entry(session).or_insert(HistoryEntry {
            min_generation: next,
            generation: next,
            max_seq: 0,
            last: now,
        });
        e.min_generation = e.min_generation.max(next);
        if e.generation < next {
            e.generation = next;
            e.max_seq = 0;
        }
        e.last = now;
    }

    /// Forgets entries idle for longer than the TTL.
    pub fn sweep(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, e| now.saturating_duration_since(e.last) <= ttl);
    }

    /// Number of tracked sessions.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if no session is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn addr(i: u16) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, (i % 250) as u8], 10_000 + i))
    }
    fn sid(i: u64) -> SessionId {
        SessionId::new(i).unwrap()
    }
    const G1: NodeId = NodeId::new(1);
    const G2: NodeId = NodeId::new(2);
    const L0: ListenerSlot = ListenerSlot(0);

    #[test]
    fn half_open_amplification_bound_then_validated() {
        let t = Instant::now();
        let mut ft = FlowTable::new(FlowLimits::default());
        assert!(ft.note_request(addr(1), G1, L0, 1086, t));
        // 3 × 1086 = 3258 bytes may go out before validation.
        assert!(ft.downstream(&addr(1), G1, 3000, false, false, t).is_ok());
        assert_eq!(
            ft.downstream(&addr(1), G1, 300, false, false, t),
            Err(DownstreamRefusal::Amplification)
        );
        assert_eq!(
            ft.downstream(&addr(1), G2, 10, false, false, t),
            Err(DownstreamRefusal::WrongGateway)
        );
        assert!(ft.downstream(&addr(1), G1, 300, true, false, t).is_ok());
        assert!(ft.get(&addr(1)).unwrap().is_validated());
        assert_eq!(ft.unvalidated_len(), 0);
        assert!(
            ft.downstream(&addr(1), G1, 100_000, false, false, t)
                .is_ok()
        );
        // A later request from the same address does not touch the validated flow.
        assert!(ft.note_request(addr(1), G2, ListenerSlot(2), 1086, t));
        assert_eq!(ft.get(&addr(1)).unwrap().gateway, G1);
        // close removes it.
        assert!(ft.downstream(&addr(1), G1, 10, false, true, t).is_ok());
        assert!(ft.get(&addr(1)).is_none());
        assert_eq!(
            ft.downstream(&addr(9), G1, 1, false, false, t),
            Err(DownstreamRefusal::NoFlow)
        );
    }

    #[test]
    fn one_provisional_flow_per_session_gen_with_supersede() {
        let t = Instant::now();
        let mut ft = FlowTable::new(FlowLimits::default());
        let s = sid(77);
        assert_eq!(
            ft.note_rebind(addr(1), s, 0, 10, G1, 5, L0, 160, t),
            ProvisionalOutcome::Inserted
        );
        // Same sequence from another source: replay, dropped.
        assert_eq!(
            ft.note_rebind(addr(2), s, 0, 10, G1, 5, L0, 160, t),
            ProvisionalOutcome::Replay
        );
        // Older sequence: replay.
        assert_eq!(
            ft.note_rebind(addr(2), s, 0, 9, G1, 5, L0, 160, t),
            ProvisionalOutcome::Replay
        );
        // Newer sequence from another source supersedes.
        assert_eq!(
            ft.note_rebind(addr(2), s, 0, 11, G1, 5, L0, 160, t),
            ProvisionalOutcome::Superseded { previous: addr(1) }
        );
        assert!(ft.get(&addr(1)).is_none());
        assert_eq!(ft.provisional_addr(s, 0), Some(addr(2)));
        assert_eq!(ft.provisional_len(), 1);
        // The superseded candidate's budget is closed: nothing more goes to addr(1).
        assert_eq!(
            ft.downstream(&addr(1), G1, 10, false, false, t),
            Err(DownstreamRefusal::NoFlow)
        );
        // Candidate tx ≤ 3 × rx.
        assert!(ft.downstream(&addr(2), G1, 480, false, false, t).is_ok());
        assert_eq!(
            ft.downstream(&addr(2), G1, 1, false, false, t),
            Err(DownstreamRefusal::Amplification)
        );
        // Another generation of the same session is a separate key.
        assert_eq!(
            ft.note_rebind(addr(3), s, 1, 1, G1, 5, L0, 160, t),
            ProvisionalOutcome::Inserted
        );
        assert_eq!(ft.provisional_len(), 2);
        // Promotion via the validated flag.
        assert!(ft.downstream(&addr(2), G1, 46, true, false, t).is_ok());
        assert_eq!(ft.provisional_addr(s, 0), None);
        assert!(ft.get(&addr(2)).unwrap().is_validated());
        // A REBIND from a validated source is forwarded without a new entry; to another gateway it conflicts.
        assert_eq!(
            ft.note_rebind(addr(2), s, 0, 50, G1, 5, L0, 160, t),
            ProvisionalOutcome::OnValidated
        );
        assert_eq!(
            ft.note_rebind(addr(2), s, 0, 51, G2, 5, L0, 160, t),
            ProvisionalOutcome::Conflict
        );
    }

    #[test]
    fn full_table_evicts_oldest_unvalidated_never_validated() {
        let t = Instant::now();
        let limits = FlowLimits {
            capacity: 4,
            unvalidated_capacity: 4,
            ..FlowLimits::default()
        };
        let mut ft = FlowTable::new(limits);
        assert!(ft.note_request(addr(1), G1, L0, 1086, t));
        assert!(ft.downstream(&addr(1), G1, 10, true, false, t).is_ok()); // validated
        for i in 2..=4 {
            assert!(ft.note_request(addr(i), G1, L0, 1086, t));
        }
        assert_eq!(ft.len(), 4);
        assert!(ft.note_request(addr(5), G1, L0, 1086, t));
        assert_eq!(ft.len(), 4);
        assert!(ft.get(&addr(2)).is_none(), "oldest unvalidated evicted");
        assert!(ft.get(&addr(1)).is_some(), "validated kept");
        assert_eq!(ft.evictions(), 1);
        // Fill with validated flows: new unvalidated entries are refused.
        for i in [3, 4, 5] {
            assert!(ft.downstream(&addr(i), G1, 10, true, false, t).is_ok());
        }
        assert!(!ft.note_request(addr(6), G1, L0, 1086, t));
        assert_eq!(
            ft.note_rebind(addr(7), sid(1), 0, 1, G1, 0, L0, 160, t),
            ProvisionalOutcome::Full
        );
    }

    #[test]
    fn ttls() {
        let t = Instant::now();
        let mut ft = FlowTable::new(FlowLimits::default());
        assert!(ft.note_request(addr(1), G1, L0, 1086, t));
        assert_eq!(
            ft.note_rebind(addr(2), sid(1), 0, 1, G1, 0, L0, 160, t),
            ProvisionalOutcome::Inserted
        );
        assert!(ft.note_request(addr(3), G1, L0, 1086, t));
        assert!(ft.downstream(&addr(3), G1, 10, true, false, t).is_ok());
        assert_eq!(ft.sweep(t + Duration::from_millis(3001)), 1); // provisional gone
        assert_eq!(ft.sweep(t + Duration::from_millis(10_001)), 1); // half-open gone
        assert_eq!(ft.sweep(t + Duration::from_millis(30_001)), 1); // validated idle gone
        assert!(ft.is_empty());
        assert_eq!(ft.provisional_len(), 0);
    }

    #[test]
    fn history_replay_and_generations() {
        let t = Instant::now();
        let mut h = RebindHistory::new(16, Duration::from_secs(12));
        let s = sid(5);
        assert_eq!(h.check(s, 0, 10, t), HistoryVerdict::Fresh);
        assert_eq!(h.check(s, 0, 10, t), HistoryVerdict::Replay);
        assert_eq!(h.check(s, 0, 11, t), HistoryVerdict::Fresh);
        h.promoted(s, 0, t);
        assert_eq!(h.check(s, 0, 12, t), HistoryVerdict::StaleGeneration);
        assert_eq!(h.check(s, 1, 1, t), HistoryVerdict::Fresh);
        h.sweep(t + Duration::from_secs(13));
        assert!(h.is_empty());
    }

    proptest! {
        // TLA+ path-model invariants on random operation sequences: ≤1 provisional flow per (session, gen),
        // unvalidated tx ≤ 3 × rx, capacity never exceeded, indexes consistent.
        #[test]
        fn invariants_hold(ops in proptest::collection::vec((0u8..5, 0u16..12, 0u64..4, 0u16..2, 0u64..20, 1u64..1500), 1..300)) {
            let t0 = Instant::now();
            let limits = FlowLimits { capacity: 8, unvalidated_capacity: 6, ..FlowLimits::default() };
            let mut ft = FlowTable::new(limits);
            for (step, (op, a, s, g, seq, n)) in ops.into_iter().enumerate() {
                let now = t0 + Duration::from_millis(step as u64 * 50);
                let src = addr(a);
                match op {
                    0 => { let _ = ft.note_request(src, G1, L0, n, now); }
                    1 => { let _ = ft.note_rebind(src, sid(s + 1), g, seq, G1, 0, L0, n, now); }
                    2 => { let _ = ft.downstream(&src, G1, n, false, false, now); }
                    3 => { let _ = ft.downstream(&src, G1, n, n % 7 == 0, n % 11 == 0, now); }
                    _ => { let _ = ft.sweep(now); }
                }
                prop_assert!(ft.len() <= limits.capacity);
                prop_assert!(ft.unvalidated_len() <= limits.unvalidated_capacity);
                let mut per_key = std::collections::HashMap::new();
                for (addr, f) in &ft.flows {
                    if !f.is_validated() {
                        prop_assert!(f.bytes_out <= f.bytes_in.saturating_mul(3));
                        prop_assert_eq!(ft.unvalidated.get(&f.order), Some(addr));
                    }
                    if let FlowState::Provisional { session, generation, .. } = f.state {
                        *per_key.entry((session, generation)).or_insert(0) += 1;
                        prop_assert_eq!(ft.provisional.get(&(session, generation)), Some(addr));
                    }
                }
                prop_assert!(per_key.values().all(|c| *c <= 1));
                prop_assert_eq!(per_key.len(), ft.provisional.len());
            }
        }
    }
}
