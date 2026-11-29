// SPDX-License-Identifier: MIT OR Apache-2.0
//! The relay core: a sans-I/O state machine (ADR-0002 rev 4 §D2.1-§D2.5, §D10; contracts T6-T10).
//!
//! The I/O layers ([`crate::inproc`], [`crate::udp`]) feed it client datagrams and gateway downstream datagrams and
//! carry out its verdicts. It holds only soft state (A2): the flow table, the REBIND history, admission buckets, the
//! attempt sketch, the signed membership and allow-map, and the T10 deny list. It never holds session keys and has
//! no control-plane client (contracts B11).
//!
//! Upstream order, cheapest first (§D10.2):
//! 1. size and first byte, fixed clear fields ([`crate::classify`]);
//! 2. connection requests: deny list (T10) → attack-mode admission (allow-map or global budget) → per-IP bucket →
//!    rank selection (HMAC) → per-gateway forward budget (≤ 1.5 × admission ÷ relays) → half-open flow;
//! 3. REBIND: per-source bucket → **open the ticket** (one AEAD) → world, expiry, live gateway → attempt sketch
//!    (≤4 per 5 s per (session, gen)) → history (each sequence once; promoted generations stale) → the single
//!    provisional flow per (session, gen) (supersede);
//! 4. session packets: only on an existing flow.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_types::{NodeId, SessionId, WorldId};

use crate::bucket::{HashedBuckets, Rate, TokenBucket};
use crate::classify::{self, ClassifyError, PacketClass, REQUEST_LEN};
use crate::flow::{
    DownstreamRefusal, FlowLimits, FlowState, FlowTable, HistoryVerdict, ListenerSlot,
    ProvisionalOutcome, RebindHistory,
};
use crate::link::RelayId;
use crate::select::GatewaySelectKey;
use crate::sketch::AttemptSketch;
use crate::snapshot::{DenyList, SnapshotError, SnapshotState, SnapshotUpdate};
use crate::ticket::{RouteTicket, RouteTicketKey, TicketError};

/// Relay configuration. Every number is an `[INVENTED]` default from ADR-0002 rev 4 unless noted.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// This relay.
    pub relay_id: RelayId,
    /// The world it serves.
    pub world: WorldId,
    /// Largest token lifetime plus skew: requests must expire in `(now, now + this]` (§D10.2; tokens live 30 s).
    pub max_request_expiry: Duration,
    /// Per-IP connection-request bucket, normal mode (§D10.2: 4/s, burst 16).
    pub request_rate: Rate,
    /// Per-source REBIND bucket (§D2.5 step 1; 4/s burst 8 `[INVENTED]`).
    pub rebind_rate: Rate,
    /// log2 of the per-source bucket table size.
    pub bucket_bits: u32,
    /// REBIND attempts per (session, gen) per window (4 per 5 s).
    pub attempt_limit: u16,
    /// Attempt-sketch window.
    pub attempt_window: Duration,
    /// log2 of the sketch width (16 → 512 KB).
    pub sketch_bits: u32,
    /// Flow table limits.
    pub flows: FlowLimits,
    /// Sessions tracked by the REBIND history.
    pub history_capacity: usize,
    /// REBIND history TTL.
    pub history_ttl: Duration,
    /// Handshakes per second one gateway admits (ADR-0002: ≥2,000).
    pub gateway_admission_rate: f64,
    /// Relays in the gateway group's pools; each relay forwards ≤ 1.5 × admission ÷ relays to one gateway (§D2.3).
    pub relays_in_group: u32,
    /// Global connection-request budget in attack mode (§D10.3).
    pub attack_request_budget: Rate,
    /// T10 deny-list capacity.
    pub deny_capacity: usize,
}

impl RelayConfig {
    /// Defaults for `relay_id` in `world`.
    pub fn new(relay_id: RelayId, world: WorldId) -> Self {
        Self {
            relay_id,
            world,
            max_request_expiry: Duration::from_secs(45),
            request_rate: Rate::new(4.0, 16.0),
            rebind_rate: Rate::new(4.0, 8.0),
            bucket_bits: 16,
            attempt_limit: 4,
            attempt_window: Duration::from_secs(5),
            sketch_bits: 16,
            flows: FlowLimits::default(),
            history_capacity: 65_536,
            history_ttl: Duration::from_secs(12),
            gateway_admission_rate: 2_000.0,
            relays_in_group: 1,
            attack_request_budget: Rate::new(200.0, 400.0),
            deny_capacity: 65_536,
        }
    }
}

/// The relay's keys (from its `secrets/relay/`).
#[derive(Debug, Clone)]
pub struct RelayKeys {
    /// Route-ticket key (opens REBIND tickets).
    pub route: RouteTicketKey,
    /// `k_gw` (gateway rank).
    pub select: GatewaySelectKey,
    /// Cell-manager key that signs gateway membership.
    pub membership: Option<ed25519_dalek::VerifyingKey>,
    /// `auth` key that signs allow-maps.
    pub allow_map: Option<ed25519_dalek::VerifyingKey>,
}

/// Why a datagram was dropped. Counted per reason; never logged per packet (flood control).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DropReason {
    /// Failed classification.
    Classify(ClassifyError),
    /// Request from a denied `(IP, port)` (T10).
    Denied,
    /// Attack mode: source not in the allow-map and the global budget is spent.
    AttackMode,
    /// Per-source bucket empty.
    SourceRate,
    /// No live gateway.
    NoGateway,
    /// The selected gateway's forward budget is spent.
    GatewayBudget,
    /// Ticket refused.
    Ticket(TicketError),
    /// Ticket names a gateway that is not live in the signed membership.
    UnknownGateway,
    /// Over the attempt sketch's limit for this (session, gen).
    AttemptRate,
    /// Sequence already forwarded, or a promoted generation.
    RebindReplay,
    /// A REBIND tried to redirect a validated flow to another gateway.
    RebindConflict,
    /// The flow table is full of validated flows.
    TableFull,
    /// Session packet without a flow.
    NoFlow,
    /// Downstream refused by the flow table.
    Downstream(DownstreamRefusal),
}

/// What an upstream datagram carries to the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamKind {
    /// A client datagram (request, handshake response, keep-alive, payload, disconnect).
    Data,
    /// A REBIND with its opened ticket.
    Rebind {
        /// The opened ticket.
        ticket: RouteTicket,
        /// The keep-alive's clear sequence.
        keepalive_seq: u64,
        /// The client's rebind id.
        rebind_id: u64,
        /// Whether a pending candidate at another address was superseded (T9).
        superseded: Option<SocketAddr>,
    },
}

/// A datagram to forward to a gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upstream<'a> {
    /// The gateway.
    pub gateway: NodeId,
    /// Listener slot it arrived on.
    pub listener: ListenerSlot,
    /// Client address.
    pub src: SocketAddr,
    /// What it is.
    pub kind: UpstreamKind,
    /// The client datagram, unchanged.
    pub datagram: &'a [u8],
}

/// The relay's decision for one client datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// Forward to a gateway.
    Forward(Upstream<'a>),
    /// Drop.
    Drop(DropReason),
}

/// Counters (exported as metrics by the host; never per-source labels, contracts §5.8).
#[derive(Debug, Default, Clone)]
pub struct RelayStats {
    /// Datagrams forwarded upstream.
    pub forwarded_up: u64,
    /// Bytes forwarded upstream.
    pub bytes_up: u64,
    /// Datagrams sent downstream.
    pub forwarded_down: u64,
    /// Bytes sent downstream.
    pub bytes_down: u64,
    /// REBIND candidates that superseded an older one.
    pub supersedes: u64,
    /// Drops by reason.
    pub drops: std::collections::HashMap<DropReason, u64>,
}

impl RelayStats {
    fn drop(&mut self, r: DropReason) {
        let c = self.drops.entry(r).or_insert(0);
        *c = c.saturating_add(1);
    }

    /// Total drops.
    pub fn total_drops(&self) -> u64 {
        self.drops.values().fold(0u64, |a, b| a.saturating_add(*b))
    }

    /// Drops for one reason.
    pub fn drops_for(&self, r: DropReason) -> u64 {
        self.drops.get(&r).copied().unwrap_or(0)
    }
}

/// A gateway → client datagram presented to the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Downstream {
    /// The sending gateway (authenticated by the link, or the in-process port).
    pub gateway: NodeId,
    /// The client address.
    pub dst: SocketAddr,
    /// The gateway vouches for the address (CONNECTED session or promoted path).
    pub validated: bool,
    /// The session on this address closed.
    pub close: bool,
    /// Datagram length.
    pub len: usize,
}

/// The relay core.
#[derive(Debug)]
pub struct Relay {
    cfg: RelayConfig,
    keys: RelayKeys,
    live: Vec<NodeId>,
    flows: FlowTable,
    history: RebindHistory,
    req_buckets: HashedBuckets,
    rebind_buckets: HashedBuckets,
    attempts: AttemptSketch,
    gateway_budget: std::collections::HashMap<NodeId, TokenBucket>,
    attack_mode: bool,
    attack_budget: TokenBucket,
    snapshots: SnapshotState,
    deny: DenyList,
    stats: RelayStats,
}

impl Relay {
    /// A relay with no live gateways until a membership snapshot (or [`Relay::set_live_gateways`]) arrives.
    pub fn new(cfg: RelayConfig, keys: RelayKeys, now: Instant) -> Self {
        let snapshots = SnapshotState::new(cfg.world, keys.membership, keys.allow_map);
        Self {
            flows: FlowTable::new(cfg.flows),
            history: RebindHistory::new(cfg.history_capacity, cfg.history_ttl),
            req_buckets: HashedBuckets::new(cfg.bucket_bits, cfg.request_rate, now),
            rebind_buckets: HashedBuckets::new(cfg.bucket_bits, cfg.rebind_rate, now),
            attempts: AttemptSketch::new(
                cfg.sketch_bits,
                cfg.attempt_window,
                cfg.attempt_limit,
                now,
            ),
            gateway_budget: std::collections::HashMap::new(),
            attack_mode: false,
            attack_budget: TokenBucket::full(cfg.attack_request_budget),
            snapshots,
            deny: DenyList::new(cfg.deny_capacity),
            stats: RelayStats::default(),
            live: Vec::new(),
            keys,
            cfg,
        }
    }

    /// Configuration.
    pub fn config(&self) -> &RelayConfig {
        &self.cfg
    }

    /// Counters.
    pub fn stats(&self) -> &RelayStats {
        &self.stats
    }

    /// The flow table (read-only).
    pub fn flows(&self) -> &FlowTable {
        &self.flows
    }

    /// Live gateways of the group.
    pub fn live_gateways(&self) -> &[NodeId] {
        &self.live
    }

    /// Sets the live gateways directly. Used by the cluster of one, where relay and gateway share the edge child
    /// and no signed snapshot is needed (ADR-0002 §D2.7).
    pub fn set_live_gateways(&mut self, mut gateways: Vec<NodeId>) {
        gateways.sort_unstable();
        gateways.dedup();
        self.live = gateways;
        let live = &self.live;
        self.gateway_budget
            .retain(|g, _| live.binary_search(g).is_ok());
    }

    /// Applies a signed snapshot received over a link (FZ-5: unsigned or stale snapshots are refused).
    pub fn apply_snapshot(
        &mut self,
        bytes: &[u8],
        now_unix_ms: u64,
    ) -> Result<SnapshotUpdate, SnapshotError> {
        let update = self.snapshots.apply(bytes, now_unix_ms)?;
        if let SnapshotUpdate::Membership(members) = &update {
            self.set_live_gateways(members.clone());
        }
        tracing::info!(target: "vn::relay", relay = self.cfg.relay_id.0, ?update, "snapshot applied");
        Ok(update)
    }

    /// Enters or leaves attack mode (thresholds or operator, §D10.3).
    pub fn set_attack_mode(&mut self, on: bool) {
        if on != self.attack_mode {
            tracing::warn!(target: "vn::security", r#type = "net.attack_mode", relay = self.cfg.relay_id.0, on, "attack mode");
        }
        self.attack_mode = on;
    }

    /// True in attack mode.
    pub fn attack_mode(&self) -> bool {
        self.attack_mode
    }

    /// A T10 deny entry from a gateway (post-validation failure); blocks only new requests from `addr`.
    pub fn deny(&mut self, addr: SocketAddr, ttl: Duration, now: Instant) -> bool {
        self.deny.deny(addr, ttl, now)
    }

    fn gateway_rate(&self) -> Rate {
        let relays = f64::from(self.cfg.relays_in_group.max(1));
        let per_sec = 1.5 * self.cfg.gateway_admission_rate / relays;
        Rate::new(per_sec, per_sec.max(1.0))
    }

    /// Classifies and admits one client datagram.
    pub fn on_client_datagram<'a>(
        &mut self,
        listener: ListenerSlot,
        src: SocketAddr,
        datagram: &'a [u8],
        now: Instant,
        unix_now_ms: u64,
    ) -> Verdict<'a> {
        let verdict = self.admit(listener, src, datagram, now, unix_now_ms);
        match &verdict {
            Verdict::Forward(_) => {
                self.stats.forwarded_up = self.stats.forwarded_up.saturating_add(1);
                self.stats.bytes_up = self
                    .stats
                    .bytes_up
                    .saturating_add(u64::try_from(datagram.len()).unwrap_or(u64::MAX));
            }
            Verdict::Drop(r) => self.stats.drop(*r),
        }
        verdict
    }

    fn admit<'a>(
        &mut self,
        listener: ListenerSlot,
        src: SocketAddr,
        datagram: &'a [u8],
        now: Instant,
        unix_now_ms: u64,
    ) -> Verdict<'a> {
        let unix_now_s = unix_now_ms / 1000;
        let class =
            match classify::classify(datagram, unix_now_s, self.cfg.max_request_expiry.as_secs()) {
                Ok(c) => c,
                Err(e) => return Verdict::Drop(DropReason::Classify(e)),
            };
        let len = u64::try_from(datagram.len()).unwrap_or(u64::MAX);
        match class {
            PacketClass::Request(req) => {
                if self.deny.is_denied(&src, now) {
                    return Verdict::Drop(DropReason::Denied);
                }
                if self.attack_mode
                    && !self.snapshots.allowed(src.ip(), unix_now_ms)
                    && !self
                        .attack_budget
                        .try_take(self.cfg.attack_request_budget, 1.0, now)
                {
                    return Verdict::Drop(DropReason::AttackMode);
                }
                if !self.req_buckets.try_take(&src.ip(), now) {
                    return Verdict::Drop(DropReason::SourceRate);
                }
                let Some(gateway) = self.keys.select.select(req.nonce, listener.0, &self.live)
                else {
                    return Verdict::Drop(DropReason::NoGateway);
                };
                let rate = self.gateway_rate();
                let bucket = self
                    .gateway_budget
                    .entry(gateway)
                    .or_insert_with(|| TokenBucket::full(rate));
                if !bucket.try_take(rate, 1.0, now) {
                    return Verdict::Drop(DropReason::GatewayBudget);
                }
                if !self.flows.note_request(
                    src,
                    gateway,
                    listener,
                    u64::try_from(REQUEST_LEN).unwrap_or(0),
                    now,
                ) {
                    return Verdict::Drop(DropReason::TableFull);
                }
                Verdict::Forward(Upstream {
                    gateway,
                    listener,
                    src,
                    kind: UpstreamKind::Data,
                    datagram,
                })
            }
            PacketClass::Rebind(rb) => {
                if !self.rebind_buckets.try_take(&src.ip(), now) {
                    return Verdict::Drop(DropReason::SourceRate);
                }
                let ticket =
                    match self
                        .keys
                        .route
                        .open_checked(rb.ticket, self.cfg.world, unix_now_s)
                    {
                        Ok(t) => t,
                        Err(e) => return Verdict::Drop(DropReason::Ticket(e)),
                    };
                if self.live.binary_search(&ticket.gateway_id).is_err() {
                    return Verdict::Drop(DropReason::UnknownGateway);
                }
                if !self
                    .attempts
                    .admit(&(ticket.session_id, ticket.generation), now)
                {
                    return Verdict::Drop(DropReason::AttemptRate);
                }
                match self.history.check(
                    ticket.session_id,
                    ticket.generation,
                    rb.keepalive_seq,
                    now,
                ) {
                    HistoryVerdict::Fresh => {}
                    HistoryVerdict::Replay | HistoryVerdict::StaleGeneration => {
                        return Verdict::Drop(DropReason::RebindReplay);
                    }
                }
                let outcome = self.flows.note_rebind(
                    src,
                    ticket.session_id,
                    ticket.generation,
                    rb.keepalive_seq,
                    ticket.gateway_id,
                    ticket.conn_tag,
                    listener,
                    len,
                    now,
                );
                let superseded = match outcome {
                    ProvisionalOutcome::Inserted | ProvisionalOutcome::OnValidated => None,
                    ProvisionalOutcome::Superseded { previous } => {
                        self.stats.supersedes = self.stats.supersedes.saturating_add(1);
                        Some(previous)
                    }
                    ProvisionalOutcome::Replay => return Verdict::Drop(DropReason::RebindReplay),
                    ProvisionalOutcome::Full => return Verdict::Drop(DropReason::TableFull),
                    ProvisionalOutcome::Conflict => {
                        return Verdict::Drop(DropReason::RebindConflict);
                    }
                };
                Verdict::Forward(Upstream {
                    gateway: ticket.gateway_id,
                    listener,
                    src,
                    kind: UpstreamKind::Rebind {
                        ticket,
                        keepalive_seq: rb.keepalive_seq,
                        rebind_id: rb.rebind_id,
                        superseded,
                    },
                    datagram,
                })
            }
            PacketClass::Session(_) => match self.flows.upstream(&src, len, now) {
                Some(gateway) => {
                    let listener = self.flows.get(&src).map_or(listener, |f| f.listener);
                    Verdict::Forward(Upstream {
                        gateway,
                        listener,
                        src,
                        kind: UpstreamKind::Data,
                        datagram,
                    })
                }
                None => Verdict::Drop(DropReason::NoFlow),
            },
        }
    }

    /// Admits one gateway → client datagram; returns the listener slot to send it from. On a provisional flow the
    /// relay sends at most 3 × the bytes it received until the gateway sets `validated` (T9, S-QUIC).
    pub fn on_downstream(
        &mut self,
        d: &Downstream,
        now: Instant,
    ) -> Result<ListenerSlot, DropReason> {
        let len = u64::try_from(d.len).unwrap_or(u64::MAX);
        let promoted = match self.flows.get(&d.dst).map(|f| f.state) {
            Some(FlowState::Provisional {
                session,
                generation,
                ..
            }) if d.validated => Some((session, generation)),
            _ => None,
        };
        match self
            .flows
            .downstream(&d.dst, d.gateway, len, d.validated, d.close, now)
        {
            Ok(slot) => {
                if let Some((session, generation)) = promoted {
                    self.history.promoted(session, generation, now);
                }
                self.stats.forwarded_down = self.stats.forwarded_down.saturating_add(1);
                self.stats.bytes_down = self.stats.bytes_down.saturating_add(len);
                Ok(slot)
            }
            Err(e) => {
                let r = DropReason::Downstream(e);
                self.stats.drop(r);
                Err(r)
            }
        }
    }

    /// The provisional flow's address for `(session, gen)` (tests and diagnostics).
    pub fn provisional_addr(&self, session: SessionId, generation: u16) -> Option<SocketAddr> {
        self.flows.provisional_addr(session, generation)
    }

    /// Periodic maintenance (call about once per second).
    pub fn sweep(&mut self, now: Instant) {
        let _ = self.flows.sweep(now);
        self.history.sweep(now);
        self.deny.sweep(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::{NetcodeType, build};
    use crate::snapshot::{
        Prefix, SignedSnapshot, SnapshotKind, encode_allow_map, encode_membership,
    };
    use ed25519_dalek::SigningKey;

    const W: WorldId = WorldId::new(0xABCD);
    const UNIX_MS: u64 = 1_800_000_000_000;
    const G1: NodeId = NodeId::new(11);
    const G2: NodeId = NodeId::new(12);
    const G3: NodeId = NodeId::new(13);

    fn route_key() -> RouteTicketKey {
        RouteTicketKey::new(&[0x11; 32])
    }

    fn relay(now: Instant) -> Relay {
        let cfg = RelayConfig::new(RelayId(1), W);
        let keys = RelayKeys {
            route: route_key(),
            select: GatewaySelectKey::new([0x22; 32]),
            membership: Some(SigningKey::from_bytes(&[3u8; 32]).verifying_key()),
            allow_map: Some(SigningKey::from_bytes(&[4u8; 32]).verifying_key()),
        };
        let mut r = Relay::new(cfg, keys, now);
        r.set_live_gateways(vec![G1, G2, G3]);
        r
    }

    fn client(i: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, (i % 200) as u8 + 1], 40_000 + i))
    }

    fn ticket(session: u64, generation: u16, gateway: NodeId) -> [u8; 74] {
        route_key().seal(&RouteTicket {
            world_id: W,
            gateway_id: gateway,
            session_id: SessionId::new(session).unwrap(),
            conn_tag: 77,
            generation,
            expiry_unix_s: u32::try_from(UNIX_MS / 1000 + 3600).unwrap(),
        })
    }

    fn request() -> Vec<u8> {
        build::request(UNIX_MS / 1000 + 30, [9u8; 24])
    }

    #[test]
    fn request_forwarding_and_flow_lifecycle() {
        let t = Instant::now();
        let mut r = relay(t);
        let req = request();
        let Verdict::Forward(up) =
            r.on_client_datagram(ListenerSlot(0), client(1), &req, t, UNIX_MS)
        else {
            panic!("request dropped");
        };
        assert_eq!(up.kind, UpstreamKind::Data);
        let gw = up.gateway;
        // Retries on the same slot reach the same gateway; another slot another gateway.
        let Verdict::Forward(again) =
            r.on_client_datagram(ListenerSlot(0), client(1), &req, t, UNIX_MS)
        else {
            panic!()
        };
        assert_eq!(again.gateway, gw);
        let Verdict::Forward(other) =
            r.on_client_datagram(ListenerSlot(1), client(2), &req, t, UNIX_MS)
        else {
            panic!()
        };
        assert_ne!(other.gateway, gw);
        // Handshake: gateway challenge downstream, client response upstream on the half-open flow.
        let down = Downstream {
            gateway: gw,
            dst: client(1),
            validated: false,
            close: false,
            len: 341,
        };
        assert_eq!(r.on_downstream(&down, t), Ok(ListenerSlot(0)));
        let resp = build::session(NetcodeType::Response, 1, 308);
        assert!(matches!(
            r.on_client_datagram(ListenerSlot(0), client(1), &resp, t, UNIX_MS),
            Verdict::Forward(Upstream { gateway, .. }) if gateway == gw
        ));
        // The wrong gateway cannot use the flow.
        let wrong = Downstream {
            gateway: if gw == G1 { G2 } else { G1 },
            ..down
        };
        assert_eq!(
            r.on_downstream(&wrong, t),
            Err(DropReason::Downstream(DownstreamRefusal::WrongGateway))
        );
        // CONNECTED: validated keep-alive; payloads flow without the 3× bound.
        assert!(
            r.on_downstream(
                &Downstream {
                    validated: true,
                    len: 40,
                    ..down
                },
                t
            )
            .is_ok()
        );
        assert!(
            r.on_downstream(
                &Downstream {
                    len: 100_000,
                    ..down
                },
                t
            )
            .is_ok()
        );
        let payload = build::session(NetcodeType::Payload, 2, 600);
        assert!(matches!(
            r.on_client_datagram(ListenerSlot(0), client(1), &payload, t, UNIX_MS),
            Verdict::Forward(_)
        ));
        // Session packet from an unknown address: dropped.
        assert_eq!(
            r.on_client_datagram(ListenerSlot(0), client(99), &payload, t, UNIX_MS),
            Verdict::Drop(DropReason::NoFlow)
        );
        assert!(r.stats().forwarded_up >= 4);
    }

    #[test]
    fn per_source_request_limit_and_deny_list() {
        let t = Instant::now();
        let mut r = relay(t);
        let req = request();
        let mut forwarded = 0;
        for _ in 0..40 {
            if matches!(
                r.on_client_datagram(ListenerSlot(0), client(1), &req, t, UNIX_MS),
                Verdict::Forward(_)
            ) {
                forwarded += 1;
            }
        }
        assert_eq!(forwarded, 16, "burst 16 per IP");
        assert_eq!(r.stats().drops_for(DropReason::SourceRate), 24);
        // Another IP is unaffected.
        assert!(matches!(
            r.on_client_datagram(ListenerSlot(0), client(2), &req, t, UNIX_MS),
            Verdict::Forward(_)
        ));
        // After 1 s, 4 more.
        let t1 = t + Duration::from_secs(1);
        let ok = (0..10)
            .filter(|_| {
                matches!(
                    r.on_client_datagram(ListenerSlot(0), client(1), &req, t1, UNIX_MS),
                    Verdict::Forward(_)
                )
            })
            .count();
        assert_eq!(ok, 4);
        // T10: a denied (IP, port) loses only new requests; the same IP on another port is fine.
        assert!(r.deny(client(3), Duration::from_secs(60), t));
        assert_eq!(
            r.on_client_datagram(ListenerSlot(0), client(3), &req, t, UNIX_MS),
            Verdict::Drop(DropReason::Denied)
        );
        let same_ip_other_port = SocketAddr::new(client(3).ip(), 1);
        assert!(matches!(
            r.on_client_datagram(ListenerSlot(0), same_ip_other_port, &req, t, UNIX_MS),
            Verdict::Forward(_)
        ));
    }

    #[test]
    fn per_gateway_forward_budget() {
        let t = Instant::now();
        let mut cfg = RelayConfig::new(RelayId(1), W);
        cfg.gateway_admission_rate = 4.0; // 1.5 × 4 / 1 = 6 per second, burst 6
        cfg.request_rate = Rate::new(1000.0, 1000.0);
        let keys = RelayKeys {
            route: route_key(),
            select: GatewaySelectKey::new([0x22; 32]),
            membership: None,
            allow_map: None,
        };
        let mut r = Relay::new(cfg, keys, t);
        r.set_live_gateways(vec![G1]);
        let req = request();
        let ok = (0..20u16)
            .filter(|i| {
                matches!(
                    r.on_client_datagram(ListenerSlot(0), client(*i), &req, t, UNIX_MS),
                    Verdict::Forward(_)
                )
            })
            .count();
        assert_eq!(ok, 6);
        assert_eq!(r.stats().drops_for(DropReason::GatewayBudget), 14);
    }

    #[test]
    fn attack_mode_admits_allow_map_and_budget_only() {
        let t = Instant::now();
        let mut cfg = RelayConfig::new(RelayId(1), W);
        cfg.attack_request_budget = Rate::new(1.0, 2.0);
        let auth = SigningKey::from_bytes(&[4u8; 32]);
        let keys = RelayKeys {
            route: route_key(),
            select: GatewaySelectKey::new([0x22; 32]),
            membership: None,
            allow_map: Some(auth.verifying_key()),
        };
        let mut r = Relay::new(cfg, keys, t);
        r.set_live_gateways(vec![G1]);
        let allowed: SocketAddr = "198.51.100.7:5000".parse().unwrap();
        let body = encode_allow_map(&[Prefix::of(allowed.ip())]);
        let snap = SignedSnapshot::sign(
            &auth,
            SnapshotKind::AllowMap,
            W,
            1,
            UNIX_MS,
            UNIX_MS + 60_000,
            &body,
        )
        .unwrap();
        assert!(r.apply_snapshot(&snap, UNIX_MS).is_ok());
        r.set_attack_mode(true);
        let req = request();
        // Outsiders: only the global budget (burst 2).
        let outsiders = (0..10u16)
            .filter(|i| {
                matches!(
                    r.on_client_datagram(ListenerSlot(0), client(*i), &req, t, UNIX_MS),
                    Verdict::Forward(_)
                )
            })
            .count();
        assert_eq!(outsiders, 2);
        // Allow-mapped prefixes pass (subject to their per-IP bucket).
        let neighbour: SocketAddr = "198.51.100.200:6000".parse().unwrap();
        assert!(matches!(
            r.on_client_datagram(ListenerSlot(0), neighbour, &req, t, UNIX_MS),
            Verdict::Forward(_)
        ));
        // Established flows keep forwarding in attack mode.
        let up = r.on_client_datagram(ListenerSlot(0), neighbour, &req, t, UNIX_MS);
        let Verdict::Forward(up) = up else { panic!() };
        assert!(
            r.on_downstream(
                &Downstream {
                    gateway: up.gateway,
                    dst: neighbour,
                    validated: true,
                    close: false,
                    len: 10
                },
                t
            )
            .is_ok()
        );
        let ka = build::session(NetcodeType::KeepAlive, 5, 8);
        assert!(matches!(
            r.on_client_datagram(ListenerSlot(0), neighbour, &ka, t, UNIX_MS),
            Verdict::Forward(_)
        ));
    }

    #[test]
    fn rebind_supersede_and_three_x_bound() {
        let t = Instant::now();
        let mut r = relay(t);
        let tk = ticket(500, 0, G2);
        let a = client(1);
        let b = client(2);
        let reb10 = build::rebind(&tk, 1, 10);
        let Verdict::Forward(up) = r.on_client_datagram(ListenerSlot(1), a, &reb10, t, UNIX_MS)
        else {
            panic!("rebind dropped: {:?}", r.stats().drops);
        };
        assert_eq!(up.gateway, G2);
        assert!(matches!(
            up.kind,
            UpstreamKind::Rebind {
                keepalive_seq: 10,
                superseded: None,
                ..
            }
        ));
        let s = SessionId::new(500).unwrap();
        assert_eq!(r.provisional_addr(s, 0), Some(a));
        // The same REBIND replayed from another source: dropped (each sequence forwarded once).
        assert_eq!(
            r.on_client_datagram(ListenerSlot(1), b, &reb10, t, UNIX_MS),
            Verdict::Drop(DropReason::RebindReplay)
        );
        // A newer sequence from b supersedes a.
        let reb11 = build::rebind(&tk, 2, 11);
        let Verdict::Forward(up) = r.on_client_datagram(ListenerSlot(1), b, &reb11, t, UNIX_MS)
        else {
            panic!()
        };
        assert!(
            matches!(up.kind, UpstreamKind::Rebind { superseded: Some(prev), .. } if prev == a)
        );
        assert_eq!(r.provisional_addr(s, 0), Some(b));
        assert_eq!(r.flows().provisional_len(), 1);
        assert_eq!(r.stats().supersedes, 1);
        // Nothing more goes to the superseded candidate.
        let to_a = Downstream {
            gateway: G2,
            dst: a,
            validated: false,
            close: false,
            len: 46,
        };
        assert_eq!(
            r.on_downstream(&to_a, t),
            Err(DropReason::Downstream(DownstreamRefusal::NoFlow))
        );
        // To b: ≤ 3 × 160 = 480 bytes before validation (three 46 B challenges fit, ≈138 B).
        let to_b = Downstream { dst: b, ..to_a };
        for _ in 0..3 {
            assert!(r.on_downstream(&to_b, t).is_ok());
        }
        assert!(
            r.on_downstream(&Downstream { len: 400, ..to_b }, t)
                .is_err()
        );
        // The client's PATH response from b rides the provisional flow.
        let resp = build::session(NetcodeType::Payload, 12, 30);
        assert!(matches!(
            r.on_client_datagram(ListenerSlot(1), b, &resp, t, UNIX_MS),
            Verdict::Forward(_)
        ));
        // Promotion: the gateway sets `validated`; generation 0 becomes stale.
        assert!(
            r.on_downstream(
                &Downstream {
                    validated: true,
                    ..to_b
                },
                t
            )
            .is_ok()
        );
        assert!(r.flows().get(&b).unwrap().is_validated());
        let reb12 = build::rebind(&tk, 3, 12);
        assert_eq!(
            r.on_client_datagram(ListenerSlot(1), client(3), &reb12, t, UNIX_MS),
            Verdict::Drop(DropReason::RebindReplay)
        );
    }

    #[test]
    fn one_ticket_sprayed_from_many_sources() {
        // Attack E′ at the relay: one ticket from 1,000 spoofed sources yields ≤1 provisional flow and ≤4 forwards
        // per 5 s window (attempt sketch), whatever the sequences.
        let t = Instant::now();
        let mut r = relay(t);
        let tk = ticket(900, 0, G1);
        let mut forwarded = 0;
        for i in 0..1000u16 {
            let src = SocketAddr::from(([10, (i >> 8) as u8, (i & 0xFF) as u8, 1], 1000 + i));
            let dg = build::rebind(&tk, u64::from(i), 100 + u64::from(i));
            if matches!(
                r.on_client_datagram(ListenerSlot(0), src, &dg, t, UNIX_MS),
                Verdict::Forward(_)
            ) {
                forwarded += 1;
            }
        }
        assert_eq!(forwarded, 4);
        assert_eq!(r.flows().provisional_len(), 1);
        assert_eq!(r.stats().drops_for(DropReason::AttemptRate), 996);
    }

    #[test]
    fn bad_tickets_are_dropped_before_any_state() {
        let t = Instant::now();
        let mut r = relay(t);
        let other_key = RouteTicketKey::new(&[0x99; 32]);
        let forged = other_key.seal(&RouteTicket {
            world_id: W,
            gateway_id: G1,
            session_id: SessionId::new(1).unwrap(),
            conn_tag: 0,
            generation: 0,
            expiry_unix_s: u32::MAX,
        });
        let expired = route_key().seal(&RouteTicket {
            world_id: W,
            gateway_id: G1,
            session_id: SessionId::new(1).unwrap(),
            conn_tag: 0,
            generation: 0,
            expiry_unix_s: 1,
        });
        let unknown_gw = ticket(1, 0, NodeId::new(4242));
        for (i, (tk, reason)) in [
            (forged, DropReason::Ticket(TicketError::Forged)),
            (expired, DropReason::Ticket(TicketError::Expired)),
            (unknown_gw, DropReason::UnknownGateway),
        ]
        .into_iter()
        .enumerate()
        {
            let dg = build::rebind(&tk, 1, 1);
            assert_eq!(
                r.on_client_datagram(ListenerSlot(0), client(i as u16), &dg, t, UNIX_MS),
                Verdict::Drop(reason)
            );
        }
        assert!(r.flows().is_empty());
    }

    #[test]
    fn membership_snapshot_drives_live_gateways() {
        let t = Instant::now();
        let mut r = relay(t);
        let cm = SigningKey::from_bytes(&[3u8; 32]);
        let snap = SignedSnapshot::sign(
            &cm,
            SnapshotKind::Membership,
            W,
            7,
            UNIX_MS,
            UNIX_MS + 60_000,
            &encode_membership(&[G3]),
        )
        .unwrap();
        assert!(r.apply_snapshot(&snap, UNIX_MS).is_ok());
        assert_eq!(r.live_gateways(), &[G3]);
        let req = request();
        for slot in 0..3 {
            assert!(matches!(
                r.on_client_datagram(ListenerSlot(slot), client(u16::from(slot)), &req, t, UNIX_MS),
                Verdict::Forward(Upstream { gateway, .. }) if gateway == G3
            ));
        }
        // A stale or forged membership changes nothing.
        assert!(r.apply_snapshot(&snap, UNIX_MS).is_err());
        let forged = SignedSnapshot::sign(
            &SigningKey::from_bytes(&[9u8; 32]),
            SnapshotKind::Membership,
            W,
            8,
            UNIX_MS,
            UNIX_MS + 60_000,
            &encode_membership(&[G1]),
        )
        .unwrap();
        assert!(r.apply_snapshot(&forged, UNIX_MS).is_err());
        assert_eq!(r.live_gateways(), &[G3]);
    }

    #[test]
    fn sweep_expires_flows() {
        let t = Instant::now();
        let mut r = relay(t);
        let req = request();
        assert!(matches!(
            r.on_client_datagram(ListenerSlot(0), client(1), &req, t, UNIX_MS),
            Verdict::Forward(_)
        ));
        assert_eq!(r.flows().len(), 1);
        r.sweep(t + Duration::from_secs(11));
        assert!(r.flows().is_empty());
    }
}
