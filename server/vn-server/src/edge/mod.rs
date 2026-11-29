// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `edge` child: the gateway over the real `vn-net` server on a UDP socket, wired to the bus (contracts §3.1
//! `relay`, `gateway`; ADR-0002 rev 4 §D2.7 cluster of one, §D9 receiver table).
//!
//! In a cluster of one the relay role is in-process and trivial (one gateway, no off-site relay), so the edge
//! terminates client UDP directly at the gateway's `vn_net::Server` (`TODO(M3)`: off-site relays and relay links,
//! `vn_relay::GatewayLinkEnd`).
//!
//! | Gateway effect / bus message | Here |
//! |---|---|
//! | `Effect::SessionBind` | `SessionBind` request to `auth`; its answer → `Edge::on_session_bind` |
//! | `Effect::Subscribe` / `Unsubscribe` | `CellSubscribe` / `CellUnsubscribe` to the Cell's holder (from the map mirror) |
//! | `Effect::ToCell` | one `ClientBatch` per session to the Cell's holder; OWNER records re-encoded as bus `Kinematics` |
//! | `Effect::AuthorityFetch` | `AuthorityFetch` request to the cell manager; the cm-signed record is verified here |
//! | `PartitionMapDelta` | the bus's lease view (`MapMirror`) and `Gateway::on_partition`; moved Cells are re-subscribed |
//! | `CellDelta`, `Resync` (keyframe) | [`stream::StreamDecoder`] → `Gateway::on_cell_delta` |
//! | `EntityIdBlockNotice` | the verifier's id blocks (A3 unseen-id rule) |
//!
//! Not wired yet (no catalogue type, NEEDS in the report): session end to `auth`, `Evict` → kick, `ClientDelivery`,
//! service events, `Correction` from Cells.

pub mod stream;
pub mod verify;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use vn_bus::msg::{
    BindOutcome, CellSubscribe, CellUnsubscribe, ClientBatch, ClientItem, MapChange, SessionBind,
};
use vn_bus::{Bus, BusMessage, Inbound, MapMirror, SendMeta};
use vn_gateway::authority::{AuthorityRecord as GwRecord, DecisionId as GwDecision, FetchRequest};
use vn_gateway::batch::{ClientBatch as GwBatch, ItemKind};
use vn_gateway::events::EventRegistry;
use vn_gateway::partition::{CellInfo, PartitionUpdate};
use vn_gateway::types::Aabb2;
use vn_gateway::{BindResult, Edge, EdgeConfig, EdgeOutput, Effect, Gateway, GatewayConfig};
use vn_net::crypto::Key;
use vn_net::{RouteConfig, Server, ServerConfig};
use vn_repl::KinematicQuant;
use vn_repl::authority::{AuthorityFetch, AuthorityRecord, FetchId};
use vn_types::{
    BoundedBytes, BoundedString, BoundedVec, CellId, NodeId, PlayerId, SessionId, SpaceId, Tick,
    WorldId,
};

use self::stream::{LinkKeys, NeedResync, StreamDecoder, owner_record_to_bus};
use self::verify::{BusVerifier, SharedAccepted};

/// Interest class granted at bind until `auth` carries one (ADR-0003 §D9 K = 128).
pub const DEFAULT_CLASS_K: u16 = 128;
/// Datagrams handled per wake-up (`[INVENTED]`; the rest wait for the next one).
const MAX_DATAGRAMS_PER_WAKE: usize = 4096;
/// Bus messages handled per wake-up.
const MAX_INBOUND_PER_WAKE: usize = 4096;
/// The pump interval: transport timers, 20 Hz frames and the 30 Hz housekeeping run at least this often.
const PUMP: Duration = Duration::from_millis(2);
/// Smallest interval between two RESYNC re-subscriptions of one Cell.
const RESYNC_BACKOFF: Duration = Duration::from_millis(500);
/// Deadline of `SessionBind` and `AuthorityFetch` requests.
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a placement subscription is kept if the gateway does not want the Cell itself (`[INVENTED]`).
const PRESUBSCRIBE_TTL: Duration = Duration::from_secs(10);
/// Socket buffer sizes requested (`[INVENTED]`).
const SOCKET_BUFFER: usize = 8 << 20;

/// What the edge needs to start.
#[derive(Debug, Clone)]
pub struct EdgeSpec {
    /// World.
    pub world: WorldId,
    /// This node (the gateway id in route tickets, ADR-0002 [ASSUMED] gateway_id = NodeId).
    pub node: NodeId,
    /// The cell manager.
    pub cm: NodeId,
    /// `auth`.
    pub auth: NodeId,
    /// Connect-token keys the gateway accepts (dev key in M1; `auth`'s key set needs a catalogue message).
    pub token_keys: Vec<[u8; 32]>,
    /// Announce the dev profile in `Welcome` (contracts §3.2).
    pub dev: bool,
    /// Most concurrent clients.
    pub max_clients: u32,
    /// Workers' stream quantisation (from the shared world map).
    pub worker_quant: KinematicQuant,
    /// Loopback dev worlds relax the per-IP connection-request bucket (all bots share 127.0.0.1).
    pub relax_request_rate: bool,
    /// Owner-update rate announced in `Welcome` (20 or 30 Hz, ADR-0002 §D7). The cluster of one uses 30 Hz for every
    /// client (`[INVENTED]` deviation): at 20 Hz the Cell's receive-tick velocity derivation (V8) alternates 1- and
    /// 2-tick intervals and rejects honest clients above ~20 m/s, and `Welcome` cannot express the "30 Hz after 1 s
    /// above 25 m/s" rule yet (NEEDS network-architect).
    pub up_hz: u8,
    /// The shared world map: where a bound session's avatar will be placed (the edge subscribes that Cell so the
    /// gateway learns the avatar from the stream; `TODO(M2)`: a `PlayerPlaced` message from the placing Cell).
    pub map: Arc<crate::world::World>,
}

/// Live counters for `vn admin` (relaxed atomics).
#[derive(Debug, Default)]
pub struct EdgeCounters {
    /// Bound sessions now.
    pub sessions: AtomicU64,
    /// Datagrams in.
    pub datagrams_in: AtomicU64,
    /// Datagrams out.
    pub datagrams_out: AtomicU64,
    /// Datagrams dropped on a full send buffer.
    pub send_drops: AtomicU64,
    /// Client batches sent to Cells.
    pub batches: AtomicU64,
    /// Owner records that did not re-encode.
    pub bad_records: AtomicU64,
    /// Cell frames applied.
    pub frames: AtomicU64,
    /// RESYNC re-subscriptions.
    pub resyncs: AtomicU64,
    /// Effects without a bus binding yet.
    pub unmapped: AtomicU64,
    /// Sends with no route (no holder, no link) or refused by the bus.
    pub unroutable: AtomicU64,
}

fn bump(a: &AtomicU64) {
    a.fetch_add(1, Ordering::Relaxed);
}

/// Binds the edge's UDP socket (non-blocking, large buffers).
pub fn bind_udp(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let s = std::net::UdpSocket::bind(addr)?;
    s.set_nonblocking(true)?;
    tune_socket(&s);
    Ok(s)
}

#[cfg(unix)]
fn tune_socket(s: &std::net::UdpSocket) {
    use rustix::net::sockopt;
    let _ = sockopt::set_socket_recv_buffer_size(s, SOCKET_BUFFER);
    let _ = sockopt::set_socket_send_buffer_size(s, SOCKET_BUFFER);
}
#[cfg(not(unix))]
fn tune_socket(_s: &std::net::UdpSocket) {}

enum Done {
    Bind(SessionId, BindResult),
    Fetch(FetchRequest, Option<AuthorityRecord>),
}

/// The running edge.
pub struct EdgeNode {
    spec: EdgeSpec,
    edge: Edge<Server>,
    bus: Bus,
    mirror: Arc<MapMirror>,
    decoder: StreamDecoder,
    accepted: SharedAccepted,
    subs: HashMap<CellId, NodeId>,
    presubscribed: HashMap<CellId, Instant>,
    next_housekeeping: Instant,
    resynced: HashMap<CellId, Instant>,
    done_tx: mpsc::Sender<Done>,
    fetch_id: u64,
    counters: Arc<EdgeCounters>,
    gateway_quant: KinematicQuant,
}

impl core::fmt::Debug for EdgeNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EdgeNode")
            .field("node", &self.spec.node)
            .finish_non_exhaustive()
    }
}

/// The edge could not start.
#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    /// The transport refused its configuration.
    #[error("vn-net server: {0}")]
    Net(String),
    /// I/O.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The bus inbox was already taken.
    #[error("bus inbox already taken")]
    Inbox,
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Runs the edge on `socket` until `stop`.
pub async fn run(
    spec: EdgeSpec,
    bus: Bus,
    mirror: Arc<MapMirror>,
    socket: std::net::UdpSocket,
    counters: Arc<EdgeCounters>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), EdgeError> {
    let socket = UdpSocket::from_std(socket)?;
    let local = socket.local_addr()?;
    let mut inbox = bus.take_inbox().ok_or(EdgeError::Inbox)?;
    let t0 = Instant::now();
    let accepted = SharedAccepted::default();
    let mut gcfg = GatewayConfig::new(spec.node, spec.world);
    if spec.dev {
        gcfg.profile = vn_proto::control::Profile::Dev;
    }
    gcfg.up_hz = spec.up_hz;
    let gateway_quant = gcfg.kin_quant;
    let wire_key: [u8; 32] = rand::random();
    let gw = Gateway::new(
        gcfg,
        EventRegistry::new(),
        Box::new(BusVerifier::new(accepted.clone())),
        wire_key,
        t0,
    );
    let mut scfg = ServerConfig::new(
        vn_proto::PROTOCOL_ID,
        spec.token_keys
            .iter()
            .map(|k| Key::from_bytes(*k))
            .collect(),
        vec![local],
    );
    scfg.max_clients = spec.max_clients;
    scfg.rng_seed = Some(rand::random());
    scfg.route = Some(RouteConfig {
        key: Key::from_bytes(rand::random()),
        world_id: spec.world.get(),
        gateway_id: spec.node.get(),
        ticket_lifetime_secs: 3600,
    });
    if spec.relax_request_rate {
        // [INVENTED] loopback dev worlds: every bot shares one source address.
        scfg.request_rate = vn_net::limit::BucketConfig::new(10_000, 20_000);
    }
    let server = Server::new(scfg, t0, unix_secs().saturating_sub(1))
        .map_err(|e| EdgeError::Net(e.to_string()))?;
    let (done_tx, mut done_rx) = mpsc::channel::<Done>(4096);
    let mut node = EdgeNode {
        edge: Edge::new(gw, server, EdgeConfig::default(), t0),
        decoder: StreamDecoder::new(spec.worker_quant),
        spec,
        bus,
        mirror,
        accepted,
        subs: HashMap::new(),
        presubscribed: HashMap::new(),
        next_housekeeping: t0,
        resynced: HashMap::new(),
        done_tx,
        fetch_id: 0,
        counters,
        gateway_quant,
    };
    tracing::info!(addr = %local, node = %node.spec.node, "edge: gateway listening (UDP, vn-net)");
    let mut buf = vec![0u8; 2048];
    let mut pump = tokio::time::interval(PUMP);
    pump.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            r = socket.recv_from(&mut buf) => {
                if let Ok((n, from)) = r {
                    node.datagram(from, buf.get(..n).unwrap_or_default());
                }
                for _ in 0..MAX_DATAGRAMS_PER_WAKE {
                    match socket.try_recv_from(&mut buf) {
                        Ok((n, from)) => node.datagram(from, buf.get(..n).unwrap_or_default()),
                        Err(_) => break,
                    }
                }
            }
            m = inbox.recv() => {
                match m {
                    Some(inb) => node.inbound(inb),
                    None => break,
                }
                for _ in 0..MAX_INBOUND_PER_WAKE {
                    match inbox.try_recv() {
                        Some(inb) => node.inbound(inb),
                        None => break,
                    }
                }
            }
            Some(d) = done_rx.recv() => node.done(d),
            _ = pump.tick() => {}
            _ = stop.changed() => {}
        }
        if *stop.borrow() {
            break;
        }
        node.pump(&socket);
    }
    node.edge.gateway_mut().shutdown(Instant::now());
    node.pump(&socket);
    tracing::info!(stats = ?node.edge.gateway().stats(), stream = ?node.decoder.stats(), "edge stopped");
    Ok(())
}

impl EdgeNode {
    fn datagram(&mut self, from: SocketAddr, data: &[u8]) {
        bump(&self.counters.datagrams_in);
        self.edge.handle_datagram(Instant::now(), from, data);
    }

    fn pump(&mut self, socket: &UdpSocket) {
        let now = Instant::now();
        self.edge.update(now);
        if now >= self.next_housekeeping {
            self.next_housekeeping = now + Duration::from_secs(1);
            self.expire_presubscriptions(now);
        }
        while let Some(r) = self.edge.poll_routed() {
            match socket.try_send_to(&r.transmit.data, r.transmit.to) {
                Ok(_) => bump(&self.counters.datagrams_out),
                Err(_) => bump(&self.counters.send_drops),
            }
        }
        for o in self.edge.drain() {
            match o {
                EdgeOutput::Gateway(e) => self.effect(e, now),
                EdgeOutput::Net(ev) => {
                    tracing::warn!(target: "security", event = ?ev, "edge transport security event");
                }
            }
        }
        self.counters.sessions.store(
            u64::try_from(self.edge.gateway().session_count()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn tick(&self) -> Tick {
        self.edge.gateway().latest_tick()
    }

    fn link_to(&self, node: NodeId) -> Option<vn_bus::Link> {
        self.bus.link_to(node)
    }

    fn holder(&self, cell: CellId) -> Option<NodeId> {
        self.mirror.cell(cell).map(|c| c.holder)
    }

    fn send_to<M: vn_bus::Message>(&self, node: NodeId, msg: &M) -> bool {
        let ok = self
            .link_to(node)
            .is_some_and(|l| l.try_send(msg, SendMeta::at(self.tick())).is_ok());
        if !ok {
            bump(&self.counters.unroutable);
        }
        ok
    }

    fn subscribe(&mut self, cell: CellId) {
        let Some(holder) = self.holder(cell) else {
            // No lease yet: retried when the map changes.
            self.subs.remove(&cell);
            return;
        };
        let msg = CellSubscribe {
            cells: BoundedVec::new(vec![cell]).unwrap_or_default(),
            from_tick: self.tick(),
        };
        if self.send_to(holder, &msg) {
            self.subs.insert(cell, holder);
        }
    }

    /// Subscribes the Cell where `session`'s avatar is placed, so its Spawn reaches the gateway.
    fn presubscribe(&mut self, session: SessionId) {
        let pos = self.spec.map.placement(session);
        let Some(cell) = self.spec.map.cell_at(pos) else {
            return;
        };
        self.presubscribed.insert(cell, Instant::now());
        if !self.subs.contains_key(&cell) {
            self.subscribe(cell);
        }
    }

    fn expire_presubscriptions(&mut self, now: Instant) {
        let wanted = self.edge.gateway().subscriptions();
        let expired: Vec<CellId> = self
            .presubscribed
            .iter()
            .filter(|(_, t)| now.saturating_duration_since(**t) >= PRESUBSCRIBE_TTL)
            .map(|(c, _)| *c)
            .collect();
        for c in expired {
            self.presubscribed.remove(&c);
            if !wanted.contains(&c) {
                self.unsubscribe(c);
            }
        }
    }

    fn unsubscribe(&mut self, cell: CellId) {
        if self.presubscribed.contains_key(&cell) {
            // Still needed for a recent placement; the TTL decides.
            return;
        }
        self.send_unsubscribe(cell);
    }

    fn send_unsubscribe(&mut self, cell: CellId) {
        if let Some(holder) = self.subs.remove(&cell) {
            let msg = CellUnsubscribe {
                cells: BoundedVec::new(vec![cell]).unwrap_or_default(),
            };
            self.send_to(holder, &msg);
        }
        self.decoder.forget(cell);
    }

    /// RESYNC: the Cell sends a keyframe to a fresh subscription (unsubscribe + subscribe on one FIFO link).
    fn resync(&mut self, NeedResync(cell): NeedResync) {
        let now = Instant::now();
        if self
            .resynced
            .get(&cell)
            .is_some_and(|t| now.saturating_duration_since(*t) < RESYNC_BACKOFF)
        {
            return;
        }
        self.resynced.insert(cell, now);
        bump(&self.counters.resyncs);
        self.decoder.forget(cell);
        if self.edge.gateway().subscriptions().contains(&cell)
            || self.subs.contains_key(&cell)
            || self.presubscribed.contains_key(&cell)
        {
            self.send_unsubscribe(cell);
            self.subscribe(cell);
        }
    }

    fn effect(&mut self, e: Effect, now: Instant) {
        match e {
            Effect::SessionBind { session, hello, .. } => self.session_bind(session, &hello),
            Effect::SessionClosed {
                session, reason, ..
            } => {
                // TODO(M1-edge): no catalogue message tells `auth` a session ended (linger, avatar despawn).
                bump(&self.counters.unmapped);
                tracing::debug!(session = %session, ?reason, "session closed at the gateway");
            }
            Effect::Subscribe(c) => self.subscribe(c),
            Effect::Unsubscribe(c) => self.unsubscribe(c),
            Effect::ToCell(b) => self.route_batch(b),
            Effect::AuthorityFetch(req) => self.fetch(req),
            Effect::ToService(_) => bump(&self.counters.unmapped),
            Effect::Security(ev) => {
                tracing::warn!(target: "security", event = ?ev, "gateway security window");
            }
            Effect::Send { .. } | Effect::Disconnect { .. } | Effect::TimeSync { .. } => {
                // Transport work: Edge carries these itself.
            }
        }
        let _ = now;
    }

    fn session_bind(&mut self, session: SessionId, hello: &vn_gateway::Hello) {
        let Some(link) = self.link_to(self.spec.auth) else {
            bump(&self.counters.unroutable);
            let _ = self
                .done_tx
                .try_send(Done::Bind(session, BindResult::Refused));
            return;
        };
        let req = SessionBind {
            session,
            // TODO(M1-edge): vn-net does not surface the connect token's private MAC yet (T4 needs it; dev tokens
            // carry no /join record, so dev `auth` does not check it).
            token_hmac: vn_bus::msg::Digest32::ZERO,
            proto_minor: hello.proto_minor,
            features: hello.features,
            build: BoundedString::new(hello.build.to_string()).unwrap_or_default(),
            adapter: BoundedString::new(hello.adapter_id.as_str().to_owned()).unwrap_or_default(),
            adapter_version: BoundedString::new(hello.adapter_version.to_string())
                .unwrap_or_default(),
            schema_hash: vn_bus::msg::Digest32(hello.schema_hash),
        };
        let tx = self.done_tx.clone();
        let meta = SendMeta::at(self.tick());
        tokio::spawn(async move {
            let r = match link.request(&req, meta, RPC_TIMEOUT).await {
                Ok(res) => match res.outcome {
                    BindOutcome::Bound { player } => BindResult::Bound {
                        player,
                        class_k: DEFAULT_CLASS_K,
                    },
                    BindOutcome::Refused | BindOutcome::UpdateRequired => BindResult::Refused,
                    BindOutcome::Invalid { .. } => BindResult::Invalid,
                },
                Err(e) => {
                    tracing::warn!(session = %session, error = %e, "SessionBind to auth failed");
                    BindResult::Refused
                }
            };
            let _ = tx.send(Done::Bind(session, r)).await;
        });
    }

    fn route_batch(&mut self, b: GwBatch) {
        let Some(holder) = self.holder(b.cell) else {
            bump(&self.counters.unroutable);
            return;
        };
        let mut per_session: HashMap<SessionId, Vec<ClientItem>> = HashMap::new();
        for item in b.items {
            let session = item.attribution.session;
            let ci = match item.kind {
                ItemKind::Owner {
                    entity,
                    ownership_epoch,
                    owner_seq,
                    record,
                } => match owner_record_to_bus(&self.gateway_quant, &record)
                    .and_then(|r| BoundedBytes::new(r).ok())
                {
                    Some(record) => ClientItem::OwnerUpdate {
                        entity,
                        ownership_epoch,
                        owner_seq,
                        record,
                    },
                    None => {
                        bump(&self.counters.bad_records);
                        continue;
                    }
                },
                ItemKind::Input { body } => match BoundedBytes::new(body) {
                    Ok(payload) => ClientItem::Input { payload },
                    Err(_) => continue,
                },
                ItemKind::Claim { body } => match BoundedBytes::new(body) {
                    Ok(payload) => ClientItem::Claim { kind: 0, payload },
                    Err(_) => continue,
                },
                ItemKind::Event { .. } => {
                    // TODO(M2): client→sim events need the resource id from the IDL registry.
                    bump(&self.counters.unmapped);
                    continue;
                }
            };
            per_session.entry(session).or_default().push(ci);
        }
        for (session, items) in per_session {
            for chunk in items.chunks(vn_bus::msg::CLIENT_BATCH_MAX_ITEMS) {
                let msg = ClientBatch {
                    session,
                    tick: b.tick,
                    items: BoundedVec::new(chunk.to_vec()).unwrap_or_default(),
                };
                if self.send_to(holder, &msg) {
                    bump(&self.counters.batches);
                }
            }
        }
    }

    fn fetch(&mut self, req: FetchRequest) {
        let Some(link) = self.link_to(self.spec.cm) else {
            bump(&self.counters.unroutable);
            return;
        };
        self.fetch_id = self.fetch_id.wrapping_add(1);
        let f = AuthorityFetch {
            entity: req.entity,
            anchor: req.anchor,
            request: FetchId(self.fetch_id),
        };
        let tx = self.done_tx.clone();
        let meta = SendMeta::at(self.tick());
        tokio::spawn(async move {
            let r = link.request(&f, meta, RPC_TIMEOUT).await.ok();
            let _ = tx.send(Done::Fetch(req, r)).await;
        });
    }

    fn done(&mut self, d: Done) {
        let now = Instant::now();
        match d {
            Done::Bind(session, r) => {
                let bound = matches!(r, BindResult::Bound { .. });
                self.edge.on_session_bind(session, r, now);
                if bound {
                    self.presubscribe(session);
                }
            }
            Done::Fetch(req, Some(rec)) => {
                let ok = rec.body.entity == req.entity
                    && self.bus.peer_keys().get(self.spec.cm).is_some_and(|k| {
                        vn_repl::authority::ed25519::verify(&k, &rec.body.digest(), &rec.signature)
                    });
                if !ok {
                    tracing::warn!(target: "security", r#type = "repl.resolve_fail", action = "drop", entity = req.entity.get(), "authority record failed verification");
                    return;
                }
                self.accepted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record(rec.signature.0);
                let g = GwRecord {
                    entity: rec.body.entity,
                    epoch: rec.body.epoch,
                    holder: rec.body.holder.cell,
                    holder_lease_epoch: rec.body.holder.lease_epoch,
                    decision: Some(GwDecision(rec.body.decision.get())),
                    sig: rec.signature.0,
                };
                self.edge.gateway_mut().on_authority_record(&g, now);
                self.accepted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear_pending();
            }
            Done::Fetch(_, None) => {}
        }
    }

    fn inbound(&mut self, inb: Inbound) {
        let sender = inb.peer().node();
        let now = Instant::now();
        match inb.message {
            BusMessage::PartitionMapDelta(d) => self.on_map(&d, now),
            BusMessage::CellDelta(d) => {
                let keys = LinkKeys {
                    peers: self.bus.peer_keys(),
                    cm: self.spec.cm,
                };
                let r = {
                    let mut acc = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
                    self.decoder.on_delta(&d, sender, &keys, &mut acc)
                };
                self.apply(r, now);
            }
            BusMessage::Resync(k) => {
                let keys = LinkKeys {
                    peers: self.bus.peer_keys(),
                    cm: self.spec.cm,
                };
                let r = {
                    let mut acc = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
                    self.decoder.on_keyframe(&k, sender, &keys, &mut acc)
                };
                self.apply(r, now);
            }
            BusMessage::EntityIdBlockNotice(n) => {
                self.accepted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .block(n.block);
            }
            BusMessage::SessionRecord(_) | BusMessage::CertDenyList(_) => {}
            other => {
                bump(&self.counters.unmapped);
                tracing::trace!(ty = ?other.message_type(), "edge: inbound message not handled");
            }
        }
    }

    fn apply(&mut self, r: Result<vn_gateway::mirror::CellDeltaIn, NeedResync>, now: Instant) {
        match r {
            Ok(d) => {
                bump(&self.counters.frames);
                self.edge.gateway_mut().on_cell_delta(&d, now);
                self.accepted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear_pending();
            }
            Err(need) => self.resync(need),
        }
    }

    fn on_map(&mut self, d: &vn_bus::msg::PartitionMapDelta, now: Instant) {
        let changes = match self.mirror.apply(d) {
            Ok(c) => c,
            Err(gap) => {
                tracing::warn!(?gap, "edge: partition-map gap");
                return;
            }
        };
        self.bus.lease_view_changed();
        let mut upsert = Vec::new();
        let mut remove = Vec::new();
        for c in changes {
            match c {
                MapChange::CellLease {
                    cell,
                    auth_space,
                    bounds,
                    holder,
                    lease_epoch,
                    ..
                } => {
                    let (lo, hi) = (bounds.min(), bounds.max());
                    if let Some(b) = Aabb2::new(lo.x, lo.y, hi.x, hi.y) {
                        upsert.push(CellInfo {
                            cell,
                            space: SpaceId::BASE,
                            auth_space,
                            bounds: b,
                            lease_epoch,
                            holder,
                        });
                    }
                }
                MapChange::CellRemoved { cell } => remove.push(cell),
                MapChange::Partition { .. } => {}
            }
        }
        self.edge.gateway_mut().on_partition(
            &PartitionUpdate {
                version: d.version,
                upsert,
                remove,
            },
            now,
        );
        // Re-subscribe Cells whose holder changed or that had none.
        let mut wanted = self.edge.gateway().subscriptions();
        wanted.extend(self.presubscribed.keys().copied());
        for cell in wanted {
            let holder = self.holder(cell);
            if holder.is_some() && self.subs.get(&cell).copied() != holder {
                self.decoder.forget(cell);
                self.subscribe(cell);
            }
        }
    }
}

/// The player a dev-token session gets (`[INVENTED]`: dev worlds have no identity directory).
pub fn dev_player(session: SessionId) -> Option<PlayerId> {
    PlayerId::new(session.get()).ok()
}
