// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared harness of the network-seam tests: a gateway over the real `vn-net` server ([`vn_gateway::Edge`]), a
//! synthetic Cell stream, and a client-side model that decodes what a real client receives (vn-proto CONTROL,
//! SNAPSHOT chunks with vn-repl records against its own received history).
#![allow(
    dead_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_gateway::authority::Ed25519Verifier;
use vn_gateway::events::{EventRegistry, EventSchema, EventTarget};
use vn_gateway::mirror::{CellDeltaIn, EntityFlags, SpawnIn, UpdateIn};
use vn_gateway::partition::{CellInfo, PartitionUpdate};
use vn_gateway::types::Aabb2;
use vn_gateway::{Edge, EdgeConfig, Gateway, GatewayConfig};
use vn_net::crypto::Key;
use vn_net::{ClientEvent, RouteConfig, Server, ServerConfig};
use vn_proto::control::{Kick, RouteTicketMsg, Welcome, decode_message, open_envelope, types};
use vn_proto::replctl::{self, Despawn, OwnershipGrant, OwnershipRevoke, Spawn};
use vn_proto::vnp::chunk_type;
use vn_repl::bits::BitReader;
use vn_repl::delta::{ReceivedHistory, RecordHeader, decode_kin_delta};
use vn_repl::schema::KinematicQuant;
use vn_types::codec::SchemaVersion;
use vn_types::{
    AuthSpaceId, AuthorityEpoch, CellId, CellLeaseToken, ClientSlot, EntityId, LeaseEpoch, NodeId,
    SessionId, SpaceId, Tick, Vec3, WorldId,
};

pub const WORLD: WorldId = WorldId::new(0x5EA_0001);
pub const GW: NodeId = NodeId::new(900);
pub const CELL: CellId = CellId::new(1);
/// A `client->service` script event registered on the gateway.
pub const SHOP_EVENT: u16 = 0x3001;

pub fn token_key() -> Key {
    Key::from_bytes([0x31; 32])
}

pub fn route_key_bytes() -> [u8; 32] {
    [0x42; 32]
}

pub fn eid(i: u64) -> EntityId {
    EntityId::new(i).unwrap()
}

pub fn sid(i: u64) -> SessionId {
    SessionId::new(i).unwrap()
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn registry() -> EventRegistry {
    let mut r = EventRegistry::new();
    r.register(EventSchema {
        type_id: SHOP_EVENT,
        name: "acme/shop.buy".into(),
        target: EventTarget::Service {
            service: "acme/shop".into(),
        },
        max_bytes: 64,
        rate: vn_gateway::bucket::Rate::new(10.0, 10.0),
        attest: false,
        version: SchemaVersion::new(1),
    })
    .unwrap();
    r
}

/// A gateway with one 2 km Cell, over a `vn-net` server answering on `public` with route tickets configured.
pub fn edge(public: SocketAddr, now: Instant, unix_now_secs: u64) -> Edge<Server> {
    let mut gw = Gateway::new(
        GatewayConfig::new(GW, WORLD),
        registry(),
        Box::new(Ed25519Verifier::default()),
        [7u8; 32],
        now,
    );
    gw.on_partition(
        &PartitionUpdate {
            version: 1,
            upsert: vec![CellInfo {
                cell: CELL,
                space: SpaceId::BASE,
                auth_space: AuthSpaceId::new(1),
                bounds: Aabb2::new(-1000.0, -1000.0, 1000.0, 1000.0).unwrap(),
                lease_epoch: LeaseEpoch::new(1),
                holder: NodeId::new(1),
            }],
            remove: vec![],
        },
        now,
    );
    let mut cfg = ServerConfig::new(vn_proto::PROTOCOL_ID, vec![token_key()], vec![public]);
    cfg.rng_seed = Some([5; 32]);
    cfg.route = Some(RouteConfig {
        key: Key::from_bytes(route_key_bytes()),
        world_id: WORLD.get(),
        gateway_id: GW.get(),
        ticket_lifetime_secs: 3600,
    });
    let server = Server::new(cfg, now, unix_now_secs).unwrap();
    Edge::new(gw, server, EdgeConfig::default(), now)
}

/// A synthetic Cell: the player entity plus `npcs` entities circling it, reported at 30 Hz.
pub struct CellStream {
    pub tick: u64,
    pub player: Option<(EntityId, SessionId)>,
    pub npcs: Vec<EntityId>,
    pub spawned: bool,
}

impl CellStream {
    pub fn new(npcs: u64) -> Self {
        Self {
            tick: 1,
            player: None,
            npcs: (0..npcs).map(|i| eid(1000 + i)).collect(),
            spawned: false,
        }
    }

    pub fn position(&self, e: EntityId, tick: u64) -> Vec3 {
        let t = tick as f32 / 30.0;
        if Some(e) == self.player.map(|p| p.0) {
            return Vec3::new(10.0 + t, 20.0, 1.0);
        }
        let i = e.get() as f32;
        let a = t * 0.5 + i;
        Vec3::new(10.0 + 30.0 * a.cos(), 20.0 + 30.0 * a.sin(), 1.0)
    }

    fn sender() -> CellLeaseToken {
        CellLeaseToken {
            cell: CELL,
            lease_epoch: LeaseEpoch::new(1),
        }
    }

    /// The next tick's delta (spawns on the first call after the player is set).
    pub fn next(&mut self) -> CellDeltaIn {
        self.tick += 1;
        let tick = self.tick;
        let mut spawns = Vec::new();
        let mut updates = Vec::new();
        let mut all: Vec<(EntityId, Option<SessionId>)> =
            self.npcs.iter().map(|e| (*e, None)).collect();
        if let Some((e, s)) = self.player {
            all.push((e, Some(s)));
        }
        for (e, ctl) in all {
            let position = self.position(e, tick);
            if self.spawned {
                updates.push(UpdateIn {
                    entity: e,
                    position,
                    velocity: Vec3::new(1.0, 0.5, 0.0),
                    heading: 64,
                    owner: None,
                    ownership_epoch: None,
                });
            } else {
                spawns.push(SpawnIn {
                    entity: e,
                    epoch: AuthorityEpoch::new(1),
                    archetype: 3,
                    position,
                    velocity: Vec3::new(1.0, 0.5, 0.0),
                    heading: 64,
                    flags: EntityFlags {
                        player: ctl.is_some(),
                        ..EntityFlags::default()
                    },
                    controller: ctl,
                    owner: ctl,
                    ownership_epoch: vn_types::OwnershipEpoch::ZERO,
                });
            }
        }
        self.spawned = true;
        CellDeltaIn {
            sender: Self::sender(),
            sender_node: NodeId::new(1),
            tick: Tick::new(tick),
            spawns,
            updates,
            despawns: vec![],
            authority: vec![],
        }
    }
}

/// The client's `Hello` (vn-proto CONTROL envelope).
pub fn hello_bytes() -> Vec<u8> {
    vn_proto::control::seal_envelope(&vn_proto::control::Hello {
        proto_minor: vn_proto::PROTOCOL_MINOR,
        features: 0,
        build: 1,
        adapter_id: vn_types::BoundedString::try_from("mock").unwrap(),
        adapter_version: 1,
        schema_hash: [0; 32],
    })
    .unwrap()
}

/// What a client learns from the wire.
#[derive(Default)]
pub struct ClientModel {
    pub welcome: Option<Welcome>,
    pub route_tickets: Vec<[u8; 74]>,
    pub kicks: Vec<Kick>,
    pub spawns: HashMap<ClientSlot, Spawn>,
    pub despawns: usize,
    /// Slots this client was granted (`OwnershipGrant`, not revoked) → ownership epoch.
    pub grants: HashMap<ClientSlot, u16>,
    pub history: HashMap<ClientSlot, ReceivedHistory>,
    /// `(slot, tick, baseline_age, position)` for every decoded record.
    pub records: Vec<(ClientSlot, u64, u8, Vec3)>,
    pub snapshot_chunks: usize,
    pub decode_errors: usize,
    pub control_unknown: usize,
}

impl ClientModel {
    pub fn on_event(&mut self, ev: &ClientEvent, quant: &KinematicQuant) {
        match ev {
            ClientEvent::Message {
                channel: vn_proto::ChannelId::Control,
                data,
            } => self.on_control(data),
            ClientEvent::Chunk {
                chunk_type: ty,
                body,
            } if *ty == chunk_type::SNAPSHOT => self.on_snapshot(body, quant),
            _ => {}
        }
    }

    fn on_control(&mut self, data: &[u8]) {
        let Ok(env) = open_envelope(data) else {
            self.control_unknown += 1;
            return;
        };
        match env.ty {
            t if t == types::WELCOME => self.welcome = decode_message::<Welcome>(&env).ok(),
            t if t == types::ROUTE_TICKET => {
                if let Ok(m) = decode_message::<RouteTicketMsg>(&env) {
                    self.route_tickets.push(m.ticket);
                }
            }
            t if t == types::KICK => {
                if let Ok(k) = decode_message::<Kick>(&env) {
                    self.kicks.push(k);
                }
            }
            t if t == replctl::types::SPAWN => {
                if let Ok(s) = decode_message::<Spawn>(&env) {
                    self.spawns.insert(s.slot, s);
                }
            }
            t if t == replctl::types::DESPAWN => {
                if let Ok(d) = decode_message::<Despawn>(&env) {
                    self.spawns.remove(&d.slot);
                    self.grants.remove(&d.slot);
                    self.despawns += 1;
                }
            }
            t if t == replctl::types::OWNERSHIP_GRANT => {
                match decode_message::<OwnershipGrant>(&env) {
                    // A grant always follows its Spawn on the ordered CONTROL channel.
                    Ok(g) if self.spawns.contains_key(&g.slot) => {
                        self.grants.insert(g.slot, g.ownership_epoch);
                    }
                    _ => self.decode_errors += 1,
                }
            }
            t if t == replctl::types::OWNERSHIP_REVOKE => {
                if let Ok(r) = decode_message::<OwnershipRevoke>(&env)
                    && self.grants.get(&r.slot) == Some(&r.ownership_epoch)
                {
                    self.grants.remove(&r.slot);
                }
            }
            _ => self.control_unknown += 1,
        }
    }

    /// The receiver loop of ADR-0002 §D5 SNAPSHOT: decode and keep every record (spawned or not), against the
    /// history this client holds.
    fn on_snapshot(&mut self, body: &[u8], quant: &KinematicQuant) {
        let (Some(tick), Some(&count)) = (
            body.get(0..4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap())),
            body.get(4),
        ) else {
            self.decode_errors += 1;
            return;
        };
        self.snapshot_chunks += 1;
        let tick = u64::from(tick);
        let mut r = BitReader::new(&body[5..]);
        for _ in 0..count {
            let Ok(h) = RecordHeader::decode(&mut r) else {
                self.decode_errors += 1;
                return;
            };
            let hist = self.history.entry(h.slot).or_default();
            let Ok(base) = hist.baseline(Tick::new(tick), h.baseline_age) else {
                self.decode_errors += 1;
                return;
            };
            let Ok(q) = decode_kin_delta(&mut r, quant, base.as_ref()) else {
                self.decode_errors += 1;
                return;
            };
            hist.insert(Tick::new(tick), q);
            self.records
                .push((h.slot, tick, h.baseline_age, quant.dequantize(&q).pos));
        }
        if r.finish().is_err() {
            self.decode_errors += 1;
        }
    }

    /// The slot of the client's own (owned) entity.
    pub fn own_slot(&self) -> Option<ClientSlot> {
        self.spawns
            .values()
            .find(|s| s.flags & replctl::SPAWN_FLAG_SELF != 0)
            .map(|s| s.slot)
    }
}

/// Runs `f` every `step` until `limit`, returning whether `done` became true.
pub fn spin(
    mut now: Instant,
    limit: Duration,
    step: Duration,
    mut f: impl FnMut(Instant) -> bool,
) -> (bool, Instant) {
    let end = now + limit;
    while now < end {
        now += step;
        if f(now) {
            return (true, now);
        }
    }
    (false, now)
}
