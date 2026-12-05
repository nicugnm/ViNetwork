// SPDX-License-Identifier: MIT OR Apache-2.0
//! The real gateway as a bot target: [`vn_gateway::Edge`] over the real [`vn_net::Server`], hosted in-process with
//! a stand-in Cell and a stand-in cell manager on the bus side (`--transport vn-net --gateway`; ADR-0003 rev 4
//! §D15 bots "against a real gateway").
//!
//! | Piece | Real or stand-in |
//! |---|---|
//! | vn-net server endpoint (netcode handshake, AEAD, VNP channels, REBIND path checks) | real (`vn_net::Server`) |
//! | gateway (Hello → SessionBind → Welcome, interest, frames, SNAPSHOT deltas, OWNER routing, caps) | real (`vn_gateway::Gateway` in `Edge`) |
//! | `auth` answering SessionBind | stand-in: every bind is accepted (T4/T12 checks are vn-auth's) |
//! | Cell (authority, simulation) | stand-in [`StandInCell`]: one owned player entity per bound session at its bot's mock-world start, moved by the owner's OWNER records; NPCs circling spawn points; 30 Hz deltas with every entity |
//! | cell manager (id blocks, authority fetches) | stand-in: EntityId blocks granted to the Cell's node, one per 10 s issue window (so the gateway's A3 view accepts each Spawn as fresh authority, contracts §2.5, §3.4 A3); fetches still answered with `AuthorityRecord{holder = the Cell, epoch 1}` signed by a key the gateway's verifier trusts |
//! | partition map | one Cell covering the whole mock world |
//!
//! The bus-facing types (`CellDeltaIn`, `ClientBatch`, `AuthorityRecord`, `PartitionUpdate`) are the gateway's own
//! until the cluster seam wires `vn-bus`; this module follows them. Every number here is [INVENTED] harness data.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use rand::Rng;
use serde::Serialize;
use vn_client_core::DatagramIo;
use vn_gateway::authority::{
    AuthorityRecord, AuthorityRecordBody, DecisionId, Ed25519Verifier, Signature64,
};
use vn_gateway::batch::ItemKind;
use vn_gateway::events::EventRegistry;
use vn_gateway::mirror::{CellDeltaIn, EntityFlags, SpawnIn, UpdateIn};
use vn_gateway::partition::{CellInfo, PartitionUpdate};
use vn_gateway::types::Aabb2;
use vn_gateway::{BindResult, Edge, EdgeConfig, EdgeOutput, Effect, Gateway, GatewayConfig};
use vn_net::crypto::Key;
use vn_net::{DevTokenMint, RouteConfig, Server, ServerConfig, WallClock};
use vn_proto::netcode::CONNECT_TOKEN_BYTES;
use vn_types::{
    AuthSpaceId, AuthorityEpoch, CellId, CellLeaseToken, ENTITY_ID_BLOCK_BITS,
    ENTITY_ID_BLOCK_ISSUE_WINDOW, ENTITY_ID_BLOCK_SIZE, EntityId, EntityIdBlock,
    EntityIdBlockIndex, LeaseEpoch, NodeId, OwnershipEpoch, PlayerId, SessionId, SpaceId, Tick,
    Vec3, WorldId,
};

/// The stand-in Cell.
pub const CELL: CellId = CellId::new(1);
/// The gateway's node id.
pub const GATEWAY_NODE: NodeId = NodeId::new(900);
/// The stand-in Cell's node.
pub const CELL_NODE: NodeId = NodeId::new(1);
/// World id in the tokens and the gateway config.
pub const WORLD: WorldId = WorldId::new(0x5EA_0B07);
/// Half extent of the one Cell (m): covers the mock world (±8 km) inside the gateway's ±10,485 m quantisation.
pub const CELL_HALF_EXTENT: f32 = 10_000.0;
/// Cell tick interval (30 Hz).
pub const CELL_TICK_US: u64 = 33_333;
/// NPC circle radius around its spawn point (m).
pub const NPC_RADIUS: f32 = 20.0;
/// Interest class granted at bind (K, ADR-0003 §D9).
pub const CLASS_K: u16 = 128;

/// `Spawn.archetype` as the client core reads it ([`vn_client_core::msgs::split_archetype`], [INVENTED] until
/// vn-proto fixes an archetype → entity-kind mapping): kind in the top byte. Ped = 1.
pub fn ped_archetype(model: u64) -> u32 {
    vn_client_core::msgs::make_archetype(1, model).unwrap_or(1 << 24)
}

/// Host configuration.
#[derive(Debug, Clone)]
pub struct GatewayHostConfig {
    /// The gateway's public address (in-memory network).
    pub addr: SocketAddr,
    /// Player spawn position by bot index (session `first_session + i` → `spawn_points[i]`).
    pub spawn_points: Vec<Vec3>,
    /// Session id of bot 0.
    pub first_session: u64,
    /// NPCs.
    pub npcs: u32,
    /// Seed (keys).
    pub seed: u64,
    /// Longest run (s): sizes the EntityId blocks granted ahead, one per 10 s issue window.
    pub duration_s: f64,
}

/// What the host saw.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct GatewayHostStats {
    /// SessionBinds answered.
    pub binds: u64,
    /// Authority fetches answered.
    pub fetches: u64,
    /// Owner items the gateway routed to the Cell.
    pub owner_items: u64,
    /// Owner items whose record the stand-in Cell could not decode.
    pub owner_undecodable: u64,
    /// Owner items routed with a PlayerId other than the entity's player.
    pub owner_misattributed: u64,
    /// Cell ticks sent.
    pub cell_ticks: u64,
    /// Sessions the gateway closed.
    pub sessions_closed: u64,
}

#[derive(Debug, Clone, Copy)]
struct Player {
    player: PlayerId,
    entity: Option<EntityId>,
    position: Vec3,
    velocity: Vec3,
    heading: u8,
}

/// Ticks per EntityId block issue window.
fn window_ticks() -> u64 {
    ENTITY_ID_BLOCK_ISSUE_WINDOW.get().max(1)
}

/// Block `w + 1` serves players spawned in issue window `w` (block 0 serves the NPCs, spawned at the first tick).
fn player_block(window: u64) -> Option<EntityIdBlockIndex> {
    EntityIdBlockIndex::new(window.saturating_add(1)).ok()
}

/// The stand-in Cell: authority of every entity, moved by owner records (players) or a fixed path (NPCs).
#[derive(Debug, Default)]
pub struct StandInCell {
    tick: u64,
    players: BTreeMap<SessionId, Player>,
    by_entity: BTreeMap<EntityId, SessionId>,
    npcs: Vec<(EntityId, Vec3)>,
    npcs_spawned: bool,
    /// (window, ids issued in it).
    issued: (u64, u64),
    /// Spawns refused for want of ids (more than a block per window).
    exhausted: u64,
}

impl StandInCell {
    /// NPC `e` at `tick`: on a circle around `centre`.
    pub fn npc_position(e: EntityId, centre: Vec3, tick: u64) -> Vec3 {
        #[allow(clippy::cast_precision_loss)]
        let a = tick as f32 / 30.0 * 0.5 + (e.get() % 97) as f32;
        Vec3::new(
            centre.x + NPC_RADIUS * a.cos(),
            centre.y + NPC_RADIUS * a.sin(),
            centre.z,
        )
    }

    /// The next player EntityId from the block of the current issue window.
    fn issue_player_id(&mut self, tick: u64) -> Option<EntityId> {
        let w = tick.checked_div(window_ticks()).unwrap_or(0);
        if self.issued.0 != w {
            self.issued = (w, 0);
        }
        if self.issued.1 >= ENTITY_ID_BLOCK_SIZE {
            return None;
        }
        let block = player_block(w)?;
        let raw = (block.get() << ENTITY_ID_BLOCK_BITS) | self.issued.1;
        self.issued.1 = self.issued.1.saturating_add(1);
        EntityId::new(raw).ok()
    }

    fn next(&mut self) -> CellDeltaIn {
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        let mut spawns = Vec::new();
        let mut updates = Vec::new();
        for (e, centre) in &self.npcs {
            let position = Self::npc_position(*e, *centre, tick);
            let velocity = Vec3::new(1.0, 0.5, 0.0);
            if self.npcs_spawned {
                updates.push(UpdateIn {
                    entity: *e,
                    position,
                    velocity,
                    heading: 64,
                    owner: None,
                    ownership_epoch: None,
                });
            } else {
                spawns.push(SpawnIn {
                    entity: *e,
                    epoch: AuthorityEpoch::ZERO,
                    archetype: ped_archetype(3),
                    position,
                    velocity,
                    heading: 64,
                    flags: EntityFlags::default(),
                    controller: None,
                    owner: None,
                    ownership_epoch: OwnershipEpoch::ZERO,
                });
            }
        }
        self.npcs_spawned = true;
        let sessions: Vec<SessionId> = self.players.keys().copied().collect();
        for session in sessions {
            let Some(p) = self.players.get(&session).copied() else {
                continue;
            };
            match p.entity {
                // Every player every tick: the gateway's A3 view treats > 2 s without an update as a gap.
                Some(e) => updates.push(UpdateIn {
                    entity: e,
                    position: p.position,
                    velocity: p.velocity,
                    heading: p.heading,
                    owner: None,
                    ownership_epoch: None,
                }),
                None => {
                    let Some(e) = self.issue_player_id(tick) else {
                        self.exhausted = self.exhausted.saturating_add(1);
                        continue;
                    };
                    if let Some(pm) = self.players.get_mut(&session) {
                        pm.entity = Some(e);
                    }
                    self.by_entity.insert(e, session);
                    spawns.push(SpawnIn {
                        entity: e,
                        epoch: AuthorityEpoch::ZERO,
                        archetype: ped_archetype(1),
                        position: p.position,
                        velocity: p.velocity,
                        heading: p.heading,
                        flags: EntityFlags {
                            player: true,
                            ..EntityFlags::default()
                        },
                        controller: Some(session),
                        owner: Some(session),
                        ownership_epoch: OwnershipEpoch::ZERO,
                    });
                }
            }
        }
        CellDeltaIn {
            sender: CellLeaseToken {
                cell: CELL,
                lease_epoch: LeaseEpoch::new(1),
            },
            sender_node: CELL_NODE,
            tick: Tick::new(tick),
            spawns,
            updates,
            despawns: vec![],
            authority: vec![],
        }
    }
}

/// The gateway, its transport and the bus-side stand-ins.
pub struct GatewayHost {
    t0: Instant,
    edge: Edge<Server>,
    cell: StandInCell,
    cm: SigningKey,
    mint: DevTokenMint,
    unix: u64,
    addr: SocketAddr,
    cfg: GatewayHostConfig,
    last_cell_us: Option<u64>,
    stats: GatewayHostStats,
    owner_by_entity: BTreeMap<EntityId, u64>,
    buf: Vec<u8>,
}

impl core::fmt::Debug for GatewayHost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GatewayHost")
            .field("addr", &self.addr)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl GatewayHost {
    /// A gateway on `cfg.addr` with one Cell covering the mock world.
    pub fn new(cfg: GatewayHostConfig) -> Result<GatewayHost, String> {
        let t0 = Instant::now();
        let unix = unix_now();
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(cfg.seed);
        let mut secret = |n: u8| {
            let mut k = [n; 32];
            rng.fill_bytes(&mut k);
            k
        };
        let token_key = secret(1);
        let route_key = secret(2);
        let wire_key = secret(3);
        let cm = SigningKey::from_bytes(&secret(4));
        // The cell manager's id grants: block 0 for the NPCs at tick 0, block w + 1 for window w's players.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let windows = ((cfg.duration_s.max(0.0) * f64::from(vn_types::TICK_HZ)) as u64)
            .checked_div(window_ticks())
            .unwrap_or(0)
            .saturating_add(2)
            .min(1 << 20);
        let mut id_blocks = vec![EntityIdBlock {
            index: EntityIdBlockIndex::FIRST,
            node: CELL_NODE,
            grant_tick: Tick::new(0),
        }];
        for w in 0..windows {
            if let Some(index) = player_block(w) {
                id_blocks.push(EntityIdBlock {
                    index,
                    node: CELL_NODE,
                    grant_tick: Tick::new(w.saturating_mul(window_ticks())),
                });
            }
        }
        let verifier = Ed25519Verifier {
            cm_key: Some(cm.verifying_key()),
            id_blocks,
            ..Ed25519Verifier::default()
        };
        let mut gw = Gateway::new(
            GatewayConfig::new(GATEWAY_NODE, WORLD),
            EventRegistry::new(),
            Box::new(verifier),
            wire_key,
            t0,
        );
        let bounds = Aabb2::new(
            -CELL_HALF_EXTENT,
            -CELL_HALF_EXTENT,
            CELL_HALF_EXTENT,
            CELL_HALF_EXTENT,
        )
        .ok_or_else(|| "cell bounds".to_owned())?;
        gw.on_partition(
            &PartitionUpdate {
                version: 1,
                upsert: vec![CellInfo {
                    cell: CELL,
                    space: SpaceId::BASE,
                    auth_space: AuthSpaceId::new(1),
                    bounds,
                    lease_epoch: LeaseEpoch::new(1),
                    holder: CELL_NODE,
                }],
                remove: vec![],
            },
            t0,
        );
        let mut scfg = ServerConfig::new(
            vn_proto::PROTOCOL_ID,
            vec![Key::from_bytes(token_key)],
            vec![cfg.addr],
        );
        scfg.max_clients =
            u32::try_from(cfg.spawn_points.len().saturating_add(16)).unwrap_or(u32::MAX);
        scfg.rng_seed = Some(secret(5));
        // The host runs on a virtual clock (`step(now_us)`), so token and route-ticket expiry must follow it too: with
        // the default `Detect` the real start reading below resolves to the system clock, which a fast or slow
        // virtual run leaves behind (H3-net-fuzz; vn-net `wallclock`).
        scfg.wall_clock = WallClock::Simulated;
        scfg.route = Some(RouteConfig {
            key: Key::from_bytes(route_key),
            world_id: WORLD.get(),
            gateway_id: GATEWAY_NODE.get(),
            ticket_lifetime_secs: 3600,
        });
        let server = Server::new(scfg, t0, unix.saturating_sub(1)).map_err(|e| e.to_string())?;
        let mut cell = StandInCell::default();
        let n_points = cfg.spawn_points.len().max(1);
        for j in 0..cfg.npcs {
            let centre = cfg
                .spawn_points
                .get(usize::try_from(j).unwrap_or(0) % n_points)
                .copied()
                .unwrap_or(Vec3::new(0.0, 0.0, 1.0));
            if u64::from(j) >= ENTITY_ID_BLOCK_SIZE.saturating_sub(1) {
                break;
            }
            let id = EntityId::new(u64::from(j).saturating_add(1)).map_err(|e| e.to_string())?;
            cell.npcs.push((id, centre));
        }
        Ok(GatewayHost {
            t0,
            edge: Edge::new(gw, server, EdgeConfig::default(), t0),
            cell,
            cm,
            mint: DevTokenMint::new(Key::from_bytes(token_key), WORLD),
            unix,
            addr: cfg.addr,
            cfg,
            last_cell_us: None,
            stats: GatewayHostStats::default(),
            owner_by_entity: BTreeMap::new(),
            buf: vec![0u8; vn_client_core::net::RECV_BUF],
        })
    }

    /// A loopback dev connect token for `session` listing this gateway, created at the virtual time `now_us` (µs
    /// since start, the clock [`GatewayHost::step`] runs on). Mint each token when its bot connects: the gateway
    /// reads token expiry on the same virtual clock, so a token created at the start second is refused once its 30 s
    /// lifetime has passed in virtual time.
    pub fn mint_token(
        &self,
        session: u64,
        now_us: u64,
        rng: &mut impl Rng,
    ) -> Result<[u8; CONNECT_TOKEN_BYTES], String> {
        let id = SessionId::new(session).map_err(|e| e.to_string())?;
        self.mint
            .mint(id, &[self.addr], self.unix_at(now_us), rng)
            .map_err(|e| e.to_string())
    }

    /// Unix seconds at the virtual time `now_us`: the start second advanced by whole virtual seconds, one second
    /// ahead of the gateway's own simulated wall clock (its start reading is the start second minus one, so a token
    /// minted at virtual 0 is created after the gateway started; the 2 s skew allowance covers the ceiling).
    pub fn unix_at(&self, now_us: u64) -> u64 {
        self.unix.saturating_add(now_us / 1_000_000)
    }

    /// Where the gateway reads Unix time for token expiry ([`vn_net::WallSource::Simulated`] here).
    pub fn wall_source(&self) -> vn_net::WallSource {
        self.edge.transport().wall_source()
    }

    /// Advances to `now_us` (virtual µs since start): datagrams in from `io`, the Cell stream, the gateway's clocks,
    /// datagrams out, and the bus-side answers.
    pub fn step(&mut self, now_us: u64, io: &mut dyn DatagramIo) {
        let now = self
            .t0
            .checked_add(Duration::from_micros(now_us))
            .unwrap_or(self.t0);
        while let Ok(Some((n, from))) = io.recv_from(&mut self.buf) {
            if let Some(d) = self.buf.get(..n) {
                self.edge.handle_datagram(now, from, d);
            }
        }
        let due = self
            .last_cell_us
            .is_none_or(|t| now_us.saturating_sub(t) >= CELL_TICK_US);
        if due && (!self.cell.players.is_empty() || !self.cell.npcs.is_empty()) {
            self.last_cell_us = Some(now_us);
            let d = self.cell.next();
            self.stats.cell_ticks = self.stats.cell_ticks.saturating_add(1);
            self.edge.gateway_mut().on_cell_delta(&d, now);
        }
        self.edge.update(now);
        while let Some(r) = self.edge.poll_routed() {
            let _ = io.send_to(r.transmit.to, &r.transmit.data);
        }
        for o in self.edge.drain() {
            self.on_output(o, now);
        }
    }

    fn on_output(&mut self, o: EdgeOutput, now: Instant) {
        let EdgeOutput::Gateway(effect) = o else {
            return;
        };
        match effect {
            Effect::SessionBind { session, .. } => {
                self.stats.binds = self.stats.binds.saturating_add(1);
                let Ok(player) = PlayerId::new(session.get()) else {
                    return;
                };
                self.edge.on_session_bind(
                    session,
                    BindResult::Bound {
                        player,
                        class_k: CLASS_K,
                    },
                    now,
                );
                let i = usize::try_from(session.get().saturating_sub(self.cfg.first_session))
                    .unwrap_or(usize::MAX);
                let position = self
                    .cfg
                    .spawn_points
                    .get(i)
                    .copied()
                    .unwrap_or(Vec3::new(0.0, 0.0, 1.0));
                self.cell.players.insert(
                    session,
                    Player {
                        player,
                        entity: None,
                        position,
                        velocity: Vec3::new(0.0, 0.0, 0.0),
                        heading: 0,
                    },
                );
            }
            Effect::AuthorityFetch(req) => {
                self.stats.fetches = self.stats.fetches.saturating_add(1);
                let body = AuthorityRecordBody {
                    entity: req.entity,
                    epoch: AuthorityEpoch::ZERO,
                    holder: CellLeaseToken {
                        cell: CELL,
                        lease_epoch: LeaseEpoch::new(1),
                    },
                    decision: DecisionId::new(0),
                    request: req.request,
                };
                let rec = AuthorityRecord {
                    signature: Signature64(self.cm.sign(&body.digest().0).to_bytes()),
                    body,
                };
                self.edge.gateway_mut().on_authority_record(&rec, now);
            }
            Effect::ToCell(batch) => {
                let quant = self.edge.gateway().config().kin_quant;
                for item in batch.items {
                    let ItemKind::Owner { entity, record, .. } = item.kind else {
                        continue;
                    };
                    self.stats.owner_items = self.stats.owner_items.saturating_add(1);
                    *self.owner_by_entity.entry(entity).or_default() += 1;
                    let Some(p) = self
                        .cell
                        .by_entity
                        .get(&entity)
                        .and_then(|s| self.cell.players.get_mut(s))
                    else {
                        continue;
                    };
                    if item.player != Some(p.player) {
                        self.stats.owner_misattributed =
                            self.stats.owner_misattributed.saturating_add(1);
                        continue;
                    }
                    match vn_client_core::msgs::decode_state(&quant, &record) {
                        Ok(q) => {
                            let t = vn_client_core::msgs::dequantize(&quant, &q);
                            p.position = t.position;
                            p.velocity = t.velocity;
                            let yaw = vn_client_core::msgs::yaw_of(t.rotation);
                            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                            let h = (yaw.rem_euclid(core::f32::consts::TAU)
                                / core::f32::consts::TAU
                                * 256.0) as u32;
                            p.heading = u8::try_from(h & 0xFF).unwrap_or(0);
                        }
                        Err(_) => {
                            self.stats.owner_undecodable =
                                self.stats.owner_undecodable.saturating_add(1);
                        }
                    }
                }
            }
            Effect::SessionClosed { session, .. } => {
                self.stats.sessions_closed = self.stats.sessions_closed.saturating_add(1);
                if let Some(e) = self.cell.players.remove(&session).and_then(|p| p.entity) {
                    self.cell.by_entity.remove(&e);
                }
            }
            _ => {}
        }
    }

    /// The host's counters.
    pub fn stats(&self) -> GatewayHostStats {
        self.stats
    }

    /// Owner items routed for the player entity of `session`.
    pub fn owner_items_of(&self, session: u64) -> u64 {
        let Ok(s) = SessionId::new(session) else {
            return 0;
        };
        self.cell
            .players
            .get(&s)
            .and_then(|p| p.entity)
            .and_then(|e| self.owner_by_entity.get(&e).copied())
            .unwrap_or(0)
    }

    /// Player spawns the stand-in Cell could not issue an id for.
    pub fn ids_exhausted(&self) -> u64 {
        self.cell.exhausted
    }

    /// The gateway's counters.
    pub fn gateway_stats(&self) -> vn_gateway::GatewayStats {
        self.edge.gateway().stats().clone()
    }

    /// The transport's counters.
    pub fn net_stats(&self) -> vn_net::ServerStats {
        self.edge.transport().stats()
    }
}
