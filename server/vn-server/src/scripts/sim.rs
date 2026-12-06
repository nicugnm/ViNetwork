// SPDX-License-Identifier: MIT OR Apache-2.0
//! The sim executor of one cell worker (contracts §5.1 `sim`: synchronous access to the worker's authority entities,
//! read-only ghosts; A6; the embedding API `vn_runtime_core::embed`).
//!
//! The executor lives on the worker's thread and runs between the bus poll and the Cell step of every tick
//! ([`crate::roles::worker::run_blocking`]), so a script's writes are published by the same tick's step:
//!
//! ```text
//! poll ─ session records ─ placement ─ SimScripts::tick (hooks, client events, timers, async completions) ─ Cell step ─ send
//! ```
//!
//! | Generated interface | Here |
//! |---|---|
//! | `vn:players/players` | the worker's view of `auth`'s session records; `ped` = the session's avatar if hosted here |
//! | `vn:entities/entities` | the worker's Cells: spawn into a hosted ACTIVE Cell, despawn, position/heading writes on authority entities (`CellWorker::edit_record`) |
//! | `vn:entities/components` | script components on the entity record ([`ComponentIds`]: they migrate with the entity at handoffs and are checkpointed) |
//! | `vn:net/server` | `emitTo`/`emitNear` → sealed `ScriptEvent`s in `ClientDelivery` to the session's bound gateway |
//! | `vn:state/state` | world-scope records with compare-and-set ([`super::WorldState`]) |
//!
//! Hooks delivered: `resource.start/stop/beforeReload` (by the executor), `player.joined` (on the worker that placed
//! the avatar when it is placed, on the others when `auth`'s record arrives), `player.left`, client → server events.
//!
//! **Limits (`[INVENTED]`, M2 slice):** `emitNear` reaches players whose avatar this worker hosts (ghosts carry no
//! controller); `emitArea`/`emitSpace` are not hosted yet (dropped and counted); script components are not
//! replicated to clients yet (the Cell stream carries kinematics and framework metadata only); world state is
//! per process (shared by every worker of the dev profile, per sim child in the child layout). `spawn`'s `owner`
//! grants simulation ownership to the player's live session through the authority Cell (A5), so that client
//! simulates the entity (W3code-4); a player without a live session gets an unowned entity.

use std::cell::{Cell as StdCell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use vn_bus::Bus;
use vn_cell_worker::{CellPhase, CellWorker, ClientScriptEvent};
use vn_repl::{ComponentValue, EntityRecord, Kinematics};
use vn_runtime_core::executor::{EntryContext, Executor, ExecutorConfig, LogLevel};
use vn_runtime_core::host::{CallerContext, Clock, Hosts, NoEntities};
use vn_runtime_core::idl::{ApiHosts, Val, val_to_value, value_to_val};
use vn_runtime_core::provenance::PublisherId;
use vn_runtime_core::vn_api;
use vn_runtime_core::vn_api::support::HostFuture;
use vn_runtime_core::wire::ScriptEvent;
use vn_runtime_core::{Side, Value};
use vn_runtime_luau::LuauFactory;
use vn_types::{BoundedVec, CellId, EntityId, NodeId, PlayerId, ResourceId, SessionId, Tick};

use super::{ResourceHub, ScriptCounters, WorldState};
use crate::world::World;

use vn_api::entities::entities::{EntityError, EntityKind, SpawnOpts};
use vn_api::state::state::{Scope, StateError, StateVersion};
use vn_api::types::core as api;

/// Script-spawned entities per resource per worker `[INVENTED]`.
pub const MAX_SPAWNED_PER_RESOURCE: u32 = 1024;
/// Largest script component (encoded value, `vn_runtime_core::wire::encode_value`): 63 words of 4 bytes after the
/// length word of a `ComponentValue` `[INVENTED]` packing.
pub const MAX_COMPONENT_BYTES: usize = (vn_repl::schema::MAX_COMPONENT_FIELDS - 1) * 4;
/// Script component ids: `0x1000..0xFF00` (`0xFF00..` is the framework's, `vn_cell_worker::meta`) `[INVENTED]`.
const COMPONENT_BASE: u32 = 0x1000;
const COMPONENT_SPAN: u32 = 0xFF00 - 0x1000;
/// Outbound script events buffered per tick `[INVENTED]`.
pub const MAX_OUTBOX: usize = 8192;
/// Sessions per `ClientDelivery` (the bus message's cap).
const DELIVERY_SESSIONS: usize = 1024;
/// Archetype kind tags in the top byte `[INVENTED]` (opaque to the framework; the avatar archetype is `1 << 24 | 1`).
const KIND_PED: u32 = 1;
const KIND_VEHICLE: u32 = 2;
const KIND_OBJECT: u32 = 3;

/// The world tick clock as the runtime sees it.
struct TickClockAdapter {
    clock: vn_cell_worker::driver::TickClock,
    origin: Instant,
}

impl Clock for TickClockAdapter {
    fn mono(&self) -> Duration {
        self.origin.elapsed()
    }
    fn wall_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
    fn tick(&self) -> u64 {
        self.clock.now().get()
    }
}

/// Stable script component ids from schema ids (FNV-1a folded into `0x1000..0xFF00`), with collision detection.
#[derive(Debug, Default)]
pub struct ComponentIds {
    by_schema: HashMap<String, u16>,
    by_id: HashMap<u16, String>,
}

impl ComponentIds {
    /// The component id of `schema`; `None` if another schema already took that id (a collision is refused, never
    /// silently merged).
    pub fn id(&mut self, schema: &str) -> Option<u16> {
        if let Some(id) = self.by_schema.get(schema) {
            return Some(*id);
        }
        let mut h: u32 = 0x811c_9dc5;
        for b in schema.bytes() {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        let id = u16::try_from(COMPONENT_BASE + h % COMPONENT_SPAN).ok()?;
        if self.by_id.get(&id).is_some_and(|s| s != schema) || self.by_schema.len() >= 65_536 {
            return None;
        }
        self.by_schema.insert(schema.to_owned(), id);
        self.by_id.insert(id, schema.to_owned());
        Some(id)
    }
}

/// Packs an encoded value into component words: the byte length, then the bytes little-endian.
pub fn pack(bytes: &[u8]) -> Option<BoundedVec<u32, { vn_repl::schema::MAX_COMPONENT_FIELDS }>> {
    if bytes.len() > MAX_COMPONENT_BYTES {
        return None;
    }
    let mut words = vec![u32::try_from(bytes.len()).ok()?];
    for chunk in bytes.chunks(4) {
        let mut w = [0u8; 4];
        w.get_mut(..chunk.len())?.copy_from_slice(chunk);
        words.push(u32::from_le_bytes(w));
    }
    BoundedVec::new(words).ok()
}

/// The inverse of [`pack`] (`None` for words that are not a packing).
pub fn unpack(words: &[u32]) -> Option<Vec<u8>> {
    let (len, rest) = words.split_first()?;
    let len = usize::try_from(*len).ok()?;
    if len > MAX_COMPONENT_BYTES || rest.len() != len.div_ceil(4) {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    for w in rest {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.truncate(len);
    Some(out)
}

fn archetype_of(kind: &EntityKind, model: Option<&str>) -> u32 {
    let tag = match kind {
        EntityKind::Ped => KIND_PED,
        EntityKind::Vehicle => KIND_VEHICLE,
        EntityKind::Object => KIND_OBJECT,
        _ => 0,
    };
    let mut h: u32 = 0x811c_9dc5;
    for b in model.unwrap_or("").bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    (tag << 24) | (h & 0x00ff_ffff)
}

fn kind_of_archetype(a: u32) -> EntityKind {
    match a >> 24 {
        KIND_PED => EntityKind::Ped,
        KIND_VEHICLE => EntityKind::Vehicle,
        KIND_OBJECT => EntityKind::Object,
        _ => EntityKind::Other,
    }
}

fn v3(p: &api::Vec3) -> vn_types::Vec3 {
    vn_types::Vec3::new(p.x, p.y, p.z)
}

fn api_v3(p: vn_types::Vec3) -> api::Vec3 {
    api::Vec3 {
        x: p.x,
        y: p.y,
        z: p.z,
    }
}

/// One script event for a client, waiting for the end of the tick.
struct Outgoing {
    gateway: NodeId,
    session: SessionId,
    resource: ResourceId,
    sealed: Vec<u8>,
}

/// What the hosts share with the tick loop.
pub(crate) struct Sim {
    w: Rc<RefCell<CellWorker>>,
    world: Arc<World>,
    now: StdCell<Tick>,
    /// Live sessions as `auth` announced them: player → (session, bound gateway).
    players: RefCell<HashMap<PlayerId, (SessionId, NodeId)>>,
    outbox: RefCell<Vec<Outgoing>>,
    components: RefCell<ComponentIds>,
    spawned: RefCell<HashMap<ResourceId, u32>>,
    state: Arc<WorldState>,
    counters: Arc<ScriptCounters>,
    /// Recovered copies whose P4 re-check has not passed yet: scripts may not act through them (contracts P4 "a
    /// stale entity copy never acts").
    unverified: RefCell<std::collections::HashSet<EntityId>>,
}

impl Sim {
    fn hosted<R>(
        &self,
        e: EntityId,
        f: impl FnOnce(&vn_cell_worker::Hosted, CellId) -> R,
    ) -> Option<R> {
        let w = self.w.try_borrow().ok()?;
        let (h, cell) = w
            .cells()
            .filter(|c| c.phase() == CellPhase::Active)
            .find_map(|c| c.entities().get(&e).map(|h| (h, c.id())))?;
        Some(f(h, cell))
    }

    fn ghost_pos(&self, e: EntityId) -> Option<vn_types::Vec3> {
        let w = self.w.try_borrow().ok()?;
        w.cells()
            .find_map(|c| c.ghosts().get(&e).map(|g| g.kin.pos))
    }

    fn authority(&self, e: EntityId) -> bool {
        if self.unverified.borrow().contains(&e) {
            return false;
        }
        let Ok(w) = self.w.try_borrow() else {
            return false;
        };
        w.cells()
            .filter(|c| c.phase() == CellPhase::Active && !c.is_draining())
            .any(|c| {
                c.entities()
                    .get(&e)
                    .is_some_and(vn_cell_worker::Hosted::is_active)
            })
    }

    fn edit<R>(
        &self,
        e: EntityId,
        f: impl FnOnce(&mut EntityRecord) -> R,
    ) -> Result<R, EntityError> {
        let mut w = self.w.try_borrow_mut().map_err(|_| EntityError::Other)?;
        match w.edit_record(e, f) {
            Some(r) => Ok(r),
            None => Err(if self.exists_locked(&w, e) {
                EntityError::NotAuthority
            } else {
                EntityError::NotFound
            }),
        }
    }

    fn exists_locked(&self, w: &CellWorker, e: EntityId) -> bool {
        w.cells()
            .any(|c| c.entities().contains_key(&e) || c.ghosts().contains_key(&e))
    }

    fn ped_of(&self, p: PlayerId) -> Option<EntityId> {
        let (session, _) = *self.players.borrow().get(&p)?;
        let w = self.w.try_borrow().ok()?;
        w.avatars_of(session).into_iter().map(|(_, e)| e).min()
    }

    fn queue(&self, ctx: &CallerContext, player: PlayerId, schema: &str, payload: &Val) -> bool {
        let Some((session, gateway)) = self.players.borrow().get(&player).copied() else {
            return false;
        };
        let ev = ScriptEvent {
            resource: ctx.resource().clone(),
            event: schema.to_owned(),
            payload: val_to_value(payload),
        };
        let Ok(sealed) = ev.seal_s2c() else {
            self.counters.events_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let mut o = self.outbox.borrow_mut();
        if o.len() >= MAX_OUTBOX {
            self.counters.events_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        o.push(Outgoing {
            gateway,
            session,
            resource: ctx.resource().clone(),
            sealed,
        });
        true
    }
}

/// The hosts of a sim executor (one value behind every interface).
struct SimHosts(Rc<Sim>);

fn api_eid(e: EntityId) -> api::EntityId {
    api::EntityId(e.get())
}

fn eid(e: &api::EntityId) -> Option<EntityId> {
    EntityId::new(e.0).ok()
}

fn pid(p: &api::PlayerId) -> Option<PlayerId> {
    PlayerId::new(p.0).ok()
}

impl vn_api::players::players::Host<CallerContext> for SimHosts {
    fn is_online(&self, _ctx: &CallerContext, p: api::PlayerId) -> bool {
        pid(&p).is_some_and(|p| self.0.players.borrow().contains_key(&p))
    }
    fn ped(&self, _ctx: &CallerContext, p: api::PlayerId) -> Option<api::EntityId> {
        self.0.ped_of(pid(&p)?).map(api_eid)
    }
    fn session(&self, _ctx: &CallerContext, p: api::PlayerId) -> Option<api::SessionId> {
        let (s, _) = *self.0.players.borrow().get(&pid(&p)?)?;
        Some(api::SessionId(s.get()))
    }
}

impl vn_api::entities::entities::Host<CallerContext> for SimHosts {
    fn spawn(
        &self,
        ctx: &CallerContext,
        kind: EntityKind,
        pos: api::Vec3,
        opts: SpawnOpts,
    ) -> Result<api::EntityId, EntityError> {
        let sim = &self.0;
        let p = v3(&pos);
        let cell = sim
            .w
            .borrow()
            .view()
            .map()
            .cell_at(
                vn_types::SpaceId::BASE,
                vn_spatial::Vec2::new(f64::from(p.x), f64::from(p.y)),
            )
            .or_else(|| sim.world.cell_at(p))
            .ok_or(EntityError::NotAuthority)?;
        {
            let spawned = sim.spawned.borrow();
            if spawned.get(ctx.resource()).copied().unwrap_or(0) >= MAX_SPAWNED_PER_RESOURCE {
                return Err(EntityError::Quota);
            }
        }
        let kin = Kinematics {
            pos: p,
            yaw: opts.heading.unwrap_or(0.0).to_radians(),
            ..Kinematics::default()
        };
        if !kin.is_finite() {
            return Err(EntityError::Other);
        }
        let archetype = archetype_of(&kind, opts.model.as_deref());
        // `owner`: simulation ownership goes to the player's live session at its bound gateway (A5: the authority
        // Cell grants; W3code-4). A player without a live session here gets an unowned entity (the framework
        // decides, C§2.1).
        let owner = opts
            .owner
            .as_ref()
            .and_then(pid)
            .and_then(|p| sim.players.borrow().get(&p).copied());
        let mut w = sim.w.try_borrow_mut().map_err(|_| EntityError::Other)?;
        match w.spawn(cell, archetype, kin, sim.now.get()) {
            Ok(e) => {
                *sim.spawned
                    .borrow_mut()
                    .entry(ctx.resource().clone())
                    .or_default() += 1;
                sim.counters.spawned.fetch_add(1, Ordering::Relaxed);
                if let Some((session, gateway)) = owner {
                    match w.grant_ownership(cell, e, session, gateway) {
                        Some(epoch) => {
                            tracing::debug!(entity = %e, %session, epoch = epoch.get(), "sim: script-spawned entity owned by its player")
                        }
                        None => {
                            tracing::debug!(entity = %e, %session, "sim: ownership of a script-spawned entity not granted")
                        }
                    }
                }
                Ok(api_eid(e))
            }
            Err(vn_cell_worker::SpawnError::NoCell) => Err(EntityError::NotAuthority),
            Err(vn_cell_worker::SpawnError::NoId) => Err(EntityError::Quota),
            Err(_) => Err(EntityError::Other),
        }
    }

    fn despawn(&self, _ctx: &CallerContext, e: api::EntityId) -> Result<(), EntityError> {
        let sim = &self.0;
        let e = eid(&e).ok_or(EntityError::NotFound)?;
        let Some((cell, active, avatar)) = sim.hosted(e, |h, c| {
            (
                c,
                h.is_active(),
                vn_cell_worker::meta::controller_of(&h.record).is_some(),
            )
        }) else {
            return Err(if sim.ghost_pos(e).is_some() {
                EntityError::NotAuthority
            } else {
                EntityError::NotFound
            });
        };
        // Player avatars belong to their sessions: a script cannot remove them (`[INVENTED]` rule).
        if !active || avatar {
            return Err(EntityError::NotAuthority);
        }
        let mut w = sim.w.try_borrow_mut().map_err(|_| EntityError::Other)?;
        if w.despawn(cell, e, sim.now.get()) {
            Ok(())
        } else {
            Err(EntityError::NotFound)
        }
    }

    fn exists(&self, _ctx: &CallerContext, e: api::EntityId) -> bool {
        let Some(e) = eid(&e) else { return false };
        self.0
            .w
            .try_borrow()
            .is_ok_and(|w| self.0.exists_locked(&w, e))
    }

    fn is_authority(&self, _ctx: &CallerContext, e: api::EntityId) -> bool {
        eid(&e).is_some_and(|e| self.0.authority(e))
    }

    fn kind_of(&self, _ctx: &CallerContext, e: api::EntityId) -> Option<EntityKind> {
        let e = eid(&e)?;
        self.0
            .hosted(e, |h, _| kind_of_archetype(h.record.archetype))
    }

    fn position(&self, _ctx: &CallerContext, e: api::EntityId) -> Result<api::Vec3, EntityError> {
        let e = eid(&e).ok_or(EntityError::NotFound)?;
        self.0
            .hosted(e, |h, _| h.record.kin.pos)
            .or_else(|| self.0.ghost_pos(e))
            .map(api_v3)
            .ok_or(EntityError::NotFound)
    }

    fn set_position(
        &self,
        _ctx: &CallerContext,
        e: api::EntityId,
        pos: api::Vec3,
    ) -> Result<(), EntityError> {
        let e = eid(&e).ok_or(EntityError::NotFound)?;
        let p = v3(&pos);
        if !p.is_finite() {
            return Err(EntityError::Other);
        }
        self.0.edit(e, |r| {
            r.kin.pos = p;
            r.kin.vel = vn_types::Vec3::ZERO;
        })
    }

    fn heading(&self, _ctx: &CallerContext, e: api::EntityId) -> Result<f32, EntityError> {
        let e = eid(&e).ok_or(EntityError::NotFound)?;
        self.0
            .hosted(e, |h, _| h.record.kin.yaw.to_degrees())
            .ok_or(EntityError::NotFound)
    }

    fn set_heading(
        &self,
        _ctx: &CallerContext,
        e: api::EntityId,
        deg: f32,
    ) -> Result<(), EntityError> {
        let e = eid(&e).ok_or(EntityError::NotFound)?;
        if !deg.is_finite() {
            return Err(EntityError::Other);
        }
        self.0.edit(e, |r| r.kin.yaw = deg.to_radians())
    }

    fn owner(&self, _ctx: &CallerContext, e: api::EntityId) -> Option<api::PlayerId> {
        let e = eid(&e)?;
        let session = self.0.hosted(e, |h, _| h.record.owner).flatten()?;
        self.0
            .players
            .borrow()
            .iter()
            .find(|(_, (s, _))| *s == session)
            .map(|(p, _)| api::PlayerId(p.get()))
    }
}

impl SimHosts {
    fn component_id(&self, schema: &str) -> Option<u16> {
        self.0.components.borrow_mut().id(schema)
    }
}

impl vn_api::entities::components::Host<CallerContext> for SimHosts {
    fn get(&self, _ctx: &CallerContext, e: api::EntityId, schema: api::SchemaId) -> Option<Val> {
        let e = eid(&e)?;
        let id = self.component_id(&schema)?;
        let words = self
            .0
            .hosted(e, |h, _| {
                h.record
                    .components
                    .iter()
                    .find(|c| c.id == id)
                    .map(|c| c.values.as_slice().to_vec())
            })
            .flatten()?;
        let bytes = unpack(&words)?;
        vn_runtime_core::wire::decode_value(&bytes)
            .ok()
            .map(|v| value_to_val(&v))
    }

    fn set(
        &self,
        _ctx: &CallerContext,
        e: api::EntityId,
        schema: api::SchemaId,
        payload: Val,
    ) -> Result<(), EntityError> {
        let e = eid(&e).ok_or(EntityError::NotFound)?;
        let id = self.component_id(&schema).ok_or(EntityError::Other)?;
        let bytes =
            vn_runtime_core::wire::encode_value(&val_to_value(&payload), MAX_COMPONENT_BYTES)
                .map_err(|_| EntityError::Other)?;
        let values = pack(&bytes).ok_or(EntityError::Other)?;
        let r = self.0.edit(e, |r| {
            let mut comps: Vec<ComponentValue> = r.components.as_slice().to_vec();
            match comps.iter_mut().find(|c| c.id == id) {
                Some(c) => {
                    c.version = c.version.wrapping_add(1);
                    c.values = values;
                    c.last_writer = None;
                }
                None => {
                    comps.push(ComponentValue {
                        id,
                        version: 1,
                        values,
                        last_writer: None,
                    });
                    comps.sort_by_key(|c| c.id);
                }
            }
            match BoundedVec::new(comps) {
                Ok(b) => {
                    r.components = b;
                    true
                }
                Err(_) => false,
            }
        })?;
        if r {
            self.0
                .counters
                .component_writes
                .fetch_add(1, Ordering::Relaxed);
            Ok(())
        } else {
            Err(EntityError::Quota)
        }
    }

    fn has(&self, ctx: &CallerContext, e: api::EntityId, schema: api::SchemaId) -> bool {
        vn_api::entities::components::Host::get(self, ctx, e, schema).is_some()
    }

    fn remove(
        &self,
        _ctx: &CallerContext,
        e: api::EntityId,
        schema: api::SchemaId,
    ) -> Result<bool, EntityError> {
        let e = eid(&e).ok_or(EntityError::NotFound)?;
        let id = self.component_id(&schema).ok_or(EntityError::Other)?;
        self.0.edit(e, |r| {
            let mut comps: Vec<ComponentValue> = r.components.as_slice().to_vec();
            let before = comps.len();
            comps.retain(|c| c.id != id);
            let removed = comps.len() != before;
            if let Ok(b) = BoundedVec::new(comps) {
                r.components = b;
            }
            removed
        })
    }
}

impl vn_api::net::server::Host<CallerContext> for SimHosts {
    fn emit_to(
        &self,
        ctx: &CallerContext,
        player: api::PlayerId,
        schema: api::SchemaId,
        payload: Val,
    ) {
        if let Some(p) = pid(&player) {
            self.0.queue(ctx, p, &schema, &payload);
        }
    }

    fn emit_area(
        &self,
        _ctx: &CallerContext,
        _space: vn_api::types::server::SpaceRef,
        _set: vn_api::types::server::AreaSet,
        _area: String,
        _schema: api::SchemaId,
        _payload: Val,
    ) {
        self.0.counters.unsupported.fetch_add(1, Ordering::Relaxed);
    }

    fn emit_space(
        &self,
        _ctx: &CallerContext,
        _space: vn_api::types::server::SpaceRef,
        _schema: api::SchemaId,
        _payload: Val,
    ) {
        self.0.counters.unsupported.fetch_add(1, Ordering::Relaxed);
    }

    fn emit_near(
        &self,
        ctx: &CallerContext,
        origin: api::EntityId,
        radius: f32,
        schema: api::SchemaId,
        payload: Val,
    ) {
        let sim = &self.0;
        let Some(origin) = eid(&origin) else { return };
        let Some(at) = sim
            .hosted(origin, |h, _| h.record.kin.pos)
            .or_else(|| sim.ghost_pos(origin))
        else {
            return;
        };
        let r2 = radius * radius;
        let targets: Vec<PlayerId> = {
            let players = sim.players.borrow();
            let Ok(w) = sim.w.try_borrow() else { return };
            players
                .iter()
                .filter(|(_, (session, _))| {
                    w.avatars_of(*session).into_iter().any(|(_, e)| {
                        w.cells()
                            .find_map(|c| c.entities().get(&e))
                            .is_some_and(|h| {
                                let p = h.record.kin.pos;
                                let (dx, dy, dz) = (p.x - at.x, p.y - at.y, p.z - at.z);
                                dx * dx + dy * dy + dz * dz <= r2
                            })
                    })
                })
                .map(|(p, _)| *p)
                .collect()
        };
        for p in targets {
            sim.queue(ctx, p, &schema, &payload);
        }
    }
}

fn world_key(
    ctx: &CallerContext,
    scope: &Scope,
    schema: &str,
    key: &str,
) -> Result<super::StateKey, StateError> {
    match scope {
        Scope::World => Ok((ctx.resource().clone(), schema.to_owned(), key.to_owned())),
        _ => Err(StateError::NotHosted),
    }
}

impl vn_api::state::state::Host<CallerContext> for SimHosts {
    fn view(
        &self,
        ctx: &CallerContext,
        scope: Scope,
        schema: api::SchemaId,
        key: String,
    ) -> Option<Val> {
        let k = world_key(ctx, &scope, &schema, &key).ok()?;
        self.0.state.get(&k).map(|(_, v)| v)
    }

    fn version(
        &self,
        ctx: &CallerContext,
        scope: Scope,
        schema: api::SchemaId,
        key: String,
    ) -> HostFuture<Result<Option<StateVersion>, StateError>> {
        let r = world_key(ctx, &scope, &schema, &key)
            .map(|k| self.0.state.get(&k).map(|(v, _)| StateVersion(v)));
        vn_runtime_core::calls::ready(r)
    }

    fn fetch(
        &self,
        ctx: &CallerContext,
        scope: Scope,
        schema: api::SchemaId,
        key: String,
    ) -> HostFuture<Result<Option<Val>, StateError>> {
        let r = world_key(ctx, &scope, &schema, &key).map(|k| self.0.state.get(&k).map(|(_, v)| v));
        vn_runtime_core::calls::ready(r)
    }

    fn write(
        &self,
        ctx: &CallerContext,
        scope: Scope,
        schema: api::SchemaId,
        key: String,
        payload: Val,
        if_version: Option<StateVersion>,
    ) -> HostFuture<Result<StateVersion, StateError>> {
        let r = world_key(ctx, &scope, &schema, &key)
            .and_then(|k| self.0.state.write(k, payload, if_version.map(|v| v.0)))
            .map(StateVersion);
        vn_runtime_core::calls::ready(r)
    }

    fn delete(
        &self,
        ctx: &CallerContext,
        scope: Scope,
        schema: api::SchemaId,
        key: String,
    ) -> HostFuture<Result<(), StateError>> {
        let r = world_key(ctx, &scope, &schema, &key).map(|k| self.0.state.delete(&k));
        vn_runtime_core::calls::ready(r)
    }
}

/// The TD5 actor binding of the sim host (P4 `vn:leases`): the acting entity of a call is the entry's entity when
/// this worker holds its authority and the copy is not awaiting its recovered-copy re-check; every entity of M2 is in
/// the base Space (no Space moves before the M4 placer). A holder names one entity this worker holds (no attachment
/// groups yet: the group is the entity) or the scene members present here.
struct SimBinding(Rc<Sim>);

impl vn_services::fence_host::ActorBinding for SimBinding {
    fn actor(&self, ctx: &CallerContext) -> Option<vn_services::fence::Actor> {
        let e = ctx.entity()?;
        if !self.0.authority(e) {
            return None;
        }
        Some(vn_services::fence::Actor {
            entity: e,
            space: ctx.space().unwrap_or(vn_types::SpaceRef::BASE),
        })
    }

    fn holder(
        &self,
        _ctx: &CallerContext,
        req: &vn_api::leases::leases::Holder,
        space: vn_types::SpaceRef,
    ) -> Option<vn_services::fence::Holder> {
        if space != vn_types::SpaceRef::BASE {
            return None;
        }
        match (&req.entity, &req.scene) {
            (Some(e), None) => {
                let e = eid(e)?;
                self.0
                    .authority(e)
                    .then(|| vn_services::fence::Holder::Entity {
                        anchor: e,
                        group: vec![e],
                    })
            }
            (None, Some(members)) => {
                let w = self.0.w.try_borrow().ok()?;
                let present: Vec<EntityId> = members
                    .iter()
                    .filter_map(eid)
                    .filter(|e| self.0.exists_locked(&w, *e))
                    .collect();
                (!present.is_empty())
                    .then_some(vn_services::fence::Holder::Scene { members: present })
            }
            _ => None,
        }
    }
}

/// One recovered entity copy waiting for its P4 re-check (`Executor::arrive_recovered`).
struct Recheck {
    entity: EntityId,
    cell: CellId,
    verdict: core::pin::Pin<
        Box<dyn core::future::Future<Output = vn_runtime_core::executor::RecoveredArrival>>,
    >,
}

/// How long a copy waits before its re-check is asked again after `Unavailable` `[INVENTED]`.
const RECHECK_RETRY: Duration = Duration::from_secs(1);

/// What a sim executor reaches over the bus: service calls (`vn:services`) and the P4 lease authority (`vn:leases`,
/// recovered-copy re-checks). `Default`: neither (unit tests without a cluster).
#[derive(Default)]
pub struct SimLinks {
    /// The worker's bus (service calls go to the services node).
    pub bus: Option<Bus>,
    /// The cell manager's lease authority.
    pub authority: Option<Arc<dyn vn_services::fence_host::AuthorityClient>>,
}

impl core::fmt::Debug for SimLinks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SimLinks")
            .field("bus", &self.bus.is_some())
            .field("authority", &self.authority.is_some())
            .finish()
    }
}

/// The sim executor of one worker.
pub struct SimScripts {
    exec: Executor,
    sim: Rc<Sim>,
    hub: Arc<ResourceHub>,
    name: String,
    generation: u64,
    /// Sim-side bundle digests loaded now.
    loaded: BTreeMap<ResourceId, [u8; 32]>,
    joined: HashMap<SessionId, PlayerId>,
    log_cursor: super::LogCursor,
    /// Cells seen RECOVERING (their entities are restored copies once the Cell turns ACTIVE).
    recovering: std::collections::HashSet<CellId>,
    /// Recovered copies whose P4 re-check is running.
    rechecks: Vec<Recheck>,
    /// Recovered copies to re-check again (after `Unavailable`), with when.
    retry: Vec<(EntityId, CellId, Instant)>,
}

impl core::fmt::Debug for SimScripts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SimScripts")
            .field("name", &self.name)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl SimScripts {
    /// The executor of worker `name` over `w`, with the world's current resources loaded (a resource that fails to
    /// load is logged and skipped; the others run).
    pub fn new(
        name: &str,
        node: NodeId,
        world: Arc<World>,
        clock: vn_cell_worker::driver::TickClock,
        w: Rc<RefCell<CellWorker>>,
        hub: Arc<ResourceHub>,
        links: SimLinks,
    ) -> Self {
        let SimLinks { bus, authority } = links;
        let sim = Rc::new(Sim {
            w,
            world,
            now: StdCell::new(clock.now()),
            players: RefCell::new(HashMap::new()),
            outbox: RefCell::new(Vec::new()),
            components: RefCell::new(ComponentIds::default()),
            spawned: RefCell::new(HashMap::new()),
            state: hub.state(),
            counters: hub.counters(),
            unverified: RefCell::new(std::collections::HashSet::new()),
        });
        let hosts_rc = Rc::new(SimHosts(sim.clone()));
        // P4: `vn:leases` over the cell manager's lease authority, with this worker as the TD5 actor binding.
        let leases: Option<Rc<dyn vn_api::leases::leases::Host<CallerContext>>> =
            authority.as_ref().map(|a| {
                let h: Rc<dyn vn_api::leases::leases::Host<CallerContext>> =
                    Rc::new(vn_services::fence_host::LeasesHost::new(
                        a.clone(),
                        Rc::new(SimBinding(sim.clone())),
                        vn_services::fence_host::system_wall(),
                    ));
                h
            });
        // §5.2: resource service calls over the bus to the services node; plugin calls (P8) to the plugin host.
        let calls = bus.map(|b| {
            Rc::new(super::calls::ServiceCalls::new(
                b,
                vn_bus::msg::ScriptSide::Sim,
            ))
        });
        let services: Option<Rc<dyn vn_api::services::services::Host<CallerContext>>> =
            calls.clone().map(|c| {
                let h: Rc<dyn vn_api::services::services::Host<CallerContext>> = c;
                h
            });
        let plugins: Option<Rc<dyn vn_api::services::plugins::Host<CallerContext>>> =
            calls.map(|c| {
                let h: Rc<dyn vn_api::services::plugins::Host<CallerContext>> = c;
                h
            });
        let kv_kv: Option<Rc<dyn vn_api::kv::kv::Host<CallerContext>>> = hub.kv().map(|k| {
            let h: Rc<dyn vn_api::kv::kv::Host<CallerContext>> =
                Rc::new(super::kv_http::LiveKvHost::new(k));
            h
        });
        let http_http: Option<Rc<dyn vn_api::http::http::Host<CallerContext>>> =
            hub.egress().map(|e| {
                let h: Rc<dyn vn_api::http::http::Host<CallerContext>> =
                    Rc::new(super::kv_http::LiveHttpHost::new(e));
                h
            });
        let api = ApiHosts {
            players_players: Some(hosts_rc.clone()),
            entities_entities: Some(hosts_rc.clone()),
            entities_components: Some(hosts_rc.clone()),
            net_server: Some(hosts_rc.clone()),
            state_state: Some(hosts_rc),
            leases_leases: leases,
            kv_kv,
            http_http,
            services_services: services,
            services_plugins: plugins,
            ..ApiHosts::default()
        };
        let cfg = ExecutorConfig {
            side: Side::Sim,
            node,
            profile: hub.profile(),
            host_api: vn_runtime_core::HOST_API,
            operator: PublisherId(format!("world:{:016x}", hub.world().get())),
            call_id_seed: rand::random(),
            fuel: None,
            natives: Vec::new(),
        };
        let exec = Executor::new(
            cfg,
            Box::new(LuauFactory::new()),
            Hosts {
                api,
                natives: None,
                registrations: None,
            },
            Rc::new(TickClockAdapter {
                clock,
                origin: Instant::now(),
            }),
            Rc::new(NoEntities),
        );
        {
            let name = name.to_owned();
            let counters = hub.counters();
            exec.set_escalation_hook(move |e| {
                counters.escalations.fetch_add(1, Ordering::Relaxed);
                tracing::error!(worker = %name, resource = %e.resource, cpu_ms = e.cpu.as_millis(), deadline_ms = e.deadline.as_millis(), "script entry overran its deadline beyond enforcement: VM restarted (contracts §5.10)");
            });
        }
        let mut me = Self {
            exec,
            sim,
            hub,
            name: name.to_owned(),
            generation: 0,
            loaded: BTreeMap::new(),
            joined: HashMap::new(),
            log_cursor: super::LogCursor::default(),
            recovering: std::collections::HashSet::new(),
            rechecks: Vec::new(),
            retry: Vec::new(),
        };
        if let Some(a) = authority {
            // P4: recovered copies are re-checked against the authority before any script sees them.
            me.exec
                .set_lease_recheck(Rc::new(vn_services::fence_host::AuthorityRecheck(a)));
        }
        me.sync(None);
        me
    }

    /// P4 "a stale entity copy never acts": every entity of a Cell that turns ACTIVE after RECOVERING (a crash
    /// recovery or a restart restored it from a checkpoint) goes through `Executor::arrive_recovered` before scripts
    /// may act through it: `Delivered` → it may act (scripts got `entity.arrived{recovered}`); `Stale` → despawned;
    /// `Unavailable` (the authority cannot see every lease yet) → stays unverified and is asked again.
    fn recheck_recovered(&mut self, now: Tick) {
        let mut arrived: Vec<(EntityId, CellId)> = Vec::new();
        {
            let Ok(w) = self.sim.w.try_borrow() else {
                return;
            };
            for c in w.cells() {
                match c.phase() {
                    CellPhase::Recovering => {
                        self.recovering.insert(c.id());
                    }
                    CellPhase::Active if self.recovering.remove(&c.id()) => {
                        arrived.extend(c.entities().keys().map(|e| (*e, c.id())));
                    }
                    _ => {}
                }
            }
        }
        let due = Instant::now();
        let (again, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.retry)
            .into_iter()
            .partition(|(_, _, at)| *at <= due);
        self.retry = later;
        arrived.extend(again.into_iter().map(|(e, c, _)| (e, c)));
        for (e, cell) in arrived {
            self.sim.unverified.borrow_mut().insert(e);
            let verdict = self.exec.arrive_recovered(e, vn_types::SpaceRef::BASE);
            self.rechecks.push(Recheck {
                entity: e,
                cell,
                verdict,
            });
        }
        if self.rechecks.is_empty() {
            return;
        }
        use vn_runtime_core::executor::RecoveredArrival;
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut keep = Vec::with_capacity(self.rechecks.len());
        for mut r in std::mem::take(&mut self.rechecks) {
            match r.verdict.as_mut().poll(&mut cx) {
                std::task::Poll::Pending => keep.push(r),
                std::task::Poll::Ready(RecoveredArrival::Delivered) => {
                    self.sim.unverified.borrow_mut().remove(&r.entity);
                    tracing::debug!(worker = %self.name, entity = %r.entity, "recovered copy re-checked: it may act (P4)");
                }
                std::task::Poll::Ready(RecoveredArrival::Stale) => {
                    self.sim.unverified.borrow_mut().remove(&r.entity);
                    let gone = self
                        .sim
                        .w
                        .try_borrow_mut()
                        .is_ok_and(|mut w| w.despawn(r.cell, r.entity, now));
                    tracing::warn!(worker = %self.name, entity = %r.entity, despawned = gone, "recovered copy is stale (a live fenced lease names another Space): despawned (P4)");
                }
                std::task::Poll::Ready(RecoveredArrival::Unavailable) => {
                    tracing::info!(worker = %self.name, entity = %r.entity, "recovered copy not re-checked yet (the lease authority cannot see every lease): it stays unverified (P4)");
                    self.retry
                        .push((r.entity, r.cell, Instant::now() + RECHECK_RETRY));
                }
                std::task::Poll::Ready(RecoveredArrival::Gone) => {
                    self.sim.unverified.borrow_mut().remove(&r.entity);
                }
            }
        }
        self.rechecks = keep;
    }

    /// Loads, reloads or unloads to the hub's current generation if it moved (dev hot reload, contracts §5.6).
    fn sync(&mut self, only: Option<&ResourceId>) {
        let (generation, res) = self.hub.current();
        if generation == self.generation && !self.loaded.is_empty() {
            return;
        }
        let started = Instant::now();
        let mut errors = Vec::new();
        // Stop what is gone (dependents first: reverse start order).
        let gone: Vec<ResourceId> = self
            .loaded
            .keys()
            .filter(|id| res.get(id).and_then(|r| r.bundle(Side::Sim)).is_none())
            .cloned()
            .collect();
        for id in gone.iter().rev() {
            if let Err(e) = self.exec.unload(id) {
                errors.push(format!("{id}: {e}"));
            }
            self.loaded.remove(id);
        }
        let requests = match res.requests(Side::Sim) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(worker = %self.name, error = %e, "resources: sim requests");
                Vec::new()
            }
        };
        for req in requests {
            let id = req.manifest.name.clone();
            if only.is_some_and(|o| *o != id) && self.loaded.contains_key(&id) {
                continue;
            }
            let Some(digest) = res.get(&id).map(|r| r.digest) else {
                continue;
            };
            match self.loaded.get(&id) {
                Some(d) if *d == digest => {}
                Some(_) => match self.exec.reload(&id, req.manifest, req.bundle, req.events) {
                    Ok(_) => {
                        self.loaded.insert(id, digest);
                    }
                    Err(e) => errors.push(format!("{id}: {e}")),
                },
                None => match self.exec.load(req) {
                    Ok(()) => {
                        self.loaded.insert(id, digest);
                    }
                    Err(e) => errors.push(format!("{id}: {e}")),
                },
            }
        }
        self.generation = generation;
        for e in &errors {
            tracing::error!(worker = %self.name, error = %e, "resource not (re)loaded; the running version stays");
        }
        self.hub.ack(&self.name, generation, errors);
        tracing::info!(worker = %self.name, generation, resources = self.loaded.len(), took_us = started.elapsed().as_micros(), "sim executor at resources generation");
        self.forward_logs();
    }

    /// A session record from `auth` (before the worker acts on it): keeps the player directory.
    pub fn on_session_active(&mut self, session: SessionId, player: PlayerId, gateway: NodeId) {
        let mut p = self.sim.players.borrow_mut();
        if p.len() < 1 << 20 || p.contains_key(&player) {
            p.insert(player, (session, gateway));
        }
    }

    /// `player.joined` for a session (once per session per executor).
    pub fn joined(&mut self, session: SessionId, player: PlayerId) {
        if self.joined.insert(session, player).is_some() {
            return;
        }
        use vn_api::players::players_dispatch::{Dispatch as _, PlayerJoined};
        let ped = self.sim.ped_of(player);
        self.exec
            .deliver()
            .context(EntryContext {
                player: Some(player),
                session: Some(session),
                entity: ped,
                ..EntryContext::default()
            })
            .on_joined(PlayerJoined {
                player: api::PlayerId(player.get()),
                session: api::SessionId(session.get()),
            });
        self.sim.counters.joined.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(worker = %self.name, %session, %player, ped = ?ped, "player.joined delivered");
    }

    /// `player.left` (before the session's avatars go), then the session leaves the directory.
    pub fn left(&mut self, session: SessionId, player: PlayerId, quarantined: bool) {
        use vn_api::players::players_dispatch::{Dispatch as _, LeftReason, PlayerLeft};
        if self.joined.remove(&session).is_some() {
            let ped = self.sim.ped_of(player);
            self.exec
                .deliver()
                .context(EntryContext {
                    player: Some(player),
                    session: Some(session),
                    entity: ped,
                    ..EntryContext::default()
                })
                .on_left(PlayerLeft {
                    player: api::PlayerId(player.get()),
                    session: api::SessionId(session.get()),
                    reason: if quarantined {
                        LeftReason::Quarantined
                    } else {
                        LeftReason::Quit
                    },
                });
        }
        let mut p = self.sim.players.borrow_mut();
        if p.get(&player).is_some_and(|(s, _)| *s == session) {
            p.remove(&player);
        }
    }

    /// One tick: resources generation, client events, timers and async completions; then the outbound events go to
    /// the gateways. Call with no borrow of the worker held.
    pub fn tick(&mut self, now: Tick, events: Vec<ClientScriptEvent>, bus: &Bus) {
        self.sim.now.set(now);
        if self.hub.generation() != self.generation {
            self.sync(None);
        }
        self.exec.begin_scope();
        self.exec.begin_tick();
        self.recheck_recovered(now);
        for ev in events {
            self.client_event(ev);
        }
        self.exec.pump();
        let restarts = self.exec.end_scope(false);
        for r in restarts {
            tracing::warn!(worker = %self.name, restart = ?r, "script VM restarted (A6)");
        }
        self.flush(bus, now);
        self.forward_logs();
    }

    fn client_event(&mut self, ev: ClientScriptEvent) {
        let counters = &self.sim.counters;
        let Ok(payload) = vn_runtime_core::wire::decode_value(&ev.payload) else {
            counters.events_refused.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let ped = self.sim.ped_of(ev.player);
        // P6: the bound gateway's receipt travels as the bus `Receipt`; its attested record is exactly the routed
        // payload bytes (the gateway minted over them), so the envelope scripts carry is rebuilt here. A receipt that
        // does not fit the envelope is dropped (the handler sees none; a receipt= callee refuses the call).
        let receipt = ev.receipt.and_then(|r| {
            vn_receipt::ReceiptEnvelope {
                receipt: r,
                record: ev.payload.clone(),
            }
            .encode()
            .ok()
            .and_then(vn_runtime_core::host::Receipt::new)
        });
        let ctx = EntryContext {
            player: Some(ev.player),
            session: Some(ev.session),
            entity: ped,
            receipt,
            ..EntryContext::default()
        };
        match self
            .exec
            .deliver_client_event(ev.player, &ev.resource, &ev.event, payload, ctx)
        {
            Ok(()) => {
                counters.events_in.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                counters.events_refused.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(worker = %self.name, resource = %ev.resource, event = %ev.event, error = %e, "client event refused by the sim executor");
            }
        }
    }

    fn flush(&mut self, bus: &Bus, now: Tick) {
        let out = std::mem::take(&mut *self.sim.outbox.borrow_mut());
        if out.is_empty() {
            return;
        }
        // One ClientDelivery per (gateway, resource, sealed event) with every target session.
        let mut grouped: BTreeMap<(NodeId, ResourceId, Vec<u8>), Vec<SessionId>> = BTreeMap::new();
        for o in out {
            grouped
                .entry((o.gateway, o.resource, o.sealed))
                .or_default()
                .push(o.session);
        }
        for ((gateway, resource, sealed), sessions) in grouped {
            let Some(link) = bus.link_to(gateway) else {
                self.sim
                    .counters
                    .events_dropped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let Ok(payload) = vn_types::BoundedBytes::new(sealed) else {
                self.sim
                    .counters
                    .events_dropped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };
            for chunk in sessions.chunks(DELIVERY_SESSIONS) {
                let msg = vn_bus::msg::ClientDelivery {
                    sessions: BoundedVec::new(chunk.to_vec()).unwrap_or_default(),
                    channel: vn_bus::msg::ClientChannel::Events,
                    resource: Some(resource.clone()),
                    payload: payload.clone(),
                };
                match link.try_send(&msg, vn_bus::SendMeta::at(now)) {
                    Ok(()) => {
                        self.sim
                            .counters
                            .events_out
                            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    }
                    Err(e) => {
                        self.sim
                            .counters
                            .events_dropped
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(worker = %self.name, %gateway, error = %e, "ClientDelivery not sent");
                    }
                }
            }
        }
    }

    fn forward_logs(&mut self) {
        let fresh = self.log_cursor.fresh(self.exec.logs());
        for (r, level, msg) in &fresh {
            match level {
                LogLevel::Info => {
                    tracing::info!(target: "vn_server::script", worker = %self.name, resource = %r, "{msg}")
                }
                LogLevel::Warn => {
                    tracing::warn!(target: "vn_server::script", worker = %self.name, resource = %r, "{msg}")
                }
                LogLevel::Error => {
                    tracing::error!(target: "vn_server::script", worker = %self.name, resource = %r, "{msg}")
                }
            }
        }
    }

    /// Resources loaded on this executor.
    pub fn loaded(&self) -> Vec<ResourceId> {
        self.loaded.keys().cloned().collect()
    }

    /// The executor (tests and the resource monitor).
    pub fn executor(&self) -> &Executor {
        &self.exec
    }

    /// The value a resource stored in a world-scope record (tests).
    pub fn world_state(&self, resource: &ResourceId, schema: &str, key: &str) -> Option<Value> {
        self.sim
            .state
            .get(&(resource.clone(), schema.to_owned(), key.to_owned()))
            .map(|(_, v)| val_to_value(&v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_words_round_trip_and_bound() {
        for n in [0usize, 1, 3, 4, 5, MAX_COMPONENT_BYTES] {
            let b: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let w = pack(&b).unwrap();
            assert_eq!(unpack(w.as_slice()).unwrap(), b, "{n}");
        }
        assert!(pack(&vec![0; MAX_COMPONENT_BYTES + 1]).is_none());
        // Hostile words: wrong length word, extra words, absurd lengths.
        assert!(unpack(&[]).is_none());
        assert!(unpack(&[5, 0]).is_none());
        assert!(unpack(&[4, 0, 0]).is_none());
        assert!(unpack(&[u32::MAX]).is_none());
    }

    #[test]
    fn component_ids_are_stable_framework_free_and_collisions_are_refused() {
        let mut a = ComponentIds::default();
        let mut b = ComponentIds::default();
        let x = a.id("example:freeroam-luau/types.rider").unwrap();
        assert_eq!(
            b.id("example:freeroam-luau/types.rider"),
            Some(x),
            "same id on every worker"
        );
        assert!((0x1000..0xFF00).contains(&x));
        assert_eq!(a.id("example:freeroam-luau/types.rider"), Some(x));
        // Force a collision: an id another schema already holds is refused, never merged.
        let mut c = ComponentIds::default();
        let id = c.id("acme:b/t.c").unwrap();
        c.by_id.insert(id, "other".into());
        c.by_schema.remove("acme:b/t.c");
        assert_eq!(c.id("acme:b/t.c"), None);
    }

    #[test]
    fn archetypes_keep_the_kind() {
        assert!(matches!(
            kind_of_archetype(archetype_of(&EntityKind::Vehicle, Some("example.compact"))),
            EntityKind::Vehicle
        ));
        assert!(
            matches!(kind_of_archetype((1 << 24) | 1), EntityKind::Ped),
            "the avatar archetype is a ped"
        );
        assert_ne!(
            archetype_of(&EntityKind::Vehicle, Some("a")),
            archetype_of(&EntityKind::Vehicle, Some("b"))
        );
    }
}
