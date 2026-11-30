// SPDX-License-Identifier: MIT OR Apache-2.0
//! Lifecycle hooks (contracts §5.5) and the event bus (P1, P2; ADR-0004 §d.1).
//!
//! - **Hooks** have exactly the contracts §5.5 names, the same strings in TS and Luau (SR3).
//! - **Local events** (`events.on/emit(S, v)`) are typed resource events, synchronous within one executor. The
//!   declaring resource owns the schema; a resource may listen or emit only if it is the owner or declares a dependency
//!   on it (`[INVENTED]`: the typed module `@gen/<owner>` is how scripts name the schema).
//! - **Client → server** events (`net.on(S, (player, msg, ctx))`) are validated for shape, size, rate and ranges, not
//!   authorized (SR6); they reach only the declaring resource's handlers on the side the direction names.
//! - **Server → client** events (`net.emitTo/emitArea/emitSpace/emitNear`) are validated and rate-limited per resource;
//!   there is no all-players broadcast, and `emitSpace` on the base Space is refused (contracts §2.4).
//! - Rejections are dropped and counted (contracts §5.8).

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use vn_types::{EntityId, PlayerId, ResourceId, SpaceKind, SpaceRef};

use crate::error::{ErrorKind, VnError};
use crate::idem::TokenBucket;
use crate::schema::{Direction, EventSchema};
use crate::side::Side;
use crate::value::Value;

/// A lifecycle hook (contracts §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HookName {
    /// `entity.spawned`
    EntitySpawned,
    /// `entity.despawned`
    EntityDespawned,
    /// `entity.leaving` (synchronous ≤2 ms)
    EntityLeaving,
    /// `entity.arrived`
    EntityArrived,
    /// `entity.spaceChanging` (advisory ≤2 ms, no veto)
    EntitySpaceChanging,
    /// `entity.spaceChanged`
    EntitySpaceChanged,
    /// `space.closing`
    SpaceClosing,
    /// `player.joined`
    PlayerJoined,
    /// `player.left`
    PlayerLeft,
    /// `area.enter`
    AreaEnter,
    /// `area.leave`
    AreaLeave,
    /// `resource.start`
    ResourceStart,
    /// `resource.stop`
    ResourceStop,
    /// `resource.beforeReload` (returns ≤64 KB)
    ResourceBeforeReload,
    /// `connection.request` (one handler per world)
    ConnectionRequest,
    /// `connection.waitlist` (one handler per world)
    ConnectionWaitlist,
}

/// Rate and burst of a server → client event whose schema declares none (`@vn net-event dir=sim->client` has no
/// `rate=`), per (resource, event) on one executor `[INVENTED]`. The wave-2 default of 1/s, burst 1, refused the second
/// line of any gamemode's chat relay within a second.
pub const DEFAULT_SERVER_EMIT_RATE: (u32, u32) = (200, 400);

const HOOKS: [(HookName, &str); 16] = [
    (HookName::EntitySpawned, "entity.spawned"),
    (HookName::EntityDespawned, "entity.despawned"),
    (HookName::EntityLeaving, "entity.leaving"),
    (HookName::EntityArrived, "entity.arrived"),
    (HookName::EntitySpaceChanging, "entity.spaceChanging"),
    (HookName::EntitySpaceChanged, "entity.spaceChanged"),
    (HookName::SpaceClosing, "space.closing"),
    (HookName::PlayerJoined, "player.joined"),
    (HookName::PlayerLeft, "player.left"),
    (HookName::AreaEnter, "area.enter"),
    (HookName::AreaLeave, "area.leave"),
    (HookName::ResourceStart, "resource.start"),
    (HookName::ResourceStop, "resource.stop"),
    (HookName::ResourceBeforeReload, "resource.beforeReload"),
    (HookName::ConnectionRequest, "connection.request"),
    (HookName::ConnectionWaitlist, "connection.waitlist"),
];

impl HookName {
    /// Parses the script-visible name.
    pub fn parse(s: &str) -> Option<Self> {
        HOOKS.iter().find(|(_, n)| *n == s).map(|(h, _)| *h)
    }
    /// The script-visible name.
    pub fn as_str(self) -> &'static str {
        HOOKS
            .iter()
            .find(|(h, _)| *h == self)
            .map(|(_, n)| *n)
            .unwrap_or("?")
    }
    /// Whether the hook fires on `side` (contracts §5.5 "Where").
    pub fn fires_on(self, side: Side) -> bool {
        use HookName::*;
        match self {
            EntitySpawned | EntityDespawned | EntityLeaving | EntityArrived
            | EntitySpaceChanging | EntitySpaceChanged | AreaEnter | AreaLeave => side == Side::Sim,
            SpaceClosing | PlayerJoined | PlayerLeft => matches!(side, Side::Sim | Side::Service),
            ResourceStart | ResourceStop | ResourceBeforeReload => side != Side::Shared,
            ConnectionRequest | ConnectionWaitlist => side == Side::Service,
        }
    }
    /// A tighter deadline than the entry budget, where contracts §5.5 sets one (2 ms).
    pub fn deadline(self) -> Option<Duration> {
        match self {
            HookName::EntityLeaving | HookName::EntitySpaceChanging => {
                Some(Duration::from_millis(2))
            }
            _ => None,
        }
    }
}

/// `entity.arrived` reasons (contracts §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrivedReason {
    /// A handoff (incl. internal and base-to-base).
    Handoff,
    /// A Space change.
    Space,
    /// A Cell crash or an A6 VM restart.
    Recovered,
    /// A hot reload.
    Reload,
}

impl ArrivedReason {
    /// The script-visible name.
    pub const fn as_str(self) -> &'static str {
        match self {
            ArrivedReason::Handoff => "handoff",
            ArrivedReason::Space => "space",
            ArrivedReason::Recovered => "recovered",
            ArrivedReason::Reload => "reload",
        }
    }
}

/// The `entity.arrived` payload.
pub fn arrived_payload(entity: EntityId, reason: ArrivedReason) -> Value {
    #[allow(clippy::cast_precision_loss)]
    let id = entity.get() as f64;
    Value::record([
        ("entity", Value::Number(id)),
        ("reason", Value::str(reason.as_str())),
    ])
}

/// Where a server → client event goes. There is deliberately no "all players" target.
#[derive(Debug, Clone, PartialEq)]
pub enum NetTarget {
    /// One player.
    Player(PlayerId),
    /// Players in one area of an area set inside a Space (`emit-area(space, "county", "north")`).
    Area {
        /// The Space.
        space: SpaceRef,
        /// The area set.
        set: String,
        /// The area of the set.
        area: String,
    },
    /// Every player of one non-base Space.
    Space(SpaceRef),
    /// Players mutually visible with `entity` within `radius` metres (V6).
    Near {
        /// The centre entity.
        entity: EntityId,
        /// Radius.
        radius: f64,
    },
}

/// Where an accepted client event goes.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientRoute {
    /// The declaring resource.
    pub resource: ResourceId,
    /// The side whose handlers receive it.
    pub side: Side,
    /// The event name.
    pub event: String,
    /// `@vn attest` audience, if a receipt must be issued by the gateway.
    pub attest: Option<String>,
}

/// Counters of the event bus.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BusCounters {
    /// Client events accepted.
    pub client_accepted: u64,
    /// Client events rejected by validation.
    pub client_invalid: u64,
    /// Client events rejected by rate limits.
    pub client_rate_limited: u64,
    /// Client events for unknown schemas.
    pub client_unknown: u64,
    /// Server → client emits refused.
    pub emit_refused: u64,
    /// Local emits refused.
    pub local_refused: u64,
}

/// The executor's event bus: schemas, listeners and rate limits.
#[derive(Debug, Default)]
pub struct EventBus {
    schemas: BTreeMap<(ResourceId, String), EventSchema>,
    client_rates: BTreeMap<(PlayerId, ResourceId, String), TokenBucket>,
    resource_rates: BTreeMap<(ResourceId, ResourceId, String), TokenBucket>,
    local_listeners: BTreeMap<(ResourceId, String), BTreeSet<ResourceId>>,
    counters: BusCounters,
}

fn may_use(user: &ResourceId, user_deps: &BTreeSet<ResourceId>, owner: &ResourceId) -> bool {
    user == owner || user_deps.contains(owner)
}

impl EventBus {
    /// An empty bus.
    pub fn new() -> Self {
        Self::default()
    }
    /// Declares an event of `owner` (from its schema). Redeclaring replaces (reload).
    pub fn declare(&mut self, owner: &ResourceId, schema: EventSchema) {
        self.schemas
            .insert((owner.clone(), schema.name.clone()), schema);
    }
    /// Removes every schema, listener and rate bucket of a resource (unload).
    pub fn forget_resource(&mut self, id: &ResourceId) {
        self.schemas.retain(|(o, _), _| o != id);
        self.local_listeners.retain(|(o, _), _| o != id);
        for l in self.local_listeners.values_mut() {
            l.remove(id);
        }
        self.client_rates.retain(|(_, o, _), _| o != id);
        self.resource_rates
            .retain(|(s, o, _), _| s != id && o != id);
    }
    /// Removes listeners registered by a VM generation that is gone (reload, taint).
    pub fn forget_listener(&mut self, listener: &ResourceId) {
        for l in self.local_listeners.values_mut() {
            l.remove(listener);
        }
    }
    /// A declared schema.
    pub fn schema(&self, owner: &ResourceId, name: &str) -> Option<&EventSchema> {
        self.schemas.get(&(owner.clone(), name.to_owned()))
    }
    /// Counters.
    pub fn counters(&self) -> BusCounters {
        self.counters
    }

    /// Registers a local-event listener.
    pub fn listen_local(
        &mut self,
        listener: &ResourceId,
        listener_deps: &BTreeSet<ResourceId>,
        owner: &ResourceId,
        name: &str,
    ) -> Result<(), VnError> {
        let schema = self
            .schema(owner, name)
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, format!("no event {owner}:{name}")))?;
        if schema.dir != Direction::Local {
            return Err(VnError::denied(format!(
                "{owner}:{name} is not a local event"
            )));
        }
        if !may_use(listener, listener_deps, owner) {
            return Err(VnError::denied(format!(
                "{listener} does not depend on {owner}"
            )));
        }
        self.local_listeners
            .entry((owner.clone(), name.to_owned()))
            .or_default()
            .insert(listener.clone());
        Ok(())
    }

    /// Emits a local event: validates, rate-limits per emitter, and returns the listening resources in name order.
    pub fn emit_local(
        &mut self,
        emitter: &ResourceId,
        emitter_deps: &BTreeSet<ResourceId>,
        owner: &ResourceId,
        name: &str,
        payload: &Value,
        now: Duration,
    ) -> Result<Vec<ResourceId>, VnError> {
        let result = self.emit_local_inner(emitter, emitter_deps, owner, name, payload, now);
        if result.is_err() {
            self.counters.local_refused = self.counters.local_refused.saturating_add(1);
        }
        result
    }

    fn emit_local_inner(
        &mut self,
        emitter: &ResourceId,
        emitter_deps: &BTreeSet<ResourceId>,
        owner: &ResourceId,
        name: &str,
        payload: &Value,
        now: Duration,
    ) -> Result<Vec<ResourceId>, VnError> {
        let schema = self
            .schema(owner, name)
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, format!("no event {owner}:{name}")))?;
        if schema.dir != Direction::Local {
            return Err(VnError::denied(format!(
                "{owner}:{name} is not a local event"
            )));
        }
        if !may_use(emitter, emitter_deps, owner) {
            return Err(VnError::denied(format!(
                "{emitter} does not depend on {owner}"
            )));
        }
        schema
            .validate(payload)
            .map_err(|e| VnError::validation(e.to_string()))?;
        let (rate, burst) = (schema.rate_per_s, schema.burst);
        if rate > 0 {
            let bucket = self
                .resource_rates
                .entry((emitter.clone(), owner.clone(), name.to_owned()))
                .or_insert_with(|| TokenBucket::new(rate, burst, now));
            if !bucket.try_take(1, now) {
                return Err(VnError::new(
                    ErrorKind::RateLimited,
                    format!("{owner}:{name}"),
                ));
            }
        }
        Ok(self
            .local_listeners
            .get(&(owner.clone(), name.to_owned()))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default())
    }

    /// Accepts or rejects a client → server event (SR6: validated, not authorized).
    pub fn ingest_client(
        &mut self,
        player: PlayerId,
        owner: &ResourceId,
        name: &str,
        payload: &Value,
        now: Duration,
    ) -> Result<ClientRoute, VnError> {
        let Some(schema) = self.schemas.get(&(owner.clone(), name.to_owned())) else {
            self.counters.client_unknown = self.counters.client_unknown.saturating_add(1);
            return Err(VnError::new(ErrorKind::NotFound, "unknown event"));
        };
        let side = match schema.dir {
            Direction::ClientToSim => Side::Sim,
            Direction::ClientToService => Side::Service,
            _ => {
                self.counters.client_unknown = self.counters.client_unknown.saturating_add(1);
                return Err(VnError::denied("not a client->* event"));
            }
        };
        if let Err(e) = schema.validate(payload) {
            self.counters.client_invalid = self.counters.client_invalid.saturating_add(1);
            return Err(VnError::validation(e.to_string()));
        }
        let (rate, burst, attest) = (schema.rate_per_s, schema.burst, schema.attest.clone());
        let bucket = self
            .client_rates
            .entry((player, owner.clone(), name.to_owned()))
            .or_insert_with(|| TokenBucket::new(rate, burst, now));
        if !bucket.try_take(1, now) {
            self.counters.client_rate_limited = self.counters.client_rate_limited.saturating_add(1);
            return Err(VnError::new(ErrorKind::RateLimited, "rate limited"));
        }
        self.counters.client_accepted = self.counters.client_accepted.saturating_add(1);
        Ok(ClientRoute {
            resource: owner.clone(),
            side,
            event: name.to_owned(),
            attest,
        })
    }

    /// Checks a server → client emit of `sender` (which must own the schema) from `side`.
    pub fn check_emit(
        &mut self,
        sender: &ResourceId,
        side: Side,
        name: &str,
        target: &NetTarget,
        payload: &Value,
        now: Duration,
    ) -> Result<(), VnError> {
        let r = self.check_emit_inner(sender, side, name, target, payload, now);
        if r.is_err() {
            self.counters.emit_refused = self.counters.emit_refused.saturating_add(1);
        }
        r
    }

    fn check_emit_inner(
        &mut self,
        sender: &ResourceId,
        side: Side,
        name: &str,
        target: &NetTarget,
        payload: &Value,
        now: Duration,
    ) -> Result<(), VnError> {
        let schema = self
            .schemas
            .get(&(sender.clone(), name.to_owned()))
            .ok_or_else(|| {
                VnError::new(ErrorKind::NotFound, format!("no event {sender}:{name}"))
            })?;
        let ok_dir = matches!(
            (schema.dir, side),
            (Direction::SimToClient, Side::Sim) | (Direction::ServiceToClient, Side::Service)
        );
        if !ok_dir {
            return Err(VnError::denied(format!(
                "{name} cannot be sent from {side}"
            )));
        }
        match target {
            NetTarget::Space(s) if s.kind() == SpaceKind::Base => {
                return Err(VnError::denied(
                    "emitSpace on the base Space is refused; use emitArea or emitNear",
                ));
            }
            NetTarget::Near { radius, .. }
                if !radius.is_finite() || *radius <= 0.0 || *radius > 1000.0 =>
            {
                return Err(VnError::validation("radius must be in (0, 1000] m"));
            }
            NetTarget::Area { set, area, .. }
                if set.is_empty() || set.len() > 128 || area.is_empty() || area.len() > 64 =>
            {
                return Err(VnError::validation("bad area set or area"));
            }
            _ => {}
        }
        schema
            .validate(payload)
            .map_err(|e| VnError::validation(e.to_string()))?;
        let (rate, burst) = if schema.rate_per_s == 0 {
            DEFAULT_SERVER_EMIT_RATE
        } else {
            (schema.rate_per_s, schema.burst.max(1))
        };
        let bucket = self
            .resource_rates
            .entry((sender.clone(), sender.clone(), name.to_owned()))
            .or_insert_with(|| TokenBucket::new(rate, burst, now));
        if !bucket.try_take(1, now) {
            return Err(VnError::new(ErrorKind::RateLimited, name.to_owned()));
        }
        Ok(())
    }

    /// The resource that declares schema `name` for `user`: `user` itself, else the first of its dependencies that
    /// declares it (schema ids are package-qualified, so a dependency's schemas are reachable by id).
    pub fn owner_of(
        &self,
        user: &ResourceId,
        user_deps: &BTreeSet<ResourceId>,
        name: &str,
    ) -> Option<ResourceId> {
        if self.schemas.contains_key(&(user.clone(), name.to_owned())) {
            return Some(user.clone());
        }
        user_deps
            .iter()
            .find(|d| self.schemas.contains_key(&((*d).clone(), name.to_owned())))
            .cloned()
    }

    /// Checks a client → server emit of `sender` (client executors): its own declared `client->*` schema, the payload
    /// and the schema's rate and burst, so excess is dropped locally (ADR-0006 `net-event`).
    pub fn check_client_emit(
        &mut self,
        sender: &ResourceId,
        name: &str,
        payload: &Value,
        now: Duration,
    ) -> Result<(), VnError> {
        let r = (|| {
            let schema = self
                .schemas
                .get(&(sender.clone(), name.to_owned()))
                .ok_or_else(|| {
                    VnError::new(ErrorKind::NotFound, format!("no event {sender}:{name}"))
                })?;
            if !schema.dir.from_client() {
                return Err(VnError::denied(format!("{name} is not a client->* event")));
            }
            schema
                .validate(payload)
                .map_err(|e| VnError::validation(e.to_string()))?;
            let (rate, burst) = (schema.rate_per_s.max(1), schema.burst.max(1));
            let bucket = self
                .resource_rates
                .entry((sender.clone(), sender.clone(), name.to_owned()))
                .or_insert_with(|| TokenBucket::new(rate, burst, now));
            if !bucket.try_take(1, now) {
                return Err(VnError::new(ErrorKind::RateLimited, name.to_owned()));
            }
            Ok(())
        })();
        if r.is_err() {
            self.counters.emit_refused = self.counters.emit_refused.saturating_add(1);
        }
        r
    }

    /// Checks a server → client event arriving at a client executor: a `sim->client`/`service->client` schema the
    /// resource declares, and a payload that validates against it.
    pub fn check_server_event(
        &mut self,
        owner: &ResourceId,
        name: &str,
        payload: &Value,
    ) -> Result<(), VnError> {
        let r = (|| {
            let schema = self
                .schemas
                .get(&(owner.clone(), name.to_owned()))
                .ok_or_else(|| VnError::new(ErrorKind::NotFound, "unknown event"))?;
            if !matches!(
                schema.dir,
                Direction::SimToClient | Direction::ServiceToClient
            ) {
                return Err(VnError::denied(format!("{name} is not a *->client event")));
            }
            schema
                .validate(payload)
                .map_err(|e| VnError::validation(e.to_string()))
        })();
        match &r {
            Ok(()) => {
                self.counters.client_accepted = self.counters.client_accepted.saturating_add(1);
            }
            Err(_) => {
                self.counters.client_invalid = self.counters.client_invalid.saturating_add(1);
            }
        }
        r
    }

    /// Drops a player's rate state (`player.left`).
    pub fn player_left(&mut self, player: PlayerId) {
        self.client_rates.retain(|(p, _, _), _| *p != player);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Field, FieldType, RecordSchema};
    use vn_types::SpaceId;

    fn rid(s: &str) -> ResourceId {
        ResourceId::new(s).unwrap()
    }
    fn ping() -> RecordSchema {
        RecordSchema::new(
            "Ping",
            vec![Field::new("n", FieldType::Int { min: 0, max: 9 })],
        )
    }
    fn p(n: f64) -> Value {
        Value::record([("n", Value::Number(n))])
    }

    #[test]
    fn hook_names_are_exactly_the_contract() {
        for (h, n) in HOOKS {
            assert_eq!(HookName::parse(n), Some(h));
            assert_eq!(h.as_str(), n);
        }
        assert_eq!(HookName::parse("onEntityEnter"), None, "retired name");
        assert!(HookName::EntityArrived.fires_on(Side::Sim));
        assert!(!HookName::EntityArrived.fires_on(Side::Service));
        assert!(HookName::ResourceStart.fires_on(Side::Client));
        assert!(!HookName::ConnectionRequest.fires_on(Side::Sim));
        assert_eq!(
            HookName::EntityLeaving.deadline(),
            Some(Duration::from_millis(2))
        );
    }

    #[test]
    fn client_events_validate_and_rate_limit() {
        let mut bus = EventBus::new();
        let shop = rid("shop");
        bus.declare(
            &shop,
            EventSchema::new("ping", Direction::ClientToSim, 1, 2, 64, ping()).unwrap(),
        );
        let pl = PlayerId::new(5).unwrap();
        let t = Duration::ZERO;
        let route = bus.ingest_client(pl, &shop, "ping", &p(1.0), t).unwrap();
        assert_eq!(route.side, Side::Sim);
        assert!(bus.ingest_client(pl, &shop, "ping", &p(10.0), t).is_err());
        assert!(bus.ingest_client(pl, &shop, "ping", &p(2.0), t).is_ok());
        assert_eq!(
            bus.ingest_client(pl, &shop, "ping", &p(3.0), t)
                .unwrap_err()
                .kind(),
            ErrorKind::RateLimited
        );
        // Another player has their own bucket.
        assert!(
            bus.ingest_client(PlayerId::new(6).unwrap(), &shop, "ping", &p(3.0), t)
                .is_ok()
        );
        assert!(bus.ingest_client(pl, &shop, "nope", &p(1.0), t).is_err());
        let c = bus.counters();
        assert_eq!(
            (
                c.client_accepted,
                c.client_invalid,
                c.client_rate_limited,
                c.client_unknown
            ),
            (3, 1, 1, 1)
        );
    }

    #[test]
    fn server_emits_follow_direction_and_base_space_rule() {
        let mut bus = EventBus::new();
        let r = rid("hud");
        bus.declare(
            &r,
            EventSchema::new("toast", Direction::SimToClient, 100, 100, 64, ping()).unwrap(),
        );
        let now = Duration::ZERO;
        let pl = NetTarget::Player(PlayerId::new(1).unwrap());
        assert!(
            bus.check_emit(&r, Side::Sim, "toast", &pl, &p(1.0), now)
                .is_ok()
        );
        assert!(
            bus.check_emit(&r, Side::Service, "toast", &pl, &p(1.0), now)
                .is_err()
        );
        assert!(
            bus.check_emit(
                &r,
                Side::Sim,
                "toast",
                &NetTarget::Space(SpaceRef::BASE),
                &p(1.0),
                now
            )
            .is_err()
        );
        let layer = SpaceRef::new(SpaceId::new(9).unwrap(), SpaceKind::Layer).unwrap();
        assert!(
            bus.check_emit(
                &r,
                Side::Sim,
                "toast",
                &NetTarget::Space(layer),
                &p(1.0),
                now
            )
            .is_ok()
        );
        // Another resource cannot send this resource's event.
        assert!(
            bus.check_emit(&rid("other"), Side::Sim, "toast", &pl, &p(1.0), now)
                .is_err()
        );
    }

    #[test]
    fn undeclared_server_emit_rates_allow_a_chat_relay_and_declared_ones_bind() {
        // `dir=sim->client` without `rate=` (the freeroam chat line): the wave-2 default of 1/s refused the second
        // line within a second; the default now admits a burst, and a declared rate still binds.
        let mut bus = EventBus::new();
        let r = rid("chat");
        bus.declare(
            &r,
            EventSchema::new("line", Direction::SimToClient, 0, 0, 64, ping()).unwrap(),
        );
        bus.declare(
            &r,
            EventSchema::new("slow", Direction::SimToClient, 1, 2, 64, ping()).unwrap(),
        );
        let now = Duration::ZERO;
        let pl = NetTarget::Player(PlayerId::new(1).unwrap());
        for i in 0..DEFAULT_SERVER_EMIT_RATE.1 {
            assert!(
                bus.check_emit(&r, Side::Sim, "line", &pl, &p(1.0), now)
                    .is_ok(),
                "line {i}"
            );
        }
        assert!(
            bus.check_emit(&r, Side::Sim, "line", &pl, &p(1.0), now)
                .is_err()
        );
        assert!(
            bus.check_emit(&r, Side::Sim, "slow", &pl, &p(1.0), now)
                .is_ok()
        );
        assert!(
            bus.check_emit(&r, Side::Sim, "slow", &pl, &p(1.0), now)
                .is_ok()
        );
        assert!(
            bus.check_emit(&r, Side::Sim, "slow", &pl, &p(1.0), now)
                .is_err()
        );
    }

    #[test]
    fn local_events_need_a_dependency() {
        let mut bus = EventBus::new();
        let (map, user, stranger) = (rid("map"), rid("user"), rid("stranger"));
        bus.declare(
            &map,
            EventSchema::new("changed", Direction::Local, 0, 0, 64, ping()).unwrap(),
        );
        let deps: BTreeSet<_> = [map.clone()].into_iter().collect();
        let none = BTreeSet::new();
        bus.listen_local(&user, &deps, &map, "changed").unwrap();
        bus.listen_local(&map, &none, &map, "changed").unwrap();
        assert!(bus.listen_local(&stranger, &none, &map, "changed").is_err());
        let got = bus
            .emit_local(&user, &deps, &map, "changed", &p(1.0), Duration::ZERO)
            .unwrap();
        assert_eq!(got, vec![map.clone(), user.clone()]);
        assert!(
            bus.emit_local(&stranger, &none, &map, "changed", &p(1.0), Duration::ZERO)
                .is_err()
        );
        assert!(
            bus.emit_local(&user, &deps, &map, "changed", &p(99.0), Duration::ZERO)
                .is_err()
        );
        bus.forget_listener(&user);
        let got = bus
            .emit_local(&map, &none, &map, "changed", &p(1.0), Duration::ZERO)
            .unwrap();
        assert_eq!(got, vec![map]);
    }
}
