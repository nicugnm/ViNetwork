// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic in-memory host fakes (feature `fakes`): KV, a lease authority with fenced admission, links, HTTP,
//! plugins, resource services, net and an entity directory. They implement the host traits of [`crate::host`] the way
//! the receiving hosts must behave (P3 dedupe, P4 admission at the receiver, P9 limits), so runtime tests exercise the
//! real contracts without a server.
//!
//! Result shapes (the host contract the Luau binding passes through; TODO(M2-idl): generated from WIT):
//! - KV get → `{ value = <string>, version = n }` or `nil`; set → `{ version = n }`; list → `{ keys = {...}, cursor? }`.
//! - Lease acquire → `{ ok = true, lease = { key, epoch } }` or `{ ok = false, error = "denied", untilMs = n }`;
//!   renew/release → `{ ok = true }` or `{ ok = false, error = "stale-lease" }`; view → `{ lease?, holder }` or `nil`.
//! - HTTP → `{ status = n, body = <string> }`.

use core::time::Duration;
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use vn_types::{EntityId, FenceEpoch, FencedLease, LeaseKey, ResourceId, SpaceRef};

use crate::error::{ErrorKind, VnError};
use crate::events::NetTarget;
use crate::host::{
    CallerContext, Completer, EntityDirectory, HttpHost, HttpRequest, KvHost, KvOp, LeaseHolder,
    LeaseHost, LeaseOp, LinkHost, LinkOp, NetHost, PluginCall, PluginHost, ServiceCall,
    ServiceHost,
};
use crate::idem::{Dedupe, DedupeTable, IdemKey, TokenBucket};
use crate::limits::{DEDUPE_RETENTION, KV_BURST_S, KV_WRITES_PER_S};
use crate::value::{MapKey, Value};

/// When fakes complete their calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompletionMode {
    /// Complete inside the call (the result is delivered at the next `pump`).
    #[default]
    Immediate,
    /// Hold completions until [`Deferred::release`].
    Deferred,
}

/// Completions held by fakes in [`CompletionMode::Deferred`].
#[derive(Debug, Default)]
pub struct Deferred {
    held: RefCell<VecDeque<(Completer, Result<Value, VnError>)>>,
}

impl Deferred {
    /// Delivers every held completion in order.
    pub fn release(&self) -> usize {
        let held: Vec<_> = self.held.borrow_mut().drain(..).collect();
        let n = held.len();
        for (c, r) in held {
            c.complete(r);
        }
        n
    }
    /// Drops every held completion without delivering it (lost replies; callers hit their deadline).
    pub fn lose_all(&self) -> usize {
        let n = self.held.borrow().len();
        self.held.borrow_mut().clear();
        n
    }
    fn finish(&self, mode: CompletionMode, done: Completer, r: Result<Value, VnError>) {
        match mode {
            CompletionMode::Immediate => done.complete(r),
            CompletionMode::Deferred => self.held.borrow_mut().push_back((done, r)),
        }
    }
}

#[allow(clippy::cast_precision_loss)]
fn num(n: u64) -> Value {
    Value::Number(n as f64)
}

// ------------------------------------------------------------------------------------------------------------------
// Lease authority (P4)
// ------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LeaseRec {
    epoch: u64,
    members: Vec<EntityId>,
    active: Option<SpaceRef>,
    expires: Duration,
    cooldown: Option<Duration>,
    cooldown_until: Option<Duration>,
}

/// A fake lease authority with a toy world model (entity → Space) for one-point admission.
#[derive(Debug, Default)]
pub struct FakeLeases {
    now: RefCell<Duration>,
    leases: RefCell<BTreeMap<(ResourceId, String), LeaseRec>>,
    spaces: RefCell<BTreeMap<EntityId, SpaceRef>>,
    /// Completion timing.
    pub mode: RefCell<CompletionMode>,
    /// Held completions.
    pub deferred: Deferred,
}

impl FakeLeases {
    /// A new authority.
    pub fn new() -> Rc<Self> {
        Rc::new(Self::default())
    }
    /// Sets the authority's clock.
    pub fn set_now(&self, now: Duration) {
        *self.now.borrow_mut() = now;
    }
    /// Places an entity in a Space (the toy world model).
    pub fn place(&self, e: EntityId, s: SpaceRef) {
        self.spaces.borrow_mut().insert(e, s);
    }
    /// The placer moves a lease's holder component to another Space (the active Space follows, P4).
    pub fn move_holder(&self, resource: &ResourceId, key: &str, to: SpaceRef) {
        if let Some(l) = self
            .leases
            .borrow_mut()
            .get_mut(&(resource.clone(), key.to_owned()))
        {
            l.active = Some(to);
            for m in &l.members {
                self.spaces.borrow_mut().insert(*m, to);
            }
        }
    }
    /// One-point admission (P4): (key, epoch) current, actor in the holder, actor's Space = the active Space.
    pub fn admit(&self, fence: &FencedLease, actor: Option<EntityId>) -> Result<(), VnError> {
        let now = *self.now.borrow();
        let leases = self.leases.borrow();
        let stale = || VnError::new(ErrorKind::StaleLease, "stale or foreign fence");
        let l = leases
            .get(&(fence.resource.clone(), fence.key.as_str().to_owned()))
            .ok_or_else(stale)?;
        if l.epoch != fence.epoch.get() || now >= l.expires {
            return Err(stale());
        }
        let actor = actor.ok_or_else(stale)?;
        if !l.members.contains(&actor) {
            return Err(stale());
        }
        let actor_space = self.spaces.borrow().get(&actor).copied();
        if actor_space.is_none() || actor_space != l.active {
            return Err(stale());
        }
        Ok(())
    }
    fn op(&self, ctx: &CallerContext, op: LeaseOp) -> Result<Value, VnError> {
        let now = *self.now.borrow();
        let res = ctx.resource().clone();
        let mut leases = self.leases.borrow_mut();
        match op {
            LeaseOp::Acquire { key, opts } => {
                opts.check()?;
                let k = (res.clone(), key.as_str().to_owned());
                let current = leases.get(&k).cloned();
                if let Some(l) = &current {
                    if now < l.expires {
                        return Ok(denied(l.expires));
                    }
                    if let Some(until) = l
                        .cooldown_until
                        .or(l.cooldown.map(|c| l.expires.saturating_add(c)))
                        && now < until
                    {
                        return Ok(denied(until));
                    }
                }
                let caller_space = ctx.space();
                let members: Vec<EntityId> = match &opts.holder {
                    LeaseHolder::Entity(e) => vec![*e],
                    LeaseHolder::Scene(m) => {
                        let spaces = self.spaces.borrow();
                        m.iter()
                            .copied()
                            .filter(|e| spaces.get(e).copied() == caller_space)
                            .collect()
                    }
                };
                if members.is_empty() {
                    return Err(VnError::validation(
                        "no holder member is present in the caller's Space",
                    ));
                }
                let epoch = current.map_or(1, |l| l.epoch.saturating_add(1));
                leases.insert(
                    k,
                    LeaseRec {
                        epoch,
                        members,
                        active: caller_space,
                        expires: now.saturating_add(opts.ttl),
                        cooldown: opts.cooldown,
                        cooldown_until: None,
                    },
                );
                Ok(Value::record([
                    ("ok", Value::Bool(true)),
                    ("lease", lease_value(key.as_str(), epoch)),
                ]))
            }
            LeaseOp::Renew(f) | LeaseOp::Release(f) if f.resource != res => {
                Err(VnError::new(ErrorKind::StaleLease, "foreign lease"))
            }
            LeaseOp::Renew(f) => {
                drop(leases);
                if self.admit(&f, ctx.entity()).is_err() {
                    return Ok(stale_value());
                }
                let mut leases = self.leases.borrow_mut();
                if let Some(l) = leases.get_mut(&(res, f.key.as_str().to_owned())) {
                    let ttl = l.expires.saturating_sub(now).max(Duration::from_secs(1));
                    l.expires = now.saturating_add(ttl);
                }
                Ok(Value::record([("ok", Value::Bool(true))]))
            }
            LeaseOp::Release(f) => {
                let k = (res, f.key.as_str().to_owned());
                match leases.get_mut(&k) {
                    Some(l) if l.epoch == f.epoch.get() && now < l.expires => {
                        l.expires = now;
                        l.cooldown_until = l.cooldown.map(|c| now.saturating_add(c));
                        Ok(Value::record([("ok", Value::Bool(true))]))
                    }
                    _ => Ok(stale_value()),
                }
            }
            LeaseOp::View(key) => Ok(match leases.get(&(res, key.as_str().to_owned())) {
                Some(l) if now < l.expires => Value::record([
                    ("lease", lease_value(key.as_str(), l.epoch)),
                    (
                        "holder",
                        Value::Array(l.members.iter().map(|e| num(e.get())).collect()),
                    ),
                ]),
                _ => Value::Nil,
            }),
        }
    }
}

fn denied(until: Duration) -> Value {
    Value::record([
        ("ok", Value::Bool(false)),
        ("error", Value::str("denied")),
        (
            "untilMs",
            num(u64::try_from(until.as_millis()).unwrap_or(u64::MAX)),
        ),
    ])
}

fn stale_value() -> Value {
    Value::record([
        ("ok", Value::Bool(false)),
        ("error", Value::str("stale-lease")),
    ])
}

/// The script-visible lease value `{ key, epoch }`.
pub fn lease_value(key: &str, epoch: u64) -> Value {
    Value::record([("key", Value::str(key)), ("epoch", num(epoch))])
}

/// Parses a script lease value back into a fence for `resource`.
pub fn lease_from_value(resource: &ResourceId, v: &Value) -> Option<FencedLease> {
    let key = LeaseKey::new(v.get("key")?.as_str()?).ok()?;
    let epoch = v.get("epoch")?.as_f64()?;
    if epoch.fract() != 0.0 || !(0.0..9_007_199_254_740_992.0).contains(&epoch) {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let epoch = FenceEpoch::new(epoch as u64);
    Some(FencedLease {
        resource: resource.clone(),
        key,
        epoch,
    })
}

impl LeaseHost for FakeLeases {
    fn lease(&self, ctx: &CallerContext, op: LeaseOp, done: Completer) {
        let r = self.op(ctx, op);
        self.deferred.finish(*self.mode.borrow(), done, r);
    }
}

// ------------------------------------------------------------------------------------------------------------------
// KV (P9)
// ------------------------------------------------------------------------------------------------------------------

/// `(resource, key)` → `(value, version)`.
type KvData = BTreeMap<(ResourceId, String), (Vec<u8>, u64)>;

/// A fake `store` KV: per-resource namespaces, versions, CAS, P3 dedupe of writes, fenced writes admitted at the
/// "store" atomically with the write, the 200 writes/s (2 s burst) limit.
#[derive(Debug)]
pub struct FakeKv {
    now: RefCell<Duration>,
    data: RefCell<KvData>,
    dedupe: RefCell<DedupeTable<Value>>,
    rates: RefCell<BTreeMap<ResourceId, TokenBucket>>,
    leases: Option<Rc<FakeLeases>>,
    /// Writes applied (effects, for P3 assertions).
    pub writes_applied: RefCell<u64>,
    /// Completion timing.
    pub mode: RefCell<CompletionMode>,
    /// Held completions.
    pub deferred: Deferred,
    /// Owners MAY disable KV.
    pub disabled: RefCell<bool>,
}

impl FakeKv {
    /// A KV, optionally wired to a lease authority for fenced writes.
    pub fn new(leases: Option<Rc<FakeLeases>>) -> Rc<Self> {
        Rc::new(Self {
            now: RefCell::new(Duration::ZERO),
            data: RefCell::new(BTreeMap::new()),
            dedupe: RefCell::new(DedupeTable::new(100_000, DEDUPE_RETENTION)),
            rates: RefCell::new(BTreeMap::new()),
            leases,
            writes_applied: RefCell::new(0),
            mode: RefCell::new(CompletionMode::Immediate),
            deferred: Deferred::default(),
            disabled: RefCell::new(false),
        })
    }
    /// Sets the store's clock.
    pub fn set_now(&self, now: Duration) {
        *self.now.borrow_mut() = now;
    }
    /// Reads a value directly (test assertions).
    pub fn peek(&self, resource: &ResourceId, key: &str) -> Option<Vec<u8>> {
        self.data
            .borrow()
            .get(&(resource.clone(), key.to_owned()))
            .map(|(v, _)| v.clone())
    }
    fn op(&self, ctx: &CallerContext, op: KvOp) -> Result<Value, VnError> {
        if *self.disabled.borrow() {
            return Err(crate::host::unavailable("kv"));
        }
        let now = *self.now.borrow();
        let write = matches!(op, KvOp::Set { .. } | KvOp::Delete { .. });
        if write {
            let key: IdemKey = ctx.idem().clone();
            // The fake has one clock; a real store compares the CallId's first-attempt time to its watermark.
            match self.dedupe.borrow_mut().check(&key, now, now) {
                Dedupe::Replay(v) => return Ok(v),
                Dedupe::BehindWatermark => {
                    return Err(VnError::denied("call is behind the dedupe watermark"));
                }
                Dedupe::New => {}
            }
            let ok = self
                .rates
                .borrow_mut()
                .entry(ctx.resource().clone())
                .or_insert_with(|| {
                    TokenBucket::new(
                        KV_WRITES_PER_S,
                        KV_WRITES_PER_S.saturating_mul(KV_BURST_S),
                        now,
                    )
                })
                .try_take(1, now);
            if !ok {
                return Err(VnError::new(ErrorKind::RateLimited, "kv writes"));
            }
            if let Some(f) = ctx.fence() {
                let leases = self
                    .leases
                    .as_ref()
                    .ok_or_else(|| VnError::new(ErrorKind::StaleLease, "no lease authority"))?;
                leases.admit(f, ctx.entity())?;
            }
        }
        let mut data = self.data.borrow_mut();
        let result = match op {
            KvOp::Get { owner, key } => match data.get(&(owner, key.as_str().to_owned())) {
                Some((v, ver)) => {
                    Value::record([("value", Value::String(v.clone())), ("version", num(*ver))])
                }
                None => Value::Nil,
            },
            KvOp::Set {
                owner,
                key,
                value,
                opts,
            } => {
                let k = (owner, key.as_str().to_owned());
                let cur = data.get(&k).map(|(_, v)| *v);
                if let Some(expected) = opts.if_version
                    && cur.unwrap_or(0) != expected
                {
                    return Err(VnError::new(ErrorKind::Conflict, "version mismatch"));
                }
                let ver = cur.unwrap_or(0).saturating_add(1);
                data.insert(k, (value, ver));
                Value::record([("version", num(ver))])
            }
            KvOp::Delete { owner, key } => {
                data.remove(&(owner, key.as_str().to_owned()));
                Value::Bool(true)
            }
            KvOp::List {
                owner,
                prefix,
                cursor,
                limit,
            } => {
                let start = cursor.map(|c| c.as_str().to_owned());
                let keys: Vec<String> = data
                    .keys()
                    .filter(|(o, k)| *o == owner && k.starts_with(&prefix))
                    .map(|(_, k)| k.clone())
                    .filter(|k| start.as_ref().is_none_or(|s| k > s))
                    .take(
                        usize::try_from(limit)
                            .unwrap_or(usize::MAX)
                            .saturating_add(1),
                    )
                    .collect();
                let lim = usize::try_from(limit).unwrap_or(usize::MAX);
                let more = keys.len() > lim;
                let page: Vec<Value> = keys.iter().take(lim).map(|k| Value::str(k)).collect();
                let mut fields = vec![("keys", Value::Array(page))];
                if more && let Some(last) = keys.get(lim.saturating_sub(1)) {
                    fields.push(("cursor", Value::str(last)));
                }
                Value::record(fields)
            }
        };
        if write {
            let n = self.writes_applied.borrow().saturating_add(1);
            *self.writes_applied.borrow_mut() = n;
            self.dedupe
                .borrow_mut()
                .record(ctx.idem().clone(), result.clone(), now);
        }
        Ok(result)
    }
}

impl KvHost for FakeKv {
    fn kv(&self, ctx: &CallerContext, op: KvOp, done: Completer) {
        let r = self.op(ctx, op);
        self.deferred.finish(*self.mode.borrow(), done, r);
    }
}

// ------------------------------------------------------------------------------------------------------------------
// HTTP, plugins, services, links, net, entities
// ------------------------------------------------------------------------------------------------------------------

/// A fake `egress`: records requests and answers 200 with a fixed body (or a scripted response).
#[derive(Debug, Default)]
pub struct FakeHttp {
    /// Requests seen, with their idempotency key.
    pub requests: RefCell<Vec<(HttpRequest, String)>>,
    /// Scripted `(status, body)` responses (FIFO); default `(200, "ok")`.
    pub responses: RefCell<VecDeque<(u16, String)>>,
}

impl FakeHttp {
    /// A new fake.
    pub fn new() -> Rc<Self> {
        Rc::new(Self::default())
    }
}

impl HttpHost for FakeHttp {
    fn fetch(&self, ctx: &CallerContext, req: HttpRequest, done: Completer) {
        self.requests
            .borrow_mut()
            .push((req, ctx.idem().to_string()));
        let (status, body) = self
            .responses
            .borrow_mut()
            .pop_front()
            .unwrap_or((200, "ok".into()));
        done.complete(Ok(Value::record([
            ("status", num(u64::from(status))),
            ("body", Value::str(&body)),
        ])));
    }
}

/// A plugin method handler.
pub type PluginFn = Rc<dyn Fn(&CallerContext, &Value) -> Result<Value, VnError>>;

/// A fake plugin host: handlers per `(plugin, service, method)`, P3 dedupe on the idempotency key (one effect per
/// key), and fenced admission at the receiver when the call carries a fence.
#[derive(Default)]
pub struct FakePlugins {
    handlers: RefCell<BTreeMap<(String, String, String), PluginFn>>,
    dedupe: RefCell<BTreeMap<String, Value>>,
    leases: Option<Rc<FakeLeases>>,
    /// Effects applied per idempotency key.
    pub effects: RefCell<BTreeMap<String, u32>>,
    /// Contexts seen (for P6 assertions).
    pub contexts: RefCell<Vec<CallerContext>>,
    /// Completion timing.
    pub mode: RefCell<CompletionMode>,
    /// Held completions.
    pub deferred: Deferred,
}

impl core::fmt::Debug for FakePlugins {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakePlugins").finish_non_exhaustive()
    }
}

impl FakePlugins {
    /// A new plugin host.
    pub fn new(leases: Option<Rc<FakeLeases>>) -> Rc<Self> {
        Rc::new(Self {
            leases,
            ..Self::default()
        })
    }
    /// Registers a handler.
    pub fn register(&self, plugin: &str, service: &str, method: &str, f: PluginFn) {
        self.handlers
            .borrow_mut()
            .insert((plugin.into(), service.into(), method.into()), f);
    }
}

impl PluginHost for FakePlugins {
    fn call(&self, ctx: &CallerContext, call: PluginCall, done: Completer) {
        self.contexts.borrow_mut().push(ctx.clone());
        let idem = ctx.idem().to_string();
        let r = (|| {
            if let Some(v) = self.dedupe.borrow().get(&idem) {
                return Ok(v.clone());
            }
            if let Some(f) = ctx.fence() {
                let leases = self
                    .leases
                    .as_ref()
                    .ok_or_else(|| VnError::new(ErrorKind::StaleLease, "no lease authority"))?;
                leases.admit(f, ctx.entity())?;
            }
            let h = self
                .handlers
                .borrow()
                .get(&(
                    call.plugin.clone(),
                    call.service.clone(),
                    call.method.clone(),
                ))
                .cloned()
                .ok_or_else(|| VnError::new(ErrorKind::NotFound, "no such plugin method"))?;
            let v = h(ctx, &call.args)?;
            let mut effects = self.effects.borrow_mut();
            let n = effects.entry(idem.clone()).or_default();
            *n = n.saturating_add(1);
            drop(effects);
            self.dedupe.borrow_mut().insert(idem.clone(), v.clone());
            Ok(v)
        })();
        self.deferred.finish(*self.mode.borrow(), done, r);
    }
}

/// A fake service runtime: handlers per `(resource, service, method)` and CallId dedupe (SR5).
#[derive(Default)]
pub struct FakeServices {
    handlers: RefCell<BTreeMap<(ResourceId, String, String), PluginFn>>,
    dedupe: RefCell<BTreeMap<String, Value>>,
    /// Effects per CallId.
    pub effects: RefCell<BTreeMap<String, u32>>,
}

impl core::fmt::Debug for FakeServices {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeServices").finish_non_exhaustive()
    }
}

impl FakeServices {
    /// A new fake.
    pub fn new() -> Rc<Self> {
        Rc::new(Self::default())
    }
    /// Registers a handler.
    pub fn register(&self, resource: &ResourceId, service: &str, method: &str, f: PluginFn) {
        self.handlers
            .borrow_mut()
            .insert((resource.clone(), service.into(), method.into()), f);
    }
}

impl ServiceHost for FakeServices {
    fn call(&self, ctx: &CallerContext, call: ServiceCall, done: Completer) {
        let id = ctx.call_id().to_string();
        let r = (|| {
            if let Some(v) = self.dedupe.borrow().get(&id) {
                return Ok(v.clone());
            }
            let h = self
                .handlers
                .borrow()
                .get(&(
                    call.resource.clone(),
                    call.service.clone(),
                    call.method.clone(),
                ))
                .cloned()
                .ok_or_else(|| VnError::new(ErrorKind::NotFound, "no such service method"))?;
            let v = h(ctx, &call.args)?;
            let mut effects = self.effects.borrow_mut();
            let n = effects.entry(id.clone()).or_default();
            *n = n.saturating_add(1);
            drop(effects);
            self.dedupe.borrow_mut().insert(id.clone(), v.clone());
            Ok(v)
        })();
        done.complete(r);
    }
}

/// A fake placer: records links and locks.
#[derive(Debug, Default)]
pub struct FakeLinks {
    /// Ops seen.
    pub ops: RefCell<Vec<LinkOp>>,
}

impl FakeLinks {
    /// A new fake.
    pub fn new() -> Rc<Self> {
        Rc::new(Self::default())
    }
}

impl LinkHost for FakeLinks {
    fn link(&self, _ctx: &CallerContext, op: LinkOp, done: Completer) {
        let r = op.check().map(|()| Value::Bool(true));
        if r.is_ok() {
            self.ops.borrow_mut().push(op);
        }
        done.complete(r);
    }
}

/// A fake gateway: records emits.
#[derive(Debug, Default)]
pub struct FakeNet {
    /// `(resource, target, event, payload)`.
    pub sent: RefCell<Vec<(ResourceId, NetTarget, String, Value)>>,
}

impl FakeNet {
    /// A new fake.
    pub fn new() -> Rc<Self> {
        Rc::new(Self::default())
    }
}

impl NetHost for FakeNet {
    fn emit(
        &self,
        ctx: &CallerContext,
        target: &NetTarget,
        event: &str,
        payload: &Value,
    ) -> Result<(), VnError> {
        self.sent.borrow_mut().push((
            ctx.resource().clone(),
            target.clone(),
            event.to_owned(),
            payload.clone(),
        ));
        Ok(())
    }
}

/// A fake entity directory.
#[derive(Debug, Default)]
pub struct FakeEntities {
    /// resource → entities carrying its components.
    pub by_resource: RefCell<BTreeMap<ResourceId, Vec<EntityId>>>,
}

impl FakeEntities {
    /// A new fake.
    pub fn new() -> Rc<Self> {
        Rc::new(Self::default())
    }
    /// Sets the entities of a resource.
    pub fn set(&self, r: &ResourceId, entities: Vec<EntityId>) {
        self.by_resource.borrow_mut().insert(r.clone(), entities);
    }
}

impl EntityDirectory for FakeEntities {
    fn entities_with_components_of(&self, resource: &ResourceId) -> Vec<EntityId> {
        let mut v = self
            .by_resource
            .borrow()
            .get(resource)
            .cloned()
            .unwrap_or_default();
        v.sort();
        v
    }
}

/// Reads a string field of a record value (test helper).
pub fn field_str(v: &Value, name: &str) -> Option<String> {
    match v {
        Value::Map(entries) => entries.iter().find_map(|(k, v)| match (k, v) {
            (MapKey::Str(k), Value::String(s)) if k.as_slice() == name.as_bytes() => {
                Some(String::from_utf8_lossy(s).into_owned())
            }
            _ => None,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{AcquireOpts, CompletionQueue, KvKey, KvSetOpts, PendingIds, TraceId};
    use crate::idem::CallIdGen;
    use crate::side::Side;
    use std::sync::Arc;
    use vn_types::{NodeId, SpaceId, SpaceKind};

    fn ctx(
        ids_gen: &mut CallIdGen,
        r: &ResourceId,
        e: Option<EntityId>,
        s: Option<SpaceRef>,
    ) -> CallerContext {
        CallerContext::new(
            r.clone(),
            Side::Sim,
            NodeId::new(1),
            ids_gen.next(1_000),
            TraceId(1),
        )
        .with_entity(e, s)
    }

    fn run<F: FnOnce(Completer)>(
        q: &CompletionQueue,
        ids: &PendingIds,
        f: F,
    ) -> Result<Value, VnError> {
        f(Completer::new(ids.next(), Arc::new(q.clone())));
        q.drain().pop().map(|(_, r)| r).unwrap()
    }

    #[test]
    fn split_holder_exactly_one_fenced_write_lands() {
        let (q, ids) = (CompletionQueue::new(), PendingIds::new());
        let mut ids_gen = CallIdGen::new(1);
        let r = ResourceId::new("heist").unwrap();
        let leases = FakeLeases::new();
        let kv = FakeKv::new(Some(leases.clone()));
        let base = SpaceRef::BASE;
        let layer = SpaceRef::new(SpaceId::new(5).unwrap(), SpaceKind::Layer).unwrap();
        let (a, b) = (EntityId::new(1).unwrap(), EntityId::new(2).unwrap());
        leases.place(a, base);
        leases.place(b, base);
        let got = run(&q, &ids, |d| {
            leases.lease(
                &ctx(&mut ids_gen, &r, Some(a), Some(base)),
                LeaseOp::Acquire {
                    key: LeaseKey::new("vault").unwrap(),
                    opts: AcquireOpts {
                        holder: LeaseHolder::Scene(vec![a, b]),
                        ttl: Duration::from_secs(60),
                        cooldown: None,
                    },
                },
                d,
            )
        })
        .unwrap();
        let fence = lease_from_value(&r, got.get("lease").unwrap()).unwrap();
        // The holder is split: b is forced into a layer copy. Both attempt the same fenced write.
        leases.place(b, layer);
        let write = |e, s, ids_gen: &mut CallIdGen| {
            let c = ctx(ids_gen, &r, Some(e), Some(s)).with_fence(Some(fence.clone()));
            run(&q, &ids, |d| {
                kv.kv(
                    &c,
                    KvOp::Set {
                        owner: r.clone(),
                        key: KvKey::new("loot").unwrap(),
                        value: b"1".to_vec(),
                        opts: KvSetOpts::default(),
                    },
                    d,
                )
            })
        };
        let ra = write(a, base, &mut ids_gen);
        let rb = write(b, layer, &mut ids_gen);
        assert!(ra.is_ok());
        assert_eq!(rb.unwrap_err().kind(), ErrorKind::StaleLease);
        assert_eq!(*kv.writes_applied.borrow(), 1);
    }

    #[test]
    fn retried_write_has_one_effect() {
        let (q, ids) = (CompletionQueue::new(), PendingIds::new());
        let mut ids_gen = CallIdGen::new(2);
        let r = ResourceId::new("prefs").unwrap();
        let kv = FakeKv::new(None);
        let c = ctx(&mut ids_gen, &r, None, None);
        let set = || KvOp::Set {
            owner: r.clone(),
            key: KvKey::new("k").unwrap(),
            value: b"v".to_vec(),
            opts: KvSetOpts::default(),
        };
        let first = run(&q, &ids, |d| kv.kv(&c, set(), d)).unwrap();
        let retry = run(&q, &ids, |d| kv.kv(&c, set(), d)).unwrap();
        assert_eq!(first, retry);
        assert_eq!(*kv.writes_applied.borrow(), 1);
        assert_eq!(kv.peek(&r, "k").as_deref(), Some(&b"v"[..]));
    }
}
