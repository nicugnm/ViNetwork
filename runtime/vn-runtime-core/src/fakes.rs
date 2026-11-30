// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic in-memory host fakes (feature `fakes`) implementing the **generated** host traits
//! (`vn_api::<pkg>::<iface>::Host<CallerContext>`): KV, a lease authority with fenced admission, HTTP, plugins,
//! resource services, net (server and client), cluster messages, a toy entity world and an entity directory. They
//! behave the way the receiving hosts must (P3 dedupe on the idempotency key, P4 admission at the receiver, P9
//! limits), so runtime tests exercise the real contracts without a server. Embedders can use them as reference
//! implementations and in their own tests.
//!
//! [`ApiFakes::hosts`] wires all of them into a [`Hosts`].

use core::time::Duration;
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use vn_api::entities::entities as vent;
use vn_api::events::cluster as vcluster;
use vn_api::http::http as vhttp;
use vn_api::kv::kv as vkv;
use vn_api::leases::leases as vleases;
use vn_api::net::{client as vnetc, server as vnets};
use vn_api::services::call::{CallError, CallOpts};
use vn_api::services::{plugins as vplugins, services as vservices};
use vn_api::support::{HostFuture, Val};
use vn_api::types::core as vcore;
use vn_api::types::server as vserver;
use vn_types::{EntityId, ResourceId, SpaceRef};

use crate::calls::{oneshot, ready};
use crate::host::{CallerContext, EntityDirectory, Hosts};
use crate::idem::{Dedupe, DedupeTable, TokenBucket};
use crate::limits::{DEDUPE_RETENTION, KV_BURST_S, KV_WRITES_PER_S};

/// When fakes complete their async calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompletionMode {
    /// Complete at once (the result is delivered at the next `pump`).
    #[default]
    Immediate,
    /// Hold completions until [`Deferred::release`].
    Deferred,
}

/// Completions held by fakes in [`CompletionMode::Deferred`].
#[derive(Default)]
pub struct Deferred {
    held: RefCell<VecDeque<Box<dyn FnOnce()>>>,
}

impl core::fmt::Debug for Deferred {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Deferred({})", self.held.borrow().len())
    }
}

impl Deferred {
    /// Delivers every held completion in order.
    pub fn release(&self) -> usize {
        let held: Vec<_> = self.held.borrow_mut().drain(..).collect();
        let n = held.len();
        for f in held {
            f();
        }
        n
    }
    /// Drops every held completion without delivering it (lost replies; callers hit their deadline).
    pub fn lose_all(&self) -> usize {
        let n = self.held.borrow().len();
        self.held.borrow_mut().clear();
        n
    }
    /// Held completions.
    pub fn len(&self) -> usize {
        self.held.borrow().len()
    }
    /// Whether none are held.
    pub fn is_empty(&self) -> bool {
        self.held.borrow().is_empty()
    }
    fn finish<T: Send + 'static>(&self, mode: CompletionMode, value: T) -> HostFuture<T> {
        match mode {
            CompletionMode::Immediate => ready(value),
            CompletionMode::Deferred => {
                let (fut, done) = oneshot();
                self.held
                    .borrow_mut()
                    .push_back(Box::new(move || done.complete(value)));
                fut
            }
        }
    }
}

/// The idempotency key of a call: the explicit `idem` option, else the CallId (P3).
fn idem_of(ctx: &CallerContext, explicit: Option<&vcore::IdemKey>) -> String {
    explicit.map_or_else(|| ctx.idem().as_str().to_owned(), |k| k.0.clone())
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

fn ms_of(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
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
    pub fn admit(
        &self,
        resource: &ResourceId,
        fence: &vcore::Lease,
        actor: Option<EntityId>,
    ) -> bool {
        let now = *self.now.borrow();
        let leases = self.leases.borrow();
        let Some(l) = leases.get(&(resource.clone(), fence.key.clone())) else {
            return false;
        };
        if l.epoch != fence.epoch.0 || now >= l.expires {
            return false;
        }
        let Some(actor) = actor else { return false };
        if !l.members.contains(&actor) {
            return false;
        }
        let actor_space = self.spaces.borrow().get(&actor).copied();
        actor_space.is_some() && actor_space == l.active
    }

    fn acquire_now(
        &self,
        ctx: &CallerContext,
        key: &str,
        opts: &vleases::AcquireOpts,
    ) -> Result<vcore::Lease, vleases::LeaseError> {
        let now = *self.now.borrow();
        let res = ctx.resource().clone();
        let k = (res, key.to_owned());
        let current = self.leases.borrow().get(&k).cloned();
        if let Some(l) = &current {
            if now < l.expires {
                return Err(vleases::LeaseError::Denied(vcore::TimeMs(ms_of(l.expires))));
            }
            if let Some(until) = l
                .cooldown_until
                .or(l.cooldown.map(|c| l.expires.saturating_add(c)))
                && now < until
            {
                return Err(vleases::LeaseError::Denied(vcore::TimeMs(ms_of(until))));
            }
        }
        let caller_space = ctx.space();
        let members: Vec<EntityId> = match (&opts.holder.scene, &opts.holder.entity) {
            (None, Some(e)) => EntityId::new(e.0).into_iter().collect(),
            (Some(m), None) => {
                let spaces = self.spaces.borrow();
                m.iter()
                    .filter_map(|e| EntityId::new(e.0).ok())
                    .filter(|e| spaces.get(e).copied() == caller_space)
                    .collect()
            }
            _ => return Err(vleases::LeaseError::Other),
        };
        if members.is_empty() {
            return Err(vleases::LeaseError::Other);
        }
        let epoch = current.map_or(1, |l| l.epoch.saturating_add(1));
        self.leases.borrow_mut().insert(
            k,
            LeaseRec {
                epoch,
                members,
                active: caller_space,
                expires: now.saturating_add(Duration::from_secs(u64::from(opts.ttl_s))),
                cooldown: opts.cooldown_s.map(|c| Duration::from_secs(u64::from(c))),
                cooldown_until: None,
            },
        );
        Ok(vcore::Lease {
            key: key.to_owned(),
            epoch: vcore::Epoch(epoch),
        })
    }
}

impl vleases::Host<CallerContext> for FakeLeases {
    fn acquire(
        &self,
        ctx: &CallerContext,
        key: vcore::LeaseKey,
        opts: vleases::AcquireOpts,
    ) -> HostFuture<Result<vcore::Lease, vleases::LeaseError>> {
        let r = self.acquire_now(ctx, &key, &opts);
        self.deferred.finish(*self.mode.borrow(), r)
    }
    fn renew(
        &self,
        ctx: &CallerContext,
        l: vcore::Lease,
    ) -> HostFuture<Result<(), vleases::LeaseError>> {
        let r = if self.admit(ctx.resource(), &l, ctx.entity()) {
            let now = *self.now.borrow();
            if let Some(rec) = self
                .leases
                .borrow_mut()
                .get_mut(&(ctx.resource().clone(), l.key.clone()))
            {
                let ttl = rec.expires.saturating_sub(now).max(Duration::from_secs(1));
                rec.expires = now.saturating_add(ttl);
            }
            Ok(())
        } else {
            Err(vleases::LeaseError::StaleLease)
        };
        self.deferred.finish(*self.mode.borrow(), r)
    }
    fn release(
        &self,
        ctx: &CallerContext,
        l: vcore::Lease,
    ) -> HostFuture<Result<(), vleases::LeaseError>> {
        let now = *self.now.borrow();
        let r = match self
            .leases
            .borrow_mut()
            .get_mut(&(ctx.resource().clone(), l.key.clone()))
        {
            Some(rec) if rec.epoch == l.epoch.0 && now < rec.expires => {
                rec.expires = now;
                rec.cooldown_until = rec.cooldown.map(|c| now.saturating_add(c));
                Ok(())
            }
            _ => Err(vleases::LeaseError::StaleLease),
        };
        self.deferred.finish(*self.mode.borrow(), r)
    }
    fn view(
        &self,
        ctx: &CallerContext,
        key: vcore::LeaseKey,
    ) -> HostFuture<Option<vleases::LeaseView>> {
        let now = *self.now.borrow();
        let v = self
            .leases
            .borrow()
            .get(&(ctx.resource().clone(), key.clone()))
            .filter(|l| now < l.expires)
            .map(|l| vleases::LeaseView {
                lease: vcore::Lease {
                    key: key.clone(),
                    epoch: vcore::Epoch(l.epoch),
                },
                active_space: l.active.map_or(
                    vserver::SpaceRef {
                        id: vserver::SpaceId(1),
                        kind: vserver::SpaceKind::Base,
                    },
                    |s| vserver::SpaceRef {
                        id: vserver::SpaceId(s.id().get()),
                        kind: match s.kind() {
                            vn_types::SpaceKind::Base => vserver::SpaceKind::Base,
                            vn_types::SpaceKind::Layer => vserver::SpaceKind::Layer,
                            vn_types::SpaceKind::Interior => vserver::SpaceKind::Interior,
                            vn_types::SpaceKind::Instance => vserver::SpaceKind::Instance,
                        },
                    },
                ),
                expires: vcore::TimeMs(ms_of(l.expires)),
            });
        self.deferred.finish(*self.mode.borrow(), v)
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
    dedupe: RefCell<DedupeTable<Result<Val, vkv::KvError>>>,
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
    /// Writes a value directly (test setup).
    pub fn put(&self, resource: &ResourceId, key: &str, value: &[u8]) {
        let mut d = self.data.borrow_mut();
        let k = (resource.clone(), key.to_owned());
        let ver = d.get(&k).map_or(1, |(_, v)| v.saturating_add(1));
        d.insert(k, (value.to_vec(), ver));
    }

    fn owner(ctx: &CallerContext, of: Option<&str>) -> Result<ResourceId, vkv::KvError> {
        match of {
            Some(o) => ResourceId::new(o).map_err(|_| vkv::KvError::NotPermitted),
            None => Ok(ctx.resource().clone()),
        }
    }

    /// A write with P3 dedupe, the rate limit and fenced admission; `apply` returns the result value.
    fn write(
        &self,
        ctx: &CallerContext,
        idem: String,
        fence: Option<&vcore::Lease>,
        apply: impl FnOnce(&mut KvData) -> Result<Val, vkv::KvError>,
    ) -> Result<Val, vkv::KvError> {
        if *self.disabled.borrow() {
            return Err(vkv::KvError::Disabled);
        }
        let now = *self.now.borrow();
        let key = crate::idem::IdemKey::new(&idem).unwrap_or_else(|| ctx.idem().clone());
        match self.dedupe.borrow_mut().check(&key, now, now) {
            Dedupe::Replay(v) => return v,
            Dedupe::BehindWatermark => return Err(vkv::KvError::Other),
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
            return Err(vkv::KvError::RateLimited);
        }
        if let Some(f) = fence {
            let admitted = self
                .leases
                .as_ref()
                .is_some_and(|l| l.admit(ctx.resource(), f, ctx.entity()));
            if !admitted {
                return Err(vkv::KvError::StaleLease);
            }
        }
        let r = apply(&mut self.data.borrow_mut());
        if r.is_ok() {
            let n = self.writes_applied.borrow().saturating_add(1);
            *self.writes_applied.borrow_mut() = n;
        }
        self.dedupe.borrow_mut().record(key, r.clone(), now);
        r
    }
}

impl vkv::Host<CallerContext> for FakeKv {
    fn get(
        &self,
        ctx: &CallerContext,
        key: vkv::KvKey,
        opts: Option<vkv::ReadOpts>,
    ) -> HostFuture<Result<Option<vkv::Entry>, vkv::KvError>> {
        let r = if *self.disabled.borrow() {
            Err(vkv::KvError::Disabled)
        } else {
            Self::owner(ctx, opts.as_ref().and_then(|o| o.of.as_deref())).map(|owner| {
                self.data
                    .borrow()
                    .get(&(owner, key))
                    .map(|(v, ver)| vkv::Entry {
                        value: v.clone(),
                        version: vkv::KvVersion(*ver),
                    })
            })
        };
        self.deferred.finish(*self.mode.borrow(), r)
    }
    fn set(
        &self,
        ctx: &CallerContext,
        key: vkv::KvKey,
        value: Vec<u8>,
        opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<vkv::KvVersion, vkv::KvError>> {
        let o = opts.unwrap_or_default();
        let r = Self::owner(ctx, o.of.as_deref()).and_then(|owner| {
            let idem = idem_of(ctx, o.idem.as_ref());
            self.write(ctx, idem, o.fence.as_ref(), |data| {
                let k = (owner, key);
                let cur = data.get(&k).map_or(0, |(_, v)| *v);
                if let Some(expected) = o.if_version
                    && cur != expected.0
                {
                    return Err(vkv::KvError::Conflict(vkv::KvVersion(cur)));
                }
                let ver = cur.saturating_add(1);
                data.insert(k, (value, ver));
                #[allow(clippy::cast_precision_loss)]
                Ok(Val::Num(ver as f64))
            })
        });
        let r = r.map(|v| match v {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            Val::Num(n) => vkv::KvVersion(n as u64),
            _ => vkv::KvVersion(0),
        });
        self.deferred.finish(*self.mode.borrow(), r)
    }
    fn delete(
        &self,
        ctx: &CallerContext,
        key: vkv::KvKey,
        opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<bool, vkv::KvError>> {
        let o = opts.unwrap_or_default();
        let r = Self::owner(ctx, o.of.as_deref()).and_then(|owner| {
            let idem = idem_of(ctx, o.idem.as_ref());
            self.write(ctx, idem, o.fence.as_ref(), |data| {
                Ok(Val::Bool(data.remove(&(owner, key)).is_some()))
            })
        });
        let r = r.map(|v| v == Val::Bool(true));
        self.deferred.finish(*self.mode.borrow(), r)
    }
    fn list(
        &self,
        ctx: &CallerContext,
        prefix: vkv::KvKey,
        opts: Option<vkv::ListOpts>,
    ) -> HostFuture<Result<vkv::Page, vkv::KvError>> {
        let o = opts.unwrap_or_default();
        let r = Self::owner(ctx, o.of.as_deref()).map(|owner| {
            let lim = usize::try_from(o.limit.unwrap_or(100)).unwrap_or(100);
            let keys: Vec<String> = self
                .data
                .borrow()
                .keys()
                .filter(|(own, k)| *own == owner && k.starts_with(&prefix))
                .map(|(_, k)| k.clone())
                .filter(|k| o.cursor.as_ref().is_none_or(|c| k > c))
                .take(lim.saturating_add(1))
                .collect();
            let more = keys.len() > lim;
            let page: Vec<String> = keys.iter().take(lim).cloned().collect();
            let cursor = if more { page.last().cloned() } else { None };
            vkv::Page { keys: page, cursor }
        });
        self.deferred.finish(*self.mode.borrow(), r)
    }
}

// ------------------------------------------------------------------------------------------------------------------
// HTTP, plugins, services
// ------------------------------------------------------------------------------------------------------------------

/// One request the fake egress saw: `(url, options, idempotency key)`.
pub type SeenRequest = (String, Option<vhttp::FetchOpts>, String);

/// A fake `egress`: records requests and answers 200 with a fixed body (or a scripted response).
#[derive(Debug, Default)]
pub struct FakeHttp {
    /// Requests seen.
    pub requests: RefCell<Vec<SeenRequest>>,
    /// Scripted `(status, body)` responses (FIFO); default `(200, "ok")`.
    pub responses: RefCell<VecDeque<(u16, String)>>,
}

impl FakeHttp {
    /// A new fake.
    pub fn new() -> Rc<Self> {
        Rc::new(Self::default())
    }
}

impl vhttp::Host<CallerContext> for FakeHttp {
    fn fetch(
        &self,
        ctx: &CallerContext,
        url: String,
        opts: Option<vhttp::FetchOpts>,
    ) -> HostFuture<Result<vhttp::Response, vhttp::HttpError>> {
        let idem = idem_of(ctx, opts.as_ref().and_then(|o| o.idem.as_ref()));
        self.requests.borrow_mut().push((url, opts, idem));
        let (status, body) = self
            .responses
            .borrow_mut()
            .pop_front()
            .unwrap_or((200, "ok".into()));
        ready(Ok(vhttp::Response {
            status,
            headers: Vec::new(),
            body: body.into_bytes(),
        }))
    }
}

/// A plugin or service method handler: arguments in, result bytes or a call error out.
pub type MethodFn = Rc<dyn Fn(&CallerContext, &[u8]) -> Result<Vec<u8>, CallError>>;

/// A fake plugin host: handlers per `(plugin, service, method)`, P3 dedupe on the idempotency key (one effect per
/// key), and fenced admission at the receiver when the call carries a fence.
#[derive(Default)]
pub struct FakePlugins {
    handlers: RefCell<BTreeMap<(String, String, String), MethodFn>>,
    dedupe: RefCell<BTreeMap<String, Result<Vec<u8>, CallError>>>,
    leases: Option<Rc<FakeLeases>>,
    /// Effects applied per idempotency key.
    pub effects: RefCell<BTreeMap<String, u32>>,
    /// Contexts seen (for P6 assertions) with the call options.
    pub contexts: RefCell<Vec<(CallerContext, Option<CallOpts>)>>,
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
    pub fn register(&self, plugin: &str, service: &str, method: &str, f: MethodFn) {
        self.handlers
            .borrow_mut()
            .insert((plugin.into(), service.into(), method.into()), f);
    }
}

impl vplugins::Host<CallerContext> for FakePlugins {
    fn call(
        &self,
        ctx: &CallerContext,
        target: vplugins::PluginTarget,
        method: String,
        args: Vec<u8>,
        opts: Option<CallOpts>,
    ) -> HostFuture<Result<Vec<u8>, CallError>> {
        self.contexts.borrow_mut().push((ctx.clone(), opts.clone()));
        let idem = idem_of(ctx, opts.as_ref().and_then(|o| o.idem.as_ref()));
        let r = (|| {
            if let Some(v) = self.dedupe.borrow().get(&idem) {
                return v.clone();
            }
            if let Some(f) = opts.as_ref().and_then(|o| o.fence.as_ref()) {
                let admitted = self
                    .leases
                    .as_ref()
                    .is_some_and(|l| l.admit(ctx.resource(), f, ctx.entity()));
                if !admitted {
                    return Err(CallError::StaleLease);
                }
            }
            let h = self
                .handlers
                .borrow()
                .get(&(
                    target.plugin.clone(),
                    target.service.clone(),
                    method.clone(),
                ))
                .cloned()
                .ok_or(CallError::Unavailable)?;
            let v = h(ctx, &args);
            let mut effects = self.effects.borrow_mut();
            let n = effects.entry(idem.clone()).or_default();
            *n = n.saturating_add(1);
            drop(effects);
            self.dedupe.borrow_mut().insert(idem.clone(), v.clone());
            v
        })();
        self.deferred.finish(*self.mode.borrow(), r)
    }
}

/// A fake service runtime: handlers per `(resource, service, method)` and CallId dedupe (SR5).
#[derive(Default)]
pub struct FakeServices {
    handlers: RefCell<BTreeMap<(String, String, String), MethodFn>>,
    dedupe: RefCell<BTreeMap<String, Result<Vec<u8>, CallError>>>,
    /// Effects per idempotency key.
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
    pub fn register(&self, resource: &str, service: &str, method: &str, f: MethodFn) {
        self.handlers
            .borrow_mut()
            .insert((resource.into(), service.into(), method.into()), f);
    }
}

impl vservices::Host<CallerContext> for FakeServices {
    fn call(
        &self,
        ctx: &CallerContext,
        target: vservices::ServiceTarget,
        method: vservices::MethodName,
        args: Vec<u8>,
        opts: Option<CallOpts>,
    ) -> HostFuture<Result<Vec<u8>, CallError>> {
        let idem = idem_of(ctx, opts.as_ref().and_then(|o| o.idem.as_ref()));
        let r = (|| {
            if let Some(v) = self.dedupe.borrow().get(&idem) {
                return v.clone();
            }
            let h = self
                .handlers
                .borrow()
                .get(&(
                    target.resource.clone(),
                    target.service.clone(),
                    method.clone(),
                ))
                .cloned()
                .ok_or(CallError::Unavailable)?;
            let v = h(ctx, &args);
            let mut effects = self.effects.borrow_mut();
            let n = effects.entry(idem.clone()).or_default();
            *n = n.saturating_add(1);
            drop(effects);
            self.dedupe.borrow_mut().insert(idem.clone(), v.clone());
            v
        })();
        ready(r)
    }
}

// ------------------------------------------------------------------------------------------------------------------
// Net, cluster
// ------------------------------------------------------------------------------------------------------------------

/// Where a fake net emit went.
#[derive(Debug, Clone, PartialEq)]
pub enum Sent {
    /// `emitTo(player)`.
    Player(u64),
    /// `emitArea(space, set, area)`.
    Area(u64, String, String),
    /// `emitSpace(space)`.
    Space(u64),
    /// `emitNear(origin, radius)`.
    Near(u64, f32),
    /// Client → server `emit`.
    Server,
}

/// A fake gateway (server side) and session (client side): records emits.
#[derive(Debug, Default)]
pub struct FakeNet {
    /// `(resource, target, schema, payload)`.
    pub sent: RefCell<Vec<(ResourceId, Sent, String, Val)>>,
}

impl FakeNet {
    /// A new fake.
    pub fn new() -> Rc<Self> {
        Rc::new(Self::default())
    }
    fn push(&self, ctx: &CallerContext, t: Sent, schema: String, payload: Val) {
        self.sent
            .borrow_mut()
            .push((ctx.resource().clone(), t, schema, payload));
    }
}

impl vnets::Host<CallerContext> for FakeNet {
    fn emit_to(&self, ctx: &CallerContext, player: vcore::PlayerId, schema: String, payload: Val) {
        self.push(ctx, Sent::Player(player.0), schema, payload);
    }
    fn emit_area(
        &self,
        ctx: &CallerContext,
        space: vserver::SpaceRef,
        set: String,
        area: String,
        schema: String,
        payload: Val,
    ) {
        self.push(ctx, Sent::Area(space.id.0, set, area), schema, payload);
    }
    fn emit_space(
        &self,
        ctx: &CallerContext,
        space: vserver::SpaceRef,
        schema: String,
        payload: Val,
    ) {
        self.push(ctx, Sent::Space(space.id.0), schema, payload);
    }
    fn emit_near(
        &self,
        ctx: &CallerContext,
        origin: vcore::EntityId,
        radius: f32,
        schema: String,
        payload: Val,
    ) {
        self.push(ctx, Sent::Near(origin.0, radius), schema, payload);
    }
}

impl vnetc::Host<CallerContext> for FakeNet {
    fn emit(&self, ctx: &CallerContext, schema: String, payload: Val) {
        self.push(ctx, Sent::Server, schema, payload);
    }
}

/// A fake cluster bus: records publishes.
#[derive(Debug, Default)]
pub struct FakeCluster {
    /// `(resource, schema, payload)`.
    pub published: RefCell<Vec<(ResourceId, String, Val)>>,
}

impl vcluster::Host<CallerContext> for FakeCluster {
    fn publish(&self, ctx: &CallerContext, schema: String, payload: Val) {
        self.published
            .borrow_mut()
            .push((ctx.resource().clone(), schema, payload));
    }
}

// ------------------------------------------------------------------------------------------------------------------
// A toy entity world and the entity directory
// ------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct FakeEntity {
    kind: vent::EntityKind,
    pos: vcore::Vec3,
    heading: f32,
    owner: Option<vcore::PlayerId>,
}

/// A toy entity world (`vn:entities/entities`): every entity this executor spawned is authoritative here.
#[derive(Debug, Default)]
pub struct FakeWorld {
    next: RefCell<u64>,
    entities: RefCell<BTreeMap<u64, FakeEntity>>,
}

impl FakeWorld {
    /// An empty world.
    pub fn new() -> Rc<Self> {
        Rc::new(Self::default())
    }
    /// Entities alive.
    pub fn len(&self) -> usize {
        self.entities.borrow().len()
    }
    /// Whether no entity is alive.
    pub fn is_empty(&self) -> bool {
        self.entities.borrow().is_empty()
    }
}

impl vent::Host<CallerContext> for FakeWorld {
    fn spawn(
        &self,
        _ctx: &CallerContext,
        kind: vent::EntityKind,
        pos: vcore::Vec3,
        opts: vent::SpawnOpts,
    ) -> Result<vcore::EntityId, vent::EntityError> {
        let id = self.next.borrow().saturating_add(1);
        *self.next.borrow_mut() = id;
        self.entities.borrow_mut().insert(
            id,
            FakeEntity {
                kind,
                pos,
                heading: opts.heading.unwrap_or(0.0),
                owner: opts.owner,
            },
        );
        Ok(vcore::EntityId(id))
    }
    fn despawn(&self, _ctx: &CallerContext, e: vcore::EntityId) -> Result<(), vent::EntityError> {
        self.entities
            .borrow_mut()
            .remove(&e.0)
            .map(|_| ())
            .ok_or(vent::EntityError::NotFound)
    }
    fn exists(&self, _ctx: &CallerContext, e: vcore::EntityId) -> bool {
        self.entities.borrow().contains_key(&e.0)
    }
    fn is_authority(&self, _ctx: &CallerContext, e: vcore::EntityId) -> bool {
        self.entities.borrow().contains_key(&e.0)
    }
    fn kind_of(&self, _ctx: &CallerContext, e: vcore::EntityId) -> Option<vent::EntityKind> {
        self.entities.borrow().get(&e.0).map(|x| x.kind)
    }
    fn position(
        &self,
        _ctx: &CallerContext,
        e: vcore::EntityId,
    ) -> Result<vcore::Vec3, vent::EntityError> {
        self.entities
            .borrow()
            .get(&e.0)
            .map(|x| x.pos.clone())
            .ok_or(vent::EntityError::NotFound)
    }
    fn set_position(
        &self,
        _ctx: &CallerContext,
        e: vcore::EntityId,
        pos: vcore::Vec3,
    ) -> Result<(), vent::EntityError> {
        match self.entities.borrow_mut().get_mut(&e.0) {
            Some(x) => {
                x.pos = pos;
                Ok(())
            }
            None => Err(vent::EntityError::NotFound),
        }
    }
    fn heading(&self, _ctx: &CallerContext, e: vcore::EntityId) -> Result<f32, vent::EntityError> {
        self.entities
            .borrow()
            .get(&e.0)
            .map(|x| x.heading)
            .ok_or(vent::EntityError::NotFound)
    }
    fn set_heading(
        &self,
        _ctx: &CallerContext,
        e: vcore::EntityId,
        deg: f32,
    ) -> Result<(), vent::EntityError> {
        match self.entities.borrow_mut().get_mut(&e.0) {
            Some(x) => {
                x.heading = deg;
                Ok(())
            }
            None => Err(vent::EntityError::NotFound),
        }
    }
    fn owner(&self, _ctx: &CallerContext, e: vcore::EntityId) -> Option<vcore::PlayerId> {
        self.entities.borrow().get(&e.0).and_then(|x| x.owner)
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

// ------------------------------------------------------------------------------------------------------------------
// Everything wired together
// ------------------------------------------------------------------------------------------------------------------

/// Every fake, sharing one lease authority.
#[derive(Debug)]
pub struct ApiFakes {
    /// P9.
    pub kv: Rc<FakeKv>,
    /// P4.
    pub leases: Rc<FakeLeases>,
    /// P7.
    pub http: Rc<FakeHttp>,
    /// P8.
    pub plugins: Rc<FakePlugins>,
    /// Resource services.
    pub services: Rc<FakeServices>,
    /// Gateway and client session.
    pub net: Rc<FakeNet>,
    /// Cluster messages.
    pub cluster: Rc<FakeCluster>,
    /// Entities.
    pub world: Rc<FakeWorld>,
    /// Entity directory.
    pub entities: Rc<FakeEntities>,
}

impl Default for ApiFakes {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiFakes {
    /// Fresh fakes.
    pub fn new() -> Self {
        let leases = FakeLeases::new();
        Self {
            kv: FakeKv::new(Some(leases.clone())),
            plugins: FakePlugins::new(Some(leases.clone())),
            leases,
            http: FakeHttp::new(),
            services: FakeServices::new(),
            net: FakeNet::new(),
            cluster: Rc::new(FakeCluster::default()),
            world: FakeWorld::new(),
            entities: FakeEntities::new(),
        }
    }
    /// A host set with every fake in its generated slot.
    pub fn hosts(&self) -> Hosts {
        let mut h = Hosts::default();
        h.api.kv_kv = Some(self.kv.clone());
        h.api.leases_leases = Some(self.leases.clone());
        h.api.http_http = Some(self.http.clone());
        h.api.services_plugins = Some(self.plugins.clone());
        h.api.services_services = Some(self.services.clone());
        h.api.net_server = Some(self.net.clone());
        h.api.net_client = Some(self.net.clone());
        h.api.events_cluster = Some(self.cluster.clone());
        h.api.entities_entities = Some(self.world.clone());
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calls::{Decoded, HostCalls, decode, encode};
    use crate::host::{CompletionQueue, TraceId};
    use crate::idem::CallIdGen;
    use crate::scheduler::PendingId;
    use crate::side::Side;
    use vn_api::kv::kv::Host as _;
    use vn_api::leases::leases::Host as _;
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

    /// Runs a ready host future to its value.
    fn now<T: Send + 'static>(f: HostFuture<T>) -> T {
        let pool = HostCalls::new();
        let q = CompletionQueue::new();
        let (tx, rx) = std::sync::mpsc::channel();
        pool.start(
            PendingId(1),
            Box::pin(async move {
                let v = f.await;
                let _ = tx.send(v);
                Ok(Val::Nil)
            }),
            &q,
        );
        assert_eq!(
            decode(q.drain().pop().unwrap().1),
            Decoded::Finished(true, crate::value::Value::Nil)
        );
        let _ = encode(Ok(Val::Nil));
        rx.recv().unwrap()
    }

    #[test]
    fn split_holder_exactly_one_fenced_write_lands() {
        let mut ids_gen = CallIdGen::new(1);
        let r = ResourceId::new("heist").unwrap();
        let f = ApiFakes::new();
        let base = SpaceRef::BASE;
        let layer = SpaceRef::new(SpaceId::new(5).unwrap(), SpaceKind::Layer).unwrap();
        let (a, b) = (EntityId::new(1).unwrap(), EntityId::new(2).unwrap());
        f.leases.place(a, base);
        f.leases.place(b, base);
        let lease = now(f.leases.acquire(
            &ctx(&mut ids_gen, &r, Some(a), Some(base)),
            "vault".into(),
            vleases::AcquireOpts {
                holder: vleases::Holder {
                    scene: Some(vec![vcore::EntityId(1), vcore::EntityId(2)]),
                    entity: None,
                },
                ttl_s: 60,
                cooldown_s: None,
            },
        ))
        .unwrap();
        // The holder is split: b is forced into a layer copy. Both attempt the same fenced write.
        f.leases.place(b, layer);
        let mut write = |e, s| {
            let c = ctx(&mut ids_gen, &r, Some(e), Some(s));
            now(f.kv.set(
                &c,
                "loot".into(),
                b"1".to_vec(),
                Some(vkv::WriteOpts {
                    fence: Some(lease.clone()),
                    ..vkv::WriteOpts::default()
                }),
            ))
        };
        assert!(write(a, base).is_ok());
        assert_eq!(write(b, layer), Err(vkv::KvError::StaleLease));
        assert_eq!(*f.kv.writes_applied.borrow(), 1);
    }

    #[test]
    fn retried_write_has_one_effect() {
        let mut ids_gen = CallIdGen::new(2);
        let r = ResourceId::new("prefs").unwrap();
        let kv = FakeKv::new(None);
        let c = ctx(&mut ids_gen, &r, None, None);
        let first = now(kv.set(&c, "k".into(), b"v".to_vec(), None));
        let retry = now(kv.set(&c, "k".into(), b"v".to_vec(), None));
        assert_eq!(first, retry);
        assert_eq!(*kv.writes_applied.borrow(), 1);
        assert_eq!(kv.peek(&r, "k").as_deref(), Some(&b"v"[..]));
    }
}
