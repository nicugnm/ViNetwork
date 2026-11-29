// SPDX-License-Identifier: MIT OR Apache-2.0
//! The executor: one per sim, service or client executor, hosting one VM per (resource, unit) (contracts A6).
//!
//! It is VM-agnostic: a [`VmFactory`] creates [`ScriptVm`]s (Luau in `vn-runtime-luau`, fakes in tests) and VMs call
//! back through [`ExecutorServices`] for everything that crosses a VM boundary (scheduler waits and timers, local
//! events, exports, entity timers, server → client emits, logs). The executor owns:
//!
//! - **Loading** (ADR-0004 §g): API version, capability binding per side, the `script.eval` gate (provenance), the
//!   world-level `script.eval` ⟂ `http` policy, budget registration, dependency order; unload stops dependents first.
//! - **Containment** (ADR-0001 I1): every entry runs under `catch_unwind`; a host-function panic or a panicking VM
//!   taints the VM.
//! - **Taint-and-restart** (A6, SR11): when an entry faults, every VM that ran in that entry (nested export and
//!   local-event callees included) is tainted; when a scope (a Cell tick or a service turn) faults, every VM that ran
//!   in the scope is tainted. A tainted VM is dropped (its heap is never reused), its coroutines and local timers are
//!   cancelled, and a fresh VM is started through the reload path: `resource.start`, then
//!   `entity.arrived{reason: "recovered"}` for the executor's entities carrying the resource's components. Entity
//!   timers, components and records survive. Repeats suspend the resource.
//! - **Budgets** (contracts §5.10): per-entry deadlines, deferral and throttling of deferrable work, kill strikes,
//!   memory-pressure victims, the resource monitor.
//! - **Hot reload** (contracts §5.6): compile first (a failed compile keeps the old version), `beforeReload` (≤64 KB),
//!   stop, fresh VM, start with the saved state, batched `entity.arrived{reload}`, held events released (≤500 ms).

use core::time::Duration;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::{Rc, Weak};
use std::sync::Arc;

use vn_types::{EntityId, NodeId, PlayerId, ResourceId, SessionId, SpaceRef};

use crate::budget::{Admission, BudgetLedger, StrikeVerdict, memory_victim};
use crate::bundle::{Bundle, ModulePath};
use crate::capability::{Approval, Capability, EffectiveCaps, PolicyEntry, check_world_policy};
use crate::ceiling::{NativeDecl, NativeTable};
use crate::error::{ErrorKind, VnError, truncate_utf8};
use crate::events::{ArrivedReason, EventBus, HookName, NetTarget, arrived_payload};
use crate::exports::{Caller, ExportDecl, ExportRegistry};
use crate::graph;
use crate::host::{
    Attested, CallerContext, Clock, CompletionQueue, CompletionSink, EntityDirectory, Hosts,
    PendingIds, Receipt, TraceId,
};
use crate::idem::{CallId, CallIdGen, TokenBucket};
use crate::limits::LOG_LINE_MAX_BYTES;
use crate::manifest::{ApiVersion, ConfigValue, Manifest};
use crate::monitor::{MonitorRow, ResourceMonitor};
use crate::provenance::{EvalPolicy, ProvenanceRecord, PublisherId, check_eval, classify};
use crate::reload::{EventHold, check_before_reload, check_escalation};
use crate::scheduler::{
    EntityTimers, Scheduler, SchedulerCounters, TaskId, TimerId, VmKey, WaitFor, Wake,
};
use crate::schema::EventSchema;
use crate::side::{Profile, Side, VmUnit};
use crate::value::Value;

// ------------------------------------------------------------------------------------------------------------------
// The VM contract
// ------------------------------------------------------------------------------------------------------------------

/// Who and what an entry acts for (P6 asserted context, §5.14 Q1 attribution).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EntryContext {
    /// The acting player.
    pub player: Option<PlayerId>,
    /// The triggering session.
    pub session: Option<SessionId>,
    /// The acting entity.
    pub entity: Option<EntityId>,
    /// The entity's Space.
    pub space: Option<SpaceRef>,
    /// The gateway receipt of an `@vn attest` event (forwarded on calls).
    pub receipt: Option<Receipt>,
    /// Host-verified attestation (service runtime / plugin host only).
    pub attested: Option<Attested>,
}

/// One entry into a VM.
#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    /// Load the entry module and fire `resource.start` (with the `beforeReload` state on a reload).
    Start {
        /// State saved by the previous version's `resource.beforeReload`.
        saved: Option<Value>,
    },
    /// `resource.stop`.
    Stop,
    /// `resource.beforeReload`: returns the state to hand over.
    BeforeReload,
    /// Any other lifecycle hook.
    Hook {
        /// The hook.
        hook: HookName,
        /// Its payload.
        payload: Value,
        /// Context.
        ctx: EntryContext,
    },
    /// A local event from another resource.
    LocalEvent {
        /// Declaring resource.
        owner: ResourceId,
        /// Event name.
        name: String,
        /// Payload (validated).
        payload: Value,
    },
    /// A client → server event (validated by the bus, not authorized).
    NetEvent {
        /// Event name (declared by this resource).
        name: String,
        /// Sender.
        player: PlayerId,
        /// Payload.
        payload: Value,
        /// Context (player, session, receipt).
        ctx: EntryContext,
    },
    /// A named entity timer fired.
    EntityTimer {
        /// The entity.
        entity: EntityId,
        /// Timer name.
        name: String,
        /// Payload.
        payload: Vec<u8>,
    },
    /// A scheduler wake (task resume or VM-local timer).
    Wake(Wake),
    /// An export call.
    Export {
        /// Export name.
        name: String,
        /// Arguments.
        args: Value,
        /// Calling resource.
        caller: ResourceId,
    },
}

/// Limits of one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryLimits {
    /// Hard deadline (script time plus host work charged to it).
    pub deadline: Duration,
    /// Deterministic fuel: interrupt checks allowed (ADR-0004 §j test mode), if set.
    pub fuel: Option<u64>,
}

/// How an entry ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryStatus {
    /// Completed (or yielded).
    Ok,
    /// A script error (caught; the VM is fine).
    ScriptError(String),
    /// Killed by the CPU deadline.
    Killed,
    /// Hit the memory ceiling.
    OutOfMemory,
    /// A host function panicked or the VM faulted: the VM is tainted.
    HostFault(String),
}

/// The result of one entry.
#[derive(Debug, Clone, PartialEq)]
pub struct EntryOutcome {
    /// Status.
    pub status: EntryStatus,
    /// Returned value (exports, `beforeReload`).
    pub value: Option<Value>,
    /// CPU used (script plus charged host work).
    pub cpu: Duration,
}

impl EntryOutcome {
    /// A successful outcome.
    pub fn ok(value: Option<Value>, cpu: Duration) -> Self {
        Self {
            status: EntryStatus::Ok,
            value,
            cpu,
        }
    }
}

/// A script VM (one per (resource, unit) per executor).
pub trait ScriptVm {
    /// The VM generation it serves.
    fn key(&self) -> &VmKey;
    /// Runs one entry.
    fn run(&mut self, entry: Entry, limits: EntryLimits) -> EntryOutcome;
    /// Current heap.
    fn used_memory(&self) -> usize;
    /// Whether a host function panicked under it (contracts A6).
    fn is_tainted(&self) -> bool;
}

/// Everything a VM is created with.
pub struct VmSpec {
    /// Its key (resource, unit, fresh generation).
    pub key: VmKey,
    /// The manifest.
    pub manifest: Rc<Manifest>,
    /// The sources.
    pub bundle: Bundle,
    /// The Luau entry module.
    pub entry: ModulePath,
    /// Bound capabilities.
    pub caps: EffectiveCaps,
    /// `script.eval` policy, if granted.
    pub eval: Option<EvalPolicy>,
    /// Heap ceiling (the allocator limit).
    pub memory_limit: usize,
    /// Host primitives (only granted ones are present).
    pub hosts: Hosts,
    /// Back-channel to the executor.
    pub services: Weak<dyn ExecutorServices>,
    /// Effective config values.
    pub config: BTreeMap<String, ConfigValue>,
    /// This node.
    pub node: NodeId,
    /// Profile.
    pub profile: Profile,
    /// The resource's declared dependencies.
    pub dependencies: BTreeSet<ResourceId>,
    /// Natives this VM may invoke (client side; filtered by the client ceiling and its capabilities).
    pub natives: NativeTable,
}

/// Creates VMs.
pub trait VmFactory {
    /// Compiles and instantiates a VM (without running anything).
    fn create(&self, spec: VmSpec) -> Result<Box<dyn ScriptVm>, VnError>;
}

/// Script log levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// Info.
    Info,
    /// Warning.
    Warn,
    /// Error.
    Error,
}

/// What VMs may ask of their executor while running.
pub trait ExecutorServices {
    /// Monotonic now.
    fn now(&self) -> Duration;
    /// Wall clock (Unix ms).
    fn wall_ms(&self) -> u64;
    /// Current tick.
    fn tick(&self) -> u64;
    /// A new CallId.
    fn next_call_id(&self) -> CallId;
    /// A new trace id.
    fn next_trace(&self) -> TraceId;
    /// The pending-id allocator.
    fn pending_ids(&self) -> PendingIds;
    /// Where hosts deliver completions.
    fn completion_sink(&self) -> Arc<dyn CompletionSink>;
    /// A task waits.
    fn wait(&self, vm: &VmKey, task: TaskId, wait: WaitFor);
    /// Arms a VM-local timer.
    fn arm_timer(&self, vm: &VmKey, timer: TimerId, after: Duration, period: Option<Duration>);
    /// Cancels a VM-local timer.
    fn cancel_timer(&self, vm: &VmKey, timer: TimerId);
    /// `timers.every(e, ms, name, payload)`.
    fn entity_timer(
        &self,
        resource: &ResourceId,
        entity: EntityId,
        name: &str,
        period: Duration,
        payload: Vec<u8>,
    ) -> Result<(), VnError>;
    /// Cancels an entity timer.
    fn cancel_entity_timer(&self, resource: &ResourceId, entity: EntityId, name: &str) -> bool;
    /// Registers a local-event listener.
    fn listen_local(&self, listener: &VmKey, owner: &ResourceId, name: &str)
    -> Result<(), VnError>;
    /// Emits a local event: delivers to other listening resources now and returns whether the emitter listens
    /// itself (the VM then runs its own handlers inline).
    fn emit_local(
        &self,
        emitter: &VmKey,
        owner: &ResourceId,
        name: &str,
        payload: Value,
        remaining: Duration,
    ) -> Result<bool, VnError>;
    /// Declares an export of the calling resource.
    fn declare_export(&self, owner: &VmKey, decl: ExportDecl) -> Result<(), VnError>;
    /// Calls another resource's export (synchronously, by value).
    fn call_export(
        &self,
        caller: &VmKey,
        owner: &ResourceId,
        name: &str,
        args: Value,
        remaining: Duration,
    ) -> Result<Value, VnError>;
    /// The exports `owner` declares.
    fn export_names(&self, owner: &ResourceId) -> Vec<String>;
    /// Server → client emit (validated, rate-limited, then handed to the net host).
    fn emit_net(
        &self,
        ctx: &CallerContext,
        target: NetTarget,
        event: &str,
        payload: Value,
    ) -> Result<(), VnError>;
    /// A script log line (rate-limited, truncated).
    fn log(&self, resource: &ResourceId, level: LogLevel, message: &str);
    /// Counts one host call.
    fn count_host_call(&self, resource: &ResourceId);
}

// ------------------------------------------------------------------------------------------------------------------
// Configuration and loading
// ------------------------------------------------------------------------------------------------------------------

/// Executor configuration.
#[derive(Debug, Clone)]
pub struct ExecutorConfig {
    /// The side this executor runs.
    pub side: Side,
    /// This node.
    pub node: NodeId,
    /// Profile.
    pub profile: Profile,
    /// The host's API (major, maximum minor).
    pub host_api: ApiVersion,
    /// The world's operator (provenance classification).
    pub operator: PublisherId,
    /// CallId generator seed (fixed in test mode).
    pub call_id_seed: u64,
    /// Deterministic fuel per entry (test mode), if any.
    pub fuel: Option<u64>,
    /// The adapter build's natives with their safety classes (client executors; empty elsewhere). Each client VM
    /// gets the subset its capabilities allow under the client ceiling (contracts §5.12).
    pub natives: Vec<NativeDecl>,
}

/// One resource to load.
#[derive(Debug, Clone)]
pub struct LoadRequest {
    /// Validated manifest.
    pub manifest: Manifest,
    /// Sources.
    pub bundle: Bundle,
    /// World-config approval.
    pub approval: Approval,
    /// Verified provenance record, if any.
    pub provenance: Option<ProvenanceRecord>,
    /// World-config overrides of `[config]` entries.
    pub config: BTreeMap<String, ConfigValue>,
    /// Typed events the resource declares (TODO(M2-idl): from its WIT schema).
    pub events: Vec<EventSchema>,
}

/// Loading failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoadError {
    /// The resource targets a newer API minor or another major.
    #[error("{0} needs API {1}, host offers {2}")]
    Api(ResourceId, ApiVersion, ApiVersion),
    /// Dependencies did not resolve.
    #[error(transparent)]
    Graph(#[from] graph::GraphError),
    /// Capabilities not approved.
    #[error("{0}: {1}")]
    Capabilities(ResourceId, String),
    /// The world-level policy refused the combination (contracts §5.12, RES-14).
    #[error("policy: {0}")]
    Policy(String),
    /// Budget registration failed.
    #[error("{0}: {1}")]
    Budget(ResourceId, String),
    /// A config override is invalid.
    #[error("{0}: config {1}: {2}")]
    Config(ResourceId, String, String),
    /// The VM could not be created (compile error, missing entry).
    #[error("{0}: {1}")]
    Vm(ResourceId, String),
    /// Already loaded.
    #[error("{0} is already loaded")]
    Duplicate(ResourceId),
    /// Not loaded.
    #[error("{0} is not loaded")]
    Unknown(ResourceId),
    /// A reload refused (escalation).
    #[error("{0}: {1}")]
    Reload(ResourceId, String),
}

/// What a reload did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadReport {
    /// Whether `beforeReload` state was handed over.
    pub state_carried: bool,
    /// Entities that got `entity.arrived{reload}`.
    pub arrived: usize,
    /// Held events delivered.
    pub delivered: usize,
    /// Held events dropped (older than 500 ms).
    pub dropped: u64,
}

/// What a restart did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartReport {
    /// The resource.
    pub resource: ResourceId,
    /// The unit.
    pub unit: VmUnit,
    /// The new generation.
    pub generation: u64,
    /// Entities that got `entity.arrived{recovered}`.
    pub recovered: usize,
    /// The restart suspended the resource (repeats).
    pub suspended: bool,
}

#[derive(Debug, Clone)]
enum HeldEvent {
    Net {
        name: String,
        player: PlayerId,
        payload: Value,
        ctx: EntryContext,
    },
}

struct Slot {
    key: VmKey,
    vm: RefCell<Box<dyn ScriptVm>>,
    faulted: Cell<bool>,
}

struct Loaded {
    manifest: Rc<Manifest>,
    bundle: Bundle,
    approval: Approval,
    caps: EffectiveCaps,
    eval: Option<EvalPolicy>,
    config: BTreeMap<String, ConfigValue>,
    events: Vec<EventSchema>,
    units: BTreeMap<VmUnit, Rc<Slot>>,
    hold: Option<EventHold<HeldEvent>>,
    suspended: bool,
}

struct State {
    bus: EventBus,
    exports: ExportRegistry,
    scheduler: Scheduler,
    entity_timers: EntityTimers,
    ledger: BudgetLedger,
    monitor: ResourceMonitor,
    logs: VecDeque<(ResourceId, LogLevel, String)>,
    log_rates: BTreeMap<ResourceId, TokenBucket>,
    order: Vec<ResourceId>,
    deferred: VecDeque<(VmKey, Entry)>,
    restarts: Vec<RestartReport>,
}

/// Lines of script logs kept for inspection (`[INVENTED]`).
const LOG_RING: usize = 1000;

struct Core {
    cfg: ExecutorConfig,
    factory: Box<dyn VmFactory>,
    hosts: Hosts,
    clock: Rc<dyn Clock>,
    entities: Rc<dyn EntityDirectory>,
    completions: CompletionQueue,
    pending_ids: PendingIds,
    call_ids: RefCell<CallIdGen>,
    traces: Cell<u128>,
    generation: Cell<u64>,
    state: RefCell<State>,
    resources: RefCell<BTreeMap<ResourceId, Loaded>>,
    touched: RefCell<BTreeSet<(ResourceId, VmUnit)>>,
    scope: RefCell<Option<BTreeSet<(ResourceId, VmUnit)>>>,
    depth: Cell<u32>,
    me: Weak<Core>,
}

/// The executor (see the module docs).
pub struct Executor {
    core: Rc<Core>,
}

/// Maximum nesting of synchronous cross-VM calls (exports, local events) (`[INVENTED]`).
pub const MAX_CALL_DEPTH: u32 = 16;

/// CPU deadline of lifecycle entries (start, stop, beforeReload), which run module top-level code
/// (`[INVENTED]`: the service-executor entry budget of contracts §5.10).
pub const LIFECYCLE_DEADLINE: Duration = Duration::from_millis(250);

impl Executor {
    /// A new executor.
    pub fn new(
        cfg: ExecutorConfig,
        factory: Box<dyn VmFactory>,
        hosts: Hosts,
        clock: Rc<dyn Clock>,
        entities: Rc<dyn EntityDirectory>,
    ) -> Self {
        let side = cfg.side;
        let seed = cfg.call_id_seed;
        let core = Rc::new_cyclic(|me| Core {
            cfg,
            factory,
            hosts,
            clock,
            entities,
            completions: CompletionQueue::new(),
            pending_ids: PendingIds::new(),
            call_ids: RefCell::new(CallIdGen::new(seed)),
            traces: Cell::new(u128::from(seed)),
            generation: Cell::new(0),
            state: RefCell::new(State {
                bus: EventBus::new(),
                exports: ExportRegistry::new(),
                scheduler: Scheduler::new(),
                entity_timers: EntityTimers::new(),
                ledger: BudgetLedger::new(side),
                monitor: ResourceMonitor::new(),
                logs: VecDeque::new(),
                log_rates: BTreeMap::new(),
                order: Vec::new(),
                deferred: VecDeque::new(),
                restarts: Vec::new(),
            }),
            resources: RefCell::new(BTreeMap::new()),
            touched: RefCell::new(BTreeSet::new()),
            scope: RefCell::new(None),
            depth: Cell::new(0),
            me: me.clone(),
        });
        Self { core }
    }

    /// The executor's side.
    pub fn side(&self) -> Side {
        self.core.cfg.side
    }

    /// Loads a world's resources in dependency order, after checking the world-level policy over all of them.
    pub fn load_world(&self, requests: Vec<LoadRequest>) -> Result<Vec<ResourceId>, LoadError> {
        let manifests: Vec<&Manifest> = requests.iter().map(|r| &r.manifest).collect();
        let plan = graph::resolve(&manifests, &BTreeMap::new())?;
        self.check_policy(&requests.iter().collect::<Vec<_>>())?;
        let mut by_name: BTreeMap<ResourceId, LoadRequest> = requests
            .into_iter()
            .map(|r| (r.manifest.name.clone(), r))
            .collect();
        let mut loaded = Vec::new();
        for id in plan.start {
            if let Some(req) = by_name.remove(&id) {
                self.load(req)?;
                loaded.push(id);
            }
        }
        Ok(loaded)
    }

    fn check_policy(&self, extra: &[&LoadRequest]) -> Result<(), LoadError> {
        let res = self.core.resources.borrow();
        let mut owned: Vec<(ResourceId, BTreeSet<ResourceId>, BTreeSet<Capability>)> = res
            .iter()
            .filter(|(id, _)| !extra.iter().any(|r| &r.manifest.name == *id))
            .map(|(id, l)| {
                (
                    id.clone(),
                    l.manifest.dependencies.keys().cloned().collect(),
                    l.manifest.request.capabilities.clone(),
                )
            })
            .collect();
        owned.extend(extra.iter().map(|r| {
            (
                r.manifest.name.clone(),
                r.manifest.dependencies.keys().cloned().collect(),
                r.manifest.request.capabilities.clone(),
            )
        }));
        let entries: Vec<PolicyEntry<'_>> = owned
            .iter()
            .map(|(id, deps, caps)| PolicyEntry {
                resource: id,
                dependencies: deps,
                capabilities: caps,
            })
            .collect();
        let violations = check_world_policy(&entries);
        if let Some(v) = violations.first() {
            return Err(LoadError::Policy(v.to_string()));
        }
        Ok(())
    }

    /// Loads one resource: binds capabilities, checks policy, registers its budget, creates its VMs for this
    /// executor's side and runs `resource.start`. Its dependencies must already be loaded.
    pub fn load(&self, req: LoadRequest) -> Result<(), LoadError> {
        let core = &self.core;
        let m = &req.manifest;
        let id = m.name.clone();
        if core.resources.borrow().contains_key(&id) {
            return Err(LoadError::Duplicate(id));
        }
        if !m.api.supported_by(core.cfg.host_api) {
            return Err(LoadError::Api(id, m.api, core.cfg.host_api));
        }
        for dep in m.dependencies.keys() {
            if !core.resources.borrow().contains_key(dep) {
                return Err(LoadError::Graph(graph::GraphError::Missing {
                    resource: id.clone(),
                    dependency: dep.clone(),
                }));
            }
        }
        self.check_policy(&[&req])?;
        let side = core.cfg.side;
        let caps = EffectiveCaps::bind(side, &m.request, &req.approval, core.cfg.profile)
            .map_err(|e| LoadError::Capabilities(id.clone(), e.to_string()))?;
        let class = classify(req.provenance.as_ref(), &core.cfg.operator);
        let eval = check_eval(side, &caps, core.cfg.profile, class).ok();
        let mut config = BTreeMap::new();
        for (k, entry) in &m.config {
            let v = match req.config.get(k) {
                Some(v) => {
                    entry
                        .validate(v)
                        .map_err(|e| LoadError::Config(id.clone(), k.clone(), e))?;
                    v.clone()
                }
                None => entry.default.clone(),
            };
            config.insert(k.clone(), v);
        }
        if let Some(k) = req.config.keys().find(|k| !m.config.contains_key(*k)) {
            return Err(LoadError::Config(
                id.clone(),
                k.clone(),
                "unknown entry".into(),
            ));
        }
        core.state
            .borrow_mut()
            .ledger
            .register(&id, m.budget)
            .map_err(|e| LoadError::Budget(id.clone(), e.to_string()))?;
        let units = units_for(side, m);
        let loaded = Loaded {
            manifest: Rc::new(req.manifest.clone()),
            bundle: req.bundle.clone(),
            approval: req.approval.clone(),
            caps: caps.clone(),
            eval,
            config,
            events: req.events.clone(),
            units: BTreeMap::new(),
            hold: None,
            suspended: false,
        };
        {
            let mut st = core.state.borrow_mut();
            for e in &req.events {
                st.bus.declare(&id, e.clone());
            }
            st.monitor
                .set_capabilities(&id, caps.iter().cloned().collect());
        }
        core.resources.borrow_mut().insert(id.clone(), loaded);
        let mut created = Vec::new();
        for unit in units {
            match core.create_vm(&id, &unit) {
                Ok(slot) => {
                    if let Some(l) = core.resources.borrow_mut().get_mut(&id) {
                        l.units.insert(unit.clone(), slot.clone());
                    }
                    created.push(slot);
                }
                Err(e) => {
                    core.forget(&id);
                    return Err(LoadError::Vm(id, e.message().to_owned()));
                }
            }
        }
        core.state.borrow_mut().order.push(id.clone());
        for slot in created {
            let out = core.top_level(&slot, Entry::Start { saved: None }, None);
            if let EntryStatus::ScriptError(e) | EntryStatus::HostFault(e) = &out.status {
                core.log(&id, LogLevel::Error, &format!("resource.start failed: {e}"));
            }
        }
        Ok(())
    }

    /// Stops a resource and every resource that depends on it (dependents first). Returns the stop order.
    pub fn unload(&self, id: &ResourceId) -> Result<Vec<ResourceId>, LoadError> {
        let core = &self.core;
        if !core.resources.borrow().contains_key(id) {
            return Err(LoadError::Unknown(id.clone()));
        }
        let manifests: Vec<Rc<Manifest>> = core
            .resources
            .borrow()
            .values()
            .map(|l| l.manifest.clone())
            .collect();
        let refs: Vec<&Manifest> = manifests.iter().map(|m| m.as_ref()).collect();
        let mut order = graph::dependents(&refs, id);
        order.push(id.clone());
        for r in &order {
            core.stop_resource(r);
        }
        Ok(order)
    }

    /// Fires a lifecycle hook on every VM whose side it fires on, in load order.
    pub fn dispatch_hook(&self, hook: HookName, payload: Value, ctx: EntryContext) {
        let side = self.core.cfg.side;
        if !hook.fires_on(side) {
            return;
        }
        for slot in self.core.slots_in_order() {
            let entry = Entry::Hook {
                hook,
                payload: payload.clone(),
                ctx: ctx.clone(),
            };
            let deadline = hook.deadline();
            self.core.top_level(&slot, entry, deadline);
        }
    }

    /// Delivers a client → server event (validated by the bus; held while the resource switches).
    pub fn deliver_client_event(
        &self,
        player: PlayerId,
        owner: &ResourceId,
        name: &str,
        payload: Value,
        ctx: EntryContext,
    ) -> Result<(), VnError> {
        let core = &self.core;
        let now = core.clock.mono();
        let route = core
            .state
            .borrow_mut()
            .bus
            .ingest_client(player, owner, name, &payload, now)?;
        if route.side != core.cfg.side {
            return Err(VnError::denied(format!(
                "{name} is handled on {}",
                route.side
            )));
        }
        let held = HeldEvent::Net {
            name: name.to_owned(),
            player,
            payload,
            ctx,
        };
        {
            let mut res = core.resources.borrow_mut();
            let l = res.get_mut(owner).ok_or_else(|| {
                VnError::new(ErrorKind::NotFound, format!("{owner} is not loaded"))
            })?;
            if let Some(hold) = l.hold.as_mut() {
                hold.push(now, held);
                return Ok(());
            }
        }
        core.deliver_held(owner, held);
        Ok(())
    }

    /// Starts a tick: rolls budgets, runs deferred work, resumes next-tick waiters.
    pub fn begin_tick(&self) {
        let core = &self.core;
        let deferred: Vec<(VmKey, Entry)> = {
            let mut st = core.state.borrow_mut();
            st.ledger.begin_tick();
            st.deferred.drain(..).collect()
        };
        for (key, entry) in deferred {
            core.run_deferrable(&key, entry);
        }
        let wakes = core.state.borrow_mut().scheduler.tick();
        for w in wakes {
            core.run_wake(w);
        }
    }

    /// Drains host completions, fires due timers and entity timers.
    pub fn pump(&self) {
        let core = &self.core;
        let now = core.clock.mono();
        let completions = core.completions.drain();
        let wakes = {
            let mut st = core.state.borrow_mut();
            for (p, r) in completions {
                st.scheduler.complete(p, r);
            }
            st.scheduler.advance(now)
        };
        for w in wakes {
            core.run_wake(w);
        }
        let fires = core.state.borrow_mut().entity_timers.due(now);
        for f in fires {
            let slot = core.slot(&f.resource, &self.sim_or_side_unit());
            if let Some(slot) = slot {
                core.run_deferrable(
                    &slot.key,
                    Entry::EntityTimer {
                        entity: f.entity,
                        name: f.name,
                        payload: f.payload,
                    },
                );
            }
        }
    }

    fn sim_or_side_unit(&self) -> VmUnit {
        match self.core.cfg.side {
            Side::Client => VmUnit::Client,
            _ => VmUnit::Sim,
        }
    }

    /// Starts a containment scope (a Cell tick or a service turn).
    pub fn begin_scope(&self) {
        *self.core.scope.borrow_mut() = Some(BTreeSet::new());
    }

    /// Ends the scope. If it `faulted` (the Cell tick or turn panicked), every VM that ran in it is restarted.
    pub fn end_scope(&self, faulted: bool) -> Vec<RestartReport> {
        let touched = self.core.scope.borrow_mut().take().unwrap_or_default();
        if !faulted {
            return Vec::new();
        }
        touched
            .into_iter()
            .filter_map(|(r, u)| self.core.restart(&r, &u))
            .collect()
    }

    /// Restarts reported so far (taints), oldest first.
    pub fn restarts(&self) -> Vec<RestartReport> {
        self.core.state.borrow().restarts.clone()
    }

    /// Holds client events for a resource until the next [`Executor::reload`] (a switch in progress).
    pub fn hold_events(&self, id: &ResourceId) {
        if let Some(l) = self.core.resources.borrow_mut().get_mut(id) {
            l.hold.get_or_insert_with(EventHold::new);
        }
    }

    /// Dev hot reload (contracts §5.6). A failed compile or an escalation keeps the running version.
    pub fn reload(
        &self,
        id: &ResourceId,
        manifest: Manifest,
        bundle: Bundle,
        events: Vec<EventSchema>,
    ) -> Result<ReloadReport, LoadError> {
        self.core.reload(id, manifest, bundle, events)
    }

    /// The current VM generation of a unit.
    pub fn generation(&self, id: &ResourceId, unit: &VmUnit) -> Option<u64> {
        self.core.slot(id, unit).map(|s| s.key.generation)
    }

    /// Whether a resource is suspended on this executor.
    pub fn is_suspended(&self, id: &ResourceId) -> bool {
        self.core
            .resources
            .borrow()
            .get(id)
            .is_some_and(|l| l.suspended)
    }

    /// Resource monitor rows (`vn admin top`).
    pub fn monitor(&self) -> Vec<MonitorRow> {
        let st = self.core.state.borrow();
        st.monitor.snapshot()
    }

    /// Script logs kept so far (oldest first).
    pub fn logs(&self) -> Vec<(ResourceId, LogLevel, String)> {
        self.core.state.borrow().logs.iter().cloned().collect()
    }

    /// Scheduler counters.
    pub fn scheduler_counters(&self) -> SchedulerCounters {
        self.core.state.borrow().scheduler.counters()
    }

    /// Event-bus counters.
    pub fn bus_counters(&self) -> crate::events::BusCounters {
        self.core.state.borrow().bus.counters()
    }

    /// Calls an export on behalf of the host (tests, `vn admin`), as if from `caller`.
    pub fn call_export_as(
        &self,
        caller: &ResourceId,
        owner: &ResourceId,
        name: &str,
        args: Value,
    ) -> Result<Value, VnError> {
        let unit = self.sim_or_side_unit();
        let key = self
            .core
            .slot(caller, &unit)
            .map(|s| s.key.clone())
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, "caller not loaded"))?;
        let deadline = Duration::from_millis(250);
        let r = self.core.call_export(&key, owner, name, args, deadline);
        self.core.after_top_level();
        r
    }

    /// Removes an entity's timers for a handoff (they migrate with it).
    pub fn take_entity_timers(&self, entity: EntityId) -> Vec<crate::scheduler::EntityTimer> {
        let now = self.core.clock.mono();
        self.core
            .state
            .borrow_mut()
            .entity_timers
            .take_entity(entity, now)
    }

    /// Installs migrated entity timers.
    pub fn put_entity_timers(&self, timers: Vec<crate::scheduler::EntityTimer>) {
        let now = self.core.clock.mono();
        self.core.state.borrow_mut().entity_timers.put(timers, now);
    }

    /// Lifts a suspension and restarts the resource's VMs.
    pub fn resume(&self, id: &ResourceId) -> Result<(), LoadError> {
        let units: Vec<VmUnit> = {
            let mut res = self.core.resources.borrow_mut();
            let l = res
                .get_mut(id)
                .ok_or_else(|| LoadError::Unknown(id.clone()))?;
            l.suspended = false;
            units_for(self.core.cfg.side, &l.manifest)
        };
        self.core.state.borrow_mut().ledger.resume(id);
        for u in units {
            let _ = self.core.restart(id, &u);
        }
        Ok(())
    }
}

fn is_lifecycle(entry: &Entry) -> bool {
    matches!(
        entry,
        Entry::Start { .. } | Entry::Stop | Entry::BeforeReload
    )
}

fn units_for(side: Side, m: &Manifest) -> Vec<VmUnit> {
    match side {
        Side::Sim => m.sim.iter().map(|_| VmUnit::Sim).collect(),
        Side::Client => m.client.iter().map(|_| VmUnit::Client).collect(),
        Side::Service => m.services.keys().cloned().map(VmUnit::Service).collect(),
        Side::Shared => Vec::new(),
    }
}

impl Core {
    fn services_weak(&self) -> Weak<dyn ExecutorServices> {
        let w: Weak<dyn ExecutorServices> = self.me.clone();
        w
    }

    fn slot(&self, id: &ResourceId, unit: &VmUnit) -> Option<Rc<Slot>> {
        self.resources
            .borrow()
            .get(id)
            .and_then(|l| l.units.get(unit).cloned())
    }

    fn slot_by_key(&self, key: &VmKey) -> Option<Rc<Slot>> {
        self.slot(&key.resource, &key.unit)
            .filter(|s| s.key == *key)
    }

    fn slots_in_order(&self) -> Vec<Rc<Slot>> {
        let order = self.state.borrow().order.clone();
        let res = self.resources.borrow();
        order
            .iter()
            .filter_map(|id| res.get(id))
            .filter(|l| !l.suspended)
            .flat_map(|l| l.units.values().cloned())
            .collect()
    }

    fn create_vm(&self, id: &ResourceId, unit: &VmUnit) -> Result<Rc<Slot>, VnError> {
        let spec = {
            let res = self.resources.borrow();
            let l = res
                .get(id)
                .ok_or_else(|| VnError::new(ErrorKind::NotFound, "not loaded"))?;
            let written = match unit {
                VmUnit::Service(name) => l.manifest.entry(Side::Service, Some(name)),
                other => l.manifest.entry(other.side(), None),
            }
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, format!("no entry for {unit}")))?;
            let entry = written
                .luau_counterpart()
                .map_err(|e| VnError::validation(e.to_string()))?;
            let budget = self
                .state
                .borrow()
                .ledger
                .budget(id)
                .ok_or_else(|| VnError::new(ErrorKind::NotFound, "no budget"))?;
            let generation = self.generation.get().wrapping_add(1);
            self.generation.set(generation);
            VmSpec {
                key: VmKey {
                    resource: id.clone(),
                    unit: unit.clone(),
                    generation,
                },
                manifest: l.manifest.clone(),
                bundle: l.bundle.clone(),
                entry,
                caps: l.caps.clone(),
                eval: l.eval.clone(),
                memory_limit: budget.memory_ceiling,
                hosts: self.hosts_for(&l.caps),
                services: self.services_weak(),
                config: l.config.clone(),
                node: self.cfg.node,
                profile: self.cfg.profile,
                dependencies: l.manifest.dependencies.keys().cloned().collect(),
                natives: if unit.side() == Side::Client {
                    NativeTable::filter(&self.cfg.natives, &l.caps)
                } else {
                    NativeTable::default()
                },
            }
        };
        let key = spec.key.clone();
        let vm = self.factory.create(spec)?;
        Ok(Rc::new(Slot {
            key,
            vm: RefCell::new(vm),
            faulted: Cell::new(false),
        }))
    }

    /// Only granted capabilities get a host (ungranted APIs do not resolve).
    fn hosts_for(&self, caps: &EffectiveCaps) -> Hosts {
        let any_plugin = caps.iter().any(|c| matches!(c, Capability::Plugin { .. }));
        let kv = caps.has(&Capability::Kv)
            || caps.iter().any(|c| matches!(c, Capability::KvOther { .. }));
        Hosts {
            kv: if kv { self.hosts.kv.clone() } else { None },
            leases: if caps.has(&Capability::Leases) {
                self.hosts.leases.clone()
            } else {
                None
            },
            links: if caps.has(&Capability::LinksSet) || caps.has(&Capability::LocksSet) {
                self.hosts.links.clone()
            } else {
                None
            },
            http: if caps.has(&Capability::Http) {
                self.hosts.http.clone()
            } else {
                None
            },
            plugins: if any_plugin {
                self.hosts.plugins.clone()
            } else {
                None
            },
            services: self.hosts.services.clone(),
            net: self.hosts.net.clone(),
            cluster: self.hosts.cluster.clone(),
            natives: if self.cfg.side == Side::Client {
                self.hosts.natives.clone()
            } else {
                None
            },
        }
    }

    /// Limits of lifecycle entries (`resource.start`, `resource.stop`, `resource.beforeReload`): module top-level
    /// code runs here, so they get [`LIFECYCLE_DEADLINE`] instead of the per-tick entry deadline.
    fn lifecycle_limits(&self, id: &ResourceId) -> EntryLimits {
        let base = self.limits_for(id, None);
        EntryLimits {
            deadline: base.deadline.max(LIFECYCLE_DEADLINE),
            fuel: base.fuel,
        }
    }

    fn limits_for(&self, id: &ResourceId, override_deadline: Option<Duration>) -> EntryLimits {
        let base = self
            .state
            .borrow()
            .ledger
            .budget(id)
            .map(|b| b.entry_deadline)
            .unwrap_or(Duration::from_millis(1));
        EntryLimits {
            deadline: override_deadline.map_or(base, |d| d.min(base)),
            fuel: self.cfg.fuel,
        }
    }

    /// Runs one entry on a VM: containment, accounting, kill strikes. Used for top-level and nested entries.
    fn run_on(&self, slot: &Rc<Slot>, entry: Entry, limits: EntryLimits) -> EntryOutcome {
        let id = slot.key.resource.clone();
        self.touched
            .borrow_mut()
            .insert((id.clone(), slot.key.unit.clone()));
        if let Some(scope) = self.scope.borrow_mut().as_mut() {
            scope.insert((id.clone(), slot.key.unit.clone()));
        }
        let Ok(mut vm) = slot.vm.try_borrow_mut() else {
            return EntryOutcome {
                status: EntryStatus::ScriptError("re-entrant call into a running VM".into()),
                value: None,
                cpu: Duration::ZERO,
            };
        };
        let started = self.clock.mono();
        let result = catch_unwind(AssertUnwindSafe(|| vm.run(entry, limits)));
        let mut out = match result {
            Ok(o) => o,
            Err(_) => {
                slot.faulted.set(true);
                EntryOutcome {
                    status: EntryStatus::HostFault("the VM panicked".into()),
                    value: None,
                    cpu: self.clock.mono().saturating_sub(started),
                }
            }
        };
        if vm.is_tainted() {
            slot.faulted.set(true);
            if !matches!(out.status, EntryStatus::HostFault(_)) {
                out.status = EntryStatus::HostFault("a host function panicked".into());
            }
        }
        let mem = vm.used_memory();
        drop(vm);
        let session = None;
        let now = self.clock.mono();
        let mut st = self.state.borrow_mut();
        st.ledger.charge(&id, out.cpu);
        st.monitor.entry(&id, out.cpu, session);
        st.monitor.memory(&id, mem);
        match &out.status {
            EntryStatus::Ok => {}
            EntryStatus::ScriptError(_) => {
                let r = st.monitor.row(&id);
                r.errors = r.errors.saturating_add(1);
            }
            EntryStatus::OutOfMemory => {
                let r = st.monitor.row(&id);
                r.memory_errors = r.memory_errors.saturating_add(1);
                drop(st);
                self.strike(&id, now);
                return out;
            }
            EntryStatus::Killed => {
                let r = st.monitor.row(&id);
                r.kills = r.kills.saturating_add(1);
                drop(st);
                self.strike(&id, now);
                return out;
            }
            EntryStatus::HostFault(_) => {}
        }
        out
    }

    fn strike(&self, id: &ResourceId, now: Duration) {
        let verdict = self.state.borrow_mut().ledger.record_kill(id, now);
        if verdict == StrikeVerdict::Suspend {
            self.log(id, LogLevel::Error, "suspended: 3 kills in 60 s");
            self.suspend(id);
        }
    }

    fn suspend(&self, id: &ResourceId) {
        let keys: Vec<VmKey> = {
            let mut res = self.resources.borrow_mut();
            let Some(l) = res.get_mut(id) else { return };
            l.suspended = true;
            l.units.values().map(|s| s.key.clone()).collect()
        };
        let mut st = self.state.borrow_mut();
        st.ledger.suspend(id);
        st.monitor.row(id).suspended = true;
        for k in keys {
            st.scheduler.cancel_vm(&k);
        }
    }

    /// A top-level entry: runs it, then applies the A6 rule to every VM it touched.
    fn top_level(&self, slot: &Rc<Slot>, entry: Entry, deadline: Option<Duration>) -> EntryOutcome {
        if self
            .resources
            .borrow()
            .get(&slot.key.resource)
            .is_some_and(|l| l.suspended)
        {
            return EntryOutcome {
                status: EntryStatus::ScriptError("suspended".into()),
                value: None,
                cpu: Duration::ZERO,
            };
        }
        self.touched.borrow_mut().clear();
        let limits = if is_lifecycle(&entry) {
            self.lifecycle_limits(&slot.key.resource)
        } else {
            self.limits_for(&slot.key.resource, deadline)
        };
        let out = self.run_on(slot, entry, limits);
        self.after_top_level();
        self.check_memory();
        out
    }

    fn after_top_level(&self) {
        let touched: Vec<(ResourceId, VmUnit)> =
            self.touched.borrow_mut().iter().cloned().collect();
        self.touched.borrow_mut().clear();
        let any_fault = touched
            .iter()
            .any(|(r, u)| self.slot(r, u).is_some_and(|s| s.faulted.get()));
        if any_fault {
            for (r, u) in touched {
                let _ = self.restart(&r, &u);
            }
        }
    }

    fn check_memory(&self) {
        let usage: Vec<(ResourceId, usize, usize)> = {
            let st = self.state.borrow();
            let res = self.resources.borrow();
            res.iter()
                .filter(|(_, l)| !l.suspended)
                .map(|(id, _)| {
                    let used = st.monitor.get(id).map_or(0, |c| c.memory);
                    let reservation = st.ledger.budget(id).map_or(0, |b| b.memory_reservation);
                    (id.clone(), used, reservation)
                })
                .collect()
        };
        let cap = self.state.borrow().ledger.executor().heap;
        if let Some(victim) = memory_victim(&usage, cap) {
            self.log(
                &victim,
                LogLevel::Error,
                "stopped: executor heap above 90 %",
            );
            self.suspend(&victim);
        }
    }

    /// Deferrable work (wakes, timers, entity timers, net events) goes through budget admission.
    fn run_deferrable(&self, key: &VmKey, entry: Entry) {
        let Some(slot) = self.slot_by_key(key) else {
            return;
        };
        let admission = self.state.borrow().ledger.admit(&key.resource);
        match admission {
            Admission::Run { .. } => {
                self.top_level(&slot, entry, None);
            }
            Admission::Defer | Admission::Throttle => {
                let mut st = self.state.borrow_mut();
                let r = st.monitor.row(&key.resource);
                r.deferred = r.deferred.saturating_add(1);
                st.deferred.push_back((key.clone(), entry));
            }
            Admission::Suspended => {}
        }
    }

    fn run_wake(&self, w: Wake) {
        let key = match &w {
            Wake::Resume { vm, .. } | Wake::Timer { vm, .. } => vm.clone(),
        };
        self.run_deferrable(&key, Entry::Wake(w));
    }

    fn deliver_held(&self, owner: &ResourceId, ev: HeldEvent) {
        let HeldEvent::Net {
            name,
            player,
            payload,
            ctx,
        } = ev;
        let unit = match self.cfg.side {
            Side::Client => VmUnit::Client,
            _ => VmUnit::Sim,
        };
        let slot = self.slot(owner, &unit).or_else(|| {
            // Service executors: the first service unit of the resource handles client->service events.
            self.resources
                .borrow()
                .get(owner)
                .and_then(|l| l.units.values().next().cloned())
        });
        if let Some(slot) = slot {
            let key = slot.key.clone();
            self.run_deferrable(
                &key,
                Entry::NetEvent {
                    name,
                    player,
                    payload,
                    ctx,
                },
            );
        }
    }

    /// Tears a VM down: cancels its waits and timers, forgets its listeners and exports.
    fn teardown(&self, key: &VmKey) {
        let mut st = self.state.borrow_mut();
        st.scheduler.cancel_vm(key);
        st.bus.forget_listener(&key.resource);
        st.exports.forget(&key.resource);
    }

    /// A6 restart through the reload path.
    fn restart(&self, id: &ResourceId, unit: &VmUnit) -> Option<RestartReport> {
        let old = self.slot(id, unit)?;
        self.teardown(&old.key);
        // Drop the old VM before creating the new one: its heap is never reused.
        if let Some(l) = self.resources.borrow_mut().get_mut(id) {
            l.units.remove(unit);
        }
        drop(old);
        let now = self.clock.mono();
        let verdict = {
            let mut st = self.state.borrow_mut();
            let r = st.monitor.row(id);
            r.restarts = r.restarts.saturating_add(1);
            st.ledger.record_restart(id, now)
        };
        let suspended = verdict == StrikeVerdict::Suspend
            || self.resources.borrow().get(id).is_some_and(|l| l.suspended);
        if suspended {
            self.log(id, LogLevel::Error, "suspended: repeated VM faults");
            self.suspend(id);
            let report = RestartReport {
                resource: id.clone(),
                unit: unit.clone(),
                generation: 0,
                recovered: 0,
                suspended: true,
            };
            self.state.borrow_mut().restarts.push(report.clone());
            return Some(report);
        }
        let slot = match self.create_vm(id, unit) {
            Ok(s) => s,
            Err(e) => {
                self.log(id, LogLevel::Error, &format!("restart failed: {e}"));
                self.suspend(id);
                return None;
            }
        };
        if let Some(l) = self.resources.borrow_mut().get_mut(id) {
            l.units.insert(unit.clone(), slot.clone());
        }
        self.run_nested_top(&slot, Entry::Start { saved: None });
        let entities = if unit.side() == Side::Sim {
            self.entities.entities_with_components_of(id)
        } else {
            Vec::new()
        };
        for e in &entities {
            self.run_nested_top(
                &slot,
                Entry::Hook {
                    hook: HookName::EntityArrived,
                    payload: arrived_payload(*e, ArrivedReason::Recovered),
                    ctx: EntryContext {
                        entity: Some(*e),
                        ..EntryContext::default()
                    },
                },
            );
        }
        let report = RestartReport {
            resource: id.clone(),
            unit: unit.clone(),
            generation: slot.key.generation,
            recovered: entities.len(),
            suspended: false,
        };
        self.state.borrow_mut().restarts.push(report.clone());
        Some(report)
    }

    /// Runs an entry on a freshly started VM (start, recovered/reload arrivals). Faults here are not re-restarted in a
    /// loop: they count as strikes, and the next fault restarts again (repeats suspend).
    fn run_nested_top(&self, slot: &Rc<Slot>, entry: Entry) {
        let saved = self.touched.replace(BTreeSet::new());
        let limits = if is_lifecycle(&entry) {
            self.lifecycle_limits(&slot.key.resource)
        } else {
            self.limits_for(&slot.key.resource, None)
        };
        let out = self.run_on(slot, entry, limits);
        if let EntryStatus::ScriptError(e) | EntryStatus::HostFault(e) = &out.status {
            self.log(&slot.key.resource, LogLevel::Error, e);
        }
        self.touched.replace(saved);
    }

    fn stop_resource(&self, id: &ResourceId) {
        let slots: Vec<Rc<Slot>> = self
            .resources
            .borrow()
            .get(id)
            .map(|l| l.units.values().cloned().collect())
            .unwrap_or_default();
        for slot in slots {
            let limits = self.lifecycle_limits(id);
            let _ = self.run_on(&slot, Entry::Stop, limits);
            self.teardown(&slot.key);
        }
        self.touched.borrow_mut().clear();
        self.forget(id);
    }

    fn forget(&self, id: &ResourceId) {
        self.resources.borrow_mut().remove(id);
        let mut st = self.state.borrow_mut();
        st.bus.forget_resource(id);
        st.exports.forget(id);
        st.ledger.unregister(id);
        st.order.retain(|r| r != id);
        st.deferred.retain(|(k, _)| &k.resource != id);
    }

    fn reload(
        &self,
        id: &ResourceId,
        manifest: Manifest,
        bundle: Bundle,
        events: Vec<EventSchema>,
    ) -> Result<ReloadReport, LoadError> {
        let (approval, units) = {
            let res = self.resources.borrow();
            let l = res.get(id).ok_or_else(|| LoadError::Unknown(id.clone()))?;
            (
                l.approval.clone(),
                l.units.keys().cloned().collect::<Vec<_>>(),
            )
        };
        if manifest.name != *id {
            return Err(LoadError::Reload(
                id.clone(),
                "the manifest names another resource".into(),
            ));
        }
        if self.cfg.profile == Profile::Production {
            check_escalation(&approval, &manifest.request)
                .map_err(|e| LoadError::Reload(id.clone(), e.to_string()))?;
        }
        let caps = EffectiveCaps::bind(
            self.cfg.side,
            &manifest.request,
            &approval,
            self.cfg.profile,
        )
        .map_err(|e| LoadError::Capabilities(id.clone(), e.to_string()))?;
        // Swap the definition in, compile every unit; on failure restore the old definition untouched.
        let old_def = {
            let mut res = self.resources.borrow_mut();
            let l = res
                .get_mut(id)
                .ok_or_else(|| LoadError::Unknown(id.clone()))?;
            let old = (
                l.manifest.clone(),
                l.bundle.clone(),
                l.caps.clone(),
                l.events.clone(),
            );
            l.manifest = Rc::new(manifest);
            l.bundle = bundle;
            l.caps = caps;
            l.events = events.clone();
            old
        };
        let mut fresh = Vec::new();
        for u in &units {
            match self.create_vm(id, u) {
                Ok(s) => fresh.push((u.clone(), s)),
                Err(e) => {
                    let mut res = self.resources.borrow_mut();
                    if let Some(l) = res.get_mut(id) {
                        l.manifest = old_def.0;
                        l.bundle = old_def.1;
                        l.caps = old_def.2;
                        l.events = old_def.3;
                    }
                    return Err(LoadError::Vm(id.clone(), e.message().to_owned()));
                }
            }
        }
        // beforeReload + stop on the old VMs.
        let mut saved: BTreeMap<VmUnit, Value> = BTreeMap::new();
        for u in &units {
            if let Some(old) = self.slot(id, u) {
                let limits = self.lifecycle_limits(id);
                let out = self.run_on(&old, Entry::BeforeReload, limits);
                if let Some(state) = out.value.and_then(check_before_reload) {
                    saved.insert(u.clone(), state);
                }
                let _ = self.run_on(&old, Entry::Stop, limits);
                self.teardown(&old.key);
            }
        }
        self.touched.borrow_mut().clear();
        {
            let mut st = self.state.borrow_mut();
            st.bus.forget_resource(id);
            for e in &events {
                st.bus.declare(id, e.clone());
            }
            let r = st.monitor.row(id);
            r.reloads = r.reloads.saturating_add(1);
        }
        let state_carried = !saved.is_empty();
        let mut arrived = 0usize;
        for (u, slot) in fresh {
            if let Some(l) = self.resources.borrow_mut().get_mut(id) {
                l.units.insert(u.clone(), slot.clone());
            }
            self.run_nested_top(
                &slot,
                Entry::Start {
                    saved: saved.remove(&u),
                },
            );
            if u.side() == Side::Sim {
                for e in self.entities.entities_with_components_of(id) {
                    self.run_nested_top(
                        &slot,
                        Entry::Hook {
                            hook: HookName::EntityArrived,
                            payload: arrived_payload(e, ArrivedReason::Reload),
                            ctx: EntryContext {
                                entity: Some(e),
                                ..EntryContext::default()
                            },
                        },
                    );
                    arrived = arrived.saturating_add(1);
                }
            }
        }
        let now = self.clock.mono();
        let (held, dropped) = {
            let mut res = self.resources.borrow_mut();
            match res.get_mut(id).and_then(|l| l.hold.take()) {
                Some(mut h) => {
                    let released = h.release(now);
                    (released, h.dropped())
                }
                None => (Vec::new(), 0),
            }
        };
        let delivered = held.len();
        for ev in held {
            self.deliver_held(id, ev);
        }
        Ok(ReloadReport {
            state_carried,
            arrived,
            delivered,
            dropped,
        })
    }

    fn caller_info(&self, key: &VmKey) -> Option<(BTreeSet<ResourceId>, EffectiveCaps)> {
        self.resources.borrow().get(&key.resource).map(|l| {
            (
                l.manifest.dependencies.keys().cloned().collect(),
                l.caps.clone(),
            )
        })
    }
}

impl ExecutorServices for Core {
    fn now(&self) -> Duration {
        self.clock.mono()
    }
    fn wall_ms(&self) -> u64 {
        self.clock.wall_ms()
    }
    fn tick(&self) -> u64 {
        self.clock.tick()
    }
    fn next_call_id(&self) -> CallId {
        let ms = self.clock.wall_ms();
        self.call_ids.borrow_mut().next(ms)
    }
    fn next_trace(&self) -> TraceId {
        let t = self.traces.get().wrapping_add(1);
        self.traces.set(t);
        TraceId(t)
    }
    fn pending_ids(&self) -> PendingIds {
        self.pending_ids.clone()
    }
    fn completion_sink(&self) -> Arc<dyn CompletionSink> {
        Arc::new(self.completions.clone())
    }
    fn wait(&self, vm: &VmKey, task: TaskId, wait: WaitFor) {
        let now = self.clock.mono();
        let mut st = self.state.borrow_mut();
        st.scheduler.set_now(now);
        st.scheduler.wait(vm.clone(), task, wait);
    }
    fn arm_timer(&self, vm: &VmKey, timer: TimerId, after: Duration, period: Option<Duration>) {
        let now = self.clock.mono();
        let mut st = self.state.borrow_mut();
        st.scheduler.set_now(now);
        st.scheduler.arm_timer(vm.clone(), timer, after, period);
    }
    fn cancel_timer(&self, vm: &VmKey, timer: TimerId) {
        self.state.borrow_mut().scheduler.cancel_timer(vm, timer);
    }
    fn entity_timer(
        &self,
        resource: &ResourceId,
        entity: EntityId,
        name: &str,
        period: Duration,
        payload: Vec<u8>,
    ) -> Result<(), VnError> {
        let now = self.clock.mono();
        self.state
            .borrow_mut()
            .entity_timers
            .every(entity, resource, name, period, payload, now)
    }
    fn cancel_entity_timer(&self, resource: &ResourceId, entity: EntityId, name: &str) -> bool {
        self.state
            .borrow_mut()
            .entity_timers
            .cancel(entity, resource, name)
    }
    fn listen_local(
        &self,
        listener: &VmKey,
        owner: &ResourceId,
        name: &str,
    ) -> Result<(), VnError> {
        let (deps, _) = self
            .caller_info(listener)
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, "listener not loaded"))?;
        self.state
            .borrow_mut()
            .bus
            .listen_local(&listener.resource, &deps, owner, name)
    }
    fn emit_local(
        &self,
        emitter: &VmKey,
        owner: &ResourceId,
        name: &str,
        payload: Value,
        remaining: Duration,
    ) -> Result<bool, VnError> {
        let (deps, _) = self
            .caller_info(emitter)
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, "emitter not loaded"))?;
        let now = self.clock.mono();
        let listeners = self.state.borrow_mut().bus.emit_local(
            &emitter.resource,
            &deps,
            owner,
            name,
            &payload,
            now,
        )?;
        let depth = self.depth.get();
        if depth >= MAX_CALL_DEPTH {
            return Err(VnError::denied("cross-VM call depth exceeded"));
        }
        let mut self_listens = false;
        for l in listeners {
            if l == emitter.resource {
                self_listens = true;
                continue;
            }
            let Some(slot) = self.slot(&l, &emitter.unit) else {
                continue;
            };
            self.depth.set(depth.saturating_add(1));
            let limits = EntryLimits {
                deadline: self.limits_for(&l, None).deadline.min(remaining),
                fuel: self.cfg.fuel,
            };
            let _ = self.run_on(
                &slot,
                Entry::LocalEvent {
                    owner: owner.clone(),
                    name: name.to_owned(),
                    payload: payload.clone(),
                },
                limits,
            );
            self.depth.set(depth);
        }
        Ok(self_listens)
    }
    fn declare_export(&self, owner: &VmKey, decl: ExportDecl) -> Result<(), VnError> {
        self.state
            .borrow_mut()
            .exports
            .declare(&owner.resource, decl)
    }
    fn call_export(
        &self,
        caller: &VmKey,
        owner: &ResourceId,
        name: &str,
        args: Value,
        remaining: Duration,
    ) -> Result<Value, VnError> {
        if &caller.resource == owner {
            return Err(VnError::denied(
                "call your own functions directly, not through your exports",
            ));
        }
        let (deps, caps) = self
            .caller_info(caller)
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, "caller not loaded"))?;
        {
            let st = self.state.borrow();
            st.exports.authorize(
                &Caller {
                    resource: &caller.resource,
                    side: caller.unit.side(),
                    dependencies: &deps,
                    caps: &caps,
                },
                owner,
                name,
            )?;
        }
        let slot = self
            .slot(owner, &caller.unit)
            .or_else(|| {
                self.resources
                    .borrow()
                    .get(owner)
                    .and_then(|l| l.units.values().next().cloned())
            })
            .ok_or_else(|| {
                VnError::new(ErrorKind::NotFound, format!("{owner} is not running here"))
            })?;
        if self
            .resources
            .borrow()
            .get(owner)
            .is_some_and(|l| l.suspended)
        {
            return Err(VnError::new(
                ErrorKind::Unavailable,
                format!("{owner} is suspended"),
            ));
        }
        let depth = self.depth.get();
        if depth >= MAX_CALL_DEPTH {
            return Err(VnError::denied("cross-VM call depth exceeded"));
        }
        self.depth.set(depth.saturating_add(1));
        let limits = EntryLimits {
            deadline: self.limits_for(owner, None).deadline.min(remaining),
            fuel: self.cfg.fuel,
        };
        let out = self.run_on(
            &slot,
            Entry::Export {
                name: name.to_owned(),
                args,
                caller: caller.resource.clone(),
            },
            limits,
        );
        self.depth.set(depth);
        match out.status {
            EntryStatus::Ok => out
                .value
                .ok_or_else(|| VnError::new(ErrorKind::Script, "export returned nothing")),
            EntryStatus::ScriptError(e) => Err(VnError::new(ErrorKind::Script, e)),
            EntryStatus::Killed => Err(VnError::new(
                ErrorKind::Budget,
                format!("{owner}.{name} ran out of time"),
            )),
            EntryStatus::OutOfMemory => Err(VnError::new(
                ErrorKind::Budget,
                format!("{owner}.{name} ran out of memory"),
            )),
            EntryStatus::HostFault(e) => Err(VnError::new(ErrorKind::HostFault, e)),
        }
    }
    fn export_names(&self, owner: &ResourceId) -> Vec<String> {
        self.state.borrow().exports.names(owner)
    }
    fn emit_net(
        &self,
        ctx: &CallerContext,
        target: NetTarget,
        event: &str,
        payload: Value,
    ) -> Result<(), VnError> {
        let now = self.clock.mono();
        self.state.borrow_mut().bus.check_emit(
            ctx.resource(),
            ctx.side(),
            event,
            &target,
            &payload,
            now,
        )?;
        match &self.hosts.net {
            Some(net) => net.emit(ctx, &target, event, &payload),
            None => Err(crate::host::unavailable("net")),
        }
    }
    fn log(&self, resource: &ResourceId, level: LogLevel, message: &str) {
        let now = self.clock.mono();
        let mut st = self.state.borrow_mut();
        let allowed = st
            .log_rates
            .entry(resource.clone())
            .or_insert_with(|| TokenBucket::new(100, 200, now))
            .try_take(1, now);
        if !allowed {
            return;
        }
        if st.logs.len() >= LOG_RING {
            st.logs.pop_front();
        }
        let msg = truncate_utf8(message.to_owned(), LOG_LINE_MAX_BYTES);
        st.logs.push_back((resource.clone(), level, msg));
    }
    fn count_host_call(&self, resource: &ResourceId) {
        let mut st = self.state.borrow_mut();
        let r = st.monitor.row(resource);
        r.host_calls = r.host_calls.saturating_add(1);
    }
}

impl Core {
    fn log(&self, resource: &ResourceId, level: LogLevel, message: &str) {
        ExecutorServices::log(self, resource, level, message);
    }
}
