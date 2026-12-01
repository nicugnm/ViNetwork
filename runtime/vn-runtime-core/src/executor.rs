// SPDX-License-Identifier: MIT OR Apache-2.0
//! The executor: one per sim, service or client executor, hosting one VM per (resource, unit) (contracts A6).
//!
//! It is VM-agnostic: a [`VmFactory`] creates [`ScriptVm`]s (Luau in `vn-runtime-luau`) and VMs call back through
//! [`ExecutorServices`] for everything that crosses a VM boundary (scheduler waits and timers, async host calls,
//! local events, exports, entity timers, logs). How an embedder (the server's sim and service executors, the client
//! core) drives it is documented in [`crate::embed`]. The executor owns:
//!
//! - **Loading** (ADR-0004 §g): API version, capability binding per side, the `script.eval` gate (provenance), the
//!   world-level `script.eval` ⟂ `http` policy, budget registration, dependency order; unload stops dependents first.
//! - **The binding's host set per VM** (ADR-0006 §5): from [`Hosts::api`], only the interfaces the side's world
//!   imports, whose capability the resource holds and whose `@unstable` feature its manifest enables, with the
//!   runtime's guards in front of KV, HTTP, plugins and net ([`crate::guard`]).
//! - **Deliveries**: hooks, events, timers, exports and service calls reach scripts as [`Entry::Dispatch`] of a
//!   generated dispatch function to the handlers scripts registered; embedders use the generated `Dispatch` traits on
//!   a [`Delivery`] ([`Executor::deliver`]).
//! - **Containment** (ADR-0001 I1): every entry runs under `catch_unwind`; a host-function panic or a panicking VM
//!   taints the VM.
//! - **Taint-and-restart** (A6, SR11): when an entry faults, every VM that ran in that entry (nested export and
//!   local-event callees included) is tainted; when a scope (a Cell tick or a service turn) faults, every VM that ran
//!   in the scope is tainted. A tainted VM is dropped (its heap is never reused), its coroutines and local timers are
//!   cancelled, and a fresh VM is started through the reload path: `resource.start`, then
//!   `entity.arrived{reason: "recovered"}` for the executor's entities carrying the resource's components. Entity
//!   timers, components and records survive. Repeats suspend the resource.
//! - **Budgets** (contracts §5.10): per-entry deadlines, deferral and throttling of deferrable work, kill strikes,
//!   memory-pressure victims, the resource monitor, and the **unenforceable-deadline escalation**: an entry that ran
//!   more than [`UNENFORCEABLE_FACTOR`] times its deadline (stuck in a builtin the interrupt cannot stop, T4code-24)
//!   counts as a kill, its VM is restarted, and an [`Escalation`] is reported to the embedder, which restarts the
//!   executor (contracts §5.10). The Luau host also reports entries *still running* past that point from its
//!   watchdog thread (`vn_runtime_luau::set_overrun_hook`).
//! - **Hot reload** (contracts §5.6): compile first (a failed compile keeps the old version), `beforeReload` (≤64 KB),
//!   stop, fresh VM, start with the saved state, batched `entity.arrived{reload}`, held events released (≤500 ms).

use core::time::Duration;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::{Rc, Weak};
use std::sync::Arc;

use vn_api::types::core as vcore;
use vn_types::{EntityId, NodeId, PlayerId, ResourceId, SessionId, SpaceRef};

use crate::budget::{Admission, BudgetLedger, StrikeVerdict, memory_victim};
use crate::bundle::{Bundle, ModulePath};
use crate::calls::{CallOutcome, HostCalls, oneshot};
use crate::capability::{Approval, Capability, EffectiveCaps, PolicyEntry, check_world_policy};
use crate::ceiling::{NativeDecl, NativeTable};
use crate::error::{ErrorKind, VnError, truncate_utf8};
use crate::events::{ArrivedReason, EventBus, HookName, NetTarget};
use crate::exports::{Caller, CallerAcl, ExportDecl, ExportRegistry};
use crate::graph;
use crate::guard::{
    HttpGuard, KvGuard, NetClientGuard, NetPolicy, NetServerGuard, PluginGuard, Raise,
};
use crate::host::{
    Attested, CallerContext, Clock, CompletionQueue, CompletionSink, EntityDirectory, Hosts,
    LeaseRecheck, PendingIds, Receipt, RecheckVerdict, TraceId,
};
use crate::idem::{CallId, CallIdGen, TokenBucket};
use crate::idl::{self, ApiHosts, Deliver, HostFuture, Registration, Val, val_bytes, value_to_val};
use crate::join::{JoinAction, JoinAnswer, JoinMethod, JoinTable, PendingJoinHost};
use crate::limits::LOG_LINE_MAX_BYTES;
use crate::manifest::{ApiVersion, ConfigValue, Manifest};
use crate::monitor::{MonitorRow, ResourceMonitor};
use crate::provenance::{EvalPolicy, ProvenanceRecord, PublisherId, check_eval, classify};
use crate::reload::{EventHold, check_before_reload, check_escalation};
use crate::scheduler::{
    EntityTimers, PendingId, Scheduler, SchedulerCounters, TaskId, TimerId, VmKey, WaitFor, Wake,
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
    /// The gateway receipt of an `@vn attest` event (forwarded on nested calls, P6).
    pub receipt: Option<Receipt>,
    /// Host-verified attestation (service runtime / plugin host only).
    pub attested: Option<Attested>,
}

/// Where an async dispatch's first handler result goes ([`Deliver::deliver_async`]).
///
/// The handler task that took the reply answers when it **finishes**, also after yielding (a service handler that
/// awaits KV or sleeps). When the last holder is dropped without answering (no handler matched, the task died with
/// its VM, the entry was cancelled) the reply completes with `None`. Before wave 4 `deliver_async` answered `None`
/// as soon as the handlers had *started*, so every handler that yielded lost its result.
///
/// **Cancellation.** When the caller drops the future [`Deliver::deliver_async`] returned (a service turn cancelled at
/// its deadline or by a lost partition, contracts §5.2 "then no turn commits"), the reply is
/// [abandoned](ReplyTo::is_abandoned): a VM must not resume any task of that dispatch again (its handler and, in
/// promise mode, the continuations of its awaits), so nothing it would do afterwards takes effect.
#[derive(Clone)]
pub struct ReplyTo(Rc<ReplySlot>);

struct ReplySlot(RefCell<Option<crate::calls::HostCompleter<Option<Val>>>>);

impl Drop for ReplySlot {
    fn drop(&mut self) {
        if let Some(done) = self.0.get_mut().take() {
            done.complete(None);
        }
    }
}

impl ReplyTo {
    fn new(done: crate::calls::HostCompleter<Option<Val>>) -> Self {
        Self(Rc::new(ReplySlot(RefCell::new(Some(done)))))
    }
    /// Delivers the result (only the first call has an effect).
    pub fn send(&self, v: Option<Val>) {
        if let Some(done) = self.0.0.borrow_mut().take() {
            done.complete(v);
        }
    }

    /// True once the caller stopped waiting (it dropped the dispatch's future) before an answer was sent: the
    /// dispatch was cancelled and none of its tasks may run again. False after an answer was sent (the dispatch
    /// completed normally).
    pub fn is_abandoned(&self) -> bool {
        self.0
            .0
            .borrow()
            .as_ref()
            .is_some_and(crate::calls::HostCompleter::is_abandoned)
    }
}

impl core::fmt::Debug for ReplyTo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReplyTo")
    }
}

impl PartialEq for ReplyTo {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

/// One delivery of a generated dispatch function to the handlers a VM registered for it.
#[derive(Debug, Clone, PartialEq)]
pub struct Dispatch {
    /// The dispatch function, `iface#fn` (`vn:players/players-dispatch#on-joined`).
    pub target: String,
    /// Registration arguments a registration must match, by WIT name (`("schema", Str(id))`, `("name", Str(n))`).
    pub filter: Vec<(String, Val)>,
    /// Only these subscriptions, if set (embedders that evaluate registration filters themselves).
    pub only: Option<BTreeSet<u64>>,
    /// The dispatch function's arguments, in WIT order.
    pub args: Vec<Val>,
    /// The acting context of the handler tasks.
    pub ctx: EntryContext,
    /// Handlers run synchronously and cannot wait (exports, `resource.stop`, `resource.beforeReload`).
    pub sync: bool,
    /// Where the first handler's eventual result goes (async dispatch functions).
    pub reply: Option<ReplyTo>,
}

impl Dispatch {
    /// A delivery of `target` with `args` to every matching registration.
    pub fn new(target: &str, args: Vec<Val>) -> Self {
        Self {
            target: target.to_owned(),
            filter: Vec::new(),
            only: None,
            args,
            ctx: EntryContext::default(),
            sync: false,
            reply: None,
        }
    }
    /// Adds a registration-argument filter.
    pub fn matching(mut self, arg: &str, v: Val) -> Self {
        self.filter.push((arg.to_owned(), v));
        self
    }
    /// Sets the acting context.
    pub fn context(mut self, ctx: EntryContext) -> Self {
        self.ctx = ctx;
        self
    }
    /// Runs the handlers synchronously.
    pub fn synchronous(mut self) -> Self {
        self.sync = true;
        self
    }
    /// Whether a registration of `target` with `args` and subscription `id` receives this delivery.
    pub fn accepts(&self, target: &str, id: u64, args: &[(&'static str, Val)]) -> bool {
        target == self.target
            && self.only.as_ref().is_none_or(|o| o.contains(&id))
            && self.filter.iter().all(|(k, want)| {
                args.iter()
                    .find(|(n, _)| n == k)
                    .is_some_and(|(_, have)| have == want)
            })
    }
}

/// One entry into a VM.
#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    /// Load the entry module and deliver `resource.start` (`reloaded` after a hot reload or a VM restart; `saved`
    /// is what the previous version's `resource.beforeReload` returned, readable through `lifecycle.reloadState()`).
    Start {
        /// State saved by the previous version's `resource.beforeReload`.
        saved: Option<Value>,
        /// Started by a hot reload or a VM restart.
        reloaded: bool,
    },
    /// `resource.stop` (synchronous).
    Stop,
    /// `resource.beforeReload` (synchronous): returns the state to hand over (≤64 KB of bytes).
    BeforeReload,
    /// A dispatch function delivered to registered handlers.
    Dispatch(Dispatch),
    /// A scheduler wake (task resume, VM-local timer, promise settlement).
    Wake(Wake),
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
    /// Ran past [`UNENFORCEABLE_FACTOR`] times its deadline, where the interrupt could not stop it (a long builtin):
    /// counted as a kill, the VM is restarted and an [`Escalation`] is reported (contracts §5.10).
    Overran,
}

/// The result of one entry.
#[derive(Debug, Clone, PartialEq)]
pub struct EntryOutcome {
    /// Status.
    pub status: EntryStatus,
    /// Returned value (exports, `beforeReload`, the first handler's result of a dispatch).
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
    /// The entry as the manifest writes it (`.ts` entries run their vn-tsc output and use promise-mode async calls).
    pub written_entry: ModulePath,
    /// Bound capabilities.
    pub caps: EffectiveCaps,
    /// `script.eval` policy, if granted.
    pub eval: Option<EvalPolicy>,
    /// Heap ceiling (the allocator limit).
    pub memory_limit: usize,
    /// The embedder's hosts this VM may use, already filtered and guarded ([`Executor`] module docs).
    pub hosts: Hosts,
    /// The slot guards and runtime hosts raise script errors through.
    pub raise: Raise,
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
    /// Info (also `log.debug` output where the world enables it, prefixed `debug: `).
    Info,
    /// Warning.
    Warn,
    /// Error.
    Error,
}

/// What a provider's export handler returned: its bytes, or the WIT `call-error` value it raised.
pub type ExportResult = Result<Vec<u8>, Val>;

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
    /// Starts an async host call (the future of a generated `async func`): polled by the executor, its result
    /// completes `pending`.
    fn start_call(&self, pending: PendingId, fut: HostFuture<CallOutcome>);
    /// A task waits.
    fn wait(&self, vm: &VmKey, task: TaskId, wait: WaitFor);
    /// Arms a VM-local timer.
    fn arm_timer(&self, vm: &VmKey, timer: TimerId, after: Duration, period: Option<Duration>);
    /// Cancels a VM-local timer.
    fn cancel_timer(&self, vm: &VmKey, timer: TimerId);
    /// `entityTimers.arm(e, name, ms, repeat, payload)`.
    fn arm_entity_timer(
        &self,
        resource: &ResourceId,
        entity: EntityId,
        name: &str,
        after: Duration,
        repeat: bool,
        payload: Vec<u8>,
    ) -> Result<(), VnError>;
    /// Cancels an entity timer.
    fn cancel_entity_timer(&self, resource: &ResourceId, entity: EntityId, name: &str) -> bool;
    /// Registers a local-event listener for `schema` (declared by the listener or one of its dependencies).
    fn listen_local(&self, listener: &VmKey, schema: &str) -> Result<(), VnError>;
    /// Emits a local event: delivers to other listening resources now and returns whether the emitter listens
    /// itself (the VM then runs its own handlers inline).
    fn emit_local(
        &self,
        emitter: &VmKey,
        schema: &str,
        payload: Value,
        remaining: Duration,
    ) -> Result<bool, VnError>;
    /// Declares an export of the calling resource.
    fn declare_export(&self, owner: &VmKey, decl: ExportDecl) -> Result<(), VnError>;
    /// Calls another resource's export (synchronously, by value): `Ok(Ok(bytes))`, `Ok(Err(call-error))` raised
    /// by the provider, or a runtime refusal.
    fn call_export(
        &self,
        caller: &VmKey,
        owner: &ResourceId,
        name: &str,
        args: Vec<u8>,
        remaining: Duration,
    ) -> Result<ExportResult, VnError>;
    /// A script registered subscription `id` (forwarded to [`Hosts::registrations`]).
    fn registered(&self, ctx: &CallerContext, id: u64, reg: &Registration);
    /// A subscription ended.
    fn cancelled(&self, resource: &ResourceId, id: u64);
    /// A script log line (rate-limited, truncated).
    fn log(&self, resource: &ResourceId, level: LogLevel, message: &str);
    /// Counts one host call.
    fn count_host_call(&self, resource: &ResourceId);
    /// `join.defer(m)` / `join.update(m)` by `resource`'s script on `pending-join` handle `rep` (J3,
    /// [`crate::join`]): reaches the embedder's [`PendingJoinHost`] while the handle is live, else is ignored and
    /// reported once.
    fn pending_join(
        &self,
        resource: &ResourceId,
        rep: u32,
        method: JoinMethod,
        message: Option<crate::join::Message>,
    );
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
    /// Typed events the resource declares (`net-event` records and local events, by schema id; TODO(M2-idl): from
    /// its WIT schema through `vn build`).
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

/// An entry ran far past its deadline where the interrupt could not stop it (contracts §5.10 "an unenforceable
/// deadline escalates to an executor restart"). The executor already restarted the VM and counted a kill; the
/// embedder decides whether to restart the executor (the script child) — see [`crate::embed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escalation {
    /// The resource.
    pub resource: ResourceId,
    /// The unit.
    pub unit: VmUnit,
    /// The entry's deadline.
    pub deadline: Duration,
    /// What it used.
    pub cpu: Duration,
}

/// An entry that ran more than this many times its deadline is an unenforceable deadline ([`Escalation`],
/// `[INVENTED]`: contracts §5.10 says "by a set factor").
pub const UNENFORCEABLE_FACTOR: u32 = 4;

#[derive(Debug, Clone)]
enum HeldEvent {
    Net {
        schema: String,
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
    escalations: Vec<Escalation>,
}

/// Lines of script logs kept for inspection (`[INVENTED]`).
const LOG_RING: usize = 1000;
/// Escalations kept for inspection (`[INVENTED]`).
const ESCALATION_RING: usize = 256;

type EscalationHook = Rc<dyn Fn(&Escalation)>;

struct Core {
    cfg: ExecutorConfig,
    factory: Box<dyn VmFactory>,
    hosts: Hosts,
    clock: Rc<dyn Clock>,
    entities: Rc<dyn EntityDirectory>,
    completions: CompletionQueue,
    calls: HostCalls,
    pending_ids: PendingIds,
    call_ids: RefCell<CallIdGen>,
    traces: Cell<u128>,
    generation: Cell<u64>,
    state: RefCell<State>,
    resources: RefCell<BTreeMap<ResourceId, Loaded>>,
    touched: RefCell<BTreeSet<(ResourceId, VmUnit)>>,
    scope: RefCell<Option<BTreeSet<(ResourceId, VmUnit)>>>,
    depth: Cell<u32>,
    on_escalation: RefCell<Option<EscalationHook>>,
    lease_recheck: RefCell<Option<Rc<dyn LeaseRecheck>>>,
    /// Live `pending-join` handles (J3, [`crate::join`]).
    joins: RefCell<JoinTable>,
    me: Weak<Core>,
}

/// What became of a recovered entity copy ([`Executor::arrive_recovered`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveredArrival {
    /// The P4 re-check passed (or no re-check host is set): `entity.arrived{reason: "recovered"}` was delivered.
    Delivered,
    /// A live fenced lease names the entity with another active Space: no script saw this copy, and the embedder
    /// must despawn it (contracts P4 "despawns a stale copy").
    Stale,
    /// The lease authority could not answer for every lease (a failover in progress): no script saw this copy. Keep
    /// it recovering (it must not act; contracts A4 keeps restored entities RECOVERING) and call
    /// [`Executor::arrive_recovered`] again later. Running it on a partial view could run a stale copy.
    Unavailable,
    /// The executor was dropped before the re-check answered.
    Gone,
}

/// The executor (see the module docs and [`crate::embed`]).
pub struct Executor {
    core: Rc<Core>,
}

/// Maximum nesting of synchronous cross-VM calls (exports, local events) (`[INVENTED]`).
pub const MAX_CALL_DEPTH: u32 = 16;

/// CPU deadline of lifecycle entries (start, stop, beforeReload), which run module top-level code
/// (`[INVENTED]`: the service-executor entry budget of contracts §5.10).
pub const LIFECYCLE_DEADLINE: Duration = Duration::from_millis(250);

/// Deadline of an embedder's export call ([`Executor::call_export_as`], `[INVENTED]`).
pub const HOST_EXPORT_DEADLINE: Duration = Duration::from_millis(250);

/// The dispatch functions the executor itself delivers.
pub mod targets {
    /// `resource.start`.
    pub const ON_START: &str = "vn:runtime/lifecycle-dispatch#on-start";
    /// `resource.stop`.
    pub const ON_STOP: &str = "vn:runtime/lifecycle-dispatch#on-stop";
    /// `resource.beforeReload`.
    pub const ON_BEFORE_RELOAD: &str = "vn:runtime/lifecycle-dispatch#on-before-reload";
    /// Local events.
    pub const ON_LOCAL_EVENT: &str = "vn:events/events-dispatch#on-event";
    /// Client → server events.
    pub const ON_CLIENT_EVENT: &str = "vn:net/server-dispatch#on-event";
    /// Server → client events (client executors).
    pub const ON_SERVER_EVENT: &str = "vn:net/client-dispatch#on-event";
    /// Export calls.
    pub const ON_INVOKE: &str = "vn:services/exports-dispatch#on-invoke";
    /// Entity timer fires.
    pub const ON_ENTITY_TIMER: &str = "vn:timers/entity-timers-dispatch#on-entity-timer";
    /// `entity.arrived`.
    pub const ON_ARRIVED: &str = "vn:entities/entity-dispatch#on-arrived";
}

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
            calls: HostCalls::new(),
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
                escalations: Vec::new(),
            }),
            resources: RefCell::new(BTreeMap::new()),
            touched: RefCell::new(BTreeSet::new()),
            scope: RefCell::new(None),
            depth: Cell::new(0),
            on_escalation: RefCell::new(None),
            lease_recheck: RefCell::new(None),
            joins: RefCell::new(JoinTable::default()),
            me: me.clone(),
        });
        Self { core }
    }

    /// The P4 entity-lease re-check host used by [`Executor::arrive_recovered`] (sim executors of worlds that grant
    /// `leases`).
    pub fn set_lease_recheck(&self, recheck: Rc<dyn LeaseRecheck>) {
        *self.core.lease_recheck.borrow_mut() = Some(recheck);
    }

    /// Delivers `entity.arrived{reason: "recovered"}` for an entity copy the embedder restored into this executor from
    /// a checkpoint (a Cell crash, a migration through the store), **after** the P4 re-check (contracts §5.3 P4: "on
    /// `entity.arrived{reason: "recovered"}` the runtime re-checks an entity lease before scripts run and despawns a
    /// stale copy"):
    ///
    /// - the re-check host says the copy may run (no live lease names the entity with another active Space): the hook
    ///   runs on every resource's handlers with the entity and `space` as context → [`RecoveredArrival::Delivered`];
    /// - it says the copy is stale → no handler runs, [`RecoveredArrival::Stale`]: the embedder despawns the copy;
    /// - it cannot answer (the authority does not see every lease yet) → no handler runs,
    ///   [`RecoveredArrival::Unavailable`]: the embedder keeps the copy recovering and asks again later.
    ///
    /// Without a re-check host the hook is delivered at once (worlds without fenced leases). The future completes when
    /// the authority answers; poll it from the executor's thread (it runs the handlers). A6 restarts of a VM
    /// re-deliver `recovered` to the **same** live copy and need no re-check.
    pub fn arrive_recovered(
        &self,
        entity: EntityId,
        space: SpaceRef,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = RecoveredArrival>>> {
        let verdict = self
            .core
            .lease_recheck
            .borrow()
            .as_ref()
            .map(|r| r.recheck(entity, space));
        let core = self.core.me.clone();
        Box::pin(async move {
            if let Some(v) = verdict {
                match v.await {
                    RecheckVerdict::MayRun => {}
                    RecheckVerdict::Stale => return RecoveredArrival::Stale,
                    RecheckVerdict::Unavailable => return RecoveredArrival::Unavailable,
                }
            }
            let Some(core) = core.upgrade() else {
                return RecoveredArrival::Gone;
            };
            core.deliver_recovered(entity, space);
            RecoveredArrival::Delivered
        })
    }

    /// The executor's side.
    pub fn side(&self) -> Side {
        self.core.cfg.side
    }

    /// Calls `hook` for every [`Escalation`] (an unenforceable deadline, contracts §5.10), right after the VM was
    /// restarted. A server script child restarts the executor (exits for its supervisor); see [`crate::embed`].
    pub fn set_escalation_hook(&self, hook: impl Fn(&Escalation) + 'static) {
        *self.core.on_escalation.borrow_mut() = Some(Rc::new(hook));
    }

    /// Escalations so far (oldest first, the last 256).
    pub fn escalations(&self) -> Vec<Escalation> {
        self.core.state.borrow().escalations.clone()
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
            let out = core.top_level(
                &slot,
                Entry::Start {
                    saved: None,
                    reloaded: false,
                },
                None,
            );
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

    /// A delivery builder: embedders call the generated `Dispatch` traits on it
    /// (`players_dispatch::Dispatch::on_joined(&exec.deliver().context(ctx), ev)`), see [`Delivery`].
    pub fn deliver(&self) -> Delivery<'_> {
        Delivery {
            exec: self,
            resource: None,
            filter: Vec::new(),
            only: None,
            ctx: EntryContext::default(),
            deadline: None,
            sync: false,
        }
    }

    /// Asks the world's connection hook about a join (contracts §5.20 J3; ADR-0004 rev 4.2 §d.4.1): delivers
    /// `vn:connect/hooks#on-request` with a live `pending-join` handle backed by `join`, as one hook entry per join
    /// (its own task on the hook resource's service VM, not a service activation). The future resolves with the
    /// handler's decision, or `None` when no handler answered, the handler failed, its VM restarted, or
    /// [`crate::join::MAX_LIVE_JOINS`] handles are live. The handle stops being live when the future resolves or is
    /// dropped: drop it at the 20 s / 5 min deadline and the hook's task is never resumed again. Call on the
    /// executor's thread; the future itself may be awaited anywhere.
    pub fn deliver_join_request(
        &self,
        player: vn_types::PlayerId,
        claims: Vec<(String, String)>,
        build: String,
        join: Arc<dyn PendingJoinHost>,
    ) -> HostFuture<Option<crate::join::Decision>> {
        use vn_api::connect::hooks::{Dispatch as _, PendingJoin};
        use vn_api::connect::identity_provider::Claim;
        let Some((rep, live)) = self.core.joins.borrow_mut().open(join) else {
            return crate::calls::ready(None);
        };
        let claims = claims
            .into_iter()
            .map(|(key, value)| Claim { key, value })
            .collect();
        let inner = self.deliver().on_request(
            vcore::PlayerId(player.get()),
            claims,
            build,
            &PendingJoin { rep },
        );
        Box::pin(JoinAnswer { inner, live })
    }

    /// Live `pending-join` handles (J3).
    pub fn live_joins(&self) -> usize {
        self.core.joins.borrow().live()
    }

    /// Fires a lifecycle hook (contracts §5.5) on every VM whose side it fires on, in load order. `payload` is the
    /// hook's typed record (`PlayerJoined`, `EntityArrived`, ... as a marshalled value). Prefer the generated
    /// `Dispatch` traits on [`Executor::deliver`], which build the record from its Rust type.
    pub fn dispatch_hook(&self, hook: HookName, payload: Value, ctx: EntryContext) {
        if !hook.fires_on(self.core.cfg.side) {
            return;
        }
        let Some(target) = idl::hook_target(hook) else {
            return;
        };
        let _ = self
            .deliver()
            .context(ctx)
            .deadline(hook.deadline())
            .run(target, vec![value_to_val(&payload)]);
    }

    /// Delivers a client → server event (contracts SR6: validated by the bus against the resource's declared
    /// `client->*` schema and rate-limited per player, not authorized; held while the resource switches). `schema`
    /// is the schema id; the handlers get `(player, payload, ctx)` (`vn:net/server-dispatch#on-event`).
    pub fn deliver_client_event(
        &self,
        player: PlayerId,
        owner: &ResourceId,
        schema: &str,
        payload: Value,
        ctx: EntryContext,
    ) -> Result<(), VnError> {
        let core = &self.core;
        let now = core.clock.mono();
        let route = core
            .state
            .borrow_mut()
            .bus
            .ingest_client(player, owner, schema, &payload, now)?;
        if route.side != core.cfg.side {
            return Err(VnError::denied(format!(
                "{schema} is handled on {}",
                route.side
            )));
        }
        let held = HeldEvent::Net {
            schema: schema.to_owned(),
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

    /// Delivers a server → client event to a client VM (client executors): the resource must declare `schema` as a
    /// `sim->client`/`service->client` event and the payload must validate; handlers get `(payload)`
    /// (`vn:net/client-dispatch#on-event`).
    pub fn deliver_server_event(
        &self,
        owner: &ResourceId,
        schema: &str,
        payload: Value,
    ) -> Result<(), VnError> {
        let core = &self.core;
        if core.cfg.side != Side::Client {
            return Err(VnError::denied("server events are delivered on clients"));
        }
        if !core.resources.borrow().contains_key(owner) {
            return Err(VnError::new(
                ErrorKind::NotFound,
                format!("{owner} is not loaded"),
            ));
        }
        core.state
            .borrow_mut()
            .bus
            .check_server_event(owner, schema, &payload)?;
        let d = Dispatch::new(targets::ON_SERVER_EVENT, vec![value_to_val(&payload)])
            .matching("schema", Val::str(schema));
        if let Some(slot) = core.slot(owner, &VmUnit::Client) {
            core.run_deferrable(&slot.key, Entry::Dispatch(d));
        }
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

    /// Polls async host calls, drains completions, fires due timers and entity timers.
    pub fn pump(&self) {
        let core = &self.core;
        let now = core.clock.mono();
        let faulted = core.calls.poll(&core.completions);
        if !faulted.is_empty() {
            // ADR-0001 I1 / contracts A6: a host future that panicked while polled here (outside any entry) taints
            // the VM that started the call; it restarts like a VM whose host function panicked during an entry.
            let keys: Vec<VmKey> = {
                let st = core.state.borrow();
                faulted
                    .iter()
                    .filter_map(|p| st.scheduler.waiter(*p).cloned())
                    .collect()
            };
            for key in keys {
                if core.slot_by_key(&key).is_some() {
                    core.log(
                        &key.resource,
                        LogLevel::Error,
                        "an async host call panicked: VM restarted (A6)",
                    );
                    let _ = core.restart(&key.resource, &key.unit);
                }
            }
        }
        let completions = core.completions.drain();
        let wakes = {
            let mut st = core.state.borrow_mut();
            for (p, r) in completions {
                st.scheduler.complete(p, r);
            }
            st.scheduler.advance(now)
        };
        {
            // Calls whose wait is gone (deadline passed, VM replaced) are cancelled at the host.
            let st = core.state.borrow();
            core.calls.retain(|p| st.scheduler.is_waiting(p));
        }
        for w in wakes {
            core.run_wake(w);
        }
        let fires = core.state.borrow_mut().entity_timers.due(now);
        for f in fires {
            let slot = core.slot(&f.resource, &self.sim_or_side_unit());
            if let Some(slot) = slot {
                #[allow(clippy::cast_precision_loss)]
                let e = Val::Num(f.entity.get() as f64);
                let d = Dispatch::new(targets::ON_ENTITY_TIMER, vec![e, Val::Bytes(f.payload)])
                    .matching("name", Val::Str(f.name))
                    .context(EntryContext {
                        entity: Some(f.entity),
                        ..EntryContext::default()
                    });
                core.run_deferrable(&slot.key, Entry::Dispatch(d));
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

    /// Whether a resource is loaded.
    pub fn is_loaded(&self, id: &ResourceId) -> bool {
        self.core.resources.borrow().contains_key(id)
    }

    /// The loaded resources, in load order.
    pub fn resources(&self) -> Vec<ResourceId> {
        self.core.state.borrow().order.clone()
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

    /// Async host calls in flight.
    pub fn calls_in_flight(&self) -> usize {
        self.core.calls.len()
    }

    /// Calls an export on behalf of the host (tests, `vn admin`), as if from `caller`, with byte arguments.
    pub fn call_export_as(
        &self,
        caller: &ResourceId,
        owner: &ResourceId,
        name: &str,
        args: Vec<u8>,
    ) -> Result<ExportResult, VnError> {
        let unit = self.sim_or_side_unit();
        let key = self
            .core
            .slot(caller, &unit)
            .or_else(|| {
                self.core
                    .resources
                    .borrow()
                    .get(caller)
                    .and_then(|l| l.units.values().next().cloned())
            })
            .map(|s| s.key.clone())
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, "caller not loaded"))?;
        let r = self
            .core
            .call_export(&key, owner, name, args, HOST_EXPORT_DEADLINE);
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

// ------------------------------------------------------------------------------------------------------------------
// Deliveries
// ------------------------------------------------------------------------------------------------------------------

/// A scoped delivery of generated dispatch functions (an `rt::Deliver`, so every generated `Dispatch` trait is
/// implemented for it). Build it with [`Executor::deliver`]; by default it reaches every registration of the
/// dispatch function in every loaded resource, in load order.
pub struct Delivery<'a> {
    exec: &'a Executor,
    resource: Option<ResourceId>,
    filter: Vec<(String, Val)>,
    only: Option<BTreeSet<u64>>,
    ctx: EntryContext,
    deadline: Option<Duration>,
    sync: bool,
}

impl Delivery<'_> {
    /// Only this resource's handlers.
    pub fn to(mut self, resource: &ResourceId) -> Self {
        self.resource = Some(resource.clone());
        self
    }
    /// Only registrations whose argument `arg` equals `v` (`matching("schema", Val::str(id))`).
    pub fn matching(mut self, arg: &str, v: Val) -> Self {
        self.filter.push((arg.to_owned(), v));
        self
    }
    /// Only these subscription ids ([`crate::host::RegistrationSink`]).
    pub fn subscriptions(mut self, ids: impl IntoIterator<Item = u64>) -> Self {
        self.only = Some(ids.into_iter().collect());
        self
    }
    /// The acting context (player, session, entity, receipt) of the handler tasks (P6).
    pub fn context(mut self, ctx: EntryContext) -> Self {
        self.ctx = ctx;
        self
    }
    /// A tighter deadline than the resource's entry deadline (contracts §5.5: 2 ms for `entity.leaving`).
    pub fn deadline(mut self, d: Option<Duration>) -> Self {
        self.deadline = d;
        self
    }
    /// Handlers run synchronously (cannot wait); the first one's return value is the result.
    pub fn synchronous(mut self) -> Self {
        self.sync = true;
        self
    }

    fn dispatch(&self, target: &str, args: Vec<Val>, reply: Option<ReplyTo>) -> Dispatch {
        Dispatch {
            target: target.to_owned(),
            filter: self.filter.clone(),
            only: self.only.clone(),
            args,
            ctx: self.ctx.clone(),
            sync: self.sync,
            reply,
        }
    }

    /// Runs `target` with `args` on every matching VM now; the first non-`nil` handler result.
    pub fn run(&self, target: &str, args: Vec<Val>) -> Option<Val> {
        let core = &self.exec.core;
        let mut first = None;
        for slot in core.slots_for(self.resource.as_ref()) {
            let out = core.top_level(
                &slot,
                Entry::Dispatch(self.dispatch(target, args.clone(), None)),
                self.deadline,
            );
            if first.is_none()
                && let Some(v) = out.value.filter(|v| *v != Value::Nil)
            {
                first = Some(value_to_val(&v));
            }
        }
        first
    }
}

impl Deliver for Delivery<'_> {
    fn deliver(&self, target: &'static str, args: Vec<Val>) -> Option<Val> {
        self.run(target, args)
    }
    fn deliver_async(&self, target: &'static str, args: Vec<Val>) -> HostFuture<Option<Val>> {
        let (fut, done) = oneshot::<Option<Val>>();
        let reply = ReplyTo::new(done);
        let core = &self.exec.core;
        for slot in core.slots_for(self.resource.as_ref()) {
            core.top_level(
                &slot,
                Entry::Dispatch(self.dispatch(target, args.clone(), Some(reply.clone()))),
                self.deadline,
            );
        }
        // A handler task that is still running (it yielded) keeps a clone and answers when it finishes; if none
        // took the reply, dropping this last clone answers `None`.
        drop(reply);
        fut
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

/// The typed `entity.arrived` record (`vn:entities/entity-dispatch.entity-arrived`).
pub fn arrived_record(entity: EntityId, reason: ArrivedReason) -> Val {
    use vn_api::entities::entity_dispatch as ed;
    use vn_api::support::ToVal;
    ed::EntityArrived {
        entity: vcore::EntityId(entity.get()),
        from: None,
        reason: match reason {
            ArrivedReason::Handoff => ed::ArriveReason::Handoff,
            ArrivedReason::Space => ed::ArriveReason::Space,
            ArrivedReason::Recovered => ed::ArriveReason::Recovered,
            ArrivedReason::Reload => ed::ArriveReason::Reload,
        },
    }
    .to_val()
}

/// The typed `event-context` record of a client event (`vn:net/server.event-context`).
pub fn event_context_record(ctx: &EntryContext, tick: u64) -> Val {
    use vn_api::support::ToVal;
    vn_api::net::server::EventContext {
        session: vcore::SessionId(ctx.session.map_or(0, |s| s.get())),
        tick: vcore::Tick(tick),
        receipt: ctx
            .receipt
            .as_ref()
            .map(|r| vcore::Receipt(r.as_bytes().to_vec())),
    }
    .to_val()
}

impl Core {
    fn services_weak(&self) -> Weak<dyn ExecutorServices> {
        let w: Weak<dyn ExecutorServices> = self.me.clone();
        w
    }

    fn policy_weak(&self) -> Weak<dyn NetPolicy> {
        let w: Weak<dyn NetPolicy> = self.me.clone();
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

    fn slots_for(&self, only: Option<&ResourceId>) -> Vec<Rc<Slot>> {
        let order = self.state.borrow().order.clone();
        let res = self.resources.borrow();
        order
            .iter()
            .filter(|id| only.is_none_or(|o| o == *id))
            .filter_map(|id| res.get(id))
            .filter(|l| !l.suspended)
            .flat_map(|l| l.units.values().cloned())
            .collect()
    }

    /// `entity.arrived{reason: "recovered"}` for a restored copy, on every resource's handlers (after the P4
    /// re-check, [`Executor::arrive_recovered`]).
    fn deliver_recovered(&self, entity: EntityId, space: SpaceRef) {
        let hook = HookName::EntityArrived;
        if !hook.fires_on(self.cfg.side) {
            return;
        }
        for slot in self.slots_for(None) {
            let entry = Entry::Dispatch(
                Dispatch::new(
                    targets::ON_ARRIVED,
                    vec![arrived_record(entity, ArrivedReason::Recovered)],
                )
                .context(EntryContext {
                    entity: Some(entity),
                    space: Some(space),
                    ..EntryContext::default()
                }),
            );
            let _ = self.top_level(&slot, entry, hook.deadline());
        }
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
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, format!("no entry for {unit}")))?
            .clone();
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
            let raise = Raise::new();
            VmSpec {
                key: VmKey {
                    resource: id.clone(),
                    unit: unit.clone(),
                    generation,
                },
                manifest: l.manifest.clone(),
                bundle: l.bundle.clone(),
                entry,
                written_entry: written,
                caps: l.caps.clone(),
                eval: l.eval.clone(),
                memory_limit: budget.memory_ceiling,
                hosts: self.hosts_for(unit.side(), &l.manifest, &l.caps, &raise),
                raise,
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

    /// The embedder's hosts one VM may use: only interfaces the side imports, whose capability the resource holds
    /// and whose `@unstable` feature its manifest enables; guards in front of KV, HTTP, plugins and net. Ungranted
    /// APIs have no host, so they do not resolve.
    fn hosts_for(
        &self,
        side: Side,
        manifest: &Manifest,
        caps: &EffectiveCaps,
        raise: &Raise,
    ) -> Hosts {
        let mut api: ApiHosts = self.hosts.api.clone();
        for path in vn_api::bind::PROVIDED {
            let imported = idl::import(side, path).is_some_and(|imp| {
                imp.unstable
                    .is_none_or(|feature| manifest.features.contains(feature))
            });
            let granted =
                idl::interface(path).is_some_and(|i| !i.grant || idl::granted(caps, i.capability));
            if !imported || !granted || idl::RUNTIME_INTERFACES.contains(path) {
                api.withdraw(path);
            }
        }
        if let Some(inner) = api.kv_kv.take() {
            api.kv_kv = Some(Rc::new(KvGuard {
                inner,
                caps: caps.clone(),
            }));
        }
        if let Some(inner) = api.http_http.take() {
            api.http_http = Some(Rc::new(HttpGuard {
                inner,
                caps: caps.clone(),
                raise: raise.clone(),
            }));
        }
        if let Some(inner) = api.services_plugins.take() {
            api.services_plugins = Some(Rc::new(PluginGuard {
                inner,
                caps: caps.clone(),
            }));
        }
        if let Some(inner) = api.net_server.take() {
            api.net_server = Some(Rc::new(NetServerGuard {
                inner,
                policy: self.policy_weak(),
                raise: raise.clone(),
            }));
        }
        if let Some(inner) = api.net_client.take() {
            api.net_client = Some(Rc::new(NetClientGuard {
                inner,
                policy: self.policy_weak(),
                raise: raise.clone(),
            }));
        }
        Hosts {
            api,
            natives: if side == Side::Client {
                self.hosts.natives.clone()
            } else {
                None
            },
            registrations: self.hosts.registrations.clone(),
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

    /// Runs one entry on a VM: containment, accounting, kill strikes, the unenforceable-deadline escalation. Used for
    /// top-level and nested entries.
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
        // Contracts §5.10: far past the deadline means the interrupt could not stop the entry (a long builtin):
        // restart the VM, count a kill, report the escalation. Not in deterministic fuel mode (no real CPU there).
        let overran = limits.fuel.is_none()
            && !limits.deadline.is_zero()
            && out.cpu > limits.deadline.saturating_mul(UNENFORCEABLE_FACTOR)
            && !matches!(out.status, EntryStatus::HostFault(_));
        if overran {
            slot.faulted.set(true);
            out.status = EntryStatus::Overran;
            out.value = None;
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
                // A kill drops the entry's task, so the rest of that handler never runs; say so in the resource's log
                // (a single kill was silent until the third suspended the resource).
                self.log(
                    &id,
                    LogLevel::Warn,
                    &format!(
                        "budget: an entry was killed after {:.2} ms of CPU against its {:.2} ms deadline; the rest of \
                         that handler did not run",
                        out.cpu.as_secs_f64() * 1000.0,
                        limits.deadline.as_secs_f64() * 1000.0
                    ),
                );
                self.strike(&id, now);
                return out;
            }
            EntryStatus::Overran => {
                let r = st.monitor.row(&id);
                r.kills = r.kills.saturating_add(1);
                let esc = Escalation {
                    resource: id.clone(),
                    unit: slot.key.unit.clone(),
                    deadline: limits.deadline,
                    cpu: out.cpu,
                };
                if st.escalations.len() >= ESCALATION_RING {
                    st.escalations.remove(0);
                }
                st.escalations.push(esc.clone());
                drop(st);
                self.log(
                    &id,
                    LogLevel::Error,
                    &format!(
                        "unenforceable deadline: an entry ran {} ms against {} ms (escalated)",
                        out.cpu.as_millis(),
                        limits.deadline.as_millis()
                    ),
                );
                self.strike(&id, now);
                let hook = self.on_escalation.borrow().clone();
                if let Some(hook) = hook {
                    hook(&esc);
                }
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
            schema,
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
            let ctx = EntryContext {
                player: Some(player),
                ..ctx
            };
            #[allow(clippy::cast_precision_loss)]
            let args = vec![
                Val::Num(player.get() as f64),
                value_to_val(&payload),
                event_context_record(&ctx, self.clock.tick()),
            ];
            let d = Dispatch::new(targets::ON_CLIENT_EVENT, args)
                .matching("schema", Val::Str(schema))
                .context(ctx);
            self.run_deferrable(&key, Entry::Dispatch(d));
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
        self.run_nested_top(
            &slot,
            Entry::Start {
                saved: None,
                reloaded: true,
            },
        );
        let entities = if unit.side() == Side::Sim {
            self.entities.entities_with_components_of(id)
        } else {
            Vec::new()
        };
        for e in &entities {
            self.run_nested_top(&slot, arrived_entry(*e, ArrivedReason::Recovered));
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
                    reloaded: true,
                },
            );
            if u.side() == Side::Sim {
                for e in self.entities.entities_with_components_of(id) {
                    self.run_nested_top(&slot, arrived_entry(e, ArrivedReason::Reload));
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

fn arrived_entry(e: EntityId, reason: ArrivedReason) -> Entry {
    Entry::Dispatch(
        Dispatch::new(targets::ON_ARRIVED, vec![arrived_record(e, reason)]).context(EntryContext {
            entity: Some(e),
            ..EntryContext::default()
        }),
    )
}

/// Reads a provider's `VnResult<buffer, CallError>` (`{ ok, value | error }`).
fn export_result(v: &Value) -> Option<ExportResult> {
    let val = value_to_val(v);
    match val.get("ok") {
        Val::Bool(true) => val_bytes(val.get("value")).map(Ok),
        Val::Bool(false) => Some(Err(val.get("error").clone())),
        _ => None,
    }
}

impl NetPolicy for Core {
    fn check_emit(
        &self,
        ctx: &CallerContext,
        target: &NetTarget,
        schema: &str,
        payload: &Value,
    ) -> Result<(), VnError> {
        let now = self.clock.mono();
        self.state.borrow_mut().bus.check_emit(
            ctx.resource(),
            ctx.side(),
            schema,
            target,
            payload,
            now,
        )
    }
    fn check_client_emit(
        &self,
        ctx: &CallerContext,
        schema: &str,
        payload: &Value,
    ) -> Result<(), VnError> {
        let now = self.clock.mono();
        self.state
            .borrow_mut()
            .bus
            .check_client_emit(ctx.resource(), schema, payload, now)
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
    fn start_call(&self, pending: PendingId, fut: HostFuture<CallOutcome>) {
        self.calls.start(pending, fut, &self.completions);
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
    fn arm_entity_timer(
        &self,
        resource: &ResourceId,
        entity: EntityId,
        name: &str,
        after: Duration,
        repeat: bool,
        payload: Vec<u8>,
    ) -> Result<(), VnError> {
        let now = self.clock.mono();
        self.state
            .borrow_mut()
            .entity_timers
            .arm(entity, resource, name, after, repeat, payload, now)
    }
    fn cancel_entity_timer(&self, resource: &ResourceId, entity: EntityId, name: &str) -> bool {
        self.state
            .borrow_mut()
            .entity_timers
            .cancel(entity, resource, name)
    }
    fn listen_local(&self, listener: &VmKey, schema: &str) -> Result<(), VnError> {
        let (deps, _) = self
            .caller_info(listener)
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, "listener not loaded"))?;
        let mut st = self.state.borrow_mut();
        let owner = st
            .bus
            .owner_of(&listener.resource, &deps, schema)
            .ok_or_else(|| {
                VnError::new(
                    ErrorKind::NotFound,
                    format!(
                        "no event {schema} declared by {} or its dependencies",
                        listener.resource
                    ),
                )
            })?;
        st.bus
            .listen_local(&listener.resource, &deps, &owner, schema)
    }
    fn emit_local(
        &self,
        emitter: &VmKey,
        schema: &str,
        payload: Value,
        remaining: Duration,
    ) -> Result<bool, VnError> {
        let (deps, _) = self
            .caller_info(emitter)
            .ok_or_else(|| VnError::new(ErrorKind::NotFound, "emitter not loaded"))?;
        let now = self.clock.mono();
        let listeners = {
            let mut st = self.state.borrow_mut();
            let owner = st
                .bus
                .owner_of(&emitter.resource, &deps, schema)
                .ok_or_else(|| {
                    VnError::new(
                        ErrorKind::NotFound,
                        format!(
                            "no event {schema} declared by {} or its dependencies",
                            emitter.resource
                        ),
                    )
                })?;
            st.bus
                .emit_local(&emitter.resource, &deps, &owner, schema, &payload, now)?
        };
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
            let d = Dispatch::new(targets::ON_LOCAL_EVENT, vec![value_to_val(&payload)])
                .matching("schema", Val::str(schema));
            let _ = self.run_on(&slot, Entry::Dispatch(d), limits);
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
        args: Vec<u8>,
        remaining: Duration,
    ) -> Result<ExportResult, VnError> {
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
        let d = Dispatch::new(
            targets::ON_INVOKE,
            vec![Val::str(caller.resource.as_str()), Val::Bytes(args)],
        )
        .matching("name", Val::str(name))
        .synchronous();
        let out = self.run_on(&slot, Entry::Dispatch(d), limits);
        self.depth.set(depth);
        match out.status {
            EntryStatus::Ok => out.value.as_ref().and_then(export_result).ok_or_else(|| {
                VnError::new(
                    ErrorKind::Script,
                    format!("{owner}.{name} returned no {{ ok, value | error }} result"),
                )
            }),
            EntryStatus::ScriptError(e) => Err(VnError::new(ErrorKind::Script, e)),
            EntryStatus::Killed | EntryStatus::Overran => Err(VnError::new(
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
    fn registered(&self, ctx: &CallerContext, id: u64, reg: &Registration) {
        if let Some(sink) = &self.hosts.registrations {
            sink.registered(ctx, id, reg);
        }
    }
    fn cancelled(&self, resource: &ResourceId, id: u64) {
        if let Some(sink) = &self.hosts.registrations {
            sink.cancelled(resource, id);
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
    fn pending_join(
        &self,
        resource: &ResourceId,
        rep: u32,
        method: JoinMethod,
        message: Option<crate::join::Message>,
    ) {
        // The table borrow ends before the host runs.
        let action = self.joins.borrow_mut().call(rep);
        match action {
            JoinAction::Live(host) => {
                if message.is_none() {
                    self.log(
                        resource,
                        LogLevel::Warn,
                        &format!(
                            "join.{}: the argument is not a message (text or card): the default text is shown (J3)",
                            method.as_str()
                        ),
                    );
                }
                match method {
                    JoinMethod::Defer => host.defer(message),
                    JoinMethod::Update => host.update(message),
                }
            }
            JoinAction::Dead(first) => {
                if let Some(host) = first {
                    host.ignored(method);
                    self.log(
                        resource,
                        LogLevel::Warn,
                        &format!(
                            "join.{} after the decision, the deadline or a VM restart: ignored (J3)",
                            method.as_str()
                        ),
                    );
                }
            }
            JoinAction::Unknown => self.log(
                resource,
                LogLevel::Warn,
                &format!(
                    "join.{}: not a live pending-join handle: ignored (J3)",
                    method.as_str()
                ),
            ),
        }
    }
}

impl Core {
    fn log(&self, resource: &ResourceId, level: LogLevel, message: &str) {
        ExecutorServices::log(self, resource, level, message);
    }
}

/// The default export declaration of `exports.provide(name, fn)`: callable by resources that declare a dependency on
/// the provider (contracts §5.2: "between resources with a declared dependency"; the callee's WIT `callers=` ACL
/// replaces it once `vn build` passes resource schemas, TODO(M2-idl)).
pub fn default_export(name: &str) -> ExportDecl {
    ExportDecl {
        interface: "exports".into(),
        name: name.to_owned(),
        callers: [CallerAcl::Dependents].into_iter().collect(),
    }
}
