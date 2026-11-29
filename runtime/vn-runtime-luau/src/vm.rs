// SPDX-License-Identifier: MIT OR Apache-2.0
//! The Luau VM: one sandboxed `lua_State` per (resource, unit) per executor (contracts A6, ADR-0004 §h).
//!
//! ## Sandbox
//! - Standard libraries: `coroutine`, `table`, `string`, `utf8`, `bit32`, `math`, `buffer`, `vector` and the base
//!   library minus `getfenv`, `setfenv`, `loadstring`, `collectgarbage`, `gcinfo`, `newproxy` and `print` (replaced
//!   by a log-backed one). No `os`, `io`, `debug`, `package`, `require` of files, or bytecode loading.
//! - `Lua::sandbox(true)` makes every builtin table, builtin metatable and the global table read-only and turns on
//!   `safeenv`. Each module runs in its own environment table (writes stay local, reads fall through to the frozen
//!   builtins) with its own bundle-scoped `require`.
//! - Every load is text-only after the [`crate::ingest`] checks; modules compile in memory when the VM is created.
//! - Memory: the VM's allocator limit is the budget ceiling (contracts §5.10); values the host builds inside the VM
//!   go through the same allocator, so they count too.
//! - CPU: an interrupt checks a flag set by the [`crate::watchdog`] (or deterministic fuel in test mode). Once an
//!   entry is killed every later interrupt fails again, so `pcall` cannot swallow the kill.
//! - Host functions run under `catch_unwind`; a panic **taints** the VM (A6), and the executor replaces it.
//!
//! ## Tasks
//! Every handler runs in its own coroutine (a *task*). Awaiting host calls and `vn.sleep` register a wait with the
//! executor's scheduler and yield the task; a [`Wake`] resumes it with the delivered result. Only the task's own
//! coroutine may wait (not a script `coroutine.wrap` inside it), and a task resumed by script code instead of the
//! scheduler fails.

use core::time::Duration;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::time::Instant;

use mlua::thread::ThreadStatus;
use mlua::{Function, Lua, LuaOptions, MultiValue, StdLib, Table, VmState};
use vn_runtime_core::bundle::ModulePath;
use vn_runtime_core::capability::EffectiveCaps;
use vn_runtime_core::ceiling::NativeTable;
use vn_runtime_core::error::{ErrorKind, VnError, truncate_utf8};
use vn_runtime_core::executor::{
    Entry, EntryContext, EntryLimits, EntryOutcome, EntryStatus, ExecutorServices, LogLevel,
    ScriptVm, VmFactory, VmSpec,
};
use vn_runtime_core::host::{Hosts, TraceId};
use vn_runtime_core::idem::CallId;
use vn_runtime_core::limits::{CLIENT_COMPILE_MAX, ERROR_MESSAGE_MAX_BYTES};
use vn_runtime_core::manifest::ConfigValue;
use vn_runtime_core::provenance::EvalPolicy;
use vn_runtime_core::scheduler::{TaskId, VmKey, Wake, WakeValue};
use vn_runtime_core::side::Side;
use vn_runtime_core::value::Value;
use vn_types::{NodeId, ResourceId};

use crate::marshal;
use crate::watchdog::{ExpiryFlag, Token, Watchdog};

/// The message of a CPU kill (scripts see it if they catch it; they cannot stop it).
pub const KILL_MESSAGE: &str = "BudgetError: the entry ran out of CPU time";

/// Globals removed before sandboxing (ADR-0004 §h, F04).
const REMOVED_GLOBALS: &[&str] = &[
    "getfenv",
    "setfenv",
    "loadstring",
    "load",
    "dofile",
    "loadfile",
    "require",
    "collectgarbage",
    "gcinfo",
    "newproxy",
    "print",
    "debug",
    "os",
    "io",
    "package",
    "module",
];

/// Tuning of the Luau host.
#[derive(Debug, Clone)]
pub struct LuauOptions {
    /// Compile cap for client bundles (contracts §5.17: ≤ 2 s per bundle).
    pub client_compile_limit: Duration,
    /// CPU accounted per interrupt check in deterministic fuel mode (ADR-0004 §j test mode, `[INVENTED]`).
    pub fuel_unit: Duration,
}

impl Default for LuauOptions {
    fn default() -> Self {
        Self {
            client_compile_limit: CLIENT_COMPILE_MAX,
            fuel_unit: Duration::from_nanos(100),
        }
    }
}

/// Creates Luau VMs for an executor ([`VmFactory`]).
#[derive(Debug, Clone, Default)]
pub struct LuauFactory {
    opts: LuauOptions,
}

impl LuauFactory {
    /// A factory with the default options.
    pub fn new() -> Self {
        Self::default()
    }
    /// A factory with explicit options.
    pub fn with_options(opts: LuauOptions) -> Self {
        Self { opts }
    }
}

impl VmFactory for LuauFactory {
    fn create(&self, spec: VmSpec) -> Result<Box<dyn ScriptVm>, VnError> {
        LuauVm::new(spec, &self.opts).map(|vm| Box::new(vm) as Box<dyn ScriptVm>)
    }
}

// ------------------------------------------------------------------------------------------------------------------
// CPU budget of the running entry
// ------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
pub(crate) struct Budget {
    active: Cell<bool>,
    killed: Cell<bool>,
    fuel: Cell<Option<u64>>,
    checks: Cell<u64>,
    seq: Cell<u64>,
    flag: Arc<ExpiryFlag>,
    fallback: Cell<Option<Instant>>,
    deadline: Cell<Option<Instant>>,
    token: Cell<Option<Token>>,
    fuel_unit: Cell<Duration>,
}

impl Budget {
    fn begin(&self, limits: EntryLimits, fuel_unit: Duration) {
        self.seq.set(self.seq.get().wrapping_add(1));
        self.killed.set(false);
        self.checks.set(0);
        self.fuel_unit.set(fuel_unit);
        self.fallback.set(None);
        let now = Instant::now();
        let at = now.checked_add(limits.deadline);
        self.deadline.set(at);
        match limits.fuel {
            Some(f) => {
                // Deterministic: the fuel, but never more than the deadline expressed in fuel units.
                let by_deadline = limits
                    .deadline
                    .as_nanos()
                    .checked_div(fuel_unit.as_nanos())
                    .map_or(u64::MAX, |n| u64::try_from(n).unwrap_or(u64::MAX));
                self.fuel.set(Some(f.min(by_deadline)));
            }
            None => {
                self.fuel.set(None);
                match (Watchdog::global(), at) {
                    (Some(dog), Some(at)) => {
                        self.token
                            .set(Some(dog.register(at, self.flag.clone(), self.seq.get())));
                    }
                    (None, at) => self.fallback.set(at),
                    _ => {}
                }
            }
        }
        self.active.set(true);
    }

    fn end(&self) {
        self.active.set(false);
        if let (Some(t), Some(dog)) = (self.token.take(), Watchdog::global()) {
            dog.cancel(t);
        }
    }

    /// The interrupt check: `true` kills.
    fn check(&self) -> bool {
        if !self.active.get() {
            return false;
        }
        self.checks.set(self.checks.get().wrapping_add(1));
        if self.killed.get() {
            return true;
        }
        let out = match self.fuel.get() {
            Some(0) => true,
            Some(n) => {
                self.fuel.set(Some(n.saturating_sub(1)));
                false
            }
            None => {
                self.flag.expired(self.seq.get())
                    || self.fallback.get().is_some_and(|d| Instant::now() >= d)
            }
        };
        if out {
            self.killed.set(true);
        }
        out
    }

    /// Time left in this entry (for nested calls, contracts §5.2 propagation).
    pub(crate) fn remaining(&self) -> Duration {
        match self.fuel.get() {
            Some(f) => self
                .fuel_unit
                .get()
                .saturating_mul(u32::try_from(f).unwrap_or(u32::MAX)),
            None => self.deadline.get().map_or(Duration::ZERO, |d| {
                d.saturating_duration_since(Instant::now())
            }),
        }
    }
}

// ------------------------------------------------------------------------------------------------------------------
// Shared VM state (reachable from host functions)
// ------------------------------------------------------------------------------------------------------------------

pub(crate) struct Task {
    pub(crate) thread: mlua::Thread,
    pub(crate) ctx: EntryContext,
    pub(crate) call_id: CallId,
    pub(crate) trace: TraceId,
    pub(crate) waiting: bool,
    pub(crate) delivered: Option<Result<Value, VnError>>,
    pub(crate) sync: bool,
}

#[derive(Default)]
pub(crate) struct Modules {
    pub(crate) compiled: BTreeMap<ModulePath, Function>,
    pub(crate) loaded: BTreeMap<ModulePath, mlua::Value>,
    pub(crate) loading: BTreeSet<ModulePath>,
    pub(crate) side: Option<Table>,
    pub(crate) shared: Option<Table>,
    pub(crate) generated: BTreeMap<ResourceId, Table>,
    pub(crate) plugin: BTreeMap<String, Table>,
}

/// What host functions see.
pub(crate) struct Shared {
    pub(crate) key: VmKey,
    pub(crate) side: Side,
    pub(crate) node: NodeId,
    pub(crate) caps: EffectiveCaps,
    pub(crate) eval: Option<EvalPolicy>,
    pub(crate) hosts: Hosts,
    pub(crate) services: Weak<dyn ExecutorServices>,
    pub(crate) config: BTreeMap<String, ConfigValue>,
    pub(crate) dependencies: BTreeSet<ResourceId>,
    pub(crate) natives: NativeTable,
    pub(crate) tainted: Cell<bool>,
    pub(crate) oom: Cell<bool>,
    pub(crate) budget: Rc<Budget>,
    pub(crate) tasks: RefCell<BTreeMap<u64, Task>>,
    pub(crate) stack: RefCell<Vec<u64>>,
    pub(crate) next_id: Cell<u64>,
    pub(crate) saved: RefCell<Option<Value>>,
    pub(crate) internal: RefCell<Option<Table>>,
    pub(crate) builtins: RefCell<Option<Table>>,
    pub(crate) errors: RefCell<Vec<String>>,
    pub(crate) modules: RefCell<Modules>,
    /// `__vn_microtask` jobs of the running entry (vn-tsc TP3, X13), with the context of the task that queued them.
    pub(crate) microtasks:
        RefCell<std::collections::VecDeque<(Function, EntryContext, Option<CallId>)>>,
}

/// How one task run ended.
pub(crate) enum TaskEnd {
    Done(MultiValue),
    Yielded,
    Failed,
}

impl Shared {
    pub(crate) fn resource(&self) -> &ResourceId {
        &self.key.resource
    }

    pub(crate) fn svc(&self) -> Result<Rc<dyn ExecutorServices>, VnError> {
        self.services
            .upgrade()
            .ok_or_else(|| VnError::new(ErrorKind::Unavailable, "the executor is gone"))
    }

    pub(crate) fn next_id(&self) -> u64 {
        let n = self.next_id.get().wrapping_add(1);
        self.next_id.set(n);
        n
    }

    fn internal_fn(&self, name: &str) -> mlua::Result<Function> {
        let internal = self
            .internal
            .borrow()
            .clone()
            .ok_or_else(|| mlua::Error::runtime("the binding is not initialised"))?;
        internal.raw_get(name)
    }

    /// The innermost running task (any coroutine inside it).
    pub(crate) fn running(&self) -> Result<u64, VnError> {
        self.stack
            .borrow()
            .last()
            .copied()
            .ok_or_else(|| VnError::new(ErrorKind::Script, "no task is running"))
    }

    /// The running task, which must be executing on its own coroutine (not a script coroutine inside it), must not
    /// be synchronous and must not already wait.
    pub(crate) fn awaitable(&self, lua: &Lua) -> Result<u64, VnError> {
        let id = self.running()?;
        let tasks = self.tasks.borrow();
        let t = tasks
            .get(&id)
            .ok_or_else(|| VnError::new(ErrorKind::Script, "no task is running"))?;
        if t.thread.to_pointer() != lua.current_thread().to_pointer() {
            return Err(VnError::new(
                ErrorKind::Script,
                "waits are only allowed on a handler's own coroutine, not inside coroutine.wrap/create",
            ));
        }
        if t.sync {
            return Err(VnError::new(
                ErrorKind::Script,
                "exports and stop/beforeReload handlers run synchronously and cannot wait",
            ));
        }
        if t.waiting {
            return Err(VnError::new(ErrorKind::Script, "the task already waits"));
        }
        Ok(id)
    }

    pub(crate) fn mark_waiting(&self, id: u64) {
        if let Some(t) = self.tasks.borrow_mut().get_mut(&id) {
            t.waiting = true;
            t.delivered = None;
        }
    }

    pub(crate) fn task_info(&self, id: u64) -> Option<(EntryContext, CallId, TraceId)> {
        self.tasks
            .borrow()
            .get(&id)
            .map(|t| (t.ctx.clone(), t.call_id, t.trace))
    }

    /// The running task's delivered result (after the scheduler resumed it).
    pub(crate) fn take_delivered(&self) -> Result<Value, VnError> {
        let id = self.running()?;
        let mut tasks = self.tasks.borrow_mut();
        let t = tasks
            .get_mut(&id)
            .ok_or_else(|| VnError::new(ErrorKind::Script, "no task is running"))?;
        match t.delivered.take() {
            Some(r) => r,
            None => Err(VnError::new(
                ErrorKind::Script,
                "the task was resumed by script code instead of the scheduler",
            )),
        }
    }

    /// Records a script error of the current entry and logs it (kills are counted by the executor, not logged).
    pub(crate) fn note_error(&self, e: &mlua::Error) {
        let (oom, msg) = describe(e);
        if oom {
            self.oom.set(true);
        }
        self.note_message(msg);
    }

    pub(crate) fn note_message(&self, msg: String) {
        let msg = truncate_utf8(msg, ERROR_MESSAGE_MAX_BYTES);
        if !self.budget.killed.get()
            && let Ok(svc) = self.svc()
        {
            svc.log(self.resource(), LogLevel::Error, &msg);
        }
        self.errors.borrow_mut().push(msg);
    }

    /// Creates a task running `func(args...)` and runs it until it yields, returns or fails.
    pub(crate) fn spawn(
        &self,
        lua: &Lua,
        func: Function,
        args: MultiValue,
        ctx: EntryContext,
        call_id: Option<CallId>,
        sync: bool,
    ) -> mlua::Result<TaskEnd> {
        let run = self.internal_fn("run")?;
        let thread = lua.create_thread(run)?;
        let (call_id, trace) = match self.svc() {
            Ok(svc) => (
                call_id.unwrap_or_else(|| svc.next_call_id()),
                svc.next_trace(),
            ),
            Err(e) => return Err(mlua::Error::runtime(e.to_string())),
        };
        let id = self.next_id();
        self.tasks.borrow_mut().insert(
            id,
            Task {
                thread: thread.clone(),
                ctx,
                call_id,
                trace,
                waiting: false,
                delivered: None,
                sync,
            },
        );
        let mut all = MultiValue::new();
        all.push_back(mlua::Value::Function(func));
        all.extend(args);
        Ok(self.resume(id, &thread, all))
    }

    fn resume(&self, id: u64, thread: &mlua::Thread, args: MultiValue) -> TaskEnd {
        self.stack.borrow_mut().push(id);
        let r = thread.resume::<MultiValue>(args);
        self.stack.borrow_mut().pop();
        match r {
            Ok(vals) => {
                if thread.status() == ThreadStatus::Resumable {
                    let (waiting, sync) = self
                        .tasks
                        .borrow()
                        .get(&id)
                        .map_or((false, false), |t| (t.waiting, t.sync));
                    if waiting && !sync {
                        return TaskEnd::Yielded;
                    }
                    self.tasks.borrow_mut().remove(&id);
                    self.note_message(
                        "ScriptError: coroutine.yield outside vn.sleep or an awaited call".into(),
                    );
                    TaskEnd::Failed
                } else {
                    self.tasks.borrow_mut().remove(&id);
                    TaskEnd::Done(vals)
                }
            }
            Err(e) => {
                self.tasks.borrow_mut().remove(&id);
                self.note_error(&e);
                TaskEnd::Failed
            }
        }
    }

    /// Resumes a waiting task with what the scheduler delivered. A task that is gone (VM replaced, failed, closed by
    /// script) is ignored.
    pub(crate) fn wake(&self, id: u64, value: Result<Value, VnError>) {
        let thread = {
            let mut tasks = self.tasks.borrow_mut();
            let Some(t) = tasks.get_mut(&id) else { return };
            if !t.waiting {
                return;
            }
            t.waiting = false;
            t.delivered = Some(value);
            t.thread.clone()
        };
        if thread.status() != ThreadStatus::Resumable {
            self.tasks.borrow_mut().remove(&id);
            return;
        }
        let _ = self.resume(id, &thread, MultiValue::new());
    }

    /// The handlers registered under (`kind`, `name`).
    pub(crate) fn handlers(&self, kind: &str, name: &str) -> mlua::Result<Vec<Function>> {
        let f = self.internal_fn("handlers")?;
        let list: Table = f.call((kind, name))?;
        list.sequence_values::<Function>().collect()
    }

    /// Runs every handler of (`kind`, `name`) as its own task. Returns the first value of the first handler that
    /// returned one (synchronous kinds use it).
    pub(crate) fn run_handlers(
        &self,
        lua: &Lua,
        kind: &str,
        name: &str,
        args: &MultiValue,
        ctx: &EntryContext,
        sync: bool,
    ) -> mlua::Result<Option<mlua::Value>> {
        let mut first = None;
        for h in self.handlers(kind, name)? {
            if let TaskEnd::Done(vals) =
                self.spawn(lua, h, args.clone(), ctx.clone(), None, sync)?
                && first.is_none()
                && let Some(v) = vals.into_iter().next()
                && !v.is_nil()
            {
                first = Some(v);
            }
        }
        Ok(first)
    }

    /// Loads (once) and returns a bundle module.
    pub(crate) fn load_module(&self, path: &ModulePath) -> mlua::Result<mlua::Value> {
        let func = {
            let mods = self.modules.borrow();
            if let Some(v) = mods.loaded.get(path) {
                return Ok(v.clone());
            }
            if mods.loading.contains(path) {
                return Err(mlua::Error::runtime(format!(
                    "ScriptError: cyclic require of {path}"
                )));
            }
            mods.compiled.get(path).cloned().ok_or_else(|| {
                mlua::Error::runtime(format!("NotFoundError: no module {path} in this bundle"))
            })?
        };
        self.modules.borrow_mut().loading.insert(path.clone());
        let r = func.call::<mlua::Value>(());
        self.modules.borrow_mut().loading.remove(path);
        let v = r?;
        let v = if v.is_nil() {
            mlua::Value::Boolean(true)
        } else {
            v
        };
        self.modules
            .borrow_mut()
            .loaded
            .insert(path.clone(), v.clone());
        Ok(v)
    }
}

/// `(out of memory?, message)` of a Lua error.
pub(crate) fn describe(e: &mlua::Error) -> (bool, String) {
    let mut cur = e;
    for _ in 0..32 {
        match cur {
            mlua::Error::CallbackError { cause, .. } => cur = cause,
            _ => break,
        }
    }
    match cur {
        mlua::Error::MemoryError(m) => (true, format!("BudgetError: {m}")),
        mlua::Error::RuntimeError(m) => {
            let m = m.split("\nstack traceback:").next().unwrap_or(m);
            (m == "not enough memory", m.to_owned())
        }
        mlua::Error::SyntaxError { message, .. } => (false, message.clone()),
        other => (false, other.to_string()),
    }
}

// ------------------------------------------------------------------------------------------------------------------
// The VM
// ------------------------------------------------------------------------------------------------------------------

/// One sandboxed Luau VM ([`ScriptVm`]).
pub struct LuauVm {
    // Field order matters: the state is closed first, which drops every host closure and with it the shared state.
    lua: Lua,
    sh: Rc<Shared>,
    entry: ModulePath,
    started: bool,
    opts: LuauOptions,
}

impl core::fmt::Debug for LuauVm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LuauVm")
            .field("key", &self.sh.key)
            .finish_non_exhaustive()
    }
}

fn lua_err(e: mlua::Error) -> VnError {
    let (_, msg) = describe(&e);
    VnError::new(ErrorKind::Script, msg)
}

/// Paths under a directory named after another side are not compiled into this side's VMs (`[INVENTED]` bundle
/// convention until `vn build` splits bundles per side).
fn belongs_to(side: Side, path: &ModulePath) -> bool {
    let other: &[&str] = match side {
        Side::Client => &["sim", "service", "server"],
        Side::Sim | Side::Service => &["client"],
        Side::Shared => &[],
    };
    !path.as_str().split('/').any(|seg| other.contains(&seg))
}

impl LuauVm {
    /// Builds and sandboxes a VM, runs the binding and compiles the bundle (nothing of the resource runs yet).
    pub fn new(spec: VmSpec, opts: &LuauOptions) -> Result<Self, VnError> {
        let side = spec.key.unit.side();
        let libs = StdLib::COROUTINE
            | StdLib::TABLE
            | StdLib::STRING
            | StdLib::UTF8
            | StdLib::BIT
            | StdLib::MATH
            | StdLib::BUFFER
            | StdLib::VECTOR;
        let lua = Lua::new_with(libs, LuaOptions::new()).map_err(lua_err)?;
        let sh = Rc::new(Shared {
            key: spec.key.clone(),
            side,
            node: spec.node,
            caps: spec.caps.clone(),
            eval: spec.eval.clone(),
            hosts: spec.hosts.clone(),
            services: spec.services.clone(),
            config: spec.config.clone(),
            dependencies: spec.dependencies.clone(),
            natives: spec.natives.clone(),
            tainted: Cell::new(false),
            oom: Cell::new(false),
            budget: Rc::new(Budget::default()),
            tasks: RefCell::new(BTreeMap::new()),
            stack: RefCell::new(Vec::new()),
            next_id: Cell::new(0),
            saved: RefCell::new(None),
            internal: RefCell::new(None),
            builtins: RefCell::new(None),
            errors: RefCell::new(Vec::new()),
            modules: RefCell::new(Modules::default()),
            microtasks: RefCell::new(std::collections::VecDeque::new()),
        });
        let budget = sh.budget.clone();
        lua.set_interrupt(move |_| {
            if budget.check() {
                Err(mlua::Error::runtime(KILL_MESSAGE))
            } else {
                Ok(VmState::Continue)
            }
        });
        Self::sandbox(&lua, &sh).map_err(lua_err)?;
        lua.set_memory_limit(spec.memory_limit).map_err(lua_err)?;
        crate::api::install(&lua, &sh).map_err(lua_err)?;
        // Compile every module of this side (in memory, text only).
        let started = Instant::now();
        for path in spec.bundle.paths() {
            if !matches!(path.extension(), Some("luau" | "lua")) || !belongs_to(side, path) {
                continue;
            }
            let Some(src) = spec.bundle.source(path) else {
                continue;
            };
            let f = crate::api::compile_module(&lua, &sh, path, src.as_bytes())?;
            sh.modules.borrow_mut().compiled.insert(path.clone(), f);
        }
        if side == Side::Client && started.elapsed() > opts.client_compile_limit {
            return Err(VnError::new(
                ErrorKind::Budget,
                "the client bundle took longer than 2 s to compile",
            ));
        }
        if !sh.modules.borrow().compiled.contains_key(&spec.entry) {
            return Err(VnError::new(
                ErrorKind::NotFound,
                format!("entry module {} is not in the bundle", spec.entry),
            ));
        }
        Ok(Self {
            lua,
            sh,
            entry: spec.entry,
            started: false,
            opts: opts.clone(),
        })
    }

    fn sandbox(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<()> {
        let g = lua.globals();
        for name in REMOVED_GLOBALS {
            g.raw_set(*name, mlua::Value::Nil)?;
        }
        g.raw_set("print", crate::api::print_fn(lua, sh)?)?;
        g.raw_set("__vn_microtask", crate::api::microtask_fn(lua, sh)?)?;
        *sh.builtins.borrow_mut() = Some(g);
        lua.sandbox(true)
    }

    /// The Lua state (tests and diagnostics).
    pub fn lua(&self) -> &Lua {
        &self.lua
    }

    fn arg(&self, v: &Value) -> mlua::Result<mlua::Value> {
        marshal::to_lua(&self.lua, v)
    }

    fn dispatch(&mut self, entry: Entry) -> mlua::Result<Option<Value>> {
        let sh = self.sh.clone();
        let lua = &self.lua;
        match entry {
            Entry::Start { saved } => {
                if self.started {
                    return Ok(None);
                }
                self.started = true;
                *sh.saved.borrow_mut() = saved.clone();
                let path = self.entry.clone();
                let sh2 = sh.clone();
                let load = lua.create_function(move |_, ()| sh2.load_module(&path).map(|_| ()))?;
                if let TaskEnd::Failed = sh.spawn(
                    lua,
                    load,
                    MultiValue::new(),
                    EntryContext::default(),
                    None,
                    true,
                )? {
                    return Ok(None);
                }
                let mut args = MultiValue::new();
                if let Some(s) = &saved {
                    args.push_back(self.arg(s)?);
                }
                sh.run_handlers(
                    lua,
                    "hook",
                    "resource.start",
                    &args,
                    &EntryContext::default(),
                    false,
                )?;
                Ok(None)
            }
            Entry::Stop => {
                sh.run_handlers(
                    lua,
                    "hook",
                    "resource.stop",
                    &MultiValue::new(),
                    &EntryContext::default(),
                    true,
                )?;
                Ok(None)
            }
            Entry::BeforeReload => {
                let v = sh.run_handlers(
                    lua,
                    "hook",
                    "resource.beforeReload",
                    &MultiValue::new(),
                    &EntryContext::default(),
                    true,
                )?;
                match v {
                    Some(v) => match marshal::from_lua_default(&v) {
                        Ok(v) => Ok(Some(v)),
                        Err(e) => {
                            sh.note_message(format!("ValidationError: beforeReload state: {e}"));
                            Ok(None)
                        }
                    },
                    None => Ok(None),
                }
            }
            Entry::Hook { hook, payload, ctx } => {
                let mut args = MultiValue::new();
                args.push_back(self.arg(&payload)?);
                args.push_back(mlua::Value::Table(crate::api::ctx_table(
                    lua, &sh, &ctx, None,
                )?));
                sh.run_handlers(lua, "hook", hook.as_str(), &args, &ctx, false)?;
                Ok(None)
            }
            Entry::LocalEvent {
                owner,
                name,
                payload,
            } => {
                let mut args = MultiValue::new();
                args.push_back(self.arg(&payload)?);
                args.push_back(mlua::Value::String(lua.create_string(owner.as_str())?));
                let key = format!("{owner}:{name}");
                sh.run_handlers(lua, "event", &key, &args, &EntryContext::default(), false)?;
                Ok(None)
            }
            Entry::NetEvent {
                name,
                player,
                payload,
                ctx,
            } => {
                let ctx = EntryContext {
                    player: Some(player),
                    ..ctx
                };
                let mut args = MultiValue::new();
                #[allow(clippy::cast_precision_loss)]
                args.push_back(mlua::Value::Number(player.get() as f64));
                args.push_back(self.arg(&payload)?);
                args.push_back(mlua::Value::Table(crate::api::ctx_table(
                    lua, &sh, &ctx, None,
                )?));
                sh.run_handlers(lua, "net", &name, &args, &ctx, false)?;
                Ok(None)
            }
            Entry::EntityTimer {
                entity,
                name,
                payload,
            } => {
                let mut args = MultiValue::new();
                #[allow(clippy::cast_precision_loss)]
                args.push_back(mlua::Value::Number(entity.get() as f64));
                args.push_back(mlua::Value::String(lua.create_string(&payload)?));
                let ctx = EntryContext {
                    entity: Some(entity),
                    ..EntryContext::default()
                };
                sh.run_handlers(lua, "timer", &name, &args, &ctx, false)?;
                Ok(None)
            }
            Entry::Wake(Wake::Resume { task, value, .. }) => {
                let delivered = match value {
                    WakeValue::None => Ok(Value::Nil),
                    WakeValue::Completion(r) => r,
                };
                sh.wake(task.0, delivered);
                Ok(None)
            }
            Entry::Wake(Wake::Timer { timer, .. }) => {
                let f = sh.internal_fn("timer")?;
                #[allow(clippy::cast_precision_loss)]
                let cb: Option<Function> = f.call(timer.0 as f64)?;
                if let Some(cb) = cb {
                    sh.spawn(
                        lua,
                        cb,
                        MultiValue::new(),
                        EntryContext::default(),
                        None,
                        false,
                    )?;
                }
                Ok(None)
            }
            Entry::Export { name, args, caller } => {
                let handlers = sh.handlers("export", &name)?;
                let Some(h) = handlers.into_iter().next() else {
                    sh.note_message(format!("NotFoundError: no export {name}"));
                    return Ok(None);
                };
                let mut a = MultiValue::new();
                a.push_back(self.arg(&args)?);
                a.push_back(mlua::Value::String(lua.create_string(caller.as_str())?));
                match sh.spawn(lua, h, a, EntryContext::default(), None, true)? {
                    TaskEnd::Done(vals) => {
                        let v = vals.into_iter().next().unwrap_or(mlua::Value::Nil);
                        match marshal::from_lua_default(&v) {
                            Ok(v) => Ok(Some(v)),
                            Err(e) => {
                                sh.note_message(format!(
                                    "ValidationError: export {name} result: {e}"
                                ));
                                Ok(None)
                            }
                        }
                    }
                    TaskEnd::Yielded | TaskEnd::Failed => Ok(None),
                }
            }
        }
    }
}

impl LuauVm {
    /// Runs the entry's `__vn_microtask` queue in FIFO order, including jobs queued by jobs (vn-tsc host contract,
    /// TP3/X13). Each job is a task of its own (it may await); a kill drops the rest of the queue.
    fn drain_microtasks(&self) -> mlua::Result<()> {
        let sh = &self.sh;
        loop {
            if sh.budget.killed.get() || sh.tainted.get() {
                sh.microtasks.borrow_mut().clear();
                return Ok(());
            }
            let Some((job, ctx, call_id)) = sh.microtasks.borrow_mut().pop_front() else {
                return Ok(());
            };
            sh.spawn(&self.lua, job, MultiValue::new(), ctx, call_id, false)?;
        }
    }
}

impl ScriptVm for LuauVm {
    fn key(&self) -> &VmKey {
        &self.sh.key
    }

    fn run(&mut self, entry: Entry, limits: EntryLimits) -> EntryOutcome {
        let sh = self.sh.clone();
        if sh.tainted.get() {
            return EntryOutcome {
                status: EntryStatus::HostFault("the VM is tainted".into()),
                value: None,
                cpu: Duration::ZERO,
            };
        }
        sh.errors.borrow_mut().clear();
        sh.oom.set(false);
        sh.budget.begin(limits, self.opts.fuel_unit);
        let started = Instant::now();
        let fuel_mode = limits.fuel.is_some();
        let value = match self.dispatch(entry) {
            Ok(v) => v,
            Err(e) => {
                sh.note_error(&e);
                None
            }
        };
        if let Err(e) = self.drain_microtasks() {
            sh.note_error(&e);
        }
        let checks = sh.budget.checks.get();
        let killed = sh.budget.killed.get();
        sh.budget.end();
        let cpu = if fuel_mode {
            self.opts
                .fuel_unit
                .saturating_mul(u32::try_from(checks).unwrap_or(u32::MAX))
        } else {
            started.elapsed()
        };
        let status = if sh.tainted.get() {
            EntryStatus::HostFault("a host function panicked".into())
        } else if killed {
            EntryStatus::Killed
        } else if sh.oom.get() {
            EntryStatus::OutOfMemory
        } else if let Some(e) = sh.errors.borrow().first() {
            EntryStatus::ScriptError(e.clone())
        } else {
            EntryStatus::Ok
        };
        let value = match status {
            EntryStatus::Ok => Some(value.unwrap_or(Value::Nil)),
            _ => None,
        };
        EntryOutcome { status, value, cpu }
    }

    fn used_memory(&self) -> usize {
        self.lua.used_memory()
    }

    fn is_tainted(&self) -> bool {
        self.sh.tainted.get()
    }
}

/// `TaskId` of a task id (the executor's scheduler key).
pub(crate) fn task_id(id: u64) -> TaskId {
    TaskId(id)
}
