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
//! - CPU: an interrupt checks a flag set by the [`crate::watchdog`] (or deterministic fuel in test mode). The
//!   watchdog fires on the wall clock; on Linux the interrupt then kills only if the entry's thread has used its
//!   deadline in CPU time (`CLOCK_THREAD_CPUTIME_ID`), and otherwise re-arms for the CPU time left, so time the OS
//!   gave to other threads is never charged to a script. Re-arming stops at a hard wall-clock backstop of
//!   [`WALL_BACKSTOP_FACTOR`] times the deadline (W6secu-14): an entry that keeps its thread off the CPU by blocking
//!   is killed at its next interrupt after that much wall time, whatever CPU time it has left. Time the thread spent
//!   waiting in the run queue for a CPU (the host's load) is not counted toward the backstop either (C2-budgets),
//!   where Linux reports it. Once an entry is killed every later interrupt fails again, so `pcall` cannot swallow
//!   the kill.
//! - Host functions run under `catch_unwind`; a panic **taints** the VM (A6), and the executor replaces it.
//!
//! ## Binding
//! The script API is the generated glue on a raw host table ([`crate::binding`]); registrations (`on`, `net.on`,
//! `timers.after`, ...) are kept here and matched against the executor's [`Dispatch`] entries.
//!
//! ## Tasks
//! Every handler runs in its own coroutine (a *task*). In Luau bundles, awaiting host calls and `sleep` register a
//! wait with the executor's scheduler and yield the task; a [`Wake`] resumes it with the delivered result. Only the
//! task's own coroutine may wait (not a script `coroutine.wrap` inside it), and a task resumed by script code instead
//! of the scheduler fails. TypeScript bundles (a `.ts` entry) use *promise mode*: async calls return the prelude's
//! promises, which a settlement entry resolves from the job queue (`__vn_microtask`, X13).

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
    Dispatch, Entry, EntryContext, EntryLimits, EntryOutcome, EntryStatus, ExecutorServices,
    LogLevel, ReplyTo, ScriptVm, VmFactory, VmSpec, targets,
};
use vn_runtime_core::guard::Raise;
use vn_runtime_core::host::{Hosts, TraceId};
use vn_runtime_core::idem::CallId;
use vn_runtime_core::idl::{ApiHosts, Val, val_to_value, value_to_val};
use vn_runtime_core::limits::{CLIENT_COMPILE_MAX, ERROR_MESSAGE_MAX_BYTES};
use vn_runtime_core::manifest::ConfigValue;
use vn_runtime_core::provenance::EvalPolicy;
use vn_runtime_core::scheduler::{TaskId, TimerId, VmKey, Wake, WakeValue};
use vn_runtime_core::side::{Profile, Side};
use vn_runtime_core::value::Value;
use vn_types::NodeId;

use crate::val;
use crate::watchdog::{ExpiryFlag, OverrunInfo, Token, Watchdog};

/// The message of a CPU kill (scripts see it if they catch it; they cannot stop it).
pub const KILL_MESSAGE: &str = "budget: the entry ran out of CPU time";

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

/// The calling thread's CPU time (user + system), from the kernel's per-thread clock (`CLOCK_THREAD_CPUTIME_ID`).
/// `None` where there is none or it fails: the deadline is then measured on the wall clock.
#[cfg(target_os = "linux")]
fn thread_cpu() -> Option<Duration> {
    use rustix::time::{ClockId, DynamicClockId, clock_gettime_dynamic};
    // The fallible call: the infallible `clock_gettime` asserts on an error (a sandbox filter, an unusual kernel).
    let t = clock_gettime_dynamic(DynamicClockId::Known(ClockId::ThreadCPUTime)).ok()?;
    let secs = u64::try_from(t.tv_sec).ok()?;
    let nanos = u64::try_from(t.tv_nsec).ok()?;
    Duration::from_secs(secs).checked_add(Duration::from_nanos(nanos))
}

/// No per-thread CPU clock on this platform: the deadline is measured on the wall clock.
#[cfg(not(target_os = "linux"))]
fn thread_cpu() -> Option<Duration> {
    None
}

/// The calling thread's total time spent **runnable but waiting for a CPU** (the scheduler's run-queue delay: the
/// second field of `/proc/thread-self/schedstat`, `CONFIG_SCHED_INFO`), through a descriptor each thread opens once
/// and re-reads with `pread` (about as cheap as the CPU clock). `None` where it cannot be read (no procfs, a sandbox
/// that closes `/proc`): the wall-clock backstop then counts every moment, as before C2-budgets. A kernel without
/// `CONFIG_SCHED_INFO` reports 0 here, which has the same effect.
#[cfg(target_os = "linux")]
fn run_queue_wait() -> Option<Duration> {
    use std::cell::OnceCell;
    use std::fs::File;
    use std::os::unix::fs::FileExt;
    thread_local! {
        static SCHEDSTAT: OnceCell<Option<File>> = const { OnceCell::new() };
    }
    let kernel = SCHEDSTAT
        .try_with(|cell| {
            // Opened once per thread (a failed open is remembered, not retried per entry). `/proc/thread-self`
            // resolves to the opening thread, which is the only one that reads through it.
            let file = cell
                .get_or_init(|| File::open("/proc/thread-self/schedstat").ok())
                .as_ref()?;
            let mut buf = [0u8; 96];
            let n = file.read_at(&mut buf, 0).ok()?;
            let text = core::str::from_utf8(buf.get(..n)?).ok()?;
            let ns: u64 = text.split_ascii_whitespace().nth(1)?.parse().ok()?;
            Some(Duration::from_nanos(ns))
        })
        .ok()
        .flatten();
    // Tests add a wait the kernel did not see (a sleep standing in for a starved thread).
    #[cfg(test)]
    if let Some(extra) = budget_tests::extra_run_queue_wait() {
        return Some(kernel.unwrap_or_default().saturating_add(extra));
    }
    kernel
}

/// No run-queue clock on this platform.
#[cfg(not(target_os = "linux"))]
fn run_queue_wait() -> Option<Duration> {
    None
}

/// The hard wall-clock cap of an entry, as a multiple of its CPU-time deadline (W6secu-14) `[INVENTED]`: 16 x leaves a
/// preempted entry on a loaded host room (Q2-regress saw 0.7 ms runs take 3.4-5.5 ms of wall time) while bounding an
/// entry that keeps its thread off the CPU: a 4 ms sim entry ends within 64 ms, a 250 ms service turn within 4 s.
/// Above [`UNENFORCEABLE_FACTOR`](crate::UNENFORCEABLE_FACTOR), so an entry killed by the backstop has used far less
/// CPU than the A6 restart threshold and its VM is not restarted. The wall time counted excludes the time the thread
/// waited in the run queue where the OS reports it ([`Budget`]).
pub const WALL_BACKSTOP_FACTOR: u32 = 16;

/// The running entry's budget (contracts §5.10, A6). Without fuel the watchdog fires when the entry's deadline has
/// passed on the wall clock; the kill then happens only if the entry's thread also **used** that much CPU time. A
/// thread that was off the CPU (preempted on a loaded host) has its deadline re-armed for the CPU time it has left,
/// so a script is never killed for time the OS gave to other threads (Q2-regress, wave 5: entries that ran 0.7 ms
/// were killed after 3.4-5.5 ms in the run queue). Re-arming stops at the wall-clock backstop: once the entry has
/// been charged [`WALL_BACKSTOP_FACTOR`] x its deadline of wall time it is killed at its next interrupt (W6secu-14;
/// before, each re-arm restarted the clock, so an entry whose thread stayed off the CPU was never killed, and each
/// re-registration also restarted the watchdog's overrun timer). The wall time charged is the time since the entry
/// began **minus the time its thread waited in the run queue** for a CPU ([`run_queue_wait`], Linux): time the entry
/// spent blocked (a host call that sleeps or waits on I/O) or running counts, the host's load does not, so a starved
/// entry is not killed by the backstop either (C2-budgets, wave 8). Where the run queue cannot be read every moment
/// counts. Where no per-thread CPU clock exists, the wall clock decides.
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
    /// The entry's deadline as CPU time.
    limit: Cell<Duration>,
    /// The thread's CPU clock when the entry began (`None`: fuel mode, or no CPU clock: wall-clock deadline).
    cpu0: Cell<Option<Duration>>,
    /// The thread's run-queue wait when the entry began (`None`: not read, every moment of wall time counts).
    wait0: Cell<Option<Duration>>,
    /// The hard wall-clock cap: [`WALL_BACKSTOP_FACTOR`] x the deadline of wall time charged (see [`Budget`]).
    backstop: Cell<Duration>,
    /// When the entry began (wall clock): the backstop's origin and the watchdog's overrun report.
    started: Cell<Option<Instant>>,
    /// Who the watchdog reports if the entry is still running far past its deadline (kept for re-arming).
    overrun: RefCell<Option<Arc<OverrunInfo>>>,
}

impl Budget {
    fn begin(&self, limits: EntryLimits, fuel_unit: Duration, overrun: Option<Arc<OverrunInfo>>) {
        self.seq.set(self.seq.get().wrapping_add(1));
        self.killed.set(false);
        self.checks.set(0);
        self.fuel_unit.set(fuel_unit);
        self.fallback.set(None);
        self.limit.set(limits.deadline);
        self.cpu0
            .set(limits.fuel.is_none().then(thread_cpu).flatten());
        // Only where the CPU clock re-arms the deadline: elsewhere the backstop is never consulted.
        self.wait0
            .set(self.cpu0.get().and_then(|_| run_queue_wait()));
        *self.overrun.borrow_mut() = overrun;
        let now = Instant::now();
        let at = now.checked_add(limits.deadline);
        self.deadline.set(at);
        self.started.set(Some(now));
        self.backstop
            .set(limits.deadline.saturating_mul(WALL_BACKSTOP_FACTOR));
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
                self.arm(at);
            }
        }
        self.active.set(true);
    }

    /// Arms the watchdog (or the in-interrupt fallback) for the current sequence at `at`.
    fn arm(&self, at: Option<Instant>) {
        match (Watchdog::global(), at) {
            (Some(dog), Some(at)) => {
                if let Some(old) = self.token.take() {
                    dog.cancel(old);
                }
                self.token.set(Some(dog.register(
                    at,
                    self.limit.get(),
                    self.started.get(),
                    self.flag.clone(),
                    self.seq.get(),
                    self.overrun.borrow().clone(),
                )));
            }
            (None, at) => self.fallback.set(at),
            _ => {}
        }
    }

    fn end(&self) {
        self.active.set(false);
        if let (Some(t), Some(dog)) = (self.token.take(), Watchdog::global()) {
            dog.cancel(t);
        }
    }

    /// CPU time the entry's thread used since the entry began (`None`: fuel mode or no per-thread CPU clock).
    fn cpu_used(&self) -> Option<Duration> {
        let c0 = self.cpu0.get()?;
        Some(thread_cpu()?.saturating_sub(c0))
    }

    /// Wall time charged to the entry at `now` (the backstop's measure): the time since it began minus the time its
    /// thread waited in the run queue since then. Blocked and running time count; waiting for a CPU does not.
    fn wall_charged(&self, now: Instant) -> Duration {
        let wall = self
            .started
            .get()
            .map_or(Duration::ZERO, |s| now.saturating_duration_since(s));
        let waited = self
            .wait0
            .get()
            .and_then(|w0| Some(run_queue_wait()?.saturating_sub(w0)))
            .unwrap_or_default();
        wall.saturating_sub(waited)
    }

    /// The deadline passed on the wall clock. If the thread has CPU time left (it was preempted) and the wall-clock
    /// backstop has not been reached, re-arms the deadline for that time (never past the wall time the backstop has
    /// left) under a new sequence (the expiry that fired cannot match it) and returns `true`.
    fn rearm_if_cpu_left(&self) -> bool {
        let Some(used) = self.cpu_used() else {
            return false;
        };
        let Some(left) = self.limit.get().checked_sub(used).filter(|l| !l.is_zero()) else {
            return false;
        };
        let now = Instant::now();
        let Some(wall_left) = self
            .backstop
            .get()
            .checked_sub(self.wall_charged(now))
            .filter(|l| !l.is_zero())
        else {
            return false;
        };
        self.seq.set(self.seq.get().wrapping_add(1));
        self.fallback.set(None);
        let at = Some(now.checked_add(left.min(wall_left)).unwrap_or(now));
        self.deadline.set(at);
        self.arm(at);
        true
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
                let expired = self.flag.expired(self.seq.get())
                    || self.fallback.get().is_some_and(|d| Instant::now() >= d);
                expired && !self.rearm_if_cpu_left()
            }
        };
        if out {
            self.killed.set(true);
        }
        out
    }

    /// Time left in this entry (for nested calls, contracts §5.2 propagation): CPU time where the thread has a CPU
    /// clock, else wall time.
    pub(crate) fn remaining(&self) -> Duration {
        match self.fuel.get() {
            Some(f) => self
                .fuel_unit
                .get()
                .saturating_mul(u32::try_from(f).unwrap_or(u32::MAX)),
            None => match self.cpu_used() {
                // CPU time left, never more than the wall time the backstop has left.
                Some(used) => {
                    let cpu_left = self.limit.get().saturating_sub(used);
                    let wall_left = self
                        .backstop
                        .get()
                        .saturating_sub(self.wall_charged(Instant::now()));
                    cpu_left.min(wall_left)
                }
                None => self.deadline.get().map_or(Duration::ZERO, |d| {
                    d.saturating_duration_since(Instant::now())
                }),
            },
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
    /// Where the task's result goes when it finishes (async dispatch functions).
    pub(crate) reply: Option<ReplyTo>,
    /// The async dispatch this task works for: its handler tasks and, in promise mode, the settlements and jobs that
    /// continue them. Once the caller abandoned it ([`ReplyTo::is_abandoned`]: a service turn cancelled at its
    /// deadline), the task is dropped instead of resumed, so nothing it would do afterwards takes effect.
    pub(crate) turn: Option<ReplyTo>,
}

/// True if `turn` was abandoned by its caller (the task must not run again).
pub(crate) fn abandoned(turn: Option<&ReplyTo>) -> bool {
    turn.is_some_and(ReplyTo::is_abandoned)
}

/// A handler's result as a reply (`nil` is no answer).
fn reply_value(v: Option<&mlua::Value>) -> Option<Val> {
    v.and_then(|v| val::from_lua_default(v).ok())
        .filter(|v| *v != Val::Nil)
}

/// One registration a script made (decoded and validated by `vn_api::bind::register`).
pub(crate) struct Reg {
    /// The dispatch function that delivers to it.
    pub(crate) target: &'static str,
    /// The prelude's handler token.
    pub(crate) token: u32,
    /// The other registration arguments (filters such as `schema`, `name`).
    pub(crate) args: Vec<(&'static str, Val)>,
    /// The VM timer it owns (`timers.after/every`, `entityTimers.tick`).
    pub(crate) timer: Option<TimerId>,
    /// Ends after its first delivery (`timers.after`).
    pub(crate) once: bool,
}

/// A promise-mode wait: when it wakes, the prelude settles the promise of `pending`.
pub(crate) struct Settle {
    pub(crate) pending: u64,
    pub(crate) ctx: EntryContext,
    pub(crate) call_id: Option<CallId>,
    /// The dispatch the awaiting task worked for ([`Task::turn`]).
    pub(crate) turn: Option<ReplyTo>,
}

#[derive(Default)]
pub(crate) struct Modules {
    pub(crate) compiled: BTreeMap<ModulePath, Function>,
    pub(crate) loaded: BTreeMap<ModulePath, mlua::Value>,
    pub(crate) loading: BTreeSet<ModulePath>,
    pub(crate) side: Option<Table>,
    pub(crate) shared: Option<Table>,
    pub(crate) natives: Option<Table>,
    pub(crate) generated: BTreeMap<String, Table>,
}

/// What host functions see.
pub(crate) struct Shared {
    pub(crate) key: VmKey,
    pub(crate) side: Side,
    pub(crate) node: NodeId,
    pub(crate) profile: Profile,
    pub(crate) caps: EffectiveCaps,
    pub(crate) features: BTreeSet<String>,
    pub(crate) eval: Option<EvalPolicy>,
    /// The embedder's hosts (natives, registration sink); the binding's hosts are [`Shared::api`].
    pub(crate) hosts: Hosts,
    /// The generated host set of this VM: the executor's filtered and guarded embedder hosts plus the runtime's own.
    pub(crate) api: RefCell<ApiHosts>,
    pub(crate) raise: Raise,
    pub(crate) services: Weak<dyn ExecutorServices>,
    pub(crate) config: BTreeMap<String, ConfigValue>,
    pub(crate) dependencies: BTreeSet<vn_types::ResourceId>,
    pub(crate) natives: NativeTable,
    pub(crate) promise_mode: bool,
    pub(crate) tainted: Cell<bool>,
    pub(crate) oom: Cell<bool>,
    pub(crate) budget: Rc<Budget>,
    pub(crate) tasks: RefCell<BTreeMap<u64, Task>>,
    pub(crate) stack: RefCell<Vec<u64>>,
    pub(crate) next_id: Cell<u64>,
    pub(crate) saved: RefCell<Option<Value>>,
    pub(crate) builtins: RefCell<Option<Table>>,
    pub(crate) errors: RefCell<Vec<String>>,
    pub(crate) modules: RefCell<Modules>,
    pub(crate) prelude: RefCell<Option<Table>>,
    pub(crate) dispatch_fn: RefCell<Option<Function>>,
    pub(crate) settle_fn: RefCell<Option<Function>>,
    pub(crate) run_fn: RefCell<Option<Function>>,
    pub(crate) host: RefCell<Option<Table>>,
    pub(crate) regs: RefCell<BTreeMap<u64, Reg>>,
    pub(crate) settles: RefCell<BTreeMap<u64, Settle>>,
    pub(crate) lua: RefCell<Option<mlua::WeakLua>>,
    /// `__vn_microtask` jobs of the running entry (vn-tsc TP3, X13), with the context of the task that queued them.
    pub(crate) microtasks: RefCell<std::collections::VecDeque<Microtask>>,
}

/// One queued `__vn_microtask` job: the job, and the context, CallId and dispatch ([`Task::turn`]) of the task that
/// queued it.
pub(crate) type Microtask = (Function, EntryContext, Option<CallId>, Option<ReplyTo>);

/// How one task run ended.
pub(crate) enum TaskEnd {
    Done(MultiValue),
    Yielded,
    Failed,
}

impl Shared {
    pub(crate) fn resource(&self) -> &vn_types::ResourceId {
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

    /// Whether the running entry was killed by its CPU deadline.
    pub(crate) fn budget_killed(&self) -> bool {
        self.budget.killed.get()
    }

    /// Time left in the running entry (nested calls, contracts §5.2 propagation).
    pub(crate) fn remaining(&self) -> Duration {
        self.budget.remaining()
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

    /// The dispatch the running task works for ([`Task::turn`]), inherited by its settlements and microtasks.
    pub(crate) fn running_turn(&self) -> Option<ReplyTo> {
        let id = self.running().ok()?;
        self.tasks.borrow().get(&id).and_then(|t| t.turn.clone())
    }

    /// The running task's delivered result (after the scheduler resumed it).
    pub(crate) fn take_delivered(&self) -> Result<Result<Value, VnError>, VnError> {
        let id = self.running()?;
        let mut tasks = self.tasks.borrow_mut();
        let t = tasks
            .get_mut(&id)
            .ok_or_else(|| VnError::new(ErrorKind::Script, "no task is running"))?;
        t.delivered.take().ok_or_else(|| {
            VnError::new(
                ErrorKind::Script,
                "the task was resumed by script code instead of the scheduler",
            )
        })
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

    /// Creates a task running `func(args...)` and runs it until it yields, returns or fails. `reply` receives its
    /// result; `turn` is the async dispatch it works for ([`Task::turn`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn(
        &self,
        lua: &Lua,
        func: Function,
        args: MultiValue,
        ctx: EntryContext,
        call_id: Option<CallId>,
        sync: bool,
        reply: Option<ReplyTo>,
        turn: Option<ReplyTo>,
    ) -> mlua::Result<TaskEnd> {
        if abandoned(turn.as_ref()) {
            // A settlement or job of a cancelled dispatch: never runs.
            return Ok(TaskEnd::Failed);
        }
        let run = self
            .run_fn
            .borrow()
            .clone()
            .ok_or_else(|| mlua::Error::runtime("the binding is not initialised"))?;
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
                reply,
                turn,
            },
        );
        let mut all = MultiValue::new();
        all.push_back(mlua::Value::Function(func));
        all.extend(args);
        Ok(self.resume(id, &thread, all))
    }

    fn finish_task(&self, id: u64, result: Option<&MultiValue>) {
        let task = self.tasks.borrow_mut().remove(&id);
        if let Some(reply) = task.and_then(|t| t.reply) {
            let first = result.and_then(|vals| vals.iter().next().cloned());
            // A handler that returned a promise (TypeScript `async` handlers, or any thenable) answers when it
            // settles, not now.
            if let Some(mlua::Value::Table(t)) = &first
                && self.adopt_thenable(t, &reply)
            {
                return;
            }
            reply.send(reply_value(first.as_ref()));
        }
    }

    /// Subscribes `reply` to a returned thenable: `then(p, onFulfilled, onRejected)` with the vn-tsc / prelude
    /// calling convention (`onFulfilled(nil, value)`). A rejection answers `None` (as a handler error does). False if
    /// `t` is not a thenable (an ordinary result table).
    fn adopt_thenable(&self, t: &Table, reply: &ReplyTo) -> bool {
        let Ok(mlua::Value::Function(then)) = t.get::<mlua::Value>("then") else {
            return false;
        };
        let Some(lua) = self
            .lua
            .borrow()
            .as_ref()
            .and_then(mlua::WeakLua::try_upgrade)
        else {
            return false;
        };
        let (ok_reply, err_reply) = (reply.clone(), reply.clone());
        let subscribed = (|| -> mlua::Result<()> {
            let on_ok = lua.create_function(move |_, (_, v): (mlua::Value, mlua::Value)| {
                ok_reply.send(reply_value(Some(&v)));
                Ok(())
            })?;
            let on_err = lua.create_function(move |_, _: MultiValue| {
                err_reply.send(None);
                Ok(())
            })?;
            then.call::<()>((t.clone(), on_ok, on_err))
        })();
        if let Err(e) = subscribed {
            self.note_error(&e);
            reply.send(None);
        }
        true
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
                    self.finish_task(id, None);
                    self.note_message(
                        "script: coroutine.yield outside sleep or an awaited call".into(),
                    );
                    TaskEnd::Failed
                } else {
                    self.finish_task(id, Some(&vals));
                    TaskEnd::Done(vals)
                }
            }
            Err(e) => {
                self.finish_task(id, None);
                self.note_error(&e);
                TaskEnd::Failed
            }
        }
    }

    /// Resumes a waiting task with what the scheduler delivered, or settles a promise-mode wait. A task that is gone
    /// (VM replaced, failed, closed by script) is ignored.
    pub(crate) fn wake(
        &self,
        lua: &Lua,
        id: u64,
        value: Result<Value, VnError>,
    ) -> mlua::Result<()> {
        let settle = self.settles.borrow_mut().remove(&id);
        if let Some(s) = settle {
            let f = self
                .settle_fn
                .borrow()
                .clone()
                .ok_or_else(|| mlua::Error::runtime("the binding is not initialised"))?;
            let (ok, v) = match vn_runtime_core::calls::decode(value) {
                vn_runtime_core::calls::Decoded::Finished(ok, v) => {
                    (ok, val::to_lua(lua, &value_to_val(&v))?)
                }
                vn_runtime_core::calls::Decoded::Failed(e) => (
                    false,
                    mlua::Value::String(lua.create_string(e.kind().kind_name())?),
                ),
            };
            let mut args = MultiValue::new();
            #[allow(clippy::cast_precision_loss)]
            args.push_back(mlua::Value::Number(s.pending as f64));
            args.push_back(mlua::Value::Boolean(ok));
            args.push_back(v);
            // `spawn` drops the settlement of a cancelled dispatch: its promise never settles, so nothing awaiting
            // it continues.
            self.spawn(lua, f, args, s.ctx, s.call_id, false, None, s.turn)?;
            return Ok(());
        }
        let thread = {
            let mut tasks = self.tasks.borrow_mut();
            let Some(t) = tasks.get_mut(&id) else {
                return Ok(());
            };
            if !t.waiting {
                return Ok(());
            }
            if abandoned(t.turn.as_ref()) {
                // Its dispatch was cancelled (a service turn past its deadline): drop the task instead of resuming
                // it, so the rest of its handler never runs (contracts §5.2 "then no turn commits").
                let gone = tasks.remove(&id);
                drop(tasks);
                drop(gone);
                return Ok(());
            }
            t.waiting = false;
            t.delivered = Some(value);
            t.thread.clone()
        };
        if thread.status() != ThreadStatus::Resumable {
            self.finish_task(id, None);
            return Ok(());
        }
        let _ = self.resume(id, &thread, MultiValue::new());
        Ok(())
    }

    /// The registrations a delivery reaches, in registration order.
    fn matching(&self, d: &Dispatch) -> Vec<(u64, u32, bool)> {
        self.regs
            .borrow()
            .iter()
            .filter(|(id, r)| d.accepts(r.target, **id, &r.args))
            .map(|(id, r)| (*id, r.token, r.once))
            .collect()
    }

    /// Runs every handler a delivery reaches as its own task; the first non-`nil` value of a handler that finished.
    pub(crate) fn dispatch_inline(&self, d: &Dispatch) -> mlua::Result<Option<mlua::Value>> {
        let Some(lua) = self
            .lua
            .borrow()
            .as_ref()
            .and_then(mlua::WeakLua::try_upgrade)
        else {
            return Ok(None);
        };
        self.run_dispatch(&lua, d)
    }

    pub(crate) fn run_dispatch(
        &self,
        lua: &Lua,
        d: &Dispatch,
    ) -> mlua::Result<Option<mlua::Value>> {
        let regs = self.matching(d);
        if regs.is_empty() {
            return Ok(None);
        }
        let f = self
            .dispatch_fn
            .borrow()
            .clone()
            .ok_or_else(|| mlua::Error::runtime("the binding is not initialised"))?;
        let mut args = MultiValue::new();
        for a in &d.args {
            args.push_back(val::to_lua(lua, a)?);
        }
        let mut first = None;
        for (i, (id, token, once)) in regs.into_iter().enumerate() {
            if once {
                // Remove before running: a handler that re-arms gets a new subscription.
                self.regs.borrow_mut().remove(&id);
            }
            let mut a = MultiValue::new();
            a.push_back(mlua::Value::Number(f64::from(token)));
            a.extend(args.clone());
            let reply = if i == 0 { d.reply.clone() } else { None };
            let end = self.spawn(
                lua,
                f.clone(),
                a,
                d.ctx.clone(),
                None,
                d.sync,
                reply,
                d.reply.clone(),
            )?;
            if once {
                crate::binding::release(self, token);
            }
            if let TaskEnd::Done(vals) = end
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
                    "script: cyclic require of {path}"
                )));
            }
            mods.compiled.get(path).cloned().ok_or_else(|| {
                mlua::Error::runtime(format!("not-found: no module {path} in this bundle"))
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
        mlua::Error::MemoryError(m) => (true, format!("budget: {m}")),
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
    overrun: Arc<OverrunInfo>,
}

impl Drop for LuauVm {
    /// A dropped VM (restart, reload, unload) ends every subscription it held: the embedder's registration sink
    /// learns about each, so upstream routing (state, cluster, commands, area sets) is withdrawn.
    fn drop(&mut self) {
        let ids: Vec<u64> = self.sh.regs.borrow().keys().copied().collect();
        if let Ok(svc) = self.sh.svc() {
            for id in ids {
                svc.cancelled(self.sh.resource(), id);
            }
        }
    }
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
        let promise_mode = spec.written_entry.extension() == Some("ts");
        let sh = Rc::new(Shared {
            key: spec.key.clone(),
            side,
            node: spec.node,
            profile: spec.profile,
            caps: spec.caps.clone(),
            features: spec.manifest.features.clone(),
            eval: spec.eval.clone(),
            hosts: spec.hosts.clone(),
            api: RefCell::new(spec.hosts.api.clone()),
            raise: spec.raise.clone(),
            services: spec.services.clone(),
            config: spec.config.clone(),
            dependencies: spec.dependencies.clone(),
            natives: spec.natives.clone(),
            promise_mode,
            tainted: Cell::new(false),
            oom: Cell::new(false),
            budget: Rc::new(Budget::default()),
            tasks: RefCell::new(BTreeMap::new()),
            stack: RefCell::new(Vec::new()),
            next_id: Cell::new(0),
            saved: RefCell::new(None),
            builtins: RefCell::new(None),
            errors: RefCell::new(Vec::new()),
            modules: RefCell::new(Modules::default()),
            prelude: RefCell::new(None),
            dispatch_fn: RefCell::new(None),
            settle_fn: RefCell::new(None),
            run_fn: RefCell::new(None),
            host: RefCell::new(None),
            regs: RefCell::new(BTreeMap::new()),
            settles: RefCell::new(BTreeMap::new()),
            lua: RefCell::new(Some(lua.weak())),
            microtasks: RefCell::new(std::collections::VecDeque::new()),
        });
        crate::hosts::overlay(&mut sh.api.borrow_mut(), &sh);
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
        crate::binding::install(&lua, &sh).map_err(lua_err)?;
        // Compile every module of this side (in memory, text only).
        let started = Instant::now();
        for path in spec.bundle.paths() {
            if !matches!(path.extension(), Some("luau" | "lua")) || !belongs_to(side, path) {
                continue;
            }
            let Some(src) = spec.bundle.source(path) else {
                continue;
            };
            let f = crate::binding::compile_module(&lua, &sh, path, src.as_bytes())?;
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
        let overrun = Arc::new(OverrunInfo {
            resource: spec.key.resource.to_string(),
            unit: spec.key.unit.to_string(),
        });
        Ok(Self {
            lua,
            sh,
            entry: spec.entry,
            started: false,
            opts: opts.clone(),
            overrun,
        })
    }

    fn sandbox(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<()> {
        let g = lua.globals();
        for name in REMOVED_GLOBALS {
            g.raw_set(*name, mlua::Value::Nil)?;
        }
        g.raw_set("print", crate::binding::print_fn(lua, sh)?)?;
        g.raw_set("__vn_microtask", crate::binding::microtask_fn(lua, sh)?)?;
        *sh.builtins.borrow_mut() = Some(g);
        lua.sandbox(true)
    }

    /// The Lua state (tests and diagnostics).
    pub fn lua(&self) -> &Lua {
        &self.lua
    }

    /// Runs a synchronous lifecycle dispatch (stop, beforeReload) or an async one (start).
    fn lifecycle(
        &self,
        target: &str,
        args: Vec<Val>,
        sync: bool,
    ) -> mlua::Result<Option<mlua::Value>> {
        let mut d = Dispatch::new(target, args);
        d.sync = sync;
        self.sh.run_dispatch(&self.lua, &d)
    }

    fn dispatch(&mut self, entry: Entry) -> mlua::Result<Option<Value>> {
        let sh = self.sh.clone();
        let lua = &self.lua;
        match entry {
            Entry::Start { saved, reloaded } => {
                if self.started {
                    return Ok(None);
                }
                self.started = true;
                *sh.saved.borrow_mut() = saved;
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
                    None,
                    None,
                )? {
                    return Ok(None);
                }
                use vn_api::support::ToVal;
                let info = vn_api::runtime::lifecycle_dispatch::StartInfo { reloaded }.to_val();
                self.lifecycle(targets::ON_START, vec![info], false)?;
                Ok(None)
            }
            Entry::Stop => {
                self.lifecycle(targets::ON_STOP, Vec::new(), true)?;
                Ok(None)
            }
            Entry::BeforeReload => {
                let v = self.lifecycle(targets::ON_BEFORE_RELOAD, Vec::new(), true)?;
                match v {
                    None => Ok(None),
                    Some(mlua::Value::String(s)) => Ok(Some(Value::Buffer(s.as_bytes().to_vec()))),
                    Some(mlua::Value::Buffer(b)) => Ok(Some(Value::Buffer(b.to_vec()))),
                    Some(other) => {
                        sh.note_message(format!(
                            "validation: resource.beforeReload returns a buffer or string, not {}",
                            other.type_name()
                        ));
                        Ok(None)
                    }
                }
            }
            Entry::Dispatch(d) => {
                let v = sh.run_dispatch(lua, &d)?;
                if d.reply.is_some() {
                    // An async dispatch answers through its reply (a returned promise when it settles,
                    // `finish_task`); the immediate return value is not the entry's result. Marshalling it recorded a
                    // spurious "function values cannot cross a VM boundary" error for every TypeScript `async`
                    // handler (service turns, connection hooks).
                    return Ok(None);
                }
                match v {
                    Some(v) => match val::from_lua_default(&v) {
                        Ok(v) => Ok(Some(val_to_value(&v))),
                        Err(e) => {
                            sh.note_message(format!("validation: {} result: {e}", d.target));
                            Ok(None)
                        }
                    },
                    None => Ok(None),
                }
            }
            Entry::Wake(Wake::Resume { task, value, .. }) => {
                let delivered = match value {
                    WakeValue::None => Ok(Value::Nil),
                    WakeValue::Completion(r) => r,
                };
                sh.wake(lua, task.0, delivered)?;
                Ok(None)
            }
            Entry::Wake(Wake::Timer { timer, .. }) => {
                let found = sh
                    .regs
                    .borrow()
                    .iter()
                    .find(|(_, r)| r.timer == Some(timer))
                    .map(|(id, r)| (*id, r.target));
                if let Some((id, target)) = found {
                    let args = if target == "vn:timers/entity-timers-dispatch#on-tick" {
                        #[allow(clippy::cast_precision_loss)]
                        let tick = sh.svc().map(|s| s.tick()).unwrap_or(0) as f64;
                        vec![Val::Num(tick)]
                    } else {
                        Vec::new()
                    };
                    let mut d = Dispatch::new(target, args);
                    d.only = Some([id].into_iter().collect());
                    sh.run_dispatch(lua, &d)?;
                }
                Ok(None)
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
            let Some((job, ctx, call_id, turn)) = sh.microtasks.borrow_mut().pop_front() else {
                return Ok(());
            };
            sh.spawn(
                &self.lua,
                job,
                MultiValue::new(),
                ctx,
                call_id,
                false,
                None,
                turn,
            )?;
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
        let overrun = (limits.fuel.is_none()).then(|| self.overrun.clone());
        sh.budget.begin(limits, self.opts.fuel_unit, overrun);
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
        // The thread's CPU time where it has a CPU clock (contracts §5.10 budgets CPU; time spent preempted is not
        // the script's, and must not trigger the A6 unenforceable-deadline restart), else the wall time.
        let used = sh.budget.cpu_used();
        sh.budget.end();
        let cpu = if fuel_mode {
            self.opts
                .fuel_unit
                .saturating_mul(u32::try_from(checks).unwrap_or(u32::MAX))
        } else {
            used.unwrap_or_else(|| started.elapsed())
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

#[cfg(all(test, target_os = "linux"))]
mod budget_tests {
    use super::*;

    thread_local! {
        /// Run-queue wait [`run_queue_wait`] adds to the kernel's figure on this test thread (`None`: the kernel's
        /// figure alone).
        static EXTRA_WAIT: Cell<Option<Duration>> = const { Cell::new(None) };
    }

    /// The run-queue wait this test thread pretends to have had on top of the kernel's figure.
    pub(super) fn extra_run_queue_wait() -> Option<Duration> {
        EXTRA_WAIT.with(Cell::get)
    }

    /// Pretend the thread also waited `w` for a CPU (a sleep standing in for a starved thread, which a test cannot
    /// produce reliably); real waits are still added, so the scenario holds on a loaded host too.
    fn set_extra_wait(w: Option<Duration>) {
        EXTRA_WAIT.with(|c| c.set(w));
    }

    fn limits(deadline: Duration) -> EntryLimits {
        EntryLimits {
            deadline,
            fuel: None,
        }
    }

    /// Busy until `b` kills; returns the CPU time used then.
    fn burn_until_killed(b: &Budget) -> Duration {
        let t = Instant::now();
        let mut x = 0u64;
        while !b.check() {
            x = std::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "a busy entry was never killed"
            );
        }
        b.cpu_used().expect("Linux has a per-thread CPU clock")
    }

    /// Waits (off the CPU) until the watchdog has fired for the budget's current sequence.
    fn wait_for_expiry(b: &Budget) {
        let t = Instant::now();
        while !b.flag.expired(b.seq.get()) {
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "the watchdog never fired"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Regression (Q2-regress, wave 5; m2_primitives lost handler output under host load): an entry whose thread the
    /// OS keeps off the CPU past the deadline has not used its CPU budget (contracts §5.10) and is not killed; the
    /// deadline is re-armed for the CPU time left and still kills once the entry really used it. Before the fix the
    /// wall-clock watchdog killed it (entries that ran 0.7 ms were killed after 3.4-5.5 ms in the run queue).
    #[test]
    fn an_entry_kept_off_the_cpu_past_its_deadline_is_not_killed_until_it_used_its_cpu_time() {
        let deadline = Duration::from_millis(5);
        let b = Budget::default();
        b.begin(limits(deadline), Duration::from_nanos(100), None);
        // Off the CPU (as a preempted thread is) until well past the wall-clock deadline.
        std::thread::sleep(Duration::from_millis(30));
        wait_for_expiry(&b);
        assert!(
            !b.check(),
            "killed after using almost no CPU time (cpu used {:?})",
            b.cpu_used()
        );
        assert!(
            b.remaining() > deadline / 2,
            "the CPU time left is still most of the deadline, not 0: {:?}",
            b.remaining()
        );
        // Busy: the re-armed deadline kills once the entry has used its CPU time.
        let t = Instant::now();
        let mut x = 0u64;
        while !b.check() {
            x = std::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "a busy entry was never killed"
            );
        }
        let used = b.cpu_used().expect("Linux has a per-thread CPU clock");
        assert!(
            used >= deadline,
            "killed before using its CPU time: {used:?}"
        );
        assert!(b.check(), "once killed, every later check fails again");
        b.end();
    }

    /// W6secu-14: an entry whose thread stays off the CPU cannot extend itself forever by re-arming. It is killed at
    /// its first interrupt after the wall-clock backstop (16 x the deadline) although it used almost none of its CPU
    /// time; before the backstop it is not. Before the fix every expiry re-armed for the CPU time left, so this loop
    /// ran until the test's own 3 s limit.
    #[test]
    fn an_entry_off_the_cpu_is_killed_at_the_wall_clock_backstop() {
        let deadline = Duration::from_millis(4);
        let backstop = deadline * WALL_BACKSTOP_FACTOR;
        let b = Budget::default();
        let start = Instant::now();
        b.begin(limits(deadline), Duration::from_nanos(100), None);
        let mut checks_after_first_expiry = 0u32;
        loop {
            // Off the CPU (as a blocked or starved thread is), then one interrupt.
            std::thread::sleep(Duration::from_millis(2));
            let expired = b.flag.expired(b.seq.get());
            if b.check() {
                break;
            }
            if expired || start.elapsed() > deadline {
                checks_after_first_expiry += 1;
            }
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "never killed: re-armed {checks_after_first_expiry} times past the deadline (cpu used {:?})",
                b.cpu_used()
            );
        }
        let wall = start.elapsed();
        let used = b.cpu_used().expect("Linux has a per-thread CPU clock");
        assert!(
            wall >= backstop,
            "killed after {wall:?}, before the {backstop:?} backstop"
        );
        assert!(
            used < deadline,
            "killed by its CPU time ({used:?}), not by the wall-clock backstop: the test proves nothing"
        );
        assert!(checks_after_first_expiry > 0, "the deadline never re-armed");
        assert!(b.check(), "once killed, every later check fails again");
        b.end();
    }

    /// The time an entry may still spend (nested-call propagation) never reaches past the wall-clock backstop.
    #[test]
    fn remaining_time_is_capped_by_the_backstop() {
        let deadline = Duration::from_millis(5);
        let b = Budget::default();
        b.begin(limits(deadline), Duration::from_nanos(100), None);
        std::thread::sleep(deadline * WALL_BACKSTOP_FACTOR);
        assert_eq!(b.remaining(), Duration::ZERO, "cpu used {:?}", b.cpu_used());
        b.end();
    }

    /// Time off the CPU is not charged to the entry: the CPU time an entry reports (the executor's ledger charge and
    /// its A6 unenforceable-deadline check, `cpu > 4 x deadline`) excludes it, so a preempted entry is never taken for
    /// one stuck in a builtin and its VM is not restarted.
    #[test]
    fn time_off_the_cpu_is_not_charged_to_the_entry() {
        let b = Budget::default();
        b.begin(
            limits(Duration::from_millis(4)),
            Duration::from_nanos(100),
            None,
        );
        std::thread::sleep(Duration::from_millis(40));
        let used = b.cpu_used().expect("Linux has a per-thread CPU clock");
        assert!(
            used < Duration::from_millis(16),
            "40 ms asleep were charged as CPU: {used:?}"
        );
        b.end();
    }

    /// Regression (C2-budgets, wave 8): time the entry's thread spent **waiting in the run queue** for a CPU (a loaded
    /// host) is not charged to the wall-clock backstop. An entry that waited past the backstop with almost all of its
    /// CPU time left is not killed by it (the deadline re-arms, `remaining` still has the CPU time), and is still
    /// killed once it has used its CPU time. Before the fix the backstop counted every moment since the entry began,
    /// so this entry was killed at its first interrupt after the wait.
    #[test]
    fn an_entry_waiting_for_a_cpu_past_the_backstop_is_not_killed_until_it_used_its_cpu_time() {
        let deadline = Duration::from_millis(4);
        let backstop = deadline * WALL_BACKSTOP_FACTOR;
        set_extra_wait(Some(Duration::ZERO));
        let b = Budget::default();
        let start = Instant::now();
        b.begin(limits(deadline), Duration::from_nanos(100), None);
        // Off the CPU well past the backstop, all of it waiting for a CPU.
        std::thread::sleep(backstop + Duration::from_millis(16));
        set_extra_wait(Some(start.elapsed()));
        wait_for_expiry(&b);
        assert!(
            !b.check(),
            "killed by the backstop after {:?} spent waiting for a CPU (cpu used {:?})",
            start.elapsed(),
            b.cpu_used()
        );
        assert!(
            b.remaining() > deadline / 2,
            "the wait was charged: remaining {:?}",
            b.remaining()
        );
        let used = burn_until_killed(&b);
        set_extra_wait(None);
        assert!(
            used >= deadline,
            "killed before using its CPU time: {used:?}"
        );
        b.end();
    }

    /// Blocked time still counts (W6secu-14 is kept): an entry off the CPU of which only half was run-queue wait is
    /// killed by the backstop once the other half reaches it, with its CPU time still unused.
    #[test]
    fn only_the_run_queue_wait_is_left_out_of_the_backstop() {
        let deadline = Duration::from_millis(4);
        let backstop = deadline * WALL_BACKSTOP_FACTOR;
        set_extra_wait(Some(Duration::ZERO));
        let b = Budget::default();
        let start = Instant::now();
        b.begin(limits(deadline), Duration::from_nanos(100), None);
        loop {
            std::thread::sleep(Duration::from_millis(2));
            // Half of the time off the CPU was spent waiting for one, half blocked.
            set_extra_wait(Some(start.elapsed() / 2));
            if b.check() {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "never killed (cpu used {:?})",
                b.cpu_used()
            );
        }
        let wall = start.elapsed();
        let used = b.cpu_used().expect("Linux has a per-thread CPU clock");
        set_extra_wait(None);
        assert!(
            wall >= backstop * 2,
            "killed after {wall:?}: the run-queue half was charged to the {backstop:?} backstop"
        );
        assert!(
            used < deadline,
            "killed by its CPU time ({used:?}), not by the backstop: the test proves nothing"
        );
        assert!(b.check(), "once killed, every later check fails again");
        b.end();
    }

    /// The kernel's run-queue clock is read on Linux, never goes back, and does not count a sleep: what the thread
    /// waited for a CPU fits in the wall time it was not asleep.
    #[test]
    fn the_run_queue_wait_is_read_from_the_kernel_and_excludes_sleep() {
        let t = Instant::now();
        let Some(w0) = run_queue_wait() else {
            assert!(
                std::fs::metadata("/proc/thread-self/schedstat").is_err(),
                "schedstat exists but could not be read"
            );
            return;
        };
        let nap = Duration::from_millis(30);
        std::thread::sleep(nap);
        let w1 = run_queue_wait().expect("readable a moment ago");
        let wall = t.elapsed();
        assert!(w1 >= w0, "the run-queue wait went back: {w0:?} -> {w1:?}");
        let waited = w1.saturating_sub(w0);
        assert!(
            waited + nap <= wall + Duration::from_millis(1),
            "a {nap:?} sleep was counted as run-queue wait: waited {waited:?} in {wall:?}"
        );
    }
}
