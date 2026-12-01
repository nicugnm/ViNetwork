// SPDX-License-Identifier: MIT OR Apache-2.0
//! The script binding: the **generated** glue (`sdk/types/luau/prelude.luau` and `sdk/types/luau/<side>.luau`,
//! written by `vn-idl gen sdk/api`) on a raw host table built from the generated binding (`vn_api::bind`). Nothing
//! here knows an API function by hand: the host-table keys, argument types, validators and result shapes all come
//! from the IDL (ADR-0006 §5), so Luau resources and TypeScript compiled by vn-tsc see exactly the generated SDK.
//!
//! For every function of `vn_api::bind::FUNCTIONS` that this VM may use (its side's world imports the interface,
//! the resource holds its capability and function-level grant, its `@unstable` feature is enabled, and a host
//! provides it), `host["<pkg>/<iface>#<fn>"]` is a raw function that
//!
//! 1. marshals the arguments into `Val`s under the ADR-0006 §8 caps (no metamethod runs);
//! 2. calls `vn_api::bind::call` (decode against the IDL types + the generated `validate_*_args`), or
//!    `vn_api::bind::register` for functions taking a `handler`, so **the generated validators run on every host
//!    call**;
//! 3. reaches the host with the runtime's [`CallerContext`] (P6), under `catch_unwind` (a panic taints the VM, A6);
//! 4. returns the glue's contract: `(ok, v)` for `result<T, E>`, a pending id for `async func` (yield mode: the
//!    task waits; promise mode for TypeScript bundles: the prelude's promise settles from the job queue), a
//!    subscription for registrations, and the prelude's `VnError` for runtime refusals.
//!
//! Absent functions are absent from the module: ungranted APIs do not resolve.

use core::time::Duration;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;

use mlua::{Function, Lua, MultiValue, Table, Variadic};
use vn_runtime_core::bundle::ModulePath;
use vn_runtime_core::calls::{Decoded, decode};
use vn_runtime_core::capability::Capability;
use vn_runtime_core::error::{ErrorKind, VnError};
use vn_runtime_core::events::HookName;
use vn_runtime_core::executor::{EntryContext, LogLevel, default_export};
use vn_runtime_core::host::CallerContext;
use vn_runtime_core::idl::{self, CallError, FUNCTIONS, FnRow, Reply, Val, value_to_val};
use vn_runtime_core::join::{JoinMethod, Message as JoinMessage};
use vn_runtime_core::limits::{LOG_LINE_MAX_BYTES, SERVICE_DEADLINE, TICK_TIMER_MAX_HZ};
use vn_runtime_core::scheduler::{TimerId, WaitFor};
use vn_runtime_core::side::Side;
use vn_runtime_core::value::MarshalBudget;
use vn_types::ResourceId;

use crate::val;
use crate::vm::{Reg, Settle, Shared, task_id};

/// The generated prelude (`@vn/prelude`, ADR-0006 §5).
const PRELUDE: &str = include_str!("../../../sdk/types/luau/prelude.luau");
/// The generated glue of `@vn/sim`.
const GLUE_SIM: &str = include_str!("../../../sdk/types/luau/sim.luau");
/// The generated glue of `@vn/service`.
const GLUE_SERVICE: &str = include_str!("../../../sdk/types/luau/service.luau");
/// The generated glue of `@vn/client`.
const GLUE_CLIENT: &str = include_str!("../../../sdk/types/luau/client.luau");
/// The generated glue of `@vn/shared`.
const GLUE_SHARED: &str = include_str!("../../../sdk/types/luau/shared.luau");
/// The runtime's own chunk (host-table adapter, task runner).
const RUNTIME: &str = include_str!("runtime.luau");

/// Longest `sleep` (`[INVENTED]`).
const MAX_SLEEP: Duration = Duration::from_secs(24 * 3600);
/// Pending `__vn_microtask` jobs per entry (`[INVENTED]`).
const MAX_MICROTASKS: usize = 10_000;
/// Live registrations per VM (`[INVENTED]`): they live on the Rust heap, outside the VM's allocator limit.
pub(crate) const MAX_REGISTRATIONS: usize = 10_000;
/// Async calls and sleeps in flight per promise-mode VM (`[INVENTED]`; a yield-mode task waits for one at a time).
pub(crate) const MAX_PENDING: usize = 1_000;

/// What a raw host function returns to the adapter in `runtime.luau`.
type Raw = (u8, mlua::Value, mlua::Value);

const ST_PLAIN: u8 = 0;
const ST_OK: u8 = 1;
const ST_ERR: u8 = 2;
const ST_PENDING: u8 = 3;
const ST_SUB: u8 = 4;
const ST_FAIL: u8 = 5;

fn count(sh: &Shared) {
    if let Ok(svc) = sh.svc() {
        svc.count_host_call(sh.resource());
    }
}

fn panicked(sh: &Shared) -> mlua::Error {
    sh.tainted.set(true);
    mlua::Error::runtime("host-fault: a host function panicked; the VM is tainted")
}

fn lstr(lua: &Lua, s: &str) -> mlua::Result<mlua::Value> {
    Ok(mlua::Value::String(lua.create_string(s)?))
}

#[allow(clippy::cast_precision_loss)]
fn num(n: u64) -> mlua::Value {
    mlua::Value::Number(n as f64)
}

/// A runtime refusal: the adapter raises `VnError { error = kind, message }`.
fn fail(lua: &Lua, kind: &str, message: &str) -> mlua::Result<Raw> {
    Ok((ST_FAIL, lstr(lua, kind)?, lstr(lua, message)?))
}

fn fail_vn(lua: &Lua, e: &VnError) -> mlua::Result<Raw> {
    fail(lua, e.kind().kind_name(), e.message())
}

/// Marshals raw arguments (ADR-0006 §8 caps; a refusal is a validation error).
fn marshal_args(args: &MultiValue) -> Result<Vec<Val>, VnError> {
    let mut budget = MarshalBudget::default();
    args.iter()
        .map(|a| val::from_lua(a, &mut budget).map_err(|e| VnError::validation(e.to_string())))
        .collect()
}

// ------------------------------------------------------------------------------------------------------------------
// Caller context (P6)
// ------------------------------------------------------------------------------------------------------------------

/// The P6 context of a host call from the running task: resource, side, node, the task's player, session, entity,
/// Space and inbound receipt; a fresh CallId for async and `mutating` calls (their default idempotency key, P3),
/// the task's CallId otherwise.
pub(crate) fn caller_context(sh: &Shared, fresh: bool) -> Result<CallerContext, VnError> {
    let svc = sh.svc()?;
    let task = sh.running().ok().and_then(|id| sh.task_info(id));
    let (ectx, task_call, trace) = match task {
        Some(t) => t,
        None => (
            EntryContext::default(),
            svc.next_call_id(),
            svc.next_trace(),
        ),
    };
    let call_id = if fresh { svc.next_call_id() } else { task_call };
    Ok(
        CallerContext::new(sh.resource().clone(), sh.side, sh.node, call_id, trace)
            .with_player(ectx.player, ectx.session)
            .with_entity(ectx.entity, ectx.space)
            .with_receipt(ectx.receipt)
            .with_attested(ectx.attested),
    )
}

// ------------------------------------------------------------------------------------------------------------------
// Which functions a VM gets
// ------------------------------------------------------------------------------------------------------------------

/// Whether `row` is part of this VM's module: imported by the side's world, `@unstable` feature enabled, interface
/// and function-level capability granted, and (for host functions) provided.
fn available(sh: &Shared, row: &FnRow) -> bool {
    let Some(imp) = idl::import(sh.side, row.iface) else {
        return false;
    };
    if let Some(feature) = imp.unstable
        && !sh.features.contains(feature)
    {
        return false;
    }
    let Some((iface, f)) = idl::function(row.key) else {
        return false;
    };
    if iface.grant && !idl::granted(&sh.caps, iface.capability) {
        return false;
    }
    if let Some(cap) = f.capability
        && !idl::granted(&sh.caps, cap)
    {
        return false;
    }
    if let Some(hook) = row.hook
        && !HookName::parse(hook).is_some_and(|h| h.fires_on(sh.side))
    {
        return false;
    }
    row.registration || sh.api.borrow().provides(row.iface)
}

// ------------------------------------------------------------------------------------------------------------------
// Installation
// ------------------------------------------------------------------------------------------------------------------

fn load_text(lua: &Lua, name: &str, src: &str) -> mlua::Result<Function> {
    lua.load(src)
        .set_name(name)
        .set_mode(mlua::chunk::ChunkMode::Text)
        .into_function()
}

/// Builds the prelude, the raw host table and the side and shared modules from the generated glue.
pub(crate) fn install(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<()> {
    // 1. The generated prelude, with the runtime's async contract.
    let rt = lua.create_table()?;
    rt.raw_set("mode", if sh.promise_mode { "promise" } else { "yield" })?;
    rt.raw_set("take", take_fn(lua, sh)?)?;
    rt.raw_set("microtask", microtask_fn(lua, sh)?)?;
    let prelude: Table = load_text(lua, "@vn/prelude", PRELUDE)?.call(rt)?;
    *sh.prelude.borrow_mut() = Some(prelude.clone());
    *sh.dispatch_fn.borrow_mut() = Some(prelude.raw_get("dispatch")?);
    *sh.settle_fn.borrow_mut() = Some(prelude.raw_get("settle")?);

    // 2. Raw functions for every available generated function.
    let raws = lua.create_table()?;
    for row in FUNCTIONS {
        if available(sh, row) {
            raws.raw_set(row.key, raw_fn(lua, sh, row)?)?;
        }
    }
    raws.raw_set("@sleep", sleep_fn(lua, sh)?)?;
    raws.raw_set("@call", typed_call_fn(lua, sh)?)?;
    // J3: the methods of the live `pending-join` handle `vn:connect/hooks#on-request` hands to the world's connection
    // hook (runtime-provided, like `subscription.cancel`; ADR-0004 rev 4.2 §d.4.1). Only service VMs of a resource
    // granted `connection.hook` get them; the generated glue builds the handle object over them.
    if sh.side == Side::Service && idl::granted(&sh.caps, "connection.hook") {
        for method in [JoinMethod::Defer, JoinMethod::Update] {
            let key = format!("vn:connect/hooks#pending-join.{}", method.as_str());
            raws.raw_set(key, pending_join_fn(lua, sh, method)?)?;
        }
    }
    if sh.side == Side::Client && sh.hosts.natives.is_some() {
        raws.raw_set("@natives#has", natives_has_fn(lua, sh)?)?;
        raws.raw_set("@natives#invoke", natives_invoke_fn(lua, sh)?)?;
    }

    // 3. The runtime chunk: the host table of the glue contract and the task runner.
    let (host, run): (Table, Function) = load_text(lua, "@vn/runtime", RUNTIME)?.call((
        prelude.clone(),
        raws,
        cancel_fn(lua, sh)?,
    ))?;
    *sh.run_fn.borrow_mut() = Some(run);
    *sh.host.borrow_mut() = Some(host.clone());

    // 4. The generated side and shared modules.
    let glue = match sh.side {
        Side::Sim => Some(("@vn/sim", GLUE_SIM)),
        Side::Service => Some(("@vn/service", GLUE_SERVICE)),
        Side::Client => Some(("@vn/client", GLUE_CLIENT)),
        Side::Shared => None,
    };
    let mut mods = sh.modules.borrow_mut();
    if let Some((name, src)) = glue {
        let build: Function = load_text(lua, name, src)?.call(())?;
        mods.side = Some(build.call((host.clone(), prelude.clone()))?);
    }
    let build: Function = load_text(lua, "@vn/shared", GLUE_SHARED)?.call(())?;
    mods.shared = Some(build.call((host.clone(), prelude))?);
    if sh.side == Side::Client && sh.hosts.natives.is_some() {
        let t = lua.create_table()?;
        t.raw_set("has", host.raw_get::<mlua::Value>("@natives#has")?)?;
        t.raw_set("invoke", host.raw_get::<mlua::Value>("@natives#invoke")?)?;
        t.set_readonly(true);
        mods.natives = Some(t);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------------------------
// Raw host functions
// ------------------------------------------------------------------------------------------------------------------

fn raw_fn(lua: &Lua, sh: &Rc<Shared>, row: &'static FnRow) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |lua, args: MultiValue| {
        count(&sh2);
        match catch_unwind(AssertUnwindSafe(|| raw_call(lua, &sh2, row, &args))) {
            Ok(r) => r,
            Err(_) => Err(panicked(&sh2)),
        }
    })
}

fn raw_call(
    lua: &Lua,
    sh: &Rc<Shared>,
    row: &'static FnRow,
    args: &MultiValue,
) -> mlua::Result<Raw> {
    let vals = match marshal_args(args) {
        Ok(v) => v,
        Err(e) => return fail_vn(lua, &e),
    };
    if row.registration {
        return register(lua, sh, row, &vals);
    }
    // An async call in yield mode suspends the task: refuse before the host sees the request if it cannot wait.
    if row.is_async
        && !sh.promise_mode
        && let Err(e) = sh.awaitable(lua)
    {
        return fail_vn(lua, &e);
    }
    let mutating = idl::function(row.key).is_some_and(|(_, f)| f.mutating);
    let ctx = match caller_context(sh, row.is_async || mutating) {
        Ok(c) => c,
        Err(e) => return fail_vn(lua, &e),
    };
    let reply = {
        let api = sh.api.borrow();
        vn_api::bind::call(&api, &ctx, row.key, &vals)
    };
    if let Some(e) = sh.raise.take() {
        return fail_vn(lua, &e);
    }
    match reply {
        Err(CallError::Invalid(e)) => fail(lua, "validation", &e.to_string()),
        Err(CallError::Unavailable(i)) => fail(
            lua,
            "capability",
            &format!("{i} is not available in this executor"),
        ),
        Err(other) => fail(lua, "script", &other.to_string()),
        Ok(Reply::Value(v)) => Ok((ST_PLAIN, val::to_lua(lua, &v)?, mlua::Value::Nil)),
        Ok(Reply::Result(Ok(v))) => Ok((ST_OK, val::to_lua(lua, &v)?, mlua::Value::Nil)),
        Ok(Reply::Result(Err(e))) => Ok((ST_ERR, val::to_lua(lua, &e)?, mlua::Value::Nil)),
        Ok(Reply::Pending(fut)) => match start_wait(lua, sh, None) {
            Ok(pending) => {
                if let Ok(svc) = sh.svc() {
                    svc.start_call(vn_runtime_core::scheduler::PendingId(pending), fut);
                }
                Ok((ST_PENDING, num(pending), mlua::Value::Nil))
            }
            Err(e) => fail_vn(lua, &e),
        },
    }
}

/// Registers the running task's wait for an async call or a sleep. Yield mode: the task itself waits (it must run
/// on its own coroutine and not be synchronous). Promise mode: a settlement entry waits, and the prelude's promise
/// settles when it wakes. Returns the pending id.
fn start_wait(lua: &Lua, sh: &Shared, sleep: Option<Duration>) -> Result<u64, VnError> {
    let svc = sh.svc()?;
    let pending = svc.pending_ids().next();
    let wait = match sleep {
        Some(d) if d.is_zero() => WaitFor::NextTick,
        Some(d) => WaitFor::Sleep(d),
        None => WaitFor::Completion {
            pending,
            deadline: svc.now().saturating_add(SERVICE_DEADLINE),
        },
    };
    if sh.promise_mode {
        if sh.settles.borrow().len() >= MAX_PENDING {
            return Err(VnError::new(
                ErrorKind::Budget,
                format!("more than {MAX_PENDING} async calls in flight"),
            ));
        }
        let (ctx, call_id) = match sh.running().ok().and_then(|id| sh.task_info(id)) {
            Some((ctx, call_id, _)) => (ctx, Some(call_id)),
            None => (EntryContext::default(), None),
        };
        let turn = sh.running_turn();
        let tid = sh.next_id();
        sh.settles.borrow_mut().insert(
            tid,
            Settle {
                pending: pending.0,
                ctx,
                call_id,
                turn,
            },
        );
        svc.wait(&sh.key, task_id(tid), wait);
    } else {
        let id = sh.awaitable(lua)?;
        svc.wait(&sh.key, task_id(id), wait);
        sh.mark_waiting(id);
    }
    Ok(pending.0)
}

/// `host["@sleep"](ms)`: the scheduler's sleep (`sleep(0)` waits for the next tick).
fn sleep_fn(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |lua, ms: mlua::Value| {
        count(&sh2);
        let ms = match ms {
            #[allow(clippy::cast_precision_loss)]
            mlua::Value::Integer(i) => i as f64,
            mlua::Value::Number(n) => n,
            _ => return fail(lua, "validation", "sleep takes milliseconds"),
        };
        if !ms.is_finite() || ms < 0.0 {
            return fail(
                lua,
                "validation",
                "sleep takes finite, non-negative milliseconds",
            );
        }
        let d = match Duration::try_from_secs_f64(ms / 1000.0) {
            Ok(d) if d <= MAX_SLEEP => d,
            _ => return fail(lua, "validation", "sleep is capped at 24 h"),
        };
        match start_wait(lua, &sh2, Some(d)) {
            Ok(pending) => Ok((ST_PENDING, num(pending), mlua::Value::Nil)),
            Err(e) => fail_vn(lua, &e),
        }
    })
}

/// `host["vn:connect/hooks#pending-join.<method>"](rep, m)`: `join:defer(m)` / `join:update(m)` (J3,
/// `vn_runtime_core::join`). Never raises and returns nothing: a `m` that is not a `message` reaches the host as
/// `None` (default text), a call on a handle that is no longer live is ignored and reported by the executor.
fn pending_join_fn(lua: &Lua, sh: &Rc<Shared>, method: JoinMethod) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |_lua, args: MultiValue| {
        count(&sh2);
        let mut it = args.iter();
        let rep = match it.next() {
            Some(mlua::Value::Integer(i)) => u32::try_from(*i).ok(),
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            Some(mlua::Value::Number(n))
                if n.fract() == 0.0 && *n >= 0.0 && *n <= f64::from(u32::MAX) =>
            {
                Some(*n as u32)
            }
            _ => None,
        };
        let message = it.next().and_then(|m| {
            let mut budget = MarshalBudget::default();
            let v = val::from_lua(m, &mut budget).ok()?;
            let mut cx = vn_runtime_core::vn_api::support::Cx::new("m", false);
            <JoinMessage as vn_runtime_core::vn_api::support::FromVal>::from_val(&v, &mut cx).ok()
        });
        let Some(rep) = rep else {
            // Not a handle at all (the glue always passes one): nothing to reach.
            return Ok((ST_PLAIN, mlua::Value::Nil, mlua::Value::Nil));
        };
        let svc = match sh2.svc() {
            Ok(s) => s,
            Err(_) => return Ok((ST_PLAIN, mlua::Value::Nil, mlua::Value::Nil)),
        };
        match catch_unwind(AssertUnwindSafe(|| {
            svc.pending_join(sh2.resource(), rep, method, message);
        })) {
            Ok(()) => Ok((ST_PLAIN, mlua::Value::Nil, mlua::Value::Nil)),
            Err(_) => Err(panicked(&sh2)),
        }
    })
}

/// `host["@call"](kind, path, key, opts, ...)`: typed `@gen`/`@plugin` calls need the callee's schema codec, which
/// `vn build` does not pass to the runtime yet (TODO(M2-idl)); scripts use the raw `exports.invoke`,
/// `services.call` and `plugins.call` meanwhile.
fn typed_call_fn(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |lua, _args: MultiValue| {
        count(&sh2);
        fail(
            lua,
            "unavailable",
            "typed @gen/@plugin calls need the callee's schema codec from vn build; use exports.invoke, \
             services.call or plugins.call",
        )
    })
}

/// `rt.take(pending)` (yield mode): the delivered result of the running task's call as `(ok, value)`.
fn take_fn(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |lua, _pending: mlua::Value| {
        let r = sh2.take_delivered().map_err(|e| {
            mlua::Error::runtime(format!("{}: {}", e.kind().kind_name(), e.message()))
        })?;
        match decode(r) {
            Decoded::Finished(ok, v) => Ok((ok, val::to_lua(lua, &value_to_val(&v))?)),
            Decoded::Failed(e) => Ok((false, lstr(lua, e.kind().kind_name())?)),
        }
    })
}

// ------------------------------------------------------------------------------------------------------------------
// Registrations
// ------------------------------------------------------------------------------------------------------------------

fn arg_u64(reg: &idl::Registration, name: &str) -> Option<u64> {
    match reg.arg(name) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Val::Num(n) if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 => Some(*n as u64),
        _ => None,
    }
}

fn arg_str<'a>(reg: &'a idl::Registration, name: &str) -> Option<&'a str> {
    match reg.arg(name) {
        Val::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn register(lua: &Lua, sh: &Rc<Shared>, row: &'static FnRow, vals: &[Val]) -> mlua::Result<Raw> {
    if sh.regs.borrow().len() >= MAX_REGISTRATIONS {
        return fail(
            lua,
            "budget",
            &format!("more than {MAX_REGISTRATIONS} live registrations"),
        );
    }
    let reg = match vn_api::bind::register(row.key, vals) {
        Ok(r) => r,
        Err(CallError::Invalid(e)) => return fail(lua, "validation", &e.to_string()),
        Err(e) => return fail(lua, "script", &e.to_string()),
    };
    let svc = match sh.svc() {
        Ok(s) => s,
        Err(e) => return fail_vn(lua, &e),
    };
    let id = sh.next_id();
    let mut timer = None;
    let mut once = false;
    let r: Result<(), VnError> = (|| {
        match row.key {
            "vn:events/events#on" => {
                let schema = arg_str(&reg, "schema").unwrap_or_default();
                svc.listen_local(&sh.key, schema)?;
            }
            "vn:services/exports#provide" => {
                let name = arg_str(&reg, "name").unwrap_or_default();
                svc.declare_export(&sh.key, default_export(name))?;
            }
            "vn:timers/timers#after" | "vn:timers/timers#every" => {
                let ms = arg_u64(&reg, "ms").unwrap_or(0);
                let d = Duration::from_millis(ms);
                let every = row.key.ends_with("#every");
                if every && ms == 0 {
                    return Err(VnError::validation("timers.every needs at least 1 ms"));
                }
                svc.arm_timer(&sh.key, TimerId(id), d, every.then_some(d));
                timer = Some(TimerId(id));
                once = !every;
            }
            "vn:timers/entity-timers#tick" => {
                let hz = arg_u64(&reg, "hz").unwrap_or(0);
                if hz == 0 || hz > u64::from(TICK_TIMER_MAX_HZ) {
                    return Err(VnError::validation(format!(
                        "tick runs at 1..={TICK_TIMER_MAX_HZ} Hz"
                    )));
                }
                let period = Duration::from_secs(1)
                    .checked_div(u32::try_from(hz).unwrap_or(1))
                    .unwrap_or(Duration::from_secs(1));
                svc.arm_timer(&sh.key, TimerId(id), period, Some(period));
                timer = Some(TimerId(id));
            }
            _ => {}
        }
        Ok(())
    })();
    if let Err(e) = r {
        release(sh, reg.handler);
        return fail_vn(lua, &e);
    }
    if let Ok(ctx) = caller_context(sh, false) {
        svc.registered(&ctx, id, &reg);
    }
    sh.regs.borrow_mut().insert(
        id,
        Reg {
            target: reg.target,
            token: reg.handler,
            args: reg.args,
            timer,
            once,
        },
    );
    Ok((ST_SUB, num(id), mlua::Value::Nil))
}

/// Frees a handler token in the prelude's registry.
pub(crate) fn release(sh: &Shared, token: u32) {
    let prelude = sh.prelude.borrow().clone();
    if let Some(p) = prelude
        && let Ok(f) = p.raw_get::<Function>("release")
    {
        let _ = f.call::<()>(f64::from(token));
    }
}

/// Ends subscription `id` (idempotent): its timer, its handler, the embedder's routing.
pub(crate) fn cancel(sh: &Shared, id: u64) {
    let reg = sh.regs.borrow_mut().remove(&id);
    let Some(reg) = reg else { return };
    if let (Some(t), Ok(svc)) = (reg.timer, sh.svc()) {
        svc.cancel_timer(&sh.key, t);
    }
    release(sh, reg.token);
    if let Ok(svc) = sh.svc() {
        svc.cancelled(sh.resource(), id);
    }
}

fn cancel_fn(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |_, id: f64| {
        count(&sh2);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        if id.is_finite() && id >= 0.0 {
            cancel(&sh2, id as u64);
        }
        Ok(())
    })
}

// ------------------------------------------------------------------------------------------------------------------
// Client natives (provisional `@vn/natives`, until the ADR-0006 §7 generator)
// ------------------------------------------------------------------------------------------------------------------

fn natives_has_fn(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |_, name: String| {
        count(&sh2);
        Ok((
            ST_PLAIN,
            mlua::Value::Boolean(sh2.natives.get(&name).is_some()),
            mlua::Value::Nil,
        ))
    })
}

fn natives_invoke_fn(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |lua, (name, args): (String, mlua::Value)| {
        count(&sh2);
        match catch_unwind(AssertUnwindSafe(|| -> mlua::Result<Raw> {
            let Some(host) = sh2.hosts.natives.clone() else {
                return fail(lua, "capability", "natives are not available");
            };
            let Some(decl) = sh2.natives.get(&name).cloned() else {
                return fail(
                    lua,
                    "capability",
                    &format!("native {name} (not in this build or above the client ceiling)"),
                );
            };
            let args = match crate::marshal::from_lua_default(&args) {
                Ok(a) => a,
                Err(e) => return fail(lua, "validation", &e.to_string()),
            };
            let ctx = match caller_context(&sh2, false) {
                Ok(c) => c,
                Err(e) => return fail_vn(lua, &e),
            };
            match host.invoke(&ctx, &decl, &args) {
                Ok(v) => Ok((ST_PLAIN, crate::marshal::to_lua(lua, &v)?, mlua::Value::Nil)),
                Err(e) => fail_vn(lua, &e),
            }
        })) {
            Ok(r) => r,
            Err(_) => Err(panicked(&sh2)),
        }
    })
}

// ------------------------------------------------------------------------------------------------------------------
// Modules, require, eval, print, microtasks
// ------------------------------------------------------------------------------------------------------------------

fn new_env(lua: &Lua, sh: &Shared) -> mlua::Result<Table> {
    let builtins = sh
        .builtins
        .borrow()
        .clone()
        .ok_or_else(|| mlua::Error::runtime("no builtins"))?;
    let env = lua.create_table()?;
    let mt = lua.create_table()?;
    mt.raw_set("__index", builtins)?;
    mt.raw_set("__metatable", false)?;
    env.set_metatable(Some(mt))?;
    Ok(env)
}

/// Compiles one bundle module (text only, after the ingestion checks) into a function with its own environment and
/// bundle-scoped `require`.
pub(crate) fn compile_module(
    lua: &Lua,
    sh: &Rc<Shared>,
    path: &ModulePath,
    src: &[u8],
) -> Result<Function, VnError> {
    crate::ingest::check_source(path.as_str(), src)?;
    let build = || -> mlua::Result<Function> {
        let env = new_env(lua, sh)?;
        env.raw_set("require", require_fn(lua, sh, Some(path.clone()))?)?;
        env.set_safeenv(true);
        lua.load(src)
            .set_name(format!("@{path}"))
            .set_mode(mlua::chunk::ChunkMode::Text)
            .set_environment(env)
            .into_function()
    };
    build().map_err(|e| {
        let (oom, msg) = crate::vm::describe(&e);
        if oom {
            VnError::new(
                ErrorKind::Budget,
                format!("{path}: out of memory while loading"),
            )
        } else {
            VnError::validation(format!("{path}: {msg}"))
        }
    })
}

/// Compiles a `script.eval` chunk: text only, its own environment, pure modules only (`@vn/shared`).
pub(crate) fn compile_eval(
    lua: &Lua,
    sh: &Rc<Shared>,
    name: &str,
    src: &[u8],
) -> mlua::Result<Function> {
    let env = new_env(lua, sh)?;
    env.raw_set("require", require_fn(lua, sh, None)?)?;
    env.set_safeenv(true);
    lua.load(src)
        .set_name(format!("=eval:{name}"))
        .set_mode(mlua::chunk::ChunkMode::Text)
        .set_environment(env)
        .into_function()
}

/// `require` for a module (`from` = its path) or for eval'd chunks (`None`: pure modules only).
fn require_fn(lua: &Lua, sh: &Rc<Shared>, from: Option<ModulePath>) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |lua, spec: String| {
        count(&sh2);
        match catch_unwind(AssertUnwindSafe(|| {
            require(lua, &sh2, from.as_ref(), &spec)
        })) {
            Ok(r) => r,
            Err(_) => Err(panicked(&sh2)),
        }
    })
}

fn refuse(msg: String) -> mlua::Result<mlua::Value> {
    Err(mlua::Error::runtime(msg))
}

/// A generated glue module of the resource's own bundle (`gen/<dep>.luau`, `plugin/<id>.luau`, written by
/// `vn build` from the dependency's WIT; `[INVENTED]` layout), run as `glue(host, prelude)` once.
fn generated_module(sh: &Rc<Shared>, cache_key: &str, path: &str) -> mlua::Result<mlua::Value> {
    if let Some(t) = sh.modules.borrow().generated.get(cache_key) {
        return Ok(mlua::Value::Table(t.clone()));
    }
    let Ok(p) = ModulePath::new(path) else {
        return refuse(format!("not-found: no generated module {path}"));
    };
    if !sh.modules.borrow().compiled.contains_key(&p) {
        return refuse(format!(
            "not-found: {cache_key} needs the generated glue {path} in the bundle (vn build)"
        ));
    }
    let build = match sh.load_module(&p)? {
        mlua::Value::Function(f) => f,
        _ => return refuse(format!("validation: {path} is not a generated glue chunk")),
    };
    let host = sh.host.borrow().clone();
    let prelude = sh.prelude.borrow().clone();
    let t: Table = build.call((host, prelude))?;
    sh.modules
        .borrow_mut()
        .generated
        .insert(cache_key.to_owned(), t.clone());
    Ok(mlua::Value::Table(t))
}

fn require(
    _lua: &Lua,
    sh: &Rc<Shared>,
    from: Option<&ModulePath>,
    spec: &str,
) -> mlua::Result<mlua::Value> {
    if spec == "@vn/shared" {
        return Ok(sh
            .modules
            .borrow()
            .shared
            .clone()
            .map_or(mlua::Value::Nil, mlua::Value::Table));
    }
    let Some(from) = from else {
        return refuse(format!(
            "capability: eval'd code may only require @vn/shared, not {spec:?}"
        ));
    };
    if spec == "@vn/natives" {
        return match sh.modules.borrow().natives.clone() {
            Some(t) => Ok(mlua::Value::Table(t)),
            None => refuse("capability: natives are not available here".into()),
        };
    }
    if let Some(side) = spec.strip_prefix("@vn/") {
        if side == sh.side.as_str() {
            return Ok(sh
                .modules
                .borrow()
                .side
                .clone()
                .map_or(mlua::Value::Nil, mlua::Value::Table));
        }
        return refuse(format!(
            "not-found: @vn/{side} is not available on the {} side",
            sh.side
        ));
    }
    if let Some(name) = spec.strip_prefix("@gen/") {
        let Ok(id) = ResourceId::new(name) else {
            return refuse(format!("validation: bad resource name {name:?}"));
        };
        // A resource's own schema module (`@gen/<self>`, ADR-0006 §5: every resource names its own events,
        // components and state records through it) or a declared dependency's; never anything else.
        if id != sh.key.resource && !sh.dependencies.contains(&id) {
            return refuse(format!("denied: {id} is not a declared dependency"));
        }
        return generated_module(sh, spec, &format!("gen/{name}.luau"));
    }
    if let Some(plugin) = spec.strip_prefix("@plugin/") {
        let granted = sh
            .caps
            .iter()
            .any(|c| matches!(c, Capability::Plugin { plugin: p, .. } if p == plugin));
        if !granted {
            return refuse(format!(
                "capability: capability not granted: plugin:{plugin}"
            ));
        }
        return generated_module(sh, spec, &format!("plugin/{plugin}.luau"));
    }
    if let Some(path) = module_id_path(spec) {
        return sh.load_module(&path);
    }
    match from.resolve(spec) {
        Ok(path) => sh.load_module(&path),
        Err(e) => refuse(format!("validation: {e}")),
    }
}

/// A vn-tsc module id (`lib.fmt`, `lualib_bundle`): dot-separated `[A-Za-z0-9_-]+` segments from the bundle root.
fn module_id_path(spec: &str) -> Option<ModulePath> {
    let ok = !spec.is_empty()
        && spec.len() <= 200
        && spec.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        });
    if !ok {
        return None;
    }
    ModulePath::new(&format!("{}.luau", spec.replace('.', "/"))).ok()
}

/// The global `__vn_microtask(job)` of the vn-tsc host contract: queues `job` to run at the end of the entry.
pub(crate) fn microtask_fn(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |_, job: Function| {
        count(&sh2);
        let (ctx, call_id) = match sh2.running().ok().and_then(|id| sh2.task_info(id)) {
            Some((ctx, call_id, _)) => (ctx, Some(call_id)),
            None => (EntryContext::default(), None),
        };
        let turn = sh2.running_turn();
        let mut q = sh2.microtasks.borrow_mut();
        if q.len() >= MAX_MICROTASKS {
            return Err(mlua::Error::runtime(format!(
                "budget: more than {MAX_MICROTASKS} pending microtasks"
            )));
        }
        q.push_back((job, ctx, call_id, turn));
        Ok(())
    })
}

/// The log-backed global `print`.
pub(crate) fn print_fn(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |_, args: Variadic<mlua::Value>| {
        count(&sh2);
        let mut line = String::new();
        for (i, a) in args.iter().enumerate() {
            if i > 0 {
                line.push(' ');
            }
            match a {
                mlua::Value::String(s) => line.push_str(&s.to_string_lossy()),
                mlua::Value::Nil => line.push_str("nil"),
                mlua::Value::Boolean(b) => line.push_str(if *b { "true" } else { "false" }),
                mlua::Value::Integer(n) => line.push_str(&n.to_string()),
                mlua::Value::Number(n) => line.push_str(&n.to_string()),
                other => line.push_str(other.type_name()),
            }
            if line.len() > LOG_LINE_MAX_BYTES {
                break;
            }
        }
        if let Ok(svc) = sh2.svc() {
            svc.log(sh2.resource(), LogLevel::Info, &line);
        }
        Ok(())
    })
}
