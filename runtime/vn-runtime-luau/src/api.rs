// SPDX-License-Identifier: MIT OR Apache-2.0
//! The raw host table, `require`, `script.eval` and the context tables (ADR-0004 §d, §h; contracts §5.3).
//!
//! TODO(M2-idl): this is a hand-written minimal binding layer. When vn-idl's Luau generator lands, the generated
//! glue (ADR-0006 §5 "host table contract") replaces `glue.luau`, and the raw functions here are renamed to the
//! generated `"<iface>#<fn>"` keys; validation then also comes from the IR (`vn_idl::validate`).
//!
//! Every raw function:
//! - runs under `catch_unwind`: a panic in host code taints the VM (contracts A6) and raises `HostFaultError`;
//! - validates its arguments and the capability *before* any host sees the request;
//! - returns `(true, value)` or `(false, class, message)` (the glue raises a `VnError` table from the latter);
//! - counts one host call in the resource monitor.

use core::time::Duration;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;

use mlua::{FromLuaMulti, Function, Lua, MultiValue, Table, Variadic};
use vn_runtime_core::bundle::ModulePath;
use vn_runtime_core::capability::Capability;
use vn_runtime_core::error::{ErrorKind, VnError};
use vn_runtime_core::events::{HookName, NetTarget};
use vn_runtime_core::executor::{EntryContext, LogLevel};
use vn_runtime_core::exports::{CallerAcl, ExportDecl};
use vn_runtime_core::host::{
    AcquireOpts, CallerContext, Completer, HttpRequest, KvKey, KvOp, KvSetOpts, LeaseHolder,
    LeaseOp, LinkKind, LinkOp, PluginCall, Receipt, ServiceCall,
};
use vn_runtime_core::idem::{CallId, IdemKey, durable_key};
use vn_runtime_core::limits::{
    HTTP_MAX_HEADERS, KV_KEY_MAX_BYTES, LINK_MAX_MEMBERS, LOG_LINE_MAX_BYTES, SERVICE_DEADLINE,
    TICK_TIMER_MAX_HZ,
};
use vn_runtime_core::manifest::ConfigValue;
use vn_runtime_core::scheduler::{TimerId, WaitFor};
use vn_runtime_core::side::Side;
use vn_runtime_core::value::Value;
use vn_types::{
    EntityId, FenceEpoch, FencedLease, ID53_MAX, LeaseKey, PlayerId, ResourceId, SpaceId,
    SpaceKind, SpaceRef,
};

use crate::marshal;
use crate::vm::{Shared, task_id};

/// The binding chunk (hand-written, TODO(M2-idl)).
const GLUE: &str = include_str!("glue.luau");

/// Longest `vn.sleep` (`[INVENTED]`).
const MAX_SLEEP: Duration = Duration::from_secs(24 * 3600);
/// Parts of `vn.durableKey` (vn:runtime/ids `max-len=16`).
const MAX_KEY_PARTS: usize = 16;
/// Bytes per `vn.durableKey` part (`[INVENTED]`).
const MAX_KEY_PART_BYTES: usize = 256;
/// Event and timer names (`[INVENTED]`, same rule as entity-timer names).
const MAX_NAME_BYTES: usize = 64;

// ------------------------------------------------------------------------------------------------------------------
// Return conventions
// ------------------------------------------------------------------------------------------------------------------

pub(crate) enum HErr {
    Vn(VnError),
    Lua(mlua::Error),
}
impl From<VnError> for HErr {
    fn from(e: VnError) -> Self {
        HErr::Vn(e)
    }
}
impl From<mlua::Error> for HErr {
    fn from(e: mlua::Error) -> Self {
        HErr::Lua(e)
    }
}
type HResult<T> = Result<T, HErr>;
type Ret = (bool, mlua::Value, Option<String>);

fn finish(lua: &Lua, r: HResult<mlua::Value>) -> mlua::Result<Ret> {
    match r {
        Ok(v) => Ok((true, v, None)),
        Err(HErr::Vn(e)) => Ok((
            false,
            mlua::Value::String(lua.create_string(e.kind().class_name())?),
            Some(e.message().to_owned()),
        )),
        Err(HErr::Lua(e)) => Err(e),
    }
}

fn panicked(sh: &Shared) -> mlua::Error {
    sh.tainted.set(true);
    mlua::Error::runtime("HostFaultError: a host function panicked; the VM is tainted")
}

/// Registers a fallible raw function.
fn reg<A, F>(lua: &Lua, t: &Table, sh: &Rc<Shared>, name: &str, f: F) -> mlua::Result<()>
where
    A: FromLuaMulti + 'static,
    F: Fn(&Lua, &Rc<Shared>, A) -> HResult<mlua::Value> + 'static,
{
    let sh2 = sh.clone();
    let func = lua.create_function(move |lua, args: A| {
        count(&sh2);
        match catch_unwind(AssertUnwindSafe(|| f(lua, &sh2, args))) {
            Ok(r) => finish(lua, r),
            Err(_) => Err(panicked(&sh2)),
        }
    })?;
    t.raw_set(name, func)
}

/// Registers an infallible raw function returning a plain value.
fn reg_plain<A, F>(lua: &Lua, t: &Table, sh: &Rc<Shared>, name: &str, f: F) -> mlua::Result<()>
where
    A: FromLuaMulti + 'static,
    F: Fn(&Lua, &Rc<Shared>, A) -> mlua::Result<mlua::Value> + 'static,
{
    let sh2 = sh.clone();
    let func = lua.create_function(move |lua, args: A| {
        count(&sh2);
        match catch_unwind(AssertUnwindSafe(|| f(lua, &sh2, args))) {
            Ok(r) => r,
            Err(_) => Err(panicked(&sh2)),
        }
    })?;
    t.raw_set(name, func)
}

fn count(sh: &Shared) {
    if let Ok(svc) = sh.svc() {
        svc.count_host_call(sh.resource());
    }
}

fn lstr(lua: &Lua, s: &str) -> mlua::Result<mlua::Value> {
    Ok(mlua::Value::String(lua.create_string(s)?))
}

#[allow(clippy::cast_precision_loss)]
fn num(n: u64) -> mlua::Value {
    mlua::Value::Number(n as f64)
}

// ------------------------------------------------------------------------------------------------------------------
// Argument parsing
// ------------------------------------------------------------------------------------------------------------------

/// A safe-int id from a script number.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn id53(v: f64, what: &str) -> Result<u64, VnError> {
    if v.is_finite() && v.fract() == 0.0 && v >= 1.0 && v <= ID53_MAX as f64 {
        Ok(v as u64)
    } else {
        Err(VnError::validation(format!(
            "{what} must be an integer id in 1..2^53"
        )))
    }
}

/// A KV version (0 = absent) from a script number.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn version(v: f64) -> Result<u64, VnError> {
    if v.is_finite() && v.fract() == 0.0 && v >= 0.0 && v <= ID53_MAX as f64 {
        Ok(v as u64)
    } else {
        Err(VnError::validation("versions are integers in 0..2^53"))
    }
}

fn entity(v: f64) -> Result<EntityId, VnError> {
    EntityId::new(id53(v, "entity")?).map_err(|e| VnError::validation(e.to_string()))
}

fn entity_of(v: &mlua::Value) -> Result<EntityId, VnError> {
    match v {
        #[allow(clippy::cast_precision_loss)]
        mlua::Value::Integer(i) => entity(*i as f64),
        mlua::Value::Number(n) => entity(*n),
        _ => Err(VnError::validation("expected an entity id")),
    }
}

fn duration_ms(ms: f64, max: Duration) -> Result<Duration, VnError> {
    if !ms.is_finite() || ms < 0.0 {
        return Err(VnError::validation(
            "durations are finite, non-negative milliseconds",
        ));
    }
    let d = Duration::try_from_secs_f64(ms / 1000.0)
        .map_err(|_| VnError::validation("duration out of range"))?;
    if d > max {
        return Err(VnError::validation(format!(
            "duration above {} s",
            max.as_secs()
        )));
    }
    Ok(d)
}

fn seconds(v: &mlua::Value, what: &str) -> Result<Duration, VnError> {
    let n = match v {
        #[allow(clippy::cast_precision_loss)]
        mlua::Value::Integer(i) => *i as f64,
        mlua::Value::Number(n) => *n,
        _ => {
            return Err(VnError::validation(format!(
                "{what} must be a number of seconds"
            )));
        }
    };
    if !n.is_finite() || n <= 0.0 {
        return Err(VnError::validation(format!("{what} must be positive")));
    }
    Duration::try_from_secs_f64(n).map_err(|_| VnError::validation(format!("{what} out of range")))
}

fn name_ok(name: &str, what: &str) -> Result<(), VnError> {
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
    {
        return Err(VnError::validation(format!(
            "{what} names are [A-Za-z0-9_.-]{{1,64}}"
        )));
    }
    Ok(())
}

fn resource_id(s: &str) -> Result<ResourceId, VnError> {
    ResourceId::new(s).map_err(|e| VnError::validation(e.to_string()))
}

fn field(t: &Table, k: &str) -> mlua::Result<mlua::Value> {
    t.raw_get(k)
}

fn opt_str(t: &Table, k: &str) -> HResult<Option<String>> {
    match field(t, k)? {
        mlua::Value::Nil => Ok(None),
        mlua::Value::String(s) => Ok(Some(
            s.to_str()
                .map_err(|_| VnError::validation(format!("{k} must be UTF-8")))?
                .to_owned(),
        )),
        _ => Err(VnError::validation(format!("{k} must be a string")).into()),
    }
}

fn opt_bytes(t: &Table, k: &str) -> HResult<Option<Vec<u8>>> {
    match field(t, k)? {
        mlua::Value::Nil => Ok(None),
        mlua::Value::String(s) => Ok(Some(s.as_bytes().to_vec())),
        mlua::Value::Buffer(b) => Ok(Some(b.to_vec())),
        _ => Err(VnError::validation(format!("{k} must be a string or buffer")).into()),
    }
}

fn opt_bool(t: &Table, k: &str) -> HResult<bool> {
    match field(t, k)? {
        mlua::Value::Nil => Ok(false),
        mlua::Value::Boolean(b) => Ok(b),
        _ => Err(VnError::validation(format!("{k} must be a boolean")).into()),
    }
}

fn opt_num(t: &Table, k: &str) -> HResult<Option<f64>> {
    match field(t, k)? {
        mlua::Value::Nil => Ok(None),
        #[allow(clippy::cast_precision_loss)]
        mlua::Value::Integer(i) => Ok(Some(i as f64)),
        mlua::Value::Number(n) => Ok(Some(n)),
        _ => Err(VnError::validation(format!("{k} must be a number")).into()),
    }
}

/// Parses a script lease value `{ key, epoch }` into this resource's fence.
fn lease_of(sh: &Shared, v: &mlua::Value) -> Result<FencedLease, VnError> {
    let bad = || VnError::validation("expected a lease { key, epoch }");
    let mlua::Value::Table(t) = v else {
        return Err(bad());
    };
    let key = match t.raw_get::<mlua::Value>("key").map_err(|_| bad())? {
        mlua::Value::String(s) => s.to_str().map_err(|_| bad())?.to_owned(),
        _ => return Err(bad()),
    };
    let epoch = match t.raw_get::<mlua::Value>("epoch").map_err(|_| bad())? {
        #[allow(clippy::cast_precision_loss)]
        mlua::Value::Integer(i) => i as f64,
        mlua::Value::Number(n) => n,
        _ => return Err(bad()),
    };
    #[allow(clippy::cast_precision_loss)]
    let ok = epoch.is_finite() && epoch.fract() == 0.0 && epoch >= 0.0 && epoch <= ID53_MAX as f64;
    if !ok {
        return Err(bad());
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let epoch = FenceEpoch::new(epoch as u64);
    Ok(FencedLease {
        resource: sh.resource().clone(),
        key: LeaseKey::new(&key).map_err(|_| bad())?,
        epoch,
    })
}

/// Options shared by effect calls (P3 `idem`, P4 `fence`, P6 `receipt`).
#[derive(Default)]
struct CallOpts {
    idem: Option<IdemKey>,
    fence: Option<FencedLease>,
    receipt: Option<Receipt>,
}

fn call_opts(sh: &Shared, t: Option<&Table>) -> HResult<CallOpts> {
    let Some(t) = t else {
        return Ok(CallOpts::default());
    };
    let idem = match opt_str(t, "idem")? {
        Some(s) => Some(
            IdemKey::new(&s).ok_or_else(|| VnError::validation("idem keys are 1..=64 bytes"))?,
        ),
        None => None,
    };
    let fence = match field(t, "fence")? {
        mlua::Value::Nil => None,
        v => Some(lease_of(sh, &v)?),
    };
    let receipt = match opt_bytes(t, "receipt")? {
        Some(b) => Some(Receipt::new(b).ok_or_else(|| VnError::validation("receipt too long"))?),
        None => None,
    };
    Ok(CallOpts {
        idem,
        fence,
        receipt,
    })
}

fn space_of(v: &mlua::Value) -> Result<SpaceRef, VnError> {
    let bad = || VnError::validation("expected a space { id, kind }");
    let mlua::Value::Table(t) = v else {
        return Err(bad());
    };
    let id = match t.raw_get::<mlua::Value>("id").map_err(|_| bad())? {
        #[allow(clippy::cast_precision_loss)]
        mlua::Value::Integer(i) => i as f64,
        mlua::Value::Number(n) => n,
        _ => return Err(bad()),
    };
    let kind = match t.raw_get::<mlua::Value>("kind").map_err(|_| bad())? {
        mlua::Value::String(s) => match s.as_bytes().as_ref() {
            b"base" => SpaceKind::Base,
            b"layer" => SpaceKind::Layer,
            b"interior" => SpaceKind::Interior,
            b"instance" => SpaceKind::Instance,
            _ => return Err(bad()),
        },
        _ => return Err(bad()),
    };
    let id = SpaceId::new(id53(id, "space id")?).map_err(|_| bad())?;
    SpaceRef::new(id, kind).map_err(|_| bad())
}

fn marshal_arg(v: &mlua::Value) -> Result<Value, VnError> {
    marshal::from_lua_default(v).map_err(|e| VnError::validation(e.to_string()))
}

// ------------------------------------------------------------------------------------------------------------------
// Context tables
// ------------------------------------------------------------------------------------------------------------------

/// The read-only `ctx` table handlers receive (P6 asserted context; the attested part only where the host verified
/// it).
pub(crate) fn ctx_table(
    lua: &Lua,
    sh: &Shared,
    ctx: &EntryContext,
    call_id: Option<CallId>,
) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    t.raw_set("resource", sh.resource().as_str())?;
    t.raw_set("side", sh.side.as_str())?;
    if let Some(id) = call_id {
        t.raw_set("callId", id.to_string())?;
    }
    if let Some(p) = ctx.player {
        t.raw_set("player", num(p.get()))?;
    }
    if let Some(s) = ctx.session {
        t.raw_set("session", num(s.get()))?;
    }
    if let Some(e) = ctx.entity {
        t.raw_set("entity", num(e.get()))?;
    }
    if let Some(s) = ctx.space {
        let st = lua.create_table()?;
        st.raw_set("id", num(s.id().get()))?;
        st.raw_set("kind", s.kind().as_str())?;
        st.set_readonly(true);
        t.raw_set("space", st)?;
    }
    if let Some(r) = &ctx.receipt {
        t.raw_set("receipt", lua.create_buffer(r.as_bytes())?)?;
    }
    if let Some(a) = &ctx.attested {
        let at = lua.create_table()?;
        at.raw_set("player", num(a.player.get()))?;
        at.raw_set("eventType", a.event_type.as_str())?;
        at.raw_set("event", lua.create_buffer(&a.event)?)?;
        at.set_readonly(true);
        t.raw_set("attested", at)?;
    }
    t.set_readonly(true);
    Ok(t)
}

/// The P6 caller context of an effect from task `id`: a fresh CallId per call (its default idempotency key), the
/// task's player, entity and Space.
fn caller(sh: &Shared, id: u64, opts: CallOpts) -> Result<CallerContext, VnError> {
    let svc = sh.svc()?;
    let (ctx, _, trace) = sh
        .task_info(id)
        .ok_or_else(|| VnError::new(ErrorKind::Script, "no task is running"))?;
    let mut c = CallerContext::new(
        sh.resource().clone(),
        sh.side,
        sh.node,
        svc.next_call_id(),
        trace,
    )
    .with_player(ctx.player, ctx.session)
    .with_entity(ctx.entity, ctx.space)
    .with_fence(opts.fence)
    .with_receipt(opts.receipt);
    if let Some(k) = opts.idem {
        c = c.with_idem(k);
    }
    Ok(c)
}

/// Starts an awaited host call: registers the wait (SR5 deadline) for the running task, then hands the request to
/// the host. The glue yields next; the completion resumes the task.
fn start_call(
    lua: &Lua,
    sh: &Shared,
    opts: CallOpts,
    go: impl FnOnce(&CallerContext, Completer),
) -> HResult<mlua::Value> {
    let id = sh.awaitable(lua)?;
    let svc = sh.svc()?;
    let ctx = caller(sh, id, opts)?;
    let pending = svc.pending_ids().next();
    let deadline = svc.now().saturating_add(SERVICE_DEADLINE);
    svc.wait(
        &sh.key,
        task_id(id),
        WaitFor::Completion { pending, deadline },
    );
    sh.mark_waiting(id);
    go(&ctx, Completer::new(pending, svc.completion_sink()));
    Ok(mlua::Value::Nil)
}

// ------------------------------------------------------------------------------------------------------------------
// Modules, require and eval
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

fn require(
    _lua: &Lua,
    sh: &Rc<Shared>,
    from: Option<&ModulePath>,
    spec: &str,
) -> mlua::Result<mlua::Value> {
    let refuse = |msg: String| Err(mlua::Error::runtime(msg));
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
            "CapabilityError: eval'd code may only require @vn/shared, not {spec:?}"
        ));
    };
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
            "NotFoundError: @vn/{side} is not available on the {} side",
            sh.side
        ));
    }
    if let Some(name) = spec.strip_prefix("@gen/") {
        let Ok(id) = ResourceId::new(name) else {
            return refuse(format!("ValidationError: bad resource name {name:?}"));
        };
        if !sh.dependencies.contains(&id) {
            return refuse(format!("DeniedError: {id} is not a declared dependency"));
        }
        if let Some(t) = sh.modules.borrow().generated.get(&id) {
            return Ok(mlua::Value::Table(t.clone()));
        }
        let f: Function = internal(sh)?.raw_get("gen")?;
        let t: Table = f.call(id.as_str())?;
        sh.modules.borrow_mut().generated.insert(id, t.clone());
        return Ok(mlua::Value::Table(t));
    }
    if let Some(plugin) = spec.strip_prefix("@plugin/") {
        let granted = sh.hosts.plugins.is_some()
            && sh
                .caps
                .iter()
                .any(|c| matches!(c, Capability::Plugin { plugin: p, .. } if p == plugin));
        if !granted {
            return refuse(format!(
                "CapabilityError: capability not granted: plugin:{plugin}"
            ));
        }
        if let Some(t) = sh.modules.borrow().plugin.get(plugin) {
            return Ok(mlua::Value::Table(t.clone()));
        }
        let f: Function = internal(sh)?.raw_get("plugin")?;
        let t: Table = f.call(plugin)?;
        sh.modules
            .borrow_mut()
            .plugin
            .insert(plugin.to_owned(), t.clone());
        return Ok(mlua::Value::Table(t));
    }
    if let Some(path) = module_id_path(spec) {
        return sh.load_module(&path);
    }
    match from.resolve(spec) {
        Ok(path) => sh.load_module(&path),
        Err(e) => refuse(format!("ValidationError: {e}")),
    }
}

fn internal(sh: &Shared) -> mlua::Result<Table> {
    sh.internal
        .borrow()
        .clone()
        .ok_or_else(|| mlua::Error::runtime("the binding is not initialised"))
}

/// Pending `__vn_microtask` jobs per entry (`[INVENTED]`).
const MAX_MICROTASKS: usize = 10_000;

/// The global `__vn_microtask(job)` of the vn-tsc host contract: queues `job` to run at the end of the entry.
pub(crate) fn microtask_fn(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<Function> {
    let sh2 = sh.clone();
    lua.create_function(move |_, job: Function| {
        count(&sh2);
        let (ctx, call_id) = match sh2.running().ok().and_then(|id| sh2.task_info(id)) {
            Some((ctx, call_id, _)) => (ctx, Some(call_id)),
            None => (EntryContext::default(), None),
        };
        let mut q = sh2.microtasks.borrow_mut();
        if q.len() >= MAX_MICROTASKS {
            return Err(mlua::Error::runtime(format!(
                "BudgetError: more than {MAX_MICROTASKS} pending microtasks"
            )));
        }
        q.push_back((job, ctx, call_id));
        Ok(())
    })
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

// ------------------------------------------------------------------------------------------------------------------
// Installation
// ------------------------------------------------------------------------------------------------------------------

/// Builds the host table, runs the binding chunk and keeps its module, internal and shared tables.
pub(crate) fn install(lua: &Lua, sh: &Rc<Shared>) -> mlua::Result<()> {
    let host = lua.create_table()?;
    runtime_fns(lua, &host, sh)?;
    scheduling_fns(lua, &host, sh)?;
    event_fns(lua, &host, sh)?;
    primitive_fns(lua, &host, sh)?;
    host.set_readonly(true);

    let features = lua.create_table()?;
    let side = sh.side;
    let h = &sh.hosts;
    let server = side.is_server();
    features.raw_set("entityTimers", side == Side::Sim)?;
    features.raw_set("netOn", server)?;
    features.raw_set("netEmit", server && h.net.is_some())?;
    features.raw_set("kv", server && h.kv.is_some())?;
    features.raw_set("leases", server && h.leases.is_some())?;
    features.raw_set(
        "links",
        server && h.links.is_some() && sh.caps.has(&Capability::LinksSet),
    )?;
    features.raw_set(
        "locks",
        server && h.links.is_some() && sh.caps.has(&Capability::LocksSet),
    )?;
    features.raw_set("http", server && h.http.is_some())?;
    features.raw_set("services", server && h.services.is_some())?;
    features.raw_set("cluster", server && h.cluster.is_some())?;
    features.raw_set("eval", sh.eval.is_some() && side != Side::Client)?;
    features.raw_set("natives", side == Side::Client && h.natives.is_some())?;
    features.set_readonly(true);

    let glue = lua
        .load(GLUE)
        .set_name("@vn/glue")
        .set_mode(mlua::chunk::ChunkMode::Text)
        .into_function()?;
    let (module, internal, shared): (Table, Table, Table) =
        glue.call((host, features, side.as_str()))?;
    let mut mods = sh.modules.borrow_mut();
    mods.side = Some(module);
    mods.shared = Some(shared);
    drop(mods);
    *sh.internal.borrow_mut() = Some(internal);
    Ok(())
}

fn runtime_fns(lua: &Lua, host: &Table, sh: &Rc<Shared>) -> mlua::Result<()> {
    reg(lua, host, sh, "take", |lua, sh, ()| {
        let v = sh.take_delivered()?;
        Ok(marshal::to_lua(lua, &v)?)
    })?;
    reg(lua, host, sh, "hook", |_, sh, name: String| {
        let hook = HookName::parse(&name)
            .ok_or_else(|| VnError::validation(format!("unknown hook {name:?}")))?;
        if !hook.fires_on(sh.side) {
            return Err(VnError::validation(format!(
                "{name} does not fire on the {} side",
                sh.side
            ))
            .into());
        }
        Ok(mlua::Value::Nil)
    })?;
    reg_plain(
        lua,
        host,
        sh,
        "log",
        |_, sh, (level, msg): (String, mlua::LuaString)| {
            let level = match level.as_str() {
                "warn" => LogLevel::Warn,
                "error" => LogLevel::Error,
                _ => LogLevel::Info,
            };
            if let Ok(svc) = sh.svc() {
                svc.log(sh.resource(), level, &msg.to_string_lossy());
            }
            Ok(mlua::Value::Nil)
        },
    )?;
    reg_plain(lua, host, sh, "now", |_, sh, ()| {
        let ms = sh
            .svc()
            .map(|s| s.now().as_secs_f64() * 1000.0)
            .unwrap_or(0.0);
        Ok(mlua::Value::Number(ms))
    })?;
    reg_plain(lua, host, sh, "wall", |_, sh, ()| {
        Ok(num(sh.svc().map(|s| s.wall_ms()).unwrap_or(0)))
    })?;
    reg_plain(lua, host, sh, "tick", |_, sh, ()| {
        Ok(num(sh.svc().map(|s| s.tick()).unwrap_or(0)))
    })?;
    reg_plain(lua, host, sh, "callId", |lua, sh, ()| {
        match sh.running().ok().and_then(|id| sh.task_info(id)) {
            Some((_, call_id, _)) => lstr(lua, &call_id.to_string()),
            None => Ok(mlua::Value::Nil),
        }
    })?;
    reg(
        lua,
        host,
        sh,
        "durableKey",
        |lua, sh, parts: Variadic<mlua::Value>| {
            if parts.is_empty() || parts.len() > MAX_KEY_PARTS {
                return Err(VnError::validation(format!(
                    "durableKey takes 1..={MAX_KEY_PARTS} parts"
                ))
                .into());
            }
            let mut owned: Vec<Vec<u8>> = Vec::with_capacity(parts.len());
            for p in parts.iter() {
                let bytes = match p {
                    mlua::Value::String(s) => s.as_bytes().to_vec(),
                    mlua::Value::Integer(i) => i.to_string().into_bytes(),
                    mlua::Value::Number(n)
                        if n.is_finite()
                            && n.fract() == 0.0
                            && n.abs() < 9.007_199_254_740_992e15 =>
                    {
                        #[allow(clippy::cast_possible_truncation)]
                        let i = *n as i64;
                        i.to_string().into_bytes()
                    }
                    mlua::Value::Number(n) if n.is_finite() => n.to_string().into_bytes(),
                    mlua::Value::Boolean(b) => b.to_string().into_bytes(),
                    _ => {
                        return Err(VnError::validation(
                            "durableKey parts are strings, finite numbers or booleans",
                        )
                        .into());
                    }
                };
                if bytes.len() > MAX_KEY_PART_BYTES {
                    return Err(VnError::validation(format!(
                        "durableKey parts are ≤{MAX_KEY_PART_BYTES} bytes"
                    ))
                    .into());
                }
                owned.push(bytes);
            }
            let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
            let key = durable_key(sh.resource().as_str(), &refs);
            Ok(lstr(lua, key.as_str())?)
        },
    )?;
    reg_plain(lua, host, sh, "configGet", |lua, sh, key: String| {
        Ok(match sh.config.get(&key) {
            None => mlua::Value::Nil,
            Some(ConfigValue::Bool(b)) => mlua::Value::Boolean(*b),
            #[allow(clippy::cast_precision_loss)]
            Some(ConfigValue::Int(i)) => mlua::Value::Number(*i as f64),
            Some(ConfigValue::Number(n)) => mlua::Value::Number(*n),
            Some(ConfigValue::String(s)) => lstr(lua, s)?,
        })
    })?;
    reg_plain(lua, host, sh, "reloadState", |lua, sh, ()| {
        let saved = sh.saved.borrow().clone();
        match saved {
            Some(v) => marshal::to_lua(lua, &v),
            None => Ok(mlua::Value::Nil),
        }
    })?;
    reg(
        lua,
        host,
        sh,
        "eval",
        |lua, sh, (source, name): (mlua::LuaString, Option<String>)| {
            let Some(policy) = &sh.eval else {
                return Err(VnError::capability("script.eval").into());
            };
            let name = name.unwrap_or_else(|| "eval".into());
            name_ok(&name, "eval chunk")?;
            let src = source.as_bytes().to_vec();
            crate::ingest::check_source(&name, &src)?;
            if let Ok(svc) = sh.svc() {
                svc.log(
                    sh.resource(),
                    LogLevel::Info,
                    &format!(
                        "script.eval {name}: {} bytes, {} grants",
                        src.len(),
                        policy.grants.len()
                    ),
                );
            }
            // TODO(M2): eval'd chunks get pure modules only; operator-approved `script.eval.grants` are not bound yet.
            let env = new_env(lua, sh)?;
            env.raw_set("require", require_fn(lua, sh, None)?)?;
            env.set_safeenv(true);
            let f = lua
                .load(src.as_slice())
                .set_name(format!("=eval:{name}"))
                .set_mode(mlua::chunk::ChunkMode::Text)
                .set_environment(env)
                .into_function();
            match f {
                Ok(f) => Ok(mlua::Value::Function(f)),
                Err(mlua::Error::SyntaxError { message, .. }) => {
                    Err(VnError::validation(message).into())
                }
                Err(e) => Err(e.into()),
            }
        },
    )?;
    Ok(())
}

fn scheduling_fns(lua: &Lua, host: &Table, sh: &Rc<Shared>) -> mlua::Result<()> {
    reg(lua, host, sh, "sleep", |lua, sh, ms: f64| {
        let id = sh.awaitable(lua)?;
        let wait = if ms <= 0.0 {
            WaitFor::NextTick
        } else {
            WaitFor::Sleep(duration_ms(ms, MAX_SLEEP)?)
        };
        let svc = sh.svc()?;
        svc.wait(&sh.key, task_id(id), wait);
        sh.mark_waiting(id);
        Ok(mlua::Value::Nil)
    })?;
    reg(
        lua,
        host,
        sh,
        "spawn",
        |lua, sh, (f, args): (Function, Variadic<mlua::Value>)| {
            let (ctx, call_id) = match sh.running().ok().and_then(|id| sh.task_info(id)) {
                Some((ctx, call_id, _)) => (ctx, Some(call_id)),
                None => (EntryContext::default(), None),
            };
            let args: MultiValue = args.into_iter().collect();
            sh.spawn(lua, f, args, ctx, call_id, false)?;
            Ok(mlua::Value::Nil)
        },
    )?;
    reg(lua, host, sh, "timerArm", |_, sh, ms: f64| {
        let after = duration_ms(ms, MAX_SLEEP)?;
        let id = sh.next_id();
        sh.svc()?.arm_timer(&sh.key, TimerId(id), after, None);
        Ok(num(id))
    })?;
    reg(lua, host, sh, "timerTick", |_, sh, hz: f64| {
        let max = f64::from(TICK_TIMER_MAX_HZ);
        if !hz.is_finite() || hz <= 0.0 || hz > max {
            return Err(VnError::validation(format!(
                "timers.tick runs at (0, {TICK_TIMER_MAX_HZ}] Hz"
            ))
            .into());
        }
        let period =
            Duration::try_from_secs_f64(1.0 / hz).map_err(|_| VnError::validation("bad rate"))?;
        let id = sh.next_id();
        sh.svc()?
            .arm_timer(&sh.key, TimerId(id), period, Some(period));
        Ok(num(id))
    })?;
    reg_plain(lua, host, sh, "timerCancel", |_, sh, id: f64| {
        if let (Ok(svc), Ok(id)) = (sh.svc(), id53(id, "timer")) {
            svc.cancel_timer(&sh.key, TimerId(id));
        }
        Ok(mlua::Value::Nil)
    })?;
    reg(
        lua,
        host,
        sh,
        "entityTimer",
        |_, sh, (e, ms, name, payload): (f64, f64, String, Option<mlua::LuaString>)| {
            let period = duration_ms(ms, MAX_SLEEP)?;
            let payload = payload.map(|p| p.as_bytes().to_vec()).unwrap_or_default();
            sh.svc()?
                .entity_timer(sh.resource(), entity(e)?, &name, period, payload)?;
            Ok(mlua::Value::Nil)
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "entityTimerStop",
        |_, sh, (e, name): (f64, String)| {
            Ok(mlua::Value::Boolean(sh.svc()?.cancel_entity_timer(
                sh.resource(),
                entity(e)?,
                &name,
            )))
        },
    )?;
    reg(lua, host, sh, "timerName", |_, _, name: String| {
        name_ok(&name, "timer")?;
        Ok(mlua::Value::Nil)
    })?;
    Ok(())
}

fn event_fns(lua: &Lua, host: &Table, sh: &Rc<Shared>) -> mlua::Result<()> {
    reg(
        lua,
        host,
        sh,
        "listen",
        |lua, sh, (name, owner): (String, Option<String>)| {
            name_ok(&name, "event")?;
            let owner = match owner {
                Some(o) => resource_id(&o)?,
                None => sh.resource().clone(),
            };
            sh.svc()?.listen_local(&sh.key, &owner, &name)?;
            Ok(lstr(lua, &format!("{owner}:{name}"))?)
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "emit",
        |lua, sh, (name, payload, owner): (String, mlua::Value, Option<String>)| {
            name_ok(&name, "event")?;
            let owner = match owner {
                Some(o) => resource_id(&o)?,
                None => sh.resource().clone(),
            };
            let value = marshal_arg(&payload)?;
            let remaining = sh.budget.remaining();
            let self_listens =
                sh.svc()?
                    .emit_local(&sh.key, &owner, &name, value.clone(), remaining)?;
            if self_listens {
                let ctx = sh
                    .running()
                    .ok()
                    .and_then(|id| sh.task_info(id))
                    .map(|(c, _, _)| c)
                    .unwrap_or_default();
                let mut args = MultiValue::new();
                args.push_back(marshal::to_lua(lua, &value)?);
                args.push_back(lstr(lua, owner.as_str())?);
                sh.run_handlers(lua, "event", &format!("{owner}:{name}"), &args, &ctx, false)?;
            }
            Ok(mlua::Value::Nil)
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "exportDeclare",
        |_, sh, (name, callers): (String, Option<Table>)| {
            let mut set = std::collections::BTreeSet::new();
            if let Some(t) = callers {
                for v in t.sequence_values::<String>().take(16) {
                    let s = v?;
                    set.insert(CallerAcl::parse(&s).ok_or_else(|| {
                        VnError::validation(format!("unknown callers entry {s:?}"))
                    })?);
                }
            }
            sh.svc()?.declare_export(
                &sh.key,
                ExportDecl {
                    interface: "exports".into(),
                    name,
                    callers: set,
                },
            )?;
            Ok(mlua::Value::Nil)
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "exportCall",
        |lua, sh, (owner, name, args): (String, String, mlua::Value)| {
            let owner = resource_id(&owner)?;
            let args = marshal_arg(&args)?;
            let remaining = sh.budget.remaining();
            let v = sh
                .svc()?
                .call_export(&sh.key, &owner, &name, args, remaining)?;
            Ok(marshal::to_lua(lua, &v)?)
        },
    )?;
    reg(lua, host, sh, "netListen", |_, _, name: String| {
        name_ok(&name, "event")?;
        Ok(mlua::Value::Nil)
    })?;
    reg(
        lua,
        host,
        sh,
        "netEmit",
        |_, sh, (kind, a, b, name, payload): (String, mlua::Value, mlua::Value, String, mlua::Value)| {
            name_ok(&name, "event")?;
            let target = match kind.as_str() {
                "player" => {
                    let n = match a {
                        #[allow(clippy::cast_precision_loss)]
                        mlua::Value::Integer(i) => i as f64,
                        mlua::Value::Number(n) => n,
                        _ => return Err(VnError::validation("expected a player id").into()),
                    };
                    NetTarget::Player(
                        PlayerId::new(id53(n, "player")?).map_err(|e| VnError::validation(e.to_string()))?,
                    )
                }
                "area" => {
                    let set = match b {
                        mlua::Value::String(s) => s.to_str().map_err(|_| VnError::validation("bad area set"))?.to_owned(),
                        _ => return Err(VnError::validation("expected an area set name").into()),
                    };
                    NetTarget::Area {
                        space: space_of(&a)?,
                        set,
                    }
                }
                "space" => NetTarget::Space(space_of(&a)?),
                "near" => {
                    let radius = match b {
                        #[allow(clippy::cast_precision_loss)]
                        mlua::Value::Integer(i) => i as f64,
                        mlua::Value::Number(n) => n,
                        _ => return Err(VnError::validation("expected a radius").into()),
                    };
                    NetTarget::Near {
                        entity: entity_of(&a)?,
                        radius,
                    }
                }
                _ => return Err(VnError::validation("unknown target").into()),
            };
            let value = marshal_arg(&payload)?;
            let id = sh.running()?;
            let ctx = caller(sh, id, CallOpts::default())?;
            sh.svc()?.emit_net(&ctx, target, &name, value)?;
            Ok(mlua::Value::Nil)
        },
    )?;
    Ok(())
}

fn need<'a, T: ?Sized>(h: &'a Option<Rc<T>>, what: &str) -> Result<&'a Rc<T>, VnError> {
    h.as_ref().ok_or_else(|| VnError::capability(what))
}

fn kv_owner(sh: &Shared, t: Option<&Table>) -> HResult<ResourceId> {
    match t.map(|t| opt_str(t, "owner")).transpose()?.flatten() {
        Some(o) => Ok(resource_id(&o)?),
        None => Ok(sh.resource().clone()),
    }
}

fn primitive_fns(lua: &Lua, host: &Table, sh: &Rc<Shared>) -> mlua::Result<()> {
    // P9 KV.
    reg(
        lua,
        host,
        sh,
        "kvGet",
        |lua, sh, (key, owner): (String, Option<String>)| {
            let kv = need(&sh.hosts.kv, "kv")?.clone();
            let owner = match owner {
                Some(o) => resource_id(&o)?,
                None => sh.resource().clone(),
            };
            let op = KvOp::Get {
                owner,
                key: KvKey::new(&key)?,
            };
            op.check(sh.resource(), &sh.caps)?;
            start_call(lua, sh, CallOpts::default(), |ctx, done| {
                kv.kv(ctx, op, done)
            })
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "kvSet",
        |lua, sh, (key, value, opts): (String, mlua::Value, Option<Table>)| {
            let kv = need(&sh.hosts.kv, "kv")?.clone();
            let value = match value {
                mlua::Value::String(s) => s.as_bytes().to_vec(),
                mlua::Value::Buffer(b) => b.to_vec(),
                _ => return Err(VnError::validation("kv values are strings or buffers").into()),
            };
            let if_version = match opts
                .as_ref()
                .map(|t| opt_num(t, "ifVersion"))
                .transpose()?
                .flatten()
            {
                Some(v) => Some(version(v)?),
                None => None,
            };
            let op = KvOp::Set {
                owner: kv_owner(sh, opts.as_ref())?,
                key: KvKey::new(&key)?,
                value,
                opts: KvSetOpts { if_version },
            };
            op.check(sh.resource(), &sh.caps)?;
            let co = call_opts(sh, opts.as_ref())?;
            start_call(lua, sh, co, |ctx, done| kv.kv(ctx, op, done))
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "kvDelete",
        |lua, sh, (key, opts): (String, Option<Table>)| {
            let kv = need(&sh.hosts.kv, "kv")?.clone();
            let op = KvOp::Delete {
                owner: kv_owner(sh, opts.as_ref())?,
                key: KvKey::new(&key)?,
            };
            op.check(sh.resource(), &sh.caps)?;
            let co = call_opts(sh, opts.as_ref())?;
            start_call(lua, sh, co, |ctx, done| kv.kv(ctx, op, done))
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "kvList",
        |lua, sh, (prefix, opts): (String, Option<Table>)| {
            let kv = need(&sh.hosts.kv, "kv")?.clone();
            if prefix.len() > KV_KEY_MAX_BYTES {
                return Err(VnError::validation("prefix too long").into());
            }
            let cursor = match opts
                .as_ref()
                .map(|t| opt_str(t, "cursor"))
                .transpose()?
                .flatten()
            {
                Some(c) => Some(KvKey::new(&c)?),
                None => None,
            };
            let limit = match opts
                .as_ref()
                .map(|t| opt_num(t, "limit"))
                .transpose()?
                .flatten()
            {
                Some(n) => u32::try_from(id53(n, "limit")?)
                    .map_err(|_| VnError::validation("limit too large"))?,
                None => 100,
            };
            let op = KvOp::List {
                owner: kv_owner(sh, opts.as_ref())?,
                prefix,
                cursor,
                limit,
            };
            op.check(sh.resource(), &sh.caps)?;
            start_call(lua, sh, CallOpts::default(), |ctx, done| {
                kv.kv(ctx, op, done)
            })
        },
    )?;

    // P4 leases.
    reg(
        lua,
        host,
        sh,
        "leaseAcquire",
        |lua, sh, (key, opts): (String, Table)| {
            let leases = need(&sh.hosts.leases, "leases")?.clone();
            let key = LeaseKey::new(&key).map_err(|e| VnError::validation(e.to_string()))?;
            let holder = match field(&opts, "holder")? {
                mlua::Value::Table(h) => match (field(&h, "scene")?, field(&h, "entity")?) {
                    (mlua::Value::Table(members), mlua::Value::Nil) => {
                        let mut out = Vec::new();
                        for m in members
                            .sequence_values::<mlua::Value>()
                            .take(LINK_MAX_MEMBERS.saturating_add(1))
                        {
                            out.push(entity_of(&m?)?);
                        }
                        LeaseHolder::Scene(out)
                    }
                    (mlua::Value::Nil, e) => LeaseHolder::Entity(entity_of(&e)?),
                    _ => {
                        return Err(VnError::validation(
                            "holder is { scene = members } or { entity = e }",
                        )
                        .into());
                    }
                },
                _ => {
                    return Err(VnError::validation(
                        "holder is { scene = members } or { entity = e }",
                    )
                    .into());
                }
            };
            let ttl = seconds(&field(&opts, "ttlS")?, "ttlS")?;
            let cooldown = match field(&opts, "cooldownS")? {
                mlua::Value::Nil => None,
                v => Some(seconds(&v, "cooldownS")?),
            };
            let a = AcquireOpts {
                holder,
                ttl,
                cooldown,
            };
            a.check()?;
            start_call(lua, sh, CallOpts::default(), |ctx, done| {
                leases.lease(ctx, LeaseOp::Acquire { key, opts: a }, done);
            })
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "leaseRenew",
        |lua, sh, lease: mlua::Value| {
            let leases = need(&sh.hosts.leases, "leases")?.clone();
            let f = lease_of(sh, &lease)?;
            start_call(lua, sh, CallOpts::default(), |ctx, done| {
                leases.lease(ctx, LeaseOp::Renew(f), done)
            })
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "leaseRelease",
        |lua, sh, lease: mlua::Value| {
            let leases = need(&sh.hosts.leases, "leases")?.clone();
            let f = lease_of(sh, &lease)?;
            start_call(lua, sh, CallOpts::default(), |ctx, done| {
                leases.lease(ctx, LeaseOp::Release(f), done)
            })
        },
    )?;
    reg(lua, host, sh, "leaseView", |lua, sh, key: String| {
        let leases = need(&sh.hosts.leases, "leases")?.clone();
        let key = LeaseKey::new(&key).map_err(|e| VnError::validation(e.to_string()))?;
        start_call(lua, sh, CallOpts::default(), |ctx, done| {
            leases.lease(ctx, LeaseOp::View(key), done)
        })
    })?;

    // P5 links and locks.
    reg(
        lua,
        host,
        sh,
        "linkSet",
        |lua, sh, (kind, members, opts): (String, Table, Option<Table>)| {
            if !sh.caps.has(&Capability::LinksSet) {
                return Err(VnError::capability("links.set").into());
            }
            let links = need(&sh.hosts.links, "links.set")?.clone();
            let kind = LinkKind::new(&kind)?;
            let mut out = Vec::new();
            for m in members
                .sequence_values::<mlua::Value>()
                .take(LINK_MAX_MEMBERS.saturating_add(1))
            {
                out.push(entity_of(&m?)?);
            }
            let ttl = match opts.as_ref().map(|t| field(t, "ttlS")).transpose()? {
                Some(v) if !v.is_nil() => seconds(&v, "ttlS")?,
                _ => Duration::from_secs(600),
            };
            let op = LinkOp::SetLink {
                kind,
                members: out,
                ttl,
            };
            op.check()?;
            start_call(lua, sh, CallOpts::default(), |ctx, done| {
                links.link(ctx, op, done)
            })
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "lockSet",
        |lua, sh, (e, kind, opts): (mlua::Value, String, Option<Table>)| {
            if !sh.caps.has(&Capability::LocksSet) {
                return Err(VnError::capability("locks.set").into());
            }
            let links = need(&sh.hosts.links, "locks.set")?.clone();
            let ttl = match opts.as_ref().map(|t| field(t, "ttlS")).transpose()? {
                Some(v) if !v.is_nil() => seconds(&v, "ttlS")?,
                _ => Duration::from_secs(600),
            };
            let (pause_offline, restore_on_reconnect) = match &opts {
                Some(t) => (
                    opt_bool(t, "pauseOffline")?,
                    opt_bool(t, "restoreOnReconnect")?,
                ),
                None => (false, false),
            };
            let op = LinkOp::SetLock {
                entity: entity_of(&e)?,
                kind: LinkKind::new(&kind)?,
                ttl,
                pause_offline,
                restore_on_reconnect,
            };
            op.check()?;
            start_call(lua, sh, CallOpts::default(), |ctx, done| {
                links.link(ctx, op, done)
            })
        },
    )?;

    // P7 HTTP via egress.
    reg(
        lua,
        host,
        sh,
        "httpFetch",
        |lua, sh, (url, opts): (String, Option<Table>)| {
            let http = need(&sh.hosts.http, "http")?.clone();
            let (method, body, idempotent) = match &opts {
                Some(t) => (
                    opt_str(t, "method")?.unwrap_or_else(|| "GET".into()),
                    opt_bytes(t, "body")?.unwrap_or_default(),
                    opt_bool(t, "idempotent")?,
                ),
                None => ("GET".into(), Vec::new(), false),
            };
            let mut headers = Vec::new();
            if let Some(t) = &opts
                && let mlua::Value::Table(h) = field(t, "headers")?
            {
                for pair in h.pairs::<String, String>() {
                    let (k, v) = pair?;
                    headers.push((k, v));
                    if headers.len() > HTTP_MAX_HEADERS {
                        break;
                    }
                }
                headers.sort();
            }
            let req = HttpRequest::build(&sh.caps, &method, &url, headers, body, idempotent)?;
            let co = call_opts(sh, opts.as_ref())?;
            start_call(lua, sh, co, |ctx, done| http.fetch(ctx, req, done))
        },
    )?;

    // P8 plugins and resource services.
    reg(
        lua,
        host,
        sh,
        "pluginCall",
        |lua,
         sh,
         (plugin, service, method, args, opts): (
            String,
            String,
            String,
            mlua::Value,
            Option<Table>,
        )| {
            let plugins = need(&sh.hosts.plugins, "plugin")?.clone();
            let call = PluginCall {
                plugin,
                service,
                method,
                args: marshal_arg(&args)?,
            };
            call.check(&sh.caps)?;
            let co = call_opts(sh, opts.as_ref())?;
            start_call(lua, sh, co, |ctx, done| plugins.call(ctx, call, done))
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "serviceCall",
        |lua,
         sh,
         (resource, service, method, args, opts): (
            String,
            String,
            String,
            mlua::Value,
            Option<Table>,
        )| {
            let services = need(&sh.hosts.services, "services")?.clone();
            let key = match opts.as_ref().map(|t| field(t, "key")).transpose()? {
                Some(v) if !v.is_nil() => Some(marshal_arg(&v)?),
                _ => None,
            };
            let call = ServiceCall {
                resource: resource_id(&resource)?,
                service,
                method,
                key,
                args: marshal_arg(&args)?,
            };
            let co = call_opts(sh, opts.as_ref())?;
            start_call(lua, sh, co, |ctx, done| services.call(ctx, call, done))
        },
    )?;
    // Client natives under the ceiling (contracts §5.12): by name, from this VM's filtered table only.
    reg(lua, host, sh, "nativeHas", |_, sh, name: String| {
        Ok(mlua::Value::Boolean(sh.natives.get(&name).is_some()))
    })?;
    reg(
        lua,
        host,
        sh,
        "nativeInvoke",
        |lua, sh, (name, args): (String, mlua::Value)| {
            let natives = need(&sh.hosts.natives, "natives")?.clone();
            let decl = sh.natives.get(&name).cloned().ok_or_else(|| {
                VnError::capability(format!(
                    "native {name} (not in this build or above the client ceiling)"
                ))
            })?;
            let args = marshal_arg(&args)?;
            let id = sh.running()?;
            let ctx = caller(sh, id, CallOpts::default())?;
            let v = natives.invoke(&ctx, &decl, &args)?;
            Ok(marshal::to_lua(lua, &v)?)
        },
    )?;
    reg(
        lua,
        host,
        sh,
        "clusterPublish",
        |_, sh, (topic, payload): (String, mlua::Value)| {
            let cluster = need(&sh.hosts.cluster, "cluster")?.clone();
            name_ok(&topic, "topic")?;
            let value = marshal_arg(&payload)?;
            let id = sh.running()?;
            let ctx = caller(sh, id, CallOpts::default())?;
            cluster.publish(&ctx, &topic, &value)?;
            Ok(mlua::Value::Nil)
        },
    )?;
    Ok(())
}
