// SPDX-License-Identifier: MIT OR Apache-2.0
//! The runtime the generated bindings use: the canonical codec, the owned caller context, replies, the host table,
//! service dispatch and the exported query.
//!
//! This is the SDK's FFI module (ADR-0001 §6 allow-list): every `unsafe` block reads memory the host lends for the
//! duration of one call, under the contract written in `vn_plugin.h`, and has a `SAFETY:` comment. Nothing unwinds
//! across the ABI: every entry point catches panics and answers `VN_E_PANIC`.
#![allow(unsafe_code)]

use core::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

use vn_plugin::abi::{
    ABI_MAJOR, ABI_VERSION, VnBytes, VnCallCtx, VnCompletion, VnHostV1, VnLease, VnPluginV1,
    VnServiceV1, VnSink, VnStr, abi_major, log_level,
};

pub use vn_plugin::abi::Status;
pub use vn_plugin::wire::{
    Handle, MAX_MESSAGE, Reader, Wire, WireError, Writer, from_bytes, to_bytes,
};

/// The sum of `parts`, saturating (the `MIN` of generated records).
pub const fn min_sum(parts: &[usize]) -> usize {
    let mut total = 0usize;
    let mut i = 0;
    while i < parts.len() {
        total = total.saturating_add(parts[i]);
        i += 1;
    }
    total
}

/// The caller's side (`VN_SIDE_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Side {
    /// A client (never calls plugins; kept for completeness).
    Client,
    /// A sim executor.
    #[default]
    Sim,
    /// A service executor.
    Service,
    /// A framework caller (`auth` for identity providers and connection hooks).
    Framework,
    /// A value this SDK does not know.
    Other(u32),
}

impl Side {
    fn from_raw(v: u32) -> Side {
        match v {
            0 => Side::Client,
            1 => Side::Sim,
            2 => Side::Service,
            vn_plugin::abi::side::FRAMEWORK => Side::Framework,
            other => Side::Other(other),
        }
    }

    fn raw(self) -> u32 {
        match self {
            Side::Client => 0,
            Side::Sim => 1,
            Side::Service => 2,
            Side::Framework => vn_plugin::abi::side::FRAMEWORK,
            Side::Other(v) => v,
        }
    }
}

/// An admitted fencing token (P4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lease {
    /// Lease key.
    pub key: String,
    /// Epoch.
    pub epoch: u64,
}

/// The host-verified player and event of a receipt (P6). Act only for this player.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Attested {
    /// The verified PlayerId.
    pub player: u64,
    /// `<package>/<interface>.<type>` of the attested event.
    pub event_type: String,
    /// The canonical encoding of the attested event record.
    pub event: Vec<u8>,
}

/// An owned copy of the caller context (`vn_call_ctx`): keep it as long as you like.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ctx {
    /// The caller's side.
    pub side: Side,
    /// The calling resource (empty for framework callers).
    pub resource: String,
    /// The calling node.
    pub node: u32,
    /// The acting player, asserted by the caller's runtime and bound to assignment by the host (TD5).
    pub player: Option<u64>,
    /// The acting entity.
    pub entity: Option<u64>,
    /// The logical Space id (0 if none).
    pub space_id: u64,
    /// `VN_SPACE_*`.
    pub space_kind: u32,
    /// The session.
    pub session: Option<u64>,
    /// The CallId (stable across retries).
    pub call_id: String,
    /// The idempotency key (P3): dedupe on it.
    pub idem: String,
    /// The admitted fence of a `fenced` function.
    pub fence: Option<Lease>,
    /// The verified receipt of a `receipt=` function.
    pub attested: Option<Attested>,
    /// Milliseconds left until the deadline at dispatch.
    pub deadline_ms: u32,
    /// 0 for the first delivery; a retry after a crash keeps `call_id` and `idem`.
    pub attempt: u32,
}

fn owned_str(s: VnStr) -> Option<String> {
    owned_bytes(VnBytes {
        ptr: s.ptr,
        len: s.len,
    })
    .and_then(|b| String::from_utf8(b).ok())
}

fn owned_bytes(b: VnBytes) -> Option<Vec<u8>> {
    if b.len == 0 {
        return Some(Vec::new());
    }
    if b.ptr.is_null() || b.len > MAX_MESSAGE {
        return None;
    }
    // SAFETY: the host lends `len` readable bytes at `ptr` for the duration of the call (vn_plugin.h ownership
    // rule); they are copied before the call returns.
    let s = unsafe { core::slice::from_raw_parts(b.ptr, b.len) };
    Some(s.to_vec())
}

impl Ctx {
    /// Copies a host-provided context; `None` if it is null, too short or not UTF-8.
    ///
    /// # Safety
    /// `raw` is null or points to a `vn_call_ctx` whose strings are valid for the duration of this call.
    pub unsafe fn from_raw(raw: *const VnCallCtx) -> Option<Ctx> {
        if raw.is_null() {
            return None;
        }
        // SAFETY: non-null and valid for reads per this function's contract; `struct_size`, a `u32`, is the first
        // field (`repr(C)`, offset 0) and is read before anything else.
        let size = unsafe { raw.cast::<u32>().read() };
        if usize::try_from(size).ok()? < core::mem::size_of::<VnCallCtx>() {
            return None;
        }
        // SAFETY: the host's struct is at least as large as ours (checked above), so the whole v1 layout is readable.
        let c = unsafe { &*raw };
        Some(Ctx {
            side: Side::from_raw(c.side),
            resource: owned_str(c.resource)?,
            node: c.node,
            player: (c.has_player != 0).then_some(c.player),
            entity: (c.has_entity != 0).then_some(c.entity),
            space_id: c.space_id,
            space_kind: c.space_kind,
            session: (c.has_session != 0).then_some(c.session),
            call_id: owned_str(c.call_id)?,
            idem: owned_str(c.idem)?,
            fence: if c.has_fence != 0 {
                Some(Lease {
                    key: owned_str(c.fence.key)?,
                    epoch: c.fence.epoch,
                })
            } else {
                None
            },
            attested: if c.has_attested != 0 {
                Some(Attested {
                    player: c.attested.player,
                    event_type: owned_str(c.attested.event_type)?,
                    event: owned_bytes(c.attested.event)?,
                })
            } else {
                None
            },
            deadline_ms: c.deadline_ms,
            attempt: c.attempt,
        })
    }

    /// Runs `f` with a `vn_call_ctx` view of this context (for host calls).
    pub fn with_raw<R>(&self, f: impl FnOnce(&VnCallCtx) -> R) -> R {
        let zero_lease = VnLease {
            key: VnStr::EMPTY,
            epoch: 0,
        };
        let raw = VnCallCtx {
            struct_size: u32::try_from(core::mem::size_of::<VnCallCtx>()).unwrap_or(u32::MAX),
            side: self.side.raw(),
            resource: VnStr::borrow(&self.resource),
            node: self.node,
            has_player: u8::from(self.player.is_some()),
            player: self.player.unwrap_or(0),
            has_entity: u8::from(self.entity.is_some()),
            entity: self.entity.unwrap_or(0),
            space_id: self.space_id,
            space_kind: self.space_kind,
            has_session: u8::from(self.session.is_some()),
            session: self.session.unwrap_or(0),
            call_id: VnStr::borrow(&self.call_id),
            idem: VnStr::borrow(&self.idem),
            has_fence: u8::from(self.fence.is_some()),
            fence: self.fence.as_ref().map_or(zero_lease, |l| VnLease {
                key: VnStr::borrow(&l.key),
                epoch: l.epoch,
            }),
            has_attested: u8::from(self.attested.is_some()),
            attested: self.attested.as_ref().map_or(
                vn_plugin::abi::VnAttested {
                    player: 0,
                    event_type: VnStr::EMPTY,
                    event: VnBytes::EMPTY,
                },
                |a| vn_plugin::abi::VnAttested {
                    player: a.player,
                    event_type: VnStr::borrow(&a.event_type),
                    event: VnBytes::borrow(&a.event),
                },
            ),
            deadline_ms: self.deadline_ms,
            attempt: self.attempt,
        };
        f(&raw)
    }
}

/// One call's completion: complete it exactly once, from any thread. Dropped unused, it completes the call with
/// `VN_E_INTERNAL` (a dropped completion).
#[derive(Debug)]
pub struct Completion {
    raw: VnCompletion,
    live: bool,
}

// SAFETY: vn_plugin.h lets a plugin copy a completion and call it once from any thread; `Completion` is not `Clone`
// and calls it at most once.
unsafe impl Send for Completion {}

impl Completion {
    /// Wraps a host completion.
    pub fn new(raw: VnCompletion) -> Completion {
        Completion { raw, live: true }
    }

    /// Gives the completion up without calling it: for a dispatcher that returns an error from `invoke`, which
    /// must never complete (vn_plugin.h call rule).
    pub fn cancel(mut self) {
        self.live = false;
    }

    /// Completes the call with `status` and, for [`Status::OK`], the canonical result bytes.
    pub fn complete(mut self, status: Status, bytes: &[u8]) {
        self.finish(status, bytes);
    }

    fn finish(&mut self, status: Status, bytes: &[u8]) {
        if !self.live {
            return;
        }
        self.live = false;
        let Some(f) = self.raw.complete else {
            return;
        };
        let (ptr, len) = if status.is_ok() {
            (bytes.as_ptr(), bytes.len())
        } else {
            (core::ptr::null(), 0)
        };
        // SAFETY: `f` is the host's completion for this token, called once; `ptr` is valid for `len` bytes during
        // the call (the host copies what it keeps).
        unsafe { f(self.raw.host, self.raw.token, status.0, ptr, len) };
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        self.finish(Status::INTERNAL, &[]);
    }
}

/// The typed reply of one call: [`Reply::send`] the result or [`Reply::fail`] with a status, once.
#[derive(Debug)]
pub struct Reply<T> {
    done: Completion,
    _t: core::marker::PhantomData<fn(T)>,
}

impl<T: Wire> Reply<T> {
    /// Wraps a completion.
    pub fn new(done: Completion) -> Reply<T> {
        Reply {
            done,
            _t: core::marker::PhantomData,
        }
    }

    /// Completes with `value` (`VN_E_LIMIT` if its encoding exceeds 16 MiB).
    pub fn send(self, value: T) {
        match to_bytes(&value) {
            Ok(b) => self.done.complete(Status::OK, &b),
            Err(_) => self.done.complete(Status::LIMIT, &[]),
        }
    }

    /// Completes with an error status (OK and positive codes become `VN_E_INTERNAL`).
    pub fn fail(self, status: Status) {
        let s = if status.0 < 0 {
            status
        } else {
            Status::INTERNAL
        };
        self.done.complete(s, &[]);
    }
}

/// Log levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Errors.
    Error,
    /// Warnings.
    Warn,
    /// Information.
    Info,
    /// Debug.
    Debug,
    /// Trace.
    Trace,
}

/// Longest log message a host accepts (`vn_plugin::ipc::MAX_LOG`); longer ones are truncated.
pub const MAX_LOG: usize = vn_plugin::ipc::MAX_LOG;

/// The host table this plugin received at query time.
#[derive(Clone, Copy, Debug)]
pub struct Host {
    raw: VnHostV1,
}

// SAFETY: vn_plugin.h makes the host table callable from any thread while the plugin is loaded; `Host` only copies
// the table (function pointers and the host's cookie).
unsafe impl Send for Host {}
// SAFETY: as above; no interior mutability on this side.
unsafe impl Sync for Host {}

unsafe extern "C" fn sink_write(user: *mut c_void, data: *const u8, len: usize) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| {
        if user.is_null() || (data.is_null() && len > 0) {
            return Status::INVALID;
        }
        // SAFETY: `user` is the `Vec<u8>` that `Host::call` passed as the sink cookie and keeps borrowed for the
        // duration of the host call.
        let out = unsafe { &mut *user.cast::<Vec<u8>>() };
        if len > MAX_MESSAGE.saturating_sub(out.len()) {
            return Status::LIMIT;
        }
        if len > 0 {
            // SAFETY: the host passes `len` readable bytes at `data` for the duration of this write.
            let s = unsafe { core::slice::from_raw_parts(data, len) };
            out.extend_from_slice(s);
        }
        Status::OK
    }));
    r.unwrap_or(Status::PANIC).0
}

impl Host {
    /// A host that logs nowhere and refuses every call (tests, fuzzing).
    pub fn detached() -> Host {
        Host {
            raw: VnHostV1 {
                struct_size: 0,
                abi_version: ABI_VERSION,
                host: core::ptr::null_mut(),
                log: None,
                call: None,
            },
        }
    }

    /// Logs `msg` (truncated to [`MAX_LOG`] bytes at a character boundary).
    pub fn log(&self, level: Level, msg: &str) {
        let Some(f) = self.raw.log else {
            return;
        };
        let mut end = msg.len().min(MAX_LOG);
        while end > 0 && !msg.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        let m = msg.get(..end).unwrap_or_default();
        let lvl = match level {
            Level::Error => log_level::ERROR,
            Level::Warn => log_level::WARN,
            Level::Info => log_level::INFO,
            Level::Debug => log_level::DEBUG,
            Level::Trace => log_level::TRACE,
        };
        // SAFETY: the host's log function, with a message valid for the call.
        unsafe { f(self.raw.host, lvl, m.as_ptr(), m.len()) };
    }

    /// Calls the host function `func` (`<interface>#<function>`) with canonical arguments. The host refuses
    /// (`VN_E_DENIED`) every interface the plugin's manifest does not declare.
    pub fn call(&self, ctx: Option<&Ctx>, func: &str, args: &[u8]) -> Result<Vec<u8>, Status> {
        let Some(f) = self.raw.call else {
            return Err(Status::UNSUPPORTED);
        };
        let mut out: Vec<u8> = Vec::new();
        let sink = VnSink {
            user: (&raw mut out).cast::<c_void>(),
            write: Some(sink_write),
        };
        let go = |c: *const VnCallCtx| {
            // SAFETY: the host's call function; every pointer is valid for the duration of the call and the sink
            // cookie is `out`, which outlives it.
            unsafe {
                f(
                    self.raw.host,
                    c,
                    VnStr::borrow(func),
                    args.as_ptr(),
                    args.len(),
                    sink,
                )
            }
        };
        let st = match ctx {
            Some(c) => c.with_raw(|raw| go(raw)),
            None => go(core::ptr::null()),
        };
        let st = Status(st).normalized();
        if st.is_ok() { Ok(out) } else { Err(st) }
    }
}

/// The dispatcher of one service (generated per interface).
pub trait Dispatch: Send + Sync + 'static {
    /// Decodes the arguments of `fn_index`, calls the implementation and returns `VN_OK` (the implementation then
    /// completes `done`), or [`Completion::cancel`]s `done` and returns an error (unknown function, malformed
    /// arguments).
    fn invoke(&self, fn_index: u32, ctx: Ctx, args: &[u8], done: Completion) -> Status;
}

/// One service of the plugin's table.
pub struct Service {
    iface: &'static str,
    schema_hash: &'static str,
    functions: &'static [&'static str],
    dispatch: Box<dyn Dispatch>,
}

impl core::fmt::Debug for Service {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Service")
            .field("iface", &self.iface)
            .field("schema_hash", &self.schema_hash)
            .field("functions", &self.functions)
            .finish_non_exhaustive()
    }
}

impl Service {
    /// A service entry (the generated `service()` functions call this).
    pub fn new(
        iface: &'static str,
        schema_hash: &'static str,
        functions: &'static [&'static str],
        dispatch: impl Dispatch,
    ) -> Service {
        Service {
            iface,
            schema_hash,
            functions,
            dispatch: Box::new(dispatch),
        }
    }

    /// The interface path.
    pub fn iface(&self) -> &'static str {
        self.iface
    }
}

/// The finished table, immutable after construction.
struct Table {
    services: Vec<Service>,
    _names: Vec<Vec<VnStr>>,
    _entries: Vec<VnServiceV1>,
    _ptrs: Vec<*const VnServiceV1>,
    plugin: VnPluginV1,
}

// SAFETY: the table is built once and never mutated; its raw pointers point into its own heap allocations and
// `'static` strings, so sharing it between threads is sharing immutable data.
unsafe impl Send for Table {}
// SAFETY: as above.
unsafe impl Sync for Table {}

static TABLE: OnceLock<Option<Table>> = OnceLock::new();
static HOST: OnceLock<Host> = OnceLock::new();

/// The host this plugin was queried with (a detached host before the first query).
pub fn host() -> Host {
    HOST.get().copied().unwrap_or_else(Host::detached)
}

unsafe extern "C" fn invoke_trampoline(
    this: *mut c_void,
    fn_index: u32,
    ctx: *const VnCallCtx,
    args: *const u8,
    args_len: usize,
    done: VnCompletion,
) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| {
        if this.is_null() || (args.is_null() && args_len > 0) || args_len > MAX_MESSAGE {
            return Status::INVALID;
        }
        // SAFETY: `this` is the pointer `build` stored for this service: a `Service` inside the immutable static
        // table, alive for the plugin's lifetime.
        let svc = unsafe { &*this.cast_const().cast::<Service>() };
        let args: &[u8] = if args_len == 0 {
            &[]
        } else {
            // SAFETY: the host lends `args_len` readable bytes at `args` for the duration of invoke.
            unsafe { core::slice::from_raw_parts(args, args_len) }
        };
        // SAFETY: the host passes a valid context (or null) for the duration of invoke.
        let Some(ctx) = (unsafe { Ctx::from_raw(ctx) }) else {
            return Status::INVALID;
        };
        svc.dispatch
            .invoke(fn_index, ctx, args, Completion::new(done))
    }));
    r.unwrap_or(Status::PANIC).0
}

fn build(id: &'static str, version: &'static str, services: Vec<Service>) -> Option<Table> {
    let names: Vec<Vec<VnStr>> = services
        .iter()
        .map(|s| s.functions.iter().map(|f| VnStr::borrow(f)).collect())
        .collect();
    let mut entries = Vec::with_capacity(services.len());
    for (s, n) in services.iter().zip(&names) {
        entries.push(VnServiceV1 {
            struct_size: u32::try_from(core::mem::size_of::<VnServiceV1>()).ok()?,
            fn_count: u32::try_from(n.len()).ok()?,
            iface: VnStr::borrow(s.iface),
            schema_hash: VnStr::borrow(s.schema_hash),
            fn_names: n.as_ptr(),
            this: (s as *const Service).cast_mut().cast::<c_void>(),
            invoke: Some(invoke_trampoline),
        });
    }
    let ptrs: Vec<*const VnServiceV1> = entries.iter().map(|e| e as *const VnServiceV1).collect();
    let plugin = VnPluginV1 {
        struct_size: u32::try_from(core::mem::size_of::<VnPluginV1>()).ok()?,
        abi_version: ABI_VERSION,
        id: VnStr::borrow(id),
        version: VnStr::borrow(version),
        service_count: u32::try_from(ptrs.len()).ok()?,
        reserved: 0,
        services: ptrs.as_ptr(),
        shutdown: None,
    };
    Some(Table {
        services,
        _names: names,
        _entries: entries,
        _ptrs: ptrs,
        plugin,
    })
}

/// The body of the exported `vn_plugin_query_v1` (see [`crate::export_plugin!`]): builds the table once and
/// returns it, or null for an unsupported host ABI major, a null host or a panicking `init`.
///
/// # Safety
/// `host` is null or points to a `vn_host_v1` that is readable for at least its `struct_size` bytes and stays valid
/// until the plugin is unloaded (the `vn_plugin.h` query contract).
pub unsafe fn query<F>(
    host_abi_version: u32,
    host: *const VnHostV1,
    id: &'static str,
    version: &'static str,
    init: F,
) -> *const VnPluginV1
where
    F: FnOnce(&Host) -> Vec<Service>,
{
    if abi_major(host_abi_version) != ABI_MAJOR || host.is_null() {
        return core::ptr::null();
    }
    let r = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: non-null; the host table is valid until the plugin is unloaded (this function's contract).
        // `struct_size`, a `u32`, is its first field (offset 0) and is read first.
        let size = unsafe { host.cast::<u32>().read() };
        if usize::try_from(size).unwrap_or(0) < core::mem::size_of::<VnHostV1>() {
            return core::ptr::null();
        }
        // SAFETY: as above, and the host's table is at least our v1 size.
        let raw = unsafe { *host };
        let h = Host { raw };
        let h = *HOST.get_or_init(|| h);
        let table = TABLE.get_or_init(|| build(id, version, init(&h)));
        match table {
            Some(t) => {
                let _ = &t.services;
                &raw const t.plugin
            }
            None => core::ptr::null(),
        }
    }));
    r.unwrap_or(core::ptr::null())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_sum_saturates() {
        assert_eq!(min_sum(&[1, 2, 3]), 6);
        assert_eq!(min_sum(&[usize::MAX, 1]), usize::MAX);
        assert_eq!(min_sum(&[]), 0);
    }

    #[test]
    fn ctx_round_trips_through_its_raw_view() {
        let ctx = Ctx {
            side: Side::Service,
            resource: "shop".into(),
            node: 7,
            player: Some(42),
            entity: None,
            space_id: 1,
            space_kind: 1,
            session: Some(9),
            call_id: "c1".into(),
            idem: "k1".into(),
            fence: Some(Lease {
                key: "heist".into(),
                epoch: 3,
            }),
            attested: Some(Attested {
                player: 42,
                event_type: "acme:shop/types.buy-request".into(),
                event: vec![1, 2, 3],
            }),
            deadline_ms: 20_000,
            attempt: 1,
        };
        // SAFETY: the raw view borrows `ctx`, which lives across the call.
        let back = ctx.with_raw(|raw| unsafe { Ctx::from_raw(raw) });
        assert_eq!(back, Some(ctx));
        // SAFETY: null is allowed.
        assert_eq!(unsafe { Ctx::from_raw(core::ptr::null()) }, None);
    }

    #[test]
    fn detached_host_refuses_calls() {
        assert_eq!(
            Host::detached().call(None, "x#y", &[]),
            Err(Status::UNSUPPORTED)
        );
        Host::detached().log(Level::Info, "nowhere");
    }
}
