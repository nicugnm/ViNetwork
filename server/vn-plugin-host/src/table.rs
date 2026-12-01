// SPDX-License-Identifier: MIT OR Apache-2.0
//! Loading a plugin's sealed image and calling through its `vn_plugin.h` table, shared by the worker child and
//! in-process loading (ADR-0001 rev 4 §2: the same generated function table in both modes).
//!
//! The table a plugin returns is read defensively (sizes, counts, string lengths and UTF-8 checked against the
//! [`vn_plugin::ipc`] caps). Wild pointers in it cannot be detected; in a worker child they crash the child, which
//! is the containment boundary (in-process plugins are full trust).
#![allow(unsafe_code)]

use core::ffi::c_void;

use vn_plugin::abi::{
    ABI_MAJOR, ABI_VERSION, InvokeFn, QUERY_SYMBOL, QueryFn, Status, VnAttested, VnBytes,
    VnCallCtx, VnCompletion, VnHostV1, VnLease, VnPluginV1, VnServiceV1, VnStr, abi_major,
};
use vn_plugin::ipc::{CallCtxWire, MAX_FUNCTIONS, MAX_NAME, MAX_SERVICES, ServiceDesc};

use crate::image::{Library, SealedImage};

/// One service of a loaded plugin.
#[derive(Debug)]
pub struct LoadedService {
    /// What the plugin declared.
    pub desc: ServiceDesc,
    this: *mut c_void,
    invoke: InvokeFn,
}

/// A plugin loaded into this process.
#[derive(Debug)]
pub struct LoadedPlugin {
    /// The plugin's ABI version.
    pub abi: u32,
    /// The id the plugin reported.
    pub id: String,
    /// The version the plugin reported.
    pub version: String,
    /// Its services, in table order.
    pub services: Vec<LoadedService>,
    _libs: Vec<Library>,
}

// SAFETY: vn_plugin.h makes a plugin's table static for its lifetime and `invoke` callable from any thread; the
// `this` pointers are opaque cookies passed back to the plugin, never dereferenced here.
unsafe impl Send for LoadedService {}
// SAFETY: as above.
unsafe impl Sync for LoadedService {}

/// Copies a plugin-provided string (at most `cap` bytes, UTF-8), or `None`.
///
/// # Safety
/// `s.ptr` is null or valid for reads of `s.len` bytes.
unsafe fn read_str(s: VnStr, cap: usize) -> Option<String> {
    if s.len == 0 {
        return Some(String::new());
    }
    if s.ptr.is_null() || s.len > cap {
        return None;
    }
    // SAFETY: non-null and valid for `len` bytes per this function's contract.
    let b = unsafe { core::slice::from_raw_parts(s.ptr, s.len) };
    core::str::from_utf8(b).ok().map(str::to_owned)
}

fn fail(status: Status, why: impl Into<String>) -> (Status, String) {
    (status, why.into())
}

/// Loads `deps` (in order, globally) and `lib`, queries the table with `host`, and reads it.
///
/// # Safety
/// Runs the images' code in this process (initialisers and the query). `host` must stay valid for the life of the
/// process (plugins keep it).
pub unsafe fn load(
    lib: SealedImage,
    deps: Vec<SealedImage>,
    host: &'static VnHostV1,
) -> Result<LoadedPlugin, (Status, String)> {
    let mut libs = Vec::with_capacity(deps.len().saturating_add(1));
    for d in deps {
        // SAFETY: the caller accepted running the images' code; a loaded image keeps its descriptor (Library).
        let l = unsafe { Library::load(d, true) }
            .map_err(|e| fail(Status::INVALID, format!("dependency: {e}")))?;
        libs.push(l);
    }
    // SAFETY: as above.
    let main = unsafe { Library::load(lib, false) }
        .map_err(|e| fail(Status::INVALID, format!("dlopen: {e}")))?;
    let sym = main
        .symbol(QUERY_SYMBOL)
        .ok_or_else(|| fail(Status::UNSUPPORTED, "no vn_plugin_query_v1 symbol"))?;
    // SAFETY: vn_plugin.h defines the exported query symbol with exactly the `QueryFn` signature.
    let query: QueryFn = unsafe { core::mem::transmute::<*mut c_void, QueryFn>(sym) };
    // SAFETY: the plugin's query with a host table valid for the process lifetime.
    let table = unsafe { query(ABI_VERSION, host) };
    libs.push(main);
    if table.is_null() {
        return Err(fail(
            Status::VERSION,
            "the plugin refused the host (query returned null)",
        ));
    }
    // SAFETY: non-null; the table is static for the plugin's lifetime and `struct_size`, a `u32`, is its first field
    // (`repr(C)`, offset 0), read before anything else.
    let size = unsafe { table.cast::<u32>().read() };
    if usize::try_from(size).unwrap_or(0) < core::mem::size_of::<VnPluginV1>() {
        return Err(fail(
            Status::VERSION,
            format!("vn_plugin_v1.struct_size {size} is too small"),
        ));
    }
    // SAFETY: at least our v1 size (checked above).
    let p: VnPluginV1 = unsafe { table.read() };
    if abi_major(p.abi_version) != ABI_MAJOR {
        return Err(fail(
            Status::VERSION,
            format!("plugin ABI {:#x}, host {ABI_VERSION:#x}", p.abi_version),
        ));
    }
    // SAFETY: table strings are valid for their lengths (vn_plugin.h).
    let id = unsafe { read_str(p.id, MAX_NAME) }
        .ok_or_else(|| fail(Status::INVALID, "bad plugin id"))?;
    // SAFETY: as above.
    let version = unsafe { read_str(p.version, MAX_NAME) }
        .ok_or_else(|| fail(Status::INVALID, "bad version"))?;
    let count = usize::try_from(p.service_count).unwrap_or(usize::MAX);
    if count > MAX_SERVICES || (count > 0 && p.services.is_null()) {
        return Err(fail(Status::LIMIT, format!("{count} services")));
    }
    let mut services = Vec::with_capacity(count);
    for i in 0..count {
        let at = p.services.wrapping_add(i);
        // SAFETY: `services` holds `service_count` pointers (vn_plugin.h); `i` is below it.
        let sp = unsafe { at.read() };
        services.push(read_service(sp)?);
    }
    Ok(LoadedPlugin {
        abi: p.abi_version,
        id,
        version,
        services,
        _libs: libs,
    })
}

fn read_service(sp: *const VnServiceV1) -> Result<LoadedService, (Status, String)> {
    if sp.is_null() {
        return Err(fail(Status::INVALID, "null service entry"));
    }
    // SAFETY: non-null service entries are static for the plugin's lifetime; `struct_size`, a `u32`, is the first
    // field (offset 0) and is read first.
    let size = unsafe { sp.cast::<u32>().read() };
    if usize::try_from(size).unwrap_or(0) < core::mem::size_of::<VnServiceV1>() {
        return Err(fail(Status::VERSION, "vn_service_v1.struct_size too small"));
    }
    // SAFETY: at least our v1 size.
    let s: VnServiceV1 = unsafe { sp.read() };
    // SAFETY: table strings are valid for their lengths.
    let iface = unsafe { read_str(s.iface, MAX_NAME) }
        .ok_or_else(|| fail(Status::INVALID, "bad interface"))?;
    // SAFETY: as above.
    let schema_hash = unsafe { read_str(s.schema_hash, MAX_NAME) }
        .ok_or_else(|| fail(Status::INVALID, "bad schema hash"))?;
    let n = usize::try_from(s.fn_count).unwrap_or(usize::MAX);
    if n > MAX_FUNCTIONS || (n > 0 && s.fn_names.is_null()) {
        return Err(fail(Status::LIMIT, format!("{iface}: {n} functions")));
    }
    let mut functions = Vec::with_capacity(n);
    for k in 0..n {
        let at = s.fn_names.wrapping_add(k);
        // SAFETY: `fn_names` holds `fn_count` entries; `k` is below it.
        let name = unsafe { at.read() };
        // SAFETY: table strings are valid for their lengths.
        let f = unsafe { read_str(name, MAX_NAME) }
            .ok_or_else(|| fail(Status::INVALID, "bad function name"))?;
        functions.push(f);
    }
    let invoke = s
        .invoke
        .ok_or_else(|| fail(Status::INVALID, format!("{iface}: null invoke")))?;
    Ok(LoadedService {
        desc: ServiceDesc {
            iface,
            schema_hash,
            functions,
        },
        this: s.this,
        invoke,
    })
}

/// Runs `f` with a borrowed `vn_call_ctx` view of `c`.
pub fn with_raw_ctx<R>(c: &CallCtxWire, f: impl FnOnce(&VnCallCtx) -> R) -> R {
    let (fence_key, epoch) = c.fence.as_ref().map_or(("", 0), |(k, e)| (k.as_str(), *e));
    let raw = VnCallCtx {
        struct_size: u32::try_from(core::mem::size_of::<VnCallCtx>()).unwrap_or(u32::MAX),
        side: c.side,
        resource: VnStr::borrow(&c.resource),
        node: c.node,
        has_player: u8::from(c.player.is_some()),
        player: c.player.unwrap_or(0),
        has_entity: u8::from(c.entity.is_some()),
        entity: c.entity.unwrap_or(0),
        space_id: c.space_id,
        space_kind: c.space_kind,
        has_session: u8::from(c.session.is_some()),
        session: c.session.unwrap_or(0),
        call_id: VnStr::borrow(&c.call_id),
        idem: VnStr::borrow(&c.idem),
        has_fence: u8::from(c.fence.is_some()),
        fence: VnLease {
            key: VnStr::borrow(fence_key),
            epoch,
        },
        has_attested: u8::from(c.attested.is_some()),
        attested: c.attested.as_ref().map_or(
            VnAttested {
                player: 0,
                event_type: VnStr::EMPTY,
                event: VnBytes::EMPTY,
            },
            |a| VnAttested {
                player: a.player,
                event_type: VnStr::borrow(&a.event_type),
                event: VnBytes::borrow(&a.event),
            },
        ),
        deadline_ms: c.deadline_ms,
        attempt: c.attempt,
    };
    f(&raw)
}

impl LoadedService {
    /// Calls `invoke(this, fn_index, ctx, args, done)`. The plugin completes `done` iff this returns OK.
    pub fn invoke(
        &self,
        fn_index: u32,
        ctx: &CallCtxWire,
        args: &[u8],
        done: VnCompletion,
    ) -> Status {
        let st = with_raw_ctx(ctx, |raw| {
            // SAFETY: the plugin's dispatcher with its own cookie; `raw` and `args` are valid for the call (the
            // vn_plugin.h borrowing rule) and `done` is a completion the host honours from any thread.
            unsafe { (self.invoke)(self.this, fn_index, raw, args.as_ptr(), args.len(), done) }
        });
        Status(st).normalized()
    }
}
