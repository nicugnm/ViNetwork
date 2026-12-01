// SPDX-License-Identifier: MIT OR Apache-2.0
//! The driver of the generated cargo-fuzz targets (contracts §5.13 `vn plugin fuzz`, threat model FZ-11): feed one
//! input as the canonical arguments of one entry point, through the plugin's own exported table, and abort on a
//! broken contract (a positive status, a successful result that does not decode as the declared result type).
#![allow(unsafe_code)]

use core::ffi::c_void;
use std::sync::OnceLock;

use vn_plugin::abi::{
    ABI_VERSION, QueryFn, VnCallCtx, VnCompletion, VnHostV1, VnPluginV1, VnSink, VnStr,
};

use crate::rt::Ctx;

type Check = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

static CHECK: OnceLock<Check> = OnceLock::new();
static TARGET: OnceLock<Option<(usize, u32)>> = OnceLock::new();

unsafe extern "C" fn fuzz_log(_: *mut c_void, _: u32, _: *const u8, _: usize) {}

unsafe extern "C" fn fuzz_call(
    _: *mut c_void,
    _: *const VnCallCtx,
    _: VnStr,
    _: *const u8,
    _: usize,
    _: VnSink,
) -> i32 {
    vn_plugin::abi::Status::DENIED.0
}

unsafe extern "C" fn fuzz_complete(
    _: *mut c_void,
    _: u64,
    status: i32,
    data: *const u8,
    len: usize,
) {
    if status > 0 {
        std::process::abort();
    }
    if status != 0 {
        return;
    }
    let bytes: &[u8] = if len == 0 || data.is_null() {
        &[]
    } else {
        // SAFETY: the plugin passes `len` readable result bytes for the duration of the completion.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    if let Some(check) = CHECK.get()
        && !check(bytes)
    {
        // A successful result that does not decode as the declared result type (ADR-0006 §8).
        std::process::abort();
    }
}

fn view(s: VnStr) -> &'static [u8] {
    if s.ptr.is_null() || s.len == 0 {
        return &[];
    }
    // SAFETY: plugin table strings are static for the plugin's lifetime (vn_plugin.h), which is the process here.
    unsafe { core::slice::from_raw_parts(s.ptr, s.len) }
}

fn find(p: &VnPluginV1, iface: &str, func: &str) -> Option<(usize, u32)> {
    for i in 0..usize::try_from(p.service_count).ok()? {
        let at = p.services.wrapping_add(i);
        // SAFETY: `services` holds `service_count` pointers (vn_plugin.h); `i` is below it.
        let s = unsafe { at.read() };
        if s.is_null() {
            continue;
        }
        // SAFETY: non-null service entries are static for the plugin's lifetime.
        let svc = unsafe { &*s };
        if view(svc.iface) != iface.as_bytes() {
            continue;
        }
        for k in 0..svc.fn_count {
            let at = svc.fn_names.wrapping_add(usize::try_from(k).ok()?);
            // SAFETY: `fn_names` holds `fn_count` entries; `k` is below it.
            let n = unsafe { at.read() };
            if view(n) == func.as_bytes() {
                return Some((s as usize, k));
            }
        }
    }
    None
}

/// Runs one fuzz input against `iface#func` of the plugin whose exported query is `query`; `check` decides whether
/// a successful result's bytes decode as the declared result type. Aborts the process on a contract violation
/// (that is the finding), and if the plugin does not implement the entry point.
pub fn run(
    query: QueryFn,
    iface: &str,
    func: &str,
    data: &[u8],
    check: impl Fn(&[u8]) -> bool + Send + Sync + 'static,
) {
    let _ = CHECK.set(Box::new(check));
    let target = *TARGET.get_or_init(|| {
        static HOST: OnceLock<HostBox> = OnceLock::new();
        let host = HOST.get_or_init(|| {
            HostBox(VnHostV1 {
                struct_size: u32::try_from(core::mem::size_of::<VnHostV1>()).unwrap_or(0),
                abi_version: ABI_VERSION,
                host: core::ptr::null_mut(),
                log: Some(fuzz_log),
                call: Some(fuzz_call),
            })
        });
        // SAFETY: the plugin's exported query with a host table that lives for the process.
        let p = unsafe { query(ABI_VERSION, &raw const host.0) };
        if p.is_null() {
            return None;
        }
        // SAFETY: a non-null plugin table is static for the plugin's lifetime.
        find(unsafe { &*p }, iface, func)
    });
    let Some((svc, fn_index)) = target else {
        eprintln!("the plugin does not implement {iface}#{func}");
        std::process::abort();
    };
    // SAFETY: `svc` is the address of a static service entry found above.
    let svc = unsafe { &*(svc as *const vn_plugin::abi::VnServiceV1) };
    let Some(invoke) = svc.invoke else {
        std::process::abort();
    };
    let ctx = Ctx {
        resource: "fuzz".into(),
        call_id: "fuzz-call".into(),
        idem: "fuzz-idem".into(),
        deadline_ms: 20_000,
        ..Ctx::default()
    };
    let done = VnCompletion {
        host: core::ptr::null_mut(),
        token: 1,
        complete: Some(fuzz_complete),
    };
    let st = ctx.with_raw(|raw| {
        // SAFETY: the plugin's dispatcher with borrowed arguments valid for the call.
        unsafe { invoke(svc.this, fn_index, raw, data.as_ptr(), data.len(), done) }
    });
    if st > 0 {
        std::process::abort();
    }
}

struct HostBox(VnHostV1);
// SAFETY: an immutable table of function pointers and a null cookie.
unsafe impl Send for HostBox {}
// SAFETY: as above.
unsafe impl Sync for HostBox {}
