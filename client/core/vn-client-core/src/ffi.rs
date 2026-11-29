// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `vn_client_core.h` C ABI (ADR-0001 rev 4 sec. 3, sec. 4 "Client core"; contracts sec. 4.2 item 2).
//!
//! `abi/vn_client_core.h` is generated from this file by cbindgen (`abi/gen-headers.sh`) and checked in.
//!
//! Boundary rules:
//! - every export is `extern "C"` + `#[unsafe(no_mangle)]` and runs inside [`ffi_guard`]: a panic is caught, the core
//!   enters FAULTED (transport dropped, nothing else runs) and the call returns `VN_E_PANIC`; the host keeps running.
//!   A panic that escaped anyway (e.g. a panic while unwinding) aborts the process (Rust >= 1.81, ADR-0001 V3) - it
//!   never unwinds into C or C++;
//! - one core, one thread: every call must come from the thread that created the core (the game thread), else
//!   `VN_E_WRONG_THREAD`; re-entrant calls (e.g. from a log callback) get `VN_E_STATE`;
//! - the core calls the adapter only inside `vn_core_pump` (ADR-0001 sec. 3) and only through its table;
//! - ownership: the core allocates and frees itself (`vn_core_create`/`vn_core_destroy`); every buffer the host
//!   passes is caller-owned and borrowed for the call; returned strings are static;
//! - status codes are the shared `vn_status` space of `vn_adapter.h` (ADR-0005 sec. 4).
#![allow(unsafe_code)] // the C ABI; every unsafe block has a SAFETY comment.
#![allow(non_camel_case_types)] // C type names are the ABI.

use core::ffi::{c_char, c_void};
use core::mem::size_of;
use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::thread::ThreadId;

use crate::abi::*;
use crate::adapter::{FfiAdapter, GameAdapter};
use crate::session::{ClientCore, CoreConfig, DisconnectReason, Event, PumpInput};

/// ABI major of `vn_client_core.h`.
pub const VN_CORE_ABI_MAJOR: u32 = 1;
/// ABI minor of `vn_client_core.h`.
pub const VN_CORE_ABI_MINOR: u32 = 1;
/// `major << 16 | minor`. Minor 1 (wave 2): `vn_core_connect_token`, disconnect reasons 7-9; `vn_core_connect` (the
/// plaintext dev wire) is withdrawn and always fails with `VN_E_UNSUPPORTED`.
pub const VN_CORE_ABI_VERSION: u32 = (VN_CORE_ABI_MAJOR << 16) | VN_CORE_ABI_MINOR;

/// Connection states (`vn_core_get_state`, `vn_core_pump_out.state`).
pub const VN_CORE_STATE_DISCONNECTED: u32 = 0;
/// Handshake (netcode 1.03) or Hello in flight, waiting for Welcome.
pub const VN_CORE_STATE_CONNECTING: u32 = 1;
/// Session established.
pub const VN_CORE_STATE_IN_SESSION: u32 = 2;
/// A panic was caught; only destroy, state, stats and last_error still work.
pub const VN_CORE_STATE_FAULTED: u32 = 3;

/// `vn_core_config.flags`: allow `vn_core_debug_inject` (tests and the FFI spike only).
pub const VN_CORE_FLAG_ALLOW_FAULT_INJECTION: u32 = 0x1;

/// `vn_core_debug_inject` kind: panic inside the guarded call.
pub const VN_CORE_FAULT_PANIC: u32 = 1;

/// Event kinds (`vn_core_event.kind`).
pub const VN_CORE_EVENT_CONNECTED: u32 = 1;
/// `value` = `VN_CORE_DISCONNECT_*`.
pub const VN_CORE_EVENT_DISCONNECTED: u32 = 2;
/// An entity entered the mirror.
pub const VN_CORE_EVENT_ENTITY_SPAWNED: u32 = 3;
/// An entity left the mirror.
pub const VN_CORE_EVENT_ENTITY_DESPAWNED: u32 = 4;
/// `value` = ownership epoch.
pub const VN_CORE_EVENT_OWNERSHIP_GRANTED: u32 = 5;
/// Ownership withdrawn.
pub const VN_CORE_EVENT_OWNERSHIP_REVOKED: u32 = 6;
/// `value` = error in mm; flag `VN_CORE_EVENT_FLAG_SNAPPED` if it snapped.
pub const VN_CORE_EVENT_CORRECTED: u32 = 7;
/// The adapter lost the entity's handle.
pub const VN_CORE_EVENT_ENTITY_LOST: u32 = 8;
/// `vn_core_event.flags`: the correction snapped.
pub const VN_CORE_EVENT_FLAG_SNAPPED: u32 = 0x1;

/// Disconnect reasons (`value` of `VN_CORE_EVENT_DISCONNECTED`).
pub const VN_CORE_DISCONNECT_REQUESTED: i64 = 1;
/// The session went silent (10 s).
pub const VN_CORE_DISCONNECT_TIMEOUT: i64 = 2;
/// The server kicked the client.
pub const VN_CORE_DISCONNECT_KICKED: i64 = 3;
/// Transport error.
pub const VN_CORE_DISCONNECT_IO: i64 = 4;
/// The core faulted.
pub const VN_CORE_DISCONNECT_FAULTED: i64 = 5;
/// No Welcome (or no handshake progress) within 10 s.
pub const VN_CORE_DISCONNECT_HELLO_TIMEOUT: i64 = 6;
/// The connect token was refused: denied, invalid or expired (ABI 1.1).
pub const VN_CORE_DISCONNECT_DENIED: i64 = 7;
/// The server is draining; reconnect through `auth` later (ABI 1.1).
pub const VN_CORE_DISCONNECT_DRAINED: i64 = 8;
/// The server closed the connection (ABI 1.1).
pub const VN_CORE_DISCONNECT_SERVER_CLOSED: i64 = 9;
/// Length of a connect token (netcode 1.03).
pub const VN_CORE_CONNECT_TOKEN_BYTES: usize = 2048;

/// `vn_core_entity.flags`: this client simulates it.
pub const VN_CORE_ENTITY_OWNED: u32 = 0x1;
/// The client's own avatar (the adapter's local player).
pub const VN_CORE_ENTITY_OWN_AVATAR: u32 = 0x2;
/// Present in the adapter (`handle` valid).
pub const VN_CORE_ENTITY_SPAWNED: u32 = 0x4;

/// Core configuration (input). Fields past `struct_size` take defaults.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct vn_core_config {
    /// `sizeof(vn_core_config)` of the caller.
    pub struct_size: u32,
    /// `VN_CORE_FLAG_*`.
    pub flags: u32,
    /// Fixed interpolation delay in ms; 0 = adaptive (100 ms until jitter is known).
    pub interp_delay_ms: u32,
    /// Owner-update rate in Hz; 0 = the server's rate.
    pub owner_send_hz: u32,
    /// Client build string (UTF-8, <= 64 B); borrowed for the call.
    pub client_build: vn_str,
    /// Optional log sink (any level); must not call back into the core.
    pub log: vn_adapter_log_fn,
    /// Passed to `log`.
    pub log_user: *mut c_void,
}

/// Per-frame input: copy the adapter's `vn_adapter_frame` fields.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_core_pump_in {
    /// `sizeof(vn_core_pump_in)` of the caller.
    pub struct_size: u32,
    /// `VN_FRAME_FLAG_*` of the frame.
    pub frame_flags: u32,
    /// Frame index.
    pub frame_index: u64,
    /// Adapter monotonic time (us).
    pub time_us: u64,
    /// Frame length (us).
    pub dt_us: u32,
    /// 0.
    pub reserved: u32,
}

/// Per-frame summary (output).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_core_pump_out {
    /// Caller sets; callee writes at most this many bytes.
    pub struct_size: u32,
    /// `VN_CORE_STATE_*`.
    pub state: u32,
    /// Newest server tick seen.
    pub server_tick: u32,
    /// Mirrored entities.
    pub entities: u32,
    /// Owned entities.
    pub owned: u32,
    /// Events waiting for `vn_core_events_take`.
    pub events_pending: u32,
    /// Current interpolation delay (ms).
    pub interp_delay_ms: u32,
    /// 0.
    pub reserved: u32,
}

/// Counters (output).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_core_stats {
    /// Caller sets; callee writes at most this many bytes.
    pub struct_size: u32,
    /// `VN_CORE_STATE_*`.
    pub state: u32,
    /// Datagrams received.
    pub datagrams_in: u64,
    /// Datagrams sent.
    pub datagrams_out: u64,
    /// Bytes received.
    pub bytes_in: u64,
    /// Bytes sent.
    pub bytes_out: u64,
    /// Datagrams refused.
    pub decode_errors: u64,
    /// Corrections applied.
    pub corrections: u64,
    /// Corrections that snapped.
    pub snaps: u64,
    /// Adapter spawns.
    pub spawns: u64,
    /// Adapter despawns.
    pub despawns: u64,
    /// Failed adapter calls.
    pub adapter_errors: u64,
    /// Events dropped (queue full).
    pub events_dropped: u64,
    /// Handles the adapter lost.
    pub entities_lost: u64,
    /// Owner updates sent.
    pub owner_updates: u64,
    /// Smoothed RTT (us).
    pub rtt_us: u64,
    /// `VN_CAP_BIT` mask of [ASSUMED] adapter capabilities the core used (ADR-0005 sec. 8).
    pub assumed_caps_used: u64,
}

/// One event (fixed POD; arrays of it are caller-allocated).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_core_event {
    /// `VN_CORE_EVENT_*`.
    pub kind: u32,
    /// `VN_CORE_EVENT_FLAG_*`.
    pub flags: u32,
    /// Wire entity id (0 when not about an entity).
    pub wire_id: u64,
    /// Kind-specific value.
    pub value: i64,
}

/// One mirrored entity (fixed POD; arrays of it are caller-allocated).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_core_entity {
    /// Wire entity id.
    pub wire_id: u64,
    /// Adapter handle (0 if not spawned).
    pub handle: vn_adapter_handle,
    /// `VN_ENTITY_KIND_*`.
    pub kind: u32,
    /// `VN_CORE_ENTITY_*`.
    pub flags: u32,
}

const V1_SIZE_CORE_CONFIG: u32 = 48;
const V1_SIZE_PUMP_IN: u32 = 32;
const V1_SIZE_PUMP_OUT: u32 = 32;
const V1_SIZE_STATS: u32 = 128;

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<vn_core_config>() == V1_SIZE_CORE_CONFIG as usize);
    assert!(size_of::<vn_core_pump_in>() == V1_SIZE_PUMP_IN as usize);
    assert!(size_of::<vn_core_pump_out>() == V1_SIZE_PUMP_OUT as usize);
    assert!(size_of::<vn_core_stats>() == V1_SIZE_STATS as usize);
    assert!(size_of::<vn_core_event>() == 24);
    assert!(size_of::<vn_core_entity>() == 24);
};

type LogCallback = (unsafe extern "C" fn(*mut c_void, u32, vn_str), *mut c_void);

struct Inner {
    core: ClientCore,
    adapter: FfiAdapter,
}

/// Opaque client core handle.
pub struct vn_core {
    thread: ThreadId,
    faulted: Cell<bool>,
    allow_faults: bool,
    log: Option<LogCallback>,
    inner: RefCell<Inner>,
}

impl vn_core {
    fn log(&self, level: u32, msg: &str) {
        if let Some((f, user)) = self.log {
            // SAFETY: host-registered sink and user pointer (documented to outlive the core); `msg` is borrowed for
            // the call only.
            unsafe { f(user, level, vn_str::of(msg)) };
        }
    }
}

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_last_error(msg: impl Into<String>) {
    let msg = msg.into();
    LAST_ERROR.with(|e| {
        if let Ok(mut s) = e.try_borrow_mut() {
            *s = msg;
        }
    });
}

fn fail(status: vn_status, msg: impl Into<String>) -> vn_status {
    set_last_error(msg);
    status
}

fn panic_message(p: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// Contain panics at the boundary (ADR-0001 rev 4 sec. 4 "Client core"): a caught panic faults `core` and returns
/// `VN_E_PANIC`.
fn ffi_guard(core: Option<&vn_core>, f: impl FnOnce() -> vn_status) -> vn_status {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(s) => s,
        Err(payload) => {
            set_last_error(format!(
                "panic caught at the vn_client_core boundary: {}",
                panic_message(&*payload)
            ));
            if let Some(c) = core {
                c.faulted.set(true);
                // Disconnect: drop the transport. No UnwindSafe reasoning about the rest of the state (it is never
                // used again), and a second panic here is contained too.
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    if let Ok(mut i) = c.inner.try_borrow_mut() {
                        i.core.fault();
                    }
                }));
                c.log(VN_LOG_ERROR, "vn-client-core: FAULTED after a caught panic");
            }
            // Dropping the payload could itself panic (a panicking Drop); contain that too.
            let _ = catch_unwind(AssertUnwindSafe(move || drop(payload)));
            VN_E_PANIC
        }
    }
}

/// Resolve and check a core pointer.
///
/// # Safety
/// `core` must be null or a pointer from [`vn_core_create`] not yet passed to [`vn_core_destroy`].
unsafe fn core_ref<'a>(
    core: *const vn_core,
    allow_faulted: bool,
) -> Result<&'a vn_core, vn_status> {
    if core.is_null() {
        return Err(fail(VN_E_INVALID_ARGUMENT, "null core"));
    }
    // SAFETY: by the contract above `core` came from Box::into_raw in vn_core_create and is live; only a shared
    // reference is formed and `thread` is immutable after construction, so the thread check cannot race.
    let c = unsafe { &*core };
    if std::thread::current().id() != c.thread {
        return Err(fail(
            VN_E_WRONG_THREAD,
            "vn_core called from a thread other than its creator",
        ));
    }
    if c.faulted.get() && !allow_faulted {
        return Err(fail(
            VN_E_FAULTED,
            "the core faulted; only destroy, state, stats and last_error work",
        ));
    }
    Ok(c)
}

/// Write `value` into a caller struct whose first field is `u32 struct_size`, up to the caller's size.
///
/// # Safety
/// `out` must be non-null, aligned and point to at least `out.struct_size` writable bytes.
unsafe fn write_sized<T: Copy>(
    out: *mut T,
    mut value: T,
    min: u32,
    set: impl FnOnce(&mut T, u32),
) -> vn_status {
    // SAFETY: contract above: the first field is a readable u32.
    let caller = unsafe { out.cast::<u32>().read() };
    if caller < min {
        return fail(
            VN_E_INVALID_ARGUMENT,
            "output struct_size below the v1.0 size",
        );
    }
    let n = caller.min(size_of::<T>() as u32);
    set(&mut value, n);
    // SAFETY: copies n <= size_of::<T>() bytes from a local into the caller's object of >= n bytes; no overlap.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (&raw const value).cast::<u8>(),
            out.cast::<u8>(),
            n as usize,
        )
    };
    VN_OK
}

macro_rules! try_status {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(s) => return s,
        }
    };
}

/// ABI version of this library (`VN_CORE_ABI_VERSION`); hosts refuse a different major.
#[unsafe(no_mangle)]
pub extern "C" fn vn_core_abi_version() -> u32 {
    VN_CORE_ABI_VERSION
}

/// Symbolic name of a status code (static string; unknown codes read as `VN_E_INTERNAL`).
#[unsafe(no_mangle)]
pub extern "C" fn vn_core_status_name(status: vn_status) -> vn_str {
    vn_str::of(status_name(status))
}

/// Create a core bound to an adapter instance. The adapter table and instance must outlive the core
/// (ADR-0005 sec. 10). Call on the game thread; that thread owns the core.
///
/// # Safety
/// `config` must be null or point to a readable `vn_core_config` (with `struct_size` set); `adapter` and `instance`
/// must come from the same adapter's `vn_adapter_query` and `create`; `out` must point to a writable `vn_core*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_create(
    config: *const vn_core_config,
    adapter: *const vn_adapter_api,
    instance: *mut vn_adapter_instance,
    out: *mut *mut vn_core,
) -> vn_status {
    ffi_guard(None, || {
        if out.is_null() {
            return fail(VN_E_INVALID_ARGUMENT, "null out pointer");
        }
        // SAFETY: `out` is non-null and writable (contract); cleared first so failures leave no stale pointer.
        unsafe { out.write(core::ptr::null_mut()) };
        let mut cfg = CoreConfig::default();
        let (mut flags, mut log) = (0u32, None);
        if !config.is_null() {
            // SAFETY: non-null, readable; the leading u32 tells how much the caller provided.
            let size = unsafe { config.cast::<u32>().read() };
            if size < V1_SIZE_CORE_CONFIG {
                return fail(
                    VN_E_INVALID_ARGUMENT,
                    "vn_core_config.struct_size below the v1.0 size",
                );
            }
            // SAFETY: at least the v1.0 struct is present.
            let c = unsafe { config.read() };
            if c.client_build.len > crate::session::MAX_BUILD_LEN {
                return fail(VN_E_INVALID_ARGUMENT, "client_build longer than 64 bytes");
            }
            // SAFETY: vn_str borrowed for this call (contract); copied below.
            let Some(build) = (unsafe { c.client_build.as_str() }) else {
                return fail(VN_E_INVALID_ARGUMENT, "client_build is not UTF-8");
            };
            cfg = CoreConfig {
                interp_delay_ms: c.interp_delay_ms.min(1000),
                owner_send_hz: c.owner_send_hz.min(60),
                client_build: build.to_owned(),
                rng_seed: None,
            };
            flags = c.flags;
            log = c.log.map(|f| (f, c.log_user));
        }
        // SAFETY: forwarded contract on `adapter` and `instance`.
        let fa = match unsafe { FfiAdapter::new(adapter, instance) } {
            Ok(a) => a,
            Err(e) => return fail(e.0, format!("adapter refused: {e}")),
        };
        let caps = fa.caps();
        if !caps.has(VN_CAP_TRANSFORM_READ) || !caps.has(VN_CAP_TRANSFORM_WRITE) {
            return fail(
                VN_E_UNSUPPORTED,
                "the adapter lacks TRANSFORM_READ/TRANSFORM_WRITE",
            );
        }
        let mut core = ClientCore::new(cfg);
        core.set_adapter_identity(&fa.info().id, &fa.info().version, caps.supported);
        let handle = Box::new(vn_core {
            thread: std::thread::current().id(),
            faulted: Cell::new(false),
            allow_faults: flags & VN_CORE_FLAG_ALLOW_FAULT_INJECTION != 0,
            log,
            inner: RefCell::new(Inner { core, adapter: fa }),
        });
        let assumed = caps.supported & !caps.confirmed;
        for bit in 0..VN_CAP_COUNT_V1 {
            if assumed & cap_bit(bit) != 0 {
                handle.log(
                    VN_LOG_WARN,
                    &format!("vn-client-core: adapter capability {bit} is [ASSUMED]"),
                );
            }
        }
        // SAFETY: `out` checked non-null; ownership moves to the host until vn_core_destroy.
        unsafe { out.write(Box::into_raw(handle)) };
        VN_OK
    })
}

/// Destroy a core (NULL is a no-op). Works in every state, FAULTED included. Not from inside `vn_core_pump`.
///
/// # Safety
/// `core` must be null or a live pointer from [`vn_core_create`], used on its creating thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_destroy(core: *mut vn_core) {
    let _ = ffi_guard(None, || {
        if core.is_null() {
            return VN_OK;
        }
        // SAFETY: forwarded contract; faulted cores may be destroyed.
        let c = try_status!(unsafe { core_ref(core, true) });
        if c.inner.try_borrow_mut().is_err() {
            return fail(VN_E_STATE, "vn_core_destroy called re-entrantly; leaked");
        }
        // SAFETY: same provenance; no other reference outlives this call (single thread, not re-entrant).
        drop(unsafe { Box::from_raw(core) });
        VN_OK
    });
}

/// Withdrawn in ABI 1.1: the plaintext, loopback-only dev wire is gone (ADR-0002: AEAD from the first packet).
/// Always fails: `VN_E_UNSUPPORTED` on a live core (`VN_E_FAULTED` when faulted). Use [`vn_core_connect_token`].
///
/// # Safety
/// `core` as for [`vn_core_destroy`]; `address` is not read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_connect(core: *mut vn_core, address: vn_str) -> vn_status {
    // SAFETY: forwarded contract.
    let c = try_status!(unsafe { core_ref(core, false) });
    let _ = address;
    ffi_guard(Some(c), || {
        fail(
            VN_E_UNSUPPORTED,
            "vn_core_connect (plaintext dev wire) was withdrawn in ABI 1.1: get a connect token from the \
             server's /join and call vn_core_connect_token",
        )
    })
}

/// Start a session with a connect token (`VN_CORE_CONNECT_TOKEN_BYTES` bytes from `auth`'s `/join`, contracts
/// sec. 5.7): netcode 1.03 handshake to the token's server addresses, ChaCha20-Poly1305 from the first packet
/// (ADR-0002). `session_id` is the SessionId `/join` returned with the token (reported in
/// `VN_CORE_EVENT_CONNECTED`; 0 if unknown). The core opens its own non-blocking UDP socket; the handshake starts on
/// the next pump. The token is copied; the caller may wipe its buffer after the call.
///
/// # Safety
/// `core` as for [`vn_core_destroy`]; `token` points to `token_len` readable bytes for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_connect_token(
    core: *mut vn_core,
    token: *const u8,
    token_len: usize,
    session_id: u64,
) -> vn_status {
    // SAFETY: forwarded contract.
    let c = try_status!(unsafe { core_ref(core, false) });
    ffi_guard(Some(c), || {
        if token.is_null() || token_len != VN_CORE_CONNECT_TOKEN_BYTES {
            return fail(
                VN_E_INVALID_ARGUMENT,
                "a connect token is exactly VN_CORE_CONNECT_TOKEN_BYTES (2048) bytes",
            );
        }
        // SAFETY: non-null, `token_len` readable bytes borrowed for this call (contract); copied by the core.
        let bytes = unsafe { core::slice::from_raw_parts(token, token_len) };
        let Ok(mut i) = c.inner.try_borrow_mut() else {
            return fail(VN_E_STATE, "re-entrant call");
        };
        match i.core.connect_token_udp(bytes, session_id) {
            Ok(()) => VN_OK,
            Err(e) => fail(e.status(), e.to_string()),
        }
    })
}

/// End the session (redundant netcode disconnect packets, best effort). Remote entities are despawned on the next
/// pump.
///
/// # Safety
/// As for [`vn_core_destroy`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_disconnect(core: *mut vn_core) -> vn_status {
    // SAFETY: forwarded contract.
    let c = try_status!(unsafe { core_ref(core, false) });
    ffi_guard(Some(c), || {
        let Ok(mut i) = c.inner.try_borrow_mut() else {
            return fail(VN_E_STATE, "re-entrant call");
        };
        i.core.disconnect(DisconnectReason::Requested);
        VN_OK
    })
}

/// The per-frame entry point. Call exactly once per frame **inside the adapter's frame callback** (the safe point),
/// on the game thread; the core calls the adapter only from here.
///
/// # Safety
/// `core` as for [`vn_core_destroy`]; `input` points to a readable `vn_core_pump_in`; `output` is null or points to a
/// writable `vn_core_pump_out` with `struct_size` set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_pump(
    core: *mut vn_core,
    input: *const vn_core_pump_in,
    output: *mut vn_core_pump_out,
) -> vn_status {
    // SAFETY: forwarded contract.
    let c = try_status!(unsafe { core_ref(core, false) });
    ffi_guard(Some(c), || {
        if input.is_null() {
            return fail(VN_E_INVALID_ARGUMENT, "null pump input");
        }
        // SAFETY: non-null and readable (contract); size checked before the full read.
        let size = unsafe { input.cast::<u32>().read() };
        if size < V1_SIZE_PUMP_IN {
            return fail(
                VN_E_INVALID_ARGUMENT,
                "vn_core_pump_in.struct_size below the v1.0 size",
            );
        }
        // SAFETY: at least the v1.0 struct is present.
        let inp = unsafe { input.read() };
        let Ok(mut guard) = c.inner.try_borrow_mut() else {
            return fail(VN_E_STATE, "re-entrant vn_core_pump");
        };
        let i = &mut *guard;
        let pin = PumpInput {
            frame_index: inp.frame_index,
            time_us: inp.time_us,
            dt_us: inp.dt_us,
            world_ready: inp.frame_flags & VN_FRAME_FLAG_WORLD_READY != 0,
        };
        let res = i.core.pump(&mut i.adapter as &mut dyn GameAdapter, &pin);
        if inp.frame_flags & VN_FRAME_FLAG_SHUTDOWN != 0 {
            i.core.disconnect(DisconnectReason::Requested);
        }
        let o = match res {
            Ok(o) => o,
            Err(e) => return fail(e.status(), e.to_string()),
        };
        if output.is_null() {
            return VN_OK;
        }
        let out = vn_core_pump_out {
            struct_size: 0,
            state: o.state,
            server_tick: o.server_tick,
            entities: o.entities,
            owned: o.owned,
            events_pending: o.events_pending,
            interp_delay_ms: o.interp_delay_ms,
            reserved: 0,
        };
        // SAFETY: non-null output with struct_size set (contract).
        unsafe { write_sized(output, out, V1_SIZE_PUMP_OUT, |v, n| v.struct_size = n) }
    })
}

/// Current `VN_CORE_STATE_*` (works when FAULTED).
///
/// # Safety
/// `core` as for [`vn_core_destroy`]; `out` points to a writable `uint32_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_get_state(core: *const vn_core, out: *mut u32) -> vn_status {
    // SAFETY: forwarded contract.
    let c = try_status!(unsafe { core_ref(core, true) });
    ffi_guard(Some(c), || {
        if out.is_null() {
            return fail(VN_E_INVALID_ARGUMENT, "null out");
        }
        let state = if c.faulted.get() {
            VN_CORE_STATE_FAULTED
        } else {
            match c.inner.try_borrow() {
                Ok(i) => i.core.state().to_abi(),
                Err(_) => return fail(VN_E_STATE, "re-entrant call"),
            }
        };
        // SAFETY: non-null, writable (contract).
        unsafe { out.write(state) };
        VN_OK
    })
}

/// Counters (works when FAULTED).
///
/// # Safety
/// `core` as for [`vn_core_destroy`]; `out` points to a writable `vn_core_stats` with `struct_size` set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_get_stats(
    core: *const vn_core,
    out: *mut vn_core_stats,
) -> vn_status {
    // SAFETY: forwarded contract.
    let c = try_status!(unsafe { core_ref(core, true) });
    ffi_guard(Some(c), || {
        if out.is_null() {
            return fail(VN_E_INVALID_ARGUMENT, "null out");
        }
        let Ok(i) = c.inner.try_borrow() else {
            return fail(VN_E_STATE, "re-entrant call");
        };
        let s = i.core.stats();
        let v = vn_core_stats {
            struct_size: 0,
            state: if c.faulted.get() {
                VN_CORE_STATE_FAULTED
            } else {
                i.core.state().to_abi()
            },
            datagrams_in: s.datagrams_in,
            datagrams_out: s.datagrams_out,
            bytes_in: s.bytes_in,
            bytes_out: s.bytes_out,
            decode_errors: s.decode_errors,
            corrections: s.corrections,
            snaps: s.snaps,
            spawns: s.spawns,
            despawns: s.despawns,
            adapter_errors: s.adapter_errors,
            events_dropped: s.events_dropped,
            entities_lost: s.entities_lost,
            owner_updates: s.owner_updates,
            rtt_us: s.rtt_us,
            assumed_caps_used: s.assumed_caps_used,
        };
        // SAFETY: non-null output with struct_size set (contract).
        unsafe { write_sized(out, v, V1_SIZE_STATS, |v, n| v.struct_size = n) }
    })
}

fn event_to_abi(e: Event) -> vn_core_event {
    let mut v = vn_core_event::default();
    match e {
        Event::Connected { session } => {
            v.kind = VN_CORE_EVENT_CONNECTED;
            v.value = i64::try_from(session).unwrap_or(i64::MAX);
        }
        Event::Disconnected { reason } => {
            v.kind = VN_CORE_EVENT_DISCONNECTED;
            v.value = reason.to_abi();
        }
        Event::EntitySpawned { id } => {
            v.kind = VN_CORE_EVENT_ENTITY_SPAWNED;
            v.wire_id = id.get();
        }
        Event::EntityDespawned { id } => {
            v.kind = VN_CORE_EVENT_ENTITY_DESPAWNED;
            v.wire_id = id.get();
        }
        Event::OwnershipGranted { id, epoch } => {
            v.kind = VN_CORE_EVENT_OWNERSHIP_GRANTED;
            v.wire_id = id.get();
            v.value = i64::from(epoch);
        }
        Event::OwnershipRevoked { id } => {
            v.kind = VN_CORE_EVENT_OWNERSHIP_REVOKED;
            v.wire_id = id.get();
        }
        Event::Corrected {
            id,
            error_mm,
            snapped,
        } => {
            v.kind = VN_CORE_EVENT_CORRECTED;
            v.wire_id = id.get();
            v.value = error_mm;
            v.flags = if snapped {
                VN_CORE_EVENT_FLAG_SNAPPED
            } else {
                0
            };
        }
        Event::EntityLost { id } => {
            v.kind = VN_CORE_EVENT_ENTITY_LOST;
            v.wire_id = id.get();
        }
    }
    v
}

/// Move up to `capacity` pending events into the caller's array, oldest first; `*count` = events written.
///
/// # Safety
/// `core` as for [`vn_core_destroy`]; `events` points to `capacity` writable `vn_core_event`s (may be null when
/// `capacity == 0`); `count` points to a writable `uint32_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_events_take(
    core: *mut vn_core,
    events: *mut vn_core_event,
    capacity: u32,
    count: *mut u32,
) -> vn_status {
    // SAFETY: forwarded contract.
    let c = try_status!(unsafe { core_ref(core, true) });
    ffi_guard(Some(c), || {
        if count.is_null() || (capacity > 0 && events.is_null()) {
            return fail(VN_E_INVALID_ARGUMENT, "null events or count");
        }
        let Ok(mut i) = c.inner.try_borrow_mut() else {
            return fail(VN_E_STATE, "re-entrant call");
        };
        let taken = i.core.take_events(capacity as usize);
        for (k, e) in taken.iter().enumerate() {
            // SAFETY: k < taken.len() <= capacity, and `events` has `capacity` writable slots (contract), so the
            // offset stays inside that allocation.
            let slot = unsafe { events.add(k) };
            // SAFETY: `slot` is in bounds and writable (above).
            unsafe { slot.write(event_to_abi(*e)) };
        }
        // SAFETY: non-null, writable (contract). taken.len() <= capacity <= u32::MAX.
        unsafe { count.write(u32::try_from(taken.len()).unwrap_or(capacity)) };
        VN_OK
    })
}

/// Copy the mirrored entities (wire-id order) into the caller's array. `*count` = total entities; returns
/// `VN_E_LIMIT` (after writing `capacity` entries) when the array is too small. `entities` may be null with
/// `capacity == 0` to query the count.
///
/// # Safety
/// `core` as for [`vn_core_destroy`]; `entities` points to `capacity` writable `vn_core_entity`s; `count` to a
/// writable `uint32_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_get_entities(
    core: *const vn_core,
    entities: *mut vn_core_entity,
    capacity: u32,
    count: *mut u32,
) -> vn_status {
    // SAFETY: forwarded contract.
    let c = try_status!(unsafe { core_ref(core, false) });
    ffi_guard(Some(c), || {
        if count.is_null() || (capacity > 0 && entities.is_null()) {
            return fail(VN_E_INVALID_ARGUMENT, "null entities or count");
        }
        let Ok(i) = c.inner.try_borrow() else {
            return fail(VN_E_STATE, "re-entrant call");
        };
        let mut total: u32 = 0;
        for (k, e) in i.core.entities().enumerate() {
            total = total.saturating_add(1);
            if k < capacity as usize {
                let mut flags = 0;
                if e.owned {
                    flags |= VN_CORE_ENTITY_OWNED;
                }
                if e.own_avatar {
                    flags |= VN_CORE_ENTITY_OWN_AVATAR;
                }
                if e.handle.is_some() {
                    flags |= VN_CORE_ENTITY_SPAWNED;
                }
                let v = vn_core_entity {
                    wire_id: e.id.get(),
                    handle: e.handle.unwrap_or(VN_ADAPTER_HANDLE_NONE),
                    kind: e.kind.to_abi(),
                    flags,
                };
                // SAFETY: k < capacity and `entities` has `capacity` writable slots (contract), so the offset stays
                // inside that allocation.
                let slot = unsafe { entities.add(k) };
                // SAFETY: `slot` is in bounds and writable (above).
                unsafe { slot.write(v) };
            }
        }
        // SAFETY: non-null, writable (contract).
        unsafe { count.write(total) };
        if total > capacity { VN_E_LIMIT } else { VN_OK }
    })
}

/// Copy this thread's last error message (UTF-8) into `buffer`, NUL-terminated and truncated to `capacity - 1`
/// bytes; `*length` (if non-null) = the full length without the NUL.
///
/// # Safety
/// `buffer` points to `capacity` writable bytes (may be null when `capacity == 0`); `length` is null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_last_error(
    buffer: *mut c_char,
    capacity: usize,
    length: *mut usize,
) -> vn_status {
    ffi_guard(None, || {
        if capacity > 0 && buffer.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        LAST_ERROR.with(|e| {
            let Ok(s) = e.try_borrow() else {
                return VN_E_STATE;
            };
            if !length.is_null() {
                // SAFETY: non-null, writable (contract).
                unsafe { length.write(s.len()) };
            }
            if capacity > 0 {
                let n = s.len().min(capacity.saturating_sub(1));
                // SAFETY: n < capacity bytes copied into a buffer of `capacity` writable bytes; source and
                // destination cannot overlap (the source is our thread-local).
                unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), buffer.cast::<u8>(), n) };
                // SAFETY: n < capacity, so the offset is inside the caller's buffer.
                let nul = unsafe { buffer.add(n) };
                // SAFETY: in bounds and writable (above).
                unsafe { nul.write(0) };
            }
            VN_OK
        })
    })
}

/// Fault injection for tests and the FFI spike (ADR-0001 follow-up 4). Needs `VN_CORE_FLAG_ALLOW_FAULT_INJECTION`
/// at create, else `VN_E_UNSUPPORTED`. `VN_CORE_FAULT_PANIC` panics inside the guard: the call returns
/// `VN_E_PANIC` and the core is FAULTED.
///
/// # Safety
/// As for [`vn_core_destroy`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_core_debug_inject(core: *mut vn_core, kind: u32) -> vn_status {
    // SAFETY: forwarded contract.
    let c = try_status!(unsafe { core_ref(core, false) });
    ffi_guard(Some(c), || {
        if !c.allow_faults {
            return fail(
                VN_E_UNSUPPORTED,
                "fault injection not enabled for this core",
            );
        }
        match kind {
            VN_CORE_FAULT_PANIC => {
                #[allow(clippy::panic)]
                {
                    panic!("vn_core_debug_inject: deliberate panic");
                }
            }
            _ => fail(VN_E_INVALID_ARGUMENT, "unknown fault kind"),
        }
    })
}
