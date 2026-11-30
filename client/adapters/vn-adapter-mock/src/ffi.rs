// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `vn_adapter_api` table of the mock adapter (ADR-0005 §1-§11).
//!
//! Boundary rules implemented here:
//! - every entry point runs inside [`guard`]: a panic is caught, the instance becomes FAULTED and the caller gets
//!   `VN_E_PANIC`; nothing unwinds into C (and an escaping panic would abort, Rust ≥ 1.81);
//! - instances are single-threaded: calls from any thread but the creating one get `VN_E_WRONG_THREAD` before any
//!   interior state is touched;
//! - world functions are legal only while the frame callback runs (`VN_E_NOT_SAFE_POINT`);
//! - re-entrant lifecycle calls from inside the callback get `VN_E_STATE`;
//! - interior mutability (`Cell`/`RefCell`) only, so re-entrant calls from the callback never alias a `&mut`.
#![allow(unsafe_code)] // the C ABI; every unsafe block has a SAFETY comment.

use core::ffi::c_void;
use core::mem::size_of;
use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::thread::ThreadId;

use crate::abi::*;
use crate::config;
use crate::natives::{self, NativeAction, NativeState};
use crate::world::{Kind, MockWorld, Quat, Transform, Vec3, WorldError};

/// Adapter id reported by `get_info`.
pub const ADAPTER_ID: &str = "mock";
/// Adapter version reported by `get_info`.
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use crate::natives::{NATIVE_DEBUG_PANIC, NATIVE_ECHO, NATIVE_ENTITY_COUNT};

/// Capabilities: every one the mock offers is CONFIRMED by construction (it is the mock's own documented behaviour).
const CAPS_SUPPORTED: u64 = cap_bit(VN_CAP_ENTITY_PED)
    | cap_bit(VN_CAP_ENTITY_VEHICLE)
    | cap_bit(VN_CAP_ENTITY_OBJECT)
    | cap_bit(VN_CAP_TRANSFORM_READ)
    | cap_bit(VN_CAP_TRANSFORM_WRITE)
    | cap_bit(VN_CAP_VELOCITY)
    | cap_bit(VN_CAP_LOCAL_PLAYER)
    | cap_bit(VN_CAP_HOST_STEP)
    | cap_bit(VN_CAP_DETERMINISTIC)
    | cap_bit(VN_CAP_NATIVES_INVOKE);
const CAPS_CONFIRMED: u64 = CAPS_SUPPORTED;
const CAP_SOURCE: &str =
    "synthetic: vn-adapter-mock src/world.rs (behaviour defined by this adapter)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Created,
    Running,
    Faulted,
}

type FrameCallback = (
    unsafe extern "C" fn(*mut c_void, *const vn_adapter_frame),
    *mut c_void,
);
type LogCallback = (unsafe extern "C" fn(*mut c_void, u32, vn_str), *mut c_void);

struct Instance {
    thread: ThreadId,
    state: Cell<State>,
    in_callback: Cell<bool>,
    callback: Cell<Option<FrameCallback>>,
    log: Option<LogCallback>,
    world: RefCell<MockWorld>,
    native_result: RefCell<String>,
    natives: RefCell<NativeState>,
    /// Adapter time of the current (or last) frame, for consent timing.
    now_us: Cell<u64>,
}

impl Instance {
    fn log(&self, level: u32, msg: &str) {
        if let Some((f, user)) = self.log {
            // SAFETY: the host registered `f` with `user` at create time (ADR-0005 §10: `user` outlives the
            // registration); `msg` is borrowed for the call only, as vn_adapter_log_fn promises.
            unsafe { f(user, level, vn_str::of(msg)) };
        }
    }
}

fn map_err(e: WorldError) -> vn_status {
    match e {
        WorldError::Invalid => VN_E_INVALID_ARGUMENT,
        WorldError::NotFound => VN_E_NOT_FOUND,
        WorldError::Limit => VN_E_LIMIT,
        WorldError::State => VN_E_STATE,
    }
}

fn to_world(t: &vn_transform) -> Transform {
    Transform {
        position: Vec3 {
            x: t.position.x,
            y: t.position.y,
            z: t.position.z,
        },
        rotation: Quat {
            x: t.rotation.x,
            y: t.rotation.y,
            z: t.rotation.z,
            w: t.rotation.w,
        },
        velocity: Vec3 {
            x: t.velocity.x,
            y: t.velocity.y,
            z: t.velocity.z,
        },
    }
}

fn to_abi(t: &Transform) -> vn_transform {
    vn_transform {
        position: vn_vec3 {
            x: t.position.x,
            y: t.position.y,
            z: t.position.z,
        },
        rotation: vn_quat {
            x: t.rotation.x,
            y: t.rotation.y,
            z: t.rotation.z,
            w: t.rotation.w,
        },
        velocity: vn_vec3 {
            x: t.velocity.x,
            y: t.velocity.y,
            z: t.velocity.z,
        },
    }
}

/// Run `f` with panics contained. A caught panic marks `inst` (if any) FAULTED.
fn guard(inst: Option<&Instance>, f: impl FnOnce() -> vn_status) -> vn_status {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(s) => s,
        Err(_) => {
            if let Some(i) = inst {
                i.state.set(State::Faulted);
                i.in_callback.set(false);
                i.callback.set(None);
            }
            VN_E_PANIC
        }
    }
}

/// Resolve an instance pointer and apply the thread and fault checks (ADR-0005 §6, §11).
///
/// # Safety
/// `inst` must be null or a pointer returned by [`create`] and not yet passed to [`destroy`].
unsafe fn instance<'a>(inst: *const vn_adapter_instance) -> Result<&'a Instance, vn_status> {
    if inst.is_null() {
        return Err(VN_E_INVALID_ARGUMENT);
    }
    // SAFETY: per the contract above `inst` came from `Box::into_raw(Box<Instance>)` in `create` and is live. Only a
    // shared reference is formed; all mutation goes through Cell/RefCell. `thread` is written once at construction,
    // so reading it from a foreign thread is not a data race.
    let i = unsafe { &*inst.cast::<Instance>() };
    if std::thread::current().id() != i.thread {
        return Err(VN_E_WRONG_THREAD);
    }
    if i.state.get() == State::Faulted {
        return Err(VN_E_FAULTED);
    }
    Ok(i)
}

/// [`instance`] plus the safe-point rule for world functions.
///
/// # Safety
/// As for [`instance`].
unsafe fn world_instance<'a>(inst: *const vn_adapter_instance) -> Result<&'a Instance, vn_status> {
    // SAFETY: forwarded contract.
    let i = unsafe { instance(inst) }?;
    if !i.in_callback.get() {
        return Err(VN_E_NOT_SAFE_POINT);
    }
    Ok(i)
}

macro_rules! try_status {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(s) => return s,
        }
    };
}

/// Write an output struct up to the caller's `struct_size` (ADR-0005 §2). `out` is non-null and aligned.
///
/// # Safety
/// `out` must point to a writable `T`-sized object whose first field is `u32 struct_size` set by the caller, and the
/// caller's size must be at least `min_size`.
unsafe fn write_out<T: Copy>(
    out: *mut T,
    mut value: T,
    min_size: u32,
    set_size: impl FnOnce(&mut T, u32),
) -> vn_status {
    // SAFETY: the caller guarantees `out` points to at least a u32 `struct_size` field at offset 0.
    let caller_size = unsafe { out.cast::<u32>().read() };
    if caller_size < min_size {
        return VN_E_INVALID_ARGUMENT;
    }
    let ours = size_of::<T>() as u32;
    let n = caller_size.min(ours);
    set_size(&mut value, n);
    // SAFETY: we copy `n ≤ size_of::<T>()` bytes from a local `T` into the caller's object, which is at least
    // `caller_size ≥ n` bytes long. The regions cannot overlap (one is on our stack).
    unsafe {
        core::ptr::copy_nonoverlapping(
            (&raw const value).cast::<u8>(),
            out.cast::<u8>(),
            n as usize,
        );
    }
    VN_OK
}

unsafe extern "C" fn get_info(out: *mut vn_adapter_info) -> vn_status {
    guard(None, || {
        if out.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        let info = vn_adapter_info {
            struct_size: 0,
            abi_version: VN_ADAPTER_ABI_VERSION,
            id: vn_str::of(ADAPTER_ID),
            version: vn_str::of(ADAPTER_VERSION),
            game_build: vn_str::EMPTY,
        };
        // SAFETY: `out` is non-null; the host provides a vn_adapter_info with struct_size set (header contract).
        unsafe { write_out(out, info, V1_SIZE_INFO, |v, n| v.struct_size = n) }
    })
}

unsafe extern "C" fn create(
    info: *const vn_adapter_create_info,
    out: *mut *mut vn_adapter_instance,
) -> vn_status {
    guard(None, || {
        if info.is_null() || out.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        // SAFETY: `out` is non-null and points to a writable pointer slot (header contract). Clear it first so the
        // host never sees a stale value on failure.
        unsafe { out.write(core::ptr::null_mut()) };
        // SAFETY: `info` is non-null; read only the leading u32 to learn how much the host provided.
        let size = unsafe { info.cast::<u32>().read() };
        if size < V1_SIZE_CREATE_INFO {
            return VN_E_INVALID_ARGUMENT;
        }
        // SAFETY: the host provided at least the v1.0 struct (checked above); we read exactly the v1.0 layout.
        let ci = unsafe { info.read() };
        if abi_major(ci.host_abi_version) != VN_ADAPTER_ABI_MAJOR {
            return VN_E_VERSION;
        }
        if ci.config.len > config::MAX_CONFIG_LEN {
            return VN_E_INVALID_ARGUMENT;
        }
        // SAFETY: vn_str contract: `ptr` points to `len` bytes borrowed for this call; we copy before returning.
        let Some(text) = (unsafe { ci.config.as_str() }).map(str::to_owned) else {
            return VN_E_INVALID_ARGUMENT;
        };
        let cfg = match config::parse(&text) {
            Ok(c) => c,
            Err(e) => {
                if let Some(f) = ci.log {
                    let msg = format!("vn-adapter-mock: config refused: {e}");
                    // SAFETY: host-supplied log callback and user pointer, valid for this call.
                    unsafe { f(ci.log_user, VN_LOG_ERROR, vn_str::of(&msg)) };
                }
                return VN_E_INVALID_ARGUMENT;
            }
        };
        let world = match MockWorld::new(ci.seed, cfg) {
            Ok(w) => w,
            Err(e) => {
                if let Some(f) = ci.log {
                    let msg = format!("vn-adapter-mock: world refused: {e}");
                    // SAFETY: host-supplied log callback and user pointer, valid for this call.
                    unsafe { f(ci.log_user, VN_LOG_ERROR, vn_str::of(&msg)) };
                }
                return VN_E_INVALID_ARGUMENT;
            }
        };
        let inst = Box::new(Instance {
            thread: std::thread::current().id(),
            state: Cell::new(State::Created),
            in_callback: Cell::new(false),
            callback: Cell::new(None),
            log: ci.log.map(|f| (f, ci.log_user)),
            world: RefCell::new(world),
            native_result: RefCell::new(String::new()),
            natives: RefCell::new(NativeState::default()),
            now_us: Cell::new(0),
        });
        inst.log(
            VN_LOG_INFO,
            &format!(
                "vn-adapter-mock {ADAPTER_VERSION} created (seed {})",
                ci.seed
            ),
        );
        // SAFETY: `out` is a valid pointer slot (checked non-null above); ownership of the box moves to the host until
        // it calls `destroy`.
        unsafe { out.write(Box::into_raw(inst).cast::<vn_adapter_instance>()) };
        VN_OK
    })
}

unsafe extern "C" fn destroy(inst: *mut vn_adapter_instance) {
    let _ = guard(None, || {
        if inst.is_null() {
            return VN_OK;
        }
        // SAFETY: `inst` came from `create` and is live (host contract); shared view for the checks only.
        let i = unsafe { &*inst.cast::<Instance>() };
        if std::thread::current().id() != i.thread || i.in_callback.get() {
            // Refuse (and leak rather than free) a destroy from the wrong thread or from inside the callback; the
            // header gives destroy no status, so this is the only safe answer (ADR-0005 §6).
            return VN_E_STATE;
        }
        // SAFETY: same provenance as above; no other reference to the instance outlives this call (single-threaded,
        // not inside the callback), so reclaiming the box is sound.
        drop(unsafe { Box::from_raw(inst.cast::<Instance>()) });
        VN_OK
    });
}

unsafe extern "C" fn get_capabilities(
    inst: *const vn_adapter_instance,
    out: *mut vn_adapter_caps,
) -> vn_status {
    // SAFETY: `instance` documents its contract; the host passes a pointer from `create`.
    let i = try_status!(unsafe { instance(inst) });
    guard(Some(i), || {
        if out.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        let caps = vn_adapter_caps {
            struct_size: 0,
            reserved: 0,
            supported: CAPS_SUPPORTED,
            confirmed: CAPS_CONFIRMED,
        };
        // SAFETY: `out` is non-null and points to a caller-sized vn_adapter_caps (header contract).
        unsafe { write_out(out, caps, V1_SIZE_CAPS, |v, n| v.struct_size = n) }
    })
}

unsafe extern "C" fn get_capability_info(
    inst: *const vn_adapter_instance,
    cap: vn_capability,
    out: *mut vn_adapter_cap_info,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { instance(inst) });
    guard(Some(i), || {
        if out.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        let bit = cap_bit(cap);
        let info = if CAPS_SUPPORTED & bit != 0 {
            vn_adapter_cap_info {
                struct_size: 0,
                provenance: if CAPS_CONFIRMED & bit != 0 {
                    VN_PROVENANCE_CONFIRMED
                } else {
                    VN_PROVENANCE_ASSUMED
                },
                source: vn_str::of(CAP_SOURCE),
            }
        } else {
            vn_adapter_cap_info {
                struct_size: 0,
                provenance: VN_PROVENANCE_UNKNOWN,
                source: vn_str::of("not offered by vn-adapter-mock"),
            }
        };
        // SAFETY: `out` is non-null and caller-sized (header contract).
        unsafe { write_out(out, info, V1_SIZE_CAP_INFO, |v, n| v.struct_size = n) }
    })
}

unsafe extern "C" fn set_frame_callback(
    inst: *mut vn_adapter_instance,
    f: vn_adapter_frame_fn,
    user: *mut c_void,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { instance(inst) });
    guard(Some(i), || {
        if i.in_callback.get() {
            return VN_E_STATE;
        }
        match f {
            Some(f) => {
                i.callback.set(Some((f, user)));
                i.state.set(State::Running);
            }
            None => {
                i.callback.set(None);
                i.state.set(State::Created);
            }
        }
        VN_OK
    })
}

unsafe extern "C" fn step(inst: *mut vn_adapter_instance, dt_us: u32) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { instance(inst) });
    guard(Some(i), || {
        if i.in_callback.get() {
            return VN_E_STATE;
        }
        let info = match i.world.try_borrow_mut() {
            Ok(mut w) => w.advance(dt_us),
            Err(_) => return VN_E_STATE,
        };
        i.now_us.set(info.time_us);
        if let Some((f, user)) = i.callback.get() {
            let frame = vn_adapter_frame {
                struct_size: V1_SIZE_FRAME,
                flags: VN_FRAME_FLAG_WORLD_READY,
                frame_index: info.frame_index,
                time_us: info.time_us,
                dt_us: info.dt_us,
                reserved: 0,
            };
            i.in_callback.set(true);
            // SAFETY: host-registered callback and user pointer (ADR-0005 §10: `user` outlives the registration); the
            // frame is valid for the call. No RefCell borrow is held here, so re-entrant world calls are fine.
            unsafe { f(user, &raw const frame) };
            i.in_callback.set(false);
        }
        VN_OK
    })
}

unsafe extern "C" fn entity_spawn(
    inst: *mut vn_adapter_instance,
    desc: *const vn_spawn_desc,
    out: *mut vn_adapter_handle,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { world_instance(inst) });
    guard(Some(i), || {
        if desc.is_null() || out.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        // SAFETY: `out` is non-null and writable (header contract); cleared so failures never leave a stale handle.
        unsafe { out.write(VN_ADAPTER_HANDLE_NONE) };
        // SAFETY: `desc` is non-null; read the leading struct_size only.
        let size = unsafe { desc.cast::<u32>().read() };
        if size < V1_SIZE_SPAWN_DESC {
            return VN_E_INVALID_ARGUMENT;
        }
        // SAFETY: at least the v1.0 struct is present (checked above).
        let d = unsafe { desc.read() };
        let Some(kind) = Kind::from_abi(d.kind) else {
            return VN_E_INVALID_ARGUMENT;
        };
        let remote = d.flags & VN_SPAWN_FLAG_REMOTE != 0;
        let h = match i.world.try_borrow_mut() {
            Ok(mut w) => match w.spawn(kind, d.model, to_world(&d.transform), remote) {
                Ok(h) => h,
                Err(e) => return map_err(e),
            },
            Err(_) => return VN_E_STATE,
        };
        // SAFETY: `out` checked non-null above.
        unsafe { out.write(h) };
        VN_OK
    })
}

unsafe extern "C" fn entity_despawn(
    inst: *mut vn_adapter_instance,
    handle: vn_adapter_handle,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { world_instance(inst) });
    guard(Some(i), || match i.world.try_borrow_mut() {
        Ok(mut w) => w.despawn(handle).map_or_else(map_err, |()| VN_OK),
        Err(_) => VN_E_STATE,
    })
}

unsafe extern "C" fn entity_get_transform(
    inst: *mut vn_adapter_instance,
    handle: vn_adapter_handle,
    out: *mut vn_transform,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { world_instance(inst) });
    guard(Some(i), || {
        if out.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        let t = match i.world.try_borrow() {
            Ok(w) => match w.transform(handle) {
                Ok(t) => t,
                Err(e) => return map_err(e),
            },
            Err(_) => return VN_E_STATE,
        };
        // SAFETY: `out` is non-null and points to a writable vn_transform (frozen value type).
        unsafe { out.write(to_abi(&t)) };
        VN_OK
    })
}

unsafe extern "C" fn entity_set_transform(
    inst: *mut vn_adapter_instance,
    handle: vn_adapter_handle,
    transform: *const vn_transform,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { world_instance(inst) });
    guard(Some(i), || {
        if transform.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        // SAFETY: `transform` is non-null and points to a readable vn_transform for the call.
        let t = unsafe { transform.read() };
        if !t.is_finite() {
            return VN_E_INVALID_ARGUMENT;
        }
        match i.world.try_borrow_mut() {
            Ok(mut w) => w
                .set_transform(handle, to_world(&t))
                .map_or_else(map_err, |()| VN_OK),
            Err(_) => VN_E_STATE,
        }
    })
}

unsafe extern "C" fn get_local_player(
    inst: *mut vn_adapter_instance,
    out: *mut vn_adapter_handle,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { world_instance(inst) });
    guard(Some(i), || {
        if out.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        let h = match i.world.try_borrow() {
            Ok(w) => w.local_player(),
            Err(_) => return VN_E_STATE,
        };
        // SAFETY: `out` checked non-null.
        unsafe { out.write(h) };
        VN_OK
    })
}

unsafe extern "C" fn natives_invoke(
    inst: *mut vn_adapter_instance,
    native_id: u64,
    args: *const vn_value,
    arg_count: u32,
    result: *mut vn_value,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { world_instance(inst) });
    guard(Some(i), || {
        if result.is_null() || (arg_count > 0 && args.is_null()) || arg_count > 16 {
            return VN_E_INVALID_ARGUMENT;
        }
        let args: &[vn_value] = if arg_count == 0 {
            &[]
        } else {
            // SAFETY: non-null `args` points to `arg_count` values borrowed for the call (header contract).
            unsafe { core::slice::from_raw_parts(args, arg_count as usize) }
        };
        let Some(action) = natives::action(native_id) else {
            return VN_E_NOT_FOUND;
        };
        let mut out = vn_value::default();
        match action {
            NativeAction::Echo => {
                let Some(a) = args.first() else {
                    return VN_E_INVALID_ARGUMENT;
                };
                out = *a;
                if a.type_ == VN_VALUE_STR {
                    // Result strings stay valid until the next call on this instance (ADR-0005 §9): copy into the
                    // instance-owned buffer.
                    // SAFETY: argument string borrowed for this call.
                    let Some(s) = (unsafe { a.str_.as_str() }).map(str::to_owned) else {
                        return VN_E_INVALID_ARGUMENT;
                    };
                    let Ok(mut buf) = i.native_result.try_borrow_mut() else {
                        return VN_E_STATE;
                    };
                    *buf = s;
                    out.str_ = vn_str::of(buf.as_str());
                }
            }
            NativeAction::EntityCount => {
                let n = match i.world.try_borrow() {
                    Ok(w) => w.live(),
                    Err(_) => return VN_E_STATE,
                };
                out.type_ = VN_VALUE_I64;
                out.bits = u64::from(n);
            }
            NativeAction::Noop | NativeAction::Forbidden => {}
            NativeAction::Counter(id) => {
                let Ok(st) = i.natives.try_borrow() else {
                    return VN_E_STATE;
                };
                out.type_ = VN_VALUE_I64;
                out.bits = st.counter(id);
            }
            NativeAction::Calls => {
                let Some(a) = args.first().filter(|a| a.type_ == VN_VALUE_I64) else {
                    return VN_E_INVALID_ARGUMENT;
                };
                let Ok(st) = i.natives.try_borrow() else {
                    return VN_E_STATE;
                };
                out.type_ = VN_VALUE_I64;
                out.bits = st.calls(a.bits);
            }
            NativeAction::DebugPanic => {
                let allowed = i
                    .world
                    .try_borrow()
                    .map(|w| w.config().allow_debug_panic)
                    .unwrap_or(false);
                if !allowed {
                    return VN_E_NOT_FOUND;
                }
                #[allow(clippy::panic)]
                {
                    panic!("vn-adapter-mock: deliberate debug panic (fault-injection test)");
                }
            }
        }
        if let Ok(mut st) = i.natives.try_borrow_mut() {
            st.count(native_id);
        }
        // SAFETY: `result` checked non-null; vn_value is a frozen value type.
        unsafe { result.write(out) };
        VN_OK
    })
}

unsafe extern "C" fn natives_file(inst: *const vn_adapter_instance, out: *mut vn_str) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { instance(inst) });
    guard(Some(i), || {
        if out.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        // SAFETY: `out` is non-null; the file is a static string, valid until the library is unloaded.
        unsafe { out.write(vn_str::of(natives::NATIVES_FILE)) };
        VN_OK
    })
}

fn consent_config(i: &Instance) -> Option<(config::ConsentMode, u32)> {
    i.world
        .try_borrow()
        .ok()
        .map(|w| (w.config().consent, w.config().consent_after_ms))
}

unsafe extern "C" fn consent_prompt(
    inst: *mut vn_adapter_instance,
    req: *const vn_consent_request,
    out_ticket: *mut u64,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { world_instance(inst) });
    guard(Some(i), || {
        if req.is_null() || out_ticket.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        // SAFETY: `req` is non-null; read the leading u32 to learn how much the host provided.
        let size = unsafe { req.cast::<u32>().read() };
        if size < V1_1_SIZE_CONSENT_REQUEST {
            return VN_E_INVALID_ARGUMENT;
        }
        // SAFETY: at least the v1.1 struct is present (checked above).
        let r = unsafe { req.read() };
        if !(VN_CONSENT_MICROPHONE..=VN_CONSENT_SCREEN_CAPTURE).contains(&r.kind) {
            return VN_E_INVALID_ARGUMENT;
        }
        // SAFETY: borrowed strings of the request, valid for this call.
        let (Some(resource), Some(world)) = (unsafe { r.resource.as_str() }, unsafe {
            r.world_name.as_str()
        }) else {
            return VN_E_INVALID_ARGUMENT;
        };
        let Some((mode, _)) = consent_config(i) else {
            return VN_E_STATE;
        };
        if mode == config::ConsentMode::None {
            return VN_E_UNSUPPORTED;
        }
        let Ok(mut st) = i.natives.try_borrow_mut() else {
            return VN_E_STATE;
        };
        let Some(t) = st.prompt(i.now_us.get()) else {
            return VN_E_LIMIT;
        };
        drop(st);
        i.log(
            VN_LOG_INFO,
            &format!(
                "vn-adapter-mock: consent prompt {t}: kind {} for resource {resource:?} of world {world:?} ({:#x})",
                r.kind, r.world_id
            ),
        );
        // SAFETY: `out_ticket` checked non-null.
        unsafe { out_ticket.write(t) };
        VN_OK
    })
}

unsafe extern "C" fn consent_poll(
    inst: *mut vn_adapter_instance,
    ticket: u64,
    out: *mut vn_consent_result,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { world_instance(inst) });
    guard(Some(i), || {
        if out.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        let Some((mode, after_ms)) = consent_config(i) else {
            return VN_E_STATE;
        };
        let Ok(mut st) = i.natives.try_borrow_mut() else {
            return VN_E_STATE;
        };
        let Some((state, after)) = st.poll(ticket, i.now_us.get(), mode, after_ms) else {
            return VN_E_NOT_FOUND;
        };
        drop(st);
        let r = vn_consent_result {
            struct_size: 0,
            state,
            decided_after_us: after,
        };
        // SAFETY: `out` is non-null and caller-sized (header contract).
        unsafe { write_out(out, r, V1_1_SIZE_CONSENT_RESULT, |v, n| v.struct_size = n) }
    })
}

unsafe extern "C" fn consent_indicator(
    inst: *mut vn_adapter_instance,
    active_mask: u32,
) -> vn_status {
    // SAFETY: as in `get_capabilities`.
    let i = try_status!(unsafe { world_instance(inst) });
    guard(Some(i), || {
        let valid = consent_kind_bit(VN_CONSENT_MICROPHONE)
            | consent_kind_bit(VN_CONSENT_CLIPBOARD)
            | consent_kind_bit(VN_CONSENT_OPEN_URL)
            | consent_kind_bit(VN_CONSENT_SCREEN_CAPTURE);
        if active_mask & !valid != 0 {
            return VN_E_INVALID_ARGUMENT;
        }
        let Ok(mut st) = i.natives.try_borrow_mut() else {
            return VN_E_STATE;
        };
        st.set_indicator(active_mask);
        VN_OK
    })
}

/// The table (static, immutable, valid for the library's lifetime; ADR-0005 §1).
pub static API: vn_adapter_api = vn_adapter_api {
    struct_size: size_of::<vn_adapter_api>() as u32,
    abi_version: VN_ADAPTER_ABI_VERSION,
    get_info: Some(get_info),
    create: Some(create),
    destroy: Some(destroy),
    get_capabilities: Some(get_capabilities),
    get_capability_info: Some(get_capability_info),
    set_frame_callback: Some(set_frame_callback),
    step: Some(step),
    entity_spawn: Some(entity_spawn),
    entity_despawn: Some(entity_despawn),
    entity_get_transform: Some(entity_get_transform),
    entity_set_transform: Some(entity_set_transform),
    get_local_player: Some(get_local_player),
    natives_invoke: Some(natives_invoke),
    natives_file: Some(natives_file),
    consent_prompt: Some(consent_prompt),
    consent_poll: Some(consent_poll),
    consent_indicator: Some(consent_indicator),
};

/// Safe Rust access to the table for in-process consumers (no FFI loading needed).
pub fn api() -> &'static vn_adapter_api {
    &API
}

/// The exported query symbol (ADR-0005 §1-§2).
///
/// # Safety
/// `out` must be null or point to a writable `const vn_adapter_api*` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vn_adapter_query(
    host_abi_version: u32,
    out: *mut *const vn_adapter_api,
) -> vn_status {
    guard(None, || {
        if out.is_null() {
            return VN_E_INVALID_ARGUMENT;
        }
        if abi_major(host_abi_version) != VN_ADAPTER_ABI_MAJOR {
            // SAFETY: `out` is non-null and writable (contract above).
            unsafe { out.write(core::ptr::null()) };
            return VN_E_VERSION;
        }
        // SAFETY: as above; `API` is a static, so the pointer stays valid until the library is unloaded.
        unsafe { out.write(&raw const API) };
        VN_OK
    })
}
