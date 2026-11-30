// SPDX-License-Identifier: MIT OR Apache-2.0
//! Rust mirror of `abi/vn_adapter.h` v1.1 (ADR-0005; v1.1 appends `natives_file` and the consent entries). Hand-written next to the header and pulled into the crates
//! that speak the ABI with `#[path]`, so there is exactly one Rust definition and no extra crate:
//! `vn-adapter-mock` (implements the table) and `vn-client-core` (calls it).
//!
//! Layout is pinned below with `const` asserts; `abi/tests/layout.c` pins the same numbers on the C side
//! (ADR-0001 rev 4 §3 "CI layout tests with `offsetof` and Rust `const` asserts"). Any change here is a change to the
//! header and needs an ADR-0005 minor (append-only) or major.
#![allow(non_camel_case_types, dead_code)]
#![allow(unsafe_code)] // reading borrowed `vn_str` bytes; every block carries a SAFETY comment.

use core::ffi::{c_char, c_void};
use core::mem::{offset_of, size_of};

/// `int32_t vn_status` (ADR-0005 §4): 0 ok, negative errors.
pub type vn_status = i32;

pub const VN_ADAPTER_ABI_MAJOR: u32 = 1;
pub const VN_ADAPTER_ABI_MINOR: u32 = 1;
pub const VN_ADAPTER_ABI_VERSION: u32 = (VN_ADAPTER_ABI_MAJOR << 16) | VN_ADAPTER_ABI_MINOR;
pub const VN_ADAPTER_QUERY_SYMBOL: &[u8] = b"vn_adapter_query\0";

/// Major of a packed ABI version.
pub const fn abi_major(version: u32) -> u32 {
    version >> 16
}

pub const VN_OK: vn_status = 0;
pub const VN_E_INVALID_ARGUMENT: vn_status = -1;
pub const VN_E_UNSUPPORTED: vn_status = -2;
pub const VN_E_VERSION: vn_status = -3;
pub const VN_E_STATE: vn_status = -4;
pub const VN_E_NOT_SAFE_POINT: vn_status = -5;
pub const VN_E_WRONG_THREAD: vn_status = -6;
pub const VN_E_NOT_FOUND: vn_status = -7;
pub const VN_E_LIMIT: vn_status = -8;
pub const VN_E_PANIC: vn_status = -9;
pub const VN_E_FAULTED: vn_status = -10;
pub const VN_E_IO: vn_status = -11;
pub const VN_E_INTERNAL: vn_status = -12;

/// Symbolic name of a status code (unknown negative codes read as `VN_E_INTERNAL`, ADR-0005 §4).
pub const fn status_name(status: vn_status) -> &'static str {
    match status {
        VN_OK => "VN_OK",
        VN_E_INVALID_ARGUMENT => "VN_E_INVALID_ARGUMENT",
        VN_E_UNSUPPORTED => "VN_E_UNSUPPORTED",
        VN_E_VERSION => "VN_E_VERSION",
        VN_E_STATE => "VN_E_STATE",
        VN_E_NOT_SAFE_POINT => "VN_E_NOT_SAFE_POINT",
        VN_E_WRONG_THREAD => "VN_E_WRONG_THREAD",
        VN_E_NOT_FOUND => "VN_E_NOT_FOUND",
        VN_E_LIMIT => "VN_E_LIMIT",
        VN_E_PANIC => "VN_E_PANIC",
        VN_E_FAULTED => "VN_E_FAULTED",
        VN_E_IO => "VN_E_IO",
        _ => "VN_E_INTERNAL",
    }
}

/// UTF-8 bytes, not NUL-terminated; `ptr` may be null only when `len == 0`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct vn_str {
    pub ptr: *const c_char,
    pub len: usize,
}

impl vn_str {
    /// The empty string.
    pub const EMPTY: vn_str = vn_str {
        ptr: core::ptr::null(),
        len: 0,
    };

    /// Borrow a Rust string. The result is valid as long as `s` is.
    pub const fn of(s: &str) -> vn_str {
        vn_str {
            ptr: s.as_ptr().cast::<c_char>(),
            len: s.len(),
        }
    }

    /// View the bytes as UTF-8; `None` for a null pointer with a length or invalid UTF-8.
    ///
    /// # Safety
    /// `ptr` must be null, or point to `len` readable bytes that stay valid and unmodified for `'a`.
    pub unsafe fn as_str<'a>(&self) -> Option<&'a str> {
        if self.len == 0 {
            return Some("");
        }
        if self.ptr.is_null() {
            return None;
        }
        // SAFETY: the caller guarantees `ptr` points to `len` readable bytes valid for `'a`; null was excluded above.
        let bytes = unsafe { core::slice::from_raw_parts(self.ptr.cast::<u8>(), self.len) };
        core::str::from_utf8(bytes).ok()
    }
}

impl Default for vn_str {
    fn default() -> Self {
        Self::EMPTY
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct vn_vec3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl vn_vec3 {
    pub const ZERO: vn_vec3 = vn_vec3 {
        x: 0.0,
        y: 0.0,
        z: 0.0,
    };
    pub fn is_finite(&self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct vn_quat {
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub w: f32,
}

impl vn_quat {
    pub const IDENTITY: vn_quat = vn_quat {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 1.0,
    };
    pub fn is_finite(&self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite() && self.w.is_finite()
    }
}

impl Default for vn_quat {
    fn default() -> Self {
        Self::IDENTITY
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct vn_transform {
    pub position: vn_vec3,
    pub rotation: vn_quat,
    pub velocity: vn_vec3,
}

impl vn_transform {
    pub fn is_finite(&self) -> bool {
        self.position.is_finite() && self.rotation.is_finite() && self.velocity.is_finite()
    }
}

pub type vn_adapter_handle = u64;
pub const VN_ADAPTER_HANDLE_NONE: vn_adapter_handle = 0;

/// Opaque instance (only ever used behind a pointer).
#[repr(C)]
pub struct vn_adapter_instance {
    _private: [u8; 0],
}

pub type vn_entity_kind = u32;
pub const VN_ENTITY_KIND_PED: vn_entity_kind = 1;
pub const VN_ENTITY_KIND_VEHICLE: vn_entity_kind = 2;
pub const VN_ENTITY_KIND_OBJECT: vn_entity_kind = 3;

pub const VN_SPAWN_FLAG_REMOTE: u32 = 0x1;

pub const VN_FRAME_FLAG_WORLD_READY: u32 = 0x1;
pub const VN_FRAME_FLAG_SHUTDOWN: u32 = 0x2;

pub const VN_LOG_ERROR: u32 = 1;
pub const VN_LOG_WARN: u32 = 2;
pub const VN_LOG_INFO: u32 = 3;
pub const VN_LOG_DEBUG: u32 = 4;

pub type vn_capability = u32;
pub const VN_CAP_ENTITY_PED: vn_capability = 0;
pub const VN_CAP_ENTITY_VEHICLE: vn_capability = 1;
pub const VN_CAP_ENTITY_OBJECT: vn_capability = 2;
pub const VN_CAP_TRANSFORM_READ: vn_capability = 3;
pub const VN_CAP_TRANSFORM_WRITE: vn_capability = 4;
pub const VN_CAP_VELOCITY: vn_capability = 5;
pub const VN_CAP_LOCAL_PLAYER: vn_capability = 6;
pub const VN_CAP_HOST_STEP: vn_capability = 7;
pub const VN_CAP_DETERMINISTIC: vn_capability = 8;
pub const VN_CAP_NATIVES_INVOKE: vn_capability = 9;
pub const VN_CAP_PAIRWISE_NO_COLLISION: vn_capability = 10;
pub const VN_CAP_SCREEN_FADE: vn_capability = 11;
pub const VN_CAP_GROUND_HEIGHT: vn_capability = 12;
pub const VN_CAP_AMBIENT_DENSITY_CONTROL: vn_capability = 13;
pub const VN_CAP_LOCAL_ENTITY_SUPPRESSION: vn_capability = 14;
pub const VN_CAP_DETERMINISTIC_SEEDED_POPULATION: vn_capability = 15;
pub const VN_CAP_COUNT_V1: vn_capability = 16;

/// `VN_CAP_BIT(cap)`; caps ≥ 64 map to 0.
pub const fn cap_bit(cap: vn_capability) -> u64 {
    if cap < 64 { 1u64 << cap } else { 0 }
}

/// Mask of every bit defined in v1.0.
pub const VN_CAP_MASK_V1: u64 = (1u64 << VN_CAP_COUNT_V1) - 1;

pub type vn_provenance = u32;
pub const VN_PROVENANCE_UNKNOWN: vn_provenance = 0;
pub const VN_PROVENANCE_ASSUMED: vn_provenance = 1;
pub const VN_PROVENANCE_CONFIRMED: vn_provenance = 2;

pub type vn_value_type = u32;
pub const VN_VALUE_NONE: vn_value_type = 0;
pub const VN_VALUE_BOOL: vn_value_type = 1;
pub const VN_VALUE_I64: vn_value_type = 2;
pub const VN_VALUE_F64: vn_value_type = 3;
pub const VN_VALUE_VEC3: vn_value_type = 4;
pub const VN_VALUE_STR: vn_value_type = 5;
pub const VN_VALUE_HANDLE: vn_value_type = 6;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_value {
    pub type_: vn_value_type,
    pub reserved: u32,
    pub bits: u64,
    pub vec3: vn_vec3,
    pub str_: vn_str,
}

/// Consent-gated client capabilities (contracts §5.12; v1.1). Numbering [INVENTED].
pub type vn_consent_kind = u32;
pub const VN_CONSENT_MICROPHONE: vn_consent_kind = 1;
pub const VN_CONSENT_CLIPBOARD: vn_consent_kind = 2;
pub const VN_CONSENT_OPEN_URL: vn_consent_kind = 3;
pub const VN_CONSENT_SCREEN_CAPTURE: vn_consent_kind = 4;

/// `VN_CONSENT_KIND_BIT(kind)`; kinds ≥ 32 map to 0.
pub const fn consent_kind_bit(kind: vn_consent_kind) -> u32 {
    if kind < 32 { 1u32 << kind } else { 0 }
}

/// State of a consent prompt (v1.1).
pub type vn_consent_state = u32;
pub const VN_CONSENT_PENDING: vn_consent_state = 0;
pub const VN_CONSENT_GRANTED: vn_consent_state = 1;
pub const VN_CONSENT_DENIED: vn_consent_state = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_consent_request {
    pub struct_size: u32,
    pub kind: vn_consent_kind,
    pub world_id: u64,
    pub resource: vn_str,
    pub world_name: vn_str,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_consent_result {
    pub struct_size: u32,
    pub state: vn_consent_state,
    pub decided_after_us: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_adapter_frame {
    pub struct_size: u32,
    pub flags: u32,
    pub frame_index: u64,
    pub time_us: u64,
    pub dt_us: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_adapter_info {
    pub struct_size: u32,
    pub abi_version: u32,
    pub id: vn_str,
    pub version: vn_str,
    pub game_build: vn_str,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_adapter_caps {
    pub struct_size: u32,
    pub reserved: u32,
    pub supported: u64,
    pub confirmed: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_adapter_cap_info {
    pub struct_size: u32,
    pub provenance: vn_provenance,
    pub source: vn_str,
}

pub type vn_adapter_log_fn =
    Option<unsafe extern "C" fn(user: *mut c_void, level: u32, message: vn_str)>;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct vn_adapter_create_info {
    pub struct_size: u32,
    pub host_abi_version: u32,
    pub seed: u64,
    pub config: vn_str,
    pub log: vn_adapter_log_fn,
    pub log_user: *mut c_void,
}

impl Default for vn_adapter_create_info {
    fn default() -> Self {
        Self {
            struct_size: size_of::<Self>() as u32,
            host_abi_version: VN_ADAPTER_ABI_VERSION,
            seed: 0,
            config: vn_str::EMPTY,
            log: None,
            log_user: core::ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vn_spawn_desc {
    pub struct_size: u32,
    pub kind: vn_entity_kind,
    pub model: u64,
    pub transform: vn_transform,
    pub flags: u32,
    pub reserved: u32,
}

pub type vn_adapter_frame_fn =
    Option<unsafe extern "C" fn(user: *mut c_void, frame: *const vn_adapter_frame)>;

pub type get_info_fn = unsafe extern "C" fn(out: *mut vn_adapter_info) -> vn_status;
pub type create_fn = unsafe extern "C" fn(
    info: *const vn_adapter_create_info,
    out: *mut *mut vn_adapter_instance,
) -> vn_status;
pub type destroy_fn = unsafe extern "C" fn(inst: *mut vn_adapter_instance);
pub type get_capabilities_fn =
    unsafe extern "C" fn(inst: *const vn_adapter_instance, out: *mut vn_adapter_caps) -> vn_status;
pub type get_capability_info_fn = unsafe extern "C" fn(
    inst: *const vn_adapter_instance,
    cap: vn_capability,
    out: *mut vn_adapter_cap_info,
) -> vn_status;
pub type set_frame_callback_fn = unsafe extern "C" fn(
    inst: *mut vn_adapter_instance,
    f: vn_adapter_frame_fn,
    user: *mut c_void,
) -> vn_status;
pub type step_fn = unsafe extern "C" fn(inst: *mut vn_adapter_instance, dt_us: u32) -> vn_status;
pub type entity_spawn_fn = unsafe extern "C" fn(
    inst: *mut vn_adapter_instance,
    desc: *const vn_spawn_desc,
    out: *mut vn_adapter_handle,
) -> vn_status;
pub type entity_despawn_fn =
    unsafe extern "C" fn(inst: *mut vn_adapter_instance, handle: vn_adapter_handle) -> vn_status;
pub type entity_get_transform_fn = unsafe extern "C" fn(
    inst: *mut vn_adapter_instance,
    handle: vn_adapter_handle,
    out: *mut vn_transform,
) -> vn_status;
pub type entity_set_transform_fn = unsafe extern "C" fn(
    inst: *mut vn_adapter_instance,
    handle: vn_adapter_handle,
    transform: *const vn_transform,
) -> vn_status;
pub type get_local_player_fn =
    unsafe extern "C" fn(inst: *mut vn_adapter_instance, out: *mut vn_adapter_handle) -> vn_status;
pub type natives_invoke_fn = unsafe extern "C" fn(
    inst: *mut vn_adapter_instance,
    native_id: u64,
    args: *const vn_value,
    arg_count: u32,
    result: *mut vn_value,
) -> vn_status;

pub type natives_file_fn =
    unsafe extern "C" fn(inst: *const vn_adapter_instance, out: *mut vn_str) -> vn_status;
pub type consent_prompt_fn = unsafe extern "C" fn(
    inst: *mut vn_adapter_instance,
    req: *const vn_consent_request,
    out_ticket: *mut u64,
) -> vn_status;
pub type consent_poll_fn = unsafe extern "C" fn(
    inst: *mut vn_adapter_instance,
    ticket: u64,
    out: *mut vn_consent_result,
) -> vn_status;
pub type consent_indicator_fn =
    unsafe extern "C" fn(inst: *mut vn_adapter_instance, active_mask: u32) -> vn_status;

/// The function table. Append-only within a major (ADR-0005 §2).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct vn_adapter_api {
    pub struct_size: u32,
    pub abi_version: u32,
    pub get_info: Option<get_info_fn>,
    pub create: Option<create_fn>,
    pub destroy: Option<destroy_fn>,
    pub get_capabilities: Option<get_capabilities_fn>,
    pub get_capability_info: Option<get_capability_info_fn>,
    pub set_frame_callback: Option<set_frame_callback_fn>,
    pub step: Option<step_fn>,
    pub entity_spawn: Option<entity_spawn_fn>,
    pub entity_despawn: Option<entity_despawn_fn>,
    pub entity_get_transform: Option<entity_get_transform_fn>,
    pub entity_set_transform: Option<entity_set_transform_fn>,
    pub get_local_player: Option<get_local_player_fn>,
    pub natives_invoke: Option<natives_invoke_fn>,
    // ---- v1.1 ----
    pub natives_file: Option<natives_file_fn>,
    pub consent_prompt: Option<consent_prompt_fn>,
    pub consent_poll: Option<consent_poll_fn>,
    pub consent_indicator: Option<consent_indicator_fn>,
}

/// `vn_adapter_query`.
pub type vn_adapter_query_fn =
    unsafe extern "C" fn(host_abi_version: u32, out: *mut *const vn_adapter_api) -> vn_status;

/// `VN_ADAPTER_HAS(api, field)` for a field at `offset` of `size` bytes.
pub const fn table_has(struct_size: u32, offset: usize, size: usize) -> bool {
    (struct_size as usize) >= offset + size
}

/// v1.0 sizes, used for the "input below v1.0 size is refused" rule (ADR-0005 §2).
pub const V1_SIZE_FRAME: u32 = 32;
pub const V1_SIZE_INFO: u32 = 56;
pub const V1_SIZE_CAPS: u32 = 24;
pub const V1_SIZE_CAP_INFO: u32 = 24;
pub const V1_SIZE_CREATE_INFO: u32 = 48;
pub const V1_SIZE_SPAWN_DESC: u32 = 64;
pub const V1_SIZE_API: u32 = 112;
/// v1.1 sizes (the table and the structs introduced in v1.1).
pub const V1_1_SIZE_API: u32 = 144;
pub const V1_1_SIZE_CONSENT_REQUEST: u32 = 48;
pub const V1_1_SIZE_CONSENT_RESULT: u32 = 16;

/// `VN_ADAPTER_HAS(api, field)` for the v1.1 entries, by table size (callers also check the pointer).
pub const fn table_has_v1_1(struct_size: u32) -> bool {
    struct_size >= V1_1_SIZE_API
}

// ---- layout pins (64-bit targets; the 32-bit layout is not a supported target) -------------------------------------
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<vn_str>() == 16);
    assert!(size_of::<vn_vec3>() == 12);
    assert!(size_of::<vn_quat>() == 16);
    assert!(size_of::<vn_transform>() == 40);
    assert!(offset_of!(vn_transform, rotation) == 12);
    assert!(offset_of!(vn_transform, velocity) == 28);
    assert!(size_of::<vn_value>() == 48);
    assert!(offset_of!(vn_value, bits) == 8);
    assert!(offset_of!(vn_value, vec3) == 16);
    assert!(offset_of!(vn_value, str_) == 32);
    assert!(size_of::<vn_adapter_frame>() == V1_SIZE_FRAME as usize);
    assert!(offset_of!(vn_adapter_frame, frame_index) == 8);
    assert!(offset_of!(vn_adapter_frame, time_us) == 16);
    assert!(offset_of!(vn_adapter_frame, dt_us) == 24);
    assert!(size_of::<vn_adapter_info>() == V1_SIZE_INFO as usize);
    assert!(offset_of!(vn_adapter_info, id) == 8);
    assert!(offset_of!(vn_adapter_info, version) == 24);
    assert!(offset_of!(vn_adapter_info, game_build) == 40);
    assert!(size_of::<vn_adapter_caps>() == V1_SIZE_CAPS as usize);
    assert!(offset_of!(vn_adapter_caps, supported) == 8);
    assert!(offset_of!(vn_adapter_caps, confirmed) == 16);
    assert!(size_of::<vn_adapter_cap_info>() == V1_SIZE_CAP_INFO as usize);
    assert!(offset_of!(vn_adapter_cap_info, source) == 8);
    assert!(size_of::<vn_adapter_create_info>() == V1_SIZE_CREATE_INFO as usize);
    assert!(offset_of!(vn_adapter_create_info, seed) == 8);
    assert!(offset_of!(vn_adapter_create_info, config) == 16);
    assert!(offset_of!(vn_adapter_create_info, log) == 32);
    assert!(offset_of!(vn_adapter_create_info, log_user) == 40);
    assert!(size_of::<vn_spawn_desc>() == V1_SIZE_SPAWN_DESC as usize);
    assert!(offset_of!(vn_spawn_desc, model) == 8);
    assert!(offset_of!(vn_spawn_desc, transform) == 16);
    assert!(offset_of!(vn_spawn_desc, flags) == 56);
    assert!(size_of::<vn_adapter_api>() == V1_1_SIZE_API as usize);
    assert!(offset_of!(vn_adapter_api, get_info) == 8);
    assert!(offset_of!(vn_adapter_api, step) == 56);
    assert!(offset_of!(vn_adapter_api, natives_invoke) == 104);
    assert!(offset_of!(vn_adapter_api, natives_file) == V1_SIZE_API as usize);
    assert!(offset_of!(vn_adapter_api, consent_prompt) == 120);
    assert!(offset_of!(vn_adapter_api, consent_poll) == 128);
    assert!(offset_of!(vn_adapter_api, consent_indicator) == 136);
    assert!(size_of::<vn_consent_request>() == V1_1_SIZE_CONSENT_REQUEST as usize);
    assert!(offset_of!(vn_consent_request, world_id) == 8);
    assert!(offset_of!(vn_consent_request, resource) == 16);
    assert!(offset_of!(vn_consent_request, world_name) == 32);
    assert!(size_of::<vn_consent_result>() == V1_1_SIZE_CONSENT_RESULT as usize);
    assert!(offset_of!(vn_consent_result, decided_after_us) == 8);
    assert!(size_of::<Option<get_info_fn>>() == 8);
};
