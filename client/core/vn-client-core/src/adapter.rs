// SPDX-License-Identifier: MIT OR Apache-2.0
//! The core's view of a Game Adapter (ADR-0005).
//!
//! [`GameAdapter`] is what the session logic calls; [`FfiAdapter`] implements it over a `vn_adapter_api` table and
//! instance (the C ABI path used by `vn_core_pump`). Rust consumers such as `vn-bot` may implement [`GameAdapter`]
//! directly and skip the FFI. Every method is a world function: it is only called inside `pump`, which the host runs
//! inside the adapter's frame callback (the safe point, ADR-0005 §5).
#![allow(unsafe_code)] // calls through the C function table; every block has a SAFETY comment.

use core::mem::size_of;

use crate::abi::*;
use crate::math::Transform;

/// Adapter-issued entity handle (`vn_adapter_handle`, never 0 when valid).
pub type Handle = u64;

/// Entity kinds (`VN_ENTITY_KIND_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntityKind {
    /// A character.
    Ped,
    /// A vehicle.
    Vehicle,
    /// A prop.
    Object,
}

impl EntityKind {
    /// From the ABI / wire value.
    pub fn from_abi(v: u32) -> Option<EntityKind> {
        match v {
            VN_ENTITY_KIND_PED => Some(EntityKind::Ped),
            VN_ENTITY_KIND_VEHICLE => Some(EntityKind::Vehicle),
            VN_ENTITY_KIND_OBJECT => Some(EntityKind::Object),
            _ => None,
        }
    }
    /// To the ABI / wire value.
    pub fn to_abi(self) -> u32 {
        match self {
            EntityKind::Ped => VN_ENTITY_KIND_PED,
            EntityKind::Vehicle => VN_ENTITY_KIND_VEHICLE,
            EntityKind::Object => VN_ENTITY_KIND_OBJECT,
        }
    }
    /// The capability that gates spawning this kind.
    pub fn capability(self) -> vn_capability {
        match self {
            EntityKind::Ped => VN_CAP_ENTITY_PED,
            EntityKind::Vehicle => VN_CAP_ENTITY_VEHICLE,
            EntityKind::Object => VN_CAP_ENTITY_OBJECT,
        }
    }
}

/// Capability masks (ADR-0005 §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Caps {
    /// Offered.
    pub supported: u64,
    /// Offered and [CONFIRMED]; `supported & !confirmed` is [ASSUMED].
    pub confirmed: u64,
}

impl Caps {
    /// The capability is offered.
    pub fn has(&self, cap: vn_capability) -> bool {
        self.supported & cap_bit(cap) != 0
    }
    /// Offered but only [ASSUMED].
    pub fn assumed(&self, cap: vn_capability) -> bool {
        self.has(cap) && self.confirmed & cap_bit(cap) == 0
    }
}

/// An adapter call failed with this `vn_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterError(pub vn_status);

impl core::fmt::Display for AdapterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "adapter call failed: {} ({})",
            status_name(self.0),
            self.0
        )
    }
}

/// A native argument or result (`vn_value`, ADR-0005 §9), owned on the Rust side.
#[derive(Debug, Clone, PartialEq)]
pub enum NativeValue {
    /// `VN_VALUE_NONE`.
    None,
    /// `VN_VALUE_BOOL`.
    Bool(bool),
    /// `VN_VALUE_I64`.
    I64(i64),
    /// `VN_VALUE_F64`.
    F64(f64),
    /// `VN_VALUE_VEC3`.
    Vec3([f32; 3]),
    /// `VN_VALUE_STR` (copied out of the adapter at once).
    Str(String),
    /// `VN_VALUE_HANDLE` (never handed to script code).
    Handle(u64),
}

/// A consent-gated client capability (`VN_CONSENT_*`, contracts §5.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsentKind {
    /// Microphone.
    Microphone,
    /// Clipboard.
    Clipboard,
    /// Open a URL outside the game.
    OpenUrl,
    /// Screen capture.
    ScreenCapture,
}

impl ConsentKind {
    /// The ABI value.
    pub fn to_abi(self) -> vn_consent_kind {
        match self {
            ConsentKind::Microphone => VN_CONSENT_MICROPHONE,
            ConsentKind::Clipboard => VN_CONSENT_CLIPBOARD,
            ConsentKind::OpenUrl => VN_CONSENT_OPEN_URL,
            ConsentKind::ScreenCapture => VN_CONSENT_SCREEN_CAPTURE,
        }
    }
    /// The `VN_CONSENT_KIND_BIT` of this kind.
    pub fn bit(self) -> u32 {
        consent_kind_bit(self.to_abi())
    }
}

/// The state of a consent prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentPoll {
    /// Still up.
    Pending,
    /// Confirmed after `after_us` from the prompt becoming visible.
    Granted {
        /// Decision latency the adapter measured.
        after_us: u64,
    },
    /// Refused, dismissed or impossible.
    Denied,
}

/// Most native arguments (the mock's bound; ADR-0005 §9 leaves it to the adapter) [INVENTED].
pub const MAX_NATIVE_ARGS: usize = 16;

/// World functions the core needs.
pub trait GameAdapter {
    /// Capability masks.
    fn caps(&self) -> Caps;
    /// Spawn an entity (`remote`: network-driven).
    fn spawn(
        &mut self,
        kind: EntityKind,
        model: u64,
        t: &Transform,
        remote: bool,
    ) -> Result<Handle, AdapterError>;
    /// Despawn an entity.
    fn despawn(&mut self, h: Handle) -> Result<(), AdapterError>;
    /// Read a transform.
    fn get_transform(&mut self, h: Handle) -> Result<Transform, AdapterError>;
    /// Place an entity.
    fn set_transform(&mut self, h: Handle, t: &Transform) -> Result<(), AdapterError>;
    /// The local player's ped.
    fn local_player(&mut self) -> Result<Handle, AdapterError>;
    /// The adapter's natives file (ADR-0006 §7, adapter ABI v1.1). Default: none.
    fn natives_file(&self) -> Result<String, AdapterError> {
        Err(AdapterError(VN_E_UNSUPPORTED))
    }
    /// Invoke a native by its adapter id (ADR-0005 §9; a world function). Default: unsupported.
    fn natives_invoke(
        &mut self,
        _id: u64,
        _args: &[NativeValue],
    ) -> Result<NativeValue, AdapterError> {
        Err(AdapterError(VN_E_UNSUPPORTED))
    }
    /// Show a consent prompt (adapter ABI v1.1; a world function); returns its ticket. Default: cannot prompt.
    fn consent_prompt(
        &mut self,
        _kind: ConsentKind,
        _world_id: u64,
        _resource: &str,
        _world_name: &str,
    ) -> Result<u64, AdapterError> {
        Err(AdapterError(VN_E_UNSUPPORTED))
    }
    /// Poll a consent prompt. Default: unsupported.
    fn consent_poll(&mut self, _ticket: u64) -> Result<ConsentPoll, AdapterError> {
        Err(AdapterError(VN_E_UNSUPPORTED))
    }
    /// Show which consent kinds are in use (mask of [`ConsentKind::bit`]). Default: unsupported.
    fn consent_indicator(&mut self, _mask: u32) -> Result<(), AdapterError> {
        Err(AdapterError(VN_E_UNSUPPORTED))
    }
}

/// Identity of an adapter (from `get_info`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdapterInfo {
    /// Adapter id.
    pub id: String,
    /// Adapter version.
    pub version: String,
    /// Packed ABI version.
    pub abi_version: u32,
}

/// [`GameAdapter`] over the C table. Holds borrowed pointers whose lifetime the host guarantees (ADR-0005 §10: the
/// core never outlives the instance it drives).
#[derive(Debug)]
pub struct FfiAdapter {
    api: *const vn_adapter_api,
    inst: *mut vn_adapter_instance,
    size: u32,
    caps: Caps,
    info: AdapterInfo,
}

// SAFETY: FfiAdapter is only a pair of pointers. It is moved into the core at creation and used only on the game
// thread (the core enforces its creating thread on every entry point, see ffi.rs), so sending the value between
// threads before first use cannot race; the adapter itself enforces its own thread rule too.
unsafe impl Send for FfiAdapter {}

macro_rules! require_fn {
    ($api:expr, $field:ident) => {
        match $api.$field {
            Some(f) => f,
            None => return Err(AdapterError(VN_E_UNSUPPORTED)),
        }
    };
}

impl FfiAdapter {
    /// Validate a table and instance (major, size, mandatory entries) and read info and capabilities.
    ///
    /// # Safety
    /// `api` must be null or point to a `vn_adapter_api` that stays valid while the result lives; `inst` must be null
    /// or a live instance created by that table, used from the calling thread.
    pub unsafe fn new(
        api: *const vn_adapter_api,
        inst: *mut vn_adapter_instance,
    ) -> Result<FfiAdapter, AdapterError> {
        if api.is_null() || inst.is_null() {
            return Err(AdapterError(VN_E_INVALID_ARGUMENT));
        }
        // SAFETY: non-null, valid for reads by the contract above; the two leading u32 fields exist in every
        // version of the table.
        let head = unsafe { api.cast::<[u32; 2]>().read() };
        let (size, version) = (head[0], head[1]);
        if abi_major(version) != VN_ADAPTER_ABI_MAJOR {
            return Err(AdapterError(VN_E_VERSION));
        }
        if size < V1_SIZE_API {
            return Err(AdapterError(VN_E_INVALID_ARGUMENT));
        }
        // SAFETY: at least the v1.0 table is present (checked above).
        let table = unsafe { &*api };
        for present in [
            table.get_info.is_some(),
            table.get_capabilities.is_some(),
            table.entity_spawn.is_some(),
            table.entity_despawn.is_some(),
            table.entity_get_transform.is_some(),
            table.entity_set_transform.is_some(),
        ] {
            if !present {
                return Err(AdapterError(VN_E_UNSUPPORTED));
            }
        }
        let get_info = require_fn!(table, get_info);
        let get_caps = require_fn!(table, get_capabilities);
        let mut info = vn_adapter_info {
            struct_size: size_of::<vn_adapter_info>() as u32,
            ..Default::default()
        };
        // SAFETY: valid out struct with struct_size set; get_info is instance-free.
        let s = unsafe { get_info(&raw mut info) };
        if s != VN_OK {
            return Err(AdapterError(s));
        }
        let mut caps = vn_adapter_caps {
            struct_size: size_of::<vn_adapter_caps>() as u32,
            ..Default::default()
        };
        // SAFETY: live instance (contract above) and a valid out struct.
        let s = unsafe { get_caps(inst, &raw mut caps) };
        if s != VN_OK {
            return Err(AdapterError(s));
        }
        // SAFETY: info strings are static in the adapter until unload (ADR-0005 §10); copied here.
        let id = unsafe { info.id.as_str() }.unwrap_or("?").to_owned();
        // SAFETY: as above.
        let version_s = unsafe { info.version.as_str() }.unwrap_or("?").to_owned();
        Ok(FfiAdapter {
            api,
            inst,
            size,
            caps: Caps {
                supported: caps.supported & VN_CAP_MASK_V1,
                confirmed: caps.confirmed & caps.supported & VN_CAP_MASK_V1,
            },
            info: AdapterInfo {
                id,
                version: version_s,
                abi_version: info.abi_version,
            },
        })
    }

    /// Adapter identity.
    pub fn info(&self) -> &AdapterInfo {
        &self.info
    }

    fn table(&self) -> &vn_adapter_api {
        // SAFETY: validated in `new`; the host keeps the table alive while the core lives (ADR-0005 §10).
        unsafe { &*self.api }
    }

    /// The table has the v1.1 entries (natives file, consent); each is still checked for NULL.
    pub fn has_v1_1(&self) -> bool {
        table_has_v1_1(self.size)
    }

    /// A copy of the table pointer and instance (for the natives and consent hosts, which call the same adapter
    /// at the same safe point).
    pub fn raw(&self) -> (*const vn_adapter_api, *mut vn_adapter_instance) {
        (self.api, self.inst)
    }
}

macro_rules! require_v1_1 {
    ($self:expr, $field:ident) => {
        if !$self.has_v1_1() {
            return Err(AdapterError(VN_E_UNSUPPORTED));
        }
        let $field = require_fn!($self.table(), $field);
    };
}

/// Borrowed `vn_value`s for one call; owns nothing (the strings live in the caller's `args`).
fn to_vn_values(args: &[NativeValue]) -> Result<Vec<vn_value>, AdapterError> {
    if args.len() > MAX_NATIVE_ARGS {
        return Err(AdapterError(VN_E_INVALID_ARGUMENT));
    }
    args.iter()
        .map(|a| {
            let mut v = vn_value::default();
            match a {
                NativeValue::None => v.type_ = VN_VALUE_NONE,
                NativeValue::Bool(b) => {
                    v.type_ = VN_VALUE_BOOL;
                    v.bits = u64::from(*b);
                }
                NativeValue::I64(n) => {
                    v.type_ = VN_VALUE_I64;
                    v.bits = u64::from_ne_bytes(n.to_ne_bytes());
                }
                NativeValue::F64(x) => {
                    if !x.is_finite() {
                        return Err(AdapterError(VN_E_INVALID_ARGUMENT));
                    }
                    v.type_ = VN_VALUE_F64;
                    v.bits = x.to_bits();
                }
                NativeValue::Vec3([x, y, z]) => {
                    v.type_ = VN_VALUE_VEC3;
                    v.vec3 = vn_vec3 {
                        x: *x,
                        y: *y,
                        z: *z,
                    };
                    if !v.vec3.is_finite() {
                        return Err(AdapterError(VN_E_INVALID_ARGUMENT));
                    }
                }
                NativeValue::Str(s) => {
                    v.type_ = VN_VALUE_STR;
                    v.str_ = vn_str::of(s);
                }
                NativeValue::Handle(h) => {
                    v.type_ = VN_VALUE_HANDLE;
                    v.bits = *h;
                }
            }
            Ok(v)
        })
        .collect()
}

/// Copy a native result out of the adapter (strings are valid only until the next call on the instance).
///
/// # Safety
/// A `VN_VALUE_STR` result's `str_` must point to `len` readable bytes (ADR-0005 §9).
unsafe fn from_vn_value(v: &vn_value) -> Result<NativeValue, AdapterError> {
    Ok(match v.type_ {
        VN_VALUE_NONE => NativeValue::None,
        VN_VALUE_BOOL => match v.bits {
            0 => NativeValue::Bool(false),
            1 => NativeValue::Bool(true),
            _ => return Err(AdapterError(VN_E_INTERNAL)),
        },
        VN_VALUE_I64 => NativeValue::I64(i64::from_ne_bytes(v.bits.to_ne_bytes())),
        VN_VALUE_F64 => {
            let x = f64::from_bits(v.bits);
            if !x.is_finite() {
                return Err(AdapterError(VN_E_INTERNAL));
            }
            NativeValue::F64(x)
        }
        VN_VALUE_VEC3 => {
            if !v.vec3.is_finite() {
                return Err(AdapterError(VN_E_INTERNAL));
            }
            NativeValue::Vec3([v.vec3.x, v.vec3.y, v.vec3.z])
        }
        VN_VALUE_STR => {
            // SAFETY: forwarded contract; the bytes are copied before returning.
            let s = unsafe { v.str_.as_str() }.ok_or(AdapterError(VN_E_INTERNAL))?;
            NativeValue::Str(s.to_owned())
        }
        VN_VALUE_HANDLE => NativeValue::Handle(v.bits),
        _ => return Err(AdapterError(VN_E_INTERNAL)),
    })
}

fn check(s: vn_status) -> Result<(), AdapterError> {
    if s == VN_OK {
        Ok(())
    } else {
        Err(AdapterError(s))
    }
}

impl GameAdapter for FfiAdapter {
    fn caps(&self) -> Caps {
        self.caps
    }

    fn spawn(
        &mut self,
        kind: EntityKind,
        model: u64,
        t: &Transform,
        remote: bool,
    ) -> Result<Handle, AdapterError> {
        let f = require_fn!(self.table(), entity_spawn);
        let desc = vn_spawn_desc {
            struct_size: size_of::<vn_spawn_desc>() as u32,
            kind: kind.to_abi(),
            model,
            transform: (*t).into(),
            flags: if remote { VN_SPAWN_FLAG_REMOTE } else { 0 },
            reserved: 0,
        };
        let mut h: vn_adapter_handle = VN_ADAPTER_HANDLE_NONE;
        // SAFETY: live instance; `desc` and `h` are valid for the call; called inside pump (safe point).
        check(unsafe { f(self.inst, &raw const desc, &raw mut h) })?;
        if h == VN_ADAPTER_HANDLE_NONE {
            return Err(AdapterError(VN_E_INTERNAL));
        }
        Ok(h)
    }

    fn despawn(&mut self, h: Handle) -> Result<(), AdapterError> {
        let f = require_fn!(self.table(), entity_despawn);
        // SAFETY: live instance; handle by value.
        check(unsafe { f(self.inst, h) })
    }

    fn get_transform(&mut self, h: Handle) -> Result<Transform, AdapterError> {
        let f = require_fn!(self.table(), entity_get_transform);
        let mut out = vn_transform::default();
        // SAFETY: live instance; valid out slot.
        check(unsafe { f(self.inst, h, &raw mut out) })?;
        let t = Transform::from(out);
        if !t.is_finite() {
            return Err(AdapterError(VN_E_INTERNAL));
        }
        Ok(t)
    }

    fn set_transform(&mut self, h: Handle, t: &Transform) -> Result<(), AdapterError> {
        let f = require_fn!(self.table(), entity_set_transform);
        let v: vn_transform = (*t).into();
        // SAFETY: live instance; `v` valid for the call.
        check(unsafe { f(self.inst, h, &raw const v) })
    }

    fn local_player(&mut self) -> Result<Handle, AdapterError> {
        let f = require_fn!(self.table(), get_local_player);
        let mut h: vn_adapter_handle = VN_ADAPTER_HANDLE_NONE;
        // SAFETY: live instance; valid out slot.
        check(unsafe { f(self.inst, &raw mut h) })?;
        if h == VN_ADAPTER_HANDLE_NONE {
            return Err(AdapterError(VN_E_NOT_FOUND));
        }
        Ok(h)
    }

    fn natives_file(&self) -> Result<String, AdapterError> {
        require_v1_1!(self, natives_file);
        let mut out = vn_str::EMPTY;
        // SAFETY: live instance; valid out slot.
        check(unsafe { natives_file(self.inst, &raw mut out) })?;
        // SAFETY: the file is static in the adapter until unload (header contract); copied here.
        let text = unsafe { out.as_str() }.ok_or(AdapterError(VN_E_INTERNAL))?;
        Ok(text.to_owned())
    }

    fn natives_invoke(
        &mut self,
        id: u64,
        args: &[NativeValue],
    ) -> Result<NativeValue, AdapterError> {
        let f = require_fn!(self.table(), natives_invoke);
        let raw = to_vn_values(args)?;
        let n = u32::try_from(raw.len()).map_err(|_| AdapterError(VN_E_INVALID_ARGUMENT))?;
        let mut out = vn_value::default();
        let ptr = if raw.is_empty() {
            core::ptr::null()
        } else {
            raw.as_ptr()
        };
        // SAFETY: live instance; `raw` (and the strings in `args` it borrows) outlive the call; valid result slot.
        check(unsafe { f(self.inst, id, ptr, n, &raw mut out) })?;
        // SAFETY: the adapter wrote a valid vn_value whose string (if any) is valid until the next call.
        unsafe { from_vn_value(&out) }
    }

    fn consent_prompt(
        &mut self,
        kind: ConsentKind,
        world_id: u64,
        resource: &str,
        world_name: &str,
    ) -> Result<u64, AdapterError> {
        require_v1_1!(self, consent_prompt);
        let req = vn_consent_request {
            struct_size: size_of::<vn_consent_request>() as u32,
            kind: kind.to_abi(),
            world_id,
            resource: vn_str::of(resource),
            world_name: vn_str::of(world_name),
        };
        let mut ticket = 0u64;
        // SAFETY: live instance; `req` and its borrowed strings outlive the call; valid out slot.
        check(unsafe { consent_prompt(self.inst, &raw const req, &raw mut ticket) })?;
        if ticket == 0 {
            return Err(AdapterError(VN_E_INTERNAL));
        }
        Ok(ticket)
    }

    fn consent_poll(&mut self, ticket: u64) -> Result<ConsentPoll, AdapterError> {
        require_v1_1!(self, consent_poll);
        let mut r = vn_consent_result {
            struct_size: size_of::<vn_consent_result>() as u32,
            ..Default::default()
        };
        // SAFETY: live instance; valid out struct with struct_size set.
        check(unsafe { consent_poll(self.inst, ticket, &raw mut r) })?;
        Ok(match r.state {
            VN_CONSENT_PENDING => ConsentPoll::Pending,
            VN_CONSENT_GRANTED => ConsentPoll::Granted {
                after_us: r.decided_after_us,
            },
            // DENIED, and any value this core does not know (fail closed).
            _ => ConsentPoll::Denied,
        })
    }

    fn consent_indicator(&mut self, mask: u32) -> Result<(), AdapterError> {
        require_v1_1!(self, consent_indicator);
        // SAFETY: live instance.
        check(unsafe { consent_indicator(self.inst, mask) })
    }
}
