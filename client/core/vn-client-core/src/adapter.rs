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
}
