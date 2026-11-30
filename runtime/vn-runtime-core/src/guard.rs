// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runtime-side checks in front of embedder hosts (contracts §5.3, §5.12, ADR-0004 §h).
//!
//! The generated binding (`vn_api::bind::call`) has already decoded and validated every argument against the IDL
//! when a guard runs; the interface itself was only bound if the resource holds its capability. Guards add what the
//! IDL cannot say: which namespace or destination *this* resource may reach (`kv:<res>/<prefix>`, the HTTP
//! allow-list, per-method plugin grants) and the executor's event-bus rules for network emits (declared schema,
//! direction, rate). A refused call never reaches the embedder's host.
//!
//! Functions without a WIT error type (net emits) report a refusal through the VM's [`Raise`] slot: the binding raises
//! it as a script error right after the call returns.

use core::cell::RefCell;
use std::rc::{Rc, Weak};

use vn_api::http::http as vhttp;
use vn_api::kv::kv as vkv;
use vn_api::net::{client as vnetc, server as vnets};
use vn_api::services::plugins as vplugins;
use vn_api::support::{HostFuture, Val};
use vn_api::types::core as vcore;
use vn_api::types::server as vserver;
use vn_types::{EntityId, PlayerId, ResourceId, SpaceId, SpaceKind, SpaceRef};

use crate::calls::ready;
use crate::capability::{Capability, EffectiveCaps};
use crate::error::{ErrorKind, VnError};
use crate::events::NetTarget;
use crate::host::{CallerContext, check_header, parse_destination};
use crate::idl::val_to_value;
use crate::value::Value;

/// A VM's slot for runtime errors raised by guards and runtime hosts during one host call.
#[derive(Debug, Clone, Default)]
pub struct Raise(Rc<RefCell<Option<VnError>>>);

impl Raise {
    /// A fresh, empty slot.
    pub fn new() -> Self {
        Self::default()
    }
    /// Records an error (the first one of a call wins).
    pub fn set(&self, e: VnError) {
        let mut s = self.0.borrow_mut();
        if s.is_none() {
            *s = Some(e);
        }
    }
    /// Takes the recorded error.
    pub fn take(&self) -> Option<VnError> {
        self.0.borrow_mut().take()
    }
}

/// The executor's network policy (event-bus checks), implemented by the executor.
pub trait NetPolicy {
    /// A server → client emit: declared `sim->client`/`service->client` schema of the sender, target rules, payload
    /// validation and the per-resource rate.
    fn check_emit(
        &self,
        ctx: &CallerContext,
        target: &NetTarget,
        schema: &str,
        payload: &Value,
    ) -> Result<(), VnError>;
    /// A client → server emit: declared `client->*` schema of the sender, validation, and its rate and burst
    /// ("dropped locally above its rate/burst").
    fn check_client_emit(
        &self,
        ctx: &CallerContext,
        schema: &str,
        payload: &Value,
    ) -> Result<(), VnError>;
}

fn space_ref(s: &vserver::SpaceRef) -> Result<SpaceRef, VnError> {
    let kind = match s.kind {
        vserver::SpaceKind::Base => SpaceKind::Base,
        vserver::SpaceKind::Layer => SpaceKind::Layer,
        vserver::SpaceKind::Interior => SpaceKind::Interior,
        vserver::SpaceKind::Instance => SpaceKind::Instance,
        _ => return Err(VnError::validation("unknown space kind")),
    };
    let id = SpaceId::new(s.id.0).map_err(|e| VnError::validation(e.to_string()))?;
    SpaceRef::new(id, kind).map_err(|e| VnError::validation(e.to_string()))
}

// ------------------------------------------------------------------------------------------------------------------
// P9 KV: own namespace needs `kv`, another's `kv:<res>/<prefix>:r|rw`
// ------------------------------------------------------------------------------------------------------------------

/// Checks the namespace of every KV call.
pub struct KvGuard {
    /// The embedder's KV.
    pub inner: Rc<dyn vkv::Host<CallerContext>>,
    /// The calling resource's capabilities.
    pub caps: EffectiveCaps,
}

impl KvGuard {
    fn allowed(&self, ctx: &CallerContext, of: Option<&str>, key: &str, write: bool) -> bool {
        match of {
            Some(owner) if owner != ctx.resource().as_str() => {
                ResourceId::new(owner).is_ok_and(|o| self.caps.allows_foreign_kv(&o, key, write))
            }
            _ => self.caps.has(&Capability::Kv),
        }
    }
}

impl vkv::Host<CallerContext> for KvGuard {
    fn get(
        &self,
        ctx: &CallerContext,
        key: vkv::KvKey,
        opts: Option<vkv::ReadOpts>,
    ) -> HostFuture<Result<Option<vkv::Entry>, vkv::KvError>> {
        let of = opts.as_ref().and_then(|o| o.of.as_deref());
        if !self.allowed(ctx, of, &key, false) {
            return ready(Err(vkv::KvError::NotPermitted));
        }
        self.inner.get(ctx, key, opts)
    }
    fn set(
        &self,
        ctx: &CallerContext,
        key: vkv::KvKey,
        value: Vec<u8>,
        opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<vkv::KvVersion, vkv::KvError>> {
        let of = opts.as_ref().and_then(|o| o.of.as_deref());
        if !self.allowed(ctx, of, &key, true) {
            return ready(Err(vkv::KvError::NotPermitted));
        }
        self.inner.set(ctx, key, value, opts)
    }
    fn delete(
        &self,
        ctx: &CallerContext,
        key: vkv::KvKey,
        opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<bool, vkv::KvError>> {
        let of = opts.as_ref().and_then(|o| o.of.as_deref());
        if !self.allowed(ctx, of, &key, true) {
            return ready(Err(vkv::KvError::NotPermitted));
        }
        self.inner.delete(ctx, key, opts)
    }
    fn list(
        &self,
        ctx: &CallerContext,
        prefix: vkv::KvKey,
        opts: Option<vkv::ListOpts>,
    ) -> HostFuture<Result<vkv::Page, vkv::KvError>> {
        let of = opts.as_ref().and_then(|o| o.of.as_deref());
        if !self.allowed(ctx, of, &prefix, false) {
            return ready(Err(vkv::KvError::NotPermitted));
        }
        self.inner.list(ctx, prefix, opts)
    }
}

// ------------------------------------------------------------------------------------------------------------------
// P7 HTTP: https only, destination allow-list, framing headers belong to egress
// ------------------------------------------------------------------------------------------------------------------

/// Checks the destination and headers of every fetch.
pub struct HttpGuard {
    /// The embedder's egress client.
    pub inner: Rc<dyn vhttp::Host<CallerContext>>,
    /// The calling resource's capabilities (with its `[capabilities.http] destinations`).
    pub caps: EffectiveCaps,
    /// Raises header and path errors as script errors.
    pub raise: Raise,
}

impl vhttp::Host<CallerContext> for HttpGuard {
    fn fetch(
        &self,
        ctx: &CallerContext,
        url: String,
        opts: Option<vhttp::FetchOpts>,
    ) -> HostFuture<Result<vhttp::Response, vhttp::HttpError>> {
        // Destination refusals are the WIT `destination-denied` value; malformed requests are script errors.
        match parse_destination(&self.caps, &url) {
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::Capability | ErrorKind::Denied) => {
                return ready(Err(vhttp::HttpError::DestinationDenied));
            }
            Err(e) => {
                self.raise.set(e);
                return ready(Err(vhttp::HttpError::Other));
            }
        }
        if let Some(headers) = opts.as_ref().and_then(|o| o.headers.as_ref()) {
            for h in headers {
                if let Err(e) = check_header(&h.name, &h.value) {
                    self.raise.set(e);
                    return ready(Err(vhttp::HttpError::Other));
                }
            }
        }
        self.inner.fetch(ctx, url, opts)
    }
}

// ------------------------------------------------------------------------------------------------------------------
// P8 plugins: `plugin:<p>/<svc>[#<m>]` per call
// ------------------------------------------------------------------------------------------------------------------

/// Checks the per-method plugin grant of every call.
pub struct PluginGuard {
    /// The embedder's plugin host.
    pub inner: Rc<dyn vplugins::Host<CallerContext>>,
    /// The calling resource's capabilities.
    pub caps: EffectiveCaps,
}

impl vplugins::Host<CallerContext> for PluginGuard {
    fn call(
        &self,
        ctx: &CallerContext,
        target: vplugins::PluginTarget,
        method: String,
        args: Vec<u8>,
        opts: Option<vn_api::services::call::CallOpts>,
    ) -> HostFuture<Result<Vec<u8>, vn_api::services::call::CallError>> {
        if !self
            .caps
            .allows_plugin(&target.plugin, &target.service, &method)
        {
            return ready(Err(vn_api::services::call::CallError::NotPermitted));
        }
        self.inner.call(ctx, target, method, args, opts)
    }
}

// ------------------------------------------------------------------------------------------------------------------
// Net: the executor's bus rules before the embedder's gateway
// ------------------------------------------------------------------------------------------------------------------

/// Applies the executor's bus rules to server → client emits.
pub struct NetServerGuard {
    /// The embedder's gateway.
    pub inner: Rc<dyn vnets::Host<CallerContext>>,
    /// The executor.
    pub policy: Weak<dyn NetPolicy>,
    /// Refusals are script errors (the emits have no WIT error type).
    pub raise: Raise,
}

impl NetServerGuard {
    fn check(
        &self,
        ctx: &CallerContext,
        target: Result<NetTarget, VnError>,
        schema: &str,
        payload: &Val,
    ) -> bool {
        let r = target.and_then(|t| match self.policy.upgrade() {
            Some(p) => p.check_emit(ctx, &t, schema, &val_to_value(payload)),
            None => Err(VnError::new(ErrorKind::Unavailable, "the executor is gone")),
        });
        match r {
            Ok(()) => true,
            Err(e) => {
                self.raise.set(e);
                false
            }
        }
    }
}

impl vnets::Host<CallerContext> for NetServerGuard {
    fn emit_to(
        &self,
        ctx: &CallerContext,
        player: vcore::PlayerId,
        schema: vcore::SchemaId,
        payload: Val,
    ) {
        let target = PlayerId::new(player.0)
            .map(NetTarget::Player)
            .map_err(|e| VnError::validation(e.to_string()));
        if self.check(ctx, target, &schema, &payload) {
            self.inner.emit_to(ctx, player, schema, payload);
        }
    }
    fn emit_area(
        &self,
        ctx: &CallerContext,
        space: vserver::SpaceRef,
        set: vserver::AreaSet,
        area: String,
        schema: vcore::SchemaId,
        payload: Val,
    ) {
        let target = space_ref(&space).map(|s| NetTarget::Area {
            space: s,
            set: set.clone(),
            area: area.clone(),
        });
        if self.check(ctx, target, &schema, &payload) {
            self.inner.emit_area(ctx, space, set, area, schema, payload);
        }
    }
    fn emit_space(
        &self,
        ctx: &CallerContext,
        space: vserver::SpaceRef,
        schema: vcore::SchemaId,
        payload: Val,
    ) {
        let target = space_ref(&space).map(NetTarget::Space);
        if self.check(ctx, target, &schema, &payload) {
            self.inner.emit_space(ctx, space, schema, payload);
        }
    }
    fn emit_near(
        &self,
        ctx: &CallerContext,
        origin: vcore::EntityId,
        radius: f32,
        schema: vcore::SchemaId,
        payload: Val,
    ) {
        let target = EntityId::new(origin.0)
            .map(|entity| NetTarget::Near {
                entity,
                radius: f64::from(radius),
            })
            .map_err(|e| VnError::validation(e.to_string()));
        if self.check(ctx, target, &schema, &payload) {
            self.inner.emit_near(ctx, origin, radius, schema, payload);
        }
    }
}

/// Applies the executor's bus rules to client → server emits (client executors).
pub struct NetClientGuard {
    /// The embedder's session (the client core).
    pub inner: Rc<dyn vnetc::Host<CallerContext>>,
    /// The executor.
    pub policy: Weak<dyn NetPolicy>,
    /// Refusals are script errors.
    pub raise: Raise,
}

impl vnetc::Host<CallerContext> for NetClientGuard {
    fn emit(&self, ctx: &CallerContext, schema: vcore::SchemaId, payload: Val) {
        let r = match self.policy.upgrade() {
            Some(p) => p.check_client_emit(ctx, &schema, &val_to_value(&payload)),
            None => Err(VnError::new(ErrorKind::Unavailable, "the executor is gone")),
        };
        match r {
            Ok(()) => self.inner.emit(ctx, schema, payload),
            Err(e) => self.raise.set(e),
        }
    }
}
