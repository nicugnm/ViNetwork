// SPDX-License-Identifier: MIT OR Apache-2.0
//! # Service-scope scripts
//!
//! Resource service sides (`[sides.service.<name>]`, contracts §5.1 `service`) running in a service executor
//! (`vn_runtime_core::executor::Executor` with `Side::Service`), placed on the keyed-service partition machinery
//! (contracts §5.4) with the call semantics of §5.2 and the primitives' checks **before invoking** (P4, P6).
//!
//! - **Placement:** `placement = "keyed"`: P partitions, `stable_hash(key) mod P`, one non-reentrant activation per
//!   key on the partition holder. `placement = "singleton"`: one partition and the empty key, so exactly one
//!   activation world-wide. Either way a call runs only while this node holds the partition at the epoch the caller
//!   routed with (B7), and losing the partition cancels its turns (`NotHolder`, the caller retries elsewhere).
//! - **Turns:** one turn per key at a time, in arrival order; turns of different keys interleave on the resource's
//!   VM (async handlers). A turn is the script's `services.serve(name, fn)` handler, delivered through the generated
//!   `services-dispatch.on-call`. No turn starts after the 20 s deadline; a turn still running at the deadline is
//!   cancelled and answered `DeadlineExceeded` (nothing commits after the deadline).
//! - **At-least-once with dedupe (P3, contracts revision 4.4):** completed turns are cached by CallId (bounded, 10 min
//!   `[INVENTED]` in memory, no durable record); a retry of a queued or running call attaches to it; a retry (attempt
//!   ≥1) of an unknown CallId is refused. A call carrying an **owner key** (`ServiceCall.idem`) claims it durably
//!   ([`OwnerKeys`], scoped to (calling resource, target service, key)) as the **last** check before the turn — after
//!   method lookup, `callers` and grants, argument validation, the partition holder check, the receipt spend and
//!   `receipt-bind`, and P4 fence admission — at most (Q − 1,000)/H claims per second per calling resource with a
//!   1,000 burst ([`IdemPolicy`]); `Seen` → [`ServiceError::Duplicate`]; a claim whose call ends "not run" before its
//!   turn started is released.
//! - **Arguments (ADR-0006 revision 4.3 §8):** validated against the method's IR in the one script-wire spelling
//!   (camelCase, at every depth); the handler and `receipt-bind` get the validated value re-encoded, never the raw
//!   bytes.
//! - **P6, before invoking:** a `receipt=` method **spends** a receipt that the service's own verifier (audience
//!   `service:<resource>/<service>` `[INVENTED]`) accepts: the key set signed under the pinned attestation root and
//!   fresh, signer = the session's bound gateway (T12, [`SessionDirectory`]), the declaring resource, audience,
//!   event type, `exp`, single use, the payload digest, and the asserted player. Then every `receipt-bind` argument
//!   must equal its attested field (`vn_runtime_core::receipt`). The handler gets `ctx.attested`. Any other method
//!   checks a carried receipt as **evidence** only (`vn_receipt::Verifier::evidence`: no audience, event or single
//!   use). `ctx.player`/`ctx.session` come only from a receipt that passed either check and names the asserted
//!   player; otherwise both are absent and the call is resource-originated (contracts P6 "Evidence", F-5).
//! - **P4, before invoking:** a `fenced` method needs `fence: lease` and a TD5-bound acting entity; the service
//!   runtime (the receiving host) asks the lease authority for admission and refuses the call unless admitted.
//! - Refused receipts are security events (`val.attest_invalid` / `val.attest_replay`, threat model §9) on the
//!   `vn::security` tracing target, which `vn-seclog` writes.
//!
//! Method declarations (callers, `mutating`, `fenced`, `receipt=`, `receipt-bind`) come from the resource's IDL. Until
//! `vn build` ships them, [`parse_declarations`] reads a bundle file `services.json` (`[INVENTED]` layout, below).

use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use vn_receipt::{ReceiptEnvelope, ReceiptError, Spend, Verifier, VerifierConfig, WallAndMono};
use vn_runtime_core::executor::{EntryContext, Executor};
use vn_runtime_core::host::{Attested, Receipt};
use vn_runtime_core::manifest::{Manifest, Placement};
use vn_runtime_core::receipt::{Bind, BindSubjects, check_binds_wire_with, parse_binds};
use vn_runtime_core::vn_api::services::call::CallError;
use vn_runtime_core::vn_api::services::services_dispatch::Dispatch as _;
use vn_runtime_core::vn_api::support::{HostFuture, Val};
use vn_runtime_core::vn_api::types::core as vcore;
use vn_runtime_core::vn_api::types::server as vserver;
use vn_types::{LeaseEpoch, NodeId, ResourceId, Role, SessionId, SpaceRef, WorldId};

use crate::call::{
    CallId, CallResult, CallerKind, Callers, Completion, Dedupe, MAX_ARGS, MAX_METHOD, ServiceCall,
    ServiceError,
};
use crate::fence::{Actor, Admission};
use crate::fence_host::{AuthorityClient, space_ref_out};
use crate::host::Submitted;
use crate::lease::{LeaseError, LeaseTable, PartitionLease};
use crate::partition::{DEFAULT_PARTITIONS, MAX_KEY, PartitionId, ServiceName, partition_of};

/// Largest `services.json` (`[INVENTED]`).
pub const MAX_DECLARATIONS_BYTES: usize = 64 * 1024;
/// Most methods per service (`[INVENTED]`).
pub const MAX_METHODS: usize = 64;

/// One method of a script service (from the resource's IDL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodDecl {
    /// Name.
    pub name: String,
    /// Allowed callers.
    pub callers: Callers,
    /// `mutating` (P3).
    pub mutating: bool,
    /// `fenced` (P4): the call needs `fence: lease`, admitted before invoking.
    pub fenced: bool,
    /// `receipt=<event>` (P6): the attested event type the call's receipt must carry.
    pub receipt: Option<String>,
    /// `receipt-bind(...)`.
    pub binds: Vec<Bind>,
    /// Which calling resources the method admits (`callers=`, ADR-0006 §2), checked by [`ScriptServices`] against
    /// the caller's resource (TD5-bound by the bus) for sim and service callers. `services.json` declarations carry
    /// no resource ACL ([`ResourceAcl::ANY`]).
    pub resources: ResourceAcl,
    /// The IR function path (`<ns>:<pkg>/<iface>#<fn>`) whose parameters validate the call's arguments before the
    /// turn (`schema.json`); `None` for `services.json` declarations, which carry no argument types.
    pub args_path: Option<String>,
}

/// The calling resources a method admits (WIT `callers=`, ADR-0006 §2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceAcl {
    /// `self`, `self-sim`, `self-service`: the declaring resource.
    pub own: bool,
    /// `dependents`: a resource whose manifest declares a dependency on the declaring resource.
    pub dependents: bool,
    /// `granted`: a resource the world config grants `svc:<resource>.<service>/<method>`.
    pub granted: bool,
    /// `any-resource`.
    pub any: bool,
}

impl ResourceAcl {
    /// Any resource (the interim `services.json`, which has no resource ACL).
    pub const ANY: ResourceAcl = ResourceAcl {
        own: true,
        dependents: true,
        granted: true,
        any: true,
    };
}

/// What the resource ACL consults (implemented by the server from the world's manifests and world-config grants).
/// Without one, `dependents` and `granted` admit nobody (fail closed).
pub trait ResourcePolicy {
    /// True if `caller`'s manifest declares a dependency on `callee`.
    fn depends_on(&self, caller: &ResourceId, callee: &ResourceId) -> bool;
    /// True if the world config grants `caller` the capability `svc:<callee>.<service>/<method>`.
    fn granted(
        &self,
        caller: &ResourceId,
        callee: &ResourceId,
        service: &str,
        method: &str,
    ) -> bool;
}

/// Placement of a script service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptPlacement {
    /// One activation world-wide (one partition, the empty key).
    Singleton,
    /// One activation per key on P partitions.
    Keyed,
}

/// A script service: `[sides.service.<service>]` of `resource` with its methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDecl {
    /// The resource.
    pub resource: ResourceId,
    /// The service (`[sides.service.<service>]`).
    pub service: String,
    /// Placement.
    pub placement: ScriptPlacement,
    /// P (1 for a singleton).
    pub partitions: u16,
    /// Methods.
    pub methods: Vec<MethodDecl>,
}

impl ServiceDecl {
    /// The keyed-service name `<resource>/<service>`.
    pub fn name(&self) -> Option<ServiceName> {
        ServiceName::new(&format!("{}/{}", self.resource.as_str(), self.service)).ok()
    }
    /// The receipt audience of this service: `service:<resource>/<service>` (`[INVENTED]`).
    pub fn audience(&self) -> String {
        format!("service:{}/{}", self.resource.as_str(), self.service)
    }
    /// The method `m`.
    pub fn method(&self, m: &str) -> Option<&MethodDecl> {
        self.methods.iter().find(|x| x.name == m)
    }
}

/// Why declarations were refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeclError {
    /// Malformed or oversized `services.json`.
    #[error("services.json: {0}")]
    Malformed(String),
    /// A service is declared that the manifest does not have, or a manifest service has no declaration.
    #[error("service {0}: {1}")]
    Service(String, String),
}

fn callers_of(v: &serde_json::Value) -> Option<Callers> {
    let mut kinds = Vec::new();
    for c in v.as_array()? {
        kinds.push(match c.as_str()? {
            "sim" => CallerKind::Sim,
            "service" => CallerKind::Service,
            "client" => CallerKind::Client,
            "plugin" => CallerKind::Plugin,
            "mgmt" => CallerKind::Mgmt,
            _ => return None,
        });
    }
    (!kinds.is_empty()).then(|| Callers::of(&kinds))
}

/// Parses `services.json` (`[INVENTED]` layout until `vn build` emits the IDL's service methods):
///
/// ```json
/// { "version": 1, "services": { "orders": { "methods": [
///   { "name": "place", "callers": ["sim", "client"], "mutating": true, "fenced": false,
///     "receipt": "acme:shop/types.buy-request", "bind": "p.item = item, p.count = count" } ] } } }
/// ```
///
/// Placement comes from the manifest (`[sides.service.<name>] placement`); every manifest service must be declared.
pub fn parse_declarations(
    manifest: &Manifest,
    json: &[u8],
    keyed_partitions: u16,
) -> Result<Vec<ServiceDecl>, DeclError> {
    if json.len() > MAX_DECLARATIONS_BYTES {
        return Err(DeclError::Malformed("too large".into()));
    }
    let v: serde_json::Value =
        serde_json::from_slice(json).map_err(|e| DeclError::Malformed(e.to_string()))?;
    if v.get("version").and_then(serde_json::Value::as_u64) != Some(1) {
        return Err(DeclError::Malformed("version must be 1".into()));
    }
    let services = v
        .get("services")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| DeclError::Malformed("no services object".into()))?;
    let mut out = Vec::new();
    for (name, side) in &manifest.services {
        let decl = services
            .get(name)
            .ok_or_else(|| DeclError::Service(name.clone(), "not declared".into()))?;
        let bad = |why: &str| DeclError::Service(name.clone(), why.to_owned());
        let methods_v = decl
            .get("methods")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| bad("no methods"))?;
        if methods_v.is_empty() || methods_v.len() > MAX_METHODS {
            return Err(bad("1..=64 methods"));
        }
        let mut methods = Vec::new();
        let mut seen = HashSet::new();
        for m in methods_v {
            let mname = m
                .get("name")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= MAX_METHOD)
                .ok_or_else(|| bad("bad method name"))?;
            if !seen.insert(mname.to_owned()) {
                return Err(bad("duplicate method"));
            }
            let callers = m
                .get("callers")
                .and_then(callers_of)
                .ok_or_else(|| bad("bad callers"))?;
            let flag = |k: &str| {
                m.get(k)
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            };
            let receipt = match m.get("receipt") {
                None | Some(serde_json::Value::Null) => None,
                Some(r) => Some(
                    r.as_str()
                        .filter(|s| !s.is_empty() && s.len() <= 64)
                        .ok_or_else(|| bad("bad receipt event"))?
                        .to_owned(),
                ),
            };
            let binds = match m.get("bind").and_then(serde_json::Value::as_str) {
                Some(b) => parse_binds(b).map_err(|e| bad(&e.to_string()))?,
                None => Vec::new(),
            };
            if !binds.is_empty() && receipt.is_none() {
                return Err(bad("receipt-bind without receipt="));
            }
            methods.push(MethodDecl {
                name: mname.to_owned(),
                callers,
                mutating: flag("mutating"),
                fenced: flag("fenced"),
                receipt,
                binds,
                resources: ResourceAcl::ANY,
                args_path: None,
            });
        }
        let (placement, partitions) = match side.placement {
            Placement::Singleton => (ScriptPlacement::Singleton, 1),
            Placement::Keyed { .. } => (ScriptPlacement::Keyed, keyed_partitions.max(1)),
        };
        out.push(ServiceDecl {
            resource: manifest.name.clone(),
            service: name.clone(),
            placement,
            partitions,
            methods,
        });
    }
    if let Some(extra) = services
        .keys()
        .find(|k| !manifest.services.contains_key(*k))
    {
        return Err(DeclError::Service(
            extra.clone(),
            "not a [sides.service] of the manifest".into(),
        ));
    }
    Ok(out)
}

/// The caller kinds of a WIT `callers=` list (ADR-0006 §2): `self` = the resource's sim and service sides,
/// `self-sim`, `self-service`, `dependents` / `granted` / `any-resource` = sim and service sides of other resources,
/// `client` = `client->service` events relayed by the session's gateway with a receipt.
fn callers_of_wit(list: &[String]) -> Option<(Callers, ResourceAcl)> {
    let mut kinds = Vec::new();
    let mut acl = ResourceAcl::default();
    for c in list {
        match c.as_str() {
            "self" => {
                acl.own = true;
                kinds.extend([CallerKind::Sim, CallerKind::Service]);
            }
            "self-sim" => {
                acl.own = true;
                kinds.push(CallerKind::Sim);
            }
            "self-service" => {
                acl.own = true;
                kinds.push(CallerKind::Service);
            }
            "dependents" => {
                acl.dependents = true;
                kinds.extend([CallerKind::Sim, CallerKind::Service]);
            }
            "granted" => {
                acl.granted = true;
                kinds.extend([CallerKind::Sim, CallerKind::Service]);
            }
            "any-resource" => {
                acl.any = true;
                kinds.extend([CallerKind::Sim, CallerKind::Service]);
            }
            "client" => kinds.push(CallerKind::Client),
            _ => return None,
        }
    }
    (!kinds.is_empty()).then(|| (Callers::of(&kinds), acl))
}

/// The service declarations of a bundle's `schema.json` (`vn build`, ADR-0006 rev 4.2 §11; replaces
/// `services.json`), and the parsed file (its IR validates the call arguments, [`ScriptServices::set_schema`]).
/// Placement: the WIT `placement=` tag, else the manifest's; every manifest service must be declared, and nothing
/// else.
pub fn declarations_from_schema(
    manifest: &Manifest,
    json: &[u8],
    keyed_partitions: u16,
) -> Result<(Vec<ServiceDecl>, Arc<vn_idl_ir::bundle::SchemaFile>), DeclError> {
    use vn_idl_ir::bundle::{Placement as WitPlacement, SchemaFile};
    let schema = SchemaFile::parse(json).map_err(|e| DeclError::Malformed(e.to_string()))?;
    let declared = schema.services();
    let mut out = Vec::new();
    for (name, side) in &manifest.services {
        let decl = declared.iter().find(|d| &d.name == name).ok_or_else(|| {
            DeclError::Service(name.clone(), "not declared in schema.json".into())
        })?;
        let bad = |why: &str| DeclError::Service(name.clone(), why.to_owned());
        if decl.methods.is_empty() || decl.methods.len() > MAX_METHODS {
            return Err(bad("1..=64 methods"));
        }
        let mut methods = Vec::new();
        for m in &decl.methods {
            if m.name.is_empty() || m.name.len() > MAX_METHOD {
                return Err(bad("bad method name"));
            }
            let (callers, resources) =
                callers_of_wit(&m.callers).ok_or_else(|| bad("bad or missing callers="))?;
            let receipt = match &m.receipt {
                Some(r) if r.is_empty() || r.len() > 64 => return Err(bad("bad receipt event")),
                r => r.clone(),
            };
            let binds = match &m.receipt_bind {
                Some(b) => parse_binds(b).map_err(|e| bad(&e.to_string()))?,
                None => Vec::new(),
            };
            if !binds.is_empty() && receipt.is_none() {
                return Err(bad("receipt-bind without receipt="));
            }
            methods.push(MethodDecl {
                name: m.name.clone(),
                callers,
                mutating: m.mutating,
                fenced: m.fenced,
                receipt,
                binds,
                resources,
                args_path: Some(m.path.clone()),
            });
        }
        let keyed = match decl.placement {
            WitPlacement::Singleton => false,
            WitPlacement::Keyed { .. } => true,
            WitPlacement::Unspecified => matches!(side.placement, Placement::Keyed { .. }),
        };
        let (placement, partitions) = if keyed {
            (ScriptPlacement::Keyed, keyed_partitions.max(1))
        } else {
            (ScriptPlacement::Singleton, 1)
        };
        out.push(ServiceDecl {
            resource: manifest.name.clone(),
            service: name.clone(),
            placement,
            partitions,
            methods,
        });
    }
    if let Some(extra) = declared
        .iter()
        .find(|d| !manifest.services.contains_key(&d.name))
    {
        return Err(DeclError::Service(
            extra.name.clone(),
            "not a [sides.service] of the manifest".into(),
        ));
    }
    Ok((out, Arc::new(schema)))
}

/// Refuses any record field spelled other than the script wire spells it (ADR-0006 revision 4.3 §8 "one spelling"):
/// the camelCase of a WIT name never contains `-`, so a key with `-` is the WIT spelling of a multi-word name (or no
/// name at all) and is an unknown field, at every depth. With it, the IR validator's name match (`name` or its
/// camelCase) accepts exactly the camelCase spelling, and `{toAccount, "to-account"}` can no longer pass as one
/// argument while the handler sees two (W6secu-7).
fn check_spelling(v: &vn_runtime_core::Value, path: &str) -> Result<(), String> {
    use vn_runtime_core::Value as V;
    match v {
        V::Map(entries) => {
            for (k, x) in entries {
                if let vn_runtime_core::value::MapKey::Str(s) = k {
                    let name = String::from_utf8_lossy(s);
                    if s.contains(&b'-') {
                        return Err(format!(
                            "unknown argument field {path}{name:?} (the script spelling is camelCase)"
                        ));
                    }
                    check_spelling(x, &format!("{path}{name}."))?;
                }
            }
            Ok(())
        }
        V::Array(items) => items.iter().try_for_each(|x| check_spelling(x, path)),
        _ => Ok(()),
    }
}

/// Validates a call's wire arguments (a record of parameter name → value, `vn_runtime_core::wire`) against the IR
/// function `path` of `schema` (ADR-0006 §8; RA ruling 5: every service call, before the turn and `receipt-bind`),
/// accepting only the script spelling (camelCase) of every parameter and record field, and returns the **validated
/// value re-encoded** (ADR-0006 revision 4.3 §8: the handler and `receipt-bind` get it, never the raw bytes).
pub fn validate_call_args(
    schema: &vn_idl_ir::bundle::SchemaFile,
    path: &str,
    args: &[u8],
    client_input: bool,
) -> Result<Vec<u8>, String> {
    use vn_idl_ir::validate::Validator;
    let decoded =
        vn_runtime_core::wire::decode_value(args).map_err(|e| format!("arguments: {e}"))?;
    check_spelling(&decoded, "")?;
    let canonical = vn_runtime_core::wire::encode_value(&decoded, crate::call::MAX_ARGS)
        .map_err(|e| format!("arguments: {e}"))?;
    let (iface, fname) = path.split_once('#').ok_or("bad function path")?;
    let f = schema
        .api
        .packages
        .iter()
        .flat_map(|p| p.interfaces.iter())
        .find(|i| i.path == iface)
        .and_then(|i| i.functions.iter().find(|f| f.name == fname))
        .ok_or("unknown function")?;
    let fields: Vec<(String, vn_runtime_core::Value)> = match decoded {
        vn_runtime_core::Value::Map(entries) => entries
            .into_iter()
            .filter_map(|(k, v)| match k {
                vn_runtime_core::value::MapKey::Str(s) => String::from_utf8(s).ok().map(|s| (s, v)),
                vn_runtime_core::value::MapKey::Num(_) => None,
            })
            .collect(),
        vn_runtime_core::Value::Nil if f.params.is_empty() => Vec::new(),
        _ => return Err("arguments are not a record of parameters".into()),
    };
    // One spelling: a parameter is known only by the camelCase of its WIT name.
    let known = |k: &str| f.params.iter().any(|p| kebab_to_camel(&p.name) == k);
    if let Some((k, _)) = fields.iter().find(|(k, _)| !known(k)) {
        return Err(format!("unknown argument {k:?}"));
    }
    let mut values = Vec::with_capacity(f.params.len());
    for p in &f.params {
        let camel = kebab_to_camel(&p.name);
        let v = fields
            .iter()
            .find(|(k, _)| *k == camel)
            .map(|(_, v)| to_ir(v));
        values.push(v.unwrap_or(vn_idl_ir::validate::Value::Opt(None)));
    }
    Validator::new(&schema.api)
        .validate_args(path, &values, client_input)
        .map_err(|r| format!("{} {}: {}", r.path, r.rule, r.detail))?;
    Ok(canonical)
}

fn kebab_to_camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut up = false;
    for c in s.chars() {
        if c == '-' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// A script-wire value as the IR validator's value (numbers as floats: integral floats pass integer types; maps with
/// string keys as records, `nil` fields omitted).
fn to_ir(v: &vn_runtime_core::Value) -> vn_idl_ir::validate::Value {
    use vn_idl_ir::validate::Value as Ir;
    use vn_runtime_core::Value as V;
    match v {
        V::Nil => Ir::Opt(None),
        V::Bool(b) => Ir::Bool(*b),
        V::Number(n) => Ir::Float(*n),
        V::String(s) => Ir::Str(s.clone()),
        V::Buffer(b) => Ir::Bytes(b.clone()),
        V::Array(items) => Ir::List(items.iter().map(to_ir).collect()),
        V::Map(entries) => Ir::Record(
            entries
                .iter()
                .filter(|(_, v)| !matches!(v, V::Nil))
                .filter_map(|(k, v)| match k {
                    vn_runtime_core::value::MapKey::Str(s) => {
                        String::from_utf8(s.clone()).ok().map(|k| (k, to_ir(v)))
                    }
                    vn_runtime_core::value::MapKey::Num(_) => None,
                })
                .collect(),
        ),
    }
}

/// The session table the services node learns from `auth` (`SessionRecord`, T12): which gateway a session is bound
/// to, so a receipt is accepted only from that gateway.
pub trait SessionDirectory {
    /// The gateway `session` is bound to, if the session is live.
    fn bound_gateway(&self, session: SessionId) -> Option<NodeId>;
}

/// The store's answer to an owner-key claim (contracts P3 revision 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerClaim {
    /// First claim within the horizon: the call runs.
    Fresh,
    /// Claimed before (the effect may have happened): `duplicate`, never run twice.
    Seen,
    /// The calling resource's table is full: refused (that resource only).
    Full,
    /// Not durable (store down, lane closed, I/O): "not run", the caller retries.
    Failed,
}

/// The store's durable owner-key table as the services runtime sees it (vn-server implements it over the store lane,
/// `vn_store::idem`). Claims are scoped to (calling resource, target service, key).
pub trait OwnerKeys {
    /// Claims `key` for `resource` calling `target`, with that resource's quota and horizon.
    fn claim(
        &self,
        resource: &str,
        target: &str,
        key: &str,
        quota: usize,
        horizon_ms: u64,
    ) -> HostFuture<OwnerClaim>;
    /// Releases a claim whose call was answered "not run" before its turn started; sent before the answer and not
    /// awaited (a crash before it is durable leaves the key claimed: refused, never twice).
    fn release(&self, resource: &str, target: &str, key: &str);
}

/// Owner-key quotas, horizons and claim rates per calling resource (contracts P3 revision 4.4: Q = 100,000 keys, H =
/// 24 h, H ≥ 1 h, burst B = 1,000 `[INVENTED]`; world config `[resources.<r>] idem_keys`, `idem_horizon_h`).
#[derive(Debug, Clone)]
pub struct IdemPolicy {
    /// Default quota Q.
    pub quota: usize,
    /// Default horizon H (ms).
    pub horizon_ms: u64,
    /// Burst B of the claim rate (Q − B)/H.
    pub burst: usize,
    /// Per calling resource: (quota, horizon ms).
    pub per_resource: HashMap<String, (usize, u64)>,
}

impl Default for IdemPolicy {
    fn default() -> Self {
        Self {
            quota: vn_store_defaults::QUOTA,
            horizon_ms: vn_store_defaults::HORIZON_MS,
            burst: 1_000,
            per_resource: HashMap::new(),
        }
    }
}

/// The P3 defaults (kept here so this crate does not depend on the store; equal to `vn_store::idem`'s).
mod vn_store_defaults {
    /// Q.
    pub const QUOTA: usize = 100_000;
    /// H.
    pub const HORIZON_MS: u64 = 24 * 3600 * 1000;
    /// The shortest H.
    pub const MIN_HORIZON_MS: u64 = 3600 * 1000;
}

impl IdemPolicy {
    /// (quota, horizon ms) of `resource`, H clamped to ≥ 1 h.
    pub fn of(&self, resource: &str) -> (usize, u64) {
        let (q, h) = self
            .per_resource
            .get(resource)
            .copied()
            .unwrap_or((self.quota, self.horizon_ms));
        (q.max(1), h.max(vn_store_defaults::MIN_HORIZON_MS))
    }

    /// The claim rate (Q − B)/H per second and the burst B of `resource` (a quota at or below the burst gets a rate
    /// of one claim per horizon over the quota, so the table cannot fill).
    pub fn rate(&self, resource: &str) -> (f64, f64) {
        let (q, h) = self.of(resource);
        let burst = self.burst.min(q);
        #[allow(clippy::cast_precision_loss)]
        let per_s = (q.saturating_sub(burst).max(1) as f64) / ((h as f64) / 1000.0);
        #[allow(clippy::cast_precision_loss)]
        let b = burst.max(1) as f64;
        (per_s, b)
    }
}

/// A token bucket of one calling resource's owner-key claims.
#[derive(Debug, Clone, Copy)]
struct ClaimBucket {
    tokens: f64,
    at: Instant,
}

/// Configuration.
#[derive(Clone)]
pub struct ScriptConfig {
    /// This node.
    pub node: NodeId,
    /// This world.
    pub world: WorldId,
    /// The pinned attestation root of the world (receipt key sets verify against it).
    pub attestation_root: [u8; 32],
    /// Self-fence after this long without a heartbeat ack (contracts §5.4: 4 s).
    pub fence_after: Duration,
    /// Completed calls remembered for dedupe.
    pub dedupe_capacity: usize,
    /// How long.
    pub dedupe_ttl: Duration,
    /// Calls queued across all keys.
    pub max_queued: usize,
    /// Calls queued per key.
    pub mailbox: usize,
    /// One fresh reading of the wall and monotonic clocks per receipt verification.
    pub clock: Rc<dyn Fn() -> WallAndMono>,
    /// Owner-key quotas, horizons and claim rates (P3).
    pub idem: IdemPolicy,
}

impl core::fmt::Debug for ScriptConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScriptConfig")
            .field("node", &self.node)
            .field("world", &self.world)
            .finish_non_exhaustive()
    }
}

impl ScriptConfig {
    /// Defaults (`[INVENTED]`: 100,000 dedupe entries for 10 min, 100,000 queued calls, 64 per key).
    pub fn new(node: NodeId, world: WorldId, attestation_root: [u8; 32]) -> Self {
        Self {
            node,
            world,
            attestation_root,
            fence_after: Duration::from_secs(4),
            dedupe_capacity: 100_000,
            dedupe_ttl: Duration::from_secs(600),
            max_queued: 100_000,
            mailbox: 64,
            clock: Rc::new(WallAndMono::now),
            idem: IdemPolicy::default(),
        }
    }
}

/// Counters.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScriptStats {
    /// Turns started.
    pub turns: u64,
    /// Calls refused by the receipt gate.
    pub receipts_refused: u64,
    /// Calls refused at fence admission.
    pub fences_refused: u64,
    /// Turns cancelled at their deadline.
    pub deadline_misses: u64,
    /// Dedupe hits.
    pub dedupe_hits: u64,
    /// Carried receipts that failed the evidence check (the call ran without an acting player).
    pub evidence_stripped: u64,
    /// Owner-key claims made.
    pub idem_claims: u64,
    /// Calls refused `duplicate` (owner key seen).
    pub idem_duplicates: u64,
    /// Calls refused over the claim rate or with a full table.
    pub idem_refused: u64,
    /// Claims released (call not run).
    pub idem_released: u64,
}

/// Why registration failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScriptRegistryError {
    /// The name is invalid or already registered.
    #[error("invalid or duplicate service")]
    Name,
    /// No methods, or a method without callers.
    #[error("invalid methods")]
    Methods,
}

struct Slot {
    partition: PartitionId,
    mailbox: VecDeque<ServiceCall>,
    busy: bool,
    scheduled: bool,
}

enum Stage {
    Admit(HostFuture<Admission>, Box<Invocation>),
    /// The owner-key claim, the last check before the turn (P3 revision 4.4).
    Claim(HostFuture<OwnerClaim>, Box<Invocation>),
    Invoke(HostFuture<Option<Result<Vec<u8>, CallError>>>),
}

/// An owner key a turn claims (or claimed): released if the call ends "not run" before its turn started.
#[derive(Debug, Clone)]
struct OwnerKey {
    resource: String,
    target: String,
    key: String,
}

struct Invocation {
    resource: ResourceId,
    service: String,
    method: String,
    args: Vec<u8>,
    ctx: vserver::CallerContext,
    entry: EntryContext,
}

struct Turn {
    slot: (ServiceName, Vec<u8>),
    call_id: CallId,
    partition: PartitionId,
    deadline: Instant,
    stage: Stage,
    /// The owner key this turn claims, if any.
    owner: Option<OwnerKey>,
}

/// The script-service host of one service executor.
pub struct ScriptServices {
    cfg: ScriptConfig,
    decls: HashMap<ServiceName, ServiceDecl>,
    verifiers: HashMap<ServiceName, Verifier>,
    keyset: Option<vn_bus::msg::ReceiptKeySet>,
    leases: LeaseTable,
    fence: Option<Arc<dyn AuthorityClient>>,
    sessions: Option<Rc<dyn SessionDirectory>>,
    slots: HashMap<(ServiceName, Vec<u8>), Slot>,
    ready: VecDeque<(ServiceName, Vec<u8>)>,
    turns: Vec<Turn>,
    dedupe: Dedupe,
    inflight: HashSet<CallId>,
    queued: usize,
    completions: Vec<Completion>,
    stats: ScriptStats,
    /// `schema.json` of each resource (argument types of its service methods).
    schemas: HashMap<ResourceId, Arc<vn_idl_ir::bundle::SchemaFile>>,
    /// Dependencies and `svc:` grants for the `dependents` / `granted` resource ACLs.
    policy: Option<Rc<dyn ResourcePolicy>>,
    /// The store's owner-key table (none: every owner-keyed call is refused `unavailable`, fail closed).
    owner_keys: Option<Rc<dyn OwnerKeys>>,
    /// Claim-rate buckets per calling resource (bounded by the resources of the world).
    buckets: HashMap<String, ClaimBucket>,
    /// When `svc.idem_full` was last logged per calling resource (≤ 1 per minute).
    full_logged: HashMap<String, Instant>,
}

impl core::fmt::Debug for ScriptServices {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScriptServices")
            .field("node", &self.cfg.node)
            .field("services", &self.decls.len())
            .field("turns", &self.turns.len())
            .finish_non_exhaustive()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl ScriptServices {
    /// A host serving no service yet.
    pub fn new(cfg: ScriptConfig) -> Self {
        Self {
            leases: LeaseTable::new(cfg.node, cfg.fence_after),
            dedupe: Dedupe::new(cfg.dedupe_capacity, cfg.dedupe_ttl),
            cfg,
            decls: HashMap::new(),
            verifiers: HashMap::new(),
            keyset: None,
            fence: None,
            sessions: None,
            slots: HashMap::new(),
            ready: VecDeque::new(),
            turns: Vec::new(),
            inflight: HashSet::new(),
            queued: 0,
            completions: Vec::new(),
            stats: ScriptStats::default(),
            schemas: HashMap::new(),
            policy: None,
            owner_keys: None,
            buckets: HashMap::new(),
            full_logged: HashMap::new(),
        }
    }

    /// The world's dependencies and grants for `callers=dependents` / `granted` (none: those admit nobody).
    pub fn set_resource_policy(&mut self, policy: Rc<dyn ResourcePolicy>) {
        self.policy = Some(policy);
    }

    /// The resource ACL of `m` for `caller` (sim and service callers name their resource; TD5-bound by the bus).
    fn resource_allowed(&self, d: &ServiceDecl, m: &MethodDecl, call: &ServiceCall) -> bool {
        if !matches!(call.caller.kind, CallerKind::Sim | CallerKind::Service) {
            return true;
        }
        let acl = m.resources;
        if acl.any {
            return true;
        }
        let Some(caller) = call
            .caller
            .resource
            .as_deref()
            .and_then(|r| ResourceId::new(r).ok())
        else {
            return false;
        };
        (acl.own && caller == d.resource)
            || self.policy.as_ref().is_some_and(|p| {
                (acl.dependents && p.depends_on(&caller, &d.resource))
                    || (acl.granted && p.granted(&caller, &d.resource, &d.service, &m.name))
            })
    }

    /// The `schema.json` of `resource` (from [`declarations_from_schema`]): the argument types its methods'
    /// [`MethodDecl::args_path`] name. A method with an `args_path` whose schema is missing is refused.
    pub fn set_schema(&mut self, resource: ResourceId, schema: Arc<vn_idl_ir::bundle::SchemaFile>) {
        self.schemas.insert(resource, schema);
    }

    /// The store's owner-key table (P3 revision 4.4; none: owner-keyed calls are refused `unavailable`).
    pub fn set_owner_keys(&mut self, keys: Rc<dyn OwnerKeys>) {
        self.owner_keys = Some(keys);
    }

    /// The lease authority client for `fenced` methods (none: every fenced call is refused).
    pub fn set_authority(&mut self, client: Arc<dyn AuthorityClient>) {
        self.fence = Some(client);
    }

    /// The session table for the bound-gateway check (none: every receipt is refused as foreign).
    pub fn set_sessions(&mut self, sessions: Rc<dyn SessionDirectory>) {
        self.sessions = Some(sessions);
    }

    /// Counters.
    pub fn stats(&self) -> &ScriptStats {
        &self.stats
    }

    /// Partition leases held.
    pub fn leases(&self) -> &LeaseTable {
        &self.leases
    }

    /// Registers a script service (its resource must be loaded in the executor with that service side).
    pub fn register(&mut self, decl: ServiceDecl) -> Result<ServiceName, ScriptRegistryError> {
        let name = decl.name().ok_or(ScriptRegistryError::Name)?;
        if self.decls.contains_key(&name) {
            return Err(ScriptRegistryError::Name);
        }
        if decl.methods.is_empty()
            || decl.methods.iter().any(|m| m.callers == Callers::default())
            || decl.partitions == 0
        {
            return Err(ScriptRegistryError::Methods);
        }
        let mut v = Verifier::new(
            VerifierConfig::new(self.cfg.world, &decl.audience(), self.cfg.attestation_root),
            (self.cfg.clock)().mono,
        );
        if let Some(ks) = &self.keyset {
            // A key set refused here (bad signature, stale) is refused for every service alike.
            let _ = v.install_keyset_message(ks, (self.cfg.clock)().wall_ms);
        }
        self.verifiers.insert(name.clone(), v);
        tracing::info!(target: "vn::services", service = %name, partitions = decl.partitions, "script service registered");
        self.decls.insert(name.clone(), decl);
        Ok(name)
    }

    /// The receipt key set from `auth` (bus `ReceiptKeySet`), verified against the pinned root by every service's
    /// verifier. Returns the installed version.
    ///
    /// Versions only grow: a set that is not newer than the installed one is refused (`Rollback`) and changes
    /// nothing, so a replayed older set that still lists a revoked gateway never comes back, also not for services
    /// registered later. A set signed more than 10 min ago is refused (`Stale`, contracts P6 "Key-set freshness").
    pub fn install_keyset(
        &mut self,
        msg: &vn_bus::msg::ReceiptKeySet,
    ) -> Result<u64, vn_receipt::KeySetError> {
        let set = vn_receipt::KeySet::verify_message(msg, &self.cfg.attestation_root)?;
        if let Some(held) = &self.keyset
            && set.version <= held.version
        {
            return Err(vn_receipt::KeySetError::Rollback {
                got: set.version,
                held: held.version,
            });
        }
        let wall = (self.cfg.clock)().wall_ms;
        set.check_fresh(
            wall,
            vn_receipt::KEYSET_MAX_AGE_MS,
            vn_receipt::DEFAULT_SKEW_MS,
        )?;
        for v in self.verifiers.values_mut() {
            let _ = v.install_keyset_message(msg, wall);
        }
        self.keyset = Some(msg.clone());
        Ok(set.version)
    }

    /// The installed receipt key-set version.
    pub fn keyset_version(&self) -> Option<u64> {
        self.keyset.as_ref().map(|k| k.version)
    }

    /// A partition lease grant (only from the cell manager, B11).
    pub fn on_grant(
        &mut self,
        lease: &PartitionLease,
        issuer: Role,
        now: Instant,
    ) -> Result<(), LeaseError> {
        if !self
            .decls
            .get(&lease.service)
            .is_some_and(|d| lease.partition.0 < d.partitions)
        {
            return Err(LeaseError::WrongHolder);
        }
        let had = self.leases.held(&lease.service, lease.partition);
        self.leases.grant(lease, issuer, now)?;
        if had.is_some() {
            self.drop_partition(&lease.service, lease.partition);
        }
        Ok(())
    }

    /// A revocation.
    pub fn on_revoke(
        &mut self,
        service: &ServiceName,
        partition: PartitionId,
        lease_epoch: LeaseEpoch,
        issuer: Role,
    ) {
        if self.leases.revoke(service, partition, lease_epoch, issuer) {
            self.drop_partition(service, partition);
        }
    }

    /// The cell manager acknowledged this node's heartbeat.
    pub fn on_heartbeat_ack(&mut self, now: Instant) {
        self.leases.heartbeat_ack(now);
    }

    /// Takes finished calls.
    pub fn take_completions(&mut self) -> Vec<Completion> {
        std::mem::take(&mut self.completions)
    }

    fn complete(&mut self, call_id: CallId, result: CallResult, now: Instant, cache: bool) {
        self.inflight.remove(&call_id);
        if cache {
            self.dedupe.insert(call_id, result.clone(), now);
        }
        self.completions.push(Completion { call_id, result });
    }

    /// Remembered completed calls and the dedupe eviction watermark (UUIDv7 ms).
    pub fn dedupe_state(&self) -> (usize, u64) {
        self.dedupe.state()
    }

    fn drop_partition(&mut self, service: &ServiceName, partition: PartitionId) {
        let keys: Vec<(ServiceName, Vec<u8>)> = self
            .slots
            .iter()
            .filter(|((s, _), slot)| s == service && slot.partition == partition)
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            if let Some(slot) = self.slots.remove(&k) {
                for call in slot.mailbox {
                    self.queued = self.queued.saturating_sub(1);
                    self.inflight.remove(&call.call_id);
                    self.completions.push(Completion {
                        call_id: call.call_id,
                        result: Err(ServiceError::NotHolder { partition }),
                    });
                }
            }
        }
        let (gone, keep): (Vec<Turn>, Vec<Turn>) = std::mem::take(&mut self.turns)
            .into_iter()
            .partition(|t| &t.slot.0 == service && t.partition == partition);
        self.turns = keep;
        for t in gone {
            // A turn waiting for its owner-key claim never started: release the key before answering "not run".
            if matches!(t.stage, Stage::Claim(..))
                && let Some(o) = t.owner.clone()
            {
                self.release_owner(&o);
            }
            // Dropping the future cancels the turn's pending host calls.
            self.inflight.remove(&t.call_id);
            self.completions.push(Completion {
                call_id: t.call_id,
                result: Err(ServiceError::NotHolder { partition }),
            });
        }
        self.ready.retain(|k| self.slots.contains_key(k));
    }

    fn check(&self, call: &ServiceCall, now: Instant) -> Result<PartitionId, ServiceError> {
        let d = self
            .decls
            .get(&call.service)
            .ok_or(ServiceError::UnknownService)?;
        let m = d.method(&call.method).ok_or(ServiceError::UnknownMethod)?;
        if !m.callers.allows(call.caller.kind) || !self.resource_allowed(d, m, call) {
            return Err(ServiceError::CallerNotAllowed);
        }
        if call.key.len() > MAX_KEY || call.args.len() > MAX_ARGS {
            return Err(ServiceError::TooLarge);
        }
        if d.placement == ScriptPlacement::Singleton && !call.key.is_empty() {
            return Err(ServiceError::WrongPartition);
        }
        let partition = partition_of(&call.service, &call.key, d.partitions);
        if partition != call.partition {
            return Err(ServiceError::WrongPartition);
        }
        match self.leases.held(&call.service, partition) {
            None => return Err(ServiceError::NotHolder { partition }),
            Some(e) if e != call.lease_epoch => return Err(ServiceError::StaleLease),
            Some(_) => {}
        }
        if now >= call.deadline {
            return Err(ServiceError::DeadlineExceeded);
        }
        Ok(partition)
    }

    /// Submits a call (from the bus, role- and domain-checked by `vn-bus`, B4).
    pub fn submit(&mut self, call: ServiceCall, now: Instant) -> Submitted {
        if let Some(r) = self.dedupe.get(&call.call_id) {
            self.stats.dedupe_hits = self.stats.dedupe_hits.saturating_add(1);
            return Submitted::Done(r.clone());
        }
        if self.inflight.contains(&call.call_id) {
            self.stats.dedupe_hits = self.stats.dedupe_hits.saturating_add(1);
            return Submitted::InFlight;
        }
        if call.attempt >= 1 {
            // A retry of a call this host does not know: its first attempt may have run before a restart or on the
            // partition's previous holder (P3: never twice).
            return Submitted::Done(Err(ServiceError::UnknownRetry));
        }
        if self.dedupe.behind(&call.call_id) {
            // Possibly ran and was evicted from the table: refused, never applied twice (P3).
            return Submitted::Done(Err(ServiceError::BehindDedupeWatermark));
        }
        if self.dedupe.full_with(self.inflight.len().saturating_add(1)) {
            // A full table refuses new calls instead of evicting a remembered result (P3).
            return Submitted::Done(Err(ServiceError::Overloaded));
        }
        let partition = match self.check(&call, now) {
            Ok(p) => p,
            Err(e) => return Submitted::Done(Err(e)),
        };
        if self.queued >= self.cfg.max_queued {
            return Submitted::Done(Err(ServiceError::Overloaded));
        }
        let key = (call.service.clone(), call.key.clone());
        let cap = self.cfg.mailbox;
        let slot = self.slots.entry(key.clone()).or_insert_with(|| Slot {
            partition,
            mailbox: VecDeque::new(),
            busy: false,
            scheduled: false,
        });
        if slot.mailbox.len() >= cap {
            return Submitted::Done(Err(ServiceError::Overloaded));
        }
        self.inflight.insert(call.call_id);
        slot.mailbox.push_back(call);
        self.queued = self.queued.saturating_add(1);
        if !slot.scheduled && !slot.busy {
            slot.scheduled = true;
            self.ready.push_back(key);
        }
        Submitted::Queued
    }

    /// Drives the turns: polls the running ones (call [`Executor::pump`] between two `run`s so script handlers
    /// progress), then starts the next call of every idle key. Returns the turns started.
    pub fn run(&mut self, exec: &Executor, now: Instant) -> usize {
        self.poll_turns(exec, now);
        let mut started = 0usize;
        while let Some(key) = self.ready.pop_front() {
            let Some(slot) = self.slots.get_mut(&key) else {
                continue;
            };
            slot.scheduled = false;
            if slot.busy {
                continue;
            }
            let Some(call) = slot.mailbox.pop_front() else {
                continue;
            };
            slot.busy = true;
            let partition = slot.partition;
            self.queued = self.queued.saturating_sub(1);
            if self.start(exec, key.clone(), partition, call, now) {
                started = started.saturating_add(1);
            }
        }
        self.poll_turns(exec, now);
        started
    }

    fn release_slot(&mut self, key: &(ServiceName, Vec<u8>)) {
        if let Some(slot) = self.slots.get_mut(key) {
            slot.busy = false;
            if slot.mailbox.is_empty() {
                // Idle activation: forget it (script state lives in the VM, KV or state records).
                self.slots.remove(key);
            } else if !slot.scheduled {
                slot.scheduled = true;
                self.ready.push_back(key.clone());
            }
        }
    }

    fn refuse_receipt(&mut self, decl: &ServiceDecl, e: &ReceiptError, session: Option<SessionId>) {
        self.stats.receipts_refused = self.stats.receipts_refused.saturating_add(1);
        tracing::warn!(
            target: "vn::security",
            r#type = e.event_type(),
            rule = e.rule(),
            action = "reject",
            resource = decl.resource.as_str(),
            session = session.map(SessionId::get),
            "service receipt refused"
        );
    }

    /// Starts one call; false if it was answered without running.
    fn start(
        &mut self,
        exec: &Executor,
        key: (ServiceName, Vec<u8>),
        partition: PartitionId,
        call: ServiceCall,
        now: Instant,
    ) -> bool {
        let fail = |this: &mut Self, r: ServiceError, key: &(ServiceName, Vec<u8>)| {
            this.complete(call.call_id, Err(r), now, false);
            this.release_slot(key);
            false
        };
        if now >= call.deadline {
            self.stats.deadline_misses = self.stats.deadline_misses.saturating_add(1);
            return fail(self, ServiceError::DeadlineExceeded, &key);
        }
        match self.leases.held(&call.service, partition) {
            Some(e) if e == call.lease_epoch => {}
            _ => return fail(self, ServiceError::NotHolder { partition }, &key),
        }
        let Some(decl) = self.decls.get(&call.service).cloned() else {
            return fail(self, ServiceError::UnknownService, &key);
        };
        let Some(method) = decl.method(&call.method).cloned() else {
            return fail(self, ServiceError::UnknownMethod, &key);
        };

        // ---- ADR-0006 §8: the arguments against the method's IDL types, before the turn and `receipt-bind` ----
        // Revision 4.3 §8: one spelling (camelCase) at every depth; the handler gets the validated value re-encoded.
        let args: Vec<u8> = match &method.args_path {
            Some(path) => {
                let checked = match self.schemas.get(&decl.resource) {
                    Some(s) => validate_call_args(
                        s,
                        path,
                        &call.args,
                        call.caller.kind == CallerKind::Client,
                    ),
                    None => Err("no schema for the resource".to_owned()),
                };
                match checked {
                    Ok(canonical) => canonical,
                    Err(why) => {
                        tracing::warn!(
                            target: "vn::security",
                            r#type = "val.idl_reject",
                            rule = "ADR-0006.8",
                            action = "reject",
                            resource = decl.resource.as_str(),
                            detail = %why,
                            "service call arguments refused"
                        );
                        return fail(self, ServiceError::InvalidArguments, &key);
                    }
                }
            }
            None => call.args.clone(),
        };

        // ---- P6: a `receipt=` method spends the receipt; any other method checks a carried one as evidence ----
        let mut entry = EntryContext {
            entity: call.caller.entity,
            space: call.caller.space,
            ..EntryContext::default()
        };
        let mut attested = None;
        match (&call.receipt, &method.receipt) {
            (None, Some(_)) => {
                let e = ReceiptError::Missing;
                self.refuse_receipt(&decl, &e, call.caller.session);
                return fail(self, ServiceError::ReceiptRejected { rule: e.rule() }, &key);
            }
            (None, None) => {}
            (Some(env), None) => {
                // Evidence only (contracts P6 revision 4.4): `ctx.player`/`ctx.session` from a receipt that passes
                // and names the asserted player; otherwise both stay absent (resource-originated call). A forgery is
                // a security event (`P6.evidence`); an expiry, a moved session or a foreign audience is not.
                match self.evidence_receipt(&call, env) {
                    Ok(v) if call.caller.player == Some(v.player) => {
                        entry.player = Some(v.player);
                        entry.session = Some(v.session);
                        entry.receipt = Receipt::new(env.clone());
                    }
                    Ok(_) => {
                        self.stats.evidence_stripped =
                            self.stats.evidence_stripped.saturating_add(1);
                    }
                    Err(e) => {
                        self.stats.evidence_stripped =
                            self.stats.evidence_stripped.saturating_add(1);
                        if e.is_forgery() {
                            tracing::warn!(
                                target: "vn::security",
                                r#type = "val.attest_invalid",
                                rule = "P6.evidence",
                                action = "strip",
                                resource = decl.resource.as_str(),
                                caller = call.caller.resource.as_deref().unwrap_or(""),
                                check = e.rule(),
                                "carried receipt failed the evidence check: the call runs without an acting player"
                            );
                        }
                    }
                }
            }
            (Some(env), Some(expected)) => {
                let verified = self.spend_receipt(&call, env, expected);
                match verified {
                    Ok(v) => {
                        // `$key` is the keyed activation's key, `$player` the verified PlayerId.
                        let subjects = BindSubjects {
                            key: (decl.placement == ScriptPlacement::Keyed)
                                .then_some(call.key.as_slice()),
                            player: Some(v.player.get()),
                        };
                        if let Err(e) =
                            check_binds_wire_with(&method.binds, &args, &v.record, &subjects)
                        {
                            self.stats.receipts_refused =
                                self.stats.receipts_refused.saturating_add(1);
                            tracing::warn!(
                                target: "vn::security",
                                r#type = "val.attest_invalid",
                                rule = "P6.bind",
                                action = "reject",
                                resource = decl.resource.as_str(),
                                session = v.session.get(),
                                player = v.player.get(),
                                detail = %e,
                                "bound argument differs from the attested event"
                            );
                            return fail(
                                self,
                                ServiceError::ReceiptRejected { rule: "P6.bind" },
                                &key,
                            );
                        }
                        entry.player = Some(v.player);
                        entry.session = Some(v.session);
                        entry.receipt = Receipt::new(env.clone());
                        let a = Attested {
                            player: v.player,
                            event_type: v.event_type.clone(),
                            event: v.record.clone(),
                        };
                        entry.attested = Some(a.clone());
                        attested = Some(a);
                    }
                    Err(e) => {
                        // A `receipt=` method: every refusal is an event and refuses the call. (W6secu-6's honest
                        // failures at other methods cannot occur here any more: those methods only check evidence.)
                        self.refuse_receipt(&decl, &e, call.caller.session);
                        return fail(self, ServiceError::ReceiptRejected { rule: e.rule() }, &key);
                    }
                }
            }
        }

        // ---- P3 (revision 4.4): the owner key, claimed last (after P4 admission below), immediately before the turn
        let owner = match call.idem.as_deref() {
            None => None,
            Some(k) => {
                let Some(resource) = call.caller.resource.clone() else {
                    // Only a resource chooses an owner key (the bus refuses one on a gateway-relayed client call).
                    return fail(self, ServiceError::InvalidArguments, &key);
                };
                if self.owner_keys.is_none() {
                    self.stats.idem_refused = self.stats.idem_refused.saturating_add(1);
                    return fail(self, ServiceError::IdemUnavailable, &key);
                }
                Some(OwnerKey {
                    resource,
                    target: call.service.as_str().to_owned(),
                    key: k.to_owned(),
                })
            }
        };

        let ctx = vserver::CallerContext {
            resource: call.caller.resource.clone().unwrap_or_default(),
            side: match call.caller.kind {
                CallerKind::Sim => vserver::Side::Sim,
                CallerKind::Client => vserver::Side::Client,
                _ => vserver::Side::Service,
            },
            node: call.caller.node.get(),
            player: entry.player.map(|p| vcore::PlayerId(p.get())),
            entity: call.caller.entity.map(|e| vcore::EntityId(e.get())),
            space: space_ref_out(call.caller.space.unwrap_or(SpaceRef::BASE)),
            session: entry.session.map(|s| vcore::SessionId(s.get())),
            call_id: vcore::CallId(hex(&call.call_id.bytes())),
            // P3: the caller's owner key when it sent one, else the CallId.
            idem: vcore::IdemKey(
                call.idem
                    .clone()
                    .unwrap_or_else(|| hex(&call.call_id.bytes())),
            ),
            // Only a `fenced` method's fence was admitted (below); any other method never sees an unadmitted one.
            fence: call
                .fence
                .as_ref()
                .filter(|_| method.fenced)
                .map(|l| vcore::Lease {
                    key: l.key.as_str().to_owned(),
                    epoch: vcore::Epoch(l.epoch.get()),
                }),
            receipt: entry
                .receipt
                .as_ref()
                .map(|r| vcore::Receipt(r.as_bytes().to_vec())),
            attested: attested.map(|a| vserver::Attested {
                player: vcore::PlayerId(a.player.get()),
                event_type: a.event_type,
                event: a.event,
            }),
        };
        let inv = Box::new(Invocation {
            resource: decl.resource.clone(),
            service: decl.service.clone(),
            method: call.method.clone(),
            args,
            ctx,
            entry,
        });

        // ---- P4: fence admission for `fenced` methods, requested by this receiving host ----
        let stage = if method.fenced {
            let (Some(lease), Some(entity), Some(space), Some(client)) = (
                call.fence.clone(),
                call.caller.entity,
                call.caller.space,
                self.fence.clone(),
            ) else {
                self.stats.fences_refused = self.stats.fences_refused.saturating_add(1);
                return fail(self, ServiceError::FenceRefused, &key);
            };
            // A fence names the resource whose lease it is; only that resource may present it.
            if call.caller.resource.as_deref() != Some(lease.resource.as_str()) {
                self.stats.fences_refused = self.stats.fences_refused.saturating_add(1);
                return fail(self, ServiceError::FenceRefused, &key);
            }
            Stage::Admit(client.admit(lease, Actor { entity, space }), inv)
        } else if let Some(o) = &owner {
            match self.claim(o, now) {
                Ok(fut) => Stage::Claim(fut, inv),
                Err(e) => return fail(self, e, &key),
            }
        } else {
            Stage::Invoke(invoke(exec, *inv))
        };
        self.stats.turns = self.stats.turns.saturating_add(1);
        self.turns.push(Turn {
            slot: key,
            call_id: call.call_id,
            partition,
            deadline: call.deadline,
            stage,
            owner,
        });
        true
    }

    /// Takes a claim-rate token of the calling resource and sends the owner-key claim (contracts P3 revision 4.4:
    /// (Q − 1,000)/H per second, burst 1,000; over the rate → `IdemUnavailable` at once, nothing claimed).
    fn claim(
        &mut self,
        o: &OwnerKey,
        now: Instant,
    ) -> Result<HostFuture<OwnerClaim>, ServiceError> {
        let Some(keys) = self.owner_keys.clone() else {
            self.stats.idem_refused = self.stats.idem_refused.saturating_add(1);
            return Err(ServiceError::IdemUnavailable);
        };
        let (rate, burst) = self.cfg.idem.rate(&o.resource);
        let b = self
            .buckets
            .entry(o.resource.clone())
            .or_insert(ClaimBucket {
                tokens: burst,
                at: now,
            });
        let dt = now.saturating_duration_since(b.at).as_secs_f64();
        b.tokens = (b.tokens + dt * rate).min(burst);
        b.at = now;
        if b.tokens < 1.0 {
            self.stats.idem_refused = self.stats.idem_refused.saturating_add(1);
            tracing::debug!(target: "vn::services", resource = %o.resource, "owner-key claim over the resource's rate: refused at once");
            return Err(ServiceError::IdemUnavailable);
        }
        b.tokens -= 1.0;
        let (quota, horizon) = self.cfg.idem.of(&o.resource);
        self.stats.idem_claims = self.stats.idem_claims.saturating_add(1);
        Ok(keys.claim(&o.resource, &o.target, &o.key, quota, horizon))
    }

    /// Releases the owner key of a turn that ends "not run" before its turn started (sent before the answer).
    fn release_owner(&mut self, o: &OwnerKey) {
        if let Some(keys) = &self.owner_keys {
            keys.release(&o.resource, &o.target, &o.key);
            self.stats.idem_released = self.stats.idem_released.saturating_add(1);
        }
    }

    /// The store's answer to an owner-key claim: run, or the refusal (and its security event).
    fn claimed(&mut self, o: &OwnerKey, c: OwnerClaim, now: Instant) -> Result<(), ServiceError> {
        match c {
            OwnerClaim::Fresh => Ok(()),
            OwnerClaim::Seen => {
                self.stats.idem_duplicates = self.stats.idem_duplicates.saturating_add(1);
                tracing::warn!(target: "vn::security", r#type = "svc.idem_replay", action = "refuse", rule = "P3", resource = %o.resource, service = %o.target, "owner idempotency key already claimed: refused, never run twice");
                Err(ServiceError::Duplicate)
            }
            OwnerClaim::Full => {
                self.stats.idem_refused = self.stats.idem_refused.saturating_add(1);
                let last = self.full_logged.get(&o.resource).copied();
                if last.is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(60))
                {
                    self.full_logged.insert(o.resource.clone(), now);
                    tracing::warn!(target: "vn::security", r#type = "svc.idem_full", action = "refuse", rule = "P3", resource = %o.resource, "the calling resource's owner-key table is full: its owner-keyed calls are refused");
                }
                Err(ServiceError::IdemUnavailable)
            }
            // Not durable: "not run", the caller retries under the same CallId and attempt.
            OwnerClaim::Failed => Err(ServiceError::Overloaded),
        }
    }

    /// The bound gateway of a receipt's session (T12). Unknown session: refused as foreign.
    fn bound_gateway(&self, env: &[u8]) -> Result<NodeId, ReceiptError> {
        let decoded = ReceiptEnvelope::decode(env).map_err(|_| ReceiptError::Malformed)?;
        self.sessions
            .as_ref()
            .and_then(|s| s.bound_gateway(decoded.receipt.session))
            .ok_or(ReceiptError::ForeignGateway)
    }

    /// Spends `env` for a `receipt=` method expecting `expected` (contracts P6 "Verification").
    fn spend_receipt(
        &mut self,
        call: &ServiceCall,
        env: &[u8],
        expected: &str,
    ) -> Result<vn_receipt::Verified, ReceiptError> {
        let bound = self.bound_gateway(env)?;
        let now = (self.cfg.clock)();
        let v = self
            .verifiers
            .get_mut(&call.service)
            .ok_or(ReceiptError::NoKeySet)?;
        v.verify(
            env,
            &Spend {
                event_type: expected,
                bound_gateway: Some(bound),
                player: call.caller.player,
                spend_as: Some(call.call_id.bytes()),
            },
            now,
        )
    }

    /// Checks a carried receipt as evidence (contracts P6 "Evidence, without spending"; nothing recorded).
    fn evidence_receipt(
        &self,
        call: &ServiceCall,
        env: &[u8],
    ) -> Result<vn_receipt::Verified, ReceiptError> {
        let bound = self.bound_gateway(env)?;
        let v = self
            .verifiers
            .get(&call.service)
            .ok_or(ReceiptError::NoKeySet)?;
        v.evidence(env, Some(bound), call.caller.player, (self.cfg.clock)())
    }

    fn poll_turns(&mut self, exec: &Executor, now: Instant) {
        let mut cx = Context::from_waker(Waker::noop());
        let turns = std::mem::take(&mut self.turns);
        let mut keep = Vec::with_capacity(turns.len());
        // (turn, result, true if the turn ran: its result is cached for CallId dedupe)
        let mut done: Vec<(Turn, CallResult, bool)> = Vec::new();
        for mut t in turns {
            if now >= t.deadline {
                self.stats.deadline_misses = self.stats.deadline_misses.saturating_add(1);
                // A turn still waiting for its owner-key claim never started: release the key (P3 revision 4.4; the
                // release follows the claim on the store lane, so it lands after it).
                if matches!(t.stage, Stage::Claim(..))
                    && let Some(o) = t.owner.clone()
                {
                    self.release_owner(&o);
                }
                done.push((t, Err(ServiceError::DeadlineExceeded), false));
                continue;
            }
            loop {
                match &mut t.stage {
                    Stage::Admit(fut, _) => match fut.as_mut().poll(&mut cx) {
                        Poll::Pending => {
                            keep.push(t);
                            break;
                        }
                        Poll::Ready(Admission::Admitted) => {
                            let Stage::Admit(_, inv) = std::mem::replace(
                                &mut t.stage,
                                Stage::Invoke(Box::pin(std::future::pending())),
                            ) else {
                                break;
                            };
                            // P3: the owner-key claim is the last check, after P4 admission.
                            match t.owner.clone() {
                                Some(o) => match self.claim(&o, now) {
                                    Ok(fut) => t.stage = Stage::Claim(fut, inv),
                                    Err(e) => {
                                        done.push((t, Err(e), false));
                                        break;
                                    }
                                },
                                None => t.stage = Stage::Invoke(invoke(exec, *inv)),
                            }
                        }
                        Poll::Ready(_) => {
                            self.stats.fences_refused = self.stats.fences_refused.saturating_add(1);
                            done.push((t, Err(ServiceError::FenceRefused), false));
                            break;
                        }
                    },
                    Stage::Claim(fut, _) => match fut.as_mut().poll(&mut cx) {
                        Poll::Pending => {
                            keep.push(t);
                            break;
                        }
                        Poll::Ready(c) => {
                            let Some(o) = t.owner.clone() else {
                                break;
                            };
                            match self.claimed(&o, c, now) {
                                Ok(()) => {
                                    let Stage::Claim(_, inv) = std::mem::replace(
                                        &mut t.stage,
                                        Stage::Invoke(Box::pin(std::future::pending())),
                                    ) else {
                                        break;
                                    };
                                    t.stage = Stage::Invoke(invoke(exec, *inv));
                                }
                                Err(e) => {
                                    if c == OwnerClaim::Failed {
                                        // Possibly durable with its answer lost: release so the retry can run once.
                                        self.release_owner(&o);
                                    }
                                    done.push((t, Err(e), false));
                                    break;
                                }
                            }
                        }
                    },
                    Stage::Invoke(fut) => match fut.as_mut().poll(&mut cx) {
                        Poll::Pending => {
                            keep.push(t);
                            break;
                        }
                        Poll::Ready(r) => {
                            let r = match r {
                                Some(Ok(bytes)) => Ok(bytes),
                                Some(Err(e)) => Err(ServiceError::App(e.case().to_owned())),
                                None => Err(ServiceError::Faulted),
                            };
                            // A turn that ran (success or the handler's own error) commits; a VM fault does not.
                            let ran = !matches!(r, Err(ServiceError::Faulted));
                            done.push((t, r, ran));
                            break;
                        }
                    },
                }
            }
        }
        self.turns = keep;
        for (t, r, cache) in done {
            self.complete(t.call_id, r, now, cache);
            self.release_slot(&t.slot);
        }
    }

    /// Periodic maintenance: self-fence check, dedupe expiry.
    pub fn tick(&mut self, now: Instant) {
        for (service, partition) in self.leases.check(now) {
            self.drop_partition(&service, partition);
        }
        self.dedupe.expire(now);
    }
}

fn invoke(exec: &Executor, inv: Invocation) -> HostFuture<Option<Result<Vec<u8>, CallError>>> {
    exec.deliver()
        .to(&inv.resource)
        .matching("service", Val::str(&inv.service))
        .context(inv.entry)
        .on_call(inv.method, inv.args, inv.ctx)
}

/// The default P of keyed script services.
pub const KEYED_PARTITIONS: u16 = DEFAULT_PARTITIONS;
