// SPDX-License-Identifier: MIT OR Apache-2.0
//! The capability model (ADR-0004 §h table, contracts §5.12, ADR-0006 §1 "interface = capability unit").
//!
//! - A resource **requests** capabilities in `[capabilities] request`; the operator **approves** them in world config
//!   ([`Approval`]); the runtime binds only the intersection, per side ([`EffectiveCaps`]). Ungranted APIs do not resolve.
//! - Escalations on update need re-approval ([`escalations`]).
//! - `script.eval` and `http` are exclusive, also across declared dependencies and callers, and an eval resource may not
//!   read an `http` resource's KV namespace (RES-14). That world-level rule is [`check_world_policy`].
//! - `mgmt.*` is reserved until ADR-0007 (RES-15): requesting it fails.
//! - The client side gets only client-scope capabilities; the client ceiling itself is [`crate::ceiling`].

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use vn_types::ResourceId;

use crate::side::{Profile, Side};

/// Access mode of a cross-resource KV grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KvMode {
    /// `:r`
    Read,
    /// `:rw`
    ReadWrite,
}

/// One capability id.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// `http` (P7), with destinations from `[capabilities.http]`.
    Http,
    /// `script.eval` (contracts §5.12).
    ScriptEval,
    /// `kv`: the resource's own namespace (P9).
    Kv,
    /// `kv:<res>/<prefix>:r|rw`: another resource's namespace.
    KvOther {
        /// Namespace owner.
        resource: ResourceId,
        /// Key prefix (may be empty: the whole namespace).
        prefix: String,
        /// Mode.
        mode: KvMode,
    },
    /// `plugin:<plugin>/<service>[#<method>]` (P8).
    Plugin {
        /// Plugin id.
        plugin: String,
        /// Service.
        service: String,
        /// One method, or every method when absent.
        method: Option<String>,
    },
    /// `svc:<res>.<svc>/<m>`: a method whose `callers` includes `granted`.
    Svc {
        /// Resource.
        resource: ResourceId,
        /// Service or export interface.
        service: String,
        /// Method.
        method: String,
    },
    /// `leases` (P4).
    Leases,
    /// `links.set` (P5).
    LinksSet,
    /// `links.others` (P5).
    LinksOthers,
    /// `locks.set` (P5).
    LocksSet,
    /// `placement.hints` (§d.3).
    PlacementHints,
    /// `instances.create`.
    InstancesCreate,
    /// `instances.move`.
    InstancesMove,
    /// `instances.move.others`.
    InstancesMoveOthers,
    /// `instances.move.locked` (audited).
    InstancesMoveLocked,
    /// `world.teleport`.
    WorldTeleport,
    /// `connection.hook` (J3/J4, audited).
    ConnectionHook,
    /// `identity.claims` (audited).
    IdentityClaims,
    /// `identity.ip` (audited).
    IdentityIp,
    /// `identity.account` (audited).
    IdentityAccount,
    /// `sessions.kick` (audited).
    SessionsKick,
    /// `luau.native`: native codegen, server only.
    LuauNative,
    /// Client grantable: natives of class `world-owned-write`.
    WorldOwnedWrite,
    /// Client grantable: natives of class `player-control`.
    PlayerControl,
    /// Client grantable: `ui.web` (ADR-0009).
    UiWeb,
    /// Client consent-gated: microphone.
    Microphone,
    /// Client consent-gated: clipboard.
    Clipboard,
    /// Client consent-gated: open-URL.
    OpenUrl,
    /// Client consent-gated: screen capture.
    ScreenCapture,
}

/// Where a capability can be bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityScope {
    /// Sim and service sides only (ADR-0006 G2 `server-only`).
    Server,
    /// Client side only.
    Client,
}

/// A capability string failed to parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityParseError {
    /// Not a known capability.
    #[error("unknown capability {0:?}")]
    Unknown(String),
    /// `mgmt.*` is not generated until ADR-0007 is accepted (RES-15).
    #[error("capability {0:?} is reserved until ADR-0007 (RES-15)")]
    Reserved(String),
    /// A parameterised capability with a bad part.
    #[error("malformed capability {cap:?}: {reason}")]
    Malformed {
        /// The input.
        cap: String,
        /// Why.
        reason: &'static str,
    },
}

const SIMPLE: &[(&str, Capability)] = &[
    ("http", Capability::Http),
    ("script.eval", Capability::ScriptEval),
    ("kv", Capability::Kv),
    ("leases", Capability::Leases),
    ("links.set", Capability::LinksSet),
    ("links.others", Capability::LinksOthers),
    ("locks.set", Capability::LocksSet),
    ("placement.hints", Capability::PlacementHints),
    ("instances.create", Capability::InstancesCreate),
    ("instances.move", Capability::InstancesMove),
    ("instances.move.others", Capability::InstancesMoveOthers),
    ("instances.move.locked", Capability::InstancesMoveLocked),
    ("world.teleport", Capability::WorldTeleport),
    ("connection.hook", Capability::ConnectionHook),
    ("identity.claims", Capability::IdentityClaims),
    ("identity.ip", Capability::IdentityIp),
    ("identity.account", Capability::IdentityAccount),
    ("sessions.kick", Capability::SessionsKick),
    ("luau.native", Capability::LuauNative),
    ("world-owned-write", Capability::WorldOwnedWrite),
    ("player-control", Capability::PlayerControl),
    ("ui.web", Capability::UiWeb),
    ("microphone", Capability::Microphone),
    ("clipboard", Capability::Clipboard),
    ("open-url", Capability::OpenUrl),
    ("screen-capture", Capability::ScreenCapture),
];

fn is_ident(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    match b.split_first() {
        Some((first, rest)) => {
            b.len() <= max
                && first.is_ascii_lowercase()
                && rest.iter().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_'
                })
        }
        None => false,
    }
}

fn is_kv_prefix(s: &str) -> bool {
    s.len() <= crate::limits::KV_KEY_MAX_BYTES
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
}

impl Capability {
    /// Parses a capability id.
    pub fn parse(s: &str) -> Result<Self, CapabilityParseError> {
        if let Some((_, cap)) = SIMPLE.iter().find(|(name, _)| *name == s) {
            return Ok(cap.clone());
        }
        let malformed = |reason| CapabilityParseError::Malformed {
            cap: s.to_owned(),
            reason,
        };
        if s == "mgmt" || s.starts_with("mgmt.") {
            return Err(CapabilityParseError::Reserved(s.to_owned()));
        }
        if let Some(rest) = s.strip_prefix("kv:") {
            let (body, mode) = rest
                .rsplit_once(':')
                .ok_or_else(|| malformed("expected kv:<res>/<prefix>:r|rw"))?;
            let mode = match mode {
                "r" => KvMode::Read,
                "rw" => KvMode::ReadWrite,
                _ => return Err(malformed("mode must be r or rw")),
            };
            let (res, prefix) = body
                .split_once('/')
                .ok_or_else(|| malformed("expected kv:<res>/<prefix>:r|rw"))?;
            let resource = ResourceId::new(res).map_err(|_| malformed("bad resource name"))?;
            if !is_kv_prefix(prefix) {
                return Err(malformed("bad key prefix"));
            }
            return Ok(Capability::KvOther {
                resource,
                prefix: prefix.to_owned(),
                mode,
            });
        }
        if let Some(rest) = s.strip_prefix("plugin:") {
            let (plugin, tail) = rest
                .split_once('/')
                .ok_or_else(|| malformed("expected plugin:<plugin>/<service>[#<method>]"))?;
            let (service, method) = match tail.split_once('#') {
                Some((svc, m)) => (svc, Some(m)),
                None => (tail, None),
            };
            if !is_ident(plugin, 64) || !is_ident(service, 64) {
                return Err(malformed("bad plugin or service name"));
            }
            if let Some(m) = method
                && !is_ident(m, 64)
            {
                return Err(malformed("bad method name"));
            }
            return Ok(Capability::Plugin {
                plugin: plugin.to_owned(),
                service: service.to_owned(),
                method: method.map(str::to_owned),
            });
        }
        if let Some(rest) = s.strip_prefix("svc:") {
            let (target, method) = rest
                .split_once('/')
                .ok_or_else(|| malformed("expected svc:<res>.<svc>/<m>"))?;
            let (res, service) = target
                .split_once('.')
                .ok_or_else(|| malformed("expected svc:<res>.<svc>/<m>"))?;
            let resource = ResourceId::new(res).map_err(|_| malformed("bad resource name"))?;
            if !is_ident(service, 64) || !is_ident(method, 64) {
                return Err(malformed("bad service or method name"));
            }
            return Ok(Capability::Svc {
                resource,
                service: service.to_owned(),
                method: method.to_owned(),
            });
        }
        Err(CapabilityParseError::Unknown(s.to_owned()))
    }

    /// Where the capability can be bound.
    pub fn scope(&self) -> CapabilityScope {
        match self {
            Capability::WorldOwnedWrite
            | Capability::PlayerControl
            | Capability::UiWeb
            | Capability::Microphone
            | Capability::Clipboard
            | Capability::OpenUrl
            | Capability::ScreenCapture => CapabilityScope::Client,
            _ => CapabilityScope::Server,
        }
    }

    /// Whether the capability may exist on `side`. `shared` code gets none (pure modules only).
    pub fn allowed_on(&self, side: Side) -> bool {
        match side {
            Side::Client => self.scope() == CapabilityScope::Client,
            Side::Sim | Side::Service => self.scope() == CapabilityScope::Server,
            Side::Shared => false,
        }
    }

    /// Consent-gated client capabilities (prompt and indicator, contracts §5.12).
    pub fn is_consent_gated(&self) -> bool {
        matches!(
            self,
            Capability::Microphone
                | Capability::Clipboard
                | Capability::OpenUrl
                | Capability::ScreenCapture
        )
    }

    /// Audited capabilities (ADR-0004 §h).
    pub fn is_audited(&self) -> bool {
        matches!(
            self,
            Capability::InstancesMoveLocked
                | Capability::ConnectionHook
                | Capability::IdentityClaims
                | Capability::IdentityIp
                | Capability::IdentityAccount
                | Capability::SessionsKick
        )
    }

    /// Whether this grant covers `needed` (a service-wide plugin grant covers each of its methods).
    pub fn covers(&self, needed: &Capability) -> bool {
        if self == needed {
            return true;
        }
        match (self, needed) {
            (
                Capability::Plugin {
                    plugin: p,
                    service: s,
                    method: None,
                },
                Capability::Plugin {
                    plugin: np,
                    service: ns,
                    ..
                },
            ) => p == np && s == ns,
            (
                Capability::KvOther {
                    resource: r,
                    prefix: p,
                    mode,
                },
                Capability::KvOther {
                    resource: nr,
                    prefix: np,
                    mode: nm,
                },
            ) => {
                r == nr
                    && np.starts_with(p.as_str())
                    && (*mode == KvMode::ReadWrite || *nm == KvMode::Read)
            }
            _ => false,
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some((name, _)) = SIMPLE.iter().find(|(_, c)| c == self) {
            return f.write_str(name);
        }
        match self {
            Capability::KvOther {
                resource,
                prefix,
                mode,
            } => write!(
                f,
                "kv:{resource}/{prefix}:{}",
                match mode {
                    KvMode::Read => "r",
                    KvMode::ReadWrite => "rw",
                }
            ),
            Capability::Plugin {
                plugin,
                service,
                method,
            } => match method {
                Some(m) => write!(f, "plugin:{plugin}/{service}#{m}"),
                None => write!(f, "plugin:{plugin}/{service}"),
            },
            Capability::Svc {
                resource,
                service,
                method,
            } => write!(f, "svc:{resource}.{service}/{method}"),
            _ => f.write_str("?"),
        }
    }
}

/// An exact `http` destination: `host[:port]`, HTTPS (contracts §5.12).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpDestination {
    host: String,
    port: Option<u16>,
}

impl HttpDestination {
    /// Parses `host[:port]`. Exact DNS names only: no wildcards, no IP literals, no single-label hosts
    /// (`[INVENTED]` stricter reading of "exact hosts"; `egress` still validates the resolved address).
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let (host, port) = match s.rsplit_once(':') {
            Some((h, p)) => {
                let port: u16 = p.parse().map_err(|_| "bad port")?;
                if port == 0 {
                    return Err("bad port");
                }
                (h, Some(port))
            }
            None => (s, None),
        };
        if host.is_empty() || host.len() > 253 {
            return Err("bad host length");
        }
        let labels: Vec<&str> = host.split('.').collect();
        if labels.len() < 2 {
            return Err("single-label hosts are refused");
        }
        for label in &labels {
            let b = label.as_bytes();
            if b.is_empty() || b.len() > 63 {
                return Err("bad label length");
            }
            if !b
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            {
                return Err("host must be lowercase letters, digits, '-' and '.' (no wildcards)");
            }
            if b.first() == Some(&b'-') || b.last() == Some(&b'-') {
                return Err("label starts or ends with '-'");
            }
        }
        if labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|c| c.is_ascii_digit()))
        {
            return Err("IP literals are refused");
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }
    /// The host.
    pub fn host(&self) -> &str {
        &self.host
    }
    /// The port (443 when absent).
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(443)
    }
}

impl fmt::Display for HttpDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(p) => write!(f, "{}:{p}", self.host),
            None => f.write_str(&self.host),
        }
    }
}

/// What the operator approved for one resource in world config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Approval {
    /// Approved capabilities.
    pub capabilities: BTreeSet<Capability>,
    /// Approved `http` destinations.
    pub http_destinations: BTreeSet<HttpDestination>,
    /// Approved `script.eval.grants`.
    pub eval_grants: BTreeSet<Capability>,
}

/// What a resource asks for (from its manifest).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// Requested capabilities.
    pub capabilities: BTreeSet<Capability>,
    /// Requested `http` destinations.
    pub http_destinations: BTreeSet<HttpDestination>,
    /// Requested `script.eval.grants`.
    pub eval_grants: BTreeSet<Capability>,
}

/// Why capabilities could not be bound.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityRefusal {
    /// Requested but not approved: the resource waits for (re-)approval.
    #[error("not approved: {0:?}")]
    NotApproved(Vec<String>),
}

/// The capabilities bound into one VM.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveCaps {
    side: Option<Side>,
    caps: BTreeSet<Capability>,
    http: BTreeSet<HttpDestination>,
    eval_grants: BTreeSet<Capability>,
}

impl EffectiveCaps {
    /// No capabilities (pure modules only).
    pub fn none(side: Side) -> Self {
        Self {
            side: Some(side),
            ..Self::default()
        }
    }
    /// Binds `request ∩ approval` for `side`. In the dev profile every request counts as approved (contracts §3.2).
    pub fn bind(
        side: Side,
        request: &Request,
        approval: &Approval,
        profile: Profile,
    ) -> Result<Self, CapabilityRefusal> {
        if profile == Profile::Production {
            let mut missing: Vec<String> = request
                .capabilities
                .iter()
                .filter(|c| !approval.capabilities.iter().any(|a| a.covers(c)))
                .map(ToString::to_string)
                .collect();
            missing.extend(
                request
                    .http_destinations
                    .difference(&approval.http_destinations)
                    .map(|d| format!("http destination {d}")),
            );
            missing.extend(
                request
                    .eval_grants
                    .difference(&approval.eval_grants)
                    .map(|g| format!("script.eval grant {g}")),
            );
            if !missing.is_empty() {
                return Err(CapabilityRefusal::NotApproved(missing));
            }
        }
        let caps: BTreeSet<Capability> = request
            .capabilities
            .iter()
            .filter(|c| c.allowed_on(side))
            .cloned()
            .collect();
        let http = if caps.contains(&Capability::Http) {
            request.http_destinations.clone()
        } else {
            BTreeSet::new()
        };
        let eval_grants = if caps.contains(&Capability::ScriptEval) {
            request.eval_grants.clone()
        } else {
            BTreeSet::new()
        };
        Ok(Self {
            side: Some(side),
            caps,
            http,
            eval_grants,
        })
    }
    /// Test and dev helper: exactly these capabilities, no destinations.
    pub fn from_caps(side: Side, caps: impl IntoIterator<Item = Capability>) -> Self {
        Self {
            side: Some(side),
            caps: caps.into_iter().filter(|c| c.allowed_on(side)).collect(),
            http: BTreeSet::new(),
            eval_grants: BTreeSet::new(),
        }
    }
    /// Adds approved destinations (only meaningful with `http`).
    pub fn with_http_destinations(mut self, d: impl IntoIterator<Item = HttpDestination>) -> Self {
        if self.caps.contains(&Capability::Http) {
            self.http.extend(d);
        }
        self
    }
    /// Adds eval grants (only meaningful with `script.eval`; never `http`, `plugin:*` or `script.eval`).
    pub fn with_eval_grants(mut self, g: impl IntoIterator<Item = Capability>) -> Self {
        if self.caps.contains(&Capability::ScriptEval) {
            self.eval_grants
                .extend(g.into_iter().filter(|c| eval_grant_allowed(c).is_ok()));
        }
        self
    }
    /// The side these were bound for.
    pub fn side(&self) -> Option<Side> {
        self.side
    }
    /// Whether `cap` is bound (directly or by a covering grant).
    pub fn has(&self, cap: &Capability) -> bool {
        self.caps.iter().any(|c| c.covers(cap))
    }
    /// Every bound capability.
    pub fn iter(&self) -> impl Iterator<Item = &Capability> {
        self.caps.iter()
    }
    /// Whether a plugin method may be called (P8).
    pub fn allows_plugin(&self, plugin: &str, service: &str, method: &str) -> bool {
        self.has(&Capability::Plugin {
            plugin: plugin.to_owned(),
            service: service.to_owned(),
            method: Some(method.to_owned()),
        })
    }
    /// Whether another resource's KV key may be accessed (P9 `kv:<res>/<prefix>:r|rw`).
    pub fn allows_foreign_kv(&self, owner: &ResourceId, key: &str, write: bool) -> bool {
        self.caps.iter().any(|c| match c {
            Capability::KvOther {
                resource,
                prefix,
                mode,
            } => {
                resource == owner
                    && key.starts_with(prefix.as_str())
                    && (!write || *mode == KvMode::ReadWrite)
            }
            _ => false,
        })
    }
    /// Whether an `http` destination is allowed.
    pub fn allows_http(&self, host: &str, port: u16) -> bool {
        self.caps.contains(&Capability::Http)
            && self
                .http
                .iter()
                .any(|d| d.host() == host && d.port() == port)
    }
    /// The eval grants (capabilities eval'd chunks may use).
    pub fn eval_grants(&self) -> &BTreeSet<Capability> {
        &self.eval_grants
    }
}

/// Whether `cap` may be an eval grant (contracts §5.12: never `http`, `plugin:*` or `script.eval`).
pub fn eval_grant_allowed(cap: &Capability) -> Result<(), &'static str> {
    match cap {
        Capability::Http => Err("http is never an eval grant"),
        Capability::Plugin { .. } => Err("plugin:* is never an eval grant"),
        Capability::ScriptEval => Err("script.eval is never an eval grant"),
        _ => Ok(()),
    }
}

/// A capability escalation found on update (contracts §5.12: needs re-approval).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Escalation {
    /// A new capability.
    Capability(Capability),
    /// A new destination.
    HttpDestination(HttpDestination),
    /// A new eval grant.
    EvalGrant(Capability),
}

/// Lists what `new` asks for beyond `approved`.
pub fn escalations(approved: &Approval, new: &Request) -> Vec<Escalation> {
    let mut out: Vec<Escalation> = new
        .capabilities
        .iter()
        .filter(|c| !approved.capabilities.iter().any(|a| a.covers(c)))
        .cloned()
        .map(Escalation::Capability)
        .collect();
    out.extend(
        new.http_destinations
            .difference(&approved.http_destinations)
            .cloned()
            .map(Escalation::HttpDestination),
    );
    out.extend(
        new.eval_grants
            .difference(&approved.eval_grants)
            .cloned()
            .map(Escalation::EvalGrant),
    );
    out
}

/// One resource as the world policy sees it.
#[derive(Debug, Clone)]
pub struct PolicyEntry<'a> {
    /// The resource.
    pub resource: &'a ResourceId,
    /// Its declared resource dependencies.
    pub dependencies: &'a BTreeSet<ResourceId>,
    /// Its requested capabilities.
    pub capabilities: &'a BTreeSet<Capability>,
}

/// A violation of the world-level exclusivity rules.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyViolation {
    /// A resource asks for both `script.eval` and `http`.
    #[error("{0}: script.eval and http are exclusive")]
    EvalWithHttp(ResourceId),
    /// An eval resource and an http resource are linked by a dependency (either direction, transitively).
    #[error("{eval} (script.eval) and {http} (http) are linked by a dependency")]
    EvalHttpDependency {
        /// The eval resource.
        eval: ResourceId,
        /// The http resource.
        http: ResourceId,
    },
    /// An eval resource and an http resource are linked by a `svc:` grant (either direction).
    #[error("{eval} (script.eval) and {http} (http) are linked by a svc: grant")]
    EvalHttpCaller {
        /// The eval resource.
        eval: ResourceId,
        /// The http resource.
        http: ResourceId,
    },
    /// RES-14: an eval resource holds a KV grant on an http resource's namespace.
    #[error("{eval} (script.eval) holds a kv grant on {http}'s namespace (RES-14)")]
    EvalReadsHttpKv {
        /// The eval resource.
        eval: ResourceId,
        /// The http resource.
        http: ResourceId,
    },
}

/// Checks the `script.eval` ⟂ `http` rules over every resource of a world (contracts §5.12, RES-14). Violations are
/// load failures ("refused combinations fail at load").
pub fn check_world_policy(entries: &[PolicyEntry<'_>]) -> Vec<PolicyViolation> {
    let by_id: BTreeMap<&ResourceId, &PolicyEntry<'_>> =
        entries.iter().map(|e| (e.resource, e)).collect();
    let has = |id: &ResourceId, cap: &Capability| {
        by_id.get(id).is_some_and(|e| e.capabilities.contains(cap))
    };
    // Transitive dependency closure per resource.
    let closure = |start: &ResourceId| -> BTreeSet<ResourceId> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![start.clone()];
        while let Some(cur) = stack.pop() {
            if let Some(e) = by_id.get(&cur) {
                for d in e.dependencies {
                    if seen.insert(d.clone()) {
                        stack.push(d.clone());
                    }
                }
            }
        }
        seen
    };
    let mut out = Vec::new();
    for e in entries {
        let eval = e.capabilities.contains(&Capability::ScriptEval);
        let http = e.capabilities.contains(&Capability::Http);
        if eval && http {
            out.push(PolicyViolation::EvalWithHttp(e.resource.clone()));
        }
        let deps = closure(e.resource);
        for d in &deps {
            if eval && has(d, &Capability::Http) {
                out.push(PolicyViolation::EvalHttpDependency {
                    eval: e.resource.clone(),
                    http: d.clone(),
                });
            }
            if http && has(d, &Capability::ScriptEval) {
                out.push(PolicyViolation::EvalHttpDependency {
                    eval: d.clone(),
                    http: e.resource.clone(),
                });
            }
        }
        for c in e.capabilities {
            match c {
                Capability::Svc { resource, .. } => {
                    if eval && has(resource, &Capability::Http) {
                        out.push(PolicyViolation::EvalHttpCaller {
                            eval: e.resource.clone(),
                            http: resource.clone(),
                        });
                    }
                    if http && has(resource, &Capability::ScriptEval) {
                        out.push(PolicyViolation::EvalHttpCaller {
                            eval: resource.clone(),
                            http: e.resource.clone(),
                        });
                    }
                }
                Capability::KvOther { resource, .. }
                    if eval && has(resource, &Capability::Http) =>
                {
                    out.push(PolicyViolation::EvalReadsHttpKv {
                        eval: e.resource.clone(),
                        http: resource.clone(),
                    });
                }
                _ => {}
            }
        }
    }
    out.sort_by_key(|v| v.to_string());
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(s: &str) -> ResourceId {
        ResourceId::new(s).unwrap()
    }

    #[test]
    fn parse_and_display_round_trip() {
        for s in [
            "http",
            "script.eval",
            "kv",
            "kv:acme-map/prefs/:r",
            "kv:acme-map/:rw",
            "plugin:acme-bank/bank",
            "plugin:acme-bank/bank#credit",
            "svc:acme-map.routes/lookup",
            "instances.move.locked",
            "screen-capture",
        ] {
            let c = Capability::parse(s).unwrap();
            assert_eq!(c.to_string(), s);
        }
    }

    #[test]
    fn parse_refuses_bad_and_reserved() {
        assert!(matches!(
            Capability::parse("mgmt.resources"),
            Err(CapabilityParseError::Reserved(_))
        ));
        for bad in [
            "",
            "HTTP",
            "kv:Acme/x:r",
            "kv:acme/x:w",
            "kv:acme/x",
            "plugin:acme/",
            "plugin:/svc",
            "plugin:a/b#",
            "svc:acme/m",
            "svc:acme.s/",
            "raw.invoke",
            "file-system",
        ] {
            assert!(Capability::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn scopes() {
        assert!(Capability::Http.allowed_on(Side::Sim));
        assert!(!Capability::Http.allowed_on(Side::Client));
        assert!(!Capability::ScriptEval.allowed_on(Side::Client));
        assert!(Capability::Microphone.allowed_on(Side::Client));
        assert!(!Capability::Microphone.allowed_on(Side::Service));
        assert!(!Capability::Kv.allowed_on(Side::Shared));
        assert!(Capability::Microphone.is_consent_gated());
        assert!(Capability::SessionsKick.is_audited());
    }

    #[test]
    fn covering_grants() {
        let svc_wide = Capability::parse("plugin:acme-bank/bank").unwrap();
        let one = Capability::parse("plugin:acme-bank/bank#credit").unwrap();
        assert!(svc_wide.covers(&one));
        assert!(!one.covers(&svc_wide));
        let rw = Capability::parse("kv:map/prefs/:rw").unwrap();
        let r = Capability::parse("kv:map/prefs/x:r").unwrap();
        assert!(rw.covers(&r));
        assert!(!r.covers(&rw));
    }

    #[test]
    fn destinations() {
        assert!(HttpDestination::parse("api.example.com").is_ok());
        assert_eq!(
            HttpDestination::parse("api.example.com:8443")
                .unwrap()
                .port(),
            8443
        );
        for bad in [
            "localhost",
            "*.example.com",
            "127.0.0.1",
            "10.0.0.1:443",
            "[::1]",
            "API.example.com",
            "a..b",
            "-a.com",
            "a.com:0",
            "a.com:99999",
        ] {
            assert!(HttpDestination::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn binding_requires_approval_in_production_only() {
        let req = Request {
            capabilities: [Capability::Kv, Capability::Http, Capability::Microphone]
                .into_iter()
                .collect(),
            http_destinations: [HttpDestination::parse("api.example.com").unwrap()]
                .into_iter()
                .collect(),
            eval_grants: BTreeSet::new(),
        };
        let none = Approval::default();
        assert!(matches!(
            EffectiveCaps::bind(Side::Sim, &req, &none, Profile::Production),
            Err(CapabilityRefusal::NotApproved(m)) if m.len() == 4
        ));
        let dev = EffectiveCaps::bind(Side::Sim, &req, &none, Profile::Dev).unwrap();
        assert!(dev.has(&Capability::Kv));
        assert!(
            !dev.has(&Capability::Microphone),
            "client cap not bound on sim"
        );
        assert!(dev.allows_http("api.example.com", 443));
        assert!(!dev.allows_http("api.example.com", 8443));
        let client = EffectiveCaps::bind(Side::Client, &req, &none, Profile::Dev).unwrap();
        assert!(!client.has(&Capability::Kv));
        assert!(client.has(&Capability::Microphone));
    }

    #[test]
    fn escalations_are_listed() {
        let approved = Approval {
            capabilities: [Capability::Kv].into_iter().collect(),
            ..Approval::default()
        };
        let new = Request {
            capabilities: [Capability::Kv, Capability::Leases].into_iter().collect(),
            ..Request::default()
        };
        assert_eq!(
            escalations(&approved, &new),
            vec![Escalation::Capability(Capability::Leases)]
        );
    }

    #[test]
    fn eval_http_exclusivity_and_res14() {
        let (a, b, c, d) = (rid("evaler"), rid("fetcher"), rid("middle"), rid("other"));
        let none = BTreeSet::new();
        let no_caps: BTreeSet<Capability> = BTreeSet::new();
        let dep_b: BTreeSet<_> = [b.clone()].into_iter().collect();
        let dep_c: BTreeSet<_> = [c.clone()].into_iter().collect();
        let eval: BTreeSet<_> = [Capability::ScriptEval].into_iter().collect();
        let http: BTreeSet<_> = [Capability::Http].into_iter().collect();
        let both: BTreeSet<_> = [Capability::ScriptEval, Capability::Http]
            .into_iter()
            .collect();
        let kv_grant: BTreeSet<_> = [
            Capability::ScriptEval,
            Capability::parse("kv:fetcher/:r").unwrap(),
        ]
        .into_iter()
        .collect();
        let svc_grant: BTreeSet<_> = [
            Capability::ScriptEval,
            Capability::parse("svc:fetcher.api/get").unwrap(),
        ]
        .into_iter()
        .collect();

        // Same resource.
        let v = check_world_policy(&[PolicyEntry {
            resource: &a,
            dependencies: &none,
            capabilities: &both,
        }]);
        assert_eq!(v, vec![PolicyViolation::EvalWithHttp(a.clone())]);
        // Transitive dependency a -> c -> b.
        let v = check_world_policy(&[
            PolicyEntry {
                resource: &a,
                dependencies: &dep_c,
                capabilities: &eval,
            },
            PolicyEntry {
                resource: &c,
                dependencies: &dep_b,
                capabilities: &no_caps,
            },
            PolicyEntry {
                resource: &b,
                dependencies: &none,
                capabilities: &http,
            },
        ]);
        assert!(v.contains(&PolicyViolation::EvalHttpDependency {
            eval: a.clone(),
            http: b.clone()
        }));
        // RES-14 KV read grant and svc: caller grant.
        let v = check_world_policy(&[
            PolicyEntry {
                resource: &a,
                dependencies: &none,
                capabilities: &kv_grant,
            },
            PolicyEntry {
                resource: &b,
                dependencies: &none,
                capabilities: &http,
            },
            PolicyEntry {
                resource: &d,
                dependencies: &none,
                capabilities: &svc_grant,
            },
        ]);
        assert!(v.contains(&PolicyViolation::EvalReadsHttpKv {
            eval: a.clone(),
            http: b.clone()
        }));
        assert!(v.contains(&PolicyViolation::EvalHttpCaller {
            eval: d.clone(),
            http: b.clone()
        }));
        // Unrelated resources are fine.
        assert!(
            check_world_policy(&[
                PolicyEntry {
                    resource: &a,
                    dependencies: &none,
                    capabilities: &eval,
                },
                PolicyEntry {
                    resource: &b,
                    dependencies: &none,
                    capabilities: &http,
                },
            ])
            .is_empty()
        );
    }
}
