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
//! - **At-least-once with dedupe (P3):** completed turns are cached by CallId (bounded, 10 min `[INVENTED]` in
//!   memory; the ≥24 h durable dedupe is the KV and owner side's job); a retry of a queued or running call attaches
//!   to it.
//! - **P6, before invoking:** a `receipt=` method needs a receipt that the service's own verifier (audience
//!   `service:<resource>/<service>` `[INVENTED]`) accepts: the key set signed under the pinned attestation root,
//!   signer = the session's bound gateway (T12, [`SessionDirectory`]), audience, `exp`, single use, the payload
//!   digest, the event type, and the asserted player. Then every `receipt-bind` argument must equal its attested
//!   field (`vn_runtime_core::receipt`). The handler gets `ctx.attested`. A service child asserts a player only with
//!   that player's verified receipt; without one the call is service-originated (`ctx.player = nil`, F-5).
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

use vn_receipt::{Expect, ReceiptEnvelope, ReceiptError, Verifier, VerifierConfig, WallAndMono};
use vn_runtime_core::executor::{EntryContext, Executor};
use vn_runtime_core::host::{Attested, Receipt};
use vn_runtime_core::manifest::{Manifest, Placement};
use vn_runtime_core::receipt::{Bind, check_binds_wire, parse_binds};
use vn_runtime_core::vn_api::services::call::CallError;
use vn_runtime_core::vn_api::services::services_dispatch::Dispatch as _;
use vn_runtime_core::vn_api::support::{HostFuture, Val};
use vn_runtime_core::vn_api::types::core as vcore;
use vn_runtime_core::vn_api::types::server as vserver;
use vn_types::{LeaseEpoch, NodeId, ResourceId, Role, SessionId, SpaceRef, WorldId};

use crate::call::{
    CallId, CallResult, CallerKind, Callers, Completion, MAX_ARGS, MAX_METHOD, ServiceCall,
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

/// The session table the services node learns from `auth` (`SessionRecord`, T12): which gateway a session is bound
/// to, so a receipt is accepted only from that gateway.
pub trait SessionDirectory {
    /// The gateway `session` is bound to, if the session is live.
    fn bound_gateway(&self, session: SessionId) -> Option<NodeId>;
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
    Invoke(HostFuture<Option<Result<Vec<u8>, CallError>>>),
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
    dedupe: HashMap<CallId, (CallResult, Instant)>,
    dedupe_order: VecDeque<(CallId, Instant)>,
    inflight: HashSet<CallId>,
    queued: usize,
    completions: Vec<Completion>,
    stats: ScriptStats,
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
            cfg,
            decls: HashMap::new(),
            verifiers: HashMap::new(),
            keyset: None,
            fence: None,
            sessions: None,
            slots: HashMap::new(),
            ready: VecDeque::new(),
            turns: Vec::new(),
            dedupe: HashMap::new(),
            dedupe_order: VecDeque::new(),
            inflight: HashSet::new(),
            queued: 0,
            completions: Vec::new(),
            stats: ScriptStats::default(),
        }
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
            // A key set refused here (bad signature) is refused for every service alike.
            let _ = v.install_keyset_message(ks);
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
    /// registered later.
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
        for v in self.verifiers.values_mut() {
            let _ = v.install_keyset_message(msg);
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
            if self.dedupe.len() >= self.cfg.dedupe_capacity
                && let Some((old, _)) = self.dedupe_order.pop_front()
            {
                self.dedupe.remove(&old);
            }
            self.dedupe.insert(call_id, (result.clone(), now));
            self.dedupe_order.push_back((call_id, now));
        }
        self.completions.push(Completion { call_id, result });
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
        if !m.callers.allows(call.caller.kind) {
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
        if let Some((r, _)) = self.dedupe.get(&call.call_id) {
            self.stats.dedupe_hits = self.stats.dedupe_hits.saturating_add(1);
            return Submitted::Done(r.clone());
        }
        if self.inflight.contains(&call.call_id) {
            self.stats.dedupe_hits = self.stats.dedupe_hits.saturating_add(1);
            return Submitted::InFlight;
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

        // ---- P6: the receipt (required for `receipt=` methods; it asserts the player for any method) ----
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
            (Some(env), expected) => {
                let verified = self.verify_receipt(&call, env, expected.as_deref());
                match verified {
                    Ok(v) => {
                        if expected.is_some()
                            && let Err(e) = check_binds_wire(&method.binds, &call.args, &v.record)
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
                        self.refuse_receipt(&decl, &e, call.caller.session);
                        if expected.is_some() {
                            return fail(
                                self,
                                ServiceError::ReceiptRejected { rule: e.rule() },
                                &key,
                            );
                        }
                        // Not required: the call runs service-originated (no asserted player, F-5).
                    }
                }
            }
        }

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
            idem: vcore::IdemKey(hex(&call.call_id.bytes())),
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
            args: call.args.clone(),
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
        });
        true
    }

    fn verify_receipt(
        &mut self,
        call: &ServiceCall,
        env: &[u8],
        expected: Option<&str>,
    ) -> Result<vn_receipt::Verified, ReceiptError> {
        let decoded = ReceiptEnvelope::decode(env).map_err(|_| ReceiptError::Malformed)?;
        // T12: only the gateway the session is bound to may sign for it. Unknown session: refused as foreign.
        let bound = self
            .sessions
            .as_ref()
            .and_then(|s| s.bound_gateway(decoded.receipt.session))
            .ok_or(ReceiptError::ForeignGateway)?;
        let v = self
            .verifiers
            .get_mut(&call.service)
            .ok_or(ReceiptError::NoKeySet)?;
        v.verify(
            env,
            &Expect {
                event_type: expected,
                bound_gateway: Some(bound),
                player: call.caller.player,
                spend_as: Some(call.call_id.bytes()),
            },
            (self.cfg.clock)(),
        )
    }

    fn poll_turns(&mut self, exec: &Executor, now: Instant) {
        let mut cx = Context::from_waker(Waker::noop());
        let turns = std::mem::take(&mut self.turns);
        let mut keep = Vec::with_capacity(turns.len());
        let mut done: Vec<(Turn, Result<CallResult, ()>)> = Vec::new();
        for mut t in turns {
            if now >= t.deadline {
                self.stats.deadline_misses = self.stats.deadline_misses.saturating_add(1);
                done.push((t, Ok(Err(ServiceError::DeadlineExceeded))));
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
                            t.stage = Stage::Invoke(invoke(exec, *inv));
                        }
                        Poll::Ready(_) => {
                            self.stats.fences_refused = self.stats.fences_refused.saturating_add(1);
                            done.push((t, Err(())));
                            break;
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
                            done.push((t, Ok(r)));
                            break;
                        }
                    },
                }
            }
        }
        self.turns = keep;
        for (t, r) in done {
            match r {
                Err(()) => self.complete(t.call_id, Err(ServiceError::FenceRefused), now, false),
                Ok(r) => {
                    // A turn that ran (success or the handler's own error) commits; no handler (VM fault) does not.
                    let cache = !matches!(
                        r,
                        Err(ServiceError::Faulted | ServiceError::DeadlineExceeded)
                    );
                    self.complete(t.call_id, r, now, cache);
                }
            }
            self.release_slot(&t.slot);
        }
    }

    /// Periodic maintenance: self-fence check, dedupe expiry.
    pub fn tick(&mut self, now: Instant) {
        for (service, partition) in self.leases.check(now) {
            self.drop_partition(&service, partition);
        }
        let ttl = self.cfg.dedupe_ttl;
        while let Some((id, at)) = self.dedupe_order.front().copied() {
            if now.saturating_duration_since(at) < ttl {
                break;
            }
            self.dedupe_order.pop_front();
            self.dedupe.remove(&id);
        }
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
