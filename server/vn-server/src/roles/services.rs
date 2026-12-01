// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `services` role (contracts §3.1 `services`, §5.1 `service` scope, §5.2, §5.4; trust domain `script`): the
//! resources' service sides in one service executor (`vn_runtime_core::executor::Executor` with `Side::Service` on
//! `vn-runtime-luau`), placed and gated by `vn_services::script::ScriptServices` (keyed and singleton placement,
//! one turn per key, dedupe, the 20 s deadline, P6 receipts and P4 fence admission before invoking).
//!
//! ```text
//! bus ServiceCall ─► ACL (callers, the asserting resource) ─► ScriptServices::submit ─► turns on the executor
//!                                                                                   └► ServiceReply (completion)
//! ReceiptKeySet (auth) ─► install_keyset     SessionRecord (auth) ─► the bound-gateway directory (T12)
//! PartitionLeaseGrant (cm) ─► on_grant for every service with that partition     NodeHeartbeat ─► on_heartbeat_ack
//! ```
//!
//! **Partitions.** The cell manager grants keyed-service partitions `0..P` of one global space to a services node
//! (`crate::roles::cm` grants all of them to the live services node of a cluster of one and sends the grant, which
//! the cell-manager library does not). A grant of partition `p` covers partition `p` of every service declared with
//! more than `p` partitions: a singleton has one partition (0), a keyed service `P`.
//!
//! **Keys and attempts.** `ServiceCall` v2 carries the activation key (keyed services: one activation per key) and
//! the caller's attempt number (P3: a retry of an unknown CallId is refused, never run).
//!
//! **Declarations** come from the bundle's `schema.json` (`vn build`, ADR-0006 rev 4.2 §11), or from the interim
//! `services.json` of older bundles.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use vn_bus::msg::{ServiceReply, ServiceResult, SessionState};
use vn_bus::{Bus, BusMessage, Inbound, SendMeta};
use vn_runtime_core::Side;
use vn_runtime_core::executor::{Executor, ExecutorConfig, LogLevel};
use vn_runtime_core::host::{Clock, Hosts, NoEntities};
use vn_runtime_core::idl::ApiHosts;
use vn_runtime_core::provenance::PublisherId;
use vn_runtime_luau::LuauFactory;
use vn_services::fence_host::AuthorityClient;
use vn_services::script::{ScriptConfig, ScriptServices, ServiceDecl, SessionDirectory};
use vn_services::{
    CallId, CallerContext, CallerKind, PartitionId, PartitionLease, ServiceCall, ServiceError,
    ServiceName, Submitted, partition_of,
};
use vn_types::{LeaseEpoch, NodeId, ResourceId, Role, SessionId, WorldId};

use crate::scripts::ResourceHub;

/// Heartbeat cadence to the cell manager (renews the node session and its partition leases; §5.4) `[INVENTED]`.
pub const HEARTBEAT_EVERY: Duration = Duration::from_millis(1000);
/// One heartbeat's answer timeout `[INVENTED]`.
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(2);
/// Inbound messages handled per loop pass `[INVENTED]`.
const MAX_INBOUND_PER_PASS: usize = 4096;
/// Callers waiting for one call (the first and its retries while it runs) `[INVENTED]`.
const MAX_WAITERS: usize = 8;
/// Calls waiting for an answer at once (beyond: `Overloaded`) `[INVENTED]`.
const MAX_PENDING: usize = 100_000;
/// Sessions in the bound-gateway directory `[INVENTED]` (auth's table cap).
const MAX_SESSIONS: usize = 1 << 20;
/// Idle sleep between passes.
const IDLE: Duration = Duration::from_millis(2);

/// Error codes of `ServiceResult::Err` (`[INVENTED]` until the IDL assigns them; the sim's `vn:services` host maps
/// them back, `crate::scripts::calls`).
pub mod code {
    /// Unknown service.
    pub const UNKNOWN_SERVICE: u16 = 1;
    /// Unknown method.
    pub const UNKNOWN_METHOD: u16 = 2;
    /// Caller kind or resource not allowed.
    pub const NOT_PERMITTED: u16 = 3;
    /// Not the partition holder (retry).
    pub const NOT_HOLDER: u16 = 4;
    /// Stale partition lease (retry).
    pub const STALE_LEASE: u16 = 5;
    /// Wrong partition.
    pub const WRONG_PARTITION: u16 = 6;
    /// Deadline exceeded.
    pub const DEADLINE: u16 = 7;
    /// Overloaded (retry).
    pub const OVERLOADED: u16 = 8;
    /// The turn faulted (retry).
    pub const FAULTED: u16 = 9;
    /// Too large or invalid arguments.
    pub const INVALID_ARGUMENTS: u16 = 10;
    /// The handler's own error (the message is its case).
    pub const APP: u16 = 11;
    /// Receipt refused (the message is the rule).
    pub const RECEIPT_REJECTED: u16 = 12;
    /// Fence refused.
    pub const FENCE_REFUSED: u16 = 13;
    /// Behind the dedupe watermark (never retried).
    pub const BEHIND_WATERMARK: u16 = 14;
    /// Anything else.
    pub const OTHER: u16 = 15;

    /// True if the caller retries the call (same CallId) until its deadline.
    pub const fn retryable(c: u16) -> bool {
        matches!(c, NOT_HOLDER | STALE_LEASE | OVERLOADED | FAULTED)
    }
}

fn error_code(e: &ServiceError) -> (u16, String) {
    match e {
        ServiceError::UnknownService => (code::UNKNOWN_SERVICE, String::new()),
        ServiceError::UnknownMethod => (code::UNKNOWN_METHOD, String::new()),
        ServiceError::CallerNotAllowed => (code::NOT_PERMITTED, String::new()),
        ServiceError::NotHolder { partition } => (code::NOT_HOLDER, partition.0.to_string()),
        ServiceError::StaleLease => (code::STALE_LEASE, String::new()),
        ServiceError::WrongPartition => (code::WRONG_PARTITION, String::new()),
        ServiceError::DeadlineExceeded => (code::DEADLINE, String::new()),
        ServiceError::Overloaded => (code::OVERLOADED, String::new()),
        ServiceError::Faulted => (code::FAULTED, String::new()),
        ServiceError::TooLarge => (code::INVALID_ARGUMENTS, "too large".into()),
        ServiceError::App(c) => (code::APP, c.clone()),
        ServiceError::ReceiptRejected { rule } => (code::RECEIPT_REJECTED, (*rule).to_owned()),
        ServiceError::FenceRefused => (code::FENCE_REFUSED, String::new()),
        ServiceError::BehindDedupeWatermark => (code::BEHIND_WATERMARK, String::new()),
        ServiceError::InvalidArguments => (code::INVALID_ARGUMENTS, String::new()),
        ServiceError::UnknownRetry => (code::BEHIND_WATERMARK, "unknown retry".into()),
        #[allow(unreachable_patterns)]
        other => (code::OTHER, other.to_string()),
    }
}

fn reply(call_id: vn_bus::msg::CallId, r: &Result<Vec<u8>, ServiceError>) -> ServiceReply {
    let result = match r {
        Ok(v) => match vn_types::BoundedBytes::new(v.clone()) {
            Ok(b) => ServiceResult::Ok(b),
            Err(_) => ServiceResult::Err {
                code: code::OTHER,
                message: vn_types::BoundedString::from_str_bounded("result too large")
                    .unwrap_or_default(),
            },
        },
        Err(e) => {
            let (c, m) = error_code(e);
            let mut m = m;
            m.truncate(200);
            ServiceResult::Err {
                code: c,
                message: vn_types::BoundedString::from_str_bounded(&m).unwrap_or_default(),
            }
        }
    };
    ServiceReply { call_id, result }
}

/// The world's dependencies and `svc:` grants for the `callers=dependents` / `granted` resource ACLs (ADR-0006 §2),
/// read from the resource hub's current generation (manifests and world-config approvals).
struct WorldPolicy(Arc<ResourceHub>);

impl vn_services::script::ResourcePolicy for WorldPolicy {
    fn depends_on(&self, caller: &ResourceId, callee: &ResourceId) -> bool {
        let (_, res) = self.0.current();
        res.get(caller)
            .is_some_and(|r| r.manifest.dependencies.contains_key(callee))
    }
    fn granted(
        &self,
        caller: &ResourceId,
        callee: &ResourceId,
        service: &str,
        method: &str,
    ) -> bool {
        let (_, res) = self.0.current();
        let cap = vn_runtime_core::capability::Capability::Svc {
            resource: callee.clone(),
            service: service.to_owned(),
            method: method.to_owned(),
        };
        res.approvals
            .get(caller)
            .is_some_and(|a| a.capabilities.contains(&cap))
    }
}

/// What the services node needs.
#[derive(Clone)]
pub struct ServicesSpec {
    /// This node.
    pub node: NodeId,
    /// The world.
    pub world: WorldId,
    /// The cell manager (heartbeats; followed by role on the bus if it restarts).
    pub cm: NodeId,
    /// The pinned attestation root public key (receipt key sets verify against it, P6).
    pub attestation_root: [u8; 32],
    /// The world's resources.
    pub hub: Arc<ResourceHub>,
    /// The world tick clock (the executor's `tick`).
    pub clock: vn_cell_worker::driver::TickClock,
    /// The P4 lease authority client (fenced methods; `None`: every fenced call is refused).
    pub authority: Option<Arc<dyn AuthorityClient>>,
    /// Keyed-service partitions P (the cell manager's `service_partitions`).
    pub partitions: u16,
    /// Name (`services`; logs and reload acknowledgements).
    pub name: String,
    /// The store's durable idempotency keys (`crate::idem_lane`): every new call (attempt 0) is claimed there before
    /// it runs, so a call that may have run before this node restarted is refused (P3). `None`: in-memory only.
    pub idem: Option<crate::idem_lane::IdemClient>,
}

impl core::fmt::Debug for ServicesSpec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServicesSpec")
            .field("node", &self.node)
            .field("partitions", &self.partitions)
            .finish_non_exhaustive()
    }
}

/// Live counters of the services node.
#[derive(Debug, Default)]
pub struct ServicesStats {
    /// Calls received.
    pub calls: AtomicU64,
    /// Calls answered successfully.
    pub ok: AtomicU64,
    /// Calls answered with an error.
    pub errors: AtomicU64,
    /// Receipt key sets installed.
    pub keysets: AtomicU64,
    /// Partition grants received.
    pub grants: AtomicU64,
    /// Services registered.
    pub services: AtomicU64,
}

/// The TD5 assignment view of a cluster of one's script nodes, shared by the services node's bus: every script node
/// of the world hosts every world resource (each sim executor loads them all), and a cell worker may assert entity
/// actors (`[INVENTED]` interim: the authority Cell of the entity is not checked here; the lease authority checks the
/// holder at P4 admission. NEEDS: an entity → authority-holder view for receivers).
#[derive(Debug, Default)]
pub struct ScriptAssignment {
    resources: RwLock<HashSet<ResourceId>>,
    script_nodes: RwLock<HashSet<NodeId>>,
    workers: RwLock<HashSet<NodeId>>,
    any_resource: std::sync::atomic::AtomicBool,
}

impl ScriptAssignment {
    /// An empty view (denies everything).
    pub fn new() -> Self {
        Self::default()
    }
    /// The world's resources now.
    pub fn set_resources(&self, r: impl IntoIterator<Item = ResourceId>) {
        *self
            .resources
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = r.into_iter().collect();
    }
    /// Every resource counts as hosted by every script node (the cell manager child, which does not read the world's
    /// resources: every script child of a cluster of one loads all of them).
    pub fn set_any_resource(&self, any: bool) {
        self.any_resource.store(any, Ordering::Relaxed);
    }
    /// A script node (cell worker or services) of this world.
    pub fn add_node(&self, node: NodeId, worker: bool) {
        self.script_nodes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(node);
        if worker {
            self.workers
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(node);
        }
    }
}

impl vn_bus::authz::AssignmentView for ScriptAssignment {
    fn hosts_resource(&self, node: NodeId, resource: &ResourceId) -> bool {
        self.script_nodes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&node)
            && (self.any_resource.load(Ordering::Relaxed)
                || self
                    .resources
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(resource))
    }
    fn acts_for(&self, node: NodeId, actor: vn_bus::msg::Actor) -> bool {
        match actor {
            vn_bus::msg::Actor::Entity(_) => self
                .workers
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&node),
            // Players are asserted with their receipt (checked by the bus) or not at all.
            vn_bus::msg::Actor::Player(_) => false,
        }
    }
}

/// The bound-gateway directory from `auth`'s session records (T12).
#[derive(Debug, Default)]
struct Directory(RefCell<HashMap<SessionId, NodeId>>);

impl SessionDirectory for Directory {
    fn bound_gateway(&self, session: SessionId) -> Option<NodeId> {
        self.0.borrow().get(&session).copied()
    }
}

struct WallClock {
    origin: Instant,
    clock: vn_cell_worker::driver::TickClock,
}

impl Clock for WallClock {
    fn mono(&self) -> Duration {
        self.origin.elapsed()
    }
    fn wall_ms(&self) -> u64 {
        vn_types::UnixMillis::now().get()
    }
    fn tick(&self) -> u64 {
        self.clock.now().get()
    }
}

/// The node's loop state.
struct Node {
    spec: ServicesSpec,
    bus: Bus,
    exec: Executor,
    host: ScriptServices,
    dir: Rc<Directory>,
    stats: Arc<ServicesStats>,
    generation: u64,
    loaded: BTreeMap<ResourceId, [u8; 32]>,
    registered: HashMap<ServiceName, ServiceDecl>,
    /// Partitions the cell manager granted this node (global numbering) and their epochs.
    granted: BTreeMap<u16, LeaseEpoch>,
    pending: HashMap<CallId, Vec<(vn_bus::msg::CallId, Inbound)>>,
    log_cursor: crate::scripts::LogCursor,
    /// CallIds this node claimed durably (bounded; the oldest are forgotten first).
    claimed: HashSet<CallId>,
    claimed_order: std::collections::VecDeque<CallId>,
    /// New calls waiting for their durable claim.
    claiming: Vec<Claiming>,
}

/// A new call waiting for the store's answer to its idempotency-key claim.
struct Claiming {
    rx: tokio::sync::oneshot::Receiver<crate::idem_lane::IdemOutcome>,
    call: ServiceCall,
    inb: Inbound,
    bus_id: vn_bus::msg::CallId,
}

/// CallIds remembered as claimed by this node `[INVENTED]` (beyond: a duplicate first attempt asks the store again and
/// is refused as seen).
const MAX_CLAIMED: usize = 1 << 18;

fn kind_of(side: vn_bus::msg::ScriptSide) -> CallerKind {
    match side {
        vn_bus::msg::ScriptSide::Sim => CallerKind::Sim,
        vn_bus::msg::ScriptSide::Service => CallerKind::Service,
        vn_bus::msg::ScriptSide::Client => CallerKind::Client,
    }
}

impl Node {
    fn new(spec: ServicesSpec, bus: Bus, stats: Arc<ServicesStats>) -> Self {
        let exec = Executor::new(
            ExecutorConfig {
                side: Side::Service,
                node: spec.node,
                profile: spec.hub.profile(),
                host_api: vn_runtime_core::HOST_API,
                operator: PublisherId(format!("world:{:016x}", spec.world.get())),
                call_id_seed: rand::random(),
                fuel: None,
                natives: Vec::new(),
            },
            Box::new(LuauFactory::new()),
            Hosts {
                api: ApiHosts::default(),
                natives: None,
                registrations: None,
            },
            Rc::new(WallClock {
                origin: Instant::now(),
                clock: spec.clock,
            }),
            Rc::new(NoEntities),
        );
        let mut host = ScriptServices::new(ScriptConfig::new(
            spec.node,
            spec.world,
            spec.attestation_root,
        ));
        let dir = Rc::new(Directory::default());
        host.set_sessions(dir.clone());
        if let Some(a) = &spec.authority {
            host.set_authority(a.clone());
        }
        host.set_resource_policy(Rc::new(WorldPolicy(spec.hub.clone())));
        let mut me = Self {
            spec,
            bus,
            exec,
            host,
            dir,
            stats,
            generation: 0,
            loaded: BTreeMap::new(),
            registered: HashMap::new(),
            granted: BTreeMap::new(),
            pending: HashMap::new(),
            log_cursor: crate::scripts::LogCursor::default(),
            claimed: HashSet::new(),
            claimed_order: std::collections::VecDeque::new(),
            claiming: Vec::new(),
        };
        me.sync();
        me
    }

    /// Loads, reloads or unloads to the hub's generation; registers the services of newly loaded resources.
    fn sync(&mut self) {
        let (generation, res) = self.spec.hub.current();
        if generation == self.generation && !self.loaded.is_empty() {
            return;
        }
        let mut errors = Vec::new();
        let gone: Vec<ResourceId> = self
            .loaded
            .keys()
            .filter(|id| res.get(id).and_then(|r| r.bundle(Side::Service)).is_none())
            .cloned()
            .collect();
        for id in gone.iter().rev() {
            if let Err(e) = self.exec.unload(id) {
                errors.push(format!("{id}: {e}"));
            }
            self.loaded.remove(id);
        }
        let requests = match res.requests(Side::Service) {
            Ok(r) => r,
            Err(e) => {
                errors.push(e.to_string());
                Vec::new()
            }
        };
        for req in requests {
            let id = req.manifest.name.clone();
            let Some(built) = res.get(&id) else { continue };
            let digest = built.digest;
            let manifest = req.manifest.clone();
            match self.loaded.get(&id) {
                Some(d) if *d == digest => continue,
                Some(_) => match self.exec.reload(&id, req.manifest, req.bundle, req.events) {
                    Ok(_) => {
                        self.loaded.insert(id.clone(), digest);
                    }
                    Err(e) => {
                        errors.push(format!("{id}: {e}"));
                        continue;
                    }
                },
                None => match self.exec.load(req) {
                    Ok(()) => {
                        self.loaded.insert(id.clone(), digest);
                    }
                    Err(e) => {
                        errors.push(format!("{id}: {e}"));
                        continue;
                    }
                },
            }
            self.register(&manifest, built);
        }
        self.generation = generation;
        for e in &errors {
            tracing::error!(node = %self.spec.node, error = %e, "services: resource not (re)loaded");
        }
        self.spec.hub.ack(&self.spec.name, generation, errors);
        tracing::info!(node = %self.spec.node, generation, resources = self.loaded.len(), services = self.registered.len(), "services executor at resources generation");
    }

    /// Registers the declared services of one resource (once; a reload keeps the first declarations, TODO(M2)).
    fn register(
        &mut self,
        manifest: &vn_runtime_core::manifest::Manifest,
        built: &crate::resources::BuiltResource,
    ) {
        if manifest.services.is_empty() {
            return;
        }
        let parsed = match (&built.schema_json, &built.services_json) {
            (Some(s), _) => {
                vn_services::script::declarations_from_schema(manifest, s, self.spec.partitions)
                    .map(|(decls, schema)| (decls, Some(schema)))
            }
            (None, Some(j)) => {
                vn_services::script::parse_declarations(manifest, j, self.spec.partitions)
                    .map(|d| (d, None))
            }
            (None, None) => {
                tracing::error!(resource = %manifest.name, "services: the bundle declares no service methods (no schema.json); its services are not served");
                return;
            }
        };
        let (decls, schema) = match parsed {
            Ok(x) => x,
            Err(e) => {
                tracing::error!(resource = %manifest.name, error = %e, "services: declarations refused");
                return;
            }
        };
        if let Some(s) = schema {
            self.host.set_schema(manifest.name.clone(), s);
        }
        for d in decls {
            let Some(name) = d.name() else { continue };
            if self.registered.contains_key(&name) {
                continue;
            }
            match self.host.register(d.clone()) {
                Ok(n) => {
                    self.stats.services.fetch_add(1, Ordering::Relaxed);
                    // Partitions granted before the service was known.
                    for (p, epoch) in self.granted.clone() {
                        if p < d.partitions {
                            self.apply_grant(&n, p, epoch);
                        }
                    }
                    self.registered.insert(n, d);
                }
                Err(e) => {
                    tracing::error!(service = %name, error = %e, "services: service not registered")
                }
            }
        }
    }

    fn apply_grant(&mut self, service: &ServiceName, p: u16, epoch: LeaseEpoch) {
        let lease = PartitionLease {
            service: service.clone(),
            partition: PartitionId(p),
            holder: self.spec.node,
            lease_epoch: epoch,
        };
        if let Err(e) = self
            .host
            .on_grant(&lease, Role::CellManager, Instant::now())
        {
            tracing::debug!(%service, partition = p, error = %e, "services: partition grant not applied");
        }
    }

    fn inbound(&mut self, mut inb: Inbound) {
        let peer = *inb.peer();
        match &inb.message {
            BusMessage::ServiceCall(_) => self.call(inb),
            BusMessage::ReceiptKeySet(m) if peer.has_role(Role::Auth) => {
                match self.host.install_keyset(m) {
                    Ok(v) => {
                        self.stats.keysets.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(version = v, "services: receipt key set installed");
                    }
                    Err(vn_receipt::KeySetError::Rollback { .. }) => {}
                    Err(e) => {
                        tracing::warn!(target: "vn::security", r#type = "val.attest_invalid", action = "reject", rule = "P6.keyset", node = peer.node().get(), detail = %e, "services: receipt key set refused")
                    }
                }
            }
            BusMessage::SessionRecord(r) if peer.has_role(Role::Auth) => {
                let mut d = self.dir.0.borrow_mut();
                match r.state {
                    SessionState::Closed => {
                        d.remove(&r.session);
                    }
                    SessionState::Active | SessionState::Linger => {
                        if d.len() < MAX_SESSIONS || d.contains_key(&r.session) {
                            d.insert(r.session, r.gateway);
                        }
                    }
                }
            }
            BusMessage::PartitionLeaseGrant(g) if peer.has_role(Role::CellManager) => {
                if g.holder != self.spec.node {
                    return;
                }
                self.stats.grants.fetch_add(1, Ordering::Relaxed);
                let (p, epoch) = (g.partition, g.lease_epoch);
                if self.granted.get(&p).is_some_and(|e| *e >= epoch) {
                    return;
                }
                self.granted.insert(p, epoch);
                let services: Vec<(ServiceName, u16)> = self
                    .registered
                    .iter()
                    .map(|(n, d)| (n.clone(), d.partitions))
                    .collect();
                for (n, parts) in services {
                    if p < parts {
                        self.apply_grant(&n, p, epoch);
                    }
                }
            }
            _ => {
                let _ = inb.respond_error(vn_bus::msg::BusErrorCode::Refused, "not served here");
            }
        }
    }

    fn answer(
        &mut self,
        mut inb: Inbound,
        id: vn_bus::msg::CallId,
        r: &Result<Vec<u8>, ServiceError>,
    ) {
        if r.is_ok() {
            self.stats.ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
        }
        let _ = inb.respond(&reply(id, r), SendMeta::default());
    }

    fn call(&mut self, inb: Inbound) {
        let BusMessage::ServiceCall(m) = &inb.message else {
            return;
        };
        self.stats.calls.fetch_add(1, Ordering::Relaxed);
        let bus_id = m.call_id;
        let now = Instant::now();
        let refuse = |me: &mut Self, inb: Inbound, e: ServiceError| me.answer(inb, bus_id, &Err(e));
        let Some(call_id) = CallId::parse(*m.call_id.as_bytes()) else {
            return refuse(self, inb, ServiceError::TooLarge);
        };
        let Ok(service) =
            ServiceName::new(&format!("{}/{}", m.target.as_str(), m.service.as_str()))
        else {
            return refuse(self, inb, ServiceError::UnknownService);
        };
        let Some(decl) = self.registered.get(&service) else {
            return refuse(self, inb, ServiceError::UnknownService);
        };
        // Caller kinds and the resource ACL (the bus bound the asserted resource to the sender, TD5) are checked by
        // `ScriptServices::submit`.
        // `ServiceCall` v2: the keyed activation's key (a singleton refuses a non-empty one in `submit`).
        let key: Vec<u8> = m
            .key
            .as_ref()
            .map(|k| k.as_slice().to_vec())
            .unwrap_or_default();
        let attempt = m.attempt;
        let partition = partition_of(&service, &key, decl.partitions);
        let Some(lease_epoch) = self.host.leases().held(&service, partition) else {
            return refuse(self, inb, ServiceError::NotHolder { partition });
        };
        let receipt = match (&m.receipt, &m.attested_record) {
            (Some(r), Some(rec)) => vn_receipt::ReceiptEnvelope {
                receipt: r.clone(),
                record: rec.as_slice().to_vec(),
            }
            .encode()
            .ok(),
            _ => None,
        };
        let (player, entity) = match m.ctx.actor {
            Some(vn_bus::msg::Actor::Player(p)) => (Some(p), None),
            Some(vn_bus::msg::Actor::Entity(e)) => (None, Some(e)),
            None => (None, None),
        };
        let call = ServiceCall {
            call_id,
            service,
            method: m.method.as_str().to_owned(),
            key,
            args: m.args.as_slice().to_vec(),
            caller: CallerContext {
                kind: kind_of(m.ctx.side),
                node: inb.peer().node(),
                resource: m.ctx.resource.as_ref().map(|r| r.as_str().to_owned()),
                player,
                session: m.receipt.as_ref().map(|r| r.session),
                entity,
                space: m.ctx.space,
            },
            partition,
            lease_epoch,
            deadline: now + Duration::from_secs(vn_services::call::CALL_DEADLINE_SECS),
            fence: m.fence.clone(),
            receipt,
            // P3: a retry (≥1) of a CallId this node does not know is refused (it may have run before a restart).
            attempt,
        };
        // P3 across restarts: a first attempt this node has not claimed is claimed in the store's durable table
        // before it runs (a retry, attempt ≥ 1, of an unknown call is refused by `submit`).
        if attempt == 0
            && !self.claimed.contains(&call_id)
            && let Some(idem) = &self.spec.idem
        {
            if self.claiming.len() >= MAX_PENDING {
                return refuse(self, inb, ServiceError::Overloaded);
            }
            let rx = idem.claim(call.service.as_str(), &call_id.bytes());
            self.claiming.push(Claiming {
                rx,
                call,
                inb,
                bus_id,
            });
            return;
        }
        self.submit_call(call, inb, bus_id, now);
    }

    /// The answers to durable claims: fresh calls run, seen ones are refused (they may have run before a restart),
    /// a full table refuses, a failed claim answers "not run" (the caller retries under the same CallId).
    fn poll_claims(&mut self, now: Instant) {
        use crate::idem_lane::IdemOutcome;
        let waiting = std::mem::take(&mut self.claiming);
        for mut c in waiting {
            let outcome = match c.rx.try_recv() {
                Ok(o) => o,
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                    self.claiming.push(c);
                    continue;
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => IdemOutcome::Failed,
            };
            let call_id = c.call.call_id;
            match outcome {
                IdemOutcome::Fresh => {
                    if self.claimed_order.len() >= MAX_CLAIMED
                        && let Some(old) = self.claimed_order.pop_front()
                    {
                        self.claimed.remove(&old);
                    }
                    if self.claimed.insert(call_id) {
                        self.claimed_order.push_back(call_id);
                    }
                    self.submit_call(c.call, c.inb, c.bus_id, now);
                }
                IdemOutcome::Seen => {
                    tracing::warn!(target: "vn::security", r#type = "svc.idem_replay", action = "refuse", rule = "P3", service = %c.call.service, "service call already claimed before a restart: refused, never run twice");
                    self.answer(c.inb, c.bus_id, &Err(ServiceError::BehindDedupeWatermark));
                }
                IdemOutcome::Full => {
                    self.answer(
                        c.inb,
                        c.bus_id,
                        &Err(ServiceError::App("idempotency-table-full".into())),
                    );
                }
                IdemOutcome::Failed => {
                    self.answer(c.inb, c.bus_id, &Err(ServiceError::Overloaded));
                }
            }
        }
    }

    fn submit_call(
        &mut self,
        call: ServiceCall,
        inb: Inbound,
        bus_id: vn_bus::msg::CallId,
        now: Instant,
    ) {
        let call_id = call.call_id;
        let refuse = |me: &mut Self, inb: Inbound, e: ServiceError| me.answer(inb, bus_id, &Err(e));
        match self.host.submit(call, now) {
            Submitted::Done(r) => self.answer(inb, bus_id, &r),
            Submitted::Queued | Submitted::InFlight => {
                if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&call_id) {
                    return refuse(self, inb, ServiceError::Overloaded);
                }
                let w = self.pending.entry(call_id).or_default();
                if w.len() >= MAX_WAITERS {
                    return refuse(self, inb, ServiceError::Overloaded);
                }
                w.push((bus_id, inb));
            }
        }
    }

    fn pass(&mut self) {
        let now = Instant::now();
        if !self.claiming.is_empty() {
            self.poll_claims(now);
        }
        if self.spec.hub.generation() != self.generation {
            self.sync();
        }
        self.host.run(&self.exec, now);
        self.exec.begin_tick();
        self.exec.pump();
        self.host.run(&self.exec, now);
        for c in self.host.take_completions() {
            if let Some(waiters) = self.pending.remove(&c.call_id) {
                for (id, inb) in waiters {
                    self.answer(inb, id, &c.result);
                }
            }
        }
        self.forward_logs();
    }

    fn forward_logs(&mut self) {
        let fresh = self.log_cursor.fresh(self.exec.logs());
        for (r, level, msg) in &fresh {
            match level {
                LogLevel::Info => {
                    tracing::info!(target: "vn_server::script", executor = %self.spec.name, resource = %r, "{msg}")
                }
                LogLevel::Warn => {
                    tracing::warn!(target: "vn_server::script", executor = %self.spec.name, resource = %r, "{msg}")
                }
                LogLevel::Error => {
                    tracing::error!(target: "vn_server::script", executor = %self.spec.name, resource = %r, "{msg}")
                }
            }
        }
    }
}

/// The cell manager by role (the newest bus peer holding it, so a restarted cm is followed), else `fallback`.
fn cm_peer(bus: &Bus, fallback: NodeId) -> NodeId {
    bus.links()
        .iter()
        .filter(|l| l.peer().has_role(Role::CellManager))
        .map(|l| l.peer().node())
        .max_by_key(|n| n.get())
        .unwrap_or(fallback)
}

/// Runs the services node on this thread until `stop` (enter the tokio runtime first: heartbeats are tokio tasks).
///
/// `hooks`: the owner's J3/J4 login hooks (`crate::hooks`), served from this node's executor when `auth` runs in the
/// same process (the one-process layout); `None` in the child layout (NEEDS an auth ↔ services lane).
pub fn run_blocking(
    spec: ServicesSpec,
    bus: Bus,
    stop: watch::Receiver<bool>,
    stats: Arc<ServicesStats>,
    mut hooks: Option<crate::hooks::HookHost>,
) {
    let Some(mut inbox) = bus.take_inbox() else {
        tracing::error!("services: bus inbox already taken");
        return;
    };
    let rt = tokio::runtime::Handle::try_current().ok();
    let mut node = Node::new(spec, bus, stats);
    let (ack_tx, ack_rx) = std::sync::mpsc::channel::<Instant>();
    let mut next_heartbeat = Instant::now();
    let mut next_upkeep = Instant::now();
    let mut seq = 0u64;
    tracing::info!(node = %node.spec.node, "services node running");
    while !*stop.borrow() {
        let mut busy = false;
        for _ in 0..MAX_INBOUND_PER_PASS {
            match inbox.try_recv() {
                Some(inb) => {
                    busy = true;
                    node.inbound(inb);
                }
                None => break,
            }
        }
        if let Some(h) = hooks.as_mut()
            && h.serve(&node.exec) > 0
        {
            busy = true;
        }
        node.pass();
        let now = Instant::now();
        while let Ok(at) = ack_rx.try_recv() {
            node.host.on_heartbeat_ack(at);
        }
        if now >= next_heartbeat {
            next_heartbeat = now + HEARTBEAT_EVERY;
            let cm = cm_peer(&node.bus, node.spec.cm);
            if let (Some(rt), Some(link)) = (&rt, node.bus.link_to(cm)) {
                seq = seq.saturating_add(1);
                // B8: the cell manager measures lease holders' clocks from (tick, phase) read at the send instant
                // (as the cell worker's binding does); a wrong phase reads as drift and refuses new partitions.
                let clock = node.spec.clock;
                let sent = Instant::now();
                let tick = clock.tick_at(sent);
                let phase = sent.saturating_duration_since(clock.start_of(tick));
                let hb = vn_bus::msg::NodeHeartbeat {
                    seq,
                    tick,
                    wall: vn_types::UnixMillis::now(),
                    tick_offset_us: i32::try_from(phase.as_micros()).unwrap_or(i32::MAX),
                };
                let tx = ack_tx.clone();
                rt.spawn(async move {
                    match link
                        .request(&hb, SendMeta::at(tick), HEARTBEAT_TIMEOUT)
                        .await
                    {
                        Ok(ack) => {
                            let received = Instant::now();
                            // The answer carries the cm's tick and horizon (ADR-0012 D5; W3code-1).
                            let _ = clock.observe_horizon(ack.horizon);
                            let _ = clock.observe_reference(ack.tick, sent, received);
                            let _ = tx.send(received);
                        }
                        Err(e) => tracing::debug!(error = %e, "services: heartbeat not answered"),
                    }
                });
            }
        }
        if now >= next_upkeep {
            next_upkeep = now + Duration::from_millis(250);
            node.host.tick(now);
        }
        if !busy {
            std::thread::sleep(IDLE);
        }
    }
    tracing::info!(node = %node.spec.node, stats = ?node.host.stats(), "services node stopped");
}
