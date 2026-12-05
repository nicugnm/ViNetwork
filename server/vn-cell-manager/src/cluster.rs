// SPDX-License-Identifier: MIT OR Apache-2.0
//! Multi-host registry, monotonic NodeId allocation, and cm-signed snapshot publication (ADR-0014 §D1, §D2, §D5, §D6, §D8).
//!
//! Tracks every enrolled host (`HostId`, failure domain, verified addresses, role grant `R_h`, live child NodeIds,
//! lifecycle state), enforces one live session per `HostId` and deployment-generation config/lock digests, deny-lists
//! children of silent (>10 min) or revoked hosts, and produces cm-signed [`MembershipSnapshot`],
//! [`AssignmentSnapshot`] and [`SignedDenyListSnapshot`] artefacts for bus publication.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use vn_bus::membership::{
    ASSIGNMENT_DOMAIN, ArtefactError, AssignmentSnapshot, DENYLIST_DOMAIN, HostState,
    MAX_DENIED_NODES, MAX_HOST_ADDRS, MAX_HOSTS, MAX_NODE_PLUGINS, MAX_NODE_RESOURCES, MAX_NODES,
    MEMBERSHIP_DOMAIN, MemberAddr, MemberHost, MemberNode, MembershipSnapshot, NodeAssignment,
    SignedArtefact, SignedDenyListSnapshot, assignment_body_digest, sign_artefact,
};
use vn_types::codec::{BoundedString, BoundedVec};
use vn_types::{HostId, NodeId, ResourceId, Role, RoleSet, TrustDomain, UnixMillis, WorldId};

/// Default silence threshold after which a host's child NodeIds are deny-listed while its host cert stays valid
/// (ADR-0014 §D3: 10 min `[INVENTED]`).
pub const SILENT_HOST_THRESHOLD: Duration = Duration::from_secs(600);

/// Maximum live child NodeIds per host (ADR-0014 §D2).
pub const MAX_CHILDREN_PER_HOST: usize = 512;

/// Security-event tracing target.
const SECURITY_TARGET: &str = "vn::security";

/// Errors returned by [`HostRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ClusterError {
    /// Host is unknown.
    #[error("unknown host {0}")]
    UnknownHost(HostId),
    /// Host is permanently revoked and cannot register or allocate nodes.
    #[error("host {0} is revoked")]
    HostRevoked(HostId),
    /// Host is draining or decommissioned and cannot accept new children.
    #[error("host {0} is not active")]
    HostNotActive(HostId),
    /// A second registration arrived while the host's current session is still alive (ADR-0014 §D1).
    #[error("duplicate live host session for {0}")]
    DuplicateHost(HostId),
    /// Host's `config_digest` or `lock_digest` does not match the active deployment generation (ADR-0014 §D8).
    #[error("deployment digest mismatch for host {0}")]
    DigestMismatch(HostId),
    /// Requested child roles exceed the host's grant or mix trust domains (TD1; ADR-0014 §D2).
    #[error("child roles {0:?} exceed host grant or mix trust domains")]
    GrantExceeded(RoleSet),
    /// Host exceeded the per-host live child cap (512; ADR-0014 §D2).
    #[error("host {0} reached live child limit")]
    ChildLimitReached(HostId),
    /// Node does not belong to the reporting host (ADR-0014 §D2).
    #[error("node {node} is not bound to host {host}")]
    NodeNotOwnedByHost {
        /// Reporting host.
        host: HostId,
        /// Named child node.
        node: NodeId,
    },
    /// NodeId space exhausted.
    #[error("NodeId space exhausted")]
    NodeIdExhausted,
    /// Invalid or unparseable advertise address.
    #[error("invalid advertise address")]
    BadAdvertiseAddr,
    /// Bounded snapshot capacity exceeded or signing error.
    #[error("artefact encoding/signing failed: {0}")]
    Artefact(#[from] ArtefactError),
}

/// Host record tracked by `cell-manager`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRecord {
    /// Stable host identity.
    pub host_id: HostId,
    /// Failure-domain label (defaults to hex `host_id`).
    pub failure_domain: String,
    /// Host agent's NodeId.
    pub agent_node: NodeId,
    /// Host's Ed25519 public key.
    pub host_pubkey: [u8; 32],
    /// Granted role set `R_h` (empty on CA host).
    pub granted_roles: RoleSet,
    /// Verified advertise + observed addresses.
    pub addresses: Vec<SocketAddr>,
    /// Lifecycle state.
    pub state: HostState,
    /// Last contact timestamp (heartbeat / registration / RPC).
    pub last_seen: UnixMillis,
    /// Current boot nonce (changes when the host agent restarts).
    pub boot_nonce: u64,
    /// Live child NodeIds bound to this host.
    pub children: BTreeSet<NodeId>,
}

/// Live child/node record tracked by `cell-manager`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterNodeRecord {
    /// Allocated monotonic NodeId.
    pub node: NodeId,
    /// Owning host.
    pub host_id: HostId,
    /// Roles in the node's certificate.
    pub roles: RoleSet,
    /// Single trust domain (TD1).
    pub domain: TrustDomain,
    /// Ed25519 public key from certificate.
    pub pubkey: [u8; 32],
    /// Ready flag (self-test passed and ready for placement).
    pub ready: bool,
    /// Optional dedicated resource hosted exclusively by this node (ADR-0014 §D6 R2).
    pub dedicated: Option<ResourceId>,
}

/// Cluster-wide host, node, assignment, and deny-list registry owned by `cell-manager` (ADR-0014 §D1–§D8).
#[derive(Debug, Clone)]
pub struct HostRegistry {
    world: WorldId,
    deployment_gen: u64,
    config_digest: [u8; 32],
    lock_digest: [u8; 32],
    next_node_id: u32,
    membership_version: u64,
    assignment_version: u64,
    denylist_version: u64,
    hosts: BTreeMap<HostId, HostRecord>,
    nodes: BTreeMap<NodeId, ClusterNodeRecord>,
    denied: BTreeSet<NodeId>,
    sim_resources: Vec<ResourceId>,
    service_resources: Vec<ResourceId>,
    plugins: Vec<String>,
}

impl HostRegistry {
    /// Creates a new registry for `world` starting NodeId allocation at `first_node_id` (≥1).
    pub fn new(
        world: WorldId,
        config_digest: [u8; 32],
        lock_digest: [u8; 32],
        first_node_id: u32,
    ) -> Self {
        Self {
            world,
            deployment_gen: 1,
            config_digest,
            lock_digest,
            next_node_id: first_node_id.max(1),
            membership_version: 0,
            assignment_version: 0,
            denylist_version: 0,
            hosts: BTreeMap::new(),
            nodes: BTreeMap::new(),
            denied: BTreeSet::new(),
            sim_resources: Vec::new(),
            service_resources: Vec::new(),
            plugins: Vec::new(),
        }
    }

    /// World id.
    pub const fn world(&self) -> WorldId {
        self.world
    }
    /// Current deployment generation.
    pub const fn deployment_gen(&self) -> u64 {
        self.deployment_gen
    }
    /// Current membership snapshot version.
    pub const fn membership_version(&self) -> u64 {
        self.membership_version
    }
    /// Current assignment snapshot version.
    pub const fn assignment_version(&self) -> u64 {
        self.assignment_version
    }
    /// Current deny-list snapshot version.
    pub const fn denylist_version(&self) -> u64 {
        self.denylist_version
    }

    /// Updates the world's active resource and plugin catalogue and bumps `deployment_gen` and `assignment_version`.
    pub fn set_world_catalogue(
        &mut self,
        config_digest: [u8; 32],
        lock_digest: [u8; 32],
        sim_resources: Vec<ResourceId>,
        service_resources: Vec<ResourceId>,
        plugins: Vec<String>,
    ) {
        self.config_digest = config_digest;
        self.lock_digest = lock_digest;
        self.sim_resources = sim_resources;
        self.service_resources = service_resources;
        self.plugins = plugins;
        self.deployment_gen = self.deployment_gen.saturating_add(1);
        self.assignment_version = self.assignment_version.saturating_add(1);
        self.membership_version = self.membership_version.saturating_add(1);
    }

    /// Allocates the next monotonic [`NodeId`] without reusing any prior id (B11).
    pub fn alloc_raw_node_id(&mut self) -> Result<NodeId, ClusterError> {
        let id = self.next_node_id;
        self.next_node_id = id.checked_add(1).ok_or(ClusterError::NodeIdExhausted)?;
        Ok(NodeId::new(id))
    }

    /// Registers (or re-registers) a host after mTLS + dial-back address verification (ADR-0014 §D1, §D4, §D8).
    ///
    /// - `existing_session_alive`: whether the host's previously registered link still answered a ping within 1 s.
    ///   If true and `boot_nonce` differs, refuses with [`ClusterError::DuplicateHost`] (`node.host_duplicate`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_host(
        &mut self,
        host_id: HostId,
        agent_node: NodeId,
        host_pubkey: [u8; 32],
        granted_roles: RoleSet,
        advertise: SocketAddr,
        observed: Option<SocketAddr>,
        failure_domain: &str,
        config_digest: [u8; 32],
        lock_digest: [u8; 32],
        boot_nonce: u64,
        now: UnixMillis,
        existing_session_alive: bool,
    ) -> Result<u64, ClusterError> {
        if config_digest != self.config_digest || lock_digest != self.lock_digest {
            tracing::warn!(
                target: SECURITY_TARGET,
                r#type = "node.config_mismatch",
                host = %host_id,
                "host rejected: config or lockfile digest differs from deployment generation"
            );
            return Err(ClusterError::DigestMismatch(host_id));
        }

        let mut prev_children = BTreeSet::new();
        if let Some(existing) = self.hosts.get(&host_id) {
            if existing.state == HostState::Revoked {
                return Err(ClusterError::HostRevoked(host_id));
            }
            if existing.boot_nonce != boot_nonce && existing_session_alive {
                tracing::error!(
                    target: SECURITY_TARGET,
                    r#type = "node.host_duplicate",
                    severity = "high",
                    host = %host_id,
                    "duplicate live session detected for HostId"
                );
                return Err(ClusterError::DuplicateHost(host_id));
            }
            prev_children = existing.children.clone();
        }

        let fd = if failure_domain.trim().is_empty() {
            host_id.to_string()
        } else {
            failure_domain.trim().to_owned()
        };

        let mut addresses = vec![advertise];
        if let Some(obs) = observed
            && obs != advertise
            && addresses.len() < MAX_HOST_ADDRS
        {
            addresses.push(obs);
        }

        let record = HostRecord {
            host_id,
            failure_domain: fd,
            agent_node,
            host_pubkey,
            granted_roles,
            addresses,
            state: HostState::Active,
            last_seen: now,
            boot_nonce,
            children: prev_children,
        };
        self.hosts.insert(host_id, record);

        // Register the agent itself as a live node in membership.
        self.nodes.insert(
            agent_node,
            ClusterNodeRecord {
                node: agent_node,
                host_id,
                roles: RoleSet::single(Role::Host),
                domain: TrustDomain::Edge,
                pubkey: host_pubkey,
                ready: true,
                dedicated: None,
            },
        );
        self.membership_version = self.membership_version.saturating_add(1);
        Ok(self.membership_version)
    }

    /// Registers a locally spawned node on the CA host (bypassing the empty remote grant on the CA host's agent,
    /// ADR-0014 §D2).
    pub fn register_local_ca_host_node(
        &mut self,
        ca_host_id: HostId,
        node: NodeId,
        roles: RoleSet,
        pubkey: [u8; 32],
        dedicated: Option<ResourceId>,
    ) -> Result<u64, ClusterError> {
        let domain = roles
            .domain()
            .map_err(|_| ClusterError::GrantExceeded(roles))?;
        let host = self
            .hosts
            .get_mut(&ca_host_id)
            .ok_or(ClusterError::UnknownHost(ca_host_id))?;
        host.children.insert(node);
        self.nodes.insert(
            node,
            ClusterNodeRecord {
                node,
                host_id: ca_host_id,
                roles,
                domain,
                pubkey,
                ready: true,
                dedicated,
            },
        );
        self.membership_version = self.membership_version.saturating_add(1);
        self.assignment_version = self.assignment_version.saturating_add(1);
        Ok(self.membership_version)
    }

    /// Allocates a monotonic [`NodeId`] for a child on `host_id` after verifying `roles ⊆ R_h` (ADR-0014 §D2).
    pub fn alloc_child_node(
        &mut self,
        host_id: HostId,
        roles: RoleSet,
        pubkey: [u8; 32],
        dedicated: Option<ResourceId>,
        now: UnixMillis,
    ) -> Result<(NodeId, u64), ClusterError> {
        let domain = roles
            .domain()
            .map_err(|_| ClusterError::GrantExceeded(roles))?;
        {
            let host = self
                .hosts
                .get(&host_id)
                .ok_or(ClusterError::UnknownHost(host_id))?;
            match host.state {
                HostState::Active => {}
                HostState::Revoked => return Err(ClusterError::HostRevoked(host_id)),
                HostState::Draining | HostState::Decommissioned => {
                    return Err(ClusterError::HostNotActive(host_id));
                }
            }
            if roles.is_empty() || !roles.is_subset_of(host.granted_roles) {
                return Err(ClusterError::GrantExceeded(roles));
            }
            if host.children.len() >= MAX_CHILDREN_PER_HOST {
                return Err(ClusterError::ChildLimitReached(host_id));
            }
        }

        let node = self.alloc_raw_node_id()?;
        if let Some(host) = self.hosts.get_mut(&host_id) {
            host.children.insert(node);
            host.last_seen = now;
        }
        self.nodes.insert(
            node,
            ClusterNodeRecord {
                node,
                host_id,
                roles,
                domain,
                pubkey,
                ready: false,
                dedicated,
            },
        );
        self.membership_version = self.membership_version.saturating_add(1);
        self.assignment_version = self.assignment_version.saturating_add(1);
        Ok((node, self.membership_version))
    }

    /// Marks a node ready once its self-test gate passes.
    pub fn mark_node_ready(&mut self, node: NodeId) -> bool {
        if let Some(entry) = self.nodes.get_mut(&node) {
            if !entry.ready {
                entry.ready = true;
                self.membership_version = self.membership_version.saturating_add(1);
            }
            return true;
        }
        false
    }

    /// Updates a host's `last_seen` timestamp on agent heartbeat/contact.
    pub fn touch_host(&mut self, host_id: HostId, now: UnixMillis) {
        if let Some(h) = self.hosts.get_mut(&host_id) {
            h.last_seen = now;
        }
    }

    /// Handles a host's child-exit report: checks node ownership, removes child, and deny-lists its [`NodeId`].
    pub fn on_child_exit(&mut self, host_id: HostId, node: NodeId) -> Result<bool, ClusterError> {
        let host = self
            .hosts
            .get_mut(&host_id)
            .ok_or(ClusterError::UnknownHost(host_id))?;
        if !host.children.remove(&node) {
            return Err(ClusterError::NodeNotOwnedByHost {
                host: host_id,
                node,
            });
        }
        self.nodes.remove(&node);
        let newly = self.denied.insert(node);
        self.membership_version = self.membership_version.saturating_add(1);
        self.assignment_version = self.assignment_version.saturating_add(1);
        if newly {
            self.denylist_version = self.denylist_version.saturating_add(1);
        }
        Ok(newly)
    }

    /// Deny-lists all child NodeIds of any host silent for at least `threshold` (ADR-0014 §D3: 10 min).
    ///
    /// The silent host's own agent certificate remains valid so the host can reconnect and spawn fresh children.
    pub fn sweep_silent_hosts(&mut self, now: UnixMillis, threshold: Duration) -> Vec<NodeId> {
        let thresh_ms = u64::try_from(threshold.as_millis()).unwrap_or(u64::MAX);
        let mut newly_denied = Vec::new();
        for host in self.hosts.values_mut() {
            if host.state != HostState::Active && host.state != HostState::Draining {
                continue;
            }
            if host.children.is_empty() {
                continue;
            }
            let silent_ms = now.get().saturating_sub(host.last_seen.get());
            if silent_ms >= thresh_ms {
                for child in core::mem::take(&mut host.children) {
                    self.nodes.remove(&child);
                    if self.denied.insert(child) {
                        newly_denied.push(child);
                    }
                }
            }
        }
        if !newly_denied.is_empty() {
            self.membership_version = self.membership_version.saturating_add(1);
            self.assignment_version = self.assignment_version.saturating_add(1);
            self.denylist_version = self.denylist_version.saturating_add(1);
        }
        newly_denied
    }

    /// Transitions a host into `HostState::Draining` (`vn cluster nodes drain`).
    pub fn drain_host(&mut self, host_id: HostId) -> Result<u64, ClusterError> {
        let host = self
            .hosts
            .get_mut(&host_id)
            .ok_or(ClusterError::UnknownHost(host_id))?;
        if host.state == HostState::Revoked {
            return Err(ClusterError::HostRevoked(host_id));
        }
        host.state = HostState::Draining;
        self.membership_version = self.membership_version.saturating_add(1);
        Ok(self.membership_version)
    }

    /// Completes draining by marking the host `Decommissioned` and deny-listing any remaining children.
    pub fn decommission_host(&mut self, host_id: HostId) -> Result<Vec<NodeId>, ClusterError> {
        let host = self
            .hosts
            .get_mut(&host_id)
            .ok_or(ClusterError::UnknownHost(host_id))?;
        if host.state == HostState::Revoked {
            return Err(ClusterError::HostRevoked(host_id));
        }
        host.state = HostState::Decommissioned;
        host.addresses.clear();
        let mut denied = Vec::new();
        for child in core::mem::take(&mut host.children) {
            self.nodes.remove(&child);
            if self.denied.insert(child) {
                denied.push(child);
            }
        }
        self.membership_version = self.membership_version.saturating_add(1);
        self.assignment_version = self.assignment_version.saturating_add(1);
        if !denied.is_empty() {
            self.denylist_version = self.denylist_version.saturating_add(1);
        }
        Ok(denied)
    }

    /// Permanently revokes a host (`vn cluster nodes revoke`): drops its addresses and deny-lists its agent and every
    /// child NodeId (ADR-0014 §D3).
    pub fn revoke_host(&mut self, host_id: HostId) -> Result<Vec<NodeId>, ClusterError> {
        let host = self
            .hosts
            .get_mut(&host_id)
            .ok_or(ClusterError::UnknownHost(host_id))?;
        host.state = HostState::Revoked;
        host.addresses.clear();
        let agent = host.agent_node;
        let children = core::mem::take(&mut host.children);

        let mut denied = Vec::new();
        self.nodes.remove(&agent);
        if self.denied.insert(agent) {
            denied.push(agent);
        }
        for child in children {
            self.nodes.remove(&child);
            if self.denied.insert(child) {
                denied.push(child);
            }
        }
        self.membership_version = self.membership_version.saturating_add(1);
        self.assignment_version = self.assignment_version.saturating_add(1);
        if !denied.is_empty() {
            self.denylist_version = self.denylist_version.saturating_add(1);
        }
        Ok(denied)
    }

    /// All registered hosts.
    pub fn hosts(&self) -> impl Iterator<Item = &HostRecord> {
        self.hosts.values()
    }

    /// Lookup one host.
    pub fn host(&self, host_id: HostId) -> Option<&HostRecord> {
        self.hosts.get(&host_id)
    }

    /// All live nodes.
    pub fn nodes(&self) -> impl Iterator<Item = &ClusterNodeRecord> {
        self.nodes.values()
    }

    /// All deny-listed NodeIds.
    pub fn denied(&self) -> &BTreeSet<NodeId> {
        &self.denied
    }

    /// Groups active nodes holding `role` by their host's `failure_domain` label (ADR-0014 §D1).
    ///
    /// Used for 3-voter Raft placement across distinct failure domains and `vn doctor` durability checks.
    pub fn active_nodes_by_failure_domain(&self, role: Role) -> BTreeMap<String, Vec<NodeId>> {
        let mut by_fd: BTreeMap<String, Vec<NodeId>> = BTreeMap::new();
        for node in self.nodes.values() {
            if !node.roles.contains(role) {
                continue;
            }
            if let Some(host) = self.hosts.get(&node.host_id)
                && host.state == HostState::Active
            {
                by_fd
                    .entry(host.failure_domain.clone())
                    .or_default()
                    .push(node.node);
            }
        }
        by_fd
    }

    /// Picks up to `count` voter NodeIds holding `role` on **distinct** failure domains (ADR-0014 §D1).
    ///
    /// If fewer than `count` distinct failure domains exist, returns only 1 voter (single-voter fallback,
    /// `vn doctor` reports "not host-loss durable").
    pub fn select_raft_voters(&self, role: Role, desired_voters: usize) -> Vec<NodeId> {
        let by_fd = self.active_nodes_by_failure_domain(role);
        let mut picked = Vec::new();
        for nodes in by_fd.values() {
            if let Some(&first) = nodes.first() {
                picked.push(first);
                if picked.len() >= desired_voters {
                    break;
                }
            }
        }
        if picked.len() < desired_voters {
            // Fewer than desired_voters distinct failure domains → keep 1 voter (never co-locate quorum on one domain).
            picked.truncate(1);
        }
        picked
    }

    /// Builds the current [`AssignmentSnapshot`] enforcing ADR-0014 §D6 rules R1–R5.
    pub fn build_assignment_snapshot(&self) -> Result<AssignmentSnapshot, ClusterError> {
        let dedicated_resources: HashSet<&ResourceId> = self
            .nodes
            .values()
            .filter_map(|n| n.dedicated.as_ref())
            .collect();

        // Single plugin-host holder per plugin id (M3 rule: deterministic first ready PluginHost).
        let mut plugin_assigned = false;
        let mut entries = Vec::new();

        for node in self.nodes.values() {
            let mut sim_res = Vec::new();
            let mut svc_res = Vec::new();
            let mut node_plugins = Vec::new();

            if node.roles.contains(Role::CellWorker) {
                // R1: uniform sim-side resource set across all cell workers.
                sim_res.extend(self.sim_resources.iter().cloned());
            }
            if node.roles.contains(Role::Services) {
                if let Some(ded) = &node.dedicated {
                    // R2: dedicated child hosts exclusively its one resource.
                    svc_res.push(ded.clone());
                } else {
                    // Shared pool hosts all non-dedicated service resources.
                    for r in &self.service_resources {
                        if !dedicated_resources.contains(r) {
                            svc_res.push(r.clone());
                        }
                    }
                }
            }
            if node.roles.contains(Role::PluginHost) && !plugin_assigned {
                plugin_assigned = true;
                for p in &self.plugins {
                    if let Ok(bs) = BoundedString::<64>::try_from(p.clone()) {
                        node_plugins.push(bs);
                    }
                }
            }

            if entries.len() >= MAX_NODES {
                break;
            }
            entries.push(NodeAssignment {
                node: node.node,
                roles: node.roles,
                sim_resources: BoundedVec::try_from(
                    sim_res
                        .into_iter()
                        .take(MAX_NODE_RESOURCES)
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| {
                    ClusterError::Artefact(ArtefactError::Encode(
                        vn_types::EncodeError::LengthExceeded {
                            len: MAX_NODE_RESOURCES,
                            max: MAX_NODE_RESOURCES,
                        },
                    ))
                })?,
                service_resources: BoundedVec::try_from(
                    svc_res
                        .into_iter()
                        .take(MAX_NODE_RESOURCES)
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| {
                    ClusterError::Artefact(ArtefactError::Encode(
                        vn_types::EncodeError::LengthExceeded {
                            len: MAX_NODE_RESOURCES,
                            max: MAX_NODE_RESOURCES,
                        },
                    ))
                })?,
                plugins: BoundedVec::try_from(
                    node_plugins
                        .into_iter()
                        .take(MAX_NODE_PLUGINS)
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| {
                    ClusterError::Artefact(ArtefactError::Encode(
                        vn_types::EncodeError::LengthExceeded {
                            len: MAX_NODE_PLUGINS,
                            max: MAX_NODE_PLUGINS,
                        },
                    ))
                })?,
                dedicated: node.dedicated.clone(),
            });
        }

        let entries = BoundedVec::try_from(entries).map_err(|_| {
            ClusterError::Artefact(ArtefactError::Encode(
                vn_types::EncodeError::LengthExceeded {
                    len: MAX_NODES,
                    max: MAX_NODES,
                },
            ))
        })?;

        Ok(AssignmentSnapshot {
            world: self.world,
            version: self.assignment_version.max(1),
            deployment_gen: self.deployment_gen,
            entries,
        })
    }

    /// Signs the current [`AssignmentSnapshot`] with the cell manager's Ed25519 key.
    pub fn sign_assignment(
        &self,
        cm_node: NodeId,
        cm_key: &SigningKey,
    ) -> Result<(u64, SignedArtefact), ClusterError> {
        let snap = self.build_assignment_snapshot()?;
        let ver = snap.version;
        let art = sign_artefact(ASSIGNMENT_DOMAIN, cm_node, cm_key, &snap)?;
        Ok((ver, art))
    }

    /// Builds and signs the current [`MembershipSnapshot`] (anchoring the assignment digest, ADR-0014 §D5).
    pub fn sign_membership(
        &self,
        cm_node: NodeId,
        cm_key: &SigningKey,
    ) -> Result<(u64, SignedArtefact), ClusterError> {
        let assign = self.build_assignment_snapshot()?;
        let assign_digest = assignment_body_digest(&assign)?;

        let mut hosts_vec = Vec::with_capacity(self.hosts.len().min(MAX_HOSTS));
        for h in self.hosts.values().take(MAX_HOSTS) {
            let addrs: Vec<MemberAddr> = h
                .addresses
                .iter()
                .take(MAX_HOST_ADDRS)
                .copied()
                .map(MemberAddr)
                .collect();
            let fd = BoundedString::<64>::try_from(h.failure_domain.clone()).unwrap_or_default();
            hosts_vec.push(MemberHost {
                host_id: h.host_id,
                failure_domain: fd,
                agent_node: h.agent_node,
                addresses: BoundedVec::try_from(addrs).unwrap_or_default(),
                state: h.state,
            });
        }

        let mut nodes_vec = Vec::with_capacity(self.nodes.len().min(MAX_NODES));
        for n in self.nodes.values().take(MAX_NODES) {
            nodes_vec.push(MemberNode {
                node: n.node,
                host_id: n.host_id,
                roles: n.roles,
                domain: n.domain,
                pubkey: n.pubkey,
                ready: n.ready,
            });
        }

        let ver = self.membership_version.max(1);
        let snap = MembershipSnapshot {
            world: self.world,
            version: ver,
            deployment_gen: self.deployment_gen,
            config_digest: self.config_digest,
            lock_digest: self.lock_digest,
            assignment_version: assign.version,
            assignment_digest: assign_digest,
            hosts: BoundedVec::try_from(hosts_vec).unwrap_or_default(),
            nodes: BoundedVec::try_from(nodes_vec).unwrap_or_default(),
        };
        let art = sign_artefact(MEMBERSHIP_DOMAIN, cm_node, cm_key, &snap)?;
        Ok((ver, art))
    }

    /// Builds and signs the current [`SignedDenyListSnapshot`].
    pub fn sign_denylist(
        &self,
        cm_node: NodeId,
        cm_key: &SigningKey,
    ) -> Result<(u64, SignedArtefact), ClusterError> {
        let ver = self.denylist_version.max(1);
        let nodes: Vec<NodeId> = self.denied.iter().take(MAX_DENIED_NODES).copied().collect();
        let snap = SignedDenyListSnapshot {
            world: self.world,
            version: ver,
            nodes: BoundedVec::try_from(nodes).unwrap_or_default(),
        };
        let art = sign_artefact(DENYLIST_DOMAIN, cm_node, cm_key, &snap)?;
        Ok((ver, art))
    }

    /// Summary map of `HostId -> (failure_domain, state, node_count)` for `vn cluster nodes list`.
    pub fn host_summaries(&self) -> HashMap<HostId, (&str, HostState, usize)> {
        self.hosts
            .values()
            .map(|h| {
                (
                    h.host_id,
                    (h.failure_domain.as_str(), h.state, h.children.len()),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use vn_bus::AssignmentView;
    use vn_bus::identity::PeerKeys;
    use vn_bus::membership::{MembershipView, SignedAssignmentView, verify_artefact};

    const WORLD: WorldId = WorldId::new(0x0102_0304_0506_0708);
    const NOW: UnixMillis = UnixMillis::new(1_800_000_000_000);

    fn host_id(tag: u8) -> HostId {
        HostId::from_digest_prefix(&[tag; 32]).unwrap()
    }

    #[test]
    fn host_registration_duplicate_detection_digest_check_and_silent_sweep() {
        let mut reg = HostRegistry::new(WORLD, [0x11; 32], [0x22; 32], 10);
        let h1 = host_id(1);
        let addr: SocketAddr = "10.0.0.1:7443".parse().unwrap();

        // Digest mismatch refused (ADR-0014 §D8).
        assert_eq!(
            reg.register_host(
                h1,
                NodeId::new(1),
                [0xaa; 32],
                RoleSet::of(&[Role::CellWorker, Role::Services]),
                addr,
                None,
                "rack-a",
                [0x99; 32],
                [0x22; 32],
                1,
                NOW,
                false,
            ),
            Err(ClusterError::DigestMismatch(h1))
        );

        // Valid registration succeeds.
        reg.register_host(
            h1,
            NodeId::new(1),
            [0xaa; 32],
            RoleSet::of(&[Role::CellWorker, Role::Services]),
            addr,
            None,
            "rack-a",
            [0x11; 32],
            [0x22; 32],
            1,
            NOW,
            false,
        )
        .unwrap();

        // Duplicate live session with a different boot nonce is refused (ADR-0014 §D1).
        assert_eq!(
            reg.register_host(
                h1,
                NodeId::new(1),
                [0xaa; 32],
                RoleSet::of(&[Role::CellWorker, Role::Services]),
                addr,
                None,
                "rack-a",
                [0x11; 32],
                [0x22; 32],
                2,
                NOW,
                true,
            ),
            Err(ClusterError::DuplicateHost(h1))
        );

        // Allocate child nodes under grant; ungranted role refused.
        let (c1, _) = reg
            .alloc_child_node(h1, RoleSet::single(Role::CellWorker), [0x10; 32], None, NOW)
            .unwrap();
        assert_eq!(c1, NodeId::new(10));
        assert!(matches!(
            reg.alloc_child_node(h1, RoleSet::single(Role::Store), [0x11; 32], None, NOW),
            Err(ClusterError::GrantExceeded(_))
        ));

        // Silent-host sweep after 10 min deny-lists child c1 while keeping h1's agent cert valid.
        let before = NOW.saturating_add(Duration::from_secs(599));
        assert!(
            reg.sweep_silent_hosts(before, SILENT_HOST_THRESHOLD)
                .is_empty()
        );

        let after = NOW.saturating_add(Duration::from_secs(600));
        let denied = reg.sweep_silent_hosts(after, SILENT_HOST_THRESHOLD);
        assert_eq!(denied, vec![c1]);
        assert!(reg.denied().contains(&c1));
        assert!(!reg.denied().contains(&NodeId::new(1)));
    }

    #[test]
    fn signed_artefacts_verify_and_select_voters_across_distinct_failure_domains() {
        let mut reg = HostRegistry::new(WORLD, [0x11; 32], [0x22; 32], 20);
        let shop = ResourceId::new("core-shop").unwrap();
        let bank = ResourceId::new("core-bank").unwrap();
        reg.set_world_catalogue(
            [0x11; 32],
            [0x22; 32],
            vec![shop.clone()],
            vec![shop.clone(), bank.clone()],
            vec!["garage".to_owned()],
        );

        // 3 hosts on 3 distinct failure domains, each with a Store child.
        let mut store_nodes = Vec::new();
        for i in 1u8..=3 {
            let h = host_id(i);
            let addr: SocketAddr = format!("10.0.0.{i}:7443").parse().unwrap();
            reg.register_host(
                h,
                NodeId::new(u32::from(i)),
                [i; 32],
                RoleSet::of(&[Role::Store, Role::Services]),
                addr,
                None,
                &format!("az-{i}"),
                [0x11; 32],
                [0x22; 32],
                1,
                NOW,
                false,
            )
            .unwrap();
            let (s_node, _) = reg
                .alloc_child_node(h, RoleSet::single(Role::Store), [i + 10; 32], None, NOW)
                .unwrap();
            store_nodes.push(s_node);
        }
        // Dedicated services child on host 1 for `core-bank`, shared services child on host 2.
        let (ded_svc, _) = reg
            .alloc_child_node(
                host_id(1),
                RoleSet::single(Role::Services),
                [0x50; 32],
                Some(bank.clone()),
                NOW,
            )
            .unwrap();
        let (shared_svc, _) = reg
            .alloc_child_node(
                host_id(2),
                RoleSet::single(Role::Services),
                [0x51; 32],
                None,
                NOW,
            )
            .unwrap();

        // 3-voter placement chooses one Store per failure domain.
        let voters = reg.select_raft_voters(Role::Store, 3);
        assert_eq!(voters.len(), 3);
        assert_eq!(voters, store_nodes);

        // Sign and verify all 3 artefacts through vn-bus consumers.
        let cm_key = SigningKey::from_bytes(&[0x77; 32]);
        let cm_pub = cm_key.verifying_key().to_bytes();

        let (m_ver, m_art) = reg.sign_membership(NodeId::new(999), &cm_key).unwrap();
        let (a_ver, a_art) = reg.sign_assignment(NodeId::new(999), &cm_key).unwrap();

        let peers = PeerKeys::new();
        let mem_view = MembershipView::new(WORLD, peers);
        assert_eq!(mem_view.apply_signed(&cm_pub, &m_art).unwrap(), m_ver);
        assert_eq!(
            mem_view.host_for_ip("10.0.0.2".parse().unwrap()),
            Some(host_id(2))
        );

        let assign_view = SignedAssignmentView::new(WORLD);
        assert_eq!(
            assign_view
                .apply_signed(&cm_pub, &a_art, Instant::now())
                .unwrap(),
            a_ver
        );
        // R2: dedicated child hosts ONLY `core-bank`; shared child hosts ONLY `core-shop`.
        assert!(assign_view.hosts_resource(ded_svc, &bank));
        assert!(!assign_view.hosts_resource(ded_svc, &shop));
        assert!(assign_view.hosts_resource(shared_svc, &shop));
        assert!(!assign_view.hosts_resource(shared_svc, &bank));

        // Revoking host 3 drops its address and deny-lists both agent (3) and store child.
        let denied = reg.revoke_host(host_id(3)).unwrap();
        assert!(denied.contains(&NodeId::new(3)));
        assert!(denied.contains(&store_nodes[2]));
        // Now only 2 distinct failure domains remain → select_raft_voters falls back to 1 voter!
        assert_eq!(reg.select_raft_voters(Role::Store, 3).len(), 1);

        let (_, d_art) = reg.sign_denylist(NodeId::new(999), &cm_key).unwrap();
        let d_snap: SignedDenyListSnapshot =
            verify_artefact(DENYLIST_DOMAIN, &cm_pub, &d_art).unwrap();
        assert!(d_snap.nodes.iter().any(|n| *n == NodeId::new(3)));
    }
}
