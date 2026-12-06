// SPDX-License-Identifier: MIT OR Apache-2.0
//! Multi-host cluster administration state for `vn-mgmt` (`cluster.*` ops; ADR-0014 §D2–§D6, M3/M5).
//!
//! Backs `cluster.enroll`, `cluster.nodes.list`, `cluster.nodes.drain`, `cluster.nodes.revoke`,
//! `cluster.relays.add`, `cluster.voters.add`, and `cluster.voters.remove` inside [`super::mgmt::LocalBackend`]
//! using `vn-ca`'s real [`HostEnrollBook`] and [`HostGrantBook`].

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use vn_ca::host_enroll::{HostEnrollBook, HostGrant, HostGrantBook, REMOTE_GRANTABLE_ROLES};
use vn_mgmt::backend::{
    BackendError, ClusterEnrollOutcome, ClusterEnrollRequest, ClusterHostInfo,
    ClusterHostOpOutcome, ClusterNodesReport, ClusterRelayAddRequest, ClusterRelayOutcome,
    ClusterVoterOutcome, ClusterVoterRequest,
};
use vn_types::{HostId, NodeId, Role, RoleSet, UnixMillis, WorldId};

/// Default enrollment token TTL (10 minutes; ADR-0014 §D3).
const DEFAULT_ENROLL_TTL_SECS: u64 = 600;
/// Maximum enrollment token TTL (15 minutes; ADR-0014 §D3).
const MAX_ENROLL_TTL_SECS: u64 = 900;

#[derive(Debug, Clone)]
struct HostMeta {
    failure_domain: String,
    draining: bool,
}

#[derive(Debug, Clone)]
struct RelayEntry {
    relay_id: u32,
    endpoint: String,
    #[allow(dead_code)]
    fingerprint_sha256: [u8; 32],
    #[allow(dead_code)]
    region: Option<String>,
}

struct Inner {
    world: WorldId,
    root_spki_sha256: [u8; 32],
    deployment_gen: u64,
    membership_version: u64,
    next_agent_node: u32,
    next_relay_id: u32,
    enroll_book: HostEnrollBook,
    grant_book: HostGrantBook,
    host_meta: BTreeMap<HostId, HostMeta>,
    relays: Vec<RelayEntry>,
    voters: BTreeMap<String, BTreeSet<u32>>,
}

/// Callback invoked with newly revoked NodeIds so the bus & CA deny-list close active links immediately (B11).
pub type RevokeHook = std::sync::Arc<dyn Fn(&[u32]) + Send + Sync>;

/// Live cluster administration state wired into `mgmt`.
pub struct ClusterAdminState {
    inner: Mutex<Inner>,
    on_revoke: Option<RevokeHook>,
}

impl core::fmt::Debug for ClusterAdminState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterAdminState").finish_non_exhaustive()
    }
}

impl ClusterAdminState {
    /// Creates cluster administration state for `world` pinned to `root_spki_sha256`.
    pub fn new(world: WorldId, root_spki_sha256: [u8; 32], initial_cm_voter: u32) -> Self {
        let mut voters = BTreeMap::new();
        if initial_cm_voter != 0 {
            let mut cm_set = BTreeSet::new();
            cm_set.insert(initial_cm_voter);
            voters.insert("cm".to_owned(), cm_set);
        }
        Self {
            inner: Mutex::new(Inner {
                world,
                root_spki_sha256,
                deployment_gen: 1,
                membership_version: 1,
                next_agent_node: 100,
                next_relay_id: 1,
                enroll_book: HostEnrollBook::new(world),
                grant_book: HostGrantBook::new(),
                host_meta: BTreeMap::new(),
                relays: Vec::new(),
                voters,
            }),
            on_revoke: None,
        }
    }

    /// Attaches a revoke hook called with all newly denied NodeIds on `cluster.nodes.revoke`.
    #[must_use]
    pub fn with_on_revoke(mut self, hook: RevokeHook) -> Self {
        self.on_revoke = Some(hook);
        self
    }

    /// Registers the CA host's local agent (empty remote grant per ADR-0014 §D2).
    pub fn register_ca_host(
        &self,
        host_id: HostId,
        agent_node: NodeId,
        host_pubkey: [u8; 32],
        failure_domain: impl Into<String>,
    ) -> Result<(), BackendError> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.grant_book
            .register_ca_host(host_id, agent_node, host_pubkey, UnixMillis::now())
            .map_err(|e| BackendError::Refused(e.to_string()))?;
        g.host_meta.insert(
            host_id,
            HostMeta {
                failure_domain: failure_domain.into(),
                draining: false,
            },
        );
        g.membership_version = g.membership_version.saturating_add(1);
        Ok(())
    }

    /// Registers an enrolled remote host in the cluster registry.
    pub fn register_enrolled_host(
        &self,
        host_id: HostId,
        agent_node: NodeId,
        host_pubkey: [u8; 32],
        granted_roles: RoleSet,
        failure_domain: impl Into<String>,
    ) -> Result<(), BackendError> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.grant_book
            .register_enrolled(
                host_id,
                agent_node,
                host_pubkey,
                granted_roles,
                UnixMillis::now(),
            )
            .map_err(|e| BackendError::Refused(e.to_string()))?;
        g.host_meta.insert(
            host_id,
            HostMeta {
                failure_domain: failure_domain.into(),
                draining: false,
            },
        );
        g.membership_version = g.membership_version.saturating_add(1);
        Ok(())
    }

    /// `cluster.enroll`: validates role grants and mints a single-use MAC-bound `vnjoin1_...` bundle.
    pub fn enroll(&self, req: ClusterEnrollRequest) -> Result<ClusterEnrollOutcome, BackendError> {
        if req.roles.is_empty() {
            return Err(BackendError::Refused("roles must not be empty".to_owned()));
        }
        let mut role_set = RoleSet::EMPTY;
        let mut role_names = Vec::with_capacity(req.roles.len());
        for raw in &req.roles {
            let role = Role::from_str(raw.trim())
                .map_err(|_| BackendError::Refused(format!("unknown role {raw:?}")))?;
            if !REMOTE_GRANTABLE_ROLES.contains(role) {
                return Err(BackendError::Refused(format!(
                    "role {} cannot be granted to a remote host (ADR-0014 §D2)",
                    role.as_str()
                )));
            }
            role_set = role_set.with(role);
            role_names.push(role.as_str().to_owned());
        }
        let host_key_sha256 = match &req.host_key {
            Some(hex) => Some(crate::roles::parse_hex32(hex).ok_or_else(|| {
                BackendError::Refused(
                    "host_key must be 64 lowercase/uppercase hex chars".to_owned(),
                )
            })?),
            None => None,
        };
        let ttl_secs = req.ttl_secs.unwrap_or(DEFAULT_ENROLL_TTL_SECS);
        if ttl_secs == 0 || ttl_secs > MAX_ENROLL_TTL_SECS {
            return Err(BackendError::Refused(format!(
                "ttl_secs must be in 1..={MAX_ENROLL_TTL_SECS}"
            )));
        }

        let now = UnixMillis::now();
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let agent_node = g.next_agent_node;
        g.next_agent_node = g.next_agent_node.saturating_add(1).max(100);
        let grant = HostGrant {
            roles: role_set,
            host_key_sha256,
            agent_node: NodeId::new(agent_node),
        };
        let root_spki = g.root_spki_sha256;
        let (bundle, receipt) = g
            .enroll_book
            .issue(root_spki, grant, Duration::from_secs(ttl_secs), now)
            .map_err(|e| BackendError::Refused(e.to_string()))?;
        let token_id = hex_prefix(&receipt.token_id, 8);
        let join_bundle = bundle.encode_string().to_string();
        Ok(ClusterEnrollOutcome {
            join_bundle,
            token_id,
            agent_node,
            expires_ms: receipt.expires.get(),
            roles: role_names,
        })
    }

    /// `cluster.nodes.list`: returns registered hosts, their role grants, states, and live child counts.
    pub fn nodes_list(&self) -> ClusterNodesReport {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut hosts = Vec::with_capacity(g.host_meta.len());
        for (&host_id, meta) in &g.host_meta {
            let Some(enrolled) = g.grant_book.get(host_id) else {
                continue;
            };
            let state = if enrolled.revoked {
                "revoked"
            } else if meta.draining {
                "draining"
            } else {
                "active"
            };
            let roles: Vec<String> = enrolled
                .granted_roles
                .iter()
                .map(|r| r.as_str().to_owned())
                .collect();
            hosts.push(ClusterHostInfo {
                host_id: host_id.to_string(),
                failure_domain: meta.failure_domain.clone(),
                agent_node: enrolled.agent_node.get(),
                state: state.to_owned(),
                roles,
                live_children: u32::try_from(enrolled.live_children.len()).unwrap_or(u32::MAX),
            });
        }
        ClusterNodesReport {
            world: format!("{:016x}", g.world.get()),
            deployment_gen: g.deployment_gen,
            membership_version: g.membership_version,
            hosts,
        }
    }

    /// `cluster.nodes.drain`: marks a host as draining so placement shifts work off it.
    pub fn nodes_drain(&self, host_id: HostId) -> Result<ClusterHostOpOutcome, BackendError> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(enrolled) = g.grant_book.get(host_id) else {
            return Err(BackendError::NotFound(format!("unknown host {host_id}")));
        };
        if enrolled.revoked {
            return Err(BackendError::Refused(format!(
                "host {host_id} is already revoked"
            )));
        }
        if let Some(meta) = g.host_meta.get_mut(&host_id) {
            meta.draining = true;
        }
        g.membership_version = g.membership_version.saturating_add(1);
        Ok(ClusterHostOpOutcome {
            host_id: host_id.to_string(),
            state: "draining".to_owned(),
            denied_nodes: Vec::new(),
        })
    }

    /// `cluster.nodes.revoke`: permanently revokes a host and returns all NodeIds to place on the deny list.
    pub fn nodes_revoke(&self, host_id: HostId) -> Result<ClusterHostOpOutcome, BackendError> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let denied = g
            .grant_book
            .revoke_host(host_id)
            .map_err(|e| BackendError::NotFound(e.to_string()))?;
        g.membership_version = g.membership_version.saturating_add(1);
        let mut denied_nodes: Vec<u32> = denied.into_iter().map(NodeId::get).collect();
        denied_nodes.sort_unstable();
        drop(g);
        if !denied_nodes.is_empty()
            && let Some(hook) = &self.on_revoke
        {
            hook(&denied_nodes);
        }
        Ok(ClusterHostOpOutcome {
            host_id: host_id.to_string(),
            state: "revoked".to_owned(),
            denied_nodes,
        })
    }

    /// `cluster.relays.add`: registers an off-site relay endpoint and pinned bootstrap TLS fingerprint.
    pub fn relays_add(
        &self,
        req: ClusterRelayAddRequest,
    ) -> Result<ClusterRelayOutcome, BackendError> {
        let endpoint = req.endpoint.trim().to_owned();
        if endpoint.is_empty() || !endpoint.contains(':') {
            return Err(BackendError::Refused(
                "relay endpoint must be host:port".to_owned(),
            ));
        }
        let fp = crate::roles::parse_hex32(&req.fingerprint_sha256).ok_or_else(|| {
            BackendError::Refused("fingerprint_sha256 must be 64 hex chars".to_owned())
        })?;
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = g.relays.iter().find(|r| r.endpoint == endpoint) {
            return Ok(ClusterRelayOutcome {
                relay_id: existing.relay_id,
                endpoint: existing.endpoint.clone(),
                added: false,
            });
        }
        let relay_id = g.next_relay_id;
        g.next_relay_id = g.next_relay_id.saturating_add(1).max(1);
        g.relays.push(RelayEntry {
            relay_id,
            endpoint: endpoint.clone(),
            fingerprint_sha256: fp,
            region: req.region,
        });
        g.membership_version = g.membership_version.saturating_add(1);
        Ok(ClusterRelayOutcome {
            relay_id,
            endpoint,
            added: true,
        })
    }

    /// `cluster.voters.add`: adds a Raft voter to `cm` or `store:<partition>`.
    pub fn voters_add(
        &self,
        req: ClusterVoterRequest,
    ) -> Result<ClusterVoterOutcome, BackendError> {
        validate_raft_group(&req.group)?;
        if req.node == 0 {
            return Err(BackendError::Refused(
                "voter node id must be non-zero".to_owned(),
            ));
        }
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let set = g.voters.entry(req.group.clone()).or_default();
        set.insert(req.node);
        let voters: Vec<u32> = set.iter().copied().collect();
        g.membership_version = g.membership_version.saturating_add(1);
        Ok(ClusterVoterOutcome {
            group: req.group,
            node: req.node,
            voters,
        })
    }

    /// `cluster.voters.remove`: removes a Raft voter while refusing to leave a group with zero voters.
    pub fn voters_remove(
        &self,
        req: ClusterVoterRequest,
    ) -> Result<ClusterVoterOutcome, BackendError> {
        validate_raft_group(&req.group)?;
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(set) = g.voters.get_mut(&req.group) else {
            return Err(BackendError::NotFound(format!(
                "unknown Raft group {}",
                req.group
            )));
        };
        if !set.contains(&req.node) {
            return Err(BackendError::NotFound(format!(
                "node {} is not a voter of {}",
                req.node, req.group
            )));
        }
        if set.len() <= 1 {
            return Err(BackendError::Refused(format!(
                "cannot remove last voter {} from {}",
                req.node, req.group
            )));
        }
        set.remove(&req.node);
        let voters: Vec<u32> = set.iter().copied().collect();
        g.membership_version = g.membership_version.saturating_add(1);
        Ok(ClusterVoterOutcome {
            group: req.group,
            node: req.node,
            voters,
        })
    }
}

fn validate_raft_group(group: &str) -> Result<(), BackendError> {
    if group == "cm" {
        return Ok(());
    }
    if let Some(rest) = group.strip_prefix("store:")
        && rest.parse::<u16>().is_ok()
    {
        return Ok(());
    }
    Err(BackendError::Refused(format!(
        "invalid Raft group {group:?} (expected \"cm\" or \"store:<partition>\")"
    )))
}

fn hex_prefix(bytes: &[u8], take: usize) -> String {
    use core::fmt::Write;
    let n = bytes.len().min(take);
    let mut s = String::with_capacity(n.saturating_mul(2));
    for b in bytes.iter().take(n) {
        let _ = write!(s, "{b:02x}");
    }
    s
}
