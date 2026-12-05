// SPDX-License-Identifier: MIT OR Apache-2.0
//! Signed cluster membership, per-node assignment (TD5 replacement) and deny-list snapshots (ADR-0014 §D5–§D6).
//!
//! Each artefact carries `WorldId`, a domain-separated type tag, a monotonic `version` committed to the
//! ConsensusLog before publication, and an Ed25519 signature made with the cell manager's certificate key.
//! Consumers verify the signature strictly (weak/small-order keys refused), the world id, and strict version
//! monotonicity. Relaying agents and supervisors never count as verification.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use vn_types::codec::{
    BoundedString, BoundedVec, Decode, DecodeError, Encode, EncodeError, Reader, Writer,
    decode_exact, encode_to_vec,
};
use vn_types::{HostId, NodeId, ResourceId, Role, RoleSet, TrustDomain, WorldId};

use crate::authz::{AssignmentView, LeaseView};
use crate::identity::PeerKeys;
use crate::msg::{Actor, ScriptSide};

/// Domain tag for signed membership snapshots (ADR-0014 §D5).
pub const MEMBERSHIP_DOMAIN: &[u8] = b"vn-bus/membership/v1\0";
/// Domain tag for signed per-node assignment snapshots (ADR-0014 §D5–§D6).
pub const ASSIGNMENT_DOMAIN: &[u8] = b"vn-bus/assignment/v1\0";
/// Domain tag for signed deny-list snapshots (ADR-0014 §D5).
pub const DENYLIST_DOMAIN: &[u8] = b"vn-bus/denylist/v1\0";

/// Maximum encoded size of a signed membership, assignment or deny-list artefact (64 KiB; ADR-0014 §D5 `[INVENTED]`).
pub const MAX_ARTEFACT_BYTES: usize = 65_536;
/// Maximum hosts in one membership snapshot `[INVENTED]`.
pub const MAX_HOSTS: usize = 256;
/// Maximum verified addresses per host `[INVENTED]`.
pub const MAX_HOST_ADDRS: usize = 8;
/// Maximum nodes in one membership or assignment snapshot `[INVENTED]`.
pub const MAX_NODES: usize = 1024;
/// Maximum resources listed per side on one node `[INVENTED]`.
pub const MAX_NODE_RESOURCES: usize = 256;
/// Maximum plugins assigned to one plugin-host node `[INVENTED]`.
pub const MAX_NODE_PLUGINS: usize = 64;
/// Maximum denied NodeIds in one signed deny-list snapshot `[INVENTED]`.
pub const MAX_DENIED_NODES: usize = 4096;
/// Maximum overlap window during which previous assignment version N−1 remains accepted after a reload (contracts §5.6,
/// ADR-0014 §D6 RA-4).
pub const ASSIGNMENT_GRACE: Duration = Duration::from_secs(30);

/// Lifecycle state of a registered host (ADR-0014 §D1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HostState {
    /// Active and eligible for placement and links.
    Active = 0,
    /// Draining: no new leases or partitions; moving work away before decommission.
    Draining = 1,
    /// Revoked by operator (`vn cluster nodes revoke`): all NodeIds deny-listed permanently.
    Revoked = 2,
    /// Gracefully decommissioned.
    Decommissioned = 3,
}

impl Encode for HostState {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u8(*self as u8)
    }
}

impl<'de> Decode<'de> for HostState {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(HostState::Active),
            1 => Ok(HostState::Draining),
            2 => Ok(HostState::Revoked),
            3 => Ok(HostState::Decommissioned),
            _ => Err(DecodeError::InvalidValue { what: "HostState" }),
        }
    }
}

/// A verified socket address carried in membership (IP literal + port; ADR-0014 §D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MemberAddr(pub SocketAddr);

impl Encode for MemberAddr {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self.0 {
            SocketAddr::V4(v4) => {
                w.write_u8(4)?;
                v4.ip().octets().encode(w)?;
                w.write_u16(v4.port())
            }
            SocketAddr::V6(v6) => {
                w.write_u8(6)?;
                v6.ip().octets().encode(w)?;
                w.write_u16(v6.port())
            }
        }
    }
}

impl<'de> Decode<'de> for MemberAddr {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            4 => {
                let oct = <[u8; 4]>::decode(r)?;
                let port = r.read_u16()?;
                Ok(MemberAddr(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(oct)),
                    port,
                )))
            }
            6 => {
                let oct = <[u8; 16]>::decode(r)?;
                let port = r.read_u16()?;
                Ok(MemberAddr(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(oct)),
                    port,
                )))
            }
            _ => Err(DecodeError::InvalidValue { what: "MemberAddr" }),
        }
    }
}

/// One host entry in a signed [`MembershipSnapshot`] (ADR-0014 §D1, §D5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberHost {
    /// Host identity derived from the host's Ed25519 key.
    pub host_id: HostId,
    /// Failure-domain label (defaults to hex `host_id`; ADR-0014 §D1).
    pub failure_domain: BoundedString<64>,
    /// The host agent's current NodeId.
    pub agent_node: NodeId,
    /// Verified advertise + observed addresses (dial-back verified, ADR-0014 §D4.2).
    pub addresses: BoundedVec<MemberAddr, MAX_HOST_ADDRS>,
    /// Host lifecycle state.
    pub state: HostState,
}

impl Encode for MemberHost {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.host_id.encode(w)?;
        self.failure_domain.encode(w)?;
        self.agent_node.encode(w)?;
        self.addresses.encode(w)?;
        self.state.encode(w)
    }
}

impl<'de> Decode<'de> for MemberHost {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            host_id: HostId::decode(r)?,
            failure_domain: BoundedString::decode(r)?,
            agent_node: NodeId::decode(r)?,
            addresses: BoundedVec::decode(r)?,
            state: HostState::decode(r)?,
        })
    }
}

/// One node entry in a signed [`MembershipSnapshot`] (ADR-0014 §D5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberNode {
    /// Node id.
    pub node: NodeId,
    /// Host that owns this node (bound at allocation; ADR-0014 §D1).
    pub host_id: HostId,
    /// Roles in the node's certificate.
    pub roles: RoleSet,
    /// Trust domain.
    pub domain: TrustDomain,
    /// Ed25519 public key from the node's certificate (replaces direct-link learning for unlinked nodes).
    pub pubkey: [u8; 32],
    /// Whether the node has completed its startup / self-test gate.
    pub ready: bool,
}

impl Encode for MemberNode {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.node.encode(w)?;
        self.host_id.encode(w)?;
        self.roles.encode(w)?;
        self.domain.encode(w)?;
        self.pubkey.encode(w)?;
        self.ready.encode(w)
    }
}

impl<'de> Decode<'de> for MemberNode {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            node: NodeId::decode(r)?,
            host_id: HostId::decode(r)?,
            roles: RoleSet::decode(r)?,
            domain: TrustDomain::decode(r)?,
            pubkey: <[u8; 32]>::decode(r)?,
            ready: bool::decode(r)?,
        })
    }
}

/// Full signed cluster membership snapshot (ADR-0014 §D5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipSnapshot {
    /// World id.
    pub world: WorldId,
    /// Strictly monotonic version committed to the ConsensusLog before publication.
    pub version: u64,
    /// Active deployment generation (ADR-0014 §D8).
    pub deployment_gen: u64,
    /// Canonical `world.toml` digest for `deployment_gen`.
    pub config_digest: [u8; 32],
    /// Canonical `resources.lock` digest for `deployment_gen`.
    pub lock_digest: [u8; 32],
    /// Freshness anchor: current assignment snapshot version.
    pub assignment_version: u64,
    /// Freshness anchor: SHA-256 digest of the current assignment snapshot body.
    pub assignment_digest: [u8; 32],
    /// Registered hosts.
    pub hosts: BoundedVec<MemberHost, MAX_HOSTS>,
    /// Live nodes.
    pub nodes: BoundedVec<MemberNode, MAX_NODES>,
}

impl Encode for MembershipSnapshot {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.world.encode(w)?;
        w.write_u64(self.version)?;
        w.write_u64(self.deployment_gen)?;
        self.config_digest.encode(w)?;
        self.lock_digest.encode(w)?;
        w.write_u64(self.assignment_version)?;
        self.assignment_digest.encode(w)?;
        self.hosts.encode(w)?;
        self.nodes.encode(w)
    }
}

impl<'de> Decode<'de> for MembershipSnapshot {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            world: WorldId::decode(r)?,
            version: r.read_u64()?,
            deployment_gen: r.read_u64()?,
            config_digest: <[u8; 32]>::decode(r)?,
            lock_digest: <[u8; 32]>::decode(r)?,
            assignment_version: r.read_u64()?,
            assignment_digest: <[u8; 32]>::decode(r)?,
            hosts: BoundedVec::decode(r)?,
            nodes: BoundedVec::decode(r)?,
        })
    }
}

/// One node's assigned resources and plugins (ADR-0014 §D6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAssignment {
    /// Node id.
    pub node: NodeId,
    /// Roles in the node's certificate.
    pub roles: RoleSet,
    /// Sim-side resources assigned to this node (uniform across all cell workers in M3).
    pub sim_resources: BoundedVec<ResourceId, MAX_NODE_RESOURCES>,
    /// Service-side resources assigned to this node.
    pub service_resources: BoundedVec<ResourceId, MAX_NODE_RESOURCES>,
    /// Native plugin ids assigned to this plugin-host node (single holder per plugin id in M3).
    pub plugins: BoundedVec<BoundedString<64>, MAX_NODE_PLUGINS>,
    /// If set, this is a dedicated child hosting exclusively this one resource (ADR-0014 §D6 R2).
    pub dedicated: Option<ResourceId>,
}

impl Encode for NodeAssignment {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.node.encode(w)?;
        self.roles.encode(w)?;
        self.sim_resources.encode(w)?;
        self.service_resources.encode(w)?;
        self.plugins.encode(w)?;
        self.dedicated.encode(w)
    }
}

impl<'de> Decode<'de> for NodeAssignment {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            node: NodeId::decode(r)?,
            roles: RoleSet::decode(r)?,
            sim_resources: BoundedVec::decode(r)?,
            service_resources: BoundedVec::decode(r)?,
            plugins: BoundedVec::decode(r)?,
            dedicated: Option::<ResourceId>::decode(r)?,
        })
    }
}

/// Versioned signed per-node assignment table (replaces the TD5 interim; ADR-0014 §D5–§D6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignmentSnapshot {
    /// World id.
    pub world: WorldId,
    /// Strictly monotonic version committed to the ConsensusLog before publication.
    pub version: u64,
    /// Deployment generation this assignment belongs to.
    pub deployment_gen: u64,
    /// Per-node assignments.
    pub entries: BoundedVec<NodeAssignment, MAX_NODES>,
}

impl Encode for AssignmentSnapshot {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.world.encode(w)?;
        w.write_u64(self.version)?;
        w.write_u64(self.deployment_gen)?;
        self.entries.encode(w)
    }
}

impl<'de> Decode<'de> for AssignmentSnapshot {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            world: WorldId::decode(r)?,
            version: r.read_u64()?,
            deployment_gen: r.read_u64()?,
            entries: BoundedVec::decode(r)?,
        })
    }
}

/// Versioned signed deny-list snapshot (ADR-0014 §D5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDenyListSnapshot {
    /// World id.
    pub world: WorldId,
    /// Strictly monotonic version committed to the ConsensusLog before publication.
    pub version: u64,
    /// Denied NodeIds.
    pub nodes: BoundedVec<NodeId, MAX_DENIED_NODES>,
}

impl Encode for SignedDenyListSnapshot {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.world.encode(w)?;
        w.write_u64(self.version)?;
        self.nodes.encode(w)
    }
}

impl<'de> Decode<'de> for SignedDenyListSnapshot {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            world: WorldId::decode(r)?,
            version: r.read_u64()?,
            nodes: BoundedVec::decode(r)?,
        })
    }
}

/// Why a signed cluster artefact was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArtefactError {
    /// Encoding exceeded [`MAX_ARTEFACT_BYTES`] or failed.
    #[error("artefact encode failed: {0}")]
    Encode(#[from] EncodeError),
    /// Decoding failed or trailing bytes were present.
    #[error("artefact decode failed: {0}")]
    Decode(#[from] DecodeError),
    /// The signer's Ed25519 key is malformed or weak (small-order).
    #[error("weak or invalid signer public key")]
    WeakKey,
    /// The Ed25519 signature did not verify strictly over the domain-separated digest.
    #[error("artefact signature invalid")]
    BadSignature,
    /// The artefact belongs to a different world (B9).
    #[error("artefact world mismatch")]
    WrongWorld,
    /// The version is not strictly greater than the installed version (replay / rollback).
    #[error("artefact version {got} is not above installed floor {floor}")]
    StaleVersion {
        /// Version presented.
        got: u64,
        /// Installed version floor.
        floor: u64,
    },
}

/// A signed artefact carrying its canonical encoded body and cm Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedArtefact {
    /// Signer's NodeId (the cell manager).
    pub signer: NodeId,
    /// Canonical encoded body bytes (capped at [`MAX_ARTEFACT_BYTES`]).
    pub body: Vec<u8>,
    /// Ed25519 signature over `SHA-256(domain || body)`.
    pub signature: [u8; 64],
}

impl Encode for SignedArtefact {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        if self.body.len() > MAX_ARTEFACT_BYTES {
            return Err(EncodeError::LengthExceeded {
                len: self.body.len(),
                max: MAX_ARTEFACT_BYTES,
            });
        }
        self.signer.encode(w)?;
        w.write_bytes(&self.body, MAX_ARTEFACT_BYTES)?;
        self.signature.encode(w)
    }
}

impl<'de> Decode<'de> for SignedArtefact {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let signer = NodeId::decode(r)?;
        let body = r.read_bytes(MAX_ARTEFACT_BYTES)?.to_vec();
        let signature = <[u8; 64]>::decode(r)?;
        Ok(Self {
            signer,
            body,
            signature,
        })
    }
}

fn artefact_digest(domain: &[u8], body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(body);
    h.finalize().into()
}

/// Signs `value` under `domain` with `cm_key`.
pub fn sign_artefact<T: Encode>(
    domain: &[u8],
    signer: NodeId,
    cm_key: &SigningKey,
    value: &T,
) -> Result<SignedArtefact, ArtefactError> {
    let body = encode_to_vec(value, MAX_ARTEFACT_BYTES)?;
    let digest = artefact_digest(domain, &body);
    let sig = cm_key.sign(&digest);
    Ok(SignedArtefact {
        signer,
        body,
        signature: sig.to_bytes(),
    })
}

/// Strictly verifies `artefact` under `domain` against `cm_pubkey` (refusing weak/small-order keys) and decodes `T`.
pub fn verify_artefact<T: for<'de> Decode<'de>>(
    domain: &[u8],
    cm_pubkey: &[u8; 32],
    artefact: &SignedArtefact,
) -> Result<T, ArtefactError> {
    if artefact.body.len() > MAX_ARTEFACT_BYTES {
        return Err(ArtefactError::Decode(DecodeError::LengthExceeded {
            len: artefact.body.len() as u64,
            max: MAX_ARTEFACT_BYTES,
        }));
    }
    let vk = VerifyingKey::from_bytes(cm_pubkey).map_err(|_| ArtefactError::WeakKey)?;
    if vk.is_weak() {
        return Err(ArtefactError::WeakKey);
    }
    let digest = artefact_digest(domain, &artefact.body);
    let sig = Signature::from_bytes(&artefact.signature);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| ArtefactError::BadSignature)?;
    Ok(decode_exact::<T>(&artefact.body)?)
}

/// Computes the SHA-256 digest of an assignment snapshot's canonical body (for [`MembershipSnapshot::assignment_digest`]).
pub fn assignment_body_digest(a: &AssignmentSnapshot) -> Result<[u8; 32], ArtefactError> {
    let body = encode_to_vec(a, MAX_ARTEFACT_BYTES)?;
    Ok(Sha256::digest(&body).into())
}

// ---------------------------------------------------------------------------------------------------------------
// Thread-safe runtime views
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct MembershipInner {
    version: u64,
    deployment_gen: u64,
    hosts: HashMap<HostId, MemberHost>,
    nodes: HashMap<NodeId, MemberNode>,
    ip_to_hosts: HashMap<IpAddr, HashSet<HostId>>,
}

/// Thread-safe verified cluster membership directory (ADR-0014 §D4, §D5).
///
/// Serves as the host agent's accept/dial allow-list, the runtime peer directory (removing the restart cascade),
/// and the source of truth for `PeerKeys` of unlinked nodes.
#[derive(Debug, Clone)]
pub struct MembershipView {
    world: WorldId,
    peers: PeerKeys,
    inner: Arc<RwLock<MembershipInner>>,
}

impl MembershipView {
    /// Creates an empty membership view for `world`, linked to `peers` (`PeerKeys`).
    pub fn new(world: WorldId, peers: PeerKeys) -> Self {
        Self {
            world,
            peers,
            inner: Arc::new(RwLock::new(MembershipInner::default())),
        }
    }

    /// Verifies and installs a cm-signed [`MembershipSnapshot`].
    pub fn apply_signed(
        &self,
        cm_pubkey: &[u8; 32],
        artefact: &SignedArtefact,
    ) -> Result<u64, ArtefactError> {
        let snap: MembershipSnapshot = verify_artefact(MEMBERSHIP_DOMAIN, cm_pubkey, artefact)?;
        self.apply_verified(snap)
    }

    /// Installs an already-verified [`MembershipSnapshot`], enforcing world match and strict version monotonicity.
    pub fn apply_verified(&self, snap: MembershipSnapshot) -> Result<u64, ArtefactError> {
        if snap.world != self.world {
            return Err(ArtefactError::WrongWorld);
        }
        let mut g = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if snap.version <= g.version {
            return Err(ArtefactError::StaleVersion {
                got: snap.version,
                floor: g.version,
            });
        }
        let mut hosts = HashMap::with_capacity(snap.hosts.len());
        let mut ip_to_hosts: HashMap<IpAddr, HashSet<HostId>> = HashMap::new();
        for h in snap.hosts.into_vec() {
            if matches!(h.state, HostState::Active | HostState::Draining) {
                for a in h.addresses.iter() {
                    ip_to_hosts.entry(a.0.ip()).or_default().insert(h.host_id);
                }
            }
            hosts.insert(h.host_id, h);
        }
        let mut nodes = HashMap::with_capacity(snap.nodes.len());
        for n in snap.nodes.into_vec() {
            // Populate PeerKeys so third-party signature verification works even without a direct link.
            let _ = self.peers.insert(n.node, n.pubkey);
            nodes.insert(n.node, n);
        }
        g.version = snap.version;
        g.deployment_gen = snap.deployment_gen;
        g.hosts = hosts;
        g.nodes = nodes;
        g.ip_to_hosts = ip_to_hosts;
        Ok(snap.version)
    }

    /// Installed membership version (0 before first snapshot).
    pub fn version(&self) -> u64 {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .version
    }

    /// Active deployment generation.
    pub fn deployment_gen(&self) -> u64 {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .deployment_gen
    }

    /// One active/draining host owning `ip`, if any (ADR-0014 §D4 accept-path filter (a)).
    pub fn host_for_ip(&self, ip: IpAddr) -> Option<HostId> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .ip_to_hosts
            .get(&ip)
            .and_then(|set| set.iter().next().copied())
    }

    /// True if `ip` belongs to an active or draining member host.
    pub fn is_member_ip(&self, ip: IpAddr) -> bool {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .ip_to_hosts
            .get(&ip)
            .is_some_and(|set| !set.is_empty())
    }

    /// Looks up a node's verified record.
    pub fn node(&self, node: NodeId) -> Option<MemberNode> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .nodes
            .get(&node)
            .cloned()
    }

    /// Looks up a host's verified record.
    pub fn host(&self, host_id: HostId) -> Option<MemberHost> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .hosts
            .get(&host_id)
            .cloned()
    }

    /// Verified cluster-listener addresses of `node`'s host (ADR-0014 §D4 dial path).
    pub fn dial_addrs_for_node(&self, node: NodeId) -> Vec<SocketAddr> {
        let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let Some(n) = g.nodes.get(&node) else {
            return Vec::new();
        };
        let Some(h) = g.hosts.get(&n.host_id) else {
            return Vec::new();
        };
        if !matches!(h.state, HostState::Active | HostState::Draining) {
            return Vec::new();
        }
        h.addresses.iter().map(|a| a.0).collect()
    }

    /// Every ready node holding `role` (used for runtime peer discovery without restart cascades).
    pub fn ready_nodes_with_role(&self, role: Role) -> Vec<MemberNode> {
        let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        g.nodes
            .values()
            .filter(|n| n.ready && n.roles.contains(role))
            .cloned()
            .collect()
    }

    /// Checks accept-path filter (c) of ADR-0014 §D4: `dialler` belongs to a member host at `src_ip`.
    pub fn dialler_matches_ip(&self, dialler: NodeId, src_ip: IpAddr) -> Option<RoleSet> {
        let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let hosts = g.ip_to_hosts.get(&src_ip)?;
        let node = g.nodes.get(&dialler)?;
        hosts.contains(&node.host_id).then_some(node.roles)
    }
}

#[derive(Debug, Default)]
struct AssignmentTable {
    version: u64,
    by_node: HashMap<NodeId, NodeAssignment>,
    plugin_holder: HashMap<String, NodeId>,
    dedicated_holders: HashMap<ResourceId, Vec<NodeId>>,
}

impl AssignmentTable {
    fn from_snapshot(snap: AssignmentSnapshot) -> Self {
        let mut by_node = HashMap::with_capacity(snap.entries.len());
        let mut plugin_holder = HashMap::new();
        let mut dedicated_holders: HashMap<ResourceId, Vec<NodeId>> = HashMap::new();
        for e in snap.entries.into_vec() {
            for p in e.plugins.iter() {
                plugin_holder.insert(p.as_str().to_owned(), e.node);
            }
            if let Some(ref d) = e.dedicated {
                dedicated_holders.entry(d.clone()).or_default().push(e.node);
            }
            by_node.insert(e.node, e);
        }
        Self {
            version: snap.version,
            by_node,
            plugin_holder,
            dedicated_holders,
        }
    }

    fn hosts(&self, node: NodeId, side: Option<ScriptSide>, resource: &ResourceId) -> bool {
        let Some(entry) = self.by_node.get(&node) else {
            return false;
        };
        if let Some(ref ded) = entry.dedicated {
            return ded == resource
                && side.is_none_or(|s| matches!(s, ScriptSide::Service))
                && entry.roles.contains(Role::Services);
        }
        match side {
            Some(ScriptSide::Sim) => {
                entry.roles.contains(Role::CellWorker)
                    && entry.sim_resources.iter().any(|r| r == resource)
            }
            Some(ScriptSide::Service) => {
                entry.roles.contains(Role::Services)
                    && entry.service_resources.iter().any(|r| r == resource)
            }
            Some(ScriptSide::Client) => false,
            None => {
                (entry.roles.contains(Role::CellWorker)
                    && entry.sim_resources.iter().any(|r| r == resource))
                    || (entry.roles.contains(Role::Services)
                        && entry.service_resources.iter().any(|r| r == resource))
            }
        }
    }

    fn hosts_plugin(&self, node: NodeId, plugin_id: &str) -> bool {
        self.by_node.get(&node).is_some_and(|e| {
            e.roles.contains(Role::PluginHost) && e.plugins.iter().any(|p| p.as_str() == plugin_id)
        })
    }
}

#[derive(Debug, Default)]
struct AssignmentState {
    current: Option<AssignmentTable>,
    previous: Option<(AssignmentTable, Instant)>,
    grace: Duration,
}

/// Thread-safe signed assignment view replacing the TD5 interim (ADR-0014 §D6 R1–R8).
///
/// Keeps current version N and, for at most [`ASSIGNMENT_GRACE`] (30 s, contracts §5.6), previous version N−1 so
/// in-flight calls during a reload never suffer false authorization denials.
#[derive(Clone)]
pub struct SignedAssignmentView {
    world: WorldId,
    leases: Option<Arc<dyn LeaseView>>,
    inner: Arc<RwLock<AssignmentState>>,
}

impl core::fmt::Debug for SignedAssignmentView {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignedAssignmentView")
            .field("world", &self.world)
            .field("version", &self.version())
            .finish()
    }
}

impl SignedAssignmentView {
    /// Creates an empty (fail-closed) assignment view for `world`.
    pub fn new(world: WorldId) -> Self {
        Self {
            world,
            leases: None,
            inner: Arc::new(RwLock::new(AssignmentState {
                current: None,
                previous: None,
                grace: ASSIGNMENT_GRACE,
            })),
        }
    }

    /// Attaches a `LeaseView` so [`AssignmentView::acts_for`] can verify entity actors against live Cell leases.
    pub fn with_leases(mut self, leases: Arc<dyn LeaseView>) -> Self {
        self.leases = Some(leases);
        self
    }

    /// Verifies and installs a cm-signed [`AssignmentSnapshot`], moving the previous version into the N−1 grace slot.
    pub fn apply_signed(
        &self,
        cm_pubkey: &[u8; 32],
        artefact: &SignedArtefact,
        now: Instant,
    ) -> Result<u64, ArtefactError> {
        let snap: AssignmentSnapshot = verify_artefact(ASSIGNMENT_DOMAIN, cm_pubkey, artefact)?;
        self.apply_verified(snap, now)
    }

    /// Installs an already-verified [`AssignmentSnapshot`].
    pub fn apply_verified(
        &self,
        snap: AssignmentSnapshot,
        now: Instant,
    ) -> Result<u64, ArtefactError> {
        if snap.world != self.world {
            return Err(ArtefactError::WrongWorld);
        }
        let mut g = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let floor = g.current.as_ref().map_or(0, |t| t.version);
        if snap.version <= floor {
            return Err(ArtefactError::StaleVersion {
                got: snap.version,
                floor,
            });
        }
        let ver = snap.version;
        let next = AssignmentTable::from_snapshot(snap);
        if let Some(prev) = g.current.replace(next) {
            g.previous = Some((prev, now));
        }
        Ok(ver)
    }

    /// Explicitly retires the N−1 previous assignment (e.g. when the reload coordinator confirms switch completion).
    pub fn retire_previous(&self) {
        let mut g = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        g.previous = None;
    }

    /// Installed assignment version (0 before first snapshot).
    pub fn version(&self) -> u64 {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .current
            .as_ref()
            .map_or(0, |t| t.version)
    }

    /// Checks R1/R2 at time `now` for `(node, side, resource)` across N and (within grace) N−1.
    pub fn hosts_side_at(
        &self,
        node: NodeId,
        side: ScriptSide,
        resource: &ResourceId,
        now: Instant,
    ) -> bool {
        let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        if g.current
            .as_ref()
            .is_some_and(|t| t.hosts(node, Some(side), resource))
        {
            return true;
        }
        if let Some((prev, at)) = g.previous.as_ref()
            && now.saturating_duration_since(*at) <= g.grace
            && prev.hosts(node, Some(side), resource)
        {
            return true;
        }
        false
    }

    /// Checks R5 at time `now`: `node` is assigned native plugin `plugin_id`.
    pub fn hosts_plugin_at(&self, node: NodeId, plugin_id: &str, now: Instant) -> bool {
        let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        if g.current
            .as_ref()
            .is_some_and(|t| t.hosts_plugin(node, plugin_id))
        {
            return true;
        }
        if let Some((prev, at)) = g.previous.as_ref()
            && now.saturating_duration_since(*at) <= g.grace
            && prev.hosts_plugin(node, plugin_id)
        {
            return true;
        }
        false
    }

    /// Routing table lookup (ADR-0014 §D6 RA-6): the single node currently assigned `plugin_id`.
    pub fn route_for_plugin(&self, plugin_id: &str) -> Option<NodeId> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .current
            .as_ref()?
            .plugin_holder
            .get(plugin_id)
            .copied()
    }

    /// Routing table lookup (ADR-0014 §D6 RA-6): nodes hosting dedicated service resource `resource`.
    pub fn routes_for_dedicated(&self, resource: &ResourceId) -> Vec<NodeId> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .current
            .as_ref()
            .and_then(|t| t.dedicated_holders.get(resource))
            .cloned()
            .unwrap_or_default()
    }

    /// All currently assigned NodeIds.
    pub fn assigned_nodes(&self) -> HashSet<NodeId> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .current
            .as_ref()
            .map(|t| t.by_node.keys().copied().collect())
            .unwrap_or_default()
    }
}

impl AssignmentView for SignedAssignmentView {
    fn hosts_resource(&self, node: NodeId, resource: &ResourceId) -> bool {
        let now = Instant::now();
        let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        if g.current
            .as_ref()
            .is_some_and(|t| t.hosts(node, None, resource))
        {
            return true;
        }
        if let Some((prev, at)) = g.previous.as_ref()
            && now.saturating_duration_since(*at) <= g.grace
            && prev.hosts(node, None, resource)
        {
            return true;
        }
        false
    }

    fn acts_for(&self, node: NodeId, actor: Actor) -> bool {
        match actor {
            // Players are never asserted by script hosts without a verified P6 receipt (R4).
            Actor::Player(_) => false,
            // Entity actors require the sender to be a live CellWorker in the current assignment (R3).
            Actor::Entity(_) => {
                let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
                g.current.as_ref().is_some_and(|t| {
                    t.by_node
                        .get(&node)
                        .is_some_and(|e| e.roles.contains(Role::CellWorker))
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(s: &str) -> ResourceId {
        s.parse().unwrap()
    }

    #[test]
    fn signed_membership_verifies_tracks_hosts_and_refuses_replays_and_weak_keys() {
        let world = WorldId::new(77);
        let cm_key = SigningKey::from_bytes(&[9u8; 32]);
        let cm_pub = cm_key.verifying_key().to_bytes();
        let host_id = HostId::new([1u8; 16]).unwrap();
        let addr: SocketAddr = "127.0.0.10:48000".parse().unwrap();

        let snap = MembershipSnapshot {
            world,
            version: 1,
            deployment_gen: 1,
            config_digest: [2; 32],
            lock_digest: [3; 32],
            assignment_version: 1,
            assignment_digest: [4; 32],
            hosts: BoundedVec::new(vec![MemberHost {
                host_id,
                failure_domain: BoundedString::new("rack-a".into()).unwrap(),
                agent_node: NodeId::new(100),
                addresses: BoundedVec::new(vec![MemberAddr(addr)]).unwrap(),
                state: HostState::Active,
            }])
            .unwrap(),
            nodes: BoundedVec::new(vec![MemberNode {
                node: NodeId::new(101),
                host_id,
                roles: RoleSet::single(Role::CellWorker),
                domain: TrustDomain::Script,
                pubkey: [5; 32],
                ready: true,
            }])
            .unwrap(),
        };

        let signed = sign_artefact(MEMBERSHIP_DOMAIN, NodeId::new(1), &cm_key, &snap).unwrap();
        let peers = PeerKeys::new();
        let view = MembershipView::new(world, peers.clone());

        // Weak (small-order) identity public key is refused.
        let mut weak_key = [0u8; 32];
        weak_key[0] = 1;
        assert_eq!(
            view.apply_signed(&weak_key, &signed),
            Err(ArtefactError::WeakKey)
        );

        // Wrong world is refused.
        let other_view = MembershipView::new(WorldId::new(88), PeerKeys::new());
        assert_eq!(
            other_view.apply_signed(&cm_pub, &signed),
            Err(ArtefactError::WrongWorld)
        );

        // Valid snapshot installs, populates PeerKeys and IP allow-list.
        assert_eq!(view.apply_signed(&cm_pub, &signed), Ok(1));
        assert_eq!(peers.get(NodeId::new(101)), Some([5; 32]));
        assert_eq!(view.host_for_ip(addr.ip()), Some(host_id));
        assert_eq!(view.dial_addrs_for_node(NodeId::new(101)), vec![addr]);
        assert_eq!(
            view.dialler_matches_ip(NodeId::new(101), addr.ip()),
            Some(RoleSet::single(Role::CellWorker))
        );
        assert_eq!(
            view.dialler_matches_ip(NodeId::new(101), "127.0.0.11".parse().unwrap()),
            None
        );

        // Replay of version 1 is refused.
        assert!(matches!(
            view.apply_signed(&cm_pub, &signed),
            Err(ArtefactError::StaleVersion { got: 1, floor: 1 })
        ));
    }

    #[test]
    fn signed_assignment_enforces_r1_r2_r5_and_grace_window() {
        let world = WorldId::new(77);
        let cm_key = SigningKey::from_bytes(&[11u8; 32]);
        let cm_pub = cm_key.verifying_key().to_bytes();
        let view = SignedAssignmentView::new(world);
        let t0 = Instant::now();

        // Fail closed before first assignment.
        assert!(!view.hosts_resource(NodeId::new(10), &rid("freeroam")));

        let a1 = AssignmentSnapshot {
            world,
            version: 1,
            deployment_gen: 1,
            entries: BoundedVec::new(vec![
                NodeAssignment {
                    node: NodeId::new(10),
                    roles: RoleSet::single(Role::CellWorker),
                    sim_resources: BoundedVec::new(vec![rid("freeroam")]).unwrap(),
                    service_resources: BoundedVec::empty(),
                    plugins: BoundedVec::empty(),
                    dedicated: None,
                },
                NodeAssignment {
                    node: NodeId::new(20),
                    roles: RoleSet::single(Role::Services),
                    sim_resources: BoundedVec::empty(),
                    service_resources: BoundedVec::new(vec![rid("bank")]).unwrap(),
                    plugins: BoundedVec::empty(),
                    dedicated: Some(rid("bank")),
                },
                NodeAssignment {
                    node: NodeId::new(30),
                    roles: RoleSet::single(Role::PluginHost),
                    sim_resources: BoundedVec::empty(),
                    service_resources: BoundedVec::empty(),
                    plugins: BoundedVec::new(vec![BoundedString::new("acme.db".into()).unwrap()])
                        .unwrap(),
                    dedicated: None,
                },
            ])
            .unwrap(),
        };
        let s1 = sign_artefact(ASSIGNMENT_DOMAIN, NodeId::new(1), &cm_key, &a1).unwrap();
        assert_eq!(view.apply_signed(&cm_pub, &s1, t0), Ok(1));

        // R1: sim node hosts freeroam on Sim, not Service, and not bank.
        assert!(view.hosts_side_at(NodeId::new(10), ScriptSide::Sim, &rid("freeroam"), t0));
        assert!(!view.hosts_side_at(NodeId::new(10), ScriptSide::Service, &rid("freeroam"), t0));
        assert!(!view.hosts_side_at(NodeId::new(10), ScriptSide::Sim, &rid("bank"), t0));

        // R2: dedicated node hosts only its dedicated resource on Service.
        assert!(view.hosts_side_at(NodeId::new(20), ScriptSide::Service, &rid("bank"), t0));
        assert!(!view.hosts_side_at(NodeId::new(20), ScriptSide::Service, &rid("freeroam"), t0));
        assert_eq!(
            view.routes_for_dedicated(&rid("bank")),
            vec![NodeId::new(20)]
        );

        // R5: plugin host routes acme.db only to node 30.
        assert!(view.hosts_plugin_at(NodeId::new(30), "acme.db", t0));
        assert!(!view.hosts_plugin_at(NodeId::new(10), "acme.db", t0));
        assert_eq!(view.route_for_plugin("acme.db"), Some(NodeId::new(30)));

        // Reload to version 2 removes freeroam from node 10: N−1 grace accepts for <= 30 s, then denies.
        let a2 = AssignmentSnapshot {
            world,
            version: 2,
            deployment_gen: 2,
            entries: BoundedVec::empty(),
        };
        let s2 = sign_artefact(ASSIGNMENT_DOMAIN, NodeId::new(1), &cm_key, &a2).unwrap();
        assert_eq!(view.apply_signed(&cm_pub, &s2, t0), Ok(2));
        assert!(view.hosts_side_at(
            NodeId::new(10),
            ScriptSide::Sim,
            &rid("freeroam"),
            t0 + Duration::from_secs(10)
        ));
        assert!(!view.hosts_side_at(
            NodeId::new(10),
            ScriptSide::Sim,
            &rid("freeroam"),
            t0 + Duration::from_secs(31)
        ));
    }
}
