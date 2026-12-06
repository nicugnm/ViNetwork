// SPDX-License-Identifier: MIT OR Apache-2.0
//! What the management API reads and does, as a trait the integrator (`vn-server`) implements by asking the cell
//! manager, `auth` and the children over the bus (role crates cannot depend on each other, B2).
//!
//! View types carry pseudonymous ids only: no AccountIds, no IP addresses, no keys (contracts §5.8). Numbers are
//! integers (CPU in per-mille, times in ms/µs) so the JSON never carries non-finite floats.

use core::future::Future;
use core::pin::Pin;

use serde::{Deserialize, Serialize};
use vn_types::{CellId, SessionId};

/// A boxed, sendable future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A backend call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BackendError {
    /// The target does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// The backing role is unavailable (restarting child, cell manager election).
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// Not implemented by this backend yet.
    #[error("unsupported")]
    Unsupported,
    /// The request is refused as asked (e.g. an unencrypted backup without `plaintext`).
    #[error("refused: {0}")]
    Refused(String),
}

/// One child process (ADR-0001 rev 4 §4 I5 process tree).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildStatus {
    /// Child name (`cm`, `ca`, `auth`, `store`, `mgmt`, `edge`, `sim-0`, ...).
    pub name: String,
    /// Roles (contract spellings).
    pub roles: Vec<String>,
    /// Trust domain.
    pub domain: String,
    /// OS process id, if running.
    pub pid: Option<u32>,
    /// `starting`, `ready`, `restarting`, `failed`.
    pub state: String,
    /// Restarts since the world started.
    pub restarts: u32,
}

/// `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    /// World id (16 hex digits).
    pub world: String,
    /// `dev` or `production`.
    pub profile: String,
    /// `vn-server` version.
    pub version: String,
    /// `cluster-of-one` or `distributed`.
    pub mode: String,
    /// True if the world is public (TD4).
    pub public: bool,
    /// Seconds since start.
    pub uptime_s: u64,
    /// Current world tick.
    pub tick: u64,
    /// Live sessions.
    pub sessions: u32,
    /// Player cap.
    pub capacity: u32,
    /// Login reservations held (J4).
    pub reservations: u32,
    /// Login wait-list length (J4).
    pub waitlist: u32,
    /// Children.
    pub children: Vec<ChildStatus>,
}

/// One `top` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopRow {
    /// `child`, `cell` or `resource`.
    pub kind: String,
    /// Name (child name, `cell:<id>`, `name@version`).
    pub name: String,
    /// CPU in per-mille of one core over the sampling window.
    pub cpu_permille: u32,
    /// Resident or heap bytes.
    pub mem_bytes: u64,
    /// Tick time p99 in µs, where applicable.
    pub tick_p99_us: Option<u32>,
    /// Entities, where applicable.
    pub entities: Option<u32>,
    /// Sessions, where applicable.
    pub sessions: Option<u32>,
}

/// `top` (resource monitor, contracts §0 "`vn admin top`").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopReport {
    /// Sample time (UTC ms).
    pub at_ms: u64,
    /// Sampling window in ms.
    pub window_ms: u32,
    /// World tick p50 in µs.
    pub tick_p50_us: u32,
    /// World tick p99 in µs.
    pub tick_p99_us: u32,
    /// Rows, heaviest first.
    pub rows: Vec<TopRow>,
}

/// One session (no IP, no AccountId).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    /// SessionId.
    pub session: u64,
    /// PlayerId.
    pub player: u64,
    /// Bound gateway (T12).
    pub gateway: Option<u32>,
    /// Client build.
    pub build: String,
    /// Session start (UTC ms).
    pub since_ms: u64,
}

/// Result of `reload` (contracts §5.6 hot reload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadOutcome {
    /// The resources generation now running.
    pub generation: u64,
    /// Resources whose bundle changed (reloaded), started or stopped.
    pub reloaded: Vec<String>,
    /// Started (new on disk).
    pub started: Vec<String>,
    /// Stopped (gone from disk).
    pub stopped: Vec<String>,
    /// Executors that applied the new generation within the wait.
    pub applied: u32,
    /// Executors expected to apply it.
    pub executors: u32,
    /// Milliseconds from the request to the last executor applying it (`None` if one did not within the wait).
    pub took_ms: Option<u64>,
    /// Per-resource refusals (a failed compile keeps the running version).
    pub errors: Vec<String>,
}

/// Result of `kick`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KickOutcome {
    /// The session.
    pub session: u64,
    /// True if a live session was kicked.
    pub kicked: bool,
}

/// One cell lease (contracts §5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellLeaseInfo {
    /// Cell.
    pub cell: u32,
    /// Authority space.
    pub auth_space: u64,
    /// Holder node.
    pub holder_node: u32,
    /// `lease_epoch`.
    pub lease_epoch: u32,
    /// Remaining TTL in ms.
    pub expires_in_ms: u64,
    /// Leased 2D bounds in whole metres `[min_x, min_y, max_x, max_y]`, if known (M4 live map).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds_m: Option<[i32; 4]>,
    /// Layer index (`0` = base; `> 0` = dynamically opened layer copy; M4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer: Option<u8>,
}

/// One fenced lease (P4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FencedLeaseInfo {
    /// Owning resource.
    pub resource: String,
    /// Lease key.
    pub key: String,
    /// Fencing epoch.
    pub epoch: u64,
    /// Holder (entity or scene), rendered.
    pub holder: String,
    /// Active SpaceId.
    pub active_space: u64,
    /// Remaining TTL in ms.
    pub expires_in_ms: u64,
}

/// `leases`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseReport {
    /// Cell leases.
    pub cells: Vec<CellLeaseInfo>,
    /// Fenced leases (M2 primitives; empty in M1).
    pub fenced: Vec<FencedLeaseInfo>,
}

/// One partition assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionAssignment {
    /// Partition index.
    pub partition: u32,
    /// Holder node.
    pub holder_node: u32,
    /// `lease_epoch`.
    pub lease_epoch: u32,
}

/// One keyed service's partition map (§5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicePartitions {
    /// Service name.
    pub service: String,
    /// P.
    pub partitions: u32,
    /// Assigned partitions.
    pub assignments: Vec<PartitionAssignment>,
}

/// `partitions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionReport {
    /// Services.
    pub services: Vec<ServicePartitions>,
}

/// `backup` arguments (`vn backup`; the shape `tools/vn-cli` sends, `[INVENTED]`). Unknown fields are refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BackupRequest {
    /// Include the secrets directory (refused until archives are encrypted).
    pub secrets: bool,
    /// Include plugin snapshots.
    pub plugin_data: bool,
    /// Write without encryption (required until age encryption exists: backups hold personal data).
    pub plaintext: bool,
}

/// Result of `backup`: the archive written under `<world>/data/backups/` (`vn backup`'s shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupOutcome {
    /// File name inside `data/backups/` (a bare name).
    pub file: String,
    /// Size in bytes.
    pub bytes: u64,
    /// `sha256:<hex>` of the archive.
    pub sha256: String,
    /// Wall time of the consistent cut (UTC ms).
    pub snapshot_unix_ms: u64,
}

/// Request arguments for `cluster.enroll` (`vn cluster enroll`; ADR-0014 §D3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterEnrollRequest {
    /// Granted roles (`R_h`, contract spellings).
    pub roles: Vec<String>,
    /// Optional hex SHA-256 of the joining host's public key (`--host-key`; mandatory for core grants).
    #[serde(default)]
    pub host_key: Option<String>,
    /// Token TTL in seconds (default 600, max 900).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Result of `cluster.enroll` (the join bundle is printed once to the operator; never logged).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterEnrollOutcome {
    /// Out-of-band join bundle string (`vnjoin1_...`).
    pub join_bundle: String,
    /// Loggable token id (first 8 bytes hex).
    pub token_id: String,
    /// Allocated host agent NodeId.
    pub agent_node: u32,
    /// Token expiry (UTC ms).
    pub expires_ms: u64,
    /// Granted roles.
    pub roles: Vec<String>,
}

/// One host row in `cluster.nodes.list` (`vn cluster nodes list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterHostInfo {
    /// Hex HostId (32 hex chars).
    pub host_id: String,
    /// Failure-domain label.
    pub failure_domain: String,
    /// Agent NodeId.
    pub agent_node: u32,
    /// Lifecycle state (`active`, `draining`, `revoked`, `decommissioned`).
    pub state: String,
    /// Granted role names.
    pub roles: Vec<String>,
    /// Count of live child nodes on this host.
    pub live_children: u32,
}

/// Result of `cluster.nodes.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterNodesReport {
    /// World id (16 hex digits).
    pub world: String,
    /// Current deployment generation.
    pub deployment_gen: u64,
    /// Current membership snapshot version.
    pub membership_version: u64,
    /// Registered hosts.
    pub hosts: Vec<ClusterHostInfo>,
}

/// Result of `cluster.nodes.drain` or `cluster.nodes.revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterHostOpOutcome {
    /// Affected HostId (32 hex chars).
    pub host_id: String,
    /// New host state.
    pub state: String,
    /// NodeIds placed on the deny list by this operation.
    pub denied_nodes: Vec<u32>,
}

/// Arguments for `cluster.relays.add` (`vn cluster relays add`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterRelayAddRequest {
    /// Relay UDP/TCP endpoint (`host:port`).
    pub endpoint: String,
    /// Relay bootstrap TLS fingerprint (`sha256` hex).
    pub fingerprint_sha256: String,
    /// Optional region tag (e.g. `eu-west`).
    #[serde(default)]
    pub region: Option<String>,
}

/// Result of `cluster.relays.add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterRelayOutcome {
    /// Assigned relay identifier.
    pub relay_id: u32,
    /// Configured endpoint.
    pub endpoint: String,
    /// True if newly added.
    pub added: bool,
}

/// Arguments for `cluster.voters.add` / `cluster.voters.remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterVoterRequest {
    /// Target Raft group (`cm` or `store:<partition>`).
    pub group: String,
    /// Target voter NodeId.
    pub node: u32,
}

/// Result of `cluster.voters.add` / `cluster.voters.remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterVoterOutcome {
    /// Target Raft group.
    pub group: String,
    /// Affected NodeId.
    pub node: u32,
    /// Current voter NodeIds of the group.
    pub voters: Vec<u32>,
}

/// The integrator's view of the world.
pub trait MgmtBackend: Send + Sync {
    /// `status`.
    fn status(&self) -> BoxFuture<'_, Result<StatusReport, BackendError>>;
    /// `top`.
    fn top(&self, limit: u32) -> BoxFuture<'_, Result<TopReport, BackendError>>;
    /// `sessions`.
    fn sessions(&self, limit: u32) -> BoxFuture<'_, Result<Vec<SessionInfo>, BackendError>>;
    /// `kick` (the caller audits it).
    fn kick(
        &self,
        session: SessionId,
        reason: Option<String>,
    ) -> BoxFuture<'_, Result<KickOutcome, BackendError>>;
    /// `leases`.
    fn leases(&self, cell: Option<CellId>) -> BoxFuture<'_, Result<LeaseReport, BackendError>>;
    /// `partitions`.
    fn partitions(&self) -> BoxFuture<'_, Result<PartitionReport, BackendError>>;
    /// `reload` (the caller audits it). Backends without resources answer `Unsupported`.
    fn reload(
        &self,
        _resource: Option<vn_types::ResourceId>,
    ) -> BoxFuture<'_, Result<ReloadOutcome, BackendError>> {
        Box::pin(async { Err(BackendError::Unsupported) })
    }
    /// `backup` (the caller audits it): a signed `vnbak/1` archive of the running world under
    /// `<world>/data/backups/`. Backends without a store answer `Unsupported`.
    fn backup(&self, _req: BackupRequest) -> BoxFuture<'_, Result<BackupOutcome, BackendError>> {
        Box::pin(async { Err(BackendError::Unsupported) })
    }
    /// `cluster.enroll` (audited): mint a single-use MAC-bound host join bundle.
    fn cluster_enroll(
        &self,
        _req: ClusterEnrollRequest,
    ) -> BoxFuture<'_, Result<ClusterEnrollOutcome, BackendError>> {
        Box::pin(async { Err(BackendError::Unsupported) })
    }
    /// `cluster.nodes.list`: list registered hosts and their live child counts.
    fn cluster_nodes_list(&self) -> BoxFuture<'_, Result<ClusterNodesReport, BackendError>> {
        Box::pin(async { Err(BackendError::Unsupported) })
    }
    /// `cluster.nodes.drain` (audited): begin draining a host.
    fn cluster_nodes_drain(
        &self,
        _host_id: vn_types::HostId,
    ) -> BoxFuture<'_, Result<ClusterHostOpOutcome, BackendError>> {
        Box::pin(async { Err(BackendError::Unsupported) })
    }
    /// `cluster.nodes.revoke` (audited): permanently revoke a host and deny-list all its NodeIds.
    fn cluster_nodes_revoke(
        &self,
        _host_id: vn_types::HostId,
    ) -> BoxFuture<'_, Result<ClusterHostOpOutcome, BackendError>> {
        Box::pin(async { Err(BackendError::Unsupported) })
    }
    /// `cluster.relays.add` (audited): register an off-site relay fingerprint and endpoint.
    fn cluster_relays_add(
        &self,
        _req: ClusterRelayAddRequest,
    ) -> BoxFuture<'_, Result<ClusterRelayOutcome, BackendError>> {
        Box::pin(async { Err(BackendError::Unsupported) })
    }
    /// `cluster.voters.add` (audited): add a Raft voter to a store partition or cell-manager group.
    fn cluster_voters_add(
        &self,
        _req: ClusterVoterRequest,
    ) -> BoxFuture<'_, Result<ClusterVoterOutcome, BackendError>> {
        Box::pin(async { Err(BackendError::Unsupported) })
    }
    /// `cluster.voters.remove` (audited): remove a Raft voter from a store partition or cell-manager group.
    fn cluster_voters_remove(
        &self,
        _req: ClusterVoterRequest,
    ) -> BoxFuture<'_, Result<ClusterVoterOutcome, BackendError>> {
        Box::pin(async { Err(BackendError::Unsupported) })
    }
}
