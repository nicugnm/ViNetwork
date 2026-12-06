// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `mgmt` role: the management API on the local socket (`run/mgmt/mgmt.sock`, 0600, peer-credential checked
//! by `vn-mgmt` before any byte is read; contracts §5.18).
//!
//! [`LocalBackend`] answers from the state of the roles this process can see. In the dev profile that is every
//! role. A production `mgmt` child sees none of them: the management queries need bus messages that are not in the
//! catalogue yet (NEEDS), so it answers `status` with what it knows and `Unavailable` otherwise.
//!
//! In the child layout the supervisor pushes its child table (name, state, pid, restarts) over the control channel
//! ([`ChildTable`]): `vn admin status` lists the children, and the pids in it are refused as management peers
//! (contracts §5.18 "no child identity may manage the world"; T4code-19, T4secu-10).

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Instant;

use vn_bus::MapMirror;
use vn_cell_worker::driver::TickClock;
use vn_mgmt::MgmtBackend;
use vn_mgmt::backend::{
    BackendError, BoxFuture, CellLeaseInfo, ChildStatus, ClusterEnrollOutcome,
    ClusterEnrollRequest, ClusterHostOpOutcome, ClusterNodesReport, ClusterRelayAddRequest,
    ClusterRelayOutcome, ClusterVoterOutcome, ClusterVoterRequest, KickOutcome, LeaseReport,
    PartitionReport, SessionInfo, StatusReport, TopReport, TopRow,
};
use vn_types::{CellId, HostId, SessionId, WorldId};

use crate::config::Profile;
use crate::edge::EdgeCounters;
use crate::roles::auth::AuthState;
use crate::roles::cluster_mgmt::ClusterAdminState;
use crate::roles::worker::WorkerStats;
use crate::stats::Snapshot;

/// Children as the supervisor (or the dev process) reports them.
pub type ChildrenFn = Arc<dyn Fn() -> Vec<ChildStatus> + Send + Sync>;

#[derive(Debug, Default)]
struct TableInner {
    rows: Vec<ChildStatus>,
    pids: HashSet<i32>,
}

/// The supervisor's child table as the `mgmt` child last received it: the `status` children and the pid set
/// refused as management peers.
#[derive(Debug, Clone, Default)]
pub struct ChildTable(Arc<RwLock<TableInner>>);

impl ChildTable {
    /// Replaces the table with the supervisor's rows (names are truncated and stripped of control characters).
    #[cfg(unix)]
    pub fn replace(&self, rows: &[crate::control::ChildRow]) {
        let mut statuses = Vec::with_capacity(rows.len());
        let mut pids = HashSet::with_capacity(rows.len());
        for r in rows {
            let name: String = String::from_utf8_lossy(&r.name)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            let kind = crate::plan::ChildKind::from_code(r.kind);
            let state = crate::control::ChildState::from_code(r.state)
                .map_or("unknown", crate::control::ChildState::as_str);
            if r.pid != 0 {
                pids.insert(i32::try_from(r.pid).unwrap_or(-1));
            }
            statuses.push(ChildStatus {
                name,
                roles: kind
                    .map(|k| {
                        k.roles()
                            .iter()
                            .map(|role| role.as_str().to_owned())
                            .collect()
                    })
                    .unwrap_or_default(),
                domain: kind.map_or("unknown", |k| k.domain().as_str()).to_owned(),
                pid: (r.pid != 0).then_some(r.pid),
                state: state.to_owned(),
                restarts: r.restarts,
            });
        }
        let mut t = self.0.write().unwrap_or_else(PoisonError::into_inner);
        t.rows = statuses;
        t.pids = pids;
    }
    /// The rows for `status`.
    pub fn statuses(&self) -> Vec<ChildStatus> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .rows
            .clone()
    }
}

impl vn_mgmt::ChildPids for ChildTable {
    fn is_child(&self, pid: i32) -> bool {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .pids
            .contains(&pid)
    }
}

/// What the backend can see.
pub struct LocalView {
    /// World.
    pub world: WorldId,
    /// Profile.
    pub profile: Profile,
    /// Public (TD4).
    pub public: bool,
    /// Start.
    pub started: Instant,
    /// World tick clock.
    pub clock: Option<TickClock>,
    /// `auth`'s sessions.
    pub auth: Option<Arc<AuthState>>,
    /// Workers by name.
    pub workers: Vec<(String, Arc<WorkerStats>)>,
    /// The edge.
    pub edge: Option<Arc<EdgeCounters>>,
    /// A partition-map mirror.
    pub map: Option<Arc<MapMirror>>,
    /// Children.
    pub children: ChildrenFn,
    /// Session capacity.
    pub capacity: u32,
    /// `reload`: whatever runs the world's resources (the dev profile's hub, [`hub_reloader`]; the supervisor in
    /// the child layout). `None`: `reload` is unsupported.
    pub reload: Option<Reloader>,
    /// Bound sessions as the gateway reports them, where `auth`'s table is in another process (the child layout's
    /// `mgmt`, W3code-10); `None`: count `auth`'s table.
    pub load: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// `backup`: whatever can cut the store (the dev profile's store handle; the supervisor in the child layout).
    /// `None`: `backup` is unsupported.
    pub backup: Option<Backuper>,
    /// `kick` (J5, W6code-24): whatever reaches `auth` (the dev profile's `auth` state and bus; the supervisor in the
    /// child layout). `None`: `kick` is unsupported.
    pub kick: Option<Kicker>,
    /// Multi-host cluster administration (`cluster.*` ops; ADR-0014). `None`: `cluster.*` ops return `Unsupported`.
    pub cluster: Option<Arc<ClusterAdminState>>,
}

/// Runs `vn admin kick` for a session: `Ok(true)` kicked, `Ok(false)` no such live session.
pub type Kicker =
    Arc<dyn Fn(SessionId) -> BoxFuture<'static, Result<bool, BackendError>> + Send + Sync>;

/// The [`Kicker`] of a process that runs `auth` itself (dev profile).
pub fn auth_kicker(bus: vn_bus::Bus, auth: Arc<AuthState>) -> Kicker {
    Arc::new(move |session| {
        let kicked = crate::roles::auth::kick(&bus, &auth, session);
        Box::pin(async move { Ok(kicked) })
    })
}

/// Runs `vn admin backup` (the request already passed [`crate::backup::check`]).
pub type Backuper = Arc<
    dyn Fn(
            vn_mgmt::backend::BackupRequest,
        ) -> BoxFuture<'static, Result<vn_mgmt::backend::BackupOutcome, BackendError>>
        + Send
        + Sync,
>;

/// Runs `vn admin reload [resource]` and answers when every executor applied it (or the wait ended).
pub type Reloader = Arc<
    dyn Fn(
            Option<vn_types::ResourceId>,
        ) -> BoxFuture<'static, Result<vn_mgmt::backend::ReloadOutcome, String>>
        + Send
        + Sync,
>;

/// The [`Reloader`] of a process that holds the world's [`crate::scripts::ResourceHub`] itself (dev profile).
pub fn hub_reloader(hub: Arc<crate::scripts::ResourceHub>) -> Reloader {
    Arc::new(move |only| {
        let hub = hub.clone();
        Box::pin(async move { hub.reload_and_wait(only.as_ref()).await.map_err(|e| e.0) })
    })
}

/// [`hub_reloader`] that logs `auth.hook_unconfigured` at every reload of a world without a connection hook (R0-5;
/// the reload itself applies `[connection]`'s rules, `crate::hooks::apply_connection`).
pub fn hub_reloader_logged(
    hub: Arc<crate::scripts::ResourceHub>,
    connection: crate::hooks::ConnectionSection,
) -> Reloader {
    let inner = hub_reloader(hub);
    Arc::new(move |only| {
        crate::hooks::log_unconfigured(&connection, "reload");
        inner(only)
    })
}

/// The backend.
pub struct LocalBackend {
    view: LocalView,
    last: Mutex<Option<(Instant, Snapshot)>>,
}

impl LocalBackend {
    /// A backend over `view`.
    pub fn new(view: LocalView) -> Self {
        Self {
            view,
            last: Mutex::new(None),
        }
    }

    fn merged(&self) -> Option<Snapshot> {
        let mut it = self.view.workers.iter();
        let (_, first) = it.next()?;
        let mut s = first.ticks.snapshot();
        for (_, w) in it {
            s.merge(&w.ticks.snapshot());
        }
        Some(s)
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn clamp_u32(v: u64) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

impl MgmtBackend for LocalBackend {
    fn status(&self) -> BoxFuture<'_, Result<StatusReport, BackendError>> {
        Box::pin(async move {
            let v = &self.view;
            Ok(StatusReport {
                world: format!("{:016x}", v.world.get()),
                profile: v.profile.as_str().to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                mode: "cluster-of-one".to_owned(),
                public: v.public,
                uptime_s: v.started.elapsed().as_secs(),
                tick: v.clock.map_or(0, |c| c.now().get()),
                sessions: match (&v.auth, &v.load) {
                    (Some(a), _) => u32::try_from(a.len()).unwrap_or(u32::MAX),
                    (None, Some(l)) => u32::try_from(l.load(std::sync::atomic::Ordering::Relaxed))
                        .unwrap_or(u32::MAX),
                    (None, None) => 0,
                },
                capacity: v.capacity,
                reservations: 0,
                waitlist: 0,
                children: (v.children)(),
            })
        })
    }

    fn top(&self, limit: u32) -> BoxFuture<'_, Result<TopReport, BackendError>> {
        Box::pin(async move {
            let Some(all) = self.merged() else {
                return Err(BackendError::Unavailable(
                    "no cell worker in this process".to_owned(),
                ));
            };
            let now = Instant::now();
            let (window, win_ms) = {
                let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
                let w = match last.as_ref() {
                    Some((t, s)) => (all.since(s), now.saturating_duration_since(*t)),
                    None => (
                        all.clone(),
                        now.saturating_duration_since(self.view.started),
                    ),
                };
                *last = Some((now, all));
                w
            };
            let mut rows = Vec::new();
            for (name, w) in &self.view.workers {
                if rows.len() >= usize::try_from(limit).unwrap_or(usize::MAX) {
                    break;
                }
                let s = w.ticks.snapshot();
                rows.push(TopRow {
                    kind: "sim".to_owned(),
                    name: name.clone(),
                    cpu_permille: 0,
                    mem_bytes: 0,
                    tick_p99_us: Some(clamp_u32(s.quantile_us(0.99))),
                    entities: Some(clamp_u32(w.entities.load(Ordering::Relaxed))),
                    sessions: None,
                });
            }
            if let Some(e) = &self.view.edge {
                rows.push(TopRow {
                    kind: "edge".to_owned(),
                    name: "edge".to_owned(),
                    cpu_permille: 0,
                    mem_bytes: 0,
                    tick_p99_us: None,
                    entities: None,
                    sessions: Some(clamp_u32(e.sessions.load(Ordering::Relaxed))),
                });
            }
            Ok(TopReport {
                at_ms: now_ms(),
                window_ms: u32::try_from(win_ms.as_millis()).unwrap_or(u32::MAX),
                tick_p50_us: clamp_u32(window.quantile_us(0.5)),
                tick_p99_us: clamp_u32(window.quantile_us(0.99)),
                rows,
            })
        })
    }

    fn sessions(&self, limit: u32) -> BoxFuture<'_, Result<Vec<SessionInfo>, BackendError>> {
        Box::pin(async move {
            let Some(a) = &self.view.auth else {
                return Err(BackendError::Unavailable("auth".to_owned()));
            };
            let now = Instant::now();
            let wall = now_ms();
            Ok(a.sessions(usize::try_from(limit).unwrap_or(usize::MAX))
                .into_iter()
                .map(|(s, b)| SessionInfo {
                    session: s.get(),
                    player: b.player.get(),
                    gateway: Some(b.gateway.get()),
                    build: String::new(),
                    since_ms: wall.saturating_sub(
                        u64::try_from(now.saturating_duration_since(b.since).as_millis())
                            .unwrap_or(0),
                    ),
                })
                .collect())
        })
    }

    fn kick(
        &self,
        session: SessionId,
        _reason: Option<String>,
    ) -> BoxFuture<'_, Result<KickOutcome, BackendError>> {
        // W6code-24: `auth` closes the session (receivers despawn its avatar) and evicts it at its gateway; the
        // management server audits the call (`mgmt.kick`).
        Box::pin(async move {
            let Some(k) = &self.view.kick else {
                return Err(BackendError::Unsupported);
            };
            if k(session).await? {
                Ok(KickOutcome {
                    session: session.get(),
                    kicked: true,
                })
            } else {
                Err(BackendError::NotFound(format!(
                    "no live session {}",
                    session.get()
                )))
            }
        })
    }

    fn leases(&self, cell: Option<CellId>) -> BoxFuture<'_, Result<LeaseReport, BackendError>> {
        Box::pin(async move {
            let Some(m) = &self.view.map else {
                return Err(BackendError::Unavailable("partition map".to_owned()));
            };
            let mut cells: Vec<CellLeaseInfo> = m
                .cells()
                .into_iter()
                .filter(|(c, _)| cell.is_none_or(|x| x == *c))
                .map(|(c, mc)| {
                    #[allow(clippy::cast_possible_truncation)]
                    let bounds_m = Some([
                        mc.bounds.min().x.round() as i32,
                        mc.bounds.min().y.round() as i32,
                        mc.bounds.max().x.round() as i32,
                        mc.bounds.max().y.round() as i32,
                    ]);
                    let layer = u8::try_from(mc.auth_space.get() >> 32).ok();
                    CellLeaseInfo {
                        cell: c.get(),
                        auth_space: mc.auth_space.get(),
                        holder_node: mc.holder.get(),
                        lease_epoch: mc.lease_epoch.get(),
                        expires_in_ms: 0,
                        bounds_m,
                        layer,
                    }
                })
                .collect();
            cells.sort_by_key(|c| c.cell);
            Ok(LeaseReport {
                cells,
                fenced: Vec::new(),
            })
        })
    }

    fn partitions(&self) -> BoxFuture<'_, Result<PartitionReport, BackendError>> {
        Box::pin(async {
            Ok(PartitionReport {
                services: Vec::new(),
            })
        })
    }

    fn reload(
        &self,
        resource: Option<vn_types::ResourceId>,
    ) -> BoxFuture<'_, Result<vn_mgmt::backend::ReloadOutcome, BackendError>> {
        Box::pin(async move {
            let Some(reload) = self.view.reload.clone() else {
                return Err(BackendError::Unsupported);
            };
            reload(resource).await.map_err(BackendError::Unavailable)
        })
    }

    fn backup(
        &self,
        req: vn_mgmt::backend::BackupRequest,
    ) -> BoxFuture<'_, Result<vn_mgmt::backend::BackupOutcome, BackendError>> {
        Box::pin(async move {
            crate::backup::check(&req)?;
            let Some(backup) = self.view.backup.clone() else {
                return Err(BackendError::Unsupported);
            };
            backup(req).await
        })
    }

    fn cluster_enroll(
        &self,
        req: ClusterEnrollRequest,
    ) -> BoxFuture<'_, Result<ClusterEnrollOutcome, BackendError>> {
        Box::pin(async move {
            let Some(c) = &self.view.cluster else {
                return Err(BackendError::Unsupported);
            };
            c.enroll(req)
        })
    }

    fn cluster_nodes_list(&self) -> BoxFuture<'_, Result<ClusterNodesReport, BackendError>> {
        Box::pin(async move {
            let Some(c) = &self.view.cluster else {
                return Err(BackendError::Unsupported);
            };
            Ok(c.nodes_list())
        })
    }

    fn cluster_nodes_drain(
        &self,
        host_id: HostId,
    ) -> BoxFuture<'_, Result<ClusterHostOpOutcome, BackendError>> {
        Box::pin(async move {
            let Some(c) = &self.view.cluster else {
                return Err(BackendError::Unsupported);
            };
            c.nodes_drain(host_id)
        })
    }

    fn cluster_nodes_revoke(
        &self,
        host_id: HostId,
    ) -> BoxFuture<'_, Result<ClusterHostOpOutcome, BackendError>> {
        Box::pin(async move {
            let Some(c) = &self.view.cluster else {
                return Err(BackendError::Unsupported);
            };
            c.nodes_revoke(host_id)
        })
    }

    fn cluster_relays_add(
        &self,
        req: ClusterRelayAddRequest,
    ) -> BoxFuture<'_, Result<ClusterRelayOutcome, BackendError>> {
        Box::pin(async move {
            let Some(c) = &self.view.cluster else {
                return Err(BackendError::Unsupported);
            };
            c.relays_add(req)
        })
    }

    fn cluster_voters_add(
        &self,
        req: ClusterVoterRequest,
    ) -> BoxFuture<'_, Result<ClusterVoterOutcome, BackendError>> {
        Box::pin(async move {
            let Some(c) = &self.view.cluster else {
                return Err(BackendError::Unsupported);
            };
            c.voters_add(req)
        })
    }

    fn cluster_voters_remove(
        &self,
        req: ClusterVoterRequest,
    ) -> BoxFuture<'_, Result<ClusterVoterOutcome, BackendError>> {
        Box::pin(async move {
            let Some(c) = &self.view.cluster else {
                return Err(BackendError::Unsupported);
            };
            c.voters_remove(req)
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use vn_mgmt::ChildPids;

    #[test]
    fn the_child_table_lists_children_and_refuses_their_pids_as_peers() {
        let t = ChildTable::default();
        assert!(!t.is_child(1234));
        t.replace(&[
            crate::control::ChildRow {
                name: b"sim-0\x1b[31m".to_vec(),
                kind: crate::plan::ChildKind::Sim.code(),
                pid: 1234,
                state: crate::control::ChildState::Ready as u8,
                restarts: 1,
            },
            crate::control::ChildRow {
                name: b"cm".to_vec(),
                kind: crate::plan::ChildKind::Cm.code(),
                pid: 0,
                state: crate::control::ChildState::Restarting as u8,
                restarts: 2,
            },
        ]);
        assert!(
            t.is_child(1234),
            "a child's pid is refused as a management peer"
        );
        assert!(!t.is_child(4321));
        let s = t.statuses();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].name, "sim-0[31m", "control characters stripped");
        assert_eq!(
            (s[0].state.as_str(), s[0].pid, s[0].restarts),
            ("ready", Some(1234), 1)
        );
        assert_eq!((s[1].state.as_str(), s[1].pid), ("restarting", None));
        assert_eq!(s[1].domain, "core");
        // A new table replaces the old pids.
        t.replace(&[]);
        assert!(!t.is_child(1234));
    }
}

/// Binds the management socket and serves it until `stop`, persisting an append-only fsync'd SHA-256
/// hash-chained JSONL audit log beside the socket (`run/mgmt/audit.jsonl`, verifiable via `vn admin verify-audit`).
pub fn spawn(
    socket: std::path::PathBuf,
    backend: Arc<dyn MgmtBackend>,
    children: Arc<dyn vn_mgmt::ChildPids>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let policy = vn_mgmt::PeerPolicy::for_world_user(children);
    let audit_path = socket
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("audit.jsonl");
    let audit = vn_mgmt::AuditLog::open_file(&audit_path).map_err(|e| {
        anyhow::anyhow!(
            "management audit log ({}) failed closed: {e}",
            audit_path.display()
        )
    })?;
    let server =
        vn_mgmt::MgmtServer::bind(vn_mgmt::ServerConfig::new(socket), policy, backend, audit)
            .map_err(|e| anyhow::anyhow!("management socket: {e}"))?;
    tokio::spawn(async move {
        let shutdown = async move {
            while !*stop.borrow() {
                if stop.changed().await.is_err() {
                    break;
                }
            }
        };
        if let Err(e) = server.serve(shutdown).await {
            tracing::error!(error = %e, "management server stopped");
        }
    });
    Ok(())
}

/// Binds the ADR-0007 HTTP/SSE + Prometheus `/mgmt/v1/metrics` server on `bind_addr` until `stop`.
pub async fn spawn_http<B: MgmtBackend + 'static>(
    world: WorldId,
    bind_addr: std::net::SocketAddr,
    backend: Arc<B>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<std::net::SocketAddr> {
    spawn_http_with_audit(world, bind_addr, None, backend, stop).await
}

/// Binds the ADR-0007 HTTP/SSE + Prometheus `/mgmt/v1/metrics` server with an optional persistent hash-chained
/// JSONL audit file (`audit_path`).
pub async fn spawn_http_with_audit<B: MgmtBackend + 'static>(
    world: WorldId,
    bind_addr: std::net::SocketAddr,
    audit_path: Option<&std::path::Path>,
    backend: Arc<B>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .map_err(|e| anyhow::anyhow!("management HTTP bind ({bind_addr}): {e}"))?;
    spawn_http_on_tokio_listener(world, listener, audit_path, backend, stop)
}

/// Serves the ADR-0007 HTTP/SSE + Prometheus `/mgmt/v1/metrics` server on a pre-bound `std::net::TcpListener`
/// (bound before Linux Landlock/seccomp inside `ChildKind::Mgmt` so seccomp stays `AF_UNIX`-only).
pub fn spawn_http_on_listener<B: MgmtBackend + 'static>(
    world: WorldId,
    listener: std::net::TcpListener,
    audit_path: Option<&std::path::Path>,
    backend: Arc<B>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<std::net::SocketAddr> {
    listener
        .set_nonblocking(true)
        .map_err(|e| anyhow::anyhow!("management HTTP listener set_nonblocking: {e}"))?;
    let listener = tokio::net::TcpListener::from_std(listener)
        .map_err(|e| anyhow::anyhow!("management HTTP listener adopt: {e}"))?;
    spawn_http_on_tokio_listener(world, listener, audit_path, backend, stop)
}

fn spawn_http_on_tokio_listener<B: MgmtBackend + 'static>(
    world: WorldId,
    listener: tokio::net::TcpListener,
    audit_path: Option<&std::path::Path>,
    backend: Arc<B>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<std::net::SocketAddr> {
    let audit = match audit_path {
        Some(p) => vn_mgmt::AuditLog::open_file(p).map_err(|e| {
            anyhow::anyhow!(
                "management HTTP audit log ({}) failed closed: {e}",
                p.display()
            )
        })?,
        None => vn_mgmt::AuditLog::new(Box::new(vn_mgmt::NullAuditSink)),
    };
    let state = Arc::new(vn_mgmt::MgmtHttpState::new(
        vn_mgmt::RbacStore::new(world),
        audit,
        backend,
    ));
    let server = vn_mgmt::MgmtHttpServer::from_listener(listener, state)
        .map_err(|e| anyhow::anyhow!("management HTTP serve: {e}"))?;
    let local = server.local_addr();
    tracing::info!(addr = %local, "mgmt: ADR-0007 HTTP/SSE + /mgmt/v1/metrics server listening");
    tokio::spawn(async move {
        while !*stop.borrow() {
            if stop.changed().await.is_err() {
                break;
            }
        }
        server.shutdown();
    });
    Ok(local)
}

/// Parses and binds `VN_MGMT_HTTP_BIND` if set (called before Linux sandbox application in `ChildKind::Mgmt`).
pub fn prebind_http_if_configured() -> Option<std::net::TcpListener> {
    let raw = std::env::var("VN_MGMT_HTTP_BIND").ok()?;
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    match raw.parse::<std::net::SocketAddr>() {
        Ok(addr) => match std::net::TcpListener::bind(addr) {
            Ok(l) => Some(l),
            Err(e) => {
                tracing::warn!(error = %e, %addr, "mgmt: optional HTTP/SSE pre-bind failed");
                None
            }
        },
        Err(e) => {
            tracing::warn!(value = raw, error = %e, "mgmt: invalid VN_MGMT_HTTP_BIND socket address");
            None
        }
    }
}

/// Starts the ADR-0007 HTTP/SSE server if `VN_MGMT_HTTP_BIND` is set in the environment (e.g. `127.0.0.1:9090`),
/// writing its tamper-evident audit chain to `audit_path`.
pub async fn spawn_http_if_configured<B: MgmtBackend + 'static>(
    world: WorldId,
    audit_path: &std::path::Path,
    backend: Arc<B>,
    stop: tokio::sync::watch::Receiver<bool>,
) {
    let Ok(raw) = std::env::var("VN_MGMT_HTTP_BIND") else {
        return;
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return;
    }
    match raw.parse::<std::net::SocketAddr>() {
        Ok(addr) => {
            if let Err(e) =
                spawn_http_with_audit(world, addr, Some(audit_path), backend, stop).await
            {
                tracing::warn!(error = %e, %addr, "mgmt: optional HTTP/SSE listener did not start");
            }
        }
        Err(e) => {
            tracing::warn!(value = raw, error = %e, "mgmt: invalid VN_MGMT_HTTP_BIND socket address");
        }
    }
}
