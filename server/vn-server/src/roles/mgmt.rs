// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `mgmt` role: the management API on the local socket (`run/mgmt/mgmt.sock`, 0600, peer-credential checked
//! by `vn-mgmt` before any byte is read; contracts §5.18).
//!
//! [`LocalBackend`] answers from the state of the roles this process can see. In the dev profile that is every
//! role. A production `mgmt` child sees none of them: the management queries need bus messages that are not in the
//! catalogue yet (NEEDS), so it answers `status` with what it knows and `Unavailable` otherwise.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use vn_bus::MapMirror;
use vn_cell_worker::driver::TickClock;
use vn_mgmt::MgmtBackend;
use vn_mgmt::backend::{
    BackendError, BoxFuture, CellLeaseInfo, ChildStatus, KickOutcome, LeaseReport, PartitionReport,
    SessionInfo, StatusReport, TopReport, TopRow,
};
use vn_types::{CellId, SessionId, WorldId};

use crate::config::Profile;
use crate::edge::EdgeCounters;
use crate::roles::auth::AuthState;
use crate::roles::worker::WorkerStats;
use crate::stats::Snapshot;

/// Children as the supervisor (or the dev process) reports them.
pub type ChildrenFn = Arc<dyn Fn() -> Vec<ChildStatus> + Send + Sync>;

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
                sessions: v
                    .auth
                    .as_ref()
                    .map_or(0, |a| u32::try_from(a.len()).unwrap_or(u32::MAX)),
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
        _session: SessionId,
        _reason: Option<String>,
    ) -> BoxFuture<'_, Result<KickOutcome, BackendError>> {
        // TODO(M1-edge): Evict to the gateway and the session end to auth (no catalogue path yet).
        Box::pin(async { Err(BackendError::Unsupported) })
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
                .map(|(c, mc)| CellLeaseInfo {
                    cell: c.get(),
                    auth_space: mc.auth_space.get(),
                    holder_node: mc.holder.get(),
                    lease_epoch: mc.lease_epoch.get(),
                    expires_in_ms: 0,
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
}

/// Binds the management socket and serves it until `stop`.
pub fn spawn(
    socket: std::path::PathBuf,
    backend: Arc<dyn MgmtBackend>,
    children: Arc<dyn vn_mgmt::ChildPids>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let policy = vn_mgmt::PeerPolicy::for_world_user(children);
    let audit = vn_mgmt::AuditLog::new(Box::new(vn_mgmt::NullAuditSink));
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
