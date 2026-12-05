// SPDX-License-Identifier: MIT OR Apache-2.0
//! The local-socket management server (contracts rev 3 §5.18 "Before ADR-0007: only `vn admin` over a local socket
//! (0600 Unix socket …), authorised by peer credentials; no network listener").
//!
//! - The socket is a Unix-domain socket (never TCP) at a path inside a 0700 directory owned by the world user; the
//!   socket file itself is chmod 0600 after bind. A stale socket from a crashed `mgmt` is replaced; a live one or a
//!   non-socket file at the path is refused.
//! - For every connection the peer credentials are checked **before a single byte is read** (FZ-26); a refused
//!   peer gets one `unauthorized` line and the connection closes, and the refusal is audited.
//! - Bounded per connection: one request in flight, lines ≤64 KiB, an idle timeout, a per-request backend timeout
//!   and a request rate; a global connection cap answers `busy`.
//!
//! TODO(M2): the Windows named pipe admitting the world account and Administrators and no child identity (§5.18).

use std::fs;
use std::future::Future;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;
use vn_types::UnixMillis;

use crate::audit::{AuditEntry, AuditLog};
use crate::backend::{BackendError, MgmtBackend};
use crate::peer::{PeerCredentials, PeerPolicy, Refusal};
use crate::proto::{Command, ErrorCode, MAX_REQUEST_LINE, Response, parse_request};

/// Security-event tracing target (threat model §9).
pub const SECURITY_TARGET: &str = "vn::security";

/// Server limits.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Socket path (e.g. `<world>/run/mgmt/mgmt.sock`; Unix paths are limited to ≈108 bytes).
    pub socket_path: PathBuf,
    /// Concurrent connections `[INVENTED]` 8.
    pub max_connections: usize,
    /// Idle timeout per connection `[INVENTED]` 300 s.
    pub idle_timeout: Duration,
    /// Backend timeout per request `[INVENTED]` 30 s.
    pub request_timeout: Duration,
    /// Requests per connection per minute `[INVENTED]` 600.
    pub requests_per_minute: u32,
}

impl ServerConfig {
    /// Defaults for `socket_path`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            max_connections: 8,
            idle_timeout: Duration::from_secs(300),
            request_timeout: Duration::from_secs(30),
            requests_per_minute: 600,
        }
    }
}

/// The conventional socket location inside a world directory `[INVENTED]`.
pub fn default_socket_path(world_dir: &Path) -> PathBuf {
    world_dir.join("run").join("mgmt").join("mgmt.sock")
}

/// Server errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ServerError {
    /// I/O.
    #[error("{path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Error.
        #[source]
        source: io::Error,
    },
    /// The socket directory or path is unsafe.
    #[error("{path}: insecure: {reason}")]
    Insecure {
        /// Path.
        path: PathBuf,
        /// Reason.
        reason: &'static str,
    },
    /// Another management server is listening on the path.
    #[error("{0}: a management server is already running")]
    AlreadyRunning(PathBuf),
    /// No Tokio runtime with I/O.
    #[error("the management server must run inside a Tokio runtime with I/O enabled")]
    NoRuntime,
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> ServerError + '_ {
    move |source| ServerError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn now_ms() -> u64 {
    UnixMillis::now().get()
}

struct Shared {
    cfg: ServerConfig,
    policy: PeerPolicy,
    backend: Arc<dyn MgmtBackend>,
    audit: Mutex<AuditLog>,
    conns: Arc<Semaphore>,
}

impl Shared {
    fn audit(&self, e: AuditEntry<'_>) -> io::Result<()> {
        self.audit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .append(e)
            .map(|_| ())
    }
}

/// A bound management server.
pub struct MgmtServer {
    listener: std::os::unix::net::UnixListener,
    shared: Arc<Shared>,
}

impl core::fmt::Debug for MgmtServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MgmtServer")
            .field("socket", &self.shared.cfg.socket_path)
            .field("policy", &self.shared.policy)
            .finish_non_exhaustive()
    }
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn ensure_socket_dir(dir: &Path) -> Result<(), ServerError> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(dir)
                .map_err(io_err(dir))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_err(dir))?;
        }
        Err(e) => return Err(io_err(dir)(e)),
        Ok(_) => {}
    }
    let m = fs::symlink_metadata(dir).map_err(io_err(dir))?;
    let reason = if !m.file_type().is_dir() {
        Some("socket directory is not a directory (or a symlink)")
    } else if m.uid() != euid() {
        Some("socket directory not owned by the world user")
    } else if m.mode() & 0o077 != 0 {
        Some("socket directory must be 0700")
    } else {
        None
    };
    match reason {
        Some(reason) => Err(ServerError::Insecure {
            path: dir.to_path_buf(),
            reason,
        }),
        None => Ok(()),
    }
}

fn clear_stale(path: &Path) -> Result<(), ServerError> {
    let m = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err(path)(e)),
        Ok(m) => m,
    };
    if !m.file_type().is_socket() || m.uid() != euid() {
        return Err(ServerError::Insecure {
            path: path.to_path_buf(),
            reason: "path exists and is not our socket",
        });
    }
    if std::os::unix::net::UnixStream::connect(path).is_ok() {
        return Err(ServerError::AlreadyRunning(path.to_path_buf()));
    }
    fs::remove_file(path).map_err(io_err(path))
}

impl MgmtServer {
    /// Binds the socket (0600 in a 0700 directory) without starting to serve.
    pub fn bind(
        cfg: ServerConfig,
        policy: PeerPolicy,
        backend: Arc<dyn MgmtBackend>,
        audit: AuditLog,
    ) -> Result<Self, ServerError> {
        let path = cfg.socket_path.clone();
        let dir = path.parent().ok_or(ServerError::Insecure {
            path: path.clone(),
            reason: "socket path has no parent directory",
        })?;
        ensure_socket_dir(dir)?;
        clear_stale(&path)?;
        let listener = std::os::unix::net::UnixListener::bind(&path).map_err(io_err(&path))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(io_err(&path))?;
        listener.set_nonblocking(true).map_err(io_err(&path))?;
        tracing::info!(socket = %path.display(), "management socket bound (local only, no network listener)");
        let conns = Arc::new(Semaphore::new(cfg.max_connections));
        Ok(Self {
            listener,
            shared: Arc::new(Shared {
                cfg,
                policy,
                backend,
                audit: Mutex::new(audit),
                conns,
            }),
        })
    }

    /// The socket path.
    pub fn socket_path(&self) -> &Path {
        &self.shared.cfg.socket_path
    }

    /// Serves until `shutdown` completes, then removes the socket file.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> Result<(), ServerError> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(ServerError::NoRuntime);
        }
        let path = self.shared.cfg.socket_path.clone();
        let listener = tokio::net::UnixListener::from_std(self.listener).map_err(io_err(&path))?;
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                r = listener.accept() => match r {
                    Ok((stream, _)) => {
                        let shared = self.shared.clone();
                        tokio::spawn(async move { handle_connection(shared, stream).await });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "management accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
            }
        }
        drop(listener);
        let _ = fs::remove_file(&path);
        Ok(())
    }
}

/// Result of reading one line of at most `max` bytes (newline excluded).
enum Line {
    Eof,
    Complete,
    TooLong,
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> io::Result<Line> {
    buf.clear();
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            return Ok(Line::Eof);
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let part = avail.get(..pos).unwrap_or(&[]);
            if buf.len().saturating_add(part.len()) > max {
                return Ok(Line::TooLong);
            }
            buf.extend_from_slice(part);
            r.consume(pos.saturating_add(1));
            return Ok(Line::Complete);
        }
        if buf.len().saturating_add(avail.len()) > max {
            return Ok(Line::TooLong);
        }
        let n = avail.len();
        buf.extend_from_slice(avail);
        r.consume(n);
    }
}

async fn write_line(stream: &mut (impl AsyncWriteExt + Unpin), resp: &Response) -> io::Result<()> {
    let mut line = resp.to_line();
    line.push('\n');
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await
}

fn credentials(stream: &UnixStream) -> Result<PeerCredentials, Refusal> {
    let c = stream.peer_cred().map_err(|_| Refusal::Unavailable)?;
    Ok(PeerCredentials {
        uid: c.uid(),
        gid: c.gid(),
        pid: c.pid(),
    })
}

async fn handle_connection(shared: Arc<Shared>, mut stream: UnixStream) {
    // 1. Peer credentials before any read (FZ-26).
    let peer = credentials(&stream).and_then(|p| shared.policy.authorize(&p).map(|()| p));
    let peer = match peer {
        Ok(p) => p,
        Err(refusal) => {
            let (uid, pid) = credentials(&stream)
                .map(|p| (p.uid, p.pid))
                .unwrap_or((u32::MAX, None));
            tracing::warn!(target: SECURITY_TARGET, r#type = "mgmt.login", action = "deny", uid, pid, reason = %refusal, "management connection refused");
            let detail = refusal.to_string();
            if let Err(e) = shared.audit(AuditEntry {
                at: now_ms(),
                r#type: "mgmt.login",
                action: "deny",
                uid,
                pid,
                detail: &detail,
            }) {
                tracing::error!(error = %e, "audit append failed");
            }
            let _ = write_line(
                &mut stream,
                &Response::err(0, ErrorCode::Unauthorized, "unauthorized"),
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
    };
    // 2. Connection cap.
    let Ok(_permit) = shared.conns.clone().try_acquire_owned() else {
        let _ = write_line(
            &mut stream,
            &Response::err(0, ErrorCode::Busy, "too many management connections"),
        )
        .await;
        let _ = stream.shutdown().await;
        return;
    };
    if let Err(e) = shared.audit(AuditEntry {
        at: now_ms(),
        r#type: "mgmt.login",
        action: "none",
        uid: peer.uid,
        pid: peer.pid,
        detail: "local socket",
    }) {
        tracing::error!(error = %e, "audit append failed; refusing the connection");
        let _ = write_line(
            &mut stream,
            &Response::err(0, ErrorCode::Internal, "audit unavailable"),
        )
        .await;
        return;
    }
    tracing::info!(target: SECURITY_TARGET, r#type = "mgmt.login", action = "none", uid = peer.uid, pid = peer.pid, "management connection");

    let (rd, mut wr) = stream.into_split();
    let mut rd = BufReader::new(rd);
    let mut buf = Vec::with_capacity(1024);
    let mut window_start = tokio::time::Instant::now();
    let mut in_window = 0u32;
    loop {
        let read = tokio::time::timeout(
            shared.cfg.idle_timeout,
            read_line_bounded(&mut rd, &mut buf, MAX_REQUEST_LINE),
        )
        .await;
        match read {
            Err(_) | Ok(Err(_)) | Ok(Ok(Line::Eof)) => break,
            Ok(Ok(Line::TooLong)) => {
                let _ = write_line(
                    &mut wr,
                    &Response::err(0, ErrorCode::BadRequest, "request line too long"),
                )
                .await;
                break;
            }
            Ok(Ok(Line::Complete)) => {}
        }
        // Rate limit (fixed one-minute window).
        if window_start.elapsed() >= Duration::from_secs(60) {
            window_start = tokio::time::Instant::now();
            in_window = 0;
        }
        in_window = in_window.saturating_add(1);
        if in_window > shared.cfg.requests_per_minute {
            if write_line(
                &mut wr,
                &Response::err(0, ErrorCode::Busy, "request rate exceeded"),
            )
            .await
            .is_err()
            {
                break;
            }
            continue;
        }
        let resp = match core::str::from_utf8(&buf) {
            Err(_) => Response::err(0, ErrorCode::BadRequest, "request is not UTF-8"),
            Ok(line) => match parse_request(line.trim_end_matches('\r')) {
                Err(e) => Response::err(e.id, e.code, e.message),
                Ok((id, cmd)) => dispatch(&shared, &peer, id, cmd).await,
            },
        };
        if write_line(&mut wr, &resp).await.is_err() {
            break;
        }
    }
}

fn to_value<T: Serialize>(id: u64, v: T) -> Response {
    match serde_json::to_value(v) {
        Ok(v) => Response::ok(id, v),
        Err(_) => Response::err(id, ErrorCode::Internal, "encode failed"),
    }
}

fn backend_err(id: u64, e: BackendError) -> Response {
    match e {
        BackendError::NotFound(m) => Response::err(id, ErrorCode::NotFound, m),
        BackendError::Unavailable(m) => Response::err(id, ErrorCode::Internal, m),
        BackendError::Unsupported => Response::err(id, ErrorCode::Unsupported, "not available yet"),
        BackendError::Refused(m) => Response::err(id, ErrorCode::BadArgs, m),
    }
}

async fn timed<T, F: Future<Output = Result<T, BackendError>>>(
    shared: &Shared,
    id: u64,
    f: F,
) -> Result<T, Response> {
    match tokio::time::timeout(shared.cfg.request_timeout, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(backend_err(id, e)),
        Err(_) => Err(Response::err(id, ErrorCode::Timeout, "backend timed out")),
    }
}

async fn dispatch(shared: &Shared, peer: &PeerCredentials, id: u64, cmd: Command) -> Response {
    let b = shared.backend.as_ref();
    match cmd {
        Command::Status => timed(shared, id, b.status())
            .await
            .map_or_else(|r| r, |v| to_value(id, v)),
        Command::Top { limit } => timed(shared, id, b.top(limit)).await.map_or_else(
            |r| r,
            |mut v| {
                v.rows
                    .truncate(usize::try_from(limit).unwrap_or(usize::MAX));
                to_value(id, v)
            },
        ),
        Command::Sessions { limit } => timed(shared, id, b.sessions(limit)).await.map_or_else(
            |r| r,
            |mut v| {
                v.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
                to_value(id, v)
            },
        ),
        Command::Kick { session, reason } => {
            // Audited before it happens; no audit, no kick (fail closed).
            let detail = format!(
                "session={} reason={}",
                session.get(),
                reason.as_deref().unwrap_or("")
            );
            let entry = AuditEntry {
                at: now_ms(),
                r#type: "mgmt.kick",
                action: "kick",
                uid: peer.uid,
                pid: peer.pid,
                detail: &detail,
            };
            if let Err(e) = shared.audit(entry) {
                tracing::error!(error = %e, "audit append failed; kick refused");
                return Response::err(id, ErrorCode::Internal, "audit unavailable; kick refused");
            }
            tracing::warn!(target: SECURITY_TARGET, r#type = "mgmt.kick", action = "kick", uid = peer.uid, session = session.get(), "management kick");
            timed(shared, id, b.kick(session, reason))
                .await
                .map_or_else(|r| r, |v| to_value(id, v))
        }
        Command::Leases { cell } => timed(shared, id, b.leases(cell))
            .await
            .map_or_else(|r| r, |v| to_value(id, v)),
        Command::Partitions => timed(shared, id, b.partitions())
            .await
            .map_or_else(|r| r, |v| to_value(id, v)),
        Command::Reload { resource } => {
            let detail = format!("resource={}", resource.as_ref().map_or("*", |r| r.as_str()));
            let entry = AuditEntry {
                at: now_ms(),
                r#type: "mgmt.reload",
                action: "reload",
                uid: peer.uid,
                pid: peer.pid,
                detail: &detail,
            };
            if let Err(e) = shared.audit(entry) {
                tracing::error!(error = %e, "audit append failed; reload refused");
                return Response::err(id, ErrorCode::Internal, "audit unavailable; reload refused");
            }
            tracing::info!(uid = peer.uid, %detail, "management reload");
            timed(shared, id, b.reload(resource))
                .await
                .map_or_else(|r| r, |v| to_value(id, v))
        }
        Command::Backup(req) => {
            let detail = format!(
                "secrets={} plugin_data={} plaintext={}",
                req.secrets, req.plugin_data, req.plaintext
            );
            let entry = AuditEntry {
                at: now_ms(),
                r#type: "mgmt.backup",
                action: "backup",
                uid: peer.uid,
                pid: peer.pid,
                detail: &detail,
            };
            if let Err(e) = shared.audit(entry) {
                tracing::error!(error = %e, "audit append failed; backup refused");
                return Response::err(id, ErrorCode::Internal, "audit unavailable; backup refused");
            }
            tracing::info!(uid = peer.uid, %detail, "management backup");
            timed(shared, id, b.backup(req))
                .await
                .map_or_else(|r| r, |v| to_value(id, v))
        }
        Command::ClusterEnroll(req) => {
            let detail = format!(
                "roles={} host_key_pinned={}",
                req.roles.join(","),
                req.host_key.is_some()
            );
            let entry = AuditEntry {
                at: now_ms(),
                r#type: "mgmt.cluster_enroll",
                action: "cluster_enroll",
                uid: peer.uid,
                pid: peer.pid,
                detail: &detail,
            };
            if let Err(e) = shared.audit(entry) {
                tracing::error!(error = %e, "audit append failed; cluster.enroll refused");
                return Response::err(
                    id,
                    ErrorCode::Internal,
                    "audit unavailable; cluster.enroll refused",
                );
            }
            timed(shared, id, b.cluster_enroll(req))
                .await
                .map_or_else(|r| r, |v| to_value(id, v))
        }
        Command::ClusterNodesList => timed(shared, id, b.cluster_nodes_list())
            .await
            .map_or_else(|r| r, |v| to_value(id, v)),
        Command::ClusterNodesDrain { host_id } => {
            let detail = format!("host_id={host_id}");
            let entry = AuditEntry {
                at: now_ms(),
                r#type: "mgmt.cluster_drain",
                action: "cluster_drain",
                uid: peer.uid,
                pid: peer.pid,
                detail: &detail,
            };
            if let Err(e) = shared.audit(entry) {
                tracing::error!(error = %e, "audit append failed; cluster.nodes.drain refused");
                return Response::err(
                    id,
                    ErrorCode::Internal,
                    "audit unavailable; cluster.nodes.drain refused",
                );
            }
            timed(shared, id, b.cluster_nodes_drain(host_id))
                .await
                .map_or_else(|r| r, |v| to_value(id, v))
        }
        Command::ClusterNodesRevoke { host_id } => {
            let detail = format!("host_id={host_id}");
            let entry = AuditEntry {
                at: now_ms(),
                r#type: "mgmt.cluster_revoke",
                action: "cluster_revoke",
                uid: peer.uid,
                pid: peer.pid,
                detail: &detail,
            };
            if let Err(e) = shared.audit(entry) {
                tracing::error!(error = %e, "audit append failed; cluster.nodes.revoke refused");
                return Response::err(
                    id,
                    ErrorCode::Internal,
                    "audit unavailable; cluster.nodes.revoke refused",
                );
            }
            timed(shared, id, b.cluster_nodes_revoke(host_id))
                .await
                .map_or_else(|r| r, |v| to_value(id, v))
        }
        Command::ClusterRelaysAdd(req) => {
            let detail = format!(
                "endpoint={} region={}",
                req.endpoint,
                req.region.as_deref().unwrap_or("")
            );
            let entry = AuditEntry {
                at: now_ms(),
                r#type: "mgmt.cluster_relay_add",
                action: "cluster_relay_add",
                uid: peer.uid,
                pid: peer.pid,
                detail: &detail,
            };
            if let Err(e) = shared.audit(entry) {
                tracing::error!(error = %e, "audit append failed; cluster.relays.add refused");
                return Response::err(
                    id,
                    ErrorCode::Internal,
                    "audit unavailable; cluster.relays.add refused",
                );
            }
            timed(shared, id, b.cluster_relays_add(req))
                .await
                .map_or_else(|r| r, |v| to_value(id, v))
        }
        Command::ClusterVotersAdd(req) => {
            let detail = format!("group={} node={}", req.group, req.node);
            let entry = AuditEntry {
                at: now_ms(),
                r#type: "mgmt.cluster_voter_add",
                action: "cluster_voter_add",
                uid: peer.uid,
                pid: peer.pid,
                detail: &detail,
            };
            if let Err(e) = shared.audit(entry) {
                tracing::error!(error = %e, "audit append failed; cluster.voters.add refused");
                return Response::err(
                    id,
                    ErrorCode::Internal,
                    "audit unavailable; cluster.voters.add refused",
                );
            }
            timed(shared, id, b.cluster_voters_add(req))
                .await
                .map_or_else(|r| r, |v| to_value(id, v))
        }
        Command::ClusterVotersRemove(req) => {
            let detail = format!("group={} node={}", req.group, req.node);
            let entry = AuditEntry {
                at: now_ms(),
                r#type: "mgmt.cluster_voter_remove",
                action: "cluster_voter_remove",
                uid: peer.uid,
                pid: peer.pid,
                detail: &detail,
            };
            if let Err(e) = shared.audit(entry) {
                tracing::error!(error = %e, "audit append failed; cluster.voters.remove refused");
                return Response::err(
                    id,
                    ErrorCode::Internal,
                    "audit unavailable; cluster.voters.remove refused",
                );
            }
            timed(shared, id, b.cluster_voters_remove(req))
                .await
                .map_or_else(|r| r, |v| to_value(id, v))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn so_peercred_reports_this_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        let c = credentials(&a).unwrap();
        assert_eq!(c.uid, euid());
        #[cfg(target_os = "linux")]
        assert_eq!(c.pid, Some(i32::try_from(std::process::id()).unwrap()));
    }

    #[tokio::test]
    async fn bounded_line_reader() {
        let data: &[u8] = b"short\nthis-line-is-too-long\nok\n";
        let mut r = BufReader::with_capacity(4, data);
        let mut buf = Vec::new();
        assert!(matches!(
            read_line_bounded(&mut r, &mut buf, 8).await.unwrap(),
            Line::Complete
        ));
        assert_eq!(buf, b"short");
        assert!(matches!(
            read_line_bounded(&mut r, &mut buf, 8).await.unwrap(),
            Line::TooLong
        ));
    }
}
