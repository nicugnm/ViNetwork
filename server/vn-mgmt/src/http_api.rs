// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded HTTP/1.1 + SSE management API surface (`POST /mgmt/v1/op/<op>`, `GET /mgmt/v1/stream`,
//! `GET /mgmt/v1/health`; ADR-0007 §D1/§D3/§D6, M5).
//!
//! Enforces:
//! - Hard body cap (64 KiB; ADR-0007 §D1).
//! - Proof-of-possession Ed25519 signature verification (`Vn-Mgmt-Session`, `Vn-Mgmt-Ts`, `Vn-Mgmt-Nonce`,
//!   `Vn-Mgmt-Sig`) with RBAC + step-up + replay protection via [`RbacStore`].
//! - RFC 9457 `application/problem+json` error responses.
//! - Fail-closed audit logging before every mutating operation.
//! - SSE stream (`text/event-stream`) with bounded replay buffer supporting `Last-Event-ID`.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::audit::{AuditEntry, AuditLog};
use crate::backend::{BackendError, MgmtBackend};
use crate::metrics::{MetricsTracker, render_prometheus};
use crate::proto::{Command, parse_request, request_line};
use crate::rbac::{PoPRequest, RbacError, RbacStore};

/// Hard request body limit (64 KiB; ADR-0007 §D1).
pub const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
/// Bounded SSE replay buffer depth.
pub const MAX_SSE_EVENTS: usize = 512;

/// One management event emitted on `GET /mgmt/v1/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MgmtEvent {
    /// Monotonic event id (`Last-Event-ID`).
    pub id: u64,
    /// Event name (e.g. `"audit"`, `"cluster.node"`).
    pub event: String,
    /// JSON payload.
    pub data: String,
}

/// RFC 9457 `application/problem+json` error body (ADR-0007 M5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// URI reference identifying the problem type.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short summary.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Human-readable detail (never leaks secrets).
    pub detail: String,
}

/// Shared state of the HTTP management API.
pub struct MgmtHttpState<B: MgmtBackend> {
    rbac: Mutex<RbacStore>,
    audit: Mutex<AuditLog>,
    backend: Arc<B>,
    events: Mutex<VecDeque<MgmtEvent>>,
    next_event_id: Mutex<u64>,
    metrics_tracker: Mutex<MetricsTracker>,
}

impl<B: MgmtBackend> MgmtHttpState<B> {
    /// Constructs a new shared state.
    pub fn new(rbac: RbacStore, audit: AuditLog, backend: Arc<B>) -> Self {
        Self {
            rbac: Mutex::new(rbac),
            audit: Mutex::new(audit),
            backend,
            events: Mutex::new(VecDeque::new()),
            next_event_id: Mutex::new(1),
            metrics_tracker: Mutex::new(MetricsTracker::new()),
        }
    }

    /// Publishes an event into the bounded SSE replay buffer.
    pub fn publish_event(&self, event: impl Into<String>, data: impl Into<String>) -> u64 {
        let id = {
            let mut next = self
                .next_event_id
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let id = *next;
            *next = next.saturating_add(1);
            id
        };
        let mut q = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.len() >= MAX_SSE_EVENTS {
            q.pop_front();
        }
        q.push_back(MgmtEvent {
            id,
            event: event.into(),
            data: data.into(),
        });
        id
    }

    /// Accesses the RBAC store (e.g. to register accounts/sessions).
    pub fn with_rbac<T>(&self, f: impl FnOnce(&mut RbacStore) -> T) -> T {
        let mut guard = self
            .rbac
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut guard)
    }

    fn events_after(&self, last_id: u64) -> Vec<MgmtEvent> {
        let q = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.iter().filter(|e| e.id > last_id).cloned().collect()
    }
}

/// Running HTTP management API server handle.
pub struct MgmtHttpServer {
    local_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
}

impl MgmtHttpServer {
    /// Binds and serves the ADR-0007 management HTTP/SSE API on `bind_addr`.
    pub async fn bind<B: MgmtBackend + 'static>(
        bind_addr: SocketAddr,
        state: Arc<MgmtHttpState<B>>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        Self::from_listener(listener, state)
    }

    /// Serves the ADR-0007 management HTTP/SSE API on a pre-bound `listener` (allowing sandboxed children to bind
    /// before applying Landlock / seccomp `AF_UNIX`-only socket filters).
    pub fn from_listener<B: MgmtBackend + 'static>(
        listener: TcpListener,
        state: Arc<MgmtHttpState<B>>,
    ) -> std::io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    accept = listener.accept() => {
                        let Ok((stream, _peer)) = accept else { continue };
                        let st = state.clone();
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                let st = st.clone();
                                async move { Ok::<_, std::convert::Infallible>(handle_request(req, st).await) }
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            stop_tx,
        })
    }

    /// Bound address.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting new connections.
    pub fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
    }
}

fn unix_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn problem_response(
    status: StatusCode,
    kind: &str,
    title: &str,
    detail: &str,
) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&ProblemDetails {
        problem_type: format!("urn:vinetwork:mgmt:problem:{kind}"),
        title: title.to_owned(),
        status: status.as_u16(),
        detail: detail.to_owned(),
    })
    .unwrap_or_default();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/problem+json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn json_ok(value: &serde_json::Value) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(value).unwrap_or_default();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn verify_headers(
    headers: &HeaderMap,
    method: &str,
    path: &str,
    op: &str,
    body: &[u8],
    rbac: &mut RbacStore,
) -> Result<(crate::rbac::SessionPrincipal, crate::rbac::MgmtRole), RbacError> {
    let session_id = header_str(headers, "vn-mgmt-session").ok_or(RbacError::UnknownSession)?;
    let ts_str = header_str(headers, "vn-mgmt-ts").ok_or(RbacError::TimestampSkew)?;
    let timestamp_s: u64 = ts_str.parse().map_err(|_| RbacError::TimestampSkew)?;
    let nonce = header_str(headers, "vn-mgmt-nonce").ok_or(RbacError::ReplayedNonce)?;
    let sig_b64 = header_str(headers, "vn-mgmt-sig").ok_or(RbacError::InvalidSignature)?;
    let sig_vec = B64
        .decode(sig_b64)
        .map_err(|_| RbacError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| RbacError::InvalidSignature)?;

    let pop = PoPRequest {
        session_id,
        method,
        path,
        op,
        timestamp_s,
        nonce,
        body,
        signature: &sig_arr,
    };
    rbac.verify_pop_request(&pop, unix_now_s())
}

fn map_rbac_error(err: &RbacError) -> Response<Full<Bytes>> {
    match err {
        RbacError::Forbidden => problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "insufficient role for operation",
        ),
        RbacError::StepUpRequired => problem_response(
            StatusCode::FORBIDDEN,
            "step-up-required",
            "Step-up required",
            "operation requires a fresh passkey assertion",
        ),
        RbacError::RecoveryHoldActive | RbacError::RecoverySessionRestricted => problem_response(
            StatusCode::FORBIDDEN,
            "recovery-restricted",
            "Recovery restriction",
            &err.to_string(),
        ),
        RbacError::ReplayedNonce => problem_response(
            StatusCode::CONFLICT,
            "replayed-nonce",
            "Replayed nonce",
            "request nonce already consumed",
        ),
        _ => problem_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Unauthorized",
            &err.to_string(),
        ),
    }
}

async fn read_bounded_body(req: Request<Incoming>) -> Result<Bytes, Box<Response<Full<Bytes>>>> {
    let mut out = Vec::new();
    let mut body = req.into_body();
    while let Some(frame_res) = body.frame().await {
        let Ok(frame) = frame_res else {
            return Err(Box::new(problem_response(
                StatusCode::BAD_REQUEST,
                "bad-body",
                "Bad request body",
                "failed to read request stream",
            )));
        };
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > MAX_HTTP_BODY_BYTES {
                return Err(Box::new(problem_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body-too-large",
                    "Payload too large",
                    "request body exceeds 64 KiB cap",
                )));
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(Bytes::from(out))
}

async fn handle_request<B: MgmtBackend>(
    req: Request<Incoming>,
    state: Arc<MgmtHttpState<B>>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let headers = req.headers().clone();

    if method == Method::GET && path == "/mgmt/v1/health" {
        return json_ok(&serde_json::json!({ "ok": true }));
    }

    if method == Method::GET && path == "/mgmt/v1/metrics" {
        let auth =
            state.with_rbac(|rbac| verify_headers(&headers, "GET", &path, "status", b"", rbac));
        if let Err(e) = auth {
            return map_rbac_error(&e);
        }
        let status = match state.backend.status().await {
            Ok(s) => s,
            Err(e) => {
                return problem_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "unavailable",
                    "Status unavailable",
                    &e.to_string(),
                );
            }
        };
        let top = state.backend.top(100).await.ok();
        let leases = state.backend.leases(None).await.ok();
        let partitions = state.backend.partitions().await.ok();
        let snap = {
            let mut tracker = state
                .metrics_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tracker.observe(
                unix_now_ms(),
                &status,
                top,
                leases.as_ref(),
                partitions.as_ref(),
            )
        };
        for ev in &snap.lifecycle_events {
            if let Ok(json) = serde_json::to_string(ev) {
                state.publish_event("node.lifecycle", json);
            }
        }
        let prom = render_prometheus(&snap);
        return Response::builder()
            .status(StatusCode::OK)
            .header(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )
            .body(Full::new(Bytes::from(prom)))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }

    if method == Method::GET && path == "/mgmt/v1/stream" {
        let auth =
            state.with_rbac(|rbac| verify_headers(&headers, "GET", &path, "status", b"", rbac));
        if let Err(e) = auth {
            return map_rbac_error(&e);
        }
        let last_id = header_str(&headers, "last-event-id")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let events = state.events_after(last_id);
        let mut sse = String::new();
        for ev in events {
            sse.push_str(&format!(
                "id: {}\nevent: {}\ndata: {}\n\n",
                ev.id, ev.event, ev.data
            ));
        }
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(Full::new(Bytes::from(sse)))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }

    if method == Method::POST
        && let Some(op) = path.strip_prefix("/mgmt/v1/op/")
    {
        if op.is_empty() || op.contains('/') {
            return problem_response(
                StatusCode::NOT_FOUND,
                "unknown-op",
                "Unknown operation",
                "invalid operation identifier",
            );
        }
        let body = match read_bounded_body(req).await {
            Ok(b) => b,
            Err(resp) => return *resp,
        };
        let auth = state.with_rbac(|rbac| verify_headers(&headers, "POST", &path, op, &body, rbac));
        let (principal, _role) = match auth {
            Ok(p) => p,
            Err(e) => return map_rbac_error(&e),
        };

        let args: serde_json::Value = if body.is_empty() {
            serde_json::json!({})
        } else {
            match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => {
                    return problem_response(
                        StatusCode::BAD_REQUEST,
                        "invalid-json",
                        "Invalid JSON",
                        "request body is not valid JSON",
                    );
                }
            }
        };

        // Parse and validate through the exact same parser as the local Unix socket (ADR-0007 §Options).
        let line = request_line(1, op, args);
        let (_req_id, cmd) = match parse_request(&line) {
            Ok(parsed) => parsed,
            Err(_) => {
                return problem_response(
                    StatusCode::BAD_REQUEST,
                    "invalid-op",
                    "Invalid operation or arguments",
                    "unknown op or malformed args",
                );
            }
        };

        let is_mutating = matches!(
            cmd,
            Command::Kick { .. }
                | Command::Reload { .. }
                | Command::Backup(_)
                | Command::ClusterEnroll(_)
                | Command::ClusterNodesDrain { .. }
                | Command::ClusterNodesRevoke { .. }
                | Command::ClusterRelaysAdd(_)
                | Command::ClusterVotersAdd(_)
                | Command::ClusterVotersRemove(_)
        );

        if is_mutating {
            let audit_res = {
                let mut audit = state
                    .audit
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                audit.append(AuditEntry {
                    at: unix_now_ms(),
                    r#type: &format!("mgmt.http.{op}"),
                    action: op,
                    uid: 0,
                    pid: None,
                    detail: &format!("{principal:?}"),
                })
            };
            if audit_res.is_err() {
                return problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "audit-failed",
                    "Audit sink unavailable",
                    "mutating command refused because audit logging failed",
                );
            }
            state.publish_event(
                "audit",
                serde_json::json!({ "op": op, "principal": format!("{principal:?}") }).to_string(),
            );
        }

        let res = dispatch_command(state.backend.as_ref(), cmd).await;
        return match res {
            Ok(val) => json_ok(&serde_json::json!({ "ok": true, "result": val })),
            Err(BackendError::NotFound(m)) => {
                problem_response(StatusCode::NOT_FOUND, "not-found", "Not found", &m)
            }
            Err(BackendError::Refused(m)) => {
                problem_response(StatusCode::BAD_REQUEST, "refused", "Request refused", &m)
            }
            Err(BackendError::Unsupported) => problem_response(
                StatusCode::NOT_IMPLEMENTED,
                "unsupported",
                "Not supported",
                "operation not supported by this backend",
            ),
            Err(BackendError::Unavailable(m)) => problem_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "Service unavailable",
                &m,
            ),
        };
    }

    problem_response(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not found",
        "unknown management endpoint",
    )
}

async fn dispatch_command<B: MgmtBackend>(
    backend: &B,
    cmd: Command,
) -> Result<serde_json::Value, BackendError> {
    fn to_json<T: Serialize>(v: T) -> Result<serde_json::Value, BackendError> {
        serde_json::to_value(v).map_err(|e| BackendError::Unavailable(e.to_string()))
    }
    match cmd {
        Command::Status => to_json(backend.status().await?),
        Command::Top { limit } => to_json(backend.top(limit).await?),
        Command::Sessions { limit } => to_json(backend.sessions(limit).await?),
        Command::Kick { session, reason } => to_json(backend.kick(session, reason).await?),
        Command::Leases { cell } => to_json(backend.leases(cell).await?),
        Command::Partitions => to_json(backend.partitions().await?),
        Command::Reload { resource } => to_json(backend.reload(resource).await?),
        Command::Backup(req) => to_json(backend.backup(req).await?),
        Command::ClusterEnroll(req) => to_json(backend.cluster_enroll(req).await?),
        Command::ClusterNodesList => to_json(backend.cluster_nodes_list().await?),
        Command::ClusterNodesDrain { host_id } => {
            to_json(backend.cluster_nodes_drain(host_id).await?)
        }
        Command::ClusterNodesRevoke { host_id } => {
            to_json(backend.cluster_nodes_revoke(host_id).await?)
        }
        Command::ClusterRelaysAdd(req) => to_json(backend.cluster_relays_add(req).await?),
        Command::ClusterVotersAdd(req) => to_json(backend.cluster_voters_add(req).await?),
        Command::ClusterVotersRemove(req) => to_json(backend.cluster_voters_remove(req).await?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::NullAuditSink;
    use crate::backend::{
        BoxFuture, KickOutcome, LeaseReport, PartitionReport, SessionInfo, StatusReport, TopReport,
    };
    use crate::rbac::{
        AccountState, MgmtAccount, MgmtAccountId, MgmtRole, PasskeyCredential, sign_pop_request,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use vn_types::{CellId, SessionId, WorldId};

    struct DummyBackend;
    impl MgmtBackend for DummyBackend {
        fn status(&self) -> BoxFuture<'_, Result<StatusReport, BackendError>> {
            Box::pin(async {
                Ok(StatusReport {
                    world: "0000000000000007".into(),
                    profile: "dev".into(),
                    version: "0.0.0".into(),
                    mode: "cluster-of-one".into(),
                    public: false,
                    uptime_s: 456,
                    tick: 123,
                    sessions: 3,
                    capacity: 200,
                    reservations: 0,
                    waitlist: 0,
                    children: vec![],
                })
            })
        }
        fn top(&self, _limit: u32) -> BoxFuture<'_, Result<TopReport, BackendError>> {
            Box::pin(async { Err(BackendError::Unsupported) })
        }
        fn sessions(&self, _limit: u32) -> BoxFuture<'_, Result<Vec<SessionInfo>, BackendError>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn kick(
            &self,
            session: SessionId,
            _reason: Option<String>,
        ) -> BoxFuture<'_, Result<KickOutcome, BackendError>> {
            Box::pin(async move {
                Ok(KickOutcome {
                    session: session.get(),
                    kicked: true,
                })
            })
        }
        fn leases(
            &self,
            _cell: Option<CellId>,
        ) -> BoxFuture<'_, Result<LeaseReport, BackendError>> {
            Box::pin(async { Err(BackendError::Unsupported) })
        }
        fn partitions(&self) -> BoxFuture<'_, Result<PartitionReport, BackendError>> {
            Box::pin(async { Err(BackendError::Unsupported) })
        }
    }

    async fn raw_http(addr: SocketAddr, req_text: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req_text.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pop_authenticated_op_and_sse_stream_work_end_to_end() {
        let world = WorldId::new(7);
        let passkey_sk = SigningKey::from_bytes(&[0x11; 32]);
        let sess_sk = SigningKey::from_bytes(&[0x22; 32]);
        let acc_id = MgmtAccountId::new(1).unwrap();
        let now = unix_now_s();

        let mut rbac = RbacStore::new(world);
        rbac.insert_account(MgmtAccount {
            id: acc_id,
            display_name: "Ops".into(),
            user_handle: [1; 16],
            state: AccountState::Active,
            role: MgmtRole::Owner,
            passkeys: vec![PasskeyCredential {
                credential_id: b"pk1".to_vec(),
                verifying_key: passkey_sk.verifying_key(),
                sign_count: 0,
                backup_eligible: false,
                backup_state: false,
            }],
            recovery_verifiers: vec![],
            recovery_hold_until_s: None,
        })
        .unwrap();
        let chal = b"c1";
        let pk_sig = passkey_sk.sign(chal).to_bytes();
        rbac.login_with_passkey(
            acc_id,
            b"pk1",
            1,
            chal,
            &pk_sig,
            "sess-1".into(),
            sess_sk.verifying_key(),
            now,
            3600,
        )
        .unwrap();

        let state = Arc::new(MgmtHttpState::new(
            rbac,
            AuditLog::new(Box::new(NullAuditSink)),
            Arc::new(DummyBackend),
        ));
        let srv = MgmtHttpServer::bind("127.0.0.1:0".parse().unwrap(), state.clone())
            .await
            .unwrap();
        let addr = srv.local_addr();

        // 1. Unauthenticated POST fails with 401 RFC 9457 problem+json.
        let unauth = raw_http(
            addr,
            "POST /mgmt/v1/op/status HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert!(unauth.contains("401 Unauthorized"));
        assert!(unauth.contains("application/problem+json"));

        // 2. Signed PoP POST /mgmt/v1/op/status returns 200 JSON.
        let body = b"{}";
        let sig = sign_pop_request(
            &sess_sk,
            world,
            "sess-1",
            "POST",
            "/mgmt/v1/op/status",
            now,
            "nonce-1",
            body,
        );
        let req = format!(
            "POST /mgmt/v1/op/status HTTP/1.1\r\nHost: localhost\r\nVn-Mgmt-Session: sess-1\r\nVn-Mgmt-Ts: {now}\r\nVn-Mgmt-Nonce: nonce-1\r\nVn-Mgmt-Sig: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            B64.encode(sig)
        );
        let ok = raw_http(addr, &req).await;
        assert!(ok.contains("200 OK"), "unexpected response: {ok}");
        assert!(ok.contains("\"world\":\"0000000000000007\""));

        // 3. Mutating op (`kick`) publishes an audit SSE event readable via GET /mgmt/v1/stream.
        let kick_body = br#"{"session":99,"reason":"test"}"#;
        let kick_sig = sign_pop_request(
            &sess_sk,
            world,
            "sess-1",
            "POST",
            "/mgmt/v1/op/kick",
            now,
            "nonce-2",
            kick_body,
        );
        let kick_req = format!(
            "POST /mgmt/v1/op/kick HTTP/1.1\r\nHost: localhost\r\nVn-Mgmt-Session: sess-1\r\nVn-Mgmt-Ts: {now}\r\nVn-Mgmt-Nonce: nonce-2\r\nVn-Mgmt-Sig: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            B64.encode(kick_sig),
            kick_body.len(),
            std::str::from_utf8(kick_body).unwrap()
        );
        let kick_ok = raw_http(addr, &kick_req).await;
        assert!(kick_ok.contains("200 OK"), "unexpected kick: {kick_ok}");

        let sse_sig = sign_pop_request(
            &sess_sk,
            world,
            "sess-1",
            "GET",
            "/mgmt/v1/stream",
            now,
            "nonce-3",
            b"",
        );
        let sse_req = format!(
            "GET /mgmt/v1/stream HTTP/1.1\r\nHost: localhost\r\nVn-Mgmt-Session: sess-1\r\nVn-Mgmt-Ts: {now}\r\nVn-Mgmt-Nonce: nonce-3\r\nVn-Mgmt-Sig: {}\r\nLast-Event-ID: 0\r\nConnection: close\r\n\r\n",
            B64.encode(sse_sig)
        );
        let sse_resp = raw_http(addr, &sse_req).await;
        assert!(sse_resp.contains("text/event-stream"), "sse: {sse_resp}");
        assert!(sse_resp.contains("event: audit"), "sse: {sse_resp}");
        assert!(sse_resp.contains("id: 1"), "sse: {sse_resp}");

        srv.shutdown();
    }
}
