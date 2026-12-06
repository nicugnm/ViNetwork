// SPDX-License-Identifier: MIT OR Apache-2.0
//! The management socket end to end over a real Unix-domain socket (contracts §5.18; threat model FZ-26).
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(target_os = "linux")]
use vn_mgmt::ChildPids;
use vn_mgmt::audit::{AuditRecord, AuditSink, verify_chain};
use vn_mgmt::backend::{
    BackendError, BoxFuture, CellLeaseInfo, KickOutcome, LeaseReport, MgmtBackend,
    PartitionAssignment, PartitionReport, ServicePartitions, SessionInfo, StatusReport, TopReport,
    TopRow,
};
use vn_mgmt::{
    AuditLog, ClientError, ErrorCode, MgmtClient, MgmtServer, NoChildren, PeerPolicy, ServerConfig,
    ServerError,
};
use vn_types::{CellId, SessionId};

#[derive(Default)]
struct Fake {
    calls: AtomicUsize,
    kicked: Mutex<Vec<u64>>,
}

impl MgmtBackend for Fake {
    fn status(&self) -> BoxFuture<'_, Result<StatusReport, BackendError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(StatusReport {
                world: "000000000000abcd".into(),
                profile: "dev".into(),
                version: "0.0.0".into(),
                mode: "cluster-of-one".into(),
                public: false,
                uptime_s: 5,
                tick: 150,
                sessions: 2,
                capacity: 2000,
                reservations: 0,
                waitlist: 0,
                children: vec![],
            })
        })
    }
    fn top(&self, _limit: u32) -> BoxFuture<'_, Result<TopReport, BackendError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            let row = |n: &str| TopRow {
                kind: "child".into(),
                name: n.into(),
                cpu_permille: 120,
                mem_bytes: 1 << 20,
                tick_p99_us: Some(900),
                entities: None,
                sessions: None,
            };
            Ok(TopReport {
                at_ms: 1,
                window_ms: 1000,
                tick_p50_us: 400,
                tick_p99_us: 900,
                rows: vec![row("sim-0"), row("sim-1"), row("edge")],
            })
        })
    }
    fn sessions(&self, _limit: u32) -> BoxFuture<'_, Result<Vec<SessionInfo>, BackendError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(vec![SessionInfo {
                session: 7,
                player: 99,
                gateway: Some(1),
                build: "vn-mock-client/0.0.0".into(),
                since_ms: 1,
            }])
        })
    }
    fn kick(
        &self,
        session: SessionId,
        _reason: Option<String>,
    ) -> BoxFuture<'_, Result<KickOutcome, BackendError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.kicked.lock().unwrap().push(session.get());
        Box::pin(async move {
            if session.get() == 7 {
                Ok(KickOutcome {
                    session: 7,
                    kicked: true,
                })
            } else {
                Err(BackendError::NotFound("no such session".into()))
            }
        })
    }
    fn leases(&self, cell: Option<CellId>) -> BoxFuture<'_, Result<LeaseReport, BackendError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let all = vec![
                CellLeaseInfo {
                    cell: 1,
                    auth_space: 10,
                    holder_node: 3,
                    lease_epoch: 4,
                    expires_in_ms: 4000,
                    bounds_m: None,
                    layer: None,
                },
                CellLeaseInfo {
                    cell: 2,
                    auth_space: 10,
                    holder_node: 4,
                    lease_epoch: 1,
                    expires_in_ms: 3000,
                    bounds_m: None,
                    layer: None,
                },
            ];
            Ok(LeaseReport {
                cells: all
                    .into_iter()
                    .filter(|c| cell.is_none_or(|x| x.get() == c.cell))
                    .collect(),
                fenced: vec![],
            })
        })
    }
    fn partitions(&self) -> BoxFuture<'_, Result<PartitionReport, BackendError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(PartitionReport {
                services: vec![ServicePartitions {
                    service: "acme:shop/store".into(),
                    partitions: 1024,
                    assignments: vec![PartitionAssignment {
                        partition: 0,
                        holder_node: 5,
                        lease_epoch: 2,
                    }],
                }],
            })
        })
    }
}

#[derive(Clone, Default)]
struct MemAudit(Arc<Mutex<Vec<String>>>);
impl AuditSink for MemAudit {
    fn append(&mut self, line: &str) -> std::io::Result<()> {
        self.0.lock().unwrap().push(line.to_owned());
        Ok(())
    }
}

fn scratch(tag: &str) -> PathBuf {
    // Short paths: Unix socket paths are limited to ≈108 bytes.
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let p = std::env::temp_dir().join(format!("vnm-{tag}-{}-{n:x}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

struct Running {
    path: PathBuf,
    backend: Arc<Fake>,
    audit: MemAudit,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<Result<(), ServerError>>>,
    root: PathBuf,
}

impl Running {
    async fn stop(mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.task.take() {
            t.await.unwrap().unwrap();
        }
        assert!(!self.path.exists(), "socket removed on shutdown");
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn start(tag: &str, policy: PeerPolicy, tune: impl FnOnce(&mut ServerConfig)) -> Running {
    let root = scratch(tag);
    let path = vn_mgmt::default_socket_path(&root);
    let mut cfg = ServerConfig::new(&path);
    tune(&mut cfg);
    let backend = Arc::new(Fake::default());
    let audit = MemAudit::default();
    let server = MgmtServer::bind(
        cfg,
        policy,
        backend.clone(),
        AuditLog::new(Box::new(audit.clone())),
    )
    .unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));
    Running {
        path,
        backend,
        audit,
        stop: Some(tx),
        task: Some(task),
        root,
    }
}

fn world_policy() -> PeerPolicy {
    PeerPolicy::for_world_user(Arc::new(NoChildren))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn world_user_can_query_everything() {
    let srv = start("all", world_policy(), |_| {});
    // 0600 socket inside a 0700 directory.
    assert_eq!(
        std::fs::metadata(&srv.path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(srv.path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let path = srv.path.clone();
    let (status, top, sessions, leases, one, parts) = blocking(move || {
        let mut c = MgmtClient::connect(&path, Duration::from_secs(5)).unwrap();
        (
            c.status().unwrap(),
            c.top(2).unwrap(),
            c.sessions(10).unwrap(),
            c.leases(None).unwrap(),
            c.leases(Some(2)).unwrap(),
            c.partitions().unwrap(),
        )
    })
    .await;
    assert_eq!(status.mode, "cluster-of-one");
    assert_eq!(top.rows.len(), 2, "server truncates to the limit");
    assert_eq!(sessions[0].player, 99);
    assert_eq!(leases.cells.len(), 2);
    assert_eq!(one.cells.len(), 1);
    assert_eq!(parts.services[0].partitions, 1024);
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_uid_is_refused_before_parsing() {
    // A policy whose world user is someone else (and no root): our own uid is a stranger.
    let me = rustix::process::geteuid().as_raw();
    let policy = PeerPolicy::new(me.wrapping_add(1), Arc::new(NoChildren)).allow_root(false);
    let srv = start("uid", policy, |_| {});
    let path = srv.path.clone();
    let line = blocking(move || {
        let mut s = UnixStream::connect(&path).unwrap();
        // Garbage that would be a bad_request if it were parsed.
        let _ = s.write_all(b"{{{{ not json\n");
        let mut r = BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let mut rest = String::new();
        // The server never reads the unauthenticated bytes, so closing may surface as a reset (AF_UNIX semantics
        // when unread data is queued); both mean "closed".
        let closed = match r.read_line(&mut rest) {
            Ok(n) => n == 0,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
        };
        (line, closed)
    })
    .await;
    assert!(line.0.contains("\"unauthorized\""), "{}", line.0);
    assert!(line.1, "connection closed after refusal");
    assert_eq!(
        srv.backend.calls.load(Ordering::SeqCst),
        0,
        "backend never reached"
    );
    let audit = srv.audit.0.lock().unwrap().clone();
    assert!(
        audit
            .iter()
            .any(|l| l.contains("mgmt.login") && l.contains("\"deny\""))
    );
    srv.stop().await;
}

#[cfg(target_os = "linux")]
struct ThisProcessIsAChild;
#[cfg(target_os = "linux")]
impl ChildPids for ThisProcessIsAChild {
    fn is_child(&self, pid: i32) -> bool {
        u32::try_from(pid).ok() == Some(std::process::id())
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn world_children_are_refused_even_with_the_world_uid() {
    let srv = start(
        "child",
        PeerPolicy::for_world_user(Arc::new(ThisProcessIsAChild)),
        |_| {},
    );
    let path = srv.path.clone();
    let r = blocking(move || {
        MgmtClient::connect(&path, Duration::from_secs(5))
            .unwrap()
            .status()
    })
    .await;
    match r {
        Err(ClientError::Remote(e)) => assert_eq!(e.code, ErrorCode::Unauthorized),
        other => panic!("{other:?}"),
    }
    assert_eq!(srv.backend.calls.load(Ordering::SeqCst), 0);
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kick_is_audited_and_chained() {
    let srv = start("kick", world_policy(), |_| {});
    let path = srv.path.clone();
    let (ok, missing, bad) = blocking(move || {
        let mut c = MgmtClient::connect(&path, Duration::from_secs(5)).unwrap();
        (c.kick(7, Some("spam")), c.kick(8, None), c.kick(0, None))
    })
    .await;
    assert_eq!(
        ok.unwrap(),
        KickOutcome {
            session: 7,
            kicked: true
        }
    );
    assert!(matches!(missing, Err(ClientError::Remote(ref e)) if e.code == ErrorCode::NotFound));
    assert!(matches!(bad, Err(ClientError::Remote(ref e)) if e.code == ErrorCode::BadArgs));
    assert_eq!(
        *srv.backend.kicked.lock().unwrap(),
        vec![7, 8],
        "an invalid SessionId never reaches the backend"
    );
    let lines = srv.audit.0.lock().unwrap().clone();
    let recs: Vec<AuditRecord> = lines
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(verify_chain(&recs), Ok(recs.len()));
    let kicks: Vec<_> = recs.iter().filter(|r| r.r#type == "mgmt.kick").collect();
    assert_eq!(kicks.len(), 2);
    assert!(kicks[0].detail.contains("session=7") && kicks[0].detail.contains("spam"));
    assert_eq!(kicks[0].uid, rustix::process::geteuid().as_raw());
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_and_oversized_lines() {
    let srv = start("bad", world_policy(), |_| {});
    let path = srv.path.clone();
    let (a, b, c, closed) = blocking(move || {
        let mut s = UnixStream::connect(&path).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut read = || {
            let mut l = String::new();
            // A reset after the server closed with unread bytes queued counts as closed (empty line).
            if let Err(e) = r.read_line(&mut l) {
                assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{e}");
            }
            l
        };
        s.write_all(b"not json\n").unwrap();
        let a = read();
        s.write_all(b"{\"v\":1,\"id\":5,\"cmd\":\"format-disk\"}\n")
            .unwrap();
        let b = read();
        let mut big = vec![b'a'; 70 * 1024];
        big.push(b'\n');
        let _ = s.write_all(&big);
        let c = read();
        let closed = read().is_empty();
        (a, b, c, closed)
    })
    .await;
    assert!(a.contains("bad_request"), "{a}");
    assert!(
        b.contains("unknown_command") && b.contains("\"id\":5"),
        "{b}"
    );
    assert!(c.contains("too long"), "{c}");
    assert!(closed);
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_cap_and_rate_limit() {
    let srv = start("cap", world_policy(), |c| {
        c.max_connections = 1;
        c.requests_per_minute = 2;
    });
    let path = srv.path.clone();
    let (busy, rate) = blocking(move || {
        let mut first = MgmtClient::connect(&path, Duration::from_secs(5)).unwrap();
        first.status().unwrap(); // holds the only slot
        let busy = MgmtClient::connect(&path, Duration::from_secs(5))
            .unwrap()
            .status();
        first.status().unwrap();
        let rate = first.status();
        (busy, rate)
    })
    .await;
    assert!(matches!(busy, Err(ClientError::Remote(ref e)) if e.code == ErrorCode::Busy));
    assert!(matches!(rate, Err(ClientError::Remote(ref e)) if e.code == ErrorCode::Busy));
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socket_path_safety() {
    let root = scratch("path");
    let dir = root.join("run").join("mgmt");
    std::fs::create_dir_all(&dir).unwrap();
    // A loose directory is refused.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mk = |p: &PathBuf| {
        MgmtServer::bind(
            ServerConfig::new(p),
            world_policy(),
            Arc::new(Fake::default()),
            AuditLog::new(Box::new(MemAudit::default())),
        )
    };
    let sock = dir.join("mgmt.sock");
    assert!(matches!(mk(&sock), Err(ServerError::Insecure { .. })));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A regular file at the path is never deleted.
    std::fs::write(&sock, b"precious").unwrap();
    assert!(matches!(mk(&sock), Err(ServerError::Insecure { .. })));
    std::fs::remove_file(&sock).unwrap();
    // A stale socket (no listener) is replaced; a live one is refused.
    drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
    let live = mk(&sock).unwrap();
    assert!(matches!(mk(&sock), Err(ServerError::AlreadyRunning(_))));
    drop(live);
    let _ = std::fs::remove_dir_all(&root);
}
