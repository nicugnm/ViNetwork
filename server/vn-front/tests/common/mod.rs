// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end harness: a real `front` (rustls + hyper over loopback TCP) in front of a real `auth`
//! (`vn_auth::FrontApi` over a production `JoinService` with the `device-key` provider), and HTTPS clients.
//!
//! [`AuthAdapter`] is the **reference `AuthUpstream` implementation** for the dev profile: the integrator
//! (`vn-server`) carries the same mapping (`front` and `auth` may not link each other, B2).
#![allow(
    dead_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use vn_auth::hook::{ConnectionHook, JoinProgress, Message};
use vn_auth::identity::{DeviceKeyProvider, Profile, ProviderRegistry, device_key_message};
use vn_auth::join::{ManualClock, StaticAddresses};
use vn_auth::nonce::{AuthNonce, NONCE_TTL};
use vn_auth::resume::resume_message;
use vn_auth::{
    FrontApi, FrontApiConfig, FrontJoinReply, JoinConfig, JoinDeps, JoinOutcome, JoinRequest,
    JoinService, MemoryDirectory, ResumeOutcome, ResumeRequest,
};
use vn_front::{
    Admission, AuthUpstream, BoxFuture, ForwardMeta, ForwardedJoin, ForwardedResume, Front,
    FrontConfig, IssuedNonce, JoinReply, NonceKind, Progress, Refusal, ResumeReply, UpstreamError,
};
use vn_types::{UnixMillis, WorldId};

pub const WORLD: WorldId = WorldId::new(0x5157);
pub const HOST: &str = "front.test";
/// The client build of every join here (and of its Hello at SessionBind, T4).
pub const BUILD: &str = "vn-client/1.0.0";

// -----------------------------------------------------------------------------------------------------------
// The reference adapter: `front`'s parsed values in, `auth`'s outcomes out.
// -----------------------------------------------------------------------------------------------------------

/// `AuthUpstream` over `vn_auth::FrontApi` (dev profile: a direct call; production: the same mapping over the
/// bus).
pub struct AuthAdapter {
    pub api: Arc<FrontApi>,
}

fn admission(
    session: u64,
    player: u64,
    token: &[u8],
    ticket: &[u8],
    ticket_id: [u8; 16],
    expires: UnixMillis,
) -> Admission {
    Admission {
        session,
        player,
        connect_token: token.to_vec(),
        resume_ticket: ticket.to_vec(),
        ticket_id,
        ticket_expires_ms: expires.get(),
    }
}

fn text(m: &Message) -> Option<String> {
    match m {
        Message::Text(t) => Some(t.clone()),
        // Cards need the client card schema (J3, FZ-18); `auth` refuses them today.
        Message::Card(_) => None,
    }
}

pub fn map_join(r: FrontJoinReply) -> JoinReply {
    match r {
        FrontJoinReply::Done(JoinOutcome::Admitted(g)) => JoinReply::Admitted(admission(
            g.session.get(),
            g.player.get(),
            &g.token.bytes[..],
            &g.resume_ticket[..],
            g.ticket_id,
            g.ticket_expires,
        )),
        FrontJoinReply::Done(JoinOutcome::Denied(d)) => JoinReply::Denied(Refusal {
            reason: d.wire_reason().to_owned(),
            message: d.message().and_then(text),
            retry_after: d.retry_after(),
        }),
        FrontJoinReply::Pending { id, progress } => JoinReply::Pending {
            join_id: id.0,
            progress: match progress {
                JoinProgress::Checking => Progress::Checking,
                JoinProgress::Waitlisted { position } => Progress::Waitlisted { position },
                JoinProgress::Deferred(m) => Progress::Deferred(text(&m).unwrap_or_default()),
            },
        },
        FrontJoinReply::UnknownJoin => JoinReply::UnknownJoin,
    }
}

pub fn map_resume(r: ResumeOutcome) -> ResumeReply {
    match r {
        ResumeOutcome::Resumed(g) => ResumeReply::Resumed(admission(
            g.session.get(),
            g.player.get(),
            &g.token.bytes[..],
            &g.resume_ticket[..],
            g.ticket_id,
            g.ticket_expires,
        )),
        ResumeOutcome::Denied(d) => ResumeReply::Denied(Refusal {
            reason: d.wire_reason().to_owned(),
            message: None,
            retry_after: d.retry_after(),
        }),
    }
}

impl AuthUpstream for AuthAdapter {
    fn nonce(
        &self,
        _meta: ForwardMeta,
        kind: NonceKind,
    ) -> BoxFuture<'_, Result<IssuedNonce, UpstreamError>> {
        let r = match kind {
            NonceKind::Join => self.api.join_nonce(),
            NonceKind::Resume => self.api.resume_nonce(),
        };
        Box::pin(core::future::ready(
            r.map(|n| IssuedNonce {
                value: n.0,
                expires_in: NONCE_TTL,
            })
            .map_err(|e| UpstreamError(e.to_string())),
        ))
    }

    fn join(
        &self,
        meta: ForwardMeta,
        req: ForwardedJoin,
        wait: Duration,
    ) -> BoxFuture<'_, Result<JoinReply, UpstreamError>> {
        Box::pin(async move {
            let r = self
                .api
                .begin_join(
                    JoinRequest {
                        provider: req.provider,
                        proof: req.proof,
                        nonce: AuthNonce(req.nonce),
                        resume_key: req.resume_key,
                        build: req.build,
                        peer: meta.peer,
                    },
                    wait,
                )
                .await;
            Ok(map_join(r))
        })
    }

    fn poll(
        &self,
        _meta: ForwardMeta,
        join_id: [u8; 16],
        wait: Duration,
    ) -> BoxFuture<'_, Result<JoinReply, UpstreamError>> {
        Box::pin(async move {
            Ok(map_join(
                self.api.poll_join(vn_auth::JoinId(join_id), wait).await,
            ))
        })
    }

    fn resume(
        &self,
        meta: ForwardMeta,
        req: ForwardedResume,
    ) -> BoxFuture<'_, Result<ResumeReply, UpstreamError>> {
        let out = self.api.resume(ResumeRequest {
            ticket: req.ticket,
            next_key: req.next_key,
            nonce: AuthNonce(req.nonce),
            signature: req.signature,
            peer: meta.peer,
        });
        Box::pin(core::future::ready(Ok(map_resume(out))))
    }
}

// -----------------------------------------------------------------------------------------------------------
// Certificates and the harness
// -----------------------------------------------------------------------------------------------------------

pub struct TestCert {
    pub chain_pem: String,
    pub key_pem: String,
    pub der: CertificateDer<'static>,
}

pub fn test_cert() -> TestCert {
    let c = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    TestCert {
        chain_pem: c.cert.pem(),
        key_pem: c.signing_key.serialize_pem(),
        der: c.cert.der().clone(),
    }
}

pub fn client_tls(roots: &[&CertificateDer<'static>], alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut store = rustls::RootCertStore::empty();
    for r in roots {
        store.add((*r).clone()).unwrap();
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(store)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(cfg)
}

/// A production `auth` with `device-key`, a manual wall clock at the real time, and `cfg` applied.
pub fn auth(
    cfg: impl FnOnce(&mut JoinConfig),
    hook: Option<Arc<dyn ConnectionHook>>,
) -> (Arc<JoinService>, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(UnixMillis::now()));
    let mut providers = ProviderRegistry::new(Profile::Production);
    providers
        .enable(Arc::new(DeviceKeyProvider::new()))
        .unwrap();
    let mut c = JoinConfig::new(WORLD, Profile::Production);
    cfg(&mut c);
    let deps = JoinDeps {
        clock: clock.clone(),
        providers,
        directory: Arc::new(MemoryDirectory::ephemeral(10_000).unwrap()),
        addresses: Arc::new(StaticAddresses(vec![(
            "198.51.100.1:40000".parse().unwrap(),
            "10.0.0.1:40000".parse().unwrap(),
        )])),
        hook,
        waitlist_hook: None,
        session_floor: 0,
    };
    (Arc::new(JoinService::new(c, deps).unwrap()), clock)
}

/// A generous configuration for functional tests (the cap tests tighten it).
pub fn relaxed() -> FrontConfig {
    let mut cfg = FrontConfig::default();
    cfg.limits.per_source_burst = 1_000;
    cfg.limits.per_source_rate = 1_000;
    cfg.limits.join_wait = Duration::from_millis(300);
    cfg.limits.poll_wait = Duration::from_secs(5);
    cfg
}

pub struct Harness {
    pub addr: SocketAddr,
    pub front: Arc<Front>,
    pub cert: TestCert,
    pub tls: Arc<rustls::ClientConfig>,
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<io::Result<()>>>,
}

impl Harness {
    /// Starts `front` on 127.0.0.1 with `upstream`.
    pub async fn start(cfg: FrontConfig, upstream: Arc<dyn AuthUpstream>) -> Self {
        let cert = test_cert();
        let key =
            vn_front::tls::load_pem(cert.chain_pem.as_bytes(), cert.key_pem.as_bytes()).unwrap();
        let front = Arc::new(Front::new(cfg, key, upstream).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let f = front.clone();
        let task = tokio::spawn(async move { f.serve(listener, rx).await });
        let tls = client_tls(&[&cert.der], &[b"http/1.1"]);
        Self {
            addr,
            front,
            cert,
            tls,
            shutdown: tx,
            task: Some(task),
        }
    }

    /// Starts `front` in front of `api`.
    pub async fn with_auth(cfg: FrontConfig, api: Arc<FrontApi>) -> Self {
        Self::start(cfg, Arc::new(AuthAdapter { api })).await
    }

    pub async fn connect(&self) -> Https {
        Https::connect(self.addr, self.tls.clone()).await.unwrap()
    }

    pub async fn tls_stream(&self) -> io::Result<TlsStream<TcpStream>> {
        tls_connect(self.addr, self.tls.clone()).await
    }

    pub fn forwarded(&self) -> u64 {
        self.front
            .stats()
            .forwarded
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Signals shutdown and waits for `serve` to return.
    pub async fn stop(&mut self) -> io::Result<()> {
        let _ = self.shutdown.send(true);
        self.task.take().unwrap().await.unwrap()
    }
}

pub fn front_api(svc: &Arc<JoinService>) -> Arc<FrontApi> {
    Arc::new(FrontApi::new(svc.clone(), FrontApiConfig::default()))
}

// -----------------------------------------------------------------------------------------------------------
// HTTPS clients
// -----------------------------------------------------------------------------------------------------------

pub async fn tls_connect(
    addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
) -> io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::try_from(HOST).unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        TlsConnector::from(tls).connect(name, tcp),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tls handshake timed out"))?
}

#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

/// One keep-alive HTTPS connection.
pub struct Https {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    task: JoinHandle<()>,
}

impl Https {
    pub async fn connect(addr: SocketAddr, tls: Arc<rustls::ClientConfig>) -> io::Result<Self> {
        let stream = tls_connect(addr, tls).await?;
        let (sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
        let task = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Self { sender, task })
    }

    pub async fn request(
        &mut self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<Reply, hyper::Error> {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, HOST);
        if let Some(ct) = content_type {
            b = b.header(http::header::CONTENT_TYPE, ct);
        }
        let req = b.body(Full::new(Bytes::from(body))).unwrap();
        let resp = self.sender.send_request(req).await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await?.to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok(Reply {
            status,
            headers,
            body,
        })
    }

    pub async fn post(&mut self, path: &str, body: &Value) -> Reply {
        self.request(
            Method::POST,
            path,
            Some("application/json"),
            serde_json::to_vec(body).unwrap(),
        )
        .await
        .unwrap()
    }

    pub async fn post_empty(&mut self, path: &str) -> Reply {
        self.request(Method::POST, path, None, Vec::new())
            .await
            .unwrap()
    }

    pub async fn nonce(&mut self, path: &str) -> [u8; 32] {
        let r = self.post_empty(path).await;
        assert_eq!(r.status, StatusCode::OK, "{r:?}");
        unb64(&r.body["nonce"]).try_into().unwrap()
    }

    pub fn is_closed(&self) -> bool {
        self.sender.is_closed() || self.task.is_finished()
    }
}

/// Writes raw bytes on a fresh TLS connection and reads the answer until EOF (or 5 s).
pub async fn raw(h: &Harness, bytes: &[u8]) -> String {
    let mut s = h.tls_stream().await.unwrap();
    s.write_all(bytes).await.unwrap();
    s.flush().await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

pub fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn unb64(v: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(v.as_str().unwrap()).unwrap()
}

// -----------------------------------------------------------------------------------------------------------
// A player: device key (identity) and the current resume key (T5)
// -----------------------------------------------------------------------------------------------------------

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub struct Player {
    pub device: SigningKey,
    pub resume: SigningKey,
    pub ticket: Vec<u8>,
    pub ticket_id: [u8; 16],
    pub session: u64,
}

impl Player {
    pub fn new(device_seed: u8, resume_seed: u8) -> Self {
        Self {
            device: key(device_seed),
            resume: key(resume_seed),
            ticket: Vec::new(),
            ticket_id: [0; 16],
            session: 0,
        }
    }

    pub fn join_body(&self, nonce: &[u8; 32]) -> Value {
        let rk = self.resume.verifying_key().to_bytes();
        let msg = device_key_message(&AuthNonce(*nonce), WORLD, &rk);
        let mut proof = self.device.verifying_key().to_bytes().to_vec();
        proof.extend_from_slice(&self.device.sign(&msg).to_bytes());
        json!({
            "provider": "device-key",
            "proof": b64(&proof),
            "nonce": b64(nonce),
            "resume_key": b64(&rk),
            "build": BUILD,
        })
    }

    /// The `/resume` body moving to `next`, signed by the current resume key.
    pub fn resume_body(&self, nonce: &[u8; 32], next: &SigningKey) -> Value {
        let next_key = next.verifying_key().to_bytes();
        let msg = resume_message(&self.ticket_id, WORLD, &AuthNonce(*nonce), &next_key);
        json!({
            "ticket": b64(&self.ticket),
            "next_key": b64(&next_key),
            "nonce": b64(nonce),
            "signature": b64(&self.resume.sign(&msg).to_bytes()),
        })
    }

    /// Adopts an admission or resumption body (and `next` as the resume key, if given).
    pub fn adopt(&mut self, body: &Value, next: Option<SigningKey>) {
        self.ticket = unb64(&body["resume_ticket"]);
        self.ticket_id = unb64(&body["ticket_id"]).try_into().unwrap();
        self.session = body["session"].as_u64().unwrap();
        if let Some(n) = next {
            self.resume = n;
        }
    }

    /// Nonce, join, expect admission.
    pub async fn join(&mut self, c: &mut Https) -> Reply {
        let n = c.nonce("/v1/join/nonce").await;
        let r = c.post("/v1/join", &self.join_body(&n)).await;
        assert_eq!(r.status, StatusCode::OK, "{r:?}");
        assert_eq!(r.body["status"], "admitted");
        self.adopt(&r.body, None);
        r
    }
}
