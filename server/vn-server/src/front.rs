// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `/join` front in the live world (M2: contracts §3.1 `front`, §5.20 J1-J4, T5): `vn_front::Front` (HTTPS) in
//! front of `vn_auth::JoinService` with the world's identity providers (`[identity]`, `vn_auth::IdentitySection`).
//!
//! ```toml
//! [front]
//! bind = "127.0.0.1:47443"   # TCP; loopback unless the dev profile runs with `--lan`
//!
//! [identity]                 # optional; default: device-key on (and the dev loopback provider in dev)
//! device_key = true
//! ```
//!
//! **Flow.** A client asks `front` for a join nonce, proves its identity (`device-key`, `oidc`, dev loopback), and
//! gets a connect token, its SessionId and PlayerId and a resume ticket (`vn_front` documents the JSON). The token is
//! sealed with `JoinService`'s connect-token key, which the edge accepts next to the dev token key. When the client
//! connects, the edge recovers the token's private MAC from the client's connection request
//! (`crate::edge`: the MAC is the AEAD tag of the private part, which vn-net does not surface yet) and `auth`
//! checks it with the Hello build against the `/join` record (`JoinService::session_bind`, T4). The PlayerId is
//! `JoinService`'s; `auth` publishes its session effects (records, evictions: W3secu-1, `crate::roles::auth`).
//!
//! **Layouts.**
//! - *One process* ([`start`]): `front`, `auth` and the edge share `JoinService` in memory; `front` calls it through
//!   [`AuthAdapter`].
//! - *Production child layout*: `front` is its own edge-domain child (`crate::plan::ChildKind::Front`, not on the
//!   bus). `auth` builds `JoinService` ([`child_api`]) and answers `front` over the auth lane ([`LaneUpstream`],
//!   `crate::lane`); the edge gets the connect-token keys over its own lane. `front`'s listener is bound before its
//!   sandbox closes TCP binds; a public front listens only after `GoPublic` (TD4).
//!
//! **Scope `[INVENTED]`.** Connect-token keys rotate daily (T3); `auth` sends its accept set (current, prepared,
//! previous) to every gateway on each rotation step and the edge replaces the transport's keys at run time
//! (W6code-9). Within one world boot `auth` carries `JoinService` (sessions, key rings) across its own restarts in its
//! snapshot (W6code-7); PlayerIds and AccountIds derive from the persisted `secrets/auth/k_pid` (W6code-8). A dev
//! certificate per run unless
//! `secrets/front/chain.pem` and `secrets/front/key.pem` exist. JoinService SessionIds start at [`SESSION_FLOOR`] so
//! they never collide with dev-token sessions. OIDC `file` key sets are read from `secrets/front/` (one process) or
//! `secrets/auth/` (child layout).
//!
//! The dev certificate's CA is written to `run/front/front-ca.pem` and the origin to `run/front/front.origin`
//! (the one-process layout also keeps the earlier `run/dev/` copies).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use vn_auth::hook::{ConnectionHook, JoinProgress, Message};
use vn_auth::nonce::{AuthNonce, NONCE_TTL};
use vn_auth::{
    FrontApi, FrontApiConfig, FrontJoinReply, IdentityBuild, IdentitySection, JoinConfig, JoinDeps,
    JoinOutcome, JoinRequest, JoinService, MemoryDirectory, ResumeOutcome, ResumeRequest,
};
use vn_front::{
    Admission, AuthUpstream, BoxFuture, ForwardMeta, ForwardedJoin, ForwardedResume, Front,
    FrontConfig, IssuedNonce, JoinReply, NonceKind, Progress, Refusal, ResumeReply, UpstreamError,
};
use vn_types::{UnixMillis, WorldId};

use crate::lane::{FrontAnswer, FrontCall, LaneMsg};

/// First SessionId `JoinService` issues here `[INVENTED]` (dev tokens use small ids).
pub const SESSION_FLOOR: u64 = 1 << 40;
/// Most accounts the in-memory identity directory holds `[INVENTED]` (`TODO(M2)`: the store-backed directory).
pub const MAX_ACCOUNTS: usize = 100_000;

/// `[front]` of `world.toml`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FrontSection {
    /// TCP bind (`host:port`); empty: no front.
    pub bind: String,
}

/// What `auth` and `front` children need of `[front]` and `[identity]` (in their `ChildSpec`; core children
/// cannot read `world.toml` once sandboxed).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontChildSpec {
    /// `[front] bind`.
    pub bind: String,
    /// `[identity]`.
    pub identity: IdentitySection,
}

/// The owner's J3/J4 handlers bound to `JoinService` (`crate::hooks`; `None`: no handler configured).
#[derive(Clone, Default)]
pub struct OwnerHooks {
    /// `connection.request` (J3).
    pub request: Option<Arc<dyn ConnectionHook>>,
    /// `connection.waitlist` (J4).
    pub waitlist: Option<Arc<dyn vn_auth::WaitlistHook>>,
}

impl core::fmt::Debug for OwnerHooks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnerHooks")
            .field("request", &self.request.is_some())
            .field("waitlist", &self.waitlist.is_some())
            .finish()
    }
}

/// The reference `AuthUpstream` mapping (`server/vn-front/tests/common/mod.rs`): `front`'s parsed values in,
/// `auth`'s outcomes out. `front` and `auth` may not link each other (B2), so the integrator carries it.
pub struct AuthAdapter {
    /// `auth`'s front API.
    pub api: Arc<FrontApi>,
    /// The signed receipt key set (P6, `GET /v1/receipt-keys`), if `auth` signs one.
    pub receipt_keys: Option<ReceiptKeys>,
}

/// Where the front reads the current signed receipt key set from (the one-process layout: `auth`'s state).
pub type ReceiptKeys = Arc<dyn Fn() -> Option<Vec<u8>> + Send + Sync>;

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

/// Maps `auth`'s join reply to `front`'s.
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

/// Maps `auth`'s resume outcome to `front`'s.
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
    fn receipt_keys(&self) -> BoxFuture<'_, Result<Vec<u8>, UpstreamError>> {
        let r = self
            .receipt_keys
            .as_ref()
            .and_then(|f| f())
            .ok_or_else(|| unavailable("no receipt key set"));
        Box::pin(async move { r })
    }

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

// ---- front → auth over the auth lane (production child layout) -----------------------------------------------

/// Requests waiting for `auth`'s answer on a lane, at most `[INVENTED]` (the front caps connections itself).
pub const MAX_LANE_CALLS: usize = 4096;
/// Extra time over a request's own wait before `front` gives up on `auth` `[INVENTED]`.
const CALL_SLACK: Duration = Duration::from_secs(5);

type Pending = HashMap<u64, (u64, oneshot::Sender<FrontAnswer>)>;

struct LaneState {
    /// The current lane to `auth` and its generation (a restarted `auth` gets a new lane).
    tx: Mutex<Option<(u64, crate::lane::LaneTx)>>,
    pending: Mutex<Pending>,
    next_id: AtomicU64,
    next_gen: AtomicU64,
}

/// `front`'s `AuthUpstream` over the auth lane: every request becomes a [`LaneMsg::Call`]; `auth` re-checks it
/// (`crate::roles::auth::answer_front`). Bounded ([`MAX_LANE_CALLS`]); a request whose lane closes, or that `auth`
/// does not answer in time, fails as `UpstreamError` (front answers 503).
#[derive(Clone)]
pub struct LaneUpstream {
    s: Arc<LaneState>,
}

impl Default for LaneUpstream {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for LaneUpstream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LaneUpstream")
            .field("pending", &self.pending())
            .finish_non_exhaustive()
    }
}

fn unavailable(why: impl Into<String>) -> UpstreamError {
    UpstreamError(why.into())
}

impl LaneUpstream {
    /// No lane yet (requests fail until [`LaneUpstream::attach`]).
    pub fn new() -> Self {
        Self {
            s: Arc::new(LaneState {
                tx: Mutex::new(None),
                pending: Mutex::new(HashMap::new()),
                next_id: AtomicU64::new(1),
                next_gen: AtomicU64::new(1),
            }),
        }
    }

    /// Requests waiting for an answer.
    pub fn pending(&self) -> usize {
        self.s
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Uses `lane` from now on (a new `auth`); requests waiting on the previous lane fail.
    pub fn attach(&self, lane: crate::lane::Lane) {
        let generation = self.s.next_gen.fetch_add(1, Ordering::Relaxed);
        let crate::lane::Lane { tx, mut rx, .. } = lane;
        *self.s.tx.lock().unwrap_or_else(PoisonError::into_inner) = Some((generation, tx));
        self.fail_others(generation);
        let s = self.s.clone();
        tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                match m {
                    LaneMsg::Reply { id, reply } => {
                        let waiter = s
                            .pending
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&id);
                        match waiter {
                            Some((g, w)) if g == generation => {
                                let _ = w.send(reply);
                            }
                            // An answer to another lane's request id (a confused or hostile peer): dropped.
                            Some(other) => {
                                s.pending
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .insert(id, other);
                            }
                            None => {}
                        }
                    }
                    other => tracing::debug!(msg = ?other, "front: unexpected lane message"),
                }
            }
            tracing::info!("front: auth lane closed");
            let mut tx = s.tx.lock().unwrap_or_else(PoisonError::into_inner);
            if tx.as_ref().is_some_and(|(g, _)| *g == generation) {
                *tx = None;
            }
            drop(tx);
            s.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|_, (g, _)| *g != generation);
        });
    }

    fn fail_others(&self, generation: u64) {
        self.s
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, (g, _)| *g == generation);
    }

    /// One request; waits at most `wait` plus a slack for `auth`'s answer.
    pub async fn call(
        &self,
        call: FrontCall,
        wait: Duration,
    ) -> Result<FrontAnswer, UpstreamError> {
        let Some((generation, tx)) = self
            .s
            .tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return Err(unavailable("auth unavailable"));
        };
        let id = self.s.next_id.fetch_add(1, Ordering::Relaxed);
        let (w, r) = oneshot::channel();
        {
            let mut p = self
                .s
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if p.len() >= MAX_LANE_CALLS {
                return Err(unavailable("auth busy"));
            }
            p.insert(id, (generation, w));
        }
        if tx.send(&LaneMsg::Call { id, call }).is_err() {
            self.s
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&id);
            return Err(unavailable("auth unavailable"));
        }
        match tokio::time::timeout(wait.saturating_add(CALL_SLACK), r).await {
            Ok(Ok(FrontAnswer::Unavailable { why })) => {
                Err(unavailable(crate::lane::short_text(&why)))
            }
            Ok(Ok(a)) => Ok(a),
            Ok(Err(_)) => Err(unavailable("auth went away")),
            Err(_) => {
                self.s
                    .pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id);
                Err(unavailable("auth did not answer"))
            }
        }
    }
}

fn join_reply(a: FrontAnswer) -> Result<JoinReply, UpstreamError> {
    a.to_join()
        .ok_or_else(|| unavailable("unexpected answer from auth"))
}

impl AuthUpstream for LaneUpstream {
    fn receipt_keys(&self) -> BoxFuture<'_, Result<Vec<u8>, UpstreamError>> {
        Box::pin(async move {
            match self.call(FrontCall::ReceiptKeys, Duration::ZERO).await? {
                FrontAnswer::ReceiptKeys { signed } => Ok(signed),
                _ => Err(unavailable("unexpected answer from auth")),
            }
        })
    }

    fn nonce(
        &self,
        meta: ForwardMeta,
        kind: NonceKind,
    ) -> BoxFuture<'_, Result<IssuedNonce, UpstreamError>> {
        Box::pin(async move {
            let call = FrontCall::Nonce {
                peer: meta.peer,
                resume: kind == NonceKind::Resume,
            };
            match self.call(call, Duration::ZERO).await? {
                FrontAnswer::Nonce { value, expires_ms } => Ok(IssuedNonce {
                    value: <[u8; 32]>::try_from(value.as_slice())
                        .map_err(|_| unavailable("bad nonce from auth"))?,
                    expires_in: Duration::from_millis(expires_ms).min(NONCE_TTL),
                }),
                _ => Err(unavailable("unexpected answer from auth")),
            }
        })
    }

    fn join(
        &self,
        meta: ForwardMeta,
        req: ForwardedJoin,
        wait: Duration,
    ) -> BoxFuture<'_, Result<JoinReply, UpstreamError>> {
        Box::pin(async move {
            let wait = wait.min(crate::lane::MAX_WAIT);
            join_reply(
                self.call(FrontCall::join(meta.peer, &req, wait), wait)
                    .await?,
            )
        })
    }

    fn poll(
        &self,
        meta: ForwardMeta,
        join_id: [u8; 16],
        wait: Duration,
    ) -> BoxFuture<'_, Result<JoinReply, UpstreamError>> {
        Box::pin(async move {
            let wait = wait.min(crate::lane::MAX_WAIT);
            let call = FrontCall::Poll {
                peer: meta.peer,
                join_id: join_id.to_vec(),
                wait_ms: u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            };
            join_reply(self.call(call, wait).await?)
        })
    }

    fn resume(
        &self,
        meta: ForwardMeta,
        req: ForwardedResume,
    ) -> BoxFuture<'_, Result<ResumeReply, UpstreamError>> {
        Box::pin(async move {
            self.call(FrontCall::resume(meta.peer, &req), Duration::ZERO)
                .await?
                .to_resume()
                .ok_or_else(|| unavailable("unexpected answer from auth"))
        })
    }
}

// ---- JoinService (auth) ---------------------------------------------------------------------------------------

/// What [`join_service`] needs.
pub struct JoinBuild<'a> {
    /// The world.
    pub world: WorldId,
    /// Dev profile.
    pub dev: bool,
    /// `[identity]`.
    pub identity: &'a IdentitySection,
    /// Where OIDC `file` key sets are read from (`secrets/front/` or `secrets/auth/`).
    pub key_sets: &'a Path,
    /// `auth`'s secrets directory (`secrets/auth/`): the persisted PlayerId key `k_pid` (W6code-8).
    pub auth_secrets: &'a Path,
    /// The edge's client address (written into connect tokens).
    pub edge: SocketAddr,
    /// The owner's J3/J4 handlers.
    pub hooks: OwnerHooks,
    /// The service's state of this world boot, carried over an `auth` restart (W6code-7); `None`: a fresh service
    /// (fresh key rings, no session).
    pub restore: Option<vn_auth::JoinState>,
    /// SessionIds start above this (a restore's floor, `crate::backup::session_floor`; 0: none).
    pub session_floor: u64,
    /// `[connection] fail = "open"`: a failed configured hook admits (J3; default closed: deny with retry).
    pub fail_open: bool,
}

/// The world's persisted PlayerId key `secrets/auth/k_pid` (created on first use, 0600; ADR-0008 §D3), so PlayerIds
/// and AccountIds are stable across `auth` restarts and world starts (W6code-8).
pub fn player_id_key(
    auth_secrets: &Path,
) -> anyhow::Result<vn_auth::keys::Key<vn_auth::keys::PlayerIdKey>> {
    let enforcement = if cfg!(unix) {
        vn_auth::secrets::Enforcement::Strict
    } else {
        vn_auth::secrets::Enforcement::DevUnchecked
    };
    vn_auth::secrets::AuthSecrets::open(auth_secrets, enforcement)
        .and_then(|s| {
            s.load_or_create_key::<vn_auth::keys::PlayerIdKey>(vn_auth::secrets::K_PID_FILE)
        })
        .map_err(|e| anyhow::anyhow!("PlayerId key: {e}"))
}

/// Builds `auth`'s `JoinService` with the world's providers and its `FrontApi`.
pub fn join_service(b: JoinBuild<'_>) -> anyhow::Result<(Arc<JoinService>, Arc<FrontApi>)> {
    let profile = if b.dev {
        vn_auth::Profile::Dev
    } else {
        vn_auth::Profile::Production
    };
    let clock: Arc<dyn vn_auth::clock::Clock> = Arc::new(vn_auth::clock::SystemClock);
    let dir = b.key_sets.to_path_buf();
    let read_file = |p: &str| -> Result<Vec<u8>, String> {
        if p.contains("..") || p.starts_with('/') {
            return Err(format!(
                "{p}: must be a relative path inside {}",
                dir.display()
            ));
        }
        let path = dir.join(p);
        let meta = std::fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.len() > vn_auth::oidc::MAX_JWKS_BYTES as u64 {
            return Err(format!("{}: too large", path.display()));
        }
        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let providers = b
        .identity
        .build(&IdentityBuild {
            profile,
            clock: clock.clone(),
            // TODO(M2): `HttpsFetcher` over vn-egress (needs a framework principal there, NEEDS).
            fetcher: None,
            cache: vn_auth::JwksCachePolicy::default(),
            read_file: &read_file,
        })
        .map_err(|e| anyhow::anyhow!("[identity]: {e}"))?;
    let deps = JoinDeps {
        clock,
        providers,
        directory: Arc::new(MemoryDirectory::new(
            player_id_key(b.auth_secrets)?,
            MAX_ACCOUNTS,
        )),
        addresses: Arc::new(vn_auth::join::StaticAddresses(vec![(b.edge, b.edge)])),
        hook: b.hooks.request,
        waitlist_hook: b.hooks.waitlist,
        session_floor: SESSION_FLOOR.max(b.session_floor),
    };
    let mut cfg = JoinConfig::new(b.world, profile);
    if b.fail_open {
        cfg.hook.fail = vn_auth::FailPolicy::Open;
    }
    let join = match &b.restore {
        Some(state) => JoinService::restore(cfg, deps, state),
        None => JoinService::new(cfg, deps),
    }
    .map_err(|e| anyhow::anyhow!("join service: {e}"))?;
    let join = Arc::new(join);
    let api = Arc::new(FrontApi::new(join.clone(), FrontApiConfig::default()));
    Ok((join, api))
}

/// `auth`'s `JoinService` in the production child layout, if `[front]` is set. Within one world boot it continues
/// from `restore` (`auth`'s snapshot: sessions, capacity, both key rings; W6code-7); a new boot starts fresh (fresh
/// keys, contracts §5.7). The edge takes the key set at run time (W6code-9), so a restarted `auth` never strands
/// it. Per-boot `connect-token-*.key` files of earlier versions are removed.
#[cfg(unix)]
pub fn child_api(
    world_dir: &Path,
    spec: &crate::child::ChildSpec,
    hooks: OwnerHooks,
    restore: Option<vn_auth::JoinState>,
) -> anyhow::Result<Option<Arc<FrontApi>>> {
    let Some(f) = &spec.front else {
        return Ok(None);
    };
    let secrets = world_dir.join("secrets").join("auth");
    if let Ok(rd) = std::fs::read_dir(&secrets) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("connect-token-") && name.ends_with(".key") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let mut edge: SocketAddr = spec
        .edge_bind
        .parse()
        .map_err(|e| anyhow::anyhow!("edge bind: {e}"))?;
    if edge.ip().is_unspecified() {
        edge.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    let continued = restore.is_some();
    let (_, api) = join_service(JoinBuild {
        world: WorldId::new(spec.world),
        dev: spec.profile == "dev",
        identity: &f.identity,
        key_sets: &secrets,
        auth_secrets: &secrets,
        edge,
        hooks,
        restore,
        session_floor: crate::backup::session_floor(world_dir),
        fail_open: spec
            .resources
            .connection
            .as_ref()
            .is_some_and(crate::hooks::ConnectionSection::fail_open),
    })?;
    tracing::info!(providers = ?f.identity, continued, "auth: join service ready for the front child");
    Ok(Some(api))
}

// ---- the HTTPS front --------------------------------------------------------------------------------------------

/// A running front.
pub struct RunningFront {
    /// `auth`'s join service (one-process layout; the edge accepts its connect-token key).
    pub join: Arc<JoinService>,
    /// `auth`'s front API over `join` (pending joins); `auth` ticks it.
    pub api: Arc<FrontApi>,
    /// Where `front` listens.
    pub addr: SocketAddr,
    /// The HTTPS origin (`https://<addr>`).
    pub origin: String,
    /// The dev CA (PEM), if the certificate is the per-run dev one.
    pub dev_ca_pem: Option<String>,
    /// The `front` role (counters).
    pub front: Arc<Front>,
}

impl core::fmt::Debug for RunningFront {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RunningFront")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// A per-run certificate for `127.0.0.1` / `localhost` from a throw-away CA: (CA PEM, chain PEM, key PEM).
fn dev_certificate() -> anyhow::Result<(String, String, String)> {
    let ca_key = rcgen::KeyPair::generate()?;
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "vn-server dev front CA");
    let ca = ca_params.self_signed(&ca_key)?;
    let leaf_key = rcgen::KeyPair::generate()?;
    let leaf_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])?;
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf = leaf_params.signed_by(&leaf_key, &issuer)?;
    Ok((ca.pem(), leaf.pem(), leaf_key.serialize_pem()))
}

/// A started HTTPS front (either layout).
pub struct ServedFront {
    /// Where it listens.
    pub addr: SocketAddr,
    /// `https://<addr>`.
    pub origin: String,
    /// The dev CA, if the certificate is the per-run dev one.
    pub dev_ca_pem: Option<String>,
    /// Counters.
    pub front: Arc<Front>,
}

/// Serves `front` on `listener` (already listening) with the certificate from `secrets/front/` (or a dev one) and
/// writes the dev CA and origin under `run/front/`.
pub fn serve(
    world_dir: &Path,
    dev: bool,
    listener: tokio::net::TcpListener,
    upstream: Arc<dyn AuthUpstream>,
    stop: watch::Receiver<bool>,
) -> anyhow::Result<ServedFront> {
    let secrets_front = world_dir.join("secrets").join("front");
    let (chain, key, dev_ca_pem) = match (
        std::fs::read(secrets_front.join("chain.pem")),
        std::fs::read(secrets_front.join("key.pem")),
    ) {
        (Ok(c), Ok(k)) => (c, k, None),
        _ if dev => {
            let (ca, chain, key) = dev_certificate()?;
            (chain.into_bytes(), key.into_bytes(), Some(ca))
        }
        _ => anyhow::bail!(
            "[front]: a production front needs secrets/front/chain.pem and secrets/front/key.pem (T11)"
        ),
    };
    let cert =
        vn_front::tls::load_pem(&chain, &key).map_err(|e| anyhow::anyhow!("front TLS: {e}"))?;
    let front = Arc::new(
        Front::new(FrontConfig::default(), cert, upstream)
            .map_err(|e| anyhow::anyhow!("front: {e}"))?,
    );
    let mut addr = listener.local_addr()?;
    {
        let f = front.clone();
        tokio::spawn(async move {
            if let Err(e) = f.serve(listener, stop).await {
                tracing::error!(error = %e, "front failed");
            }
        });
    }
    if addr.ip().is_unspecified() {
        addr.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    let origin = format!("https://{addr}");
    if let Some(ca) = &dev_ca_pem {
        let run = world_dir.join("run").join("front");
        crate::assets::write_public(&run.join("front-ca.pem"), ca.as_bytes())?;
        crate::assets::write_public(&run.join("front.origin"), format!("{origin}\n").as_bytes())?;
    }
    Ok(ServedFront {
        addr,
        origin,
        dev_ca_pem,
        front,
    })
}

/// What [`start`] needs.
pub struct FrontStart<'a> {
    /// The world directory.
    pub world_dir: &'a Path,
    /// The world.
    pub world: WorldId,
    /// Dev profile.
    pub dev: bool,
    /// `[front] bind`.
    pub bind: SocketAddr,
    /// `[identity]`.
    pub identity: &'a IdentitySection,
    /// The edge's client address (written into connect tokens).
    pub edge: SocketAddr,
    /// The owner's J3/J4 handlers.
    pub hooks: OwnerHooks,
    /// The signed receipt key set served on `GET /v1/receipt-keys` (P6).
    pub receipt_keys: Option<ReceiptKeys>,
    /// `[connection] fail = "open"` (J3).
    pub fail_open: bool,
    /// Stop.
    pub stop: watch::Receiver<bool>,
}

/// The one-process layout: builds `JoinService` with the world's providers and starts `front` on `bind`. `auth`
/// ticks the service and publishes its effects (`crate::roles::auth::run`; hand `api` to
/// `AuthState::set_front_api`).
pub async fn start(s: FrontStart<'_>) -> anyhow::Result<RunningFront> {
    let key_sets = s.world_dir.join("secrets").join("front");
    let auth_secrets = s.world_dir.join("secrets").join("auth");
    let (join, api) = join_service(JoinBuild {
        world: s.world,
        dev: s.dev,
        identity: s.identity,
        key_sets: &key_sets,
        auth_secrets: &auth_secrets,
        edge: s.edge,
        hooks: s.hooks,
        restore: None,
        session_floor: crate::backup::session_floor(s.world_dir),
        fail_open: s.fail_open,
    })?;
    let listener = tokio::net::TcpListener::bind(s.bind).await?;
    let served = serve(
        s.world_dir,
        s.dev,
        listener,
        Arc::new(AuthAdapter {
            api: api.clone(),
            receipt_keys: s.receipt_keys.clone(),
        }),
        s.stop.clone(),
    )?;
    if let Some(ca) = &served.dev_ca_pem {
        // The earlier location, kept for tools that read it.
        let dev = s.world_dir.join("run").join("dev");
        crate::assets::write_public(&dev.join("front-ca.pem"), ca.as_bytes())?;
        crate::assets::write_public(
            &dev.join("front.origin"),
            format!("{}\n", served.origin).as_bytes(),
        )?;
    }
    tracing::info!(origin = %served.origin, providers = ?s.identity, "front serving /join and /resume (HTTPS)");
    Ok(RunningFront {
        join,
        api,
        addr: served.addr,
        origin: served.origin,
        dev_ca_pem: served.dev_ca_pem,
        front: served.front,
    })
}

/// The connect-token keys the edge must accept for `JoinService`'s tokens: its whole accept set in its order
/// (current, prepared, previous; W6code-9: never only "the newest", which is the prepared key during the lead).
pub fn edge_token_keys(join: &JoinService) -> Vec<[u8; 32]> {
    join.gateway_key_set()
        .into_iter()
        .take(crate::lane::MAX_TOKEN_KEYS)
        .map(|(_, k)| *k)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// W6code-8 regression: the account directory used a random key per `auth` process (`MemoryDirectory::ephemeral`),
    /// so the same identity got another PlayerId after every `auth` restart and world start. The key is now the
    /// world's `secrets/auth/k_pid` (created once, 0600): the same identity derives the same PlayerId and AccountId in
    /// every process of the world, and other worlds stay unlinkable.
    #[test]
    fn player_ids_derive_from_the_worlds_persisted_key() {
        use vn_auth::accounts::{derive_account_id, derive_player_id};
        let w = tempfile::tempdir().unwrap();
        let dir = w.path().join("secrets").join("auth");
        std::fs::create_dir_all(w.path().join("secrets")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                w.path().join("secrets"),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        let first = player_id_key(&dir).unwrap();
        let again = player_id_key(&dir).unwrap();
        assert_eq!(
            derive_player_id(&first, "device-key", "abc", 0),
            derive_player_id(&again, "device-key", "abc", 0)
        );
        assert_eq!(
            derive_account_id(&first, "device-key", "abc"),
            derive_account_id(&again, "device-key", "abc")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(vn_auth::secrets::K_PID_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let other = tempfile::tempdir().unwrap();
        let other_key = player_id_key(&other.path().join("secrets").join("auth")).unwrap();
        assert_ne!(
            derive_player_id(&first, "device-key", "abc", 0),
            derive_player_id(&other_key, "device-key", "abc", 0)
        );
    }

    #[tokio::test]
    async fn lane_upstream_matches_answers_and_fails_requests_of_a_closed_lane() {
        let up = LaneUpstream::new();
        let peer: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        // No lane: unavailable at once.
        assert!(
            up.call(
                FrontCall::Nonce {
                    peer,
                    resume: false
                },
                Duration::ZERO
            )
            .await
            .is_err()
        );
        let (front_end, mut auth_end) = crate::lane::mem_pair();
        up.attach(front_end);
        let u2 = up.clone();
        let task =
            tokio::spawn(async move { u2.nonce(ForwardMeta { peer }, NonceKind::Join).await });
        let Some(LaneMsg::Call { id, call }) = auth_end.rx.recv().await else {
            panic!("no call");
        };
        assert!(matches!(call, FrontCall::Nonce { resume: false, .. }));
        // A reply to an unknown id is ignored; the right one completes the request.
        auth_end
            .tx
            .send(&LaneMsg::Reply {
                id: id + 1000,
                reply: FrontAnswer::Unavailable { why: "x".into() },
            })
            .unwrap();
        auth_end
            .tx
            .send(&LaneMsg::Reply {
                id,
                reply: FrontAnswer::Nonce {
                    value: vec![7; 32],
                    expires_ms: 1000,
                },
            })
            .unwrap();
        let n = task.await.unwrap().unwrap();
        assert_eq!(n.value, [7; 32]);
        assert_eq!(up.pending(), 0);
        // A request whose lane closes fails (no 25 s wait).
        let u3 = up.clone();
        let task =
            tokio::spawn(async move { u3.nonce(ForwardMeta { peer }, NonceKind::Resume).await });
        let _ = auth_end.rx.recv().await;
        drop(auth_end);
        let r = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert!(r.is_err());
        assert_eq!(up.pending(), 0);
        // Wrong answer kinds are refused, never mis-mapped.
        assert!(
            join_reply(FrontAnswer::Nonce {
                value: vec![],
                expires_ms: 0
            })
            .is_err()
        );
    }
}
