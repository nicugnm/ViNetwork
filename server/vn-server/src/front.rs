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
//! `JoinService`'s; the session lifecycle on the bus (records, linger, quarantine) stays `crate::roles::auth`'s.
//!
//! **Scope `[INVENTED]` (until the bus carries `front` → `auth` requests and the gateway key set, NEEDS):** the
//! one-process layout only (front, auth and the edge share `JoinService` in memory); the connect-token key the
//! edge accepts is the one current at start (keys rotate daily, `vn_auth::keys::RotationPolicy::CONNECT_TOKEN`);
//! a dev certificate per run unless `secrets/front/chain.pem` and `secrets/front/key.pem` exist; no J3/J4 owner
//! hooks (the script binding of `connection.request` is not wired); JoinService SessionIds start at
//! [`SESSION_FLOOR`] so they never collide with dev-token sessions.
//!
//! The dev certificate's CA is written to `run/dev/front-ca.pem` and the origin to `run/dev/front.origin`.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use vn_auth::hook::{JoinProgress, Message};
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

/// The reference `AuthUpstream` mapping (`server/vn-front/tests/common/mod.rs`): `front`'s parsed values in,
/// `auth`'s outcomes out. `front` and `auth` may not link each other (B2), so the integrator carries it.
pub struct AuthAdapter {
    /// `auth`'s front API.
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

/// A running front.
pub struct RunningFront {
    /// `auth`'s join service (the edge accepts its connect-token key; `auth` checks binds with it).
    pub join: Arc<JoinService>,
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
    /// Stop.
    pub stop: watch::Receiver<bool>,
}

/// Builds `JoinService` with the world's providers, starts `front` on `bind`, and ticks both every second.
pub async fn start(s: FrontStart<'_>) -> anyhow::Result<RunningFront> {
    let profile = if s.dev {
        vn_auth::Profile::Dev
    } else {
        vn_auth::Profile::Production
    };
    let clock: Arc<dyn vn_auth::clock::Clock> = Arc::new(vn_auth::clock::SystemClock);
    let secrets_front = s.world_dir.join("secrets").join("front");
    let read_file = |p: &str| -> Result<Vec<u8>, String> {
        // Owner key sets live in `secrets/front/` (TODO(M2): `secrets/auth/` once auth is its own child here).
        if p.contains("..") || p.starts_with('/') {
            return Err(format!(
                "{p}: must be a relative path inside secrets/front/"
            ));
        }
        let path = secrets_front.join(p);
        let meta = std::fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.len() > vn_auth::oidc::MAX_JWKS_BYTES as u64 {
            return Err(format!("{}: too large", path.display()));
        }
        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let providers = s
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
        directory: Arc::new(
            MemoryDirectory::ephemeral(MAX_ACCOUNTS)
                .map_err(|e| anyhow::anyhow!("identity directory: {e}"))?,
        ),
        addresses: Arc::new(vn_auth::join::StaticAddresses(vec![(s.edge, s.edge)])),
        hook: None,
        waitlist_hook: None,
        session_floor: SESSION_FLOOR,
    };
    let join = Arc::new(
        JoinService::new(JoinConfig::new(s.world, profile), deps)
            .map_err(|e| anyhow::anyhow!("join service: {e}"))?,
    );
    let api = Arc::new(FrontApi::new(join.clone(), FrontApiConfig::default()));
    let (chain, key, dev_ca_pem) = match (
        std::fs::read(secrets_front.join("chain.pem")),
        std::fs::read(secrets_front.join("key.pem")),
    ) {
        (Ok(c), Ok(k)) => (c, k, None),
        _ if s.dev => {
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
        Front::new(
            FrontConfig::default(),
            cert,
            Arc::new(AuthAdapter { api: api.clone() }),
        )
        .map_err(|e| anyhow::anyhow!("front: {e}"))?,
    );
    let listener = tokio::net::TcpListener::bind(s.bind).await?;
    let mut addr = listener.local_addr()?;
    {
        let f = front.clone();
        let stop = s.stop.clone();
        tokio::spawn(async move {
            if let Err(e) = f.serve(listener, stop).await {
                tracing::error!(error = %e, "front failed");
            }
        });
    }
    {
        let (join, api, mut stop) = (join.clone(), api.clone(), s.stop.clone());
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = iv.tick() => {}
                    _ = stop.changed() => {}
                }
                if *stop.borrow() {
                    break;
                }
                let _ = join.tick();
                let _ = api.tick();
                // The bus lifecycle is `crate::roles::auth`'s: JoinService's own records are not published.
                let _ = join.drain_effects();
            }
        });
    }
    if addr.ip().is_unspecified() {
        addr.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    let origin = format!("https://{addr}");
    if let Some(ca) = &dev_ca_pem {
        let dev = s.world_dir.join("run").join("dev");
        crate::assets::write_public(&dev.join("front-ca.pem"), ca.as_bytes())?;
        crate::assets::write_public(&dev.join("front.origin"), format!("{origin}\n").as_bytes())?;
    }
    tracing::info!(%origin, providers = ?s.identity, "front serving /join and /resume (HTTPS)");
    Ok(RunningFront {
        join,
        addr,
        origin,
        dev_ca_pem,
        front,
    })
}

/// The connect-token key the edge must accept for `JoinService`'s tokens (the newest of its accept set).
pub fn edge_token_key(join: &JoinService) -> Option<[u8; 32]> {
    join.gateway_key_set()
        .into_iter()
        .max_by_key(|(g, _)| g.0)
        .map(|(_, k)| *k)
}
