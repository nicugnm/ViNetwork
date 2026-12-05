// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-front: internet HTTPS for `/join` and `/resume`
//!
//! The `front` edge role (contracts rev 3 §3.1: "internet HTTPS for `auth` and `assets`: TLS, framing, size caps;
//! forwards parsed requests"; holds only its HTTPS keys). It terminates TLS (rustls, ring provider, TLS 1.3),
//! bounds every connection and request, parses the JSON bodies into plain values and forwards them to `auth`
//! through the [`AuthUpstream`] seam. It decides nothing: `auth` re-validates every field (`front` is edge domain
//! and assumed compromisable, threat model T-34 / TMR-6).
//!
//! | Module | What | Governing text |
//! |---|---|---|
//! | [`server`] | the HTTPS listener, routing, connection and request caps, forwarding deadlines | §3.1, §5.15, ADR-0002 §D2.6 |
//! | [`api`] | strict JSON request parsing and response rendering | J1, J2, J4, T5, FZ-16 |
//! | [`upstream`] | the parsed values and the [`AuthUpstream`] trait the integrator implements | §3.1, B2 |
//! | [`tls`] | rustls configuration, PEM loading, the replaceable certificate | T11 |
//! | [`rate`] | the per-source request limiter (IPv4 address, IPv6 /64) | §5.15 |
//! | [`limits`] | every cap, with `[INVENTED]` defaults | — |
//!
//! ## HTTPS API (all `POST`, JSON, `Content-Type: application/json` on bodies)
//!
//! | Route | Body | Success |
//! |---|---|---|
//! | `/v1/join/nonce` | none | `200 {nonce, expires_in_ms}` (J1 single-use nonce) |
//! | `/v1/join` | `{provider, proof, nonce, resume_key, build}` | `200 {status: "admitted", session, player, connect_token, resume_ticket, ticket_id, ticket_expires_ms}` or `202 {status: "pending", join_id, progress, poll_after_ms}` |
//! | `/v1/join/poll` | `{join_id}` | as `/v1/join` |
//! | `/v1/resume/nonce` | none | `200 {nonce, expires_in_ms}` (T5 single-use nonce) |
//! | `/v1/resume` | `{ticket, next_key, nonce, signature}` | `200 {status: "resumed", …}` as an admission |
//!
//! Binary fields are base64url without padding. Refusals are `{status: "denied", reason, message?,
//! retry_after_ms?}` with a matching status code and `Retry-After` (J4 `world_full` answers 503 with a retry
//! hint); `front`'s own refusals are `{status: "error", reason}`.
//!
//! **Proof-of-possession resume (T5).** `/resume` carries only the sealed ticket, the next resume *public* key,
//! the single-use `auth` nonce and an Ed25519 signature by the current resume key over
//! `(ticket_id ‖ WorldId ‖ nonce ‖ next key)`. No resume secret ever crosses `front`, and `front` cannot substitute
//! the next key (the signature covers it). **Deferral (J3, J4)** is answered at login: a deferred or wait-listed
//! join answers `202 pending` and the client long-polls `/v1/join/poll`; nothing waits in-world (J2).
//!
//! ## Role API for the integrator (`vn-server`)
//!
//! 1. Implement [`AuthUpstream`]: in the dev profile a direct call into `vn_auth::FrontApi` (the reference adapter
//!    is `tests/common/mod.rs`); in the production layout a bus request to the `auth` child (`TODO(M2)`: bus
//!    catalogue entries, NEEDS network-architect).
//! 2. Load the certificate from `secrets/front/` with [`tls::load_pem`] (ACME DNS-01 or operator PKI, T11).
//! 3. [`Front::new`], then [`Front::serve`] on a bound (or inherited) listener with a shutdown channel; replace
//!    the certificate on renewal with [`Front::set_certificate`]; read [`Front::stats`] for metrics.
//!
//! Dependencies (B2): `front` links no other role; `vn-auth` is a dev-only edge for the end-to-end tests.
//!
//! TODO(M3): PROXY v2 from web-pool relay streams (T11, FZ-17), per-carrying-relay `/join` caps, serving `assets`.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]
#![warn(missing_docs)]

pub mod api;
pub mod limits;
pub mod proxy;
pub mod rate;
pub mod server;
pub mod tls;
pub mod upstream;

use std::io;
use std::sync::Arc;

use rustls::sign::CertifiedKey;
use tokio::net::TcpListener;
use tokio::sync::watch;

pub use limits::FrontLimits;
pub use server::{FrontConfig, FrontServer, FrontStats, Route};
pub use tls::{CertResolver, TlsError};
pub use upstream::{
    Admission, AuthUpstream, BoxFuture, ForwardMeta, ForwardedJoin, ForwardedResume, IssuedNonce,
    JoinReply, NonceKind, Progress, Refusal, ResumeReply, UpstreamError,
};

/// The `front` role: one HTTPS listener in front of `auth`.
pub struct Front {
    server: Arc<FrontServer>,
    certs: Arc<CertResolver>,
}

impl core::fmt::Debug for Front {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Front")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl Front {
    /// A front presenting `cert` and forwarding to `upstream`.
    pub fn new(
        cfg: FrontConfig,
        cert: CertifiedKey,
        upstream: Arc<dyn AuthUpstream>,
    ) -> Result<Self, TlsError> {
        let certs = Arc::new(CertResolver::new(cert));
        let tls = tls::server_config(certs.clone())?;
        Ok(Self {
            server: Arc::new(FrontServer::new(upstream, tls, cfg)),
            certs,
        })
    }

    /// Serves `listener` until `shutdown` turns true (or its sender is dropped), then drains open connections
    /// (at most [`server::DRAIN_GRACE`]).
    pub async fn serve(
        &self,
        listener: TcpListener,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        self.server.clone().serve(listener, shutdown).await
    }

    /// Replaces the certificate (renewal); new handshakes present it.
    pub fn set_certificate(&self, cert: CertifiedKey) {
        self.certs.set(cert);
    }

    /// Counters for metrics.
    pub fn stats(&self) -> &Arc<FrontStats> {
        self.server.stats()
    }

    /// The server.
    pub fn server(&self) -> &Arc<FrontServer> {
        &self.server
    }
}
