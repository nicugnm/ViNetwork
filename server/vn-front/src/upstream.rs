// SPDX-License-Identifier: MIT OR Apache-2.0
//! The seam between `front` and `auth` (contracts §3.1: `front` "forwards parsed requests"; B2: `front` never
//! links `auth`).
//!
//! `front` parses and bounds each HTTPS request into one of these plain, transport-independent values and hands it
//! to an [`AuthUpstream`]; the integrator (`vn-server`) implements the trait: a direct call into `vn_auth::FrontApi`
//! in the dev profile, a bus request to the `auth` child in the production layout. Every field is untrusted again
//! at `auth` (`front` is edge domain, TMR-6).

use core::future::Future;
use core::pin::Pin;
use std::net::IpAddr;
use std::time::Duration;

/// A boxed, sendable future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Request metadata `front` adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardMeta {
    /// The client address as `front` saw it (the TCP peer; behind a web relay the PROXY v2 address, TODO(M3)).
    pub peer: IpAddr,
}

/// What a nonce is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceKind {
    /// `/join` identity proofs (J1).
    Join,
    /// `/resume` proofs of possession (T5).
    Resume,
}

/// A parsed `/join` body.
#[derive(Clone, PartialEq, Eq)]
pub struct ForwardedJoin {
    /// Identity provider id.
    pub provider: String,
    /// The provider-specific proof (device-key signature, OIDC ID token, ...).
    pub proof: Vec<u8>,
    /// The single-use `auth` nonce the proof is bound to.
    pub nonce: [u8; 32],
    /// The session's Ed25519 resume public key (T5).
    pub resume_key: [u8; 32],
    /// Client build.
    pub build: String,
}

impl core::fmt::Debug for ForwardedJoin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ForwardedJoin")
            .field("provider", &self.provider)
            .field("proof_len", &self.proof.len())
            .field("build", &self.build)
            .finish_non_exhaustive()
    }
}

/// A parsed `/resume` body (T5: no resume secret, only public values and a signature).
#[derive(Clone, PartialEq, Eq)]
pub struct ForwardedResume {
    /// The sealed resume ticket.
    pub ticket: Vec<u8>,
    /// The next resume public key.
    pub next_key: [u8; 32],
    /// The single-use `auth` resume nonce.
    pub nonce: [u8; 32],
    /// Signature by the current resume key over (ticket_id ‖ WorldId ‖ nonce ‖ next key).
    pub signature: [u8; 64],
}

impl core::fmt::Debug for ForwardedResume {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ForwardedResume")
            .field("ticket_len", &self.ticket.len())
            .finish_non_exhaustive()
    }
}

/// A fresh nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuedNonce {
    /// The nonce.
    pub value: [u8; 32],
    /// Its lifetime.
    pub expires_in: Duration,
}

/// An admitted join or a completed resume.
#[derive(Clone, PartialEq, Eq)]
pub struct Admission {
    /// SessionId (< 2^53).
    pub session: u64,
    /// PlayerId (< 2^53).
    pub player: u64,
    /// The 2048-byte netcode connect token.
    pub connect_token: Vec<u8>,
    /// The resume ticket (opaque).
    pub resume_ticket: Vec<u8>,
    /// The ticket's id (signed at the next `/resume`).
    pub ticket_id: [u8; 16],
    /// Ticket expiry, Unix milliseconds.
    pub ticket_expires_ms: u64,
}

impl core::fmt::Debug for Admission {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Admission")
            .field("session", &self.session)
            .field("player", &self.player)
            .finish_non_exhaustive()
    }
}

/// What a deferred join shows meanwhile (J3, J4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// Checks running.
    Checking,
    /// The owner hook deferred the join with a plain-text message (≤512 B).
    Deferred(String),
    /// Waiting for a slot in a full world.
    Waitlisted {
        /// 1-based position.
        position: u32,
    },
}

/// A refusal as the client sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The wire reason (`bad_request`, `rate_limited`, `nonce`, `identity`, `world_full`, `denied`, `retry`,
    /// `refused`, `unavailable`).
    pub reason: String,
    /// The owner's or framework's plain-text message, if any.
    pub message: Option<String>,
    /// Retry hint.
    pub retry_after: Option<Duration>,
}

/// The answer to `/join` and `/join/poll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinReply {
    /// Admitted.
    Admitted(Admission),
    /// Still running: poll with the id.
    Pending {
        /// The 128-bit join id.
        join_id: [u8; 16],
        /// Current progress.
        progress: Progress,
    },
    /// Denied at login.
    Denied(Refusal),
    /// Unknown (or already collected) join id.
    UnknownJoin,
}

/// The answer to `/resume`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeReply {
    /// Resumed: a fresh token for the same session and the next ticket.
    Resumed(Admission),
    /// Refused (the client goes through `/join`).
    Denied(Refusal),
}

/// `auth` could not be reached or answered nothing usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("auth upstream unavailable: {0}")]
pub struct UpstreamError(pub String);

/// What `front` forwards to (implemented by the integrator).
pub trait AuthUpstream: Send + Sync + 'static {
    /// A fresh single-use nonce.
    fn nonce(
        &self,
        meta: ForwardMeta,
        kind: NonceKind,
    ) -> BoxFuture<'_, Result<IssuedNonce, UpstreamError>>;
    /// Starts a join; waits at most `wait` before answering pending.
    fn join(
        &self,
        meta: ForwardMeta,
        req: ForwardedJoin,
        wait: Duration,
    ) -> BoxFuture<'_, Result<JoinReply, UpstreamError>>;
    /// Polls a pending join; waits at most `wait` for a change.
    fn poll(
        &self,
        meta: ForwardMeta,
        join_id: [u8; 16],
        wait: Duration,
    ) -> BoxFuture<'_, Result<JoinReply, UpstreamError>>;
    /// Resumes a session.
    fn resume(
        &self,
        meta: ForwardMeta,
        req: ForwardedResume,
    ) -> BoxFuture<'_, Result<ResumeReply, UpstreamError>>;
    /// The current signed receipt key set (contracts P6: the bytes `vn_receipt::KeySet::sign` produces, verified by
    /// owner backends against the world's attestation root). Default: not served.
    fn receipt_keys(&self) -> BoxFuture<'_, Result<Vec<u8>, UpstreamError>> {
        Box::pin(async { Err(UpstreamError("receipt key set not served".into())) })
    }
}
