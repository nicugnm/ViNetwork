// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-auth: identity, `/join`, connect tokens and sessions
//!
//! The `auth` core role (contracts rev 3 §3.1: "identity providers, `/join`, connection hooks, tokens, resume,
//! sessions, PlayerIds, issuance, receipt key set"; domain `core`; reachable only via `front`). It reads only
//! `secrets/auth/` (ADR-0001 rev 4 §4 I5).
//!
//! | Module | What | Governing text |
//! |---|---|---|
//! | [`keys`] | key-separation table, purpose-typed keys, staged rotation, `k_gw`/`k_sel` HKDF, relay subsets | §5.7 T3, T6, T7, key table |
//! | [`netcode`] | netcode 1.03 connect tokens, byte-exact with `netcode.c` | ADR-0002 §D1 F1 |
//! | [`token`] | the connect-token issuer, fixed user data (no privileges) | T1, T3, T4, ADR-0002 §D3 |
//! | [`identity`] | `IdentityProvider`, the dev loopback provider, the `device-key` provider | §5.20 J1 |
//! | [`oidc`] | the `oidc` provider: ID-token validation, JWKS (owner-provided or fetched through `egress`) | §5.20 J1 |
//! | [`nonce`] | single-use `auth` nonces (join and resume purposes) | J1, T5 |
//! | [`resume`] | resume tickets, the proof-of-possession message, resume-ticket key rotation | T5, TMR-6 |
//! | [`hook`] | the owner `connection.request` hook: accept / deny / defer with messages, 20 s / 5 min, fail policy | J3, J5 |
//! | [`capacity`] | login-time `world_full` with retry, the `connection.waitlist` hook, reservations | J4, Q-026 |
//! | [`issuance`] | T8 caps (tokens per account, `/join` per account and per IP) | T8 |
//! | [`accounts`] | AccountIds, PlayerId derivation, the identity directory | §2.4, §2.5, ADR-0008 §D3 |
//! | [`session`] | SessionIds, the session table and lifecycle (issued, active, linger, closed), SessionBind | T4, T12 |
//! | [`join`] | the J2 pipeline, `/resume`, session end, the effects outbox | J2, T5 |
//! | [`front`] | what `front` forwards to: nonces, join with deferral polling, resume | §3.1, J2-J4 |
//! | [`config`] | the owner's `[identity]` world-config section and the provider-registry builder | J1 |
//! | [`clock`] | wall clock (system and manual) | — |
//! | [`secrets`] | `secrets/auth/` (0700/0600) for persisted keys | §5.7 *Secrets* |
//!
//! ## Role API for the integrator (`vn-server`)
//!
//! 1. Build a [`JoinService`] ([`JoinConfig`], [`JoinDeps`]: providers — parse the owner's `[identity]` section
//!    as an [`IdentitySection`] and call [`IdentitySection::build`] (built in: [`DeviceKeyProvider`],
//!    [`oidc::OidcProvider`] with a [`oidc::StaticJwks`] or a [`oidc::FetchedJwks`] over an `egress`-backed
//!    [`oidc::HttpsFetcher`]) — the identity directory, the token address plan and the owner hooks), wrap it in a
//!    [`front::FrontApi`] and answer `front`'s forwarded requests with it (`vn_front::AuthUpstream`; the reference
//!    mapping is `server/vn-front/tests/common/mod.rs`).
//! 2. Gateways: answer `SessionBind` with [`JoinService::session_bind`] (the token's 16-byte private MAC and the
//!    Hello build, T4; publish the returned record first; the bus field `token_hmac` is 32 bytes wide, its
//!    encoding of the 16-byte netcode tag is a network-architect NEEDS); on
//!    `SessionClosed` call [`JoinService::session_closed`]; on gateway link loss or a deny-listed gateway node call
//!    [`JoinService::gateway_lost`]; on every message or heartbeat from a gateway call
//!    [`JoinService::gateway_seen`] (the liveness backstop, [`JoinConfig::gateway_ttl`], lingers the sessions of a
//!    gateway not seen for 30 s). Implement the bus `SessionView` with [`JoinService::bound_gateway`].
//! 3. Run [`JoinService::tick`] and [`front::FrontApi::tick`] about once per second; publish
//!    [`JoinService::gateway_key_set`] after any token rotation event.
//! 4. Loop on [`JoinService::effects_ready`] / [`JoinService::drain_effects`]: publish every
//!    [`session::SessionEffect::Record`] as a bus `SessionRecord` and send every
//!    [`session::SessionEffect::Evict`] as a bus `Evict` to that gateway. New receiver links get
//!    [`JoinService::published_records`].
//! 5. Management (operator, through `mgmt`): [`JoinService::kick`] (J5) and the runbook's "`front` is suspect"
//!    step [`JoinService::revoke_resume_tickets`] (TMR-6: every outstanding resume ticket is void at once).
//!
//! ## Scope and what is deferred
//!
//! - TODO(M2): card messages (J3, FZ-18: needs the client card schema), receipt key sets under the attestation
//!   root (P6), the reserved issuance share (T8), the asset-manifest digest in the session-signed resource list,
//!   the client-build floor at SessionBind (`auth.floor_denied`), the bus catalogue entries that carry `front`'s
//!   requests to the `auth` child in the production layout, and an `egress` principal for JWKS fetches.
//! - TODO(M3): relay pools with probation and attack-time replacement (T6), REBIND route tickets (T9), web-pool
//!   per-relay caps (T11), plugin identity providers (P8), sessions and the resume-ticket key in the store.
//!
//! ## Facts and choices
//!
//! - netcode 1.03 token layout and sealing `[CONFIRMED]` (STANDARD.md and netcode.c, fetched 2026-11-29); the
//!   known-answer vector was produced by the reference code (`tests/netcode_vector.rs`).
//! - Protocol id, user-data layout, nonce TTL, SessionId construction and every bound marked `[INVENTED]` are
//!   ViNetwork choices kept as constants.
//!
//! ## Safety rules (ADR-0001 §4 I0)
//!
//! `/join` bodies, proofs, tokens and SessionBinds are untrusted, so this crate is under the I0 deny list. It is
//! `unsafe`-free.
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

pub mod accounts;
pub mod capacity;
pub mod clock;
pub mod config;
pub mod front;
pub mod hook;
pub mod identity;
pub mod issuance;
pub mod join;
pub mod keys;
pub mod netcode;
pub mod nonce;
pub mod oidc;
pub mod resume;
pub mod secrets;
pub mod session;
pub mod token;
mod util;

pub use accounts::{AccountId, IdentityDirectory, MemoryDirectory};
pub use capacity::{CapacityConfig, WaitlistHook};
pub use config::{IdentityBuild, IdentityConfigError, IdentitySection, JwksSection, OidcSection};
pub use front::{FrontApi, FrontApiConfig, FrontJoinReply, JoinId};
pub use hook::{
    ConnectionHook, FailPolicy, HookConfig, HookDecision, HookError, HookRequest, JoinProgress,
    Message, PendingJoin,
};
pub use identity::{
    DevLoopbackProvider, DeviceKeyProvider, IdentityError, IdentityProvider, Profile,
    ProviderRegistry,
};
pub use join::{
    BindGrant, Denial, JoinConfig, JoinDeps, JoinGrant, JoinOutcome, JoinRequest, JoinRevision,
    JoinService, JoinState, ResumeDenial, ResumeGrant, ResumeOutcome, ResumeRequest, TickReport,
};
pub use oidc::{
    FetchedJwks, HttpsFetcher, JwksCachePolicy, JwksLocation, JwksSource, JwsAlg, OidcConfig,
    OidcProvider, StaticJwks,
};
pub use session::{
    Eviction, EvictionReason, GatewayId, SessionChange, SessionEffect, SessionStatus,
};
pub use token::{ConnectTokenIssuer, IssuedToken, TokenIssuerConfig};
