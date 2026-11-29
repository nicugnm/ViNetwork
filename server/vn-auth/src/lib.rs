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
//! | [`identity`] | `IdentityProvider`, the dev loopback provider, the `device-key` skeleton | §5.20 J1 |
//! | [`nonce`] | single-use `auth` nonces | J1, T5 |
//! | [`hook`] | the owner `connection.request` hook: accept / deny / defer with messages, 20 s / 5 min, fail policy | J3, J5 |
//! | [`capacity`] | login-time `world_full` with retry, the `connection.waitlist` hook, reservations | J4, Q-026 |
//! | [`issuance`] | T8 caps (tokens per account, `/join` per account and per IP) | T8 |
//! | [`accounts`] | AccountIds, PlayerId derivation, the identity directory | §2.4, §2.5, ADR-0008 §D3 |
//! | [`session`] | SessionIds, the session table, SessionBind (T4, T12) | T4, T12 |
//! | [`join`] | the J2 pipeline: identity → caps → capacity → hook → token | J2 |
//! | [`secrets`] | `secrets/auth/` (0700/0600) for persisted keys | §5.7 *Secrets* |
//!
//! ## Scope (M1) and what is deferred
//!
//! - TODO(M2): `front` (HTTPS `/join`, `/resume`), resume tickets and proof-of-possession resume (T5), the `oidc`
//!   provider and `device-key` verification (J1), card messages (J3, FZ-18), receipt key sets under the
//!   attestation root (P6), the reserved issuance share (T8).
//! - TODO(M3): relay pools with probation and attack-time replacement (T6), REBIND route tickets (T9), web-pool
//!   per-relay caps (T11).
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
pub mod hook;
pub mod identity;
pub mod issuance;
pub mod join;
pub mod keys;
pub mod netcode;
pub mod nonce;
pub mod secrets;
pub mod session;
pub mod token;

pub use accounts::{AccountId, IdentityDirectory, MemoryDirectory};
pub use capacity::{CapacityConfig, WaitlistHook};
pub use hook::{
    ConnectionHook, FailPolicy, HookConfig, HookDecision, HookError, HookRequest, JoinProgress,
    Message, PendingJoin,
};
pub use identity::{
    DevLoopbackProvider, DeviceKeyProvider, IdentityError, IdentityProvider, Profile,
    ProviderRegistry,
};
pub use join::{Denial, JoinConfig, JoinDeps, JoinGrant, JoinOutcome, JoinRequest, JoinService};
pub use token::{ConnectTokenIssuer, IssuedToken, TokenIssuerConfig};
