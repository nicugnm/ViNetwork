// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-mgmt: the management API over a local socket
//!
//! The `mgmt` core role (contracts rev 3 §3.1: "management API, metrics (§5.18)"; exposure "local socket until
//! ADR-0007"). Admin panels are owner or community software on this API (§5.18, D11); the framework ships the API
//! and `vn admin`.
//!
//! | Module | What |
//! |---|---|
//! | [`proto`] | JSON Lines requests/responses, bounded and strict (FZ-26) |
//! | [`peer`] | peer-credential authorisation (`SO_PEERCRED`): world user or root, never a world child |
//! | [`backend`] | the trait the integrator implements (status, top, sessions, kick, leases, partitions) |
//! | [`audit`] | hash-chained audit of logins and mutating commands (threat model §9 `mgmt` family) |
//! | [`server`] | the 0600 Unix-socket server (Unix only) |
//! | [`client`] | the blocking client used by `vn admin` (Unix only) |
//!
//! ## Scope (M1)
//!
//! - **No network listener** (until ADR-0007; RES-15): Unix-domain socket only, peer credentials only, no
//!   accounts. TODO(M5): network API with passkey accounts, RBAC, step-up, tamper-evident audit (ADR-0007).
//! - TODO(M2): Windows named pipe; resource start/stop/reload, placement powers, deny lists, backups, config
//!   reload, logs; metrics UDS (§5.18 "Metrics and traces: a 0600 UDS by default").
//!
//! ## Safety rules (ADR-0001 §4 I0)
//!
//! Socket input is untrusted (a local process may be compromised), so this crate is under the I0 deny list. It is
//! `unsafe`-free (`SO_PEERCRED` is read through Tokio's safe `peer_cred`).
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

pub mod audit;
pub mod audit_checkpoint;
pub mod backend;
#[cfg(unix)]
pub mod client;
pub mod http_api;
pub mod metrics;
pub mod peer;
pub mod proto;
pub mod rbac;
pub mod reputation;
#[cfg(unix)]
pub mod server;

pub use audit::{AuditLog, AuditSink, FileAuditSink, NullAuditSink};
pub use audit_checkpoint::{
    AuditCheckpoint, AuditCheckpointSigner, AuditVerifyError, verify_audit_chain, verify_checkpoint,
};
pub use backend::{BackendError, MgmtBackend};
#[cfg(unix)]
pub use client::{ClientError, MgmtClient};
pub use http_api::{MgmtEvent, MgmtHttpServer, MgmtHttpState, ProblemDetails};
pub use metrics::{ClusterMetricsSnapshot, MetricsTracker, NodeLifecycleEvent, render_prometheus};
pub use peer::{ChildPids, NoChildren, PeerCredentials, PeerPolicy, Refusal};
pub use proto::{Command, ErrorCode, Request, Response};
pub use rbac::{
    AccountState, MgmtAccount, MgmtAccountId, MgmtRole, PasskeyCredential, PoPRequest, PoPSession,
    RbacError, RbacStore, RecoveryVerifier, ServicePrincipal, SessionPrincipal,
    derive_code_keypair, encode_frame, format_crockford_code, pop_signing_input, sign_pop_request,
};
pub use reputation::{
    FaultKind, PlayerReputation, PoolAssignment, ReputationLedger, ReputationPolicy,
};
#[cfg(unix)]
pub use server::{MgmtServer, ServerConfig, ServerError, default_socket_path};
