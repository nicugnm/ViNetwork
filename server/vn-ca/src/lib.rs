// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-ca: the per-world certificate authority
//!
//! The `ca` core role (contracts rev 3 §3.1: "intermediate CA: enrollment, node certificates, append-only issuance
//! log"; trust domain `core`, exposure `local`). It runs in its own core child, never in the cell manager's process
//! (B11), and reads only `secrets/ca/` (ADR-0001 rev 4 §4 I5).
//!
//! | Module | What | Governing text |
//! |---|---|---|
//! | [`identity`] | `(world, node, roles, domain)` as the one `vn://` URI SAN of the `vn_bus::identity` profile, the kind in the CN | §3.1 TD1/TD2, B11 |
//! | [`bus`] | the bus certificate hook (`vn_bus::PeerCertVerifier`) and `vn_bus::CredentialSource` for issued certificates | B4, B6, B11 |
//! | [`authority`] | offline root → `ca` intermediate → node (≤24 h) and child (per spawn) certificates, Ed25519 | §5.7 key table, B6, B9 |
//! | [`enroll`] | single-use, role-bound enrollment tokens, ≤15 min | B11, §5.7 |
//! | [`service`] | the `ca` state machine: token → enroll → renew → revoke on child exit | B11, ADR-0001 §4 I5 *Supervisor* |
//! | [`revocation`] | the NodeId deny-list and its bus snapshot | B11, threat model T-35 |
//! | [`verify`] | receiver-side peer-certificate verification (role, domain, world, lifetime, deny-list) | B4, B6 |
//! | [`log`] | the hash-chained, append-only issuance log | §3.1 `ca` row, threat model §9 `node` family |
//! | [`secrets`] | the 0700/0600 secrets directory, one subdirectory per child | §5.7 *Secrets*, B10, ADR-0001 §4 I5 |
//! | [`node_key`] | the enrolling side: own key + CSR | B11 |
//!
//! ## Scope (M1)
//!
//! - **No network listener.** Requests reach the `ca` child over its bus link or the supervisor's spawn path;
//!   this crate is transport-free.
//! - TODO(M3): multi-host enrollment with relay bootstrap fingerprints (ADR-0002 §D2.2); TPM/HSM-backed keys
//!   (§3.1 `ca` row "MAY be TPM/HSM-backed"); cm-signed deny-list distribution to every host.
//! - TODO(M2): Windows ACLs for the secrets directory ([`secrets`]).
//!
//! ## Facts and choices
//!
//! - Ed25519 for every key, the URI-SAN identity grammar, the 90-day intermediate and 10-year root defaults, the
//!   60 s back-dating and every bound in this crate are `[INVENTED]` choices, kept as constants.
//! - rustls (ring provider) and x509-parser verify Ed25519 certificate signatures `[CONFIRMED]` (x509-parser 0.18.1
//!   `verify.rs` maps `OID_SIG_ED25519` to `ring::signature::ED25519`, read 2026-11-29).
//!
//! ## Safety rules (ADR-0001 §4 I0)
//!
//! Certificates, CSRs, tokens and deny-list snapshots arrive from other processes, so this crate is under the I0
//! deny list (no unwrap/expect/indexing/panic/unchecked arithmetic outside tests). It is `unsafe`-free.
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

pub mod authority;
pub mod bus;
mod clock;
pub mod enroll;
pub mod host_enroll;
pub mod identity;
pub mod log;
pub mod node_key;
pub mod revocation;
pub mod secrets;
pub mod service;
pub mod verify;

pub use authority::{IntermediateCa, IssuedCertificate, PkiError, RootCa, Serial};
pub use bus::{CaPeerVerifier, IssuedCredentials, SharedDenyList};
pub use clock::TimeRangeError;
pub use enroll::{EnrollError, EnrollmentGrant, EnrollmentToken};
pub use host_enroll::{
    ENROLL_ALPN, EnrolledHost, HostEnrollBook, HostEnrollError, HostEnrollWireRequest,
    HostEnrollWireResponse, HostGrant, HostGrantBook, HostTokenReceipt, JoinBundle,
    REMOTE_GRANTABLE_ROLES, cert_spki_sha256, derive_host_id, host_key_fingerprint,
};
pub use identity::{CertKind, IdentityError, NodeIdentity};
pub use node_key::NodeKey;
pub use revocation::{DenyList, DenyListSnapshot, RevocationReason};
pub use secrets::{ChildSecrets, Enforcement, SecretsDir, SecretsError};
pub use service::{Ca, CaError, CaPolicy, EnrollRequest};
pub use verify::{PeerPolicy, TrustBundle, VerifiedPeer, VerifyError, verify_peer};
