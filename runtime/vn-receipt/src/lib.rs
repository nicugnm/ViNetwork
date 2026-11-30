// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-receipt: gateway receipts (P6)
//!
//! Governing text: contracts rev 3 §5.3 P6 ("Attested" and "Verification, before invoking"), §3.1 (per-gateway receipt
//! key, `auth` holds the receipt key set), §5.11 (`@vn attest` ≤2/s), ADR-0006 §2 (`attest`, `receipt=`,
//! `receipt-bind`), §8 (receipt conformance), threat model RES-3 and RES-4.
//!
//! | Module | What | Who uses it |
//! |---|---|---|
//! | [`envelope`] | the opaque `receipt` bytes scripts carry: a signed [`vn_bus::msg::Receipt`] plus the attested event record | everyone |
//! | [`mint`] | signing a receipt for one accepted `@vn attest` event (per-session `attest_seq`) | the session's bound gateway |
//! | [`keyset`] | the receipt key set `auth` signs under the per-world attestation root | `auth`, every verifier |
//! | [`verify`] | the reference verifier: key set, bound gateway, audience, `exp`, single use, payload digest | the service runtime, the plugin host, owner backends |
//!
//! The bound-argument check (`receipt-bind`: every bound argument equals its attested field) needs the callee's
//! argument and record values; it lives with the runtime's value model (`vn_runtime_core::receipt`).
//!
//! ## Time
//!
//! `exp` is a UTC wall-clock time (contracts P6). The verifier takes **one fresh wall-clock reading per call** and
//! never anchors a decision to an earlier reading: the replay cache evicts an entry only when the same reading would
//! refuse its receipt as expired, so a wall-clock step (forward or backward) cannot open a replay window. The
//! "refuse receipts older than the verifier's start" rule re-derives the start from the current wall reading minus
//! the monotonic time elapsed since start, on every call.
//!
//! ## `[INVENTED]` choices (to be ratified by network-architect and security-engineer)
//!
//! The envelope layout (version byte, receipt, record), the payload digest = SHA-256 of the record bytes, the key-set
//! layout and its domain separator, the 2 s default clock skew, the 1,000,000-entry replay cache, and the retry rule
//! (a receipt may be re-presented only under the CallId that first spent it, so an at-least-once retry is not a
//! replay).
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

pub mod envelope;
pub mod keyset;
pub mod mint;
pub mod verify;

pub use envelope::{EnvelopeError, ReceiptEnvelope, payload_digest};
pub use keyset::{GatewayKey, KeySet, KeySetError};
pub use mint::{MintError, MintRequest, Minter};
pub use verify::{Expect, ReceiptError, Verified, Verifier, VerifierConfig, WallAndMono};

/// The longest receipt lifetime: `exp` is at most 30 s after issue (contracts P6 `[INVENTED]`).
pub const MAX_LIFETIME_MS: u64 = 30_000;
/// The opaque `receipt` the scripts carry is at most 1024 bytes (`vn:types/core.receipt`, ADR-0006 §3a).
pub const MAX_ENVELOPE: usize = 1024;
/// `@vn attest` events are at most 768 bytes (ADR-0006 §2 lint `[INVENTED]`).
pub const MAX_RECORD: usize = 768;
/// Default tolerated clock difference between a gateway and a verifier (`[INVENTED]`).
pub const DEFAULT_SKEW_MS: u64 = 2_000;
/// Verifiers re-fetch the key set at least this often (contracts P6: ≤60 s `[INVENTED]`).
pub const KEYSET_REFRESH_MS: u64 = 60_000;
