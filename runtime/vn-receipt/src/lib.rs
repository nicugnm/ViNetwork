// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-receipt: gateway receipts (P6)
//!
//! Governing text: contracts revision 4.4 §5.3 P6 ("Attested", "Verification, before invoking", "Key-set freshness",
//! "Evidence, without spending"), §3.1 (per-gateway receipt key, `auth` holds the receipt key set), §5.11 (`@vn
//! attest` ≤2/s), ADR-0006 revision 4.3 (receipt v2, envelope v2, the verifier order, key sets), threat model RES-3
//! and RES-4.
//!
//! | Module | What | Who uses it |
//! |---|---|---|
//! | [`envelope`] | the opaque `receipt` bytes scripts carry: a signed [`vn_bus::msg::Receipt`] (v2) plus the attested event record | everyone |
//! | [`mint`] | signing a receipt for one accepted `@vn attest` event (gateway `attest_seq`, the declaring resource) | the session's bound gateway |
//! | [`keyset`] | the receipt key set `auth` signs under the per-world attestation root | `auth`, every verifier |
//! | [`verify`] | the reference verifier: spend (`receipt=` functions, owner backends) and evidence (any other callee) | the service runtime, the plugin host, owner backends |
//!
//! The bound-argument check (`receipt-bind`: every bound argument equals its attested field) needs the callee's
//! argument and record values; it lives with the runtime's value model (`vn_runtime_core::receipt`).
//!
//! ## Receipt v2 (contracts revision 4.4, W6secu-3)
//!
//! The receipt names its **declaring resource** (the resource under which the gateway's registry found the event)
//! and every verifier checks it against the package of the event type (`P6.resource`, the package rule
//! `vn_runtime_core::schema::package_resource`), then checks the event type against the callee's `receipt=` (always:
//! a spend names the event it accepts). Signing domain `vn-bus/receipt/v2\0`, envelope version 2; there is no
//! version-1 reader.
//!
//! ## Time
//!
//! `exp` is a UTC wall-clock time (contracts P6). The verifier takes **one fresh wall-clock reading per call** and
//! never anchors a decision to an earlier reading: the replay cache evicts an entry only when the same reading would
//! refuse its receipt as expired, so a wall-clock step (forward or backward) cannot open a replay window. The
//! "refuse receipts older than the verifier's start" rule re-derives the start from the current wall reading minus
//! the monotonic time elapsed since start, on every call. A key set's `version` is its signing instant (UTC ms):
//! a set older than [`KEYSET_MAX_AGE_MS`] is refused at install, and receipts are refused (`P6.keyset_stale`) while
//! the installed set is that old.
//!
//! ## `[INVENTED]` choices (to be ratified by network-architect and security-engineer)
//!
//! The envelope layout (version byte, receipt, record), the payload digest = SHA-256 of the record bytes, the key-set
//! layout and its domain separator, the 2 s default clock skew, the 1,000,000-entry replay cache, the 10 min key-set
//! age, and the retry rule (a receipt may be re-presented only under the CallId that first spent it, so an
//! at-least-once retry is not a replay).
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
pub use verify::{ReceiptError, Spend, Verified, Verifier, VerifierConfig, WallAndMono};

/// The longest receipt lifetime: `exp` is at most 30 s after issue (contracts P6 `[INVENTED]`).
pub const MAX_LIFETIME_MS: u64 = 30_000;
/// The opaque `receipt` the scripts carry is at most 1024 bytes (`vn:types/core.receipt`, ADR-0006 §3a).
pub const MAX_ENVELOPE: usize = 1024;
/// `@vn attest` events are at most 512 bytes (ADR-0006 revision 4.3 lint `[INVENTED]`; was 768): the attested
/// record, which the bus carries in the same bound.
pub const MAX_RECORD: usize = vn_bus::msg::RECEIPT_RECORD_MAX;
/// Default tolerated clock difference between a gateway and a verifier (`[INVENTED]`).
pub const DEFAULT_SKEW_MS: u64 = 2_000;
/// Verifiers re-fetch the key set at least this often (contracts P6: ≤60 s `[INVENTED]`).
pub const KEYSET_REFRESH_MS: u64 = 60_000;
/// A key set older than this (its `version` = signing instant, UTC ms) is refused at install and makes receipts fail
/// `P6.keyset_stale` (contracts P6 "Key-set freshness": 10 min `[INVENTED]`, owner-configurable up to
/// [`KEYSET_MAX_AGE_LIMIT_MS`]).
pub const KEYSET_MAX_AGE_MS: u64 = 600_000;
/// The largest key-set age an owner may configure (1 h).
pub const KEYSET_MAX_AGE_LIMIT_MS: u64 = 3_600_000;
/// `auth` re-signs the key set at least this often, so an honest verifier's set is never older than this plus the
/// fetch interval (contracts P6: ≤60 s `[INVENTED]`).
pub const KEYSET_RESIGN_MS: u64 = 60_000;
