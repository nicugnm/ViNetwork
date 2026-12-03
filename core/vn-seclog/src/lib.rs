// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-seclog: the security-event writer (threat model §9)
//!
//! Every child of a world appends its security events to its own JSON Lines file (`vn:security/event` v1),
//! through this crate. Security logging is mandatory in production and separate from opt-in telemetry.
//!
//! | Module | What |
//! |---|---|
//! | [`catalogue`] | the type catalogue (§9 table plus the extensions framework code already emits), default severities, audit and pre-auth flags |
//! | [`event`] | the record an emitter builds: type, action, rule, subject, source, typed detail; escaping of client text |
//! | [`writer`] | the non-blocking writer: aggregation per (type, subject, rule) per 10 s (plus action for `high`/`critical` types; audit types never), pre-auth sampling, ≤200 records/s and ≤1 GiB/day per child, a separate reserve for audit and high-severity records, `log.dropped`, per-child files and rotation, inherited descriptors |
//! | [`chain`] | the audit hash chain across rotations and restarts, and its verifier |
//! | [`bridge`] | a `tracing` layer that routes the existing `vn::security` tracing events of every crate through the writer |
//! | [`prune`] | the world-wide byte cap over all children's files |
//! | [`clock`] | wall clock for `ts` only, monotonic clock for everything else; RFC 3339 and UUIDv7 |
//!
//! ## `[INVENTED]` values
//! The default severities, the reserve's floor for audit records (10 records/s and an eighth of its bytes), 20
//! pre-auth events per type per second, a 4,096-event queue, 16,384 open windows, 64 MiB
//! files with 16 rotations, the `security-<child>.jsonl` / `.N.jsonl` / `.chain` names, the action mapping of
//! bridged spellings (`drop` → reject, `kill` → quarantine, `refuse_public` → refuse_start), and the
//! `TM9.sampled` / `TM9.flood` rules of the writer's own records.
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

pub mod bridge;
pub mod catalogue;
pub mod chain;
pub mod clock;
pub mod event;
pub mod prune;
pub mod writer;

pub use bridge::SecLogLayer;
pub use catalogue::{CATALOGUE, Origin, TypeInfo, lookup};
pub use chain::{ChainReport, verify_dir};
pub use clock::{Clock, SystemClock};
pub use event::{Action, SecurityEvent, Severity, Src, Subject};
pub use writer::{Emitted, SecLog, SecLogConfig, SecLogError, Sink, Stats, WriterThread};
