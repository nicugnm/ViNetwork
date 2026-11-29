// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-runtime-core: the VM-agnostic script runtime (ADR-0004, contracts §5.1-§5.6, §5.10, §5.12, §5.17)
//!
//! | Module | What | Governing section |
//! |---|---|---|
//! | [`manifest`] | `vn-resource.toml` parsing and validation | ADR-0004 §g, FZ-21 |
//! | [`graph`] | dependency DAG, start/stop order | ADR-0004 §g |
//! | [`bundle`] | source-only bundles, module paths, `require` resolution | contracts §5.17 |
//! | [`capability`] | capability ids, approvals, binding per side, escalations, `script.eval` ⟂ `http` | ADR-0004 §h, contracts §5.12, RES-14, RES-15 |
//! | [`ceiling`] | client ceiling, native safety classes, consent ledger | contracts §5.12, ADR-0006 §7 |
//! | [`provenance`] | TD2 classification and the `script.eval` gate | contracts §3.1 TD2, §5.12 |
//! | [`value`] | marshalled values and their caps | ADR-0001 I0, ADR-0006 §8, FZ-10 |
//! | [`schema`] | typed records, validators, schema compatibility | P1, contracts §5.13 (TODO(M2-idl)) |
//! | [`events`] | lifecycle hooks, local/net events, rate limits | contracts §5.5, P1, P2, SR6 |
//! | [`exports`] | typed exports with `callers` ACLs | ADR-0004 §d.1, ADR-0006 §2 |
//! | [`scheduler`] | coroutine waits, VM timers, named entity timers | ADR-0004 SR5, SR7, SR10 |
//! | [`budget`] | CPU and memory budgets, admission, kill strikes | contracts §5.10 |
//! | [`monitor`] | resource monitor counters (`vn admin top`) | ADR-0004 §h |
//! | [`reload`] | hot reload rules, versioned resources, rolling and epoch switches | contracts §5.6 |
//! | [`host`] | caller context and host traits for P4-P9, clocks, completions | contracts §5.3, P6, TD3, TD5 |
//! | [`idem`] | CallIds, durable keys, dedupe, token buckets | P3 |
//! | [`executor`] | VMs per (resource, unit), containment, taint-and-restart, reload | contracts A6, ADR-0001 I1, SR11 |
//! | `fakes` (feature) | deterministic in-memory hosts | ADR-0004 §j |
//!
//! ## `[INVENTED]` names and numbers
//!
//! `spec/runtime.md` (the full manifest schema and error model) does not exist yet, so the manifest keys that ADR-0004
//! §g does not spell out (`[resource] isolation/features/provides`, `[capabilities.http] destinations`,
//! `[config.<name>] type/default/min/max/max-len`, `[build]` digests, `[sides.service.<name>] key`), the module-path
//! grammar, the `.ts` → `.luau` bundle layout and every cap in [`limits`] marked `[INVENTED]` are this crate's
//! choices, to be confirmed by runtime-architect. No game facts are used anywhere.
//!
//! ## Safety
//!
//! The crate is `unsafe`-free and panic-free on untrusted input (ADR-0001 I0): manifests, bundles, values and event
//! payloads are validated with bounded passes and return errors.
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

pub mod budget;
pub mod bundle;
pub mod capability;
pub mod ceiling;
pub mod error;
pub mod events;
pub mod executor;
pub mod exports;
#[cfg(feature = "fakes")]
pub mod fakes;
pub mod graph;
pub mod host;
pub mod idem;
pub mod limits;
pub mod manifest;
pub mod monitor;
pub mod provenance;
pub mod reload;
pub mod scheduler;
pub mod schema;
pub mod side;
pub mod value;

pub use error::{ErrorKind, VnError};
pub use side::{Profile, Side, VmUnit};
pub use value::Value;
