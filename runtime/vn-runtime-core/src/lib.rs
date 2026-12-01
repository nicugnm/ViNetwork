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
//! | [`declared`] | a bundle's declared net events (`events.json`, written by `vn build`) | P1, ADR-0006 §2 |
//! | [`wire`] | the resource list and script net events on the client wire (`[INVENTED]` provisional ids) | contracts §5.2, §5.11 |
//! | [`events`] | lifecycle hooks, local/net events, rate limits | contracts §5.5, P1, P2, SR6 |
//! | [`exports`] | typed exports with `callers` ACLs | ADR-0004 §d.1, ADR-0006 §2 |
//! | [`scheduler`] | coroutine waits, VM timers, named entity timers | ADR-0004 SR5, SR7, SR10 |
//! | [`budget`] | CPU and memory budgets, admission, kill strikes | contracts §5.10 |
//! | [`monitor`] | resource monitor counters (`vn admin top`) | ADR-0004 §h |
//! | [`reload`] | hot reload rules, versioned resources, rolling and epoch switches | contracts §5.6 |
//! | [`host`] | caller context, the embedder's host set, clocks, completions | contracts §5.3, P6, TD3, TD5 |
//! | [`idl`] | the bridge to the generated API (`vn-api`): host set type, worlds, grants, values | ADR-0006 §5 |
//! | [`calls`] | async host calls (generated `HostFuture`s), one-shot completers | ADR-0006 §5, SR5 |
//! | [`guard`] | runtime checks in front of embedder hosts (KV namespaces, HTTP allow-list, plugin grants, net bus) | §5.3, §5.12 |
//! | [`embed`] | **how the server's sim and service executors and the client core embed the runtime** | — |
//! | [`idem`] | CallIds, durable keys, dedupe, token buckets | P3 |
//! | [`executor`] | VMs per (resource, unit), deliveries, containment, taint-and-restart, reload, escalation | contracts A6, §5.10, ADR-0001 I1, SR11 |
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
pub mod calls;
pub mod capability;
pub mod ceiling;
pub mod declared;
pub mod embed;
pub mod error;
pub mod events;
pub mod executor;
pub mod exports;
#[cfg(feature = "fakes")]
pub mod fakes;
pub mod graph;
pub mod guard;
pub mod host;
pub mod idem;
pub mod idl;
pub mod join;
pub mod limits;
pub mod manifest;
pub mod monitor;
pub mod provenance;
pub mod receipt;
pub mod reload;
pub mod scheduler;
pub mod schema;
pub mod side;
pub mod value;
pub mod wire;

pub use error::{ErrorKind, VnError};

/// The script API the hosts of this build offer: the generated SDK's train (`vn_api::TRAIN`, `major.minor`), the
/// `api = "..."` a resource built against `sdk/api` declares (ADR-0006 §4.2).
pub const HOST_API: manifest::ApiVersion = manifest::ApiVersion { major: 0, minor: 1 };
pub use side::{Profile, Side, VmUnit};
pub use value::Value;
/// The generated host API (`sdk/types/rust/vn_api.rs`): types, host and dispatch traits, validators, the binding.
pub use vn_api;
