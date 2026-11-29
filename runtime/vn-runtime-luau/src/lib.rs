// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-runtime-luau: the Luau script host (ADR-0004 §h, contracts A6, §5.10, §5.12, §5.17)
//!
//! Implements [`vn_runtime_core::executor::VmFactory`] / [`vn_runtime_core::executor::ScriptVm`] with mlua built for
//! **Luau only** (ADR-0004 F01, D8; `deny.toml` bans every other dialect).
//!
//! | Module | What |
//! |---|---|
//! | [`LuauVm`] / [`LuauFactory`] | one sandboxed VM per (resource, unit) per executor, tasks, entries, taint |
//! | [`ingest`] | source-only ingestion: bytecode refusal, linear nesting pre-pass (≤ 200) |
//! | [`marshal`] | host-call marshalling with the ADR-0006 §8 caps |
//! | `api` | the raw host table, `require`, `script.eval`, caller contexts (TODO(M2-idl): generated binding) |
//! | `watchdog` | the CPU deadline watchdog the Luau interrupt checks |
//!
//! ## Script API (hand-written until vn-idl's Luau generator lands, TODO(M2-idl))
//!
//! `local vn = require("@vn/sim")` (or `@vn/service`, `@vn/client`) gives: `on(hook, fn)`, `log.*`, `time.*`,
//! `callId()`, `durableKey(...)`, `config.get`, `reloadState()`, `sleep(ms)`, `wait()`, `spawn(fn, ...)`,
//! `timers.after/tick/cancel` (and on sim `timers.every/stop/on` entity timers), `events.on/emit`,
//! `exports.provide`, `net.on` / `net.emitTo/emitArea/emitSpace/emitNear`, and — only when granted — `kv`, `leases`,
//! `links`, `locks`, `http`, `services`, `cluster`, `eval`. Other resources' exports are `require("@gen/<name>")`
//! (declared dependencies only), plugins `require("@plugin/<name>")` (granted only), bundle modules
//! `require("./x")`.
//!
//! ## Safety
//!
//! No `unsafe` in this crate; the FFI is mlua's. Script input never panics the host (ADR-0001 I0); a panic inside a
//! host function is caught and taints the VM.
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

mod api;
pub mod ingest;
pub mod marshal;
mod vm;
mod watchdog;

pub use vm::{KILL_MESSAGE, LuauFactory, LuauOptions, LuauVm};
