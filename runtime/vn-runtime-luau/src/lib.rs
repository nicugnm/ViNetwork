// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-runtime-luau: the Luau script host (ADR-0004 §h, contracts A6, §5.10, §5.12, §5.17)
//!
//! Implements [`vn_runtime_core::executor::VmFactory`] / [`vn_runtime_core::executor::ScriptVm`] with mlua built for
//! **Luau only** (ADR-0004 F01, D8; `deny.toml` bans every other dialect).
//!
//! | Module | What |
//! |---|---|
//! | [`LuauVm`] / [`LuauFactory`] | one sandboxed VM per (resource, unit) per executor, tasks, entries, taint |
//! | `binding` | **the generated binding**: `sdk/types/luau/prelude.luau` + `<side>.luau` (vn-idl) on a raw host table built from `vn_api::bind`; `require`, `script.eval`, microtasks |
//! | `hosts` | the runtime's own implementations of the runtime-internal generated interfaces |
//! | [`ingest`] | source-only ingestion: bytecode refusal, linear nesting pre-pass (≤ 200) |
//! | [`marshal`] / `val` | value marshalling with the ADR-0006 §8 caps (core values / generated `Val`s) |
//! | `watchdog` | the CPU deadline watchdog the Luau interrupt checks, and the overrun escalation ([`set_overrun_hook`]) |
//!
//! ## Script API
//!
//! Exactly the generated SDK (`sdk/types/luau/<side>.d.luau`, `sdk/types/ts/<side>.d.ts`): `local vn =
//! require("@vn/sim")` (or `@vn/service`, `@vn/client`, `@vn/shared`) is built by the generated glue, so Luau
//! resources and TypeScript compiled by vn-tsc call the same functions with the same shapes — `vn.log.info(msg)`,
//! `vn.on("player.joined", fn)`, `vn.net.on(Schema, fn)`, `vn.kv.get(key)`, `vn.timers.after(ms, fn)`, ... Every
//! host call is decoded and validated by `vn_api::bind` (the generated validators) before a host sees it; an
//! interface the resource may not use has no functions, so it does not resolve. Errors are the prelude's `VnError`
//! (`err.error` is the WIT error value or the runtime's kind, `err.message`; `vn.isError`, `vn.kind`).
//! `async func`s yield the task in Luau bundles and return promises in TypeScript bundles (`.ts` entries).
//! Generated dependency modules are `require("@gen/<dep>")` / `require("@plugin/<id>")` from the bundle's
//! `gen/<dep>.luau` / `plugin/<id>.luau` (vn build); client natives are the provisional `require("@vn/natives")`
//! (`has`, `invoke`) until the ADR-0006 §7 natives generator lands.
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

mod binding;
mod hosts;
pub mod ingest;
pub mod marshal;
pub mod val;
mod vm;
mod watchdog;

pub use vm::{KILL_MESSAGE, LuauFactory, LuauOptions, LuauVm};
pub use watchdog::{Overrun, UNENFORCEABLE_FACTOR, clear_overrun_hook, overruns, set_overrun_hook};
