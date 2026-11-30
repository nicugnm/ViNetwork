// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-adapter-mock: the deterministic headless Game Adapter
//!
//! Implements `abi/vn_adapter.h` v1.1 (ADR-0005) over a synthetic world, so the client core, `vn-mock-client`,
//! `vn-bot` and the conformance suite run without any game (D1). Build outputs:
//! - `cdylib` (`libvn_adapter_mock.so` / `vn_adapter_mock.dll`) exporting exactly `vn_adapter_query`;
//! - `rlib` for in-process Rust use through [`api()`] (same table, no loader).
//!
//! Behaviour is `[INVENTED]` mock behaviour and every capability it reports is CONFIRMED *for the mock* (it is the
//! mock's own documented behaviour, see [`world`]). No game fact lives here.
//!
//! Configuration (`create_info.config`, see [`config`]): `scenario=idle|line|circle|wander; speed=<m/s>;
//! radius=<m>; spawn=x,y,z; max_entities=<n>; wander_period=<s>; allow_debug_panic=0|1;
//! world=walk|drive|fly|crowd-gather|mixed; world_agents=<n>; consent=grant|deny|pending|none; consent_after_ms=<n>`.
//! `world=` drives the local player from a seeded `vn-mockworld` scenario on the built-in synthetic map; `consent`
//! scripts the v1.1 consent prompt ([`natives`]).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

#[path = "../../../../abi/rust/vn_adapter.rs"]
pub mod abi;
pub mod config;
mod ffi;
pub mod natives;
pub mod world;

pub use ffi::{
    ADAPTER_ID, ADAPTER_VERSION, API, NATIVE_DEBUG_PANIC, NATIVE_ECHO, NATIVE_ENTITY_COUNT, api,
    vn_adapter_query,
};
