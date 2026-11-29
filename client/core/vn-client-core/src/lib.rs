// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-client-core: the ViNetwork client core
//!
//! One Rust library, built as the single staticlib a game-facing host links (ADR-0001 rev 4 §1, §3) and as an rlib
//! for Rust consumers (`vn-mock-client`, `vn-bot`). It owns the session with the server over `vn-net` (netcode 1.03
//! handshake from a connect token, ChaCha20-Poly1305 from the first packet, VNP channels, REBIND; ADR-0002 rev 4.1),
//! mirrors the entities in the client's interest set, interpolates remote entities (~100 ms buffer, ADR-0002 §D7),
//! reconciles the entities this client simulates (ADR-0003 §D7-§D8), and drives the game only through the Game
//! Adapter function table (`abi/vn_adapter.h`, ADR-0005), only from `vn_core_pump` at the adapter's safe point.
//!
//! | Module | Role |
//! |---|---|
//! | [`ffi`] | the `vn_client_core.h` C ABI (cbindgen → `abi/vn_client_core.h`) |
//! | [`session`] | connection state machine and the per-frame pump |
//! | [`adapter`] | [`adapter::GameAdapter`] and its FFI implementation over `vn_adapter_api` |
//! | [`interp`] | server clock, adaptive interpolation delay, per-entity snapshot buffers |
//! | [`reconcile`] | owner updates, corrections, rebase and blend |
//! | [`msgs`] | CONTROL messages (vn-proto), SNAPSHOT / OWNER records (vn-repl), TIMESYNC / BUDGET bodies |
//! | [`net`] | datagram I/O under the vn-net endpoint (UDP, in-memory) |
//! | [`headless`] | a pure-Rust [`GameAdapter`] for bots and tests |
//! | `devserver` (feature `dev-server`) | a test double of the server side on the real vn-net server endpoint |
//!
//! Not yet here (milestone markers in code): `/resume` through `auth` (M2), relay failover (M3, vn-net); client
//! Luau host (M2, ADR-0004); HTTPS assets (M2).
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
pub mod adapter;
#[cfg(feature = "dev-server")]
pub mod devserver;
pub mod ffi;
pub mod headless;
pub mod interp;
pub mod math;
pub mod msgs;
pub mod net;
pub mod reconcile;
pub mod session;

pub use adapter::{AdapterError, Caps, EntityKind, FfiAdapter, GameAdapter, Handle};
pub use headless::HeadlessAdapter;
pub use math::{Quat, Transform};
pub use net::{DatagramIo, MemIo, MemNet, UdpIo};
pub use session::{
    ClientCore, ConnState, CoreConfig, CoreError, DisconnectReason, EntityView, Event, PumpInput,
    PumpOutput, Stats,
};

// TODO(M2): client Luau host (one VM per resource on the client executor, contracts §5.1, ADR-0004), budgets
// (contracts §5.10: 2 ms per frame soft, 8 ms per entry hard) and the client capability ceiling (§5.12).
