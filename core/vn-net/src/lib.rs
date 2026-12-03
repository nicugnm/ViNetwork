// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-net: the ViNetwork transport
//!
//! netcode 1.03 (byte layouts in `vn-proto`) plus the two named extensions **VN-E1** (≤ 3 history entries per
//! token) and **VN-E2** (REBIND with path validation), and the VNP channel layer on top — ADR-0002 rev 4.1
//! §D1-§D8 (M1 cut), contracts rev 3 §5.7 (T1-T12), §5.11 (inbound caps), threat model T-12/T-15, FZ-2/FZ-3.
//!
//! | Module | Content |
//! |---|---|
//! | [`crypto`] | XChaCha20-Poly1305 private token, ChaCha20-Poly1305 packets and challenge tokens, HChaCha20 keys, route tickets |
//! | [`replay`] | the netcode replay window (test before decrypt, advance after) |
//! | [`history`] | connect token history with VN-E1 |
//! | [`limit`] | token buckets, per-IP hashed buckets, §5.11 inbound caps |
//! | [`conn`] | VNP connection: reliable ordered/unordered, unreliable sequenced, snapshot chunks, acks, RTO, budget |
//! | [`path`] | gateway-side path validation (T9: candidate, 3× anti-amplification, supersede, promotion bucket, liveness) |
//! | [`server`] / [`client`] | sans-IO endpoints |
//! | [`select`] | T7 gateway rank per token address (one definition for `auth` and relays) |
//! | [`sim`] | deterministic link simulator (loss, jitter, reorder, duplication) |
//! | [`dev`] | loopback-only connect tokens for development and tests |
//! | [`udp`] | plain tokio UDP drivers (feature `tokio`) |
//! | [`transport`] | `trait Transport` (§D1: a §D11 challenger replaces vn-net behind it) |
//! | [`wallclock`] | Unix time for token and route-ticket expiry: the current wall clock with explicit skew rules (W3code-2) |
//!
//! ## What is M1 and what is not
//!
//! Implemented: handshake, AEAD, replay window, VN-E1 history, VNP channels and limits, caps, gateway-side
//! REBIND path validation with the 3× bound (cluster of one: the edge child opens route tickets itself), tokio
//! sockets, the simulator. `TODO(M3)` (ADR-0002 §D1): batched I/O (`vn-net::sys`, the only module that may use
//! `unsafe`), relay links and the relay-side provisional-flow table (in `vn-relay`), attack mode, off-site and
//! web relays, client failover across relays and `/resume`.
//!
//! ## The seams (wave 2)
//!
//! - **Gateway** (`vn_gateway::Edge`): [`Server`] behind [`Transport`]: [`ServerEvent`] (CONNECTED with the token
//!   user data, messages, chunks, delivery reports, promotions, disconnects), [`ClientId`] handles, per-session
//!   calls (`mark_bound`, `route_ticket`, `send_timesync`, `link_stats`) and [`RoutedTransmit`] flags for a relay in
//!   front (`validated` / `close`, the T9 3× bound). vn-net alone validates REBIND paths (§D2.5 steps 2-5).
//! - **Client core**: [`Client::connect_bytes`] with the 2,048-byte token, [`Client::set_route_ticket`] from
//!   `Welcome`/`RouteTicket`, CONTROL / SNAPSHOT / OWNER via [`ClientEvent`] and `send`/`send_chunk`; TIMESYNC
//!   echoes are automatic by default ([`ClientConfig::auto_timesync_echo`]).
//! - **auth**: [`crypto::seal_private_token`] / [`crypto::open_private_token`] with `vn_proto::PROTOCOL_ID` and
//!   `vn_proto::netcode::VnUserData`, byte-exact with `netcode.c` (`tests/netcode_vector.rs`); [`dev`] mints
//!   loopback-only tokens for tests and bots.
//!
//! ## Safety rules (ADR-0001 rev 4 §4 I0)
//!
//! No panics on network input: the I0 lint set is denied in non-test code; every decoder returns an error;
//! every queue and table is bounded; no per-source state exists before a token or key is proven. The crate
//! is `unsafe`-free.
#![forbid(unsafe_code)]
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

pub mod client;
pub mod conn;
pub mod crypto;
pub mod dev;
pub mod event;
pub mod history;
pub mod limit;
pub mod packet;
pub mod path;
pub mod replay;
pub mod select;
pub mod server;
pub mod sim;
pub mod transport;
#[cfg(feature = "tokio")]
pub mod udp;
pub mod wallclock;

pub use client::{Client, ClientConfig, ClientError, ClientEvent, ClientState};
pub use conn::{ConnEvent, Connection, ConnectionConfig, SendError, SendToken};
pub use crypto::{ConnectTokenParams, Key, generate_connect_token};
pub use dev::{DevTokenError, DevTokenMint};
pub use event::{
    DisconnectReason, SecurityAggregator, SecurityEvent, SecurityFloodConfig, SecurityKind,
    Transmit,
};
pub use server::{
    ClientId, LinkStats, MAX_CONNECT_TOKEN_KEYS, RouteConfig, RoutedTransmit, Server, ServerConfig,
    ServerEvent, ServerStats,
};
pub use transport::Transport;
pub use wallclock::{WallClock, WallSource};
