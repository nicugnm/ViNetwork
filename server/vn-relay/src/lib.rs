// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-relay: the stateless game relay (role `relay`, trust domain `edge`)
//!
//! Governing documents: ADR-0002 rev 4 §D2 (edge topology, relays, links, gateway selection, REBIND), §D4 (relay
//! state machine), §D10 (portable DoS posture); contracts rev 3 §3.1 (role table), A2 (no authority), B11 (no
//! control-plane RPCs; only signed snapshots over the link), T6-T11, §5.15; threat model FZ-3/FZ-4/FZ-5, T-11..T-14.
//!
//! A relay is the only public game endpoint. It forwards ciphertext between clients and gateways, admits cheapest
//! first, keeps at most one provisional REBIND flow per `(session, gen)` and never sends an unvalidated address more
//! than three times what it received. Losing a relay loses no session: clients REBIND to another relay of their
//! subset (§D13).
//!
//! | Module | What |
//! |---|---|
//! | [`classify`] | first byte, exact sizes and clear fields of netcode 1.03 and VNR datagrams |
//! | [`bucket`], [`sketch`] | fixed-memory per-source buckets; the REBIND attempt sketch |
//! | [`ticket`] | 74 B route tickets (XChaCha20-Poly1305) |
//! | [`flow`] | flow table: half-open, provisional (≤1 per (session, gen), supersede), validated; REBIND history |
//! | [`select`] | gateway rank `HMAC(k_gw, nonce ‖ gateway_id)` |
//! | [`snapshot`] | signed membership and allow-map snapshots; T10 deny list |
//! | [`link`] | authenticated link frames, replay window, exporter-derived link keys |
//! | [`control`] | the mTLS control session (gateway dials, relay accepts) |
//! | [`relay`] | the sans-I/O core |
//! | [`runtime`] | tokio listeners: in-process port (cluster of one) and standalone link port |
//!
//! ## What is not here (and why)
//! - **No control-plane client**: the crate cannot call the cell manager or `auth` (contracts B11). Everything it
//!   learns arrives as a signed snapshot over a link the site dialled.
//! - TODO(M3): off-site outbound-dialled relays as a deployment, batched I/O (`recvmmsg`/GSO), per-prefix buckets
//!   scaled by live sessions in attack mode, the web pool and TCP 443 passthrough (ADR-0002 §D2.6), PROXY v2 DGRAM
//!   from scrubbing prefixes (§D2.7), per-relay route-ticket keys (threat model F-3), link-port admission buckets and
//!   the TLS fallback for blocked UDP egress (§D2.2).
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

pub mod attack;
pub mod bucket;
pub mod classify;
pub mod control;
pub mod flow;
pub mod link;
pub mod relay;
pub mod runtime;
pub mod select;
pub mod sketch;
pub mod snapshot;
pub mod ticket;
pub mod web_pool;

pub use flow::ListenerSlot;
pub use link::{LinkKey, RelayId};
pub use relay::{
    Downstream, DropReason, Relay, RelayConfig, RelayKeys, RelayStats, Upstream, UpstreamKind,
    Verdict,
};
pub use runtime::{
    ChannelPort, DownstreamPacket, GatewayLinkEnd, GatewayPort, LinkPort, RelayHandle, RelayServer,
    UpFrame, UpstreamPacket,
};
pub use select::GatewaySelectKey;
pub use ticket::{RouteTicket, RouteTicketKey, TicketError};
