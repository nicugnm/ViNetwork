// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-gateway: sessions, interest, frames and routing (role `gateway`, trust domain `edge`)
//!
//! Governing documents: contracts rev 3 §3.1 (role table), §3.4 A2/A3 (no authority; third-party epoch rules as
//! revised in r4.1), §5.2, §5.3 P1, §5.11 (inbound caps), §5.14 Q1-Q4 (attribution), T4, T9, T12; ADR-0002 rev 4 §D3
//! (join, bind), §D2.5 (REBIND, gateway side), §D5-§D7 (wire, channels, budgets, pacing), §D9 (bus receiver rules);
//! ADR-0003 rev 4 §D7 (authority, fetch), §D9 (interest), §D12 (capacity); ADR-0001 rev 4 §4 I1/I2; threat model
//! §9 (security events), F-7.
//!
//! The gateway is a sans-I/O state machine ([`Gateway`]): the edge child feeds it `vn-net` transport events,
//! `vn-bus` Cell streams and control messages, and the clock, and executes the [`Effect`]s it returns. It holds
//! sessions and mirrors, **never authority** (A2), and routes every client input to the entity's verified authority
//! Cell with an attribution (session, input slot, normalised digest).
//!
//! | Module | What |
//! |---|---|
//! | [`gateway`] | the role: session table, dispatch, routing, clocks, effects |
//! | [`session`] | Hello / SessionBind / BOUND, close reasons |
//! | [`caps`] | §5.11 inbound caps, sustained-excess kicks, reassembly budget |
//! | [`events`] | typed, size-capped client events (registry, rates, envelope) |
//! | [`authority`] | the A3 third-party view: +1 with bounds, reachability and decision link; gaps → cm fetch |
//! | [`partition`], [`mirror`] | partition-map copy; entity mirrors with a spatial grid |
//! | [`interest`], [`priority`] | K = 128 selection, tiers, envelope, spawn budget; priority accumulator |
//! | [`frame`], [`encode`] | 20 Hz frames, channel shares, downstream budget, pacing; record and CONTROL encodings |
//! | [`attribution`], [`batch`] | input slots, digests, containment, F-7 drop list; ClientBatch / ServiceEvent |
//! | [`paths`] | REBIND path validation (candidate, supersede, 3×, promotion) |
//! | [`wireid`] | keyed permutation EntityId ↔ wire id |
//! | [`idhash`] | fast hasher for framework-allocated ids |
//!
//! Shims: `vn-net`, `vn-bus`, `vn-repl` and `vn-proto` export no APIs yet, so the transport handle, the decoded Cell
//! stream, the A3 view, the priority accumulator and the wire encodings are local types here, each documented as a
//! shim and listed under NEEDS in the wave report. TODO(M2): IDL validators, receipts (P6), `entity-id` translation
//! of event fields, resource-switch control messages. TODO(M4): layers, attachments, portals, L12 projections.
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

pub mod attribution;
pub mod authority;
pub mod batch;
pub mod bucket;
pub mod caps;
pub mod encode;
pub mod events;
pub mod frame;
pub mod gateway;
pub mod idhash;
pub mod interest;
pub mod mirror;
pub mod partition;
pub mod paths;
pub mod priority;
pub mod security;
pub mod session;
pub mod types;
pub mod wireid;

pub use gateway::{Effect, Gateway, GatewayConfig, GatewayStats, NoTickets, RouteTicketIssuer};
pub use session::{BindResult, CloseReason, Hello};
pub use types::{Channel, ConnId};
