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
//! | [`frame`], [`encode`] | 20 Hz frames, channel shares, downstream budget, pacing; deltas against acked baselines, OWNER records, CONTROL |
//! | [`attribution`], [`batch`] | input slots, digests, containment, F-7 drop list; ClientBatch / ServiceEvent |
//! | [`edge`] | the edge driver: one [`Gateway`] over one `vn_net::Transport` (events in, frames and kicks out) |
//! | [`wireid`] | keyed permutation EntityId ↔ wire id |
//! | [`idhash`] | fast hasher for framework-allocated ids |
//!
//! Network seam (wave 2): the transport handle is `vn_net::ClientId`, channels are `vn_proto::ChannelId`, CONTROL,
//! EVENTS, OWNER/INPUT, TIMESYNC/BUDGET and SNAPSHOT use the `vn-proto` layouts (typed decoders, no byte offsets)
//! with `vn-repl` record bodies, REBIND path validation lives in `vn-net` alone, and ownership reaches the client as
//! `OwnershipGrant`/`OwnershipRevoke` (after the owned entity's Spawn, and on every owner or epoch change; OWNER
//! records must echo the granted epoch).
//!
//! Remaining shims are on the **bus** side (cluster seam): the decoded Cell stream ([`mirror::CellDeltaIn`]), the
//! A3 view ([`authority`]), the priority accumulator ([`priority`]), the partition map and the
//! `ClientBatch`/`ServiceEvent`/`FetchRequest` shapes are local types until the gateway is wired to `vn-bus`/`vn-repl`
//! (`vn_repl::{AuthorityView, PriorityAccumulator, StreamMirror}` now exist).
//! TODO(M2): IDL validators, receipts (P6), `entity-id` translation of event fields, resource-switch control
//! messages. TODO(M4): layers, attachments, portals, L12 projections.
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
pub mod edge;
pub mod encode;
pub mod events;
pub mod frame;
pub mod gateway;
pub mod idhash;
pub mod interest;
pub mod mirror;
pub mod partition;
pub mod priority;
pub mod scripts;
pub mod security;
pub mod session;
pub mod types;
pub mod wireid;

pub use edge::{Edge, EdgeConfig, EdgeOutput};
pub use gateway::{CellControl, Effect, Gateway, GatewayConfig, GatewayStats};
pub use session::{BindResult, CloseReason, Hello};
pub use types::{ChannelId, ClientId};
