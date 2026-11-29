// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-proto: ViNetwork wire formats
//!
//! Pure byte layouts, no crypto and no I/O; `vn-net` seals, opens and drives them. Governing documents:
//! ADR-0002 rev 4.1 (§D1 netcode 1.03 exactly + VN-E1/VN-E2, §D2.5 REBIND, §D5 wire layout, §D6 channels,
//! §D8 versioning) and contracts rev 3 §5.7 (tokens), §5.11 (inbound caps).
//!
//! | Module | Content |
//! |---|---|
//! | [`version`] | protocol id `0x564E4554_0001_0000`, `"NETCODE 1.03"`, minor/feature negotiation (§D8) |
//! | [`netcode`] | netcode 1.03 layouts: connect token, private token, challenge token, request, packet headers |
//! | [`vnr`] | public VNR control (`0x0F`): REBIND, route ticket layout, datagram classification (§D2.5, §D10) |
//! | [`vnp`] | VNP header and chunks inside payloads (§D5) |
//! | [`channel`] | the v1 channel table and asymmetric inbound limits (§D6, §5.11) |
//! | [`fragment`] | fragmentation and bounded reassembly (§D6, §5.11) |
//! | [`ack`] | sequence numbers, ack bitfields, fixed-capacity sequence buffers (§D5, §D7) |
//! | [`snapshot`] | SNAPSHOT / PROXY / OWNER record envelopes for `vn-repl` (§D5) |
//! | [`control`] | CONTROL envelope (`type u16, ver u8`, B1), Hello/Welcome/RouteTicket/Drain/Kick |
//! | [`replctl`] | replication CONTROL: Spawn, Despawn, OwnershipGrant/Revoke, Correction |
//! | [`registry`] | the message-type registry: ranges (client wire, bus, replication, persisted) and replication schemas |
//! | [`bits`] | bounded bit packing |
//!
//! ## Safety rules (ADR-0001 rev 4 §4 I0)
//!
//! Every decoder takes untrusted bytes and returns [`ProtoError`]; none panics, none allocates more than the
//! input justifies, and per-packet work is capped ([`vnp::MAX_CHUNKS_PER_PACKET`]). The I0 lint set is denied
//! in non-test code below. The crate is `unsafe`-free.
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

pub mod ack;
pub mod bits;
pub mod channel;
pub mod control;
pub mod error;
pub mod fragment;
pub mod netcode;
pub mod registry;
pub mod replctl;
pub mod snapshot;
pub mod version;
pub mod vnp;
pub mod vnr;

pub use channel::{ChannelId, Delivery, Direction};
pub use error::ProtoError;
pub use netcode::{PacketType, Receiver};
pub use version::{NETCODE_VERSION_INFO, PROTOCOL_ID, PROTOCOL_MINOR};
pub use vnp::{Chunk, VnpHeader};
