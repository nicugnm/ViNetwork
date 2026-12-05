// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-bus: the ViNetwork intra-cluster bus
//!
//! Children of one `vn-server` (and, from M3, nodes of a distributed world) talk over this bus.
//!
//! | Module | Governing sections |
//! |---|---|
//! | [`msg`] | the catalogue: versioned, bounded, panic-free codecs (B1, ADR-0002 §D9, ADR-0003 §D3/§D7, ADR-0008 §D4) |
//! | [`frame`] | the frame header of ADR-0002 §D9 (B7 trace context and `(cell, lease_epoch)`) |
//! | [`authz`] | receiver-side authorization by role, domain, lease, session and assignment (B4, B11, TD5, T12) |
//! | [`identity`] | certificate identity `(world, node, roles, domain)`, deny list (B6, B9, B11, TD1) |
//! | [`security`] | security events (threat model §9) |
//! | [`views`] | the partition-map mirror every non-cm role keeps (its [`LeaseView`]) | ADR-0003 §D3; B4 |
//! | [`receiver`] | everything an A3 third-party receiver (gateway) needs from the cluster seam, in one place | A3; ADR-0002 §D9 |
//!
//! ## Rules this crate enforces
//!
//! - **Serialize always (B5).** Both the in-process bus and the UDS bus encode every message into a frame and run
//!   the identical receive pipeline on the bytes; there is no owned-value fast path in this crate yet.
//! - **Identity from the certificate (B4, B6).** A sender's identity is its mTLS certificate (or, in-process, the
//!   identity mTLS would give); no message body names its sender.
//! - **Receiver-side checks before handling (FZ-6).** Kind, role, domain, receiver role and lease are checked from the
//!   header before the body is decoded.
//! - **Bounded everything (I0).** Frame size, per-link send queues (frames and bytes, per plane), the inbox, pending
//!   requests and frames waiting for a lease are all capped; decoders never allocate more than their input.
//! - **Per-link FIFO, at-most-once on link failure, RESYNC for lagging subscribers (B3).**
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

pub mod authz;
pub mod frame;
pub mod identity;
pub mod inproc;
pub mod link;
pub mod membership;
pub mod msg;
pub mod preamble;
pub mod security;
pub mod tcp;
pub mod testing;
pub mod tls;
mod transport;
#[cfg(unix)]
pub mod uds;
pub mod views;

/// What a third-party receiver of Cell streams (a gateway, contracts A3) needs from the cluster seam, in one place:
/// the decoded Cell stream frames and authority messages (one definition, `vn-repl`'s), the partition-map messages
/// and mirror, and `vn-repl`'s receiver-side A3 view, stream mirror and priority accumulator (one implementation
/// shared with Cells, FZ-7).
pub mod receiver {
    pub use crate::msg::{
        AuthorityChanged, AuthorityFetch, AuthorityLink, AuthorityRecord, AuthorityRecordBody,
        CellDelta, CellFenced, CellLeaseGrant, CellSubscribe, CellUnsubscribe, ClientBatch,
        ClientDelivery, ClientItem, EntityIdBlockNotice, EntityUpdate, FetchId, Keyframe,
        KeyframeEntry, MapChange, PartitionMapDelta, Resolve, ResolveBody, Resync, SignedOffer,
    };
    pub use crate::views::{MapGap, MapMirror, MirrorCell};
    pub use vn_repl::{
        AuthorityContext, AuthorityView, Outcome, PriorityAccumulator, PriorityFactors,
        StreamMirror, Verdict, VerifiedRecord, ViewConfig, tier_weight,
    };
}

pub use authz::{
    AssignmentView, AuthzViews, Delivery, Denial, Kind, LeaseHolder, LeaseRule, LeaseView, Plane,
    Routed, Rule, SessionView, StreamClass,
};
pub use frame::{FrameHeader, RpcMeta, SendMeta, TraceContext};
pub use identity::{
    DenyList, ExpectedPeer, IdentityError, PeerIdentity, PeerKeys, PeerRefused,
    ed25519_seed_from_pkcs8, extract_ed25519_public_key,
};
pub use link::{
    Bus, BusConfig, CloseReason, Inbound, Inbox, Link, LinkId, RpcError, SendError, StatsSnapshot,
};
pub use msg::{BusMessage, Message, Request};
pub use security::{SecurityEvent, SecurityEventKind, SecuritySink, TracingSecuritySink};
pub use tls::{
    BusTls, CredentialSource, LinkError, NodeCredentials, PeerCertRejected, PeerCertVerifier,
    TlsError, TlsSide,
};
pub use transport::TransportKind;
pub use views::{MapGap, MapMirror, MirrorCell};
