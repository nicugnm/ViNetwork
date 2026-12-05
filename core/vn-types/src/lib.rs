// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-types: the shared vocabulary of ViNetwork
//!
//! Every other crate depends on this one, so it is small, dependency-light and fully tested.
//!
//! | Module | Governing section |
//! |---|---|
//! | [`id`] | contracts rev 3 §2.5 (ID spaces), A3 (unseen-id rule), ADR-0003 §D3 (id blocks) |
//! | [`epoch`] | contracts §2.6 (epochs), §3.4 A3/A4 (pair continuity, Resolve), §5.3 P4 (fenced leases), B7 |
//! | [`time`] | contracts §2.5 (`Tick` = `floor((t − t0) × 30)`, u32 on the wire) |
//! | [`role`] | contracts §3.1 (roles, trust domains, TD1) |
//! | [`resource`] | contracts §2.5 (resource ref `name@semver` + bundle SHA-256) |
//! | [`geom`] | contracts §5.13 (floats from the network are finite) |
//! | [`codec`] | contracts §3.3 B1 (`type u16, ver u8`, readers accept N and N−1); ADR-0001 rev 4 §4 I0 |
//!
//! ## Safety rules (ADR-0001 §4 I0)
//!
//! - Constructors of bounded ids validate their range and return [`IdError`]; there is no unchecked constructor.
//! - Decoders never panic: they return [`codec::DecodeError`]. Lengths are bounded by the caller-provided maximum
//!   *and* by the bytes actually present, so a hostile length prefix cannot trigger a large allocation. Nesting is
//!   capped at [`codec::MAX_DEPTH`] (64).
//! - This crate is `unsafe`-free.
//!
//! Numbers marked `[INVENTED]` in the docs are budgets the contracts chose; they are constants here so a single
//! place changes when the contracts change.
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

pub mod codec;
pub mod epoch;
pub mod geom;
pub mod id;
pub mod resource;
pub mod role;
pub mod time;

pub use codec::{
    BoundedBytes, BoundedString, BoundedVec, Decode, DecodeError, Encode, EncodeError, LengthError,
    MessageType, Reader, SchemaVersion, Versioned, Writer,
};
pub use epoch::{
    AuthorityEpoch, CellLeaseToken, CheckpointStamp, EpochError, EpochFloor, EpochRelation,
    FenceEpoch, FencedLease, LeaseEpoch, LeaseKey, OwnershipEpoch, StaleEpoch,
};
pub use geom::{NonFiniteError, Vec3};
pub use id::{
    AuthSpaceId, CellId, ClientSlot, ENTITY_ID_BLOCK_ACCEPT_GRACE, ENTITY_ID_BLOCK_BITS,
    ENTITY_ID_BLOCK_COUNT, ENTITY_ID_BLOCK_ISSUE_WINDOW, ENTITY_ID_BLOCK_SIZE, EntityId,
    EntityIdAllocator, EntityIdBlock, EntityIdBlockIndex, HOST_ID_DOMAIN, HostId, ID53_LIMIT,
    ID53_MAX, IdAllocError, IdError, InteriorId, LayerGroupId, LayerIndex, NodeId, PlayerId,
    RegionId, SessionId, SpaceId, SpaceKind, SpaceRef, WireEntityId, WorldId,
};
pub use resource::{BundleDigest, InvalidResourceName, ResourceId, ResourceRef, ResourceVersion};
pub use role::{Role, RoleSet, RoleSetError, TrustDomain, UnknownRole};
pub use time::{
    DEFAULT_RECEIVER_TICK_WINDOW, DRIFT_REFUSAL_PPM, FourTimestampSample, MAX_PROBE_RTT_US,
    QUALIFY_MAX_UNCERTAINTY_US, QUALIFY_MIN_SAMPLES, RemoteTimeSync, TICK_HZ, Tick, TickSpan,
    TimeEstimate, TimeProbeError, TimeSyncState, UnixMillis, WireTick, admit_peer_tick,
};
