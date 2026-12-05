// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-launcher: TUF update verifier and SPKI-pinned world launcher (contracts §5.19; M5)
//!
//! - [`tuf`]: clean-room TUF metadata verification chain (`root -> timestamp -> snapshot -> targets`),
//!   enforcing threshold Ed25519 signatures, freeze protection (expiry), rollback protection (monotonic versions),
//!   and SHA-256 + length verification of downloaded artifacts.
//! - [`launch`]: verifies a signed [`vn_list::WorldDescriptor`] and its pinned `front_spki_sha256` before
//!   constructing a safe launch handoff for the game-agnostic client host (`vn-mock-client`; GTA VI adapter on hold
//!   per decision D1).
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

pub mod launch;
pub mod tuf;

pub use launch::{LaunchError, LaunchPlan, prepare_launch};
pub use tuf::{
    KeyId, RoleKeys, RootMeta, SignedMeta, SnapshotMeta, TargetEntry, TargetsMeta, TimestampMeta,
    TufError, TufVerifier, key_id_of, sign_meta,
};
