// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-list: signed world descriptors, TOFU server directory, and central identity assertions (M5)
//!
//! - [`descriptor`]: operator-signed `WorldDescriptor` binding `WorldId`, join URL, pinned `front` SPKI SHA-256,
//!   population/capacity, tags, and expiry (ADR-0002 §D2.6, ADR-0007 §D12).
//! - [`directory`]: trust-on-first-use (TOFU) per-`WorldId` registry preventing listing hijacks, with monotonic
//!   timestamps, heartbeat expiry, delisting tombstones, and search filtering.
//! - [`assertion`]: central identity assertion format any issuer can implement, pinned per world (contracts T2,
//!   ADR-0007 §Options: zero dependency on a project-run identity service).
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

pub mod assertion;
pub mod descriptor;
pub mod directory;

pub use assertion::{AssertionError, AssertionVerifier, IdentityAssertion, sign_assertion};
pub use descriptor::{
    DescriptorError, WorldDescriptor, WorldDescriptorBody, sign_descriptor, verify_descriptor,
};
pub use directory::{DirectoryError, DirectoryQuery, WorldDirectory};
