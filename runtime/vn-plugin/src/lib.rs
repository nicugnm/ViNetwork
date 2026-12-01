// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-plugin: what the plugin host and plugins share
//!
//! Governing documents: ADR-0001 rev 4 §2 (native plugins, isolated by default, one generated function table
//! in-process and over IPC), ADR-0006 §5 M3 (`vn_plugin.h`, IPC stubs, harnesses), §6 (type mapping), §8
//! (validators), contracts rev 3 §4.2 and §5.3 P8.
//!
//! | Module | What |
//! |---|---|
//! | [`abi`] | the `#[repr(C)]` mirror of `abi/vn_plugin.h` (ABI v1): status codes, call context, completion, host and plugin tables |
//! | [`wire`] | the canonical encoding of arguments and results (one schema-directed binary form, shared by C, C++ and Rust) |
//! | [`ipc`] | the frames between the plugin host and a plugin-host child (bounded, panic-free decoding) |
//! | `schema` (feature `schema`) | the host side: a plugin's pinned IR, value decoding and encoding, the vn-idl-ir validators |
//!
//! The canonical encoding (little-endian, no padding, no field names) is defined once in [`wire`] and mirrored by
//! the generated C codecs in `vn_plugin.h` and the generated Rust bindings of `vn-plugin-sdk`. Everything that
//! decodes is untrusted-input code (ADR-0001 §4 I0): no panics, bounded work and allocations.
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

pub mod abi;
pub mod ipc;
#[cfg(feature = "schema")]
pub mod schema;
pub mod wire;

pub use abi::Status;
