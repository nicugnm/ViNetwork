// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-idl-ir`: the run-time half of the ViNetwork API IDL (ADR-0006 rev 4.1; contracts rev 3 §4.1, §5.3, §5.13).
//!
//! | Module | What |
//! |---|---|
//! | [`ir`] | the language-neutral IR (`api.json`) every generator and validator reads |
//! | [`tags`] | the `@vn` doc-comment tags of the ViNetwork WIT profile (ADR-0006 §2) |
//! | [`names`] | identifier case conversion and keyword escaping per target language |
//! | [`bundle`] | `schema.json`: the resource IR fragment `vn build` writes into a bundle, and its service declarations |
//! | [`constraints`] | effective value constraints of a position (its own tags plus every alias passed through) |
//! | [`validate`] | the IR-driven validator for schemas known only at run time (ADR-0006 §8) |
//! | [`plugin`] | the plugin schema hash and function table (ADR-0006 §5 M3, `vn_plugin.h`) |
//!
//! The WIT front end, the lint gate, the generators and the versioning diff live in the `vn-idl` tool, which
//! re-exports these modules under the same paths (`vn_idl::ir`, `vn_idl::validate`, ...). This crate exists so that
//! run-time consumers (the plugin host role and `vn-plugin`'s schema codec) do not link the toolchain: contracts rev 3
//! §3.3 B2 lets role crates depend only on `core/*`, `runtime/*` and `vn-bus`.
//!
//! IRs and values can be third-party input (resource and plugin schemas, plugin results), so everything here follows
//! the ingress rules of ADR-0001 §4 I0: no panics on input, bounded work.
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

pub mod bundle;
pub mod constraints;
pub mod ir;
pub mod names;
pub mod plugin;
pub mod tags;
pub mod validate;

use sha2::{Digest as _, Sha256};

/// Errors of the IR-level computations (schema hash, type closures). `vn-idl` converts them into its own error type
/// with the same messages.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IrError {
    /// A reference to an interface or type the IR does not hold, or a construct outside the profile.
    #[error("WIT resolve error: {0}")]
    Resolve(String),
    /// A bound on the work was exceeded.
    #[error("limit exceeded: {0}")]
    Limit(String),
}

/// `sha256:<lowercase hex>` of `bytes` (the spelling of every digest in `api.lock.json`, `digests.json` and plugin
/// schema hashes).
pub fn sha256_tag(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        s.push(char::from(
            HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_tag_spelling() {
        assert_eq!(
            sha256_tag(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn errors_keep_the_toolchain_messages() {
        assert_eq!(
            IrError::Resolve("x".into()).to_string(),
            "WIT resolve error: x"
        );
        assert_eq!(IrError::Limit("y".into()).to_string(), "limit exceeded: y");
    }
}
