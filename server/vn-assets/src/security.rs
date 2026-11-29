// SPDX-License-Identifier: MIT OR Apache-2.0
//! Security events raised by `assets` (threat model §9). They go to the `vn::security` tracing target; the per-child
//! append-only security log is a subscriber concern.
//!
//! Integrity failures use the existing catalogue type `supply.signature_fail` with a `rule` naming what failed
//! (`assets.manifest_signature`, `assets.blob_digest`); a dedicated type is a NEEDS for the security-engineer.

use crate::digest::Digest;

/// Tracing target of security events.
pub const TARGET: &str = "vn::security";

/// Emits `supply.signature_fail` for a manifest or blob that failed verification.
pub fn integrity_failed(
    rule: &'static str,
    action: &'static str,
    digest: Option<&Digest>,
    reason: &dyn std::fmt::Display,
) {
    let digest = digest.map(ToString::to_string).unwrap_or_default();
    tracing::error!(
        target: TARGET,
        family = "supply",
        event = "signature_fail",
        rule,
        action,
        digest = %digest,
        reason = %reason,
        "asset integrity check failed"
    );
}
