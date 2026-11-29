// SPDX-License-Identifier: MIT OR Apache-2.0
//! Security events raised by `egress` (threat model §9, family `sbx`, type `egress_refused`). They go to the
//! `vn::security` tracing target; the per-child append-only security log is a subscriber concern.
//!
//! Only the origin is logged, never the path or query: script-built URLs may carry secrets.

use std::fmt;

use crate::policy::Principal;

/// Tracing target of security events.
pub const TARGET: &str = "vn::security";

/// Emits `sbx.egress_refused`.
pub fn egress_refused(principal: &Principal, reason: &'static str, origin: &dyn fmt::Display) {
    tracing::warn!(
        target: TARGET,
        family = "sbx",
        event = "egress_refused",
        principal = %principal,
        reason,
        origin = %origin,
        "egress refused"
    );
}
