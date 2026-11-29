// SPDX-License-Identifier: MIT OR Apache-2.0
//! Security events raised by the cell manager (threat model §9; family `repl`: `resolve_fail`, `pair_violation`,
//! `stale_lease`; family `node`: heartbeat abuse). Gaps and fetches never raise one (A3).

/// Tracing target of security events.
pub const TARGET: &str = "vn::security";

/// Emits a security event.
pub fn event(
    family: &'static str,
    event: &'static str,
    node: Option<u32>,
    detail: &dyn std::fmt::Display,
) {
    tracing::warn!(target: TARGET, family, event, node, detail = %detail, "security event");
}
