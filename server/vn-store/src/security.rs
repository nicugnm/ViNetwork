// SPDX-License-Identifier: MIT OR Apache-2.0
//! Security events raised by the store (threat model §9 schema, family `repl`: `pair_violation`, `bounds_fail`,
//! `unseen_id_reject`, `stale_lease`). They go to the `vn::security` tracing target; the per-child append-only
//! security log is a subscriber concern (threat model §9; not the store, ADR-0008 §D3).

use vn_types::{CellId, NodeId};

/// Tracing target of security events.
pub const TARGET: &str = "vn::security";

/// Emits a `repl` security event for a refused checkpoint batch.
pub fn repl(event: &'static str, cell: CellId, writer: NodeId, detail: &dyn std::fmt::Display) {
    tracing::warn!(
        target: TARGET,
        family = "repl",
        event,
        cell = cell.get(),
        node = writer.get(),
        detail = %detail,
        "checkpoint batch refused"
    );
}
