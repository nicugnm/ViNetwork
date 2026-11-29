// SPDX-License-Identifier: MIT OR Apache-2.0
//! Security events (threat model §9 `vn:security/event` v1, families `repl`, `val`, `flt`).
//!
//! The worker records events in memory for its host and traces them on target `vn::security`; the host appends them
//! to the child's own event log (never the store). Flood control (aggregation per type and subject per 10 s) is the
//! log writer's job. Gaps and fetches never produce events (A3).

use vn_types::{CellId, CellLeaseToken, EntityId, SessionId, Tick};

/// One security event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityEvent {
    /// `<family>.<name>` from the catalogue.
    pub ty: &'static str,
    /// The rule clause (`A3.link`, `D8.path`, `V8.vel`, `Q2`…).
    pub rule: &'static str,
    /// World tick.
    pub tick: Tick,
    /// The Cell concerned.
    pub cell: Option<CellId>,
    /// The entity concerned.
    pub entity: Option<EntityId>,
    /// The session concerned.
    pub session: Option<SessionId>,
    /// The sending Cell, for `repl` events.
    pub sender: Option<CellLeaseToken>,
}

/// Most events kept in memory between drains. `[INVENTED]` (threat model: ≤200 events/s per child).
pub const MAX_PENDING_EVENTS: usize = 4096;

/// Records and traces an event (dropping beyond the bound, which the log writer reports as `log.dropped`).
pub(crate) fn emit(events: &mut Vec<SecurityEvent>, ev: SecurityEvent) {
    tracing::warn!(
        target: "vn::security",
        ty = ev.ty,
        rule = ev.rule,
        tick = ev.tick.get(),
        cell = ?ev.cell,
        entity = ?ev.entity,
        session = ?ev.session,
        sender = ?ev.sender,
        "security event"
    );
    if events.len() < MAX_PENDING_EVENTS {
        events.push(ev);
    }
}
