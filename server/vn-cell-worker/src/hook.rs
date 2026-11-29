// SPDX-License-Identifier: MIT OR Apache-2.0
//! The sim executor's extension seam: where resource code runs from M2 (contracts §5.1 `sim` side, A6).
//!
//! M1 runs no scripts; the default [`NoHook`] does nothing. Tests install hooks that panic to exercise the
//! `catch_unwind` containment and attributed quarantine (ADR-0001 §4 I1-I2).
//! `// TODO(M2): the Luau host runs entity handlers here with budgets and taint-and-restart (contracts A6, §5.10).`

use vn_repl::EntityRecord;
use vn_types::{CellId, Tick};

use crate::msg::OwnerUpdate;

/// Called by Cells during their tick. Implementations may panic; the Cell is then FAULTED and discarded.
pub trait SimHook: Send {
    /// Before an owner update is validated and applied (input attribution is active).
    fn on_owner_update(&mut self, _cell: CellId, _record: &EntityRecord, _update: &OwnerUpdate) {}
    /// Once per tick per ACTIVE entity (entity attribution is active).
    fn on_entity_tick(&mut self, _cell: CellId, _record: &mut EntityRecord, _now: Tick) {}
}

/// The no-op hook.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHook;

impl SimHook for NoHook {}
