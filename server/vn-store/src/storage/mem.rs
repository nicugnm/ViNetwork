// SPDX-License-Identifier: MIT OR Apache-2.0
//! An in-memory [`Engine`] with an explicit durable/volatile split (ADR-0008 §D10 test double).
//!
//! `Immediate` commits update both copies; `Deferred` commits update only the volatile copy. [`MemEngine::crash`]
//! returns a new engine holding only what was durable, which is exactly what a process kill leaves behind on a disk
//! that honours fsync. [`MemEngine::fail_next_sync`] makes the next durable commit fail like an fsync error.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::engine::{Durability, Engine, Order, Rows, Table, WriteBatch, WriteOp};
use super::error::StorageError;

type Map = BTreeMap<(&'static str, Vec<u8>), Vec<u8>>;

#[derive(Debug, Default)]
struct State {
    durable: Map,
    volatile: Map,
    fail_next_sync: bool,
    failed: Option<String>,
    durable_commits: u64,
}

/// In-memory engine for deterministic tests.
#[derive(Debug, Default)]
pub struct MemEngine {
    state: Mutex<State>,
}

fn apply(map: &mut Map, op: &WriteOp) {
    match op {
        WriteOp::Put { table, key, value } => {
            map.insert((table.name(), key.clone()), value.clone());
        }
        WriteOp::Delete { table, key } => {
            map.remove(&(table.name(), key.clone()));
        }
        WriteOp::DeleteRange { table, start, end } => {
            if start <= end {
                let doomed: Vec<_> = map
                    .range((table.name(), start.clone())..=(table.name(), end.clone()))
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in doomed {
                    map.remove(&k);
                }
            }
        }
    }
}

impl MemEngine {
    /// An empty engine.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Simulates a process kill: a fresh engine holding only the durable state.
    pub fn crash(&self) -> MemEngine {
        let st = self.lock();
        MemEngine {
            state: Mutex::new(State {
                durable: st.durable.clone(),
                volatile: st.durable.clone(),
                ..State::default()
            }),
        }
    }

    /// Makes the next durable commit fail as if fsync had failed (the engine then fail-stops).
    pub fn fail_next_sync(&self) {
        self.lock().fail_next_sync = true;
    }

    /// Number of durable commits so far.
    pub fn durable_commits(&self) -> u64 {
        self.lock().durable_commits
    }

    /// Flips one byte of the stored value of `key` (both copies), for corruption drills.
    pub fn corrupt_value(&self, table: Table, key: &[u8], byte: usize) -> bool {
        let mut guard = self.lock();
        let st = &mut *guard;
        let mut hit = false;
        for map in [&mut st.durable, &mut st.volatile] {
            if let Some(v) = map.get_mut(&(table.name(), key.to_vec()))
                && let Some(b) = v.get_mut(byte)
            {
                *b ^= 0x5a;
                hit = true;
            }
        }
        hit
    }

    /// Every (table, key) currently visible, for test assertions.
    pub fn keys(&self, table: Table) -> Vec<Vec<u8>> {
        self.lock()
            .volatile
            .keys()
            .filter(|(t, _)| *t == table.name())
            .map(|(_, k)| k.clone())
            .collect()
    }
}

impl Engine for MemEngine {
    fn get(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let st = self.lock();
        if let Some(why) = &st.failed {
            return Err(StorageError::FailStopped(why.clone()));
        }
        Ok(st.volatile.get(&(table.name(), key.to_vec())).cloned())
    }

    fn scan(
        &self,
        table: Table,
        start: &[u8],
        end: &[u8],
        order: Order,
        limit: usize,
    ) -> Result<Rows, StorageError> {
        let st = self.lock();
        if let Some(why) = &st.failed {
            return Err(StorageError::FailStopped(why.clone()));
        }
        if start > end {
            return Ok(Vec::new());
        }
        let range = st
            .volatile
            .range((table.name(), start.to_vec())..=(table.name(), end.to_vec()));
        let map = |(k, v): (&(&'static str, Vec<u8>), &Vec<u8>)| (k.1.clone(), v.clone());
        Ok(match order {
            Order::Ascending => range.take(limit).map(map).collect(),
            Order::Descending => range.rev().take(limit).map(map).collect(),
        })
    }

    fn commit(&self, batch: WriteBatch, durability: Durability) -> Result<(), StorageError> {
        let mut st = self.lock();
        if let Some(why) = &st.failed {
            return Err(StorageError::FailStopped(why.clone()));
        }
        if durability == Durability::Immediate && st.fail_next_sync {
            let why = "injected fsync failure".to_owned();
            st.failed = Some(why.clone());
            return Err(StorageError::Io(std::io::Error::other(why)));
        }
        for op in batch.ops() {
            apply(&mut st.volatile, op);
        }
        if durability == Durability::Immediate {
            st.durable = st.volatile.clone();
            st.durable_commits = st.durable_commits.saturating_add(1);
        }
        Ok(())
    }

    fn is_failed(&self) -> bool {
        self.lock().failed.is_some()
    }
}
