// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `Engine` trait (ADR-0008 §D1): the only interface the store and the ConsensusLog use, so the engine can be
//! replaced behind it (R8-1 fallback) and faults can be injected (§D10).
//!
//! The model is deliberately small: named tables of byte keys and byte values, atomic write batches with an explicit
//! durability level, and bounded range scans. Ranges are **inclusive** on both ends, which is what fixed-width
//! big-endian keys need (`[group][index]` up to `[group][u64::MAX]`).

use std::fmt;

use super::error::StorageError;

/// A table name. Tables are created on first write; reading a table that was never written yields nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Table(&'static str);

impl Table {
    /// A table called `name`.
    pub const fn new(name: &'static str) -> Self {
        Self(name)
    }
    /// The table name.
    pub const fn name(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Durability of one commit (ADR-0008 §D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// Durable when `commit` returns: fsync, two-phase commit, quick-repair (log commits, votes, snapshots).
    Immediate,
    /// Atomic but not durable until a later `Immediate` commit (redb `Durability::None`, K2): lost entirely on a
    /// crash, never partially.
    Deferred,
}

/// One operation of a write batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteOp {
    /// Insert or replace `key`.
    Put {
        /// Table.
        table: Table,
        /// Key.
        key: Vec<u8>,
        /// Value.
        value: Vec<u8>,
    },
    /// Remove `key` if present.
    Delete {
        /// Table.
        table: Table,
        /// Key.
        key: Vec<u8>,
    },
    /// Remove every key in `start..=end`.
    DeleteRange {
        /// Table.
        table: Table,
        /// First key (inclusive).
        start: Vec<u8>,
        /// Last key (inclusive).
        end: Vec<u8>,
    },
}

/// An atomic set of writes: all or nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteBatch {
    ops: Vec<WriteOp>,
    bytes: usize,
}

impl WriteBatch {
    /// An empty batch.
    pub const fn new() -> Self {
        Self {
            ops: Vec::new(),
            bytes: 0,
        }
    }
    /// Adds a put.
    pub fn put(
        &mut self,
        table: Table,
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) -> &mut Self {
        let (key, value) = (key.into(), value.into());
        self.bytes = self
            .bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
        self.ops.push(WriteOp::Put { table, key, value });
        self
    }
    /// Adds a delete.
    pub fn delete(&mut self, table: Table, key: impl Into<Vec<u8>>) -> &mut Self {
        let key = key.into();
        self.bytes = self.bytes.saturating_add(key.len());
        self.ops.push(WriteOp::Delete { table, key });
        self
    }
    /// Adds an inclusive range delete.
    pub fn delete_range(
        &mut self,
        table: Table,
        start: impl Into<Vec<u8>>,
        end: impl Into<Vec<u8>>,
    ) -> &mut Self {
        let (start, end) = (start.into(), end.into());
        self.bytes = self
            .bytes
            .saturating_add(start.len())
            .saturating_add(end.len());
        self.ops.push(WriteOp::DeleteRange { table, start, end });
        self
    }
    /// Moves every operation of `other` after this batch's, in order (group commit merges the batches of many
    /// Raft groups into one durable commit; their keys are group-prefixed, so they never conflict).
    pub fn append(&mut self, other: WriteBatch) -> &mut Self {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.ops.extend(other.ops);
        self
    }
    /// Number of operations.
    pub fn len(&self) -> usize {
        self.ops.len()
    }
    /// True if the batch has no operations.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
    /// Approximate payload bytes (keys plus values).
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    /// The operations, in order.
    pub fn ops(&self) -> &[WriteOp] {
        &self.ops
    }
    /// Consumes the batch.
    pub fn into_ops(self) -> Vec<WriteOp> {
        self.ops
    }
}

/// Scan order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// Smallest key first.
    Ascending,
    /// Largest key first.
    Descending,
}

/// Rows returned by a scan: `(key, value)` pairs.
pub type Rows = Vec<(Vec<u8>, Vec<u8>)>;

/// A key-value storage engine.
///
/// Implementations are **fail-stop**: after a commit fails (I/O, fsync) or corruption is detected, every further
/// call returns [`StorageError::FailStopped`] until the process restarts (ADR-0008 §D2).
pub trait Engine: Send + Sync + fmt::Debug + 'static {
    /// Reads one key.
    fn get(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError>;

    /// Reads up to `limit` entries with `start ≤ key ≤ end`, in `order`.
    fn scan(
        &self,
        table: Table,
        start: &[u8],
        end: &[u8],
        order: Order,
        limit: usize,
    ) -> Result<Rows, StorageError>;

    /// Applies `batch` atomically with `durability`.
    fn commit(&self, batch: WriteBatch, durability: Durability) -> Result<(), StorageError>;

    /// Runs the engine's own structural check (offline-grade; `vn admin store check`). Default: nothing to check.
    fn check_integrity(&self) -> Result<bool, StorageError> {
        Ok(true)
    }

    /// True once the engine fail-stopped.
    fn is_failed(&self) -> bool;

    /// A flag that turns true once the engine released its files (after its last handle was dropped and the
    /// underlying database closed). `None` for engines without files.
    fn closed_flag(&self) -> Option<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        None
    }
}

/// Remembers engines a component opened, so its shutdown can wait until they are really closed.
#[derive(Debug, Default)]
pub struct EngineReleaseGuard {
    entries: Vec<ReleaseEntry>,
}

#[derive(Debug)]
struct ReleaseEntry {
    weak: std::sync::Weak<dyn Engine>,
    external: usize,
    closed: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl EngineReleaseGuard {
    /// Records `engine`; references its caller holds at this point are not waited for.
    pub fn track(&mut self, engine: &std::sync::Arc<dyn Engine>) {
        let external = std::sync::Arc::strong_count(engine).saturating_sub(1);
        self.entries.push(ReleaseEntry {
            weak: std::sync::Arc::downgrade(engine),
            external,
            closed: if external == 0 {
                engine.closed_flag()
            } else {
                None
            },
        });
    }

    /// True once every tracked engine is released: closed (if it reports closing) or down to its external
    /// references. Note `Arc` decrements the count before the destructor runs, so the close flag is what proves a
    /// file engine finished closing.
    pub fn released(&self) -> bool {
        self.entries.iter().all(|e| match &e.closed {
            Some(flag) => flag.load(std::sync::atomic::Ordering::Acquire),
            None => e.weak.strong_count() <= e.external,
        })
    }

    /// Waits (polling every 10 ms, at most `timeout`) until [`EngineReleaseGuard::released`].
    pub async fn wait(&self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now().checked_add(timeout);
        loop {
            if self.released() {
                return true;
            }
            if deadline.is_none_or(|d| std::time::Instant::now() >= d) {
                tracing::warn!("storage engines still referenced after shutdown");
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
}
