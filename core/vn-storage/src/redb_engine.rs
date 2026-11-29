// SPDX-License-Identifier: MIT OR Apache-2.0
//! The redb engine (ADR-0008 §D1: redb pinned `=5.0.0`, `ExclusiveWriter` mode).
//!
//! - Durable commits use `Durability::Immediate` with **two-phase commit and quick-repair** (§D2, K3): stored values
//!   carry resource- and writer-chosen bytes, so redb's 1-phase xxhash checksum alone is not trusted; the record
//!   envelope's keyed tag covers the rest.
//! - Deferred commits use `Durability::None` (K2): atomic, lost as a whole on a crash, persisted by the next
//!   durable commit.
//! - Any commit error fail-stops the engine (§D2: an fsync error aborts the store child, never retried in place;
//!   `[ASSUMED]` Linux may drop dirty pages after a failed fsync).
//! - `relaxed` durability (every commit deferred) exists only for the dev profile (`store.durability = "relaxed"`).

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle};

use super::engine::{Durability, Engine, Order, Rows, Table, WriteBatch, WriteOp};
use super::error::StorageError;

/// Engine options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineOptions {
    /// Page-cache size in bytes (redb default is 1 GiB; a core child keeps it small) `[INVENTED]` 64 MiB.
    pub cache_bytes: usize,
    /// Dev profile only: every commit is deferred (ADR-0008 §D2). Production MUST keep `false`.
    pub relaxed_durability: bool,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            cache_bytes: 64 << 20,
            relaxed_durability: false,
        }
    }
}

/// Sets its flag when dropped. Declared after the database in [`RedbEngine`], so it drops after it (fields drop in
/// declaration order): the flag means "the file and its locks are released".
struct CloseSignal(Arc<AtomicBool>);

impl Drop for CloseSignal {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// A redb database behind the [`Engine`] trait.
pub struct RedbEngine {
    db: redb::Database,
    label: String,
    relaxed: bool,
    failed: OnceLock<String>,
    closed: CloseSignal,
}

impl fmt::Debug for RedbEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedbEngine")
            .field("label", &self.label)
            .field("relaxed", &self.relaxed)
            .field("failed", &self.failed.get())
            .finish()
    }
}

fn builder(options: &EngineOptions) -> redb::Builder {
    let mut b = redb::Builder::new();
    b.set_concurrency_mode(redb::ConcurrencyMode::ExclusiveWriter);
    b.set_cache_size(options.cache_bytes);
    b
}

/// Maps any redb error to a [`StorageError`]; redb's `Corrupted` becomes the corruption class.
pub(crate) fn map_redb<E: Into<redb::Error>>(e: E) -> StorageError {
    match e.into() {
        redb::Error::Corrupted(msg) => {
            tracing::error!(detail = %msg, "redb reported corruption");
            StorageError::Corrupted {
                table: "<engine>",
                key: String::new(),
                reason: "engine reported corruption",
            }
        }
        redb::Error::Io(io) => StorageError::Io(io),
        other => StorageError::Engine(other.to_string()),
    }
}

impl RedbEngine {
    /// Opens (or creates) the database file at `path`.
    pub fn open(path: &Path, options: EngineOptions) -> Result<Self, StorageError> {
        let db = builder(&options).create(path).map_err(map_redb)?;
        tracing::info!(path = %path.display(), relaxed = options.relaxed_durability, "store engine opened");
        Ok(Self::wrap(db, path.display().to_string(), options))
    }

    /// Opens (or creates) a database on a custom backend (fault injection, ADR-0008 §D10 / K5).
    pub fn open_with_backend(
        backend: impl redb::StorageBackend,
        label: &str,
        options: EngineOptions,
    ) -> Result<Self, StorageError> {
        let db = builder(&options)
            .create_with_backend(backend)
            .map_err(map_redb)?;
        Ok(Self::wrap(db, label.to_owned(), options))
    }

    fn wrap(db: redb::Database, label: String, options: EngineOptions) -> Self {
        Self {
            db,
            label,
            relaxed: options.relaxed_durability,
            failed: OnceLock::new(),
            closed: CloseSignal(Arc::new(AtomicBool::new(false))),
        }
    }

    fn guard(&self) -> Result<(), StorageError> {
        match self.failed.get() {
            Some(why) => Err(StorageError::FailStopped(why.clone())),
            None => Ok(()),
        }
    }

    fn fail(&self, err: StorageError) -> StorageError {
        let why = err.to_string();
        if self.failed.set(why.clone()).is_ok() {
            tracing::error!(engine = %self.label, error = %why, "store engine fail-stopped");
        }
        err
    }

    fn commit_inner(&self, batch: WriteBatch, durability: Durability) -> Result<(), StorageError> {
        let mut txn = self.db.begin_write().map_err(map_redb)?;
        let durable = durability == Durability::Immediate && !self.relaxed;
        if durable {
            txn.set_durability(redb::Durability::Immediate)
                .map_err(map_redb)?;
            txn.set_two_phase_commit(true);
            txn.set_quick_repair(true);
        } else {
            txn.set_durability(redb::Durability::None)
                .map_err(map_redb)?;
        }
        {
            let mut ops = batch.into_ops().into_iter().peekable();
            while let Some(first) = ops.next() {
                let table = op_table(&first);
                let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table.name());
                let mut t = txn.open_table(def).map_err(map_redb)?;
                apply_op(&mut t, first)?;
                // Keep the table open while consecutive operations target it.
                while let Some(next) = ops.next_if(|op| op_table(op) == table) {
                    apply_op(&mut t, next)?;
                }
            }
        }
        txn.commit().map_err(map_redb)
    }
}

type GuardPair<'a> = (
    redb::AccessGuard<'a, &'static [u8]>,
    redb::AccessGuard<'a, &'static [u8]>,
);

fn op_table(op: &WriteOp) -> Table {
    match op {
        WriteOp::Put { table, .. }
        | WriteOp::Delete { table, .. }
        | WriteOp::DeleteRange { table, .. } => *table,
    }
}

fn apply_op(
    t: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    op: WriteOp,
) -> Result<(), StorageError> {
    match op {
        WriteOp::Put { key, value, .. } => {
            t.insert(key.as_slice(), value.as_slice())
                .map_err(map_redb)?;
        }
        WriteOp::Delete { key, .. } => {
            t.remove(key.as_slice()).map_err(map_redb)?;
        }
        WriteOp::DeleteRange { start, end, .. } => {
            if start <= end {
                t.retain_in(start.as_slice()..=end.as_slice(), |_, _| false)
                    .map_err(map_redb)?;
            }
        }
    }
    Ok(())
}

impl Engine for RedbEngine {
    fn get(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.guard()?;
        let rtxn = self.db.begin_read().map_err(map_redb)?;
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table.name());
        let t = match rtxn.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(self.fail(map_redb(e))),
        };
        match t.get(key) {
            Ok(v) => Ok(v.map(|g| g.value().to_vec())),
            Err(e) => Err(self.fail(map_redb(e))),
        }
    }

    fn scan(
        &self,
        table: Table,
        start: &[u8],
        end: &[u8],
        order: Order,
        limit: usize,
    ) -> Result<Rows, StorageError> {
        self.guard()?;
        if start > end || limit == 0 {
            return Ok(Vec::new());
        }
        let rtxn = self.db.begin_read().map_err(map_redb)?;
        let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(table.name());
        let t = match rtxn.open_table(def) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(self.fail(map_redb(e))),
        };
        let range = t.range(start..=end).map_err(|e| self.fail(map_redb(e)))?;
        let mut out = Vec::new();
        let mut push = |item: Result<GuardPair<'_>, redb::StorageError>| {
            item.map(|(k, v)| out.push((k.value().to_vec(), v.value().to_vec())))
                .map_err(map_redb)
        };
        match order {
            Order::Ascending => {
                for item in range.take(limit) {
                    push(item).map_err(|e| self.fail(e))?;
                }
            }
            Order::Descending => {
                for item in range.rev().take(limit) {
                    push(item).map_err(|e| self.fail(e))?;
                }
            }
        }
        Ok(out)
    }

    fn commit(&self, batch: WriteBatch, durability: Durability) -> Result<(), StorageError> {
        self.guard()?;
        if batch.is_empty() {
            return Ok(());
        }
        self.commit_inner(batch, durability)
            .map_err(|e| self.fail(e))
    }

    fn check_integrity(&self) -> Result<bool, StorageError> {
        self.guard()?;
        // `Database::check_integrity` needs `&mut`; a read transaction over every table is the online check.
        // TODO(M2): offline `vn admin store check` runs redb's full `check_integrity` on a stopped world
        // (ADR-0008 §D2).
        let rtxn = self.db.begin_read().map_err(map_redb)?;
        let tables = rtxn.list_tables().map_err(map_redb)?;
        for handle in tables {
            let def: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new(handle.name());
            let t = rtxn.open_table(def).map_err(|e| self.fail(map_redb(e)))?;
            for item in t.iter().map_err(|e| self.fail(map_redb(e)))? {
                item.map_err(|e| self.fail(map_redb(e)))?;
            }
        }
        Ok(true)
    }

    fn is_failed(&self) -> bool {
        self.failed.get().is_some()
    }

    fn closed_flag(&self) -> Option<Arc<AtomicBool>> {
        Some(Arc::clone(&self.closed.0))
    }
}
