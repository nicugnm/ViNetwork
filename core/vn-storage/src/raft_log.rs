// SPDX-License-Identifier: MIT OR Apache-2.0
//! openraft log storage over an [`Engine`] (ADR-0008 §D1, §D2; K9).
//!
//! One log database per process hosts many Raft groups (`data/store/log.redb` holds every store partition's log;
//! `data/raft/log.redb` the ConsensusLog). Keys are fixed-width big-endian so ranges are contiguous per group:
//!
//! | Table | Key | Value (enveloped) |
//! |---|---|---|
//! | `raft_log` | group u64 ‖ index u64 | postcard(`C::Entry`) |
//! | `raft_meta` | group u64 ‖ tag u8 (1 vote, 2 committed, 3 last purged, 16 replica id) | postcard(value) |
//!
//! **Replica identity.** The Raft voter id of the replica that owns a log database is persisted in it
//! ([`load_replica_id`], [`store_replica_id`]) under a domain the caller reserves (no Raft group uses it). It is chosen
//! once, at the first initialisation, and never derived from a per-spawn bus `NodeId`: the supervisor enrols every
//! child under a fresh NodeId on each start, and a one-voter group whose voter id changed can never elect itself
//! again (T4code-2).
//!
//! **Durability.** `append`, `save_vote` and `truncate_after` commit `Immediate` (fsync, 2PC, quick-repair) and only
//! then call openraft's flush callback, so "the Raft log is the durability point" (§D2). `save_committed` and
//! `purge` are deferred: losing them in a crash only makes the restarted node re-apply or keep a few more entries.
//!
//! **Group commit (§D2).** A log built with [`LogStore::with_writer`] sends its durable commits through the
//! process's [`LogWriter`], which merges every hosted group's appends into one fsync per 2 ms / 4 MiB batch. A log
//! built with [`LogStore::new`] commits each write on its own (tests, tools). Either way the blocking commit runs
//! on tokio's blocking pool.

use std::fmt::Debug;
use std::io;
use std::marker::PhantomData;
use std::ops::{Bound, RangeBounds};
use std::sync::Arc;

use openraft::entry::RaftEntry;
use openraft::storage::{IOFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::type_config::alias::{LogIdOf, VoteOf};
use openraft::{OptionalSend, RaftTypeConfig};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::codec::{from_postcard, to_postcard};
use super::engine::{Durability, Engine, Order, Table, WriteBatch};
use super::envelope::{self, RecordKind, Scope, TagKey};
use super::error::StorageError;
use super::group_commit::LogWriter;

/// The log table.
pub const LOG_TABLE: Table = Table::new("raft_log");
/// The Raft metadata table.
pub const META_TABLE: Table = Table::new("raft_meta");
/// Largest encoded log entry `[INVENTED]`: one checkpoint batch (≤8 MiB, ADR-0008 §D4) plus framing.
pub const MAX_ENTRY_BYTES: usize = 9 << 20;
/// Largest encoded metadata value `[INVENTED]`.
pub const MAX_META_BYTES: usize = 64 << 10;

const META_VOTE: u8 = 1;
const META_COMMITTED: u8 = 2;
const META_PURGED: u8 = 3;
const META_REPLICA: u8 = 16;

/// The key of entry `index` of `group`.
pub fn entry_key(group: u64, index: u64) -> [u8; 16] {
    let mut k = [0u8; 16];
    let (g, i) = k.split_at_mut(8);
    g.copy_from_slice(&group.to_be_bytes());
    i.copy_from_slice(&index.to_be_bytes());
    k
}

fn meta_key(group: u64, tag: u8) -> [u8; 9] {
    let mut k = [0u8; 9];
    let (g, t) = k.split_at_mut(8);
    g.copy_from_slice(&group.to_be_bytes());
    t.copy_from_slice(&[tag]);
    k
}

/// Log storage of one Raft group. Cheap to clone; clones share the engine.
pub struct LogStore<C> {
    engine: Arc<dyn Engine>,
    writer: Option<LogWriter>,
    group: u64,
    tag_key: TagKey,
    _c: PhantomData<fn() -> C>,
}

impl<C> Clone for LogStore<C> {
    fn clone(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            writer: self.writer.clone(),
            group: self.group,
            tag_key: self.tag_key.clone(),
            _c: PhantomData,
        }
    }
}

impl<C> Debug for LogStore<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogStore")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

/// Runs a durable engine commit on the blocking pool (fsync must not stall a tokio worker).
async fn commit_blocking(
    engine: Arc<dyn Engine>,
    batch: WriteBatch,
    durability: Durability,
) -> Result<(), io::Error> {
    match tokio::task::spawn_blocking(move || engine.commit(batch, durability)).await {
        Ok(r) => r.map_err(io::Error::from),
        Err(join) => Err(io::Error::other(format!(
            "storage commit task failed: {join}"
        ))),
    }
}

fn bounds(range: &impl RangeBounds<u64>) -> Option<(u64, u64)> {
    let start = match range.start_bound() {
        Bound::Included(s) => *s,
        Bound::Excluded(s) => s.checked_add(1)?,
        Bound::Unbounded => 0,
    };
    let end = match range.end_bound() {
        Bound::Included(e) => *e,
        Bound::Excluded(e) => e.checked_sub(1)?,
        Bound::Unbounded => u64::MAX,
    };
    (start <= end).then_some((start, end))
}

impl<C> LogStore<C>
where
    C: RaftTypeConfig,
    C::Entry: Serialize + DeserializeOwned,
    VoteOf<C>: Serialize + DeserializeOwned,
    LogIdOf<C>: Serialize + DeserializeOwned,
{
    /// The log of `group` in `engine`, with records tagged under `tag_key`; each durable write commits alone.
    pub fn new(engine: Arc<dyn Engine>, group: u64, tag_key: TagKey) -> Self {
        Self {
            engine,
            writer: None,
            group,
            tag_key,
            _c: PhantomData,
        }
    }

    /// The log of `group` on the process's group-commit `writer` (its engine is the log database).
    pub fn with_writer(writer: LogWriter, group: u64, tag_key: TagKey) -> Self {
        Self {
            engine: Arc::clone(writer.engine()),
            writer: Some(writer),
            group,
            tag_key,
            _c: PhantomData,
        }
    }

    /// Commits a durable batch: through the group-commit writer if there is one, else on its own.
    async fn commit_durable(&self, batch: WriteBatch) -> Result<(), io::Error> {
        match &self.writer {
            Some(w) => w.commit(batch).await,
            None => commit_blocking(Arc::clone(&self.engine), batch, Durability::Immediate).await,
        }
    }

    /// The group id.
    pub fn group(&self) -> u64 {
        self.group
    }

    fn seal_entry(&self, entry: &C::Entry) -> Result<([u8; 16], Vec<u8>), StorageError> {
        let key = entry_key(self.group, entry.index());
        let payload = to_postcard(entry, MAX_ENTRY_BYTES)?;
        let scope = Scope {
            domain: self.group,
            table: LOG_TABLE.name(),
            key: &key,
        };
        Ok((
            key,
            envelope::seal(&self.tag_key, scope, RecordKind::LogEntry, &payload)?,
        ))
    }

    fn open_entry(&self, key: &[u8], value: &[u8]) -> Result<C::Entry, StorageError> {
        let scope = Scope {
            domain: self.group,
            table: LOG_TABLE.name(),
            key,
        };
        let payload = envelope::open(&self.tag_key, scope, RecordKind::LogEntry, value)?;
        let entry: C::Entry = from_postcard(payload, MAX_ENTRY_BYTES)
            .map_err(|_| StorageError::corrupted(LOG_TABLE.name(), key, "undecodable log entry"))?;
        // The entry must sit at its own index: a misplaced entry is corruption, not data.
        if key != entry_key(self.group, entry.index()).as_slice() {
            return Err(StorageError::corrupted(
                LOG_TABLE.name(),
                key,
                "log entry under a foreign key",
            ));
        }
        Ok(entry)
    }

    fn read_meta<T: DeserializeOwned>(&self, tag: u8) -> Result<Option<T>, StorageError> {
        let key = meta_key(self.group, tag);
        let Some(raw) = self.engine.get(META_TABLE, &key)? else {
            return Ok(None);
        };
        let scope = Scope {
            domain: self.group,
            table: META_TABLE.name(),
            key: &key,
        };
        let payload = envelope::open(&self.tag_key, scope, RecordKind::RaftMeta, &raw)?;
        from_postcard(payload, MAX_META_BYTES)
            .map(Some)
            .map_err(|_| {
                StorageError::corrupted(META_TABLE.name(), &key, "undecodable raft metadata")
            })
    }

    fn meta_put<T: Serialize>(
        &self,
        batch: &mut WriteBatch,
        tag: u8,
        value: &T,
    ) -> Result<(), StorageError> {
        let key = meta_key(self.group, tag);
        let payload = to_postcard(value, MAX_META_BYTES)?;
        let scope = Scope {
            domain: self.group,
            table: META_TABLE.name(),
            key: &key,
        };
        batch.put(
            META_TABLE,
            key.to_vec(),
            envelope::seal(&self.tag_key, scope, RecordKind::RaftMeta, &payload)?,
        );
        Ok(())
    }

    /// Reads entries with index in `start..=end` (synchronous; used by the reader and tools).
    pub fn read_range(&self, start: u64, end: u64) -> Result<Vec<C::Entry>, StorageError> {
        let rows = self.engine.scan(
            LOG_TABLE,
            &entry_key(self.group, start),
            &entry_key(self.group, end),
            Order::Ascending,
            usize::MAX,
        )?;
        rows.iter().map(|(k, v)| self.open_entry(k, v)).collect()
    }

    /// The last entry's log id, if any entry is stored.
    pub fn last_entry_id(&self) -> Result<Option<LogIdOf<C>>, StorageError> {
        let rows = self.engine.scan(
            LOG_TABLE,
            &entry_key(self.group, 0),
            &entry_key(self.group, u64::MAX),
            Order::Descending,
            1,
        )?;
        match rows.first() {
            Some((k, v)) => Ok(Some(self.open_entry(k, v)?.log_id())),
            None => Ok(None),
        }
    }
}

impl<C> RaftLogReader<C> for LogStore<C>
where
    C: RaftTypeConfig,
    C::Entry: Serialize + DeserializeOwned,
    VoteOf<C>: Serialize + DeserializeOwned,
    LogIdOf<C>: Serialize + DeserializeOwned,
{
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<C::Entry>, io::Error> {
        match bounds(&range) {
            Some((start, end)) => self.read_range(start, end).map_err(io::Error::from),
            None => Ok(Vec::new()),
        }
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<C>>, io::Error> {
        self.read_meta(META_VOTE).map_err(io::Error::from)
    }
}

impl<C> RaftLogStorage<C> for LogStore<C>
where
    C: RaftTypeConfig,
    C::Entry: Serialize + DeserializeOwned,
    VoteOf<C>: Serialize + DeserializeOwned,
    LogIdOf<C>: Serialize + DeserializeOwned,
{
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<C>, io::Error> {
        let last_purged_log_id: Option<LogIdOf<C>> =
            self.read_meta(META_PURGED).map_err(io::Error::from)?;
        let last = self.last_entry_id().map_err(io::Error::from)?;
        let last_log_id = match last {
            Some(id) => Some(id),
            None => last_purged_log_id.clone(),
        };
        Ok(LogState {
            last_purged_log_id,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &VoteOf<C>) -> Result<(), io::Error> {
        let mut batch = WriteBatch::new();
        self.meta_put(&mut batch, META_VOTE, vote)
            .map_err(io::Error::from)?;
        self.commit_durable(batch).await
    }

    async fn save_committed(&mut self, committed: Option<LogIdOf<C>>) -> Result<(), io::Error> {
        let mut batch = WriteBatch::new();
        self.meta_put(&mut batch, META_COMMITTED, &committed)
            .map_err(io::Error::from)?;
        // Deferred: a lost `committed` only means re-applying fewer entries before the election re-commits them.
        self.engine
            .commit(batch, Durability::Deferred)
            .map_err(io::Error::from)
    }

    async fn read_committed(&mut self) -> Result<Option<LogIdOf<C>>, io::Error> {
        let v: Option<Option<LogIdOf<C>>> =
            self.read_meta(META_COMMITTED).map_err(io::Error::from)?;
        Ok(v.flatten())
    }

    async fn append<I>(&mut self, entries: I, callback: IOFlushed<C>) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = C::Entry> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut batch = WriteBatch::new();
        let mut count = 0usize;
        for entry in entries {
            let (key, value) = self.seal_entry(&entry).map_err(io::Error::from)?;
            batch.put(LOG_TABLE, key.to_vec(), value);
            count = count.saturating_add(1);
        }
        let bytes = batch.bytes();
        let result = self.commit_durable(batch).await;
        match &result {
            Ok(()) => tracing::trace!(group = self.group, count, bytes, "raft log append durable"),
            Err(e) => {
                tracing::error!(group = self.group, count, error = %e, "raft log append failed")
            }
        }
        let flushed = match &result {
            Ok(()) => Ok(()),
            Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
        };
        callback.io_completed(flushed);
        result
    }

    async fn truncate_after(&mut self, last_log_id: Option<LogIdOf<C>>) -> Result<(), io::Error> {
        let start = match &last_log_id {
            Some(id) => match id.index.checked_add(1) {
                Some(s) => s,
                None => return Ok(()),
            },
            None => 0,
        };
        let mut batch = WriteBatch::new();
        batch.delete_range(
            LOG_TABLE,
            entry_key(self.group, start).to_vec(),
            entry_key(self.group, u64::MAX).to_vec(),
        );
        self.commit_durable(batch).await
    }

    async fn purge(&mut self, log_id: LogIdOf<C>) -> Result<(), io::Error> {
        let mut batch = WriteBatch::new();
        self.meta_put(&mut batch, META_PURGED, &log_id)
            .map_err(io::Error::from)?;
        batch.delete_range(
            LOG_TABLE,
            entry_key(self.group, 0).to_vec(),
            entry_key(self.group, log_id.index).to_vec(),
        );
        // Deferred: the purge pointer and the deletion are one atomic batch; losing both in a crash is harmless.
        self.engine
            .commit(batch, Durability::Deferred)
            .map_err(io::Error::from)
    }
}

/// The persisted Raft voter id of this replica, stored under `domain` (a group id no Raft group of `engine` uses),
/// or `None` if none was stored yet. The record is tag-verified like every Raft metadata record (scrubbed with
/// [`META_TABLE`]).
pub fn load_replica_id(
    engine: &dyn Engine,
    tag_key: &TagKey,
    domain: u64,
) -> Result<Option<u64>, StorageError> {
    let key = meta_key(domain, META_REPLICA);
    let Some(raw) = engine.get(META_TABLE, &key)? else {
        return Ok(None);
    };
    let scope = Scope {
        domain,
        table: META_TABLE.name(),
        key: &key,
    };
    let payload = envelope::open(tag_key, scope, RecordKind::RaftMeta, &raw)?;
    let id: u64 = from_postcard(payload, MAX_META_BYTES)
        .map_err(|_| StorageError::corrupted(META_TABLE.name(), &key, "undecodable replica id"))?;
    if id == 0 {
        return Err(StorageError::corrupted(
            META_TABLE.name(),
            &key,
            "replica id 0",
        ));
    }
    Ok(Some(id))
}

/// Persists `id` (non-zero) as this replica's Raft voter id under `domain`, durably (fsync) before it is used.
pub fn store_replica_id(
    engine: &dyn Engine,
    tag_key: &TagKey,
    domain: u64,
    id: u64,
) -> Result<(), StorageError> {
    let key = meta_key(domain, META_REPLICA);
    if id == 0 {
        return Err(StorageError::corrupted(
            META_TABLE.name(),
            &key,
            "replica id 0",
        ));
    }
    let payload = to_postcard(&id, MAX_META_BYTES)?;
    let scope = Scope {
        domain,
        table: META_TABLE.name(),
        key: &key,
    };
    let mut batch = WriteBatch::new();
    batch.put(
        META_TABLE,
        key.to_vec(),
        envelope::seal(tag_key, scope, RecordKind::RaftMeta, &payload)?,
    );
    engine.commit(batch, Durability::Immediate)
}

#[cfg(test)]
mod replica_tests {
    use super::*;
    use crate::mem::MemEngine;

    #[test]
    fn replica_id_round_trips_and_is_tag_checked() {
        let e = MemEngine::new();
        let k = TagKey::insecure_test_key();
        assert_eq!(load_replica_id(&e, &k, 7).unwrap(), None);
        store_replica_id(&e, &k, 7, 0xABCD).unwrap();
        assert_eq!(load_replica_id(&e, &k, 7).unwrap(), Some(0xABCD));
        // Another domain is another record; a foreign tag key does not verify.
        assert_eq!(load_replica_id(&e, &k, 8).unwrap(), None);
        assert!(load_replica_id(&e, &TagKey::from_bytes([9; 32]), 7).is_err());
        assert!(store_replica_id(&e, &k, 7, 0).is_err());
    }
}
