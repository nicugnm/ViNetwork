// SPDX-License-Identifier: MIT OR Apache-2.0
//! openraft state machine over a deterministic in-memory core (ADR-0008 §D2, §D5).
//!
//! The core ([`StateMachineCore`]) is pure: same state and same committed command give the same new state and
//! response, on every replica (§D5 "deterministic store commands, never engine pages"; the leader stamps time into
//! the commands). [`SmStore`] adds durability:
//!
//! - commands are applied in memory; a **durable point** writes the full logical state (a snapshot: meta plus the
//!   core's logical record stream) with an `Immediate` commit every 10 s or 64 MiB of applied commands `[INVENTED]`
//!   (§D2), and whenever openraft builds or installs a snapshot;
//! - on open the last durable snapshot is installed, and openraft re-applies the committed log after it (the log
//!   store persists `committed`), so a restart replays at most ≈10 s of log (§D2 RTO);
//! - openraft purges the log only up to a snapshot it built, and every snapshot it built is durable before
//!   `build_snapshot` returns, so the log is never purged above the last durable state (§D2).
//!
//! Deviation (reported): §D2 applies with `Durability::None` page writes and commits durably every 10 s; this
//! adapter instead keeps state in memory and writes the whole logical state at each durable point. Equivalent
//! recovery semantics; the write volume is one full image per 10 s, fine at M1 sizes (≈8 MB for a 2,000-player
//! cluster of one). TODO(M4): incremental durable points for 50k partitions (§D10 M4 gate).

use std::io;
use std::marker::PhantomData;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use futures_util::{Stream, StreamExt};
use openraft::RaftTypeConfig;
use openraft::StoredMembership;
use openraft::entry::RaftEntry;
use openraft::impls::{Entry, EntryPayload};
use openraft::storage::{EntryResponder, RaftSnapshotBuilder, RaftStateMachine, Snapshot};
use openraft::type_config::alias::{
    CommittedLeaderIdOf, LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::codec::{from_postcard, to_postcard};
use super::engine::{Durability, Engine, Table, WriteBatch};
use super::envelope::{self, RecordKind, Scope, TagKey};
use super::error::StorageError;

/// The snapshot table.
pub const SNAPSHOT_TABLE: Table = Table::new("sm_snapshot");
/// Largest snapshot meta `[INVENTED]`.
pub const MAX_SNAPSHOT_META: usize = 1 << 20;

/// A deterministic replicated state machine.
pub trait StateMachineCore<C: RaftTypeConfig>: Send + Sync + 'static {
    /// Applies one committed command. MUST be deterministic and MUST NOT panic on any command (commands are
    /// decoded inter-process data).
    fn apply(&mut self, log_id: &LogIdOf<C>, command: &C::D) -> C::R;
    /// The response for entries without application data (blank and membership entries).
    fn empty_response(&self) -> C::R;
    /// The complete logical state, as a self-delimiting byte stream (ADR-0008 "logical record streams").
    fn encode_state(&self) -> Result<Vec<u8>, StorageError>;
    /// Replaces the logical state with a decoded [`StateMachineCore::encode_state`] stream. Fields that are not
    /// replicated state (publishers, metrics) are kept.
    fn restore_state(&mut self, bytes: &[u8]) -> Result<(), StorageError>;
    /// Bytes a command contributes to the 64 MiB durable-point budget.
    fn command_bytes(command: &C::D) -> usize {
        let _ = command;
        0
    }
    /// Called after every applied batch (e.g. to publish a derived view). Not replicated state.
    fn after_apply(&mut self) {}
}

/// When a durable point is taken (ADR-0008 §D2, `[INVENTED]` defaults 10 s / 64 MiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurablePolicy {
    /// Longest time between durable points while commands are applied.
    pub interval: Duration,
    /// Applied command bytes that force a durable point.
    pub bytes: usize,
}

impl Default for DurablePolicy {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(10),
            bytes: 64 << 20,
        }
    }
}

struct SmState<C: RaftTypeConfig, M> {
    core: M,
    last_applied: Option<LogIdOf<C>>,
    membership: StoredMembershipOf<C>,
    bytes_since_durable: usize,
    last_durable_at: Instant,
    durable_applied: Option<LogIdOf<C>>,
}

struct Shared<C: RaftTypeConfig, M> {
    state: RwLock<SmState<C, M>>,
    engine: Arc<dyn Engine>,
    group: u64,
    tag_key: TagKey,
    policy: DurablePolicy,
}

/// The openraft state machine: a cheap handle; clones share one state.
pub struct SmStore<C: RaftTypeConfig, M> {
    shared: Arc<Shared<C, M>>,
    _c: PhantomData<fn() -> C>,
}

impl<C: RaftTypeConfig, M> Clone for SmStore<C, M> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            _c: PhantomData,
        }
    }
}

impl<C: RaftTypeConfig, M> std::fmt::Debug for SmStore<C, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmStore")
            .field("group", &self.shared.group)
            .finish_non_exhaustive()
    }
}

fn snapshot_key(group: u64) -> [u8; 9] {
    let mut k = [0u8; 9];
    let (g, t) = k.split_at_mut(8);
    g.copy_from_slice(&group.to_be_bytes());
    t.copy_from_slice(&[1]);
    k
}

/// Frames `meta` and `data` as one payload: `meta_len u32 LE ‖ postcard(meta) ‖ data`.
fn frame_snapshot(meta: &[u8], data: &[u8]) -> Result<Vec<u8>, StorageError> {
    let len = u32::try_from(meta.len()).map_err(|_| StorageError::TooLarge {
        len: meta.len(),
        max: MAX_SNAPSHOT_META,
    })?;
    let mut out = Vec::with_capacity(meta.len().saturating_add(data.len()).saturating_add(4));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(meta);
    out.extend_from_slice(data);
    Ok(out)
}

fn unframe_snapshot<'a>(
    payload: &'a [u8],
    key: &[u8],
) -> Result<(&'a [u8], &'a [u8]), StorageError> {
    let bad = |r| StorageError::corrupted(SNAPSHOT_TABLE.name(), key, r);
    let (len, rest) = payload
        .split_first_chunk::<4>()
        .ok_or_else(|| bad("snapshot frame"))?;
    let len = usize::try_from(u32::from_le_bytes(*len)).map_err(|_| bad("snapshot meta length"))?;
    if len > MAX_SNAPSHOT_META || len > rest.len() {
        return Err(bad("snapshot meta length"));
    }
    Ok(rest.split_at(len))
}

impl<C, M> SmStore<C, M>
where
    C: RaftTypeConfig,
    M: StateMachineCore<C>,
    SnapshotMetaOf<C>: Serialize + DeserializeOwned,
{
    /// Opens the state machine of `group`: installs the last durable snapshot into `core`, if any.
    pub fn open(
        engine: Arc<dyn Engine>,
        group: u64,
        tag_key: TagKey,
        mut core: M,
        policy: DurablePolicy,
    ) -> Result<Self, StorageError> {
        let mut last_applied = None;
        let mut membership = StoredMembership::default();
        if let Some((meta, data)) = read_snapshot::<C>(engine.as_ref(), group, &tag_key)? {
            core.restore_state(&data)?;
            last_applied = meta.last_log_id.clone();
            membership = meta.last_membership.clone();
            tracing::info!(group, last_applied = ?last_applied, bytes = data.len(), "state machine restored from durable snapshot");
        }
        Ok(Self {
            shared: Arc::new(Shared {
                state: RwLock::new(SmState {
                    core,
                    durable_applied: last_applied.clone(),
                    last_applied,
                    membership,
                    bytes_since_durable: 0,
                    last_durable_at: Instant::now(),
                }),
                engine,
                group,
                tag_key,
                policy,
            }),
            _c: PhantomData,
        })
    }

    fn read_state(&self) -> RwLockReadGuard<'_, SmState<C, M>> {
        self.shared
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, SmState<C, M>> {
        self.shared
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` on the current core (a local read; linearizable reads go through Raft first).
    pub fn read<R>(&self, f: impl FnOnce(&M) -> R) -> R {
        f(&self.read_state().core)
    }

    /// The last applied log id.
    pub fn last_applied(&self) -> Option<LogIdOf<C>> {
        self.read_state().last_applied.clone()
    }

    /// The last log id covered by a durable point.
    pub fn durable_applied(&self) -> Option<LogIdOf<C>> {
        self.read_state().durable_applied.clone()
    }

    fn current_meta(st: &SmState<C, M>) -> SnapshotMetaOf<C> {
        openraft::SnapshotMeta {
            last_log_id: st.last_applied.clone(),
            last_membership: st.membership.clone(),
        }
    }

    /// Encodes the current state under the read lock: `(meta, data)`.
    fn capture(&self) -> Result<(SnapshotMetaOf<C>, Vec<u8>), StorageError> {
        let st = self.read_state();
        Ok((Self::current_meta(&st), st.core.encode_state()?))
    }

    fn persist_batch(
        &self,
        meta: &SnapshotMetaOf<C>,
        data: &[u8],
    ) -> Result<WriteBatch, StorageError> {
        let key = snapshot_key(self.shared.group);
        let meta_bytes = to_postcard(meta, MAX_SNAPSHOT_META)?;
        let payload = frame_snapshot(&meta_bytes, data)?;
        let scope = Scope {
            domain: self.shared.group,
            table: SNAPSHOT_TABLE.name(),
            key: &key,
        };
        let mut batch = WriteBatch::new();
        batch.put(
            SNAPSHOT_TABLE,
            key.to_vec(),
            envelope::seal(&self.shared.tag_key, scope, RecordKind::Snapshot, &payload)?,
        );
        Ok(batch)
    }

    async fn persist(&self, meta: SnapshotMetaOf<C>, data: &[u8]) -> Result<(), io::Error> {
        let batch = self.persist_batch(&meta, data).map_err(io::Error::from)?;
        let engine = Arc::clone(&self.shared.engine);
        match tokio::task::spawn_blocking(move || engine.commit(batch, Durability::Immediate)).await
        {
            Ok(r) => r.map_err(io::Error::from)?,
            Err(join) => {
                return Err(io::Error::other(format!(
                    "snapshot commit task failed: {join}"
                )));
            }
        }
        let mut st = self.write_state();
        if meta.last_log_id >= st.durable_applied {
            st.durable_applied = meta.last_log_id.clone();
        }
        st.bytes_since_durable = 0;
        st.last_durable_at = Instant::now();
        tracing::debug!(group = self.shared.group, durable = ?st.durable_applied, bytes = data.len(), "state machine durable point");
        Ok(())
    }

    /// Takes a durable point now (planned stop, tests).
    pub async fn persist_now(&self) -> Result<(), io::Error> {
        let (meta, data) = self.capture().map_err(io::Error::from)?;
        self.persist(meta, &data).await
    }

    fn durable_point_due(&self) -> bool {
        let st = self.read_state();
        st.last_applied != st.durable_applied
            && (st.bytes_since_durable >= self.shared.policy.bytes
                || st.last_durable_at.elapsed() >= self.shared.policy.interval)
    }
}

/// A persisted snapshot: its meta and the core's logical state.
pub type PersistedSnapshot<C> = (SnapshotMetaOf<C>, Vec<u8>);

/// Reads the persisted snapshot of `group`, verifying its envelope.
pub fn read_snapshot<C>(
    engine: &dyn Engine,
    group: u64,
    tag_key: &TagKey,
) -> Result<Option<PersistedSnapshot<C>>, StorageError>
where
    C: RaftTypeConfig,
    SnapshotMetaOf<C>: DeserializeOwned,
{
    let key = snapshot_key(group);
    let Some(raw) = engine.get(SNAPSHOT_TABLE, &key)? else {
        return Ok(None);
    };
    let scope = Scope {
        domain: group,
        table: SNAPSHOT_TABLE.name(),
        key: &key,
    };
    let payload = envelope::open(tag_key, scope, RecordKind::Snapshot, &raw)?;
    let (meta_bytes, data) = unframe_snapshot(payload, &key)?;
    let meta: SnapshotMetaOf<C> = from_postcard(meta_bytes, MAX_SNAPSHOT_META).map_err(|_| {
        StorageError::corrupted(SNAPSHOT_TABLE.name(), &key, "undecodable snapshot meta")
    })?;
    Ok(Some((meta, data.to_vec())))
}

impl<C, M> RaftSnapshotBuilder<C> for SmStore<C, M>
where
    C: RaftTypeConfig<
        Entry = Entry<
            CommittedLeaderIdOf<C>,
            EntryPayload<<C as RaftTypeConfig>::D, <C as RaftTypeConfig>::Membership>,
        >,
    >,
    M: StateMachineCore<C>,
    SnapshotMetaOf<C>: Serialize + DeserializeOwned,
{
    type SnapshotData = Vec<u8>;

    async fn build_snapshot(&mut self) -> Result<SnapshotOf<C, Vec<u8>>, io::Error> {
        let (meta, data) = self.capture().map_err(io::Error::from)?;
        self.persist(meta.clone(), &data).await?;
        Ok(Snapshot {
            meta,
            snapshot: data,
        })
    }
}

impl<C, M> RaftStateMachine<C> for SmStore<C, M>
where
    C: RaftTypeConfig<
        Entry = Entry<
            CommittedLeaderIdOf<C>,
            EntryPayload<<C as RaftTypeConfig>::D, <C as RaftTypeConfig>::Membership>,
        >,
    >,
    M: StateMachineCore<C>,
    SnapshotMetaOf<C>: Serialize + DeserializeOwned,
{
    type SnapshotData = Vec<u8>;
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogIdOf<C>>, StoredMembershipOf<C>), io::Error> {
        let st = self.read_state();
        Ok((st.last_applied.clone(), st.membership.clone()))
    }

    async fn apply<Strm>(&mut self, mut entries: Strm) -> Result<(), io::Error>
    where
        Strm: Stream<Item = Result<EntryResponder<C>, io::Error>> + Unpin + openraft::OptionalSend,
    {
        while let Some(item) = entries.next().await {
            let (entry, responder) = item?;
            let response = {
                let mut st = self.write_state();
                let log_id = entry.log_id();
                let response = match &entry.payload {
                    EntryPayload::Blank => st.core.empty_response(),
                    EntryPayload::Normal(cmd) => {
                        st.bytes_since_durable =
                            st.bytes_since_durable.saturating_add(M::command_bytes(cmd));
                        st.core.apply(&log_id, cmd)
                    }
                    EntryPayload::Membership(m) => {
                        st.membership = StoredMembership::new(Some(log_id.clone()), m.clone());
                        st.core.empty_response()
                    }
                };
                st.last_applied = Some(log_id);
                response
            };
            if let Some(r) = responder {
                r.send(response);
            }
        }
        self.write_state().core.after_apply();
        if self.durable_point_due() {
            self.persist_now().await?;
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<C>,
        snapshot: Vec<u8>,
    ) -> Result<(), io::Error> {
        {
            let mut st = self.write_state();
            st.core.restore_state(&snapshot).map_err(io::Error::from)?;
            st.last_applied = meta.last_log_id.clone();
            st.membership = meta.last_membership.clone();
            st.core.after_apply();
        }
        tracing::info!(group = self.shared.group, last = ?meta.last_log_id, "snapshot installed");
        self.persist(meta.clone(), &snapshot).await
    }

    async fn get_current_snapshot(&mut self) -> Result<Option<SnapshotOf<C, Vec<u8>>>, io::Error> {
        let snap = read_snapshot::<C>(
            self.shared.engine.as_ref(),
            self.shared.group,
            &self.shared.tag_key,
        )
        .map_err(io::Error::from)?;
        Ok(snap.map(|(meta, data)| Snapshot {
            meta,
            snapshot: data,
        }))
    }
}
