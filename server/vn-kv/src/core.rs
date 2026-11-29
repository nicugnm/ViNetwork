// SPDX-License-Identifier: MIT OR Apache-2.0
//! The deterministic KV core over the storage engine (ADR-0008 §D7).
//!
//! [`KvCore::apply`] takes one group-commit batch (priority ops from other store components plus KV writes in
//! fair-queue order) and turns it into **one** atomic, durable engine commit (`Durability::Immediate`: "durable on
//! ack", P9). Each write is checked in order against the state the earlier writes of the same batch left: dedupe
//! (P3), fence floor (P4), compare-and-set version, quotas. In-memory state (version counter, usage) changes only
//! after the commit succeeded; after a failed commit the core is poisoned and refuses everything, because the
//! engine has fail-stopped and the store child restarts (ADR-0008 §D2: "never retried in place").
//!
//! Reads ([`KvReader`]) go straight to the engine and verify every envelope tag. A read sees every acknowledged
//! write (acks follow commits), so single-key operations are linearizable on one voter.

use std::collections::HashMap;
use std::sync::Arc;

use vn_bus::msg::CallId;
use vn_storage::envelope::{self, RecordKind, Scope};
use vn_storage::{Durability, Engine, Order, TagKey, WriteBatch};
use vn_types::{FencedLease, ResourceId};

use crate::dedupe::{DedupeTable, Outcome, Record, Refusal, call_time_ms};
use crate::error::{KvError, Quota};
use crate::fair::Cost;
use crate::layout::{
    DATA, DEDUPE, FENCE, META, SEQ_DOMAIN, SEQ_KEY, USAGE_PREFIX, data_key, domain_of, join,
    ns_prefix, range_end, read_u64, successor, usage_key,
};
use crate::limits::{ENTRY_OVERHEAD, KvLimits};

/// A compare-and-set condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfVersion {
    /// The key must not exist.
    Absent,
    /// The key must exist at exactly this version.
    Is(u64),
}

/// A mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvWrite {
    /// Insert or replace.
    Set {
        /// Key.
        key: Vec<u8>,
        /// Value (opaque bytes; the SDK owns the codec).
        value: Vec<u8>,
    },
    /// Remove.
    Delete {
        /// Key.
        key: Vec<u8>,
    },
}

impl KvWrite {
    /// The key.
    pub fn key(&self) -> &[u8] {
        match self {
            Self::Set { key, .. } | Self::Delete { key } => key,
        }
    }
}

/// One write call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRequest {
    /// The target namespace.
    pub namespace: ResourceId,
    /// The mutation.
    pub write: KvWrite,
    /// Optional compare-and-set.
    pub if_version: Option<IfVersion>,
    /// Optional fence (P4), already admitted by the lease authority.
    pub fence: Option<FencedLease>,
    /// The call id (P3).
    pub call_id: CallId,
}

impl WriteRequest {
    /// Digest of everything but the CallId (a reused CallId with a different request is refused).
    pub fn digest(&self) -> [u8; 16] {
        let mut h = blake3::Hasher::new_derive_key("vinetwork 2026-11 kv request digest v1");
        let ns = self.namespace.as_str().as_bytes();
        h.update(&(ns.len() as u64).to_le_bytes());
        h.update(ns);
        match &self.write {
            KvWrite::Set { key, value } => {
                h.update(&[1]);
                h.update(&(key.len() as u64).to_le_bytes());
                h.update(key);
                h.update(&(value.len() as u64).to_le_bytes());
                h.update(value);
            }
            KvWrite::Delete { key } => {
                h.update(&[2]);
                h.update(&(key.len() as u64).to_le_bytes());
                h.update(key);
            }
        }
        match self.if_version {
            None => h.update(&[0]),
            Some(IfVersion::Absent) => h.update(&[1]),
            Some(IfVersion::Is(v)) => {
                h.update(&[2]);
                h.update(&v.to_le_bytes())
            }
        };
        if let Some(f) = &self.fence {
            h.update(&[1]);
            h.update(f.resource.as_str().as_bytes());
            h.update(&[0]);
            h.update(f.key.as_str().as_bytes());
            h.update(&[0]);
            h.update(&f.epoch.get().to_le_bytes());
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(h.finalize().as_bytes().get(..16).unwrap_or(&[0u8; 16]));
        out
    }
}

impl Cost for WriteRequest {
    fn cost(&self) -> usize {
        let value = match &self.write {
            KvWrite::Set { value, .. } => value.len(),
            KvWrite::Delete { .. } => 0,
        };
        self.write
            .key()
            .len()
            .saturating_add(value)
            .saturating_add(ENTRY_OVERHEAD as usize)
    }
}

/// A stored value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The value.
    pub value: Vec<u8>,
    /// Its version (strictly increasing per world).
    pub version: u64,
}

/// One list page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Page {
    /// `(key, entry)` in key order.
    pub entries: Vec<(Vec<u8>, Entry)>,
    /// Pass back to continue after the last key; `None` when the listing is complete.
    pub next_cursor: Option<Vec<u8>>,
}

/// A namespace's usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Usage {
    /// Bytes (keys, values, overhead).
    pub bytes: u64,
    /// Keys.
    pub keys: u64,
    /// Dedupe eviction watermark (UUIDv7 ms).
    pub watermark_ms: u64,
}

fn entry_cost(key_len: usize, value_len: usize) -> u64 {
    u64::try_from(key_len.saturating_add(value_len))
        .unwrap_or(u64::MAX)
        .saturating_add(ENTRY_OVERHEAD)
}

/// Read access to KV records (shared, lock-free; every read verifies its envelope).
#[derive(Clone)]
pub struct KvReader {
    engine: Arc<dyn Engine>,
    tag: TagKey,
    limits: KvLimits,
}

impl std::fmt::Debug for KvReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KvReader").finish_non_exhaustive()
    }
}

impl KvReader {
    fn scope<'a>(&self, ns: &ResourceId, table: vn_storage::Table, key: &'a [u8]) -> Scope<'a> {
        Scope {
            domain: domain_of(ns, self.limits.partitions),
            table: table.name(),
            key,
        }
    }

    fn decode_entry(&self, ns: &ResourceId, skey: &[u8], raw: &[u8]) -> Result<Entry, KvError> {
        let payload = envelope::open(
            &self.tag,
            self.scope(ns, DATA, skey),
            RecordKind::Generic,
            raw,
        )?;
        let version =
            read_u64(payload, 0).ok_or_else(|| KvError::Unavailable("short kv record".into()))?;
        Ok(Entry {
            value: payload.get(8..).unwrap_or_default().to_vec(),
            version,
        })
    }

    /// Reads one key.
    pub fn get(&self, ns: &ResourceId, key: &[u8]) -> Result<Option<Entry>, KvError> {
        let skey = data_key(ns, key);
        match self.engine.get(DATA, &skey)? {
            None => Ok(None),
            Some(raw) => self.decode_entry(ns, &skey, &raw).map(Some),
        }
    }

    /// Lists keys under `prefix` after `cursor` (≤ `limit` keys and ≤ the page byte cap; at least one entry).
    pub fn list(
        &self,
        ns: &ResourceId,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<Page, KvError> {
        let max_key = self.limits.max_key;
        if prefix.len() > max_key {
            return Err(KvError::Invalid("prefix too long"));
        }
        let limit = limit.clamp(1, self.limits.list_max_keys);
        let nsp = ns_prefix(ns);
        let base = join(&nsp, prefix);
        let start = match cursor {
            None => base.clone(),
            Some(c) => {
                if c.len() > max_key || !c.starts_with(prefix) {
                    return Err(KvError::Invalid("cursor outside the listed prefix"));
                }
                successor(&join(&nsp, c))
            }
        };
        let end = range_end(&base, max_key.saturating_sub(prefix.len()));
        let rows = self.engine.scan(
            DATA,
            &start,
            &end,
            Order::Ascending,
            limit.saturating_add(1),
        )?;
        let mut page = Page::default();
        let mut bytes = 0usize;
        let mut cut = rows.len() > limit;
        for (skey, raw) in rows.iter().take(limit) {
            // The scan range lies inside this namespace's prefix; check anyway (isolation is the point).
            let Some(user) = skey.strip_prefix(nsp.as_slice()) else {
                return Err(KvError::Unavailable("scan left the namespace".into()));
            };
            let entry = self.decode_entry(ns, skey, raw)?;
            let size = user.len().saturating_add(entry.value.len());
            if !page.entries.is_empty() && bytes.saturating_add(size) > self.limits.list_max_bytes {
                cut = true;
                break;
            }
            bytes = bytes.saturating_add(size);
            page.entries.push((user.to_vec(), entry));
        }
        if cut {
            page.next_cursor = page.entries.last().map(|(k, _)| k.clone());
        }
        Ok(page)
    }

    /// Every entry of a namespace (admin export; bounded by the namespace quota).
    pub fn export(&self, ns: &ResourceId) -> Result<Vec<(Vec<u8>, Entry)>, KvError> {
        let mut out = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = self.list(ns, b"", cursor.as_deref(), self.limits.list_max_keys)?;
            out.extend(page.entries);
            match page.next_cursor {
                Some(c) => cursor = Some(c),
                None => return Ok(out),
            }
        }
    }
}

/// The result of one batch.
#[derive(Debug)]
pub struct Applied {
    /// The commit result (covers the priority ops).
    pub commit: Result<(), KvError>,
    /// One result per KV write, in input order.
    pub results: Vec<Result<Outcome, KvError>>,
}

/// The single writer of KV state.
pub struct KvCore {
    reader: KvReader,
    seq: u64,
    usage: HashMap<ResourceId, Usage>,
    world_bytes: u64,
    dedupe: HashMap<ResourceId, DedupeTable>,
    failed: Option<String>,
}

impl std::fmt::Debug for KvCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KvCore")
            .field("seq", &self.seq)
            .field("world_bytes", &self.world_bytes)
            .field("namespaces", &self.usage.len())
            .finish_non_exhaustive()
    }
}

/// Mutable state of one batch, merged into the core only after the commit.
struct BatchState {
    batch: WriteBatch,
    seq: u64,
    world: u64,
    keys: HashMap<Vec<u8>, Option<(u64, usize)>>,
    usage: HashMap<ResourceId, Usage>,
    floors: HashMap<Vec<u8>, u64>,
    ids: HashMap<(ResourceId, CallId), ([u8; 16], Outcome)>,
}

impl KvCore {
    /// Opens KV state on `engine` (loads the version counter and every namespace's usage).
    pub fn open(engine: Arc<dyn Engine>, tag: TagKey, limits: KvLimits) -> Result<Self, KvError> {
        let reader = KvReader {
            engine,
            tag,
            limits,
        };
        let seq_scope = Scope {
            domain: SEQ_DOMAIN,
            table: META.name(),
            key: SEQ_KEY,
        };
        let seq = match reader.engine.get(META, SEQ_KEY)? {
            None => 0,
            Some(raw) => {
                let p = envelope::open(&reader.tag, seq_scope, RecordKind::Control, &raw)?;
                read_u64(p, 0).ok_or_else(|| KvError::Unavailable("short seq record".into()))?
            }
        };
        let mut usage = HashMap::new();
        let mut world: u64 = 0;
        let start = [USAGE_PREFIX];
        let end = range_end(&start, 1 + vn_types::ResourceId::MAX_LEN);
        let rows = reader
            .engine
            .scan(META, &start, &end, Order::Ascending, usize::MAX)?;
        for (k, raw) in rows {
            let ns = k
                .get(2..)
                .filter(|n| k.get(1).map(|l| usize::from(*l)) == Some(n.len()))
                .and_then(|n| std::str::from_utf8(n).ok())
                .and_then(|n| ResourceId::new(n).ok())
                .ok_or_else(|| KvError::Unavailable("bad usage key".into()))?;
            let p = envelope::open(
                &reader.tag,
                reader.scope(&ns, META, &k),
                RecordKind::Control,
                &raw,
            )?;
            let u = Usage {
                bytes: read_u64(p, 0).unwrap_or(0),
                keys: read_u64(p, 8).unwrap_or(0),
                watermark_ms: read_u64(p, 16).unwrap_or(0),
            };
            world = world.saturating_add(u.bytes);
            usage.insert(ns, u);
        }
        tracing::info!(
            seq,
            namespaces = usage.len(),
            world_bytes = world,
            "kv opened"
        );
        Ok(Self {
            reader,
            seq,
            usage,
            world_bytes: world,
            dedupe: HashMap::new(),
            failed: None,
        })
    }

    /// A reader sharing the engine.
    pub fn reader(&self) -> KvReader {
        self.reader.clone()
    }

    /// The limits.
    pub fn limits(&self) -> &KvLimits {
        &self.reader.limits
    }

    /// A namespace's usage.
    pub fn usage(&self, ns: &ResourceId) -> Usage {
        self.usage.get(ns).copied().unwrap_or_default()
    }

    /// Bytes stored world-wide.
    pub fn world_bytes(&self) -> u64 {
        self.world_bytes
    }

    fn guard(&self) -> Result<(), KvError> {
        match &self.failed {
            Some(why) => Err(KvError::Unavailable(why.clone())),
            None => Ok(()),
        }
    }

    fn ensure_dedupe(&mut self, ns: &ResourceId) -> Result<(), KvError> {
        if self.dedupe.contains_key(ns) {
            return Ok(());
        }
        let limits = &self.reader.limits;
        let mut table = DedupeTable::with_watermark(self.usage(ns).watermark_ms);
        let nsp = ns_prefix(ns);
        let end = range_end(&nsp, 16);
        let rows = self.reader.engine.scan(
            DEDUPE,
            &nsp,
            &end,
            Order::Ascending,
            limits.dedupe_entries.saturating_add(1024),
        )?;
        for (k, raw) in rows {
            let id = k
                .get(nsp.len()..)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .and_then(CallId::new)
                .ok_or_else(|| KvError::Unavailable("bad dedupe key".into()))?;
            let p = envelope::open(
                &self.reader.tag,
                self.reader.scope(ns, DEDUPE, &k),
                RecordKind::Generic,
                &raw,
            )?;
            let rec =
                decode_record(p).ok_or_else(|| KvError::Unavailable("bad dedupe record".into()))?;
            table.insert(id, rec, usize::MAX);
        }
        self.dedupe.insert(ns.clone(), table);
        Ok(())
    }

    fn seal(
        &self,
        ns: &ResourceId,
        table: vn_storage::Table,
        key: &[u8],
        kind: RecordKind,
        payload: &[u8],
    ) -> Result<Vec<u8>, KvError> {
        Ok(envelope::seal(
            &self.reader.tag,
            self.reader.scope(ns, table, key),
            kind,
            payload,
        )?)
    }

    fn current(
        &self,
        st: &BatchState,
        ns: &ResourceId,
        skey: &[u8],
    ) -> Result<Option<(u64, usize)>, KvError> {
        if let Some(s) = st.keys.get(skey) {
            return Ok(*s);
        }
        Ok(self
            .reader
            .engine
            .get(DATA, skey)?
            .map(|raw| self.reader.decode_entry(ns, skey, &raw))
            .transpose()?
            .map(|e| (e.version, e.value.len())))
    }

    fn floor(&self, st: &BatchState, lease: &FencedLease, fkey: &[u8]) -> Result<u64, KvError> {
        if let Some(f) = st.floors.get(fkey) {
            return Ok(*f);
        }
        match self.reader.engine.get(FENCE, fkey)? {
            None => Ok(0),
            Some(raw) => {
                let p = envelope::open(
                    &self.reader.tag,
                    self.reader.scope(&lease.resource, FENCE, fkey),
                    RecordKind::Control,
                    &raw,
                )?;
                read_u64(p, 0).ok_or_else(|| KvError::Unavailable("short fence record".into()))
            }
        }
    }

    fn validate(&self, w: &WriteRequest) -> Result<(), KvError> {
        let l = &self.reader.limits;
        let key = w.write.key();
        if key.is_empty() || key.len() > l.max_key {
            return Err(KvError::Invalid("key length"));
        }
        if let KvWrite::Set { value, .. } = &w.write
            && value.len() > l.max_value
        {
            return Err(KvError::Invalid("value too large"));
        }
        Ok(())
    }

    fn apply_one(
        &mut self,
        st: &mut BatchState,
        w: &WriteRequest,
        now_ms: u64,
        dedupe: bool,
    ) -> Result<Outcome, KvError> {
        self.validate(w)?;
        let ns = &w.namespace;
        let digest = w.digest();
        let id = w.call_id;
        if dedupe {
            self.ensure_dedupe(ns)?;
            if let Some((d, o)) = st.ids.get(&(ns.clone(), id)) {
                return if *d == digest {
                    Ok(*o)
                } else {
                    Err(KvError::Invalid("call id reused for a different request"))
                };
            }
            let l = &self.reader.limits;
            let retention = u64::try_from(l.dedupe_retention.as_millis()).unwrap_or(u64::MAX);
            let future = u64::try_from(l.max_future_skew.as_millis()).unwrap_or(u64::MAX);
            let table = self
                .dedupe
                .get(ns)
                .ok_or_else(|| KvError::Unavailable("dedupe table".into()))?;
            if let Some(rec) = table.get(&id) {
                return if rec.digest == digest {
                    tracing::debug!(namespace = %ns, "kv write deduplicated");
                    Ok(rec.outcome)
                } else {
                    Err(KvError::Invalid("call id reused for a different request"))
                };
            }
            match table.admit(&id, now_ms, retention, future) {
                Ok(()) => {}
                Err(Refusal::Expired) => return Err(KvError::Expired),
                Err(Refusal::Future) => return Err(KvError::Invalid("call id from the future")),
            }
        }
        let mut new_floor = None;
        if let Some(lease) = &w.fence {
            let fkey = join(&ns_prefix(&lease.resource), lease.key.as_str().as_bytes());
            let floor = self.floor(st, lease, &fkey)?;
            let epoch = lease.epoch.get();
            if epoch < floor {
                return Err(KvError::StaleLease { floor });
            }
            if epoch > floor {
                new_floor = Some((fkey, epoch));
            }
        }
        let key = w.write.key();
        let skey = data_key(ns, key);
        let cur = self.current(st, ns, &skey)?;
        match (w.if_version, cur) {
            (Some(IfVersion::Absent), Some((v, _))) => {
                return Err(KvError::CasMismatch { current: Some(v) });
            }
            (Some(IfVersion::Is(want)), c) if c.map(|(v, _)| v) != Some(want) => {
                return Err(KvError::CasMismatch {
                    current: c.map(|(v, _)| v),
                });
            }
            _ => {}
        }
        let l = self.reader.limits.clone();
        let mut usage = st.usage.get(ns).copied().unwrap_or_else(|| self.usage(ns));
        let old_cost = cur.map_or(0, |(_, len)| entry_cost(key.len(), len));
        let outcome = match &w.write {
            KvWrite::Set { value, .. } => {
                let new_cost = entry_cost(key.len(), value.len());
                let bytes = usage
                    .bytes
                    .saturating_sub(old_cost)
                    .saturating_add(new_cost);
                let world = st.world.saturating_sub(old_cost).saturating_add(new_cost);
                let keys = if cur.is_none() {
                    usage.keys.saturating_add(1)
                } else {
                    usage.keys
                };
                if cur.is_none() && keys > l.quota_keys {
                    return Err(KvError::QuotaExceeded(Quota::Keys));
                }
                if new_cost > old_cost && bytes > l.quota_bytes {
                    return Err(KvError::QuotaExceeded(Quota::Bytes));
                }
                if new_cost > old_cost && world > l.world_bytes {
                    return Err(KvError::QuotaExceeded(Quota::World));
                }
                let version = st
                    .seq
                    .checked_add(1)
                    .ok_or_else(|| KvError::Unavailable("version space exhausted".into()))?;
                let mut payload = Vec::with_capacity(value.len().saturating_add(8));
                payload.extend_from_slice(&version.to_le_bytes());
                payload.extend_from_slice(value);
                let sealed = self.seal(ns, DATA, &skey, RecordKind::Generic, &payload)?;
                st.batch.put(DATA, skey.clone(), sealed);
                st.seq = version;
                st.world = world;
                usage.bytes = bytes;
                usage.keys = keys;
                st.keys.insert(skey, Some((version, value.len())));
                Outcome::Set { version }
            }
            KvWrite::Delete { .. } => {
                if cur.is_some() {
                    st.batch.delete(DATA, skey.clone());
                    usage.bytes = usage.bytes.saturating_sub(old_cost);
                    usage.keys = usage.keys.saturating_sub(1);
                    st.world = st.world.saturating_sub(old_cost);
                    st.keys.insert(skey, None);
                }
                Outcome::Deleted {
                    existed: cur.is_some(),
                }
            }
        };
        if let (Some((fkey, epoch)), Some(lease)) = (new_floor, &w.fence) {
            let sealed = self.seal(
                &lease.resource,
                FENCE,
                &fkey,
                RecordKind::Control,
                &epoch.to_le_bytes(),
            )?;
            st.batch.put(FENCE, fkey.clone(), sealed);
            st.floors.insert(fkey, epoch);
        }
        if dedupe {
            let rec = Record {
                time_ms: call_time_ms(&id),
                digest,
                outcome,
            };
            let dkey = join(&ns_prefix(ns), id.as_bytes());
            let sealed = self.seal(ns, DEDUPE, &dkey, RecordKind::Generic, &encode_record(&rec))?;
            st.batch.put(DEDUPE, dkey, sealed);
            let cap = l.dedupe_entries;
            let table = self
                .dedupe
                .get_mut(ns)
                .ok_or_else(|| KvError::Unavailable("dedupe table".into()))?;
            let evicted = table.insert(id, rec, cap);
            usage.watermark_ms = table.watermark_ms();
            for old in evicted {
                st.batch
                    .delete(DEDUPE, join(&ns_prefix(ns), old.as_bytes()));
            }
            st.ids.insert((ns.clone(), id), (digest, outcome));
        }
        st.usage.insert(ns.clone(), usage);
        Ok(outcome)
    }

    fn finish(
        &mut self,
        mut st: BatchState,
        results: &mut [Result<Outcome, KvError>],
    ) -> Result<(), KvError> {
        if st.seq != self.seq {
            let sealed = envelope::seal(
                &self.reader.tag,
                Scope {
                    domain: SEQ_DOMAIN,
                    table: META.name(),
                    key: SEQ_KEY,
                },
                RecordKind::Control,
                &st.seq.to_le_bytes(),
            )?;
            st.batch.put(META, SEQ_KEY.to_vec(), sealed);
        }
        for (ns, u) in &st.usage {
            let k = usage_key(ns);
            let mut p = Vec::with_capacity(24);
            p.extend_from_slice(&u.bytes.to_le_bytes());
            p.extend_from_slice(&u.keys.to_le_bytes());
            p.extend_from_slice(&u.watermark_ms.to_le_bytes());
            let sealed = self.seal(ns, META, &k, RecordKind::Control, &p)?;
            st.batch.put(META, k, sealed);
        }
        if st.batch.is_empty() {
            return Ok(());
        }
        let bytes = st.batch.bytes();
        let t0 = std::time::Instant::now();
        match self.reader.engine.commit(st.batch, Durability::Immediate) {
            Ok(()) => {
                tracing::trace!(
                    bytes,
                    micros = t0.elapsed().as_micros() as u64,
                    "kv batch committed"
                );
                self.seq = st.seq;
                self.world_bytes = st.world;
                self.usage.extend(st.usage);
                Ok(())
            }
            Err(e) => {
                let why = e.to_string();
                tracing::error!(error = %why, "kv commit failed; kv is fail-stopped until the store restarts");
                self.failed = Some(why.clone());
                for r in results.iter_mut() {
                    *r = Err(KvError::Unavailable(why.clone()));
                }
                Err(KvError::Unavailable(why))
            }
        }
    }

    fn new_state(&self, extra: WriteBatch) -> BatchState {
        BatchState {
            batch: extra,
            seq: self.seq,
            world: self.world_bytes,
            keys: HashMap::new(),
            usage: HashMap::new(),
            floors: HashMap::new(),
            ids: HashMap::new(),
        }
    }

    /// Applies one group-commit batch: `extra` (priority ops, committed first in the same transaction) and KV
    /// writes in order. `now_ms` is wall-clock time for CallId ages.
    pub fn apply(&mut self, extra: WriteBatch, writes: &[WriteRequest], now_ms: u64) -> Applied {
        if let Err(e) = self.guard() {
            return Applied {
                commit: Err(e.clone()),
                results: writes.iter().map(|_| Err(e.clone())).collect(),
            };
        }
        let mut st = self.new_state(extra);
        let mut results: Vec<Result<Outcome, KvError>> = writes
            .iter()
            .map(|w| self.apply_one(&mut st, w, now_ms, true))
            .collect();
        let commit = self.finish(st, &mut results);
        Applied { commit, results }
    }

    /// Deletes every key of a namespace (owner command `vn admin kv purge`); keeps dedupe and fence floors so
    /// retries stay deduplicated and fences never go backwards.
    pub fn purge(&mut self, ns: &ResourceId) -> Result<u64, KvError> {
        self.guard()?;
        let nsp = ns_prefix(ns);
        let mut st = self.new_state(WriteBatch::new());
        st.batch.delete_range(
            DATA,
            nsp.clone(),
            range_end(&nsp, self.reader.limits.max_key),
        );
        let mut u = self.usage(ns);
        let removed = u.keys;
        st.world = st.world.saturating_sub(u.bytes);
        u.bytes = 0;
        u.keys = 0;
        st.usage.insert(ns.clone(), u);
        self.finish(st, &mut [])?;
        tracing::info!(namespace = %ns, removed, "kv namespace purged");
        Ok(removed)
    }

    /// Imports entries as plain sets (owner command `vn admin kv import`): quotas and sizes apply, dedupe does not.
    pub fn import(
        &mut self,
        ns: &ResourceId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<usize, KvError> {
        self.guard()?;
        let mut st = self.new_state(WriteBatch::new());
        let filler = CallId::from_parts(0, [0; 10]);
        for (key, value) in entries {
            let w = WriteRequest {
                namespace: ns.clone(),
                write: KvWrite::Set {
                    key: key.clone(),
                    value: value.clone(),
                },
                if_version: None,
                fence: None,
                call_id: filler,
            };
            self.apply_one(&mut st, &w, 0, false)?;
        }
        self.finish(st, &mut [])?;
        Ok(entries.len())
    }

    /// Drops dedupe entries older than the retention horizon from loaded tables (bounded work per call).
    pub fn expire(&mut self, now_ms: u64, max: usize) -> Result<usize, KvError> {
        self.guard()?;
        let retention =
            u64::try_from(self.reader.limits.dedupe_retention.as_millis()).unwrap_or(u64::MAX);
        let before = now_ms.saturating_sub(retention);
        let mut st = self.new_state(WriteBatch::new());
        let mut n = 0usize;
        for (ns, table) in &mut self.dedupe {
            for id in table.prune(before, max.saturating_sub(n)) {
                st.batch.delete(DEDUPE, join(&ns_prefix(ns), id.as_bytes()));
                n = n.saturating_add(1);
            }
        }
        if n > 0 {
            self.finish(st, &mut [])?;
        }
        Ok(n)
    }
}

fn encode_record(r: &Record) -> Vec<u8> {
    let mut p = Vec::with_capacity(33);
    p.extend_from_slice(&r.time_ms.to_le_bytes());
    p.extend_from_slice(&r.digest);
    match r.outcome {
        Outcome::Set { version } => {
            p.push(1);
            p.extend_from_slice(&version.to_le_bytes());
        }
        Outcome::Deleted { existed } => {
            p.push(2);
            p.extend_from_slice(&u64::from(existed).to_le_bytes());
        }
    }
    p
}

fn decode_record(p: &[u8]) -> Option<Record> {
    if p.len() != 33 {
        return None;
    }
    let time_ms = read_u64(p, 0)?;
    let digest = <[u8; 16]>::try_from(p.get(8..24)?).ok()?;
    let v = read_u64(p, 25)?;
    let outcome = match p.get(24)? {
        1 => Outcome::Set { version: v },
        2 if v <= 1 => Outcome::Deleted { existed: v == 1 },
        _ => return None,
    };
    Some(Record {
        time_ms,
        digest,
        outcome,
    })
}
