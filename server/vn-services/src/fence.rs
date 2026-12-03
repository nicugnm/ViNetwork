// SPDX-License-Identifier: MIT OR Apache-2.0
//! # The fenced-lease authority (P4)
//!
//! Governing text: contracts rev 3 §5.3 P4 ("`leases.acquire(key, {holder, ttlS, cooldownS?})` → `Lease{key, epoch}`
//! or `Denied{until}`; the holder is an engagement component; the lease records one active Space; a fenced operation
//! is admitted only if, at one linearization point in the lease authority, (key, epoch) is current, the actor is a
//! member of the holder component and the actor's Space is the active Space; release or expiry starts the optional
//! world-scoped cooldown"), §5.4 (lease authority, ConsensusLog records fenced-lease grants, never renewals; fenced
//! checks are linearizable reads), §2.6 (fenced-lease `epoch` u64 per key, changes at every grant), P3 (lease calls
//! dedupe ≥24 h within bounded tables and refuse calls behind an eviction watermark), ADR-0004 §d.2, RES-5.
//!
//! ## Placement on the keyed-service partition machinery
//!
//! Keys are sharded like a keyed service: `partition_of("vn.leases/authority", resource ‖ key, P)`. The authority
//! serves a partition only while it holds that partition's lease from the cell manager ([`LeaseAuthority::
//! on_partition_grant`]), and every epoch it mints embeds that partition lease epoch:
//! `epoch = partition_lease_epoch × 2^21 + n` (`n` counts grants within one partition incarnation). A partition
//! re-granted after a failover therefore mints epochs strictly above every epoch of the previous holder, even for a
//! key whose last grant never reached the journal. Epochs stay below 2^53 (`@vn safe-int`).
//!
//! **Where it runs.** The authority decides admissions for every resource's fenced operations, so it must run in a
//! process that hosts no resource code (the cell-manager child, or a dedicated services child without VMs), never
//! in a script child (TD1, RES-3). This crate is a library; the embedder chooses the process.
//!
//! ## One linearization point per key
//!
//! The authority is a sans-I/O state machine owned by one thread. Every operation on a key — acquire, renew,
//! release, the placer's Space move and every admission — is decided against the key's committed state in one step:
//!
//! - **Admissions and views are reads** ([`LeaseAuthority::admit`], [`LeaseAuthority::view`]). They see only
//!   committed grants; a grant whose journal write is still in flight is not visible yet (its linearization point is
//!   the journal commit).
//! - **Grants, releases, expiries and Space moves are journaled first** ([`LeaseAuthority::take_journal`], then
//!   [`LeaseAuthority::journaled`]). While a key has a write in flight its further mutations wait in a bounded queue
//!   (one non-reentrant activation per key). Renewals are not journaled (contracts §5.4 "never renewals").
//! - **Expiry is a journaled end, like a release (W6code-12).** Once a lease's deadline passes, the authority
//!   journals an `Expired` record at the first operation that touches the key (or at the next [`LeaseAuthority::
//!   tick`]); its linearization point is that record's commit. Between the deadline and the commit the lease is
//!   neither admitted nor reported ended: admissions, views and holder checks answer `Unavailable` (retry), and
//!   mutations of the key wait behind the write. So nothing ever observes an ended lease that a reload could bring
//!   back: a reload replays the `Expired` record (cooldown included), and a lease whose expiry never committed was
//!   never reported ended. [`compact`] drops expired keys whose cooldown is over, as it does released ones, so the
//!   journal is bounded by the live and cooling keys.
//!
//! ## Time
//!
//! TTLs, expiries and cooldowns run on the monotonic clock. The journal also records the world time (tick-derived
//! milliseconds, never the wall clock) so a cooldown survives an authority failover. After a failover a lease is
//! live for a full TTL from the reload (renewals are not journaled, so it never expires early) and a cooldown ends at
//! its journaled world time. `Denied{until}` and `expires` leave the authority as durations from "now"; the host
//! converts them to UTC with one fresh wall-clock reading per answer.
//!
//! ## `[INVENTED]` values
//! 2^21 grants per partition incarnation, 1,024 live leases per resource (the `quota` error), 64 queued mutations per
//! key, a 20,000-entry dedupe table per resource kept 24 h (each with its own eviction watermark, ADR-0008 §D7), an
//! attachment group of ≤64 entities, the journal record layout, at most 1,024 expiries journaled per upkeep pass and
//! the authority service name `vn.leases/authority`.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

use vn_types::{
    Decode, DecodeError, Encode, EncodeError, EntityId, FenceEpoch, FencedLease, LeaseEpoch,
    LeaseKey, Reader, ResourceId, SpaceRef, Writer,
};

use crate::partition::{PartitionId, ServiceName, partition_of};

/// The keyed-service name the authority's partitions are leased under.
pub const AUTHORITY_SERVICE: &str = "vn.leases/authority";
/// Grants one partition incarnation may mint (`[INVENTED]`, 21 bits).
pub const GRANTS_PER_INCARNATION: u64 = 1 << 21;
/// Live leases per resource (`[INVENTED]`; contracts §9 "per-resource fence and lease quotas").
pub const MAX_LEASES_PER_RESOURCE: usize = 1024;
/// Members of a scene (WIT `@vn max-len=64`) or an attachment group (`[INVENTED]`).
pub const MAX_MEMBERS: usize = 64;
/// Mutations queued behind a journal write on one key (`[INVENTED]`).
pub const MAX_WAITING_PER_KEY: usize = 64;
/// Longest TTL (WIT `range=1..86400` s).
pub const MAX_TTL: Duration = Duration::from_secs(86_400);
/// Longest cooldown (WIT `range=0..604800` s).
pub const MAX_COOLDOWN: Duration = Duration::from_secs(604_800);
/// Expiries one [`LeaseAuthority::tick`] journals at most (`[INVENTED]`; the rest follow at the next pass, and any
/// operation on an expired key journals its expiry at once).
pub const MAX_EXPIRIES_PER_TICK: usize = 1024;

/// A call id of a mutation (the caller's CallId, stable across retries, P3).
pub type CallId = [u8; 16];

/// The holder: an engagement component (contracts P4). Crews, friends and other non-components cannot hold a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    /// One entity with its attachment group (one live copy of a persistent object). `group` includes `anchor`.
    Entity {
        /// The entity named by the script.
        anchor: EntityId,
        /// Its attachment group at grant (resolved by the acquiring host), anchor included.
        group: Vec<EntityId>,
    },
    /// A scene: the members present in the caller's Space at acquire.
    Scene {
        /// Members (≤ [`MAX_MEMBERS`]).
        members: Vec<EntityId>,
    },
}

impl Holder {
    /// Every member of the component.
    pub fn members(&self) -> &[EntityId] {
        match self {
            Holder::Entity { group, .. } => group,
            Holder::Scene { members } => members,
        }
    }

    /// True if `e` is a member.
    pub fn contains(&self, e: EntityId) -> bool {
        self.members().contains(&e)
    }

    fn valid(&self) -> bool {
        let m = self.members();
        let unique = m.iter().collect::<BTreeSet<_>>().len() == m.len();
        let anchored = match self {
            Holder::Entity { anchor, group } => group.contains(anchor),
            Holder::Scene { .. } => true,
        };
        !m.is_empty() && m.len() <= MAX_MEMBERS && unique && anchored
    }
}

/// The TD5-bound actor of an operation and its Space, as bound by the **receiving host** (the store for KV, the
/// service runtime or plugin host for calls, `egress` for HTTP, the sim host for `leases.*`), never the caller's
/// runtime (contracts P4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Actor {
    /// The acting entity (a player acts through its avatar entity).
    pub entity: EntityId,
    /// The actor's Space now.
    pub space: SpaceRef,
}

/// A scoped lease key: the resource whose namespace it lives in, and the key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScopedKey {
    /// Resource.
    pub resource: ResourceId,
    /// Key.
    pub key: LeaseKey,
}

impl ScopedKey {
    /// The key of a presented lease.
    pub fn of(lease: &FencedLease) -> Self {
        Self {
            resource: lease.resource.clone(),
            key: lease.key.clone(),
        }
    }

    fn hash_input(&self) -> Vec<u8> {
        let r = self.resource.as_str().as_bytes();
        let k = self.key.as_str().as_bytes();
        let mut v = Vec::with_capacity(r.len().saturating_add(k.len()).saturating_add(1));
        v.extend_from_slice(r);
        v.push(0);
        v.extend_from_slice(k);
        v
    }
}

/// A mutation of a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// `leases.acquire(key, {holder, ttlS, cooldownS})`.
    Acquire {
        /// The holder component (validated here: non-empty, ≤64 members, no duplicates, actor a member).
        holder: Holder,
        /// TTL (1 s..24 h).
        ttl: Duration,
        /// World-scoped cooldown after release or expiry (≤7 d).
        cooldown: Duration,
    },
    /// `lease.renew()` (fenced): extends the TTL.
    Renew {
        /// The presented epoch.
        epoch: FenceEpoch,
    },
    /// `lease.release()` (fenced, idempotent): ends the lease and starts the cooldown.
    Release {
        /// The presented epoch.
        epoch: FenceEpoch,
    },
}

/// One mutation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mutation {
    /// The caller's CallId (P3).
    pub call: CallId,
    /// The key.
    pub key: ScopedKey,
    /// The TD5-bound actor.
    pub actor: Actor,
    /// What to do.
    pub op: Op,
}

/// The answer to a mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Acquired: the fencing token.
    Granted(FencedLease),
    /// Renewed.
    Renewed,
    /// Released (or already released: release is idempotent).
    Released,
    /// Held or cooling down; retry after this long (`Denied{until}`).
    Denied {
        /// Time until the key may be acquired, from now.
        retry_after: Duration,
    },
    /// The presented epoch is not current, the lease expired, the actor is not a member, or the actor is not in the
    /// active Space (`stale-lease`).
    Stale,
    /// The holder is malformed, the actor is not a member of the holder it asks for, a TTL or cooldown is out of
    /// range, or the call is behind the dedupe watermark (`other`).
    Refused,
    /// The resource holds its maximum of live leases (`quota`).
    Quota,
    /// This authority does not serve the key's partition (refresh the partition map and retry), or the partition's
    /// epoch space is exhausted.
    Unavailable,
    /// Too many mutations wait on this key; retry.
    Busy,
}

/// The answer to an admission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Admitted: (key, epoch) is current, the actor is a member and in the active Space.
    Admitted,
    /// The epoch is not current (moved on, released or expired).
    Stale,
    /// The actor is not a member of the holder component.
    NotMember,
    /// The actor is a member but not in the active Space (the other half of a split holder, or a stale copy).
    WrongSpace,
    /// This authority does not serve the key's partition, or the lease's deadline passed and its expiry is not
    /// journaled yet (retry: it answers `Stale` once the expiry commits).
    Unavailable,
}

impl Admission {
    /// True if admitted.
    pub fn admitted(self) -> bool {
        self == Admission::Admitted
    }
}

/// The current grant of a key (`leases.view`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// The fencing token.
    pub lease: FencedLease,
    /// The active Space.
    pub active_space: SpaceRef,
    /// Time to expiry from now.
    pub expires_in: Duration,
    /// The holder component.
    pub holder: Holder,
}

/// What a recovered entity copy may do (contracts P4: "on `entity.arrived{reason: "recovered"}` the runtime
/// re-checks an **entity lease** before scripts run and despawns a stale copy").
///
/// Only entity leases **anchored** on the entity count: the anchor is the "one live copy of a persistent object" the
/// lease protects, so a copy of it outside the active Space is stale. Scene members and the other members of an
/// attachment group (a seated passenger, a towed trailer) are not copies of the leased object: outside the active
/// Space they simply cannot pass admission ([`Admission::WrongSpace`]), and despawning them (a player's own ped) would
/// be wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HolderCheck {
    /// No live entity lease is anchored on the entity.
    NoLease,
    /// Every live entity lease anchored on the entity has this copy's Space as its active Space.
    Live(Vec<FencedLease>),
    /// A live entity lease anchored on the entity has another active Space: this copy is stale and must not act.
    Stale(Vec<FencedLease>),
    /// The authority cannot see every lease now: it does not serve all of its partitions (one is being re-granted
    /// after a failover), so a live lease anchored on the entity may be invisible. The copy must not run scripts
    /// yet; re-check it later (fail closed: "a stale entity copy never acts").
    Unavailable,
}

/// A durable journal record (contracts §5.4: the ConsensusLog records fenced-lease grants, never renewals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalRecord {
    /// A grant.
    Granted {
        /// Key.
        key: ScopedKey,
        /// Epoch.
        epoch: FenceEpoch,
        /// Holder.
        holder: Holder,
        /// Active Space at grant.
        active_space: SpaceRef,
        /// TTL in ms.
        ttl_ms: u64,
        /// Cooldown in ms.
        cooldown_ms: u64,
        /// World time of the grant (tick-derived ms).
        at_world_ms: u64,
        /// The acquiring CallId (a retry of the same acquire gets the same lease back).
        call: CallId,
    },
    /// The holder released the lease at `epoch`; the cooldown starts.
    Released {
        /// Key.
        key: ScopedKey,
        /// Epoch.
        epoch: FenceEpoch,
        /// World time of the release.
        at_world_ms: u64,
    },
    /// The placer moved the whole holder component to `to` (only the placer changes the active Space).
    Moved {
        /// Key.
        key: ScopedKey,
        /// Epoch.
        epoch: FenceEpoch,
        /// New active Space.
        to: SpaceRef,
    },
    /// The lease at `epoch` expired (its deadline passed unrenewed); the cooldown starts at `at_world_ms`
    /// (W6code-12: expiry is journaled like a release, so a reload never brings an expired lease back).
    Expired {
        /// Key.
        key: ScopedKey,
        /// Epoch.
        epoch: FenceEpoch,
        /// World time of the deadline (tick-derived ms).
        at_world_ms: u64,
    },
}

/// Largest encoded journal record.
pub const MAX_RECORD: usize = 2048;

impl JournalRecord {
    /// The key the record is about.
    pub fn key(&self) -> &ScopedKey {
        match self {
            JournalRecord::Granted { key, .. }
            | JournalRecord::Released { key, .. }
            | JournalRecord::Moved { key, .. }
            | JournalRecord::Expired { key, .. } => key,
        }
    }

    /// The end of a lease (release or expiry): its epoch and world time, from which the cooldown runs.
    fn end(&self) -> Option<(FenceEpoch, u64)> {
        match self {
            JournalRecord::Released {
                epoch, at_world_ms, ..
            }
            | JournalRecord::Expired {
                epoch, at_world_ms, ..
            } => Some((*epoch, *at_world_ms)),
            JournalRecord::Granted { .. } | JournalRecord::Moved { .. } => None,
        }
    }

    /// The record's bytes (`[INVENTED]` layout, vn-types codec) for an opaque log entry.
    pub fn encode_to_vec(&self) -> Result<Vec<u8>, EncodeError> {
        vn_types::codec::encode_to_vec(self, MAX_RECORD)
    }

    /// Decodes a record (never panics on hostile bytes).
    pub fn decode_from(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_RECORD {
            return Err(DecodeError::InvalidValue {
                what: "fence journal record size",
            });
        }
        vn_types::codec::decode_exact(bytes)
    }
}

fn encode_holder(h: &Holder, w: &mut Writer) -> Result<(), EncodeError> {
    match h {
        Holder::Entity { anchor, group } => {
            w.write_u8(0)?;
            anchor.encode(w)?;
            w.write_seq_len(group.len(), MAX_MEMBERS)?;
            for e in group {
                e.encode(w)?;
            }
        }
        Holder::Scene { members } => {
            w.write_u8(1)?;
            w.write_seq_len(members.len(), MAX_MEMBERS)?;
            for e in members {
                e.encode(w)?;
            }
        }
    }
    Ok(())
}

fn decode_members(r: &mut Reader<'_>) -> Result<Vec<EntityId>, DecodeError> {
    let n = r.read_seq_len(MAX_MEMBERS)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(EntityId::decode(r)?);
    }
    Ok(v)
}

fn decode_holder(r: &mut Reader<'_>) -> Result<Holder, DecodeError> {
    let h = match r.read_u8()? {
        0 => {
            let anchor = EntityId::decode(r)?;
            Holder::Entity {
                anchor,
                group: decode_members(r)?,
            }
        }
        1 => Holder::Scene {
            members: decode_members(r)?,
        },
        _ => return Err(DecodeError::InvalidValue { what: "Holder" }),
    };
    if !h.valid() {
        return Err(DecodeError::InvalidValue { what: "Holder" });
    }
    Ok(h)
}

fn encode_key(k: &ScopedKey, w: &mut Writer) -> Result<(), EncodeError> {
    k.resource.encode(w)?;
    k.key.encode(w)
}

fn decode_key(r: &mut Reader<'_>) -> Result<ScopedKey, DecodeError> {
    Ok(ScopedKey {
        resource: ResourceId::decode(r)?,
        key: LeaseKey::decode(r)?,
    })
}

impl Encode for JournalRecord {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            JournalRecord::Granted {
                key,
                epoch,
                holder,
                active_space,
                ttl_ms,
                cooldown_ms,
                at_world_ms,
                call,
            } => {
                w.write_u8(0)?;
                encode_key(key, w)?;
                epoch.encode(w)?;
                encode_holder(holder, w)?;
                active_space.encode(w)?;
                w.write_u64(*ttl_ms)?;
                w.write_u64(*cooldown_ms)?;
                w.write_u64(*at_world_ms)?;
                w.write_raw(call)
            }
            JournalRecord::Released {
                key,
                epoch,
                at_world_ms,
            } => {
                w.write_u8(1)?;
                encode_key(key, w)?;
                epoch.encode(w)?;
                w.write_u64(*at_world_ms)
            }
            JournalRecord::Moved { key, epoch, to } => {
                w.write_u8(2)?;
                encode_key(key, w)?;
                epoch.encode(w)?;
                to.encode(w)
            }
            JournalRecord::Expired {
                key,
                epoch,
                at_world_ms,
            } => {
                w.write_u8(3)?;
                encode_key(key, w)?;
                epoch.encode(w)?;
                w.write_u64(*at_world_ms)
            }
        }
    }
}

impl<'de> Decode<'de> for JournalRecord {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(match r.read_u8()? {
            0 => JournalRecord::Granted {
                key: decode_key(r)?,
                epoch: FenceEpoch::decode(r)?,
                holder: decode_holder(r)?,
                active_space: SpaceRef::decode(r)?,
                ttl_ms: r.read_u64()?,
                cooldown_ms: r.read_u64()?,
                at_world_ms: r.read_u64()?,
                call: r.read_array::<16>()?,
            },
            1 => JournalRecord::Released {
                key: decode_key(r)?,
                epoch: FenceEpoch::decode(r)?,
                at_world_ms: r.read_u64()?,
            },
            2 => JournalRecord::Moved {
                key: decode_key(r)?,
                epoch: FenceEpoch::decode(r)?,
                to: SpaceRef::decode(r)?,
            },
            3 => JournalRecord::Expired {
                key: decode_key(r)?,
                epoch: FenceEpoch::decode(r)?,
                at_world_ms: r.read_u64()?,
            },
            _ => {
                return Err(DecodeError::InvalidValue {
                    what: "fence journal record",
                });
            }
        })
    }
}

/// Keeps what a reload needs, in log order (a subsequence of `records` that rebuilds the same state): per key its
/// latest grant and, after it, either the end of that grant (release or expiry: the cooldown runs from it) or, while
/// it is live, its last Space move. A key whose lease ended (released **or expired**, W6code-12) and whose cooldown
/// is over before `now_world_ms` is dropped entirely, so the journal holds only live and cooling keys. The embedder
/// may compact its log with it.
pub fn compact(records: &[JournalRecord], now_world_ms: u64) -> Vec<JournalRecord> {
    /// What a reload needs of one key: its latest grant, that grant's last move and its end.
    struct Last {
        grant: usize,
        epoch: FenceEpoch,
        cooldown_ms: u64,
        moved: Option<usize>,
        end: Option<(usize, u64)>,
    }
    let mut last: HashMap<&ScopedKey, Last> = HashMap::new();
    for (i, r) in records.iter().enumerate() {
        match r {
            JournalRecord::Granted {
                key,
                epoch,
                cooldown_ms,
                ..
            } => {
                last.insert(
                    key,
                    Last {
                        grant: i,
                        epoch: *epoch,
                        cooldown_ms: *cooldown_ms,
                        moved: None,
                        end: None,
                    },
                );
            }
            JournalRecord::Moved { key, epoch, .. } => {
                // A reload applies a move only to the live grant of its epoch; the last one decides the Space.
                if let Some(l) = last.get_mut(key)
                    && l.epoch == *epoch
                    && l.end.is_none()
                {
                    l.moved = Some(i);
                }
            }
            JournalRecord::Released { .. } | JournalRecord::Expired { .. } => {
                // A reload ends the grant at its first end record of the same epoch (later ones change nothing).
                if let (Some(l), Some((epoch, at))) = (last.get_mut(r.key()), r.end())
                    && l.epoch == epoch
                    && l.end.is_none()
                {
                    l.end = Some((i, at));
                }
            }
        }
    }
    let mut keep = vec![false; records.len()];
    for l in last.values() {
        match l.end {
            // Ended and cooled down: nothing of the key is needed.
            Some((_, at)) if at.saturating_add(l.cooldown_ms) < now_world_ms => {}
            Some((end, _)) => {
                for i in [l.grant, end] {
                    if let Some(k) = keep.get_mut(i) {
                        *k = true;
                    }
                }
            }
            None => {
                for i in std::iter::once(l.grant).chain(l.moved) {
                    if let Some(k) = keep.get_mut(i) {
                        *k = true;
                    }
                }
            }
        }
    }
    records
        .iter()
        .zip(keep)
        .filter(|(_, k)| *k)
        .map(|(r, _)| r.clone())
        .collect()
}

/// A journal write the embedder must make durable before calling [`LeaseAuthority::journaled`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalWrite {
    /// Ticket to acknowledge.
    pub ticket: u64,
    /// The key's partition.
    pub partition: PartitionId,
    /// The partition lease epoch the write is conditional on: the log refuses it unless the partition is still held
    /// at this epoch, so an authority that lost its partition cannot commit.
    pub partition_epoch: LeaseEpoch,
    /// The record.
    pub record: JournalRecord,
}

/// "Now" for one call: the monotonic clock and the world time (tick-derived ms). Read fresh for every call.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    /// Monotonic.
    pub mono: Instant,
    /// World time in ms (never the wall clock).
    pub world_ms: u64,
}

/// Configuration.
#[derive(Debug, Clone)]
pub struct AuthorityConfig {
    /// P of the authority's keyed-service partitions (fixed at first deploy).
    pub partitions: u16,
    /// Live leases per resource.
    pub max_leases_per_resource: usize,
    /// Mutations queued per key.
    pub max_waiting_per_key: usize,
    /// Dedupe entries **per resource** (ADR-0008 §D7: a per-resource CallId table with its own watermark, so one
    /// resource's call volume never evicts another resource's entries or raises its watermark).
    pub dedupe_capacity: usize,
    /// Dedupe retention (P3: ≥24 h).
    pub dedupe_ttl: Duration,
}

impl Default for AuthorityConfig {
    fn default() -> Self {
        Self {
            partitions: crate::partition::DEFAULT_PARTITIONS,
            max_leases_per_resource: MAX_LEASES_PER_RESOURCE,
            max_waiting_per_key: MAX_WAITING_PER_KEY,
            dedupe_capacity: DEDUPE_PER_RESOURCE,
            dedupe_ttl: Duration::from_secs(24 * 3600),
        }
    }
}

/// Dedupe entries per resource (`[INVENTED]`). A resource renewing all of its 1,024 leases every 10 s still keeps a
/// ≈200 s dedupe horizon, ten times the 20 s call deadline (the ADR-0008 §D7 argument for KV); a resource that
/// churns faster only moves its own watermark.
pub const DEDUPE_PER_RESOURCE: usize = 20_000;

/// One resource's dedupe table (P3, ADR-0008 §D7): CallId → (the key it mutated, the answer); oldest first for
/// eviction; a call whose UUIDv7 time is at or below the watermark and that is not in the table is refused, never
/// applied twice.
#[derive(Debug, Default)]
struct Dedupe {
    answers: HashMap<CallId, (LeaseKey, Answer)>,
    order: VecDeque<(CallId, Instant)>,
    watermark_ms: u64,
}

impl Dedupe {
    fn evict_oldest(&mut self) {
        if let Some((old, _)) = self.order.pop_front() {
            self.answers.remove(&old);
            self.watermark_ms = self.watermark_ms.max(call_ts_ms(&old));
        }
    }
}

/// Counters.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuthorityStats {
    /// Grants committed.
    pub grants: u64,
    /// Admissions admitted.
    pub admitted: u64,
    /// Admissions refused (any reason).
    pub refused: u64,
    /// Mutations answered from the dedupe table.
    pub dedupe_hits: u64,
    /// Journal writes refused by the log (the partition moved on).
    pub journal_refused: u64,
    /// Expiries committed to the journal (W6code-12).
    pub expiries: u64,
}

#[derive(Debug, Clone)]
struct Grant {
    epoch: FenceEpoch,
    holder: Holder,
    active_space: SpaceRef,
    ttl: Duration,
    cooldown: Duration,
    expires: Instant,
    call: CallId,
}

#[derive(Debug, Default)]
struct KeyState {
    current: Option<Grant>,
    cooldown_until: Option<Instant>,
    /// A journal write in flight.
    busy: Option<u64>,
    waiting: VecDeque<(Mutation, Instant, u64)>,
}

#[derive(Debug, Clone, Copy)]
struct Part {
    lease_epoch: LeaseEpoch,
    minted: u64,
}

#[derive(Debug)]
enum Pending {
    Grant {
        call: CallId,
        key: ScopedKey,
        grant: Grant,
    },
    Release {
        call: CallId,
        key: ScopedKey,
        epoch: FenceEpoch,
        cooldown: Duration,
    },
    Move {
        key: ScopedKey,
        epoch: FenceEpoch,
        to: SpaceRef,
    },
    /// The journaled end of a lease whose deadline passed (W6code-12).
    Expire {
        key: ScopedKey,
        epoch: FenceEpoch,
        at_world_ms: u64,
        cooldown: Duration,
    },
}

impl Pending {
    fn key(&self) -> &ScopedKey {
        match self {
            Pending::Grant { key, .. }
            | Pending::Release { key, .. }
            | Pending::Move { key, .. }
            | Pending::Expire { key, .. } => key,
        }
    }
}

/// The monotonic instant a cooldown that runs until world time `end_world_ms` ends, seen from `now`.
fn cooldown_end(now: Now, end_world_ms: u64) -> Option<Instant> {
    now.mono.checked_add(Duration::from_millis(
        end_world_ms.saturating_sub(now.world_ms),
    ))
}

/// The authority.
#[derive(Debug)]
pub struct LeaseAuthority {
    cfg: AuthorityConfig,
    service: ServiceName,
    parts: HashMap<PartitionId, Part>,
    keys: HashMap<ScopedKey, KeyState>,
    by_member: HashMap<EntityId, BTreeSet<ScopedKey>>,
    pending: HashMap<u64, (PartitionId, Pending)>,
    journal_out: Vec<JournalWrite>,
    answers: Vec<(CallId, Answer)>,
    /// Per-resource dedupe tables (P3).
    dedupe: HashMap<ResourceId, Dedupe>,
    next_ticket: u64,
    stats: AuthorityStats,
}

fn call_ts_ms(call: &CallId) -> u64 {
    let mut b = [0u8; 8];
    for (dst, src) in b.iter_mut().skip(2).zip(call.iter()) {
        *dst = *src;
    }
    u64::from_be_bytes(b)
}

fn dur_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl LeaseAuthority {
    /// An authority serving no partition yet.
    pub fn new(cfg: AuthorityConfig) -> Self {
        Self {
            cfg,
            service: ServiceName::framework(AUTHORITY_SERVICE),
            parts: HashMap::new(),
            keys: HashMap::new(),
            by_member: HashMap::new(),
            pending: HashMap::new(),
            journal_out: Vec::new(),
            answers: Vec::new(),
            dedupe: HashMap::new(),
            next_ticket: 1,
            stats: AuthorityStats::default(),
        }
    }

    /// Counters.
    pub fn stats(&self) -> &AuthorityStats {
        &self.stats
    }

    /// The partition a key belongs to.
    pub fn partition_of(&self, key: &ScopedKey) -> PartitionId {
        partition_of(&self.service, &key.hash_input(), self.cfg.partitions)
    }

    /// Partitions served now.
    pub fn partitions(&self) -> Vec<(PartitionId, LeaseEpoch)> {
        let mut v: Vec<_> = self
            .parts
            .iter()
            .map(|(p, s)| (*p, s.lease_epoch))
            .collect();
        v.sort();
        v
    }

    /// The cell manager granted partition `p` at `lease_epoch`: serve it, rebuilt from its journal `records` (in log
    /// order). A re-grant at a higher epoch rebuilds from the journal as well (the previous state may be stale).
    ///
    /// The cell manager bumps a partition's lease epoch at every grant (contracts §2.6), which is what makes minted
    /// epochs unique. Defence in depth if it ever does not: a grant whose journal already holds an epoch minted
    /// under a **higher** partition epoch is stale and is not served (returns false), and a grant at the same epoch
    /// as journaled grants continues counting after the highest of them instead of minting it again.
    pub fn on_partition_grant(
        &mut self,
        p: PartitionId,
        lease_epoch: LeaseEpoch,
        records: &[JournalRecord],
        now: Now,
    ) -> bool {
        if self
            .parts
            .get(&p)
            .is_some_and(|s| s.lease_epoch >= lease_epoch)
        {
            return true;
        }
        let incarnation = u64::from(lease_epoch.get());
        let mut minted = 0u64;
        for r in records {
            if let JournalRecord::Granted { key, epoch, .. } = r
                && self.partition_of(key) == p
            {
                let (hi, lo) = (
                    epoch.get().checked_div(GRANTS_PER_INCARNATION).unwrap_or(0),
                    epoch.get().checked_rem(GRANTS_PER_INCARNATION).unwrap_or(0),
                );
                if hi > incarnation {
                    tracing::warn!(
                        target: "vn::services",
                        partition = p.0,
                        lease_epoch = lease_epoch.get(),
                        journaled_epoch = epoch.get(),
                        "fence authority: partition grant older than its journal; not serving it"
                    );
                    self.drop_partition(p);
                    return false;
                }
                if hi == incarnation {
                    minted = minted.max(lo);
                }
            }
        }
        self.drop_partition(p);
        self.parts.insert(
            p,
            Part {
                lease_epoch,
                minted,
            },
        );
        for r in records {
            let key = r.key().clone();
            if self.partition_of(&key) != p {
                continue;
            }
            match r {
                JournalRecord::Granted {
                    epoch,
                    holder,
                    active_space,
                    ttl_ms,
                    cooldown_ms,
                    call,
                    ..
                } => {
                    let ttl = Duration::from_millis(*ttl_ms).min(MAX_TTL);
                    let grant = Grant {
                        epoch: *epoch,
                        holder: holder.clone(),
                        active_space: *active_space,
                        ttl,
                        cooldown: Duration::from_millis(*cooldown_ms).min(MAX_COOLDOWN),
                        // Renewals are not journaled: assume one just happened (never expire early).
                        expires: now.mono.checked_add(ttl).unwrap_or(now.mono),
                        call: *call,
                    };
                    self.install(&key, grant);
                }
                // A release or an expiry ends the grant; the cooldown runs from its journaled world time.
                JournalRecord::Released {
                    epoch, at_world_ms, ..
                }
                | JournalRecord::Expired {
                    epoch, at_world_ms, ..
                } => {
                    let cooldown = self
                        .keys
                        .get(&key)
                        .and_then(|k| k.current.as_ref())
                        .filter(|g| g.epoch == *epoch)
                        .map(|g| g.cooldown);
                    if let Some(cooldown) = cooldown {
                        self.uninstall(&key);
                        let end = at_world_ms.saturating_add(dur_ms(cooldown));
                        let st = self.keys.entry(key).or_default();
                        st.cooldown_until = cooldown_end(now, end);
                    }
                }
                JournalRecord::Moved { epoch, to, .. } => {
                    if let Some(g) = self
                        .keys
                        .get_mut(&key)
                        .and_then(|k| k.current.as_mut())
                        .filter(|g| g.epoch == *epoch)
                    {
                        g.active_space = *to;
                    }
                }
            }
        }
        true
    }

    /// The partition was revoked or this node self-fenced: stop serving it. Mutations waiting on its keys and
    /// journal writes in flight are answered [`Answer::Unavailable`].
    pub fn on_partition_lost(&mut self, p: PartitionId) {
        self.drop_partition(p);
    }

    fn drop_partition(&mut self, p: PartitionId) {
        self.parts.remove(&p);
        let keys: Vec<ScopedKey> = self
            .keys
            .keys()
            .filter(|k| self.partition_of(k) == p)
            .cloned()
            .collect();
        for k in keys {
            self.uninstall(&k);
            if let Some(st) = self.keys.remove(&k) {
                for (m, _, _) in st.waiting {
                    self.answers.push((m.call, Answer::Unavailable));
                }
            }
        }
        let tickets: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, (pp, _))| *pp == p)
            .map(|(t, _)| *t)
            .collect();
        for t in tickets {
            if let Some((_, pend)) = self.pending.remove(&t)
                && let Pending::Grant { call, .. } | Pending::Release { call, .. } = pend
            {
                self.answers.push((call, Answer::Unavailable));
            }
        }
        self.journal_out.retain(|w| w.partition != p);
    }

    /// Journals the end of `key`'s lease if its deadline passed at `now` and the key has no write in flight
    /// (W6code-12: expiry is journaled like a release; the cooldown starts at the deadline). Returns true if the
    /// write was queued (the key is busy until it is acknowledged). Until then the expired grant stays installed:
    /// admissions, views and holder checks answer `Unavailable`, and mutations of the key wait behind the write.
    fn begin_expiry(&mut self, key: &ScopedKey, now: Now) -> bool {
        let p = self.partition_of(key);
        if !self.parts.contains_key(&p) {
            return false;
        }
        let Some(st) = self.keys.get(key) else {
            return false;
        };
        if st.busy.is_some() {
            return false;
        }
        let Some((epoch, cooldown, expires)) = st
            .current
            .as_ref()
            .filter(|g| now.mono >= g.expires)
            .map(|g| (g.epoch, g.cooldown, g.expires))
        else {
            return false;
        };
        // The deadline on the world timeline: `now` minus how long ago it passed.
        let late = dur_ms(now.mono.saturating_duration_since(expires));
        let at_world_ms = now.world_ms.saturating_sub(late);
        let ticket = self.ticket();
        let record = JournalRecord::Expired {
            key: key.clone(),
            epoch,
            at_world_ms,
        };
        self.write(
            p,
            ticket,
            record,
            Pending::Expire {
                key: key.clone(),
                epoch,
                at_world_ms,
                cooldown,
            },
        );
        true
    }

    /// Journals the expiry of `key`'s lease now if its deadline passed (see [`Self::admit`]). An embedder that answers
    /// synchronously (the in-process [`crate::fence_host::LocalAuthority`]) calls it, flushes the journal, then reads,
    /// so a read after the deadline sees the committed end instead of `Unavailable`. Returns true if a write was
    /// queued.
    pub fn expire_now(&mut self, key: &ScopedKey, now: Now) -> bool {
        self.begin_expiry(key, now)
    }

    fn install(&mut self, key: &ScopedKey, grant: Grant) {
        self.uninstall(key);
        for m in grant.holder.members() {
            self.by_member.entry(*m).or_default().insert(key.clone());
        }
        let st = self.keys.entry(key.clone()).or_default();
        st.current = Some(grant);
        st.cooldown_until = None;
    }

    fn uninstall(&mut self, key: &ScopedKey) {
        let Some(old) = self.keys.get_mut(key).and_then(|k| k.current.take()) else {
            return;
        };
        for m in old.holder.members() {
            if let Some(set) = self.by_member.get_mut(m) {
                set.remove(key);
                if set.is_empty() {
                    self.by_member.remove(m);
                }
            }
        }
    }

    fn live_leases_of(&self, resource: &ResourceId) -> usize {
        self.keys
            .iter()
            .filter(|(k, s)| &k.resource == resource && s.current.is_some())
            .count()
            .saturating_add(
                self.pending
                    .values()
                    .filter(|(_, p)| matches!(p, Pending::Grant { key, .. } if &key.resource == resource))
                    .count(),
            )
    }

    fn next_epoch(&mut self, p: PartitionId) -> Option<FenceEpoch> {
        let part = self.parts.get_mut(&p)?;
        if part.minted >= GRANTS_PER_INCARNATION.saturating_sub(1) {
            return None;
        }
        part.minted = part.minted.saturating_add(1);
        let e = u64::from(part.lease_epoch.get())
            .checked_mul(GRANTS_PER_INCARNATION)?
            .checked_add(part.minted)?;
        (e < (1u64 << 53)).then(|| FenceEpoch::new(e))
    }

    /// Submits a mutation. The answer is either immediate (`Some`) or comes later through [`Self::take_answers`]
    /// once its journal write is acknowledged (`None`).
    pub fn submit(&mut self, m: Mutation, now: Now) -> Option<Answer> {
        if let Some(a) = self.deduped(&m) {
            self.stats.dedupe_hits = self.stats.dedupe_hits.saturating_add(1);
            return Some(a);
        }
        if self.behind_watermark(&m) {
            // P3: an old call evicted from the dedupe table may have been applied: refuse, never apply twice.
            return Some(Answer::Refused);
        }
        let p = self.partition_of(&m.key);
        if !self.parts.contains_key(&p) {
            return Some(Answer::Unavailable);
        }
        let ticket = self.ticket();
        let st = self.keys.entry(m.key.clone()).or_default();
        if st.busy.is_some() {
            if st.waiting.len() >= self.cfg.max_waiting_per_key {
                return Some(Answer::Busy);
            }
            st.waiting.push_back((m, now.mono, now.world_ms));
            return None;
        }
        self.process(m, p, ticket, now)
    }

    fn ticket(&mut self) -> u64 {
        let t = self.next_ticket;
        self.next_ticket = self.next_ticket.wrapping_add(1).max(1);
        t
    }

    /// The remembered answer of `m`'s CallId in its resource's table. A CallId names one mutation: presented again
    /// for another key it is refused, never answered with the other key's lease.
    fn deduped(&self, m: &Mutation) -> Option<Answer> {
        let (k, a) = self.dedupe.get(&m.key.resource)?.answers.get(&m.call)?;
        Some(if *k == m.key.key {
            a.clone()
        } else {
            Answer::Refused
        })
    }

    /// True if `m`'s CallId is at or below its resource's eviction watermark (and not remembered).
    fn behind_watermark(&self, m: &Mutation) -> bool {
        self.dedupe
            .get(&m.key.resource)
            .is_some_and(|d| call_ts_ms(&m.call) <= d.watermark_ms)
    }

    fn remember(&mut self, call: CallId, key: &ScopedKey, a: &Answer, now: Instant) {
        if matches!(a, Answer::Unavailable | Answer::Busy) {
            return; // retryable, nothing happened
        }
        let cap = self.cfg.dedupe_capacity.max(1);
        let d = self.dedupe.entry(key.resource.clone()).or_default();
        if d.answers.contains_key(&call) {
            return;
        }
        while d.answers.len() >= cap && !d.order.is_empty() {
            d.evict_oldest();
        }
        d.answers.insert(call, (key.key.clone(), a.clone()));
        d.order.push_back((call, now));
    }

    fn answer(&mut self, call: CallId, key: &ScopedKey, a: Answer, now: Instant) -> Option<Answer> {
        self.remember(call, key, &a, now);
        Some(a)
    }

    fn process(&mut self, m: Mutation, p: PartitionId, ticket: u64, now: Now) -> Option<Answer> {
        if self.begin_expiry(&m.key, now) {
            // The lease's deadline passed: its expiry is journaled first, and this mutation is decided after it
            // commits (at the head of the key's queue, so the order of the key's mutations is kept).
            if let Some(st) = self.keys.get_mut(&m.key) {
                st.waiting.push_front((m, now.mono, now.world_ms));
            }
            return None;
        }
        let Mutation {
            call,
            key,
            actor,
            op,
        } = m;
        match op {
            Op::Acquire {
                holder,
                ttl,
                cooldown,
            } => {
                if !holder.valid()
                    || ttl.is_zero()
                    || ttl > MAX_TTL
                    || cooldown > MAX_COOLDOWN
                    || !holder.contains(actor.entity)
                {
                    return self.answer(call, &key, Answer::Refused, now.mono);
                }
                let st = self.keys.get(&key);
                if let Some(g) = st.and_then(|s| s.current.as_ref()) {
                    if g.call == call {
                        // A retry of the acquire that made this grant (e.g. after an authority failover).
                        let lease = lease_of(&key, g.epoch);
                        return self.answer(call, &key, Answer::Granted(lease), now.mono);
                    }
                    let retry_after = g.expires.saturating_duration_since(now.mono);
                    return self.answer(call, &key, Answer::Denied { retry_after }, now.mono);
                }
                if let Some(until) = st.and_then(|s| s.cooldown_until)
                    && until > now.mono
                {
                    let retry_after = until.saturating_duration_since(now.mono);
                    return self.answer(call, &key, Answer::Denied { retry_after }, now.mono);
                }
                if self.live_leases_of(&key.resource) >= self.cfg.max_leases_per_resource {
                    return self.answer(call, &key, Answer::Quota, now.mono);
                }
                let Some(epoch) = self.next_epoch(p) else {
                    return Some(Answer::Unavailable);
                };
                let grant = Grant {
                    epoch,
                    holder: holder.clone(),
                    active_space: actor.space,
                    ttl,
                    cooldown,
                    expires: now.mono.checked_add(ttl).unwrap_or(now.mono),
                    call,
                };
                let record = JournalRecord::Granted {
                    key: key.clone(),
                    epoch,
                    holder,
                    active_space: actor.space,
                    ttl_ms: dur_ms(ttl),
                    cooldown_ms: dur_ms(cooldown),
                    at_world_ms: now.world_ms,
                    call,
                };
                self.write(p, ticket, record, Pending::Grant { call, key, grant });
                None
            }
            Op::Renew { epoch } => {
                let verdict = self.fenced(&key, epoch, &actor, now.mono);
                let a = match verdict {
                    Admission::Admitted => {
                        if let Some(g) = self.keys.get_mut(&key).and_then(|k| k.current.as_mut()) {
                            g.expires = now.mono.checked_add(g.ttl).unwrap_or(g.expires);
                        }
                        Answer::Renewed
                    }
                    Admission::Unavailable => return Some(Answer::Unavailable),
                    _ => Answer::Stale,
                };
                self.answer(call, &key, a, now.mono)
            }
            Op::Release { epoch } => {
                let current = self
                    .keys
                    .get(&key)
                    .and_then(|k| k.current.as_ref())
                    .map(|g| (g.epoch, g.cooldown));
                match current {
                    Some((e, cooldown)) if e == epoch => {
                        match self.fenced(&key, epoch, &actor, now.mono) {
                            Admission::Admitted => {
                                let record = JournalRecord::Released {
                                    key: key.clone(),
                                    epoch,
                                    at_world_ms: now.world_ms,
                                };
                                self.write(
                                    p,
                                    ticket,
                                    record,
                                    Pending::Release {
                                        call,
                                        key,
                                        epoch,
                                        cooldown,
                                    },
                                );
                                None
                            }
                            // The other half of a split holder must not end the live copy's lease.
                            _ => self.answer(call, &key, Answer::Stale, now.mono),
                        }
                    }
                    Some((e, _)) if epoch > e => self.answer(call, &key, Answer::Stale, now.mono),
                    // An older epoch, or nothing held: already released (idempotent).
                    _ => self.answer(call, &key, Answer::Released, now.mono),
                }
            }
        }
    }

    fn write(&mut self, p: PartitionId, ticket: u64, record: JournalRecord, pending: Pending) {
        let Some(part) = self.parts.get(&p) else {
            return;
        };
        if let Some(st) = self.keys.get_mut(pending.key()) {
            st.busy = Some(ticket);
        }
        self.journal_out.push(JournalWrite {
            ticket,
            partition: p,
            partition_epoch: part.lease_epoch,
            record,
        });
        self.pending.insert(ticket, (p, pending));
    }

    /// Journal writes to make durable (conditional on their partition epoch), in order.
    pub fn take_journal(&mut self) -> Vec<JournalWrite> {
        std::mem::take(&mut self.journal_out)
    }

    /// The log's verdict on a journal write: `true` = committed. A refused write (the partition moved on) answers
    /// `Unavailable` and stops serving the partition.
    pub fn journaled(&mut self, ticket: u64, committed: bool, now: Now) {
        let Some((p, pend)) = self.pending.remove(&ticket) else {
            return;
        };
        let key = pend.key().clone();
        if let Some(st) = self.keys.get_mut(&key)
            && st.busy == Some(ticket)
        {
            st.busy = None;
        }
        if !committed {
            self.stats.journal_refused = self.stats.journal_refused.saturating_add(1);
            if let Pending::Grant { call, .. } | Pending::Release { call, .. } = pend {
                self.answers.push((call, Answer::Unavailable));
            }
            self.drop_partition(p);
            return;
        }
        match pend {
            Pending::Grant { call, key, grant } => {
                let lease = lease_of(&key, grant.epoch);
                self.install(&key, grant);
                self.stats.grants = self.stats.grants.saturating_add(1);
                let a = Answer::Granted(lease);
                self.remember(call, &key, &a, now.mono);
                self.answers.push((call, a));
            }
            Pending::Release {
                call,
                key,
                epoch,
                cooldown,
            } => {
                let still = self
                    .keys
                    .get(&key)
                    .and_then(|k| k.current.as_ref())
                    .is_some_and(|g| g.epoch == epoch);
                if still {
                    self.uninstall(&key);
                    if let Some(st) = self.keys.get_mut(&key) {
                        st.cooldown_until = now.mono.checked_add(cooldown);
                    }
                }
                self.remember(call, &key, &Answer::Released, now.mono);
                self.answers.push((call, Answer::Released));
            }
            Pending::Move { key, epoch, to } => {
                if let Some(g) = self
                    .keys
                    .get_mut(&key)
                    .and_then(|k| k.current.as_mut())
                    .filter(|g| g.epoch == epoch)
                {
                    g.active_space = to;
                }
            }
            Pending::Expire {
                key,
                epoch,
                at_world_ms,
                cooldown,
            } => {
                // The linearization point of the expiry: from here the lease is ended, as a reload sees it.
                let still = self
                    .keys
                    .get(&key)
                    .and_then(|k| k.current.as_ref())
                    .is_some_and(|g| g.epoch == epoch);
                if still {
                    self.uninstall(&key);
                    let end = at_world_ms.saturating_add(dur_ms(cooldown));
                    if let Some(st) = self.keys.get_mut(&key) {
                        st.cooldown_until = cooldown_end(now, end);
                    }
                    self.stats.expiries = self.stats.expiries.saturating_add(1);
                }
            }
        }
        self.drain_waiting(&key, now);
    }

    fn drain_waiting(&mut self, key: &ScopedKey, now: Now) {
        loop {
            let next = match self.keys.get_mut(key) {
                Some(st) if st.busy.is_none() => st.waiting.pop_front(),
                _ => None,
            };
            let Some((m, _, _)) = next else {
                return;
            };
            if let Some(a) = self.deduped(&m) {
                self.answers.push((m.call, a));
                continue;
            }
            let p = self.partition_of(key);
            if !self.parts.contains_key(&p) {
                self.answers.push((m.call, Answer::Unavailable));
                continue;
            }
            let call = m.call;
            let ticket = self.ticket();
            if let Some(a) = self.process(m, p, ticket, now) {
                self.answers.push((call, a));
            }
        }
    }

    /// Answers that completed since the last call (after journal acknowledgements or partition loss).
    pub fn take_answers(&mut self) -> Vec<(CallId, Answer)> {
        std::mem::take(&mut self.answers)
    }

    fn fenced(&self, key: &ScopedKey, epoch: FenceEpoch, actor: &Actor, now: Instant) -> Admission {
        if !self.parts.contains_key(&self.partition_of(key)) {
            return Admission::Unavailable;
        }
        let Some(g) = self.keys.get(key).and_then(|k| k.current.as_ref()) else {
            return Admission::Stale;
        };
        if g.epoch != epoch {
            return Admission::Stale;
        }
        if now >= g.expires {
            // Past its deadline, its expiry not journaled yet (W6code-12): never admitted, but not reported ended
            // either until the end is durable (a reload would bring back a lease whose expiry never committed).
            return Admission::Unavailable;
        }
        if !g.holder.contains(actor.entity) {
            return Admission::NotMember;
        }
        if g.active_space != actor.space {
            return Admission::WrongSpace;
        }
        Admission::Admitted
    }

    /// The admission check of a fenced operation (the linearization point): `lease` is current and not expired, the
    /// actor is a member of the holder and in the active Space. Requested by the receiving host for its TD5-bound
    /// actor.
    ///
    /// A lease whose deadline passed answers [`Admission::Unavailable`] until its expiry is journaled (this call
    /// queues that write if the key has none in flight; the embedder flushes [`Self::take_journal`]), then
    /// [`Admission::Stale`].
    pub fn admit(&mut self, lease: &FencedLease, actor: &Actor, now: Now) -> Admission {
        let key = ScopedKey::of(lease);
        self.begin_expiry(&key, now);
        let a = self.fenced(&key, lease.epoch, actor, now.mono);
        if a.admitted() {
            self.stats.admitted = self.stats.admitted.saturating_add(1);
        } else {
            self.stats.refused = self.stats.refused.saturating_add(1);
        }
        a
    }

    /// `leases.view(key)`: the current grant (a linearizable read of committed state). `Err(Unavailable)` for a lease
    /// past its deadline whose expiry is not journaled yet (see [`Self::admit`]; [`Self::expire_now`] queues it).
    pub fn view(&self, key: &ScopedKey, now: Now) -> Result<Option<View>, Answer> {
        if !self.parts.contains_key(&self.partition_of(key)) {
            return Err(Answer::Unavailable);
        }
        let Some(g) = self.keys.get(key).and_then(|k| k.current.as_ref()) else {
            return Ok(None);
        };
        if now.mono >= g.expires {
            return Err(Answer::Unavailable);
        }
        Ok(Some(View {
            lease: lease_of(key, g.epoch),
            active_space: g.active_space,
            expires_in: g.expires.saturating_duration_since(now.mono),
            holder: g.holder.clone(),
        }))
    }

    /// The placer moved `entities` to `to`. Every live lease whose **whole** holder component is in `entities` moves
    /// its active Space with it (contracts P4: "only the placer changes it, in the same step as it moves the whole
    /// holder component"); a lease whose holder moved only in part keeps its active Space. The moves are journaled;
    /// they take effect when acknowledged.
    pub fn placer_moved(&mut self, entities: &[EntityId], to: SpaceRef, now: Now) {
        let moved: BTreeSet<EntityId> = entities.iter().copied().collect();
        let mut keys: BTreeSet<ScopedKey> = BTreeSet::new();
        for e in entities {
            if let Some(set) = self.by_member.get(e) {
                keys.extend(set.iter().cloned());
            }
        }
        for key in keys {
            self.begin_expiry(&key, now);
            // A lease past its deadline is ending (its expiry journaled or about to be): it does not move.
            let Some((epoch, all_moved, same)) = self
                .keys
                .get(&key)
                .and_then(|k| k.current.as_ref())
                .filter(|g| now.mono < g.expires)
                .map(|g| {
                    (
                        g.epoch,
                        g.holder.members().iter().all(|m| moved.contains(m)),
                        g.active_space == to,
                    )
                })
            else {
                continue;
            };
            if !all_moved || same {
                continue;
            }
            let busy = self.keys.get(&key).is_some_and(|k| k.busy.is_some());
            let p = self.partition_of(&key);
            if busy {
                // Waits behind the in-flight write; applied in order by the next drain via a fresh call.
                tracing::debug!(target: "vn::services", key = ?key.key, "placer move waits behind a journal write");
            }
            let ticket = self.ticket();
            let record = JournalRecord::Moved {
                key: key.clone(),
                epoch,
                to,
            };
            // Moves are not queued behind a busy key: their record carries the epoch they apply to, so a move that
            // lands after a newer grant is ignored.
            if let Some(part) = self.parts.get(&p) {
                self.journal_out.push(JournalWrite {
                    ticket,
                    partition: p,
                    partition_epoch: part.lease_epoch,
                    record,
                });
                self.pending
                    .insert(ticket, (p, Pending::Move { key, epoch, to }));
            }
        }
    }

    /// True if this authority serves every one of its P partitions, so it sees every live lease (the cell manager
    /// grants all of the authority's partitions to one process, contracts §5.4 "the single authority").
    pub fn serves_all_partitions(&self) -> bool {
        (0..self.cfg.partitions).all(|p| self.parts.contains_key(&PartitionId(p)))
    }

    /// The re-check of a recovered entity copy before scripts run (contracts P4): `Stale` if a live entity lease
    /// anchored on `entity` has an active Space other than `space`. Leases that only list the entity as a scene member
    /// or a non-anchor attachment member are ignored (see [`HolderCheck`]). `Unavailable` while the authority does
    /// not serve every partition: an entity's leases may live in any partition, so a partial view could miss the
    /// lease that makes this copy stale. `Unavailable` also while an anchored lease is past its deadline and its
    /// expiry is not journaled yet (it is neither live nor ended until then; this call queues the write).
    pub fn holder_check(&mut self, entity: EntityId, space: SpaceRef, now: Now) -> HolderCheck {
        if !self.serves_all_partitions() {
            return HolderCheck::Unavailable;
        }
        let keys: Vec<ScopedKey> = self
            .by_member
            .get(&entity)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        let mut live = Vec::new();
        let mut stale = Vec::new();
        let mut ending = false;
        for key in keys {
            self.begin_expiry(&key, now);
            if let Some(g) = self.keys.get(&key).and_then(|k| k.current.as_ref()) {
                let anchored =
                    matches!(&g.holder, Holder::Entity { anchor, .. } if *anchor == entity);
                if !anchored {
                    continue;
                }
                if now.mono >= g.expires {
                    ending = true;
                    continue;
                }
                let lease = lease_of(&key, g.epoch);
                if g.active_space == space {
                    live.push(lease);
                } else {
                    stale.push(lease);
                }
            }
        }
        if !stale.is_empty() {
            HolderCheck::Stale(stale)
        } else if ending {
            // Fail closed: re-checked once the expiry is journaled.
            HolderCheck::Unavailable
        } else if !live.is_empty() {
            HolderCheck::Live(live)
        } else {
            HolderCheck::NoLease
        }
    }

    /// Periodic upkeep: journals the expiry of leases whose deadline passed (at most [`MAX_EXPIRIES_PER_TICK`] per
    /// pass; the cooldown starts when each commits), forgets idle keys and old dedupe entries.
    pub fn tick(&mut self, now: Now) {
        let expired: Vec<ScopedKey> = self
            .keys
            .iter()
            .filter(|(_, s)| {
                s.busy.is_none() && s.current.as_ref().is_some_and(|g| now.mono >= g.expires)
            })
            .map(|(k, _)| k.clone())
            .take(MAX_EXPIRIES_PER_TICK)
            .collect();
        for k in &expired {
            self.begin_expiry(k, now);
        }
        self.keys.retain(|_, s| {
            s.current.is_some()
                || s.busy.is_some()
                || !s.waiting.is_empty()
                || s.cooldown_until.is_some_and(|u| u > now.mono)
        });
        let ttl = self.cfg.dedupe_ttl;
        for d in self.dedupe.values_mut() {
            while d
                .order
                .front()
                .is_some_and(|(_, at)| now.mono.saturating_duration_since(*at) >= ttl)
            {
                d.evict_oldest();
            }
        }
        // A table that never evicted holds no watermark: forget it once empty (one that did keeps its watermark).
        self.dedupe
            .retain(|_, d| !d.answers.is_empty() || d.watermark_ms > 0);
    }

    /// Remembered CallIds of `resource` and its eviction watermark (UUIDv7 ms).
    pub fn dedupe_state(&self, resource: &ResourceId) -> (usize, u64) {
        self.dedupe
            .get(resource)
            .map_or((0, 0), |d| (d.answers.len(), d.watermark_ms))
    }
}

fn lease_of(key: &ScopedKey, epoch: FenceEpoch) -> FencedLease {
    FencedLease {
        resource: key.resource.clone(),
        key: key.key.clone(),
        epoch,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_types::{SpaceId, SpaceKind};

    #[test]
    fn the_service_name_is_valid_and_records_round_trip() {
        assert!(ServiceName::new(AUTHORITY_SERVICE).is_ok());
        let key = ScopedKey {
            resource: ResourceId::new("acme-heist").unwrap(),
            key: LeaseKey::new("vault/7").unwrap(),
        };
        let space = SpaceRef::new(SpaceId::new(5).unwrap(), SpaceKind::Instance).unwrap();
        let recs = vec![
            JournalRecord::Granted {
                key: key.clone(),
                epoch: FenceEpoch::new(9),
                holder: Holder::Entity {
                    anchor: EntityId::new(3).unwrap(),
                    group: vec![EntityId::new(3).unwrap(), EntityId::new(4).unwrap()],
                },
                active_space: space,
                ttl_ms: 1000,
                cooldown_ms: 5,
                at_world_ms: 77,
                call: [7; 16],
            },
            JournalRecord::Released {
                key: key.clone(),
                epoch: FenceEpoch::new(9),
                at_world_ms: 80,
            },
            JournalRecord::Moved {
                key: key.clone(),
                epoch: FenceEpoch::new(9),
                to: SpaceRef::BASE,
            },
            JournalRecord::Expired {
                key,
                epoch: FenceEpoch::new(9),
                at_world_ms: 1077,
            },
        ];
        for r in recs {
            let b = r.encode_to_vec().unwrap();
            assert_eq!(JournalRecord::decode_from(&b).unwrap(), r);
            for cut in 0..b.len() {
                assert!(JournalRecord::decode_from(&b[..cut]).is_err());
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn record_decode_never_panics(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..300)) {
            let _ = JournalRecord::decode_from(&bytes);
        }
    }
}
