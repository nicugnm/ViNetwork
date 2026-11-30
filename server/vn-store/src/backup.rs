// SPDX-License-Identifier: MIT OR Apache-2.0
//! Backup and restore primitives (contracts §3.6 S6; ADR-0008 §D6): ids and epochs never go backwards.
//!
//! `vn restore` runs on a stopped world and advances every id high-water mark and fenced-lease epoch floor past
//! anything issued since the snapshot. Each counter becomes
//!
//! ```text
//! max(manifest value, value in --from-live or any reachable surviving voter) + cap × (age + 24 h) × 2
//! age = now − snapshot time (future snapshots are refused)
//! ```
//!
//! with `cap` the issue rate the cell manager and `auth` enforce (`[INVENTED]` defaults below; ADR-0008 §D6, R8-4).
//! Restore also expires every lease, so the first grant after it is `max(stored + 1, floor)`.
//!
//! Built here: counters, caps, the manifest record and the advancement arithmetic. The `vnbak/1` archive (signed
//! manifest, verified reader) is [`crate::archive`]; the exact cut and the restore are
//! [`crate::Store::backup_cut`] and [`crate::Store::restore_from_backup`]. A cluster of one cuts every partition under
//! one set of read locks instead of committing a `BackupMark` per partition (the same exact cut without a log entry;
//! M3's distributed cut needs the marks). Not built: age encryption and the CLI/mgmt wiring (other owners).

use std::collections::BTreeMap;

use vn_types::codec::{self, Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use vn_types::{
    ENTITY_ID_BLOCK_COUNT, FenceEpoch, ID53_MAX, LeaseEpoch, MessageType, SchemaVersion,
    UnixMillis, Versioned, WorldId,
};

/// The margin added to the snapshot age (ADR-0008 §D6: "+ 24 h").
pub const AGE_MARGIN_SECS: u64 = 24 * 60 * 60;
/// Message type of [`BackupManifest`] `[INVENTED]` (pending the `vn-proto` registry).
pub const BACKUP_MANIFEST_TYPE: MessageType = MessageType::new(0x7102);

/// A monotonic counter that restore advances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Counter {
    /// EntityId block index (blocks of 2^16 ids, contracts §2.5).
    EntityIdBlock,
    /// SpaceId.
    SpaceId,
    /// AuthSpaceId.
    AuthSpaceId,
    /// CellId.
    CellId,
    /// NodeId.
    NodeId,
    /// SessionId (`auth`).
    SessionId,
    /// Cell-manager decision ids (Resolve, PlaceDecision; A3 "decision id is unseen").
    DecisionId,
    /// Lease epoch, per lease: the mark is the maximum over leases; use [`advance_lease_epoch`] per lease.
    LeaseEpoch,
    /// Fenced-lease epoch floor, per key: the mark is the maximum; use [`advance_fence_epoch`] per key.
    FenceEpochFloor,
}

impl Counter {
    /// Every counter.
    pub const ALL: [Counter; 9] = [
        Counter::EntityIdBlock,
        Counter::SpaceId,
        Counter::AuthSpaceId,
        Counter::CellId,
        Counter::NodeId,
        Counter::SessionId,
        Counter::DecisionId,
        Counter::LeaseEpoch,
        Counter::FenceEpochFloor,
    ];

    /// Wire code.
    pub const fn code(self) -> u8 {
        match self {
            Counter::EntityIdBlock => 1,
            Counter::SpaceId => 2,
            Counter::AuthSpaceId => 3,
            Counter::CellId => 4,
            Counter::NodeId => 5,
            Counter::SessionId => 6,
            Counter::DecisionId => 7,
            Counter::LeaseEpoch => 8,
            Counter::FenceEpochFloor => 9,
        }
    }

    /// The counter for a wire code.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Counter::EntityIdBlock),
            2 => Some(Counter::SpaceId),
            3 => Some(Counter::AuthSpaceId),
            4 => Some(Counter::CellId),
            5 => Some(Counter::NodeId),
            6 => Some(Counter::SessionId),
            7 => Some(Counter::DecisionId),
            8 => Some(Counter::LeaseEpoch),
            9 => Some(Counter::FenceEpochFloor),
            _ => None,
        }
    }

    /// The largest value the counter may take (its id space, contracts §2.5/§2.6).
    pub const fn max_value(self) -> u64 {
        match self {
            Counter::EntityIdBlock => ENTITY_ID_BLOCK_COUNT - 1,
            Counter::SpaceId | Counter::SessionId | Counter::DecisionId => ID53_MAX,
            Counter::AuthSpaceId | Counter::FenceEpochFloor => u64::MAX,
            Counter::CellId | Counter::NodeId | Counter::LeaseEpoch => u32::MAX as u64,
        }
    }

    /// Default enforced issue cap per second.
    ///
    /// ADR-0008 §D6 `[INVENTED]`: 50 EntityId blocks/s, 20,000 SessionIds/s, 1,000 Spaces/s, 1 grant/s per cell
    /// lease, 10 fenced grants/s per key. Added here, also `[INVENTED]`: AuthSpaceId 1,000/s (as Spaces), decision
    /// ids 2,000/s (placer ≤1,000/s plus Resolves, ADR-0003 §D3), CellId 10/s and NodeId 1/s. The last two are
    /// u32 spaces: with the S6 formula a cap of c/s spends c × 63.2 M ids on a one-year-old backup, so 1,000/s
    /// would exhaust CellId after ≈25 days of backup age (reported; Instances create Cells, so the CellId width
    /// versus the instance creation rate is an open question).
    pub const fn default_cap_per_s(self) -> u64 {
        match self {
            Counter::EntityIdBlock => 50,
            Counter::SpaceId | Counter::AuthSpaceId => 1_000,
            Counter::CellId => 10,
            Counter::NodeId => 1,
            Counter::SessionId => 20_000,
            Counter::DecisionId => 2_000,
            Counter::LeaseEpoch => 1,
            Counter::FenceEpochFloor => 10,
        }
    }
}

/// Issue caps the issuers enforce (restore assumes nobody issued faster).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueCaps {
    per_s: BTreeMap<Counter, u64>,
}

impl Default for IssueCaps {
    fn default() -> Self {
        Self {
            per_s: Counter::ALL
                .iter()
                .map(|c| (*c, c.default_cap_per_s()))
                .collect(),
        }
    }
}

impl IssueCaps {
    /// The cap of `counter` per second.
    pub fn get(&self, counter: Counter) -> u64 {
        self.per_s
            .get(&counter)
            .copied()
            .unwrap_or_else(|| counter.default_cap_per_s())
    }
    /// Overrides one cap (operator config).
    pub fn set(&mut self, counter: Counter, per_s: u64) {
        self.per_s.insert(counter, per_s);
    }
}

/// The highest value issued (or reserved) per counter. Absent means 0 (nothing issued).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HighWaterMarks {
    values: BTreeMap<Counter, u64>,
}

impl HighWaterMarks {
    /// No marks.
    pub fn new() -> Self {
        Self::default()
    }
    /// The mark of `counter` (0 if unset).
    pub fn get(&self, counter: Counter) -> u64 {
        self.values.get(&counter).copied().unwrap_or(0)
    }
    /// Sets the mark of `counter`.
    pub fn set(&mut self, counter: Counter, value: u64) {
        self.values.insert(counter, value);
    }
    /// Raises the mark of `counter` to at least `value`.
    pub fn raise(&mut self, counter: Counter, value: u64) {
        let e = self.values.entry(counter).or_insert(0);
        if value > *e {
            *e = value;
        }
    }
    /// The element-wise maximum with `other`.
    pub fn merge_max(&mut self, other: &HighWaterMarks) {
        for (c, v) in &other.values {
            self.raise(*c, *v);
        }
    }
    /// Every set mark.
    pub fn iter(&self) -> impl Iterator<Item = (Counter, u64)> + '_ {
        self.values.iter().map(|(c, v)| (*c, *v))
    }
}

impl Encode for HighWaterMarks {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_seq_len(self.values.len(), Counter::ALL.len())?;
        for (c, v) in &self.values {
            w.write_u8(c.code())?;
            w.write_u64(*v)?;
        }
        Ok(())
    }
}
impl<'de> Decode<'de> for HighWaterMarks {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let n = r.read_seq_len(Counter::ALL.len())?;
        let mut values = BTreeMap::new();
        for _ in 0..n {
            let c = Counter::from_code(r.read_u8()?)
                .ok_or(DecodeError::InvalidValue { what: "Counter" })?;
            let v = r.read_u64()?;
            if v > c.max_value() {
                return Err(DecodeError::InvalidValue {
                    what: "counter above its id space",
                });
            }
            if values.insert(c, v).is_some() {
                return Err(DecodeError::InvalidValue {
                    what: "duplicate counter",
                });
            }
        }
        Ok(Self { values })
    }
}

/// The manifest of a backup (`vnbak/1` `manifest.json` content; ADR-0008 §D6). Encoded with the bounded codec
/// until the M2 archive writer picks its JSON form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupManifest {
    /// The world.
    pub world: WorldId,
    /// Wall time of the consistent cut.
    pub snapshot_time: UnixMillis,
    /// Partition count P_s.
    pub partitions: u16,
    /// Every id high-water mark and epoch maximum at the cut.
    pub marks: HighWaterMarks,
}

impl Encode for BackupManifest {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.world.encode(w)?;
        self.snapshot_time.encode(w)?;
        w.write_u16(self.partitions)?;
        self.marks.encode(w)
    }
}

impl Versioned for BackupManifest {
    const TYPE: MessageType = BACKUP_MANIFEST_TYPE;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = 4096;
    fn decode_body(_version: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            world: WorldId::decode(r)?,
            snapshot_time: UnixMillis::decode(r)?,
            partitions: r.read_u16()?,
            marks: HighWaterMarks::decode(r)?,
        })
    }
}

impl BackupManifest {
    /// Encodes the manifest.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        codec::encode_versioned(self)
    }
    /// Decodes a manifest (backups are untrusted input).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        codec::decode_versioned(Self::VERSION, bytes)
    }
}

/// Why a restore cannot advance counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RestoreError {
    /// The snapshot claims a time after now (clock or tampering, R8-4).
    #[error("snapshot time {snapshot:?} is after now {now:?}")]
    FutureSnapshot {
        /// Snapshot time.
        snapshot: UnixMillis,
        /// Now.
        now: UnixMillis,
    },
    /// Advancing would leave the counter's id space.
    #[error("counter {0:?} would exceed its id space")]
    Exhausted(Counter),
}

/// The S6 margin in seconds: `(age + 24 h) × 2`, age rounded up to whole seconds.
pub fn margin_secs(snapshot_time: UnixMillis, now: UnixMillis) -> Result<u64, RestoreError> {
    if snapshot_time.is_before(now) || snapshot_time == now {
        let age_ms = now.get().saturating_sub(snapshot_time.get());
        let age_s = age_ms.div_ceil(1000);
        Ok(age_s.saturating_add(AGE_MARGIN_SECS).saturating_mul(2))
    } else {
        Err(RestoreError::FutureSnapshot {
            snapshot: snapshot_time,
            now,
        })
    }
}

fn advance(counter: Counter, base: u64, cap: u64, margin: u64) -> Result<u64, RestoreError> {
    let bump = cap
        .checked_mul(margin)
        .ok_or(RestoreError::Exhausted(counter))?;
    let v = base
        .checked_add(bump)
        .ok_or(RestoreError::Exhausted(counter))?;
    if v > counter.max_value() {
        return Err(RestoreError::Exhausted(counter));
    }
    Ok(v)
}

/// Advances every counter for a restore (S6): `max(manifest, live…) + cap × (age + 24 h) × 2`.
///
/// `live` holds the marks of `--from-live` data directories and every reachable surviving voter. Every counter in
/// [`Counter::ALL`] is advanced, set or not, so ids issued after the cut but never recorded anywhere are covered by
/// the cap bound.
pub fn advance_for_restore(
    manifest: &HighWaterMarks,
    live: &[HighWaterMarks],
    snapshot_time: UnixMillis,
    now: UnixMillis,
    caps: &IssueCaps,
) -> Result<HighWaterMarks, RestoreError> {
    let margin = margin_secs(snapshot_time, now)?;
    let mut base = manifest.clone();
    for l in live {
        base.merge_max(l);
    }
    let mut out = HighWaterMarks::new();
    for c in Counter::ALL {
        out.set(c, advance(c, base.get(c), caps.get(c), margin)?);
    }
    tracing::info!(
        margin_s = margin,
        "restore advanced every id high-water mark and epoch floor"
    );
    Ok(out)
}

/// Advances one Cell's (or partition's) stored lease epoch for a restore (lease_epoch is per lease, ADR-0008 §D6).
pub fn advance_lease_epoch(
    stored: LeaseEpoch,
    live: Option<LeaseEpoch>,
    snapshot_time: UnixMillis,
    now: UnixMillis,
    caps: &IssueCaps,
) -> Result<LeaseEpoch, RestoreError> {
    let margin = margin_secs(snapshot_time, now)?;
    let base = u64::from(live.map_or(stored, |l| l.max(stored)).get());
    let v = advance(
        Counter::LeaseEpoch,
        base,
        caps.get(Counter::LeaseEpoch),
        margin,
    )?;
    u32::try_from(v)
        .map(LeaseEpoch::new)
        .map_err(|_| RestoreError::Exhausted(Counter::LeaseEpoch))
}

/// Advances one fenced-lease key's epoch floor for a restore (P4; ADR-0008 §D6 "fenced grants issue
/// max(stored + 1, floor)").
pub fn advance_fence_epoch(
    stored: FenceEpoch,
    live: Option<FenceEpoch>,
    snapshot_time: UnixMillis,
    now: UnixMillis,
    caps: &IssueCaps,
) -> Result<FenceEpoch, RestoreError> {
    let margin = margin_secs(snapshot_time, now)?;
    let base = live.map_or(stored, |l| l.max(stored)).get();
    advance(
        Counter::FenceEpochFloor,
        base,
        caps.get(Counter::FenceEpochFloor),
        margin,
    )
    .map(FenceEpoch::new)
}
