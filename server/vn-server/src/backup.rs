// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn admin backup` (contracts §3.6 S6; ADR-0008 §D6): a signed `vnbak/1` archive of the running world, written by
//! the store under `<world>/data/backups/`.
//!
//! The archive holds the store's exact cut ([`vn_store::partition::Store::backup_cut`], every partition under one set
//! of read locks at the store's cluster tick) and the cell manager's image ([`vn_cell_manager::CellManager::
//! backup_image`]), signed with the world's backup key in `secrets/store/backup.key` (`[INVENTED]` path; created on
//! first use). The two parts must be taken within the archive's skew bound on the cluster timeline; a cut that
//! misses it is taken again ([`MAX_ATTEMPTS`]).
//!
//! | Layout | Who does what |
//! |---|---|
//! | one process (`crate::dev`) | the management backend takes both parts and writes the archive |
//! | child layout | `mgmt` asks the supervisor; the supervisor asks `cm` for its image (control channel, ≤ [`MAX_CM_PART`]) and hands it to `store`, which cuts and writes (it owns `data/backups/` and its key) |
//!
//! **Refusals** (until age encryption exists, ADR-0008 §D10): `secrets` is refused, and an archive is written only
//! with `plaintext` (the operator acknowledges that backups hold personal data). `plugin_data` adds nothing yet
//! (no plugin snapshots exist; `TODO(M3)`).
//!
//! Restoring is offline: `vn-server restore` ([`restore`]) on a stopped world with fresh data directories.

use std::path::{Path, PathBuf};

use vn_cell_manager::CmMarks;
use vn_mgmt::backend::{BackendError, BackupOutcome, BackupRequest};
use vn_store::archive::{ArchiveError, ArchiveInput, BackupSigningKey, CmPart, write_archive};
use vn_store::backup::{Counter, HighWaterMarks};
use vn_types::{Tick, UnixMillis, WorldId};

/// The world's backup signing key under `<world>/secrets/store/` `[INVENTED]` name.
pub const KEY_FILE: &str = "backup.key";
/// Where archives are written, relative to the world directory.
pub const DIR: &str = "data/backups";
/// Largest cell-manager part carried over the control channel (child layout) `[INVENTED]` (the channel's messages
/// are ≤ 256 KiB).
pub const MAX_CM_PART: usize = 240 * 1024;
/// Cuts taken before a skew refusal is reported `[INVENTED]`.
pub const MAX_ATTEMPTS: u32 = 3;

/// The refusals that do not depend on the world (see the module docs).
pub fn check(req: &BackupRequest) -> Result<(), BackendError> {
    if req.secrets {
        return Err(BackendError::Refused(
            "secrets are never written into an unencrypted archive (age encryption is not available yet)".into(),
        ));
    }
    if !req.plaintext {
        return Err(BackendError::Refused(
            "archives are not encrypted yet: pass plaintext (backups hold personal data)".into(),
        ));
    }
    Ok(())
}

/// The store's marks from the cell manager's image marks (the archive's `CmPart`).
pub fn store_marks(m: CmMarks) -> HighWaterMarks {
    let mut h = HighWaterMarks::new();
    h.set(Counter::EntityIdBlock, m.entity_id_block);
    h.set(Counter::DecisionId, m.decision_id);
    h.set(Counter::NodeId, u64::from(m.node_id));
    h.set(Counter::LeaseEpoch, u64::from(m.lease_epoch));
    h.set(Counter::CellId, u64::from(m.cell_id));
    h.set(Counter::AuthSpaceId, m.auth_space_id);
    h
}

/// The cell manager's marks from the store's (restore floors).
pub fn cm_marks(m: &HighWaterMarks) -> CmMarks {
    let u32_of = |c| u32::try_from(m.get(c)).unwrap_or(u32::MAX);
    CmMarks {
        entity_id_block: m.get(Counter::EntityIdBlock),
        decision_id: m.get(Counter::DecisionId),
        node_id: u32_of(Counter::NodeId),
        lease_epoch: u32_of(Counter::LeaseEpoch),
        cell_id: u32_of(Counter::CellId),
        auth_space_id: m.get(Counter::AuthSpaceId),
    }
}

/// The cell manager's part as it crosses the control channel: `tick u64 ‖ 6 marks u64 ‖ image` (little endian).
pub fn encode_cm_part(part: &CmPart) -> Result<Vec<u8>, String> {
    let mut v = Vec::with_capacity(56 + part.image.len());
    v.extend_from_slice(&part.tick.get().to_le_bytes());
    for c in CM_COUNTERS {
        v.extend_from_slice(&part.marks.get(c).to_le_bytes());
    }
    v.extend_from_slice(&part.image);
    if v.len() > MAX_CM_PART {
        return Err(format!(
            "the cell manager's image ({} bytes) is larger than the control channel carries ({MAX_CM_PART})",
            part.image.len()
        ));
    }
    Ok(v)
}

/// Decodes [`encode_cm_part`] (`None`: too short or too long).
pub fn decode_cm_part(b: &[u8]) -> Option<CmPart> {
    if b.len() > MAX_CM_PART {
        return None;
    }
    let word = |i: usize| -> Option<u64> {
        let s = b.get(i * 8..i * 8 + 8)?;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    };
    let tick = Tick::new(word(0)?);
    let mut marks = HighWaterMarks::new();
    for (i, c) in CM_COUNTERS.into_iter().enumerate() {
        marks.set(c, word(i + 1)?);
    }
    Some(CmPart {
        image: b.get(8 * (1 + CM_COUNTERS.len())..)?.to_vec(),
        tick,
        marks,
    })
}

const CM_COUNTERS: [Counter; 6] = [
    Counter::EntityIdBlock,
    Counter::DecisionId,
    Counter::NodeId,
    Counter::LeaseEpoch,
    Counter::CellId,
    Counter::AuthSpaceId,
];

/// Why a backup was not written.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// The store's cut and the cell manager's image are too far apart on the cluster timeline (take them again).
    #[error("the store's and the cell manager's cuts are too far apart; retake")]
    Skew,
    /// Anything else.
    #[error("{0}")]
    Other(String),
}

fn other(e: impl core::fmt::Display) -> BackupError {
    BackupError::Other(e.to_string())
}

/// Takes the store's cut at `store_tick` and writes the archive with `cm` into `<world>/data/backups/` (a fresh
/// 0600 temporary file, synced, then renamed; the directory is synced).
pub fn write(
    world_dir: &Path,
    world: WorldId,
    store: &vn_store::partition::Store,
    store_tick: Tick,
    cm: &CmPart,
) -> Result<BackupOutcome, BackupError> {
    let key = BackupSigningKey::load_or_create(&world_dir.join("secrets/store").join(KEY_FILE))
        .map_err(|e| other(format!("backup key: {e}")))?;
    let cut = store.backup_cut(store_tick).map_err(other)?;
    let snapshot_time = UnixMillis::from_system_time(std::time::SystemTime::now())
        .ok_or_else(|| other("the wall clock is before 1970"))?;
    let dir = world_dir.join(DIR);
    std::fs::create_dir_all(&dir).map_err(other)?;
    let name = format!("vnbak-{:016x}-{}.vnbak", world.get(), snapshot_time.get());
    let tmp = dir.join(format!(".{name}.{:016x}.tmp", rand::random::<u64>()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let file = o.open(&tmp).map_err(other)?;
    let mut out = std::io::BufWriter::new(file);
    let r = write_archive(
        &mut out,
        &ArchiveInput {
            world,
            snapshot_time,
            store: &cut,
            cm,
            extra: &[],
        },
        &key,
    );
    let summary = match r {
        Ok(s) => s,
        Err(e) => {
            drop(out);
            let _ = std::fs::remove_file(&tmp);
            return Err(match e {
                ArchiveError::Skew(_) => BackupError::Skew,
                e => other(e),
            });
        }
    };
    let finish = || -> std::io::Result<()> {
        let f = out.into_inner().map_err(|e| e.into_error())?;
        f.sync_all()?;
        let path: PathBuf = dir.join(&name);
        std::fs::rename(&tmp, &path)?;
        if let Ok(d) = std::fs::File::open(&dir) {
            let _ = d.sync_all();
        }
        Ok(())
    };
    if let Err(e) = finish() {
        let _ = std::fs::remove_file(&tmp);
        return Err(other(e));
    }
    let hex: String = summary.sha256.iter().map(|b| format!("{b:02x}")).collect();
    tracing::info!(file = %name, bytes = summary.bytes, sha256 = %hex, "backup written");
    Ok(BackupOutcome {
        file: name,
        bytes: summary.bytes,
        sha256: format!("sha256:{hex}"),
        snapshot_unix_ms: summary.snapshot_unix_ms,
    })
}

/// [`BackupError`] as the management API reports it.
pub fn to_backend(e: BackupError) -> BackendError {
    BackendError::Unavailable(format!("backup failed: {e}"))
}

/// A backup's outcome on the control channel (child layout, [`crate::control::BACKUP_RESULT`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    /// The archive written.
    pub outcome: Option<BackupOutcome>,
    /// Why none was written.
    pub error: Option<String>,
    /// The cut was skewed: the supervisor asks the cell manager again.
    pub skew: bool,
}

impl Reply {
    /// A failure.
    pub fn failed(e: impl Into<String>) -> Self {
        Self {
            outcome: None,
            error: Some(e.into()),
            skew: false,
        }
    }
    /// As JSON (bounded: the outcome is small, an error message is cut).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut r = self.clone();
        if let Some(e) = &mut r.error {
            *e = crate::lane::short_text(e);
        }
        serde_json::to_vec(&r).unwrap_or_default()
    }
    /// From JSON (`None`: unreadable).
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        (b.len() <= 16 * 1024)
            .then(|| serde_json::from_slice(b).ok())
            .flatten()
    }
}

/// The store child's step: cut at `tick` and write with the cell manager's `part` (encoded).
pub fn store_step(
    world_dir: &Path,
    world: WorldId,
    store: &std::sync::Weak<vn_store::partition::Store>,
    tick: Tick,
    part: &[u8],
) -> Reply {
    let Some(part) = decode_cm_part(part) else {
        return Reply::failed("unreadable cell-manager part");
    };
    let Some(store) = store.upgrade() else {
        return Reply::failed("the store is stopping");
    };
    match write(world_dir, world, &store, tick, &part) {
        Ok(o) => Reply {
            outcome: Some(o),
            error: None,
            skew: false,
        },
        Err(BackupError::Skew) => Reply {
            outcome: None,
            error: Some(BackupError::Skew.to_string()),
            skew: true,
        },
        Err(e) => Reply::failed(e.to_string()),
    }
}

/// `auth`'s SessionId floor after a restore, in `secrets/auth/` `[INVENTED]` name: `JoinService` issues SessionIds
/// above it (contracts §3.6 S6: ids never go backwards).
pub const SESSION_FLOOR_FILE: &str = "session-floor";

/// The SessionId floor a restore left for `auth` (0: none).
pub fn session_floor(world_dir: &Path) -> u64 {
    std::fs::read_to_string(world_dir.join("secrets/auth").join(SESSION_FLOOR_FILE))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Ticks issued per second at most (30 Hz × 1.05 slew), doubled as ADR-0008 §D6's counter formula does: 63 per
/// second of `age + 24 h` (ADR-0012 D4 / F8).
const RESTORE_TICKS_PER_SEC_X2: u64 = 63;

/// The cluster tick a restored world resumes beyond (ADR-0012 D4, F8): the timeline is a counter like ADR-0008 §D6's
/// ids, so it resumes at `max(cm tick, store tick) + 31.5 × (age + 24 h) × 2`, with `age = now − snapshot` (a
/// snapshot in the future counts as age 0; the store refuses those anyway). Ticks issued after the snapshot are then
/// never issued again unless this host's wall clock is wrong by more than that slack.
pub fn restore_resume_tick(cm_tick: u64, store_tick: u64, snapshot_ms: u64, now_ms: u64) -> u64 {
    let age_s = now_ms.saturating_sub(snapshot_ms) / 1000;
    cm_tick.max(store_tick).saturating_add(
        age_s
            .saturating_add(86_400)
            .saturating_mul(RESTORE_TICKS_PER_SEC_X2),
    )
}

/// What [`restore`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreSummary {
    /// Cells restored (fenced, recovered from the restored checkpoints at the next start).
    pub cells: usize,
    /// The SessionId floor written for `auth`.
    pub session_floor: u64,
    /// The archive's snapshot time.
    pub snapshot_unix_ms: u64,
}

/// `vn-server restore`: restores `archive` into the stopped world `world_dir`, whose data directories must be fresh
/// (empty `data/`; the world's `secrets/` stay). The archive must be signed by the world's backup key
/// (`secrets/store/backup.key`). Every id and lease epoch is advanced above anything issued since the snapshot
/// ([`vn_store::partition::Store::restore_from_backup`], the cell manager's `restore_image`), `auth` gets a SessionId
/// floor, and `auth`'s session snapshot is removed (sessions are not restored: clients `/join` again). Start the
/// world normally afterwards.
pub async fn restore(
    world_dir: &Path,
    world: WorldId,
    partitions: u16,
    archive: &Path,
) -> anyhow::Result<RestoreSummary> {
    use vn_store::archive::{ReadLimits, read_archive};
    let key = BackupSigningKey::load(&world_dir.join("secrets/store").join(KEY_FILE))
        .map_err(|e| anyhow::anyhow!("the world's backup key (secrets/store/{KEY_FILE}): {e}"))?;
    let file =
        std::fs::File::open(archive).map_err(|e| anyhow::anyhow!("{}: {e}", archive.display()))?;
    let contents = read_archive(
        std::io::BufReader::new(file),
        &[key.public()],
        &ReadLimits::default(),
    )
    .map_err(|e| anyhow::anyhow!("archive refused: {e}"))?;
    if contents.manifest.world_id() != world {
        anyhow::bail!("the archive belongs to another world");
    }
    let data = world_dir.join("data");
    std::fs::create_dir_all(&data)?;
    let secrets = crate::roles::secrets(world_dir)?;
    let store_tag = crate::roles::key32(&secrets, "store", "tag.key")?;
    let cm_tag = crate::roles::key32(&secrets, "cm", "tag.key")?;
    // The store's partitions under a fresh replica id (its first start), exactly as a new world would.
    let replica = crate::roles::store::replica_id(&data, vn_types::NodeId::new(1))?;
    let mut opts = vn_store::partition::StoreOptions::new(replica);
    opts.partitions = partitions;
    let store = vn_store::partition::Store::open(
        &vn_storage::DataLayout::new(&data),
        vn_storage::TagKey::from_bytes(store_tag),
        opts,
    )
    .await
    .map_err(|e| anyhow::anyhow!("store open: {e}"))?;
    let now = UnixMillis::from_system_time(std::time::SystemTime::now())
        .ok_or_else(|| anyhow::anyhow!("the wall clock is before 1970"))?;
    let report = store
        .restore_from_backup(
            &contents,
            &vn_store::partition::RestorePlan {
                world,
                // Never "before the snapshot", whatever the wall clock did meanwhile.
                now: UnixMillis::new(now.get().max(contents.manifest.snapshot_unix_ms)),
                caps: vn_store::backup::IssueCaps::default(),
                live: Vec::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("store restore: {e}"))?;
    store
        .shutdown()
        .await
        .map_err(|e| anyhow::anyhow!("store shutdown: {e}"))?;
    let seed: [u8; 32] = rand::random();
    let cm = crate::roles::cm::open(world, &data, cm_tag, &seed, 16)
        .await
        .map_err(|e| anyhow::anyhow!("cell manager open: {e}"))?;
    let resume = Tick::new(restore_resume_tick(
        contents.manifest.cm_tick,
        contents.manifest.store_tick,
        contents.manifest.snapshot_unix_ms,
        now.get(),
    ));
    let cm_report = cm
        .restore_image(
            &contents.cm_image,
            cm_marks(&report.marks).floors_above(),
            resume,
        )
        .await
        .map_err(|e| anyhow::anyhow!("cell manager restore: {e}"))?;
    drop(cm);
    // auth: SessionIds above the restored mark; no session survives a restore.
    let floor = report.marks.get(Counter::SessionId);
    let auth = world_dir.join("secrets/auth");
    std::fs::create_dir_all(&auth)?;
    crate::roles::auth::write_text_0600(&auth.join(SESSION_FLOOR_FILE), &format!("{floor}\n"))?;
    let _ = std::fs::remove_file(auth.join(crate::roles::auth::SNAPSHOT_FILE));
    tracing::info!(
        cells = report.cells,
        cm_cells = ?cm_report,
        session_floor = floor,
        "restore done: start the world normally"
    );
    Ok(RestoreSummary {
        cells: report.cells,
        session_floor: floor,
        snapshot_unix_ms: contents.manifest.snapshot_unix_ms,
    })
}

/// The cell manager's part of a backup now.
pub fn cm_part(cm: &vn_cell_manager::CellManager) -> Result<CmPart, BackupError> {
    let img = cm.backup_image().map_err(other)?;
    Ok(CmPart {
        image: img.state,
        tick: img.tick,
        marks: store_marks(img.marks),
    })
}

/// `backup` in one process (the dev profile): both parts are local; a skewed cut is taken again.
pub fn local(
    store: std::sync::Weak<vn_store::partition::Store>,
    cm: std::sync::Arc<vn_cell_manager::CellManager>,
    clock: vn_cell_worker::driver::TickClock,
    world_dir: PathBuf,
    world: WorldId,
) -> crate::roles::mgmt::Backuper {
    std::sync::Arc::new(move |_req| {
        let (store, cm, world_dir) = (store.clone(), cm.clone(), world_dir.clone());
        Box::pin(async move {
            let mut last = BackupError::Skew;
            for _ in 0..MAX_ATTEMPTS {
                let part = cm_part(&cm).map_err(to_backend)?;
                let Some(store) = store.upgrade() else {
                    return Err(BackendError::Unavailable("the store is stopping".into()));
                };
                let dir = world_dir.clone();
                let r = tokio::task::spawn_blocking(move || {
                    write(&dir, world, &store, clock.now(), &part)
                })
                .await
                .map_err(|e| BackendError::Unavailable(format!("backup task: {e}")))?;
                match r {
                    Ok(o) => return Ok(o),
                    Err(BackupError::Skew) => last = BackupError::Skew,
                    Err(e) => return Err(to_backend(e)),
                }
            }
            Err(to_backend(last))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restore_resumes_the_timeline_beyond_every_tick_issued_since_the_snapshot() {
        // ADR-0012 D4 / F8: max(cm, store) + 31.5 × (age + 24 h) × 2 ticks.
        let day = 86_400 * 63;
        assert_eq!(restore_resume_tick(900, 1000, 5_000, 5_000), 1000 + day);
        // 10 minutes old: 600 s more at 63 ticks/s; still above 31.5 Hz × 600 s issued since.
        let r = restore_resume_tick(1000, 900, 0, 600_000);
        assert_eq!(r, 1000 + day + 600 * 63);
        assert!(r > 1000 + 600 * 32);
        // A snapshot "in the future" (a wrong clock) counts as age 0, never as a negative advance.
        assert_eq!(restore_resume_tick(1, 2, 10_000, 0), 2 + day);
        assert_eq!(restore_resume_tick(u64::MAX, 0, 0, u64::MAX), u64::MAX);
    }

    #[test]
    fn requests_without_plaintext_or_with_secrets_are_refused() {
        let ok = BackupRequest {
            plaintext: true,
            ..BackupRequest::default()
        };
        assert!(check(&ok).is_ok());
        assert!(matches!(
            check(&BackupRequest::default()),
            Err(BackendError::Refused(_))
        ));
        assert!(matches!(
            check(&BackupRequest {
                secrets: true,
                plaintext: true,
                ..BackupRequest::default()
            }),
            Err(BackendError::Refused(_))
        ));
    }

    #[test]
    fn the_cm_part_round_trips_over_the_control_channel_and_is_bounded() {
        let m = CmMarks {
            entity_id_block: 7,
            decision_id: 9,
            node_id: 3,
            lease_epoch: 12,
            cell_id: 64,
            auth_space_id: 5,
        };
        let part = CmPart {
            image: vec![1, 2, 3, 4],
            tick: Tick::new(900),
            marks: store_marks(m),
        };
        let b = encode_cm_part(&part).unwrap();
        let back = decode_cm_part(&b).unwrap();
        assert_eq!(back.image, part.image);
        assert_eq!(back.tick, part.tick);
        assert_eq!(cm_marks(&back.marks), m);
        assert!(decode_cm_part(&b[..20]).is_none(), "truncated");
        let big = CmPart {
            image: vec![0; MAX_CM_PART],
            ..part
        };
        assert!(encode_cm_part(&big).is_err());
    }
}
