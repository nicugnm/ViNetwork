// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn admin backup` (contracts §3.6 S6; ADR-0008 §D6): a signed `vnbak/1` archive of the running world, written by
//! the store under `<world>/data/backups/`.
//!
//! The archive holds the store's exact cut ([`vn_store::partition::Store::backup_cut`], every partition under one set
//! of read locks at the store's cluster tick) and the cell manager's image ([`vn_cell_manager::CellManager::
//! backup_image`]), signed with the world's backup key in `secrets/store/backup.key` (`[INVENTED]` path; created on
//! first use). The two parts must be taken within the archive's skew bound on the cluster timeline; a cut that
//! misses it is taken again ([`MAX_ATTEMPTS`]). The store's owner idempotency keys ([`IDEM_DIR`], contracts P3
//! revision 4.4) are read after the cut and written as the member `idem`; a restore puts them back.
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
//! Restoring is offline: `vn-server restore` ([`restore`]) on a stopped world with fresh data directories. It is all
//! or nothing (W6code-4: checks first, then a marker, a stage, a rename), trusts the world's key or `--trust-key`
//! keys, and refuses an archive older than the newest snapshot this world wrote or restored without
//! `--force-older` (W6secu-15; the ledger `secrets/store/backup.ledger`).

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
/// The store's durable owner idempotency-key table (`vn_store::idem`), relative to the world directory (the store
/// child and the one-process world open it there; it is backed up as the archive member
/// `vn_store::idem::BACKUP_MEMBER`).
pub const IDEM_DIR: &str = "data/store/idem";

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
    // R0-2 (contracts P3 revision 4.4: the owner-key table "is included in backups"): read AFTER the cut, so every
    // effect in the cut has its key in the archive (a key is durable before its call runs). A table that cannot be
    // read fails the backup: an archive without its keys would run owner-keyed calls twice after a restore.
    let extra: Vec<(String, Vec<u8>)> =
        match vn_store::idem::export_dir(&world_dir.join(IDEM_DIR), snapshot_time.get()) {
            Ok(Some(keys)) => vec![(vn_store::idem::BACKUP_MEMBER.to_owned(), keys)],
            Ok(None) => Vec::new(),
            Err(e) => return Err(other(format!("idempotency keys ({IDEM_DIR}): {e}"))),
        };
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
            extra: &extra,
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
    // W6secu-15: the newest snapshot this world wrote; a restore of an older archive needs `--force-older`.
    if let Err(e) = note_snapshot(world_dir, summary.snapshot_unix_ms) {
        tracing::warn!(error = %e, "the backup ledger was not updated");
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
    /// The archive's age at the restore (0: a snapshot "in the future" of this host's clock).
    pub age_ms: u64,
    /// The trusted key that signed the archive ([`vn_store::archive::BackupPublicKey::key_id`]).
    pub signer: String,
    /// The archive was older than the newest one this world wrote or restored (`--force-older`).
    pub older_than_newest: bool,
    /// An earlier restore that did not complete was cleared first.
    pub resumed: bool,
}

/// The marker a restore keeps in `data/` from its first write until it committed (W6code-4): `run` refuses a world
/// that has it, a new restore clears what the incomplete one left and starts over `[INVENTED]` name.
pub const MARKER_FILE: &str = "RESTORE_INCOMPLETE";
/// Where a restore builds the new store and cell manager (in `data/`, so the commit is a rename on one file system)
/// `[INVENTED]` name.
pub const STAGE_DIR: &str = ".restore-stage";
/// The newest snapshot this world wrote or restored, in `secrets/store/` (W6secu-15: an older archive is refused
/// without `--force-older`) `[INVENTED]` name.
pub const LEDGER_FILE: &str = "backup.ledger";
/// The data directories a restore produces (`vn_storage::DataLayout`: the store and the cell manager's log).
const RESTORED_DIRS: [&str; 2] = ["store", "raft"];
/// Entries of `data/` that may hold files when a restore starts: the archives (and the restore's own marker and
/// stage, which only a restore writes).
const KEEP_DIRS: [&str; 1] = ["backups"];
/// Deepest directory nesting the freshness check walks (anything deeper is "not fresh") `[INVENTED]`.
const MAX_FRESH_DEPTH: u32 = 8;

/// The incomplete-restore marker of `world_dir`, if one is there.
pub fn incomplete_restore(world_dir: &Path) -> Option<PathBuf> {
    let p = world_dir.join("data").join(MARKER_FILE);
    std::fs::symlink_metadata(&p).is_ok().then_some(p)
}

/// `run` refuses a world whose restore did not complete (W6code-4): its data directory may hold a store restored
/// without the cell manager that belongs to it, a world that can never checkpoint again.
pub fn refuse_incomplete_restore(world_dir: &Path) -> Result<(), String> {
    match incomplete_restore(world_dir) {
        None => Ok(()),
        Some(p) => Err(format!(
            "{} exists: a restore into this world did not complete and its data directory may hold a partial world. \
             Run `vn-server restore --data-dir {} --from <archive>` again (it clears the partial restore and starts \
             over), or move {} aside",
            p.display(),
            world_dir.display(),
            world_dir.join("data").display()
        )),
    }
}

/// What a restore is given besides the archive (W6secu-15).
#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    /// Archive signers trusted besides the world's own key (`--trust-key`): an operator who lost
    /// `secrets/store/backup.key`, or restores an archive another key of the world signed.
    pub trust_keys: Vec<vn_store::archive::BackupPublicKey>,
    /// Restore an archive older than the newest one this world wrote or restored (`--force-older`).
    pub force_older: bool,
}

/// Why `vn-server restore` did not restore.
#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    /// Refused before anything was written (exit code 2): the world is unchanged.
    #[error("{0}")]
    Refused(String),
    /// Failed (exit code 1). The live data directories are unchanged unless the commit itself failed; the world
    /// does not start until a restore completes ([`MARKER_FILE`]).
    #[error("{0}")]
    Failed(String),
}

fn refused(m: impl Into<String>) -> RestoreError {
    RestoreError::Refused(m.into())
}

fn failed(m: impl core::fmt::Display) -> RestoreError {
    RestoreError::Failed(m.to_string())
}

/// Parses a `--trust-key` value: 64 hex digits, or a file holding them.
pub fn parse_trust_key(v: &str) -> Result<vn_store::archive::BackupPublicKey, String> {
    use vn_store::archive::BackupPublicKey;
    if let Some(k) = BackupPublicKey::from_hex(v.trim()) {
        return Ok(k);
    }
    let p = Path::new(v);
    let meta = std::fs::metadata(p).map_err(|e| {
        format!("--trust-key {v:?}: neither 64 hex digits nor a readable file ({e})")
    })?;
    if !meta.is_file() || meta.len() > 1024 {
        return Err(format!(
            "--trust-key {v:?}: not a small file holding 64 hex digits"
        ));
    }
    let s = std::fs::read_to_string(p).map_err(|e| format!("--trust-key {v:?}: {e}"))?;
    BackupPublicKey::from_hex(s.trim())
        .ok_or_else(|| format!("--trust-key {v:?}: the file does not hold 64 hex digits"))
}

/// The world's backup public key (hex), for `--trust-key` on another host: `None` if the world has no key yet.
pub fn world_public_key(world_dir: &Path) -> Option<String> {
    BackupSigningKey::load(&world_dir.join("secrets/store").join(KEY_FILE))
        .ok()
        .map(|k| k.public().to_hex())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    v: u32,
    newest_snapshot_unix_ms: u64,
}

/// The newest snapshot this world wrote or restored (`None`: no record, e.g. a world that lost `secrets/`).
pub fn newest_snapshot(world_dir: &Path) -> Option<u64> {
    let p = world_dir.join("secrets/store").join(LEDGER_FILE);
    let meta = std::fs::symlink_metadata(&p).ok()?;
    if !meta.is_file() || meta.len() > 4096 {
        return None;
    }
    let l: Ledger = serde_json::from_slice(&std::fs::read(&p).ok()?).ok()?;
    (l.v == 1).then_some(l.newest_snapshot_unix_ms)
}

/// Records `snapshot_ms` as written or restored (the ledger keeps the newest; 0600, atomic).
pub fn note_snapshot(world_dir: &Path, snapshot_ms: u64) -> std::io::Result<()> {
    let dir = world_dir.join("secrets/store");
    std::fs::create_dir_all(&dir)?;
    let newest = newest_snapshot(world_dir).unwrap_or(0).max(snapshot_ms);
    let text = serde_json::to_string(&Ledger {
        v: 1,
        newest_snapshot_unix_ms: newest,
    })
    .map_err(std::io::Error::other)?;
    crate::roles::auth::write_text_0600(&dir.join(LEDGER_FILE), &text)
}

/// `ms` since the epoch as `YYYY-MM-DDThh:mm:ssZ` (UTC; proleptic Gregorian).
pub fn fmt_utc(ms: u64) -> String {
    let secs = ms / 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // H. Hinnant's civil_from_days, for days ≥ 0.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// A duration in ms for people (`3 d 4 h`, `5 h 12 min`, `42 s`).
pub fn fmt_age(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min {} s", s / 60, s % 60),
        3600..86_400 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        _ => format!("{} d {} h", s / 86_400, s % 86_400 / 3600),
    }
}

/// The first entry under `dir` that is not an empty directory (files, symlinks, anything deeper than
/// [`MAX_FRESH_DEPTH`]); `skip` names top-level entries that are allowed.
fn first_stale(dir: &Path, depth: u32, skip: &[&str]) -> std::io::Result<Option<PathBuf>> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    for entry in rd {
        let entry = entry?;
        if depth == 0 && skip.iter().any(|s| entry.file_name() == *s) {
            continue;
        }
        let ty = entry.file_type()?;
        if !ty.is_dir() || depth >= MAX_FRESH_DEPTH {
            return Ok(Some(entry.path()));
        }
        if let Some(p) = first_stale(&entry.path(), depth + 1, skip)? {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

/// Bytes the host can give a restore now (`MemAvailable`), if known.
fn memory_available() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let s = std::fs::read_to_string("/proc/meminfo").ok()?;
        let line = s.lines().find(|l| l.starts_with("MemAvailable:"))?;
        let kb: u64 = line
            .trim_start_matches("MemAvailable:")
            .trim()
            .trim_end_matches("kB")
            .trim()
            .parse()
            .ok()?;
        Some(kb.saturating_mul(1024))
    }
    #[cfg(not(target_os = "linux"))]
    None
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Writes the marker (create-new, synced, then the directory synced): from here on `run` refuses the world.
fn write_marker(data: &Path, archive: &Path, now_ms: u64) -> std::io::Result<()> {
    use std::io::Write;
    let p = data.join(MARKER_FILE);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&p)?;
    let body = serde_json::json!({
        "v": 1,
        "archive": archive.display().to_string(),
        "started_unix_ms": now_ms,
        "pid": std::process::id(),
    });
    f.write_all(body.to_string().as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    sync_dir(data);
    Ok(())
}

/// Removes what an incomplete restore may have left in `data/` (the stage, and the store and cell-manager
/// directories it may have committed): with the marker present nothing else wrote there (`run` refuses), and those
/// directories held no file when that restore started.
fn clear_incomplete(data: &Path) -> std::io::Result<()> {
    for d in [STAGE_DIR, RESTORED_DIRS[0], RESTORED_DIRS[1]] {
        match std::fs::remove_dir_all(data.join(d)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    sync_dir(data);
    Ok(())
}

/// The archive's owner idempotency keys (`vn_store::idem::BACKUP_MEMBER`), if it has them (archives written before
/// wave 7 do not).
fn idem_member(c: &vn_store::archive::BackupContents) -> Option<&[u8]> {
    c.extra
        .iter()
        .find(|(n, _)| n == vn_store::idem::BACKUP_MEMBER)
        .map(|(_, b)| b.as_slice())
}

/// The verified archive and what the restore decided before writing anything.
struct Checked {
    contents: vn_store::archive::BackupContents,
    now: UnixMillis,
    age_ms: u64,
    older: bool,
    resumed: bool,
}

/// Every check that needs no write (W6code-4: validate everything first): the trusted keys, the archive (signature,
/// member hashes, world, partitions), its age against the ledger, the memory it needs, and the data directory's
/// freshness (or an incomplete restore to clear).
fn check_restore(
    world_dir: &Path,
    world: WorldId,
    partitions: u16,
    archive: &Path,
    opts: &RestoreOptions,
) -> Result<Checked, RestoreError> {
    use vn_store::archive::{ReadLimits, read_archive};
    let key_path = world_dir.join("secrets/store").join(KEY_FILE);
    let mut trusted = Vec::new();
    match BackupSigningKey::load(&key_path) {
        Ok(k) => trusted.push(k.public()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(refused(format!(
                "the world's backup key (secrets/store/{KEY_FILE}): {e}"
            )));
        }
    }
    trusted.extend(opts.trust_keys.iter().copied());
    if trusted.is_empty() {
        return Err(refused(format!(
            "no trusted archive key: secrets/store/{KEY_FILE} is missing; pass the public key that signed the \
             archive with --trust-key <64 hex digits | file>"
        )));
    }
    let meta =
        std::fs::metadata(archive).map_err(|e| refused(format!("{}: {e}", archive.display())))?;
    if !meta.is_file() {
        return Err(refused(format!(
            "{} is not a regular file",
            archive.display()
        )));
    }
    // W6secu-15 (memory): the reader holds every member until the restore ran (a streaming reader needs vn-store,
    // NEEDS); a restore the host cannot hold is refused before it starts instead of being killed half-way.
    let len = meta.len();
    if let Some(avail) = memory_available()
        && len.saturating_mul(2) > avail
    {
        return Err(refused(format!(
            "the archive ({len} bytes) needs about twice its size in memory and this host has {avail} bytes \
             available: restore on a host with more memory (a streaming restore is not implemented yet)"
        )));
    }
    let defaults = ReadLimits::default();
    let limits = ReadLimits {
        max_member_bytes: defaults.max_member_bytes,
        max_total_bytes: defaults.max_total_bytes.min(len),
    };
    let file =
        std::fs::File::open(archive).map_err(|e| refused(format!("{}: {e}", archive.display())))?;
    let contents = read_archive(std::io::BufReader::new(file), &trusted, &limits)
        .map_err(|e| refused(format!("archive refused: {e}")))?;
    let m = &contents.manifest;
    if m.world_id() != world {
        return Err(refused("the archive belongs to another world"));
    }
    if m.partitions != partitions {
        return Err(refused(format!(
            "the archive has {} store partitions, this world {partitions} (re-partitioning is not implemented)",
            m.partitions
        )));
    }
    if let Some(keys) = idem_member(&contents) {
        vn_store::idem::check_backup(keys).map_err(|e| refused(format!("archive refused: {e}")))?;
    }
    let now = UnixMillis::from_system_time(std::time::SystemTime::now())
        .ok_or_else(|| refused("the wall clock is before 1970"))?;
    let age_ms = now.get().saturating_sub(m.snapshot_unix_ms);
    let newest = newest_snapshot(world_dir);
    let older = newest.is_some_and(|n| m.snapshot_unix_ms < n);
    eprintln!(
        "vn-server restore: archive snapshot {} (age {}), signed by key {}; newest snapshot this world knows: {}",
        fmt_utc(m.snapshot_unix_ms),
        fmt_age(age_ms),
        contents.signer.key_id(),
        newest.map_or_else(|| "none recorded".to_owned(), fmt_utc)
    );
    if older && !opts.force_older {
        let n = newest.unwrap_or(0);
        return Err(refused(format!(
            "the archive (snapshot {}) is older than the newest snapshot this world wrote or restored ({}, {} \
             newer): restoring it rolls the world back further than needed. Pass --force-older to restore it anyway",
            fmt_utc(m.snapshot_unix_ms),
            fmt_utc(n),
            fmt_age(n.saturating_sub(m.snapshot_unix_ms))
        )));
    }
    let data = world_dir.join("data");
    let resumed = incomplete_restore(world_dir).is_some();
    // A stage is never committed state (a restore removes it before its marker), so it is replaced. With a marker,
    // the store and cell-manager directories hold only what that restore wrote (`clear_incomplete`).
    let mut skip: Vec<&str> = KEEP_DIRS.to_vec();
    skip.push(STAGE_DIR);
    if resumed {
        skip.push(MARKER_FILE);
        skip.extend(RESTORED_DIRS);
    }
    match first_stale(&data, 0, &skip) {
        Ok(None) => {}
        Ok(Some(p)) => {
            return Err(refused(format!(
                "{} is not fresh ({} exists): restore runs into fresh data directories (ADR-0008 §D6). Move the \
                 old data directory aside first; only empty directories and data/backups/ may stay",
                data.display(),
                p.display()
            )));
        }
        Err(e) => return Err(refused(format!("{}: {e}", data.display()))),
    }
    Ok(Checked {
        contents,
        now,
        age_ms,
        older,
        resumed,
    })
}

/// Restores the archive into `stage` (a fresh directory): the store, then the cell manager. Nothing outside it is
/// written.
async fn stage_restore(
    world: WorldId,
    partitions: u16,
    stage: &Path,
    tags: ([u8; 32], [u8; 32]),
    c: &Checked,
) -> Result<
    (
        vn_store::partition::RestoreReport,
        vn_cell_manager::CmRestoreReport,
    ),
    RestoreError,
> {
    let contents = &c.contents;
    // The store's partitions under a fresh replica id (its first start), exactly as a new world would.
    let replica = crate::roles::store::replica_id(stage, vn_types::NodeId::new(1))
        .map_err(|e| failed(format!("store replica id: {e}")))?;
    let mut opts = vn_store::partition::StoreOptions::new(replica);
    opts.partitions = partitions;
    let store = vn_store::partition::Store::open(
        &vn_storage::DataLayout::new(stage),
        vn_storage::TagKey::from_bytes(tags.0),
        opts,
    )
    .await
    .map_err(|e| failed(format!("store open: {e}")))?;
    let restored = store
        .restore_from_backup(
            contents,
            &vn_store::partition::RestorePlan {
                world,
                // Never "before the snapshot", whatever the wall clock did meanwhile.
                now: UnixMillis::new(c.now.get().max(contents.manifest.snapshot_unix_ms)),
                caps: vn_store::backup::IssueCaps::default(),
                live: Vec::new(),
            },
        )
        .await;
    // Closed in every case, so the stage's files are released before the stage is removed or committed.
    let closed = store.shutdown().await;
    let report = restored.map_err(|e| failed(format!("store restore: {e}")))?;
    closed.map_err(|e| failed(format!("store shutdown: {e}")))?;
    // R0-2: the owner idempotency keys (contracts P3 revision 4.4), into the store's directory of the stage (renamed
    // with it); keys past their horizon now are left out. An archive without them (written before wave 7) restores
    // none: owner-keyed calls of before the snapshot could run again, so say so.
    let idem_dir = stage.join("store").join("idem");
    match idem_member(contents) {
        Some(keys) => {
            let t = vn_store::idem::import(&idem_dir, keys, c.now.get())
                .map_err(|e| failed(format!("idempotency keys: {e}")))?;
            tracing::info!(keys = t.len(), "restore: owner idempotency keys restored");
        }
        None => tracing::warn!(
            "restore: the archive holds no owner idempotency keys (written before they were backed up): an \
             owner-keyed call answered before the snapshot may run again if its caller retries it"
        ),
    }
    let seed: [u8; 32] = rand::random();
    let cm = crate::roles::cm::open(world, stage, tags.1, &seed, 16)
        .await
        .map_err(|e| failed(format!("cell manager open: {e}")))?;
    let resume = Tick::new(restore_resume_tick(
        contents.manifest.cm_tick,
        contents.manifest.store_tick,
        contents.manifest.snapshot_unix_ms,
        c.now.get(),
    ));
    let restored = cm
        .restore_image(
            &contents.cm_image,
            cm_marks(&report.marks).floors_above(),
            resume,
        )
        .await;
    let closed = match std::sync::Arc::try_unwrap(cm) {
        Ok(cm) => cm.shutdown().await.map_err(|e| e.to_string()),
        Err(_) => Err("the cell manager is still in use".to_owned()),
    };
    let cm_report = restored.map_err(|e| failed(format!("cell manager restore: {e}")))?;
    closed.map_err(|e| failed(format!("cell manager shutdown: {e}")))?;
    Ok((report, cm_report))
}

/// Moves the staged store and cell manager into `data/` (renames on one file system; the live directories held no
/// file, or only an incomplete restore's), then removes the stage.
fn commit_stage(data: &Path, stage: &Path) -> std::io::Result<()> {
    for d in RESTORED_DIRS {
        let staged = stage.join(d);
        if !staged.is_dir() {
            return Err(std::io::Error::other(format!(
                "the stage has no {d}/ directory"
            )));
        }
        let live = data.join(d);
        match std::fs::remove_dir_all(&live) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        std::fs::rename(&staged, &live)?;
    }
    sync_dir(data);
    std::fs::remove_dir_all(stage)?;
    sync_dir(data);
    Ok(())
}

/// `vn-server restore`: restores `archive` into the stopped world `world_dir`, whose data directories must be fresh
/// (nothing but empty directories and `data/backups/`; the world's `secrets/` stay). The archive must be signed by
/// the world's backup key (`secrets/store/backup.key`) or a key passed with `--trust-key`; an archive older than
/// the newest snapshot this world wrote or restored needs `--force-older` (W6secu-15). Every id and lease epoch is
/// advanced above anything issued since the snapshot ([`vn_store::partition::Store::restore_from_backup`], the cell
/// manager's `restore_image`), `auth` gets a SessionId floor, and `auth`'s session snapshot is removed (sessions are
/// not restored: clients `/join` again). Start the world normally afterwards.
///
/// **All or nothing** (W6code-4): every check that needs no write runs first ([`RestoreError::Refused`]: nothing
/// changed); then the marker [`MARKER_FILE`] is written and the store and the cell manager are restored into a stage
/// directory; only when both succeeded are they renamed into `data/`, `auth`'s files written and the marker removed.
/// A failure or crash after the marker leaves the live directories unchanged (or holding only this restore's
/// output, during the rename) and the marker in place: `run` refuses the world and the next restore clears and
/// starts over.
pub async fn restore(
    world_dir: &Path,
    world: WorldId,
    partitions: u16,
    archive: &Path,
    opts: &RestoreOptions,
) -> Result<RestoreSummary, RestoreError> {
    let checked = check_restore(world_dir, world, partitions, archive, opts)?;
    // The tag keys exist before the first data write (created on a world that lost `secrets/`).
    let secrets = crate::roles::secrets(world_dir).map_err(|e| refused(e.to_string()))?;
    let store_tag =
        crate::roles::key32(&secrets, "store", "tag.key").map_err(|e| refused(e.to_string()))?;
    let cm_tag =
        crate::roles::key32(&secrets, "cm", "tag.key").map_err(|e| refused(e.to_string()))?;
    let data = world_dir.join("data");
    std::fs::create_dir_all(&data).map_err(|e| refused(format!("{}: {e}", data.display())))?;
    if checked.resumed {
        tracing::warn!(
            "an earlier restore did not complete: what it left is removed and the restore starts over"
        );
        clear_incomplete(&data)
            .map_err(|e| failed(format!("clearing the incomplete restore: {e}")))?;
    } else {
        write_marker(&data, archive, checked.now.get())
            .map_err(|e| refused(format!("{}: {e}", data.join(MARKER_FILE).display())))?;
    }
    let stage = data.join(STAGE_DIR);
    let (report, cm_report) = match async {
        match std::fs::remove_dir_all(&stage) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed(format!("{}: {e}", stage.display()))),
        }
        std::fs::create_dir_all(&stage).map_err(|e| failed(format!("{}: {e}", stage.display())))?;
        stage_restore(world, partitions, &stage, (store_tag, cm_tag), &checked).await
    }
    .await
    {
        Ok(r) => r,
        Err(e) => {
            // The live directories are untouched; the stage goes, the marker stays (`run` refuses the world).
            let _ = std::fs::remove_dir_all(&stage);
            return Err(e);
        }
    };
    commit_stage(&data, &stage).map_err(|e| failed(format!("commit: {e}")))?;
    // auth: SessionIds above the restored mark; no session survives a restore.
    let floor = report.marks.get(Counter::SessionId);
    let auth = world_dir.join("secrets/auth");
    std::fs::create_dir_all(&auth).map_err(failed)?;
    crate::roles::auth::write_text_0600(&auth.join(SESSION_FLOOR_FILE), &format!("{floor}\n"))
        .map_err(|e| failed(format!("session floor: {e}")))?;
    match std::fs::remove_file(auth.join(crate::roles::auth::SNAPSHOT_FILE)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(failed(format!("auth's session snapshot: {e}"))),
    }
    let snapshot = checked.contents.manifest.snapshot_unix_ms;
    if let Err(e) = note_snapshot(world_dir, snapshot) {
        tracing::warn!(error = %e, "the backup ledger was not updated");
    }
    std::fs::remove_file(data.join(MARKER_FILE)).map_err(|e| failed(format!("marker: {e}")))?;
    sync_dir(&data);
    tracing::info!(
        cells = report.cells,
        cm_cells = ?cm_report,
        session_floor = floor,
        "restore done: start the world normally"
    );
    Ok(RestoreSummary {
        cells: report.cells,
        session_floor: floor,
        snapshot_unix_ms: snapshot,
        age_ms: checked.age_ms,
        signer: checked.contents.signer.key_id(),
        older_than_newest: checked.older,
        resumed: checked.resumed,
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

    #[test]
    fn times_and_ages_print_for_people() {
        assert_eq!(fmt_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(fmt_utc(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(fmt_utc(1_000_000_000_000), "2001-09-09T01:46:40Z");
        assert_eq!(fmt_utc(1_234_567_890_123), "2009-02-13T23:31:30Z");
        assert_eq!(fmt_age(42_999), "42 s");
        assert_eq!(fmt_age(3_725_000), "1 h 2 min");
        assert_eq!(fmt_age(90_061_000), "1 d 1 h");
    }

    const WORLD: WorldId = WorldId::new(0x0bac_0003);
    const PARTS: u16 = 4;

    /// A stopped world directory (its secrets and backup key) whose data directory is fresh.
    fn world_dir(tmp: &Path) -> (PathBuf, BackupSigningKey) {
        let w = tmp.join("w");
        std::fs::create_dir_all(w.join("data/backups")).unwrap();
        let secrets = crate::roles::secrets(&w).unwrap();
        secrets.child("store").unwrap();
        let key =
            BackupSigningKey::load_or_create(&w.join("secrets/store").join(KEY_FILE)).unwrap();
        (w, key)
    }

    /// A signed archive of WORLD: an empty store cut and a real, initialised cell manager's image (or `cm_image`:
    /// a corrupt image that passes the signature, so the restore fails in its cell-manager half).
    async fn archive(
        dir: &Path,
        name: &str,
        key: &BackupSigningKey,
        snapshot_ms: u64,
        cm_image: Option<Vec<u8>>,
    ) -> PathBuf {
        use std::sync::Arc;
        use vn_store::storage::{Engine, MemEngine, TagKey};
        let src = dir.join(format!("src-{name}"));
        let cm = crate::roles::cm::open(WORLD, &src, [7; 32], &[9; 32], 16)
            .await
            .unwrap();
        let mut part = cm_part(&cm).unwrap();
        Arc::try_unwrap(cm).unwrap().shutdown().await.unwrap();
        if let Some(image) = cm_image {
            part.image = image;
        }
        let log: Arc<dyn Engine> = Arc::new(MemEngine::new());
        let sms: Vec<Arc<dyn Engine>> = (0..PARTS)
            .map(|_| Arc::new(MemEngine::new()) as Arc<dyn Engine>)
            .collect();
        let mut opts = vn_store::partition::StoreOptions::new(vn_types::NodeId::new(2));
        opts.partitions = PARTS;
        let store =
            vn_store::partition::Store::open_engines(log, sms, TagKey::insecure_test_key(), opts)
                .await
                .unwrap();
        let cut = store.backup_cut(part.tick).unwrap();
        let mut out = Vec::new();
        write_archive(
            &mut out,
            &ArchiveInput {
                world: WORLD,
                snapshot_time: UnixMillis::new(snapshot_ms),
                store: &cut,
                cm: &part,
                extra: &[],
            },
            key,
        )
        .unwrap();
        let p = dir.join(format!("{name}.vnbak"));
        std::fs::write(&p, out).unwrap();
        p
    }

    fn now_ms() -> u64 {
        UnixMillis::from_system_time(std::time::SystemTime::now())
            .unwrap()
            .get()
    }

    /// Any file (not an empty directory) under `p`.
    fn holds_files(p: &Path) -> bool {
        first_stale(p, 1, &[]).unwrap().is_some()
    }

    /// W6code-4 regression: the restore used to write the store into `data/` before it checked or restored the cell
    /// manager, and to leave no marker; a failure in the second half left a world whose store refused every Cell and
    /// that `run` started. Now the live directories are unchanged by a failed restore, the world refuses to start
    /// until a restore completes, and the next restore clears and completes.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_restore_changes_no_live_data_and_the_world_refuses_to_start_until_one_completes()
     {
        let tmp = tempfile::tempdir().unwrap();
        let (w, key) = world_dir(tmp.path());
        let snap = now_ms() - 60_000;
        let bad = archive(
            tmp.path(),
            "bad",
            &key,
            snap,
            Some(b"not a cell-manager image".to_vec()),
        )
        .await;
        let good = archive(tmp.path(), "good", &key, snap, None).await;
        let data = w.join("data");
        let r = restore(&w, WORLD, PARTS, &bad, &RestoreOptions::default()).await;
        assert!(
            matches!(&r, Err(RestoreError::Failed(m)) if m.contains("cell manager")),
            "{r:?}"
        );
        for d in RESTORED_DIRS {
            assert!(
                !holds_files(&data.join(d)),
                "data/{d} changed by a failed restore"
            );
        }
        assert!(!data.join(STAGE_DIR).exists(), "the stage is removed");
        assert!(incomplete_restore(&w).is_some(), "the marker stays");
        let refusal = refuse_incomplete_restore(&w).unwrap_err();
        assert!(refusal.contains(MARKER_FILE), "{refusal}");
        // The world does not start (both layouts' entry points refuse it).
        let cfg = crate::config::resolve(
            &w,
            &crate::config::Overrides {
                profile: Some(crate::config::Profile::Dev),
                ..crate::config::Overrides::default()
            },
        )
        .unwrap();
        let started = crate::dev::start(&cfg).await;
        assert!(
            started
                .as_ref()
                .is_err_and(|e| e.to_string().contains(MARKER_FILE)),
            "a half-restored world must not start"
        );
        // The next restore clears the incomplete one and completes.
        let s = restore(&w, WORLD, PARTS, &good, &RestoreOptions::default())
            .await
            .unwrap();
        assert!(s.resumed);
        assert_eq!(s.snapshot_unix_ms, snap);
        assert!(incomplete_restore(&w).is_none());
        assert!(refuse_incomplete_restore(&w).is_ok());
        for d in RESTORED_DIRS {
            assert!(holds_files(&data.join(d)), "data/{d} restored");
        }
        assert!(!data.join(STAGE_DIR).exists());
        assert_eq!(
            newest_snapshot(&w),
            Some(snap),
            "the ledger records the restored snapshot"
        );
        // The restored cell manager opens on the live directory and holds the world.
        let secrets = crate::roles::secrets(&w).unwrap();
        let cm_tag = crate::roles::key32(&secrets, "cm", "tag.key").unwrap();
        let cm = crate::roles::cm::open(WORLD, &data, cm_tag, &[3; 32], 16)
            .await
            .unwrap();
        assert!(cm.backup_image().is_ok());
    }

    /// R0-2 (wave 7; contracts P3 revision 4.4 "included in backups"): the store's owner idempotency keys travel in
    /// the archive and come back with a restore, so an owner-keyed call answered before the snapshot is never run
    /// again after it; a key released before the backup stays claimable. Before, `vn admin backup` wrote no key and
    /// a restored world answered every retried owner-keyed call `Fresh` (ran it twice).
    #[tokio::test(flavor = "multi_thread")]
    async fn owner_idempotency_keys_survive_a_backup_and_restore() {
        use std::sync::Arc;
        use vn_store::idem::{Claim, ClaimReq, IdemTable};
        use vn_store::storage::{Engine, MemEngine, TagKey};
        let tmp = tempfile::tempdir().unwrap();
        let (w, _key) = world_dir(tmp.path());
        let req = |k: &'static [u8]| ClaimReq {
            resource: "shop",
            target: "shop/orders",
            key: k,
            quota: 100,
            horizon_ms: vn_store::idem::DEFAULT_HORIZON_MS,
        };
        let t0 = now_ms();
        {
            // The live store's table (left open, as in a running world, while the backup reads it).
            let mut t = IdemTable::open(&w.join(IDEM_DIR), t0).unwrap();
            assert_eq!(t.claim(req(b"order-1"), t0).unwrap(), Claim::Fresh);
            assert_eq!(t.claim(req(b"order-2"), t0).unwrap(), Claim::Fresh);
            assert!(t.release("shop", "shop/orders", b"order-2", t0).unwrap());
            // A backup of the running world (both parts local, as the one-process layout takes them).
            let cm =
                crate::roles::cm::open(WORLD, &tmp.path().join("src-cm"), [7; 32], &[9; 32], 16)
                    .await
                    .unwrap();
            let part = cm_part(&cm).unwrap();
            Arc::try_unwrap(cm).unwrap().shutdown().await.unwrap();
            let log: Arc<dyn Engine> = Arc::new(MemEngine::new());
            let sms: Vec<Arc<dyn Engine>> = (0..PARTS)
                .map(|_| Arc::new(MemEngine::new()) as Arc<dyn Engine>)
                .collect();
            let mut opts = vn_store::partition::StoreOptions::new(vn_types::NodeId::new(2));
            opts.partitions = PARTS;
            let store = vn_store::partition::Store::open_engines(
                log,
                sms,
                TagKey::insecure_test_key(),
                opts,
            )
            .await
            .unwrap();
            let out = write(&w, WORLD, &store, part.tick, &part).unwrap();
            drop(t);
            // The operator moves the old data aside; restore runs into fresh data directories.
            std::fs::rename(w.join("data/store"), tmp.path().join("old-store")).unwrap();
            let archive = w.join(DIR).join(&out.file);
            restore(&w, WORLD, PARTS, &archive, &RestoreOptions::default())
                .await
                .unwrap();
        }
        let now = now_ms();
        let mut t = IdemTable::open(&w.join(IDEM_DIR), now).unwrap();
        assert_eq!(
            t.claim(req(b"order-1"), now).unwrap(),
            Claim::Seen { first_ms: t0 },
            "a call answered before the snapshot is never run again"
        );
        assert_eq!(
            t.claim(req(b"order-2"), now).unwrap(),
            Claim::Fresh,
            "a key released before the backup stays claimable"
        );
    }

    /// R1 run F2 part 3: `data/raft` not fresh (the cell manager would refuse its half). Refused before any write:
    /// no store written, no marker.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restore_into_data_that_is_not_fresh_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let (w, key) = world_dir(tmp.path());
        let good = archive(tmp.path(), "good", &key, now_ms() - 1000, None).await;
        let data = w.join("data");
        std::fs::create_dir_all(data.join("raft")).unwrap();
        std::fs::write(data.join("raft/log.redb"), b"old cell manager").unwrap();
        let r = restore(&w, WORLD, PARTS, &good, &RestoreOptions::default()).await;
        assert!(
            matches!(&r, Err(RestoreError::Refused(m)) if m.contains("not fresh") && m.contains("log.redb")),
            "{r:?}"
        );
        assert!(!holds_files(&data.join("store")), "no store written");
        assert!(
            incomplete_restore(&w).is_none(),
            "nothing written, no marker"
        );
        // Another world's archive and a wrong partition count are refused as well, before any write.
        std::fs::remove_file(data.join("raft/log.redb")).unwrap();
        let r = restore(
            &w,
            WorldId::new(99),
            PARTS,
            &good,
            &RestoreOptions::default(),
        )
        .await;
        assert!(
            matches!(&r, Err(RestoreError::Refused(m)) if m.contains("another world")),
            "{r:?}"
        );
        let r = restore(&w, WORLD, PARTS + 1, &good, &RestoreOptions::default()).await;
        assert!(
            matches!(&r, Err(RestoreError::Refused(m)) if m.contains("partitions")),
            "{r:?}"
        );
        assert!(!holds_files(&data.join("store")) && incomplete_restore(&w).is_none());
    }

    /// W6secu-15: keys beyond the world's own only by `--trust-key`; an archive older than the newest snapshot this
    /// world wrote or restored only with `--force-older`.
    #[tokio::test(flavor = "multi_thread")]
    async fn restore_trusts_only_named_keys_and_refuses_an_older_archive_without_force_older() {
        let tmp = tempfile::tempdir().unwrap();
        let (w, key) = world_dir(tmp.path());
        let snap = now_ms() - 3_600_000;
        let good = archive(tmp.path(), "good", &key, snap, None).await;
        let other = BackupSigningKey::generate();
        let foreign = archive(tmp.path(), "foreign", &other, snap, None).await;
        // Signed by another key: refused unless that key is trusted explicitly.
        let r = restore(&w, WORLD, PARTS, &foreign, &RestoreOptions::default()).await;
        assert!(
            matches!(&r, Err(RestoreError::Refused(m)) if m.contains("archive refused")),
            "{r:?}"
        );
        // A newer snapshot is on record: the older archive needs --force-older.
        note_snapshot(&w, snap + 1000).unwrap();
        let r = restore(&w, WORLD, PARTS, &good, &RestoreOptions::default()).await;
        assert!(
            matches!(&r, Err(RestoreError::Refused(m)) if m.contains("--force-older")),
            "{r:?}"
        );
        assert!(incomplete_restore(&w).is_none() && !holds_files(&w.join("data/store")));
        let s = restore(
            &w,
            WORLD,
            PARTS,
            &good,
            &RestoreOptions {
                force_older: true,
                ..RestoreOptions::default()
            },
        )
        .await
        .unwrap();
        assert!(s.older_than_newest);
        assert!(s.age_ms >= 3_600_000, "{s:?}");
        assert_eq!(s.signer, key.public().key_id());
        assert_eq!(
            newest_snapshot(&w),
            Some(snap + 1000),
            "the ledger never goes back"
        );
        // A world that lost its backup key restores with the public key named explicitly.
        let (w2, _) = world_dir(&tmp.path().join("second"));
        std::fs::remove_file(w2.join("secrets/store").join(KEY_FILE)).unwrap();
        let r = restore(&w2, WORLD, PARTS, &good, &RestoreOptions::default()).await;
        assert!(
            matches!(&r, Err(RestoreError::Refused(m)) if m.contains("--trust-key")),
            "{r:?}"
        );
        let hex = key.public().to_hex();
        let s = restore(
            &w2,
            WORLD,
            PARTS,
            &good,
            &RestoreOptions {
                trust_keys: vec![parse_trust_key(&hex).unwrap()],
                ..RestoreOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(s.signer, key.public().key_id());
        // --trust-key also reads a file; junk is refused.
        let f = tmp.path().join("backup.pub");
        std::fs::write(&f, format!("{hex}\n")).unwrap();
        assert_eq!(parse_trust_key(f.to_str().unwrap()).unwrap(), key.public());
        assert!(parse_trust_key("zz").is_err());
    }
}
