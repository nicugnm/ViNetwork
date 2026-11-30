// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn backup` and `vn restore` (contracts §3.6 S6, ADR-0008 §D6): the client side.
//!
//! What exists in the server today (wave 2): `vn_store::backup` has the restore arithmetic (counters, issue caps,
//! `advance_for_restore`) and the `BackupManifest` record. What does not: the `vnbak/1` archive writer and reader,
//! `BackupMark` cuts, age encryption, the partition and cell-manager rebuild, and a management command that takes a
//! backup (vn-mgmt TODO(M2)). So:
//!
//! - `vn backup` validates its options, asks the running world's vn-mgmt for a `backup` ([INVENTED] request shape in
//!   [`crate::admin::BackupRequest`]), and copies the archive the store wrote under `<world>/data/backups/` to `--out`
//!   after checking its digest. Today's vn-mgmt answers `unknown_command`, which is reported as TODO(M2), exit 3.
//! - `vn restore` checks its preconditions (the archive exists and is a regular file, the world is **stopped**, the
//!   `--from-live` directory exists) and then reports TODO(M2), exit 3: the restore itself belongs to vn-store.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use crate::admin::{self, AdminError, BackupOutcome, BackupRequest};
use crate::codec;

/// What went wrong.
#[derive(Debug, PartialEq, Eq)]
pub enum BackupError {
    /// Bad options or preconditions.
    Usage(String),
    /// A failure.
    Failed(String),
    /// Not implemented server-side yet.
    Todo(String),
}

/// `vn backup` options.
#[derive(Debug, Clone)]
pub struct BackupOptions {
    /// World directory.
    pub world: PathBuf,
    /// Management socket.
    pub socket: PathBuf,
    /// Output file, `-` for stdout, or none (keep it in `data/backups/` only).
    pub out: Option<PathBuf>,
    /// Include secrets.
    pub secrets: bool,
    /// Include plugin data.
    pub plugin_data: bool,
    /// Without encryption.
    pub plaintext: bool,
}

const TODO_BACKUP: &str = "vn backup: not implemented yet. TODO(M2): the world's vn-mgmt does not serve `backup` \
                           and vn-store has no vnbak/1 writer or BackupMark cut yet (ADR-0008 §D6, §D10); the client \
                           side is ready";
const TODO_RESTORE: &str = "vn restore: not implemented yet. TODO(M2): vn-store has no vnbak/1 reader and no \
                            partition or cell-manager rebuild yet (ADR-0008 §D6, §D10); the preconditions above were \
                            checked and nothing was changed";

/// `vn backup`.
pub fn backup(o: &BackupOptions) -> Result<String, BackupError> {
    if o.secrets && o.plaintext {
        return Err(BackupError::Usage(
            "vn backup: --secrets is refused without encryption (ADR-0008 §D6); drop --plaintext"
                .to_owned(),
        ));
    }
    let mut a = admin::Admin::connect(&o.socket)
        .map_err(|e| BackupError::Failed(format!("vn backup: {e}")))?;
    let req = BackupRequest {
        secrets: o.secrets,
        plugin_data: o.plugin_data,
        plaintext: o.plaintext,
    };
    let r: BackupOutcome = match a.backup(&req) {
        Ok(r) => r,
        Err(AdminError::NotServed(_) | AdminError::Unsupported(_)) => {
            return Err(BackupError::Todo(TODO_BACKUP.to_owned()));
        }
        Err(e) => return Err(BackupError::Failed(format!("vn backup: {e}"))),
    };
    drop(a);
    let src = archive_path(&o.world, &r.file)?;
    let want = codec::parse_sha256_tag(&r.sha256).ok_or_else(|| {
        BackupError::Failed("vn backup: the server sent a malformed digest".to_owned())
    })?;
    let data = read_bounded(&src, r.bytes)?;
    if codec::sha256(&data) != want {
        return Err(BackupError::Failed(format!(
            "vn backup: {} does not match the digest the store reported",
            src.display()
        )));
    }
    match &o.out {
        None => {}
        Some(p) if p.as_os_str() == "-" => {
            let mut out = std::io::stdout().lock();
            out.write_all(&data)
                .and_then(|()| out.flush())
                .map_err(|e| BackupError::Failed(format!("vn backup: stdout: {e}")))?;
        }
        Some(p) => {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(p)
                .map_err(|e| BackupError::Failed(format!("vn backup: {}: {e}", p.display())))?;
            f.write_all(&data)
                .and_then(|()| f.sync_all())
                .map_err(|e| BackupError::Failed(format!("vn backup: {}: {e}", p.display())))?;
        }
    }
    Ok(format!(
        "backup {} ({} bytes, {}) at snapshot {} ms",
        src.display(),
        r.bytes,
        r.sha256,
        r.snapshot_unix_ms
    ))
}

/// The archive the server named: a bare file name inside `<world>/data/backups/` (a server-supplied path is never
/// followed elsewhere).
fn archive_path(world: &Path, file: &str) -> Result<PathBuf, BackupError> {
    let bare = !file.is_empty()
        && file.len() <= 255
        && !file.contains(['/', '\\', '\0'])
        && file != "."
        && file != "..";
    if !bare {
        return Err(BackupError::Failed(format!(
            "vn backup: the server named {file:?}, not a file in data/backups/"
        )));
    }
    Ok(world.join("data").join("backups").join(file))
}

fn read_bounded(p: &Path, bytes: u64) -> Result<Vec<u8>, BackupError> {
    let meta = std::fs::symlink_metadata(p)
        .map_err(|e| BackupError::Failed(format!("vn backup: {}: {e}", p.display())))?;
    if !meta.is_file() || meta.len() != bytes {
        return Err(BackupError::Failed(format!(
            "vn backup: {} is not the {bytes}-byte archive the store reported",
            p.display()
        )));
    }
    let mut data = Vec::new();
    std::fs::File::open(p)
        .and_then(|f| f.take(bytes).read_to_end(&mut data))
        .map_err(|e| BackupError::Failed(format!("vn backup: {}: {e}", p.display())))?;
    Ok(data)
}

/// `vn restore` options.
#[derive(Debug, Clone)]
pub struct RestoreOptions {
    /// The archive.
    pub from: Option<PathBuf>,
    /// World directory to restore into.
    pub world: PathBuf,
    /// Management socket of that world (must not answer).
    pub socket: PathBuf,
    /// An old data directory whose marks also count (ADR-0008 §D6 `--from-live`).
    pub from_live: Option<PathBuf>,
}

/// `vn restore`: preconditions, then TODO(M2).
pub fn restore(o: &RestoreOptions) -> Result<String, BackupError> {
    let Some(from) = &o.from else {
        return Err(BackupError::Usage(
            "vn restore: name the backup archive to restore".to_owned(),
        ));
    };
    match std::fs::symlink_metadata(from) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(BackupError::Usage(format!(
                "vn restore: {} is not a regular file",
                from.display()
            )));
        }
        Err(e) => {
            return Err(BackupError::Usage(format!(
                "vn restore: {}: {e}",
                from.display()
            )));
        }
    }
    if admin::socket_alive(&o.socket) {
        return Err(BackupError::Usage(format!(
            "vn restore: the world is running ({} answers): restore runs on a stopped world (`vn admin stop --yes \
             --wait` first; contracts §3.6 S6)",
            o.socket.display()
        )));
    }
    if let Some(l) = &o.from_live
        && !l.is_dir()
    {
        return Err(BackupError::Usage(format!(
            "vn restore: --from-live {} is not a directory",
            l.display()
        )));
    }
    if !o.world.join(crate::world::CONFIG_FILE).is_file() {
        return Err(BackupError::Usage(format!(
            "vn restore: {} is not a world directory (no {})",
            o.world.display(),
            crate::world::CONFIG_FILE
        )));
    }
    Err(BackupError::Todo(TODO_RESTORE.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_named_paths_stay_in_data_backups() {
        let w = Path::new("/w");
        assert_eq!(
            archive_path(w, "2026-11-30.vnbak").unwrap(),
            PathBuf::from("/w/data/backups/2026-11-30.vnbak")
        );
        for bad in [
            "",
            "..",
            "../secrets/ca/intermediate.key.pem",
            "/etc/passwd",
            "a/b",
            "a\\b",
        ] {
            assert!(archive_path(w, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn secrets_without_encryption_are_refused_before_connecting() {
        let o = BackupOptions {
            world: PathBuf::from("/nonexistent"),
            socket: PathBuf::from("/nonexistent/mgmt.sock"),
            out: None,
            secrets: true,
            plugin_data: false,
            plaintext: true,
        };
        assert!(matches!(backup(&o), Err(BackupError::Usage(m)) if m.contains("--secrets")));
    }

    #[cfg(unix)]
    #[test]
    fn backup_against_todays_vn_mgmt_is_a_todo() {
        let live = crate::admin::tests::live::start();
        let o = BackupOptions {
            world: PathBuf::from("/nonexistent"),
            socket: live.path.clone(),
            out: None,
            secrets: false,
            plugin_data: false,
            plaintext: false,
        };
        assert!(matches!(backup(&o), Err(BackupError::Todo(m)) if m.contains("TODO(M2)")));
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_a_running_world_and_checks_its_inputs() {
        let tmp = crate::admin::tests::live::short_tempdir();
        let archive = tmp.path().join("b.vnbak");
        std::fs::write(&archive, b"x").unwrap();
        let world = tmp.path().join("w");
        std::fs::create_dir_all(&world).unwrap();
        std::fs::write(world.join(crate::world::CONFIG_FILE), "").unwrap();
        let live = crate::admin::tests::live::start();
        let mut o = RestoreOptions {
            from: Some(archive.clone()),
            world: world.clone(),
            socket: live.path.clone(),
            from_live: None,
        };
        assert!(matches!(restore(&o), Err(BackupError::Usage(m)) if m.contains("stopped world")));
        drop(live);
        o.socket = tmp.path().join("gone.sock");
        assert!(matches!(restore(&o), Err(BackupError::Todo(m)) if m.contains("TODO(M2)")));
        o.from = Some(tmp.path().join("missing.vnbak"));
        assert!(matches!(restore(&o), Err(BackupError::Usage(_))));
        o.from = Some(archive);
        o.from_live = Some(tmp.path().join("nope"));
        assert!(matches!(restore(&o), Err(BackupError::Usage(m)) if m.contains("--from-live")));
        o.from_live = None;
        o.from = None;
        assert!(matches!(restore(&o), Err(BackupError::Usage(_))));
    }
}
