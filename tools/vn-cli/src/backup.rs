// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn backup` and `vn restore` (contracts §3.6 S6, ADR-0008 §D6): the client side.
//!
//! The server side exists since wave 4b: the world's vn-mgmt serves `backup` (a signed `vnbak/1` archive written by
//! the store under `<world>/data/backups/`, `vn_server::backup`), and `vn-server restore --data-dir <world> --from
//! <archive> [--profile <p>]` restores an archive offline into a stopped world. So:
//!
//! - `vn backup` asks the running world's vn-mgmt for a `backup` ([`crate::admin::BackupRequest`], the shape vn-mgmt
//!   serves), then checks the archive the store wrote under `<world>/data/backups/` against the size and digest the
//!   store reported, and copies it to `--out` (`-` for stdout). Until age encryption exists (ADR-0008 §D10) the
//!   server writes plaintext archives only and refuses `--secrets`; a world whose vn-mgmt does not serve `backup`
//!   is reported as TODO(M2), exit 3.
//! - `vn restore` checks its preconditions (the archive is a regular file, the world is **stopped**, the world
//!   directory has its `world.toml`, and its `data/` is fresh: nothing but empty directories and `data/backups/`),
//!   then runs `vn-server restore`, found like `vn dev` finds it (`--server-bin`, `$VN_SERVER_BIN`, next to `vn`,
//!   `$PATH`). `--from-live` (ADR-0008 §D6: an old data directory whose marks also count) is checked and then
//!   reported as TODO(M2): `vn-server restore` does not take old data directories yet.

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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

const TODO_BACKUP: &str = "vn backup: not implemented by this world. TODO(M2): its vn-mgmt does not serve `backup` \
                           (a vn-server older than wave 4b; ADR-0008 §D6); the client side is ready";
const TODO_FROM_LIVE: &str = "vn restore --from-live: not implemented yet. TODO(M2): `vn-server restore` does not \
                              take an old data directory's high-water marks yet (ADR-0008 §D6; the store's \
                              RestorePlan has the field); the preconditions above were checked and nothing was \
                              changed. Restore without --from-live into fresh data directories";

/// `vn backup`.
pub fn backup(o: &BackupOptions) -> Result<String, BackupError> {
    if o.secrets && o.plaintext {
        return Err(BackupError::Usage(
            "vn backup: --secrets is refused without encryption (ADR-0008 §D6); drop --plaintext"
                .to_owned(),
        ));
    }
    let mut a = admin::Admin::connect(&o.socket).map_err(|e| match e {
        AdminError::Unsupported(m) => BackupError::Todo(format!("vn backup: {m}")),
        e => BackupError::Failed(format!("vn backup: {e}")),
    })?;
    let req = BackupRequest {
        secrets: o.secrets,
        plugin_data: o.plugin_data,
        plaintext: o.plaintext,
    };
    let r: BackupOutcome = match a.backup(&req) {
        Ok(r) => r,
        Err(AdminError::NotServed(_)) => {
            return Err(BackupError::Todo(TODO_BACKUP.to_owned()));
        }
        Err(AdminError::Unsupported(m)) => {
            return Err(BackupError::Todo(format!("vn backup: {m}")));
        }
        Err(e @ AdminError::Server(_)) if !o.plaintext && e.to_string().contains("plaintext") => {
            return Err(BackupError::Failed(format!(
                "vn backup: {e} (until age encryption exists, ADR-0008 §D10, `vn backup --plaintext` writes an \
                 unencrypted archive: keep it as private as the world's data)"
            )));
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
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            // The archive holds the world's personal data: the copy is as private as the store's own (0600).
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut f = opts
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
    /// Profile passed to `vn-server restore` (default: the world's).
    pub profile: Option<String>,
    /// Explicit `vn-server` binary (else `$VN_SERVER_BIN`, next to `vn`, `$PATH`).
    pub server_bin: Option<PathBuf>,
}

/// Entries of `data/` that may hold files at restore time: the archives themselves.
const RESTORE_KEEPS: &str = "backups";

/// The first entry that makes `<world>/data` not fresh: anything but empty directories and `data/backups/` (what
/// `vn world init` creates, plus the archives). A missing `data/` is fresh.
fn first_stale_entry(data: &Path) -> Result<Option<PathBuf>, String> {
    let rd = match std::fs::read_dir(data) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", data.display())),
    };
    for entry in rd {
        let entry = entry.map_err(|e| format!("{}: {e}", data.display()))?;
        let path = entry.path();
        let ty = entry
            .file_type()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if ty.is_dir() && entry.file_name() == RESTORE_KEEPS {
            continue;
        }
        if !ty.is_dir() {
            return Ok(Some(path));
        }
        let mut inner = std::fs::read_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(first) = inner.next() {
            let first = first.map_err(|e| format!("{}: {e}", path.display()))?;
            return Ok(Some(first.path()));
        }
    }
    Ok(None)
}

/// The arguments passed to `vn-server`.
#[must_use]
pub fn restore_server_args(world: &Path, from: &Path, profile: Option<&str>) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec![
        "restore".into(),
        "--data-dir".into(),
        world.as_os_str().to_owned(),
        "--from".into(),
        from.as_os_str().to_owned(),
    ];
    if let Some(p) = profile {
        a.push("--profile".into());
        a.push(p.into());
    }
    a
}

/// `vn restore`: preconditions, then `vn-server restore`.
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
    let data = o.world.join("data");
    match first_stale_entry(&data) {
        Ok(None) => {}
        Ok(Some(p)) => {
            return Err(BackupError::Usage(format!(
                "vn restore: {} is not fresh ({} exists): restore runs into fresh data directories (ADR-0008 §D6). \
                 Move the old data directory aside first (it keeps the world's state if the restore is not what you \
                 wanted); only empty directories and data/{RESTORE_KEEPS}/ may stay",
                data.display(),
                p.display()
            )));
        }
        Err(e) => return Err(BackupError::Failed(format!("vn restore: {e}"))),
    }
    if o.from_live.is_some() {
        return Err(BackupError::Todo(TODO_FROM_LIVE.to_owned()));
    }
    let exe = std::env::current_exe().ok();
    let env_bin = std::env::var("VN_SERVER_BIN").ok();
    let path_var = std::env::var("PATH").ok();
    let cands = crate::dev::candidates(
        o.server_bin.as_deref(),
        env_bin.as_deref(),
        exe.as_deref(),
        path_var.as_deref(),
    );
    let Some(bin) = crate::dev::locate(&cands) else {
        return Err(BackupError::Failed(format!(
            "vn restore: vn-server was not found (tried {}); pass --server-bin or set VN_SERVER_BIN",
            cands
                .iter()
                .take(3)
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    };
    run_server_restore(&bin, &o.world, from, o.profile.as_deref())
}

/// Runs `bin restore ...`: its log goes to our stderr, its summary line (stdout) is returned.
fn run_server_restore(
    bin: &Path,
    world: &Path,
    from: &Path,
    profile: Option<&str>,
) -> Result<String, BackupError> {
    let out = Command::new(bin)
        .args(restore_server_args(world, from, profile))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| {
            BackupError::Failed(format!("vn restore: cannot start {}: {e}", bin.display()))
        })?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let summary = stdout.trim();
    match out.status.code() {
        Some(0) => Ok(if summary.is_empty() {
            "restored; start the world normally".to_owned()
        } else {
            summary.to_owned()
        }),
        Some(2) => Err(BackupError::Usage(format!(
            "vn restore: {} refused the restore (exit code 2; its message is above)",
            bin.display()
        ))),
        code => Err(BackupError::Failed(format!(
            "vn restore: {} restore failed ({}; its message is above). The data directory may hold a partial \
             restore: move it aside before retrying",
            bin.display(),
            code.map_or_else(|| format!("{}", out.status), |c| format!("exit code {c}"))
        ))),
    }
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

    #[test]
    fn restore_runs_vn_server_restore_with_the_world_and_the_archive() {
        assert_eq!(
            restore_server_args(Path::new("/w"), Path::new("/b/x.vnbak"), None),
            ["restore", "--data-dir", "/w", "--from", "/b/x.vnbak"].map(OsString::from)
        );
        assert_eq!(
            restore_server_args(Path::new("w"), Path::new("x.vnbak"), Some("dev")),
            [
                "restore",
                "--data-dir",
                "w",
                "--from",
                "x.vnbak",
                "--profile",
                "dev"
            ]
            .map(OsString::from)
        );
    }

    #[test]
    fn fresh_data_holds_only_empty_directories_and_backups() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        assert_eq!(first_stale_entry(&data), Ok(None), "missing data/ is fresh");
        for d in crate::world::DATA_DIRS {
            std::fs::create_dir_all(data.join(d)).unwrap();
        }
        std::fs::write(data.join("backups/vnbak-1.vnbak"), b"x").unwrap();
        assert_eq!(first_stale_entry(&data), Ok(None), "a new world's data/");
        std::fs::write(data.join("store/p00"), b"x").unwrap();
        assert_eq!(first_stale_entry(&data), Ok(Some(data.join("store/p00"))));
        std::fs::remove_file(data.join("store/p00")).unwrap();
        std::fs::write(data.join("replica"), b"x").unwrap();
        assert_eq!(first_stale_entry(&data), Ok(Some(data.join("replica"))));
    }

    /// A world directory with `world.toml` under a short temp dir, plus an archive next to it.
    #[cfg(unix)]
    fn stopped_world() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = crate::admin::tests::live::short_tempdir();
        let archive = tmp.path().join("b.vnbak");
        std::fs::write(&archive, b"x").unwrap();
        let world = tmp.path().join("w");
        std::fs::create_dir_all(&world).unwrap();
        std::fs::write(world.join(crate::world::CONFIG_FILE), "").unwrap();
        (tmp, world, archive)
    }

    /// A fake `vn-server` that records its arguments and exits with `code`.
    #[cfg(unix)]
    fn fake_server(dir: &Path, code: u8, stdout: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("vn-server");
        let args = dir.join("args");
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '{}'\nprintf '%s\\n' '{stdout}'\nexit {code}\n",
                args.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_a_running_world_and_checks_its_inputs() {
        let (tmp, world, archive) = stopped_world();
        let live = crate::admin::tests::live::start();
        let bin = fake_server(tmp.path(), 0, "restored: 0 cells");
        let mut o = RestoreOptions {
            from: Some(archive.clone()),
            world: world.clone(),
            socket: live.path.clone(),
            from_live: None,
            profile: None,
            server_bin: Some(bin),
        };
        assert!(matches!(restore(&o), Err(BackupError::Usage(m)) if m.contains("stopped world")));
        drop(live);
        o.socket = tmp.path().join("gone.sock");
        o.from = Some(tmp.path().join("missing.vnbak"));
        assert!(matches!(restore(&o), Err(BackupError::Usage(_))));
        o.from = Some(archive.clone());
        o.from_live = Some(tmp.path().join("nope"));
        assert!(matches!(restore(&o), Err(BackupError::Usage(m)) if m.contains("--from-live")));
        // An existing --from-live directory passes the checks but is not served by vn-server restore yet.
        o.from_live = Some(tmp.path().to_path_buf());
        assert!(matches!(restore(&o), Err(BackupError::Todo(m)) if m.contains("--from-live")));
        o.from_live = None;
        o.world = tmp.path().join("not-a-world");
        assert!(matches!(restore(&o), Err(BackupError::Usage(m)) if m.contains("world.toml")));
        o.world = world;
        o.from = None;
        assert!(matches!(restore(&o), Err(BackupError::Usage(_))));
        // None of the refusals ran vn-server.
        assert!(!tmp.path().join("args").exists());
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_a_data_directory_that_is_not_fresh_without_running_vn_server() {
        let (tmp, world, archive) = stopped_world();
        let bin = fake_server(tmp.path(), 0, "restored: 0 cells");
        std::fs::create_dir_all(world.join("data/store")).unwrap();
        std::fs::write(world.join("data/store/p00.ckpt"), b"state").unwrap();
        let o = RestoreOptions {
            from: Some(archive),
            world: world.clone(),
            socket: tmp.path().join("gone.sock"),
            from_live: None,
            profile: None,
            server_bin: Some(bin),
        };
        assert!(
            matches!(restore(&o), Err(BackupError::Usage(m)) if m.contains("not fresh") && m.contains("p00.ckpt"))
        );
        assert!(!tmp.path().join("args").exists());
    }

    #[cfg(unix)]
    #[test]
    fn restore_runs_vn_server_restore_on_a_stopped_world_and_reports_its_summary() {
        let (tmp, world, archive) = stopped_world();
        // A new world's data/ (empty directories) with the archive inside data/backups/ is fresh.
        for d in crate::world::DATA_DIRS {
            std::fs::create_dir_all(world.join("data").join(d)).unwrap();
        }
        let inside = world.join("data/backups/vnbak-w-1.vnbak");
        std::fs::rename(&archive, &inside).unwrap();
        let bin = fake_server(
            tmp.path(),
            0,
            "restored: 3 cells, snapshot 5 ms, SessionId floor 9; start the world normally",
        );
        let o = RestoreOptions {
            from: Some(inside.clone()),
            world: world.clone(),
            socket: tmp.path().join("gone.sock"),
            from_live: None,
            profile: Some("dev".into()),
            server_bin: Some(bin.clone()),
        };
        assert_eq!(
            restore(&o),
            Ok(
                "restored: 3 cells, snapshot 5 ms, SessionId floor 9; start the world normally"
                    .to_owned()
            )
        );
        let args = std::fs::read_to_string(tmp.path().join("args")).unwrap();
        let want: Vec<String> = restore_server_args(&world, &inside, Some("dev"))
            .into_iter()
            .map(|s| s.into_string().unwrap())
            .collect();
        assert_eq!(args.lines().collect::<Vec<_>>(), want);
        // vn-server's exit codes: 2 is a refusal (usage), anything else a failure.
        let bin = fake_server(tmp.path(), 2, "");
        let o2 = RestoreOptions {
            server_bin: Some(bin),
            ..o.clone()
        };
        assert!(matches!(restore(&o2), Err(BackupError::Usage(m)) if m.contains("exit code 2")));
        let bin = fake_server(tmp.path(), 1, "");
        let o1 = RestoreOptions {
            server_bin: Some(bin),
            ..o
        };
        assert!(matches!(restore(&o1), Err(BackupError::Failed(m)) if m.contains("exit code 1")));
    }

    #[test]
    fn restore_without_a_vn_server_binary_is_a_clear_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let world = tmp.path().join("w");
        std::fs::create_dir_all(&world).unwrap();
        std::fs::write(world.join(crate::world::CONFIG_FILE), "").unwrap();
        let archive = tmp.path().join("b.vnbak");
        std::fs::write(&archive, b"x").unwrap();
        let o = RestoreOptions {
            from: Some(archive),
            world,
            socket: tmp.path().join("gone.sock"),
            from_live: None,
            profile: None,
            server_bin: Some(tmp.path().join("no-such-vn-server")),
        };
        assert!(
            matches!(restore(&o), Err(BackupError::Failed(m)) if m.contains("vn-server was not found"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn backup_against_a_world_that_does_not_serve_backup_is_a_todo() {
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

    /// `vn backup` against a vn-mgmt that serves `backup` (the fake store writes the archive under the world's
    /// `data/backups/`): the archive is checked against the reported size and digest and copied to `--out`.
    #[cfg(unix)]
    #[test]
    fn backup_copies_the_archive_the_world_wrote_after_checking_its_digest() {
        let live = crate::admin::tests::live::start_with_backup();
        let world = live.world.clone();
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("copy.vnbak");
        let mut o = BackupOptions {
            world: world.clone(),
            socket: live.path.clone(),
            out: Some(out.clone()),
            secrets: false,
            plugin_data: false,
            plaintext: true,
        };
        let msg = backup(&o).unwrap();
        assert!(msg.contains("vnbak-fake-1.vnbak"), "{msg}");
        assert_eq!(
            std::fs::read(&out).unwrap(),
            crate::admin::tests::live::FAKE_ARCHIVE
        );
        // The copy is private (the archive holds personal data), whatever the umask.
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }
        // --out never overwrites.
        assert!(matches!(backup(&o), Err(BackupError::Failed(m)) if m.contains("copy.vnbak")));
        // Without --plaintext the world refuses (no encryption yet) and the hint names the flag.
        o.plaintext = false;
        o.out = None;
        assert!(
            matches!(backup(&o), Err(BackupError::Failed(m)) if m.contains("bad_args") && m.contains("--plaintext"))
        );
        // An archive that does not match the reported digest is refused.
        o.plaintext = true;
        *live.backend.tamper.lock().unwrap() = true;
        assert!(matches!(backup(&o), Err(BackupError::Failed(m)) if m.contains("digest")));
    }
}
