// SPDX-License-Identifier: MIT OR Apache-2.0
//! The secrets directory (contracts rev 3 §5.7 "Secrets", B10; ADR-0001 rev 4 §4 I5 *Secrets*).
//!
//! ```text
//! <world>/secrets/            0700, owned by the world user
//!   ca/                       0700, one subdirectory per child (`cm`, `store`, `auth`, `ca`, `mgmt`, `edge`, ...)
//!     intermediate.key.pem    0600
//!   plugins/<id>/             0700, one per plugin (§5.7)
//! ```
//!
//! Rules enforced here (Unix; [`Enforcement::Strict`]):
//! - every directory is a real directory (not a symlink), owned by the effective uid, with no group/other bits;
//! - every secret file is a regular file opened without following a swapped path (lstat/fstat identity check),
//!   owned by the effective uid, mode 0600 (no group/other bits), and bounded in size before it is read;
//! - writes are atomic (`O_EXCL` temp file at 0600, fsync, rename, fsync of the directory);
//! - secrets are never taken from config, environment or argv (callers have no API for that).
//!
//! Per-child *identities* (distinct uids, Landlock rulesets, AppContainer SIDs; TD4) are applied by the supervisor
//! (`vn-server`), not here: this module only guarantees the on-disk modes and ownership.
//!
//! TODO(M2): Windows ACLs for `secrets\<child>\` granting only the child's SID (contracts §5.7, ADR-0001 §4 I5
//! *Windows*). Until then [`Enforcement::Strict`] refuses to run on non-Unix hosts.
//!
//! NOTE: `vn-auth` keeps a minimal copy of this logic because role crates may not depend on each other (B2); the
//! shared home is a core crate (see the crate-level NEEDS).

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

/// Child subdirectory of the `ca` core child (ADR-0001 §4 I5 process table).
pub const CHILD_CA: &str = "ca";
/// Every secret-holding child directory of the production layout (ADR-0001 rev 4 §4 I5 process table); plugin
/// hosts use [`SecretsDir::plugin`].
pub const KNOWN_CHILDREN: [&str; 8] = [
    "cm", "store", "auth", "ca", "mgmt", "edge", "front", "egress",
];
/// Longest child or plugin directory name.
pub const MAX_CHILD_NAME: usize = 32;
/// Longest secret file name.
pub const MAX_FILE_NAME: usize = 64;

/// How strictly permissions are enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// Production: refuse anything but the modes above; refuse hosts without an implementation (Windows until M2).
    Strict,
    /// Dev profile / tests on hosts without the Unix checks: create with best-effort modes, log a warning.
    DevUnchecked,
}

/// A secrets-directory operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretsError {
    /// I/O error on a path.
    #[error("{path}: {source}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        #[source]
        source: io::Error,
    },
    /// A directory or file has unsafe ownership or permissions.
    #[error("{path}: insecure: {reason}")]
    Insecure {
        /// The path.
        path: PathBuf,
        /// What is wrong.
        reason: &'static str,
    },
    /// A name is not a valid child, plugin or file name.
    #[error("invalid secret name {0:?}")]
    InvalidName(String),
    /// A secret file exceeds the caller's bound.
    #[error("{path}: larger than {max} bytes")]
    TooLarge {
        /// The path.
        path: PathBuf,
        /// The bound.
        max: usize,
    },
    /// Strict enforcement is not implemented on this platform yet.
    #[error(
        "strict secrets enforcement is not implemented on this platform (TODO(M2): Windows ACLs)"
    )]
    Unsupported,
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> SecretsError + '_ {
    move |source| SecretsError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The world's secrets root.
#[derive(Debug, Clone)]
pub struct SecretsDir {
    root: PathBuf,
    enforcement: Enforcement,
}

/// One child's (or plugin's) secrets subdirectory.
#[derive(Debug, Clone)]
pub struct ChildSecrets {
    dir: PathBuf,
    enforcement: Enforcement,
}

fn valid_component(name: &str, max: usize, allow_dot: bool) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    name.len() <= max
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes.all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || b == b'-'
                || b == b'_'
                || (allow_dot && b == b'.')
        })
        && !name.contains("..")
}

impl SecretsDir {
    /// Opens the secrets root, creating it (0700) if missing, and checks its ownership and mode.
    pub fn open_or_create(
        root: impl Into<PathBuf>,
        enforcement: Enforcement,
    ) -> Result<Self, SecretsError> {
        let root = root.into();
        ensure_private_dir(&root, enforcement)?;
        Ok(Self { root, enforcement })
    }

    /// The root path.
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// `secrets/<child>/`, created 0700 if missing.
    pub fn child(&self, child: &str) -> Result<ChildSecrets, SecretsError> {
        if !valid_component(child, MAX_CHILD_NAME, false) || child == "plugins" {
            return Err(SecretsError::InvalidName(child.to_owned()));
        }
        let dir = self.root.join(child);
        ensure_private_dir(&dir, self.enforcement)?;
        Ok(ChildSecrets {
            dir,
            enforcement: self.enforcement,
        })
    }

    /// `secrets/plugins/<id>/`, created 0700 if missing (§5.7).
    pub fn plugin(&self, id: &str) -> Result<ChildSecrets, SecretsError> {
        if !valid_component(id, MAX_CHILD_NAME, false) {
            return Err(SecretsError::InvalidName(id.to_owned()));
        }
        let plugins = self.root.join("plugins");
        ensure_private_dir(&plugins, self.enforcement)?;
        let dir = plugins.join(id);
        ensure_private_dir(&dir, self.enforcement)?;
        Ok(ChildSecrets {
            dir,
            enforcement: self.enforcement,
        })
    }
}

impl ChildSecrets {
    /// The directory path.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    fn file(&self, name: &str) -> Result<PathBuf, SecretsError> {
        if !valid_component(name, MAX_FILE_NAME, true) {
            return Err(SecretsError::InvalidName(name.to_owned()));
        }
        Ok(self.dir.join(name))
    }

    /// True if the secret file exists (no content checks).
    pub fn exists(&self, name: &str) -> Result<bool, SecretsError> {
        let path = self.file(name)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io_err(&path)(e)),
        }
    }

    /// Writes `bytes` atomically as a 0600 file, replacing any previous content.
    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<(), SecretsError> {
        let path = self.file(name)?;
        let mut suffix = [0u8; 8];
        fill_random(&mut suffix);
        let tmp = self.dir.join(format!(".{name}.tmp-{}", hex_lower(&suffix)));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let result = (|| {
            let mut f = opts.open(&tmp).map_err(io_err(&tmp))?;
            f.write_all(bytes).map_err(io_err(&tmp))?;
            f.sync_all().map_err(io_err(&tmp))?;
            drop(f);
            fs::rename(&tmp, &path).map_err(io_err(&path))?;
            sync_dir(&self.dir)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// Reads a secret file of at most `max_len` bytes after checking type, ownership and mode.
    pub fn read(&self, name: &str, max_len: usize) -> Result<Zeroizing<Vec<u8>>, SecretsError> {
        let path = self.file(name)?;
        let lmeta = fs::symlink_metadata(&path).map_err(io_err(&path))?;
        if !lmeta.file_type().is_file() {
            return Err(SecretsError::Insecure {
                path,
                reason: "not a regular file",
            });
        }
        let file = fs::File::open(&path).map_err(io_err(&path))?;
        let meta = file.metadata().map_err(io_err(&path))?;
        check_file(&path, &lmeta, &meta, self.enforcement)?;
        let max_u64 = u64::try_from(max_len).unwrap_or(u64::MAX);
        if meta.len() > max_u64 {
            return Err(SecretsError::TooLarge { path, max: max_len });
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(
            usize::try_from(meta.len()).unwrap_or(max_len).min(max_len),
        ));
        file.take(max_u64.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(io_err(&path))?;
        if buf.len() > max_len {
            return Err(SecretsError::TooLarge { path, max: max_len });
        }
        Ok(buf)
    }

    /// Reads a secret if it exists.
    pub fn read_optional(
        &self,
        name: &str,
        max_len: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretsError> {
        if self.exists(name)? {
            self.read(name, max_len).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Removes a secret file (key destruction after rotation, §5.7 T3). Missing files are not an error.
    pub fn remove(&self, name: &str) -> Result<(), SecretsError> {
        let path = self.file(name)?;
        match fs::remove_file(&path) {
            Ok(()) => sync_dir(&self.dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(&path)(e)),
        }
    }
}

pub(crate) fn fill_random(buf: &mut [u8]) {
    // ThreadRng is a CSPRNG reseeded from the OS; it never fails once constructed.
    rand::fill(buf);
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            if let Some(&c) = HEX.get(usize::from(nibble)) {
                s.push(char::from(c));
            }
        }
    }
    s
}

fn sync_dir(dir: &Path) -> Result<(), SecretsError> {
    #[cfg(unix)]
    {
        let d = fs::File::open(dir).map_err(io_err(dir))?;
        d.sync_all().map_err(io_err(dir))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(unix)]
fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(unix)]
fn ensure_private_dir(path: &Path, enforcement: Enforcement) -> Result<(), SecretsError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(path)
                .map_err(io_err(path))?;
            // umask can only remove bits; make the mode exact.
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(io_err(path))?;
        }
        Err(e) => return Err(io_err(path)(e)),
        Ok(_) => {}
    }
    let meta = fs::symlink_metadata(path).map_err(io_err(path))?;
    if enforcement == Enforcement::DevUnchecked {
        return Ok(());
    }
    if !meta.file_type().is_dir() {
        return Err(SecretsError::Insecure {
            path: path.to_path_buf(),
            reason: "not a directory (or a symlink)",
        });
    }
    if meta.uid() != euid() {
        return Err(SecretsError::Insecure {
            path: path.to_path_buf(),
            reason: "not owned by the effective user",
        });
    }
    if meta.mode() & 0o077 != 0 {
        return Err(SecretsError::Insecure {
            path: path.to_path_buf(),
            reason: "group or other permission bits set (want 0700)",
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_dir(path: &Path, enforcement: Enforcement) -> Result<(), SecretsError> {
    if enforcement == Enforcement::Strict {
        return Err(SecretsError::Unsupported);
    }
    tracing::warn!(path = %path.display(), "secrets directory without ACL enforcement (dev only; TODO(M2))");
    fs::create_dir_all(path).map_err(io_err(path))
}

#[cfg(unix)]
fn check_file(
    path: &Path,
    lmeta: &fs::Metadata,
    meta: &fs::Metadata,
    enforcement: Enforcement,
) -> Result<(), SecretsError> {
    use std::os::unix::fs::MetadataExt;
    if lmeta.dev() != meta.dev() || lmeta.ino() != meta.ino() {
        return Err(SecretsError::Insecure {
            path: path.to_path_buf(),
            reason: "file changed between lstat and open",
        });
    }
    if enforcement == Enforcement::DevUnchecked {
        return Ok(());
    }
    if meta.uid() != euid() {
        return Err(SecretsError::Insecure {
            path: path.to_path_buf(),
            reason: "not owned by the effective user",
        });
    }
    if meta.mode() & 0o077 != 0 {
        return Err(SecretsError::Insecure {
            path: path.to_path_buf(),
            reason: "group or other permission bits set (want 0600)",
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_file(
    _path: &Path,
    _lmeta: &fs::Metadata,
    _meta: &fs::Metadata,
    enforcement: Enforcement,
) -> Result<(), SecretsError> {
    if enforcement == Enforcement::Strict {
        return Err(SecretsError::Unsupported);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_util {
    use std::path::PathBuf;

    /// A unique scratch directory under the system temp dir, removed on drop.
    pub(crate) struct ScratchDir(pub PathBuf);

    impl ScratchDir {
        pub(crate) fn new(tag: &str) -> Self {
            let mut r = [0u8; 8];
            super::fill_random(&mut r);
            let p = std::env::temp_dir().join(format!(
                "vn-ca-test-{tag}-{}-{}",
                std::process::id(),
                super::hex_lower(&r)
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::test_util::ScratchDir;
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn layout_modes_and_round_trip() {
        let scratch = ScratchDir::new("secrets");
        let root = scratch.0.join("secrets");
        let s = SecretsDir::open_or_create(&root, Enforcement::Strict).unwrap();
        assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);
        let ca = s.child(CHILD_CA).unwrap();
        assert_eq!(fs::metadata(ca.path()).unwrap().mode() & 0o777, 0o700);
        ca.write("intermediate.key.pem", b"secret").unwrap();
        let f = ca.path().join("intermediate.key.pem");
        assert_eq!(fs::metadata(&f).unwrap().mode() & 0o777, 0o600);
        assert_eq!(&ca.read("intermediate.key.pem", 64).unwrap()[..], b"secret");
        // Overwrite is atomic and keeps 0600.
        ca.write("intermediate.key.pem", b"secret2").unwrap();
        assert_eq!(
            &ca.read("intermediate.key.pem", 64).unwrap()[..],
            b"secret2"
        );
        assert_eq!(fs::metadata(&f).unwrap().mode() & 0o777, 0o600);
        // Bounded reads.
        assert!(matches!(
            ca.read("intermediate.key.pem", 3),
            Err(SecretsError::TooLarge { .. })
        ));
        // Plugins get their own subdirectory.
        let p = s.plugin("acme-db").unwrap();
        assert!(p.path().ends_with("plugins/acme-db"));
        assert!(ca.read_optional("missing", 8).unwrap().is_none());
        ca.remove("intermediate.key.pem").unwrap();
        assert!(!ca.exists("intermediate.key.pem").unwrap());
    }

    #[test]
    fn refuses_loose_modes_and_symlinks() {
        let scratch = ScratchDir::new("loose");
        let root = scratch.0.join("secrets");
        let s = SecretsDir::open_or_create(&root, Enforcement::Strict).unwrap();
        let auth = s.child("auth").unwrap();
        fs::set_permissions(auth.path(), fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            s.child("auth"),
            Err(SecretsError::Insecure { .. })
        ));
        fs::set_permissions(auth.path(), fs::Permissions::from_mode(0o700)).unwrap();

        auth.write("k", b"x").unwrap();
        fs::set_permissions(auth.path().join("k"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            auth.read("k", 8),
            Err(SecretsError::Insecure { .. })
        ));

        std::os::unix::fs::symlink(auth.path().join("k"), auth.path().join("link")).unwrap();
        assert!(matches!(
            auth.read("link", 8),
            Err(SecretsError::Insecure { .. })
        ));
    }

    #[test]
    fn names_are_validated() {
        let scratch = ScratchDir::new("names");
        let s = SecretsDir::open_or_create(scratch.0.join("secrets"), Enforcement::Strict).unwrap();
        for bad in [
            "",
            "..",
            "../x",
            "a/b",
            "A",
            "plugins",
            "-x",
            &"a".repeat(40),
        ] {
            assert!(s.child(bad).is_err(), "{bad:?}");
        }
        let c = s.child("ca").unwrap();
        for bad in ["", "..", "a/b", "../../etc/passwd", ".hidden"] {
            assert!(c.write(bad, b"x").is_err(), "{bad:?}");
        }
    }
}
