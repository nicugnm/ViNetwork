// SPDX-License-Identifier: MIT OR Apache-2.0
//! `secrets/auth/` (contracts rev 3 §5.7 *Secrets*; ADR-0001 rev 4 §4 I5: `auth` reads only `secrets/auth/`).
//!
//! Minimal copy of `vn-ca`'s secrets-directory rules, because role crates may not depend on each other (B2): the
//! directory is 0700 and owned by the effective uid, key files are 0600 regular files, written atomically and read
//! with an lstat/fstat identity check and a size bound. Only persisted keys live here (`k_pid`; the resume-ticket
//! key from M2); token and route keys are generated per boot (§5.7).
//!
//! TODO(M2): Windows ACLs (only `Enforcement::DevUnchecked` works off Unix until then).

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::keys::{KEY_BYTES, Key, KeyGeneration, Purpose, RngError, os_random};

/// File holding `k_pid` (ADR-0008 §D3).
pub const K_PID_FILE: &str = "k_pid";

/// How strictly permissions are enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// Production.
    Strict,
    /// Dev/tests on hosts without the Unix checks.
    DevUnchecked,
}

/// A secrets operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretsError {
    /// I/O error.
    #[error("{path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Error.
        #[source]
        source: io::Error,
    },
    /// Unsafe ownership, mode or file type.
    #[error("{path}: insecure: {reason}")]
    Insecure {
        /// Path.
        path: PathBuf,
        /// Reason.
        reason: &'static str,
    },
    /// The key file has the wrong size.
    #[error("{0}: key file must be exactly 32 bytes")]
    BadKey(PathBuf),
    /// Strict enforcement is not implemented on this platform.
    #[error("strict secrets enforcement is not implemented on this platform (TODO(M2))")]
    Unsupported,
    /// RNG failure.
    #[error(transparent)]
    Rng(#[from] RngError),
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> SecretsError + '_ {
    move |source| SecretsError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// `secrets/auth/`.
#[derive(Debug, Clone)]
pub struct AuthSecrets {
    dir: PathBuf,
    enforcement: Enforcement,
}

impl AuthSecrets {
    /// Opens (creating 0700) the directory and checks it.
    pub fn open(dir: impl Into<PathBuf>, enforcement: Enforcement) -> Result<Self, SecretsError> {
        let dir = dir.into();
        ensure_private_dir(&dir, enforcement)?;
        Ok(Self { dir, enforcement })
    }

    /// Loads a 32-byte key, creating it from the OS CSPRNG on first use.
    pub fn load_or_create_key<P: Purpose>(&self, name: &str) -> Result<Key<P>, SecretsError> {
        let path = self.dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let bytes = self.read_bounded(&path, KEY_BYTES)?;
                let arr: [u8; KEY_BYTES] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| SecretsError::BadKey(path.clone()))?;
                Ok(Key::from_bytes(arr, KeyGeneration(1)))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut k = Zeroizing::new([0u8; KEY_BYTES]);
                os_random(&mut k[..])?;
                self.write_atomic(name, &k[..])?;
                tracing::info!(file = name, "generated persisted auth key");
                Ok(Key::from_bytes(*k, KeyGeneration(1)))
            }
            Err(e) => Err(io_err(&path)(e)),
        }
    }

    fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), SecretsError> {
        let path = self.dir.join(name);
        let mut suffix = [0u8; 8];
        os_random(&mut suffix)?;
        let tmp = self
            .dir
            .join(format!(".{name}.tmp-{:016x}", u64::from_le_bytes(suffix)));
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let r = (|| {
            let mut f = o.open(&tmp).map_err(io_err(&tmp))?;
            f.write_all(bytes).map_err(io_err(&tmp))?;
            f.sync_all().map_err(io_err(&tmp))?;
            drop(f);
            fs::rename(&tmp, &path).map_err(io_err(&path))?;
            #[cfg(unix)]
            fs::File::open(&self.dir)
                .and_then(|d| d.sync_all())
                .map_err(io_err(&self.dir))?;
            Ok(())
        })();
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        r
    }

    fn read_bounded(&self, path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>, SecretsError> {
        let lmeta = fs::symlink_metadata(path).map_err(io_err(path))?;
        if !lmeta.file_type().is_file() {
            return Err(SecretsError::Insecure {
                path: path.to_path_buf(),
                reason: "not a regular file",
            });
        }
        let f = fs::File::open(path).map_err(io_err(path))?;
        let meta = f.metadata().map_err(io_err(path))?;
        check_file(path, &lmeta, &meta, self.enforcement)?;
        let max64 = u64::try_from(max).unwrap_or(u64::MAX);
        if meta.len() > max64 {
            return Err(SecretsError::BadKey(path.to_path_buf()));
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(max));
        f.take(max64.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(io_err(path))?;
        Ok(buf)
    }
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
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(io_err(path))?;
        }
        Err(e) => return Err(io_err(path)(e)),
        Ok(_) => {}
    }
    if enforcement == Enforcement::DevUnchecked {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path).map_err(io_err(path))?;
    let reason = if !meta.file_type().is_dir() {
        Some("not a directory (or a symlink)")
    } else if meta.uid() != euid() {
        Some("not owned by the effective user")
    } else if meta.mode() & 0o077 != 0 {
        Some("group or other permission bits set (want 0700)")
    } else {
        None
    };
    match reason {
        Some(reason) => Err(SecretsError::Insecure {
            path: path.to_path_buf(),
            reason,
        }),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn ensure_private_dir(path: &Path, enforcement: Enforcement) -> Result<(), SecretsError> {
    if enforcement == Enforcement::Strict {
        return Err(SecretsError::Unsupported);
    }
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
    let reason = if lmeta.dev() != meta.dev() || lmeta.ino() != meta.ino() {
        Some("file changed between lstat and open")
    } else if enforcement == Enforcement::DevUnchecked {
        None
    } else if meta.uid() != euid() {
        Some("not owned by the effective user")
    } else if meta.mode() & 0o077 != 0 {
        Some("group or other permission bits set (want 0600)")
    } else {
        None
    };
    match reason {
        Some(reason) => Err(SecretsError::Insecure {
            path: path.to_path_buf(),
            reason,
        }),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn check_file(
    _: &Path,
    _: &fs::Metadata,
    _: &fs::Metadata,
    enforcement: Enforcement,
) -> Result<(), SecretsError> {
    if enforcement == Enforcement::Strict {
        return Err(SecretsError::Unsupported);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::keys::PlayerIdKey;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn scratch(tag: &str) -> PathBuf {
        let mut r = [0u8; 8];
        os_random(&mut r).unwrap();
        std::env::temp_dir().join(format!(
            "vn-auth-test-{tag}-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(r)
        ))
    }

    #[test]
    fn k_pid_persists_with_strict_modes() {
        let root = scratch("kpid");
        let dir = root.join("secrets").join("auth");
        let s = AuthSecrets::open(&dir, Enforcement::Strict).unwrap();
        let k1 = s.load_or_create_key::<PlayerIdKey>(K_PID_FILE).unwrap();
        let k2 = s.load_or_create_key::<PlayerIdKey>(K_PID_FILE).unwrap();
        assert_eq!(
            *k1.export(),
            *k2.export(),
            "world-lifetime key survives restarts"
        );
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(dir.join(K_PID_FILE)).unwrap().mode() & 0o777,
            0o600
        );
        fs::set_permissions(dir.join(K_PID_FILE), fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            s.load_or_create_key::<PlayerIdKey>(K_PID_FILE),
            Err(SecretsError::Insecure { .. })
        ));
        fs::set_permissions(dir.join(K_PID_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(dir.join(K_PID_FILE), b"short").unwrap();
        assert!(matches!(
            s.load_or_create_key::<PlayerIdKey>(K_PID_FILE),
            Err(SecretsError::BadKey(_))
        ));
        let _ = fs::remove_dir_all(&root);
    }
}
