// SPDX-License-Identifier: MIT OR Apache-2.0
//! The local asset cache: content-addressed, verified on every read.
//!
//! Layout under the host-given directory: `sha256/<64 hex>` per blob and per manifest envelope (an envelope is stored
//! under its *payload* digest and re-verified on every use, so a stored envelope never bypasses the signature check).
//! File names come only from digests, never from manifest paths, so a hostile manifest cannot name a file outside the
//! cache. Writes go to a unique temporary file and are renamed into place; a read whose bytes do not hash to the
//! name is a corrupt or tampered entry: it is deleted and the caller downloads again. The cache is bounded
//! ([`DEFAULT_MAX_BYTES`]): after a write, the oldest entries (by modification time) are removed until it fits.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::assets::verify::{hex, sha256};

/// Default cache size [INVENTED].
pub const DEFAULT_MAX_BYTES: u64 = 1 << 30;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Why the cache could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheError(pub String);

/// A cache directory.
#[derive(Debug, Clone)]
pub struct AssetCache {
    dir: PathBuf,
    max_bytes: u64,
}

/// What a lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// Verified bytes.
    Hit(Vec<u8>),
    /// Not cached.
    Miss,
    /// Cached bytes did not match their name; the entry was removed.
    Corrupt,
}

impl AssetCache {
    /// Open (creating it if needed) a cache rooted at `dir`, owner-only on Unix.
    pub fn open(dir: &Path, max_bytes: u64) -> Result<AssetCache, CacheError> {
        let d = dir.join("sha256");
        fs::create_dir_all(&d).map_err(|e| CacheError(format!("{}: {e}", d.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for p in [dir, d.as_path()] {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
            }
        }
        Ok(AssetCache {
            dir: d,
            max_bytes: max_bytes.max(1),
        })
    }

    fn path(&self, digest: &[u8; 32]) -> PathBuf {
        self.dir.join(hex(digest))
    }

    /// Look up `digest`. For blobs `verify_name` is true (the bytes must hash to the name); manifest envelopes are
    /// named by their payload digest and verified by the caller.
    pub fn get(&self, digest: &[u8; 32], verify_name: bool, max: u64) -> Lookup {
        let p = self.path(digest);
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => return Lookup::Miss,
        };
        if !meta.is_file() || meta.len() > max {
            let _ = fs::remove_file(&p);
            return Lookup::Corrupt;
        }
        let Ok(bytes) = fs::read(&p) else {
            return Lookup::Miss;
        };
        if verify_name && &sha256(&bytes) != digest {
            let _ = fs::remove_file(&p);
            return Lookup::Corrupt;
        }
        Lookup::Hit(bytes)
    }

    /// Remove an entry (a stored envelope that no longer verifies).
    pub fn remove(&self, digest: &[u8; 32]) {
        let _ = fs::remove_file(self.path(digest));
    }

    /// Store `bytes` under `digest` (atomically), then prune to the size cap.
    pub fn put(&self, digest: &[u8; 32], bytes: &[u8]) -> Result<(), CacheError> {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .dir
            .join(format!(".tmp-{}-{}-{n}", hex(digest), std::process::id()));
        let res = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, self.path(digest))
        })();
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(CacheError(e.to_string()));
        }
        self.prune();
        Ok(())
    }

    /// Remove the oldest entries until the cache fits its cap.
    pub fn prune(&self) {
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return;
        };
        let mut entries: Vec<(std::time::SystemTime, u64, PathBuf)> = rd
            .filter_map(Result::ok)
            .filter_map(|e| {
                let m = e.metadata().ok()?;
                m.is_file().then(|| {
                    (
                        m.modified().unwrap_or(std::time::UNIX_EPOCH),
                        m.len(),
                        e.path(),
                    )
                })
            })
            .collect();
        let mut total: u64 = entries.iter().fold(0u64, |a, e| a.saturating_add(e.1));
        if total <= self.max_bytes {
            return;
        }
        entries.sort();
        for (_, len, p) in entries {
            if total <= self.max_bytes {
                break;
            }
            if fs::remove_file(&p).is_ok() {
                total = total.saturating_sub(len);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vn-client-cache-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn verified_reads_and_corruption() {
        let d = dir("verify");
        let c = AssetCache::open(&d, DEFAULT_MAX_BYTES).unwrap();
        let body = b"print('hi')";
        let digest = sha256(body);
        assert_eq!(c.get(&digest, true, 1024), Lookup::Miss);
        c.put(&digest, body).unwrap();
        assert_eq!(c.get(&digest, true, 1024), Lookup::Hit(body.to_vec()));
        // Tamper with the stored bytes: the read refuses and removes the entry.
        fs::write(c.path(&digest), b"print('pwned')").unwrap();
        assert_eq!(c.get(&digest, true, 1024), Lookup::Corrupt);
        assert_eq!(c.get(&digest, true, 1024), Lookup::Miss);
        // Oversized entries are refused too.
        c.put(&digest, body).unwrap();
        assert_eq!(c.get(&digest, true, 4), Lookup::Corrupt);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn prunes_to_the_cap() {
        let d = dir("prune");
        let c = AssetCache::open(&d, 25).unwrap();
        for i in 0..5u8 {
            let body = [i; 10];
            c.put(&sha256(&body), &body).unwrap();
        }
        let total: u64 = fs::read_dir(d.join("sha256"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.metadata().unwrap().len())
            .sum();
        assert!(total <= 25, "{total}");
        let _ = fs::remove_dir_all(&d);
    }
}
