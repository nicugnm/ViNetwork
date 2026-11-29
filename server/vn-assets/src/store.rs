// SPDX-License-Identifier: MIT OR Apache-2.0
//! The content-addressed store on disk.
//!
//! ```text
//! <root>/blobs/<hex[0..2]>/<hex>            one file per blob, named by its SHA-256
//! <root>/manifests/<hex[0..2]>/<hex>.dsse   one canonical DSSE envelope per manifest, named by its payload digest
//! <root>/tmp/                               writes in progress (removed on open)
//! <root>/quarantine/                        blobs and envelopes that failed verification (never deleted here)
//! ```
//!
//! **Integrity rules.** A write lands under its digest only after the bytes hashed to it, were fsynced and renamed
//! (and the directory fsynced on Unix), so a crash leaves either nothing or a whole file. A read hashes every byte
//! before returning it; a mismatch moves the file to `quarantine/`, raises `supply.signature_fail` and is never served.
//! A manifest becomes servable only through [`AssetStore::ingest_manifest`], which verifies its envelope against the
//! trusted keys and every listed blob against its digest and size; reads re-verify the envelope.
//!
//! The root is `[INVENTED]` `<world>/assets/`, owned by the `assets` child identity and outside `data/` (which edge
//! children cannot read, ADR-0008 §D1). Only regular files are read (symlinks and special files are refused); a
//! writer with access to the root can still race a swap between the check and the open, which content addressing
//! turns into a refusal, never into serving other bytes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::digest::{Digest, Hasher};
use crate::limits::AssetLimits;
use crate::manifest::{ManifestError, SignedManifest, TrustedKeys, verify_envelope};
use crate::security;

/// A store operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// No such blob or manifest.
    #[error("not found")]
    NotFound,
    /// The bytes do not hash to the digest they were stored or offered under.
    #[error("integrity failure: {0}")]
    Corrupt(&'static str),
    /// Larger than the cap.
    #[error("too large")]
    TooLarge,
    /// The manifest was refused.
    #[error("manifest: {0}")]
    Manifest(#[from] ManifestError),
    /// A manifest lists a blob that is missing or does not match its size.
    #[error("manifest lists a missing or mismatched blob {0}")]
    MissingBlob(Digest),
    /// I/O failed.
    #[error("io: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Blob,
    Manifest,
}

/// What [`AssetStore::retain`] removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Manifests removed.
    pub manifests: usize,
    /// Blobs removed.
    pub blobs: usize,
}

/// The on-disk store.
#[derive(Debug)]
pub struct AssetStore {
    root: PathBuf,
    limits: AssetLimits,
    trusted: RwLock<TrustedKeys>,
    seq: AtomicU64,
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    // Unix: fsync the directory so the rename is durable. Windows cannot open directories as files; NTFS journals
    // the rename itself [ASSUMED], so this is a no-op there.
    if cfg!(unix) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

impl AssetStore {
    /// Opens (creating) a store under `root`, trusting `trusted` manifest keys.
    pub fn open(
        root: impl Into<PathBuf>,
        limits: AssetLimits,
        trusted: TrustedKeys,
    ) -> Result<Self, StoreError> {
        let root = root.into();
        for d in ["blobs", "manifests", "tmp", "quarantine"] {
            fs::create_dir_all(root.join(d))?;
        }
        // Writes that were in progress at a crash never reached their final name.
        for e in fs::read_dir(root.join("tmp"))? {
            let p = e?.path();
            if let Err(err) = fs::remove_file(&p) {
                tracing::warn!(path = %p.display(), error = %err, "could not remove a stale temporary asset file");
            }
        }
        tracing::info!(root = %root.display(), "asset store opened");
        Ok(Self {
            root,
            limits,
            trusted: RwLock::new(trusted),
            seq: AtomicU64::new(0),
        })
    }

    /// The limits.
    pub fn limits(&self) -> &AssetLimits {
        &self.limits
    }

    /// Replaces the trusted keys (key rotation from world config). Manifests no key verifies stop being served.
    pub fn set_trusted(&self, trusted: TrustedKeys) {
        *self.trusted.write().unwrap_or_else(PoisonError::into_inner) = trusted;
    }

    fn trusted(&self) -> TrustedKeys {
        self.trusted
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn path_of(&self, kind: Kind, d: &Digest) -> PathBuf {
        let hex = d.hex();
        let fan = hex.get(..2).unwrap_or("00").to_owned();
        match kind {
            Kind::Blob => self.root.join("blobs").join(fan).join(hex),
            Kind::Manifest => self
                .root
                .join("manifests")
                .join(fan)
                .join(format!("{hex}.dsse")),
        }
    }

    fn write_atomic(&self, kind: Kind, d: &Digest, bytes: &[u8]) -> Result<(), StoreError> {
        let dest = self.path_of(kind, d);
        let dir = dest
            .parent()
            .ok_or(StoreError::Corrupt("path"))?
            .to_path_buf();
        fs::create_dir_all(&dir)?;
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .root
            .join("tmp")
            .join(format!("{}.{}.{n}", d.hex(), std::process::id()));
        let result = (|| -> io::Result<()> {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &dest)?;
            sync_dir(&dir)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        Ok(result?)
    }

    /// Reads a regular file of at most `max` bytes.
    fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, StoreError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(StoreError::NotFound),
            Err(e) => return Err(e.into()),
        };
        if !meta.file_type().is_file() {
            return Err(StoreError::Corrupt("not a regular file"));
        }
        if meta.len() > max {
            return Err(StoreError::TooLarge);
        }
        let f = File::open(path)?;
        if !f.metadata()?.is_file() {
            return Err(StoreError::Corrupt("not a regular file"));
        }
        let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        f.take(max.saturating_add(1)).read_to_end(&mut buf)?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max {
            return Err(StoreError::TooLarge);
        }
        Ok(buf)
    }

    fn quarantine(&self, kind: Kind, d: &Digest, rule: &'static str, why: &dyn std::fmt::Display) {
        let from = self.path_of(kind, d);
        let to = self
            .root
            .join("quarantine")
            .join(format!("{}.{}", d.hex(), unix_ms()));
        let action = match fs::rename(&from, &to) {
            Ok(()) => "quarantine",
            Err(_) => "refuse",
        };
        security::integrity_failed(rule, action, Some(d), why);
    }

    /// Stores `bytes` under their digest (idempotent; a corrupt existing copy is replaced).
    pub fn put_blob(&self, bytes: &[u8]) -> Result<Digest, StoreError> {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > self.limits.max_blob {
            return Err(StoreError::TooLarge);
        }
        let d = Digest::of(bytes);
        if self.blob_ok(&d) {
            return Ok(d);
        }
        self.write_atomic(Kind::Blob, &d, bytes)?;
        tracing::debug!(digest = %d, bytes = bytes.len(), "blob stored");
        Ok(d)
    }

    /// Stores `bytes`, refusing them unless they hash to `expected` (uploads that name their digest).
    pub fn put_blob_expect(&self, expected: &Digest, bytes: &[u8]) -> Result<(), StoreError> {
        if !expected.matches(bytes) {
            security::integrity_failed(
                "assets.blob_digest",
                "reject",
                Some(expected),
                &"upload does not match its digest",
            );
            return Err(StoreError::Corrupt("upload does not match its digest"));
        }
        self.put_blob(bytes).map(|_| ())
    }

    fn blob_ok(&self, d: &Digest) -> bool {
        Self::read_bounded(&self.path_of(Kind::Blob, d), self.limits.max_blob)
            .map(|b| d.matches(&b))
            .unwrap_or(false)
    }

    /// True if a file exists under `d` (not verified; [`AssetStore::read_blob`] verifies).
    pub fn has_blob(&self, d: &Digest) -> bool {
        self.path_of(Kind::Blob, d).is_file()
    }

    /// Reads and verifies a blob. A mismatch quarantines the file and returns [`StoreError::Corrupt`].
    pub fn read_blob(&self, d: &Digest) -> Result<Vec<u8>, StoreError> {
        let path = self.path_of(Kind::Blob, d);
        let bytes = Self::read_bounded(&path, self.limits.max_blob)?;
        let mut h = Hasher::new();
        h.update(&bytes);
        if h.finish() != *d {
            self.quarantine(
                Kind::Blob,
                d,
                "assets.blob_digest",
                &"stored blob does not match its digest",
            );
            return Err(StoreError::Corrupt("stored blob does not match its digest"));
        }
        Ok(bytes)
    }

    /// Verifies a signed manifest and every blob it lists, then makes it servable. Returns the verified manifest.
    pub fn ingest_manifest(&self, envelope: &[u8]) -> Result<SignedManifest, StoreError> {
        let signed = match verify_envelope(envelope, &self.trusted(), &self.limits, None) {
            Ok(s) => s,
            Err(e) => {
                security::integrity_failed("assets.manifest_signature", "reject", None, &e);
                return Err(e.into());
            }
        };
        for f in signed.manifest.files() {
            let ok = match self.read_blob(&f.digest) {
                Ok(b) => u64::try_from(b.len()).unwrap_or(u64::MAX) == f.size,
                Err(StoreError::NotFound | StoreError::Corrupt(_) | StoreError::TooLarge) => false,
                Err(e) => return Err(e),
            };
            if !ok {
                return Err(StoreError::MissingBlob(f.digest));
            }
        }
        self.write_atomic(Kind::Manifest, &signed.digest, envelope)?;
        tracing::info!(
            resource = %signed.manifest.resource(),
            version = %signed.manifest.version(),
            digest = %signed.digest,
            files = signed.manifest.files().len(),
            key = %signed.key_id,
            "asset manifest ingested"
        );
        Ok(signed)
    }

    /// Reads a manifest envelope and re-verifies it (digest, canonical form, trusted signature).
    pub fn read_manifest(&self, d: &Digest) -> Result<SignedManifest, StoreError> {
        let bytes = Self::read_bounded(
            &self.path_of(Kind::Manifest, d),
            u64::try_from(self.limits.max_envelope).unwrap_or(u64::MAX),
        )?;
        match verify_envelope(&bytes, &self.trusted(), &self.limits, Some(*d)) {
            Ok(s) => Ok(s),
            Err(ManifestError::Unsigned) => {
                // Not corruption: the key was rotated out. Keep the file, refuse to serve it.
                tracing::warn!(digest = %d, "stored manifest is not signed by a currently trusted key");
                Err(StoreError::Manifest(ManifestError::Unsigned))
            }
            Err(e) => {
                self.quarantine(Kind::Manifest, d, "assets.manifest_signature", &e);
                Err(StoreError::Corrupt("stored manifest failed verification"))
            }
        }
    }

    fn list(&self, kind: Kind) -> Result<Vec<Digest>, StoreError> {
        let base = self.root.join(match kind {
            Kind::Blob => "blobs",
            Kind::Manifest => "manifests",
        });
        let mut out = Vec::new();
        for fan in fs::read_dir(&base)? {
            let fan = fan?;
            if !fan.file_type()?.is_dir() {
                continue;
            }
            for e in fs::read_dir(fan.path())? {
                let name = e?.file_name();
                let name = name.to_string_lossy();
                let hex = match kind {
                    Kind::Blob => Some(name.as_ref()),
                    Kind::Manifest => name.strip_suffix(".dsse"),
                };
                if let Some(d) = hex.and_then(Digest::from_hex) {
                    out.push(d);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Digests of every stored manifest.
    pub fn manifests(&self) -> Result<Vec<Digest>, StoreError> {
        self.list(Kind::Manifest)
    }

    /// Digests of every stored blob.
    pub fn blobs(&self) -> Result<Vec<Digest>, StoreError> {
        self.list(Kind::Blob)
    }

    /// Keeps the manifests in `keep` (e.g. every version still prepared, contracts §5.6: the previous one for 15
    /// min) and the blobs they list; removes everything else. Refuses to collect when a kept manifest does not
    /// verify, because its blob list is then unknown.
    pub fn retain(&self, keep: &[Digest]) -> Result<GcReport, StoreError> {
        let mut referenced = std::collections::HashSet::new();
        for d in keep {
            let m = self.read_manifest(d)?;
            referenced.extend(m.manifest.files().iter().map(|f| f.digest));
        }
        let mut report = GcReport::default();
        for d in self.manifests()? {
            if !keep.contains(&d) {
                fs::remove_file(self.path_of(Kind::Manifest, &d))?;
                report.manifests = report.manifests.saturating_add(1);
            }
        }
        for d in self.blobs()? {
            if !referenced.contains(&d) {
                fs::remove_file(self.path_of(Kind::Blob, &d))?;
                report.blobs = report.blobs.saturating_add(1);
            }
        }
        tracing::info!(
            removed_manifests = report.manifests,
            removed_blobs = report.blobs,
            "asset store collected"
        );
        Ok(report)
    }

    /// Re-verifies every blob (scrub); returns the digests that failed and were quarantined.
    pub fn scrub(&self) -> Result<Vec<Digest>, StoreError> {
        let mut bad = Vec::new();
        for d in self.blobs()? {
            match self.read_blob(&d) {
                Ok(_) | Err(StoreError::NotFound) => {}
                Err(StoreError::Corrupt(_) | StoreError::TooLarge) => bad.push(d),
                Err(e) => return Err(e),
            }
        }
        Ok(bad)
    }

    #[cfg(test)]
    pub(crate) fn blob_path(&self, d: &Digest) -> PathBuf {
        self.path_of(Kind::Blob, d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{AssetManifest, FileEntry, ManifestSigner};
    use crate::path::AssetPath;
    use vn_types::{ResourceId, ResourceVersion};

    fn store(dir: &Path, signer: &ManifestSigner) -> AssetStore {
        AssetStore::open(
            dir,
            AssetLimits::default(),
            TrustedKeys::new().with(signer.verifying_key()),
        )
        .unwrap()
    }

    fn manifest_of(files: &[(&str, &[u8])]) -> AssetManifest {
        AssetManifest::new(
            ResourceId::new("races").unwrap(),
            ResourceVersion {
                major: 2,
                minor: 0,
                patch: 1,
            },
            files
                .iter()
                .map(|(p, b)| FileEntry {
                    path: AssetPath::new(p).unwrap(),
                    digest: Digest::of(b),
                    size: b.len() as u64,
                })
                .collect(),
            &AssetLimits::default(),
        )
        .unwrap()
    }

    #[test]
    fn put_read_and_tmp_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let signer = ManifestSigner::from_seed(&[1; 32]);
        fs::create_dir_all(dir.path().join("tmp")).unwrap();
        fs::write(dir.path().join("tmp").join("leftover"), b"x").unwrap();
        let s = store(dir.path(), &signer);
        assert!(
            fs::read_dir(dir.path().join("tmp"))
                .unwrap()
                .next()
                .is_none()
        );
        let d = s.put_blob(b"hello").unwrap();
        assert_eq!(d, Digest::of(b"hello"));
        assert_eq!(s.put_blob(b"hello").unwrap(), d, "idempotent");
        assert_eq!(s.read_blob(&d).unwrap(), b"hello");
        assert!(matches!(
            s.read_blob(&Digest::of(b"nope")),
            Err(StoreError::NotFound)
        ));
        assert!(matches!(
            s.put_blob_expect(&Digest::of(b"other"), b"hello"),
            Err(StoreError::Corrupt(_))
        ));
        assert_eq!(s.blobs().unwrap(), vec![d]);
    }

    #[test]
    fn corrupt_blob_is_quarantined_and_repaired_by_a_new_put() {
        let dir = tempfile::tempdir().unwrap();
        let signer = ManifestSigner::from_seed(&[1; 32]);
        let s = store(dir.path(), &signer);
        let d = s.put_blob(b"payload").unwrap();
        fs::write(s.blob_path(&d), b"pAyload").unwrap();
        assert!(matches!(s.read_blob(&d), Err(StoreError::Corrupt(_))));
        assert!(!s.has_blob(&d), "moved to quarantine");
        assert_eq!(
            fs::read_dir(dir.path().join("quarantine")).unwrap().count(),
            1
        );
        s.put_blob(b"payload").unwrap();
        assert_eq!(s.read_blob(&d).unwrap(), b"payload");
    }

    #[test]
    fn ingest_requires_signature_and_every_blob() {
        let dir = tempfile::tempdir().unwrap();
        let signer = ManifestSigner::from_seed(&[1; 32]);
        let s = store(dir.path(), &signer);
        let m = manifest_of(&[("a.luau", b"A"), ("b/c.png", b"C")]);
        let signed = signer.sign(&m);
        s.put_blob(b"A").unwrap();
        assert!(matches!(
            s.ingest_manifest(&signed.envelope),
            Err(StoreError::MissingBlob(_))
        ));
        s.put_blob(b"C").unwrap();
        let ok = s.ingest_manifest(&signed.envelope).unwrap();
        assert_eq!(ok.digest, m.digest());
        assert_eq!(s.read_manifest(&m.digest()).unwrap().manifest, m);
        let rogue = ManifestSigner::from_seed(&[2; 32]).sign(&m);
        assert!(matches!(
            s.ingest_manifest(&rogue.envelope),
            Err(StoreError::Manifest(ManifestError::Unsigned))
        ));
        // Rotating the key out stops serving without deleting.
        s.set_trusted(TrustedKeys::new());
        assert!(matches!(
            s.read_manifest(&m.digest()),
            Err(StoreError::Manifest(ManifestError::Unsigned))
        ));
        assert_eq!(s.manifests().unwrap(), vec![m.digest()]);
    }

    #[test]
    fn retain_collects_unreferenced() {
        let dir = tempfile::tempdir().unwrap();
        let signer = ManifestSigner::from_seed(&[1; 32]);
        let s = store(dir.path(), &signer);
        for b in [&b"A"[..], b"B", b"C"] {
            s.put_blob(b).unwrap();
        }
        let m1 = manifest_of(&[("a", b"A"), ("b", b"B")]);
        let m2 = manifest_of(&[("a", b"A"), ("c", b"C")]);
        s.ingest_manifest(&signer.sign(&m1).envelope).unwrap();
        s.ingest_manifest(&signer.sign(&m2).envelope).unwrap();
        let r = s.retain(&[m2.digest()]).unwrap();
        assert_eq!(
            r,
            GcReport {
                manifests: 1,
                blobs: 1
            }
        );
        assert!(s.read_blob(&Digest::of(b"B")).is_err());
        assert!(s.read_blob(&Digest::of(b"A")).is_ok());
        assert!(
            s.retain(&[m1.digest()]).is_err(),
            "a removed manifest cannot be kept"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_and_special_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let signer = ManifestSigner::from_seed(&[1; 32]);
        let s = store(dir.path(), &signer);
        let secret = dir.path().join("secret");
        fs::write(&secret, b"top secret").unwrap();
        let d = Digest::of(b"top secret");
        let p = s.blob_path(&d);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&secret, &p).unwrap();
        assert!(matches!(
            s.read_blob(&d),
            Err(StoreError::Corrupt("not a regular file"))
        ));
    }

    #[test]
    fn scrub_reports_bit_rot() {
        let dir = tempfile::tempdir().unwrap();
        let signer = ManifestSigner::from_seed(&[1; 32]);
        let s = store(dir.path(), &signer);
        let good = s.put_blob(b"good").unwrap();
        let bad = s.put_blob(b"bad!").unwrap();
        let mut bytes = fs::read(s.blob_path(&bad)).unwrap();
        bytes[0] ^= 1;
        fs::write(s.blob_path(&bad), bytes).unwrap();
        assert_eq!(s.scrub().unwrap(), vec![bad]);
        assert!(s.read_blob(&good).is_ok());
    }
}
