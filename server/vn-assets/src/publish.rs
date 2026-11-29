// SPDX-License-Identifier: MIT OR Apache-2.0
//! Building and publishing a resource version's client files (the operator side: `vn build` / `vn deploy`).
//!
//! [`build`] hashes the files into an [`AssetManifest`]; [`publish`] stores the blobs, signs the manifest with the
//! operator's key and ingests it, so the store verifies exactly what a remote publisher would have uploaded. The
//! signing key belongs to operator tooling, never to the `assets` role (contracts §3.1: edge holds only its own keys).

use vn_types::{ResourceId, ResourceVersion};

use crate::digest::Digest;
use crate::limits::AssetLimits;
use crate::manifest::{AssetManifest, FileEntry, ManifestError, ManifestSigner, SignedManifest};
use crate::path::AssetPath;
use crate::store::{AssetStore, StoreError};

/// One client file to publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFile {
    /// Path inside the resource.
    pub path: String,
    /// Content.
    pub bytes: Vec<u8>,
}

impl ClientFile {
    /// A file.
    pub fn new(path: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.into(),
            bytes: bytes.into(),
        }
    }
}

/// Hashes `files` into a manifest (paths validated, sizes and counts capped).
pub fn build(
    resource: ResourceId,
    version: ResourceVersion,
    files: &[ClientFile],
    limits: &AssetLimits,
) -> Result<AssetManifest, ManifestError> {
    if files.len() > limits.max_files {
        return Err(ManifestError::TooManyFiles);
    }
    let mut entries = Vec::with_capacity(files.len());
    for f in files {
        let size = u64::try_from(f.bytes.len()).unwrap_or(u64::MAX);
        if size > limits.max_blob {
            return Err(ManifestError::TooBig);
        }
        entries.push(FileEntry {
            path: AssetPath::new(&f.path)?,
            digest: Digest::of(&f.bytes),
            size,
        });
    }
    AssetManifest::new(resource, version, entries, limits)
}

/// Stores the blobs of `files`, signs their manifest and ingests it.
pub fn publish(
    store: &AssetStore,
    signer: &ManifestSigner,
    resource: ResourceId,
    version: ResourceVersion,
    files: &[ClientFile],
) -> Result<SignedManifest, StoreError> {
    let manifest = build(resource, version, files, store.limits())?;
    for f in files {
        store.put_blob(&f.bytes)?;
    }
    let signed = signer.sign(&manifest);
    store.ingest_manifest(&signed.envelope)
}
