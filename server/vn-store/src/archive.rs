// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vnbak/1` backup archives (ADR-0008 §D6; threat model T-45): a POSIX ustar stream of a **signed** JSON manifest
//! and the logical record streams of one consistent cut.
//!
//! ```text
//! manifest.json   format, world, snapshot wall time, cut ticks and skew, P_s, every id high-water mark and epoch
//!                 maximum, and name + size + SHA-256 of every member, in archive order
//! manifest.sig    Ed25519 over "vinetwork vnbak/1 manifest\0" ‖ manifest.json, by the world's backup key
//! cm/state        the cell manager's consensus state (opaque here; B2: the store never links the cell manager)
//! store/pNNNN     one checkpoint-partition state per partition (`CheckpointCore` logical stream)
//! privacy/erasures.log, plugins/<id>   optional opaque members
//! ```
//!
//! **Signed manifests (T-45).** Encryption to age recipients needs only the recipients' public keys, so it cannot stop
//! someone with write access to off-site copies from planting an archive (injecting state, or an older snapshot time
//! that shrinks S6's advancement). Every manifest is therefore signed by the world's backup key, which lives in the
//! secrets directory and is never written into an archive; [`read_archive`] verifies the signature against the
//! trusted keys **before** parsing anything else, then every member's size and SHA-256 against the manifest. Members
//! are decoded only after that, with the bounded decoders (backups are untrusted input).
//!
//! **Not here (reported):** age encryption (`backup.recipients`, K11) and the `--secrets` member, which ADR-0008 §D6
//! refuses without encryption; the writer has no secrets member at all. Archives are plaintext: the caller requires
//! the operator's explicit `--plaintext` until encryption lands.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::Path;

use ed25519_dalek::Signer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vn_types::{Tick, UnixMillis, WorldId};
use zeroize::Zeroize;

use crate::backup::{Counter, HighWaterMarks};

/// Archive format name (ADR-0008 §D6).
pub const FORMAT: &str = "vnbak/1";
/// The manifest member (always first).
pub const MANIFEST_NAME: &str = "manifest.json";
/// The manifest signature member (always second).
pub const SIGNATURE_NAME: &str = "manifest.sig";
/// The cell manager's state member.
pub const CM_MEMBER: &str = "cm/state";
/// The erasure log member (ADR-0008 §D9).
pub const ERASURES_MEMBER: &str = "privacy/erasures.log";
/// Domain separation of the manifest signature.
pub const SIGNING_CONTEXT: &[u8] = b"vinetwork vnbak/1 manifest\0";
/// Largest manifest `[INVENTED]`.
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;
/// Most members besides the manifest and its signature `[INVENTED]` (256 partitions, the cell manager, the erasure
/// log and plugin snapshots).
pub const MAX_MEMBERS: usize = 1024;
/// Largest member a ustar header can describe (11 octal digits).
pub const MAX_USTAR_SIZE: u64 = (1 << 33) - 1;
/// Largest cut skew between the cell manager's and the store's images `[INVENTED]` (ADR-0008 §D6 R8-3: 1 s; one
/// checkpoint interval C keeps every entity in transfer inside a cut with skew < C).
pub const MAX_CUT_SKEW_TICKS: u64 = vn_types::TICK_HZ as u64;

const BLOCK: usize = 512;
const NAME_LEN: usize = 100;

/// Errors of the archive writer and reader.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ArchiveError {
    /// I/O failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The stream is not a well-formed `vnbak/1` tar stream.
    #[error("malformed archive: {0}")]
    Malformed(&'static str),
    /// The manifest signature does not verify against any trusted backup key (T-45: a planted or altered archive).
    #[error("the manifest signature does not verify against any trusted backup key")]
    Untrusted,
    /// The manifest is not a valid `vnbak/1` manifest.
    #[error("manifest: {0}")]
    Manifest(String),
    /// A member's size or SHA-256 differs from the manifest.
    #[error("member {0} does not match the manifest")]
    MemberMismatch(String),
    /// A limit was exceeded.
    #[error("limit exceeded: {0}")]
    Limit(&'static str),
    /// The cut is not consistent (skew above [`MAX_CUT_SKEW_TICKS`]): take it again.
    #[error("cut skew of {0} ticks exceeds the bound; retry the backup")]
    Skew(u64),
}

// ---------------------------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------------------------

/// The world's backup signing key (Ed25519). Kept in the secrets directory, never in an archive.
pub struct BackupSigningKey {
    key: ed25519_dalek::SigningKey,
}

impl core::fmt::Debug for BackupSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("BackupSigningKey")
            .field(&self.public().key_id())
            .finish()
    }
}

impl BackupSigningKey {
    /// A fresh key from the OS RNG.
    pub fn generate() -> Self {
        let mut seed: [u8; 32] = rand::random();
        let key = Self::from_seed(&seed);
        seed.zeroize();
        key
    }
    /// The key with this 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: ed25519_dalek::SigningKey::from_bytes(seed),
        }
    }
    /// The public key that verifies this key's manifests.
    pub fn public(&self) -> BackupPublicKey {
        BackupPublicKey(self.key.verifying_key().to_bytes())
    }
    fn sign(&self, manifest: &[u8]) -> [u8; 64] {
        let mut msg = Vec::with_capacity(SIGNING_CONTEXT.len().saturating_add(manifest.len()));
        msg.extend_from_slice(SIGNING_CONTEXT);
        msg.extend_from_slice(manifest);
        self.key.sign(&msg).to_bytes()
    }

    /// Loads the key at `path` (64 hex digits), or creates it there (mode 0600, never overwriting) if it does not
    /// exist. The caller picks the path inside the world's secrets directory.
    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        match Self::load(path) {
            Ok(k) => Ok(k),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = Self::generate();
                let mut text = hex(&key.key.to_bytes());
                let written = write_new_private(path, text.as_bytes());
                text.zeroize();
                written?;
                tracing::info!(key = %key.public().key_id(), path = %path.display(), "backup signing key created");
                Ok(key)
            }
            Err(e) => Err(e),
        }
    }

    /// Loads the key at `path` (64 hex digits, surrounding whitespace ignored).
    pub fn load(path: &Path) -> io::Result<Self> {
        let mut raw = Vec::new();
        std::fs::File::open(path)?.take(256).read_to_end(&mut raw)?;
        let parsed = std::str::from_utf8(&raw)
            .ok()
            .and_then(|s| unhex::<32>(s.trim()));
        raw.zeroize();
        let mut seed = parsed.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "backup key: not 64 hex digits")
        })?;
        let key = Self::from_seed(&seed);
        seed.zeroize();
        Ok(key)
    }
}

/// Creates `path` with `bytes`, mode 0600. `create_new` is `O_CREAT | O_EXCL`, which also refuses a planted
/// symlink at `path` (whatever it points to), so an existing key is never overwritten or followed.
#[cfg(unix)]
fn write_new_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(not(unix))]
fn write_new_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// A backup verification key (the public half of a [`BackupSigningKey`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BackupPublicKey([u8; 32]);

impl core::fmt::Debug for BackupPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BackupPublicKey({})", self.key_id())
    }
}

impl BackupPublicKey {
    /// The key from its 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// The key's bytes.
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
    /// Lower-case hex (the manifest's `signer`, operator configuration).
    pub fn to_hex(self) -> String {
        hex(&self.0)
    }
    /// Parses [`BackupPublicKey::to_hex`].
    pub fn from_hex(s: &str) -> Option<Self> {
        unhex::<32>(s).map(Self)
    }
    /// A short id for logs: the first 8 bytes of SHA-256 of the key, hex.
    pub fn key_id(self) -> String {
        let d = Sha256::digest(self.0);
        hex(d.get(..8).unwrap_or(&[]))
    }
    fn verify(self, manifest: &[u8], sig: &[u8; 64]) -> bool {
        let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&self.0) else {
            return false;
        };
        let mut msg = Vec::with_capacity(SIGNING_CONTEXT.len().saturating_add(manifest.len()));
        msg.extend_from_slice(SIGNING_CONTEXT);
        msg.extend_from_slice(manifest);
        vk.verify_strict(&msg, &ed25519_dalek::Signature::from_bytes(sig))
            .is_ok()
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        s.push(char::from(
            DIGITS.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            DIGITS.get(usize::from(b & 15)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N.checked_mul(2)? {
        return None;
    }
    let digit = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => c.checked_sub(b'0'),
            b'a'..=b'f' => c.checked_sub(b'a')?.checked_add(10),
            b'A'..=b'F' => c.checked_sub(b'A')?.checked_add(10),
            _ => None,
        }
    };
    let mut out = [0u8; N];
    let (pairs, _) = b.as_chunks::<2>();
    for (o, [h, l]) in out.iter_mut().zip(pairs) {
        let hi = digit(*h)?;
        let lo = digit(*l)?;
        *o = (hi << 4) | lo;
    }
    Some(out)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

// ---------------------------------------------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------------------------------------------

/// One member as the manifest lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberEntry {
    /// Member name ([`CM_MEMBER`], `store/pNNNN`, [`ERASURES_MEMBER`], `plugins/<id>`).
    pub name: String,
    /// Size in bytes.
    pub bytes: u64,
    /// SHA-256, lower-case hex.
    pub sha256: String,
}

/// The `vnbak/1` manifest (`manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveManifest {
    /// Always [`FORMAT`].
    pub format: String,
    /// The world (`WorldId`).
    pub world: u64,
    /// Wall time of the cut (display, and the S6 age at restore: `now − snapshot`; future snapshots are refused).
    pub snapshot_unix_ms: u64,
    /// The store's cluster tick at its cut.
    pub store_tick: u64,
    /// The cell manager's cluster tick at its image.
    pub cm_tick: u64,
    /// `|cm_tick − store_tick|`: the cut's skew on the cluster timeline (never the wall clock).
    pub skew_ticks: u64,
    /// Partition count P_s.
    pub partitions: u16,
    /// Every id high-water mark and epoch maximum at the cut (counter name → value).
    pub marks: BTreeMap<String, u64>,
    /// Every member after the signature, in archive order.
    pub members: Vec<MemberEntry>,
    /// The signing key (hex): informational, the reader trusts only its configured keys.
    pub signer: String,
}

/// The canonical name of a counter in manifests.
pub const fn counter_name(c: Counter) -> &'static str {
    match c {
        Counter::EntityIdBlock => "entity_id_block",
        Counter::SpaceId => "space_id",
        Counter::AuthSpaceId => "auth_space_id",
        Counter::CellId => "cell_id",
        Counter::NodeId => "node_id",
        Counter::SessionId => "session_id",
        Counter::DecisionId => "decision_id",
        Counter::LeaseEpoch => "lease_epoch",
        Counter::FenceEpochFloor => "fence_epoch_floor",
    }
}

fn counter_by_name(s: &str) -> Option<Counter> {
    Counter::ALL.into_iter().find(|c| counter_name(*c) == s)
}

/// The partition member's name.
pub fn partition_member(p: u16) -> String {
    format!("store/p{p:04}")
}

fn parse_partition_member(name: &str) -> Option<u16> {
    let digits = name.strip_prefix("store/p")?;
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// True for a well-formed extra member name: [`ERASURES_MEMBER`], [`crate::idem::BACKUP_MEMBER`] (the owner
/// idempotency keys, contracts P3 revision 4.4: "included in backups") or `plugins/<id>` with `<id>` in
/// `[a-z0-9._-]{1,64}` (no `..`).
pub fn is_extra_member(name: &str) -> bool {
    if name == ERASURES_MEMBER || name == crate::idem::BACKUP_MEMBER {
        return true;
    }
    name.strip_prefix("plugins/").is_some_and(|id| {
        (1..=64).contains(&id.len())
            && id != "."
            && !id.contains("..")
            && id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    })
}

impl ArchiveManifest {
    /// The marks as [`HighWaterMarks`] (unknown names and values outside a counter's space are refused).
    pub fn high_water_marks(&self) -> Result<HighWaterMarks, ArchiveError> {
        let mut m = HighWaterMarks::new();
        for (name, v) in &self.marks {
            let c = counter_by_name(name)
                .ok_or_else(|| ArchiveError::Manifest(format!("unknown counter {name}")))?;
            if *v > c.max_value() {
                return Err(ArchiveError::Manifest(format!(
                    "counter {name} above its id space"
                )));
            }
            m.set(c, *v);
        }
        Ok(m)
    }
    /// The world.
    pub fn world_id(&self) -> WorldId {
        WorldId::new(self.world)
    }
    /// Snapshot wall time.
    pub fn snapshot_time(&self) -> UnixMillis {
        UnixMillis::new(self.snapshot_unix_ms)
    }

    /// Structural checks of a decoded manifest (after its signature verified).
    fn check(&self) -> Result<(), ArchiveError> {
        let bad = |s: &str| Err(ArchiveError::Manifest(s.to_owned()));
        if self.format != FORMAT {
            return bad("format is not vnbak/1");
        }
        if !(4..=256).contains(&self.partitions) || !self.partitions.is_power_of_two() {
            return bad("partition count");
        }
        if self.members.len() > MAX_MEMBERS {
            return bad("too many members");
        }
        let skew = self.cm_tick.abs_diff(self.store_tick);
        if self.skew_ticks != skew || skew > MAX_CUT_SKEW_TICKS {
            return bad("cut skew");
        }
        self.high_water_marks()?;
        let mut seen = std::collections::BTreeSet::new();
        let mut cm = false;
        let mut parts = std::collections::BTreeSet::new();
        for m in &self.members {
            if !seen.insert(m.name.as_str()) {
                return bad("duplicate member");
            }
            if m.bytes > MAX_USTAR_SIZE || unhex::<32>(&m.sha256).is_none() {
                return bad("member entry");
            }
            if m.name == CM_MEMBER {
                cm = true;
            } else if let Some(p) = parse_partition_member(&m.name) {
                if p >= self.partitions {
                    return bad("partition member out of range");
                }
                parts.insert(p);
            } else if !is_extra_member(&m.name) {
                return bad("unknown member name");
            }
        }
        if !cm || parts.len() != usize::from(self.partitions) {
            return bad("members: the cell manager and every partition are required");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------------------------

/// The cell manager's part of a backup (B2: produced by the cell manager, opaque to the store).
#[derive(Debug, Clone, PartialEq)]
pub struct CmPart {
    /// The cell manager's consensus-state image.
    pub image: Vec<u8>,
    /// Its cluster tick when the image was taken.
    pub tick: Tick,
    /// Its id high-water marks and epoch maxima.
    pub marks: HighWaterMarks,
}

/// Everything one archive holds.
#[derive(Debug, Clone, Copy)]
pub struct ArchiveInput<'a> {
    /// The world.
    pub world: WorldId,
    /// Wall time of the cut.
    pub snapshot_time: UnixMillis,
    /// The store's cut ([`crate::Store::backup_cut`]).
    pub store: &'a crate::partition::StoreCut,
    /// The cell manager's image.
    pub cm: &'a CmPart,
    /// Optional extra members (name, bytes): [`ERASURES_MEMBER`], `plugins/<id>`.
    pub extra: &'a [(String, Vec<u8>)],
}

/// What [`write_archive`] produced (the shape `vn backup` reports: file hash, size, snapshot time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveSummary {
    /// SHA-256 of the whole archive stream.
    pub sha256: [u8; 32],
    /// Archive size in bytes.
    pub bytes: u64,
    /// Snapshot wall time (ms).
    pub snapshot_unix_ms: u64,
    /// The signed manifest.
    pub manifest: ArchiveManifest,
}

struct HashingWriter<W> {
    inner: W,
    hash: Sha256,
    bytes: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        let done = buf.get(..n).unwrap_or(buf);
        self.hash.update(done);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn octal(field: &mut [u8], value: u64) -> Result<(), ArchiveError> {
    // `len − 1` octal digits, zero-padded, then NUL.
    let digits = field.len().saturating_sub(1);
    let s = format!("{value:0digits$o}");
    if s.len() != digits {
        return Err(ArchiveError::Limit("value too large for a ustar field"));
    }
    field
        .get_mut(..digits)
        .ok_or(ArchiveError::Malformed("ustar field"))?
        .copy_from_slice(s.as_bytes());
    if let Some(last) = field.last_mut() {
        *last = 0;
    }
    Ok(())
}

fn header(name: &str, size: u64, mtime_s: u64) -> Result<[u8; BLOCK], ArchiveError> {
    let mut h = [0u8; BLOCK];
    let nb = name.as_bytes();
    if nb.is_empty() || nb.len() >= NAME_LEN {
        return Err(ArchiveError::Malformed("member name length"));
    }
    fn field(h: &mut [u8; BLOCK], at: usize, len: usize) -> Result<&mut [u8], ArchiveError> {
        h.get_mut(at..at.saturating_add(len))
            .ok_or(ArchiveError::Malformed("ustar header"))
    }
    field(&mut h, 0, nb.len())?.copy_from_slice(nb);
    field(&mut h, 100, 8)?.copy_from_slice(b"0000600\0");
    field(&mut h, 108, 8)?.copy_from_slice(b"0000000\0");
    field(&mut h, 116, 8)?.copy_from_slice(b"0000000\0");
    octal(field(&mut h, 124, 12)?, size)?;
    octal(field(&mut h, 136, 12)?, mtime_s)?;
    field(&mut h, 148, 8)?.copy_from_slice(b"        ");
    field(&mut h, 156, 1)?.copy_from_slice(b"0");
    field(&mut h, 257, 6)?.copy_from_slice(b"ustar\0");
    field(&mut h, 263, 2)?.copy_from_slice(b"00");
    field(&mut h, 265, 9)?.copy_from_slice(b"vinetwork");
    field(&mut h, 297, 9)?.copy_from_slice(b"vinetwork");
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    let chk = format!("{sum:06o}");
    if chk.len() != 6 {
        return Err(ArchiveError::Malformed("ustar checksum"));
    }
    let f = field(&mut h, 148, 8)?;
    f.get_mut(..6)
        .ok_or(ArchiveError::Malformed("ustar checksum"))?
        .copy_from_slice(chk.as_bytes());
    if let Some(b) = f.get_mut(6) {
        *b = 0;
    }
    if let Some(b) = f.get_mut(7) {
        *b = b' ';
    }
    Ok(h)
}

/// Zero bytes that pad `len` bytes of member data to a whole block.
fn padding(len: usize) -> usize {
    match len.checked_rem(BLOCK) {
        Some(0) | None => 0,
        Some(r) => BLOCK.saturating_sub(r),
    }
}

fn write_member<W: Write>(
    out: &mut W,
    name: &str,
    data: &[u8],
    mtime_s: u64,
) -> Result<(), ArchiveError> {
    let size = u64::try_from(data.len()).map_err(|_| ArchiveError::Limit("member size"))?;
    out.write_all(&header(name, size, mtime_s)?)?;
    out.write_all(data)?;
    out.write_all([0u8; BLOCK].get(..padding(data.len())).unwrap_or(&[]))?;
    Ok(())
}

/// Writes one signed `vnbak/1` archive to `out`. Refuses a cut whose skew exceeds [`MAX_CUT_SKEW_TICKS`] (take it
/// again), extra members with names outside [`is_extra_member`], and a cut without every partition.
pub fn write_archive<W: Write>(
    out: W,
    input: &ArchiveInput<'_>,
    key: &BackupSigningKey,
) -> Result<ArchiveSummary, ArchiveError> {
    let store_tick = input.store.tick.get();
    let cm_tick = input.cm.tick.get();
    let skew = cm_tick.abs_diff(store_tick);
    if skew > MAX_CUT_SKEW_TICKS {
        return Err(ArchiveError::Skew(skew));
    }
    let mut marks = input.store.marks.clone();
    marks.merge_max(&input.cm.marks);
    let mut members: Vec<(String, &[u8])> = Vec::with_capacity(
        input
            .store
            .partitions
            .len()
            .saturating_add(input.extra.len())
            .saturating_add(1),
    );
    members.push((CM_MEMBER.to_owned(), input.cm.image.as_slice()));
    for p in &input.store.partitions {
        members.push((partition_member(p.id), p.state.as_slice()));
    }
    for (name, bytes) in input.extra {
        if !is_extra_member(name) {
            return Err(ArchiveError::Manifest(format!("extra member name {name}")));
        }
        members.push((name.clone(), bytes.as_slice()));
    }
    let manifest = ArchiveManifest {
        format: FORMAT.to_owned(),
        world: input.world.get(),
        snapshot_unix_ms: input.snapshot_time.get(),
        store_tick,
        cm_tick,
        skew_ticks: skew,
        partitions: u16::try_from(input.store.partitions.len())
            .map_err(|_| ArchiveError::Limit("partitions"))?,
        marks: marks
            .iter()
            .map(|(c, v)| (counter_name(c).to_owned(), v))
            .collect(),
        members: members
            .iter()
            .map(|(name, bytes)| MemberEntry {
                name: name.clone(),
                bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                sha256: hex(&sha256(bytes)),
            })
            .collect(),
        signer: key.public().to_hex(),
    };
    manifest.check()?;
    let json =
        serde_json::to_vec_pretty(&manifest).map_err(|e| ArchiveError::Manifest(e.to_string()))?;
    if json.len() > MAX_MANIFEST_BYTES {
        return Err(ArchiveError::Limit("manifest size"));
    }
    let sig = key.sign(&json);
    let mtime = input.snapshot_time.get().checked_div(1000).unwrap_or(0);
    let mut w = HashingWriter {
        inner: out,
        hash: Sha256::new(),
        bytes: 0,
    };
    write_member(&mut w, MANIFEST_NAME, &json, mtime)?;
    write_member(&mut w, SIGNATURE_NAME, &sig, mtime)?;
    for (name, bytes) in &members {
        write_member(&mut w, name, bytes, mtime)?;
    }
    w.write_all(&[0u8; 2 * BLOCK])?;
    w.flush()?;
    let digest = w.hash.finalize();
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&digest);
    tracing::info!(
        world = input.world.get(),
        bytes = w.bytes,
        members = members.len(),
        skew_ticks = skew,
        key = %key.public().key_id(),
        "vnbak/1 archive written"
    );
    Ok(ArchiveSummary {
        sha256: sha,
        bytes: w.bytes,
        snapshot_unix_ms: input.snapshot_time.get(),
        manifest,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------------------------------------------

/// Reader limits (the archive is untrusted until its signature verified, and bounded after).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLimits {
    /// Largest member.
    pub max_member_bytes: u64,
    /// Largest sum of all members.
    pub max_total_bytes: u64,
}

impl Default for ReadLimits {
    fn default() -> Self {
        Self {
            max_member_bytes: crate::checkpoint::core::MAX_STATE_BYTES as u64,
            max_total_bytes: 64 << 30,
        }
    }
}

/// A verified archive's content.
#[derive(Debug, Clone, PartialEq)]
pub struct BackupContents {
    /// The verified manifest.
    pub manifest: ArchiveManifest,
    /// Which trusted key signed it.
    pub signer: BackupPublicKey,
    /// The cell manager's image.
    pub cm_image: Vec<u8>,
    /// Every partition's state, indexed by partition.
    pub partitions: Vec<Vec<u8>>,
    /// Extra members (name, bytes), in archive order.
    pub extra: Vec<(String, Vec<u8>)>,
}

struct Entry {
    name: String,
    size: u64,
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let mut v: u64 = 0;
    let mut digits = 0usize;
    let mut ended = false;
    for b in field {
        match b {
            b'0'..=b'7' if !ended => {
                v = v
                    .checked_mul(8)?
                    .checked_add(u64::from(b.checked_sub(b'0')?))?;
                digits = digits.saturating_add(1);
            }
            b' ' if digits == 0 && !ended => {}
            0 | b' ' => ended = true,
            _ => return None,
        }
    }
    (digits > 0).then_some(v)
}

fn read_block<R: Read>(r: &mut R, buf: &mut [u8; BLOCK]) -> Result<bool, ArchiveError> {
    let mut filled = 0usize;
    while filled < BLOCK {
        let rest = buf
            .get_mut(filled..)
            .ok_or(ArchiveError::Malformed("block"))?;
        let n = r.read(rest)?;
        if n == 0 {
            return if filled == 0 {
                Ok(false)
            } else {
                Err(ArchiveError::Malformed("truncated block"))
            };
        }
        filled = filled.saturating_add(n);
    }
    Ok(true)
}

/// The next member header, `None` at the end-of-archive marker (two zero blocks, then only zeros to EOF).
fn next_entry<R: Read>(r: &mut R) -> Result<Option<Entry>, ArchiveError> {
    let mut h = [0u8; BLOCK];
    if !read_block(r, &mut h)? {
        return Err(ArchiveError::Malformed("missing end-of-archive marker"));
    }
    if h.iter().all(|b| *b == 0) {
        if !read_block(r, &mut h)? || h.iter().any(|b| *b != 0) {
            return Err(ArchiveError::Malformed("end-of-archive marker"));
        }
        // Record padding by other tools is zeros; anything else is trailing data.
        let mut tail = [0u8; BLOCK];
        loop {
            let n = r.read(&mut tail)?;
            if n == 0 {
                return Ok(None);
            }
            if tail.get(..n).is_some_and(|t| t.iter().any(|b| *b != 0)) {
                return Err(ArchiveError::Malformed(
                    "data after the end-of-archive marker",
                ));
            }
        }
    }
    let stored = parse_octal(h.get(148..156).unwrap_or(&[]))
        .ok_or(ArchiveError::Malformed("checksum field"))?;
    let sum: u64 = h
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(*b)
            }
        })
        .sum();
    if stored != sum {
        return Err(ArchiveError::Malformed("header checksum"));
    }
    if h.get(257..263) != Some(b"ustar\0".as_slice()) || h.get(263..265) != Some(b"00".as_slice()) {
        return Err(ArchiveError::Malformed("not a ustar header"));
    }
    if !matches!(h.get(156), Some(b'0') | Some(0)) {
        return Err(ArchiveError::Malformed("only regular files"));
    }
    if h.get(345..500).is_some_and(|p| p.iter().any(|b| *b != 0)) {
        return Err(ArchiveError::Malformed("name prefix"));
    }
    let name_field = h.get(..NAME_LEN).ok_or(ArchiveError::Malformed("name"))?;
    let end = name_field.iter().position(|b| *b == 0).unwrap_or(NAME_LEN);
    let name = std::str::from_utf8(name_field.get(..end).unwrap_or(&[]))
        .map_err(|_| ArchiveError::Malformed("name encoding"))?
        .to_owned();
    if name.is_empty()
        || name.starts_with('/')
        || name.split('/').any(|c| c.is_empty() || c == "..")
    {
        return Err(ArchiveError::Malformed("member name"));
    }
    let size =
        parse_octal(h.get(124..136).unwrap_or(&[])).ok_or(ArchiveError::Malformed("size field"))?;
    Ok(Some(Entry { name, size }))
}

fn read_data<R: Read>(r: &mut R, size: u64, limit: u64) -> Result<Vec<u8>, ArchiveError> {
    if size > limit {
        return Err(ArchiveError::Limit("member size"));
    }
    let len = usize::try_from(size).map_err(|_| ArchiveError::Limit("member size"))?;
    // Grow as bytes arrive: a lying size never allocates more than the stream holds.
    let mut data = Vec::with_capacity(len.min(1 << 20));
    let got = Read::take(&mut *r, size).read_to_end(&mut data)?;
    if got != len {
        return Err(ArchiveError::Malformed("truncated member"));
    }
    let mut p = [0u8; BLOCK];
    let pad = p
        .get_mut(..padding(len))
        .ok_or(ArchiveError::Malformed("padding"))?;
    r.read_exact(pad)
        .map_err(|_| ArchiveError::Malformed("truncated padding"))?;
    Ok(data)
}

/// Reads and verifies one `vnbak/1` archive: the manifest's signature against `trusted` first (nothing else is
/// parsed before it verifies), then every member's name, order, size and SHA-256 against the manifest. Members are
/// returned as bytes; decoding them is the restorer's job (bounded decoders).
pub fn read_archive<R: Read>(
    input: R,
    trusted: &[BackupPublicKey],
    limits: &ReadLimits,
) -> Result<BackupContents, ArchiveError> {
    let mut r = io::BufReader::new(input);
    let first = next_entry(&mut r)?.ok_or(ArchiveError::Malformed("empty archive"))?;
    if first.name != MANIFEST_NAME {
        return Err(ArchiveError::Malformed("the manifest must come first"));
    }
    let json = read_data(&mut r, first.size, MAX_MANIFEST_BYTES as u64)?;
    let second = next_entry(&mut r)?.ok_or(ArchiveError::Malformed("no manifest signature"))?;
    if second.name != SIGNATURE_NAME || second.size != 64 {
        return Err(ArchiveError::Malformed(
            "the manifest signature must come second",
        ));
    }
    let sig_bytes = read_data(&mut r, 64, 64)?;
    let mut sig = [0u8; 64];
    sig.copy_from_slice(
        sig_bytes
            .get(..64)
            .ok_or(ArchiveError::Malformed("signature"))?,
    );
    // T-45: authenticate before parsing.
    let signer = trusted
        .iter()
        .copied()
        .find(|k| k.verify(&json, &sig))
        .ok_or(ArchiveError::Untrusted)?;
    let manifest: ArchiveManifest =
        serde_json::from_slice(&json).map_err(|e| ArchiveError::Manifest(e.to_string()))?;
    manifest.check()?;
    if BackupPublicKey::from_hex(&manifest.signer) != Some(signer) {
        return Err(ArchiveError::Manifest(
            "signer field names another key".to_owned(),
        ));
    }
    let mut total: u64 = 0;
    let mut cm_image = None;
    let mut partitions: Vec<Option<Vec<u8>>> = vec![None; usize::from(manifest.partitions)];
    let mut extra = Vec::new();
    for want in &manifest.members {
        let e =
            next_entry(&mut r)?.ok_or_else(|| ArchiveError::MemberMismatch(want.name.clone()))?;
        if e.name != want.name || e.size != want.bytes {
            return Err(ArchiveError::MemberMismatch(want.name.clone()));
        }
        total = total.saturating_add(e.size);
        if total > limits.max_total_bytes {
            return Err(ArchiveError::Limit("archive size"));
        }
        let data = read_data(&mut r, e.size, limits.max_member_bytes)?;
        if Some(sha256(&data)) != unhex::<32>(&want.sha256) {
            return Err(ArchiveError::MemberMismatch(want.name.clone()));
        }
        if e.name == CM_MEMBER {
            cm_image = Some(data);
        } else if let Some(p) = parse_partition_member(&e.name) {
            if let Some(slot) = partitions.get_mut(usize::from(p)) {
                *slot = Some(data);
            }
        } else {
            extra.push((e.name, data));
        }
    }
    if next_entry(&mut r)?.is_some() {
        return Err(ArchiveError::Malformed(
            "members not listed in the manifest",
        ));
    }
    let partitions = partitions
        .into_iter()
        .map(|p| p.ok_or(ArchiveError::Malformed("missing partition")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(BackupContents {
        manifest,
        signer,
        cm_image: cm_image.ok_or(ArchiveError::Malformed("missing cell-manager image"))?,
        partitions,
        extra,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_refuses_junk() {
        let k = [0xabu8; 32];
        assert_eq!(unhex::<32>(&hex(&k)), Some(k));
        assert_eq!(unhex::<32>("zz"), None);
        assert_eq!(unhex::<2>("0g00"), None);
    }

    #[test]
    fn octal_fields_round_trip() {
        let mut f = [0u8; 12];
        octal(&mut f, 0o1234567).unwrap();
        assert_eq!(parse_octal(&f), Some(0o1234567));
        assert!(octal(&mut f, MAX_USTAR_SIZE + 1).is_err());
        assert_eq!(parse_octal(b"  17 \0"), Some(0o17));
        assert_eq!(parse_octal(b"18"), None);
        assert_eq!(parse_octal(b"\0\0"), None);
    }

    #[test]
    fn extra_member_names_are_an_allow_list() {
        assert!(is_extra_member(ERASURES_MEMBER));
        assert!(is_extra_member("plugins/acme.garage-1"));
        // R0-2 (wave 7): the owner idempotency keys travel in backups.
        assert!(is_extra_member(crate::idem::BACKUP_MEMBER));
        assert!(!is_extra_member("idem/x"));
        for bad in [
            "plugins/",
            "plugins/..",
            "plugins/a/b",
            "plugins/A",
            "secrets/ca",
            "store/p0001",
        ] {
            assert!(!is_extra_member(bad), "{bad}");
        }
        assert_eq!(parse_partition_member("store/p0007"), Some(7));
        assert_eq!(parse_partition_member("store/p7"), None);
    }
}
