// SPDX-License-Identifier: MIT OR Apache-2.0
//! Durable **owner** idempotency keys of service calls (contracts revision 4.4 §5.3 P3; ADR-0004 revision 4.3 item 1;
//! ADR-0008 §D7 records): "never twice" for calls that carry an owner key (`opts.idem`, `vn.durableKey(...)`), across
//! restarts of the node that runs them. CallId-keyed calls take **no** record here (the services node keeps their
//! outcomes in memory and refuses unknown retries; W6secu-1 / W6code-11: the wave-5 table claimed every call's
//! CallId in one world-wide table and filled under ordinary load).
//!
//! A key is claimed as the **last** check before the call's effect; the services node does every other check first,
//! so a refused call claims nothing. A claim answers [`Claim::Fresh`] once per key within the calling resource's
//! horizon and [`Claim::Seen`] for every later claim, also after any restart (each claim is written and synced before
//! it is answered). A call answered "not run" before its turn started **releases** its key ([`Op::Release`]).
//!
//! | Item | Value |
//! |---|---|
//! | scope | (calling resource, target service, key): SHA-256 over `resource ‖ 0 ‖ target ‖ 0 ‖ key` |
//! | quota | per calling resource, non-evicting ([`DEFAULT_QUOTA`] = 100,000 `[INVENTED]`, world config `idem_keys`); a full resource refuses only its own new keys ([`IdemError::Full`]) |
//! | horizon | per calling resource ([`DEFAULT_HORIZON_MS`] = 24 h, at least [`MIN_HORIZON_MS`] = 1 h `[INVENTED]`, world config `idem_horizon_h`), by the wall clock at claim time |
//! | world cap | [`WORLD_CAP`] live keys over every resource `[INVENTED]` ([`IdemError::WorldFull`]) |
//! | group commit | [`IdemTable::apply_batch`]: every record of a batch written, then one `sync_data`; the lane batches ≤ 2 ms or [`BATCH_MAX`] records |
//! | file | [`LOG_FILE`]: fixed 69-byte records `kind u8 ‖ at_ms u64 ‖ expires_ms u64 ‖ resource [16] ‖ digest [32] ‖ crc32 u32` (LE; kind 1 claim, 2 release); a torn tail is dropped at open |
//! | compaction | at open and when the file holds twice the live keys: rewrite (temp file, fsync, rename, fsync dir) |
//! | backups | [`IdemTable::export`] / [`import`]: the live claims as one archive member ([`BACKUP_MEMBER`]) |
//!
//! **Clock.** Expiry is the only use of the wall clock: a key is kept until `at + horizon`. A backwards step only
//! keeps keys longer; a large forward step could expire keys early, which the horizon's margin over the 20 s call
//! deadline absorbs (`[ASSUMED]` NTP-disciplined hosts, ADR-0012).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Default keys per calling resource (contracts P3 revision 4.4: Q = 100,000 `[INVENTED]`).
pub const DEFAULT_QUOTA: usize = 100_000;
/// Default horizon per calling resource (24 h `[INVENTED]`).
pub const DEFAULT_HORIZON_MS: u64 = 24 * 3600 * 1000;
/// The shortest horizon an operator may configure (1 h).
pub const MIN_HORIZON_MS: u64 = 3600 * 1000;
/// The longest horizon accepted (7 days `[INVENTED]`).
pub const MAX_HORIZON_MS: u64 = 7 * 24 * 3600 * 1000;
/// Live keys over every calling resource `[INVENTED]` (≈ 290 MiB of log at most).
pub const WORLD_CAP: usize = 1 << 22;
/// Records per group commit `[INVENTED]`.
pub const BATCH_MAX: usize = 256;
/// The log file in the table's directory (the wave-5 CallId table, `idem.log`, is not read).
pub const LOG_FILE: &str = "owner-keys.log";
/// The backup archive member holding [`IdemTable::export`].
pub const BACKUP_MEMBER: &str = "idem";
const RECORD: usize = 1 + 8 + 8 + 16 + 32 + 4;
const KIND_CLAIM: u8 = 1;
const KIND_RELEASE: u8 = 2;

/// The answer to a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// First claim of the key: the call may run.
    Fresh,
    /// The key was claimed before (at this wall time, ms): the call may have run; never run it again.
    Seen {
        /// Wall time of the first claim.
        first_ms: u64,
    },
}

/// Why an operation failed.
#[derive(Debug, thiserror::Error)]
pub enum IdemError {
    /// The calling resource holds its quota of live keys: its new keys are refused until older ones expire (only
    /// that resource's).
    #[error("the calling resource's idempotency-key quota is full")]
    Full,
    /// [`WORLD_CAP`] live keys over every resource.
    #[error("the world's idempotency-key table is full")]
    WorldFull,
    /// A bad request (empty or oversized fields).
    #[error("bad idempotency-key request: {0}")]
    Bad(&'static str),
    /// The log could not be written (nothing in the batch is durable: refused).
    #[error("idempotency log: {0}")]
    Io(#[from] io::Error),
}

/// One owner-key claim.
#[derive(Debug, Clone, Copy)]
pub struct ClaimReq<'a> {
    /// The calling resource (TD5-bound by the bus).
    pub resource: &'a str,
    /// The target service (`<resource>/<service>`).
    pub target: &'a str,
    /// The owner key (≤ 64 B on the bus).
    pub key: &'a [u8],
    /// The calling resource's quota (clamped to `1..=WORLD_CAP`).
    pub quota: usize,
    /// The calling resource's horizon (clamped to `MIN_HORIZON_MS..=MAX_HORIZON_MS`).
    pub horizon_ms: u64,
}

/// One operation of a batch.
#[derive(Debug, Clone, Copy)]
pub enum Op<'a> {
    /// Claim a key.
    Claim(ClaimReq<'a>),
    /// Release a key claimed by a call answered "not run" before its turn started.
    Release {
        /// The calling resource.
        resource: &'a str,
        /// The target service.
        target: &'a str,
        /// The owner key.
        key: &'a [u8],
    },
}

/// The outcome of one operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A claim's answer.
    Claim(Claim),
    /// A release (true if a key was live).
    Released(bool),
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    res: [u8; 16],
    at_ms: u64,
    expires_ms: u64,
}

/// The durable owner-key table (one per store; single writer).
#[derive(Debug)]
pub struct IdemTable {
    dir: PathBuf,
    log: File,
    keys: HashMap<[u8; 32], Entry>,
    per_res: HashMap<[u8; 16], usize>,
    records: usize,
    world_cap: usize,
}

/// The table key of `key` claimed by `resource` at `target`.
pub fn digest(resource: &[u8], target: &[u8], key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(resource);
    h.update([0u8]);
    h.update(target);
    h.update([0u8]);
    h.update(key);
    h.finalize().into()
}

/// The 16-byte tag of a calling resource (its quota account).
fn res_tag(resource: &[u8]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"vn-store/idem/resource\0");
    h.update(resource);
    let d: [u8; 32] = h.finalize().into();
    let mut out = [0u8; 16];
    out.copy_from_slice(d.get(..16).unwrap_or(&[0u8; 16]));
    out
}

fn crc(b: &[u8]) -> u32 {
    // CRC-32 (IEEE), bitwise: records are tiny.
    let mut c = 0xffff_ffffu32;
    for &x in b {
        c ^= u32::from(x);
        for _ in 0..8 {
            let mask = (c & 1).wrapping_neg();
            c = c.wrapping_shr(1) ^ (0xedb8_8320 & mask);
        }
    }
    !c
}

fn encode(kind: u8, e: &Entry, d: &[u8; 32]) -> [u8; RECORD] {
    let mut r = [0u8; RECORD];
    let mut body = Vec::with_capacity(RECORD);
    body.push(kind);
    body.extend_from_slice(&e.at_ms.to_le_bytes());
    body.extend_from_slice(&e.expires_ms.to_le_bytes());
    body.extend_from_slice(&e.res);
    body.extend_from_slice(d);
    let c = crc(&body).to_le_bytes();
    body.extend_from_slice(&c);
    for (dst, src) in r.iter_mut().zip(body.iter()) {
        *dst = *src;
    }
    r
}

fn decode(r: &[u8]) -> Option<(u8, Entry, [u8; 32])> {
    let body = r.get(..RECORD - 4)?;
    let c = u32::from_le_bytes(r.get(RECORD - 4..RECORD)?.try_into().ok()?);
    if crc(body) != c {
        return None;
    }
    let kind = *r.first()?;
    let at_ms = u64::from_le_bytes(r.get(1..9)?.try_into().ok()?);
    let expires_ms = u64::from_le_bytes(r.get(9..17)?.try_into().ok()?);
    let res: [u8; 16] = r.get(17..33)?.try_into().ok()?;
    let d: [u8; 32] = r.get(33..65)?.try_into().ok()?;
    matches!(kind, KIND_CLAIM | KIND_RELEASE).then_some((
        kind,
        Entry {
            res,
            at_ms,
            expires_ms,
        },
        d,
    ))
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Reads whole, valid records (a torn or corrupt tail is dropped) into the live map at `now_ms`.
fn replay(buf: &[u8], now_ms: u64, what: &Path) -> HashMap<[u8; 32], Entry> {
    let mut keys: HashMap<[u8; 32], Entry> = HashMap::new();
    for r in buf.chunks(RECORD) {
        let Some((kind, e, d)) = (r.len() == RECORD).then(|| decode(r)).flatten() else {
            // Each batch was answered only after its own sync, so nothing answered can be lost here.
            tracing::warn!(path = %what.display(), "idempotency log: torn or corrupt tail dropped");
            break;
        };
        match kind {
            KIND_CLAIM if e.expires_ms > now_ms => {
                keys.entry(d).or_insert(e);
            }
            KIND_RELEASE => {
                keys.remove(&d);
            }
            _ => {}
        }
    }
    keys
}

impl IdemTable {
    /// Opens (or creates) the table in `dir` at wall time `now_ms`: reads every whole, valid record (a torn or
    /// corrupt tail is dropped), forgets keys past their horizon and rewrites the log compactly.
    pub fn open(dir: &Path, now_ms: u64) -> io::Result<Self> {
        Self::open_with(dir, now_ms, WORLD_CAP)
    }

    /// [`IdemTable::open`] with a world cap (tests).
    pub fn open_with(dir: &Path, now_ms: u64, world_cap: usize) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(LOG_FILE);
        let mut buf = Vec::new();
        if let Ok(mut f) = File::open(&path) {
            f.read_to_end(&mut buf)?;
        }
        let keys = replay(&buf, now_ms, &path);
        let mut me = Self {
            dir: dir.to_path_buf(),
            log: OpenOptions::new().append(true).create(true).open(&path)?,
            per_res: HashMap::new(),
            keys,
            records: 0,
            world_cap: world_cap.max(1),
        };
        me.recount();
        me.compact()?;
        Ok(me)
    }

    fn recount(&mut self) {
        self.per_res.clear();
        for e in self.keys.values() {
            let n = self.per_res.entry(e.res).or_insert(0);
            *n = n.saturating_add(1);
        }
    }

    /// Live keys over every resource.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True if no key is live.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Live keys of one calling resource.
    pub fn resource_len(&self, resource: &str) -> usize {
        self.per_res
            .get(&res_tag(resource.as_bytes()))
            .copied()
            .unwrap_or(0)
    }

    /// Claims one key (a batch of one: durable before it returns `Fresh`).
    pub fn claim(&mut self, req: ClaimReq<'_>, now_ms: u64) -> Result<Claim, IdemError> {
        match self.apply_batch(&[Op::Claim(req)], now_ms).pop() {
            Some(Ok(Outcome::Claim(c))) => Ok(c),
            Some(Ok(Outcome::Released(_))) | None => Err(IdemError::Bad("no outcome")),
            Some(Err(e)) => Err(e),
        }
    }

    /// Releases one key (durable before it returns).
    pub fn release(
        &mut self,
        resource: &str,
        target: &str,
        key: &[u8],
        now_ms: u64,
    ) -> Result<bool, IdemError> {
        let op = Op::Release {
            resource,
            target,
            key,
        };
        match self.apply_batch(&[op], now_ms).pop() {
            Some(Ok(Outcome::Released(b))) => Ok(b),
            Some(Ok(Outcome::Claim(_))) | None => Err(IdemError::Bad("no outcome")),
            Some(Err(e)) => Err(e),
        }
    }

    /// Applies a batch: decides every operation in order (later operations see earlier ones), writes every record,
    /// then **one** `sync_data` (group commit). If the write or the sync fails, nothing of the batch takes effect and
    /// every operation that needed a record answers [`IdemError::Io`]; answers that changed nothing (`Seen`, `Full`)
    /// stand.
    pub fn apply_batch(&mut self, ops: &[Op<'_>], now_ms: u64) -> Vec<Result<Outcome, IdemError>> {
        // A tentative view over the committed one.
        let mut added: HashMap<[u8; 32], Entry> = HashMap::new();
        let mut removed: Vec<[u8; 32]> = Vec::new();
        let mut delta: HashMap<[u8; 16], isize> = HashMap::new();
        let mut out: Vec<Result<Outcome, IdemError>> = Vec::with_capacity(ops.len());
        let mut wrote: Vec<bool> = Vec::with_capacity(ops.len());
        let mut buf: Vec<u8> = Vec::with_capacity(ops.len().saturating_mul(RECORD));
        let mut live_total = self.keys.len();
        for op in ops {
            match *op {
                Op::Claim(r) => {
                    if r.resource.is_empty() || r.target.is_empty() || r.key.is_empty() {
                        out.push(Err(IdemError::Bad("empty field")));
                        wrote.push(false);
                        continue;
                    }
                    let d = digest(r.resource.as_bytes(), r.target.as_bytes(), r.key);
                    let current = added.get(&d).copied().or_else(|| {
                        (!removed.contains(&d))
                            .then(|| self.keys.get(&d).copied())
                            .flatten()
                    });
                    if let Some(e) = current.filter(|e| e.expires_ms > now_ms) {
                        out.push(Ok(Outcome::Claim(Claim::Seen { first_ms: e.at_ms })));
                        wrote.push(false);
                        continue;
                    }
                    let res = res_tag(r.resource.as_bytes());
                    let quota = r.quota.clamp(1, self.world_cap);
                    let held = self.per_res.get(&res).copied().unwrap_or(0);
                    let held = held.saturating_add_signed(delta.get(&res).copied().unwrap_or(0));
                    if held >= quota {
                        out.push(Err(IdemError::Full));
                        wrote.push(false);
                        continue;
                    }
                    if live_total >= self.world_cap {
                        out.push(Err(IdemError::WorldFull));
                        wrote.push(false);
                        continue;
                    }
                    let horizon = r.horizon_ms.clamp(MIN_HORIZON_MS, MAX_HORIZON_MS);
                    let e = Entry {
                        res,
                        at_ms: now_ms,
                        expires_ms: now_ms.saturating_add(horizon),
                    };
                    buf.extend_from_slice(&encode(KIND_CLAIM, &e, &d));
                    added.insert(d, e);
                    let n = delta.entry(res).or_insert(0);
                    *n = n.saturating_add(1);
                    live_total = live_total.saturating_add(1);
                    out.push(Ok(Outcome::Claim(Claim::Fresh)));
                    wrote.push(true);
                }
                Op::Release {
                    resource,
                    target,
                    key,
                } => {
                    let d = digest(resource.as_bytes(), target.as_bytes(), key);
                    let current = added.remove(&d).or_else(|| {
                        (!removed.contains(&d))
                            .then(|| self.keys.get(&d).copied())
                            .flatten()
                    });
                    let Some(e) = current else {
                        out.push(Ok(Outcome::Released(false)));
                        wrote.push(false);
                        continue;
                    };
                    buf.extend_from_slice(&encode(KIND_RELEASE, &e, &d));
                    if self.keys.contains_key(&d) && !removed.contains(&d) {
                        removed.push(d);
                    }
                    let n = delta.entry(e.res).or_insert(0);
                    *n = n.saturating_sub(1);
                    live_total = live_total.saturating_sub(1);
                    out.push(Ok(Outcome::Released(true)));
                    wrote.push(true);
                }
            }
        }
        if buf.is_empty() {
            return out;
        }
        let durable = self.log.write_all(&buf).and_then(|()| self.log.sync_data());
        if let Err(e) = durable {
            tracing::error!(error = %e, "idempotency log not written: the batch is refused");
            return out
                .into_iter()
                .zip(wrote)
                .map(|(o, w)| {
                    if w {
                        Err(IdemError::Io(io::Error::new(e.kind(), e.to_string())))
                    } else {
                        o
                    }
                })
                .collect();
        }
        self.records = self.records.saturating_add(buf.len() / RECORD);
        for d in removed {
            self.keys.remove(&d);
        }
        for (d, e) in added {
            self.keys.insert(d, e);
        }
        self.recount();
        if self.records > self.keys.len().saturating_mul(2).max(1024)
            && let Err(e) = self.compact()
        {
            tracing::warn!(error = %e, "idempotency log not compacted");
        }
        out
    }

    /// Forgets keys past their horizon at `now_ms` (the log shrinks at the next compaction).
    pub fn prune(&mut self, now_ms: u64) -> usize {
        let before = self.keys.len();
        self.keys.retain(|_, e| e.expires_ms > now_ms);
        self.recount();
        before.saturating_sub(self.keys.len())
    }

    /// The live claims as backup bytes (the log format, claims only; [`BACKUP_MEMBER`]).
    pub fn export(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.keys.len().saturating_mul(RECORD));
        for (d, e) in &self.keys {
            buf.extend_from_slice(&encode(KIND_CLAIM, e, d));
        }
        buf
    }

    /// Rewrites the log with the live keys only (temp file, fsync, rename, fsync of the directory).
    fn compact(&mut self) -> io::Result<()> {
        let tmp = self.dir.join(format!("{LOG_FILE}.tmp"));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&self.export())?;
            f.sync_all()?;
        }
        let path = self.dir.join(LOG_FILE);
        std::fs::rename(&tmp, &path)?;
        sync_dir(&self.dir);
        self.log = OpenOptions::new().append(true).open(&path)?;
        self.records = self.keys.len();
        Ok(())
    }
}

/// The largest log [`export_dir`] reads: twice the world cap plus slack (compaction keeps the log under twice the
/// live keys, a batch beyond).
const MAX_LOG_BYTES: u64 = ((WORLD_CAP as u64) * 2 + 65_536) * (RECORD as u64);

/// The live claims of the table in `dir` at `now_ms`, as backup bytes ([`IdemTable::export`]'s format), read from
/// its log **without opening the table**: a backup reads it while the store's own table keeps writing (single
/// writer; records are fixed-size and checksummed, so a record being appended is a torn tail left out, and a
/// compaction replaces the file by rename). `None` if the table has no log yet.
///
/// A key is written and synced before its call's effect runs (P3), so a read taken *after* a store cut holds the key
/// of every effect in that cut: a restored world never runs such a call twice.
pub fn export_dir(dir: &Path, now_ms: u64) -> io::Result<Option<Vec<u8>>> {
    let path = dir.join(LOG_FILE);
    let f = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut buf = Vec::new();
    f.take(MAX_LOG_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_LOG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "idempotency log larger than the world cap allows",
        ));
    }
    let keys = replay(&buf, now_ms, &path);
    let mut out = Vec::with_capacity(keys.len().saturating_mul(RECORD));
    for (d, e) in &keys {
        out.extend_from_slice(&encode(KIND_CLAIM, e, d));
    }
    Ok(Some(out))
}

/// Checks backup bytes ([`BACKUP_MEMBER`]) without writing anything: whole, valid records. Returns how many.
pub fn check_backup(bytes: &[u8]) -> io::Result<usize> {
    if !bytes.len().is_multiple_of(RECORD) || bytes.chunks(RECORD).any(|r| decode(r).is_none()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "idempotency backup member: not whole, valid records",
        ));
    }
    Ok(bytes.len() / RECORD)
}

/// Restores a table from backup bytes ([`IdemTable::export`], [`export_dir`]) into `dir` (replacing its log), keeping
/// the claims still within their horizon at `now_ms`. Refuses bytes that are not whole, valid records.
pub fn import(dir: &Path, bytes: &[u8], now_ms: u64) -> io::Result<IdemTable> {
    check_backup(bytes)?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{LOG_FILE}.import"));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, dir.join(LOG_FILE))?;
    sync_dir(dir);
    IdemTable::open(dir, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000;
    const DAY: u64 = 24 * 3600 * 1000;

    fn req<'a>(resource: &'a str, key: &'a [u8]) -> ClaimReq<'a> {
        ClaimReq {
            resource,
            target: "shop/orders",
            key,
            quota: DEFAULT_QUOTA,
            horizon_ms: DEFAULT_HORIZON_MS,
        }
    }

    /// P3: a key claimed before a crash of the process is still claimed after it (the process is "killed": the table
    /// is dropped without any shutdown and a half-written record follows the last claim).
    #[test]
    fn claimed_keys_survive_a_kill_and_a_torn_tail() {
        let d = tempfile::tempdir().unwrap();
        {
            let mut t = IdemTable::open(d.path(), T0).unwrap();
            assert_eq!(t.claim(req("shop", b"k1"), T0).unwrap(), Claim::Fresh);
            assert_eq!(t.claim(req("shop", b"k2"), T0 + 5).unwrap(), Claim::Fresh);
            assert_eq!(
                t.claim(req("shop", b"k1"), T0 + 9).unwrap(),
                Claim::Seen { first_ms: T0 }
            );
            // The same key of another calling resource, or at another target, is another key.
            assert_eq!(t.claim(req("bank", b"k1"), T0).unwrap(), Claim::Fresh);
            let other = ClaimReq {
                target: "shop/other",
                ..req("shop", b"k1")
            };
            assert_eq!(t.claim(other, T0).unwrap(), Claim::Fresh);
            drop(t);
        }
        let mut f = OpenOptions::new()
            .append(true)
            .open(d.path().join(LOG_FILE))
            .unwrap();
        f.write_all(&[7u8; 20]).unwrap();
        drop(f);
        let mut t = IdemTable::open(d.path(), T0 + 60_000).unwrap();
        assert_eq!(t.len(), 4);
        assert_eq!(
            t.claim(req("shop", b"k1"), T0 + 60_000).unwrap(),
            Claim::Seen { first_ms: T0 },
            "a call that may have run before the kill is never run again"
        );
        assert_eq!(
            t.claim(req("shop", b"k3"), T0 + 60_000).unwrap(),
            Claim::Fresh
        );
    }

    #[test]
    fn keys_live_for_their_resource_horizon_and_then_expire() {
        let d = tempfile::tempdir().unwrap();
        let mut t = IdemTable::open(d.path(), T0).unwrap();
        assert_eq!(t.claim(req("s", b"k"), T0).unwrap(), Claim::Fresh);
        assert!(matches!(
            t.claim(req("s", b"k"), T0 + DAY - 1).unwrap(),
            Claim::Seen { .. }
        ));
        assert_eq!(t.claim(req("s", b"k"), T0 + DAY).unwrap(), Claim::Fresh);
        // A 1 h horizon (the configured minimum); a lower value is clamped up to it.
        let short = ClaimReq {
            horizon_ms: 1,
            ..req("s", b"short")
        };
        assert_eq!(t.claim(short, T0).unwrap(), Claim::Fresh);
        assert!(matches!(
            t.claim(short, T0 + MIN_HORIZON_MS - 1).unwrap(),
            Claim::Seen { .. }
        ));
        assert_eq!(t.claim(short, T0 + MIN_HORIZON_MS).unwrap(), Claim::Fresh);
        drop(t);
        let t = IdemTable::open(d.path(), T0 + 3 * DAY).unwrap();
        assert!(t.is_empty(), "expired keys are compacted away at open");
    }

    /// Contracts P3 revision 4.4 (W6secu-1): the quota is per calling resource and never evicts; a resource at its
    /// quota is refused, another resource's claims are not.
    #[test]
    fn a_full_resource_refuses_only_its_own_new_keys() {
        let d = tempfile::tempdir().unwrap();
        let mut t = IdemTable::open(d.path(), T0).unwrap();
        let small = |key: &'static [u8]| ClaimReq {
            quota: 2,
            ..req("hostile", key)
        };
        assert_eq!(t.claim(small(b"a"), T0).unwrap(), Claim::Fresh);
        assert_eq!(t.claim(small(b"b"), T0).unwrap(), Claim::Fresh);
        assert!(matches!(t.claim(small(b"c"), T0), Err(IdemError::Full)));
        assert!(matches!(
            t.claim(small(b"a"), T0).unwrap(),
            Claim::Seen { .. }
        ));
        // Another resource is untouched.
        assert_eq!(t.claim(req("honest", b"c"), T0).unwrap(), Claim::Fresh);
        assert_eq!(t.resource_len("hostile"), 2);
        assert_eq!(t.resource_len("honest"), 1);
        // The world cap bounds the sum.
        let d2 = tempfile::tempdir().unwrap();
        let mut w = IdemTable::open_with(d2.path(), T0, 2).unwrap();
        assert_eq!(w.claim(req("a", b"1"), T0).unwrap(), Claim::Fresh);
        assert_eq!(w.claim(req("b", b"1"), T0).unwrap(), Claim::Fresh);
        assert!(matches!(
            w.claim(req("c", b"1"), T0),
            Err(IdemError::WorldFull)
        ));
    }

    /// A claim of a call answered "not run" before its turn started is released: a retry runs. The release is
    /// durable (survives a kill) and frees the resource's quota.
    #[test]
    fn a_released_key_can_be_claimed_again_also_after_a_restart() {
        let d = tempfile::tempdir().unwrap();
        let mut t = IdemTable::open(d.path(), T0).unwrap();
        assert_eq!(t.claim(req("shop", b"k"), T0).unwrap(), Claim::Fresh);
        assert!(t.release("shop", "shop/orders", b"k", T0 + 1).unwrap());
        assert!(!t.release("shop", "shop/orders", b"k", T0 + 1).unwrap());
        assert_eq!(t.resource_len("shop"), 0);
        drop(t);
        let mut t = IdemTable::open(d.path(), T0 + 2).unwrap();
        assert!(t.is_empty());
        assert_eq!(t.claim(req("shop", b"k"), T0 + 2).unwrap(), Claim::Fresh);
    }

    /// Group commit: a batch decides in order (a second claim of a key in the same batch is `Seen`) and is written
    /// with one sync; claims and releases mix.
    #[test]
    fn a_batch_decides_in_order_and_commits_once() {
        let d = tempfile::tempdir().unwrap();
        let mut t = IdemTable::open(d.path(), T0).unwrap();
        let ops = [
            Op::Claim(req("shop", b"x")),
            Op::Claim(req("shop", b"x")),
            Op::Claim(req("shop", b"y")),
            Op::Release {
                resource: "shop",
                target: "shop/orders",
                key: b"y",
            },
            Op::Claim(req("shop", b"y")),
        ];
        let out: Vec<Outcome> = t
            .apply_batch(&ops, T0)
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            out,
            vec![
                Outcome::Claim(Claim::Fresh),
                Outcome::Claim(Claim::Seen { first_ms: T0 }),
                Outcome::Claim(Claim::Fresh),
                Outcome::Released(true),
                Outcome::Claim(Claim::Fresh),
            ]
        );
        assert_eq!(t.len(), 2);
        drop(t);
        let t = IdemTable::open(d.path(), T0 + 1).unwrap();
        assert_eq!(t.len(), 2);
    }

    /// The table is part of backups: export → import keeps every live claim (and refuses garbage).
    #[test]
    fn claims_survive_a_backup_and_restore_round_trip() {
        let d = tempfile::tempdir().unwrap();
        let mut t = IdemTable::open(d.path(), T0).unwrap();
        for i in 0..100u32 {
            assert_eq!(
                t.claim(req("shop", &i.to_le_bytes()), T0).unwrap(),
                Claim::Fresh
            );
        }
        let member = t.export();
        drop(t);
        let restored = tempfile::tempdir().unwrap();
        let mut r = import(restored.path(), &member, T0 + 10).unwrap();
        assert_eq!(r.len(), 100);
        assert!(matches!(
            r.claim(req("shop", &7u32.to_le_bytes()), T0 + 10).unwrap(),
            Claim::Seen { .. }
        ));
        assert!(import(restored.path(), &[1, 2, 3], T0).is_err());
    }

    /// R0-2 (wave 7): a backup reads the live claims from the log while the table stays open and writing (no second
    /// writer, no compaction from the reader); released and expired keys are left out, a record being appended is a
    /// torn tail, and a table without a log exports nothing.
    #[test]
    fn export_dir_reads_the_live_claims_while_the_table_is_open() {
        let d = tempfile::tempdir().unwrap();
        assert!(export_dir(d.path(), T0).unwrap().is_none());
        let mut t = IdemTable::open(d.path(), T0).unwrap();
        for k in [b"a", b"b", b"c"] {
            assert_eq!(t.claim(req("shop", k), T0).unwrap(), Claim::Fresh);
        }
        assert!(t.release("shop", "shop/orders", b"b", T0).unwrap());
        let short = ClaimReq {
            horizon_ms: MIN_HORIZON_MS,
            ..req("bank", b"d")
        };
        assert_eq!(t.claim(short, T0).unwrap(), Claim::Fresh);
        // Half a record being appended.
        let mut f = OpenOptions::new()
            .append(true)
            .open(d.path().join(LOG_FILE))
            .unwrap();
        f.write_all(&[KIND_CLAIM; 30]).unwrap();
        drop(f);
        let before = std::fs::read(d.path().join(LOG_FILE)).unwrap();
        let member = export_dir(d.path(), T0 + MIN_HORIZON_MS).unwrap().unwrap();
        assert_eq!(
            std::fs::read(d.path().join(LOG_FILE)).unwrap(),
            before,
            "the reader writes nothing"
        );
        assert_eq!(
            check_backup(&member).unwrap(),
            2,
            "a and c: b released, d expired"
        );
        let restored = tempfile::tempdir().unwrap();
        let mut r = import(restored.path(), &member, T0 + MIN_HORIZON_MS).unwrap();
        for k in [b"a", b"c"] {
            assert_eq!(
                r.claim(req("shop", k), T0 + MIN_HORIZON_MS).unwrap(),
                Claim::Seen { first_ms: T0 }
            );
        }
        assert_eq!(
            r.claim(req("shop", b"b"), T0 + MIN_HORIZON_MS).unwrap(),
            Claim::Fresh
        );
        assert!(check_backup(&member[..member.len() - 1]).is_err());
        drop(t);
    }

    #[test]
    fn the_log_is_compacted_and_stays_readable() {
        let d = tempfile::tempdir().unwrap();
        let mut t = IdemTable::open(d.path(), T0).unwrap();
        for i in 0..3000u32 {
            assert_eq!(
                t.claim(req("s", &i.to_le_bytes()), T0).unwrap(),
                Claim::Fresh
            );
        }
        drop(t);
        let len = std::fs::metadata(d.path().join(LOG_FILE)).unwrap().len();
        assert_eq!(len, 3000 * RECORD as u64);
        let mut t = IdemTable::open(d.path(), T0 + 1).unwrap();
        assert_eq!(t.len(), 3000);
        assert!(matches!(
            t.claim(req("s", &7u32.to_le_bytes()), T0 + 1).unwrap(),
            Claim::Seen { .. }
        ));
    }
}
