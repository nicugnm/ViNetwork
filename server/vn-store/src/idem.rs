// SPDX-License-Identifier: MIT OR Apache-2.0
//! Durable idempotency keys of service calls (contracts §5.3 P3; ADR-0004 rev 4.2 / runtime-architect ruling 5;
//! ADR-0008 §D7 records): "never twice" across restarts of the node that runs the calls.
//!
//! A key is claimed **before** its call runs. A claim answers [`Claim::Fresh`] once per key within the horizon and
//! [`Claim::Seen`] for every later claim, also after any restart of the process holding the table (each claim is
//! appended and `fsync`ed before it is answered). A full table refuses new keys ([`IdemError::Full`]); a key is never
//! evicted before its horizon, so "full" can never turn into "run twice".
//!
//! | Item | Value |
//! |---|---|
//! | key | SHA-256 over `scope ‖ 0x00 ‖ key` (scope = the service, key = the CallId or an owner idempotency key) |
//! | horizon | ≥ 24 h ([`HORIZON_MS`] = 25 h `[INVENTED]` margin), by the wall clock at claim time |
//! | capacity | [`MAX_KEYS`] live keys `[INVENTED]` |
//! | file | `idem.log`: fixed 44-byte records `at_ms u64 LE ‖ digest [32] ‖ crc32 u32 LE` (torn tail dropped at open) |
//! | compaction | at open and when the file holds twice the live keys: rewrite (temp file, fsync, rename, fsync dir) |
//!
//! **Clock.** Expiry is the only use of the wall clock: a key is kept for [`HORIZON_MS`] after the wall time of its
//! claim. Steps of seconds (this deployment's hosts step `CLOCK_REALTIME` by ~2 s) do not matter at that scale; a
//! backwards step only keeps keys longer; a large forward step could expire keys early, which [`HORIZON_MS`]'s hour
//! of margin absorbs (`[ASSUMED]` NTP-disciplined hosts, ADR-0012).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// How long a claimed key is remembered: 25 h, the ≥24 h of the ruling plus an hour of clock margin `[INVENTED]`.
pub const HORIZON_MS: u64 = 25 * 3600 * 1000;
/// Live keys at most `[INVENTED]` (≈ 11 MiB of log; beyond: new calls are refused, never evicted).
pub const MAX_KEYS: usize = 1 << 18;
/// The log file in the table's directory.
pub const LOG_FILE: &str = "idem.log";
const RECORD: usize = 8 + 32 + 4;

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

/// Why a claim failed.
#[derive(Debug, thiserror::Error)]
pub enum IdemError {
    /// [`MAX_KEYS`] live keys: new keys are refused until older ones expire.
    #[error("the idempotency-key table is full")]
    Full,
    /// The log could not be written (the claim is not durable: refused).
    #[error("idempotency log: {0}")]
    Io(#[from] io::Error),
}

/// The durable key table (one per store; single writer).
#[derive(Debug)]
pub struct IdemTable {
    dir: PathBuf,
    log: File,
    keys: HashMap<[u8; 32], u64>,
    records: usize,
    max_keys: usize,
}

/// The table key of `key` in `scope`.
pub fn digest(scope: &[u8], key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(scope);
    h.update([0u8]);
    h.update(key);
    h.finalize().into()
}

fn crc(b: &[u8]) -> u32 {
    // CRC-32 (IEEE), bitwise: records are tiny and written once per claim.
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

fn encode(at_ms: u64, d: &[u8; 32]) -> [u8; RECORD] {
    let mut body = [0u8; 40];
    let (a, b) = body.split_at_mut(8);
    a.copy_from_slice(&at_ms.to_le_bytes());
    b.copy_from_slice(d);
    let c = crc(&body).to_le_bytes();
    let mut r = [0u8; RECORD];
    let (x, y) = r.split_at_mut(40);
    x.copy_from_slice(&body);
    y.copy_from_slice(&c);
    r
}

fn decode(r: &[u8]) -> Option<(u64, [u8; 32])> {
    let at = u64::from_le_bytes(r.get(..8)?.try_into().ok()?);
    let d: [u8; 32] = r.get(8..40)?.try_into().ok()?;
    let c = u32::from_le_bytes(r.get(40..44)?.try_into().ok()?);
    (crc(r.get(..40)?) == c).then_some((at, d))
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

impl IdemTable {
    /// Opens (or creates) the table in `dir` at wall time `now_ms`: reads every whole, valid record (a torn or
    /// corrupt tail is dropped), forgets keys past the horizon and rewrites the log compactly.
    pub fn open(dir: &Path, now_ms: u64) -> io::Result<Self> {
        Self::open_with(dir, now_ms, MAX_KEYS)
    }

    /// [`IdemTable::open`] with a capacity (tests).
    pub fn open_with(dir: &Path, now_ms: u64, max_keys: usize) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(LOG_FILE);
        let mut keys: HashMap<[u8; 32], u64> = HashMap::new();
        if let Ok(mut f) = File::open(&path) {
            let mut buf = Vec::new();
            f.read_to_end(&mut buf)?;
            for r in buf.chunks(RECORD) {
                let Some((at, d)) = (r.len() == RECORD).then(|| decode(r)).flatten() else {
                    // A torn or corrupt record: the tail after it is not trusted (each claim was answered only after
                    // its own fsync, so nothing answered can be lost here).
                    tracing::warn!(path = %path.display(), "idempotency log: torn or corrupt tail dropped");
                    break;
                };
                if at.saturating_add(HORIZON_MS) > now_ms {
                    keys.entry(d).or_insert(at);
                }
            }
        }
        let mut me = Self {
            dir: dir.to_path_buf(),
            log: OpenOptions::new().append(true).create(true).open(&path)?,
            keys,
            records: 0,
            max_keys,
        };
        me.compact()?;
        Ok(me)
    }

    /// Live keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True if no key is live.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Claims `key` in `scope` at wall time `now_ms` (durable before it returns `Fresh`).
    pub fn claim(&mut self, scope: &[u8], key: &[u8], now_ms: u64) -> Result<Claim, IdemError> {
        let d = digest(scope, key);
        if let Some(at) = self.keys.get(&d) {
            if at.saturating_add(HORIZON_MS) > now_ms {
                return Ok(Claim::Seen { first_ms: *at });
            }
            self.keys.remove(&d);
        }
        if self.keys.len() >= self.max_keys {
            self.prune(now_ms);
            if self.keys.len() >= self.max_keys {
                return Err(IdemError::Full);
            }
        }
        self.log.write_all(&encode(now_ms, &d))?;
        self.log.sync_data()?;
        self.records = self.records.saturating_add(1);
        self.keys.insert(d, now_ms);
        if self.records > self.keys.len().saturating_mul(2).max(1024) {
            self.compact()?;
        }
        Ok(Claim::Fresh)
    }

    /// Forgets keys past the horizon at `now_ms` (the log shrinks at the next compaction).
    pub fn prune(&mut self, now_ms: u64) -> usize {
        let before = self.keys.len();
        self.keys
            .retain(|_, at| at.saturating_add(HORIZON_MS) > now_ms);
        before.saturating_sub(self.keys.len())
    }

    /// Rewrites the log with the live keys only (temp file, fsync, rename, fsync of the directory).
    fn compact(&mut self) -> io::Result<()> {
        let tmp = self.dir.join(format!("{LOG_FILE}.tmp"));
        {
            let mut f = File::create(&tmp)?;
            let mut buf = Vec::with_capacity(self.keys.len().saturating_mul(RECORD));
            for (d, at) in &self.keys {
                buf.extend_from_slice(&encode(*at, d));
            }
            f.write_all(&buf)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000;

    /// RA ruling 5 / P3: a key claimed before a crash of the process is still claimed after it (the process is
    /// "killed": the table is dropped without any shutdown and a half-written record follows the last claim).
    #[test]
    fn claimed_keys_survive_a_kill_and_a_torn_tail() {
        let d = tempfile::tempdir().unwrap();
        {
            let mut t = IdemTable::open(d.path(), T0).unwrap();
            assert_eq!(
                t.claim(b"shop/orders", b"call-1", T0).unwrap(),
                Claim::Fresh
            );
            assert_eq!(
                t.claim(b"shop/orders", b"call-2", T0 + 5).unwrap(),
                Claim::Fresh
            );
            assert_eq!(
                t.claim(b"shop/orders", b"call-1", T0 + 9).unwrap(),
                Claim::Seen { first_ms: T0 }
            );
            // The same key in another scope is another key.
            assert_eq!(t.claim(b"shop/other", b"call-1", T0).unwrap(), Claim::Fresh);
            // No shutdown step exists to skip: every answered claim was fsynced; dropping is a kill.
            drop(t);
        }
        // A torn record after the last answered claim.
        let mut f = OpenOptions::new()
            .append(true)
            .open(d.path().join(LOG_FILE))
            .unwrap();
        f.write_all(&[7u8; 20]).unwrap();
        drop(f);
        let mut t = IdemTable::open(d.path(), T0 + 60_000).unwrap();
        assert_eq!(t.len(), 3);
        assert_eq!(
            t.claim(b"shop/orders", b"call-1", T0 + 60_000).unwrap(),
            Claim::Seen { first_ms: T0 },
            "a call that may have run before the kill is never run again"
        );
        assert_eq!(
            t.claim(b"shop/orders", b"call-2", T0 + 60_000).unwrap(),
            Claim::Seen { first_ms: T0 + 5 }
        );
        assert_eq!(
            t.claim(b"shop/orders", b"call-3", T0 + 60_000).unwrap(),
            Claim::Fresh
        );
    }

    #[test]
    fn keys_live_at_least_24_hours_and_then_expire() {
        let d = tempfile::tempdir().unwrap();
        let mut t = IdemTable::open(d.path(), T0).unwrap();
        assert_eq!(t.claim(b"s", b"k", T0).unwrap(), Claim::Fresh);
        let day = 24 * 3600 * 1000;
        assert!(matches!(
            t.claim(b"s", b"k", T0 + day).unwrap(),
            Claim::Seen { .. }
        ));
        drop(t);
        let mut t = IdemTable::open(d.path(), T0 + day).unwrap();
        assert!(matches!(
            t.claim(b"s", b"k", T0 + day).unwrap(),
            Claim::Seen { .. }
        ));
        assert_eq!(t.claim(b"s", b"k", T0 + HORIZON_MS).unwrap(), Claim::Fresh);
        drop(t);
        let t = IdemTable::open(d.path(), T0 + 2 * HORIZON_MS + 1).unwrap();
        assert!(t.is_empty(), "expired keys are compacted away at open");
    }

    /// A full table refuses new keys instead of evicting a live one (which could let a call run twice).
    #[test]
    fn a_full_table_refuses_new_keys_and_never_evicts_live_ones() {
        let d = tempfile::tempdir().unwrap();
        let mut t = IdemTable::open_with(d.path(), T0, 2).unwrap();
        assert_eq!(t.claim(b"s", b"a", T0).unwrap(), Claim::Fresh);
        assert_eq!(t.claim(b"s", b"b", T0 + 1).unwrap(), Claim::Fresh);
        assert!(matches!(t.claim(b"s", b"c", T0 + 2), Err(IdemError::Full)));
        assert!(matches!(
            t.claim(b"s", b"a", T0 + 3).unwrap(),
            Claim::Seen { .. }
        ));
        assert!(matches!(
            t.claim(b"s", b"b", T0 + 3).unwrap(),
            Claim::Seen { .. }
        ));
        // Once the oldest expires, a new key fits.
        assert_eq!(t.claim(b"s", b"c", T0 + HORIZON_MS).unwrap(), Claim::Fresh);
        assert!(matches!(
            t.claim(b"s", b"b", T0 + HORIZON_MS).unwrap(),
            Claim::Seen { .. }
        ));
    }

    #[test]
    fn the_log_is_compacted_and_stays_readable() {
        let d = tempfile::tempdir().unwrap();
        let mut t = IdemTable::open(d.path(), T0).unwrap();
        for i in 0..3000u32 {
            assert_eq!(t.claim(b"s", &i.to_le_bytes(), T0).unwrap(), Claim::Fresh);
        }
        drop(t);
        let len = std::fs::metadata(d.path().join(LOG_FILE)).unwrap().len();
        assert_eq!(len, 3000 * RECORD as u64);
        let mut t = IdemTable::open(d.path(), T0 + 1).unwrap();
        assert_eq!(t.len(), 3000);
        assert!(matches!(
            t.claim(b"s", &7u32.to_le_bytes(), T0 + 1).unwrap(),
            Claim::Seen { .. }
        ));
    }
}
