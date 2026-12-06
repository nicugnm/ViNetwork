// SPDX-License-Identifier: MIT OR Apache-2.0
//! The management audit trail (contracts rev 3 §5.18 "Placement powers and mass actions are audited from M1";
//! threat model §9 `mgmt` audit family: `login`, `kick`, …, hash-chained with `chain` = SHA-256 of the previous
//! record).
//!
//! Every admitted connection (`login`), every refused one, and every mutating command (`kick` in M1) becomes one
//! chained JSON line. Durable storage is the [`AuditSink`] the integrator provides (the child's log descriptor and
//! the store's audit log, threat model §9 *Writers*); the in-memory tail is bounded.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Records kept in memory `[INVENTED]`.
pub const AUDIT_TAIL: usize = 1024;

/// One audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    /// Sequence number.
    pub seq: u64,
    /// Time (UTC ms).
    pub at: u64,
    /// `mgmt.login`, `mgmt.kick`, …
    pub r#type: String,
    /// What the framework did (`none`, `deny`, `kick`).
    pub action: String,
    /// Peer uid.
    pub uid: u32,
    /// Peer pid, if known.
    pub pid: Option<i32>,
    /// Command-specific detail (no secrets; client text escaped by JSON, ≤256 B).
    pub detail: String,
    /// Previous record hash (hex).
    pub prev: String,
    /// This record's hash (hex).
    pub chain: String,
}

#[derive(Serialize)]
struct Body<'a> {
    seq: u64,
    at: u64,
    r#type: &'a str,
    action: &'a str,
    uid: u32,
    pid: Option<i32>,
    detail: &'a str,
}

/// Durable audit destination.
pub trait AuditSink: Send {
    /// Appends one line.
    fn append(&mut self, line: &str) -> io::Result<()>;
}

/// Discards lines (tests, dev).
#[derive(Debug, Default)]
pub struct NullAuditSink;

impl AuditSink for NullAuditSink {
    fn append(&mut self, _line: &str) -> io::Result<()> {
        Ok(())
    }
}

/// Append-only, fsync-per-record JSONL file sink (`0600` on Unix; ADR-0007 §D7, threat model §9).
#[derive(Debug)]
pub struct FileAuditSink {
    file: File,
}

impl FileAuditSink {
    /// Opens or creates `path` in append mode (`0600` on Unix), creating parent directories if absent.
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        Ok(Self { file })
    }
}

impl AuditSink for FileAuditSink {
    fn append(&mut self, line: &str) -> io::Result<()> {
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.sync_data()
    }
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let start = i.checked_mul(2)?;
        let end = start.checked_add(2)?;
        let pair = s.get(start..end)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for n in [b >> 4, b & 15] {
            if let Some(&c) = H.get(usize::from(n)) {
                s.push(char::from(c));
            }
        }
    }
    s
}

/// What to record.
#[derive(Debug, Clone, Copy)]
pub struct AuditEntry<'a> {
    /// Time (UTC ms).
    pub at: u64,
    /// Event type.
    pub r#type: &'a str,
    /// Action.
    pub action: &'a str,
    /// Peer uid.
    pub uid: u32,
    /// Peer pid.
    pub pid: Option<i32>,
    /// Detail.
    pub detail: &'a str,
}

/// The chained audit log.
pub struct AuditLog {
    next_seq: u64,
    last: [u8; 32],
    tail: VecDeque<AuditRecord>,
    sink: Box<dyn AuditSink>,
}

impl core::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuditLog")
            .field("next_seq", &self.next_seq)
            .finish_non_exhaustive()
    }
}

impl AuditLog {
    /// A new log.
    pub fn new(sink: Box<dyn AuditSink>) -> Self {
        Self {
            next_seq: 0,
            last: [0; 32],
            tail: VecDeque::new(),
            sink,
        }
    }

    /// Opens an append-only hash-chained JSONL audit log at `path`, verifying the full existing chain from
    /// genesis before resuming (`InvalidData` on any malformed or tampered record — fail closed).
    pub fn open_file(path: &Path) -> io::Result<Self> {
        let mut existing = Vec::new();
        if path.exists() {
            let f = File::open(path)?;
            for (line_no, raw) in BufReader::new(f).lines().enumerate() {
                let line = raw?;
                if line.trim().is_empty() {
                    continue;
                }
                let rec: AuditRecord = serde_json::from_str(&line).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "corrupt audit record at line {}: {e}",
                            line_no.saturating_add(1)
                        ),
                    )
                })?;
                existing.push(rec);
            }
            if let Err(bad) = verify_chain(&existing) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("audit hash chain broken at record {bad}"),
                ));
            }
        }
        let next_seq = u64::try_from(existing.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "audit record count overflow")
        })?;
        let last = match existing.last() {
            Some(r) => parse_hex32(&r.chain).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid audit head hash hex")
            })?,
            None => [0u8; 32],
        };
        let keep_from = existing.len().saturating_sub(AUDIT_TAIL);
        let tail: VecDeque<AuditRecord> = existing
            .get(keep_from..)
            .unwrap_or(&[])
            .iter()
            .cloned()
            .collect();
        let sink = FileAuditSink::open(path)?;
        Ok(Self {
            next_seq,
            last,
            tail,
            sink: Box::new(sink),
        })
    }

    /// Appends a record; `Err` if the sink failed (the caller then refuses the mutating command: fail closed).
    pub fn append(&mut self, e: AuditEntry<'_>) -> io::Result<AuditRecord> {
        let detail: String = e.detail.chars().take(256).collect();
        let body = Body {
            seq: self.next_seq,
            at: e.at,
            r#type: e.r#type,
            action: e.action,
            uid: e.uid,
            pid: e.pid,
            detail: &detail,
        };
        let json = serde_json::to_vec(&body).map_err(io::Error::other)?;
        let mut h = Sha256::new();
        h.update(self.last);
        h.update(&json);
        let hash: [u8; 32] = h.finalize().into();
        let rec = AuditRecord {
            seq: self.next_seq,
            at: e.at,
            r#type: e.r#type.to_owned(),
            action: e.action.to_owned(),
            uid: e.uid,
            pid: e.pid,
            detail,
            prev: hex(&self.last),
            chain: hex(&hash),
        };
        let line = serde_json::to_string(&rec).map_err(io::Error::other)?;
        self.sink.append(&line)?;
        self.next_seq = self.next_seq.saturating_add(1);
        self.last = hash;
        if self.tail.len() >= AUDIT_TAIL {
            self.tail.pop_front();
        }
        self.tail.push_back(rec.clone());
        Ok(rec)
    }

    /// The in-memory tail.
    pub fn tail(&self) -> impl Iterator<Item = &AuditRecord> {
        self.tail.iter()
    }

    /// Current chain head `(next_seq, head_hash)`. When `next_seq == 0`, `head_hash` is all zeros.
    pub const fn head(&self) -> (u64, [u8; 32]) {
        (self.next_seq, self.last)
    }
}

/// Recomputes the chain over records (oldest first, starting at seq 0). Returns the count or the first bad index.
pub fn verify_chain(records: &[AuditRecord]) -> Result<usize, usize> {
    let mut last = [0u8; 32];
    for (i, r) in records.iter().enumerate() {
        let body = Body {
            seq: r.seq,
            at: r.at,
            r#type: &r.r#type,
            action: &r.action,
            uid: r.uid,
            pid: r.pid,
            detail: &r.detail,
        };
        let json = serde_json::to_vec(&body).map_err(|_| i)?;
        let mut h = Sha256::new();
        h.update(last);
        h.update(&json);
        let hash: [u8; 32] = h.finalize().into();
        if u64::try_from(i).ok() != Some(r.seq) || r.prev != hex(&last) || r.chain != hex(&hash) {
            return Err(i);
        }
        last = hash;
    }
    Ok(records.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_and_tamper() {
        let mut log = AuditLog::new(Box::new(NullAuditSink));
        for i in 0..3u64 {
            log.append(AuditEntry {
                at: i,
                r#type: "mgmt.kick",
                action: "kick",
                uid: 1000,
                pid: Some(1),
                detail: "session=5",
            })
            .unwrap();
        }
        let mut recs: Vec<_> = log.tail().cloned().collect();
        assert_eq!(verify_chain(&recs), Ok(3));
        recs[1].detail = "session=6".into();
        assert_eq!(verify_chain(&recs), Err(1));
    }

    struct Broken;
    impl AuditSink for Broken {
        fn append(&mut self, _: &str) -> io::Result<()> {
            Err(io::Error::other("full"))
        }
    }

    #[test]
    fn sink_failure_surfaces() {
        let mut log = AuditLog::new(Box::new(Broken));
        let e = AuditEntry {
            at: 0,
            r#type: "mgmt.kick",
            action: "kick",
            uid: 0,
            pid: None,
            detail: "",
        };
        assert!(log.append(e).is_err());
        assert_eq!(log.tail().count(), 0);
    }

    #[test]
    fn file_audit_log_resumes_hash_chain_across_restarts_and_rejects_tampering() {
        let dir = std::env::temp_dir().join(format!(
            "vn-mgmt-audit-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let path = dir.join("audit.jsonl");
        {
            let mut log = AuditLog::open_file(&path).unwrap();
            for seq in 0..2 {
                log.append(AuditEntry {
                    at: 100 + seq,
                    r#type: "mgmt.kick",
                    action: "kick",
                    uid: 1000,
                    pid: Some(42),
                    detail: "first-boot",
                })
                .unwrap();
            }
        }
        {
            let mut log = AuditLog::open_file(&path).unwrap();
            assert_eq!(log.head().0, 2);
            log.append(AuditEntry {
                at: 200,
                r#type: "mgmt.reload",
                action: "reload",
                uid: 1000,
                pid: Some(43),
                detail: "second-boot",
            })
            .unwrap();
            assert_eq!(log.head().0, 3);
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let recs: Vec<AuditRecord> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(verify_chain(&recs), Ok(3));

        // Tamper with one record -> reopen MUST fail closed!
        let tampered = raw.replacen("first-boot", "forged-act", 1);
        std::fs::write(&path, tampered).unwrap();
        assert!(AuditLog::open_file(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
