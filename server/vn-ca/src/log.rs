// SPDX-License-Identifier: MIT OR Apache-2.0
//! The append-only, hash-chained issuance log (contracts rev 3 §3.1 `ca` row: "append-only issuance log"; threat
//! model §9 `node` audit family: `enroll`, `cert_revoked`, `child_exit`; `chain` = SHA-256 of the previous record).
//!
//! Every token issuance, enrollment (accepted or refused), renewal and revocation becomes one JSON line:
//!
//! ```json
//! {"seq":3,"at":1764400000000,"world":"0000000000000007","event":{"type":"issued",...},"prev":"<hex>","hash":"<hex>"}
//! ```
//!
//! `hash = SHA-256(prev ‖ canonical JSON of {seq, at, world, event})`. [`verify_chain`] recomputes it, so a removed,
//! reordered or edited line is detected. The in-memory tail is bounded; durable storage is a [`LogSink`] (the
//! supervisor-provided log descriptor or the store's audit log, threat model §9 *Writers*).
//!
//! **Issuance fails closed:** [`crate::service::Ca`] refuses to hand out a certificate whose record could not be
//! appended. Revocation never waits for the log (the deny-list is updated first).

use std::collections::VecDeque;
use std::io;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vn_types::{UnixMillis, WorldId};

use crate::secrets::hex_lower;

/// In-memory tail length `[INVENTED]`.
pub const LOG_TAIL: usize = 4096;
/// Largest log line accepted by [`verify_chain`].
pub const MAX_LINE: usize = 4096;

/// One logged event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum LogEvent {
    /// An enrollment token was issued (B11).
    TokenIssued {
        /// Loggable token id (first 8 bytes of SHA-256(token)).
        token_id: String,
        /// Granted NodeId.
        node: u32,
        /// Granted roles (contract spellings).
        roles: Vec<String>,
        /// Granted domain.
        domain: String,
        /// `node` or `child`.
        kind: String,
        /// Expiry (UTC ms).
        expires: u64,
    },
    /// An enrollment or renewal was refused.
    Refused {
        /// What was attempted (`enroll`, `renew`, `token`).
        op: String,
        /// Why.
        reason: String,
        /// Token id, if a token was presented.
        token_id: Option<String>,
        /// NodeId, if known.
        node: Option<u32>,
    },
    /// A certificate was issued.
    Issued {
        /// NodeId.
        node: u32,
        /// Serial (hex).
        serial: String,
        /// Identity URI.
        identity: String,
        /// `notBefore` (UTC ms).
        not_before: u64,
        /// `notAfter` (UTC ms).
        not_after: u64,
        /// True for a renewal.
        renewal: bool,
    },
    /// A NodeId was deny-listed.
    Revoked {
        /// NodeId.
        node: u32,
        /// Reason spelling.
        reason: String,
        /// Latest `notAfter` of the node's certificates (UTC ms).
        horizon: u64,
    },
}

/// One chained record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogRecord {
    /// Sequence number from 0.
    pub seq: u64,
    /// Time (UTC ms).
    pub at: u64,
    /// World (16 hex digits).
    pub world: String,
    /// The event.
    pub event: LogEvent,
    /// Hash of the previous record (64 hex; zeros for the first).
    pub prev: String,
    /// This record's hash (64 hex).
    pub hash: String,
}

#[derive(Serialize)]
struct Body<'a> {
    seq: u64,
    at: u64,
    world: &'a str,
    event: &'a LogEvent,
}

fn record_hash(
    prev: &[u8; 32],
    seq: u64,
    at: u64,
    world: &str,
    event: &LogEvent,
) -> Result<[u8; 32], LogError> {
    let body = serde_json::to_vec(&Body {
        seq,
        at,
        world,
        event,
    })
    .map_err(|_| LogError::Encode)?;
    let mut h = Sha256::new();
    h.update(prev);
    h.update(&body);
    Ok(h.finalize().into())
}

/// Durable destination of log lines (one JSON object per line, `\n` appended by the sink).
pub trait LogSink: Send {
    /// Appends one line durably.
    fn append(&mut self, line: &str) -> io::Result<()>;
}

/// A sink that keeps nothing beyond the in-memory tail (tests, dev).
#[derive(Debug, Default)]
pub struct NullSink;

impl LogSink for NullSink {
    fn append(&mut self, _line: &str) -> io::Result<()> {
        Ok(())
    }
}

/// An append-only file sink (`O_APPEND`, fsync per record).
#[derive(Debug)]
pub struct FileSink {
    file: std::fs::File,
}

impl FileSink {
    /// Opens (creating 0600) `path` for appending.
    pub fn open(path: &std::path::Path) -> io::Result<Self> {
        let mut o = std::fs::OpenOptions::new();
        o.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        Ok(Self {
            file: o.open(path)?,
        })
    }
}

impl LogSink for FileSink {
    fn append(&mut self, line: &str) -> io::Result<()> {
        use std::io::Write;
        let mut buf = Vec::with_capacity(line.len().saturating_add(1));
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        self.file.write_all(&buf)?;
        self.file.sync_data()
    }
}

/// The log failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LogError {
    /// JSON encoding failed.
    #[error("log record encoding failed")]
    Encode,
    /// The sink failed.
    #[error("issuance log sink: {0}")]
    Sink(#[from] io::Error),
}

/// The issuance log.
pub struct IssuanceLog {
    world: WorldId,
    world_hex: String,
    next_seq: u64,
    last_hash: [u8; 32],
    tail: VecDeque<LogRecord>,
    sink: Box<dyn LogSink>,
}

impl core::fmt::Debug for IssuanceLog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IssuanceLog")
            .field("world", &self.world)
            .field("next_seq", &self.next_seq)
            .finish_non_exhaustive()
    }
}

impl IssuanceLog {
    /// A new log starting at sequence 0.
    pub fn new(world: WorldId, sink: Box<dyn LogSink>) -> Self {
        Self {
            world,
            world_hex: format!("{:016x}", world.get()),
            next_seq: 0,
            last_hash: [0; 32],
            tail: VecDeque::new(),
            sink,
        }
    }

    /// Resumes after `last` (the last durable record), so the chain continues across restarts.
    pub fn resume(
        world: WorldId,
        sink: Box<dyn LogSink>,
        last: &LogRecord,
    ) -> Result<Self, ChainError> {
        let hash = parse_hash(&last.hash).ok_or(ChainError::Malformed { line: 0 })?;
        let mut log = Self::new(world, sink);
        log.next_seq = last
            .seq
            .checked_add(1)
            .ok_or(ChainError::Malformed { line: 0 })?;
        log.last_hash = hash;
        Ok(log)
    }

    /// Appends an event durably; returns the record.
    pub fn append(&mut self, at: UnixMillis, event: LogEvent) -> Result<LogRecord, LogError> {
        let seq = self.next_seq;
        let hash = record_hash(&self.last_hash, seq, at.get(), &self.world_hex, &event)?;
        let rec = LogRecord {
            seq,
            at: at.get(),
            world: self.world_hex.clone(),
            event,
            prev: hex_lower(&self.last_hash),
            hash: hex_lower(&hash),
        };
        let line = serde_json::to_string(&rec).map_err(|_| LogError::Encode)?;
        self.sink.append(&line)?;
        self.next_seq = seq.saturating_add(1);
        self.last_hash = hash;
        if self.tail.len() >= LOG_TAIL {
            self.tail.pop_front();
        }
        self.tail.push_back(rec.clone());
        Ok(rec)
    }

    /// The in-memory tail (oldest first).
    pub fn tail(&self) -> impl Iterator<Item = &LogRecord> {
        self.tail.iter()
    }

    /// Next sequence number.
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }
}

fn parse_hash(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let start = i.checked_mul(2)?;
        let pair = s.get(start..start.checked_add(2)?)?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// A chain check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ChainError {
    /// A line is not a valid record.
    #[error("line {line}: malformed record")]
    Malformed {
        /// 0-based line index.
        line: usize,
    },
    /// Sequence gap or reorder.
    #[error("line {line}: sequence break")]
    Sequence {
        /// 0-based line index.
        line: usize,
    },
    /// `prev` does not match the previous hash.
    #[error("line {line}: chain break")]
    Chain {
        /// 0-based line index.
        line: usize,
    },
    /// `hash` does not match the content.
    #[error("line {line}: content was modified")]
    Hash {
        /// 0-based line index.
        line: usize,
    },
}

/// The last record of a **complete** log (its lines, oldest first), after verifying the whole chain from the genesis
/// record (seq 0, prev = zeros). `Ok(None)` for an empty log. A log whose first record is not the genesis record (a
/// missing predecessor) or whose chain does not verify is refused, so a restarted `ca` never continues a chain it
/// cannot prove ([`IssuanceLog::resume`] then continues it; W3code-9).
pub fn last_verified<'a>(
    lines: impl IntoIterator<Item = &'a str>,
) -> Result<Option<LogRecord>, ChainError> {
    let mut last: Option<&'a str> = None;
    let mut first = true;
    let mut all = Vec::new();
    for (i, line) in lines.into_iter().enumerate() {
        if first {
            let rec: LogRecord =
                serde_json::from_str(line).map_err(|_| ChainError::Malformed { line: i })?;
            if rec.seq != 0 || parse_hash(&rec.prev) != Some([0; 32]) {
                return Err(ChainError::Chain { line: i });
            }
            first = false;
        }
        all.push(line);
        last = Some(line);
    }
    verify_chain(all.iter().copied())?;
    match last {
        None => Ok(None),
        Some(l) => serde_json::from_str(l)
            .map(Some)
            .map_err(|_| ChainError::Malformed { line: 0 }),
    }
}

/// Splits a log file's text into its records, dropping a torn final line (one without its newline: a write that was
/// interrupted before `fsync` returned, so no certificate was handed out for it). Returns the lines and the byte
/// length of the complete part (truncate the file to it before appending again).
pub fn complete_lines(text: &str) -> (Vec<&str>, usize) {
    let complete = text.rfind('\n').map_or(0, |i| i.saturating_add(1));
    let lines = text.get(..complete).unwrap_or_default().lines().collect();
    (lines, complete)
}

/// Verifies a sequence of JSON lines from the first record (prev = zeros) or from a known starting point.
pub fn verify_chain<'a>(lines: impl IntoIterator<Item = &'a str>) -> Result<u64, ChainError> {
    let mut prev = [0u8; 32];
    let mut expect_seq: Option<u64> = None;
    let mut count = 0u64;
    for (i, line) in lines.into_iter().enumerate() {
        if line.len() > MAX_LINE {
            return Err(ChainError::Malformed { line: i });
        }
        let rec: LogRecord =
            serde_json::from_str(line).map_err(|_| ChainError::Malformed { line: i })?;
        let rec_prev = parse_hash(&rec.prev).ok_or(ChainError::Malformed { line: i })?;
        let rec_hash = parse_hash(&rec.hash).ok_or(ChainError::Malformed { line: i })?;
        match expect_seq {
            None => prev = rec_prev, // first line: start of the verified window
            Some(s) if s != rec.seq => return Err(ChainError::Sequence { line: i }),
            Some(_) if rec_prev != prev => return Err(ChainError::Chain { line: i }),
            Some(_) => {}
        }
        let h = record_hash(&prev, rec.seq, rec.at, &rec.world, &rec.event)
            .map_err(|_| ChainError::Malformed { line: i })?;
        if h != rec_hash {
            return Err(ChainError::Hash { line: i });
        }
        prev = rec_hash;
        expect_seq = Some(
            rec.seq
                .checked_add(1)
                .ok_or(ChainError::Sequence { line: i })?,
        );
        count = count.saturating_add(1);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct MemSink(Arc<Mutex<Vec<String>>>);
    impl LogSink for MemSink {
        fn append(&mut self, line: &str) -> io::Result<()> {
            self.0.lock().unwrap().push(line.to_owned());
            Ok(())
        }
    }

    struct FailSink;
    impl LogSink for FailSink {
        fn append(&mut self, _line: &str) -> io::Result<()> {
            Err(io::Error::other("disk full"))
        }
    }

    fn ev(n: u32) -> LogEvent {
        LogEvent::Revoked {
            node: n,
            reason: "child_exit".into(),
            horizon: 1,
        }
    }

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let sink = MemSink::default();
        let mut log = IssuanceLog::new(WorldId::new(7), Box::new(sink.clone()));
        for n in 0..5 {
            log.append(UnixMillis::new(1000 + u64::from(n)), ev(n))
                .unwrap();
        }
        let lines = sink.0.lock().unwrap().clone();
        assert_eq!(verify_chain(lines.iter().map(String::as_str)), Ok(5));

        // Edited content.
        let mut edited = lines.clone();
        edited[2] = edited[2].replace("\"node\":2", "\"node\":9");
        assert_eq!(
            verify_chain(edited.iter().map(String::as_str)),
            Err(ChainError::Hash { line: 2 })
        );
        // Removed line.
        let mut removed = lines.clone();
        removed.remove(2);
        assert_eq!(
            verify_chain(removed.iter().map(String::as_str)),
            Err(ChainError::Sequence { line: 2 })
        );
        // Reordered.
        let mut swapped = lines.clone();
        swapped.swap(1, 2);
        assert!(verify_chain(swapped.iter().map(String::as_str)).is_err());
        // Garbage.
        assert_eq!(verify_chain(["{"]), Err(ChainError::Malformed { line: 0 }));
    }

    #[test]
    fn resume_continues_chain() {
        let sink = MemSink::default();
        let mut log = IssuanceLog::new(WorldId::new(7), Box::new(sink.clone()));
        let last = log.append(UnixMillis::new(1), ev(1)).unwrap();
        let mut log2 = IssuanceLog::resume(WorldId::new(7), Box::new(sink.clone()), &last).unwrap();
        log2.append(UnixMillis::new(2), ev(2)).unwrap();
        let lines = sink.0.lock().unwrap().clone();
        assert_eq!(verify_chain(lines.iter().map(String::as_str)), Ok(2));
    }

    #[test]
    fn sink_failure_is_reported_and_not_recorded() {
        let mut log = IssuanceLog::new(WorldId::new(7), Box::new(FailSink));
        assert!(matches!(
            log.append(UnixMillis::new(1), ev(1)),
            Err(LogError::Sink(_))
        ));
        assert_eq!(log.next_seq(), 0);
        assert_eq!(log.tail().count(), 0);
    }
}
