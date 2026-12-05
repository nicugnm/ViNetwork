// SPDX-License-Identifier: MIT OR Apache-2.0
//! The management audit trail (contracts rev 3 §5.18 "Placement powers and mass actions are audited from M1";
//! threat model §9 `mgmt` audit family: `login`, `kick`, …, hash-chained with `chain` = SHA-256 of the previous
//! record).
//!
//! Every admitted connection (`login`), every refused one, and every mutating command (`kick` in M1) becomes one
//! chained JSON line. Durable storage is the [`AuditSink`] the integrator provides (the child's log descriptor and
//! the store's audit log, threat model §9 *Writers*); the in-memory tail is bounded.

use std::collections::VecDeque;
use std::io;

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
}
