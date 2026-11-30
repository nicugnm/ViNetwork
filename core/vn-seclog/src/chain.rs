// SPDX-License-Identifier: MIT OR Apache-2.0
//! The audit hash chain (threat model §9 `chain`: "SHA-256 of the previous record" on the audit families mgmt,
//! supply, sbx.selftest and node).
//!
//! Each audit record's `chain` is the lowercase hex SHA-256 of the previous audit record's full JSON line (which
//! itself carries its predecessor's hash), starting from 64 zeros. The chain continues **across rotations and
//! restarts** of one child (the lesson of W3code-9): the writer persists the head in
//! `security-<child>.chain` and, when it opens a directory, requires the newest audit record in the files to hash
//! to that head. A deleted file or a cut tail therefore stops the writer from opening (fails closed) instead of
//! silently starting a new chain. [`verify_dir`] recomputes every hash and requires the oldest audit record to start
//! from the genesis hash or from the **prune anchor** (`security-<child>.anchor`): the world-wide byte cap
//! ([`crate::prune::prune_world`]) deletes old rotated files and records the hash of the newest audit record it
//! deleted, so legitimate pruning keeps the chain verifiable and the writer able to restart, while a file removed by
//! anything else is detected.

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use crate::writer::{SecLogError, current_path, rotated_path};

/// The genesis predecessor.
pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Lowercase hex SHA-256 of a record line (without its newline).
pub fn line_hash(line: &str) -> String {
    let mut h = Sha256::new();
    h.update(line.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The chain head of one writer.
#[derive(Debug, Clone)]
pub(crate) struct ChainState {
    head: String,
    state_file: Option<PathBuf>,
}

fn state_path(dir: &Path, child: &str) -> PathBuf {
    dir.join(format!("security-{child}.chain"))
}

/// `security-<child>.anchor`: the hash of the newest audit record that [`crate::prune::prune_world`] deleted with a
/// rotated file. The oldest remaining audit record must continue it (or the genesis hash); anything else means a file
/// was removed outside the pruner.
pub fn anchor_path(dir: &Path, child: &str) -> PathBuf {
    dir.join(format!("security-{child}.anchor"))
}

/// The prune anchor of `child`, if the pruner wrote one.
pub fn read_anchor(dir: &Path, child: &str) -> Option<String> {
    let s = fs::read_to_string(anchor_path(dir, child)).ok()?;
    let s = s.trim();
    (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

/// Records `hash` as `child`'s prune anchor (write to a temporary file, then rename).
pub(crate) fn write_anchor(dir: &Path, child: &str, hash: &str) -> std::io::Result<()> {
    let p = anchor_path(dir, child);
    let tmp = p.with_extension("anchor.tmp");
    fs::write(&tmp, hash.as_bytes())?;
    fs::rename(&tmp, &p)
}

/// The hash of the newest audit line of one file, if it has any.
pub(crate) fn last_audit_hash_of(file: &Path) -> std::io::Result<Option<String>> {
    let r = BufReader::new(fs::File::open(file)?);
    let mut last = None;
    for line in r.lines() {
        let line = line?;
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line)
            && is_audit_line(&v)
        {
            last = Some(line_hash(&line));
        }
    }
    Ok(last)
}

/// The files of `child`, oldest first (rotated `.N` … `.1`, then the current file).
pub fn files_oldest_first(dir: &Path, child: &str) -> Vec<PathBuf> {
    let mut rotated: Vec<(usize, PathBuf)> = Vec::new();
    for n in 1..=4096usize {
        let p = rotated_path(dir, child, n);
        if p.exists() {
            rotated.push((n, p));
        } else if n > 64 {
            break;
        }
    }
    rotated.sort_by_key(|r| std::cmp::Reverse(r.0));
    let mut out: Vec<PathBuf> = rotated.into_iter().map(|(_, p)| p).collect();
    let cur = current_path(dir, child);
    if cur.exists() {
        out.push(cur);
    }
    out
}

fn is_audit_line(v: &serde_json::Value) -> bool {
    v.get("chain").is_some_and(serde_json::Value::is_string)
}

/// The hash of the newest audit line in the files, if any.
fn last_audit_hash(files: &[PathBuf]) -> Result<Option<String>, SecLogError> {
    for f in files.iter().rev() {
        if let Some(h) = last_audit_hash_of(f)? {
            return Ok(Some(h));
        }
    }
    Ok(None)
}

impl ChainState {
    /// A chain continuing from `head` (inherited descriptors: the supervisor supplies the head).
    pub(crate) fn seeded(head: &str) -> Self {
        let ok = head.len() == 64 && head.bytes().all(|b| b.is_ascii_hexdigit());
        Self {
            head: if ok {
                head.to_ascii_lowercase()
            } else {
                ZERO_HASH.to_owned()
            },
            state_file: None,
        }
    }

    /// Opens the chain of `child` in `dir`, refusing to continue if the persisted head does not match the files.
    pub(crate) fn for_dir(dir: &Path, child: &str) -> Result<Self, SecLogError> {
        let files = files_oldest_first(dir, child);
        let found = last_audit_hash(&files)?;
        let sp = state_path(dir, child);
        let persisted = match fs::read_to_string(&sp) {
            Ok(s) => Some(s.trim().to_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let anchor = read_anchor(dir, child);
        let head = match (persisted, found) {
            (Some(p), Some(f)) if p == f => f,
            (Some(p), None) if p == ZERO_HASH => p,
            // Every file with audit records was pruned: the head is the newest pruned record.
            (Some(p), None) if anchor.as_deref() == Some(p.as_str()) => p,
            (Some(p), f) => {
                return Err(SecLogError::Chain(format!(
                    "the persisted head {p} does not match the newest audit record ({}); a security log file \
                     was removed or cut",
                    f.as_deref().unwrap_or("none")
                )));
            }
            (None, Some(f)) => f,
            (None, None) => ZERO_HASH.to_owned(),
        };
        Ok(Self {
            head,
            state_file: Some(sp),
        })
    }

    pub(crate) fn head(&self) -> String {
        self.head.clone()
    }

    pub(crate) fn advance(&mut self, hash: String) {
        self.head = hash;
        if let Some(p) = &self.state_file {
            let tmp = p.with_extension("chain.tmp");
            if fs::write(&tmp, self.head.as_bytes()).is_ok() {
                let _ = fs::rename(&tmp, p);
            }
        }
    }
}

/// What [`verify_dir`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// Records read.
    pub records: u64,
    /// Audit records checked.
    pub audit_records: u64,
    /// True if the oldest audit record starts from the genesis hash.
    pub from_genesis: bool,
    /// True if the oldest audit record continues the prune anchor (older files were deleted by the pruner).
    pub from_anchor: bool,
    /// The head.
    pub head: String,
}

/// Recomputes the audit chain of `child` across its rotated and current files. The oldest audit record must start
/// from the genesis hash or continue the prune anchor ([`anchor_path`]); a chain that starts anywhere else means an
/// older file was removed outside the pruner, and is refused.
pub fn verify_dir(dir: &Path, child: &str) -> Result<ChainReport, String> {
    let files = files_oldest_first(dir, child);
    let anchor = read_anchor(dir, child);
    let mut prev: Option<String> = None;
    let mut rep = ChainReport {
        records: 0,
        audit_records: 0,
        from_genesis: false,
        from_anchor: false,
        head: anchor.clone().unwrap_or_else(|| ZERO_HASH.to_owned()),
    };
    for f in &files {
        let file = fs::File::open(f).map_err(|e| format!("{}: {e}", f.display()))?;
        for (i, line) in BufReader::new(file).lines().enumerate() {
            let line = line.map_err(|e| format!("{}: {e}", f.display()))?;
            rep.records = rep.records.saturating_add(1);
            let v: serde_json::Value = serde_json::from_str(&line)
                .map_err(|e| format!("{}:{}: not JSON: {e}", f.display(), i.saturating_add(1)))?;
            let Some(chain) = v.get("chain").and_then(serde_json::Value::as_str) else {
                continue;
            };
            match &prev {
                None => {
                    rep.from_genesis = chain == ZERO_HASH;
                    rep.from_anchor = anchor.as_deref() == Some(chain);
                    if !rep.from_genesis && !rep.from_anchor {
                        return Err(format!(
                            "{}:{}: the oldest audit record continues {chain}, which is neither the genesis hash \
                             nor the prune anchor: an older security log file was removed",
                            f.display(),
                            i.saturating_add(1)
                        ));
                    }
                }
                Some(p) if p == chain => {}
                Some(p) => {
                    return Err(format!(
                        "{}:{}: chain {chain} does not continue {p}",
                        f.display(),
                        i.saturating_add(1)
                    ));
                }
            }
            let h = line_hash(&line);
            prev = Some(h.clone());
            rep.head = h;
            rep.audit_records = rep.audit_records.saturating_add(1);
        }
    }
    Ok(rep)
}
