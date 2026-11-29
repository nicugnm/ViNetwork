// SPDX-License-Identifier: MIT OR Apache-2.0
//! Corruption detection by re-verifying record tags (ADR-0008 §D2: "a weekly scrub re-verifies every tag";
//! corruption fail-stops the replica and nothing is deleted automatically).
//!
//! Every enveloped record of the Raft tables is keyed by `group u64 BE ‖ …`, so the tag scope is recoverable from
//! the key. The scrub reads in pages and reports every bad record by table and key; it never repairs or deletes.
//! TODO(M2): rate limit (≤5 MB/s `[INVENTED]`), weekly schedule, `vn admin store check|salvage` (§D2, §D10).

use crate::storage::envelope::{self, RecordKind, Scope, TagKey};
use crate::storage::error::hex;
use crate::storage::raft_log::{LOG_TABLE, META_TABLE};
use crate::storage::raft_sm::SNAPSHOT_TABLE;
use crate::storage::{Engine, Order, StorageError, Table};

const PAGE: usize = 1024;

/// What a scrub found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubReport {
    /// Records whose tag verified.
    pub verified: u64,
    /// Bytes read.
    pub bytes: u64,
    /// Bad records: (table, key hex, reason).
    pub corrupted: Vec<(&'static str, String, &'static str)>,
}

impl ScrubReport {
    /// True if nothing was corrupted.
    pub fn is_clean(&self) -> bool {
        self.corrupted.is_empty()
    }
}

fn group_of(key: &[u8]) -> Option<u64> {
    key.first_chunk::<8>().map(|g| u64::from_be_bytes(*g))
}

/// Re-verifies every record of `table` (all of kind `kind`).
pub fn scrub_table(
    engine: &dyn Engine,
    tag_key: &TagKey,
    table: Table,
    kind: RecordKind,
    report: &mut ScrubReport,
) -> Result<(), StorageError> {
    let mut start: Vec<u8> = Vec::new();
    let end = vec![0xffu8; 32];
    loop {
        let rows = engine.scan(table, &start, &end, Order::Ascending, PAGE)?;
        let Some((last, _)) = rows.last() else { break };
        let mut next = last.clone();
        next.push(0);
        for (k, v) in &rows {
            report.bytes = report
                .bytes
                .saturating_add(u64::try_from(v.len()).unwrap_or(u64::MAX));
            let Some(domain) = group_of(k) else {
                report
                    .corrupted
                    .push((table.name(), hex(k), "key without a group prefix"));
                continue;
            };
            let scope = Scope {
                domain,
                table: table.name(),
                key: k,
            };
            match envelope::open(tag_key, scope, kind, v) {
                Ok(_) => report.verified = report.verified.saturating_add(1),
                Err(StorageError::Corrupted { reason, .. }) => {
                    report.corrupted.push((table.name(), hex(k), reason))
                }
                Err(e) => return Err(e),
            }
        }
        if rows.len() < PAGE {
            break;
        }
        start = next;
    }
    Ok(())
}

/// Scrubs the Raft log, metadata and snapshot tables of one engine.
pub fn scrub_engine(engine: &dyn Engine, tag_key: &TagKey) -> Result<ScrubReport, StorageError> {
    let mut report = ScrubReport::default();
    scrub_table(
        engine,
        tag_key,
        LOG_TABLE,
        RecordKind::LogEntry,
        &mut report,
    )?;
    scrub_table(
        engine,
        tag_key,
        META_TABLE,
        RecordKind::RaftMeta,
        &mut report,
    )?;
    scrub_table(
        engine,
        tag_key,
        SNAPSHOT_TABLE,
        RecordKind::Snapshot,
        &mut report,
    )?;
    if report.is_clean() {
        tracing::info!(
            verified = report.verified,
            bytes = report.bytes,
            "scrub clean"
        );
    } else {
        tracing::error!(
            bad = report.corrupted.len(),
            verified = report.verified,
            "scrub found corruption"
        );
    }
    Ok(report)
}
