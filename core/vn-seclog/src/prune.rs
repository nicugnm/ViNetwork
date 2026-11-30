// SPDX-License-Identifier: MIT OR Apache-2.0
//! The world-wide byte cap (threat model §9: "a world-wide byte cap with size-based rotation that never eats the
//! store's reserved free space"). Each child rotates its own file by size ([`crate::writer`]); the supervisor calls
//! [`prune_world`] periodically over the world's security-log directory, which deletes the oldest **rotated** files
//! (never a current file) until the total is under the cap. The caller derives the cap from the store's reserved
//! free space.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// What one pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PruneReport {
    /// Bytes of security logs before.
    pub before: u64,
    /// After.
    pub after: u64,
    /// Rotated files deleted.
    pub deleted: usize,
}

/// `security-<child>.<n>.jsonl` → (child, n).
fn rotated_parts(name: &str) -> Option<(&str, u64)> {
    let (child, n) = name
        .strip_prefix("security-")?
        .strip_suffix(".jsonl")?
        .rsplit_once('.')?;
    if child.is_empty() || n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((child, n.parse().ok()?))
}

#[cfg(test)]
fn is_rotated(name: &str) -> bool {
    rotated_parts(name).is_some()
}

/// Deletes the oldest rotated security-log files in `dir` until all security logs total at most `cap` bytes.
///
/// Within one child, files always leave in chain order (highest rotation number first), whatever their modification
/// times say (wall-clock steps can reorder those); across children, the child whose oldest file is the least recently
/// modified goes next. Before a file with audit records is deleted, the hash of its newest audit record becomes the
/// child's prune anchor ([`crate::chain::anchor_path`]): the remaining chain still verifies and the child's writer
/// still opens after a restart, while a file removed by anything else is detected.
pub fn prune_world(dir: &Path, cap: u64) -> std::io::Result<PruneReport> {
    let mut total = 0u64;
    // child → its rotated files as (n, mtime, len, path), oldest (highest n) last for `pop`.
    let mut by_child: BTreeMap<String, Vec<(u64, SystemTime, u64, PathBuf)>> = BTreeMap::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        if !(name.starts_with("security-") && name.ends_with(".jsonl")) {
            continue;
        }
        let md = e.metadata()?;
        total = total.saturating_add(md.len());
        if let Some((child, n)) = rotated_parts(name) {
            by_child.entry(child.to_owned()).or_default().push((
                n,
                md.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                md.len(),
                e.path(),
            ));
        }
    }
    for files in by_child.values_mut() {
        files.sort_by_key(|f| f.0);
    }
    let before = total;
    let mut deleted = 0usize;
    while total > cap {
        let next = by_child
            .iter()
            .filter_map(|(c, files)| files.last().map(|f| (f.1, c.clone())))
            .min();
        let Some((_, child)) = next else {
            break; // only current files are left; they are never deleted
        };
        let Some((_, _, len, path)) = by_child.get_mut(&child).and_then(Vec::pop) else {
            break;
        };
        if let Some(h) = crate::chain::last_audit_hash_of(&path)? {
            crate::chain::write_anchor(dir, &child, &h)?;
        }
        fs::remove_file(&path)?;
        total = total.saturating_sub(len);
        deleted = deleted.saturating_add(1);
    }
    Ok(PruneReport {
        before,
        after: total,
        deleted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotated_names() {
        assert!(is_rotated("security-sim-0.3.jsonl"));
        assert!(!is_rotated("security-sim-0.jsonl"));
        assert!(!is_rotated("security-sim-0.x.jsonl"));
        assert!(!is_rotated("other.1.jsonl"));
    }

    #[test]
    fn prunes_oldest_rotated_files_only() {
        let d = tempfile::tempdir().unwrap();
        let w = |n: &str, len: usize| fs::write(d.path().join(n), vec![b'x'; len]).unwrap();
        w("security-a.jsonl", 100);
        w("security-a.2.jsonl", 100);
        std::thread::sleep(std::time::Duration::from_millis(20));
        w("security-a.1.jsonl", 100);
        w("security-b.jsonl", 100);
        w("unrelated.txt", 10_000);
        let r = prune_world(d.path(), 250).unwrap();
        assert_eq!(r.before, 400);
        assert_eq!(r.deleted, 2);
        assert_eq!(r.after, 200);
        assert!(d.path().join("security-a.jsonl").exists());
        assert!(d.path().join("security-b.jsonl").exists());
        assert!(!d.path().join("security-a.2.jsonl").exists());
        // Current files are never deleted, even over the cap.
        let r = prune_world(d.path(), 0).unwrap();
        assert_eq!((r.deleted, r.after), (0, 200));
    }

    /// Regression: files were ordered by modification time alone, so a wall-clock step could delete a child's newer
    /// file before an older one and leave a hole in its audit chain.
    #[test]
    fn a_childs_files_leave_in_chain_order_whatever_their_mtimes() {
        let d = tempfile::tempdir().unwrap();
        let line = |i: u32| {
            format!(
                "{{\"type\":\"node.enroll\",\"i\":{i},\"chain\":\"{}\"}}\n",
                crate::chain::ZERO_HASH
            )
        };
        // .1 is written first (older mtime) although .2 is older in the chain.
        fs::write(d.path().join("security-a.1.jsonl"), line(1)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(d.path().join("security-a.2.jsonl"), line(2)).unwrap();
        fs::write(d.path().join("security-a.jsonl"), "").unwrap();
        let one = fs::metadata(d.path().join("security-a.1.jsonl"))
            .unwrap()
            .len();
        let r = prune_world(d.path(), one).unwrap();
        assert_eq!(r.deleted, 1);
        assert!(!d.path().join("security-a.2.jsonl").exists());
        assert!(d.path().join("security-a.1.jsonl").exists());
        assert_eq!(
            crate::chain::read_anchor(d.path(), "a").unwrap(),
            crate::chain::line_hash(line(2).trim_end())
        );
    }
}
