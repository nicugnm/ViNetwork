// SPDX-License-Identifier: MIT OR Apache-2.0
//! Generators (ADR-0006 §5): every artifact is a pure function of the IR (and, for wire ordinals,
//! the lock file), so CI regenerates and diffs the checked-in output.

pub mod model;
pub mod ts;

use std::path::Path;

use crate::IdlError;
use crate::diff::Lock;
use crate::ir::Api;

/// Every generated file `(relative path, contents)`, sorted by path.
pub fn generate_all(api: &Api, lock: Option<&Lock>) -> Result<Vec<(String, String)>, IdlError> {
    let _ = lock;
    let mut files = ts::generate(api);
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// Write `files` under `out` (creating directories). With `check`, write nothing and return the
/// paths whose contents differ. Without it, return the paths written.
pub fn write_files(out: &Path, files: &[(String, String)], check: bool) -> Result<Vec<String>, IdlError> {
    let mut changed = Vec::new();
    for (rel, text) in files {
        if rel.contains("..") || rel.starts_with('/') {
            return Err(IdlError::Io(rel.clone(), "generated path escapes the output directory".into()));
        }
        let path = out.join(rel);
        let same = std::fs::read_to_string(&path).map(|old| old == *text).unwrap_or(false);
        if same {
            continue;
        }
        changed.push(rel.clone());
        if check {
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| IdlError::Io(parent.display().to_string(), e.to_string()))?;
        }
        std::fs::write(&path, text).map_err(|e| IdlError::Io(path.display().to_string(), e.to_string()))?;
    }
    Ok(changed)
}
