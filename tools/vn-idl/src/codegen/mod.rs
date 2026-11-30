// SPDX-License-Identifier: MIT OR Apache-2.0
//! Generators (ADR-0006 §5): every artifact is a pure function of the IR (and, for wire ordinals,
//! the lock file), so CI regenerates and diffs the checked-in output.

pub mod docs;
pub mod luau;
pub mod model;
pub mod plugin;
pub mod rust;
pub mod rust_bind;
pub mod ts;

use std::path::Path;

use crate::IdlError;
use crate::diff::Lock;
use crate::ir::Api;

/// Every generated file `(relative path, contents)`, sorted by path.
pub fn generate_all(api: &Api, lock: Option<&Lock>) -> Result<Vec<(String, String)>, IdlError> {
    let mut files = ts::generate(api);
    files.extend(luau::generate(api));
    files.extend(rust::generate(api, lock));
    files.extend(docs::generate(api));
    files.push((
        "api.json".to_string(),
        api.to_json().map_err(|e| IdlError::Json(e.to_string()))?,
    ));
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.push((DIGESTS.to_string(), digests(&files)?));
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// Typings only (TS and Luau), filtered to one resource's `grants` (`vn-idl gen --grant`).
pub fn generate_typings(
    api: &Api,
    grants: &model::Grants,
) -> Result<Vec<(String, String)>, IdlError> {
    let mut files = ts::generate_with(api, grants);
    files.extend(luau::generate_with(api, grants));
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.push((DIGESTS.to_string(), digests(&files)?));
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// The digest manifest of a generation (ADR-0006 §4.8: typings ship with SHA-256 digests that
/// bundle manifests record and `vn verify` checks).
pub const DIGESTS: &str = "digests.json";

fn digests(files: &[(String, String)]) -> Result<String, IdlError> {
    let map: std::collections::BTreeMap<&str, String> = files
        .iter()
        .filter(|(p, _)| p != DIGESTS)
        .map(|(p, t)| (p.as_str(), crate::diff::sha256_tag(t.as_bytes())))
        .collect();
    let mut s = serde_json::to_string_pretty(&map).map_err(|e| IdlError::Json(e.to_string()))?;
    s.push('\n');
    Ok(s)
}

/// Write `files` under `out` (creating directories). With `check`, write nothing and return the
/// paths whose contents differ. Without it, return the paths written.
pub fn write_files(
    out: &Path,
    files: &[(String, String)],
    check: bool,
) -> Result<Vec<String>, IdlError> {
    let mut changed = Vec::new();
    for (rel, text) in files {
        if rel.contains("..") || rel.starts_with('/') {
            return Err(IdlError::Io(
                rel.clone(),
                "generated path escapes the output directory".into(),
            ));
        }
        let path = out.join(rel);
        let same = std::fs::read_to_string(&path)
            .map(|old| old == *text)
            .unwrap_or(false);
        if same {
            continue;
        }
        changed.push(rel.clone());
        if check {
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| IdlError::Io(parent.display().to_string(), e.to_string()))?;
        }
        std::fs::write(&path, text)
            .map_err(|e| IdlError::Io(path.display().to_string(), e.to_string()))?;
    }
    Ok(changed)
}
