// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers of the vn-idl integration tests.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use vn_idl::front::{Loaded, Source};

/// The repository root.
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn sdk_api_dir() -> PathBuf {
    root().join("sdk/api")
}

pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/acme")
}

/// `sdk/api` as the generated API.
pub fn sdk_api() -> Loaded {
    vn_idl::load_dirs(&[(&sdk_api_dir(), "api", false)]).expect("sdk/api loads")
}

/// The acme fixtures with `sdk/api` as a dependency.
pub fn fixtures() -> Loaded {
    vn_idl::load_dirs(&[
        (&sdk_api_dir(), "api", true),
        (&fixture_dir(), "acme", false),
    ])
    .expect("fixtures load")
}

/// `sdk/api` sources (as dependencies) plus in-memory sources.
pub fn with_api(extra: &[(&str, &str)]) -> Result<Loaded, vn_idl::IdlError> {
    let mut sources = vn_idl::front::read_dir(&sdk_api_dir(), "api", true)?;
    for (name, text) in extra {
        sources.push(Source {
            name: (*name).to_string(),
            text: (*text).to_string(),
            external: false,
        });
    }
    vn_idl::front::load(&sources)
}

/// In-memory sources only.
pub fn sources(list: &[(&str, &str)]) -> Result<Loaded, vn_idl::IdlError> {
    let sources: Vec<Source> = list
        .iter()
        .map(|(n, t)| Source {
            name: (*n).to_string(),
            text: (*t).to_string(),
            external: false,
        })
        .collect();
    vn_idl::front::load(&sources)
}

/// Lint codes of a loaded API.
pub fn codes(loaded: &Loaded) -> BTreeSet<String> {
    vn_idl::lint::lint(loaded)
        .into_iter()
        .map(|d| d.code)
        .collect()
}

/// Error codes only.
pub fn error_codes(loaded: &Loaded) -> BTreeSet<String> {
    vn_idl::lint::lint(loaded)
        .into_iter()
        .filter(|d| d.severity == vn_idl::lint::Severity::Error)
        .map(|d| d.code)
        .collect()
}

/// True if `VN_IDL_BLESS=1`: golden tests rewrite their expected files.
pub fn bless() -> bool {
    std::env::var("VN_IDL_BLESS").is_ok_and(|v| v == "1")
}

/// Every file under `dir`, relative, `/`-separated.
pub fn files_under(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if let Ok(rel) = p.strip_prefix(base) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

/// Compare generated `files` with `dir` (only paths under `managed` prefixes count as stale);
/// with [`bless`], rewrite them. Returns a list of problems.
pub fn compare_tree(dir: &Path, files: &[(String, String)], managed: &[&str]) -> Vec<String> {
    let mut problems = Vec::new();
    if bless() {
        for rel in files_under(dir) {
            if managed.iter().any(|m| rel.starts_with(m)) && !files.iter().any(|(p, _)| *p == rel) {
                let _ = std::fs::remove_file(dir.join(&rel));
            }
        }
        vn_idl::codegen::write_files(dir, files, false).expect("bless writes");
        return problems;
    }
    for (rel, text) in files {
        match std::fs::read_to_string(dir.join(rel)) {
            Ok(old) if old == *text => {}
            Ok(_) => problems.push(format!("stale: {rel}")),
            Err(_) => problems.push(format!("missing: {rel}")),
        }
    }
    for rel in files_under(dir) {
        if managed.iter().any(|m| rel.starts_with(m)) && !files.iter().any(|(p, _)| *p == rel) {
            problems.push(format!("not generated any more: {rel}"));
        }
    }
    problems
}
