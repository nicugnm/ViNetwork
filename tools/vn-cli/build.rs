// SPDX-License-Identifier: MIT OR Apache-2.0
//! Embeds `sdk/templates/<template>/**` into the `vn` binary, so `vn new` works without an SDK checkout.
//! `vn new --templates <dir>` still reads a template tree from disk.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, String, String)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for p in paths {
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.is_dir() {
            walk(&p, base, out);
        } else if meta.is_file() {
            let Ok(rel) = p.strip_prefix(base) else {
                continue;
            };
            let parts: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            let Some((template, rest)) = parts.split_first() else {
                continue;
            };
            if rest.is_empty() {
                continue; // files directly in sdk/templates (a README) are not a template
            }
            out.push((
                template.clone(),
                rest.join("/"),
                p.to_string_lossy().into_owned(),
            ));
        }
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let root = manifest.join("..").join("..").join("sdk").join("templates");
    println!("cargo:rerun-if-changed={}", root.display());
    let mut files = Vec::new();
    walk(&root, &root, &mut files);
    files.sort();
    let mut out = String::from(
        "/// `(template, path inside the template, contents)` of every embedded template file.\n\
         pub const EMBEDDED: &[(&str, &str, &str)] = &[\n",
    );
    for (template, rel, abs) in &files {
        let _ = writeln!(out, "    ({template:?}, {rel:?}, include_str!({abs:?})),");
    }
    out.push_str("];\n");
    // The API train these templates target (`sdk/api/api.lock.json` "train"), for `vn new` without an SDK checkout.
    let lock = manifest
        .join("..")
        .join("..")
        .join("sdk")
        .join("api")
        .join("api.lock.json");
    println!("cargo:rerun-if-changed={}", lock.display());
    let train = std::fs::read_to_string(&lock)
        .ok()
        .and_then(|t| {
            let rest = t.get(t.find("\"train\"")? + 7..)?;
            let rest = rest.get(rest.find('"')? + 1..)?;
            Some(rest.get(..rest.find('"')?)?.to_owned())
        })
        .unwrap_or_else(|| "0.1.0".to_owned());
    let _ = writeln!(
        out,
        "/// The API train of the SDK `vn` was built from.\npub const API_TRAIN: &str = {train:?};"
    );
    let dest = PathBuf::from(std::env::var_os("OUT_DIR").unwrap_or_default()).join("templates.rs");
    if let Err(e) = std::fs::write(&dest, out) {
        println!("cargo:warning=cannot write {}: {e}", dest.display());
    }
}
