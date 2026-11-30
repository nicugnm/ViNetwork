// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn new <template> <name>`: a new resource from `sdk/templates/<template>` (ADR-0006 §10 "Templates (`vn new`)").
//!
//! Templates are embedded in the binary (see `build.rs`); `--templates <dir>` reads a template tree from disk instead.
//! Every file is UTF-8 text in which these placeholders are replaced [INVENTED syntax]:
//!
//! | Placeholder | Value for `acme-hello` |
//! |---|---|
//! | `{{name}}` | `acme-hello` (the resource name, also the `@gen/acme-hello` module) |
//! | `{{ns}}` | `acme` (WIT namespace and default publisher) |
//! | `{{pkg}}` | `hello` (WIT package name; the package is `acme:hello`) |
//! | `{{publisher}}` | `--publisher`, else `{{ns}}` |
//! | `{{api}}` | the SDK's API minor, e.g. `0.1` |
//!
//! Resource names are `<ns>-<name>`: lower-case words of letters and digits joined by `-`, each word starting with a
//! letter, so the name maps to a valid WIT package `<ns>:<name>` (the `@gen/<resource>` rule, see `typings`).
//! The target directory must not exist or must be empty; nothing is overwritten.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/templates.rs"));
}

/// Most bytes one template may hold [INVENTED].
const MAX_TEMPLATE_BYTES: u64 = 4 * 1024 * 1024;

/// The API minor (`MAJOR.MINOR`) of the SDK `vn` was built from, used when no SDK is located.
pub fn embedded_api() -> String {
    let mut it = embedded::API_TRAIN.split('.');
    match (it.next(), it.next()) {
        (Some(a), Some(b)) => format!("{a}.{b}"),
        _ => "0.1".to_owned(),
    }
}

/// Names of the embedded templates.
pub fn names() -> Vec<&'static str> {
    let mut v: Vec<&str> = embedded::EMBEDDED.iter().map(|(t, _, _)| *t).collect();
    v.dedup();
    v
}

/// Values substituted into a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vars {
    /// Resource name.
    pub name: String,
    /// WIT namespace.
    pub ns: String,
    /// WIT package name.
    pub pkg: String,
    /// Publisher id.
    pub publisher: String,
    /// API minor.
    pub api: String,
}

fn wit_word(w: &str) -> bool {
    w.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && w.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

impl Vars {
    /// Derives the variables from a resource name.
    pub fn new(name: &str, publisher: Option<&str>, api: &str) -> Result<Vars, String> {
        vn_types::ResourceId::new(name)
            .map_err(|e| format!("invalid resource name {name:?}: {e}"))?;
        let Some((ns, pkg)) = name.split_once('-') else {
            return Err(format!(
                "resource names are <namespace>-<name> (e.g. acme-{name}), so the resource's WIT package is \
                 <namespace>:<name>; got {name:?}"
            ));
        };
        if !wit_word(ns) || !pkg.split('-').all(wit_word) {
            return Err(format!(
                "invalid resource name {name:?}: use lower-case words of letters and digits joined by '-', each \
                 starting with a letter (no '_'; WIT package names)"
            ));
        }
        let publisher = publisher.unwrap_or(ns).to_owned();
        if publisher.is_empty()
            || publisher.len() > 64
            || !publisher
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!(
                "invalid publisher {publisher:?}: a-z, 0-9 and '-', at most 64 bytes"
            ));
        }
        Ok(Vars {
            name: name.to_owned(),
            ns: ns.to_owned(),
            pkg: pkg.to_owned(),
            publisher,
            api: api.to_owned(),
        })
    }

    fn apply(&self, text: &str) -> String {
        text.replace("{{name}}", &self.name)
            .replace("{{ns}}", &self.ns)
            .replace("{{pkg}}", &self.pkg)
            .replace("{{publisher}}", &self.publisher)
            .replace("{{api}}", &self.api)
    }
}

/// The files of `template`: embedded, or from `dir/<template>` when `dir` is given.
pub fn files(template: &str, dir: Option<&Path>) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    match dir {
        None => {
            for (t, rel, text) in embedded::EMBEDDED {
                if *t == template {
                    out.insert((*rel).to_owned(), (*text).to_owned());
                }
            }
        }
        Some(d) => {
            let root = d.join(template);
            if !root.is_dir() {
                return Err(format!("no template {template:?} in {}", d.display()));
            }
            let mut total = 0u64;
            read_dir_text(&root, &root, &mut out, &mut total)?;
        }
    }
    if out.is_empty() {
        return Err(format!(
            "unknown template {template:?}; available: {}",
            names().join(", ")
        ));
    }
    Ok(out)
}

fn read_dir_text(
    d: &Path,
    base: &Path,
    out: &mut BTreeMap<String, String>,
    total: &mut u64,
) -> Result<(), String> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(d)
        .map_err(|e| format!("{}: {e}", d.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    paths.sort();
    for p in paths {
        let meta = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "{}: symlinks are refused in templates",
                p.display()
            ));
        }
        if meta.is_dir() {
            read_dir_text(&p, base, out, total)?;
        } else if meta.is_file() {
            *total = total.saturating_add(meta.len());
            if *total > MAX_TEMPLATE_BYTES {
                return Err(format!("template larger than {MAX_TEMPLATE_BYTES} bytes"));
            }
            let rel = p
                .strip_prefix(base)
                .map_err(|e| e.to_string())?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            out.insert(rel, text);
        }
    }
    Ok(())
}

/// Creates `target` from `template`. Returns the files written (relative to `target`).
pub fn create(
    template: &str,
    templates_dir: Option<&Path>,
    vars: &Vars,
    target: &Path,
) -> Result<Vec<String>, String> {
    let files = files(template, templates_dir)?;
    match std::fs::symlink_metadata(target) {
        Ok(m) if !m.is_dir() || m.file_type().is_symlink() => {
            return Err(format!(
                "{} exists and is not a directory",
                target.display()
            ));
        }
        Ok(_) => {
            let empty = std::fs::read_dir(target)
                .map_err(|e| format!("{}: {e}", target.display()))?
                .next()
                .is_none();
            if !empty {
                return Err(format!(
                    "{} already exists and is not empty (nothing was changed)",
                    target.display()
                ));
            }
        }
        Err(_) => {
            std::fs::create_dir_all(target).map_err(|e| format!("{}: {e}", target.display()))?;
        }
    }
    let mut written = Vec::new();
    for (rel, text) in &files {
        let rel = vars.apply(rel);
        if rel
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
            || rel.starts_with('/')
        {
            return Err(format!("template path {rel:?} escapes the target"));
        }
        let p = target.join(&rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        std::io::Write::write_all(&mut f, vars.apply(text).as_bytes())
            .map_err(|e| format!("{}: {e}", p.display()))?;
        written.push(rel);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_three_templates_are_embedded() {
        let n = names();
        for t in ["luau-basic", "ts-basic", "mixed"] {
            assert!(n.contains(&t), "{t} missing from {n:?}");
            let f = files(t, None).unwrap();
            assert!(f.contains_key("vn-resource.toml"), "{t}");
            assert!(f.contains_key("README.md"), "{t}");
        }
        assert!(files("nope", None).is_err());
    }

    #[test]
    fn names_map_to_wit_packages() {
        let v = Vars::new("acme-hello", None, "0.1").unwrap();
        assert_eq!(
            (v.ns.as_str(), v.pkg.as_str(), v.publisher.as_str()),
            ("acme", "hello", "acme")
        );
        assert!(Vars::new("acme-big-shop", Some("acme-studio"), "0.1").is_ok());
        for bad in [
            "hello", "Acme-x", "acme_x-y", "acme-1x", "acme-", "-x", "acme--x", "acme-x_y",
        ] {
            assert!(Vars::new(bad, None, "0.1").is_err(), "{bad}");
        }
        assert!(Vars::new("acme-x", Some("Bad Pub"), "0.1").is_err());
        assert_eq!(
            v.apply("{{ns}}:{{pkg}} {{name}} {{api}}"),
            "acme:hello acme-hello 0.1"
        );
    }

    #[test]
    fn create_refuses_non_empty_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let v = Vars::new("acme-hello", None, "0.1").unwrap();
        let t = tmp.path().join("acme-hello");
        let written = create("luau-basic", None, &v, &t).unwrap();
        assert!(written.contains(&"vn-resource.toml".to_owned()));
        let manifest = std::fs::read_to_string(t.join("vn-resource.toml")).unwrap();
        assert!(manifest.contains("name = \"acme-hello\""));
        assert!(!manifest.contains("{{"));
        assert!(
            create("luau-basic", None, &v, &t)
                .unwrap_err()
                .contains("not empty")
        );
    }
}
