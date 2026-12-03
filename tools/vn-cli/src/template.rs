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
//!
//! **Native plugin templates** (`plugin-rust`, `plugin-cpp`: no `vn-resource.toml`; ADR-0001 rev 4 §2, ADR-0006 §5)
//! are not resources and carry no placeholders: their generated bindings, fuzz harnesses and seed corpus must stay
//! byte-equal to their WIT (vn-idl's `plugin_templates_are_fresh`). Inside this repository they build against the SDK
//! through relative paths (`../../../runtime/vn-plugin-sdk`, `../../../abi`, ...). `vn new` turns a copy into a
//! standalone project ([`adapt_plugin`]): every such path is pointed at the located SDK (`--sdk`, `$VN_SDK_DIR`, the
//! checkout `vn` was built from) by absolute path, the Rust crate becomes its own workspace and starts from the SDK's
//! `Cargo.lock` (the dependency versions the SDK is tested with). Each rewrite must match exactly once, so a template
//! that drifts makes `vn new` fail instead of writing a project that only builds in-repo. The copy is the
//! `acme-garage` example: its WIT package (`acme:garage`) names the generated files, so renaming the plugin means
//! renaming the package in `wit/` and regenerating (the template's README).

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
        _ => "0.2".to_owned(),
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

/// What kind of project a template makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A resource (`vn-resource.toml`): `vn check`, `vn build`, `vn verify`.
    Resource,
    /// A native plugin crate (`Cargo.toml`): `cargo test`.
    PluginRust,
    /// A native plugin in C++ (`CMakeLists.txt`): CMake and ctest.
    PluginCpp,
}

/// The kind of project the template files make.
pub fn kind(files: &BTreeMap<String, String>) -> Result<Kind, String> {
    if files.contains_key("vn-resource.toml") {
        Ok(Kind::Resource)
    } else if files.contains_key("Cargo.toml") {
        Ok(Kind::PluginRust)
    } else if files.contains_key("CMakeLists.txt") {
        Ok(Kind::PluginCpp)
    } else {
        Err("the template is neither a resource (vn-resource.toml) nor a plugin (Cargo.toml, CMakeLists.txt)".into())
    }
}

/// The SDK files a plugin project of `kind` builds against (relative to the SDK root).
pub fn plugin_sdk_needs(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Resource => &[],
        Kind::PluginRust => &[
            "runtime/vn-plugin-sdk/Cargo.toml",
            "tools/vn-idl/Cargo.toml",
            "sdk/api",
        ],
        Kind::PluginCpp => &["abi/vn_plugin.h", "abi/vn_plugin.hpp"],
    }
}

/// An absolute, plain (no `\\?\` prefix) UTF-8 spelling of `p` with forward slashes, for build files.
fn build_file_path(p: &Path) -> Result<String, String> {
    let abs = std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let s = abs
        .to_str()
        .ok_or_else(|| format!("{}: the SDK path is not UTF-8", abs.display()))?;
    // Windows: canonicalize returns a verbatim path (`\\?\C:\...`, `\\?\UNC\server\share\...`), which neither cargo
    // nor CMake take.
    let s = match s.strip_prefix(r"\\?\UNC\") {
        Some(unc) => format!(r"\\{unc}"),
        None => s.strip_prefix(r"\\?\").unwrap_or(s).to_owned(),
    }
    .replace('\\', "/");
    if s.chars()
        .any(|c| c.is_control() || matches!(c, '\'' | '"' | '$' | ';'))
    {
        return Err(format!(
            "the SDK path {s:?} holds a quote, '$', ';' or a control character, which the plugin's build files \
             cannot spell: move the SDK"
        ));
    }
    Ok(s)
}

/// Replaces the one occurrence of `from` in `file`; any other count means the template drifted.
fn rewrite_once(
    files: &mut BTreeMap<String, String>,
    template: &str,
    file: &str,
    from: &str,
    to: &str,
) -> Result<(), String> {
    let text = files.get_mut(file).ok_or_else(|| {
        format!("template {template}: {file} is missing; vn new cannot point it at the SDK")
    })?;
    let n = text.matches(from).count();
    if n != 1 {
        return Err(format!(
            "template {template}: {file} holds {from:?} {n} times (expected once); vn new cannot point it at the SDK \
             (tools/vn-cli/src/template.rs follows the template)"
        ));
    }
    *text = text.replacen(from, to, 1);
    Ok(())
}

/// Turns the files of a plugin template into a standalone project built against the SDK at `sdk_root` (module docs).
/// Returns the kind; resources are left as they are.
pub fn adapt_plugin(
    template: &str,
    files: &mut BTreeMap<String, String>,
    sdk_root: &Path,
) -> Result<Kind, String> {
    let k = kind(files)?;
    if k == Kind::Resource {
        return Ok(k);
    }
    for need in plugin_sdk_needs(k) {
        if !sdk_root.join(need).exists() {
            return Err(format!(
                "the SDK at {} has no {need}: a {template} project builds against the SDK sources (pass --sdk <a \
                 ViNetwork checkout> or set VN_SDK_DIR)",
                sdk_root.display()
            ));
        }
    }
    let at = |rel: &str| build_file_path(&sdk_root.join(rel));
    match k {
        Kind::Resource => {}
        Kind::PluginRust => {
            let plugin_sdk = at("runtime/vn-plugin-sdk")?;
            let idl = at("tools/vn-idl")?;
            let api = at("sdk/api")?;
            rewrite_once(
                files,
                template,
                "Cargo.toml",
                "path = \"../../../runtime/vn-plugin-sdk\"",
                &format!("path = '{plugin_sdk}'"),
            )?;
            rewrite_once(
                files,
                template,
                "Cargo.toml",
                "path = \"../../../tools/vn-idl\"",
                &format!("path = '{idl}'"),
            )?;
            rewrite_once(
                files,
                template,
                "build.rs",
                "here.join(\"../../api\")",
                &format!("PathBuf::from({api:?})"),
            )?;
            if files.contains_key("fuzz/Cargo.toml") {
                rewrite_once(
                    files,
                    template,
                    "fuzz/Cargo.toml",
                    "path = \"../../../../runtime/vn-plugin-sdk\"",
                    &format!("path = '{plugin_sdk}'"),
                )?;
            }
            let manifest = files.get_mut("Cargo.toml").ok_or("Cargo.toml")?;
            if manifest.lines().any(|l| l.trim() == "[workspace]") {
                return Err(format!(
                    "template {template}: Cargo.toml already has a [workspace] table"
                ));
            }
            manifest.push_str(
                "\n# A standalone project (`vn new`): its own workspace, built against the SDK named in the paths above.\n\
                 [workspace]\n",
            );
            // The dependency versions the SDK is tested with; cargo drops the entries this crate does not use.
            if let Ok(lock) = std::fs::read_to_string(sdk_root.join("Cargo.lock")) {
                files.insert("Cargo.lock".to_owned(), lock);
            }
        }
        Kind::PluginCpp => {
            let abi = at("abi")?;
            rewrite_once(
                files,
                template,
                "CMakeLists.txt",
                "\"${CMAKE_CURRENT_SOURCE_DIR}/../../../abi\"",
                &format!("\"{abi}\""),
            )?;
        }
    }
    Ok(k)
}

/// Creates `target` from `template`. Plugin templates need `sdk_root` ([`adapt_plugin`]). Returns the project kind
/// and the files written (relative to `target`).
pub fn create(
    template: &str,
    templates_dir: Option<&Path>,
    vars: &Vars,
    target: &Path,
    sdk_root: Option<&Path>,
) -> Result<(Kind, Vec<String>), String> {
    let mut files = files(template, templates_dir)?;
    let k = match kind(&files)? {
        Kind::Resource => Kind::Resource,
        _ => {
            let root = sdk_root.ok_or_else(|| {
                format!(
                    "template {template} is a native plugin, which builds against the SDK sources: no SDK was found \
                     (pass --sdk <a ViNetwork checkout> or set VN_SDK_DIR)"
                )
            })?;
            adapt_plugin(template, &mut files, root)?
        }
    };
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
    // Plugin templates have no placeholders: their generated files must stay byte-equal to the WIT.
    let apply = |s: &str| {
        if k == Kind::Resource {
            vars.apply(s)
        } else {
            s.to_owned()
        }
    };
    let mut written = Vec::new();
    for (rel, text) in &files {
        let rel = apply(rel);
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
        std::io::Write::write_all(&mut f, apply(text).as_bytes())
            .map_err(|e| format!("{}: {e}", p.display()))?;
        written.push(rel);
    }
    Ok((k, written))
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
        let (k, written) = create("luau-basic", None, &v, &t, None).unwrap();
        assert_eq!(k, Kind::Resource);
        assert!(written.contains(&"vn-resource.toml".to_owned()));
        let manifest = std::fs::read_to_string(t.join("vn-resource.toml")).unwrap();
        assert!(manifest.contains("name = \"acme-hello\""));
        assert!(!manifest.contains("{{"));
        assert!(
            create("luau-basic", None, &v, &t, None)
                .unwrap_err()
                .contains("not empty")
        );
    }

    fn sdk_root() -> PathBuf {
        crate::sdk::Sdk::locate(None).unwrap().root
    }

    /// The in-repository relative SDK paths of the plugin templates point at the SDK by absolute path in a `vn new`
    /// copy; nothing else changes (the Rust crate also becomes its own workspace and gets the SDK's Cargo.lock).
    #[test]
    fn plugin_templates_point_at_the_sdk_by_absolute_path() {
        let root = sdk_root();
        let abs = build_file_path(&root).unwrap();
        for (t, k, changed) in [
            (
                "plugin-rust",
                Kind::PluginRust,
                &["Cargo.toml", "build.rs", "fuzz/Cargo.toml"][..],
            ),
            ("plugin-cpp", Kind::PluginCpp, &["CMakeLists.txt"][..]),
        ] {
            let before = files(t, None).unwrap();
            let mut after = before.clone();
            assert_eq!(adapt_plugin(t, &mut after, &root).unwrap(), k);
            for (rel, text) in &before {
                if changed.contains(&rel.as_str()) {
                    assert_ne!(after[rel], *text, "{t}/{rel} must be rewritten");
                    assert!(after[rel].contains(&abs), "{t}/{rel}: {}", after[rel]);
                    assert!(
                        !after[rel].contains("../../../"),
                        "{t}/{rel} still points into the repository"
                    );
                } else {
                    assert_eq!(after[rel], *text, "{t}/{rel} must be copied as is");
                }
            }
            if k == Kind::PluginRust {
                assert!(after["Cargo.toml"].trim_end().ends_with("[workspace]"));
                assert!(
                    after["Cargo.toml"].contains(&format!("path = '{abs}/runtime/vn-plugin-sdk'"))
                );
                assert!(after["build.rs"].contains(&format!("PathBuf::from(\"{abs}/sdk/api\")")));
                assert!(
                    after
                        .get("Cargo.lock")
                        .is_some_and(|l| l.contains("name = \"vn-plugin-sdk\""))
                );
                assert_eq!(after.len(), before.len() + 1);
            } else {
                assert!(after["CMakeLists.txt"].contains(&format!("\"{abs}/abi\" CACHE PATH")));
                assert_eq!(after.len(), before.len());
            }
        }
    }

    #[test]
    fn a_drifted_plugin_template_is_refused_instead_of_copied_half_adapted() {
        let root = sdk_root();
        let mut f = files("plugin-rust", None).unwrap();
        let m = f.get_mut("Cargo.toml").unwrap();
        *m = m.replace("../../../tools/vn-idl", "../../vn-idl");
        let e = adapt_plugin("plugin-rust", &mut f, &root).unwrap_err();
        assert!(e.contains("0 times") && e.contains("Cargo.toml"), "{e}");
        let mut f = files("plugin-cpp", None).unwrap();
        f.get_mut("CMakeLists.txt")
            .unwrap()
            .push_str("\n# \"${CMAKE_CURRENT_SOURCE_DIR}/../../../abi\"\n");
        let e = adapt_plugin("plugin-cpp", &mut f, &root).unwrap_err();
        assert!(e.contains("2 times"), "{e}");
    }

    #[test]
    fn plugin_templates_need_the_sdk_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let v = Vars::new("acme-garage", None, "0.1").unwrap();
        let t = tmp.path().join("acme-garage");
        let e = create("plugin-rust", None, &v, &t, None).unwrap_err();
        assert!(e.contains("--sdk"), "{e}");
        let empty = tmp.path().join("not-an-sdk");
        std::fs::create_dir_all(&empty).unwrap();
        let e = create("plugin-cpp", None, &v, &t, Some(&empty)).unwrap_err();
        assert!(e.contains("abi/vn_plugin.h"), "{e}");
        assert!(!t.exists(), "nothing is written when the SDK is missing");
    }
}
