// SPDX-License-Identifier: MIT OR Apache-2.0
//! A resource source directory: its `vn-resource.toml` (parsed by the runtime's own parser, ADR-0004 §g) and every
//! source file, read once into memory so a build sees one consistent snapshot.
//!
//! Resource code is untrusted input (AGENTS.md rule 6), also on the build machine:
//! - symlinks are refused, so a resource can never pull a file from outside its directory into a bundle;
//! - file names must be UTF-8; the walk is bounded ([`MAX_FILES`], [`MAX_TOTAL_BYTES`], [`MAX_FILE_BYTES`]);
//! - hidden entries (`.git`, `.vscode`, ...), `dist/`, `node_modules/`, `target/` and `resources.lock` are not
//!   sources [INVENTED list]; neither is the output directory when it lies inside the resource.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use vn_runtime_core::manifest::Manifest;

use crate::codec;
use crate::diag::Diags;

/// The manifest file name (ADR-0004 §g).
pub const MANIFEST_FILE: &str = "vn-resource.toml";
/// Directories and files that are never sources [INVENTED].
pub const EXCLUDED: &[&str] = &["dist", "node_modules", "target", "resources.lock"];
/// Most files in a resource directory [INVENTED].
pub const MAX_FILES: usize = 10_000;
/// Most bytes in a resource directory [INVENTED].
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Largest single source file [INVENTED; the 16 MB bundle cap of contracts §5.17].
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Deepest directory nesting [INVENTED].
pub const MAX_DEPTH: usize = 32;

/// A loaded resource.
#[derive(Debug, Clone)]
pub struct Resource {
    /// Canonical absolute path of the directory.
    pub root: PathBuf,
    /// The manifest text as written.
    pub manifest_text: String,
    /// The validated manifest.
    pub manifest: Manifest,
    /// Every source file, by `/`-separated resource-relative path.
    pub files: BTreeMap<String, Vec<u8>>,
}

impl Resource {
    /// Loads `dir`. `exclude` is an output directory to skip if it lies inside `dir`.
    pub fn load(dir: &Path, exclude: Option<&Path>) -> Result<Resource, Diags> {
        let mut diags = Diags::default();
        let root = match std::fs::canonicalize(dir) {
            Ok(r) if r.is_dir() => r,
            Ok(_) => {
                diags.error(None, format!("{} is not a directory", dir.display()));
                return Err(diags);
            }
            Err(e) => {
                diags.error(None, format!("{}: {e}", dir.display()));
                return Err(diags);
            }
        };
        let exclude = exclude.and_then(|e| std::fs::canonicalize(e).ok());
        let mut files = BTreeMap::new();
        let mut total = 0u64;
        walk(
            &root,
            &root,
            exclude.as_deref(),
            0,
            &mut files,
            &mut total,
            &mut diags,
        );
        if diags.has_errors() {
            return Err(diags);
        }
        let Some(bytes) = files.get(MANIFEST_FILE) else {
            diags.error(
                None,
                format!(
                    "{}: no {MANIFEST_FILE} (is this a resource directory?)",
                    root.display()
                ),
            );
            return Err(diags);
        };
        let Ok(text) = String::from_utf8(bytes.clone()) else {
            diags.error(Some(MANIFEST_FILE), "not valid UTF-8");
            return Err(diags);
        };
        let manifest = match Manifest::parse(&text) {
            Ok(m) => m,
            Err(e) => {
                diags.error(Some(MANIFEST_FILE), e.to_string());
                return Err(diags);
            }
        };
        if manifest.build.is_some() {
            diags.error(
                Some(MANIFEST_FILE),
                "[build] is written by `vn build` into the bundle's manifest; remove it from the source manifest",
            );
            return Err(diags);
        }
        Ok(Resource {
            root,
            manifest_text: text,
            manifest,
            files,
        })
    }

    /// The SHA-256 of the source tree: over sorted lines `<path> NUL <hex sha256 of the content> LF` (the shape of
    /// vn-tsc's declaration digest).
    pub fn source_digest(&self) -> [u8; 32] {
        let mut lines = Vec::new();
        for (path, data) in &self.files {
            lines.extend_from_slice(path.as_bytes());
            lines.push(0);
            lines.extend_from_slice(codec::hex(&codec::sha256(data)).as_bytes());
            lines.push(b'\n');
        }
        codec::sha256(&lines)
    }

    /// The file at `path`, if it is a source.
    pub fn file(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
    }
}

#[allow(clippy::too_many_arguments)]
fn walk(
    dir: &Path,
    root: &Path,
    exclude: Option<&Path>,
    depth: usize,
    files: &mut BTreeMap<String, Vec<u8>>,
    total: &mut u64,
    diags: &mut Diags,
) {
    if depth > MAX_DEPTH {
        diags.error(
            None,
            format!("{}: nested deeper than {MAX_DEPTH}", dir.display()),
        );
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            diags.error(None, format!("{}: {e}", dir.display()));
            return;
        }
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for e in entries {
        match e {
            Ok(e) => paths.push(e.path()),
            Err(e) => diags.error(None, format!("{}: {e}", dir.display())),
        }
    }
    paths.sort();
    for p in paths {
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            diags.error(None, format!("{}: file name is not UTF-8", p.display()));
            continue;
        };
        if name.starts_with('.') || (depth == 0 && EXCLUDED.contains(&name)) {
            continue;
        }
        if depth > 0 && matches!(name, "node_modules") {
            continue;
        }
        if exclude.is_some_and(|x| x == p) {
            continue;
        }
        let rel = match p.strip_prefix(root) {
            Ok(r) => r
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/"),
            Err(_) => continue,
        };
        let meta = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) => {
                diags.error(Some(&rel), e.to_string());
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            diags.error(
                Some(&rel),
                "symlinks are refused in resource directories (a bundle may only contain the resource's own files)",
            );
        } else if meta.is_dir() {
            walk(&p, root, exclude, depth + 1, files, total, diags);
        } else if meta.is_file() {
            if files.len() >= MAX_FILES {
                diags.error(None, format!("more than {MAX_FILES} files in the resource"));
                return;
            }
            if meta.len() > MAX_FILE_BYTES {
                diags.error(Some(&rel), format!("larger than {MAX_FILE_BYTES} bytes"));
                continue;
            }
            *total = total.saturating_add(meta.len());
            if *total > MAX_TOTAL_BYTES {
                diags.error(
                    None,
                    format!("the resource holds more than {MAX_TOTAL_BYTES} bytes"),
                );
                return;
            }
            match std::fs::read(&p) {
                Ok(data) => {
                    files.insert(rel, data);
                }
                Err(e) => diags.error(Some(&rel), e.to_string()),
            }
        } else {
            diags.error(Some(&rel), "not a regular file or directory");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = "[resource]\nname = \"acme-x\"\nversion = \"1.0.0\"\napi = \"0.1\"\n\n[sides.sim]\nentry = \"src/sim/main.luau\"\n";

    fn res(dir: &Path) {
        std::fs::create_dir_all(dir.join("src/sim")).unwrap();
        std::fs::write(dir.join(MANIFEST_FILE), MANIFEST).unwrap();
        std::fs::write(dir.join("src/sim/main.luau"), "return nil\n").unwrap();
    }

    #[test]
    fn loads_sources_and_skips_build_output_and_hidden_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("r");
        res(&d);
        for skipped in [
            "dist/x.luau",
            ".git/config",
            "node_modules/a/b.ts",
            "src/.hidden",
        ] {
            let p = d.join(skipped);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "x").unwrap();
        }
        std::fs::write(d.join("resources.lock"), "{}").unwrap();
        let r = Resource::load(&d, None).unwrap();
        // Exactly the two sources, in path order.
        assert_eq!(
            r.files.keys().cloned().collect::<Vec<_>>(),
            vec!["src/sim/main.luau".to_owned(), MANIFEST_FILE.to_owned()]
        );
        assert_eq!(r.manifest.name.as_str(), "acme-x");
        let before = r.source_digest();
        std::fs::write(d.join("src/sim/main.luau"), "return 1\n").unwrap();
        assert_ne!(Resource::load(&d, None).unwrap().source_digest(), before);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_out_of_the_resource_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("r");
        res(&d);
        std::fs::write(tmp.path().join("secret.txt"), "host secret").unwrap();
        std::os::unix::fs::symlink(tmp.path().join("secret.txt"), d.join("src/sim/leak.luau"))
            .unwrap();
        let e = Resource::load(&d, None).unwrap_err();
        assert!(
            e.render().contains("symlinks are refused"),
            "{}",
            e.render()
        );
        std::fs::remove_file(d.join("src/sim/leak.luau")).unwrap();
        std::os::unix::fs::symlink(tmp.path(), d.join("src/up")).unwrap();
        assert!(Resource::load(&d, None).is_err());
    }

    #[test]
    fn source_build_section_and_bad_manifests_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("r");
        res(&d);
        let z = format!("sha256:{}", "0".repeat(64));
        std::fs::write(
            d.join(MANIFEST_FILE),
            format!("{MANIFEST}\n[build]\nvn_tsc = \"{z}\"\ntypescript = \"{z}\"\nlualib = \"{z}\"\ntypes = \"{z}\"\n"),
        )
        .unwrap();
        assert!(
            Resource::load(&d, None)
                .unwrap_err()
                .render()
                .contains("[build]")
        );
        std::fs::write(d.join(MANIFEST_FILE), "[resource]\nname = \"Bad\"\n").unwrap();
        assert!(Resource::load(&d, None).is_err());
        assert!(Resource::load(&tmp.path().join("missing"), None).is_err());
    }
}
