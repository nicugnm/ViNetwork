// SPDX-License-Identifier: MIT OR Apache-2.0
//! Resource bundles: the Luau sources a VM may load (contracts §5.17 ingestion caps).
//!
//! A bundle carries **source only, never bytecode** (ADR-0004 §b.6, F07): VMs compile in memory inside the script
//! child. Module paths are validated so a `require` can never name anything outside the bundle: relative, `/`
//! separated, no `..`, no absolute paths, no backslashes, no NUL.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::limits::{BUNDLE_MAX_BYTES, MAX_MODULES, MODULE_MAX_BYTES, MODULE_PATH_MAX_BYTES};

/// A validated module path inside a bundle, e.g. `src/sim/main.luau`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModulePath(String);

/// A module path failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid module path {path:?}: {reason}")]
pub struct InvalidModulePath {
    /// The input (truncated).
    pub path: String,
    /// Why.
    pub reason: &'static str,
}

impl ModulePath {
    /// Validates a bundle-relative path. Segments are `[A-Za-z0-9._-]+`, never `.` or `..`.
    pub fn new(path: &str) -> Result<Self, InvalidModulePath> {
        let bad = |reason| InvalidModulePath {
            path: path.chars().take(80).collect(),
            reason,
        };
        if path.is_empty() || path.len() > MODULE_PATH_MAX_BYTES {
            return Err(bad("empty or too long"));
        }
        if path.starts_with('/') {
            return Err(bad("absolute paths are refused"));
        }
        for seg in path.split('/') {
            if seg.is_empty() {
                return Err(bad("empty segment"));
            }
            if seg == "." || seg == ".." {
                return Err(bad("'.' and '..' segments are refused"));
            }
            if !seg
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            {
                return Err(bad("segments are [A-Za-z0-9._-]"));
            }
        }
        Ok(Self(path.to_owned()))
    }
    /// The path.
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// The extension (`luau`, `ts`, ...), if any.
    pub fn extension(&self) -> Option<&str> {
        let file = self.0.rsplit('/').next().unwrap_or(&self.0);
        file.rsplit_once('.').map(|(_, ext)| ext)
    }
    /// The directory part (`""` at the root).
    pub fn dir(&self) -> &str {
        self.0.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
    }
    /// The Luau module a manifest entry runs: `.ts` entries map to the `vn-tsc` output next to them
    /// (`src/a.ts` → `src/a.luau`, `[INVENTED]` bundle layout until `vn build` fixes it).
    pub fn luau_counterpart(&self) -> Result<ModulePath, InvalidModulePath> {
        match self.extension() {
            Some("luau") => Ok(self.clone()),
            Some("ts") => {
                let stem = self.0.strip_suffix(".ts").unwrap_or(&self.0);
                ModulePath::new(&format!("{stem}.luau"))
            }
            _ => Err(InvalidModulePath {
                path: self.0.clone(),
                reason: "entries are .luau or .ts",
            }),
        }
    }
    /// Resolves a `require` path relative to this module: `./x`, `../x` and `@self/x` (bundle root). A missing
    /// extension gets `.luau`. Escaping the bundle root is refused.
    pub fn resolve(&self, spec: &str) -> Result<ModulePath, InvalidModulePath> {
        let bad = |reason| InvalidModulePath {
            path: spec.chars().take(80).collect(),
            reason,
        };
        let (mut parts, rest): (Vec<&str>, &str) = if let Some(r) = spec.strip_prefix("@self/") {
            (Vec::new(), r)
        } else if spec.starts_with("./") || spec.starts_with("../") {
            let d = self.dir();
            (
                if d.is_empty() {
                    Vec::new()
                } else {
                    d.split('/').collect()
                },
                spec,
            )
        } else {
            return Err(bad("module paths start with ./, ../ or @self/"));
        };
        for seg in rest.split('/') {
            match seg {
                "." => {}
                ".." => {
                    if parts.pop().is_none() {
                        return Err(bad("path escapes the bundle"));
                    }
                }
                "" => return Err(bad("empty segment")),
                s => parts.push(s),
            }
        }
        let mut joined = parts.join("/");
        let has_ext = parts
            .last()
            .is_some_and(|f| f.ends_with(".luau") || f.ends_with(".lua"));
        if !has_ext {
            joined.push_str(".luau");
        }
        ModulePath::new(&joined)
    }
}

impl fmt::Debug for ModulePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ModulePath({})", self.0)
    }
}
impl fmt::Display for ModulePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A bundle failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    /// A module exceeds 1 MB.
    #[error("module {0} exceeds {MODULE_MAX_BYTES} bytes")]
    ModuleTooLarge(ModulePath),
    /// The bundle exceeds 16 MB.
    #[error("bundle exceeds {BUNDLE_MAX_BYTES} bytes")]
    BundleTooLarge,
    /// Too many modules.
    #[error("bundle has more than {MAX_MODULES} modules")]
    TooManyModules,
    /// A bad path.
    #[error(transparent)]
    Path(#[from] InvalidModulePath),
    /// A duplicate path.
    #[error("duplicate module {0}")]
    Duplicate(ModulePath),
}

/// The Luau sources of one resource version. Cheap to clone (shared sources).
#[derive(Debug, Clone, Default)]
pub struct Bundle {
    modules: Arc<BTreeMap<ModulePath, Arc<str>>>,
    total_bytes: usize,
}

impl Bundle {
    /// Builds a bundle, enforcing the contracts §5.17 caps.
    pub fn new<'a>(
        modules: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, BundleError> {
        let mut map = BTreeMap::new();
        let mut total = 0usize;
        for (path, source) in modules {
            let path = ModulePath::new(path)?;
            if source.len() > MODULE_MAX_BYTES {
                return Err(BundleError::ModuleTooLarge(path));
            }
            total = total.saturating_add(source.len());
            if total > BUNDLE_MAX_BYTES {
                return Err(BundleError::BundleTooLarge);
            }
            if map.len() >= MAX_MODULES {
                return Err(BundleError::TooManyModules);
            }
            if map.insert(path.clone(), Arc::<str>::from(source)).is_some() {
                return Err(BundleError::Duplicate(path));
            }
        }
        Ok(Self {
            modules: Arc::new(map),
            total_bytes: total,
        })
    }
    /// One module's source.
    pub fn source(&self, path: &ModulePath) -> Option<Arc<str>> {
        self.modules.get(path).cloned()
    }
    /// All module paths.
    pub fn paths(&self) -> impl Iterator<Item = &ModulePath> {
        self.modules.keys()
    }
    /// Total source bytes.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert!(ModulePath::new("src/sim/main.luau").is_ok());
        for bad in [
            "",
            "/etc/passwd",
            "../x.luau",
            "a/../b.luau",
            "a//b",
            "a\\b.luau",
            "a/./b",
            "a b.luau",
            "a\0b",
        ] {
            assert!(ModulePath::new(bad).is_err(), "{bad:?}");
        }
        let p = ModulePath::new("src/sim/main.ts").unwrap();
        assert_eq!(p.luau_counterpart().unwrap().as_str(), "src/sim/main.luau");
        assert!(
            ModulePath::new("README.md")
                .unwrap()
                .luau_counterpart()
                .is_err()
        );
    }

    #[test]
    fn require_resolution_stays_in_bundle() {
        let m = ModulePath::new("src/sim/main.luau").unwrap();
        assert_eq!(m.resolve("./util").unwrap().as_str(), "src/sim/util.luau");
        assert_eq!(
            m.resolve("../shared/math").unwrap().as_str(),
            "src/shared/math.luau"
        );
        assert_eq!(
            m.resolve("@self/lib/x.luau").unwrap().as_str(),
            "lib/x.luau"
        );
        assert!(m.resolve("../../../etc/passwd").is_err());
        assert!(m.resolve("util").is_err());
        assert!(m.resolve("/abs").is_err());
        assert!(m.resolve(".//x").is_err());
    }

    #[test]
    fn caps() {
        let big = "x".repeat(MODULE_MAX_BYTES + 1);
        assert!(matches!(
            Bundle::new([("a.luau", big.as_str())]),
            Err(BundleError::ModuleTooLarge(_))
        ));
        assert!(matches!(
            Bundle::new([("a.luau", "x"), ("a.luau", "y")]),
            Err(BundleError::Duplicate(_))
        ));
        let b = Bundle::new([("a.luau", "return 1")]).unwrap();
        assert_eq!(b.total_bytes(), 8);
        assert!(b.source(&ModulePath::new("a.luau").unwrap()).is_some());
    }
}
