// SPDX-License-Identifier: MIT OR Apache-2.0
//! Client-file paths inside an asset manifest.
//!
//! Manifest paths name files a player's client materialises, so a hostile operator or publisher must not be able to
//! name anything outside the resource's directory on any client OS (threat model AC2). The grammar is the bundle path
//! grammar of `vn-runtime-core` (segments `[A-Za-z0-9._-]+`, never `.` or `..`, `/`-separated) plus rules that are
//! `[INVENTED]` here for Windows and case-insensitive file systems:
//!
//! - no segment ends in `.` (Windows strips trailing dots, so `a.` would alias `a`);
//! - no segment is a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9`), with or without
//!   an extension, in any case;
//! - [`AssetPath::fold`] gives the ASCII-case-folded form, and a manifest refuses two paths with the same folded form (macOS and
//!   Windows default file systems are case-insensitive).

use std::fmt;

/// Longest path in bytes `[INVENTED]`.
pub const MAX_PATH: usize = 255;
/// Most segments `[INVENTED]`.
pub const MAX_DEPTH: usize = 16;

/// Why a path was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid asset path: {0}")]
pub struct PathError(pub &'static str);

/// A validated client-file path.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetPath(String);

const DEVICE_NAMES: &[&str] = &["con", "prn", "aux", "nul"];
const DEVICE_PREFIXES: &[&str] = &["com", "lpt"];

fn is_device_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .to_ascii_lowercase();
    if DEVICE_NAMES.contains(&stem.as_str()) {
        return true;
    }
    DEVICE_PREFIXES.iter().any(|p| {
        stem.strip_prefix(p)
            .is_some_and(|rest| rest.len() == 1 && rest.bytes().all(|b| b.is_ascii_digit()))
    })
}

impl AssetPath {
    /// Validates `s`.
    pub fn new(s: &str) -> Result<Self, PathError> {
        if s.is_empty() {
            return Err(PathError("empty"));
        }
        if s.len() > MAX_PATH {
            return Err(PathError("too long"));
        }
        let mut depth = 0usize;
        for seg in s.split('/') {
            depth = depth.saturating_add(1);
            if depth > MAX_DEPTH {
                return Err(PathError("too deep"));
            }
            if seg.is_empty() {
                return Err(PathError("empty segment (leading, trailing or double '/')"));
            }
            if seg == "." || seg == ".." {
                return Err(PathError("'.' or '..' segment"));
            }
            if !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(PathError("characters outside [A-Za-z0-9._-]"));
            }
            if seg.ends_with('.') {
                return Err(PathError("segment ends in '.'"));
            }
            if is_device_name(seg) {
                return Err(PathError("Windows device name"));
            }
        }
        Ok(Self(s.to_owned()))
    }

    /// The path.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The ASCII-case-folded form (collision check on case-insensitive file systems).
    pub fn fold(&self) -> String {
        self.0.to_ascii_lowercase()
    }
}

impl fmt::Debug for AssetPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AssetPath({})", self.0)
    }
}

impl fmt::Display for AssetPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_paths() {
        for p in [
            "main.luau",
            "ui/index.html",
            "ui/img/logo-2.png",
            "a/b/c/d_e.f.g",
            ".hidden",
        ] {
            assert!(AssetPath::new(p).is_ok(), "{p}");
        }
    }

    #[test]
    fn refuses_escapes_and_aliases() {
        for p in [
            "",
            "/abs",
            "trail/",
            "a//b",
            "..",
            "../x",
            "a/../b",
            "./a",
            "a\\b",
            "C:/x",
            "a b",
            "a%2e%2e",
            "ui/\u{e9}.png",
            "a\0b",
            "dir./x",
            "x.",
            "CON",
            "con.txt",
            "ui/Nul.png",
            "lpt1",
            "COM9.luau",
        ] {
            assert!(AssetPath::new(p).is_err(), "{p:?}");
        }
        assert!(
            AssetPath::new("com10").is_ok(),
            "only one digit is a device"
        );
        assert!(AssetPath::new("console.luau").is_ok());
        assert!(AssetPath::new(&"a".repeat(MAX_PATH + 1)).is_err());
        assert!(AssetPath::new(&vec!["a"; MAX_DEPTH + 1].join("/")).is_err());
        assert!(AssetPath::new(&vec!["a"; MAX_DEPTH].join("/")).is_ok());
    }

    #[test]
    fn folding() {
        assert_eq!(
            AssetPath::new("UI/Logo.PNG").unwrap().fold(),
            AssetPath::new("ui/logo.png").unwrap().fold()
        );
    }
}
