// SPDX-License-Identifier: MIT OR Apache-2.0
//! The SDK a build runs against: `sdk/api` (the WIT API and its lock), `sdk/types` (generated typings),
//! `sdk/templates` and the pinned vn-tsc digests in `tools/vn-tsc/digests.lock.json` (ADR-0006 §10, ADR-0004 §b.6).
//!
//! Lookup: `--sdk <dir>`, else `$VN_SDK_DIR`, else the source checkout this `vn` was built from (when it still exists),
//! else the nearest ancestor of the `vn` executable that holds `sdk/api` [INVENTED order]. Until the M5 SDK channel
//! ships packages, "the SDK" is a checkout of this repository.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use vn_runtime_core::manifest::ApiVersion;

/// Environment variable naming the SDK root [INVENTED].
pub const SDK_ENV: &str = "VN_SDK_DIR";

/// A located SDK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sdk {
    /// The root (holds `sdk/` and `tools/vn-tsc/`).
    pub root: PathBuf,
}

/// The pinned vn-tsc toolchain digests (`tools/vn-tsc/digests.lock.json`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PinnedDigests {
    /// SHA-256 of the patched TSTL and the driver.
    pub vn_tsc: String,
    /// SHA-256 of TypeScript 6.0.2.
    pub typescript: String,
    /// SHA-256 of the audited lualib.
    pub lualib: String,
}

#[derive(Deserialize)]
struct TscLock {
    digests: PinnedDigests,
}

#[derive(Deserialize)]
struct ApiLock {
    train: String,
}

fn is_sdk(p: &Path) -> bool {
    p.join("sdk").join("api").is_dir()
}

impl Sdk {
    /// Finds the SDK (see the module docs).
    pub fn locate(flag: Option<&Path>) -> Result<Sdk, String> {
        if let Some(p) = flag {
            return if is_sdk(p) {
                Ok(Sdk {
                    root: p.to_path_buf(),
                })
            } else {
                Err(format!("--sdk {}: no sdk/api directory there", p.display()))
            };
        }
        if let Some(p) = std::env::var_os(SDK_ENV).filter(|v| !v.is_empty()) {
            let p = PathBuf::from(p);
            return if is_sdk(&p) {
                Ok(Sdk { root: p })
            } else {
                Err(format!(
                    "${SDK_ENV}={}: no sdk/api directory there",
                    p.display()
                ))
            };
        }
        let built_from = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
        if is_sdk(&built_from) {
            return Ok(Sdk { root: built_from });
        }
        if let Ok(exe) = std::env::current_exe() {
            for a in exe.ancestors().skip(1) {
                if is_sdk(a) {
                    return Ok(Sdk {
                        root: a.to_path_buf(),
                    });
                }
            }
        }
        Err(format!(
            "no SDK found: pass --sdk <dir> or set ${SDK_ENV} to a checkout holding sdk/api and tools/vn-tsc"
        ))
    }

    /// `sdk/api`.
    pub fn api_dir(&self) -> PathBuf {
        self.root.join("sdk").join("api")
    }

    /// `tools/vn-tsc/digests.lock.json`.
    pub fn tsc_lock_path(&self) -> PathBuf {
        self.root
            .join("tools")
            .join("vn-tsc")
            .join("digests.lock.json")
    }

    /// The toolchain digests this SDK accepts.
    pub fn pinned_tsc(&self) -> Result<PinnedDigests, String> {
        let p = self.tsc_lock_path();
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let lock: TscLock =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(lock.digests)
    }

    /// The API train the SDK ships (`sdk/api/api.lock.json` `train`, e.g. `0.1.0` → API `0.1`).
    pub fn api_version(&self) -> Result<ApiVersion, String> {
        let p = self.api_dir().join("api.lock.json");
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let lock: ApiLock =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        let mut it = lock.train.split('.');
        let (Some(a), Some(b)) = (it.next(), it.next()) else {
            return Err(format!("{}: bad train {:?}", p.display(), lock.train));
        };
        ApiVersion::parse(&format!("{a}.{b}"))
            .ok_or_else(|| format!("{}: bad train {:?}", p.display(), lock.train))
    }
}

/// Whether a resource targeting `wanted` runs on an SDK/host at `host` (ADR-0006 §4.2: the loader refuses a resource on
/// a host with a lower maximum minor). In `0.x` a minor bump is breaking (the vn-idl semver rule, ADR-0006 §4 ratification
/// pending), so `0.x` needs the exact minor [INVENTED reading].
pub fn api_compatible(wanted: ApiVersion, host: ApiVersion) -> bool {
    if wanted.major == 0 || host.major == 0 {
        wanted == host
    } else {
        wanted.supported_by(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_checkout_is_an_sdk() {
        let sdk = Sdk::locate(None).unwrap();
        assert!(sdk.api_dir().join("api.lock.json").is_file());
        assert_eq!(sdk.api_version().unwrap().to_string(), "0.2");
        let pinned = sdk.pinned_tsc().unwrap();
        assert_eq!(pinned.lualib.len(), 64);
        assert!(Sdk::locate(Some(Path::new("/nonexistent"))).is_err());
    }

    #[test]
    fn api_rules() {
        let v = |s| ApiVersion::parse(s).unwrap();
        assert!(api_compatible(v("0.1"), v("0.1")));
        assert!(
            !api_compatible(v("0.1"), v("0.2")),
            "0.x minors are breaking"
        );
        assert!(!api_compatible(v("0.2"), v("0.1")));
        assert!(api_compatible(v("1.2"), v("1.4")));
        assert!(!api_compatible(v("1.5"), v("1.4")));
        assert!(!api_compatible(v("2.0"), v("1.4")));
    }
}
