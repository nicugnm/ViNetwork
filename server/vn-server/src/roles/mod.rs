// SPDX-License-Identifier: MIT OR Apache-2.0
//! Roles as libraries (contracts §3.2): each runner takes its node's bus and runs one role until stopped. The dev
//! profile runs them all in one process over the in-process bus; the production profile runs each in its own
//! child over inherited UDS links with mTLS. Same messages, checks and state machines either way.

pub mod auth;
pub mod cluster_mgmt;
pub mod cm;
pub mod kv;
pub mod mgmt;
pub mod services;
pub mod store;
pub mod worker;

use std::path::Path;

use vn_ca::{Enforcement, SecretsDir};

/// A secret-file problem.
#[derive(Debug, thiserror::Error)]
#[error("secrets: {0}")]
pub struct SecretError(String);

/// The secrets directory of the world (strict 0700/0600 checks on Unix).
pub fn secrets(world_dir: &Path) -> Result<SecretsDir, SecretError> {
    let enforcement = if cfg!(unix) {
        Enforcement::Strict
    } else {
        Enforcement::DevUnchecked
    };
    SecretsDir::open_or_create(world_dir.join("secrets"), enforcement)
        .map_err(|e| SecretError(e.to_string()))
}

/// Reads `secrets/<child>/<name>` (32 bytes), creating it from the OS RNG on first start (0600).
pub fn key32(dir: &SecretsDir, child: &str, name: &str) -> Result<[u8; 32], SecretError> {
    let c = dir.child(child).map_err(|e| SecretError(e.to_string()))?;
    if let Some(v) = c
        .read_optional(name, 64)
        .map_err(|e| SecretError(e.to_string()))?
    {
        return <[u8; 32]>::try_from(v.as_slice())
            .map_err(|_| SecretError(format!("{child}/{name} is not 32 bytes")));
    }
    let k: [u8; 32] = rand::random();
    c.write(name, &k).map_err(|e| SecretError(e.to_string()))?;
    Ok(k)
}

/// Hex of 32 bytes (dev token key file).
pub fn hex32(k: &[u8; 32]) -> String {
    use core::fmt::Write;
    let mut s = String::with_capacity(64);
    for b in k {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Parses 64 hex digits.
pub fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let hi = s.get(i * 2..i * 2 + 2)?;
        *o = u8::from_str_radix(hi, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_key_files_persist() {
        let k = [0xA5u8; 32];
        assert_eq!(parse_hex32(&hex32(&k)), Some(k));
        assert_eq!(parse_hex32("zz"), None);
        let d = tempfile::tempdir().unwrap();
        let s = secrets(d.path()).unwrap();
        let a = key32(&s, "store", "tag.key").unwrap();
        let b = key32(&s, "store", "tag.key").unwrap();
        assert_eq!(a, b);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(d.path().join("secrets/store/tag.key")).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
    }
}
