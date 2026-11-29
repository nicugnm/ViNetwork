// SPDX-License-Identifier: MIT OR Apache-2.0
//! Per-resource credentials injected by `egress` (contracts §9 hand-off "per-resource HTTP credentials injected by
//! `egress`", threat model F-6; ADR-0008 §D8 (b) owner guidance "give each resource its own credentials").
//!
//! The owner maps (principal, destination origin) to a credential in world config; the secret itself lives in
//! `egress`'s own secrets (the supervisor loads it; ADR-0001 I5 child table). A resource never sees it and can never
//! choose it: the broker looks the credential up from the **bound principal and the hop's origin**, so a redirect
//! to another allow-listed origin gets that origin's credential (or none), never the previous one. A request that
//! tries to set the injected header itself is refused.

use std::collections::HashMap;
use std::fmt;

use http::HeaderName;
use zeroize::Zeroizing;

use crate::policy::Principal;
use crate::url::Origin;

/// A secret string: zeroised on drop, never printed.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Wraps a secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// A credential `egress` adds to requests for one (principal, origin).
#[derive(Debug, Clone)]
pub enum Credential {
    /// `Authorization: Bearer <token>`.
    Bearer(Secret),
    /// `Authorization: Basic base64(user:password)`.
    Basic {
        /// User name (not secret, but never logged).
        user: String,
        /// Password.
        password: Secret,
    },
    /// An arbitrary header, e.g. an API-key header.
    Header {
        /// Header name.
        name: HeaderName,
        /// Header value.
        value: Secret,
    },
}

impl Credential {
    /// The header this credential sets.
    pub fn header_name(&self) -> HeaderName {
        match self {
            Self::Bearer(_) | Self::Basic { .. } => http::header::AUTHORIZATION,
            Self::Header { name, .. } => name.clone(),
        }
    }

    /// The header value (sensitive: the caller marks it so, hyper never logs it).
    pub(crate) fn header_value(&self) -> Option<http::HeaderValue> {
        let raw = match self {
            Self::Bearer(t) => Zeroizing::new(format!("Bearer {}", t.expose())),
            Self::Basic { user, password } => {
                let plain = Zeroizing::new(format!("{user}:{}", password.expose()));
                Zeroizing::new(format!("Basic {}", base64(plain.as_bytes(), false)))
            }
            Self::Header { value, .. } => Zeroizing::new(value.expose().to_owned()),
        };
        let mut v = http::HeaderValue::from_str(&raw).ok()?;
        v.set_sensitive(true);
        Some(v)
    }

    /// True if the credential renders to a valid header value (checked when the store is built).
    pub fn is_valid(&self) -> bool {
        self.header_value().is_some()
    }
}

/// Credentials by (principal, origin).
#[derive(Debug, Clone, Default)]
pub struct CredentialStore {
    map: HashMap<(Principal, Origin), Credential>,
}

/// A credential could not be stored.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("credential for {origin} does not render to a valid header value")]
pub struct InvalidCredential {
    /// The destination it was meant for.
    pub origin: String,
}

impl CredentialStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
    /// Sets the credential for `principal` at `origin`.
    pub fn insert(
        &mut self,
        principal: Principal,
        origin: Origin,
        credential: Credential,
    ) -> Result<(), InvalidCredential> {
        if !credential.is_valid() {
            return Err(InvalidCredential {
                origin: origin.to_string(),
            });
        }
        self.map.insert((principal, origin), credential);
        Ok(())
    }
    /// The credential for one hop, if any.
    pub fn get(&self, principal: &Principal, origin: &Origin) -> Option<&Credential> {
        self.map.get(&(principal.clone(), origin.clone()))
    }
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 (RFC 4648 §4, padded) or base64url (§5, unpadded).
pub(crate) fn base64(input: &[u8], url_safe: bool) -> String {
    let table = if url_safe { B64_URL } else { B64_STD };
    let sym = |i: u32| char::from(table.get((i & 63) as usize).copied().unwrap_or(b'A'));
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(sym(n >> 18));
        out.push(sym(n >> 12));
        match chunk.len() {
            1 => {
                if !url_safe {
                    out.push_str("==");
                }
            }
            2 => {
                out.push(sym(n >> 6));
                if !url_safe {
                    out.push('=');
                }
            }
            _ => {
                out.push(sym(n >> 6));
                out.push(sym(n));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_vectors() {
        // RFC 4648 §10.
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes(), false), o);
        }
        assert_eq!(base64(&[0xfb, 0xff], true), "-_8");
    }

    #[test]
    fn secrets_are_redacted() {
        let c = Credential::Bearer(Secret::new("hunter2"));
        assert!(!format!("{c:?}").contains("hunter2"));
        let v = c.header_value().unwrap();
        assert!(v.is_sensitive());
        assert_eq!(v.to_str().unwrap(), "Bearer hunter2");
        let b = Credential::Basic {
            user: "Aladdin".into(),
            password: Secret::new("open sesame"),
        };
        assert_eq!(
            b.header_value().unwrap().to_str().unwrap(),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert!(!Credential::Bearer(Secret::new("bad\r\nInjected: 1")).is_valid());
    }
}
