// SPDX-License-Identifier: MIT OR Apache-2.0
//! Single-use `auth` nonces (contracts rev 3 §5.20 J1: "Every proof binds a single-use `auth` nonce, the world
//! audience and the session's resume key"; T5).
//!
//! A client first fetches a nonce, then signs or embeds it in its identity proof; `/join` consumes it exactly once.
//! The book is bounded; nonces expire after [`NONCE_TTL`] `[INVENTED]`.

use std::collections::HashMap;
use std::time::Duration;

use vn_types::UnixMillis;

use crate::keys::{RngError, os_random};

/// Nonce lifetime `[INVENTED]`.
pub const NONCE_TTL: Duration = Duration::from_secs(60);
/// Most outstanding nonces `[INVENTED]` (per-IP `/join` limits run before issuance at `front`, M2).
pub const MAX_OUTSTANDING_NONCES: usize = 100_000;

/// A 32-byte single-use nonce.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthNonce(pub [u8; 32]);

impl core::fmt::Debug for AuthNonce {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthNonce(…)")
    }
}

/// Why a nonce was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NonceError {
    /// Never issued, already used or pruned.
    #[error("unknown or already used nonce")]
    Unknown,
    /// Expired.
    #[error("nonce expired")]
    Expired,
    /// Too many outstanding nonces.
    #[error("too many outstanding nonces")]
    Full,
    /// RNG failure.
    #[error(transparent)]
    Rng(#[from] RngError),
}

/// The bounded nonce book.
#[derive(Debug)]
pub struct NonceBook {
    outstanding: HashMap<AuthNonce, UnixMillis>,
    ttl: Duration,
    max: usize,
}

impl NonceBook {
    /// A book with the default TTL and bound.
    pub fn new() -> Self {
        Self::with_limits(NONCE_TTL, MAX_OUTSTANDING_NONCES)
    }

    /// A book with custom limits.
    pub fn with_limits(ttl: Duration, max: usize) -> Self {
        Self {
            outstanding: HashMap::new(),
            ttl,
            max,
        }
    }

    /// Outstanding count.
    pub fn len(&self) -> usize {
        self.outstanding.len()
    }

    /// True if none are outstanding.
    pub fn is_empty(&self) -> bool {
        self.outstanding.is_empty()
    }

    /// Issues a fresh nonce.
    pub fn issue(&mut self, now: UnixMillis) -> Result<AuthNonce, NonceError> {
        if self.outstanding.len() >= self.max {
            self.outstanding.retain(|_, exp| now < *exp);
            if self.outstanding.len() >= self.max {
                return Err(NonceError::Full);
            }
        }
        let mut b = [0u8; 32];
        os_random(&mut b)?;
        let n = AuthNonce(b);
        self.outstanding.insert(n, now.saturating_add(self.ttl));
        Ok(n)
    }

    /// Consumes a nonce (single use: a second call fails whatever the first returned).
    pub fn consume(&mut self, nonce: &AuthNonce, now: UnixMillis) -> Result<(), NonceError> {
        match self.outstanding.remove(nonce) {
            None => Err(NonceError::Unknown),
            Some(exp) if now >= exp => Err(NonceError::Expired),
            Some(_) => Ok(()),
        }
    }
}

impl Default for NonceBook {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: UnixMillis = UnixMillis::new(1_000_000);

    #[test]
    fn single_use_and_expiry() {
        let mut b = NonceBook::new();
        let n = b.issue(T0).unwrap();
        assert_eq!(b.consume(&n, T0), Ok(()));
        assert_eq!(b.consume(&n, T0), Err(NonceError::Unknown));
        let n2 = b.issue(T0).unwrap();
        assert_eq!(
            b.consume(&n2, T0.saturating_add(NONCE_TTL)),
            Err(NonceError::Expired)
        );
        assert_eq!(b.consume(&AuthNonce([0; 32]), T0), Err(NonceError::Unknown));
    }

    #[test]
    fn bounded() {
        let mut b = NonceBook::with_limits(Duration::from_secs(1), 2);
        b.issue(T0).unwrap();
        b.issue(T0).unwrap();
        assert_eq!(b.issue(T0), Err(NonceError::Full));
        assert!(b.issue(T0.saturating_add(Duration::from_secs(1))).is_ok());
        assert_eq!(b.len(), 1);
    }
}
