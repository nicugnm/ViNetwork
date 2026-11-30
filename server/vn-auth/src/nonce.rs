// SPDX-License-Identifier: MIT OR Apache-2.0
//! Single-use `auth` nonces (contracts rev 3 §5.20 J1: "Every proof binds a single-use `auth` nonce, the world
//! audience and the session's resume key"; T5).
//!
//! A client first fetches a nonce, then signs or embeds it in its identity proof; `/join` consumes it exactly once.
//! `/resume` fetches its own nonce the same way and signs it with the session's resume key (T5). Every nonce has a
//! [`NoncePurpose`]: a join nonce never satisfies a resume and vice versa (presenting it for the wrong purpose burns
//! it). The book is bounded; nonces expire after [`NONCE_TTL`] `[INVENTED]`.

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

/// What a nonce may be spent on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoncePurpose {
    /// An identity proof at `/join` (J1).
    Join,
    /// A proof-of-possession signature at `/resume` (T5).
    Resume,
}

/// Why a nonce was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NonceError {
    /// Never issued, already used, pruned or issued for another purpose.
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
    outstanding: HashMap<AuthNonce, (UnixMillis, NoncePurpose)>,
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

    /// Issues a fresh nonce for `purpose`.
    pub fn issue(
        &mut self,
        now: UnixMillis,
        purpose: NoncePurpose,
    ) -> Result<AuthNonce, NonceError> {
        if self.outstanding.len() >= self.max {
            self.outstanding.retain(|_, (exp, _)| now < *exp);
            if self.outstanding.len() >= self.max {
                return Err(NonceError::Full);
            }
        }
        let mut b = [0u8; 32];
        os_random(&mut b)?;
        let n = AuthNonce(b);
        self.outstanding
            .insert(n, (now.saturating_add(self.ttl), purpose));
        Ok(n)
    }

    /// Consumes a nonce for `purpose` (single use: a second call fails whatever the first returned; a nonce
    /// presented for the wrong purpose is burnt).
    pub fn consume(
        &mut self,
        nonce: &AuthNonce,
        now: UnixMillis,
        purpose: NoncePurpose,
    ) -> Result<(), NonceError> {
        match self.outstanding.remove(nonce) {
            None => Err(NonceError::Unknown),
            Some((_, p)) if p != purpose => Err(NonceError::Unknown),
            Some((exp, _)) if now >= exp => Err(NonceError::Expired),
            Some(_) => Ok(()),
        }
    }

    /// Drops expired nonces (housekeeping; issuance also prunes when full).
    pub fn prune(&mut self, now: UnixMillis) {
        self.outstanding.retain(|_, (exp, _)| now < *exp);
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

    const J: NoncePurpose = NoncePurpose::Join;
    const R: NoncePurpose = NoncePurpose::Resume;

    #[test]
    fn single_use_and_expiry() {
        let mut b = NonceBook::new();
        let n = b.issue(T0, J).unwrap();
        assert_eq!(b.consume(&n, T0, J), Ok(()));
        assert_eq!(b.consume(&n, T0, J), Err(NonceError::Unknown));
        let n2 = b.issue(T0, J).unwrap();
        assert_eq!(
            b.consume(&n2, T0.saturating_add(NONCE_TTL), J),
            Err(NonceError::Expired)
        );
        assert_eq!(
            b.consume(&AuthNonce([0; 32]), T0, J),
            Err(NonceError::Unknown)
        );
    }

    #[test]
    fn purpose_is_bound_and_a_misused_nonce_is_burnt() {
        let mut b = NonceBook::new();
        let n = b.issue(T0, J).unwrap();
        assert_eq!(b.consume(&n, T0, R), Err(NonceError::Unknown));
        assert_eq!(b.consume(&n, T0, J), Err(NonceError::Unknown), "burnt");
        let r = b.issue(T0, R).unwrap();
        assert_eq!(b.consume(&r, T0, R), Ok(()));
    }

    #[test]
    fn bounded() {
        let mut b = NonceBook::with_limits(Duration::from_secs(1), 2);
        b.issue(T0, J).unwrap();
        b.issue(T0, J).unwrap();
        assert_eq!(b.issue(T0, J), Err(NonceError::Full));
        assert!(
            b.issue(T0.saturating_add(Duration::from_secs(1)), J)
                .is_ok()
        );
        assert_eq!(b.len(), 1);
        b.prune(T0.saturating_add(Duration::from_secs(5)));
        assert!(b.is_empty());
    }
}
