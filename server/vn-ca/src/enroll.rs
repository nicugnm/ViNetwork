// SPDX-License-Identifier: MIT OR Apache-2.0
//! Single-use, role-bound enrollment tokens (contracts rev 3 §3.3 B11, §5.7 "Enrollment tokens | `ca` |
//! single-use, ≤15 min"; threat model T-35).
//!
//! - `vn cluster enroll --roles --domain` (and the supervisor's per-spawn path) obtains a token bound to one
//!   [`EnrollmentGrant`]: the NodeId the cell manager allocated, the roles, the domain and the certificate kind.
//! - A token is valid for at most [`MAX_TOKEN_TTL`] (15 min `[INVENTED]` in the contracts).
//! - It is **single-use**: the first presentation that names the right secret consumes it, whatever happens next
//!   (a role mismatch or a bad CSR still burns it, so a stolen token cannot be probed).
//! - It is **role-bound**: the presenter must state the exact roles and domain of the grant, and the certificate
//!   carries exactly those (they never change across renewals).
//! - Only `SHA-256(token)` is stored; the token itself is shown once to the caller.
//! - The book is bounded ([`MAX_OUTSTANDING_TOKENS`]); consumed entries stay until their expiry so replays are
//!   recognised (`node.enroll` reject events) rather than reported as unknown.

use std::collections::HashMap;
use std::time::Duration;

use sha2::{Digest, Sha256};
use vn_types::{NodeId, RoleSet, TrustDomain, UnixMillis};
use zeroize::Zeroizing;

use crate::identity::{CertKind, IdentityError, NodeIdentity};
use crate::secrets::{fill_random, hex_lower};

/// Longest token lifetime (B11: ≤15 min).
pub const MAX_TOKEN_TTL: Duration = Duration::from_secs(15 * 60);
/// Bound on outstanding + recently consumed tokens `[INVENTED]`.
pub const MAX_OUTSTANDING_TOKENS: usize = 1024;
/// Token prefix (lets secret scanners recognise leaked tokens).
pub const TOKEN_PREFIX: &str = "vnenroll1_";
/// Secret bytes in a token.
const TOKEN_SECRET_BYTES: usize = 32;
/// Exact token length: prefix + hex secret.
pub const TOKEN_LEN: usize = TOKEN_PREFIX.len() + 2 * TOKEN_SECRET_BYTES;

/// What a token entitles its presenter to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollmentGrant {
    /// NodeId allocated by the cell manager (§2.5); never reused.
    pub node: NodeId,
    /// Roles of the certificate.
    pub roles: RoleSet,
    /// Declared domain; must equal the roles' domain (TD1, TD2).
    pub domain: TrustDomain,
    /// Node or child certificate.
    pub kind: CertKind,
}

impl EnrollmentGrant {
    /// Validates the grant against TD1/TD2 and returns the identity it yields in `world`.
    pub fn identity(&self, world: vn_types::WorldId) -> Result<NodeIdentity, IdentityError> {
        NodeIdentity::with_declared_domain(world, self.node, self.roles, self.domain, self.kind)
    }
}

/// A bearer enrollment token. Its `Debug` output is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollmentToken(Zeroizing<String>);

impl core::fmt::Debug for EnrollmentToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "EnrollmentToken({}…)", TOKEN_PREFIX)
    }
}

impl EnrollmentToken {
    /// Parses a presented token (exact length, prefix and lowercase hex); never panics.
    pub fn parse(s: &str) -> Result<Self, EnrollError> {
        if s.len() != TOKEN_LEN {
            return Err(EnrollError::Malformed);
        }
        let hex = s.strip_prefix(TOKEN_PREFIX).ok_or(EnrollError::Malformed)?;
        if !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(EnrollError::Malformed);
        }
        Ok(Self(Zeroizing::new(s.to_owned())))
    }

    /// The token text (show once, pass on an inherited descriptor; never argv or environment).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn digest(&self) -> TokenDigest {
        TokenDigest(Sha256::digest(self.0.as_bytes()).into())
    }

    fn generate() -> Self {
        let mut secret = Zeroizing::new([0u8; TOKEN_SECRET_BYTES]);
        fill_random(&mut secret[..]);
        let mut s = String::with_capacity(TOKEN_LEN);
        s.push_str(TOKEN_PREFIX);
        s.push_str(&hex_lower(&secret[..]));
        Self(Zeroizing::new(s))
    }
}

/// `SHA-256(token)`; the book's key. Its first 8 bytes in hex are the loggable token id.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenDigest(pub [u8; 32]);

impl TokenDigest {
    /// Loggable id: the first 8 bytes of the digest, hex.
    pub fn id(&self) -> String {
        hex_lower(self.0.get(..8).unwrap_or(&[]))
    }
}

impl core::fmt::Debug for TokenDigest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TokenDigest({})", self.id())
    }
}

/// Why a token was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EnrollError {
    /// Not a syntactically valid token.
    #[error("malformed enrollment token")]
    Malformed,
    /// No such token (never issued, or pruned after expiry).
    #[error("unknown enrollment token")]
    Unknown,
    /// The token expired.
    #[error("enrollment token expired")]
    Expired,
    /// The token was already used (replay).
    #[error("enrollment token already used")]
    AlreadyUsed,
    /// The presenter asked for other roles or another domain than the token grants (the token is now burned).
    #[error("enrollment token is bound to other roles or another domain")]
    RoleMismatch,
    /// The requested TTL is zero or above 15 min.
    #[error("enrollment token TTL must be in (0, 15 min]")]
    BadTtl,
    /// Too many outstanding tokens.
    #[error("too many outstanding enrollment tokens")]
    TooMany,
    /// The grant is invalid (TD1/TD2).
    #[error("invalid grant: {0}")]
    InvalidGrant(IdentityError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenState {
    Outstanding,
    Consumed,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    grant: EnrollmentGrant,
    expires: UnixMillis,
    state: TokenState,
}

/// What the book recorded for an issued token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenReceipt {
    /// Digest (loggable id via [`TokenDigest::id`]).
    pub digest: TokenDigest,
    /// The grant.
    pub grant: EnrollmentGrant,
    /// Expiry (UTC).
    pub expires: UnixMillis,
}

/// The bounded table of outstanding tokens.
#[derive(Debug)]
pub struct TokenBook {
    world: vn_types::WorldId,
    entries: HashMap<TokenDigest, Entry>,
    max: usize,
}

impl TokenBook {
    /// An empty book for `world`, holding at most `max` tokens.
    pub fn new(world: vn_types::WorldId, max: usize) -> Self {
        Self {
            world,
            entries: HashMap::new(),
            max,
        }
    }

    /// Number of entries (outstanding and consumed-but-unexpired).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if the book is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drops expired entries.
    pub fn prune(&mut self, now: UnixMillis) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| now < e.expires);
        before.saturating_sub(self.entries.len())
    }

    /// True if an outstanding (unconsumed, unexpired) token exists for `node`.
    pub fn has_outstanding_for(&self, node: NodeId, now: UnixMillis) -> bool {
        self.entries
            .values()
            .any(|e| e.grant.node == node && e.state == TokenState::Outstanding && now < e.expires)
    }

    /// Issues a token for `grant`, valid for `ttl` (≤15 min).
    pub fn issue(
        &mut self,
        grant: EnrollmentGrant,
        ttl: Duration,
        now: UnixMillis,
    ) -> Result<(EnrollmentToken, TokenReceipt), EnrollError> {
        if ttl.is_zero() || ttl > MAX_TOKEN_TTL {
            return Err(EnrollError::BadTtl);
        }
        grant
            .identity(self.world)
            .map_err(EnrollError::InvalidGrant)?;
        if self.entries.len() >= self.max {
            self.prune(now);
            if self.entries.len() >= self.max {
                return Err(EnrollError::TooMany);
            }
        }
        let token = EnrollmentToken::generate();
        let digest = token.digest();
        let expires = now.saturating_add(ttl);
        self.entries.insert(
            digest,
            Entry {
                grant,
                expires,
                state: TokenState::Outstanding,
            },
        );
        Ok((
            token,
            TokenReceipt {
                digest,
                grant,
                expires,
            },
        ))
    }

    /// Redeems a token: checks existence, expiry, single use and the role binding, and consumes it.
    pub fn redeem(
        &mut self,
        token: &EnrollmentToken,
        stated_roles: RoleSet,
        stated_domain: TrustDomain,
        now: UnixMillis,
    ) -> Result<(TokenDigest, EnrollmentGrant), EnrollError> {
        let digest = token.digest();
        let Some(entry) = self.entries.get_mut(&digest) else {
            return Err(EnrollError::Unknown);
        };
        if now >= entry.expires {
            self.entries.remove(&digest);
            return Err(EnrollError::Expired);
        }
        if entry.state == TokenState::Consumed {
            return Err(EnrollError::AlreadyUsed);
        }
        // Single use: consumed by the first presentation of the right secret, whatever follows.
        entry.state = TokenState::Consumed;
        if entry.grant.roles != stated_roles || entry.grant.domain != stated_domain {
            return Err(EnrollError::RoleMismatch);
        }
        Ok((digest, entry.grant))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use vn_types::{Role, WorldId};

    const NOW: UnixMillis = UnixMillis::new(1_764_400_000_000);

    fn grant() -> EnrollmentGrant {
        EnrollmentGrant {
            node: NodeId::new(11),
            roles: RoleSet::of(&[Role::Relay, Role::Gateway]),
            domain: TrustDomain::Edge,
            kind: CertKind::Child,
        }
    }

    #[test]
    fn single_use() {
        let mut b = TokenBook::new(WorldId::new(1), 16);
        let (t, r) = b.issue(grant(), MAX_TOKEN_TTL, NOW).unwrap();
        assert_eq!(r.expires, NOW.saturating_add(MAX_TOKEN_TTL));
        assert!(b.has_outstanding_for(NodeId::new(11), NOW));
        let g = b.redeem(&t, grant().roles, grant().domain, NOW).unwrap().1;
        assert_eq!(g, grant());
        assert!(!b.has_outstanding_for(NodeId::new(11), NOW));
        assert_eq!(
            b.redeem(&t, grant().roles, grant().domain, NOW),
            Err(EnrollError::AlreadyUsed)
        );
    }

    #[test]
    fn expiry_and_ttl_cap() {
        let mut b = TokenBook::new(WorldId::new(1), 16);
        assert_eq!(
            b.issue(grant(), MAX_TOKEN_TTL + Duration::from_millis(1), NOW)
                .map(|_| ()),
            Err(EnrollError::BadTtl)
        );
        assert_eq!(
            b.issue(grant(), Duration::ZERO, NOW).map(|_| ()),
            Err(EnrollError::BadTtl)
        );
        let (t, _) = b.issue(grant(), Duration::from_secs(60), NOW).unwrap();
        let later = NOW.saturating_add(Duration::from_secs(60));
        assert_eq!(
            b.redeem(&t, grant().roles, grant().domain, later),
            Err(EnrollError::Expired)
        );
        // Expired entries are removed: a second try is "unknown".
        assert_eq!(
            b.redeem(&t, grant().roles, grant().domain, later),
            Err(EnrollError::Unknown)
        );
    }

    #[test]
    fn role_bound_and_burned_on_mismatch() {
        let mut b = TokenBook::new(WorldId::new(1), 16);
        let (t, _) = b.issue(grant(), MAX_TOKEN_TTL, NOW).unwrap();
        assert_eq!(
            b.redeem(
                &t,
                RoleSet::single(Role::CellWorker),
                TrustDomain::Script,
                NOW
            ),
            Err(EnrollError::RoleMismatch)
        );
        // Burned: the right roles no longer work.
        assert_eq!(
            b.redeem(&t, grant().roles, grant().domain, NOW),
            Err(EnrollError::AlreadyUsed)
        );
        let (t2, _) = b.issue(grant(), MAX_TOKEN_TTL, NOW).unwrap();
        assert_eq!(
            b.redeem(&t2, grant().roles, TrustDomain::Core, NOW),
            Err(EnrollError::RoleMismatch)
        );
    }

    #[test]
    fn invalid_grants_refused() {
        let mut b = TokenBook::new(WorldId::new(1), 16);
        let mut g = grant();
        g.domain = TrustDomain::Core;
        assert!(matches!(
            b.issue(g, MAX_TOKEN_TTL, NOW),
            Err(EnrollError::InvalidGrant(
                IdentityError::DomainMismatch { .. }
            ))
        ));
        let mut g = grant();
        g.roles = RoleSet::of(&[Role::Gateway, Role::Auth]);
        assert!(matches!(
            b.issue(g, MAX_TOKEN_TTL, NOW),
            Err(EnrollError::InvalidGrant(IdentityError::MixedDomains))
        ));
    }

    #[test]
    fn bounded() {
        let mut b = TokenBook::new(WorldId::new(1), 2);
        b.issue(grant(), Duration::from_secs(1), NOW).unwrap();
        b.issue(grant(), MAX_TOKEN_TTL, NOW).unwrap();
        assert_eq!(
            b.issue(grant(), MAX_TOKEN_TTL, NOW).map(|_| ()),
            Err(EnrollError::TooMany)
        );
        // After the short one expires there is room again.
        let later = NOW.saturating_add(Duration::from_secs(2));
        assert!(b.issue(grant(), MAX_TOKEN_TTL, later).is_ok());
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn token_text_and_debug() {
        let t = EnrollmentToken::generate();
        assert_eq!(t.as_str().len(), TOKEN_LEN);
        assert_eq!(EnrollmentToken::parse(t.as_str()), Ok(t.clone()));
        assert!(!format!("{t:?}").contains(&t.as_str()[TOKEN_PREFIX.len()..]));
        let upper = t.as_str().to_uppercase();
        assert_eq!(EnrollmentToken::parse(&upper), Err(EnrollError::Malformed));
    }

    proptest! {
        #[test]
        fn prop_parse_total(s in "\\PC{0,100}") {
            let _ = EnrollmentToken::parse(&s);
        }

        #[test]
        fn prop_forged_tokens_unknown(hex in "[0-9a-f]{64}") {
            let mut b = TokenBook::new(WorldId::new(1), 4);
            b.issue(grant(), MAX_TOKEN_TTL, NOW).unwrap();
            let forged = EnrollmentToken::parse(&format!("{TOKEN_PREFIX}{hex}")).unwrap();
            prop_assert_eq!(b.redeem(&forged, grant().roles, grant().domain, NOW), Err(EnrollError::Unknown));
        }
    }
}
