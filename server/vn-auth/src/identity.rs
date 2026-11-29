// SPDX-License-Identifier: MIT OR Apache-2.0
//! Identity providers (contracts rev 3 §5.20 J1; ADR-0006 `vn:connect/identity-provider`; ADR-0004 §d.4).
//!
//! A provider verifies a proof and returns `(subject, claims)`; `auth` then maps `(provider, subject)` to an
//! AccountId and a per-world PlayerId ([`crate::accounts`]). Every proof must bind the single-use `auth` nonce,
//! the world audience and the session's resume key ([`ProofContext`]), so a proof seen at `front` can be neither
//! replayed nor re-bound (T5).
//!
//! Built in here:
//! - [`DevLoopbackProvider`]: **dev profile only, loopback peers only**; the proof is a bot or developer name.
//!   It exists for `vn dev`, `vn-mock-client` and `vn-bot`, and refuses to be constructed in production.
//! - [`DeviceKeyProvider`]: skeleton of the built-in `device-key` provider (M2). The signed-message layout is
//!   fixed here; signature verification is TODO(M2) (contracts §6 M2 "`device-key`, `oidc`").
//!
//! TODO(M2): the `oidc` provider (`aud` and a `nonce` derived from the nonce, world and resume key, J1); plugin
//! providers through `vn-plugin-host` (P8, M3).

use core::future::Future;
use core::pin::Pin;
use std::net::IpAddr;
use std::sync::Arc;

use vn_types::WorldId;

use crate::nonce::AuthNonce;

/// A boxed, sendable future (hooks and providers are called through trait objects).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Longest provider id.
pub const MAX_PROVIDER_ID: usize = 64;
/// Longest subject.
pub const MAX_SUBJECT: usize = 256;
/// Longest claim key.
pub const MAX_CLAIM_KEY: usize = 64;
/// Longest claim value.
pub const MAX_CLAIM_VALUE: usize = 256;
/// Most claims per identity `[INVENTED]`.
pub const MAX_CLAIMS: usize = 32;
/// Largest proof accepted (before any provider sees it) `[INVENTED]`.
pub const MAX_PROOF: usize = 8 * 1024;

/// The runtime profile (contracts §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// `vn dev`: loopback by default, unsigned resources, the dev identity provider.
    Dev,
    /// Production (default).
    Production,
}

/// A provider failed or refused (IDL `identity-error { other, invalid, expired }` plus framework refusals).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityError {
    /// Anything else (IDL `other`).
    #[error("identity provider error")]
    Other,
    /// The proof is invalid (IDL `invalid`).
    #[error("invalid identity proof")]
    Invalid,
    /// The proof expired (IDL `expired`).
    #[error("identity proof expired")]
    Expired,
    /// No provider with that id is enabled.
    #[error("identity provider not enabled")]
    UnknownProvider,
    /// The provider may not be used here (profile or peer address).
    #[error("identity provider not permitted for this request")]
    NotPermitted,
    /// The provider is not implemented yet (M2 skeleton).
    #[error("identity provider not available until M2")]
    Unsupported,
}

/// What a proof must be bound to (J1).
#[derive(Debug, Clone, Copy)]
pub struct ProofContext<'a> {
    /// The world (audience).
    pub world: WorldId,
    /// The single-use `auth` nonce consumed by this `/join`.
    pub nonce: &'a AuthNonce,
    /// The session's Ed25519 resume public key (T5).
    pub resume_key: &'a [u8; 32],
    /// The client's address as `front` saw it.
    pub peer: IpAddr,
    /// The world's profile.
    pub profile: Profile,
}

/// One claim (`identity.claims` grants decide which reach the hook, J3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Key (`[a-z0-9._-]`, ≤64 B).
    pub key: String,
    /// Value (≤256 B, no control characters).
    pub value: String,
}

impl Claim {
    /// Validates and builds a claim.
    pub fn new(key: &str, value: &str) -> Result<Self, IdentityError> {
        let key_ok = !key.is_empty()
            && key.len() <= MAX_CLAIM_KEY
            && key.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            });
        let value_ok = value.len() <= MAX_CLAIM_VALUE && !value.chars().any(char::is_control);
        if key_ok && value_ok {
            Ok(Self {
                key: key.to_owned(),
                value: value.to_owned(),
            })
        } else {
            Err(IdentityError::Invalid)
        }
    }
}

/// A verified identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    /// The provider id.
    pub provider: String,
    /// Subject within the provider (≤256 B).
    pub subject: String,
    /// Claims (≤32).
    pub claims: Vec<Claim>,
}

impl VerifiedIdentity {
    /// Checks the bounds a provider's answer must respect (providers are owner code, P8: their output is input).
    pub fn validate(&self) -> Result<(), IdentityError> {
        let subject_ok = !self.subject.is_empty()
            && self.subject.len() <= MAX_SUBJECT
            && !self.subject.chars().any(char::is_control);
        if !subject_ok || self.claims.len() > MAX_CLAIMS || self.provider.len() > MAX_PROVIDER_ID {
            return Err(IdentityError::Invalid);
        }
        for c in &self.claims {
            Claim::new(&c.key, &c.value)?;
        }
        Ok(())
    }
}

/// An identity provider (J1).
pub trait IdentityProvider: Send + Sync {
    /// Provider id (`dev`, `device-key`, `oidc`, `plugin:<id>`).
    fn id(&self) -> &str;
    /// True if the provider may be enabled under `profile`.
    fn allowed_in(&self, profile: Profile) -> bool;
    /// Verifies `proof` bound to `ctx`.
    fn verify<'a>(
        &'a self,
        ctx: ProofContext<'a>,
        proof: &'a [u8],
    ) -> BoxFuture<'a, Result<VerifiedIdentity, IdentityError>>;
}

/// The dev-only, loopback-only provider.
#[derive(Debug)]
pub struct DevLoopbackProvider {
    _private: (),
}

/// Id of [`DevLoopbackProvider`].
pub const DEV_PROVIDER: &str = "dev";

impl DevLoopbackProvider {
    /// Refuses to exist outside the dev profile.
    pub fn new(profile: Profile) -> Result<Self, IdentityError> {
        match profile {
            Profile::Dev => Ok(Self { _private: () }),
            Profile::Production => Err(IdentityError::NotPermitted),
        }
    }

    fn check(ctx: &ProofContext<'_>, proof: &[u8]) -> Result<VerifiedIdentity, IdentityError> {
        if ctx.profile != Profile::Dev {
            return Err(IdentityError::NotPermitted);
        }
        let peer = match ctx.peer {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        if !peer.is_loopback() {
            return Err(IdentityError::NotPermitted);
        }
        let name = core::str::from_utf8(proof).map_err(|_| IdentityError::Invalid)?;
        let valid = !name.is_empty()
            && name.len() <= 32
            && name.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            });
        if !valid {
            return Err(IdentityError::Invalid);
        }
        Ok(VerifiedIdentity {
            provider: DEV_PROVIDER.to_owned(),
            subject: name.to_owned(),
            claims: vec![Claim::new("dev", "true")?],
        })
    }
}

impl IdentityProvider for DevLoopbackProvider {
    fn id(&self) -> &str {
        DEV_PROVIDER
    }
    fn allowed_in(&self, profile: Profile) -> bool {
        profile == Profile::Dev
    }
    fn verify<'a>(
        &'a self,
        ctx: ProofContext<'a>,
        proof: &'a [u8],
    ) -> BoxFuture<'a, Result<VerifiedIdentity, IdentityError>> {
        let r = Self::check(&ctx, proof);
        Box::pin(core::future::ready(r))
    }
}

/// Id of the built-in device-key provider.
pub const DEVICE_KEY_PROVIDER: &str = "device-key";

/// The message a device key signs (J1: "device-key signatures over nonce ‖ WorldId ‖ key"): the 32-byte nonce,
/// the WorldId as u64 little-endian, the 32-byte resume public key.
pub fn device_key_message(nonce: &AuthNonce, world: WorldId, resume_key: &[u8; 32]) -> [u8; 72] {
    let mut m = [0u8; 72];
    let (a, rest) = m.split_at_mut(32);
    a.copy_from_slice(&nonce.0);
    let (b, c) = rest.split_at_mut(8);
    b.copy_from_slice(&world.get().to_le_bytes());
    c.copy_from_slice(resume_key);
    m
}

/// Skeleton of the built-in `device-key` provider (a client-held Ed25519 key per install and world).
///
/// Proof layout (fixed now so clients can be written against it): `public key (32) ‖ signature (64)` over
/// [`device_key_message`]. The subject will be the hex public key.
#[derive(Debug, Default)]
pub struct DeviceKeyProvider {
    _private: (),
}

impl DeviceKeyProvider {
    /// Proof length.
    pub const PROOF_LEN: usize = 96;

    /// A provider instance.
    pub fn new() -> Self {
        Self { _private: () }
    }
}

impl IdentityProvider for DeviceKeyProvider {
    fn id(&self) -> &str {
        DEVICE_KEY_PROVIDER
    }
    fn allowed_in(&self, _profile: Profile) -> bool {
        true
    }
    fn verify<'a>(
        &'a self,
        _ctx: ProofContext<'a>,
        proof: &'a [u8],
    ) -> BoxFuture<'a, Result<VerifiedIdentity, IdentityError>> {
        // TODO(M2): verify the Ed25519 signature over `device_key_message(ctx.nonce, ctx.world, ctx.resume_key)`
        // with the key in the proof (ed25519-dalek, strict verification), subject = hex(public key); per-key
        // rate limits and the probation pool (contracts §5.20 J1, §6 M2; threat model T-10, F-7).
        let r = if proof.len() == Self::PROOF_LEN {
            Err(IdentityError::Unsupported)
        } else {
            Err(IdentityError::Invalid)
        };
        Box::pin(core::future::ready(r))
    }
}

/// The world's enabled providers (owners choose which, J1).
#[derive(Clone)]
pub struct ProviderRegistry {
    profile: Profile,
    providers: Vec<Arc<dyn IdentityProvider>>,
}

impl core::fmt::Debug for ProviderRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProviderRegistry")
            .field("profile", &self.profile)
            .field(
                "providers",
                &self
                    .providers
                    .iter()
                    .map(|p| p.id().to_owned())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl ProviderRegistry {
    /// An empty registry.
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            providers: Vec::new(),
        }
    }

    /// Enables a provider; refused if it is not allowed in this profile or the id is taken or too long.
    pub fn enable(&mut self, p: Arc<dyn IdentityProvider>) -> Result<(), IdentityError> {
        if !p.allowed_in(self.profile)
            || p.id().is_empty()
            || p.id().len() > MAX_PROVIDER_ID
            || self.providers.iter().any(|q| q.id() == p.id())
        {
            return Err(IdentityError::NotPermitted);
        }
        self.providers.push(p);
        Ok(())
    }

    /// The profile.
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// Looks up an enabled provider.
    pub fn get(&self, id: &str) -> Option<&Arc<dyn IdentityProvider>> {
        self.providers.iter().find(|p| p.id() == id)
    }

    /// Verifies a proof with the named provider, enforcing the bounds on input and output.
    pub async fn verify(
        &self,
        provider: &str,
        ctx: ProofContext<'_>,
        proof: &[u8],
    ) -> Result<VerifiedIdentity, IdentityError> {
        if proof.len() > MAX_PROOF {
            return Err(IdentityError::Invalid);
        }
        let p = self.get(provider).ok_or(IdentityError::UnknownProvider)?;
        let id = p.verify(ctx, proof).await?;
        if id.provider != p.id() {
            return Err(IdentityError::Invalid);
        }
        id.validate()?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(
        n: &'a AuthNonce,
        rk: &'a [u8; 32],
        peer: &str,
        profile: Profile,
    ) -> ProofContext<'a> {
        ProofContext {
            world: WorldId::new(1),
            nonce: n,
            resume_key: rk,
            peer: peer.parse().unwrap(),
            profile,
        }
    }

    #[tokio::test]
    async fn dev_provider_is_dev_and_loopback_only() {
        assert_eq!(
            DevLoopbackProvider::new(Profile::Production).map(|_| ()),
            Err(IdentityError::NotPermitted)
        );
        let mut reg = ProviderRegistry::new(Profile::Dev);
        reg.enable(Arc::new(DevLoopbackProvider::new(Profile::Dev).unwrap()))
            .unwrap();
        let n = AuthNonce([1; 32]);
        let rk = [2; 32];
        let ok = reg
            .verify(
                DEV_PROVIDER,
                ctx(&n, &rk, "127.0.0.1", Profile::Dev),
                b"bot-1",
            )
            .await
            .unwrap();
        assert_eq!(ok.subject, "bot-1");
        assert!(
            reg.verify(DEV_PROVIDER, ctx(&n, &rk, "::1", Profile::Dev), b"bot-1")
                .await
                .is_ok()
        );
        assert!(
            reg.verify(
                DEV_PROVIDER,
                ctx(&n, &rk, "::ffff:127.0.0.1", Profile::Dev),
                b"bot-1"
            )
            .await
            .is_ok()
        );
        assert_eq!(
            reg.verify(
                DEV_PROVIDER,
                ctx(&n, &rk, "192.168.1.5", Profile::Dev),
                b"bot-1"
            )
            .await,
            Err(IdentityError::NotPermitted)
        );
        assert_eq!(
            reg.verify(
                DEV_PROVIDER,
                ctx(&n, &rk, "127.0.0.1", Profile::Dev),
                b"Bad Name"
            )
            .await,
            Err(IdentityError::Invalid)
        );
        // A production registry refuses to enable it even if constructed elsewhere.
        let mut prod = ProviderRegistry::new(Profile::Production);
        assert_eq!(
            prod.enable(Arc::new(DevLoopbackProvider::new(Profile::Dev).unwrap())),
            Err(IdentityError::NotPermitted)
        );
        assert_eq!(
            prod.verify(
                DEV_PROVIDER,
                ctx(&n, &rk, "127.0.0.1", Profile::Production),
                b"x"
            )
            .await,
            Err(IdentityError::UnknownProvider)
        );
    }

    #[tokio::test]
    async fn device_key_skeleton() {
        let mut reg = ProviderRegistry::new(Profile::Production);
        reg.enable(Arc::new(DeviceKeyProvider::new())).unwrap();
        let n = AuthNonce([1; 32]);
        let rk = [2; 32];
        let c = ctx(&n, &rk, "203.0.113.1", Profile::Production);
        assert_eq!(
            reg.verify(DEVICE_KEY_PROVIDER, c, &[0; 96]).await,
            Err(IdentityError::Unsupported)
        );
        assert_eq!(
            reg.verify(DEVICE_KEY_PROVIDER, c, &[0; 5]).await,
            Err(IdentityError::Invalid)
        );
        assert_eq!(
            reg.verify(DEVICE_KEY_PROVIDER, c, &vec![0; MAX_PROOF + 1])
                .await,
            Err(IdentityError::Invalid)
        );
        let m = device_key_message(&n, WorldId::new(0x0102), &rk);
        assert_eq!(&m[..32], &[1; 32]);
        assert_eq!(&m[32..40], &[2, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&m[40..], &[2; 32]);
        assert!(
            reg.enable(Arc::new(DeviceKeyProvider::new())).is_err(),
            "ids are unique"
        );
    }

    #[test]
    fn claims_and_identity_bounds() {
        assert!(Claim::new("email_verified", "true").is_ok());
        assert!(Claim::new("", "x").is_err());
        assert!(Claim::new("Bad", "x").is_err());
        assert!(Claim::new("k", "a\u{0}b").is_err());
        assert!(Claim::new("k", &"x".repeat(MAX_CLAIM_VALUE + 1)).is_err());
        let mut id = VerifiedIdentity {
            provider: "p".into(),
            subject: "s".into(),
            claims: vec![],
        };
        assert!(id.validate().is_ok());
        id.subject = "a\nb".into();
        assert!(id.validate().is_err());
        id.subject = "s".into();
        id.claims = vec![Claim::new("k", "v").unwrap(); MAX_CLAIMS + 1];
        assert!(id.validate().is_err());
    }
}
