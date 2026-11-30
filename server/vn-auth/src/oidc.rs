// SPDX-License-Identifier: MIT OR Apache-2.0
//! The built-in `oidc` identity provider (contracts rev 3 §5.20 J1 "`oidc` [INVENTED choice]"; T5; threat model
//! T-34, F-2 adopted).
//!
//! The owner configures one issuer per provider instance ([`OidcConfig`]): the exact `iss` string, the world's OIDC
//! client id (the **audience**), the accepted JWS algorithms and which claims reach the owner's hook. The proof at
//! `/join` is the raw ID token (JWS compact serialization, ≤8 KiB).
//!
//! ## Binding (J1: "OIDC `aud` and a `nonce` derived from them")
//!
//! Before starting the OIDC flow the client fetches an `auth` nonce and asks the identity provider to embed
//! [`oidc_nonce`]`(nonce, WorldId, resume key)` as the ID token's `nonce`. `auth` recomputes it from the `/join`
//! request, so an ID token seen at `front` (or minted for another world, another join or another resume key) can be
//! neither replayed nor re-bound, and `aud` must be this world's client id.
//!
//! ## Validation order (every step fails closed)
//!
//! 1. shape: three non-empty base64url parts, bounded sizes; header JSON with no `crit`, `b64`, `jku`, `jwk`, `x5u`
//!    or `x5c` (no key or semantics injection); `typ` absent or `JWT`;
//! 2. `alg` in the configured allow-list (RS256, ES256, EdDSA; never `none` or HMAC);
//! 3. key: by `kid` (or the single compatible key when there is no `kid`) from the JWKS, compatible with `alg`;
//!    an unknown `kid` triggers one rate-limited JWKS refresh (key rotation at the issuer);
//! 4. signature over `header.payload` (ring for RS256 PKCS#1 v1.5 2048-8192 bit and ES256 fixed-length;
//!    ed25519-dalek strict for EdDSA);
//! 5. claims (duplicate claim names refused): `iss` exact; `aud` contains the client id, `azp` equals it when
//!    present and is required when `aud` has several entries; `exp` (with leeway), `nbf`, `iat` not in the future
//!    and not older than [`OidcConfig::max_age`]; `nonce` equals the derived nonce; `sub` 1..=255 bytes.
//!
//! ## JWKS
//!
//! [`JwksSource`] is the seam: [`StaticJwks`] holds an owner-provided key set; [`FetchedJwks`] fetches the
//! issuer's set (directly from a configured `jwks_uri`, or by OIDC discovery with an `issuer` check) through an
//! [`HttpsFetcher`] that the integrator implements over `egress` (`auth` is core domain and never opens internet
//! connections, contracts §3.1). The cache is single-flight, bounded (64 KiB, 32 keys), refreshed at most once per
//! [`JwksCachePolicy::min_refresh`] and serves the last good set for [`JwksCachePolicy::stale_if_error`] when the
//! issuer is unreachable.

use std::sync::Arc;
use std::time::Duration;

use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use vn_types::{UnixMillis, WorldId};

use crate::clock::Clock;
use crate::identity::{
    BoxFuture, Claim, IdentityError, IdentityProvider, MAX_CLAIMS, MAX_PROVIDER_ID, Profile,
    ProofContext, VerifiedIdentity,
};
use crate::nonce::AuthNonce;
use crate::util::{b64url_decode, b64url_encode, ct_eq};

/// Default provider id.
pub const OIDC_PROVIDER: &str = "oidc";
/// Largest decoded JWS header `[INVENTED]`.
pub const MAX_HEADER_BYTES: usize = 1024;
/// Largest decoded ID-token payload `[INVENTED]`.
pub const MAX_PAYLOAD_BYTES: usize = 6 * 1024;
/// Largest decoded signature (RSA 8192 bit).
pub const MAX_SIGNATURE_BYTES: usize = 1024;
/// Largest JWKS document `[INVENTED]`.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;
/// Largest discovery document `[INVENTED]`.
pub const MAX_DISCOVERY_BYTES: usize = 64 * 1024;
/// Most usable keys kept from a JWKS `[INVENTED]`.
pub const MAX_JWKS_KEYS: usize = 32;
/// Longest `kid` `[INVENTED]`.
pub const MAX_KID: usize = 256;
/// Longest issuer or JWKS URL `[INVENTED]`.
pub const MAX_URL: usize = 2048;
/// Longest `sub` (OpenID Connect Core 1.0 §2: "MUST NOT exceed 255 ASCII characters").
pub const MAX_SUB: usize = 255;
/// Longest client id `[INVENTED]`.
pub const MAX_CLIENT_ID: usize = 255;
/// Most `aud` entries `[INVENTED]`.
pub const MAX_AUDIENCES: usize = 16;
/// Default clock-skew leeway `[INVENTED]`.
pub const DEFAULT_LEEWAY: Duration = Duration::from_secs(60);
/// Default maximum ID-token age (`iat`) `[INVENTED]`: the client fetches the token for this join.
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(600);
/// Domain tag of the derived nonce `[INVENTED]`.
pub const OIDC_NONCE_DOMAIN: &[u8; 24] = b"vinetwork/v1/oidc-nonce\0";

/// The ID token's `nonce` for this join: `base64url(SHA-256(domain ‖ auth nonce ‖ WorldId u64 LE ‖ resume key))`
/// (43 characters). The client passes it to the identity provider's authorization request.
pub fn oidc_nonce(nonce: &AuthNonce, world: WorldId, resume_key: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(OIDC_NONCE_DOMAIN);
    h.update(nonce.0);
    h.update(world.get().to_le_bytes());
    h.update(resume_key);
    b64url_encode(&h.finalize())
}

/// A JWS algorithm `auth` can verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JwsAlg {
    /// RSASSA-PKCS1-v1_5 with SHA-256, 2048-8192 bit keys.
    Rs256,
    /// ECDSA P-256 with SHA-256 (JWS fixed-length `r ‖ s`).
    Es256,
    /// EdDSA over Ed25519 (RFC 8037).
    EdDsa,
}

impl JwsAlg {
    /// Parses a JOSE `alg` name.
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "RS256" => Some(Self::Rs256),
            "ES256" => Some(Self::Es256),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }

    /// The JOSE name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
            Self::EdDsa => "EdDSA",
        }
    }
}

/// One owner-configured issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    /// Provider id (`oidc`, or `oidc.<name>` when a world enables several issuers). PlayerIds derive from
    /// `(id, sub)`, so changing the id changes every PlayerId of this issuer.
    pub id: String,
    /// The exact `iss` value (an `https://` URL).
    pub issuer: String,
    /// This world's OIDC client id: the required audience.
    pub client_id: String,
    /// Accepted algorithms (default RS256 and ES256).
    pub algorithms: Vec<JwsAlg>,
    /// Clock-skew leeway for `exp`, `nbf` and `iat`.
    pub leeway: Duration,
    /// Oldest accepted `iat`.
    pub max_age: Duration,
    /// Claim names copied (string and boolean values only) into the verified identity; the hook's
    /// `identity.claims` grant then decides which it sees (J3).
    pub claims: Vec<String>,
}

/// An invalid configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OidcConfigError {
    /// Provider id empty, too long or not `oidc` / `oidc.<name>`.
    #[error("invalid oidc provider id")]
    Id,
    /// Issuer is not an `https://` URL.
    #[error("oidc issuer must be an https URL")]
    Issuer,
    /// Client id empty, too long or not printable.
    #[error("invalid oidc client id")]
    ClientId,
    /// No algorithm enabled.
    #[error("no oidc algorithm enabled")]
    Algorithms,
    /// A claim name is not a valid claim key, or too many claims.
    #[error("invalid oidc claim name")]
    Claims,
}

/// True if `s` looks like an absolute `https://` URL with a host and no whitespace or control characters.
pub fn is_https_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    s.len() <= MAX_URL
        && !host.is_empty()
        && !host.contains('@')
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl OidcConfig {
    /// Defaults for `issuer` and `client_id`: id `oidc`, RS256 + ES256, 60 s leeway, 10 min maximum age, no claims.
    pub fn new(issuer: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            id: OIDC_PROVIDER.to_owned(),
            issuer: issuer.into(),
            client_id: client_id.into(),
            algorithms: vec![JwsAlg::Rs256, JwsAlg::Es256],
            leeway: DEFAULT_LEEWAY,
            max_age: DEFAULT_MAX_AGE,
            claims: Vec::new(),
        }
    }

    /// Checks the configuration.
    pub fn validate(&self) -> Result<(), OidcConfigError> {
        let id_ok = self.id.len() <= MAX_PROVIDER_ID
            && (self.id == OIDC_PROVIDER
                || self.id.strip_prefix("oidc.").is_some_and(|n| {
                    !n.is_empty()
                        && n.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                }));
        if !id_ok {
            return Err(OidcConfigError::Id);
        }
        if !is_https_url(&self.issuer) {
            return Err(OidcConfigError::Issuer);
        }
        if self.client_id.is_empty()
            || self.client_id.len() > MAX_CLIENT_ID
            || !self.client_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(OidcConfigError::ClientId);
        }
        if self.algorithms.is_empty() {
            return Err(OidcConfigError::Algorithms);
        }
        if self.claims.len() > MAX_CLAIMS || self.claims.iter().any(|c| Claim::new(c, "").is_err())
        {
            return Err(OidcConfigError::Claims);
        }
        Ok(())
    }
}

/// A JWKS problem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JwksError {
    /// Not JSON, too large, or no usable signing key.
    #[error("invalid JWKS: {0}")]
    Invalid(&'static str),
    /// The issuer's key set could not be fetched (and no usable cached copy exists).
    #[error("JWKS unavailable: {0}")]
    Unavailable(String),
    /// Discovery document names another issuer or a non-https `jwks_uri`.
    #[error("OIDC discovery document refused: {0}")]
    Discovery(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JwkKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    P256 { point: [u8; 65] },
    Ed25519 { key: [u8; 32] },
}

/// One usable public signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
    kid: Option<String>,
    alg: Option<JwsAlg>,
    key: JwkKey,
}

impl Jwk {
    /// The key id.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    fn supports(&self, alg: JwsAlg) -> bool {
        let kty_ok = matches!(
            (&self.key, alg),
            (JwkKey::Rsa { .. }, JwsAlg::Rs256)
                | (JwkKey::P256 { .. }, JwsAlg::Es256)
                | (JwkKey::Ed25519 { .. }, JwsAlg::EdDsa)
        );
        kty_ok && self.alg.is_none_or(|a| a == alg)
    }

    fn verify(&self, alg: JwsAlg, msg: &[u8], sig: &[u8]) -> bool {
        match (&self.key, alg) {
            (JwkKey::Rsa { n, e }, JwsAlg::Rs256) => RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .is_ok(),
            (JwkKey::P256 { point }, JwsAlg::Es256) => {
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(msg, sig)
                    .is_ok()
            }
            (JwkKey::Ed25519 { key }, JwsAlg::EdDsa) => <&[u8; 64]>::try_from(sig)
                .is_ok_and(|s| crate::identity::ed25519_verify_strict(key, msg, s).is_ok()),
            _ => false,
        }
    }
}

#[derive(Deserialize)]
struct RawJwks {
    keys: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct RawJwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default, rename = "use")]
    use_: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    key_ops: Option<Vec<String>>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
    #[serde(default)]
    d: Option<serde_json::Value>,
}

fn decode_field(s: &Option<String>, max: usize) -> Option<Vec<u8>> {
    b64url_decode(s.as_deref()?.as_bytes(), max)
}

fn strip_leading_zeros(v: Vec<u8>) -> Vec<u8> {
    let first = v.iter().position(|b| *b != 0).unwrap_or(v.len());
    v.get(first..).map(<[u8]>::to_vec).unwrap_or_default()
}

fn parse_jwk(v: serde_json::Value) -> Option<Jwk> {
    let raw: RawJwk = serde_json::from_value(v).ok()?;
    if raw.d.is_some() {
        // A private key in a public key set is an owner or issuer mistake: never use it.
        tracing::warn!(
            kid = raw.kid.as_deref().unwrap_or(""),
            "JWKS key with private parameters ignored"
        );
        return None;
    }
    if raw.use_.as_deref().is_some_and(|u| u != "sig") {
        return None;
    }
    if raw
        .key_ops
        .as_ref()
        .is_some_and(|ops| !ops.iter().any(|o| o == "verify"))
    {
        return None;
    }
    if raw.kid.as_ref().is_some_and(|k| k.len() > MAX_KID) {
        return None;
    }
    let alg = match raw.alg.as_deref() {
        None => None,
        Some(a) => Some(JwsAlg::from_name(a)?),
    };
    let key = match (raw.kty.as_str(), raw.crv.as_deref()) {
        ("RSA", _) => {
            let n = strip_leading_zeros(decode_field(&raw.n, 1024 + 1)?);
            let e = strip_leading_zeros(decode_field(&raw.e, 8)?);
            let bits = n.len().saturating_mul(8);
            if !(2048..=8192).contains(&bits) || e.is_empty() {
                return None;
            }
            JwkKey::Rsa { n, e }
        }
        ("EC", Some("P-256")) => {
            let x = decode_field(&raw.x, 32)?;
            let y = decode_field(&raw.y, 32)?;
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut point = [0u8; 65];
            point[0] = 4;
            point.get_mut(1..33)?.copy_from_slice(&x);
            point.get_mut(33..65)?.copy_from_slice(&y);
            JwkKey::P256 { point }
        }
        ("OKP", Some("Ed25519")) => {
            let x = decode_field(&raw.x, 32)?;
            let key: [u8; 32] = x.try_into().ok()?;
            crate::identity::ed25519_public_key(&key).ok()?;
            JwkKey::Ed25519 { key }
        }
        _ => return None,
    };
    Some(Jwk {
        kid: raw.kid,
        alg,
        key,
    })
}

/// A parsed key set (only usable public signing keys; unknown key types and encryption keys are skipped).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Jwks {
    keys: Vec<Jwk>,
}

impl Jwks {
    /// Parses a JWKS document (RFC 7517 §5).
    pub fn parse(bytes: &[u8]) -> Result<Self, JwksError> {
        if bytes.len() > MAX_JWKS_BYTES {
            return Err(JwksError::Invalid("too large"));
        }
        let raw: RawJwks =
            serde_json::from_slice(bytes).map_err(|_| JwksError::Invalid("not a JWKS document"))?;
        let keys: Vec<Jwk> = raw
            .keys
            .into_iter()
            .filter_map(parse_jwk)
            .take(MAX_JWKS_KEYS)
            .collect();
        if keys.is_empty() {
            return Err(JwksError::Invalid("no usable signing key"));
        }
        Ok(Self { keys })
    }

    /// Number of usable keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True if no key is usable (never true for a parsed set).
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The key for `alg` and `kid`: with a `kid`, the compatible key of that id; without one, the only compatible
    /// key (ambiguity refuses).
    fn select(&self, alg: JwsAlg, kid: Option<&str>) -> Option<&Jwk> {
        let mut it = self
            .keys
            .iter()
            .filter(|k| k.supports(alg) && kid.is_none_or(|id| k.kid.as_deref() == Some(id)));
        let first = it.next()?;
        if kid.is_none() && it.next().is_some() {
            return None;
        }
        Some(first)
    }
}

/// Where an issuer's keys come from.
pub trait JwksSource: Send + Sync {
    /// The current key set. `refresh` asks for a re-fetch because a token named an unknown key; sources
    /// rate-limit it.
    fn keys(&self, refresh: bool) -> BoxFuture<'_, Result<Arc<Jwks>, JwksError>>;
}

/// An owner-provided key set (no fetching).
#[derive(Debug, Clone)]
pub struct StaticJwks(Arc<Jwks>);

impl StaticJwks {
    /// Parses an owner-provided JWKS document.
    pub fn from_json(bytes: &[u8]) -> Result<Self, JwksError> {
        Ok(Self(Arc::new(Jwks::parse(bytes)?)))
    }
}

impl JwksSource for StaticJwks {
    fn keys(&self, _refresh: bool) -> BoxFuture<'_, Result<Arc<Jwks>, JwksError>> {
        Box::pin(core::future::ready(Ok(self.0.clone())))
    }
}

/// An HTTPS GET through `egress` (implemented by the integrator: `auth` is core domain and opens no internet
/// connections, contracts §3.1, §5.12).
pub trait HttpsFetcher: Send + Sync {
    /// Fetches `url` (always `https://`) and returns the body of a 200 response, at most `max_bytes`.
    fn get(&self, url: &str, max_bytes: usize) -> BoxFuture<'static, Result<Vec<u8>, String>>;
}

/// Where [`FetchedJwks`] finds the key set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwksLocation {
    /// A configured `jwks_uri` (`https://`).
    Uri(String),
    /// OIDC discovery: `<issuer>/.well-known/openid-configuration`, whose `issuer` must equal the configured one.
    Discovery,
}

/// JWKS cache timing (all `[INVENTED]` defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwksCachePolicy {
    /// A fetched set is used without re-fetching for this long.
    pub ttl: Duration,
    /// At most one fetch per this interval (unknown-`kid` refreshes included), so tokens naming random key ids
    /// cannot make `auth` hammer the issuer.
    pub min_refresh: Duration,
    /// How long the last good set is still served when the issuer is unreachable.
    pub stale_if_error: Duration,
    /// Deadline of one fetch (discovery plus JWKS).
    pub fetch_timeout: Duration,
}

impl Default for JwksCachePolicy {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(3600),
            min_refresh: Duration::from_secs(60),
            stale_if_error: Duration::from_secs(24 * 3600),
            fetch_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Default)]
struct CacheState {
    jwks: Option<(Arc<Jwks>, UnixMillis)>,
    last_attempt: Option<UnixMillis>,
    jwks_uri: Option<String>,
}

/// The issuer's key set, fetched through an [`HttpsFetcher`] and cached.
pub struct FetchedJwks {
    issuer: String,
    location: JwksLocation,
    fetcher: Arc<dyn HttpsFetcher>,
    policy: JwksCachePolicy,
    clock: Arc<dyn Clock>,
    state: tokio::sync::Mutex<CacheState>,
}

impl core::fmt::Debug for FetchedJwks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FetchedJwks")
            .field("issuer", &self.issuer)
            .field("location", &self.location)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
}

/// The discovery URL of `issuer` (OpenID Connect Discovery 1.0 §4).
pub fn discovery_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// Parses a discovery document and returns its `jwks_uri` if its `issuer` is exactly `issuer` (§4.3).
pub fn parse_discovery(bytes: &[u8], issuer: &str) -> Result<String, JwksError> {
    if bytes.len() > MAX_DISCOVERY_BYTES {
        return Err(JwksError::Discovery("too large"));
    }
    let d: Discovery = serde_json::from_slice(bytes)
        .map_err(|_| JwksError::Discovery("not a discovery document"))?;
    if d.issuer != issuer {
        return Err(JwksError::Discovery("issuer mismatch"));
    }
    if !is_https_url(&d.jwks_uri) {
        return Err(JwksError::Discovery("jwks_uri is not https"));
    }
    Ok(d.jwks_uri)
}

impl FetchedJwks {
    /// A fetched key set for `issuer`.
    pub fn new(
        issuer: impl Into<String>,
        location: JwksLocation,
        fetcher: Arc<dyn HttpsFetcher>,
        policy: JwksCachePolicy,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, JwksError> {
        let issuer = issuer.into();
        if !is_https_url(&issuer) {
            return Err(JwksError::Discovery("issuer is not https"));
        }
        if let JwksLocation::Uri(u) = &location
            && !is_https_url(u)
        {
            return Err(JwksError::Discovery("jwks_uri is not https"));
        }
        Ok(Self {
            issuer,
            location,
            fetcher,
            policy,
            clock,
            state: tokio::sync::Mutex::new(CacheState::default()),
        })
    }

    async fn fetch(&self, st: &mut CacheState) -> Result<Jwks, JwksError> {
        let uri = match (&self.location, &st.jwks_uri) {
            (JwksLocation::Uri(u), _) => u.clone(),
            (JwksLocation::Discovery, Some(u)) => u.clone(),
            (JwksLocation::Discovery, None) => {
                let doc = self
                    .fetcher
                    .get(&discovery_url(&self.issuer), MAX_DISCOVERY_BYTES)
                    .await
                    .map_err(JwksError::Unavailable)?;
                let u = parse_discovery(&doc, &self.issuer)?;
                st.jwks_uri = Some(u.clone());
                u
            }
        };
        let body = self
            .fetcher
            .get(&uri, MAX_JWKS_BYTES)
            .await
            .map_err(JwksError::Unavailable)?;
        Jwks::parse(&body)
    }
}

impl JwksSource for FetchedJwks {
    fn keys(&self, refresh: bool) -> BoxFuture<'_, Result<Arc<Jwks>, JwksError>> {
        Box::pin(async move {
            // Single flight: concurrent joins wait for one fetch instead of starting their own.
            let mut st = self.state.lock().await;
            let now = self.clock.now();
            let may_fetch = st
                .last_attempt
                .is_none_or(|t| now.saturating_since(t) >= self.policy.min_refresh);
            if let Some((k, at)) = &st.jwks {
                let fresh = now.saturating_since(*at) < self.policy.ttl;
                if (fresh && !refresh) || !may_fetch {
                    return Ok(k.clone());
                }
            } else if !may_fetch {
                return Err(JwksError::Unavailable("recent fetch failed".into()));
            }
            st.last_attempt = Some(now);
            let fetched = tokio::time::timeout(self.policy.fetch_timeout, self.fetch(&mut st))
                .await
                .unwrap_or_else(|_| Err(JwksError::Unavailable("fetch timed out".into())));
            match fetched {
                Ok(jwks) => {
                    let k = Arc::new(jwks);
                    st.jwks = Some((k.clone(), now));
                    tracing::info!(issuer = %self.issuer, keys = k.len(), "OIDC JWKS fetched");
                    Ok(k)
                }
                Err(e) => {
                    tracing::warn!(issuer = %self.issuer, error = %e, "OIDC JWKS fetch failed");
                    match &st.jwks {
                        Some((k, at)) if now.saturating_since(*at) < self.policy.stale_if_error => {
                            Ok(k.clone())
                        }
                        _ => Err(e),
                    }
                }
            }
        })
    }
}

/// Why an ID token was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OidcError {
    /// Not a well-formed JWS / JWT within the bounds.
    #[error("malformed ID token: {0}")]
    Malformed(&'static str),
    /// `alg` not accepted (including `none` and HMAC).
    #[error("ID token algorithm not accepted")]
    Algorithm,
    /// No key in the issuer's set matches `kid` and `alg`.
    #[error("ID token signed by an unknown key")]
    UnknownKey,
    /// The signature does not verify.
    #[error("ID token signature invalid")]
    Signature,
    /// `iss` is not the configured issuer.
    #[error("ID token issuer mismatch")]
    Issuer,
    /// `aud` does not contain this world's client id.
    #[error("ID token audience mismatch")]
    Audience,
    /// `azp` missing (several audiences) or not this world's client id.
    #[error("ID token authorized party mismatch")]
    AuthorizedParty,
    /// `nonce` missing or not derived from this join's nonce, world and resume key.
    #[error("ID token nonce mismatch")]
    Nonce,
    /// `exp` passed.
    #[error("ID token expired")]
    Expired,
    /// `nbf` in the future or `iat` in the future.
    #[error("ID token not yet valid")]
    NotYetValid,
    /// `iat` older than the maximum age.
    #[error("ID token too old")]
    TooOld,
    /// `sub` empty, too long or with control characters.
    #[error("ID token subject invalid")]
    Subject,
    /// The key set is unavailable.
    #[error(transparent)]
    Jwks(#[from] JwksError),
}

impl OidcError {
    /// The IDL error class (`invalid`, `expired`, `other`).
    pub fn identity_error(&self) -> IdentityError {
        match self {
            Self::Expired | Self::TooOld => IdentityError::Expired,
            Self::Jwks(_) => IdentityError::Other,
            _ => IdentityError::Invalid,
        }
    }

    /// Short reason for security events (never token contents).
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "malformed",
            Self::Algorithm => "algorithm",
            Self::UnknownKey => "unknown_key",
            Self::Signature => "signature",
            Self::Issuer => "issuer",
            Self::Audience => "audience",
            Self::AuthorizedParty => "azp",
            Self::Nonce => "nonce",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::TooOld => "too_old",
            Self::Subject => "subject",
            Self::Jwks(_) => "jwks",
        }
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    typ: Option<String>,
}

/// Header members that inject keys or change JWS semantics: refused when present (even as `null`).
const FORBIDDEN_HEADER: [&str; 6] = ["crit", "b64", "jku", "jwk", "x5u", "x5c"];

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct IdClaims {
    iss: String,
    sub: String,
    aud: Audience,
    exp: serde_json::Number,
    iat: serde_json::Number,
    #[serde(default)]
    nbf: Option<serde_json::Number>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    azp: Option<String>,
}

/// NumericDate (RFC 7519 §2) as whole seconds; fractions round down; out-of-range values refuse.
fn numeric_date(n: &serde_json::Number) -> Option<i64> {
    const MAX: i64 = 1 << 40;
    let s = if let Some(i) = n.as_i64() {
        i
    } else {
        let f = n.as_f64()?;
        if !f.is_finite() || f < 0.0 || f > 1_099_511_627_776.0 {
            return None;
        }
        // In range and finite: the cast cannot saturate or wrap.
        #[allow(clippy::cast_possible_truncation)]
        let v = f.floor() as i64;
        v
    };
    (0..=MAX).contains(&s).then_some(s)
}

/// The validated parts of an ID token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedIdToken {
    /// `sub`.
    pub subject: String,
    /// Configured claims found in the token.
    pub claims: Vec<Claim>,
    /// `exp` (UTC seconds).
    pub expires: i64,
}

/// What a token is checked against.
#[derive(Debug, Clone, Copy)]
pub struct IdTokenCheck<'a> {
    /// The issuer configuration.
    pub cfg: &'a OidcConfig,
    /// [`oidc_nonce`] of this join.
    pub expected_nonce: &'a str,
    /// Now.
    pub now: UnixMillis,
}

fn header_has_forbidden(raw: &[u8]) -> Result<bool, OidcError> {
    let map: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(raw).map_err(|_| OidcError::Malformed("header json"))?;
    Ok(FORBIDDEN_HEADER.iter().any(|k| map.contains_key(*k)))
}

/// Validates an ID token (JWS compact) against `jwks` (see the module docs for the order of checks).
pub fn validate_id_token(
    check: IdTokenCheck<'_>,
    jwks: &Jwks,
    token: &[u8],
) -> Result<ValidatedIdToken, OidcError> {
    let cfg = check.cfg;
    let mut parts = token.split(|b| *b == b'.');
    let (Some(h64), Some(p64), Some(s64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcError::Malformed("not three parts"));
    };
    if h64.is_empty() || p64.is_empty() || s64.is_empty() {
        return Err(OidcError::Malformed("empty part"));
    }
    let header_raw =
        b64url_decode(h64, MAX_HEADER_BYTES).ok_or(OidcError::Malformed("header encoding"))?;
    let header: Header =
        serde_json::from_slice(&header_raw).map_err(|_| OidcError::Malformed("header json"))?;
    if header_has_forbidden(&header_raw)? {
        return Err(OidcError::Malformed("forbidden header member"));
    }
    if header
        .typ
        .as_deref()
        .is_some_and(|t| !t.eq_ignore_ascii_case("JWT"))
    {
        return Err(OidcError::Malformed("typ"));
    }
    let alg = JwsAlg::from_name(&header.alg)
        .filter(|a| cfg.algorithms.contains(a))
        .ok_or(OidcError::Algorithm)?;
    if header.kid.as_ref().is_some_and(|k| k.len() > MAX_KID) {
        return Err(OidcError::Malformed("kid"));
    }
    let key = jwks
        .select(alg, header.kid.as_deref())
        .ok_or(OidcError::UnknownKey)?;
    let sig = b64url_decode(s64, MAX_SIGNATURE_BYTES)
        .ok_or(OidcError::Malformed("signature encoding"))?;
    // The signing input is `header64 '.' payload64`: exactly the token up to the second dot.
    let signing_len = h64.len().saturating_add(1).saturating_add(p64.len());
    let signing_input = token
        .get(..signing_len)
        .ok_or(OidcError::Malformed("signing input"))?;
    if !key.verify(alg, signing_input, &sig) {
        return Err(OidcError::Signature);
    }
    // Authenticated from here on.
    let payload =
        b64url_decode(p64, MAX_PAYLOAD_BYTES).ok_or(OidcError::Malformed("payload encoding"))?;
    let claims: IdClaims =
        serde_json::from_slice(&payload).map_err(|_| OidcError::Malformed("claims"))?;
    if claims.iss != cfg.issuer {
        return Err(OidcError::Issuer);
    }
    let auds: Vec<&str> = match &claims.aud {
        Audience::One(a) => vec![a.as_str()],
        Audience::Many(v) if !v.is_empty() && v.len() <= MAX_AUDIENCES => {
            v.iter().map(String::as_str).collect()
        }
        Audience::Many(_) => return Err(OidcError::Audience),
    };
    if !auds.contains(&cfg.client_id.as_str()) {
        return Err(OidcError::Audience);
    }
    match &claims.azp {
        Some(azp) if *azp != cfg.client_id => return Err(OidcError::AuthorizedParty),
        None if auds.len() > 1 => return Err(OidcError::AuthorizedParty),
        _ => {}
    }
    let now_s = i64::try_from(check.now.get() / 1000).unwrap_or(i64::MAX);
    let leeway = i64::try_from(cfg.leeway.as_secs()).unwrap_or(i64::MAX);
    let max_age = i64::try_from(cfg.max_age.as_secs()).unwrap_or(i64::MAX);
    let exp = numeric_date(&claims.exp).ok_or(OidcError::Malformed("exp"))?;
    let iat = numeric_date(&claims.iat).ok_or(OidcError::Malformed("iat"))?;
    if now_s >= exp.saturating_add(leeway) {
        return Err(OidcError::Expired);
    }
    if let Some(nbf) = &claims.nbf {
        let nbf = numeric_date(nbf).ok_or(OidcError::Malformed("nbf"))?;
        if nbf > now_s.saturating_add(leeway) {
            return Err(OidcError::NotYetValid);
        }
    }
    if iat > now_s.saturating_add(leeway) {
        return Err(OidcError::NotYetValid);
    }
    if now_s.saturating_sub(iat) > max_age.saturating_add(leeway) {
        return Err(OidcError::TooOld);
    }
    match &claims.nonce {
        Some(n) if ct_eq(n.as_bytes(), check.expected_nonce.as_bytes()) => {}
        _ => return Err(OidcError::Nonce),
    }
    if claims.sub.is_empty()
        || claims.sub.len() > MAX_SUB
        || claims.sub.chars().any(char::is_control)
    {
        return Err(OidcError::Subject);
    }
    let mut out_claims = Vec::new();
    if !cfg.claims.is_empty() {
        let map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&payload).map_err(|_| OidcError::Malformed("claims"))?;
        for name in &cfg.claims {
            let value = match map.get(name) {
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(serde_json::Value::Bool(b)) => b.to_string(),
                _ => continue,
            };
            if let Ok(c) = Claim::new(name, &value) {
                out_claims.push(c);
            }
        }
    }
    Ok(ValidatedIdToken {
        subject: claims.sub,
        claims: out_claims,
        expires: exp,
    })
}

/// The `oidc` identity provider for one owner-configured issuer.
pub struct OidcProvider {
    cfg: OidcConfig,
    jwks: Arc<dyn JwksSource>,
}

impl core::fmt::Debug for OidcProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OidcProvider")
            .field("id", &self.cfg.id)
            .field("issuer", &self.cfg.issuer)
            .finish_non_exhaustive()
    }
}

impl OidcProvider {
    /// A provider for `cfg` with keys from `jwks`.
    pub fn new(cfg: OidcConfig, jwks: Arc<dyn JwksSource>) -> Result<Self, OidcConfigError> {
        cfg.validate()?;
        Ok(Self { cfg, jwks })
    }

    /// The configuration.
    pub const fn config(&self) -> &OidcConfig {
        &self.cfg
    }

    /// Verifies `token` for this join (async: may fetch the key set once).
    pub async fn check(
        &self,
        ctx: &ProofContext<'_>,
        token: &[u8],
    ) -> Result<ValidatedIdToken, OidcError> {
        let expected = oidc_nonce(ctx.nonce, ctx.world, ctx.resume_key);
        let check = IdTokenCheck {
            cfg: &self.cfg,
            expected_nonce: &expected,
            now: ctx.now,
        };
        let keys = self.jwks.keys(false).await?;
        match validate_id_token(check, &keys, token) {
            Err(OidcError::UnknownKey) => {
                // The issuer may have rotated its keys: one (rate-limited) refresh, then a final answer.
                let keys = self.jwks.keys(true).await?;
                validate_id_token(check, &keys, token)
            }
            r => r,
        }
    }
}

impl IdentityProvider for OidcProvider {
    fn id(&self) -> &str {
        &self.cfg.id
    }
    fn allowed_in(&self, _profile: Profile) -> bool {
        true
    }
    fn verify<'a>(
        &'a self,
        ctx: ProofContext<'a>,
        proof: &'a [u8],
    ) -> BoxFuture<'a, Result<VerifiedIdentity, IdentityError>> {
        Box::pin(async move {
            match self.check(&ctx, proof).await {
                Ok(v) => Ok(VerifiedIdentity {
                    provider: self.cfg.id.clone(),
                    subject: v.subject,
                    claims: v.claims,
                }),
                Err(e) => {
                    // The join pipeline writes the security event (`auth.join_denied`, rule J1); this trace keeps
                    // the OIDC detail (never token contents).
                    tracing::info!(
                        provider = %self.cfg.id,
                        reason = e.reason(),
                        "auth: OIDC ID token refused"
                    );
                    Err(e.identity_error())
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_derivation_binds_every_input() {
        let n = AuthNonce([1; 32]);
        let a = oidc_nonce(&n, WorldId::new(1), &[2; 32]);
        assert_eq!(a.len(), 43);
        assert_ne!(
            a,
            oidc_nonce(&AuthNonce([3; 32]), WorldId::new(1), &[2; 32])
        );
        assert_ne!(a, oidc_nonce(&n, WorldId::new(2), &[2; 32]));
        assert_ne!(a, oidc_nonce(&n, WorldId::new(1), &[4; 32]));
        // Known answer: SHA-256 over the documented concatenation.
        let mut h = Sha256::new();
        h.update(b"vinetwork/v1/oidc-nonce\0");
        h.update([1u8; 32]);
        h.update(1u64.to_le_bytes());
        h.update([2u8; 32]);
        assert_eq!(a, b64url_encode(&h.finalize()));
    }

    #[test]
    fn config_validation() {
        let ok = OidcConfig::new("https://id.example.com", "world-client");
        assert_eq!(ok.validate(), Ok(()));
        let mut c = ok.clone();
        c.issuer = "http://id.example.com".into();
        assert_eq!(c.validate(), Err(OidcConfigError::Issuer));
        c.issuer = "https://user@id.example.com".into();
        assert_eq!(c.validate(), Err(OidcConfigError::Issuer));
        let mut c = ok.clone();
        c.client_id = String::new();
        assert_eq!(c.validate(), Err(OidcConfigError::ClientId));
        let mut c = ok.clone();
        c.algorithms.clear();
        assert_eq!(c.validate(), Err(OidcConfigError::Algorithms));
        let mut c = ok.clone();
        c.id = "oidc.Google".into();
        assert_eq!(c.validate(), Err(OidcConfigError::Id));
        c.id = "oidc.google".into();
        assert_eq!(c.validate(), Ok(()));
        let mut c = ok;
        c.claims = vec!["Email".into()];
        assert_eq!(c.validate(), Err(OidcConfigError::Claims));
    }

    #[test]
    fn numeric_dates() {
        let n = |s: &str| serde_json::from_str::<serde_json::Number>(s).unwrap();
        assert_eq!(numeric_date(&n("1700000000")), Some(1_700_000_000));
        assert_eq!(numeric_date(&n("1700000000.9")), Some(1_700_000_000));
        assert_eq!(numeric_date(&n("-1")), None);
        assert_eq!(numeric_date(&n("1e300")), None);
        assert_eq!(numeric_date(&n("18446744073709551615")), None);
    }

    #[test]
    fn jwks_parsing_skips_unusable_keys() {
        let ed = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        let x = b64url_encode(&ed.to_bytes());
        let doc = format!(
            r#"{{"keys":[
                {{"kty":"oct","k":"AAAA"}},
                {{"kty":"OKP","crv":"Ed25519","x":"{x}","use":"enc"}},
                {{"kty":"OKP","crv":"Ed25519","x":"{x}","d":"AAAA"}},
                {{"kty":"OKP","crv":"X25519","x":"{x}"}},
                {{"kty":"RSA","n":"AQAB","e":"AQAB"}},
                {{"kty":"OKP","crv":"Ed25519","x":"{x}","kid":"k1","alg":"EdDSA"}}
            ]}}"#
        );
        let j = Jwks::parse(doc.as_bytes()).unwrap();
        assert_eq!(j.len(), 1);
        assert_eq!(j.keys[0].kid(), Some("k1"));
        assert!(Jwks::parse(br#"{"keys":[]}"#).is_err());
        assert!(Jwks::parse(b"not json").is_err());
        assert!(Jwks::parse(&vec![b' '; MAX_JWKS_BYTES + 1]).is_err());
    }

    #[test]
    fn discovery_checks_the_issuer() {
        let doc =
            br#"{"issuer":"https://id.example.com","jwks_uri":"https://id.example.com/jwks"}"#;
        assert_eq!(
            parse_discovery(doc, "https://id.example.com").unwrap(),
            "https://id.example.com/jwks"
        );
        assert_eq!(
            parse_discovery(doc, "https://evil.example.com"),
            Err(JwksError::Discovery("issuer mismatch"))
        );
        let plain =
            br#"{"issuer":"https://id.example.com","jwks_uri":"http://id.example.com/jwks"}"#;
        assert!(parse_discovery(plain, "https://id.example.com").is_err());
        assert_eq!(
            discovery_url("https://id.example.com/"),
            "https://id.example.com/.well-known/openid-configuration"
        );
    }
}
