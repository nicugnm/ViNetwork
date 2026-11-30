// SPDX-License-Identifier: MIT OR Apache-2.0
//! The owner's `[identity]` world-config section (contracts §5.20 J1: "Owners choose which are enabled") and the
//! builder that turns it into a [`ProviderRegistry`].
//!
//! ```toml
//! [identity]
//! device_key = true                       # the built-in `device-key` provider (default: on)
//!
//! [identity.oidc.default]                 # provider id `oidc`; any other name gives `oidc.<name>`
//! issuer = "https://id.example.com"       # the exact `iss`
//! client_id = "my-world"                  # this world's OIDC client id: the required audience
//! algorithms = ["RS256", "ES256"]         # optional; RS256, ES256, EdDSA
//! claims = ["email_verified"]             # optional; which claims may reach the J3 hook (its grant decides)
//! jwks = "discovery"                      # or { uri = "https://…/jwks" } or { file = "oidc/jwks.json" }
//! ```
//!
//! The dev loopback provider is enabled automatically in the dev profile and never in production. `uri` and
//! `discovery` key sets are fetched through `egress` (the integrator's [`HttpsFetcher`]); a `file` key set is read
//! by the integrator's loader before the `auth` child is sandboxed (it reads only `secrets/auth/` afterwards).
//! Validation fails closed: unknown fields, unknown algorithms, bad names, non-`https` URLs and a production world
//! with no provider at all are refused at start.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::clock::Clock;
use crate::identity::{
    DevLoopbackProvider, DeviceKeyProvider, IdentityError, Profile, ProviderRegistry,
};
use crate::oidc::{
    FetchedJwks, HttpsFetcher, JwksCachePolicy, JwksError, JwksLocation, JwsAlg, OidcConfig,
    OidcConfigError, OidcProvider, StaticJwks,
};

/// Most OIDC issuers per world `[INVENTED]`.
pub const MAX_OIDC_ISSUERS: usize = 8;
/// Longest issuer name in `[identity.oidc.<name>]` (the provider id is `oidc.<name>`, ≤64 B).
pub const MAX_ISSUER_NAME: usize = 32;

const fn yes() -> bool {
    true
}

/// `[identity]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySection {
    /// Enables the built-in `device-key` provider (default on).
    #[serde(default = "yes")]
    pub device_key: bool,
    /// OIDC issuers by name (`default` gives the provider id `oidc`, any other name `oidc.<name>`).
    #[serde(default)]
    pub oidc: BTreeMap<String, OidcSection>,
}

impl Default for IdentitySection {
    fn default() -> Self {
        Self {
            device_key: true,
            oidc: BTreeMap::new(),
        }
    }
}

/// `[identity.oidc.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcSection {
    /// The exact `iss` (an `https://` URL).
    pub issuer: String,
    /// This world's OIDC client id (the required audience).
    pub client_id: String,
    /// Accepted JWS algorithms (`RS256`, `ES256`, `EdDSA`); default RS256 and ES256.
    #[serde(default)]
    pub algorithms: Option<Vec<String>>,
    /// Clock-skew leeway in seconds (default 60).
    #[serde(default)]
    pub leeway_s: Option<u64>,
    /// Oldest accepted `iat` in seconds (default 600).
    #[serde(default)]
    pub max_age_s: Option<u64>,
    /// Claims copied into the verified identity (the hook's `identity.claims` grant decides which it sees).
    #[serde(default)]
    pub claims: Vec<String>,
    /// Where the issuer's keys come from.
    pub jwks: JwksSection,
}

/// `jwks = …`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum JwksSection {
    /// OIDC discovery at `<issuer>/.well-known/openid-configuration` (its `issuer` must match), through `egress`.
    Discovery,
    /// A configured `jwks_uri` (`https://`), through `egress`.
    Uri(String),
    /// An owner-provided key set, read by the integrator's loader (path relative to the world directory).
    File(String),
}

/// Why the section was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityConfigError {
    /// A production world with no provider admits nobody.
    #[error("no identity provider enabled")]
    NoProvider,
    /// Too many issuers.
    #[error("at most {MAX_OIDC_ISSUERS} OIDC issuers")]
    TooManyIssuers,
    /// The issuer name is not `[a-z0-9-]{{1,32}}`.
    #[error("invalid OIDC issuer name {0:?}")]
    IssuerName(String),
    /// An algorithm name is unknown (`none` and HMAC are never accepted).
    #[error("OIDC issuer {issuer}: unknown algorithm {alg:?}")]
    Algorithm {
        /// Issuer name.
        issuer: String,
        /// The refused name.
        alg: String,
    },
    /// The issuer configuration is invalid.
    #[error("OIDC issuer {issuer}: {error}")]
    Oidc {
        /// Issuer name.
        issuer: String,
        /// What is wrong.
        error: OidcConfigError,
    },
    /// The key set could not be loaded or parsed, or its location is not `https`.
    #[error("OIDC issuer {issuer}: {error}")]
    Jwks {
        /// Issuer name.
        issuer: String,
        /// What is wrong.
        error: JwksError,
    },
    /// The key set must be fetched but the integrator gave no `egress` fetcher.
    #[error("OIDC issuer {0}: fetching keys needs an egress fetcher")]
    NoFetcher(String),
    /// The registry refused a provider (profile or duplicate id).
    #[error("identity provider refused: {0}")]
    Provider(IdentityError),
}

/// What [`IdentitySection::build`] needs from the integrator.
pub struct IdentityBuild<'a> {
    /// The world's profile.
    pub profile: Profile,
    /// Wall clock (JWKS cache).
    pub clock: Arc<dyn Clock>,
    /// HTTPS GET through `egress` for `uri` and `discovery` key sets (`None`: such issuers are refused).
    pub fetcher: Option<Arc<dyn HttpsFetcher>>,
    /// JWKS cache timing.
    pub cache: JwksCachePolicy,
    /// Reads an owner-provided key set (`jwks = { file = … }`), at most [`crate::oidc::MAX_JWKS_BYTES`].
    pub read_file: &'a dyn Fn(&str) -> Result<Vec<u8>, String>,
}

impl core::fmt::Debug for IdentityBuild<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentityBuild")
            .field("profile", &self.profile)
            .field("fetcher", &self.fetcher.is_some())
            .finish_non_exhaustive()
    }
}

fn valid_issuer_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_ISSUER_NAME
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl OidcSection {
    /// The provider configuration for issuer `name`.
    pub fn to_config(&self, name: &str) -> Result<OidcConfig, IdentityConfigError> {
        if !valid_issuer_name(name) {
            return Err(IdentityConfigError::IssuerName(name.to_owned()));
        }
        let mut cfg = OidcConfig::new(self.issuer.clone(), self.client_id.clone());
        if name != "default" {
            cfg.id = format!("{}.{name}", crate::oidc::OIDC_PROVIDER);
        }
        if let Some(algs) = &self.algorithms {
            cfg.algorithms = algs
                .iter()
                .map(|a| {
                    JwsAlg::from_name(a).ok_or_else(|| IdentityConfigError::Algorithm {
                        issuer: name.to_owned(),
                        alg: a.clone(),
                    })
                })
                .collect::<Result<_, _>>()?;
        }
        if let Some(s) = self.leeway_s {
            cfg.leeway = Duration::from_secs(s);
        }
        if let Some(s) = self.max_age_s {
            cfg.max_age = Duration::from_secs(s);
        }
        cfg.claims.clone_from(&self.claims);
        cfg.validate().map_err(|error| IdentityConfigError::Oidc {
            issuer: name.to_owned(),
            error,
        })?;
        Ok(cfg)
    }
}

impl IdentitySection {
    /// Builds the world's provider registry.
    pub fn build(&self, b: &IdentityBuild<'_>) -> Result<ProviderRegistry, IdentityConfigError> {
        if self.oidc.len() > MAX_OIDC_ISSUERS {
            return Err(IdentityConfigError::TooManyIssuers);
        }
        let mut reg = ProviderRegistry::new(b.profile);
        if b.profile == Profile::Dev {
            let dev = DevLoopbackProvider::new(b.profile).map_err(IdentityConfigError::Provider)?;
            reg.enable(Arc::new(dev))
                .map_err(IdentityConfigError::Provider)?;
        }
        if self.device_key {
            reg.enable(Arc::new(DeviceKeyProvider::new()))
                .map_err(IdentityConfigError::Provider)?;
        }
        for (name, section) in &self.oidc {
            let cfg = section.to_config(name)?;
            let jwks_err = |error| IdentityConfigError::Jwks {
                issuer: name.clone(),
                error,
            };
            let source: Arc<dyn crate::oidc::JwksSource> = match &section.jwks {
                JwksSection::File(path) => {
                    let bytes =
                        (b.read_file)(path).map_err(|e| jwks_err(JwksError::Unavailable(e)))?;
                    Arc::new(StaticJwks::from_json(&bytes).map_err(jwks_err)?)
                }
                loc @ (JwksSection::Uri(_) | JwksSection::Discovery) => {
                    let fetcher = b
                        .fetcher
                        .clone()
                        .ok_or_else(|| IdentityConfigError::NoFetcher(name.clone()))?;
                    let location = match loc {
                        JwksSection::Uri(u) => JwksLocation::Uri(u.clone()),
                        _ => JwksLocation::Discovery,
                    };
                    Arc::new(
                        FetchedJwks::new(
                            cfg.issuer.clone(),
                            location,
                            fetcher,
                            b.cache,
                            b.clock.clone(),
                        )
                        .map_err(jwks_err)?,
                    )
                }
            };
            let provider =
                OidcProvider::new(cfg, source).map_err(|error| IdentityConfigError::Oidc {
                    issuer: name.clone(),
                    error,
                })?;
            reg.enable(Arc::new(provider))
                .map_err(IdentityConfigError::Provider)?;
        }
        if b.profile == Profile::Production && !self.device_key && self.oidc.is_empty() {
            return Err(IdentityConfigError::NoProvider);
        }
        Ok(reg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::identity::BoxFuture;
    use vn_types::UnixMillis;

    struct NoNet;
    impl HttpsFetcher for NoNet {
        fn get(&self, _url: &str, _max: usize) -> BoxFuture<'static, Result<Vec<u8>, String>> {
            Box::pin(async { Err("offline".to_owned()) })
        }
    }

    const ED_JWKS: &str = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;

    fn build(
        toml_src: &str,
        profile: Profile,
        fetcher: bool,
    ) -> Result<ProviderRegistry, IdentityConfigError> {
        #[derive(Deserialize)]
        struct World {
            identity: IdentitySection,
        }
        let w: World = toml::from_str(toml_src).unwrap();
        let read = |p: &str| -> Result<Vec<u8>, String> {
            if p == "oidc/jwks.json" {
                Ok(ED_JWKS.as_bytes().to_vec())
            } else {
                Err(format!("no such file {p}"))
            }
        };
        let fetcher: Option<Arc<dyn HttpsFetcher>> = fetcher.then(|| Arc::new(NoNet) as _);
        w.identity.build(&IdentityBuild {
            profile,
            clock: Arc::new(ManualClock::new(UnixMillis::new(1_800_000_000_000))),
            fetcher,
            cache: JwksCachePolicy::default(),
            read_file: &read,
        })
    }

    fn ids(r: &ProviderRegistry) -> Vec<&str> {
        ["dev", "device-key", "oidc", "oidc.corp"]
            .into_iter()
            .filter(|id| r.get(id).is_some())
            .collect()
    }

    #[test]
    fn a_full_section_builds_every_provider() {
        let r = build(
            r#"
            [identity]
            [identity.oidc.default]
            issuer = "https://id.example.com"
            client_id = "my-world"
            algorithms = ["EdDSA"]
            claims = ["email_verified"]
            jwks = { file = "oidc/jwks.json" }
            [identity.oidc.corp]
            issuer = "https://login.corp.example"
            client_id = "my-world"
            jwks = "discovery"
            "#,
            Profile::Production,
            true,
        )
        .unwrap();
        assert_eq!(ids(&r), ["device-key", "oidc", "oidc.corp"]);
        let dev = build("[identity]\n", Profile::Dev, false).unwrap();
        assert_eq!(
            ids(&dev),
            ["dev", "device-key"],
            "dev provider only in the dev profile"
        );
    }

    #[test]
    fn invalid_sections_fail_closed() {
        let base = |extra: &str, jwks: &str| {
            format!(
                "[identity]\n[identity.oidc.default]\nissuer = \"https://id.example.com\"\nclient_id = \"w\"\njwks = {jwks}\n{extra}"
            )
        };
        let p = Profile::Production;
        assert!(matches!(
            build(&base("algorithms = [\"none\"]", "\"discovery\""), p, true),
            Err(IdentityConfigError::Algorithm { .. })
        ));
        assert!(matches!(
            build(&base("algorithms = [\"HS256\"]", "\"discovery\""), p, true),
            Err(IdentityConfigError::Algorithm { .. })
        ));
        assert!(matches!(
            build(&base("", "\"discovery\""), p, false),
            Err(IdentityConfigError::NoFetcher(_))
        ));
        assert!(matches!(
            build(
                &base("", "{ uri = \"http://id.example.com/jwks\" }"),
                p,
                true
            ),
            Err(IdentityConfigError::Jwks { .. })
        ));
        assert!(matches!(
            build(&base("", "{ file = \"missing.json\" }"), p, true),
            Err(IdentityConfigError::Jwks { .. })
        ));
        let http_issuer = base("", "\"discovery\"").replace("https://id", "http://id");
        assert!(matches!(
            build(&http_issuer, p, true),
            Err(IdentityConfigError::Oidc { .. })
        ));
        let bad_name = base("", "\"discovery\"").replace("oidc.default", "oidc.Corp");
        assert!(matches!(
            build(&bad_name, p, true),
            Err(IdentityConfigError::IssuerName(_))
        ));
        assert_eq!(
            build("[identity]\ndevice_key = false\n", p, true).map(|_| ()),
            Err(IdentityConfigError::NoProvider)
        );
        // Unknown fields are refused by the parser.
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct World {
            identity: IdentitySection,
        }
        assert!(toml::from_str::<World>("[identity]\nallow_everyone = true\n").is_err());
    }
}
