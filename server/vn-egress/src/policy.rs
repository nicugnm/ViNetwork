// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `http` allow-list and caps (contracts §5.3 P7, §5.12; ADR-0004 §h `http` + `destinations`; ADR-0008 §D8).
//!
//! - A **destination** is an exact origin (scheme, host, port). No wildcards, no paths: ADR-0004 §h "exact hosts".
//!   Entries go through the same strict parser as request URLs ([`crate::url`]), so a numeric or userinfo entry is
//!   refused when the world config loads, not at the first request.
//! - **Resources** reach public addresses only. **Plugins** (P8) MAY be approved for private or loopback
//!   destinations (contracts §5.12) and MAY hold raw TCP grants (`host:port`) for drivers that take a pre-connected
//!   stream (ADR-0008 §D8 (a), F-6 "raw descriptors only for declared `host:port` plugin grants"). Approvals on a
//!   resource principal are a config error, never silently ignored.
//! - Plain `http://` entries need the world-level `allow_plain_http` switch (dev worlds) `[INVENTED]`.
//!
//! Every number here is an `[INVENTED]` default kept as config.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use vn_types::ResourceId;

use crate::addr::{AddressRule, Approval};
use crate::url::{self, Host, Origin, Scheme, UrlError};

/// Largest request body `[INVENTED]` (ADR-0004 §h "≤1 MB").
pub const MAX_REQUEST_BODY: usize = 1 << 20;
/// Default response body cap `[INVENTED]` (ADR-0004 §h "≤1 MB").
pub const DEFAULT_RESPONSE_BYTES: usize = 1 << 20;
/// Hard ceiling for a destination's response cap `[INVENTED]`.
pub const MAX_RESPONSE_BYTES: usize = 8 << 20;
/// Default whole-call deadline `[INVENTED]`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Ceiling: the 20 s call deadline of contracts §5.2.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(20);
/// Most redirect hops any destination may allow `[INVENTED]`.
pub const MAX_REDIRECTS: u8 = 5;

/// Who asks: a resource (script code, untrusted) or a plugin (P8, operator-approved native code).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Principal {
    /// A resource, bound to the sender's assignment by the receiving bus (TD5).
    Resource(ResourceId),
    /// A plugin; plugin ids use the resource-name grammar `[INVENTED]`.
    Plugin(ResourceId),
}

impl Principal {
    /// True for plugins.
    pub const fn is_plugin(&self) -> bool {
        matches!(self, Self::Plugin(_))
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resource(r) => write!(f, "resource:{r}"),
            Self::Plugin(p) => write!(f, "plugin:{p}"),
        }
    }
}

/// One allow-listed origin and its caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// Exact origin.
    pub origin: Origin,
    /// Redirect hops followed (each re-validated); 0 returns 3xx responses to the caller unfollowed.
    pub max_redirects: u8,
    /// Response body cap.
    pub max_response_bytes: usize,
    /// Whole-call deadline (≤ [`MAX_TIMEOUT`]).
    pub timeout: Duration,
    /// Private or loopback approval (plugins only).
    pub approval: Approval,
}

impl Destination {
    /// A destination with default caps, from an origin string such as `https://api.example.com:8443`.
    pub fn parse(origin: &str) -> Result<Self, PolicyError> {
        Ok(Self::new(url::parse_origin(origin).map_err(|e| {
            PolicyError::BadEntry {
                entry: truncate(origin),
                why: e,
            }
        })?))
    }
    /// A destination with default caps.
    pub fn new(origin: Origin) -> Self {
        Self {
            origin,
            max_redirects: 0,
            max_response_bytes: DEFAULT_RESPONSE_BYTES,
            timeout: DEFAULT_TIMEOUT,
            approval: Approval::default(),
        }
    }
    /// Follows up to `hops` redirects (clamped to [`MAX_REDIRECTS`]).
    pub fn with_redirects(mut self, hops: u8) -> Self {
        self.max_redirects = hops.min(MAX_REDIRECTS);
        self
    }
    /// Sets the response cap (clamped to [`MAX_RESPONSE_BYTES`]).
    pub fn with_response_cap(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes.min(MAX_RESPONSE_BYTES);
        self
    }
    /// Sets the deadline (clamped to [`MAX_TIMEOUT`]).
    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t.min(MAX_TIMEOUT);
        self
    }
    /// Sets the approval (refused for resources when the policy is built).
    pub fn with_approval(mut self, approval: Approval) -> Self {
        self.approval = approval;
        self
    }
}

/// A raw TCP grant for a plugin (`host:port`, ADR-0008 §D8 (a)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawGrant {
    /// Host (DNS name or literal).
    pub host: Host,
    /// Port.
    pub port: u16,
    /// Private or loopback approval.
    pub approval: Approval,
}

impl RawGrant {
    /// Parses `host:port` (IPv6 in brackets).
    pub fn parse(s: &str, approval: Approval) -> Result<Self, PolicyError> {
        let bad = |why| PolicyError::BadEntry {
            entry: truncate(s),
            why,
        };
        let origin = url::parse_origin(&format!("https://{s}")).map_err(bad)?;
        if !s.contains(':') || s.ends_with(']') {
            return Err(bad(UrlError::Port));
        }
        Ok(Self {
            host: origin.host,
            port: origin.port,
            approval,
        })
    }
}

/// Caps and allow-list of one principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalPolicy {
    /// Allow-listed origins.
    pub destinations: Vec<Destination>,
    /// Raw TCP grants (plugins only).
    pub raw: Vec<RawGrant>,
    /// Sustained requests per second `[INVENTED]` default 20.
    pub rate_per_s: u32,
    /// Burst `[INVENTED]` default 40.
    pub burst: u32,
    /// Requests in flight `[INVENTED]` default 16.
    pub max_in_flight: u32,
}

impl Default for PrincipalPolicy {
    fn default() -> Self {
        Self {
            destinations: Vec::new(),
            raw: Vec::new(),
            rate_per_s: 20,
            burst: 40,
            max_in_flight: 16,
        }
    }
}

impl PrincipalPolicy {
    /// A policy allowing `destinations` with default caps.
    pub fn allow(destinations: impl IntoIterator<Item = Destination>) -> Self {
        Self {
            destinations: destinations.into_iter().collect(),
            ..Self::default()
        }
    }
    /// The destination for `origin`, if allow-listed.
    pub fn destination(&self, origin: &Origin) -> Option<&Destination> {
        self.destinations.iter().find(|d| &d.origin == origin)
    }
    /// The raw grant for `host:port`, if any.
    pub fn raw_grant(&self, host: &Host, port: u16) -> Option<&RawGrant> {
        self.raw.iter().find(|g| &g.host == host && g.port == port)
    }
}

/// A policy could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// An allow-list entry did not parse.
    #[error("allow-list entry {entry:?}: {why}")]
    BadEntry {
        /// The entry (truncated).
        entry: String,
        /// Why.
        why: UrlError,
    },
    /// A resource was given a private, loopback or raw grant (plugins only, contracts §5.12, F-6).
    #[error("{principal}: private, loopback and raw TCP grants are for plugins only")]
    ResourceApproval {
        /// The principal.
        principal: String,
    },
    /// A plain-HTTP entry without the world switch.
    #[error("{principal}: plain http destination {origin} needs allow_plain_http")]
    PlainHttp {
        /// The principal.
        principal: String,
        /// The origin.
        origin: String,
    },
    /// A rate or in-flight cap of zero.
    #[error("{principal}: rate, burst and in-flight caps must be positive")]
    ZeroCap {
        /// The principal.
        principal: String,
    },
}

fn truncate(s: &str) -> String {
    s.chars().take(80).collect()
}

/// The world's egress policy.
#[derive(Debug, Clone, Default)]
pub struct EgressPolicy {
    principals: HashMap<Principal, PrincipalPolicy>,
    /// The address rule (fixed classes plus operator blocks for cluster and store addresses).
    pub address_rule: AddressRule,
    /// Allows `http://` destinations (dev worlds) `[INVENTED]`.
    pub allow_plain_http: bool,
}

impl EgressPolicy {
    /// An empty policy (nothing is reachable).
    pub fn new(address_rule: AddressRule, allow_plain_http: bool) -> Self {
        Self {
            principals: HashMap::new(),
            address_rule,
            allow_plain_http,
        }
    }

    /// Adds or replaces one principal's policy after validating it.
    pub fn set(
        &mut self,
        principal: Principal,
        policy: PrincipalPolicy,
    ) -> Result<(), PolicyError> {
        let name = principal.to_string();
        if policy.rate_per_s == 0 || policy.burst == 0 || policy.max_in_flight == 0 {
            return Err(PolicyError::ZeroCap { principal: name });
        }
        if !principal.is_plugin()
            && (!policy.raw.is_empty()
                || policy
                    .destinations
                    .iter()
                    .any(|d| d.approval != Approval::default()))
        {
            return Err(PolicyError::ResourceApproval { principal: name });
        }
        if !self.allow_plain_http
            && let Some(d) = policy
                .destinations
                .iter()
                .find(|d| d.origin.scheme == Scheme::Http)
        {
            return Err(PolicyError::PlainHttp {
                principal: name,
                origin: d.origin.to_string(),
            });
        }
        self.principals.insert(principal, policy);
        Ok(())
    }

    /// The policy of `principal`, if it has one.
    pub fn get(&self, principal: &Principal) -> Option<&PrincipalPolicy> {
        self.principals.get(principal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn res(n: &str) -> Principal {
        Principal::Resource(ResourceId::new(n).unwrap())
    }

    #[test]
    fn entries_parse_strictly() {
        assert!(Destination::parse("https://api.example.com").is_ok());
        assert!(Destination::parse("https://2130706433").is_err());
        assert!(Destination::parse("https://x@api.example.com").is_err());
        assert!(Destination::parse("https://api.example.com/v1").is_err());
        assert!(RawGrant::parse("db.internal.example:5432", Approval::default()).is_ok());
        assert!(RawGrant::parse("[fd00::5]:5432", Approval::default()).is_ok());
        assert!(RawGrant::parse("db.internal.example", Approval::default()).is_err());
        assert!(RawGrant::parse("[fd00::5]", Approval::default()).is_err());
    }

    #[test]
    fn resources_cannot_hold_plugin_grants() {
        let mut p = EgressPolicy::default();
        let private = Approval {
            private: true,
            loopback: false,
        };
        let d = Destination::parse("https://db.example")
            .unwrap()
            .with_approval(private);
        assert!(matches!(
            p.set(res("shop"), PrincipalPolicy::allow([d.clone()])),
            Err(PolicyError::ResourceApproval { .. })
        ));
        let plugin = Principal::Plugin(ResourceId::new("pg").unwrap());
        assert!(p.set(plugin, PrincipalPolicy::allow([d])).is_ok());
    }

    #[test]
    fn plain_http_needs_switch() {
        let d = Destination::parse("http://api.example.com").unwrap();
        let mut strict = EgressPolicy::default();
        assert!(matches!(
            strict.set(res("a"), PrincipalPolicy::allow([d.clone()])),
            Err(PolicyError::PlainHttp { .. })
        ));
        let mut dev = EgressPolicy::new(AddressRule::default(), true);
        assert!(dev.set(res("a"), PrincipalPolicy::allow([d])).is_ok());
    }

    #[test]
    fn caps_are_clamped() {
        let d = Destination::parse("https://a.example")
            .unwrap()
            .with_redirects(200)
            .with_response_cap(usize::MAX)
            .with_timeout(Duration::from_secs(3600));
        assert_eq!(d.max_redirects, MAX_REDIRECTS);
        assert_eq!(d.max_response_bytes, MAX_RESPONSE_BYTES);
        assert_eq!(d.timeout, MAX_TIMEOUT);
    }
}
