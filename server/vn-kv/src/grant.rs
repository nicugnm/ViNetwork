// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cross-resource KV grants `kv:<resource>/<prefix>:r|rw` (contracts §5.3 P9; ADR-0004 §h; ADR-0008 §D7).
//!
//! A resource reaches **only its own namespace** by default. Anything else needs an operator grant from the signed
//! world config; a grant names one namespace and one key prefix (empty = the whole namespace) and a mode. Lists
//! are allowed only when the listed prefix lies inside a granted prefix, so a list can never return keys outside
//! the grant.

use std::collections::HashMap;

use vn_types::ResourceId;

/// Access mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    /// `get` and `list`.
    Read,
    /// `get`, `list`, `set`, `delete`.
    ReadWrite,
}

/// One grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvGrant {
    /// The namespace.
    pub namespace: ResourceId,
    /// The key prefix.
    pub prefix: Vec<u8>,
    /// The mode.
    pub mode: Mode,
}

/// A grant string did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid kv grant {0:?}: expected kv:<resource>/<prefix>:r|rw")]
pub struct GrantError(pub String);

impl KvGrant {
    /// Parses `kv:<resource>/<prefix>:r|rw`; the prefix is everything between the first `/` and the last `:`.
    pub fn parse(s: &str, max_key: usize) -> Result<Self, GrantError> {
        let err = || GrantError(s.chars().take(80).collect());
        let rest = s.strip_prefix("kv:").ok_or_else(err)?;
        let (body, mode) = rest.rsplit_once(':').ok_or_else(err)?;
        let mode = match mode {
            "r" => Mode::Read,
            "rw" => Mode::ReadWrite,
            _ => return Err(err()),
        };
        let (ns, prefix) = body.split_once('/').ok_or_else(err)?;
        let namespace = ResourceId::new(ns).map_err(|_| err())?;
        if prefix.len() > max_key {
            return Err(err());
        }
        Ok(Self {
            namespace,
            prefix: prefix.as_bytes().to_vec(),
            mode,
        })
    }
}

/// Grants by grantee resource.
#[derive(Debug, Clone, Default)]
pub struct KvGrants {
    by_grantee: HashMap<ResourceId, Vec<KvGrant>>,
}

impl KvGrants {
    /// No grants.
    pub fn new() -> Self {
        Self::default()
    }
    /// Adds a grant for `grantee`.
    pub fn add(&mut self, grantee: ResourceId, grant: KvGrant) {
        self.by_grantee.entry(grantee).or_default().push(grant);
    }

    fn grants<'a>(
        &'a self,
        grantee: &ResourceId,
        ns: &'a ResourceId,
    ) -> impl Iterator<Item = &'a KvGrant> + 'a {
        self.by_grantee
            .get(grantee)
            .into_iter()
            .flatten()
            .filter(move |g| &g.namespace == ns)
    }

    /// May `principal` access `key` in `ns` with `mode`?
    pub fn allows_key(
        &self,
        principal: &ResourceId,
        ns: &ResourceId,
        key: &[u8],
        mode: Mode,
    ) -> bool {
        principal == ns
            || self
                .grants(principal, ns)
                .any(|g| g.mode >= mode && key.starts_with(&g.prefix))
    }

    /// May `principal` list `prefix` in `ns`? Only inside a granted prefix.
    pub fn allows_list(&self, principal: &ResourceId, ns: &ResourceId, prefix: &[u8]) -> bool {
        self.allows_key(principal, ns, prefix, Mode::Read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> ResourceId {
        ResourceId::new(s).unwrap()
    }

    #[test]
    fn parse_grants() {
        let g = KvGrant::parse("kv:shop/prices/:r", 256).unwrap();
        assert_eq!(g.namespace, r("shop"));
        assert_eq!(g.prefix, b"prices/");
        assert_eq!(g.mode, Mode::Read);
        let g = KvGrant::parse("kv:shop/a:b:rw", 256).unwrap();
        assert_eq!(g.prefix, b"a:b");
        assert_eq!(KvGrant::parse("kv:shop/:rw", 256).unwrap().prefix, b"");
        for bad in [
            "kv:shop:r",
            "shop/x:r",
            "kv:Shop/x:r",
            "kv:shop/x:w",
            "kv:/x:r",
            "kv:shop/x",
        ] {
            assert!(KvGrant::parse(bad, 256).is_err(), "{bad}");
        }
    }

    #[test]
    fn default_is_own_namespace_only() {
        let g = KvGrants::new();
        assert!(g.allows_key(&r("a"), &r("a"), b"k", Mode::ReadWrite));
        assert!(!g.allows_key(&r("a"), &r("b"), b"k", Mode::Read));
        assert!(!g.allows_list(&r("a"), &r("b"), b""));
    }

    #[test]
    fn grants_are_prefix_and_mode_bound() {
        let mut g = KvGrants::new();
        g.add(r("a"), KvGrant::parse("kv:b/pub/:r", 256).unwrap());
        assert!(g.allows_key(&r("a"), &r("b"), b"pub/x", Mode::Read));
        assert!(!g.allows_key(&r("a"), &r("b"), b"pub/x", Mode::ReadWrite));
        assert!(!g.allows_key(&r("a"), &r("b"), b"priv/x", Mode::Read));
        assert!(g.allows_list(&r("a"), &r("b"), b"pub/"));
        assert!(g.allows_list(&r("a"), &r("b"), b"pub/x"));
        assert!(!g.allows_list(&r("a"), &r("b"), b"pu"));
        assert!(!g.allows_list(&r("a"), &r("b"), b""));
        assert!(!g.allows_key(&r("c"), &r("b"), b"pub/x", Mode::Read));
    }
}
