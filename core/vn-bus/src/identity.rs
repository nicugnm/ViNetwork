// SPDX-License-Identifier: MIT OR Apache-2.0
//! Peer identity: what a node certificate says and what the in-process bus attaches instead (contracts §3.1 TD1,
//! §3.3 B4/B6/B9/B11; ADR-0002 §D9 "certificates carry (world, node, roles, domain)").
//!
//! # Certificate profile (the contract between `vn-ca` and every bus receiver)
//!
//! A node or child certificate carries **exactly one** URI subject-alternative name of the form
//!
//! ```text
//! vn://<world: 16 lowercase hex digits>/node/<node: decimal u32>/<domain: core|edge|script>/<role>[+<role>...]
//! ```
//!
//! for example `vn://00000000000000ab/node/7/script/cell-worker`. Roles are listed in [`vn_types::Role::ALL`] order
//! without duplicates, so each identity has exactly one spelling (the parser re-renders and compares). This mirrors
//! the SPIFFE X.509-SVID pattern (identity in a URI SAN, no DNS name). Certificates also carry the `clientAuth` EKU
//! (every bus endpoint authenticates its peer with the same client-auth chain check, see [`crate::tls`]); `serverAuth`
//! MAY be added. Keys are Ed25519 (ADR-0002 §D9: child certificate keys sign Offers).
//!
//! The URI is the **only** source of a sender's identity: message bodies never name their sender (task rule; B4).
//! The DER walker below runs only on certificates that already passed chain validation, but it is still strict,
//! bounded and panic-free.

use core::fmt;
use std::collections::HashSet;
use std::sync::{Arc, PoisonError, RwLock};

use vn_types::{NodeId, Role, RoleSet, TrustDomain, WorldId};

/// Maximum length of an identity URI in bytes `[INVENTED]`.
pub const MAX_IDENTITY_URI_LEN: usize = 256;

const URI_SCHEME: &str = "vn://";
/// DER encoding of the subjectAltName OID 2.5.29.17.
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];

/// Why an identity could not be established.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityError {
    /// The role set is empty.
    #[error("identity has no roles")]
    NoRoles,
    /// The roles mix trust domains (TD1) or disagree with the declared domain.
    #[error("roles {roles:?} do not match the declared domain {domain}")]
    DomainMismatch {
        /// Roles in the certificate.
        roles: RoleSet,
        /// Declared domain.
        domain: TrustDomain,
    },
    /// The identity URI is malformed or not canonical.
    #[error("malformed identity URI: {0}")]
    BadUri(&'static str),
    /// The certificate is not well-formed DER.
    #[error("malformed certificate: {0}")]
    BadCertificate(&'static str),
    /// The certificate has no `vn://` URI SAN.
    #[error("certificate carries no vn:// identity")]
    MissingIdentity,
    /// The certificate has more than one `vn://` URI SAN.
    #[error("certificate carries more than one vn:// identity")]
    AmbiguousIdentity,
}

/// The identity of a bus endpoint (ADR-0002 §D9).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerIdentity {
    world: WorldId,
    node: NodeId,
    roles: RoleSet,
    domain: TrustDomain,
}

impl PeerIdentity {
    /// An identity whose roles all belong to `domain` (TD1: a process never mixes domains).
    pub fn new(
        world: WorldId,
        node: NodeId,
        roles: RoleSet,
        domain: TrustDomain,
    ) -> Result<Self, IdentityError> {
        match roles.domain() {
            Err(vn_types::RoleSetError::Empty) => Err(IdentityError::NoRoles),
            Ok(d) if d == domain => Ok(Self {
                world,
                node,
                roles,
                domain,
            }),
            _ => Err(IdentityError::DomainMismatch { roles, domain }),
        }
    }

    /// An identity for a single-domain role set, deriving the domain from the roles.
    pub fn for_roles(world: WorldId, node: NodeId, roles: RoleSet) -> Result<Self, IdentityError> {
        let domain = match roles.domain() {
            Ok(d) => d,
            Err(vn_types::RoleSetError::Empty) => return Err(IdentityError::NoRoles),
            Err(vn_types::RoleSetError::MixedDomains) => {
                return Err(IdentityError::DomainMismatch {
                    roles,
                    domain: TrustDomain::Core,
                });
            }
        };
        Self::new(world, node, roles, domain)
    }

    /// The world (B9: different worlds never share a bus).
    pub const fn world(&self) -> WorldId {
        self.world
    }
    /// The node id (B11: deny-listed on child exit).
    pub const fn node(&self) -> NodeId {
        self.node
    }
    /// The roles.
    pub const fn roles(&self) -> RoleSet {
        self.roles
    }
    /// The trust domain.
    pub const fn domain(&self) -> TrustDomain {
        self.domain
    }
    /// True if the identity holds `role` in its declared domain.
    pub fn has_role(&self, role: Role) -> bool {
        self.roles.contains(role) && role.domain() == self.domain
    }

    /// The canonical identity URI (see the module docs).
    pub fn to_uri(&self) -> String {
        let mut roles = String::new();
        for (i, r) in self.roles.iter().enumerate() {
            if i > 0 {
                roles.push('+');
            }
            roles.push_str(r.as_str());
        }
        format!(
            "{URI_SCHEME}{:016x}/node/{}/{}/{}",
            self.world.get(),
            self.node.get(),
            self.domain.as_str(),
            roles
        )
    }

    /// Parses a canonical identity URI.
    pub fn from_uri(uri: &str) -> Result<Self, IdentityError> {
        if uri.len() > MAX_IDENTITY_URI_LEN {
            return Err(IdentityError::BadUri("too long"));
        }
        let rest = uri
            .strip_prefix(URI_SCHEME)
            .ok_or(IdentityError::BadUri("scheme"))?;
        let mut parts = rest.split('/');
        let world_s = parts.next().ok_or(IdentityError::BadUri("world"))?;
        let node_kw = parts.next().ok_or(IdentityError::BadUri("node keyword"))?;
        let node_s = parts.next().ok_or(IdentityError::BadUri("node"))?;
        let domain_s = parts.next().ok_or(IdentityError::BadUri("domain"))?;
        let roles_s = parts.next().ok_or(IdentityError::BadUri("roles"))?;
        if parts.next().is_some() {
            return Err(IdentityError::BadUri("trailing path segments"));
        }
        if world_s.len() != 16
            || !world_s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(IdentityError::BadUri(
                "world must be 16 lowercase hex digits",
            ));
        }
        let world = u64::from_str_radix(world_s, 16).map_err(|_| IdentityError::BadUri("world"))?;
        if node_kw != "node" {
            return Err(IdentityError::BadUri("node keyword"));
        }
        if node_s.is_empty() || !node_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IdentityError::BadUri("node must be decimal"));
        }
        let node: u32 = node_s.parse().map_err(|_| IdentityError::BadUri("node"))?;
        let domain = match domain_s {
            "core" => TrustDomain::Core,
            "edge" => TrustDomain::Edge,
            "script" => TrustDomain::Script,
            _ => return Err(IdentityError::BadUri("domain")),
        };
        let mut roles = RoleSet::EMPTY;
        for name in roles_s.split('+') {
            let role: Role = name.parse().map_err(|_| IdentityError::BadUri("role"))?;
            roles = roles.with(role);
        }
        let id = Self::new(WorldId::new(world), NodeId::new(node), roles, domain)?;
        // Canonical form only: leading zeros, duplicate or reordered roles are refused.
        if id.to_uri() != uri {
            return Err(IdentityError::BadUri("not canonical"));
        }
        Ok(id)
    }

    /// Extracts the identity from a DER certificate that already passed chain validation.
    pub fn from_certificate_der(der: &[u8]) -> Result<Self, IdentityError> {
        let uri = extract_identity_uri(der)?;
        Self::from_uri(uri)
    }
}

impl fmt::Debug for PeerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerIdentity({})", self.to_uri())
    }
}

impl fmt::Display for PeerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Minimal DER walker: Certificate → tbsCertificate → [3] extensions → subjectAltName → URI entries.
// ---------------------------------------------------------------------------------------------------------------

/// Reads one DER TLV: returns `(tag, value, rest)`. Only low-tag-number form and definite lengths ≤ 4 bytes.
fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), IdentityError> {
    let (&tag, rest) = input
        .split_first()
        .ok_or(IdentityError::BadCertificate("truncated tag"))?;
    if tag & 0x1F == 0x1F {
        return Err(IdentityError::BadCertificate("high tag number"));
    }
    let (&first, mut rest) = rest
        .split_first()
        .ok_or(IdentityError::BadCertificate("truncated length"))?;
    let len: usize = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7F);
        if n == 0 || n > 4 {
            return Err(IdentityError::BadCertificate("unsupported length form"));
        }
        let bytes = rest
            .get(..n)
            .ok_or(IdentityError::BadCertificate("truncated length"))?;
        rest = rest
            .get(n..)
            .ok_or(IdentityError::BadCertificate("truncated length"))?;
        let mut v: usize = 0;
        for &b in bytes {
            v = v
                .checked_mul(256)
                .and_then(|v| v.checked_add(usize::from(b)))
                .ok_or(IdentityError::BadCertificate("length overflow"))?;
        }
        if v < 0x80 {
            return Err(IdentityError::BadCertificate("non-minimal length"));
        }
        v
    };
    let value = rest
        .get(..len)
        .ok_or(IdentityError::BadCertificate("truncated value"))?;
    let after = rest
        .get(len..)
        .ok_or(IdentityError::BadCertificate("truncated value"))?;
    Ok((tag, value, after))
}

fn expect_tlv<'a>(
    input: &'a [u8],
    tag: u8,
    what: &'static str,
) -> Result<(&'a [u8], &'a [u8]), IdentityError> {
    let (t, v, rest) = read_tlv(input)?;
    if t != tag {
        return Err(IdentityError::BadCertificate(what));
    }
    Ok((v, rest))
}

/// Returns the single `vn://` URI SAN of a DER certificate.
pub fn extract_identity_uri(der: &[u8]) -> Result<&str, IdentityError> {
    let (cert, trailing) = expect_tlv(der, 0x30, "certificate is not a SEQUENCE")?;
    if !trailing.is_empty() {
        return Err(IdentityError::BadCertificate("trailing bytes"));
    }
    let (mut tbs, _) = expect_tlv(cert, 0x30, "tbsCertificate is not a SEQUENCE")?;
    let mut found: Option<&str> = None;
    while !tbs.is_empty() {
        let (tag, value, rest) = read_tlv(tbs)?;
        tbs = rest;
        if tag != 0xA3 {
            continue;
        }
        let (mut exts, after) = expect_tlv(value, 0x30, "extensions is not a SEQUENCE")?;
        if !after.is_empty() {
            return Err(IdentityError::BadCertificate(
                "trailing bytes in extensions",
            ));
        }
        while !exts.is_empty() {
            let (ext, rest) = expect_tlv(exts, 0x30, "extension is not a SEQUENCE")?;
            exts = rest;
            let (oid, mut ext_rest) = expect_tlv(ext, 0x06, "extension id is not an OID")?;
            if oid != OID_SUBJECT_ALT_NAME {
                continue;
            }
            // Optional `critical BOOLEAN`.
            let (tag, _, after_crit) = read_tlv(ext_rest)?;
            if tag == 0x01 {
                ext_rest = after_crit;
            }
            let (octets, _) = expect_tlv(ext_rest, 0x04, "extension value is not an OCTET STRING")?;
            let (mut names, after) = expect_tlv(octets, 0x30, "subjectAltName is not a SEQUENCE")?;
            if !after.is_empty() {
                return Err(IdentityError::BadCertificate(
                    "trailing bytes in subjectAltName",
                ));
            }
            while !names.is_empty() {
                let (tag, value, rest) = read_tlv(names)?;
                names = rest;
                // GeneralName uniformResourceIdentifier [6] IMPLICIT IA5String.
                if tag != 0x86 {
                    continue;
                }
                if !value.is_ascii() {
                    return Err(IdentityError::BadCertificate("URI is not IA5"));
                }
                let uri = core::str::from_utf8(value)
                    .map_err(|_| IdentityError::BadCertificate("URI is not IA5"))?;
                if !uri.starts_with(URI_SCHEME) {
                    continue;
                }
                if found.is_some() {
                    return Err(IdentityError::AmbiguousIdentity);
                }
                found = Some(uri);
            }
        }
    }
    found.ok_or(IdentityError::MissingIdentity)
}

/// `id-Ed25519` (RFC 8410): 1.3.101.112.
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];

/// Returns the raw 32-byte Ed25519 public key of a DER certificate (its `subjectPublicKeyInfo`), the key that signs
/// the node's Offers (A3) and decisions. Refuses any other key type.
pub fn extract_ed25519_public_key(der: &[u8]) -> Result<[u8; 32], IdentityError> {
    let (cert, trailing) = expect_tlv(der, 0x30, "certificate is not a SEQUENCE")?;
    if !trailing.is_empty() {
        return Err(IdentityError::BadCertificate("trailing bytes"));
    }
    let (tbs, _) = expect_tlv(cert, 0x30, "tbsCertificate is not a SEQUENCE")?;
    // [0] version (optional), serial, signature, issuer, validity, subject, subjectPublicKeyInfo.
    let (tag, _, after_version) = read_tlv(tbs)?;
    let mut rest = if tag == 0xA0 { after_version } else { tbs };
    let (_, after_serial) = expect_tlv(rest, 0x02, "serial is not an INTEGER")?;
    rest = after_serial;
    for what in [
        "signature is not a SEQUENCE",
        "issuer is not a SEQUENCE",
        "validity is not a SEQUENCE",
        "subject is not a SEQUENCE",
    ] {
        let (_, after) = expect_tlv(rest, 0x30, what)?;
        rest = after;
    }
    let (spki, _) = expect_tlv(rest, 0x30, "subjectPublicKeyInfo is not a SEQUENCE")?;
    let (alg, after_alg) = expect_tlv(spki, 0x30, "algorithm is not a SEQUENCE")?;
    let (oid, params) = expect_tlv(alg, 0x06, "algorithm id is not an OID")?;
    if oid != OID_ED25519 || !params.is_empty() {
        return Err(IdentityError::BadCertificate("key is not Ed25519"));
    }
    let (bits, after_bits) = expect_tlv(after_alg, 0x03, "subjectPublicKey is not a BIT STRING")?;
    if !after_bits.is_empty() {
        return Err(IdentityError::BadCertificate(
            "trailing bytes in subjectPublicKeyInfo",
        ));
    }
    match bits.split_first() {
        Some((0, key)) => key
            .try_into()
            .map_err(|_| IdentityError::BadCertificate("Ed25519 key is not 32 bytes")),
        _ => Err(IdentityError::BadCertificate("bad BIT STRING")),
    }
}

/// The 32-byte Ed25519 seed of a PKCS#8 (RFC 5958 v1 or v2) private key, so a node signs its Offers (A3) with the
/// key of the certificate it authenticates with. The caller owns (and should zeroize) the returned secret.
pub fn ed25519_seed_from_pkcs8(der: &[u8]) -> Result<[u8; 32], IdentityError> {
    let (info, trailing) = expect_tlv(der, 0x30, "PrivateKeyInfo is not a SEQUENCE")?;
    if !trailing.is_empty() {
        return Err(IdentityError::BadCertificate(
            "trailing bytes after the key",
        ));
    }
    let (version, rest) = expect_tlv(info, 0x02, "key version is not an INTEGER")?;
    if version != [0] && version != [1] {
        return Err(IdentityError::BadCertificate("unsupported PKCS#8 version"));
    }
    let (alg, rest) = expect_tlv(rest, 0x30, "key algorithm is not a SEQUENCE")?;
    let (oid, params) = expect_tlv(alg, 0x06, "key algorithm id is not an OID")?;
    if oid != OID_ED25519 || !params.is_empty() {
        return Err(IdentityError::BadCertificate("key is not Ed25519"));
    }
    let (outer, _) = expect_tlv(rest, 0x04, "privateKey is not an OCTET STRING")?;
    let (seed, after) = expect_tlv(outer, 0x04, "CurvePrivateKey is not an OCTET STRING")?;
    if !after.is_empty() {
        return Err(IdentityError::BadCertificate(
            "trailing bytes in the private key",
        ));
    }
    seed.try_into()
        .map_err(|_| IdentityError::BadCertificate("Ed25519 seed is not 32 bytes"))
}

/// Most node keys one directory holds `[INVENTED]` (≈200 node sessions at 50k, ADR-0003 §D3, with headroom).
pub const MAX_PEER_KEYS: usize = 4096;

/// The Ed25519 public keys of authenticated peers, by NodeId: filled from each peer's verified certificate when its
/// mTLS link comes up (and, in-process, from the key the certificate would carry). Receivers verify Offer
/// signatures (A3, C6) and lineage against it; a node's key is the key of the certificate it authenticated with.
///
/// `TODO(M3)`: the cell manager's signed membership replaces direct-link learning for nodes without a link.
/// Cloning shares the directory.
#[derive(Debug, Clone, Default)]
pub struct PeerKeys {
    inner: Arc<RwLock<std::collections::HashMap<NodeId, [u8; 32]>>>,
}

impl PeerKeys {
    /// An empty directory.
    pub fn new() -> Self {
        Self::default()
    }
    /// Records `node`'s key; a node never changes key while its identity lives (child certificates are per spawn,
    /// NodeIds are never reused), so a different key for a known node is refused and `false` is returned.
    pub fn insert(&self, node: NodeId, key: [u8; 32]) -> bool {
        let mut m = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        match m.get(&node) {
            Some(k) => *k == key,
            None if m.len() >= MAX_PEER_KEYS => false,
            None => {
                m.insert(node, key);
                true
            }
        }
    }
    /// `node`'s key.
    pub fn get(&self, node: NodeId) -> Option<[u8; 32]> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&node)
            .copied()
    }
    /// Forgets deny-listed nodes.
    pub fn remove(&self, node: NodeId) {
        self.inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&node);
    }
    /// Number of keys.
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Deny list (B11) and expected peers
// ---------------------------------------------------------------------------------------------------------------

/// NodeIds whose certificates are deny-listed (B11: a child's NodeId is deny-listed everywhere when it exits).
///
/// Cloning shares the set. Lookups happen at every handshake and for every inbound frame.
#[derive(Debug, Clone, Default)]
pub struct DenyList {
    inner: Arc<RwLock<HashSet<NodeId>>>,
}

impl DenyList {
    /// An empty list.
    pub fn new() -> Self {
        Self::default()
    }
    /// True if `node` is deny-listed.
    pub fn contains(&self, node: NodeId) -> bool {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&node)
    }
    /// Adds nodes; returns those that were not listed before.
    pub fn extend(&self, nodes: impl IntoIterator<Item = NodeId>) -> Vec<NodeId> {
        let mut set = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        nodes.into_iter().filter(|n| set.insert(*n)).collect()
    }
    /// Number of listed nodes.
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
    /// True if nothing is listed.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What the dialling or accepting side expects of its peer. The supervisor brokers every descriptor for a specific
/// peer (TD3), so callers SHOULD pin the node and roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExpectedPeer {
    /// The peer's NodeId, if known.
    pub node: Option<NodeId>,
    /// The peer must hold at least one of these roles, if set.
    pub any_role: Option<RoleSet>,
}

impl ExpectedPeer {
    /// Any peer of the same world.
    pub const fn any() -> Self {
        Self {
            node: None,
            any_role: None,
        }
    }
    /// A specific node.
    pub const fn node(node: NodeId) -> Self {
        Self {
            node: Some(node),
            any_role: None,
        }
    }
    /// Additionally requires one of `roles`.
    pub const fn with_roles(mut self, roles: RoleSet) -> Self {
        self.any_role = Some(roles);
        self
    }
}

/// Why a peer was refused at link setup.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PeerRefused {
    /// The certificate identity is invalid.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// The peer belongs to another world (B9).
    #[error("peer world {peer:?} differs from local world {local:?}")]
    WorldMismatch {
        /// Peer world.
        peer: WorldId,
        /// Local world.
        local: WorldId,
    },
    /// The peer's NodeId is deny-listed (B11).
    #[error("peer node {0:?} is deny-listed")]
    DenyListed(NodeId),
    /// The peer is not the node the descriptor was brokered for.
    #[error("expected node {expected:?}, certificate says {got:?}")]
    UnexpectedNode {
        /// Expected node.
        expected: NodeId,
        /// Certificate node.
        got: NodeId,
    },
    /// The peer holds none of the expected roles.
    #[error("expected one of {expected:?}, certificate says {got:?}")]
    UnexpectedRoles {
        /// Expected roles.
        expected: RoleSet,
        /// Certificate roles.
        got: RoleSet,
    },
}

/// Checks a peer identity against the local identity, the deny list and the expectation.
pub fn admit_peer(
    local: &PeerIdentity,
    peer: &PeerIdentity,
    deny: &DenyList,
    expected: &ExpectedPeer,
) -> Result<(), PeerRefused> {
    if peer.world() != local.world() {
        return Err(PeerRefused::WorldMismatch {
            peer: peer.world(),
            local: local.world(),
        });
    }
    if deny.contains(peer.node()) {
        return Err(PeerRefused::DenyListed(peer.node()));
    }
    if let Some(n) = expected.node
        && n != peer.node()
    {
        return Err(PeerRefused::UnexpectedNode {
            expected: n,
            got: peer.node(),
        });
    }
    if let Some(roles) = expected.any_role
        && !roles.intersects(peer.roles())
    {
        return Err(PeerRefused::UnexpectedRoles {
            expected: roles,
            got: peer.roles(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(roles: &[Role]) -> PeerIdentity {
        PeerIdentity::for_roles(WorldId::new(0xab), NodeId::new(7), RoleSet::of(roles)).unwrap()
    }

    #[test]
    fn uri_round_trip_and_canonical_form() {
        let a = id(&[Role::Relay, Role::Gateway]);
        assert_eq!(
            a.to_uri(),
            "vn://00000000000000ab/node/7/edge/relay+gateway"
        );
        assert_eq!(PeerIdentity::from_uri(&a.to_uri()), Ok(a));
        for bad in [
            "vn://00000000000000ab/node/7/edge/gateway+relay", // order
            "vn://00000000000000ab/node/07/edge/relay",        // leading zero
            "vn://00000000000000AB/node/7/edge/relay",         // upper-case hex
            "vn://00000000000000ab/node/7/edge/relay+relay",   // duplicate
            "vn://00000000000000ab/node/7/edge/relay/x",       // trailing
            "vn://00000000000000ab/nod/7/edge/relay",
            "vn://ab/node/7/edge/relay",
            "vn://00000000000000ab/node/7/edge/zone", // retired name
            "vn://00000000000000ab/node/99999999999/edge/relay",
            "https://00000000000000ab/node/7/edge/relay",
            "vn://00000000000000ab/node/7/edge/",
        ] {
            assert!(PeerIdentity::from_uri(bad).is_err(), "{bad}");
        }
        // Role and declared domain disagree (certificate role mismatch).
        assert!(matches!(
            PeerIdentity::from_uri("vn://00000000000000ab/node/7/script/gateway"),
            Err(IdentityError::DomainMismatch { .. })
        ));
        // Mixed domains (TD1).
        assert!(matches!(
            PeerIdentity::from_uri("vn://00000000000000ab/node/7/edge/gateway+cell-worker"),
            Err(IdentityError::DomainMismatch { .. })
        ));
        assert!(PeerIdentity::from_uri(&"x".repeat(300)).is_err());
    }

    #[test]
    fn der_walker_is_bounded() {
        assert!(extract_identity_uri(&[]).is_err());
        assert!(extract_identity_uri(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(extract_identity_uri(&[0x30, 0x80]).is_err());
        assert!(extract_identity_uri(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]).is_err());
        assert!(extract_identity_uri(&[0x30, 0x00]).is_err());
        assert!(extract_identity_uri(&[0x1F, 0x00]).is_err());
    }

    #[test]
    fn admit_checks_world_deny_and_expectation() {
        let local = id(&[Role::CellWorker]);
        let peer = id(&[Role::CellManager]);
        let deny = DenyList::new();
        assert!(admit_peer(&local, &peer, &deny, &ExpectedPeer::any()).is_ok());
        let other_world = PeerIdentity::for_roles(
            WorldId::new(1),
            NodeId::new(7),
            RoleSet::single(Role::CellManager),
        )
        .unwrap();
        assert!(matches!(
            admit_peer(&local, &other_world, &deny, &ExpectedPeer::any()),
            Err(PeerRefused::WorldMismatch { .. })
        ));
        assert!(matches!(
            admit_peer(&local, &peer, &deny, &ExpectedPeer::node(NodeId::new(8))),
            Err(PeerRefused::UnexpectedNode { .. })
        ));
        assert!(matches!(
            admit_peer(
                &local,
                &peer,
                &deny,
                &ExpectedPeer::any().with_roles(RoleSet::single(Role::Auth))
            ),
            Err(PeerRefused::UnexpectedRoles { .. })
        ));
        assert_eq!(
            deny.extend([NodeId::new(7), NodeId::new(7)]),
            vec![NodeId::new(7)]
        );
        assert!(matches!(
            admit_peer(&local, &peer, &deny, &ExpectedPeer::any()),
            Err(PeerRefused::DenyListed(_))
        ));
    }
}
