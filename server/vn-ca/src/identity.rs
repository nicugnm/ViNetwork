// SPDX-License-Identifier: MIT OR Apache-2.0
//! The identity a ViNetwork certificate carries: `(world, node, roles, domain)` plus whether it is a long-lived node
//! certificate or a per-spawn child certificate (contracts rev 3 §3.1 "certificates carry (world, node, roles,
//! domain)", §3.3 B11, §5.7 key table).
//!
//! The identity travels as exactly one URI subject alternative name with a fixed grammar:
//!
//! ```text
//! vn:node:v1:<world: 16 lowercase hex>:<node: decimal u32>:<kind: node|child>:<domain: core|edge|script>:<roles>
//! roles = role *( "," role )      ; contract spellings, declaration order, no duplicates
//! ```
//!
//! e.g. `vn:node:v1:00000000deadbeef:42:child:edge:relay,gateway`. A URI SAN is used instead of a private X.509
//! extension so no OID has to be allocated `[INVENTED]` choice; generic TLS verifiers (rustls-webpki) ignore it,
//! and only ViNetwork receivers interpret it (B4, B11).
//!
//! Parsing is strict and total: every input either yields a canonical identity whose [`NodeIdentity::to_uri`]
//! reproduces the input byte for byte, or an [`IdentityError`]. Mixed-domain role sets are refused (TD1: the dev
//! profile's single process uses the in-process bus and needs no certificate).

use core::fmt;
use core::fmt::Write as _;

use vn_types::{NodeId, Role, RoleSet, RoleSetError, TrustDomain, WorldId};

/// Prefix of every ViNetwork identity URI (grammar version 1).
pub const URI_PREFIX: &str = "vn:node:v1:";
/// Longest identity URI accepted (all 14 roles spelled out fit in well under this).
pub const MAX_URI_LEN: usize = 256;

/// Lifetime class of a certificate (contracts B11, §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CertKind {
    /// A node certificate (distributed node, ≤24 h, renewable with unchanged roles and domain).
    Node,
    /// A child certificate: issued per spawn by the supervisor's enrollment path and living no longer than the child;
    /// deny-listed when the child exits.
    Child,
}

impl CertKind {
    /// URI spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            CertKind::Node => "node",
            CertKind::Child => "child",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "node" => Some(CertKind::Node),
            "child" => Some(CertKind::Child),
            _ => None,
        }
    }
}

impl fmt::Display for CertKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why an identity is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityError {
    /// The role set is empty.
    #[error("identity has no roles")]
    NoRoles,
    /// The role set mixes trust domains (TD1).
    #[error("identity mixes trust domains (TD1)")]
    MixedDomains,
    /// The declared domain does not match the roles' domain (TD2: classification is by role).
    #[error("declared domain {declared} does not match the roles' domain {actual}")]
    DomainMismatch {
        /// Domain the caller or certificate declared.
        declared: TrustDomain,
        /// Domain of the roles.
        actual: TrustDomain,
    },
    /// The URI is malformed.
    #[error("malformed identity URI: {0}")]
    Malformed(&'static str),
}

impl From<RoleSetError> for IdentityError {
    fn from(e: RoleSetError) -> Self {
        match e {
            RoleSetError::Empty => IdentityError::NoRoles,
            RoleSetError::MixedDomains => IdentityError::MixedDomains,
        }
    }
}

/// `(world, node, roles, domain, kind)` of one certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeIdentity {
    world: WorldId,
    node: NodeId,
    roles: RoleSet,
    domain: TrustDomain,
    kind: CertKind,
}

impl NodeIdentity {
    /// Builds an identity; the domain is derived from the roles (TD2) and a mixed or empty set is refused (TD1).
    pub fn new(
        world: WorldId,
        node: NodeId,
        roles: RoleSet,
        kind: CertKind,
    ) -> Result<Self, IdentityError> {
        let domain = roles.domain()?;
        Ok(Self {
            world,
            node,
            roles,
            domain,
            kind,
        })
    }

    /// Like [`NodeIdentity::new`] but also checks a declared domain (`vn cluster enroll --roles --domain`, B11).
    pub fn with_declared_domain(
        world: WorldId,
        node: NodeId,
        roles: RoleSet,
        declared: TrustDomain,
        kind: CertKind,
    ) -> Result<Self, IdentityError> {
        let id = Self::new(world, node, roles, kind)?;
        if id.domain != declared {
            return Err(IdentityError::DomainMismatch {
                declared,
                actual: id.domain,
            });
        }
        Ok(id)
    }

    /// The world.
    pub const fn world(&self) -> WorldId {
        self.world
    }
    /// The node id (allocated by the cell manager, §2.5).
    pub const fn node(&self) -> NodeId {
        self.node
    }
    /// The roles.
    pub const fn roles(&self) -> RoleSet {
        self.roles
    }
    /// The trust domain (always the roles' single domain).
    pub const fn domain(&self) -> TrustDomain {
        self.domain
    }
    /// Node or child certificate.
    pub const fn kind(&self) -> CertKind {
        self.kind
    }

    /// The canonical URI (see the module docs).
    pub fn to_uri(&self) -> String {
        let mut s = String::with_capacity(96);
        s.push_str(URI_PREFIX);
        // Writing to a String cannot fail.
        let _ = write!(
            s,
            "{:016x}:{}:{}:{}:",
            self.world.get(),
            self.node.get(),
            self.kind.as_str(),
            self.domain.as_str()
        );
        let mut first = true;
        for role in self.roles.iter() {
            if !first {
                s.push(',');
            }
            first = false;
            s.push_str(role.as_str());
        }
        s
    }

    /// Parses a canonical identity URI. Total and strict: non-canonical spellings are refused.
    pub fn from_uri(uri: &str) -> Result<Self, IdentityError> {
        if uri.len() > MAX_URI_LEN {
            return Err(IdentityError::Malformed("too long"));
        }
        let rest = uri
            .strip_prefix(URI_PREFIX)
            .ok_or(IdentityError::Malformed("prefix"))?;
        let mut fields = rest.split(':');
        let world = fields
            .next()
            .ok_or(IdentityError::Malformed("world missing"))?;
        let node = fields
            .next()
            .ok_or(IdentityError::Malformed("node missing"))?;
        let kind = fields
            .next()
            .ok_or(IdentityError::Malformed("kind missing"))?;
        let domain = fields
            .next()
            .ok_or(IdentityError::Malformed("domain missing"))?;
        let roles = fields
            .next()
            .ok_or(IdentityError::Malformed("roles missing"))?;
        if fields.next().is_some() {
            return Err(IdentityError::Malformed("extra field"));
        }

        let world = parse_world_hex(world)?;
        let node = parse_node_decimal(node)?;
        let kind = CertKind::parse(kind).ok_or(IdentityError::Malformed("kind"))?;
        let declared = parse_domain(domain).ok_or(IdentityError::Malformed("domain"))?;

        let mut set = RoleSet::EMPTY;
        let mut last: Option<Role> = None;
        for name in roles.split(',') {
            let role: Role = name
                .parse()
                .map_err(|_| IdentityError::Malformed("unknown role"))?;
            if last.is_some_and(|prev| prev >= role) {
                return Err(IdentityError::Malformed("roles not canonical"));
            }
            last = Some(role);
            set = set.with(role);
        }
        Self::with_declared_domain(WorldId::new(world), NodeId::new(node), set, declared, kind)
    }
}

impl fmt::Display for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri())
    }
}

fn parse_domain(s: &str) -> Option<TrustDomain> {
    match s {
        "core" => Some(TrustDomain::Core),
        "edge" => Some(TrustDomain::Edge),
        "script" => Some(TrustDomain::Script),
        _ => None,
    }
}

fn parse_world_hex(s: &str) -> Result<u64, IdentityError> {
    if s.len() != 16
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(IdentityError::Malformed(
            "world must be 16 lowercase hex digits",
        ));
    }
    u64::from_str_radix(s, 16).map_err(|_| IdentityError::Malformed("world"))
}

fn parse_node_decimal(s: &str) -> Result<u32, IdentityError> {
    let canonical = !s.is_empty()
        && s.len() <= 10
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if !canonical {
        return Err(IdentityError::Malformed("node must be canonical decimal"));
    }
    s.parse::<u32>()
        .map_err(|_| IdentityError::Malformed("node out of range"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn id(roles: &[Role], kind: CertKind) -> NodeIdentity {
        NodeIdentity::new(
            WorldId::new(0xdead_beef),
            NodeId::new(42),
            RoleSet::of(roles),
            kind,
        )
        .unwrap()
    }

    #[test]
    fn uri_round_trip_and_spelling() {
        let i = id(&[Role::Relay, Role::Gateway], CertKind::Child);
        assert_eq!(
            i.to_uri(),
            "vn:node:v1:00000000deadbeef:42:child:edge:relay,gateway"
        );
        assert_eq!(NodeIdentity::from_uri(&i.to_uri()), Ok(i));
        assert_eq!(i.domain(), TrustDomain::Edge);
    }

    #[test]
    fn td1_mixed_and_empty_refused() {
        let mixed = RoleSet::of(&[Role::Gateway, Role::CellWorker]);
        assert_eq!(
            NodeIdentity::new(WorldId::new(1), NodeId::new(1), mixed, CertKind::Node),
            Err(IdentityError::MixedDomains)
        );
        assert_eq!(
            NodeIdentity::new(
                WorldId::new(1),
                NodeId::new(1),
                RoleSet::EMPTY,
                CertKind::Node
            ),
            Err(IdentityError::NoRoles)
        );
    }

    #[test]
    fn td2_declared_domain_must_match_roles() {
        let r = NodeIdentity::with_declared_domain(
            WorldId::new(1),
            NodeId::new(1),
            RoleSet::single(Role::CellWorker),
            TrustDomain::Core,
            CertKind::Node,
        );
        assert!(matches!(r, Err(IdentityError::DomainMismatch { .. })));
        // A URI claiming core for a script role is refused the same way.
        assert!(
            NodeIdentity::from_uri("vn:node:v1:0000000000000001:1:node:core:cell-worker").is_err()
        );
    }

    #[test]
    fn non_canonical_uris_refused() {
        for bad in [
            "",
            "vn:node:v2:0000000000000001:1:node:core:ca",
            "vn:node:v1:0000000000000001:01:node:core:ca",
            "vn:node:v1:000000000000000A:1:node:core:ca",
            "vn:node:v1:1:1:node:core:ca",
            "vn:node:v1:0000000000000001:1:node:core:auth,ca",
            "vn:node:v1:0000000000000001:1:node:core:ca,ca",
            "vn:node:v1:0000000000000001:1:node:core:",
            "vn:node:v1:0000000000000001:1:node:core:ca:extra",
            "vn:node:v1:0000000000000001:4294967296:node:core:ca",
            "vn:node:v1:0000000000000001:1:spawn:core:ca",
            "vn:node:v1:0000000000000001:1:node:core:zone",
        ] {
            assert!(NodeIdentity::from_uri(bad).is_err(), "{bad:?}");
        }
        let long = format!("{URI_PREFIX}{}", "a".repeat(MAX_URI_LEN));
        assert!(NodeIdentity::from_uri(&long).is_err());
    }

    fn arb_single_domain_roles() -> impl Strategy<Value = RoleSet> {
        let edge = [
            Role::Relay,
            Role::Gateway,
            Role::Front,
            Role::Egress,
            Role::Assets,
            Role::Voice,
        ];
        let script = [Role::CellWorker, Role::Services, Role::PluginHost];
        let core = [
            Role::CellManager,
            Role::Ca,
            Role::Auth,
            Role::Store,
            Role::Mgmt,
        ];
        prop_oneof![
            proptest::sample::subsequence(edge.to_vec(), 1..=edge.len()),
            proptest::sample::subsequence(script.to_vec(), 1..=script.len()),
            proptest::sample::subsequence(core.to_vec(), 1..=core.len()),
        ]
        .prop_map(|v| RoleSet::of(&v))
    }

    proptest! {
        #[test]
        fn prop_round_trip(world in any::<u64>(), node in any::<u32>(), roles in arb_single_domain_roles(),
                           child in any::<bool>()) {
            let kind = if child { CertKind::Child } else { CertKind::Node };
            let i = NodeIdentity::new(WorldId::new(world), NodeId::new(node), roles, kind).unwrap();
            let uri = i.to_uri();
            prop_assert!(uri.len() <= MAX_URI_LEN);
            prop_assert_eq!(NodeIdentity::from_uri(&uri), Ok(i));
        }

        #[test]
        fn prop_parser_total_and_canonical(s in "\\PC{0,300}") {
            // Never panics; anything accepted re-serialises to exactly the input.
            if let Ok(i) = NodeIdentity::from_uri(&s) {
                prop_assert_eq!(i.to_uri(), s);
            }
        }

        #[test]
        fn prop_parser_near_misses(world in any::<u64>(), node in any::<u32>(), tail in "[a-z,:-]{0,40}") {
            let s = format!("{URI_PREFIX}{world:016x}:{node}:{tail}");
            if let Ok(i) = NodeIdentity::from_uri(&s) {
                prop_assert_eq!(i.to_uri(), s);
            }
        }
    }
}
