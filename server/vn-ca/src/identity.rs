// SPDX-License-Identifier: MIT OR Apache-2.0
//! The identity a ViNetwork certificate carries: `(world, node, roles, domain)` plus whether it is a long-lived node
//! certificate or a per-spawn child certificate (contracts rev 3 §3.1 "certificates carry (world, node, roles,
//! domain)", §3.3 B11, §5.7 key table).
//!
//! **One profile (wave 2).** The identity travels as exactly one URI subject alternative name in the profile every
//! bus receiver parses (`vn_bus::identity`, the contract between `vn-ca` and the bus):
//!
//! ```text
//! vn://<world: 16 lowercase hex>/node/<node: decimal u32>/<domain: core|edge|script>/<role>[+<role>...]
//! ```
//!
//! e.g. `vn://00000000deadbeef/node/42/edge/relay+gateway`, roles in `vn_types::Role::ALL` order without duplicates.
//! The certificate kind is not part of the bus identity (a receiver authorizes by world, node, roles and domain);
//! it is carried in the subject common name `vn <node|child> <node>` and checked against the URI's NodeId by
//! [`crate::verify`]. A URI SAN is used instead of a private X.509 extension so no OID has to be allocated
//! `[INVENTED]` choice; generic TLS verifiers (rustls-webpki) ignore it.
//!
//! Parsing is strict and total: every input either yields a canonical identity whose [`NodeIdentity::to_uri`]
//! reproduces the input byte for byte, or an [`IdentityError`]. Mixed-domain role sets are refused (TD1: the dev
//! profile's single process uses the in-process bus and needs no certificate).

use core::fmt;

use vn_types::{NodeId, RoleSet, RoleSetError, TrustDomain, WorldId};

/// Prefix of every ViNetwork identity URI (the `vn_bus::identity` profile).
pub const URI_PREFIX: &str = "vn://";
/// Longest identity URI accepted (the bus's `MAX_IDENTITY_URI_LEN`).
pub const MAX_URI_LEN: usize = vn_bus::identity::MAX_IDENTITY_URI_LEN;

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

    /// Parses a URI or common-name spelling.
    pub fn parse(s: &str) -> Option<Self> {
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

    /// The bus identity of this certificate (`vn_bus::PeerIdentity`, without the kind).
    pub fn peer(&self) -> Result<vn_bus::PeerIdentity, IdentityError> {
        vn_bus::PeerIdentity::new(self.world, self.node, self.roles, self.domain)
            .map_err(|_| IdentityError::MixedDomains)
    }

    /// The canonical URI (see the module docs): byte-identical to `vn_bus::PeerIdentity::to_uri`.
    pub fn to_uri(&self) -> String {
        let mut roles = String::with_capacity(64);
        for (i, role) in self.roles.iter().enumerate() {
            if i > 0 {
                roles.push('+');
            }
            roles.push_str(role.as_str());
        }
        format!(
            "{URI_PREFIX}{:016x}/node/{}/{}/{}",
            self.world.get(),
            self.node.get(),
            self.domain.as_str(),
            roles
        )
    }

    /// The subject common name carrying the kind: `vn <kind> <node>`.
    pub fn common_name(&self) -> String {
        format!("vn {} {}", self.kind, self.node.get())
    }

    /// Parses a canonical identity URI (the bus profile) for a certificate of `kind`. Total and strict:
    /// non-canonical spellings are refused (the bus parser re-renders and compares).
    pub fn from_uri(uri: &str, kind: CertKind) -> Result<Self, IdentityError> {
        let peer = vn_bus::PeerIdentity::from_uri(uri).map_err(|e| match e {
            vn_bus::IdentityError::NoRoles => IdentityError::NoRoles,
            vn_bus::IdentityError::DomainMismatch { .. } => IdentityError::Malformed("domain"),
            _ => IdentityError::Malformed("not a canonical vn:// identity"),
        })?;
        Self::with_declared_domain(peer.world(), peer.node(), peer.roles(), peer.domain(), kind)
    }

    /// Parses the kind from a subject common name `vn <kind> <node>`, which must name this identity's node.
    pub fn kind_from_common_name(cn: &str, node: NodeId) -> Result<CertKind, IdentityError> {
        let mut parts = cn.split(' ');
        let (Some("vn"), Some(kind), Some(n), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(IdentityError::Malformed("common name"));
        };
        let kind = CertKind::parse(kind).ok_or(IdentityError::Malformed("kind"))?;
        if n != node.get().to_string() {
            return Err(IdentityError::Malformed("common name names another node"));
        }
        Ok(kind)
    }
}

impl fmt::Display for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use vn_types::Role;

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
            "vn://00000000deadbeef/node/42/edge/relay+gateway"
        );
        assert_eq!(NodeIdentity::from_uri(&i.to_uri(), CertKind::Child), Ok(i));
        assert_eq!(i.domain(), TrustDomain::Edge);
        assert_eq!(i.common_name(), "vn child 42");
        assert_eq!(
            NodeIdentity::kind_from_common_name(&i.common_name(), i.node()),
            Ok(CertKind::Child)
        );
        // The bus renders and parses the same bytes (one profile, B6/B11).
        let peer = i.peer().unwrap();
        assert_eq!(peer.to_uri(), i.to_uri());
        assert_eq!(vn_bus::PeerIdentity::from_uri(&i.to_uri()), Ok(peer));
    }

    #[test]
    fn common_name_must_name_the_node_and_a_kind() {
        let n = NodeId::new(42);
        for bad in [
            "",
            "vn",
            "vn child",
            "vn spawn 42",
            "vn child 43",
            "vn child 042",
            "vn child 42 x",
        ] {
            assert!(
                NodeIdentity::kind_from_common_name(bad, n).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(
            NodeIdentity::kind_from_common_name("vn node 42", n),
            Ok(CertKind::Node)
        );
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
            NodeIdentity::from_uri(
                "vn://0000000000000001/node/1/core/cell-worker",
                CertKind::Node
            )
            .is_err()
        );
    }

    #[test]
    fn non_canonical_uris_refused() {
        for bad in [
            "",
            "vn:node:v1:0000000000000001:1:node:core:ca",
            "vn://0000000000000001/node/01/core/ca",
            "vn://000000000000000A/node/1/core/ca",
            "vn://1/node/1/core/ca",
            "vn://0000000000000001/node/1/core/auth+ca",
            "vn://0000000000000001/node/1/core/ca+ca",
            "vn://0000000000000001/node/1/core/",
            "vn://0000000000000001/node/1/core/ca/extra",
            "vn://0000000000000001/node/4294967296/core/ca",
            "vn://0000000000000001/child/1/core/ca",
            "vn://0000000000000001/node/1/core/zone",
        ] {
            assert!(
                NodeIdentity::from_uri(bad, CertKind::Node).is_err(),
                "{bad:?}"
            );
        }
        let long = format!("{URI_PREFIX}{}", "a".repeat(MAX_URI_LEN));
        assert!(NodeIdentity::from_uri(&long, CertKind::Node).is_err());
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
            prop_assert_eq!(NodeIdentity::from_uri(&uri, kind), Ok(i));
            prop_assert_eq!(i.peer().unwrap().to_uri(), uri);
        }

        #[test]
        fn prop_parser_total_and_canonical(s in "\\PC{0,300}") {
            // Never panics; anything accepted re-serialises to exactly the input.
            if let Ok(i) = NodeIdentity::from_uri(&s, CertKind::Node) {
                prop_assert_eq!(i.to_uri(), s);
            }
        }

        #[test]
        fn prop_parser_near_misses(world in any::<u64>(), node in any::<u32>(), tail in "[a-z+/-]{0,40}") {
            let s = format!("{URI_PREFIX}{world:016x}/node/{node}/{tail}");
            if let Ok(i) = NodeIdentity::from_uri(&s, CertKind::Child) {
                prop_assert_eq!(i.to_uri(), s);
            }
        }
    }
}
