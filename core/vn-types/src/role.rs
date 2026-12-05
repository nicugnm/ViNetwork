// SPDX-License-Identifier: MIT OR Apache-2.0
//! Roles and trust domains (contracts rev 3 §3.1, TD1-TD5; ADR-0001 rev 4 §4 I5).
//!
//! Certificates carry `(world, node, roles, domain)`. A process never mixes domains (TD1) except in the dev profile
//! and the non-public opt-out, so [`RoleSet::domain`] refuses mixed sets; the dev-profile exception is the caller's
//! decision, never this type's.

use core::fmt;
use core::str::FromStr;

use crate::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

/// A trust domain (contracts §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustDomain {
    /// Keys, the CA, the store and the control plane; never parses internet input, never runs resource code.
    Core,
    /// Faces the internet; holds only its own keys.
    Edge,
    /// Runs resource code of any provenance and native plugins.
    Script,
}

impl TrustDomain {
    /// The certificate/config spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            TrustDomain::Core => "core",
            TrustDomain::Edge => "edge",
            TrustDomain::Script => "script",
        }
    }
    const fn to_u8(self) -> u8 {
        match self {
            TrustDomain::Core => 0,
            TrustDomain::Edge => 1,
            TrustDomain::Script => 2,
        }
    }
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(TrustDomain::Core),
            1 => Some(TrustDomain::Edge),
            2 => Some(TrustDomain::Script),
            _ => None,
        }
    }
}

impl fmt::Display for TrustDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A role (contracts §3.1 role table). Every role is a library crate; `vn-server` hosts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// `vn-relay`: public game UDP, stateless forwarding (edge).
    Relay,
    /// `vn-gateway`: netcode sessions, interest, encoding, wire ids, receipts (edge).
    Gateway,
    /// `vn-front`: internet HTTPS for `auth` and `assets` (edge, M2).
    Front,
    /// `vn-egress`: outbound broker for `http` and plugin grants (edge, M2).
    Egress,
    /// `vn-assets`: content-addressed bundles (edge, M2).
    Assets,
    /// `vn-voice`: proximity/radio SFU (edge, deferred).
    Voice,
    /// `vn-cell-worker`: authority for leased Cells (script).
    CellWorker,
    /// `vn-services`: resource service executors (script).
    Services,
    /// `vn-plugin-host`: native plugins (script, M3).
    PluginHost,
    /// `vn-cell-manager`: lease authority, placer, partition map, id blocks, `Resolve` (core).
    CellManager,
    /// `vn-ca`: intermediate CA, enrollment (core).
    Ca,
    /// `vn-auth`: identity, `/join`, tokens, sessions (core).
    Auth,
    /// `vn-store`: framework store, KV, backup/restore (core).
    Store,
    /// `vn-mgmt`: management API and metrics (core).
    Mgmt,
    /// `host`: per-host agent holding `secrets/host/` and the cluster listener (edge, ADR-0014 §D2).
    Host,
}

impl Role {
    /// Every role, in declaration order.
    pub const ALL: [Role; 15] = [
        Role::Relay,
        Role::Gateway,
        Role::Front,
        Role::Egress,
        Role::Assets,
        Role::Voice,
        Role::CellWorker,
        Role::Services,
        Role::PluginHost,
        Role::CellManager,
        Role::Ca,
        Role::Auth,
        Role::Store,
        Role::Mgmt,
        Role::Host,
    ];

    /// The role's trust domain (contracts §3.1). Classification is by role, never by signer (TD2).
    pub const fn domain(self) -> TrustDomain {
        match self {
            Role::Relay
            | Role::Gateway
            | Role::Front
            | Role::Egress
            | Role::Assets
            | Role::Voice
            | Role::Host => TrustDomain::Edge,
            Role::CellWorker | Role::Services | Role::PluginHost => TrustDomain::Script,
            Role::CellManager | Role::Ca | Role::Auth | Role::Store | Role::Mgmt => {
                TrustDomain::Core
            }
        }
    }

    /// The contract spelling (`cell-worker`, `plugin-host`, ...).
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Relay => "relay",
            Role::Gateway => "gateway",
            Role::Front => "front",
            Role::Egress => "egress",
            Role::Assets => "assets",
            Role::Voice => "voice",
            Role::CellWorker => "cell-worker",
            Role::Services => "services",
            Role::PluginHost => "plugin-host",
            Role::CellManager => "cell-manager",
            Role::Ca => "ca",
            Role::Auth => "auth",
            Role::Store => "store",
            Role::Mgmt => "mgmt",
            Role::Host => "host",
        }
    }

    const fn index(self) -> u8 {
        match self {
            Role::Relay => 0,
            Role::Gateway => 1,
            Role::Front => 2,
            Role::Egress => 3,
            Role::Assets => 4,
            Role::Voice => 5,
            Role::CellWorker => 6,
            Role::Services => 7,
            Role::PluginHost => 8,
            Role::CellManager => 9,
            Role::Ca => 10,
            Role::Auth => 11,
            Role::Store => 12,
            Role::Mgmt => 13,
            Role::Host => 14,
        }
    }

    const fn from_index(i: u8) -> Option<Self> {
        match i {
            0 => Some(Role::Relay),
            1 => Some(Role::Gateway),
            2 => Some(Role::Front),
            3 => Some(Role::Egress),
            4 => Some(Role::Assets),
            5 => Some(Role::Voice),
            6 => Some(Role::CellWorker),
            7 => Some(Role::Services),
            8 => Some(Role::PluginHost),
            9 => Some(Role::CellManager),
            10 => Some(Role::Ca),
            11 => Some(Role::Auth),
            12 => Some(Role::Store),
            13 => Some(Role::Mgmt),
            14 => Some(Role::Host),
            _ => None,
        }
    }

    const fn bit(self) -> u16 {
        1u16 << self.index()
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A role name was not recognised.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown role {0:?}")]
pub struct UnknownRole(pub String);

impl FromStr for Role {
    type Err = UnknownRole;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Role::ALL
            .into_iter()
            .find(|r| r.as_str() == s)
            .ok_or_else(|| UnknownRole(s.to_owned()))
    }
}

impl Encode for Role {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u8(self.index())
    }
}
impl<'de> Decode<'de> for Role {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Role::from_index(r.read_u8()?).ok_or(DecodeError::InvalidValue { what: "Role" })
    }
}
impl Encode for TrustDomain {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u8(self.to_u8())
    }
}
impl<'de> Decode<'de> for TrustDomain {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        TrustDomain::from_u8(r.read_u8()?).ok_or(DecodeError::InvalidValue {
            what: "TrustDomain",
        })
    }
}

/// Why a [`RoleSet`] has no single trust domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoleSetError {
    /// The set is empty.
    #[error("empty role set")]
    Empty,
    /// The set mixes trust domains (TD1).
    #[error("role set mixes trust domains")]
    MixedDomains,
}

/// A set of roles (bitset). Certificates and node configs carry one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RoleSet(u16);

impl RoleSet {
    /// The empty set.
    pub const EMPTY: RoleSet = RoleSet(0);
    const VALID_MASK: u16 = (1 << 15) - 1;

    /// A set of the given roles.
    pub const fn of(roles: &[Role]) -> Self {
        let mut bits = 0u16;
        let mut rest = roles;
        while let [first, tail @ ..] = rest {
            bits |= first.bit();
            rest = tail;
        }
        Self(bits)
    }
    /// A set with one role.
    pub const fn single(role: Role) -> Self {
        Self(role.bit())
    }
    /// Adds a role.
    pub const fn with(self, role: Role) -> Self {
        Self(self.0 | role.bit())
    }
    /// True if `role` is in the set.
    pub const fn contains(self, role: Role) -> bool {
        self.0 & role.bit() != 0
    }
    /// True if the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    /// Number of roles.
    pub const fn len(self) -> u32 {
        self.0.count_ones()
    }
    /// True if any role of `self` is in `other`.
    pub const fn intersects(self, other: RoleSet) -> bool {
        self.0 & other.0 != 0
    }
    /// True if every role in `self` is also in `other`.
    pub const fn is_subset_of(self, other: RoleSet) -> bool {
        (self.0 & !other.0) == 0
    }
    /// The roles, in declaration order.
    pub fn iter(self) -> impl Iterator<Item = Role> {
        Role::ALL.into_iter().filter(move |r| self.contains(*r))
    }
    /// The single trust domain of every role in the set (TD1), or why there is none.
    pub fn domain(self) -> Result<TrustDomain, RoleSetError> {
        let mut found: Option<TrustDomain> = None;
        for r in self.iter() {
            match found {
                None => found = Some(r.domain()),
                Some(d) if d != r.domain() => return Err(RoleSetError::MixedDomains),
                Some(_) => {}
            }
        }
        found.ok_or(RoleSetError::Empty)
    }
}

impl fmt::Debug for RoleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}
impl Encode for RoleSet {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u16(self.0)
    }
}
impl<'de> Decode<'de> for RoleSet {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let bits = r.read_u16()?;
        if bits & !Self::VALID_MASK != 0 {
            return Err(DecodeError::InvalidValue { what: "RoleSet" });
        }
        Ok(Self(bits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{decode_exact, encode_to_vec};

    #[test]
    fn domains_match_contract_table() {
        use TrustDomain::*;
        let expect = [
            (Role::Relay, Edge),
            (Role::Gateway, Edge),
            (Role::Front, Edge),
            (Role::Egress, Edge),
            (Role::Assets, Edge),
            (Role::Voice, Edge),
            (Role::CellWorker, Script),
            (Role::Services, Script),
            (Role::PluginHost, Script),
            (Role::CellManager, Core),
            (Role::Ca, Core),
            (Role::Auth, Core),
            (Role::Store, Core),
            (Role::Mgmt, Core),
            (Role::Host, Edge),
        ];
        for (role, domain) in expect {
            assert_eq!(role.domain(), domain, "{role}");
        }
    }

    #[test]
    fn names_round_trip() {
        for r in Role::ALL {
            assert_eq!(r.as_str().parse::<Role>(), Ok(r));
            assert_eq!(decode_exact::<Role>(&encode_to_vec(&r, 1).unwrap()), Ok(r));
        }
        assert!(
            "zone".parse::<Role>().is_err(),
            "retired name (contracts §4.4)"
        );
        assert!(decode_exact::<Role>(&[15]).is_err());
    }

    #[test]
    fn role_sets() {
        let edge = RoleSet::of(&[Role::Relay, Role::Gateway]);
        assert_eq!(edge.domain(), Ok(TrustDomain::Edge));
        assert_eq!(edge.len(), 2);
        assert!(edge.contains(Role::Gateway));
        assert!(!edge.contains(Role::Auth));
        assert_eq!(
            edge.with(Role::CellWorker).domain(),
            Err(RoleSetError::MixedDomains)
        );
        assert_eq!(RoleSet::EMPTY.domain(), Err(RoleSetError::Empty));
        assert!(edge.intersects(RoleSet::single(Role::Relay)));
        let enc = encode_to_vec(&edge, 2).unwrap();
        assert_eq!(decode_exact::<RoleSet>(&enc), Ok(edge));
        assert!(decode_exact::<RoleSet>(&0x8000u16.to_le_bytes()).is_err());
        assert_eq!(format!("{edge:?}"), "{Relay, Gateway}");
    }
}
