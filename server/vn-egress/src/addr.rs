// SPDX-License-Identifier: MIT OR Apache-2.0
//! Address classes and the SSRF address rule (contracts §5.12 `http`; threat model T-23, FZ-20).
//!
//! `egress` checks **every resolved address** (and every IP literal) before it connects, and connects only to an
//! address it checked (the "pinned" address; [`crate::broker`]). The rule is an allow rule, not a deny list:
//!
//! - IPv4 is allowed only outside every special-purpose block below; IPv6 only inside global unicast `2000::/3` and
//!   outside its special-purpose blocks. Anything new or unlisted is therefore refused.
//! - Embedded-IPv4 forms are refused outright, never "unwrapped": `::ffff:0:0/96` (mapped), `::ffff:0:0:0/96`
//!   (translated), `::/96` (compatible), `64:ff9b::/96` and `64:ff9b:1::/48` (NAT64), `2002::/16` (6to4),
//!   `2001::/32` (Teredo). A resolver never needs them to reach a public IPv4 service; refusing them closes the
//!   whole "private v4 behind a v6 spelling" class.
//! - Cloud metadata endpoints are named explicitly, including the one that sits in public space (`168.63.129.16`).
//! - Operators add the cluster's and the store's own addresses (any CIDR) as [`AddressRule::extra_denied`].
//! - Plugins MAY reach approved private destinations (contracts §5.12): only the [`AddrClass::Private`],
//!   [`AddrClass::SharedCgnat`] and [`AddrClass::UniqueLocal`] classes open with an approval, loopback only with
//!   its own approval; link-local, metadata, multicast, mapped and reserved forms never open.
//!
//! Block sources: the IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890 and successors)
//! `[CONFIRMED](https://www.iana.org/assignments/iana-ipv4-special-registry/,
//! https://www.iana.org/assignments/iana-ipv6-special-registry/, 2026-11-29)`. Metadata endpoint addresses are the
//! providers' published values `[ASSUMED]` (no provider is special-cased in behaviour, D3; they are only refused).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// The class of an address, for the SSRF rule and for security events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddrClass {
    /// Globally routable unicast: the only class open to resources.
    Public,
    /// `0.0.0.0/8`, `::/128`.
    Unspecified,
    /// `127.0.0.0/8`, `::1`.
    Loopback,
    /// RFC 1918 `10/8`, `172.16/12`, `192.168/16`.
    Private,
    /// `100.64.0.0/10` (carrier-grade NAT, RFC 6598).
    SharedCgnat,
    /// `169.254.0.0/16`, `fe80::/10`.
    LinkLocal,
    /// A cloud instance-metadata endpoint.
    Metadata,
    /// `224.0.0.0/4`, `ff00::/8`.
    Multicast,
    /// `255.255.255.255`.
    Broadcast,
    /// `192.0.2/24`, `198.51.100/24`, `203.0.113/24`, `2001:db8::/32`, `3fff::/20`.
    Documentation,
    /// `198.18.0.0/15`.
    Benchmark,
    /// `192.0.0.0/24`, `2001::/23` (except Teredo): IETF protocol assignments.
    ProtocolAssignment,
    /// `240.0.0.0/4`, `192.88.99.0/24`, IPv6 outside `2000::/3`.
    Reserved,
    /// `::ffff:0:0/96` and `::ffff:0:0:0/96`.
    Ipv4Mapped,
    /// `::/96` (deprecated IPv4-compatible).
    Ipv4Compatible,
    /// `64:ff9b::/96`, `64:ff9b:1::/48`.
    Nat64,
    /// `2002::/16`.
    SixToFour,
    /// `2001::/32`.
    Teredo,
    /// `fc00::/7`.
    UniqueLocal,
    /// `fec0::/10` (deprecated site-local).
    SiteLocal,
    /// `100::/64`.
    Discard,
    /// An operator-configured block (cluster, store or any other address of the site).
    ExtraDenied,
}

impl AddrClass {
    /// Stable lower-case name (security events, logs).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Unspecified => "unspecified",
            Self::Loopback => "loopback",
            Self::Private => "private",
            Self::SharedCgnat => "shared-cgnat",
            Self::LinkLocal => "link-local",
            Self::Metadata => "metadata",
            Self::Multicast => "multicast",
            Self::Broadcast => "broadcast",
            Self::Documentation => "documentation",
            Self::Benchmark => "benchmark",
            Self::ProtocolAssignment => "protocol-assignment",
            Self::Reserved => "reserved",
            Self::Ipv4Mapped => "ipv4-mapped",
            Self::Ipv4Compatible => "ipv4-compatible",
            Self::Nat64 => "nat64",
            Self::SixToFour => "6to4",
            Self::Teredo => "teredo",
            Self::UniqueLocal => "unique-local",
            Self::SiteLocal => "site-local",
            Self::Discard => "discard",
            Self::ExtraDenied => "operator-denied",
        }
    }

    /// True for the classes an approved plugin destination may open (contracts §5.12 "approved private").
    pub const fn is_approvable_private(self) -> bool {
        matches!(self, Self::Private | Self::SharedCgnat | Self::UniqueLocal)
    }
}

impl fmt::Display for AddrClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata endpoints refused by name (see the module docs).
const METADATA_V4: [Ipv4Addr; 4] = [
    Ipv4Addr::new(169, 254, 169, 254), // common link-local metadata address
    Ipv4Addr::new(169, 254, 170, 2),   // container task metadata
    Ipv4Addr::new(168, 63, 129, 16),   // platform wire server in public space
    Ipv4Addr::new(100, 100, 100, 200), // metadata address in shared space
];
const METADATA_V6: [Ipv6Addr; 1] = [Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)];

const fn v4_in(ip: u32, net: u32, prefix: u32) -> bool {
    // prefix 0 → shift by 32 → `None` → mask 0 (everything matches).
    let mask = match u32::MAX.checked_shl(32u32.saturating_sub(prefix)) {
        Some(m) => m,
        None => 0,
    };
    ip & mask == net & mask
}

const fn v6_in(ip: u128, net: u128, prefix: u32) -> bool {
    let mask = match u128::MAX.checked_shl(128u32.saturating_sub(prefix)) {
        Some(m) => m,
        None => 0,
    };
    ip & mask == net & mask
}

/// Classifies an IPv4 address.
pub fn classify_v4(ip: Ipv4Addr) -> AddrClass {
    if METADATA_V4.contains(&ip) {
        return AddrClass::Metadata;
    }
    let n = u32::from(ip);
    // Order matters only where blocks nest (none of these overlap except via the metadata list above).
    const TABLE: &[(u32, u32, AddrClass)] = &[
        (0x0000_0000, 8, AddrClass::Unspecified),  // 0.0.0.0/8
        (0x0A00_0000, 8, AddrClass::Private),      // 10.0.0.0/8
        (0x6440_0000, 10, AddrClass::SharedCgnat), // 100.64.0.0/10
        (0x7F00_0000, 8, AddrClass::Loopback),     // 127.0.0.0/8
        (0xA9FE_0000, 16, AddrClass::LinkLocal),   // 169.254.0.0/16
        (0xAC10_0000, 12, AddrClass::Private),     // 172.16.0.0/12
        (0xC000_0000, 24, AddrClass::ProtocolAssignment), // 192.0.0.0/24
        (0xC000_0200, 24, AddrClass::Documentation), // 192.0.2.0/24
        (0xC058_6300, 24, AddrClass::Reserved),    // 192.88.99.0/24 (6to4 relay anycast)
        (0xC0A8_0000, 16, AddrClass::Private),     // 192.168.0.0/16
        (0xC612_0000, 15, AddrClass::Benchmark),   // 198.18.0.0/15
        (0xC633_6400, 24, AddrClass::Documentation), // 198.51.100.0/24
        (0xCB00_7100, 24, AddrClass::Documentation), // 203.0.113.0/24
        (0xE000_0000, 4, AddrClass::Multicast),    // 224.0.0.0/4
        (0xFFFF_FFFF, 32, AddrClass::Broadcast),   // 255.255.255.255/32
        (0xF000_0000, 4, AddrClass::Reserved),     // 240.0.0.0/4
    ];
    for &(net, prefix, class) in TABLE {
        if v4_in(n, net, prefix) {
            return class;
        }
    }
    AddrClass::Public
}

/// Classifies an IPv6 address. Embedded IPv4 forms are classified as their wrapper, never unwrapped.
pub fn classify_v6(ip: Ipv6Addr) -> AddrClass {
    if METADATA_V6.contains(&ip) {
        return AddrClass::Metadata;
    }
    let n = u128::from(ip);
    if n == 0 {
        return AddrClass::Unspecified;
    }
    if n == 1 {
        return AddrClass::Loopback;
    }
    const TABLE: &[(u128, u32, AddrClass)] = &[
        (
            0x0000_0000_0000_0000_0000_ffff_0000_0000,
            96,
            AddrClass::Ipv4Mapped,
        ), // ::ffff:0:0/96
        (
            0x0000_0000_0000_0000_ffff_0000_0000_0000,
            96,
            AddrClass::Ipv4Mapped,
        ), // ::ffff:0:0:0/96 (translated)
        (
            0x0000_0000_0000_0000_0000_0000_0000_0000,
            96,
            AddrClass::Ipv4Compatible,
        ), // ::/96
        (
            0x0064_ff9b_0000_0000_0000_0000_0000_0000,
            96,
            AddrClass::Nat64,
        ), // 64:ff9b::/96
        (
            0x0064_ff9b_0001_0000_0000_0000_0000_0000,
            48,
            AddrClass::Nat64,
        ), // 64:ff9b:1::/48
        (
            0x0100_0000_0000_0000_0000_0000_0000_0000,
            64,
            AddrClass::Discard,
        ), // 100::/64
        (
            0x2001_0000_0000_0000_0000_0000_0000_0000,
            32,
            AddrClass::Teredo,
        ), // 2001::/32
        (
            0x2001_0db8_0000_0000_0000_0000_0000_0000,
            32,
            AddrClass::Documentation,
        ), // 2001:db8::/32
        (
            0x2001_0000_0000_0000_0000_0000_0000_0000,
            23,
            AddrClass::ProtocolAssignment,
        ), // 2001::/23
        (
            0x2002_0000_0000_0000_0000_0000_0000_0000,
            16,
            AddrClass::SixToFour,
        ), // 2002::/16
        (
            0x3fff_0000_0000_0000_0000_0000_0000_0000,
            20,
            AddrClass::Documentation,
        ), // 3fff::/20
        (
            0xfc00_0000_0000_0000_0000_0000_0000_0000,
            7,
            AddrClass::UniqueLocal,
        ), // fc00::/7
        (
            0xfe80_0000_0000_0000_0000_0000_0000_0000,
            10,
            AddrClass::LinkLocal,
        ), // fe80::/10
        (
            0xfec0_0000_0000_0000_0000_0000_0000_0000,
            10,
            AddrClass::SiteLocal,
        ), // fec0::/10
        (
            0xff00_0000_0000_0000_0000_0000_0000_0000,
            8,
            AddrClass::Multicast,
        ), // ff00::/8
    ];
    for &(net, prefix, class) in TABLE {
        if v6_in(n, net, prefix) {
            return class;
        }
    }
    if v6_in(n, 0x2000_0000_0000_0000_0000_0000_0000_0000, 3) {
        AddrClass::Public
    } else {
        AddrClass::Reserved
    }
}

/// Classifies any address.
pub fn classify(ip: IpAddr) -> AddrClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

/// An IPv4 or IPv6 CIDR block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

/// A CIDR string did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid CIDR block {0:?}")]
pub struct CidrError(pub String);

impl Cidr {
    /// A block; `prefix` must not exceed the address width.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(Self { addr, prefix })
    }
    /// A single address.
    pub fn host(addr: IpAddr) -> Self {
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        Self { addr, prefix }
    }
    /// True if `ip` lies in the block. IPv4 blocks never match IPv6 addresses (mapped forms are refused anyway).
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                v4_in(u32::from(ip), u32::from(net), u32::from(self.prefix))
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                v6_in(u128::from(ip), u128::from(net), u32::from(self.prefix))
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = CidrError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || CidrError(s.chars().take(64).collect());
        match s.split_once('/') {
            None => s.parse::<IpAddr>().map(Self::host).map_err(|_| err()),
            Some((a, p)) => {
                let addr = a.parse::<IpAddr>().map_err(|_| err())?;
                if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(err());
                }
                let prefix = p.parse::<u8>().map_err(|_| err())?;
                Self::new(addr, prefix).ok_or_else(err)
            }
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// What a destination's grant opens beyond public addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Approval {
    /// Private, shared (CGNAT) and unique-local addresses (plugins only, contracts §5.12).
    pub private: bool,
    /// Loopback (plugins only; e.g. an owner database on the same host).
    pub loopback: bool,
}

/// The address rule of one world: the fixed classes plus the operator's extra blocks.
#[derive(Debug, Clone, Default)]
pub struct AddressRule {
    /// Cluster, store and other site addresses that are never reachable through `egress` (contracts §5.12
    /// "cluster and store addresses refused"), even when an approval would open their class.
    pub extra_denied: Vec<Cidr>,
}

impl AddressRule {
    /// Checks one address. `Ok` means `egress` may connect to it under `approval`.
    pub fn check(&self, ip: IpAddr, approval: Approval) -> Result<(), AddrClass> {
        if self.extra_denied.iter().any(|c| c.contains(ip)) {
            return Err(AddrClass::ExtraDenied);
        }
        let class = classify(ip);
        match class {
            AddrClass::Public => Ok(()),
            c if c.is_approvable_private() && approval.private => Ok(()),
            AddrClass::Loopback if approval.loopback => Ok(()),
            c => Err(c),
        }
    }

    /// Checks a whole DNS answer **strictly**: one refused address refuses the answer (a mixed public/private
    /// answer is a rebinding signature `[INVENTED]` policy). Returns the de-duplicated addresses in answer order.
    pub fn check_answer(
        &self,
        answer: &[IpAddr],
        approval: Approval,
    ) -> Result<Vec<IpAddr>, (IpAddr, AddrClass)> {
        let mut out: Vec<IpAddr> = Vec::with_capacity(answer.len());
        for &ip in answer {
            self.check(ip, approval).map_err(|c| (ip, c))?;
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> AddrClass {
        classify(s.parse().unwrap())
    }

    #[test]
    fn ipv4_classes() {
        assert_eq!(v4("8.8.8.8"), AddrClass::Public);
        assert_eq!(v4("1.1.1.1"), AddrClass::Public);
        assert_eq!(v4("0.0.0.0"), AddrClass::Unspecified);
        assert_eq!(v4("0.1.2.3"), AddrClass::Unspecified);
        assert_eq!(v4("127.0.0.1"), AddrClass::Loopback);
        assert_eq!(v4("127.255.255.254"), AddrClass::Loopback);
        assert_eq!(v4("10.1.2.3"), AddrClass::Private);
        assert_eq!(v4("172.16.0.1"), AddrClass::Private);
        assert_eq!(v4("172.31.255.255"), AddrClass::Private);
        assert_eq!(v4("172.32.0.1"), AddrClass::Public);
        assert_eq!(v4("192.168.1.1"), AddrClass::Private);
        assert_eq!(v4("100.64.0.1"), AddrClass::SharedCgnat);
        assert_eq!(v4("100.128.0.1"), AddrClass::Public);
        assert_eq!(v4("169.254.169.254"), AddrClass::Metadata);
        assert_eq!(v4("169.254.1.1"), AddrClass::LinkLocal);
        assert_eq!(v4("168.63.129.16"), AddrClass::Metadata);
        assert_eq!(v4("100.100.100.200"), AddrClass::Metadata);
        assert_eq!(v4("224.0.0.1"), AddrClass::Multicast);
        assert_eq!(v4("239.255.255.250"), AddrClass::Multicast);
        assert_eq!(v4("255.255.255.255"), AddrClass::Broadcast);
        assert_eq!(v4("240.0.0.1"), AddrClass::Reserved);
        assert_eq!(v4("192.0.0.170"), AddrClass::ProtocolAssignment);
        assert_eq!(v4("192.0.2.1"), AddrClass::Documentation);
        assert_eq!(v4("198.51.100.7"), AddrClass::Documentation);
        assert_eq!(v4("203.0.113.9"), AddrClass::Documentation);
        assert_eq!(v4("198.18.0.1"), AddrClass::Benchmark);
        assert_eq!(v4("198.19.255.255"), AddrClass::Benchmark);
        assert_eq!(v4("192.88.99.1"), AddrClass::Reserved);
    }

    #[test]
    fn ipv6_classes() {
        let c = |s: &str| classify(s.parse::<IpAddr>().unwrap());
        assert_eq!(c("2606:4700:4700::1111"), AddrClass::Public);
        assert_eq!(c("::"), AddrClass::Unspecified);
        assert_eq!(c("::1"), AddrClass::Loopback);
        assert_eq!(c("::ffff:127.0.0.1"), AddrClass::Ipv4Mapped);
        assert_eq!(c("::ffff:8.8.8.8"), AddrClass::Ipv4Mapped);
        assert_eq!(c("::ffff:0:7f00:1"), AddrClass::Ipv4Mapped);
        assert_eq!(c("::127.0.0.1"), AddrClass::Ipv4Compatible);
        assert_eq!(c("64:ff9b::7f00:1"), AddrClass::Nat64);
        assert_eq!(c("64:ff9b::a9fe:a9fe"), AddrClass::Nat64);
        assert_eq!(c("64:ff9b:1::1"), AddrClass::Nat64);
        assert_eq!(c("2002:7f00:1::"), AddrClass::SixToFour);
        assert_eq!(c("2001:0:4136:e378:8000:63bf:3fff:fdd2"), AddrClass::Teredo);
        assert_eq!(c("2001:db8::1"), AddrClass::Documentation);
        assert_eq!(c("3fff::1"), AddrClass::Documentation);
        assert_eq!(c("2001:2::1"), AddrClass::ProtocolAssignment);
        assert_eq!(c("fd00:ec2::254"), AddrClass::Metadata);
        assert_eq!(c("fd12:3456::1"), AddrClass::UniqueLocal);
        assert_eq!(c("fe80::1"), AddrClass::LinkLocal);
        assert_eq!(c("fec0::1"), AddrClass::SiteLocal);
        assert_eq!(c("ff02::1"), AddrClass::Multicast);
        assert_eq!(c("100::1"), AddrClass::Discard);
        assert_eq!(c("5f00::1"), AddrClass::Reserved);
        assert_eq!(c("4000::1"), AddrClass::Reserved);
    }

    #[test]
    fn approvals_open_only_their_classes() {
        let rule = AddressRule::default();
        let none = Approval::default();
        let private = Approval {
            private: true,
            loopback: false,
        };
        let all = Approval {
            private: true,
            loopback: true,
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(rule.check(ip("10.0.0.1"), none).is_err());
        assert!(rule.check(ip("10.0.0.1"), private).is_ok());
        assert!(rule.check(ip("fd12::1"), private).is_ok());
        assert!(rule.check(ip("127.0.0.1"), private).is_err());
        assert!(rule.check(ip("127.0.0.1"), all).is_ok());
        for never in [
            "169.254.169.254",
            "169.254.1.1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "224.0.0.1",
            "0.0.0.0",
            "::",
            "fd00:ec2::254",
        ] {
            assert!(rule.check(ip(never), all).is_err(), "{never} opened");
        }
    }

    #[test]
    fn extra_denied_beats_approvals_and_public() {
        let rule = AddressRule {
            extra_denied: vec![
                "93.184.0.0/16".parse().unwrap(),
                "10.9.0.0/16".parse().unwrap(),
            ],
        };
        let all = Approval {
            private: true,
            loopback: true,
        };
        assert_eq!(
            rule.check("93.184.215.14".parse().unwrap(), Approval::default()),
            Err(AddrClass::ExtraDenied)
        );
        assert_eq!(
            rule.check("10.9.1.1".parse().unwrap(), all),
            Err(AddrClass::ExtraDenied)
        );
        assert!(rule.check("10.8.1.1".parse().unwrap(), all).is_ok());
    }

    #[test]
    fn strict_answer_refuses_mixed() {
        let rule = AddressRule::default();
        let a = ["8.8.8.8".parse().unwrap(), "127.0.0.1".parse().unwrap()];
        assert_eq!(
            rule.check_answer(&a, Approval::default()),
            Err(("127.0.0.1".parse().unwrap(), AddrClass::Loopback))
        );
        let b = ["8.8.8.8".parse().unwrap(), "8.8.8.8".parse().unwrap()];
        assert_eq!(rule.check_answer(&b, Approval::default()).unwrap().len(), 1);
    }

    #[test]
    fn cidr_parse() {
        assert!("10.0.0.0/8".parse::<Cidr>().is_ok());
        assert!("::1".parse::<Cidr>().is_ok());
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("10.0.0.0/+8".parse::<Cidr>().is_err());
        assert!("10.0.0.0/".parse::<Cidr>().is_err());
        assert!("::/129".parse::<Cidr>().is_err());
        let c: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(c.contains("1.2.3.4".parse().unwrap()));
        assert!(!c.contains("::1".parse().unwrap()));
    }
}
