// SPDX-License-Identifier: MIT OR Apache-2.0
//! `<world>/deploy.toml`: how the internet reaches this world, as the operator describes it. `vn doctor --exposure`
//! checks it against the world and the DNS zone exports it names; `vn-server` never reads it.
//!
//! [INVENTED] schema, format 1 (NEEDS network-architect: the relay pool configuration of M3 replaces the
//! `[[relay]]` part once relays read their own):
//!
//! ```toml
//! format = 1
//!
//! [site]
//! # Addresses at which the internet reaches this site's own hosts (the core host, a NAT's public address).
//! addresses = ["203.0.113.10"]
//!
//! [front]
//! domain = "join.example.org"        # the /join HTTPS name
//! certificates = "acme-dns-01"       # or "operator-pki" (contracts T11)
//! acme_account_uri = "https://acme.example/acct/1"   # the CAA accounturi to expect (RFC 8657)
//!
//! [egress]
//! via_relay = false                  # outbound HTTP leaves through a relay (M3) instead of the site address
//!
//! [dns]
//! zone_files = ["dns/example.org.zone"]   # RFC 1035 exports, relative to this file; read offline
//!
//! [[relay]]
//! id = "r1"
//! address = "198.51.100.7"           # an address, or address:port
//! pool = "main"                      # main | probation | reserve | web (contracts T6, T11)
//! ```

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The file name inside the world directory.
pub const FILE: &str = "deploy.toml";
/// The format this reader understands.
pub const FORMAT: u32 = 1;
/// Largest `deploy.toml` read (bytes).
const MAX_BYTES: u64 = 1 << 20;
/// Most relays and zone files.
const MAX_RELAYS: usize = 4096;
const MAX_ZONE_FILES: usize = 64;

/// A relay pool (contracts T6: main, probation, reserve; T11: web, disjoint from the others).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Pool {
    /// Game traffic.
    Main,
    /// New or low-reputation accounts.
    Probation,
    /// Replacements under attack.
    Reserve,
    /// TCP 443 passthrough to `front`; the only pool that may appear in DNS.
    Web,
}

impl Pool {
    /// Its spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Pool::Main => "main",
            Pool::Probation => "probation",
            Pool::Reserve => "reserve",
            Pool::Web => "web",
        }
    }
}

/// How `front` gets its certificate (contracts T11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Certificates {
    /// ACME with the DNS-01 challenge only; CAA must pin the account and the method.
    #[serde(rename = "acme-dns-01")]
    AcmeDns01,
    /// The operator's own PKI; no public CA should issue for the name.
    #[serde(rename = "operator-pki")]
    OperatorPki,
}

/// One relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relay {
    /// Operator's id.
    pub id: String,
    /// Its public address.
    pub ip: IpAddr,
    /// Its pool.
    pub pool: Pool,
}

/// The parsed file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Topology {
    /// Where it was read from.
    pub path: PathBuf,
    /// `[site] addresses`.
    pub site: Vec<IpAddr>,
    /// `[front] domain` (lower case, no trailing dot).
    pub front_domain: Option<String>,
    /// `[front] certificates`.
    pub certificates: Option<Certificates>,
    /// `[front] acme_account_uri`.
    pub acme_account_uri: Option<String>,
    /// `[egress] via_relay`.
    pub egress_via_relay: bool,
    /// `[dns] zone_files`, resolved against the file's directory.
    pub zone_files: Vec<PathBuf>,
    /// `[[relay]]`.
    pub relays: Vec<Relay>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    format: u32,
    #[serde(default)]
    site: RawSite,
    #[serde(default)]
    front: RawFront,
    #[serde(default)]
    egress: RawEgress,
    #[serde(default)]
    dns: RawDns,
    #[serde(default)]
    relay: Vec<RawRelay>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSite {
    #[serde(default)]
    addresses: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFront {
    domain: Option<String>,
    certificates: Option<Certificates>,
    acme_account_uri: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEgress {
    #[serde(default)]
    via_relay: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDns {
    #[serde(default)]
    zone_files: Vec<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRelay {
    id: String,
    address: String,
    pool: Pool,
}

/// Parses an address, or the address of `address:port`.
#[must_use]
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
}

/// A DNS name: lower case, no trailing dot, labels of 1-63 letters, digits and hyphens, at most 253 bytes.
pub fn normalize_domain(s: &str) -> Result<String, String> {
    let d = s.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(d)
    } else {
        Err(format!("{s:?} is not a DNS name"))
    }
}

impl Topology {
    /// Parses `text`; relative zone files are resolved against `base`.
    pub fn parse(text: &str, path: &Path, base: &Path) -> Result<Self, String> {
        let raw: Raw = toml::from_str(text).map_err(|e| e.to_string())?;
        if raw.format != FORMAT {
            return Err(format!(
                "format {} is not supported (expected {FORMAT})",
                raw.format
            ));
        }
        let mut site = Vec::new();
        for a in &raw.site.addresses {
            site.push(
                parse_ip(a).ok_or_else(|| format!("site.addresses: {a:?} is not an address"))?,
            );
        }
        let front_domain = raw
            .front
            .domain
            .as_deref()
            .map(normalize_domain)
            .transpose()?;
        if let Some(u) = &raw.front.acme_account_uri
            && (u.is_empty()
                || u.len() > 2048
                || u.chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == ';'))
        {
            return Err("front.acme_account_uri must be one URI without spaces or ';'".to_owned());
        }
        if raw.relay.len() > MAX_RELAYS {
            return Err(format!("more than {MAX_RELAYS} relays"));
        }
        if raw.dns.zone_files.len() > MAX_ZONE_FILES {
            return Err(format!("more than {MAX_ZONE_FILES} zone files"));
        }
        let mut relays: Vec<Relay> = Vec::new();
        for r in raw.relay {
            let id_ok = !r.id.is_empty()
                && r.id.len() <= 64
                && r.id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
            if !id_ok {
                return Err(format!(
                    "relay id {:?}: 1-64 of A-Z, a-z, 0-9, '.', '_', '-'",
                    r.id
                ));
            }
            if relays.iter().any(|x| x.id == r.id) {
                return Err(format!("relay id {:?} appears twice", r.id));
            }
            let ip = parse_ip(&r.address)
                .ok_or_else(|| format!("relay {:?}: {:?} is not an address", r.id, r.address))?;
            relays.push(Relay {
                id: r.id,
                ip,
                pool: r.pool,
            });
        }
        let zone_files = raw
            .dns
            .zone_files
            .into_iter()
            .map(|p| if p.is_absolute() { p } else { base.join(p) })
            .collect();
        Ok(Self {
            path: path.to_path_buf(),
            site,
            front_domain,
            certificates: raw.front.certificates,
            acme_account_uri: raw.front.acme_account_uri,
            egress_via_relay: raw.egress.via_relay,
            zone_files,
            relays,
        })
    }

    /// Reads `<world>/deploy.toml`: `Ok(None)` when it does not exist.
    pub fn load(world: &Path) -> Result<Option<Self>, String> {
        let path = world.join(FILE);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        if meta.len() > MAX_BYTES {
            return Err(format!(
                "{} is larger than {MAX_BYTES} bytes",
                path.display()
            ));
        }
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text, &path, world)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Relays of the game pools (main, probation, reserve).
    pub fn game_relays(&self) -> impl Iterator<Item = &Relay> {
        self.relays.iter().filter(|r| r.pool != Pool::Web)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = r#"
format = 1
[site]
addresses = ["203.0.113.10", "2001:db8::10"]
[front]
domain = "Join.Example.org."
certificates = "acme-dns-01"
acme_account_uri = "https://acme.example/acct/1"
[egress]
via_relay = true
[dns]
zone_files = ["dns/example.org.zone", "/abs/other.zone"]
[[relay]]
id = "r1"
address = "198.51.100.7:47000"
pool = "main"
[[relay]]
id = "w1"
address = "198.51.100.9"
pool = "web"
"#;

    #[test]
    fn a_full_file_parses() {
        let t = Topology::parse(FULL, Path::new("/w/deploy.toml"), Path::new("/w")).unwrap();
        assert_eq!(t.site.len(), 2);
        assert_eq!(t.front_domain.as_deref(), Some("join.example.org"));
        assert_eq!(t.certificates, Some(Certificates::AcmeDns01));
        assert!(t.egress_via_relay);
        assert_eq!(
            t.zone_files,
            vec![
                PathBuf::from("/w/dns/example.org.zone"),
                PathBuf::from("/abs/other.zone")
            ]
        );
        assert_eq!(t.relays[0].ip, "198.51.100.7".parse::<IpAddr>().unwrap());
        assert_eq!(t.game_relays().count(), 1);
    }

    #[test]
    fn mistakes_are_refused() {
        let base = Path::new("/w");
        let p = Path::new("/w/deploy.toml");
        for bad in [
            "format = 2",
            "format = 1\n[site]\naddresses = [\"nope\"]",
            "format = 1\n[front]\ndomain = \"-bad-.example\"",
            "format = 1\n[front]\nacme_account_uri = \"a b\"",
            "format = 1\n[[relay]]\nid = \"r\"\naddress = \"1.2.3.4\"\npool = \"vip\"",
            "format = 1\n[[relay]]\nid = \"r\"\naddress = \"1.2.3.4\"\npool = \"main\"\n[[relay]]\nid = \"r\"\naddress = \"1.2.3.5\"\npool = \"web\"",
            "format = 1\n[[relay]]\nid = \"r/1\"\naddress = \"1.2.3.4\"\npool = \"main\"",
            "format = 1\nsurprise = true",
        ] {
            assert!(Topology::parse(bad, p, base).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_missing_file_is_none() {
        let t = tempfile::tempdir().unwrap();
        assert_eq!(Topology::load(t.path()).unwrap(), None);
        std::fs::write(t.path().join(FILE), "format = 1\n").unwrap();
        assert!(Topology::load(t.path()).unwrap().is_some());
    }
}
