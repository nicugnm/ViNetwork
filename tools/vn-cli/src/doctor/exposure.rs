// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn doctor --exposure`: every path by which the internet reaches this world, or this world reaches the
//! internet, that the operator can check offline (contracts TD4, T6, T11, §5.15, RES-9, RES-11).
//!
//! | Check | Fails when | Warns when |
//! |---|---|---|
//! | `exposure.front` | `[front]` binds port 80 (S-ALPN: no HTTP-01 path), or a production front has no certificate in `secrets/front/` (it would not start) | a public dev front has no operator certificate |
//! | `exposure.listeners` | | the running world's uid listens beyond loopback on a port `world.toml` does not name, or the configured public edge is not listening publicly |
//! | `exposure.relays` | a relay is in the `web` pool and a game pool (T11) | a public world has no off-site relay (T6, RES-11), or a relay is a site address |
//! | `exposure.egress` | | the world hides behind relays but still reaches the internet directly (RES-9) |
//! | `exposure.dns` | a game relay appears in DNS (T11) | DNS points at a core host (§5.15), or the front's name has no address |
//! | `exposure.caa` | the front's name has no CAA, or a CAA `issue` lacks `accounturi` or allows another method than `dns-01` (T11, S-CAA) | an operator-PKI name lets a public CA issue |
//!
//! The relay, site and DNS facts come from `<world>/deploy.toml` ([`crate::deploy::topology`]) and the zone exports
//! it names; nothing is looked up on the network.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use super::dns::{IssueValue, Zones};
use super::host::{Host, MAX_NET_TABLE};
use super::{Check, Status, WorldView, check, hosting};
use crate::deploy::topology::{Certificates, Pool, Topology};

/// Every exposure check, in order.
pub fn checks(host: &Host, world: &Path, view: Option<&WorldView>) -> Vec<Check> {
    let topo = Topology::load(world);
    let mut out = Vec::new();
    let topo = match topo {
        Ok(t) => t,
        Err(e) => {
            out.push(check("exposure.topology", Status::Fail, e));
            None
        }
    };
    let public = view.is_some_and(WorldView::is_public);
    out.push(front_check(world, view));
    out.push(listeners_check(host, world, view));
    out.push(relays_check(topo.as_ref(), public));
    out.push(egress_check(topo.as_ref(), view));
    let (dns, caa) = dns_checks(topo.as_ref(), view);
    out.push(dns);
    out.push(caa);
    out
}

fn front_check(world: &Path, view: Option<&WorldView>) -> Check {
    let Some(v) = view else {
        return check("exposure.front", Status::Skip, "world.toml not readable");
    };
    let Some(addr) = v.front_bind else {
        return check(
            "exposure.front",
            Status::Ok,
            "no [front]: no HTTPS listener",
        );
    };
    if addr.port() == 80 {
        return check(
            "exposure.front",
            Status::Fail,
            format!(
                "[front] binds {addr}: port 80 offers an HTTP-01 validation path; front certificates come only \
                 from ACME DNS-01 or the operator's PKI (contracts T11, S-ALPN)"
            ),
        );
    }
    let dir = world.join("secrets").join("front");
    let have = ["chain.pem", "key.pem"]
        .iter()
        .all(|f| dir.join(f).is_file());
    let public = !addr.ip().is_loopback();
    let reach = if public { "public" } else { "loopback" };
    match (have, v.profile) {
        (true, _) => check(
            "exposure.front",
            Status::Ok,
            format!("front on {addr} ({reach}) with the operator certificate in secrets/front/"),
        ),
        // vn-server's front.rs: a production front without both files does not start.
        (false, crate::world::Profile::Production) => check(
            "exposure.front",
            Status::Fail,
            format!(
                "front on {addr} ({reach}) without secrets/front/chain.pem and key.pem: a production front does not \
                 start without them (contracts T11: the operator's PKI or ACME DNS-01)"
            ),
        ),
        (false, crate::world::Profile::Dev) if public => check(
            "exposure.front",
            Status::Warn,
            format!(
                "front on {addr} (public) without secrets/front/chain.pem and key.pem: it serves a per-run dev \
                 certificate that clients cannot verify (contracts T11)"
            ),
        ),
        (false, crate::world::Profile::Dev) => check(
            "exposure.front",
            Status::Ok,
            format!("front on loopback {addr} with a per-run dev certificate"),
        ),
    }
}

/// A socket from `/proc/net/{tcp,udp}{,6}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Socket {
    /// `tcp` or `udp`.
    pub proto: &'static str,
    /// Local address.
    pub local: SocketAddr,
    /// Owner uid.
    pub uid: u32,
}

fn hex_ip(s: &str) -> Option<IpAddr> {
    // The kernel prints each 32-bit word of the address as a number in host byte order (the fixtures in the tests
    // are little-endian, as on x86_64 and aarch64).
    let words: Vec<u32> = (0..s.len() / 8)
        .map(|i| {
            s.get(i * 8..i * 8 + 8)
                .and_then(|w| u32::from_str_radix(w, 16).ok())
        })
        .collect::<Option<Vec<u32>>>()?;
    match (s.len(), words.as_slice()) {
        (8, [w]) => Some(IpAddr::V4(std::net::Ipv4Addr::from(w.to_ne_bytes()))),
        (32, [a, b, c, d]) => {
            let mut bytes = [0u8; 16];
            for (i, w) in [a, b, c, d].iter().enumerate() {
                bytes
                    .get_mut(i * 4..i * 4 + 4)?
                    .copy_from_slice(&w.to_ne_bytes());
            }
            Some(IpAddr::V6(std::net::Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

/// Parses one `/proc/net` table: TCP sockets in LISTEN, UDP sockets bound and not connected.
#[must_use]
pub fn parse_net_table(text: &str, proto: &'static str) -> Vec<Socket> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(local), Some(remote), Some(state), Some(uid)) =
            (f.get(1), f.get(2), f.get(3), f.get(7))
        else {
            continue;
        };
        let listening = match proto {
            "tcp" => *state == "0A",
            _ => *state == "07" && remote.split(':').nth(1) == Some("0000"),
        };
        if !listening {
            continue;
        }
        let Some((ip, port)) = local.split_once(':') else {
            continue;
        };
        let (Some(ip), Ok(port), Ok(uid)) = (
            hex_ip(ip),
            u16::from_str_radix(port, 16),
            uid.parse::<u32>(),
        ) else {
            continue;
        };
        out.push(Socket {
            proto,
            local: SocketAddr::new(ip, port),
            uid,
        });
    }
    out
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_loopback(),
        IpAddr::V6(v) => v.is_loopback() || v.to_ipv4_mapped().is_some_and(|m| m.is_loopback()),
    }
}

/// Live listeners of `uid` beyond loopback.
fn public_sockets(host: &Host, uid: u32) -> Vec<Socket> {
    let mut v = Vec::new();
    for (file, proto) in [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp"),
    ] {
        if let Some(t) = host.read(file, MAX_NET_TABLE) {
            v.extend(
                parse_net_table(&t, proto)
                    .into_iter()
                    .filter(|s| s.uid == uid && !is_loopback(s.local.ip())),
            );
        }
    }
    v.sort_by_key(|s| (s.proto, s.local.port(), s.local.ip()));
    v.dedup();
    v
}

fn matches_bind(s: &Socket, proto: &str, bind: Option<SocketAddr>) -> bool {
    bind.is_some_and(|b| {
        s.proto == proto
            && s.local.port() == b.port()
            && (b.ip().is_unspecified() || s.local.ip() == b.ip() || s.local.ip().is_unspecified())
    })
}

fn listeners_check(host: &Host, world: &Path, view: Option<&WorldView>) -> Check {
    let procs = hosting::world_processes(host, world);
    if procs.ours.is_empty() {
        return check(
            "exposure.listeners",
            Status::Skip,
            "the world is not running here: live listeners not checked",
        );
    }
    let socks = public_sockets(host, host.euid);
    let edge = view.and_then(|v| v.edge_bind);
    let front = view.and_then(|v| v.front_bind);
    let unexpected: Vec<String> = socks
        .iter()
        .filter(|s| !matches_bind(s, "udp", edge) && !matches_bind(s, "tcp", front))
        .map(|s| format!("{} {}", s.proto, s.local))
        .collect();
    let mut probs = Vec::new();
    if !unexpected.is_empty() {
        probs.push(format!(
            "uid {} listens beyond loopback on {} which world.toml does not name: any such listener makes the \
             world public (TD4); metrics and management never bind beyond loopback without TLS and \
             authentication (contracts §5.18)",
            host.euid,
            unexpected.join(", ")
        ));
    }
    if let Some(e) = edge.filter(|e| !is_loopback(e.ip()))
        && !socks.iter().any(|s| matches_bind(s, "udp", Some(e)))
    {
        probs.push(format!(
            "the edge is configured on {e} but nothing of this uid listens there beyond loopback: the TD4 gate \
             may have refused public exposure (run `vn-server self-test`) or the world is still starting"
        ));
    }
    let listed: Vec<String> = socks
        .iter()
        .map(|s| format!("{} {}", s.proto, s.local))
        .collect();
    if probs.is_empty() {
        check(
            "exposure.listeners",
            Status::Ok,
            if listed.is_empty() {
                "nothing listens beyond loopback".to_owned()
            } else {
                format!("public listeners: {}", listed.join(", "))
            },
        )
    } else {
        check("exposure.listeners", Status::Warn, probs.join("; "))
    }
}

fn relays_check(topo: Option<&Topology>, public: bool) -> Check {
    let Some(t) = topo else {
        return if public {
            check(
                "exposure.relays",
                Status::Warn,
                "public world without deploy.toml: no off-site relay is declared, so clients reach this host's \
                 own address; a cluster of one without an off-site relay is not DDoS-resilient (contracts T6, \
                 RES-11). Describe relays and DNS in <world>/deploy.toml (deploy/hosting/README.md)",
            )
        } else {
            check(
                "exposure.relays",
                Status::Ok,
                "not public (loopback only): relays not needed",
            )
        };
    };
    let mut fails = Vec::new();
    let mut warns = Vec::new();
    for w in t.relays.iter().filter(|r| r.pool == Pool::Web) {
        for g in t.game_relays().filter(|g| g.ip == w.ip) {
            fails.push(format!(
                "{} is in the web pool ({}) and the {} pool ({}): the web pool is disjoint from main, probation \
                 and reserve (contracts T11)",
                w.ip,
                w.id,
                g.pool.as_str(),
                g.id
            ));
        }
    }
    for r in &t.relays {
        if t.site.contains(&r.ip) {
            warns.push(format!(
                "relay {} ({}) is a site address: it does not hide the site",
                r.id, r.ip
            ));
        }
    }
    let offsite = t.game_relays().filter(|r| !t.site.contains(&r.ip)).count();
    if public && offsite == 0 {
        warns.push(
            "no off-site game relay: clients reach this host's own address; a cluster of one without an off-site \
             relay is not DDoS-resilient (contracts T6, RES-11)"
                .to_owned(),
        );
    }
    let count = |p: Pool| t.relays.iter().filter(|r| r.pool == p).count();
    let summary = format!(
        "relays in {}: main {}, probation {}, reserve {}, web {}",
        t.path.display(),
        count(Pool::Main),
        count(Pool::Probation),
        count(Pool::Reserve),
        count(Pool::Web)
    );
    if !fails.is_empty() {
        check("exposure.relays", Status::Fail, fails.join("; "))
    } else if !warns.is_empty() {
        check(
            "exposure.relays",
            Status::Warn,
            format!("{}; {summary}", warns.join("; ")),
        )
    } else {
        check("exposure.relays", Status::Ok, summary)
    }
}

fn egress_check(topo: Option<&Topology>, view: Option<&WorldView>) -> Check {
    let via_relay = topo.is_some_and(|t| t.egress_via_relay);
    let hidden = topo.is_some_and(|t| t.game_relays().any(|r| !t.site.contains(&r.ip)));
    let mut paths = Vec::new();
    if let Some(v) = view {
        if !v.http_resources.is_empty() && !via_relay {
            paths.push(format!(
                "HTTP from the egress child for {} (capability http)",
                v.http_resources.join(", ")
            ));
        }
        if !v.plugin_resources.is_empty() {
            paths.push(format!(
                "plugin services called by {} may open their own connections under a net.direct grant (P8, RES-8)",
                v.plugin_resources.join(", ")
            ));
        }
    }
    if let Some(t) = topo
        && t.front_domain.is_some()
        && t.certificates != Some(Certificates::OperatorPki)
    {
        paths.push(
            "the ACME client and the DNS provider's API, if they run on this host (DNS-01 renewals)".to_owned(),
        );
    }
    if paths.is_empty() {
        return check(
            "exposure.egress",
            Status::Ok,
            "no direct egress path from the world's configuration",
        );
    }
    let detail = format!("direct egress from the site address: {}", paths.join("; "));
    if hidden {
        check(
            "exposure.egress",
            Status::Warn,
            format!(
                "{detail}. The site hides behind relays, but these reveal its address to whoever they reach (RES-9); \
                 route egress through a relay where possible"
            ),
        )
    } else {
        check("exposure.egress", Status::Ok, detail)
    }
}

fn dns_checks(topo: Option<&Topology>, view: Option<&WorldView>) -> (Check, Check) {
    let Some(t) = topo else {
        let why = "no deploy.toml: DNS and CAA are not checked (offline checks read zone exports named there)";
        return (
            check("exposure.dns", Status::Skip, why),
            check("exposure.caa", Status::Skip, why),
        );
    };
    if t.zone_files.is_empty() {
        let why = "no [dns] zone_files in deploy.toml: DNS and CAA are not checked offline";
        return (
            check("exposure.dns", Status::Skip, why),
            check("exposure.caa", Status::Skip, why),
        );
    }
    let mut zones = Zones::default();
    let mut errors = Vec::new();
    for f in &t.zone_files {
        match Zones::load(f) {
            Ok(z) => zones.extend(z),
            Err(e) => errors.push(e),
        }
    }
    if !errors.is_empty() {
        let why = format!("zone exports not read: {}", errors.join("; "));
        return (
            check("exposure.dns", Status::Warn, why.clone()),
            check("exposure.caa", Status::Warn, why),
        );
    }
    let front_public = view
        .and_then(|v| v.front_bind)
        .is_some_and(|a| !is_loopback(a.ip()));
    (dns_check(t, &zones), caa_check(t, &zones, front_public))
}

fn dns_check(t: &Topology, zones: &Zones) -> Check {
    let mut fails = Vec::new();
    let mut warns = Vec::new();
    for (name, ip) in zones.addresses() {
        if let Some(r) = t.game_relays().find(|r| r.ip == ip) {
            fails.push(format!(
                "{name} -> {ip} is game relay {} ({}): game relays never appear in DNS (contracts T11)",
                r.id,
                r.pool.as_str()
            ));
        } else if t.site.contains(&ip) {
            warns.push(format!(
                "{name} -> {ip} is a site address: public DNS points at a core host (contracts §5.15)"
            ));
        }
        if fails.len() + warns.len() >= 16 {
            break;
        }
    }
    if let Some(d) = &t.front_domain
        && zones.resolve(d).is_empty()
    {
        warns.push(format!(
            "{d} has no A or AAAA record in the given zone exports"
        ));
    }
    let n = zones.addresses().count();
    if !fails.is_empty() {
        check(
            "exposure.dns",
            Status::Fail,
            fails
                .into_iter()
                .chain(warns)
                .collect::<Vec<_>>()
                .join("; "),
        )
    } else if !warns.is_empty() {
        check("exposure.dns", Status::Warn, warns.join("; "))
    } else {
        check(
            "exposure.dns",
            Status::Ok,
            format!("{n} address record(s): none points at a game relay or a site address"),
        )
    }
}

fn caa_check(t: &Topology, zones: &Zones, front_public: bool) -> Check {
    let Some(domain) = &t.front_domain else {
        return check(
            "exposure.caa",
            if front_public {
                Status::Warn
            } else {
                Status::Skip
            },
            "no [front] domain in deploy.toml: CAA not checked",
        );
    };
    let mode = t.certificates.unwrap_or(Certificates::AcmeDns01);
    let Some((at, set)) = zones.relevant_caa(domain) else {
        return match mode {
            Certificates::AcmeDns01 => check(
                "exposure.caa",
                Status::Fail,
                format!(
                    "no CAA record for {domain} or a parent in the given zone exports: any CA may issue for it by \
                     any method; publish `CAA 0 issue \"<ca>; accounturi=<your account>; validationmethods=dns-01\"` \
                     (contracts T11, RFC 8657)"
                ),
            ),
            Certificates::OperatorPki => check(
                "exposure.caa",
                Status::Warn,
                format!(
                    "no CAA record for {domain} or a parent: any public CA may issue for it; with an operator PKI \
                     publish `CAA 0 issue \";\"`"
                ),
            ),
        };
    };
    let mut probs = Vec::new();
    let mut issue_count = 0usize;
    for (flags, tag, value) in &set {
        if tag != "issue" && tag != "issuewild" {
            if flags & 0x80 != 0 && tag != "iodef" {
                probs.push(format!(
                    "{at}: critical CAA tag {tag:?} unknown to this check"
                ));
            }
            continue;
        }
        if tag == "issue" {
            issue_count += 1;
        }
        let v = match IssueValue::parse(value) {
            Ok(v) => v,
            Err(e) => {
                probs.push(format!("{at}: CAA {tag} {value:?}: {e}"));
                continue;
            }
        };
        if v.issuer.is_empty() {
            continue; // `;`: no CA may issue under this tag.
        }
        if mode == Certificates::OperatorPki {
            probs.push(format!(
                "{at}: CAA {tag} lets {} issue although front uses the operator's PKI",
                v.issuer
            ));
            continue;
        }
        match v.param("accounturi") {
            None | Some("") => probs.push(format!(
                "{at}: CAA {tag} {} has no accounturi: any account at that CA can obtain a certificate",
                v.issuer
            )),
            Some(u) => {
                if let Some(want) = &t.acme_account_uri
                    && u != want
                {
                    probs.push(format!(
                        "{at}: CAA {tag} {} pins accounturi {u}, not the deploy.toml account {want}",
                        v.issuer
                    ));
                }
            }
        }
        match v.param("validationmethods") {
            Some(m) if m.split(',').map(str::trim).all(|x| x == "dns-01") && !m.trim().is_empty() => {}
            Some(m) => probs.push(format!(
                "{at}: CAA {tag} {} allows validationmethods={m}; only dns-01 (relays never forward port 80 or \
                 acme-tls/1, S-ALPN)",
                v.issuer
            )),
            None => probs.push(format!(
                "{at}: CAA {tag} {} has no validationmethods: http-01 and tls-alpn-01 stay possible",
                v.issuer
            )),
        }
    }
    if issue_count == 0 {
        probs.push(format!(
            "{at}: the CAA set has no issue record, so it does not restrict issuance for {domain}"
        ));
    }
    let status = match mode {
        _ if probs.is_empty() => Status::Ok,
        Certificates::AcmeDns01 => Status::Fail,
        Certificates::OperatorPki => Status::Warn,
    };
    if probs.is_empty() {
        check(
            "exposure.caa",
            status,
            format!(
                "CAA for {domain} (at {at}) pins the account and dns-01{}",
                if mode == Certificates::OperatorPki {
                    " (no public CA may issue)"
                } else {
                    ""
                }
            ),
        )
    } else {
        check("exposure.caa", status, probs.join("; "))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn view(edge: &str, front: Option<&str>) -> WorldView {
        WorldView {
            id: "0000000000000007".into(),
            name: "w".into(),
            profile: crate::world::Profile::Production,
            edge_bind: edge.parse().ok(),
            edge_bind_raw: edge.into(),
            edge_public: true,
            front_bind: front.and_then(|f| f.parse().ok()),
            http_resources: vec!["acme-shop".into()],
            plugin_resources: vec![],
        }
    }

    fn find<'a>(c: &'a [Check], name: &str) -> &'a Check {
        c.iter().find(|c| c.name == name).unwrap()
    }

    struct Fx {
        _t: tempfile::TempDir,
        root: PathBuf,
        world: PathBuf,
    }

    fn fx() -> Fx {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("host");
        let world = t.path().join("w");
        std::fs::create_dir_all(root.join("proc/net")).unwrap();
        std::fs::create_dir_all(world.join("secrets/front")).unwrap();
        Fx { _t: t, root, world }
    }

    impl Fx {
        fn running(&self, uid: u32) {
            let d = self.root.join("proc/77");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join("status"),
                format!("PPid:\t0\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
            )
            .unwrap();
            std::fs::write(d.join("comm"), "vn-server\n").unwrap();
            let argv = format!("vn-server\0run\0--data-dir\0{}\0", self.world.display());
            std::fs::write(d.join("cmdline"), argv).unwrap();
        }
        fn host(&self, uid: u32) -> Host {
            Host::fixture(&self.root, uid, vec![uid], Some(6))
        }
        fn topo(&self, text: &str) {
            std::fs::write(self.world.join("deploy.toml"), text).unwrap();
        }
    }

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    #[test]
    fn proc_net_tables_parse() {
        let tcp = format!(
            "{HEADER}   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1\n\
                1: 00000000:B88B 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 2 1\n\
                2: 0A00000A:0016 0B00000A:D431 01 00000000:00000000 00:00000000 00000000     0        0 3 1\n\
                junk\n"
        );
        let s = parse_net_table(&tcp, "tcp");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].local, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(s[1].local, "0.0.0.0:47243".parse().unwrap());
        assert_eq!(s[1].uid, 1001);
        let udp6 = format!(
            "{HEADER}  5: 00000000000000000000000000000000:B798 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1001        0 9 2\n\
               6: 0000000000000000FFFF00000100007F:B798 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1001        0 9 2\n\
               7: B80D0120000000000000000001000000:B799 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1001        0 9 2\n"
        );
        let s = parse_net_table(&udp6, "udp");
        assert_eq!(s[0].local, "[::]:47000".parse().unwrap());
        assert!(is_loopback(s[1].local.ip()), "{:?}", s[1]);
        assert_eq!(s[2].local, "[2001:db8::1]:47001".parse().unwrap());
        assert!(parse_net_table("x\n 0: zz:zz 00:00 0A 0 0 0 1", "tcp").is_empty());
    }

    #[test]
    fn listeners_of_the_running_world_are_compared_with_its_config() {
        let f = fx();
        let host = f.host(1001);
        let v = view("0.0.0.0:47000", Some("127.0.0.1:47443"));
        // Not running: skipped.
        assert_eq!(
            find(&checks(&host, &f.world, Some(&v)), "exposure.listeners").status,
            Status::Skip
        );
        f.running(1001);
        std::fs::write(
            f.root.join("proc/net/udp"),
            format!("{HEADER}  1: 00000000:B798 00000000:0000 07 0:0 0:0 0  1001  0 1 2\n"),
        )
        .unwrap();
        std::fs::write(
            f.root.join("proc/net/tcp"),
            format!(
                "{HEADER}  1: 0100007F:B88B 00000000:0000 0A 0:0 0:0 0  1001  0 1 2\n\
                   2: 00000000:2382 00000000:0000 0A 0:0 0:0 0  1001  0 1 2\n\
                   3: 00000000:0050 00000000:0000 0A 0:0 0:0 0  33  0 1 2\n"
            ),
        )
        .unwrap();
        let c = checks(&host, &f.world, Some(&v));
        let l = find(&c, "exposure.listeners");
        assert_eq!(l.status, Status::Warn, "{l:?}");
        // The metrics-like listener on 9090 is named; another user's port 80 is not ours.
        assert!(l.detail.contains("tcp 0.0.0.0:9090"), "{l:?}");
        assert!(!l.detail.contains(":80"), "{l:?}");
        std::fs::write(f.root.join("proc/net/tcp"), HEADER).unwrap();
        let c = checks(&host, &f.world, Some(&v));
        let l = find(&c, "exposure.listeners");
        assert_eq!(l.status, Status::Ok, "{l:?}");
        assert!(l.detail.contains("udp 0.0.0.0:47000"), "{l:?}");
        // Configured public, but the edge only listens on loopback: the TD4 gate refused it.
        std::fs::write(
            f.root.join("proc/net/udp"),
            format!("{HEADER}  1: 0100007F:B798 00000000:0000 07 0:0 0:0 0  1001  0 1 2\n"),
        )
        .unwrap();
        let l = checks(&host, &f.world, Some(&v))
            .into_iter()
            .find(|c| c.name == "exposure.listeners")
            .unwrap();
        assert_eq!(l.status, Status::Warn);
        assert!(l.detail.contains("TD4"), "{l:?}");
    }

    #[test]
    fn front_on_port_80_fails_and_without_a_certificate_warns() {
        let f = fx();
        let host = f.host(1001);
        let c = checks(
            &host,
            &f.world,
            Some(&view("127.0.0.1:47000", Some("0.0.0.0:80"))),
        );
        assert_eq!(find(&c, "exposure.front").status, Status::Fail);
        // Production without the certificate: vn-server would not start the front.
        let c = checks(
            &host,
            &f.world,
            Some(&view("127.0.0.1:47000", Some("0.0.0.0:443"))),
        );
        assert_eq!(find(&c, "exposure.front").status, Status::Fail);
        let c = checks(
            &host,
            &f.world,
            Some(&view("127.0.0.1:47000", Some("127.0.0.1:47443"))),
        );
        assert_eq!(find(&c, "exposure.front").status, Status::Fail);
        // Dev: a per-run certificate, a warning only when public.
        let mut dev = view("127.0.0.1:47000", Some("0.0.0.0:443"));
        dev.profile = crate::world::Profile::Dev;
        assert_eq!(
            find(&checks(&host, &f.world, Some(&dev)), "exposure.front").status,
            Status::Warn
        );
        dev.front_bind = "127.0.0.1:47443".parse().ok();
        assert_eq!(
            find(&checks(&host, &f.world, Some(&dev)), "exposure.front").status,
            Status::Ok
        );
        std::fs::write(f.world.join("secrets/front/chain.pem"), "c").unwrap();
        std::fs::write(f.world.join("secrets/front/key.pem"), "k").unwrap();
        let c = checks(
            &host,
            &f.world,
            Some(&view("127.0.0.1:47000", Some("0.0.0.0:443"))),
        );
        assert_eq!(find(&c, "exposure.front").status, Status::Ok);
        let c = checks(&host, &f.world, Some(&view("127.0.0.1:47000", None)));
        assert_eq!(find(&c, "exposure.front").status, Status::Ok);
    }

    #[test]
    fn relay_pools_site_addresses_and_egress() {
        let f = fx();
        let host = f.host(1001);
        let public = view("0.0.0.0:47000", None);
        // Public, no deploy.toml: warned, DNS skipped.
        let c = checks(&host, &f.world, Some(&public));
        assert_eq!(find(&c, "exposure.relays").status, Status::Warn);
        assert_eq!(find(&c, "exposure.dns").status, Status::Skip);
        assert_eq!(find(&c, "exposure.egress").status, Status::Ok);
        // Loopback only: fine without relays.
        let c = checks(&host, &f.world, Some(&view("127.0.0.1:47000", None)));
        assert_eq!(find(&c, "exposure.relays").status, Status::Ok);
        // A web relay that is also a game relay: T11 violation.
        f.topo(
            "format = 1\n[site]\naddresses = [\"203.0.113.10\"]\n\
             [[relay]]\nid = \"r1\"\naddress = \"198.51.100.7\"\npool = \"main\"\n\
             [[relay]]\nid = \"w1\"\naddress = \"198.51.100.7\"\npool = \"web\"\n",
        );
        let c = checks(&host, &f.world, Some(&public));
        let r = find(&c, "exposure.relays");
        assert_eq!(r.status, Status::Fail, "{r:?}");
        assert!(r.detail.contains("T11"));
        // Proper pools: relays OK, but http egress now reveals the hidden site.
        f.topo(
            "format = 1\n[site]\naddresses = [\"203.0.113.10\"]\n\
             [[relay]]\nid = \"r1\"\naddress = \"198.51.100.7\"\npool = \"main\"\n\
             [[relay]]\nid = \"w1\"\naddress = \"198.51.100.9\"\npool = \"web\"\n",
        );
        let c = checks(&host, &f.world, Some(&public));
        assert_eq!(find(&c, "exposure.relays").status, Status::Ok);
        let e = find(&c, "exposure.egress");
        assert_eq!(e.status, Status::Warn, "{e:?}");
        assert!(e.detail.contains("acme-shop") && e.detail.contains("RES-9"));
        // Egress through a relay removes that path.
        f.topo(
            "format = 1\n[egress]\nvia_relay = true\n\
             [[relay]]\nid = \"r1\"\naddress = \"198.51.100.7\"\npool = \"main\"\n",
        );
        let c = checks(&host, &f.world, Some(&public));
        assert_eq!(find(&c, "exposure.egress").status, Status::Ok);
        // A relay on the site's own address hides nothing.
        f.topo(
            "format = 1\n[site]\naddresses = [\"203.0.113.10\"]\n\
             [[relay]]\nid = \"r1\"\naddress = \"203.0.113.10:47000\"\npool = \"main\"\n",
        );
        let r = checks(&host, &f.world, Some(&public))
            .into_iter()
            .find(|c| c.name == "exposure.relays")
            .unwrap();
        assert_eq!(r.status, Status::Warn);
        assert!(
            r.detail.contains("site address") && r.detail.contains("RES-11"),
            "{r:?}"
        );
        // A broken deploy.toml is reported, not ignored.
        f.topo("format = 9\n");
        let c = checks(&host, &f.world, Some(&public));
        assert_eq!(find(&c, "exposure.topology").status, Status::Fail);
    }

    #[test]
    fn deploy_examples_pass_the_exposure_checks() {
        // deploy/examples/one-host-public, as its README promises: relays, DNS and CAA pass; HTTP egress from the
        // site address is the one warning (RES-9).
        let f = fx();
        let ex =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/examples/one-host-public");
        for file in ["deploy.toml", "example.org.zone"] {
            std::fs::copy(ex.join(file), f.world.join(file)).unwrap();
        }
        std::fs::write(f.world.join("secrets/front/chain.pem"), "c").unwrap();
        std::fs::write(f.world.join("secrets/front/key.pem"), "k").unwrap();
        let v = view("0.0.0.0:47000", Some("0.0.0.0:47443"));
        let c = checks(&f.host(1001), &f.world, Some(&v));
        assert!(!c.iter().any(|x| x.name == "exposure.topology"), "{c:?}");
        for name in [
            "exposure.front",
            "exposure.relays",
            "exposure.dns",
            "exposure.caa",
        ] {
            assert_eq!(find(&c, name).status, Status::Ok, "{:?}", find(&c, name));
        }
        let e = find(&c, "exposure.egress");
        assert_eq!(e.status, Status::Warn, "{e:?}");
        assert!(
            e.detail.contains("RES-9") && e.detail.contains("acme-shop"),
            "{e:?}"
        );
    }

    fn dns_fixture(f: &Fx, zone: &str, front: &str) {
        std::fs::create_dir_all(f.world.join("dns")).unwrap();
        std::fs::write(f.world.join("dns/example.org.zone"), zone).unwrap();
        f.topo(&format!(
            "format = 1\n[site]\naddresses = [\"203.0.113.10\"]\n{front}\n[dns]\nzone_files = [\"dns/example.org.zone\"]\n\
             [[relay]]\nid = \"r1\"\naddress = \"198.51.100.7\"\npool = \"main\"\n\
             [[relay]]\nid = \"w1\"\naddress = \"198.51.100.9\"\npool = \"web\"\n"
        ));
    }

    const GOOD_FRONT: &str = "[front]\ndomain = \"join.example.org\"\ncertificates = \"acme-dns-01\"\n\
                              acme_account_uri = \"https://ca.example/acct/1\"";

    #[test]
    fn dns_and_caa_are_checked_against_the_zone_export() {
        let f = fx();
        let host = f.host(1001);
        let v = view("0.0.0.0:47000", Some("0.0.0.0:47443"));
        let good = "$ORIGIN example.org.\n\
                    @ CAA 0 issue \"ca.example; accounturi=https://ca.example/acct/1; validationmethods=dns-01\"\n\
                    @ CAA 0 issuewild \";\"\n\
                    join A 198.51.100.9\n";
        dns_fixture(&f, good, GOOD_FRONT);
        let c = checks(&host, &f.world, Some(&v));
        assert_eq!(
            find(&c, "exposure.dns").status,
            Status::Ok,
            "{:?}",
            find(&c, "exposure.dns")
        );
        assert_eq!(
            find(&c, "exposure.caa").status,
            Status::Ok,
            "{:?}",
            find(&c, "exposure.caa")
        );
        // A game relay and the core host in DNS.
        dns_fixture(
            &f,
            &format!("{good}play A 198.51.100.7\ncore A 203.0.113.10\n"),
            GOOD_FRONT,
        );
        let d = checks(&host, &f.world, Some(&v))
            .into_iter()
            .find(|c| c.name == "exposure.dns")
            .unwrap();
        assert_eq!(d.status, Status::Fail, "{d:?}");
        assert!(
            d.detail.contains("play.example.org") && d.detail.contains("core.example.org"),
            "{d:?}"
        );
        // CAA mistakes, one at a time.
        for (zone, needle) in [
            ("$ORIGIN example.org.\njoin A 198.51.100.9\n", "no CAA"),
            (
                "$ORIGIN example.org.\n@ CAA 0 issue \"ca.example; validationmethods=dns-01\"\njoin A 198.51.100.9\n",
                "no accounturi",
            ),
            (
                "$ORIGIN example.org.\n@ CAA 0 issue \"ca.example; accounturi=https://ca.example/acct/1; validationmethods=dns-01,http-01\"\njoin A 198.51.100.9\n",
                "http-01",
            ),
            (
                "$ORIGIN example.org.\n@ CAA 0 issue \"ca.example; accounturi=https://ca.example/acct/1\"\njoin A 198.51.100.9\n",
                "no validationmethods",
            ),
            (
                "$ORIGIN example.org.\n@ CAA 0 issue \"ca.example; accounturi=https://ca.example/acct/9; validationmethods=dns-01\"\njoin A 198.51.100.9\n",
                "acct/9",
            ),
            (
                "$ORIGIN example.org.\n@ CAA 0 iodef \"mailto:x@example.org\"\njoin A 198.51.100.9\n",
                "no issue record",
            ),
        ] {
            dns_fixture(&f, zone, GOOD_FRONT);
            let a = checks(&host, &f.world, Some(&v))
                .into_iter()
                .find(|c| c.name == "exposure.caa")
                .unwrap();
            assert_eq!(a.status, Status::Fail, "{zone}: {a:?}");
            assert!(a.detail.contains(needle), "{needle}: {a:?}");
        }
        // A CAA at the exact name (through a CNAME) wins over the parent's.
        dns_fixture(
            &f,
            "$ORIGIN example.org.\n@ CAA 0 issue \"ca.example\"\njoin CNAME edge.example.org.\n\
             edge CAA 0 issue \"ca.example; accounturi=https://ca.example/acct/1; validationmethods=dns-01\"\n\
             edge A 198.51.100.9\n",
            GOOD_FRONT,
        );
        let a = checks(&host, &f.world, Some(&v))
            .into_iter()
            .find(|c| c.name == "exposure.caa")
            .unwrap();
        assert_eq!(a.status, Status::Ok, "{a:?}");
        // Operator PKI: `;` is right, a public CA is a warning.
        let pki = "[front]\ndomain = \"join.example.org\"\ncertificates = \"operator-pki\"";
        dns_fixture(
            &f,
            "$ORIGIN example.org.\n@ CAA 0 issue \";\"\njoin A 198.51.100.9\n",
            pki,
        );
        let a = checks(&host, &f.world, Some(&v))
            .into_iter()
            .find(|c| c.name == "exposure.caa")
            .unwrap();
        assert_eq!(a.status, Status::Ok, "{a:?}");
        dns_fixture(
            &f,
            "$ORIGIN example.org.\n@ CAA 0 issue \"ca.example\"\njoin A 198.51.100.9\n",
            pki,
        );
        let a = checks(&host, &f.world, Some(&v))
            .into_iter()
            .find(|c| c.name == "exposure.caa")
            .unwrap();
        assert_eq!(a.status, Status::Warn, "{a:?}");
        // An unreadable zone is a warning naming the line.
        dns_fixture(&f, "$INCLUDE other.zone\n", GOOD_FRONT);
        let a = checks(&host, &f.world, Some(&v))
            .into_iter()
            .find(|c| c.name == "exposure.caa")
            .unwrap();
        assert_eq!(a.status, Status::Warn);
        assert!(a.detail.contains("line 1"), "{a:?}");
    }
}
