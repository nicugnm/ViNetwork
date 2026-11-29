// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict URL parsing for `egress` (contracts §5.12; threat model T-23, FZ-20).
//!
//! Script-supplied URLs are hostile. This parser accepts a deliberately small grammar and refuses everything a
//! lenient parser might interpret differently from the resolver, the TLS stack or the remote server:
//!
//! ```text
//! url       = scheme "://" authority [ path ] [ "?" query ]          (ASCII only, ≤ 8 KiB [INVENTED])
//! scheme    = "https" | "http"                                         (case-insensitive)
//! authority = host [ ":" port ]                                        (no userinfo: "@" is refused)
//! host      = "[" IPv6 "]" | dotted-quad IPv4 | DNS name
//! port      = 1*5DIGIT, 1..=65535, no leading zero
//! ```
//!
//! - **No userinfo** (`https://allowed@evil/`), no fragment, no backslash, no whitespace or control bytes, no
//!   percent-escapes in the host, no IPv6 zone ids.
//! - **Numeric hosts** are IPv4 only as a strict dotted quad (`std` refuses octal, hex and short forms). A DNS name
//!   whose last label is numeric or `0x…` (`2130706433`, `0x7f000001`, `127.1`, `0177.0.0.1`) is refused instead of
//!   being handed to `getaddrinfo`, which would read it as an IPv4 address (inet_aton forms) `[ASSUMED]` per POSIX.
//! - **DNS names** are LDH labels of 1-63 bytes, ≤253 bytes total, case-folded to lower case, one trailing dot
//!   dropped. Internationalised names must arrive as `xn--` A-labels.
//! - The port is parsed here, not by `http::Uri` (which silently drops an out-of-range port and would default to
//!   443: found while writing this module, 2026-11-29).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Longest URL accepted `[INVENTED]`.
pub const MAX_URL_LEN: usize = 8 * 1024;
/// Longest DNS name (RFC 1035).
pub const MAX_HOST_LEN: usize = 253;
/// Longest DNS label (RFC 1035).
pub const MAX_LABEL_LEN: usize = 63;

/// Why a URL was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    /// Longer than [`MAX_URL_LEN`].
    #[error("URL too long")]
    TooLong,
    /// A byte outside printable ASCII, or a space, backslash or fragment.
    #[error("URL contains a forbidden character")]
    ForbiddenChar,
    /// The scheme is not `https` or `http`.
    #[error("unsupported URL scheme")]
    Scheme,
    /// No `//` authority, or an empty one.
    #[error("URL has no host")]
    NoHost,
    /// Userinfo (`user@host`) is never accepted.
    #[error("URL userinfo is not allowed")]
    Userinfo,
    /// The host is not a valid DNS name, dotted-quad IPv4 or bracketed IPv6 literal.
    #[error("invalid host")]
    Host,
    /// A DNS name that a resolver could read as a numeric IPv4 address.
    #[error("ambiguous numeric host")]
    NumericHost,
    /// The port is malformed or out of range.
    #[error("invalid port")]
    Port,
    /// The path or query contains a malformed percent-escape.
    #[error("invalid path or query")]
    Path,
}

/// The scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scheme {
    /// TLS (the default; contracts §5.12 "HTTPS by default").
    Https,
    /// Plain HTTP (only if the world config allows it; never after an HTTPS hop).
    Http,
}

impl Scheme {
    /// The default port.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
        }
    }
    /// Lower-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }
}

/// A validated host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Host {
    /// A lower-case DNS name without a trailing dot.
    Name(String),
    /// An IPv4 literal.
    V4(Ipv4Addr),
    /// An IPv6 literal.
    V6(Ipv6Addr),
}

impl Host {
    /// The literal address, if the host is one.
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Name(_) => None,
            Self::V4(a) => Some(IpAddr::V4(*a)),
            Self::V6(a) => Some(IpAddr::V6(*a)),
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(n) => f.write_str(n),
            Self::V4(a) => write!(f, "{a}"),
            Self::V6(a) => write!(f, "[{a}]"),
        }
    }
}

/// Scheme, host and port: the unit of the allow-list.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Origin {
    /// Scheme.
    pub scheme: Scheme,
    /// Host.
    pub host: Host,
    /// Port (explicit or the scheme default).
    pub port: u16,
}

impl Origin {
    /// The `Host` header value: the host, plus the port when it is not the scheme default.
    pub fn host_header(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme.as_str(), self.host_header())
    }
}

/// A parsed, validated URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The origin.
    pub origin: Origin,
    /// The origin-form request target (`/path?query`), never empty.
    pub path_and_query: String,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.origin, self.path_and_query)
    }
}

fn is_unreserved_or_sub(b: u8) -> bool {
    // RFC 3986 unreserved / sub-delims / ':' '@' plus '/' and '?' (pchar and query chars).
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'/'
                | b'?'
        )
}

fn validate_path(p: &str) -> Result<(), UrlError> {
    let b = p.as_bytes();
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let h1 = b.get(i.saturating_add(1)).copied();
            let h2 = b.get(i.saturating_add(2)).copied();
            match (h1, h2) {
                (Some(x), Some(y)) if x.is_ascii_hexdigit() && y.is_ascii_hexdigit() => {
                    i = i.saturating_add(3);
                    continue;
                }
                _ => return Err(UrlError::Path),
            }
        }
        if !is_unreserved_or_sub(c) {
            return Err(UrlError::Path);
        }
        i = i.saturating_add(1);
    }
    Ok(())
}

/// Validates and case-folds a DNS name (see the module docs).
pub fn parse_dns_name(raw: &str) -> Result<String, UrlError> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > MAX_HOST_LEN {
        return Err(UrlError::Host);
    }
    let lower = name.to_ascii_lowercase();
    let mut last = "";
    for label in lower.split('.') {
        let lb = label.as_bytes();
        let (Some(&first), Some(&end)) = (lb.first(), lb.last()) else {
            return Err(UrlError::Host);
        };
        if lb.len() > MAX_LABEL_LEN
            || first == b'-'
            || end == b'-'
            || !lb
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(UrlError::Host);
        }
        last = label;
    }
    // A numeric or hex last label is how inet_aton-style resolvers spot an IPv4 address.
    let lb = last.as_bytes();
    let all_digits = lb.iter().all(u8::is_ascii_digit);
    let hexish = lb.len() > 2
        && lb.get(..2) == Some(b"0x".as_slice())
        && lb
            .get(2..)
            .is_some_and(|r| r.iter().all(u8::is_ascii_hexdigit));
    if all_digits || hexish || last == "0x" {
        return Err(UrlError::NumericHost);
    }
    Ok(lower)
}

/// Parses a host as it appears in an authority (`[v6]`, dotted quad, or DNS name).
pub fn parse_host(raw: &str) -> Result<Host, UrlError> {
    if let Some(inner) = raw.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or(UrlError::Host)?;
        if inner.contains('%') {
            return Err(UrlError::Host); // zone ids are local-only
        }
        return inner
            .parse::<Ipv6Addr>()
            .map(Host::V6)
            .map_err(|_| UrlError::Host);
    }
    if raw.contains([']', '[', '%']) {
        return Err(UrlError::Host);
    }
    if let Ok(v4) = raw.parse::<Ipv4Addr>() {
        return Ok(Host::V4(v4));
    }
    parse_dns_name(raw).map(Host::Name)
}

fn parse_port(raw: &str) -> Result<u16, UrlError> {
    let b = raw.as_bytes();
    if b.is_empty() || b.len() > 5 || !b.iter().all(u8::is_ascii_digit) || b.first() == Some(&b'0')
    {
        return Err(UrlError::Port);
    }
    match raw.parse::<u32>() {
        Ok(p @ 1..=65535) => u16::try_from(p).map_err(|_| UrlError::Port),
        _ => Err(UrlError::Port),
    }
}

/// Splits an authority into host and optional port.
fn split_authority(auth: &str) -> Result<(&str, Option<&str>), UrlError> {
    if auth.is_empty() {
        return Err(UrlError::NoHost);
    }
    if auth.contains('@') {
        return Err(UrlError::Userinfo);
    }
    if auth.starts_with('[') {
        let close = auth.find(']').ok_or(UrlError::Host)?;
        let (host, rest) = auth.split_at(close.saturating_add(1));
        return match rest {
            "" => Ok((host, None)),
            r => r
                .strip_prefix(':')
                .map(|p| (host, Some(p)))
                .ok_or(UrlError::Host),
        };
    }
    match auth.split_once(':') {
        None => Ok((auth, None)),
        Some((h, p)) => Ok((h, Some(p))),
    }
}

/// Parses an origin string (`https://host[:port]`, an optional single trailing `/`); used for allow-list entries.
pub fn parse_origin(s: &str) -> Result<Origin, UrlError> {
    let t = parse(s)?;
    if t.path_and_query != "/" {
        return Err(UrlError::Path);
    }
    Ok(t.origin)
}

/// Parses a URL (see the module docs for the grammar).
pub fn parse(s: &str) -> Result<Target, UrlError> {
    if s.len() > MAX_URL_LEN {
        return Err(UrlError::TooLong);
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_graphic() && b != b'\\' && b != b'#')
    {
        return Err(UrlError::ForbiddenChar);
    }
    let (scheme, rest) = s.split_once("://").ok_or(UrlError::Scheme)?;
    let scheme = if scheme.eq_ignore_ascii_case("https") {
        Scheme::Https
    } else if scheme.eq_ignore_ascii_case("http") {
        Scheme::Http
    } else {
        return Err(UrlError::Scheme);
    };
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (auth, tail) = rest.split_at(auth_end);
    let (host_raw, port_raw) = split_authority(auth)?;
    let host = parse_host(host_raw)?;
    let port = match port_raw {
        None => scheme.default_port(),
        Some(p) => parse_port(p)?,
    };
    let path_and_query = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_owned()
    };
    validate_path(&path_and_query)?;
    Ok(Target {
        origin: Origin { scheme, host, port },
        path_and_query,
    })
}

/// Resolves a redirect `Location` against `base` (absolute URLs, absolute paths and `//authority` forms; relative
/// paths resolve against the base path's directory). The result is parsed strictly like any URL.
pub fn resolve_location(base: &Target, location: &str) -> Result<Target, UrlError> {
    if location.len() > MAX_URL_LEN {
        return Err(UrlError::TooLong);
    }
    if location.contains("://") {
        return parse(location);
    }
    if let Some(net) = location.strip_prefix("//") {
        return parse(&format!("{}://{net}", base.origin.scheme.as_str()));
    }
    let path = if location.starts_with('/') {
        location.to_owned()
    } else if location.starts_with('?') {
        let base_path = base
            .path_and_query
            .split_once('?')
            .map_or(base.path_and_query.as_str(), |(p, _)| p);
        format!("{base_path}{location}")
    } else {
        let base_path = base
            .path_and_query
            .split_once('?')
            .map_or(base.path_and_query.as_str(), |(p, _)| p);
        let dir = base_path
            .rfind('/')
            .map_or("/", |i| base_path.get(..=i).unwrap_or("/"));
        format!("{dir}{location}")
    };
    parse(&format!("{}{path}", base.origin))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_urls() {
        let t = parse("https://API.Example.com/v1/x?y=1&z=%20").unwrap();
        assert_eq!(t.origin.host, Host::Name("api.example.com".into()));
        assert_eq!(t.origin.port, 443);
        assert_eq!(t.path_and_query, "/v1/x?y=1&z=%20");
        assert_eq!(parse("https://a.example").unwrap().path_and_query, "/");
        assert_eq!(parse("https://a.example?x").unwrap().path_and_query, "/?x");
        assert_eq!(parse("http://a.example:8080/").unwrap().origin.port, 8080);
        assert_eq!(
            parse("https://a.example./").unwrap().origin.host,
            Host::Name("a.example".into())
        );
        assert_eq!(
            parse("https://[2606:4700::1111]:8443/")
                .unwrap()
                .origin
                .host,
            Host::V6("2606:4700::1111".parse().unwrap())
        );
        assert_eq!(
            parse("https://8.8.8.8/").unwrap().origin.host,
            Host::V4(Ipv4Addr::new(8, 8, 8, 8))
        );
    }

    #[test]
    fn refuses_parser_differentials() {
        use UrlError::*;
        let cases: &[(&str, UrlError)] = &[
            ("https://allowed.example@evil.example/", Userinfo),
            ("https://user:pw@a.example/", Userinfo),
            ("https://a.example/x#frag", ForbiddenChar),
            ("https://a.example\\@evil/", ForbiddenChar),
            ("https://a.example/a b", ForbiddenChar),
            ("https://a.ex\u{e4}mple/", ForbiddenChar),
            ("https://a.example:99999/", Port),
            ("https://a.example:0/", Port),
            ("https://a.example:0443/", Port),
            ("https://a.example:+443/", Port),
            ("https://a.example:/", Port),
            ("https://2130706433/", NumericHost),
            ("https://017700000001/", NumericHost),
            ("https://0x7f000001/", NumericHost),
            ("https://0x7f.0x0.0x0.0x1/", NumericHost),
            ("https://127.1/", NumericHost),
            ("https://0177.0.0.1/", NumericHost),
            ("https://127.0.0.1.nip.example.0/", NumericHost),
            ("https://[::1%25eth0]/", Host),
            ("https://[::1/", Host),
            ("https://a%2eexample/", Host),
            ("https://-a.example/", Host),
            ("https://a..example/", Host),
            ("https:///x", NoHost),
            ("ftp://a.example/", Scheme),
            ("//a.example/", Scheme),
            ("https://a.example/%zz", Path),
            ("https://a.example/%4", Path),
            ("https://a.example/<script>", Path),
        ];
        for (url, want) in cases {
            assert_eq!(parse(url), Err(*want), "{url}");
        }
        assert_eq!(parse(&"https://a.example/".repeat(1000)), Err(TooLong));
    }

    #[test]
    fn redirect_resolution() {
        let base = parse("https://a.example/dir/page?q=1").unwrap();
        assert_eq!(
            resolve_location(&base, "/root").unwrap().to_string(),
            "https://a.example/root"
        );
        assert_eq!(
            resolve_location(&base, "other").unwrap().to_string(),
            "https://a.example/dir/other"
        );
        assert_eq!(
            resolve_location(&base, "?z=2").unwrap().to_string(),
            "https://a.example/dir/page?z=2"
        );
        assert_eq!(
            resolve_location(&base, "//b.example/x")
                .unwrap()
                .to_string(),
            "https://b.example/x"
        );
        assert_eq!(
            resolve_location(&base, "http://169.254.169.254/latest")
                .unwrap()
                .origin
                .host,
            Host::V4(Ipv4Addr::new(169, 254, 169, 254))
        );
        assert!(resolve_location(&base, "https://x@y.example/").is_err());
    }

    #[test]
    fn origin_entries() {
        assert!(parse_origin("https://a.example").is_ok());
        assert!(parse_origin("https://a.example/").is_ok());
        assert!(parse_origin("https://a.example/path").is_err());
        assert_eq!(
            parse_origin("https://a.example:443").unwrap(),
            parse_origin("https://A.EXAMPLE.").unwrap()
        );
        assert_eq!(
            parse_origin("https://a.example:8443")
                .unwrap()
                .host_header(),
            "a.example:8443"
        );
    }
}
