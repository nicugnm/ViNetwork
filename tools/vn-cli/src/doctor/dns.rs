// SPDX-License-Identifier: MIT OR Apache-2.0
//! An offline reader of DNS zone exports (RFC 1035 §5 master files) for `vn doctor --exposure`: the A, AAAA, CNAME
//! and CAA records of the zones an operator exported, so the checks need no resolver and no network.
//!
//! Supported: `$ORIGIN`, `$TTL`, `@`, relative and absolute owner names, a blank owner (the previous one), optional
//! TTL and class in either order, parentheses across lines, `;` comments, quoted strings with `\"`, `\\` and `\DDD`
//! escapes, and RFC 3597 generic data (`TYPE257 \# len hex`) for CAA. `$INCLUDE` is refused (no file is opened on a
//! zone's say-so). Records of other types are skipped. CAA values follow RFC 8659 §4.2-4.3 and RFC 8657 (S-CAA).
//!
//! The input is the operator's file, still treated as untrusted: every size is bounded and nothing panics.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Largest zone file read (bytes).
pub const MAX_ZONE_BYTES: u64 = 16 << 20;
/// Most records kept per zone file.
const MAX_RECORDS: usize = 1_000_000;
/// Longest logical record (bytes, parentheses joined).
const MAX_RECORD_BYTES: usize = 64 * 1024;
/// Longest CNAME chain followed.
pub const MAX_CNAME_DEPTH: usize = 8;

/// The data of one record this reader keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// An address (A or AAAA).
    Addr(IpAddr),
    /// A CNAME target (normalised).
    Cname(String),
    /// A CAA record.
    Caa {
        /// Flags (bit 7: issuer critical).
        flags: u8,
        /// Property tag, lower case.
        tag: String,
        /// Property value.
        value: String,
    },
}

/// One CAA record as (flags, tag in lower case, value).
pub type CaaRecord = (u8, String, String);

/// One record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Owner name: lower case, without the trailing dot.
    pub name: String,
    /// Data.
    pub data: Data,
}

/// The records of one or more zone files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Zones {
    /// Every kept record.
    pub records: Vec<Record>,
}

#[derive(Debug, Clone)]
struct Tok {
    text: String,
    quoted: bool,
}

/// Splits one logical record into tokens; `;` outside quotes ends it. Returns (tokens, paren depth change).
fn tokenize(line: &str, depth: &mut i32, out: &mut Vec<Tok>) -> Result<(), String> {
    let mut chars = line.chars().peekable();
    let mut cur = String::new();
    let mut in_tok = false;
    let flush = |cur: &mut String, in_tok: &mut bool, out: &mut Vec<Tok>| {
        if *in_tok {
            out.push(Tok {
                text: std::mem::take(cur),
                quoted: false,
            });
            *in_tok = false;
        }
    };
    while let Some(c) = chars.next() {
        match c {
            ';' => break,
            '"' => {
                flush(&mut cur, &mut in_tok, out);
                let mut s = String::new();
                let mut closed = false;
                while let Some(q) = chars.next() {
                    match q {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => s.push_str(&unescape_one(&mut chars)),
                        other => s.push(other),
                    }
                }
                if !closed {
                    return Err("unterminated quoted string".to_owned());
                }
                out.push(Tok {
                    text: s,
                    quoted: true,
                });
            }
            '(' => {
                flush(&mut cur, &mut in_tok, out);
                *depth += 1;
                if *depth > 1 {
                    return Err("nested parentheses".to_owned());
                }
            }
            ')' => {
                flush(&mut cur, &mut in_tok, out);
                *depth -= 1;
                if *depth < 0 {
                    return Err("unbalanced ')'".to_owned());
                }
            }
            '\\' => {
                // Keep the escape for names and generic data; `\#` must survive as itself.
                cur.push('\\');
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
                in_tok = true;
            }
            c if c.is_whitespace() => flush(&mut cur, &mut in_tok, out),
            c => {
                cur.push(c);
                in_tok = true;
            }
        }
    }
    flush(&mut cur, &mut in_tok, out);
    Ok(())
}

/// One escape inside a quoted string: `\DDD` (a decimal byte) or `\X` (X itself).
fn unescape_one(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut digits = String::new();
    while digits.len() < 3 {
        match chars.peek() {
            Some(d) if d.is_ascii_digit() => {
                digits.push(*d);
                chars.next();
            }
            _ => break,
        }
    }
    if digits.len() == 3 {
        return match digits.parse::<u8>() {
            Ok(b) => char::from(b).to_string(),
            Err(_) => "?".to_owned(),
        };
    }
    if !digits.is_empty() {
        return digits;
    }
    chars.next().map(|c| c.to_string()).unwrap_or_default()
}

/// A name in canonical form, relative names completed with `origin`.
fn absolute(name: &str, origin: Option<&str>) -> Result<String, String> {
    if name == "@" {
        return origin
            .map(str::to_owned)
            .ok_or_else(|| "'@' without $ORIGIN".to_owned());
    }
    if name.ends_with('.') {
        let n = name.trim_end_matches('.').to_ascii_lowercase();
        return Ok(n);
    }
    match origin {
        Some("") => Ok(name.to_ascii_lowercase()),
        Some(o) => Ok(format!("{}.{o}", name.to_ascii_lowercase())),
        None => Err(format!("relative name {name:?} without $ORIGIN")),
    }
}

fn is_ttl(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && s.bytes().all(|b| {
            b.is_ascii_digit() || matches!(b.to_ascii_lowercase(), b's' | b'm' | b'h' | b'd' | b'w')
        })
}

fn is_class(s: &str) -> bool {
    matches!(s.to_ascii_uppercase().as_str(), "IN" | "CH" | "HS" | "CS")
        || s.to_ascii_uppercase()
            .strip_prefix("CLASS")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// RFC 3597 generic data: `\# <len> <hex>...`.
fn generic_bytes(rdata: &[Tok]) -> Result<Vec<u8>, String> {
    let (Some(mark), Some(len)) = (rdata.first(), rdata.get(1)) else {
        return Err("generic data needs \\# and a length".to_owned());
    };
    if mark.text != "\\#" {
        return Err("TYPE257 data must use the \\# form".to_owned());
    }
    let len: usize = len
        .text
        .parse()
        .map_err(|_| "generic data length is not a number".to_owned())?;
    let hex: String = rdata.iter().skip(2).map(|t| t.text.as_str()).collect();
    if !hex.len().is_multiple_of(2) {
        return Err("odd number of hex digits".to_owned());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    for pair in b.chunks(2) {
        let s = std::str::from_utf8(pair).map_err(|_| "bad hex".to_owned())?;
        out.push(u8::from_str_radix(s, 16).map_err(|_| "bad hex".to_owned())?);
    }
    if out.len() != len {
        return Err(format!("generic data has {} bytes, not {len}", out.len()));
    }
    Ok(out)
}

fn caa_from_generic(bytes: &[u8]) -> Result<Data, String> {
    let (Some(&flags), Some(&tlen)) = (bytes.first(), bytes.get(1)) else {
        return Err("CAA data too short".to_owned());
    };
    let tlen = usize::from(tlen);
    let tag = bytes
        .get(2..2 + tlen)
        .ok_or_else(|| "CAA tag longer than the data".to_owned())?;
    let value = bytes.get(2 + tlen..).unwrap_or_default();
    Ok(Data::Caa {
        flags,
        tag: String::from_utf8_lossy(tag).to_ascii_lowercase(),
        value: String::from_utf8_lossy(value).into_owned(),
    })
}

fn caa_from_text(rdata: &[Tok]) -> Result<Data, String> {
    let (Some(flags), Some(tag)) = (rdata.first(), rdata.get(1)) else {
        return Err("CAA needs flags, tag and value".to_owned());
    };
    let flags: u8 = flags
        .text
        .parse()
        .map_err(|_| format!("CAA flags {:?} is not 0-255", flags.text))?;
    if tag.text.is_empty() || !tag.text.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(format!("CAA tag {:?} is not alphanumeric", tag.text));
    }
    let rest: Vec<&Tok> = rdata.iter().skip(2).collect();
    let value = match rest.as_slice() {
        [] => return Err("CAA has no value".to_owned()),
        [one] => one.text.clone(),
        many => many
            .iter()
            .map(|t| t.text.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    };
    Ok(Data::Caa {
        flags,
        tag: tag.text.to_ascii_lowercase(),
        value,
    })
}

impl Zones {
    /// Parses one zone file's text; `origin` is the initial `$ORIGIN` (none: names must be absolute until one is
    /// set).
    pub fn parse(text: &str, origin: Option<&str>) -> Result<Self, String> {
        let mut origin: Option<String> =
            origin.map(|o| o.trim_end_matches('.').to_ascii_lowercase());
        let mut last_owner: Option<String> = None;
        let mut records = Vec::new();
        let mut depth = 0i32;
        let mut toks: Vec<Tok> = Vec::new();
        let mut blank_owner = false;
        let mut start_line = 0usize;
        let mut bytes = 0usize;
        for (i, line) in text.lines().enumerate() {
            let lineno = i + 1;
            if depth == 0 {
                toks.clear();
                blank_owner = line.starts_with([' ', '\t']);
                start_line = lineno;
                bytes = 0;
            }
            bytes = bytes.saturating_add(line.len());
            if bytes > MAX_RECORD_BYTES {
                return Err(format!(
                    "line {start_line}: record longer than {MAX_RECORD_BYTES} bytes"
                ));
            }
            tokenize(line, &mut depth, &mut toks).map_err(|e| format!("line {lineno}: {e}"))?;
            if depth > 0 || toks.is_empty() {
                continue;
            }
            let at = |e: String| format!("line {start_line}: {e}");
            // Directives.
            if let Some(first) = toks
                .first()
                .filter(|t| !t.quoted && !blank_owner && t.text.starts_with('$'))
            {
                match first.text.to_ascii_uppercase().as_str() {
                    "$ORIGIN" => {
                        let o = toks
                            .get(1)
                            .ok_or_else(|| at("$ORIGIN needs a name".to_owned()))?;
                        origin = Some(absolute(&o.text, origin.as_deref()).map_err(at)?);
                    }
                    "$TTL" => {}
                    "$INCLUDE" => {
                        return Err(at("$INCLUDE is not read: export the zone flat".to_owned()));
                    }
                    other => return Err(at(format!("unknown directive {other}"))),
                }
                continue;
            }
            let mut idx = 0usize;
            let owner = if blank_owner {
                last_owner
                    .clone()
                    .ok_or_else(|| at("record without an owner".to_owned()))?
            } else {
                let o = toks.first().ok_or_else(|| at("empty record".to_owned()))?;
                idx = 1;
                absolute(&o.text, origin.as_deref()).map_err(at)?
            };
            last_owner = Some(owner.clone());
            // Optional TTL and class, in either order.
            for _ in 0..2 {
                match toks.get(idx) {
                    Some(t) if !t.quoted && (is_ttl(&t.text) || is_class(&t.text)) => idx += 1,
                    _ => break,
                }
            }
            let Some(rtype) = toks.get(idx).map(|t| t.text.to_ascii_uppercase()) else {
                return Err(at("record without a type".to_owned()));
            };
            let rdata = toks.get(idx + 1..).unwrap_or_default();
            let data = match rtype.as_str() {
                "A" => {
                    let t = rdata
                        .first()
                        .ok_or_else(|| at("A without an address".to_owned()))?;
                    Some(Data::Addr(IpAddr::V4(
                        t.text
                            .parse::<Ipv4Addr>()
                            .map_err(|_| at(format!("A {:?} is not IPv4", t.text)))?,
                    )))
                }
                "AAAA" => {
                    let t = rdata
                        .first()
                        .ok_or_else(|| at("AAAA without an address".to_owned()))?;
                    Some(Data::Addr(IpAddr::V6(t.text.parse::<Ipv6Addr>().map_err(
                        |_| at(format!("AAAA {:?} is not IPv6", t.text)),
                    )?)))
                }
                "CNAME" => {
                    let t = rdata
                        .first()
                        .ok_or_else(|| at("CNAME without a target".to_owned()))?;
                    Some(Data::Cname(
                        absolute(&t.text, origin.as_deref()).map_err(at)?,
                    ))
                }
                "CAA" if rdata.first().is_some_and(|t| t.text == "\\#") => {
                    Some(caa_from_generic(&generic_bytes(rdata).map_err(at)?).map_err(at)?)
                }
                "CAA" => Some(caa_from_text(rdata).map_err(at)?),
                "TYPE257" => {
                    Some(caa_from_generic(&generic_bytes(rdata).map_err(at)?).map_err(at)?)
                }
                _ => None,
            };
            if let Some(data) = data {
                if records.len() >= MAX_RECORDS {
                    return Err(format!("more than {MAX_RECORDS} records"));
                }
                records.push(Record { name: owner, data });
            }
        }
        if depth != 0 {
            return Err(format!("line {start_line}: '(' is never closed"));
        }
        Ok(Self { records })
    }

    /// Reads and parses one file (bounded).
    pub fn load(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.len() > MAX_ZONE_BYTES {
            return Err(format!(
                "{}: larger than {MAX_ZONE_BYTES} bytes",
                path.display()
            ));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text, None).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Adds another file's records.
    pub fn extend(&mut self, other: Zones) {
        self.records.extend(other.records);
    }

    fn cname(&self, name: &str) -> Option<&str> {
        self.records.iter().find_map(|r| match &r.data {
            Data::Cname(t) if r.name == name => Some(t.as_str()),
            _ => None,
        })
    }

    /// The CAA RRset at `name`, following CNAMEs inside these zones (RFC 8659 §3).
    #[must_use]
    pub fn caa_at(&self, name: &str) -> Vec<CaaRecord> {
        let mut cur = name.to_owned();
        for _ in 0..=MAX_CNAME_DEPTH {
            let set: Vec<CaaRecord> = self
                .records
                .iter()
                .filter(|r| r.name == cur)
                .filter_map(|r| match &r.data {
                    Data::Caa { flags, tag, value } => Some((*flags, tag.clone(), value.clone())),
                    _ => None,
                })
                .collect();
            if !set.is_empty() {
                return set;
            }
            match self.cname(&cur) {
                Some(t) => cur = t.to_owned(),
                None => break,
            }
        }
        Vec::new()
    }

    /// The relevant CAA RRset for `domain` (RFC 8659 §3: the first non-empty set climbing towards the root) and
    /// the name it was found at.
    #[must_use]
    pub fn relevant_caa(&self, domain: &str) -> Option<(String, Vec<CaaRecord>)> {
        let mut name = domain.to_owned();
        loop {
            let set = self.caa_at(&name);
            if !set.is_empty() {
                return Some((name, set));
            }
            match name.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => name = parent.to_owned(),
                _ => return None,
            }
        }
    }

    /// The addresses `name` resolves to inside these zones (CNAMEs followed).
    #[must_use]
    pub fn resolve(&self, name: &str) -> Vec<IpAddr> {
        let mut cur = name.to_owned();
        for _ in 0..=MAX_CNAME_DEPTH {
            let addrs: Vec<IpAddr> = self
                .records
                .iter()
                .filter(|r| r.name == cur)
                .filter_map(|r| match r.data {
                    Data::Addr(a) => Some(a),
                    _ => None,
                })
                .collect();
            if !addrs.is_empty() {
                return addrs;
            }
            match self.cname(&cur) {
                Some(t) => cur = t.to_owned(),
                None => break,
            }
        }
        Vec::new()
    }

    /// Every (name, address) pair.
    pub fn addresses(&self) -> impl Iterator<Item = (&str, IpAddr)> {
        self.records.iter().filter_map(|r| match r.data {
            Data::Addr(a) => Some((r.name.as_str(), a)),
            _ => None,
        })
    }
}

/// An `issue` / `issuewild` value (RFC 8659 §4.2): the issuer domain (empty: no CA may issue) and its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueValue {
    /// Issuer domain name, lower case; empty for `;`.
    pub issuer: String,
    /// Parameters in order, tags lower case.
    pub params: Vec<(String, String)>,
}

impl IssueValue {
    /// Parses a value.
    pub fn parse(v: &str) -> Result<Self, String> {
        let (issuer, rest) = match v.split_once(';') {
            Some((i, r)) => (i.trim(), Some(r)),
            None => (v.trim(), None),
        };
        if issuer.contains(char::is_whitespace) {
            return Err(format!("issuer {issuer:?} contains spaces"));
        }
        let mut params = Vec::new();
        for p in rest.unwrap_or("").split(';') {
            let p = p.trim();
            if p.is_empty() {
                continue;
            }
            let (tag, val) = p
                .split_once('=')
                .ok_or_else(|| format!("parameter {p:?} has no '='"))?;
            params.push((tag.trim().to_ascii_lowercase(), val.trim().to_owned()));
        }
        Ok(Self {
            issuer: issuer.to_ascii_lowercase(),
            params,
        })
    }

    /// A parameter's value.
    #[must_use]
    pub fn param(&self, tag: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(t, _)| t == tag)
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: &str = r#"
$ORIGIN example.org.
$TTL 3600
@        IN SOA ns1 hostmaster ( 2026113001 ; serial
                 7200 3600 1209600 300 )
@        IN CAA 0 issue "ca.example; accounturi=https://ca.example/acct/1; validationmethods=dns-01"
         IN CAA 0 iodef "mailto:sec@example.org"
join     300 IN A 198.51.100.9
         IN AAAA 2001:db8::9
www      IN CNAME join
alias    CNAME www.example.org.
core.example.org. A 203.0.113.10
quoted   IN TXT "a ; not a comment" "\"x\""
weird    IN CAA 128 issue "ca.example;accounturi=\059"
gen      IN TYPE257 \# 12 00 05 69737375 65 63612E6578
"#;

    #[test]
    fn a_typical_export_parses() {
        let z = Zones::parse(ZONE, None).unwrap();
        assert_eq!(z.resolve("join.example.org").len(), 2);
        assert_eq!(
            z.resolve("alias.example.org"),
            z.resolve("join.example.org")
        );
        let (at, set) = z.relevant_caa("join.example.org").unwrap();
        assert_eq!(at, "example.org");
        assert_eq!(set.len(), 2);
        let issue = set.iter().find(|(_, t, _)| t == "issue").unwrap();
        let v = IssueValue::parse(&issue.2).unwrap();
        assert_eq!(v.issuer, "ca.example");
        assert_eq!(v.param("accounturi"), Some("https://ca.example/acct/1"));
        assert_eq!(v.param("validationmethods"), Some("dns-01"));
        // `\059` is ';' inside the quoted value, and the critical flag survives.
        let (_, w) = z.relevant_caa("weird.example.org").unwrap();
        assert_eq!(w[0].0, 128);
        assert!(w[0].2.ends_with("accounturi=;"));
        // RFC 3597 generic CAA: flags 0, tag "issue", value "ca.ex".
        let (_, g) = z.relevant_caa("gen.example.org").unwrap();
        assert_eq!(g[0], (0, "issue".to_owned(), "ca.ex".to_owned()));
        assert!(
            z.addresses()
                .any(|(n, a)| n == "core.example.org" && a.to_string() == "203.0.113.10")
        );
    }

    #[test]
    fn hostile_or_broken_input_is_an_error_not_a_panic() {
        for bad in [
            "$INCLUDE /etc/shadow",
            "@ IN A 1.2.3.4",
            "x.example. IN A 300.1.1.1",
            "x.example. IN CAA 0 issue \"unterminated",
            "x.example. IN CAA 999 issue \"a\"",
            "x.example. ( IN A ( 1.2.3.4 ) )",
            "x.example. IN A 1.2.3.4 )",
            "x.example. IN A (\n 1.2.3.4",
            "x.example. IN TYPE257 \\# 9 00",
            "x.example. IN TYPE257 \\# 2 0",
            "x.example. IN TYPE257 \\# 3 0005",
            "  IN A 1.2.3.4",
            "$WHAT x",
        ] {
            assert!(Zones::parse(bad, None).is_err(), "{bad:?}");
        }
        assert!(Zones::parse(&format!("x. TXT \"{}\"", "a".repeat(70_000)), None).is_err());
        // Escapes at the end of input and odd bytes are tolerated.
        let _ = Zones::parse("x. TXT \"\\", None);
        let _ = Zones::parse("x. TXT \\", None);
        let _ = Zones::parse("x. CAA 0 issue \"\\9\"", None);
    }

    #[test]
    fn cname_loops_end() {
        let z = Zones::parse(
            "a.example. CNAME b.example.\nb.example. CNAME a.example.\n",
            None,
        )
        .unwrap();
        assert!(z.resolve("a.example").is_empty());
        assert!(z.caa_at("a.example").is_empty());
        assert!(z.relevant_caa("a.example").is_none());
    }

    #[test]
    fn issue_values() {
        let v = IssueValue::parse(";").unwrap();
        assert!(v.issuer.is_empty() && v.params.is_empty());
        let v =
            IssueValue::parse(" CA.example ; accounturi = u ;; validationmethods=dns-01,http-01 ")
                .unwrap();
        assert_eq!(v.issuer, "ca.example");
        assert_eq!(v.param("validationmethods"), Some("dns-01,http-01"));
        assert!(IssueValue::parse("ca example").is_err());
        assert!(IssueValue::parse("ca.example; junk").is_err());
    }
}
