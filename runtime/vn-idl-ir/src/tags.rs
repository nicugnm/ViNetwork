// SPDX-License-Identifier: MIT OR Apache-2.0
//! `@vn` doc-comment tags (ADR-0006 §2). WIT has no custom attributes (W02), so the ViNetwork
//! profile lives in an item's last `///` lines: `/// @vn key[=value] key(args) ...`.
//!
//! Grammar of one tag line (after `@vn`): whitespace-separated tokens; a token is
//! `key`, `key=value`, `key(args)` or `key(args)=value`, where `key` is kebab-case and `args` is
//! balanced parentheses (whitespace allowed inside). Doc text is untrusted input (third-party
//! resource schemas), so every limit below is checked and nothing here panics.

use serde::{Deserialize, Serialize};

/// Maximum `@vn` tokens on one line and maximum bytes of one tag line [INVENTED].
pub const MAX_TOKENS_PER_LINE: usize = 64;
/// Maximum bytes of one tag line [INVENTED].
pub const MAX_LINE_BYTES: usize = 2048;
/// Maximum parenthesis nesting inside tag arguments [INVENTED].
pub const MAX_PAREN_DEPTH: usize = 8;

/// One parsed tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<String>,
}

impl Tag {
    /// Canonical text of the tag, as written in WIT (`key(args)=value`).
    pub fn canonical(&self) -> String {
        let mut s = self.key.clone();
        if let Some(a) = &self.args {
            s.push('(');
            s.push_str(a);
            s.push(')');
        }
        if let Some(v) = &self.value {
            s.push('=');
            s.push_str(v);
        }
        s
    }
}

/// An empty tag list with a `'static` lifetime.
pub static EMPTY_TAGS: Tags = Tags(Vec::new());

/// The ordered tag list of one item.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Tags(pub Vec<Tag>);

impl Tags {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn get(&self, key: &str) -> Option<&Tag> {
        self.0.iter().find(|t| t.key == key)
    }
    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    pub fn value(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|t| t.value.as_deref())
    }
    pub fn args(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|t| t.args.as_deref())
    }
    pub fn iter(&self) -> impl Iterator<Item = &Tag> {
        self.0.iter()
    }
    /// Space-separated canonical text, sorted (used by the lock file and the diff).
    pub fn canonical_sorted(&self) -> String {
        let mut v: Vec<String> = self.0.iter().map(Tag::canonical).collect();
        v.sort();
        v.join(" ")
    }
    /// Parsed `range=min..max`.
    pub fn range(&self) -> Option<Result<Range, String>> {
        self.value("range").map(Range::parse)
    }
    /// Parsed `max-len=<n>`.
    pub fn max_len(&self) -> Option<Result<u64, String>> {
        self.value("max-len").map(parse_u64)
    }
    /// Parsed `max-bytes=<n>`.
    pub fn max_bytes(&self) -> Option<Result<u64, String>> {
        self.value("max-bytes").map(parse_u64)
    }
}

/// An inclusive numeric range from `range=min..max` (either side may be fractional or negative).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Range {
    pub min: f64,
    pub max: f64,
}

impl Range {
    pub fn parse(s: &str) -> Result<Range, String> {
        let Some((a, b)) = s.split_once("..") else {
            return Err(format!("range `{s}` is not `min..max`"));
        };
        let min = parse_number(a)?;
        let max = parse_number(b)?;
        if min > max {
            return Err(format!("range `{s}` has min > max"));
        }
        Ok(Range { min, max })
    }
    /// True if every value of the range is an integer bound (both ends integral).
    pub fn is_integral(&self) -> bool {
        self.min.fract() == 0.0 && self.max.fract() == 0.0
    }
}

/// A finite decimal number with optional `_` separators and `e` exponents (`1e6`).
pub fn parse_number(s: &str) -> Result<f64, String> {
    let t: String = s.trim().chars().filter(|c| *c != '_').collect();
    if t.is_empty() || t.len() > 40 {
        return Err(format!("`{s}` is not a number"));
    }
    if !t
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E'))
    {
        return Err(format!("`{s}` is not a number"));
    }
    match t.parse::<f64>() {
        Ok(v) if v.is_finite() => Ok(v),
        _ => Err(format!("`{s}` is not a finite number")),
    }
}

/// A non-negative integer with optional `_` separators.
pub fn parse_u64(s: &str) -> Result<u64, String> {
    let t: String = s.trim().chars().filter(|c| *c != '_').collect();
    t.parse::<u64>()
        .map_err(|_| format!("`{s}` is not a non-negative integer"))
}

/// Parsed `rate=<n>/s`.
pub fn parse_rate(s: &str) -> Result<u64, String> {
    let Some(n) = s.strip_suffix("/s") else {
        return Err(format!("rate `{s}` is not `<n>/s`"));
    };
    parse_u64(n)
}

/// The result of splitting an item's docs into user text and tag lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SplitDocs {
    /// The documentation with every `@vn` line removed (published docs strip them, ADR-0006 §1).
    pub text: String,
    /// Raw tag lines (text after `@vn`), in order.
    pub tag_lines: Vec<String>,
    /// True if a non-empty text line follows a tag line (tags must be the last doc lines).
    pub misplaced: bool,
}

/// Split `docs` into text and `@vn` lines.
pub fn split_docs(docs: Option<&str>) -> SplitDocs {
    let mut out = SplitDocs::default();
    let Some(docs) = docs else { return out };
    let mut text_lines: Vec<&str> = Vec::new();
    let mut seen_tag = false;
    for line in docs.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("@vn")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            out.tag_lines.push(rest.trim().to_string());
            seen_tag = true;
            continue;
        }
        if seen_tag && !trimmed.is_empty() {
            out.misplaced = true;
        }
        text_lines.push(line);
    }
    while text_lines.last().is_some_and(|l| l.trim().is_empty()) {
        text_lines.pop();
    }
    out.text = text_lines.join("\n");
    out
}

/// Parse the text after `@vn` on one line.
pub fn parse_tag_line(line: &str) -> Result<Vec<Tag>, String> {
    if line.len() > MAX_LINE_BYTES {
        return Err(format!("`@vn` line longer than {MAX_LINE_BYTES} bytes"));
    }
    let mut tags = Vec::new();
    let mut chars = line.char_indices().peekable();
    loop {
        while chars.next_if(|(_, c)| c.is_whitespace()).is_some() {}
        let Some(&(start, _)) = chars.peek() else {
            break;
        };
        if tags.len() >= MAX_TOKENS_PER_LINE {
            return Err(format!(
                "more than {MAX_TOKENS_PER_LINE} tags on one `@vn` line"
            ));
        }
        // key
        let mut key_end = start;
        while let Some((i, c)) =
            chars.next_if(|(_, c)| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        {
            key_end = i.saturating_add(c.len_utf8());
        }
        let key = line.get(start..key_end).unwrap_or_default().to_string();
        if key.is_empty() || key.starts_with('-') || key.ends_with('-') {
            let bad: String = line
                .get(start..)
                .unwrap_or_default()
                .chars()
                .take(24)
                .collect();
            return Err(format!("expected a kebab-case tag name at `{bad}`"));
        }
        // args
        let mut args = None;
        if chars.next_if(|(_, c)| *c == '(').is_some() {
            let mut depth = 1usize;
            let mut buf = String::new();
            loop {
                let Some((_, c)) = chars.next() else {
                    return Err(format!("unbalanced `(` in tag `{key}`"));
                };
                if c == '(' {
                    depth = depth.saturating_add(1);
                    if depth > MAX_PAREN_DEPTH {
                        return Err(format!(
                            "tag `{key}` nests parentheses deeper than {MAX_PAREN_DEPTH}"
                        ));
                    }
                } else if c == ')' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
                buf.push(c);
            }
            args = Some(buf.trim().to_string());
        }
        // value
        let mut value = None;
        if chars.next_if(|(_, c)| *c == '=').is_some() {
            let mut buf = String::new();
            while let Some((_, c)) = chars.next_if(|(_, c)| !c.is_whitespace()) {
                buf.push(c);
            }
            if buf.is_empty() {
                return Err(format!("tag `{key}=` has an empty value"));
            }
            value = Some(buf);
        }
        // the token must end here
        if let Some(&(_, c)) = chars.peek()
            && !c.is_whitespace()
        {
            return Err(format!("unexpected `{c}` after tag `{key}`"));
        }
        tags.push(Tag { key, value, args });
    }
    Ok(tags)
}

/// Where a tag may appear.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pos {
    Interface,
    Record,
    Alias,
    Variant,
    Enum,
    Flags,
    Resource,
    Field,
    Param,
    Function,
    World,
}

impl Pos {
    pub fn describe(self) -> &'static str {
        match self {
            Pos::Interface => "interface",
            Pos::Record => "record",
            Pos::Alias => "type alias",
            Pos::Variant => "variant",
            Pos::Enum => "enum",
            Pos::Flags => "flags",
            Pos::Resource => "resource",
            Pos::Field => "field",
            Pos::Param => "parameter",
            Pos::Function => "function",
            Pos::World => "world",
        }
    }
}

/// Whether a tag takes a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arity {
    /// `key`
    Flag,
    /// `key=value`
    Value,
    /// `key(args)`
    Args,
}

/// One row of the tag table.
#[derive(Clone, Copy, Debug)]
pub struct TagSpec {
    pub key: &'static str,
    pub positions: &'static [Pos],
    pub arity: Arity,
    /// Where the tag is defined: an ADR-0006 §2 row, or `profile` for the M2 additions of this crate.
    pub source: &'static str,
}

use Pos::*;
const ANY_GATED: &[Pos] = &[
    Interface, Record, Alias, Variant, Enum, Flags, Resource, Function,
];
const TYPES: &[Pos] = &[Record, Alias, Variant, Enum, Flags];

/// The tag table: ADR-0006 rev 4.1 §2 plus the profile additions marked `profile` (see sdk/api/README.md).
pub const TAGS: &[TagSpec] = &[
    TagSpec {
        key: "safe-int",
        positions: &[Alias],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "entity-id",
        positions: &[Alias],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "opaque-int",
        positions: &[Alias],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "receiver",
        positions: &[Interface],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "native-type",
        positions: &[Record],
        arity: Arity::Args,
        source: "adr",
    },
    TagSpec {
        key: "cost",
        positions: &[Function],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "max-results",
        positions: &[Function],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "range",
        positions: &[Field, Param, Alias],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "max-len",
        positions: &[Field, Param, Alias],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "allow-nonfinite",
        positions: &[Field, Param, Alias],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "finite",
        positions: &[Field, Param, Alias],
        arity: Arity::Flag,
        source: "task",
    },
    TagSpec {
        key: "component",
        positions: &[Record],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "replicate",
        positions: &[Record],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "persist",
        positions: &[Record],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "max-bytes",
        positions: &[Record],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "space-change",
        positions: &[Record],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "state",
        positions: &[Record],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "scope",
        positions: &[Record],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "view",
        positions: &[Record],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "net-event",
        positions: &[Record],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "dir",
        positions: &[Record],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "rate",
        positions: &[Record],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "burst",
        positions: &[Record],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "attest",
        positions: &[Record],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "audience",
        positions: &[Record],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "reach",
        positions: &[Field],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "ui-message",
        positions: &[Record],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "export",
        positions: &[Interface],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "service",
        positions: &[Interface],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "placement",
        positions: &[Interface],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "key",
        positions: &[Interface],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "plugin-service",
        positions: &[Interface],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "callers",
        positions: &[Function],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "mutating",
        positions: &[Function],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "fenced",
        positions: &[Function],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "receipt",
        positions: &[Function],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "receipt-bind",
        positions: &[Function],
        arity: Arity::Args,
        source: "adr",
    },
    TagSpec {
        key: "unbound",
        positions: &[Field],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "server-only",
        positions: &[Interface],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "exclusive-with",
        positions: &[Interface],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "provenance",
        positions: &[Interface],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "spatial",
        positions: &[Function],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "errors",
        positions: &[Function],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "yields",
        positions: &[Function],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "capability",
        positions: &[Interface, Function],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "consent",
        positions: &[Interface],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "class",
        positions: &[Function],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "thread",
        positions: &[Function],
        arity: Arity::Value,
        source: "adr",
    },
    TagSpec {
        key: "options",
        positions: &[Record],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "open",
        positions: &[Variant, Enum, Flags],
        arity: Arity::Flag,
        source: "adr",
    },
    TagSpec {
        key: "replaced-by",
        positions: ANY_GATED,
        arity: Arity::Value,
        source: "adr",
    },
    // ---- profile additions (M2 spike findings; need runtime-architect ratification in ADR-0006 §2)
    TagSpec {
        key: "namespace",
        positions: &[Interface],
        arity: Arity::Value,
        source: "profile",
    },
    TagSpec {
        key: "root",
        positions: &[Interface],
        arity: Arity::Flag,
        source: "profile",
    },
    TagSpec {
        key: "brand",
        positions: &[Alias, Record],
        arity: Arity::Flag,
        source: "profile",
    },
    TagSpec {
        key: "typed",
        positions: &[Function],
        arity: Arity::Value,
        source: "profile",
    },
    TagSpec {
        key: "payload",
        positions: &[Function],
        arity: Arity::Value,
        source: "profile",
    },
    TagSpec {
        key: "handler",
        positions: &[Function],
        arity: Arity::Value,
        source: "profile",
    },
    TagSpec {
        key: "hook",
        positions: &[Function],
        arity: Arity::Value,
        source: "profile",
    },
    TagSpec {
        key: "param",
        positions: &[Function],
        arity: Arity::Value,
        source: "profile",
    },
];

/// Look up a tag in the table.
pub fn spec(key: &str) -> Option<&'static TagSpec> {
    TAGS.iter().find(|t| t.key == key)
}

/// True if `pos` is one of the type positions.
pub fn is_type_pos(pos: Pos) -> bool {
    TYPES.contains(&pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tags() {
        let t = parse_tag_line("net-event dir=client->sim rate=1/s burst=2 max-bytes=8 attest audience=plugin:acme-bank/shop")
            .unwrap();
        assert_eq!(t.len(), 7);
        assert_eq!(t[1].value.as_deref(), Some("client->sim"));
        assert_eq!(t[6].value.as_deref(), Some("plugin:acme-bank/shop"));
        let t = parse_tag_line("mutating receipt=acme:shop/types.buy-request receipt-bind(p.item = item, p.count = count) errors=value")
            .unwrap();
        assert_eq!(t[2].args.as_deref(), Some("p.item = item, p.count = count"));
        let t = parse_tag_line("native-type(luau=vector, ts=Vec3)").unwrap();
        assert_eq!(t[0].args.as_deref(), Some("luau=vector, ts=Vec3"));
    }

    #[test]
    fn rejects_bad_tags() {
        assert!(parse_tag_line("Range=1..2").is_err());
        assert!(parse_tag_line("range=").is_err());
        assert!(parse_tag_line("receipt-bind(a = b").is_err());
        assert!(parse_tag_line("a(b)c").is_err());
        assert!(parse_tag_line(&"x ".repeat(100)).is_err());
        assert!(parse_tag_line(&"(".repeat(4000)).is_err());
    }

    #[test]
    fn splits_docs() {
        let s = split_docs(Some("Hello.\n\nMore.\n@vn safe-int\n@vn entity-id"));
        assert_eq!(s.text, "Hello.\n\nMore.");
        assert_eq!(s.tag_lines, vec!["safe-int", "entity-id"]);
        assert!(!s.misplaced);
        let s = split_docs(Some("@vn safe-int\nText after."));
        assert!(s.misplaced);
        let s = split_docs(Some("@vnx not a tag"));
        assert!(s.tag_lines.is_empty());
    }

    #[test]
    fn ranges() {
        let r = Range::parse("1..500").unwrap();
        assert_eq!((r.min, r.max), (1.0, 500.0));
        assert!(Range::parse("-1.5..1e3").is_ok());
        assert!(Range::parse("5..1").is_err());
        assert!(Range::parse("a..b").is_err());
        assert!(Range::parse("1e999..2").is_err());
        assert_eq!(parse_rate("10/s").unwrap(), 10);
        assert!(parse_rate("10").is_err());
    }
}
