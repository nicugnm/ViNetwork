// SPDX-License-Identifier: MIT OR Apache-2.0
//! Identifier case conversion and keyword escaping for every target language (ADR-0006 §5:
//! camelCase members, PascalCase types; Rust snake_case). WIT identifiers are kebab-case (W03).

/// `ttl-s` -> `ttlS`.
pub fn camel(kebab: &str) -> String {
    let mut out = String::with_capacity(kebab.len());
    let mut upper = false;
    for (i, ch) in kebab.chars().enumerate() {
        if ch == '-' || ch == '_' || ch == '.' {
            upper = true;
            continue;
        }
        if upper && i > 0 {
            out.extend(ch.to_uppercase());
        } else {
            out.push(ch);
        }
        upper = false;
    }
    out
}

/// `lease-error` -> `LeaseError`.
pub fn pascal(kebab: &str) -> String {
    let mut out = String::with_capacity(kebab.len());
    let mut upper = true;
    for ch in kebab.chars() {
        if ch == '-' || ch == '_' || ch == '.' || ch == ':' || ch == '/' {
            upper = true;
            continue;
        }
        if upper {
            out.extend(ch.to_uppercase());
        } else {
            out.push(ch);
        }
        upper = false;
    }
    out
}

/// `lease-error` -> `lease_error`.
pub fn snake(kebab: &str) -> String {
    kebab
        .chars()
        .map(|c| {
            if c == '-' || c == '.' || c == ':' || c == '/' {
                '_'
            } else {
                c
            }
        })
        .collect()
}

/// `max-len` -> `MAX_LEN`.
pub fn screaming(kebab: &str) -> String {
    snake(kebab).to_uppercase()
}

const RUST_KEYWORDS: &[&str] = &[
    "as", "break", "const", "continue", "else", "enum", "extern", "false", "fn", "for", "if",
    "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "static",
    "struct", "trait", "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn",
    "abstract", "become", "box", "do", "final", "macro", "override", "priv", "typeof", "unsized",
    "virtual", "yield", "try", "gen",
];
const RUST_NON_RAW: &[&str] = &["self", "Self", "super", "crate", "_"];

/// A Rust value identifier (field, parameter, function) in snake_case, escaped.
pub fn rust_ident(kebab: &str) -> String {
    let s = snake(kebab);
    if RUST_NON_RAW.contains(&s.as_str()) {
        format!("{s}_")
    } else if RUST_KEYWORDS.contains(&s.as_str()) {
        format!("r#{s}")
    } else {
        s
    }
}

/// A Rust type identifier in PascalCase (never a keyword after conversion except `Self`).
pub fn rust_type(kebab: &str) -> String {
    let p = pascal(kebab);
    if p == "Self" { "Self_".to_string() } else { p }
}

/// A Rust module name for a package or interface.
pub fn rust_mod(kebab: &str) -> String {
    rust_ident(kebab)
}

const TS_RESERVED: &[&str] = &[
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "new",
    "null",
    "return",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "var",
    "void",
    "while",
    "with",
    "yield",
    "let",
    "static",
    "implements",
    "interface",
    "package",
    "private",
    "protected",
    "public",
    "await",
    "arguments",
    "eval",
    "undefined",
];

/// A TypeScript parameter or binding name (camelCase, reserved words suffixed with `_`).
pub fn ts_param(kebab: &str) -> String {
    let c = camel(kebab);
    if TS_RESERVED.contains(&c.as_str()) {
        format!("{c}_")
    } else {
        c
    }
}

/// A TypeScript property name: reserved words are legal property names, so only camelCase.
pub fn ts_prop(kebab: &str) -> String {
    camel(kebab)
}

const LUAU_RESERVED: &[&str] = &[
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function", "if", "in", "local",
    "nil", "not", "or", "repeat", "return", "then", "true", "until", "while", "continue", "type",
    "export", "typeof",
];

/// A Luau parameter name.
pub fn luau_param(kebab: &str) -> String {
    let c = camel(kebab);
    if LUAU_RESERVED.contains(&c.as_str()) {
        format!("{c}_")
    } else {
        c
    }
}

/// A Luau table key in a type or constructor: `name` or `["end"]` for reserved words.
pub fn luau_key(kebab: &str) -> String {
    let c = camel(kebab);
    if LUAU_RESERVED.contains(&c.as_str()) {
        format!("[\"{c}\"]")
    } else {
        c
    }
}

/// Escape text for a double-quoted string literal in Rust, TS or Luau (ASCII-safe subset).
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// TS string-literal quoting (`\u{..}` is valid in TS too, but use `\x..` style for control chars).
pub fn ts_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Luau string-literal quoting.
pub fn luau_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\{:03}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Plugin id of a package: `acme:bank` -> `acme-bank` (ADR-0006 §3b `@plugin/acme-bank`).
pub fn package_module_id(package: &str) -> String {
    package.replace(':', "-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cases() {
        assert_eq!(camel("ttl-s"), "ttlS");
        assert_eq!(camel("on-entity-arrived"), "onEntityArrived");
        assert_eq!(pascal("lease-error"), "LeaseError");
        assert_eq!(pascal("vn:types/core"), "VnTypesCore");
        assert_eq!(snake("acquire-opts"), "acquire_opts");
        assert_eq!(screaming("max-len"), "MAX_LEN");
        assert_eq!(rust_ident("type"), "r#type");
        assert_eq!(rust_ident("self"), "self_");
        assert_eq!(rust_ident("fn"), "r#fn");
        assert_eq!(ts_param("default"), "default_");
        assert_eq!(luau_key("end"), "[\"end\"]");
        assert_eq!(luau_param("function"), "function_");
        assert_eq!(package_module_id("acme:bank"), "acme-bank");
        assert_eq!(quote("a\"b\n"), "\"a\\\"b\\n\"");
    }
}
