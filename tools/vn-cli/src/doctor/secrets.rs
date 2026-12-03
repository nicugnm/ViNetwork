// SPDX-License-Identifier: MIT OR Apache-2.0
//! Inline secrets in a world's config files, its environment and its command lines (contracts §5.7: secrets live in
//! `secrets/`, 0700/0600 with one subdirectory per child, and are "never inline in config, environment or argv
//! (`vn doctor` refuses them)").
//!
//! | Check | Fails when |
//! |---|---|
//! | `config.secrets` | a TOML or `.env` file in the world directory (outside `secrets/`, `data/`, `run/`, `offline/`) holds key material |
//! | `env.secrets` | the environment of a running `vn-server` of this world (`/proc/<pid>/environ`), or, while none runs, of the shell `vn doctor` runs in, holds key material ([`env_check`]) |
//! | `argv.secrets` | a running `vn-server` process of this world has key material on its command line (`/proc/<pid>/cmdline` is readable by every local user) |
//! | `client.secrets` | a file a resource ships to every player (its client tree, built manifest, `events.json`) holds key material ([`client_check`]) |
//!
//! Key material ([`classify`]) is, under any name: a PEM block other than a certificate or public key, an age secret
//! key, a URL with a password (`postgres://app:pw@db/x`), a connection string with a `password=` / `pwd=`, an
//! `Authorization` value or `Bearer`/`Basic`/`Token` credential, a webhook URL (the URL is the credential) or a URL
//! with a credential in its query; and a literal under a secret name ([`name_class`]): `password`, `passphrase`,
//! `authorization`, `private_key`, `secret_key`, `client_secret`, `api_key`, `access_token`, ... with any literal
//! value; `key`, `token`, `secret(s)`, `credential(s)`, `seed`, `psk`, `hmac` with an opaque value of 16 bytes or
//! more. A strong name wins over a public word (`cert_password`); a public word makes a name plain only for public
//! material (`public_key`, `ca_cert`, `key_fingerprint`; `verify_token` is a secret). Values that say where a secret
//! lives (a path made of path segments, `file:` / `secret:` / `env:` references, exactly `$VAR` or `${VAR}`, a file
//! name) and names that describe a secret rather than hold it (`*_file`, `*_path`, `*_id`, `*_secs`, ...) pass; a
//! value that merely starts with `/`, `$` or `~` is not a reference. Reports name the file and key path or line, the
//! variable, or the pid and flag; never a value.
//! The name and value heuristics are `[INVENTED]` (no standard defines "looks like a secret"); they err towards
//! reporting, and the remedy is always the same: move the value into `secrets/` and point at it.

use std::path::{Path, PathBuf};

use super::host::{Host, Proc};
use super::{Check, Status, check};

/// Largest config file read (bytes) `[INVENTED]`.
const MAX_CONFIG: u64 = 1 << 20;
/// Most config files looked at.
const MAX_FILES: usize = 512;
/// Depth below the world directory searched for config files.
const MAX_DEPTH: usize = 3;
/// World subdirectories that are not config: secrets (where keys belong), store data, runtime state, the offline root
/// key (the `root-key` check's business).
const NOT_CONFIG: [&str; 4] = ["secrets", "data", "run", "offline"];
/// Opaque literals under a weak secret name are key material from this many bytes on `[INVENTED]`.
const WEAK_MIN_LEN: usize = 16;

/// How much a name says about its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameClass {
    /// Not a secret name.
    Plain,
    /// `key`, `token`, `secret(s)`, ...: an opaque value of [`WEAK_MIN_LEN`] bytes or more is key material.
    Weak,
    /// `password`, `private_key`, `api_key`, ...: any literal value is key material.
    Strong,
}

/// Lower-case words of a name: split at anything but letters and digits, and at lower → upper case changes
/// (`apiKey`, `DB_PASSWORD`, `client-secret`, `front.acme_key`).
fn words(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Last words of names that describe a secret (where it is, how long it lives, what it is called) instead of holding it.
const DESCRIBES: &[&str] = &[
    "file",
    "files",
    "path",
    "paths",
    "dir",
    "dirs",
    "env",
    "var",
    "ref",
    "refs",
    "id",
    "ids",
    "name",
    "names",
    "header",
    "len",
    "length",
    "bits",
    "size",
    "bytes",
    "secs",
    "seconds",
    "ms",
    "days",
    "hours",
    "mins",
    "minutes",
    "ttl",
    "lifetime",
    "alg",
    "algorithm",
    "kind",
    "type",
    "format",
    "count",
    "max",
    "min",
    "limit",
    "rate",
    "interval",
    "rotation",
    "version",
    "hint",
    "mode",
    "prefix",
    "suffix",
    "url",
    "uri",
    "endpoint",
    "host",
    "port",
    "addr",
    "address",
    "socket",
    "sock",
    "home",
    "bin",
    "cmd",
    "command",
    "enabled",
    "required",
    "allowed",
    "audience",
    "issuer",
    "scope",
    "scopes",
    "policy",
    "store",
    "provider",
    "location",
];
/// Words that mark public material.
const PUBLIC: &[&str] = &[
    "public",
    "pub",
    "pubkey",
    "verifying",
    "verify",
    "fingerprint",
    "fingerprints",
    "digest",
    "digests",
    "sha256",
    "hash",
    "cert",
    "certs",
    "certificate",
    "certificates",
];
/// Words whose value is a secret whatever it looks like.
const STRONG_WORDS: &[&str] = &[
    "password",
    "passwords",
    "passphrase",
    "passwd",
    "pwd",
    "privkey",
    "authorization",
];
/// Word pairs (adjacent) whose value is a secret whatever it looks like.
const STRONG_PAIRS: &[(&str, &str)] = &[
    ("private", "key"),
    ("secret", "key"),
    ("signing", "key"),
    ("client", "secret"),
    ("shared", "secret"),
    ("webhook", "secret"),
    ("api", "key"),
    ("access", "key"),
    ("access", "token"),
    ("auth", "token"),
    ("refresh", "token"),
    ("bearer", "token"),
];
/// Words whose long opaque value is a secret.
const WEAK_WORDS: &[&str] = &[
    "key",
    "keys",
    "apikey",
    "token",
    "tokens",
    "secret",
    "secrets",
    "credential",
    "credentials",
    "creds",
    "seed",
    "psk",
    "hmac",
];

/// Words that make the key they qualify public (`public_key`, `verifying_key`, `verify_key`, `pub_key`), never a
/// token or password (`verify_token` is a shared secret).
const PUBLIC_QUALIFIERS: &[&str] = &["public", "pub", "verifying", "verify"];

/// What a name says about its value (module docs). Order matters (W6secu-13): a name that says *where* a secret is
/// (`password_file`) is plain; a strong name wins over public words (`cert_password` is a password); a public word
/// makes a name plain only when it names public material (`ca_cert`, `key_fingerprint`, `public_key`).
pub fn name_class(name: &str) -> NameClass {
    let w = words(name);
    let Some(last) = w.last() else {
        return NameClass::Plain;
    };
    if DESCRIBES.contains(&last.as_str()) {
        return NameClass::Plain;
    }
    let strong = w.iter().any(|x| STRONG_WORDS.contains(&x.as_str()))
        || w.windows(2).any(|p| {
            STRONG_PAIRS
                .iter()
                .any(|(a, b)| p.first().is_some_and(|x| x == a) && p.get(1).is_some_and(|x| x == b))
        })
        || w == ["secret"];
    if strong {
        return NameClass::Strong;
    }
    let public = PUBLIC.contains(&last.as_str())
        || w.windows(2).any(|p| {
            p.first()
                .is_some_and(|x| PUBLIC_QUALIFIERS.contains(&x.as_str()))
                && p.get(1).is_some_and(|x| x == "key" || x == "keys")
        });
    if public {
        NameClass::Plain
    } else if w.iter().any(|x| WEAK_WORDS.contains(&x.as_str())) {
        NameClass::Weak
    } else {
        NameClass::Plain
    }
}

/// A run of at least 8 characters mixing upper case, lower case and digits: what random keys look like and path
/// segments, variable names and words do not.
fn opaque_segment(s: &str) -> bool {
    s.len() >= 8
        && s.bytes().any(|c| c.is_ascii_uppercase())
        && s.bytes().any(|c| c.is_ascii_lowercase())
        && s.bytes().any(|c| c.is_ascii_digit())
}

/// `$NAME` or `${NAME}` exactly (a default such as `${NAME:-hunter2}` holds a literal, so it is not a reference).
fn is_env_reference(t: &str) -> bool {
    let name = match t.strip_prefix("${") {
        Some(r) => match r.strip_suffix('}') {
            Some(n) => n,
            None => return false,
        },
        None => match t.strip_prefix('$') {
            Some(n) => n,
            None => return false,
        },
    };
    name.bytes()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// A file-system path: `/a/b`, `./a`, `../a`, `~/a`, `C:\a\b`, made of path-like segments. A value that merely
/// starts with `/` or `~` (a base64 key, a password) is not one (W6secu-13): no `+`, `=` or whitespace, every
/// segment of file-name characters and none opaque, and an absolute path needs two segments or a file extension.
fn is_path(t: &str) -> bool {
    let b = t.as_bytes();
    let drive = b.len() >= 3
        && b.first().is_some_and(u8::is_ascii_alphabetic)
        && b.get(1) == Some(&b':')
        && matches!(b.get(2), Some(b'\\' | b'/'));
    let (rest, absolute) = if drive {
        (t.get(3..).unwrap_or(""), true)
    } else if let Some(r) = t.strip_prefix("./").or_else(|| t.strip_prefix("../")) {
        (r, false)
    } else if let Some(r) = t.strip_prefix("~/") {
        (r, false)
    } else if let Some(r) = t.strip_prefix('/') {
        (r, true)
    } else {
        return false;
    };
    let segments: Vec<&str> = rest.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    let segment_ok = |s: &&str| {
        s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'@'))
            && !opaque_segment(s)
    };
    !segments.is_empty()
        && segments.iter().all(segment_ok)
        && (!absolute || segments.len() >= 2 || segments.iter().any(|s| has_extension(s)))
}

/// `stem.ext` with a 1-5 character extension in one case that contains a letter.
fn has_extension(s: &str) -> bool {
    s.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && (1..=5).contains(&ext.len())
            && ext.bytes().any(|c| c.is_ascii_alphabetic())
            && (ext
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                || ext
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
    })
}

/// True when the value says where a secret lives instead of holding it: a path, a reference, a variable, a file name.
fn is_reference(v: &str) -> bool {
    let t = v.trim();
    let lower = t.to_ascii_lowercase();
    let file_name = has_extension(t)
        && t.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && !opaque_segment(t.rsplit_once('.').map_or(t, |(stem, _)| stem));
    t.is_empty()
        || is_env_reference(t)
        || is_path(t)
        || file_name
        || [
            "file:", "secret:", "secrets:", "secrets/", "env:", "vault:", "keyring:",
        ]
        .iter()
        .any(|p| lower.starts_with(p))
}

/// The value after `key=` in a `k=v` list (`;`, `&`, `?`, `,` or whitespace separated): libpq conninfo
/// (`host=db password=pw`), ADO.NET / ODBC (`Server=x;Password=pw;`), JDBC and URL queries (`?password=pw`).
fn kv_values<'a>(v: &'a str, keys: &[&str]) -> Vec<&'a str> {
    let lower = v.to_ascii_lowercase();
    let mut out = Vec::new();
    for key in keys {
        let pat = format!("{key}=");
        for (i, _) in lower.match_indices(&pat) {
            let boundary = i == 0
                || lower.as_bytes().get(i - 1).is_some_and(|c| {
                    matches!(c, b';' | b'&' | b'?' | b',' | b' ' | b'\t' | b'"' | b'\'')
                });
            if !boundary {
                continue;
            }
            let rest = v.get(i + pat.len()..).unwrap_or("");
            let rest = rest.trim_start_matches(['\'', '"']);
            let val = rest
                .split(|c: char| matches!(c, ';' | '&' | ',' | '\'' | '"') || c.is_whitespace())
                .next()
                .unwrap_or("");
            out.push(val);
        }
    }
    out
}

/// A `password=` (or `pwd=`, `passwd=`) with a literal value inside a connection string or URL query.
fn dsn_password(v: &str) -> bool {
    kv_values(v, &["password", "passwd", "pwd"])
        .iter()
        .any(|p| {
            !p.is_empty()
                && !is_env_reference(p)
                && !p.starts_with("${")
                && !matches!(
                    *p,
                    "nil" | "null" | "none" | "None" | "undefined" | "true" | "false"
                )
        })
}

/// A credential token: 8+ characters of a token alphabet, with a digit, both cases or a base64 symbol (a word such
/// as "authentication" is not one).
fn credential_token(t: &str) -> bool {
    t.len() >= 8
        && t.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._~+/=-:_".contains(&c))
        && !is_env_reference(t)
        && (t.bytes().any(|c| c.is_ascii_digit())
            || t.contains(['+', '/', '='])
            || (t.bytes().any(|c| c.is_ascii_uppercase())
                && t.bytes().any(|c| c.is_ascii_lowercase())))
}

/// Authentication schemes of an `Authorization` value.
const AUTH_SCHEMES: &[&str] = &["bearer", "basic", "token", "digest", "apikey", "bot"];

/// An `Authorization` credential: an `Authorization: <scheme> <token>` / `"Authorization": "<token>"` /
/// `authorization = …` header, or a `Bearer` / `Basic` / `Token` credential anywhere.
fn authorization_value(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    let header = lower.match_indices("authorization").any(|(i, m)| {
        let rest = v.get(i + m.len()..).unwrap_or("");
        let rest = rest.trim_start_matches(['"', '\'']).trim_start();
        let Some(rest) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('=')) else {
            return false;
        };
        let value = rest.trim_start().trim_start_matches(['"', '\'']);
        let value = value.split(['"', '\'']).next().unwrap_or("").trim();
        let token = match value.split_once(' ') {
            Some((scheme, t)) if AUTH_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str()) => {
                t.trim()
            }
            _ => value,
        };
        credential_token(token)
    });
    let scheme = ["bearer ", "basic ", "token "].iter().any(|s| {
        lower.match_indices(s).any(|(i, m)| {
            let cred: String = v
                .get(i + m.len()..)
                .unwrap_or("")
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || "._~+/=-_".contains(*c))
                .collect();
            cred.len() >= 12 && credential_token(&cred)
        })
    });
    header || scheme
}

/// URL hosts and path prefixes whose URL is itself the credential [ASSUMED: the public webhook URL formats of
/// Discord, Slack, Microsoft Teams / Office 365 and Telegram bots as of 2026; any URL whose path has a `webhook`
/// segment followed by an opaque one is treated the same].
const WEBHOOK_URLS: &[&str] = &[
    "discord.com/api/webhooks/",
    "discordapp.com/api/webhooks/",
    "canary.discord.com/api/webhooks/",
    "ptb.discord.com/api/webhooks/",
    "hooks.slack.com/services/",
    "hooks.slack.com/workflows/",
    "hooks.slack.com/triggers/",
    "outlook.office.com/webhook/",
    ".webhook.office.com/webhookb2/",
    "api.telegram.org/bot",
];

/// Query parameters that carry a credential in a URL (`?token=…`, `&api_key=…`).
const URL_CREDENTIAL_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "auth_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "sig",
    "signature",
];

/// A URL that is a credential: a webhook URL, or a credential in its query.
fn credential_url(v: &str) -> Option<&'static str> {
    for (i, m) in v.match_indices("://") {
        let url: &str = v
            .get(i + m.len()..)
            .unwrap_or("")
            .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
            .next()
            .unwrap_or("");
        let lower = url.to_ascii_lowercase();
        if WEBHOOK_URLS.iter().any(|w| {
            lower.match_indices(w).any(|(j, mm)| {
                // Something follows the prefix: the id and token.
                url.get(j + mm.len()..).is_some_and(|r| r.len() >= 8)
            })
        }) {
            return Some("a webhook URL (the URL is the credential)");
        }
        let segs: Vec<&str> = url
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .split('/')
            .collect();
        if segs.windows(2).any(|p| {
            p.first().is_some_and(|s| {
                let s = s.to_ascii_lowercase();
                s == "webhook" || s == "webhooks" || s == "hooks"
            }) && p.get(1).is_some_and(|s| s.len() >= 16 && opaque_segment(s))
        }) || (lower.contains("hook")
            && segs
                .iter()
                .rev()
                .take(2)
                .any(|s| s.len() >= 24 && opaque_segment(s)))
        {
            return Some("a webhook URL (the URL is the credential)");
        }
        if let Some((_, query)) = url.split_once('?')
            && kv_values(&format!("?{query}"), URL_CREDENTIAL_PARAMS)
                .iter()
                .any(|t| t.len() >= 12 && credential_token(t))
        {
            return Some("a URL with a credential in its query");
        }
    }
    None
}

/// The label of every `-----BEGIN <label>-----` block other than certificates and public keys.
fn pem_secret(v: &str) -> bool {
    v.match_indices("-----BEGIN ").any(|(i, m)| {
        let rest = v.get(i + m.len()..).unwrap_or("");
        let label = rest.split("-----").next().unwrap_or("").trim();
        !matches!(
            label,
            "CERTIFICATE"
                | "TRUSTED CERTIFICATE"
                | "PUBLIC KEY"
                | "X509 CRL"
                | "CERTIFICATE REQUEST"
        )
    })
}

/// A URL whose user info carries a password (`scheme://user:password@host`), not a `$VAR` placeholder.
fn url_password(v: &str) -> bool {
    v.match_indices("://").any(|(i, m)| {
        let rest = v.get(i + m.len()..).unwrap_or("");
        let authority = rest
            .split(|c: char| matches!(c, '/' | '?' | '#' | '"' | '\'') || c.is_whitespace())
            .next()
            .unwrap_or("");
        authority
            .rsplit_once('@')
            .and_then(|(userinfo, _)| userinfo.split_once(':'))
            .is_some_and(|(_, pw)| !pw.is_empty() && !pw.starts_with('$'))
    })
}

/// Why `value` under `name` is key material, if it is (module docs).
pub fn classify(name: &str, value: &str) -> Option<&'static str> {
    if pem_secret(value) {
        return Some("a PEM private key");
    }
    if value.contains("AGE-SECRET-KEY-") {
        return Some("an age secret key");
    }
    if url_password(value) {
        return Some("a URL with a password");
    }
    if dsn_password(value) {
        return Some("a connection string with a password");
    }
    if authorization_value(value) {
        return Some("an Authorization credential");
    }
    if let Some(why) = credential_url(value) {
        return Some(why);
    }
    match name_class(name) {
        NameClass::Strong if !is_reference(value) => Some("a literal under a secret name"),
        NameClass::Weak
            if !is_reference(value)
                && value.len() >= WEAK_MIN_LEN
                && !value.chars().any(char::is_whitespace) =>
        {
            Some("an opaque literal under a key or token name")
        }
        _ => None,
    }
}

/// Every string in a TOML value whose key path makes it key material: `(key path, why)`.
fn toml_findings(
    path: &mut Vec<String>,
    name: &str,
    v: &toml::Value,
    out: &mut Vec<(String, &'static str)>,
) {
    match v {
        toml::Value::String(s) => {
            if let Some(why) = classify(name, s) {
                out.push((path.join("."), why));
            }
        }
        toml::Value::Array(a) => {
            // Arrays are always under a key (the top level is a table).
            let Some(base) = path.last().cloned() else {
                return;
            };
            for (i, x) in a.iter().enumerate() {
                if let Some(last) = path.last_mut() {
                    *last = format!("{base}[{i}]");
                }
                toml_findings(path, name, x, out);
            }
            if let Some(last) = path.last_mut() {
                *last = base;
            }
        }
        toml::Value::Table(t) => {
            for (k, x) in t {
                path.push(k.clone());
                toml_findings(path, k, x, out);
                path.pop();
            }
        }
        _ => {}
    }
}

/// Findings in one config file's text: `(where, why)` with a TOML key path, an `.env` variable or a line number.
pub fn config_text_findings(file_name: &str, text: &str) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    let dotenv = file_name == ".env" || file_name.ends_with(".env");
    if dotenv {
        for (n, line) in text.lines().enumerate() {
            let l = line.trim();
            let l = l.strip_prefix("export ").unwrap_or(l);
            if l.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = l.split_once('=') {
                let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
                if let Some(why) = classify(k.trim(), v) {
                    out.push((format!("{} (line {})", k.trim(), n + 1), why));
                }
            }
        }
        return out;
    }
    match text.parse::<toml::Table>() {
        Ok(t) => toml_findings(&mut Vec::new(), "", &toml::Value::Table(t), &mut out),
        // Not TOML (vn-server refuses it at start): look for key material line by line.
        Err(_) => {
            for (n, line) in text.lines().enumerate() {
                if let Some(why) = classify("", line) {
                    out.push((format!("line {}", n + 1), why));
                }
            }
        }
    }
    out
}

/// TOML and `.env` files under `world` (see [`NOT_CONFIG`]), sorted; symlinks are not followed.
fn config_files(world: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(world.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            let name = e.file_name();
            let n = name.to_string_lossy();
            if m.is_dir() {
                if depth == 0 && NOT_CONFIG.contains(&n.as_ref()) {
                    continue;
                }
                if depth < MAX_DEPTH {
                    stack.push((p, depth + 1));
                }
            } else if m.is_file()
                && (n.ends_with(".toml") || n == ".env" || n.ends_with(".env"))
                && out.len() < MAX_FILES
            {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// `config.secrets`.
pub fn config_check(world: &Path) -> Check {
    let mut found = Vec::new();
    let mut unread = Vec::new();
    let files = config_files(world);
    for f in &files {
        let rel = f.strip_prefix(world).unwrap_or(f).display().to_string();
        let text = match std::fs::metadata(f) {
            Ok(m) if m.len() <= MAX_CONFIG => std::fs::read(f)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned()),
            _ => None,
        };
        let Some(text) = text else {
            unread.push(rel);
            continue;
        };
        let name = f
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        for (at, why) in config_text_findings(&name, &text) {
            found.push(format!("{rel}: {at} ({why})"));
        }
    }
    if !found.is_empty() {
        return check(
            "config.secrets",
            Status::Fail,
            format!(
                "key material inline in config: {} (contracts §5.7: secrets live in secrets/, never inline in \
                 config, environment or argv; move each value into a file under secrets/ and name that file instead)",
                found.join("; ")
            ),
        );
    }
    if !unread.is_empty() {
        return check(
            "config.secrets",
            Status::Warn,
            format!(
                "config files not read (larger than {MAX_CONFIG} bytes or unreadable): {}",
                unread.join(", ")
            ),
        );
    }
    check(
        "config.secrets",
        Status::Ok,
        format!(
            "no key material in {} config file(s) of the world directory",
            files.len()
        ),
    )
}

// ------------------------------------------------------------------------------------------------ shipped to players

/// Most files of one resource's shipped set looked at, and the deepest directory level `[INVENTED]`.
const MAX_SHIPPED_FILES: usize = 2048;
const MAX_SHIPPED_DEPTH: usize = 8;

/// The identifier that ends right before byte `end` of `line` (`apiKey` of `apiKey = "…"`), or of a `["name"]` /
/// `"name":` key.
fn name_before(line: &str, end: usize) -> Option<&str> {
    let head = line.get(..end)?.trim_end();
    let head = head.strip_suffix(']').map_or(head, |h| h.trim_end());
    let head = head.strip_suffix(['"', '\'']).unwrap_or(head);
    let start = head
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .last()
        .map(|(i, _)| i)?;
    head.get(start..)
}

/// `name = "literal"` / `name: "literal"` / `["name"] = "literal"` pairs of one line (Luau, TypeScript output, JSON,
/// TOML). Comparisons (`==`, `~=`, `<=`, `>=`, `!=`) and paths (`a::b`) are not assignments.
fn assignments(line: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let q = b[i];
        if q != b'"' && q != b'\'' && q != b'`' {
            i += 1;
            continue;
        }
        // The literal.
        let mut j = i + 1;
        while j < b.len() && b[j] != q {
            if b[j] == b'\\' {
                j += 1;
            }
            j += 1;
        }
        let lit = line.get(i + 1..j.min(b.len())).unwrap_or("");
        // What precedes it: `=` or `:` (not part of an operator), then a name.
        let before = line.get(..i).unwrap_or("").trim_end();
        let op = before.as_bytes().last().copied();
        let prev = before
            .len()
            .checked_sub(2)
            .and_then(|k| before.as_bytes().get(k))
            .copied();
        let assign = match op {
            Some(b'=') => !matches!(prev, Some(b'=' | b'~' | b'<' | b'>' | b'!')),
            Some(b':') => prev != Some(b':'),
            _ => false,
        };
        if assign && let Some(name) = name_before(before, before.len() - 1) {
            out.push((name, lit));
        }
        i = j + 1;
    }
    out
}

/// Findings in a text that ships to every player (a client script, the built manifest, `events.json`): `(line,
/// why)`. Every line is checked by the value rules (PEM keys, age keys, URLs with passwords or credentials, webhook
/// URLs, connection strings, `Authorization` values) and every `name = "literal"` by the name rules of [`classify`].
pub fn shipped_findings(text: &str) -> Vec<(usize, &'static str)> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let why = classify("", line).or_else(|| {
            assignments(line)
                .into_iter()
                .find_map(|(name, lit)| classify(name, lit))
        });
        if let Some(why) = why {
            out.push((n + 1, why));
        }
    }
    out
}

/// The files of one built resource that ship to players (vn-server `BuiltResource::client_files`): the client side's
/// tree, the built manifest and `events.json`.
fn shipped_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for f in ["vn-resource.toml", "events.json"] {
        let p = dir.join(f);
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
            out.push(p);
        }
    }
    let mut stack = vec![(dir.join("client"), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if m.is_dir() && depth < MAX_SHIPPED_DEPTH {
                stack.push((p, depth + 1));
            } else if m.is_file() && out.len() < MAX_SHIPPED_FILES {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// `client.secrets`: key material in what the world's resources ship to every player (W6secu-13). Anything there is
/// public the moment a client joins.
pub fn client_check(world: &Path) -> Check {
    let Ok(rd) = std::fs::read_dir(world.join("resources")) else {
        return check("client.secrets", Status::Ok, "no resources/ directory");
    };
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    dirs.sort();
    let (mut found, mut unread, mut files) = (Vec::new(), Vec::new(), 0usize);
    for d in &dirs {
        for f in shipped_files(d) {
            files += 1;
            let rel = f.strip_prefix(world).unwrap_or(&f).display().to_string();
            let text = match std::fs::metadata(&f) {
                Ok(m) if m.len() <= MAX_CONFIG => std::fs::read(&f)
                    .ok()
                    .map(|b| String::from_utf8_lossy(&b).into_owned()),
                _ => None,
            };
            let Some(text) = text else {
                unread.push(rel);
                continue;
            };
            for (line, why) in shipped_findings(&text) {
                found.push(format!("{rel} line {line} ({why})"));
            }
        }
    }
    if !found.is_empty() {
        return check(
            "client.secrets",
            Status::Fail,
            format!(
                "key material in files every player downloads: {} (anything a client receives is public: keep the \
                 secret on the server side, in secrets/, and call it from a sim or service script)",
                found.join("; ")
            ),
        );
    }
    if !unread.is_empty() {
        return check(
            "client.secrets",
            Status::Warn,
            format!(
                "shipped files not read (larger than {MAX_CONFIG} bytes or unreadable): {}",
                unread.join(", ")
            ),
        );
    }
    check(
        "client.secrets",
        Status::Ok,
        format!(
            "no key material in {files} file(s) the {} resource(s) ship to players",
            dirs.len()
        ),
    )
}

// ------------------------------------------------------------------------------------------------ environments

/// `K=V` pairs of a `/proc/<pid>/environ` (NUL-separated; lossy UTF-8).
fn environ_pairs(bytes: &[u8]) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    bytes
        .split(|c| *c == 0)
        .filter(|e| !e.is_empty())
        .filter_map(|e| {
            let s = String::from_utf8_lossy(e);
            let (k, v) = s.split_once('=')?;
            Some((k.into(), v.into()))
        })
        .collect()
}

/// `env.secrets`: the environments of this world's running `vn-server` processes (`/proc/<pid>/environ`; and this
/// uid's `vn-server` processes whose world is not on the command line), which is what the children really inherit
/// (W6secu-13: the check used to look only at `vn doctor`'s own shell). While no process of this world runs, the
/// environment of the shell `vn doctor` runs in is checked instead (a `vn-server` started from it inherits it).
pub fn env_check(
    host: &Host,
    world: &Path,
    own: Vec<(std::ffi::OsString, std::ffi::OsString)>,
) -> Check {
    let mut found = Vec::new();
    let mut unread = Vec::new();
    let mut inspected = 0usize;
    let mut ours_running = false;
    if cfg!(target_os = "linux") || !host.is_live() {
        let procs = super::hosting::world_processes(host, world);
        ours_running = !procs.ours.is_empty();
        for p in procs.ours.iter().chain(procs.unknown.iter()) {
            match host.read_bytes(&format!("/proc/{}/environ", p.pid), MAX_CONFIG) {
                Some(b) => {
                    inspected += 1;
                    let names = super::secret_env_names(environ_pairs(&b));
                    if !names.is_empty() {
                        found.push(format!("pid {} ({}): {}", p.pid, p.comm, names.join(", ")));
                    }
                }
                None => unread.push(p.pid.to_string()),
            }
        }
    }
    let own_checked = !ours_running;
    if own_checked {
        let names = super::secret_env_names(own);
        if !names.is_empty() {
            found.push(format!(
                "this shell (no vn-server of this world runs; one started from here inherits it): {}",
                names.join(", ")
            ));
        }
    }
    if !found.is_empty() {
        return check(
            "env.secrets",
            Status::Fail,
            format!(
                "environment variables look like key material: {} (contracts §5.7: secrets live in secrets/, never \
                 in config, environment or argv; pass a *_FILE path instead)",
                found.join("; ")
            ),
        );
    }
    if !unread.is_empty() {
        return check(
            "env.secrets",
            Status::Warn,
            format!(
                "the environment of vn-server pid(s) {} could not be read (run vn doctor as the world's user)",
                unread.join(", ")
            ),
        );
    }
    let what = match (inspected, own_checked) {
        (0, _) => "this shell's environment (no vn-server of this world runs)".to_owned(),
        (n, true) => format!("{n} vn-server process environment(s) and this shell's"),
        (n, false) => format!("the environments of {n} vn-server process(es) of this world"),
    };
    check(
        "env.secrets",
        Status::Ok,
        format!("no key material in {what}"),
    )
}

/// Flags on one command line that carry key material: `(flag or argument index, why)`.
pub fn argv_findings(argv: &[String]) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    let mut i = 1;
    while let Some(a) = argv.get(i) {
        if let Some(flag) = a
            .strip_prefix("--")
            .or_else(|| a.strip_prefix('-'))
            .filter(|f| !f.is_empty())
        {
            if let Some((name, value)) = flag.split_once('=') {
                if let Some(why) = classify(name, value) {
                    out.push((format!("--{name}"), why));
                }
            } else if name_class(flag) != NameClass::Plain
                && let Some(value) = argv.get(i + 1).filter(|v| !v.starts_with('-'))
            {
                if let Some(why) = classify(flag, value) {
                    out.push((format!("--{flag}"), why));
                }
                i += 1;
            }
        } else if let Some((name, value)) = a
            .split_once('=')
            .filter(|(k, _)| !k.is_empty() && !k.contains('/'))
        {
            // `NAME=value` arguments (`env NAME=value vn-server ...`, `-c key=value` styles).
            if let Some(why) = classify(name, value) {
                out.push((name.to_owned(), why));
            }
        } else if let Some(why) = classify("", a) {
            out.push((format!("argument {i}"), why));
        }
        i += 1;
    }
    out
}

/// `argv.secrets`: the command lines of this world's `vn-server` processes (and this uid's `vn-server` processes whose
/// world is not on the command line).
pub fn argv_check(host: &Host, world: &Path) -> Check {
    if !cfg!(target_os = "linux") && host.is_live() {
        return check("argv.secrets", Status::Skip, "not Linux (no /proc)");
    }
    let procs = super::hosting::world_processes(host, world);
    let candidates: Vec<&Proc> = procs.ours.iter().chain(procs.unknown.iter()).collect();
    let mut found = Vec::new();
    for p in &candidates {
        for (flag, why) in argv_findings(&p.argv) {
            found.push(format!("pid {} ({}): {flag} ({why})", p.pid, p.comm));
        }
    }
    if !found.is_empty() {
        return check(
            "argv.secrets",
            Status::Fail,
            format!(
                "key material on the command line of a running vn-server (every local user reads \
                 /proc/<pid>/cmdline): {} (contracts §5.7: never inline in config, environment or argv; put it in a \
                 file under secrets/)",
                found.join("; ")
            ),
        );
    }
    check(
        "argv.secrets",
        Status::Ok,
        if candidates.is_empty() {
            "no running vn-server process of this world".to_owned()
        } else {
            format!(
                "no key material on the command lines of {} vn-server process(es)",
                candidates.len()
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_split_into_words_across_case_and_separators() {
        assert_eq!(words("apiKey"), ["api", "key"]);
        assert_eq!(words("DB_PASSWORD"), ["db", "password"]);
        assert_eq!(words("client-secret"), ["client", "secret"]);
        assert_eq!(words("connect_token_keys"), ["connect", "token", "keys"]);
        assert_eq!(words("--token-key"), ["token", "key"]);
    }

    #[test]
    fn secret_names_are_classified_and_descriptions_are_not() {
        for n in [
            "password",
            "DB_PASSWORD",
            "db_passphrase",
            "private_key",
            "apiKey",
            "client_secret",
            "secret",
            "AWS_SECRET_ACCESS_KEY",
            "signing-key",
            "refresh_token",
        ] {
            assert_eq!(name_class(n), NameClass::Strong, "{n}");
        }
        for n in [
            "token_key",
            "connect_token_keys",
            "VN_TOKEN_KEY",
            "GITHUB_TOKEN",
            "secrets",
            "seed",
            "hmac",
        ] {
            assert_eq!(name_class(n), NameClass::Weak, "{n}");
        }
        for n in [
            "password_file",
            "token_key_path",
            "VN_OPERATOR_KEY_FILE",
            "key_id",
            "max_token_lifetime_secs",
            "public_key",
            "receipt_pubkey",
            "key_fingerprint",
            "PASSWORD_STORE_DIR",
            "token_url",
            "KEYBOARD",
            "PATH",
            "SSH_AUTH_SOCK",
            "name",
            "",
        ] {
            assert_eq!(name_class(n), NameClass::Plain, "{n}");
        }
    }

    #[test]
    fn values_that_point_at_a_secret_pass_and_values_that_are_one_fail() {
        let hex = "0123456789abcdef0123456789abcdef";
        let b64 = "q83vEjRWeJA+/q83vEjRWeJA+/q83vEjRWeJA+/q83s=";
        assert!(classify("token_key", hex).is_some());
        assert!(
            classify("token_key", b64).is_some(),
            "base64 with '/' is still a key"
        );
        assert!(
            classify("db_password", "hunter2").is_some(),
            "short passwords count"
        );
        for reference in [
            "secrets/auth/token.key",
            "/run/secrets/db",
            "./db.pw",
            "file:db",
            "secret:db",
            "env:DB_PASSWORD",
            "${DB_PASSWORD}",
            "$DB_PASSWORD",
            "C:\\vn\\secrets\\db",
            "db.pw",
            "",
        ] {
            assert_eq!(classify("db_password", reference), None, "{reference:?}");
            assert_eq!(classify("token_key", reference), None, "{reference:?}");
        }
        assert_eq!(classify("token_key", "short"), None);
        assert_eq!(
            classify("token_key", "a sentence that is long enough"),
            None
        );
        assert_eq!(
            classify("secrets", "db"),
            None,
            "plugin secret grants are names"
        );
        // Whatever the name: PEM private keys, age keys and URLs with passwords.
        assert!(classify("x", "-----BEGIN EC PRIVATE KEY-----\nMHcC").is_some());
        assert!(classify("x", "-----BEGIN OPENSSH PRIVATE KEY-----").is_some());
        assert_eq!(classify("ca", "-----BEGIN CERTIFICATE-----\nMII"), None);
        assert_eq!(classify("ca", "-----BEGIN PUBLIC KEY-----\nMII"), None);
        assert!(classify("x", "AGE-SECRET-KEY-1QQQQ").is_some());
        assert!(classify("db", "postgres://app:hunter2@db.internal:5432/garage").is_some());
        assert_eq!(classify("db", "postgres://app@db.internal/garage"), None);
        assert_eq!(classify("db", "postgres://app:${DB_PW}@db/garage"), None);
        assert_eq!(
            classify("site", "https://example.org/a:b@c"),
            None,
            "an '@' in the path is not user info"
        );
    }

    #[test]
    fn toml_findings_name_the_key_path_never_the_value() {
        let text = r#"
[world]
name = "w"
[auth]
token_key_file = "secrets/auth/token.key"
max_token_lifetime_secs = 30
connect_token_keys = ["0123456789abcdef0123456789abcdef", "secrets/auth/old.key"]
[plugins.acme-garage]
secrets = ["db"]
db_password = "hunter2"
[[relays]]
url = "postgres://app:pw@db/x"
"#;
        let f = config_text_findings("world.toml", text);
        let at: Vec<&str> = f.iter().map(|(a, _)| a.as_str()).collect();
        assert_eq!(
            at,
            [
                "auth.connect_token_keys[0]",
                "plugins.acme-garage.db_password",
                "relays[0].url"
            ]
        );
        assert!(
            f.iter()
                .all(|(a, w)| !a.contains("hunter2") && !w.contains("hunter2"))
        );
    }

    #[test]
    fn dotenv_and_unparseable_files_are_scanned_too() {
        let env =
            "# comment\nexport DB_PASSWORD='hunter2'\nDB_PASSWORD_FILE=/run/secrets/db\nLOG=info\n";
        let f = config_text_findings(".env", env);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].0.starts_with("DB_PASSWORD (line 2)"));
        let broken = "this is [not toml\nkey = -----BEGIN PRIVATE KEY-----\n";
        let f = config_text_findings("world.toml", broken);
        assert_eq!(
            f.iter().map(|(a, _)| a.as_str()).collect::<Vec<_>>(),
            ["line 2"]
        );
    }

    /// The config files this repository ships (deploy examples, resource manifests and templates) scan clean: an
    /// example never teaches inline secrets, and the rules do not flag what operators copy from it.
    #[test]
    fn shipped_config_files_scan_clean() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut seen = 0;
        let mut stack = vec![repo.join("deploy"), repo.join("sdk")];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                let n = e.file_name().to_string_lossy().into_owned();
                if p.is_dir() && n != "node_modules" {
                    stack.push(p);
                } else if n.ends_with(".toml") || n.ends_with(".env") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    assert_eq!(config_text_findings(&n, &text), [], "{}", p.display());
                    seen += 1;
                }
            }
        }
        assert!(seen >= 8, "{seen} files");
    }

    /// W6secu-13: a strong name wins over a public word (`cert_password` is a password, `verify_token` a shared
    /// secret); a public word still makes public material plain. Before the fix both passed as plain.
    #[test]
    fn strong_names_win_over_public_words() {
        assert_eq!(name_class("cert_password"), NameClass::Strong);
        assert_eq!(name_class("tls_cert_passphrase"), NameClass::Strong);
        assert_eq!(
            name_class("public_api_key"),
            NameClass::Strong,
            "an API key is not public material"
        );
        assert_eq!(name_class("verify_token"), NameClass::Weak);
        assert_eq!(name_class("WEBHOOK_VERIFY_TOKEN"), NameClass::Weak);
        assert!(classify("cert_password", "hunter2").is_some());
        assert!(classify("verify_token", "Zq8xL2vR9tY4wE6u").is_some());
        for plain in [
            "public_key",
            "verifying_key",
            "verify_key",
            "ca_cert",
            "key_fingerprint",
            "token_hash",
            "cert_password_file",
            "authorization_url",
        ] {
            assert_eq!(name_class(plain), NameClass::Plain, "{plain}");
        }
    }

    /// W6secu-13: values that merely start with `/`, `$` or `~` are not references. Before the fix a base64 key
    /// starting with `/`, a bcrypt-looking or `$`-prefixed password and a `~` password all passed.
    #[test]
    fn values_starting_with_a_slash_dollar_or_tilde_are_not_automatically_references() {
        for secret in [
            "/q83vEjRWeJA+/q83vEjRWeJA+/q83vEjRWeJA+/q83s=",
            "/Q2hhbmdlTWVQbGVhc2U0MjQyNDI",
            "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
            "$ecret-Passw0rd",
            "${DB_PW:-hunter2}",
            "~hunter2",
            "/hunter2",
            "P@ss.word1",
        ] {
            assert!(classify("db_password", secret).is_some(), "{secret:?}");
        }
        assert!(classify("token_key", "/q83vEjRWeJA+/q83vEjRWeJA+/q83vEjRWeJA+/q83s=").is_some());
        for reference in [
            "/run/secrets/db",
            "/srv/vinetwork/w/secrets/db.pw",
            "/db.pw",
            "~/secrets/db.pw",
            "./db.pw",
            "../secrets/token.key",
            "$DB_PASSWORD",
            "${DB_PASSWORD}",
            "C:\\vn\\secrets\\db",
        ] {
            assert_eq!(classify("db_password", reference), None, "{reference:?}");
        }
    }

    /// W6secu-13: passwords inside connection strings, `Authorization` values and webhook URLs are key material under
    /// any name. Before the fix all of these passed (only `scheme://user:pw@host` was detected).
    #[test]
    fn dsn_passwords_authorization_values_and_webhook_urls_are_detected() {
        for (name, v) in [
            (
                "database",
                "host=db.internal port=5432 user=app password=hunter2 dbname=garage",
            ),
            (
                "dsn",
                "Server=db;Database=garage;User Id=app;Password=hunter2;",
            ),
            (
                "jdbc",
                "jdbc:postgresql://db/garage?user=app&password=hunter2",
            ),
            (
                "headers",
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.ZRrHA1JJJW8opsbCGfG_HACGpVUMN_a9IV7pAx_Zmeo",
            ),
            ("auth", "Basic YXBwOmh1bnRlcjJodW50ZXIy"),
            ("authorization", "Token 9f86d081884c7d659a2feaa0c55ad015"),
            (
                "alerts",
                concat!(
                    "https://discord.com/api/",
                    "webhooks/123456789012345678/",
                    "AbCdEf-GhIjKl_MnOpQrStUvWxYz0123456789"
                ),
            ),
            (
                "notify",
                // Split so the source never holds a whole provider-shaped credential (push protection).
                concat!(
                    "https://hooks.slack.com/",
                    "services/T00000000/B00000000/",
                    "XXXXXXXXXXXXXXXXXXXXXXXX"
                ),
            ),
            (
                "bot",
                concat!(
                    "https://api.telegram.org/bot",
                    "123456789:",
                    "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage"
                ),
            ),
            (
                "hook_url",
                "https://ci.example.org/generic-webhook-trigger/invoke?token=Zq8xL2vR9tY4wE6u",
            ),
            (
                "maps",
                "https://maps.example.org/api/js?key=AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY",
            ),
        ] {
            assert!(classify(name, v).is_some(), "{name} = {v:?}");
        }
        for (name, v) in [
            (
                "database",
                "host=db.internal user=app password=$DB_PASSWORD dbname=garage",
            ),
            (
                "dsn",
                "Server=db;Database=garage;User Id=app;Password=${DB_PW};",
            ),
            (
                "description",
                "uses basic authentication for the admin page",
            ),
            ("docs", "set the Authorization header to your token"),
            ("site", "https://example.org/webhooks/setup"),
            ("search", "https://example.org/search?key=value"),
            ("password_file", "/run/secrets/db"),
        ] {
            assert_eq!(classify(name, v), None, "{name} = {v:?}");
        }
    }

    /// W6secu-13: what ships to players is scanned. Before the fix nothing under `resources/*/client/` was read.
    #[test]
    fn client_bundles_that_ship_to_players_are_scanned() {
        let t = tempfile::tempdir().unwrap();
        let w = t.path();
        let r = w.join("resources/garage");
        std::fs::create_dir_all(r.join("client/ui")).unwrap();
        std::fs::create_dir_all(r.join("sim")).unwrap();
        std::fs::write(
            r.join("client/main.luau"),
            "local vn = require(\"@vn/client\")\n\
             local apiKey = \"AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY\"\n\
             local name = \"garage\"\n\
             if password == \"x\" then end\n",
        )
        .unwrap();
        std::fs::write(
            r.join("client/ui/hud.luau"),
            "local hook = \"https://discord.com/api/webhooks/123456789012345678/AbCdEf-GhIjKl_MnOpQrStUvWxYz0123\"\n",
        )
        .unwrap();
        // Server-side code never ships: not scanned by this check.
        std::fs::write(r.join("sim/main.luau"), "local DB_PASSWORD = \"hunter2\"\n").unwrap();
        std::fs::write(r.join("events.json"), "{\"events\": []}").unwrap();
        let c = client_check(w);
        assert_eq!(c.status, Status::Fail, "{}", c.detail);
        assert!(
            c.detail
                .contains("resources/garage/client/main.luau line 2"),
            "{}",
            c.detail
        );
        assert!(c.detail.contains("hud.luau line 1"), "{}", c.detail);
        assert!(!c.detail.contains("sim/main.luau"), "{}", c.detail);
        assert!(
            !c.detail.contains("AIza") && !c.detail.contains("hunter2"),
            "values are never printed"
        );
        // A clean bundle passes.
        std::fs::write(
            r.join("client/main.luau"),
            "local apiKeyName = \"garage\"\n",
        )
        .unwrap();
        std::fs::write(r.join("client/ui/hud.luau"), "return {}\n").unwrap();
        assert_eq!(client_check(w).status, Status::Ok);
        assert_eq!(
            shipped_findings(concat!(
                "const API_KEY = 'sk_",
                "live_51H8abcdefGHIJKLmnopQRSTuv';\nconst ok = x === 'y';"
            )),
            [(1, "a literal under a secret name")]
        );
    }

    fn fixture_proc(root: &Path, pid: u32, uid: u32, argv: &[&str], environ: &[&str]) {
        let p = root.join(format!("proc/{pid}"));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(
            p.join("status"),
            format!("Name:\tvn-server\nPPid:\t1\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        std::fs::write(p.join("comm"), "vn-server\n").unwrap();
        std::fs::write(p.join("cmdline"), argv.join("\0") + "\0").unwrap();
        std::fs::write(p.join("environ"), environ.join("\0") + "\0").unwrap();
    }

    /// W6secu-13: `env.secrets` inspects the world's processes, not only `vn doctor`'s shell. Before the fix a world
    /// started with `DB_PASSWORD=hunter2` in its environment passed whenever the operator's shell was clean.
    #[test]
    fn env_secrets_inspects_the_worlds_processes() {
        let t = tempfile::tempdir().unwrap();
        let world = t.path().join("w");
        std::fs::create_dir_all(&world).unwrap();
        let wd = world.display().to_string();
        fixture_proc(
            t.path(),
            42,
            1001,
            &["/usr/local/bin/vn-server", "run", "--data-dir", &wd],
            &[
                "PATH=/usr/bin",
                "DB_PASSWORD=hunter2",
                "VN_TOKEN_KEY_FILE=/run/secrets/k",
            ],
        );
        let host = Host::fixture(t.path(), 1001, vec![1001], Some(6));
        let clean_shell = vec![("PATH".into(), "/usr/bin".into())];
        let c = env_check(&host, &world, clean_shell.clone());
        assert_eq!(c.status, Status::Fail, "{}", c.detail);
        assert!(
            c.detail.contains("pid 42 (vn-server): DB_PASSWORD"),
            "{}",
            c.detail
        );
        assert!(!c.detail.contains("hunter2"), "{}", c.detail);
        // While the world runs its own processes decide: the shell's variables are not the world's.
        let dirty_shell = vec![(
            "GITHUB_TOKEN".into(),
            concat!("ghp_", "0123456789abcdefABCDEF0123456789abcd").into(),
        )];
        std::fs::write(t.path().join("proc/42/environ"), "PATH=/usr/bin\0").unwrap();
        let c = env_check(&host, &world, dirty_shell.clone());
        assert_eq!(c.status, Status::Ok, "{}", c.detail);
        // Nothing of this world runs: the shell it would be started from is checked.
        let other = tempfile::tempdir().unwrap();
        let c = env_check(&host, other.path(), dirty_shell);
        assert_eq!(c.status, Status::Fail, "{}", c.detail);
        assert!(
            c.detail.contains("this shell") && c.detail.contains("GITHUB_TOKEN"),
            "{}",
            c.detail
        );
        let c = env_check(&host, other.path(), clean_shell);
        assert_eq!(c.status, Status::Ok, "{}", c.detail);
    }

    #[test]
    fn argv_flags_with_key_material_are_named() {
        let argv: Vec<String> = [
            "vn-server",
            "run",
            "--data-dir",
            "/srv/w",
            "--token-key=0123456789abcdef0123456789abcdef",
            "--db-password",
            "hunter2",
            "--profile",
            "production",
            "--key-file",
            "secrets/k",
            "DB_URL=postgres://a:b@h/x",
            "--lan",
        ]
        .map(str::to_owned)
        .to_vec();
        let f = argv_findings(&argv);
        let names: Vec<&str> = f.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["--token-key", "--db-password", "DB_URL"]);
        let clean: Vec<String> = [
            "vn-server",
            "child",
            "--world-dir",
            "/srv/w",
            "--role",
            "edge",
        ]
        .map(str::to_owned)
        .to_vec();
        assert!(argv_findings(&clean).is_empty());
    }
}
