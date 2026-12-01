// SPDX-License-Identifier: MIT OR Apache-2.0
//! Inline secrets in a world's config files, its environment and its command lines (contracts §5.7: secrets live in
//! `secrets/`, 0700/0600 with one subdirectory per child, and are "never inline in config, environment or argv
//! (`vn doctor` refuses them)").
//!
//! | Check | Fails when |
//! |---|---|
//! | `config.secrets` | a TOML or `.env` file in the world directory (outside `secrets/`, `data/`, `run/`, `offline/`) holds key material |
//! | `env.secrets` | an environment variable holds key material (the check lives in the parent module; the rules are [`classify`]) |
//! | `argv.secrets` | a running `vn-server` process of this world has key material on its command line (`/proc/<pid>/cmdline` is readable by every local user) |
//!
//! Key material ([`classify`]) is: a PEM block other than a certificate or public key, an age secret key, a URL with a
//! password (`postgres://app:pw@db/x`), or a literal under a secret name ([`name_class`]): `password`,
//! `passphrase`, `private_key`, `secret_key`, `client_secret`, `api_key`, `access_token`, ... with any literal value;
//! `key`, `token`, `secret(s)`, `credential(s)`, `seed`, `psk`, `hmac` with an opaque value of 16 bytes or more.
//! Values that say where a secret lives (paths, `file:` / `secret:` / `env:` references, `$VAR`, a file name) and
//! names that describe a secret rather than hold it (`*_file`, `*_path`, `*_id`, `*_secs`, `public_*`,
//! `*_fingerprint`, ...) pass. Reports name the file and key path, the variable, or the pid and flag; never a value.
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

/// What a name says about its value (module docs).
pub fn name_class(name: &str) -> NameClass {
    let w = words(name);
    let Some(last) = w.last() else {
        return NameClass::Plain;
    };
    if DESCRIBES.contains(&last.as_str()) || w.iter().any(|x| PUBLIC.contains(&x.as_str())) {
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
        NameClass::Strong
    } else if w.iter().any(|x| WEAK_WORDS.contains(&x.as_str())) {
        NameClass::Weak
    } else {
        NameClass::Plain
    }
}

/// True when the value says where a secret lives instead of holding it: a path, a reference, a variable, a file name.
fn is_reference(v: &str) -> bool {
    let t = v.trim();
    let b = t.as_bytes();
    let lower = t.to_ascii_lowercase();
    let drive = b.len() >= 3
        && b.first().is_some_and(u8::is_ascii_alphabetic)
        && b.get(1) == Some(&b':')
        && matches!(b.get(2), Some(b'\\' | b'/'));
    let file_name = t.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && (1..=5).contains(&ext.len())
            && ext.bytes().all(|c| c.is_ascii_alphanumeric())
            && ext.bytes().any(|c| c.is_ascii_alphabetic())
    });
    t.is_empty()
        || drive
        || file_name
        || ["/", "./", "../", "~", "$"]
            .iter()
            .any(|p| t.starts_with(p))
        || [
            "file:", "secret:", "secrets:", "secrets/", "env:", "vault:", "keyring:",
        ]
        .iter()
        .any(|p| lower.starts_with(p))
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
