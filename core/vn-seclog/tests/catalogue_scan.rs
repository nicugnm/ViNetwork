// SPDX-License-Identifier: MIT OR Apache-2.0
//! "Every emitted type is catalogued" as a scan of the workspace's Rust sources (threat model §9 revision 4.2: "The
//! writer's 'every emitted type is catalogued' test is a scan of the sources, not a hand-kept list"; W6secu-5).
//!
//! Regression: `svc.idem_full`, `svc.idem_replay` and `val.fence_refused` were emitted but missing from the
//! catalogue (the writer refused them), and the plugin host's eight security events went to the tracing target
//! `vn_security` without a `type` (the bridge routes only `vn::security` and `security`, so all eight were lost). A
//! hand-kept list in `tests/bridge.rs` could not see either.
//!
//! What the scan checks, over every `.rs` file under `core/`, `server/`, `runtime/`, `client/`, `tools/`, `tests/`,
//! `sdk/` and `fuzz/` (build output and this crate's own tests and catalogue excluded):
//!
//! 1. **Type literals.** Every string literal shaped like a type of a security family (`"svc.idem_full"`) is in the
//!    catalogue: emitters pass types as literals (`r#type = "…"`, `ty: "…"`, `SecurityEvent::new("…")`, `as_type()`
//!    tables, `event_type()` mappings), so a dynamic emitter's values are covered too. File names (`mgmt.sock`) and
//!    the few literals listed in [`EXEMPT`] are not types.
//! 2. **Split spellings.** `family = "x", event = "y"` in a tracing call, and the helper calls `security::event("x",
//!    "y", …)` and `security::<family>("y", …)`, are joined to `x.y` and checked the same way.
//! 3. **Targets.** A tracing call whose `target:` resolves (a literal or a `const … : &str`) to a security-looking
//!    target must use one the bridge routes (`vn_seclog::bridge::TARGETS`): `vn_security` fails.
//! 4. **A type on every security event.** A tracing call on a security target must carry `r#type`/`ty` or `family` +
//!    `event`. Calls whose type is not a literal are allowed only in [`DYNAMIC`] files (each says where its values
//!    come from, so check 1 sees them); calls without any type only in [`KNOWN_TYPELESS`] (open defects in other
//!    owners' code, each with its NEEDS; the count may only go down).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Literals shaped like a type that are not types: `(literal, path prefix, why)`.
const EXEMPT: &[(&str, &str, &str)] = &[
    ("bus.link", "core/vn-bus/src/link.rs", "a tracing span name"),
    (
        "mgmt.resources",
        "runtime/vn-runtime-core/src/capability.rs",
        "a reserved capability name in a test",
    ),
    (
        "val.attest",
        "tests/vn-it/tests/",
        "a type prefix in an assertion filter",
    ),
    (
        "auth.a",
        "server/vn-auth/tests/security_events.rs",
        "the crate-local scanner's own fixture",
    ),
    (
        "node.lifecycle",
        "server/vn-mgmt/src/http_api.rs",
        "an SSE event name published on /mgmt/v1/stream, not a vn-seclog security event",
    ),
];

/// Last segments that make a family-shaped literal a file name (`mgmt.sock`, `log.redb`, `node.exe`).
const FILE_EXTENSIONS: &[&str] = &[
    "sock", "redb", "exe", "wit", "toml", "json", "jsonl", "log", "pem", "key", "txt", "md", "rs",
    "luau", "ts", "js", "lock", "chain", "bin", "so", "dll",
];

/// Files whose security tracing calls take the type from an expression, and where its values come from (all of them
/// literals that check 1 or 2 sees).
const DYNAMIC: &[(&str, &str)] = &[
    (
        "core/vn-bus/src/security.rs",
        "`SecurityEventKind::as_type()` literals",
    ),
    (
        "server/vn-cell-manager/src/security.rs",
        "callers' `security::event(\"<family>\", \"<name>\", …)`",
    ),
    (
        "server/vn-store/src/security.rs",
        "callers' `security::repl(\"<name>\", …)` and `Rejection::event_type()` literals",
    ),
    (
        "server/vn-gateway/src/security.rs",
        "`SecurityEvent::new(\"<type>\", …)` literals",
    ),
    (
        "server/vn-cell-worker/src/events.rs",
        "`SecurityEvent { ty: \"<type>\", … }` literals",
    ),
    (
        "server/vn-server/src/plugins.rs",
        "the receipt refusals' `refuse(\"<rule>\", \"<type>\")` literals",
    ),
    (
        "server/vn-services/src/script.rs",
        "`vn_receipt::ReceiptError::event_type()` literals",
    ),
    (
        "server/vn-server/src/edge/mod.rs",
        "`vn_net::SecurityKind::name()` literals (core/vn-net/src/event.rs) and the gateway's \
         `SecurityEvent::new(\"<type>\", …)` literals",
    ),
];

/// Security tracing calls without any type, by file, with the most allowed: open defects in code this crate's owner
/// does not own, reported as NEEDS. The writer refuses them (`log.dropped` `unknown_type`), so each is a lost event
/// until fixed; the count may only go down. Empty since wave 7 F2-followups: the edge's transport events and gateway
/// windows (`server/vn-server/src/edge/mod.rs`, 2) and vn-ca's issuance-log append failure (1) now carry a type.
const KNOWN_TYPELESS: &[(&str, usize, &str)] = &[];

const ROOTS: &[&str] = &[
    "core", "server", "runtime", "client", "tools", "tests", "sdk", "fuzz",
];
const SKIP_DIRS: &[&str] = &["target", "node_modules", ".git", "artifacts", "corpus"];
/// This crate's tests (deliberately invented types) and the catalogue itself (the definitions).
const SKIP_FILES: &[&str] = &["core/vn-seclog/tests/", "core/vn-seclog/src/catalogue.rs"];

// ------------------------------------------------------------------------------------------------- a small lexer

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Str(String),
    Punct(char),
}

#[derive(Debug, Clone)]
struct T {
    tok: Tok,
    line: usize,
}

/// Rust tokens enough for this scan: identifiers (raw identifiers keep their `r#`), string literals (raw and byte
/// strings included; escapes are left as written), single punctuation characters. Comments, char literals and
/// lifetimes are dropped.
fn lex(src: &str) -> Vec<T> {
    let b: Vec<char> = src.chars().collect();
    let n = b.len();
    let at = |i: usize| b.get(i).copied();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 1;
    while i < n {
        let c = b[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '/' && at(i + 1) == Some('/') {
            while i < n && b[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && at(i + 1) == Some('*') {
            let mut depth = 1;
            i += 2;
            while i < n && depth > 0 {
                if b[i] == '\n' {
                    line += 1;
                }
                if b[i] == '/' && at(i + 1) == Some('*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == '*' && at(i + 1) == Some('/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw strings: r"…", r#"…"#, br"…".
        if c == 'r' || (c == 'b' && at(i + 1) == Some('r')) {
            let mut j = i + if c == 'b' { 2 } else { 1 };
            let mut hashes = 0;
            while at(j) == Some('#') {
                hashes += 1;
                j += 1;
            }
            if at(j) == Some('"') && !(i > 0 && (b[i - 1].is_alphanumeric() || b[i - 1] == '_')) {
                let start_line = line;
                j += 1;
                let start = j;
                while j < n {
                    if b[j] == '"' && (0..hashes).all(|k| at(j + 1 + k) == Some('#')) {
                        break;
                    }
                    if b[j] == '\n' {
                        line += 1;
                    }
                    j += 1;
                }
                out.push(T {
                    tok: Tok::Str(b[start..j.min(n)].iter().collect()),
                    line: start_line,
                });
                i = j + 1 + hashes;
                continue;
            }
        }
        if c == 'b' && at(i + 1) == Some('"') {
            i += 1;
            continue;
        }
        if c == '"' {
            let start_line = line;
            let mut j = i + 1;
            while j < n && b[j] != '"' {
                if b[j] == '\\' {
                    j += 2;
                    continue;
                }
                if b[j] == '\n' {
                    line += 1;
                }
                j += 1;
            }
            out.push(T {
                tok: Tok::Str(b[i + 1..j.min(n)].iter().collect()),
                line: start_line,
            });
            i = j + 1;
            continue;
        }
        if c == '\'' {
            if at(i + 1) == Some('\\') {
                let mut j = i + 2;
                while j < n && b[j] != '\'' {
                    j += 1;
                }
                i = j + 1;
            } else if at(i + 2) == Some('\'') {
                i += 3;
            } else {
                i += 1; // a lifetime: its name is lexed as an identifier
            }
            continue;
        }
        if c.is_alphanumeric() || c == '_' {
            let mut s = String::new();
            if c == 'r'
                && at(i + 1) == Some('#')
                && at(i + 2).is_some_and(|x| x.is_alphabetic() || x == '_')
            {
                s.push_str("r#");
                i += 2;
            }
            while i < n && (b[i].is_alphanumeric() || b[i] == '_') {
                s.push(b[i]);
                i += 1;
            }
            out.push(T {
                tok: Tok::Ident(s),
                line,
            });
            continue;
        }
        out.push(T {
            tok: Tok::Punct(c),
            line,
        });
        i += 1;
    }
    out
}

fn is_ident(t: &T, s: &str) -> bool {
    matches!(&t.tok, Tok::Ident(x) if x == s)
}

fn is_punct(t: &T, c: char) -> bool {
    t.tok == Tok::Punct(c)
}

/// The arguments of the call whose `(` is at `open`: top-level comma-separated token runs, and the index after `)`.
fn call_args(toks: &[T], open: usize) -> (Vec<Vec<T>>, usize) {
    let mut args = vec![Vec::new()];
    let mut depth = 0usize;
    let mut i = open;
    while i < toks.len() {
        let t = &toks[i];
        match t.tok {
            Tok::Punct('(' | '[' | '{') => {
                depth += 1;
                if depth > 1 {
                    args.last_mut().unwrap().push(t.clone());
                }
            }
            Tok::Punct(')' | ']' | '}') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return (args, i + 1);
                }
                args.last_mut().unwrap().push(t.clone());
            }
            Tok::Punct(',') if depth == 1 => args.push(Vec::new()),
            _ => args.last_mut().unwrap().push(t.clone()),
        }
        i += 1;
    }
    (args, i)
}

// ------------------------------------------------------------------------------------------------- the scan

/// A family-shaped literal (`<family>.<name>`) that is not a file name.
fn type_shaped(s: &str, families: &BTreeSet<&str>) -> bool {
    let Some((fam, name)) = s.split_once('.') else {
        return false;
    };
    families.contains(fam)
        && name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !FILE_EXTENSIONS.contains(&name)
}

/// The security families: the catalogue's, plus `voice` (reserved by threat model §9 rev 4.2).
fn families() -> BTreeSet<&'static str> {
    let mut f: BTreeSet<&'static str> = vn_seclog::CATALOGUE
        .iter()
        .map(|t| vn_seclog::catalogue::family(t.name))
        .collect();
    f.insert("voice");
    f
}

#[derive(Debug, Default)]
struct Report {
    /// `(type, where)` of every candidate type the scan found.
    candidates: Vec<(String, String)>,
    /// Problems: `where: what`.
    violations: Vec<String>,
    /// Security tracing calls with a literal type: type → count.
    emitted: BTreeMap<String, usize>,
    /// Security tracing calls without a type, by file.
    typeless: BTreeMap<String, usize>,
    /// Security tracing calls in total.
    sites: usize,
}

/// `const NAME: &str = "value";` definitions of one file.
fn str_consts(toks: &[T]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        if !is_ident(t, "const") {
            continue;
        }
        let (
            Some(T {
                tok: Tok::Ident(name),
                ..
            }),
            Some(colon),
        ) = (toks.get(i + 1), toks.get(i + 2))
        else {
            continue;
        };
        if !is_punct(colon, ':') {
            continue;
        }
        let rest: Vec<&T> = toks
            .iter()
            .skip(i + 3)
            .take_while(|t| !is_punct(t, ';'))
            .take(8)
            .collect();
        let is_str = rest.iter().any(|t| is_ident(t, "str"));
        let lits: Vec<&String> = rest
            .iter()
            .filter_map(|t| match &t.tok {
                Tok::Str(s) => Some(s),
                _ => None,
            })
            .collect();
        if is_str && lits.len() == 1 {
            out.push((name.clone(), lits[0].clone()));
        }
    }
    out
}

const LEVELS: &[&str] = &["trace", "debug", "info", "warn", "error", "event"];

/// Which kind of type a tracing call's fields give.
#[derive(Debug, PartialEq, Eq)]
enum TypeField {
    Literal(String),
    Dynamic,
    None,
}

fn field_value(arg: &[T], names: &[&str]) -> Option<Option<String>> {
    let first = arg.first()?;
    let Tok::Ident(n) = &first.tok else {
        return None;
    };
    if !names.contains(&n.as_str()) {
        return None;
    }
    match arg.get(1) {
        None => Some(None), // shorthand: a variable of that name
        Some(t) if is_punct(t, '=') => match &arg[2..] {
            [
                T {
                    tok: Tok::Str(s), ..
                },
            ] => Some(Some(s.clone())),
            _ => Some(None),
        },
        Some(_) => None,
    }
}

fn type_field(args: &[Vec<T>]) -> TypeField {
    for a in args {
        if let Some(v) = field_value(a, &["r#type", "ty"]) {
            return v.map_or(TypeField::Dynamic, TypeField::Literal);
        }
    }
    let fam = args.iter().find_map(|a| field_value(a, &["family"]));
    let ev = args.iter().find_map(|a| field_value(a, &["event"]));
    match (fam, ev) {
        (Some(Some(f)), Some(Some(e))) => TypeField::Literal(format!("{f}.{e}")),
        (Some(_), Some(_)) => TypeField::Dynamic,
        _ => TypeField::None,
    }
}

/// Scans one file. `consts` resolves `target:` identifiers (this file's first, then the workspace's).
fn scan_file(
    rel: &str,
    toks: &[T],
    consts: &BTreeMap<String, BTreeSet<String>>,
    families: &BTreeSet<&str>,
    rep: &mut Report,
) {
    let local: BTreeMap<String, String> = str_consts(toks).into_iter().collect();
    let resolve = |name: &str| -> Option<String> {
        if let Some(v) = local.get(name) {
            return Some(v.clone());
        }
        match consts.get(name) {
            Some(vs) if vs.len() == 1 => vs.iter().next().cloned(),
            _ => None,
        }
    };
    // 1. Type literals.
    for t in toks {
        if let Tok::Str(s) = &t.tok
            && type_shaped(s, families)
        {
            rep.candidates
                .push((s.clone(), format!("{rel}:{}", t.line)));
        }
    }
    let mut i = 0;
    while i < toks.len() {
        // 2. Helper calls `security::event("x", "y", …)` and `security::<family>("y", …)`.
        if is_ident(&toks[i], "security")
            && toks.get(i + 1).is_some_and(|t| is_punct(t, ':'))
            && toks.get(i + 2).is_some_and(|t| is_punct(t, ':'))
            && let Some(T {
                tok: Tok::Ident(f), ..
            }) = toks.get(i + 3)
            && toks.get(i + 4).is_some_and(|t| is_punct(t, '('))
        {
            let (args, _) = call_args(toks, i + 4);
            let lit = |k: usize| match args.get(k).map(Vec::as_slice) {
                Some(
                    [
                        T {
                            tok: Tok::Str(s), ..
                        },
                    ],
                ) => Some(s.clone()),
                _ => None,
            };
            let at = format!("{rel}:{}", toks[i].line);
            match (lit(0), lit(1)) {
                (Some(a), Some(b)) if families.contains(a.as_str()) => {
                    rep.candidates.push((format!("{a}.{b}"), at));
                }
                (Some(a), _) if families.contains(f.as_str()) => {
                    rep.candidates.push((format!("{f}.{a}"), at));
                }
                _ => {}
            }
        }
        // 3./4. Tracing calls.
        let is_macro = matches!(&toks[i].tok, Tok::Ident(x) if LEVELS.contains(&x.as_str()))
            && toks.get(i + 1).is_some_and(|t| is_punct(t, '!'))
            && toks.get(i + 2).is_some_and(|t| is_punct(t, '('));
        if !is_macro {
            i += 1;
            continue;
        }
        let line = toks[i].line;
        let (args, next) = call_args(toks, i + 2);
        i = next;
        let Some(first) = args.first() else {
            continue;
        };
        if !(first.len() >= 3
            && is_ident(&first[0], "target")
            && is_punct(&first[1], ':')
            && !is_punct(&first[2], ':'))
        {
            continue;
        }
        let expr = &first[2..];
        let (target, name) = match expr {
            [
                T {
                    tok: Tok::Str(s), ..
                },
            ] => (Some(s.clone()), String::new()),
            _ => match expr.iter().rev().find_map(|t| match &t.tok {
                Tok::Ident(x) => Some(x.clone()),
                _ => None,
            }) {
                Some(id) => (resolve(&id), id),
                None => (None, String::new()),
            },
        };
        let at = format!("{rel}:{line}");
        let target = match target {
            Some(t) => t,
            None => {
                if name.to_ascii_lowercase().contains("sec") {
                    rep.violations.push(format!(
                        "{at}: target `{name}` does not resolve to a string constant"
                    ));
                }
                continue;
            }
        };
        let security = vn_seclog::bridge::TARGETS.contains(&target.as_str());
        if !security {
            if target.to_ascii_lowercase().contains("security") {
                rep.violations.push(format!(
                    "{at}: target {target:?} looks like a security target but the bridge routes only {:?} \
                     (threat model §9 rev 4.2: a security event is a catalogue type on `vn::security`)",
                    vn_seclog::bridge::TARGETS
                ));
            }
            continue;
        }
        rep.sites += 1;
        match type_field(&args) {
            TypeField::Literal(t) => {
                *rep.emitted.entry(t.clone()).or_insert(0) += 1;
                rep.candidates.push((t, at));
            }
            TypeField::Dynamic => {
                if !DYNAMIC.iter().any(|(f, _)| *f == rel) {
                    rep.violations.push(format!(
                        "{at}: security event whose type is an expression; use a literal, or list the file in DYNAMIC \
                         with where its values come from (they must be literals this scan sees)"
                    ));
                }
            }
            TypeField::None => *rep.typeless.entry(rel.to_owned()).or_insert(0) += 1,
        }
    }
}

fn rust_files(repo: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack: Vec<PathBuf> = ROOTS.iter().map(|r| repo.join(r)).collect();
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(ft) = e.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push(p);
                }
            } else if ft.is_file() && name.ends_with(".rs") {
                let rel = p
                    .strip_prefix(repo)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if !SKIP_FILES.iter().any(|s| rel.starts_with(s)) {
                    out.push((rel, p));
                }
            }
        }
    }
    out.sort();
    out
}

/// Scans `files` (`(relative path, source)`).
fn scan(files: &[(String, String)]) -> Report {
    let families = families();
    let lexed: Vec<(String, Vec<T>)> = files.iter().map(|(r, s)| (r.clone(), lex(s))).collect();
    let mut consts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, toks) in &lexed {
        for (k, v) in str_consts(toks) {
            consts.entry(k).or_default().insert(v);
        }
    }
    let mut rep = Report::default();
    for (rel, toks) in &lexed {
        scan_file(rel, toks, &consts, &families, &mut rep);
    }
    // One report per (type, file): a literal type in a tracing call is found by checks 1 and 4 alike.
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for (ty, at) in &rep.candidates {
        let file = at.rsplit_once(':').map_or(at.as_str(), |(f, _)| f);
        if !seen.insert((ty.clone(), file.to_owned())) {
            continue;
        }
        let exempt = EXEMPT
            .iter()
            .any(|(lit, prefix, _)| lit == ty && at.starts_with(prefix));
        if !exempt && vn_seclog::lookup(ty).is_none() {
            rep.violations.push(format!(
                "{at}: {ty:?} is not in the vn-seclog catalogue (the writer refuses it): add it to \
                 core/vn-seclog/src/catalogue.rs and threat model §9, or list a non-type literal in EXEMPT"
            ));
        }
    }
    rep
}

/// The checkout (`VN_SECLOG_SCAN_ROOT` points the scan at another tree, e.g. a `git archive` of an older commit).
fn repo() -> PathBuf {
    std::env::var_os("VN_SECLOG_SCAN_ROOT").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
        PathBuf::from,
    )
}

#[test]
fn every_type_the_workspace_emits_is_catalogued_by_a_source_scan() {
    let repo = repo();
    let files: Vec<(String, String)> = rust_files(&repo)
        .into_iter()
        .map(|(rel, p)| {
            let src = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{rel}: {e}"));
            (rel, src)
        })
        .collect();
    assert!(
        files.len() > 300,
        "the scan found only {} files",
        files.len()
    );
    let mut rep = scan(&files);
    for (file, allowed, why) in KNOWN_TYPELESS {
        let seen = rep.typeless.remove(*file).unwrap_or(0);
        assert!(
            seen <= *allowed,
            "{file}: {seen} security events without a type (at most {allowed} known: {why})"
        );
        if seen < *allowed {
            eprintln!(
                "note: {file} now has {seen} typeless security events (KNOWN_TYPELESS allows {allowed}): lower it"
            );
        }
    }
    for (file, n) in &rep.typeless {
        rep.violations.push(format!(
            "{file}: {n} security event(s) on a security target without `r#type`/`ty` or `family` + `event` (the \
             bridge refuses them; threat model §9 rev 4.2)"
        ));
    }
    assert!(
        rep.violations.is_empty(),
        "{} problem(s):\n{}",
        rep.violations.len(),
        rep.violations.join("\n")
    );
    // Not vacuous: the scan sees the emitters of every kind, including the ones W6secu-5 was about.
    let found: BTreeSet<&str> = rep.candidates.iter().map(|(t, _)| t.as_str()).collect();
    for t in [
        "svc.idem_full",
        "svc.idem_replay",
        "val.fence_refused",
        "sbx.plugin_malformed",
        "sbx.plugin_undeclared_call",
        "sbx.capability_denied",
        "supply.plugin_hash_mismatch",
        "node.clock_drift",
        "repl.pair_violation",
        "supply.signature_fail",
        "bus.cert_invalid",
        "val.attest_replay",
        "sup.control_malformed",
        "net.handshake_reject",
    ] {
        assert!(found.contains(t), "the scan did not find {t}");
    }
    assert!(
        rep.sites >= 60,
        "only {} security tracing calls found",
        rep.sites
    );
    for t in [
        "sbx.plugin_malformed",
        "sbx.plugin_undeclared_call",
        "sbx.capability_denied",
    ] {
        assert!(
            rep.emitted.contains_key(t),
            "{t}: no security tracing call emits it (the plugin host's events)"
        );
    }
}

fn one(src: &str) -> Report {
    let mut rep = scan(&[("server/x/src/lib.rs".to_owned(), src.to_owned())]);
    for (file, n) in std::mem::take(&mut rep.typeless) {
        rep.violations.push(format!("{file}: {n} typeless"));
    }
    rep
}

/// The plugin host's emissions before the fix (target `vn_security`, no type) fail the scan; after the fix they pass.
#[test]
fn the_scan_refuses_the_plugin_hosts_old_emissions() {
    let before = r#"
        pub const SECURITY: &str = "vn_security";
        fn f() { tracing::warn!(target: SECURITY, plugin = self.id(), reason = %why, "plugin refused at load"); }
    "#;
    let rep = one(before);
    assert_eq!(rep.violations.len(), 1, "{:?}", rep.violations);
    assert!(
        rep.violations[0].contains("vn_security"),
        "{:?}",
        rep.violations
    );
    let typeless = r#"
        pub const SECURITY: &str = "vn::security";
        fn f() { tracing::warn!(target: SECURITY, plugin = self.id(), func, "undeclared host call refused"); }
    "#;
    let rep = one(typeless);
    assert_eq!(rep.violations.len(), 1, "{:?}", rep.violations);
    assert!(
        rep.violations[0].contains("typeless"),
        "{:?}",
        rep.violations
    );
    let after = r#"
        pub const SECURITY: &str = "vn::security";
        fn f() {
            tracing::warn!(target: SECURITY, r#type = "sbx.plugin_undeclared_call", action = "deny",
                rule = "P8.host_calls", plugin = self.id(), "undeclared host call refused");
        }
    "#;
    let rep = one(after);
    assert!(rep.violations.is_empty(), "{:?}", rep.violations);
    assert_eq!(rep.emitted.get("sbx.plugin_undeclared_call"), Some(&1));
}

/// Every spelling of an uncatalogued type fails: a literal anywhere, `family` + `event`, a helper call, a dynamic type
/// outside the DYNAMIC files; comments do not count.
#[test]
fn the_scan_finds_uncatalogued_types_in_every_spelling() {
    let cases = [
        r#"fn f() { tracing::warn!(target: "vn::security", r#type = "svc.idem_overflow", action = "refuse", "x"); }"#,
        r#"fn f() { let e = SecurityEvent::new("val.fence_refusal", Action::Reject); }"#,
        r#"fn f() { tracing::warn!(target: "security", family = "repl", event = "not_a_type", "x"); }"#,
        r#"fn f() { security::event("node", "clock_skew", None, &"x"); }"#,
        r#"fn f() { security::repl("pair_violations", cell, writer, &"x"); }"#,
        r#"const fn as_type(k: K) -> &'static str { match k { K::A => "bus.cert_bad", } }"#,
        r#"fn f(ty: &str) { tracing::warn!(target: "vn::security", r#type = ty, "x"); }"#,
    ];
    for src in cases {
        let rep = one(src);
        assert_eq!(rep.violations.len(), 1, "{src}: {:?}", rep.violations);
    }
    let clean = [
        r#"// tracing::warn!(target: "vn::security", r#type = "svc.nope", "x");
           /* "val.nope" */ fn f() { let p = dir.join("mgmt.sock"); let s = 'a'; let r = r"node.nope"; }"#,
        r#"fn f() { tracing::warn!(target: "vn::other", "plain"); tracing::info!("svc started"); }"#,
        r#"fn f() { tracing::warn!(target: "security", r#type = "sup.control_flood", action = "kill", "x"); }"#,
    ];
    // The raw string `r"node.nope"` is a type-shaped literal and must be reported: the last clean case is the third.
    let rep = one(clean[0]);
    assert_eq!(rep.violations.len(), 1, "{:?}", rep.violations);
    assert!(
        rep.violations[0].contains("node.nope"),
        "{:?}",
        rep.violations
    );
    for src in &clean[1..] {
        let rep = one(src);
        assert!(rep.violations.is_empty(), "{src}: {:?}", rep.violations);
    }
}
