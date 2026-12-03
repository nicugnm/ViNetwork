// SPDX-License-Identifier: MIT OR Apache-2.0
//! The lint gate (`vn idl lint`, ADR-0006 §2 "Lint gate", contracts §5.13). Every rule of the ADR's
//! list is implemented here; each diagnostic names its rule `code` so CI output and tests can match
//! it. Rules marked "profile" in [`crate::tags::TAGS`] are checked the same way.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Serialize;

use crate::front::Loaded;
use crate::ir::{Function, Gate, Index, Interface, Package, Ty, TypeDef, TypeKind, TypeRef};
use crate::names;
use crate::tags::{Arity, Pos, Range, Tags, parse_rate, parse_u64, spec};

/// Diagnostic severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Error,
    Warning,
}

/// One lint finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: String,
    pub item: String,
    pub loc: String,
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        if self.loc.is_empty() {
            write!(f, "{sev}[{}] {}: {}", self.code, self.item, self.message)
        } else {
            write!(
                f,
                "{}: {sev}[{}] {}: {}",
                self.loc, self.code, self.item, self.message
            )
        }
    }
}

/// `@vn attest` events are at most this large (ADR-0006 §2, [INVENTED]).
pub const ATTEST_MAX_BYTES: u64 = 768;
/// The `vn:types/core` path that defines the profile's well-known aliases.
pub const CORE: &str = "vn:types/core";
/// The management catalogue's package (ADR-0006 revision 4.2 §11): never reachable from a script world.
pub const MGMT_PACKAGE: &str = "vn:mgmt";

const SAFETY_CLASSES: &[&str] = &[
    "pure",
    "world-read",
    "world-local",
    "hud",
    "camera",
    "audio",
    "input-local",
    "world-owned-write",
    "player-control",
    "file-system",
    "network",
    "online-services",
    "save-data",
    "telemetry",
    "process",
    "unclassified",
];
const CALLERS: &[&str] = &[
    "self",
    "self-sim",
    "self-service",
    "dependents",
    "granted",
    "any-resource",
];
const DIRS: &[&str] = &[
    "client->sim",
    "client->service",
    "sim->client",
    "service->client",
];

/// Run every lint over a loaded API. Front-end diagnostics are included first.
pub fn lint(loaded: &Loaded) -> Vec<Diagnostic> {
    let index = Index::new(&loaded.api);
    let mut l = Linter {
        loaded,
        index,
        out: loaded.diags.clone(),
    };
    l.run();
    l.out
        .sort_by(|a, b| (a.severity, &a.item, &a.code).cmp(&(b.severity, &b.item, &b.code)));
    l.out.dedup();
    l.out
}

/// True if any diagnostic is an error.
pub fn has_errors(diags: &[Diagnostic]) -> bool {
    diags.iter().any(|d| d.severity == Severity::Error)
}

struct Linter<'a> {
    loaded: &'a Loaded,
    index: Index<'a>,
    out: Vec<Diagnostic>,
}

fn version_le(a: &str, b: &str) -> Option<bool> {
    let a = semver::Version::parse(a).ok()?;
    let b = semver::Version::parse(b).ok()?;
    Some(a <= b)
}

impl<'a> Linter<'a> {
    fn push(&mut self, severity: Severity, code: &str, item: &str, message: String) {
        let loc = self
            .loaded
            .loc(item.split_once('(').map_or(item, |(a, _)| a));
        self.out.push(Diagnostic {
            severity,
            code: code.into(),
            item: item.into(),
            loc,
            message,
        });
    }
    fn err(&mut self, code: &str, item: &str, message: String) {
        self.push(Severity::Error, code, item, message);
    }
    fn warn(&mut self, code: &str, item: &str, message: String) {
        self.push(Severity::Warning, code, item, message);
    }

    fn run(&mut self) {
        let api = &self.loaded.api;
        // One version train for vn:* (ADR-0006 §4.1).
        let trains: BTreeSet<&str> = api
            .packages
            .iter()
            .filter(|p| p.framework)
            .filter_map(|p| p.version.as_deref())
            .collect();
        if trains.len() > 1 {
            let list = trains.iter().copied().collect::<Vec<_>>().join(", ");
            self.err(
                "train-version",
                "vn:*",
                format!("vn:* packages must share one version, found {list}"),
            );
        }
        for p in &api.packages {
            if p.framework && p.version.is_none() {
                self.err(
                    "gate-version",
                    &p.name,
                    "vn:* packages carry a version (W09)".into(),
                );
            }
            if p.external {
                continue;
            }
            for i in &p.interfaces {
                self.interface(p, i);
            }
            for w in &p.worlds {
                self.tags_at(&w.path, &w.tags, Pos::World);
                self.gate(p, &w.path, &w.gate, &w.tags);
                for item in w.imports.iter().chain(&w.exports) {
                    if !item.implicit {
                        self.gate(
                            p,
                            &format!("{}({})", w.path, item.iface),
                            &item.gate,
                            &Tags::default(),
                        );
                    }
                }
            }
        }
        self.worlds();
    }

    // ---------------------------------------------------------------- tags

    fn tags_at(&mut self, item: &str, tags: &Tags, pos: Pos) {
        let mut seen = BTreeSet::new();
        for t in tags.iter() {
            let Some(s) = spec(&t.key) else {
                self.err("unknown-tag", item, format!("unknown tag `@vn {}`", t.key));
                continue;
            };
            if !seen.insert(t.key.clone()) {
                self.err(
                    "duplicate-tag",
                    item,
                    format!("tag `{}` appears twice", t.key),
                );
            }
            if !s.positions.contains(&pos) {
                self.err(
                    "misplaced-tag",
                    item,
                    format!("tag `{}` is not allowed on a {}", t.key, pos.describe()),
                );
            }
            let ok = match s.arity {
                Arity::Flag => t.value.is_none() && t.args.is_none(),
                Arity::Value => t.value.is_some() && t.args.is_none(),
                Arity::Args => t.args.is_some() && t.value.is_none(),
            };
            if !ok {
                let want = match s.arity {
                    Arity::Flag => format!("`{}` takes no value", t.key),
                    Arity::Value => format!("`{}` needs `{}=<value>`", t.key, t.key),
                    Arity::Args => format!("`{}` needs `{}(<args>)`", t.key, t.key),
                };
                self.err("tag-syntax", item, want);
            }
        }
    }

    fn gate(&mut self, p: &Package, item: &str, gate: &Gate, tags: &Tags) {
        if p.framework && gate.is_none() {
            self.err(
                "gate-missing",
                item,
                "every vn:* item carries `@since` or `@unstable` (W09)".into(),
            );
        }
        let pv = p.version.clone().unwrap_or_default();
        if let Some(since) = gate.since()
            && version_le(since, &pv) == Some(false)
        {
            self.err(
                "gate-version",
                item,
                format!("`@since({since})` is newer than the package version {pv}"),
            );
        }
        if let Some(dep) = gate.deprecated() {
            if version_le(dep, &pv) == Some(false) {
                self.err(
                    "gate-version",
                    item,
                    format!("`@deprecated({dep})` is newer than the package version {pv}"),
                );
            }
            if let Some(since) = gate.since()
                && version_le(dep, since) == Some(true)
                && dep != since
            {
                self.err(
                    "gate-version",
                    item,
                    format!("deprecated in {dep} before its `@since({since})`"),
                );
            }
            match tags.value("replaced-by") {
                None => self.err(
                    "deprecated-replaced-by",
                    item,
                    "`@deprecated` needs `@vn replaced-by=<path>` (ADR-0006 §4.4)".into(),
                ),
                Some(target) => {
                    if !self.path_exists(target) {
                        self.err(
                            "deprecated-replaced-by",
                            item,
                            format!("`replaced-by={target}` names no item"),
                        );
                    }
                }
            }
        } else if tags.has("replaced-by") {
            self.err(
                "misplaced-tag",
                item,
                "`replaced-by` only goes with `@deprecated`".into(),
            );
        }
    }

    /// `pkg/iface`, `pkg/iface.type` or `pkg/iface#fn`.
    fn path_exists(&self, path: &str) -> bool {
        if let Some((iface, func)) = path.split_once('#') {
            return self
                .index
                .iface(iface)
                .is_some_and(|i| i.find_function(func).is_some());
        }
        if self.index.iface(path).is_some() {
            return true;
        }
        self.index.ty_path(path).is_some()
    }

    // ---------------------------------------------------------------- interfaces

    fn interface(&mut self, p: &Package, i: &'a Interface) {
        self.tags_at(&i.path, &i.tags, Pos::Interface);
        self.gate(p, &i.path, &i.gate, &i.tags);
        let kinds = ["export", "service", "plugin-service"]
            .iter()
            .filter(|k| i.tags.has(k))
            .count();
        if kinds > 1 {
            self.err(
                "interface-kind",
                &i.path,
                "at most one of `export`, `service`, `plugin-service`".into(),
            );
        }
        if let Some(pl) = i.tags.value("placement") {
            if !i.tags.has("service") {
                self.err(
                    "misplaced-tag",
                    &i.path,
                    "`placement` needs `service`".into(),
                );
            }
            match pl {
                "singleton" => {
                    if i.tags.has("key") {
                        self.err(
                            "service-placement",
                            &i.path,
                            "a singleton service takes no `key`".into(),
                        );
                    }
                }
                "keyed" => match i.tags.value("key") {
                    None => self.err(
                        "service-placement",
                        &i.path,
                        "a keyed service needs `key=<type>`".into(),
                    ),
                    Some(k) => {
                        if i.find_type(k).is_none() && !i.uses.iter().any(|u| u.name == k) {
                            self.err(
                                "service-placement",
                                &i.path,
                                format!("`key={k}` names no type here"),
                            );
                        }
                    }
                },
                other => self.err(
                    "service-placement",
                    &i.path,
                    format!("placement `{other}` is not singleton|keyed"),
                ),
            }
        }
        if let Some(v) = i.tags.value("provenance")
            && v != "first-party"
        {
            self.err(
                "tag-value",
                &i.path,
                format!("provenance `{v}` is not `first-party`"),
            );
        }
        if let Some(r) = i.tags.value("receiver")
            && i.find_type(r).is_none()
            && !i.uses.iter().any(|u| u.name == r)
        {
            self.err(
                "tag-value",
                &i.path,
                format!("`receiver={r}` names no type here"),
            );
        }
        for v in [i.tags.value("capability"), i.tags.value("exclusive-with")]
            .into_iter()
            .flatten()
        {
            if !valid_capability(v) {
                self.err(
                    "tag-value",
                    &i.path,
                    format!("capability id `{v}` is not dotted kebab-case"),
                );
            }
        }
        if let Some(ns) = i.tags.value("namespace") {
            if !is_kebab(ns) {
                self.err(
                    "tag-value",
                    &i.path,
                    format!("namespace `{ns}` is not kebab-case"),
                );
            }
            if i.tags.has("root") {
                self.err(
                    "tag-value",
                    &i.path,
                    "`namespace` and `root` exclude each other".into(),
                );
            }
        }
        for t in &i.types {
            self.typedef(p, i, t);
        }
        for f in &i.functions {
            self.function(p, i, f, &format!("{}#{}", i.path, f.name));
        }
        for t in &i.types {
            if let TypeKind::Resource { methods } = &t.kind {
                for m in methods {
                    self.function(p, i, m, &format!("{}#{}.{}", i.path, t.name, m.name));
                }
            }
        }
    }

    // ---------------------------------------------------------------- types

    fn typedef(&mut self, p: &Package, i: &'a Interface, t: &'a TypeDef) {
        let item = format!("{}.{}", i.path, t.name);
        let pos = match &t.kind {
            TypeKind::Alias { .. } => Pos::Alias,
            TypeKind::Record { .. } => Pos::Record,
            TypeKind::Variant { .. } => Pos::Variant,
            TypeKind::Enum { .. } => Pos::Enum,
            TypeKind::Flags { .. } => Pos::Flags,
            TypeKind::Resource { .. } => Pos::Resource,
        };
        self.tags_at(&item, &t.tags, pos);
        self.gate(p, &item, &t.gate, &t.tags);
        match &t.kind {
            TypeKind::Alias { target } => {
                let safe = t.tags.has("safe-int");
                if safe && !target.is_64() {
                    self.err(
                        "safe-int",
                        &item,
                        "`safe-int` applies to a u64 or s64 alias".into(),
                    );
                }
                if target.is_64() && !safe {
                    self.err(
                        "bare-u64",
                        &item,
                        "64-bit alias without `safe-int` (G5, X7)".into(),
                    );
                } else if !target.is_64() {
                    self.no_bare_64(&item, target);
                }
                for k in ["entity-id", "opaque-int"] {
                    if t.tags.has(k) && !safe {
                        self.err("safe-int", &item, format!("`{k}` needs `safe-int`"));
                    }
                }
                if t.tags.has("entity-id") && *target != Ty::U64 {
                    self.err("safe-int", &item, "`entity-id` aliases u64".into());
                }
                self.constraints(&item, target, &t.tags);
                self.ty_ok(&item, target);
            }
            TypeKind::Record { fields } => {
                let mut names = BTreeSet::new();
                for f in fields {
                    let fitem = format!("{item}.{}", f.name);
                    self.tags_at(&fitem, &f.tags, Pos::Field);
                    self.no_bare_64(&fitem, &f.ty);
                    self.ty_ok(&fitem, &f.ty);
                    self.constraints(&fitem, &f.ty, &f.tags);
                    if !names.insert(names::camel(&f.name)) {
                        self.err(
                            "name-collision",
                            &fitem,
                            "two fields map to the same camelCase name".into(),
                        );
                    }
                }
                self.record_kind(i, t, &item, fields);
                if let Some(args) = t.tags.args("native-type") {
                    for part in args.split(',') {
                        let key = part.split_once('=').map(|(k, _)| k.trim()).unwrap_or("");
                        if !["luau", "ts", "rust", "c", "cpp"].contains(&key) {
                            self.err(
                                "tag-value",
                                &item,
                                format!("native-type key `{}` is unknown", part.trim()),
                            );
                        }
                    }
                }
            }
            TypeKind::Variant { cases } => {
                for c in cases {
                    if let Some(ty) = &c.ty {
                        let citem = format!("{item}.{}", c.name);
                        self.no_bare_64(&citem, ty);
                        self.ty_ok(&citem, ty);
                    }
                }
                if t.tags.has("open") && !cases.iter().any(|c| c.name == "other" && c.ty.is_none())
                {
                    self.err(
                        "open-other",
                        &item,
                        "an `open` variant needs a payload-less `other` case".into(),
                    );
                }
            }
            TypeKind::Enum { cases } => {
                if t.tags.has("open") && !cases.iter().any(|c| c.name == "other") {
                    self.err(
                        "open-other",
                        &item,
                        "an `open` enum needs an `other` case".into(),
                    );
                }
            }
            TypeKind::Flags { .. } => {}
            TypeKind::Resource { .. } => {}
        }
    }

    /// Record kind tags: component, state, net-event, ui-message and their keys.
    fn record_kind(
        &mut self,
        i: &Interface,
        t: &TypeDef,
        item: &str,
        fields: &'a [crate::ir::Field],
    ) {
        let tags = &t.tags;
        let kinds: Vec<&str> = ["component", "state", "net-event", "ui-message"]
            .into_iter()
            .filter(|k| tags.has(k))
            .collect();
        if kinds.len() > 1 {
            self.err(
                "record-kind",
                item,
                format!("`{}` exclude each other", kinds.join("`, `")),
            );
        }
        let kind = kinds.first().copied();
        let needs = |key: &str| -> Option<&'static [&'static str]> {
            Some(match key {
                "replicate" | "persist" | "space-change" => &["component"],
                "scope" | "view" => &["state"],
                "rate" | "burst" | "attest" | "audience" => &["net-event"],
                "dir" => &["net-event", "ui-message"],
                "max-bytes" => &["component", "state", "net-event", "ui-message"],
                _ => return None,
            })
        };
        for tag in tags.iter() {
            if let Some(req) = needs(&tag.key)
                && !kind.is_some_and(|k| req.contains(&k))
            {
                self.err(
                    "misplaced-tag",
                    item,
                    format!("`{}` needs `{}`", tag.key, req.join("` or `")),
                );
            }
        }
        if let Some(r) = tags.max_bytes()
            && let Err(e) = r
        {
            self.err("tag-value", item, e);
        }
        match kind {
            Some("component") => {
                if !tags.has("max-bytes") {
                    self.err(
                        "component-max-bytes",
                        item,
                        "a component needs `max-bytes` (ADR-0006 §2)".into(),
                    );
                }
                self.enum_value(
                    item,
                    tags,
                    "replicate",
                    &["owner", "nearby", "space", "none"],
                );
                self.enum_value(item, tags, "persist", &["true", "false"]);
                self.enum_value(item, tags, "space-change", &["keep", "drop"]);
            }
            Some("state") => {
                if !tags.has("max-bytes") {
                    self.err(
                        "state-max-bytes",
                        item,
                        "a state record needs `max-bytes`".into(),
                    );
                }
                if !tags.has("scope") {
                    self.err(
                        "state-scope",
                        item,
                        "a state record needs `scope=space|region|world`".into(),
                    );
                }
                self.enum_value(item, tags, "scope", &["space", "region", "world"]);
                self.enum_value(item, tags, "view", &["true", "false"]);
            }
            Some("ui-message") => {
                if !tags.has("max-bytes") {
                    self.err(
                        "ui-message-limits",
                        item,
                        "a ui-message needs `max-bytes`".into(),
                    );
                }
                self.enum_value(item, tags, "dir", &["script->view", "view->script"]);
            }
            Some("net-event") => {
                self.enum_value(item, tags, "dir", DIRS);
                let dir = tags.value("dir").unwrap_or("");
                if !tags.has("dir") {
                    self.err("net-event-dir", item, "a net-event needs `dir=`".into());
                }
                let client = dir.starts_with("client->");
                if client {
                    for k in ["rate", "burst", "max-bytes"] {
                        if !tags.has(k) {
                            self.err(
                                "client-event-limits",
                                item,
                                format!(
                                    "a `client->*` event needs `{k}` (ADR-0006 §2, contracts §5.13)"
                                ),
                            );
                        }
                    }
                    let mut visiting = BTreeSet::new();
                    for f in fields {
                        let fitem = format!("{item}.{}", f.name);
                        self.client_value(&fitem, &f.ty, vec![&f.tags], &mut visiting, 0);
                    }
                }
                if let Some(r) = tags.value("rate")
                    && let Err(e) = parse_rate(r)
                {
                    self.err("tag-value", item, e);
                }
                if let Some(b) = tags.value("burst")
                    && let Err(e) = parse_u64(b)
                {
                    self.err("tag-value", item, e);
                }
                if tags.has("attest") {
                    if !client {
                        self.err(
                            "attest-place",
                            item,
                            "`attest` goes on `client->*` events only".into(),
                        );
                    }
                    match tags.value("audience") {
                        None => self.err(
                            "attest-audience",
                            item,
                            "`attest` needs `audience=` (P6)".into(),
                        ),
                        Some(a) => {
                            if !valid_audience(a) {
                                self.err(
                                    "attest-audience",
                                    item,
                                    format!(
                                        "audience `{a}` is not `plugin:<p>/<svc>`, `service:<resource>/<service>` \
                                         or `https://<host>` (<= {MAX_AUDIENCE_BYTES} bytes)"
                                    ),
                                );
                            }
                        }
                    }
                    if let Some(Ok(n)) = tags.max_bytes()
                        && n > ATTEST_MAX_BYTES
                    {
                        self.err(
                            "attest-size",
                            item,
                            format!(
                                "`attest` events are <= {ATTEST_MAX_BYTES} B, max-bytes is {n}"
                            ),
                        );
                    }
                } else if tags.has("audience") {
                    self.err("attest-audience", item, "`audience` needs `attest`".into());
                }
                for f in fields {
                    if f.tags.has("reach") {
                        let fitem = format!("{item}.{}", f.name);
                        if dir != "client->sim" {
                            self.err(
                                "reach-place",
                                &fitem,
                                "`reach` goes on `client->sim` events only (V5)".into(),
                            );
                        }
                        if !self.is_entity_id(&f.ty) {
                            self.err(
                                "reach-place",
                                &fitem,
                                "`reach` marks an `entity-id` field".into(),
                            );
                        }
                    }
                }
            }
            _ => {
                for f in fields {
                    if f.tags.has("reach") {
                        self.err(
                            "reach-place",
                            &format!("{item}.{}", f.name),
                            "`reach` needs a net-event".into(),
                        );
                    }
                }
            }
        }
        let _ = i;
    }

    fn enum_value(&mut self, item: &str, tags: &Tags, key: &str, allowed: &[&str]) {
        if let Some(v) = tags.value(key)
            && !allowed.contains(&v)
        {
            self.err(
                "tag-value",
                item,
                format!("`{key}={v}` is not one of {}", allowed.join("|")),
            );
        }
    }

    fn is_entity_id(&self, ty: &Ty) -> bool {
        let (_, aliases) = self.index.unalias(ty);
        aliases.iter().any(|a| a.tags.has("entity-id"))
    }

    /// The unaliased type behind a named type (an owned copy), or `None` if it does not resolve.
    fn named_base(&self, r: &TypeRef) -> Option<Ty> {
        let def = self.index.ty(r)?;
        Some(match &def.kind {
            TypeKind::Alias { target } => self.index.unalias(target).0.clone(),
            _ => Ty::Named { r#ref: r.clone() },
        })
    }

    fn is_player_id(&self, ty: &Ty) -> bool {
        let mut found = false;
        ty.walk(&mut |t| {
            if let Ty::Named { r#ref } = t
                && r#ref.iface == CORE
                && r#ref.name == "player-id"
            {
                found = true;
            }
        });
        found
    }

    /// A `client->*` value: numbers need `range`, strings and lists need `max-len` (recursively).
    fn client_value(
        &mut self,
        item: &str,
        ty: &'a Ty,
        mut cons: Vec<&'a Tags>,
        seen: &mut BTreeSet<String>,
        depth: u32,
    ) {
        if depth > 16 {
            self.err(
                "client-event-depth",
                item,
                "client event types nest deeper than 16".into(),
            );
            return;
        }
        let (base, aliases) = self.index.unalias(ty);
        cons.extend(aliases.iter().map(|a| &a.tags));
        let has = |k: &str| cons.iter().any(|t| t.has(k));
        // An `entity-id` is bounded by its type (1..2^53-1) and translated from a wire id by the
        // gateway, which rejects unknown ids (C§2.5), so it needs no `range`.
        let entity = aliases.iter().any(|a| a.tags.has("entity-id"));
        match base {
            t if t.is_int() || t.is_float() => {
                if !has("range") && !entity {
                    self.err(
                        "client-event-range",
                        item,
                        "numbers in `client->*` events need `range` (C§5.13)".into(),
                    );
                }
            }
            Ty::String => {
                if !has("max-len") {
                    self.err(
                        "client-event-max-len",
                        item,
                        "strings in `client->*` events need `max-len`".into(),
                    );
                }
            }
            Ty::List { elem } => {
                if !has("max-len") {
                    self.err(
                        "client-event-max-len",
                        item,
                        "lists in `client->*` events need `max-len`".into(),
                    );
                }
                if **elem != Ty::U8 {
                    self.client_value(
                        &format!("{item}[]"),
                        elem,
                        Vec::new(),
                        seen,
                        depth.saturating_add(1),
                    );
                }
            }
            Ty::Option { inner } => {
                self.client_value(item, inner, cons, seen, depth.saturating_add(1))
            }
            Ty::Tuple { items } => {
                for (n, t) in items.iter().enumerate() {
                    self.client_value(
                        &format!("{item}.{n}"),
                        t,
                        Vec::new(),
                        seen,
                        depth.saturating_add(1),
                    );
                }
            }
            Ty::Result { ok, err } => {
                for t in [ok, err].into_iter().flatten() {
                    self.client_value(item, t, Vec::new(), seen, depth.saturating_add(1));
                }
            }
            Ty::Named { r#ref } => {
                let Some(def) = self.index.ty(r#ref) else {
                    return;
                };
                if !seen.insert(r#ref.path()) {
                    return;
                }
                match &def.kind {
                    TypeKind::Record { fields } => {
                        for f in fields {
                            let fitem = format!("{item}.{}", f.name);
                            self.client_value(
                                &fitem,
                                &f.ty,
                                vec![&f.tags],
                                seen,
                                depth.saturating_add(1),
                            );
                        }
                    }
                    TypeKind::Variant { cases } => {
                        for c in cases {
                            if let Some(t) = &c.ty {
                                let citem = format!("{item}.{}", c.name);
                                self.client_value(
                                    &citem,
                                    t,
                                    Vec::new(),
                                    seen,
                                    depth.saturating_add(1),
                                );
                            }
                        }
                    }
                    TypeKind::Resource { .. } => {
                        self.err(
                            "client-event-resource",
                            item,
                            "resources cannot travel in events".into(),
                        );
                    }
                    _ => {}
                }
                seen.remove(&r#ref.path());
            }
            Ty::Own { .. } | Ty::Borrow { .. } => {
                self.err(
                    "client-event-resource",
                    item,
                    "resources cannot travel in events".into(),
                );
            }
            _ => {}
        }
    }

    /// Bare u64/s64 anywhere inside a type expression (aliases with `safe-int` are named, so fine).
    fn no_bare_64(&mut self, item: &str, ty: &Ty) {
        let mut bare = false;
        ty.walk(&mut |t| bare |= t.is_64());
        if bare {
            self.err(
                "bare-u64",
                item,
                "bare u64/s64 in a script world; use a `safe-int` alias (G5)".into(),
            );
        }
    }

    fn ty_ok(&mut self, item: &str, ty: &Ty) {
        let mut bad = Vec::new();
        ty.walk(&mut |t| match t {
            Ty::Unsupported { what } => {
                bad.push(format!("`{what}` is outside the ViNetwork profile"))
            }
            Ty::Named { r#ref } | Ty::Own { r#ref } | Ty::Borrow { r#ref }
                if r#ref.iface.starts_with('<') =>
            {
                bad.push(format!(
                    "type `{}` is not defined in an interface",
                    r#ref.name
                ));
            }
            _ => {}
        });
        for b in bad {
            self.err("unsupported-type", item, b);
        }
    }

    /// range / max-len / finite placement and bounds.
    fn constraints(&mut self, item: &str, ty: &'a Ty, tags: &Tags) {
        let (mut base, _) = self.index.unalias(ty);
        while let Ty::Option { inner } = base {
            base = self.index.unalias(inner).0;
        }
        if let Some(r) = tags.range() {
            match r {
                Err(e) => self.err("tag-value", item, e),
                Ok(r) => {
                    if !(base.is_int() || base.is_float()) {
                        self.err("misplaced-tag", item, "`range` applies to numbers".into());
                    } else if base.is_int() {
                        self.int_range(item, base, r);
                    }
                }
            }
        }
        if let Some(r) = tags.max_len() {
            match r {
                Err(e) => self.err("tag-value", item, e),
                Ok(_) => {
                    if !matches!(base, Ty::String | Ty::List { .. }) {
                        self.err(
                            "misplaced-tag",
                            item,
                            "`max-len` applies to strings and lists".into(),
                        );
                    }
                }
            }
        }
        for k in ["finite", "allow-nonfinite"] {
            if tags.has(k) {
                let mut b = base;
                while let Ty::List { elem } = b {
                    b = self.index.unalias(elem).0;
                }
                if !b.is_float() {
                    self.err("misplaced-tag", item, format!("`{k}` applies to floats"));
                }
            }
        }
        if tags.has("finite") && tags.has("allow-nonfinite") {
            self.err(
                "tag-value",
                item,
                "`finite` and `allow-nonfinite` exclude each other".into(),
            );
        }
    }

    fn int_range(&mut self, item: &str, base: &Ty, r: Range) {
        if !r.is_integral() {
            self.err(
                "tag-value",
                item,
                "integer ranges take integer bounds".into(),
            );
            return;
        }
        let (lo, hi): (f64, f64) = match base {
            Ty::U8 => (0.0, 255.0),
            Ty::U16 => (0.0, 65535.0),
            Ty::U32 => (0.0, 4_294_967_295.0),
            Ty::S8 => (-128.0, 127.0),
            Ty::S16 => (-32768.0, 32767.0),
            Ty::S32 => (-2_147_483_648.0, 2_147_483_647.0),
            Ty::U64 => (0.0, 9_007_199_254_740_991.0),
            Ty::S64 => (-9_007_199_254_740_991.0, 9_007_199_254_740_991.0),
            _ => return,
        };
        if r.min < lo || r.max > hi {
            self.err(
                "tag-value",
                item,
                format!(
                    "range {}..{} exceeds the type's bounds {lo}..{hi}",
                    r.min, r.max
                ),
            );
        }
    }

    // ---------------------------------------------------------------- functions

    fn function(&mut self, p: &Package, i: &'a Interface, f: &'a Function, item: &str) {
        self.tags_at(item, &f.tags, Pos::Function);
        self.gate(p, item, &f.gate, &f.tags);
        for prm in &f.params {
            let pitem = format!("{item}({})", prm.name);
            self.tags_at(&pitem, &prm.tags, Pos::Param);
            self.no_bare_64(&pitem, &prm.ty);
            self.ty_ok(&pitem, &prm.ty);
            self.constraints(&pitem, &prm.ty, &prm.tags);
        }
        if let Some(r) = &f.result {
            self.no_bare_64(item, r);
            self.ty_ok(item, r);
        }
        let t = &f.tags;
        if t.has("fenced") {
            if !t.has("mutating") {
                self.err(
                    "fenced-mutating",
                    item,
                    "`fenced` needs `mutating` (P4)".into(),
                );
            }
            let call_opts = i.tags.has("service") || i.tags.has("plugin-service");
            if !call_opts && !self.has_fence_option(f) {
                self.err(
                    "fenced-option",
                    item,
                    "a `fenced` function needs a `lease` argument or a `fence: option<lease>` option".into(),
                );
            }
        }
        if t.has("errors") {
            if t.value("errors") != Some("value") {
                self.err("tag-value", item, "`errors` takes `value`".into());
            }
            if !f.returns_result() {
                self.err(
                    "misplaced-tag",
                    item,
                    "`errors=value` needs a `result<T, E>` return".into(),
                );
            }
        }
        if let Some(c) = t.value("cost")
            && !["cheap", "normal", "expensive"].contains(&c)
        {
            self.err(
                "tag-value",
                item,
                format!("cost `{c}` is not cheap|normal|expensive"),
            );
        }
        if let Some(m) = t.value("max-results")
            && !matches!(parse_u64(m), Ok(n) if n > 0)
        {
            self.err(
                "tag-value",
                item,
                format!("max-results `{m}` is not a positive integer"),
            );
        }
        if let Some(c) = t.value("class")
            && !SAFETY_CLASSES.contains(&c)
        {
            self.err(
                "tag-value",
                item,
                format!("safety class `{c}` is unknown (ADR-0006 §7)"),
            );
        }
        if let Some(th) = t.value("thread")
            && !["game", "any"].contains(&th)
        {
            self.err("tag-value", item, format!("thread `{th}` is not game|any"));
        }
        if let Some(c) = t.value("capability")
            && !valid_capability(c)
        {
            self.err(
                "tag-value",
                item,
                format!("capability id `{c}` is not dotted kebab-case"),
            );
        }
        // callers (ADR-0006 §2): required on service functions; export functions default to `self`.
        let is_service = i.tags.has("service");
        match t.value("callers") {
            Some(list) => {
                if !(is_service || i.tags.has("export")) {
                    self.err(
                        "misplaced-tag",
                        item,
                        "`callers` goes on export or service functions".into(),
                    );
                }
                for c in list.split(',') {
                    if !CALLERS.contains(&c) {
                        self.err(
                            "tag-value",
                            item,
                            format!("caller `{c}` is not one of {}", CALLERS.join("|")),
                        );
                    }
                    if c == "any-resource" {
                        self.warn(
                            "any-resource",
                            item,
                            "`callers=any-resource` lets every resource call this".into(),
                        );
                    }
                }
            }
            None => {
                if is_service {
                    self.err(
                        "service-callers",
                        item,
                        "a service function needs `callers=` (ADR-0006 §2)".into(),
                    );
                }
            }
        }
        // Service and plugin calls take the call options as a trailing `opts` (ADR-0006 §3b).
        if (i.tags.has("service") || i.tags.has("plugin-service"))
            && f.params.iter().any(|p| p.name == "opts")
        {
            self.err(
                "reserved-param",
                item,
                "`opts` is reserved for the call options of service and plugin calls".into(),
            );
        }
        self.receipt(i, f, item);
        self.binding(i, f, item);
    }

    fn has_fence_option(&self, f: &Function) -> bool {
        let is_lease_opt = |ty: &Ty| match ty {
            Ty::Option { inner } => {
                matches!(&**inner, Ty::Named { r#ref } if r#ref.iface == CORE && r#ref.name == "lease")
            }
            _ => false,
        };
        let is_lease = |ty: &Ty| matches!(ty, Ty::Named { r#ref } if r#ref.iface == CORE && r#ref.name == "lease");
        f.params.iter().any(|p| {
            if (p.name == "fence" && is_lease_opt(&p.ty)) || is_lease(&p.ty) {
                return true;
            }
            let (mut base, _) = self.index.unalias(&p.ty);
            if let Ty::Option { inner } = base {
                base = self.index.unalias(inner).0;
            }
            if let Ty::Named { r#ref } = base
                && let Some(TypeDef {
                    kind: TypeKind::Record { fields },
                    ..
                }) = self.index.ty(r#ref)
            {
                return fields
                    .iter()
                    .any(|fl| fl.name == "fence" && is_lease_opt(&fl.ty));
            }
            false
        })
    }

    /// receipt= / receipt-bind / unbound / player-id rules (P6, ADR-0006 §2 r4.1).
    fn receipt(&mut self, i: &Interface, f: &'a Function, item: &str) {
        let t = &f.tags;
        let Some(event) = t.value("receipt") else {
            if t.has("receipt-bind") {
                self.err(
                    "receipt-event",
                    item,
                    "`receipt-bind` needs `receipt=<event>`".into(),
                );
            }
            return;
        };
        if !(i.tags.has("service") || i.tags.has("plugin-service")) {
            self.err(
                "receipt-event",
                item,
                "`receipt=` goes on service or plugin-service functions".into(),
            );
        }
        let ev = self.index.ty_path(event);
        let ev_fields: Option<&'a [crate::ir::Field]> = match ev {
            Some((
                _,
                TypeDef {
                    kind: TypeKind::Record { fields },
                    tags,
                    ..
                },
            )) => {
                if !(tags.has("net-event") && tags.has("attest")) {
                    self.err(
                        "receipt-event",
                        item,
                        format!("`receipt={event}` names a non-`attest` event"),
                    );
                }
                Some(fields)
            }
            Some(_) => {
                self.err(
                    "receipt-event",
                    item,
                    format!("`receipt={event}` is not a record"),
                );
                None
            }
            None => {
                self.err(
                    "receipt-event",
                    item,
                    format!("`receipt={event}` names no loaded type"),
                );
                None
            }
        };
        // bindings; `$key` (the service key, left) and `$player` (the attested PlayerId, right) are reserved paths
        // (ADR-0006 rev 4.2): a `receipt=` method of a keyed service binds `$key`, so each receipt reaches exactly
        // one activation and single use per audience holds per activation.
        let keyed = i.tags.has("service") && i.tags.value("placement") == Some("keyed");
        let mut binds_key = false;
        let mut bound: BTreeSet<String> = BTreeSet::new();
        if let Some(args) = t.args("receipt-bind") {
            for part in args.split(',') {
                let Some((lhs, rhs)) = part.split_once('=') else {
                    self.err(
                        "receipt-bind",
                        item,
                        format!("binding `{}` is not `<arg path> = <field>`", part.trim()),
                    );
                    continue;
                };
                let (lhs, rhs) = (lhs.trim(), rhs.trim());
                bound.insert(lhs.to_string());
                let lhs_ty: Option<Ty> = match lhs {
                    "$key" => {
                        binds_key = true;
                        if !keyed {
                            self.err(
                                "receipt-bind",
                                item,
                                "`$key` binds only in `placement=keyed` services".into(),
                            );
                            continue;
                        }
                        // An unresolvable `key=` is reported by the placement rule.
                        let Some(k) = service_key_ref(i).and_then(|r| self.named_base(&r)) else {
                            continue;
                        };
                        Some(k)
                    }
                    "$player" => {
                        self.err(
                            "receipt-bind",
                            item,
                            "`$player` is an attested value: it goes on the right of a binding"
                                .into(),
                        );
                        continue;
                    }
                    _ => self
                        .arg_path_ty(f, lhs)
                        .map(|a| self.index.unalias(a).0.clone()),
                };
                let rhs_ty: Option<Ty> = match rhs {
                    "$player" => self.named_base(&TypeRef {
                        iface: CORE.to_string(),
                        name: "player-id".to_string(),
                    }),
                    "$key" => {
                        self.err(
                            "receipt-bind",
                            item,
                            "`$key` is the call's key: it goes on the left of a binding".into(),
                        );
                        continue;
                    }
                    _ => ev_fields
                        .and_then(|fs| fs.iter().find(|x| x.name == rhs))
                        .map(|x| self.index.unalias(&x.ty).0.clone()),
                };
                match (lhs_ty, rhs_ty) {
                    (None, _) => self.err(
                        "receipt-bind",
                        item,
                        format!("`{lhs}` is not an argument path"),
                    ),
                    (_, None) if ev_fields.is_some() && rhs != "$player" => self.err(
                        "receipt-bind",
                        item,
                        format!("`{rhs}` is not a field of {event}"),
                    ),
                    (Some(ua), Some(ub)) if ua != ub => self.err(
                        "receipt-bind-type",
                        item,
                        format!(
                            "`{lhs}` ({}) and `{rhs}` ({}) differ in type",
                            ua.canonical(),
                            ub.canonical()
                        ),
                    ),
                    _ => {}
                }
            }
        }
        if keyed && !binds_key {
            self.err(
                "receipt-bind-key",
                item,
                "a `receipt=` method of a `placement=keyed` service must bind `$key` \
                 (`receipt-bind($key = $player|<field>)`, ADR-0006 rev 4.2)"
                    .into(),
            );
        }
        // every argument leaf is bound or `unbound`
        for p in &f.params {
            if self.is_player_id(&p.ty) {
                self.err(
                    "receipt-player-id",
                    item,
                    format!(
                        "argument `{}` carries a player-id; the callee uses ctx.attested (P6)",
                        p.name
                    ),
                );
            }
            let mut leaves = Vec::new();
            self.leaves(&p.name, &p.ty, false, &mut leaves, 0);
            for (path, unbound, is_player) in leaves {
                if is_player {
                    self.err(
                        "receipt-player-id",
                        item,
                        format!("`{path}` is a player-id; the callee uses ctx.attested (P6)"),
                    );
                }
                let covered = bound
                    .iter()
                    .any(|b| path == *b || path.starts_with(&format!("{b}.")));
                if !covered && !unbound {
                    self.err(
                        "receipt-unbound",
                        item,
                        format!("argument `{path}` is neither in `receipt-bind` nor marked `@vn unbound`"),
                    );
                }
            }
        }
    }

    fn arg_path_ty(&self, f: &'a Function, path: &str) -> Option<&'a Ty> {
        let mut parts = path.split('.');
        let first = parts.next()?;
        let mut ty = &f.param(first)?.ty;
        for part in parts {
            let (base, _) = self.index.unalias(ty);
            let Ty::Named { r#ref } = base else {
                return None;
            };
            let TypeDef {
                kind: TypeKind::Record { fields },
                ..
            } = self.index.ty(r#ref)?
            else {
                return None;
            };
            ty = &fields.iter().find(|x| x.name == part)?.ty;
        }
        Some(ty)
    }

    /// Leaf paths of an argument: (path, marked unbound, is a player-id).
    fn leaves(
        &self,
        path: &str,
        ty: &'a Ty,
        unbound: bool,
        out: &mut Vec<(String, bool, bool)>,
        depth: u32,
    ) {
        if depth > 16 {
            return;
        }
        let is_player =
            matches!(ty, Ty::Named { r#ref } if r#ref.iface == CORE && r#ref.name == "player-id");
        let (base, _) = self.index.unalias(ty);
        if let Ty::Named { r#ref } = base
            && let Some(TypeDef {
                kind: TypeKind::Record { fields },
                ..
            }) = self.index.ty(r#ref)
        {
            for fl in fields {
                self.leaves(
                    &format!("{path}.{}", fl.name),
                    &fl.ty,
                    unbound || fl.tags.has("unbound"),
                    out,
                    depth.saturating_add(1),
                );
            }
            return;
        }
        out.push((path.to_string(), unbound, is_player));
    }

    /// typed / payload / handler / hook (profile additions).
    fn binding(&mut self, i: &Interface, f: &Function, item: &str) {
        let t = &f.tags;
        let is_core = |ty: &Ty, name: &str| matches!(ty, Ty::Named { r#ref } if r#ref.iface == CORE && r#ref.name == name);
        if let Some(s) = t.value("typed") {
            match f.param(s) {
                Some(p) if is_core(&p.ty, "schema-id") => {}
                Some(_) => self.err(
                    "typed-param",
                    item,
                    format!("`typed={s}` must name a `schema-id` parameter"),
                ),
                None => self.err(
                    "typed-param",
                    item,
                    format!("`typed={s}` names no parameter"),
                ),
            }
        }
        if let Some(pl) = t.value("payload") {
            if pl == "result" {
                let mut has = false;
                if let Some(r) = &f.result {
                    r.walk(&mut |x| has |= x.is_bytes());
                }
                if !has {
                    self.err(
                        "typed-param",
                        item,
                        "`payload=result` needs a list<u8> in the result".into(),
                    );
                }
            } else {
                let bytes_inside = |ty: &Ty| {
                    let mut has = false;
                    ty.walk(&mut |x| has |= x.is_bytes());
                    has
                };
                match f.param(pl) {
                    Some(p) if bytes_inside(&p.ty) => {}
                    Some(_) => self.err(
                        "typed-param",
                        item,
                        format!("`payload={pl}` must name a list<u8> parameter"),
                    ),
                    None => self.err(
                        "typed-param",
                        item,
                        format!("`payload={pl}` names no parameter"),
                    ),
                }
            }
            if i.role != "export" && !t.has("typed") {
                self.err(
                    "typed-param",
                    item,
                    "`payload` on an import needs `typed`".into(),
                );
            }
        }
        if t.has("handler") {
            match f.handler() {
                None => self.err(
                    "handler-target",
                    item,
                    "`handler` is `<param>:<iface>.<fn>`".into(),
                ),
                Some((param, iface, func)) => {
                    match f.param(param) {
                        Some(p) if is_core(&p.ty, "handler") => {}
                        _ => self.err(
                            "handler-target",
                            item,
                            format!("`{param}` is not a `handler` parameter"),
                        ),
                    }
                    let target = self.resolve_iface(i, iface);
                    match target.and_then(|ti| ti.find_function(func)) {
                        None => self.err(
                            "handler-target",
                            item,
                            format!("`{iface}.{func}` names no function"),
                        ),
                        Some(tf) => {
                            if target.is_some_and(|ti| ti.role == "import") {
                                self.err(
                                    "handler-target",
                                    item,
                                    format!("`{iface}` is not an exported interface"),
                                );
                            }
                            if t.has("typed") && !tf.tags.has("payload") {
                                self.err(
                                    "handler-target",
                                    item,
                                    format!("`{iface}.{func}` needs `payload=`"),
                                );
                            }
                        }
                    }
                }
            }
        }
        if let Some(h) = t.value("hook") {
            if !valid_hook(h) {
                self.err(
                    "hook-name",
                    item,
                    format!("hook `{h}` is not `<area>.<camelName>` (C§5.5)"),
                );
            }
            if !t.has("handler") {
                self.err("hook-name", item, "a hook function needs `handler=`".into());
            }
        }
    }

    /// `vn:net/server-dispatch` or a name local to `i`'s package.
    fn resolve_iface(&self, i: &Interface, name: &str) -> Option<&'a Interface> {
        if name.contains('/') {
            return self.index.iface(name);
        }
        let pkg = i.path.split_once('/').map(|(p, _)| p)?;
        self.index.iface(&format!("{pkg}/{name}"))
    }

    // ---------------------------------------------------------------- worlds

    fn worlds(&mut self) {
        let api = &self.loaded.api;
        let mut side_imports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for p in api.packages.iter().filter(|p| !p.external) {
            for w in &p.worlds {
                if p.framework && !crate::SIDES.contains(&w.name.as_str()) {
                    self.err(
                        "world-shape",
                        &w.path,
                        format!("vn:* worlds are the sides {:?}", crate::SIDES),
                    );
                }
                let all: Vec<&str> = w
                    .imports
                    .iter()
                    .chain(&w.exports)
                    .map(|x| x.iface.as_str())
                    .collect();
                // `vn:mgmt` is the management catalogue (`sdk/mgmt`, its own train), never a script API: train 0.2.0
                // moved the script commands to `vn:runtime` (ADR-0006 revision 4.2 §11).
                if p.name != MGMT_PACKAGE {
                    for iface in &all {
                        if iface
                            .split_once('/')
                            .is_some_and(|(pkg, _)| pkg == MGMT_PACKAGE)
                        {
                            self.err(
                                "world-mgmt",
                                &w.path,
                                format!(
                                    "`{iface}` is the management catalogue, which no script world may import or \
                                     export (ADR-0006 revision 4.2 §11)"
                                ),
                            );
                        }
                    }
                }
                if w.name == "client" {
                    for iface in &all {
                        if self
                            .index
                            .iface(iface)
                            .is_some_and(Interface::is_server_only)
                        {
                            self.err(
                                "client-server-only",
                                &w.path,
                                format!("the client world reaches server-only `{iface}` (G2)"),
                            );
                        }
                    }
                }
                side_imports.insert(
                    w.name.clone(),
                    w.imports.iter().map(|x| x.iface.clone()).collect(),
                );
                self.world_names(&w.path, &all);
            }
        }
        if let Some(shared) = side_imports.get("shared") {
            for side in ["client", "sim", "service"] {
                if let Some(s) = side_imports.get(side) {
                    for iface in shared.difference(s) {
                        self.err(
                            "shared-subset",
                            "vn:api/shared",
                            format!("`{iface}` is in shared but not in {side} (shared is the intersection)"),
                        );
                    }
                }
            }
        }
        // `exclusive-with` names a capability some loaded interface or function declares (G2).
        let ifaces: Vec<&'a Interface> = self.index.interfaces().map(|(_, i)| i).collect();
        let mut caps: BTreeSet<&str> = BTreeSet::new();
        for i in &ifaces {
            caps.insert(i.capability());
            caps.extend(
                i.functions
                    .iter()
                    .filter_map(|f| f.tags.value("capability")),
            );
        }
        for i in &ifaces {
            if self.index.package_of(&i.path).is_some_and(|p| p.external) {
                continue;
            }
            if let Some(x) = i.tags.value("exclusive-with") {
                if !caps.contains(x) {
                    self.err(
                        "exclusive-with",
                        &i.path,
                        format!("`exclusive-with={x}` names no loaded capability"),
                    );
                }
                if x == i.capability() {
                    self.err(
                        "exclusive-with",
                        &i.path,
                        "a capability cannot exclude itself".into(),
                    );
                }
            }
        }
        // ad-hoc safe-int reachable from the client side
        for i in ifaces {
            if !i.sides.contains("client") {
                continue;
            }
            for t in &i.types {
                if let TypeKind::Record { fields } = &t.kind {
                    for f in fields {
                        let (_, aliases) = self.index.unalias(&f.ty);
                        if let Some(a) = aliases.first() {
                            let core = self
                                .index
                                .ty(&TypeRef {
                                    iface: CORE.into(),
                                    name: a.name.clone(),
                                })
                                .is_some();
                            if a.tags.has("safe-int")
                                && !core
                                && !a.tags.has("entity-id")
                                && !a.tags.has("opaque-int")
                            {
                                self.warn(
                                    "safe-int-adhoc",
                                    &format!("{}.{}.{}", i.path, t.name, f.name),
                                    "ad-hoc safe-int in a client-facing record; use an id type or `opaque-int`".into(),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Namespace, root-member, type-name and hook collisions inside one world.
    fn world_names(&mut self, world: &str, ifaces: &[&str]) {
        let mut ns: BTreeMap<String, String> = BTreeMap::new();
        let mut types: BTreeMap<String, String> = BTreeMap::new();
        let mut hooks: BTreeMap<String, String> = BTreeMap::new();
        for path in ifaces {
            let Some(i) = self.index.iface(path) else {
                continue;
            };
            let framework = self.index.package_of(path).is_some_and(|p| p.framework);
            let has_api = i.functions.iter().any(|f| !f.tags.has("hook"));
            if i.role != "export" && has_api {
                // Interfaces may share a namespace (merged), but not a member name.
                let space = i.namespace().unwrap_or_default();
                for f in i.functions.iter().filter(|f| !f.tags.has("hook")) {
                    let member = format!("{space}.{}", names::camel(&f.name));
                    if let Some(prev) = ns.insert(member.clone(), i.path.clone())
                        && prev != i.path
                    {
                        self.err(
                            "namespace-collision",
                            world,
                            format!(
                                "member `{member}` comes from both `{prev}` and `{}`",
                                i.path
                            ),
                        );
                    }
                }
                if !space.is_empty() {
                    let root = format!(".{space}");
                    if let Some(prev) = ns.get(&root) {
                        let prev = prev.clone();
                        self.err(
                            "namespace-collision",
                            world,
                            format!("namespace `{space}` collides with a root member of `{prev}`"),
                        );
                    }
                }
            }
            if framework {
                for t in &i.types {
                    let n = names::pascal(&t.name);
                    if let Some(prev) = types.insert(n.clone(), i.path.clone())
                        && prev != i.path
                    {
                        self.err(
                            "type-collision",
                            world,
                            format!("type `{n}` is defined in both `{prev}` and `{}`", i.path),
                        );
                    }
                }
            }
            for f in &i.functions {
                if let Some(h) = f.tags.value("hook")
                    && let Some(prev) = hooks.insert(h.to_string(), i.path.clone())
                {
                    self.err(
                        "hook-collision",
                        world,
                        format!("hook `{h}` is declared in `{prev}` and `{}`", i.path),
                    );
                }
            }
        }
    }
}

fn is_kebab(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn valid_capability(s: &str) -> bool {
    s.split('.').all(is_kebab)
}

fn valid_hook(s: &str) -> bool {
    let mut parts = s.split('.');
    let first_ok = parts
        .next()
        .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_lowercase()));
    let rest: Vec<&str> = parts.collect();
    first_ok
        && !rest.is_empty()
        && rest.iter().all(|p| {
            p.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                && p.chars().all(|c| c.is_ascii_alphanumeric())
        })
}

/// The type a service's `key=<type>` names: a type of the interface or a `use`d one.
fn service_key_ref(i: &Interface) -> Option<TypeRef> {
    let k = i.tags.value("key")?;
    if let Some(u) = i.uses.iter().find(|u| u.name == k) {
        return Some(u.target.clone());
    }
    i.find_type(k).map(|_| TypeRef {
        iface: i.path.clone(),
        name: k.to_string(),
    })
}

/// The receipt's `audience` is a `BoundedString<128>` on the wire (`vn_bus::msg::Receipt`): a longer one cannot be
/// minted, so the lint refuses it.
const MAX_AUDIENCE_BYTES: usize = 128;

/// A resource or manifest service name (`vn_types::ResourceId`: `[a-z][a-z0-9_-]*`, at most 64 bytes).
fn is_resource_name(s: &str) -> bool {
    s.len() <= 64
        && s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// `plugin:<plugin>/<service>` (P8), `service:<resource>/<service>` (a resource service, `[sides.service.<service>]`
/// of the manifest of `<resource>`; H2's spelling, ADR-0006 ratification pending) or `https://<host>` (an owner
/// backend), at most [`MAX_AUDIENCE_BYTES`].
fn valid_audience(a: &str) -> bool {
    if a.len() > MAX_AUDIENCE_BYTES {
        return false;
    }
    if let Some(rest) = a.strip_prefix("service:") {
        let Some((r, svc)) = rest.split_once('/') else {
            return false;
        };
        return is_resource_name(r) && is_resource_name(svc);
    }
    if let Some(rest) = a.strip_prefix("plugin:") {
        let Some((p, svc)) = rest.split_once('/') else {
            return false;
        };
        return is_kebab(p) && is_kebab(svc);
    }
    if let Some(host) = a.strip_prefix("https://") {
        return !host.is_empty()
            && host.len() <= 253
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':');
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert!(valid_hook("entity.arrived"));
        assert!(valid_hook("resource.beforeReload"));
        assert!(!valid_hook("entity"));
        assert!(!valid_hook("Entity.arrived"));
        assert!(valid_audience("plugin:acme-bank/shop"));
        assert!(valid_audience("https://api.example.org"));
        assert!(!valid_audience("http://x"));
        assert!(!valid_audience("plugin:acme"));
        assert!(valid_audience("service:acme-shop/orders"));
        assert!(valid_audience("service:my_res/orders_2"));
        assert!(!valid_audience("service:acme-shop"));
        assert!(!valid_audience("service:/orders"));
        assert!(!valid_audience("service:Shop/orders"));
        assert!(!valid_audience("service:1shop/orders"));
        assert!(!valid_audience("service:shop/orders/x"));
        assert!(!valid_audience(&format!("service:{}/s", "a".repeat(65))));
        assert!(!valid_audience(&format!(
            "service:{}/{}",
            "a".repeat(60),
            "b".repeat(60)
        )));
        assert!(!valid_audience(&format!("https://{}.org", "a".repeat(130))));
        assert!(valid_capability("instances.move.locked"));
        assert!(!valid_capability("Instances"));
    }
}
