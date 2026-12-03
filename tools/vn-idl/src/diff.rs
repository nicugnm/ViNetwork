// SPDX-License-Identifier: MIT OR Apache-2.0
//! Versioning: `api.lock.json` and the diff gate (ADR-0006 §4).
//!
//! The lock records, per package, every item's gate, shape and tags in a canonical form, the
//! append-only wire **ordinals** of schema records (net events, components, state records, UI
//! messages; ADR-0006 §4.6, fed to ADR-0003's codec) and a schema hash checked at Hello.
//!
//! [`diff`] compares a lock with a freshly loaded API and classifies every change:
//! - **allowed** within a major: new interfaces, functions and types (gated `@since` a version the
//!   lock does not cover), appended cases on `@vn open` types, appended `option<T>` fields on
//!   `@vn options` records, deprecation, widened ranges and raised limits, anything `@unstable`;
//! - **forbidden**: removals and renames, reordering, type and signature changes, optional to
//!   required, appended members on frozen shapes (W06), `@since` edits, narrowed ranges, lowered
//!   limits and any other contract-tag change. At a breaking train bump (a new major, or a new
//!   minor while the train is 0.x) items deprecated in the lock may be removed, together with
//!   what a deprecation covers: the members of a deprecated interface or world and the world
//!   imports/exports of a deprecated interface.
//!
//! Lock files are repository inputs, but a corrupt one must still fail cleanly, so nothing here
//! panics on input.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::IdlError;
use crate::codegen::model::schema_kind;
use crate::ir::{Api, Function, Gate, Interface, Package, Ty, TypeDef, TypeKind};
use crate::tags::{Range, Tag, Tags, parse_rate, parse_tag_line, parse_u64};

/// Lock file format version.
pub const LOCK_FORMAT: u32 = 1;

/// `api.lock.json`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Lock {
    pub format: u32,
    /// The `vn:*` version train, if the API has framework packages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub train: Option<String>,
    pub packages: BTreeMap<String, LockPackage>,
}

/// One package of the lock.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LockPackage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub framework: bool,
    /// `sha256:<hex>` over the canonical items and ordinals (checked at Hello, ADR-0006 §5).
    pub schema_hash: String,
    pub items: BTreeMap<String, LockItem>,
    /// Append-only wire ordinals of schema records (ADR-0006 §4.6).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ordinals: BTreeMap<String, u32>,
    /// Ordinals of removed schema records; never reused.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub retired: BTreeMap<String, u32>,
}

/// One item: interface, world, world import/export, type, function or resource method.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockItem {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unstable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<String>,
    /// Tag key -> canonical tag text (`range=1..500`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
    /// Alias target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Ordered fields, cases, flags or parameters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<LockMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_async: bool,
}

/// A field, case, flag or parameter.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockMember {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ty: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
}

fn tag_map(tags: &Tags) -> BTreeMap<String, String> {
    tags.iter()
        .map(|t| (t.key.clone(), t.canonical()))
        .collect()
}

fn gate_fields(item: &mut LockItem, gate: &Gate) {
    match gate {
        Gate::None => {}
        Gate::Stable { since, deprecated } => {
            item.since = Some(since.clone());
            item.deprecated = deprecated.clone();
        }
        Gate::Unstable {
            feature,
            deprecated,
        } => {
            item.unstable = Some(feature.clone());
            item.deprecated = deprecated.clone();
        }
    }
}

fn fn_item(kind: &str, f: &Function) -> LockItem {
    let mut item = LockItem {
        kind: kind.into(),
        tags: tag_map(&f.tags),
        is_async: f.is_async,
        ..LockItem::default()
    };
    gate_fields(&mut item, &f.gate);
    item.members = f
        .params
        .iter()
        .map(|p| LockMember {
            name: p.name.clone(),
            ty: Some(p.ty.canonical()),
            tags: tag_map(&p.tags),
        })
        .collect();
    item.result = f.result.as_ref().map(Ty::canonical);
    item
}

fn type_item(t: &TypeDef) -> LockItem {
    let mut item = LockItem {
        kind: t.kind.word().into(),
        tags: tag_map(&t.tags),
        ..LockItem::default()
    };
    gate_fields(&mut item, &t.gate);
    match &t.kind {
        TypeKind::Alias { target } => item.target = Some(target.canonical()),
        TypeKind::Record { fields } => {
            item.members = fields
                .iter()
                .map(|f| LockMember {
                    name: f.name.clone(),
                    ty: Some(f.ty.canonical()),
                    tags: tag_map(&f.tags),
                })
                .collect();
        }
        TypeKind::Variant { cases } => {
            item.members = cases
                .iter()
                .map(|c| LockMember {
                    name: c.name.clone(),
                    ty: c.ty.as_ref().map(Ty::canonical),
                    tags: BTreeMap::new(),
                })
                .collect();
        }
        TypeKind::Enum { cases } => {
            item.members = cases
                .iter()
                .map(|c| LockMember {
                    name: c.name.clone(),
                    ..LockMember::default()
                })
                .collect();
        }
        TypeKind::Flags { flags } => {
            item.members = flags
                .iter()
                .map(|c| LockMember {
                    name: c.name.clone(),
                    ..LockMember::default()
                })
                .collect();
        }
        TypeKind::Resource { .. } => {}
    }
    item
}

fn iface_items(i: &Interface, out: &mut BTreeMap<String, LockItem>, schemas: &mut Vec<String>) {
    let mut item = LockItem {
        kind: "interface".into(),
        tags: tag_map(&i.tags),
        ..LockItem::default()
    };
    gate_fields(&mut item, &i.gate);
    out.insert(i.path.clone(), item);
    for t in &i.types {
        let path = format!("{}.{}", i.path, t.name);
        if schema_kind(t).is_some() {
            schemas.push(path.clone());
        }
        out.insert(path, type_item(t));
        if let TypeKind::Resource { methods } = &t.kind {
            for m in methods {
                out.insert(
                    format!("{}#{}.{}", i.path, t.name, m.name),
                    fn_item("method", m),
                );
            }
        }
    }
    for f in &i.functions {
        out.insert(format!("{}#{}", i.path, f.name), fn_item("function", f));
    }
}

fn package_items(p: &Package) -> (BTreeMap<String, LockItem>, Vec<String>) {
    let mut items = BTreeMap::new();
    let mut schemas = Vec::new();
    for i in &p.interfaces {
        iface_items(i, &mut items, &mut schemas);
    }
    for w in &p.worlds {
        let mut item = LockItem {
            kind: "world".into(),
            tags: tag_map(&w.tags),
            ..LockItem::default()
        };
        gate_fields(&mut item, &w.gate);
        items.insert(w.path.clone(), item);
        for (dir, list) in [("import", &w.imports), ("export", &w.exports)] {
            for wi in list.iter().filter(|wi| !wi.implicit) {
                let mut item = LockItem {
                    kind: format!("world-{dir}"),
                    ..LockItem::default()
                };
                gate_fields(&mut item, &wi.gate);
                items.insert(format!("{}>{dir}:{}", w.path, wi.iface), item);
            }
        }
    }
    (items, schemas)
}

/// `sha256:<hex>` of `bytes`.
pub fn sha256_tag(bytes: &[u8]) -> String {
    vn_idl_ir::sha256_tag(bytes)
}

impl Lock {
    /// Build the lock of `api`, keeping the ordinals (and retired ordinals) of `old`.
    pub fn build(api: &Api, old: Option<&Lock>) -> Lock {
        let mut lock = Lock {
            format: LOCK_FORMAT,
            train: None,
            packages: BTreeMap::new(),
        };
        for p in api.packages.iter().filter(|p| !p.external) {
            if p.framework && lock.train.is_none() {
                lock.train = p.version.clone();
            }
            let (items, schemas) = package_items(p);
            let prev = old.and_then(|o| o.packages.get(&p.name));
            let mut ordinals: BTreeMap<String, u32> = BTreeMap::new();
            let mut retired: BTreeMap<String, u32> =
                prev.map(|x| x.retired.clone()).unwrap_or_default();
            if let Some(prev) = prev {
                for (path, n) in &prev.ordinals {
                    if schemas.contains(path) {
                        ordinals.insert(path.clone(), *n);
                    } else {
                        retired.insert(path.clone(), *n);
                    }
                }
            }
            let mut next = ordinals
                .values()
                .chain(retired.values())
                .copied()
                .max()
                .unwrap_or(0);
            for s in &schemas {
                if !ordinals.contains_key(s) {
                    next = next.saturating_add(1);
                    ordinals.insert(s.clone(), next);
                }
            }
            let mut pkg = LockPackage {
                version: p.version.clone(),
                framework: p.framework,
                schema_hash: String::new(),
                items,
                ordinals,
                retired,
            };
            pkg.schema_hash = pkg.hash();
            lock.packages.insert(p.name.clone(), pkg);
        }
        lock
    }

    pub fn from_json(s: &str) -> Result<Lock, IdlError> {
        let lock: Lock = serde_json::from_str(s).map_err(|e| IdlError::Lock(e.to_string()))?;
        if lock.format != LOCK_FORMAT {
            return Err(IdlError::Lock(format!(
                "format {} is not {LOCK_FORMAT}",
                lock.format
            )));
        }
        Ok(lock)
    }

    pub fn read(p: &Path) -> Result<Lock, IdlError> {
        let meta = std::fs::metadata(p)
            .map_err(|e| IdlError::Io(p.display().to_string(), e.to_string()))?;
        if meta.len() > (crate::MAX_SOURCE_BYTES as u64).saturating_mul(4) {
            return Err(IdlError::Limit(format!("{} is too large", p.display())));
        }
        let s = std::fs::read_to_string(p)
            .map_err(|e| IdlError::Io(p.display().to_string(), e.to_string()))?;
        Lock::from_json(&s)
    }

    /// Pretty, stable JSON with a trailing newline.
    pub fn to_json(&self) -> Result<String, IdlError> {
        let mut s =
            serde_json::to_string_pretty(self).map_err(|e| IdlError::Json(e.to_string()))?;
        s.push('\n');
        Ok(s)
    }

    /// The wire ordinal of a schema record (`pkg/iface.type`).
    pub fn ordinal(&self, type_path: &str) -> Option<u32> {
        let (iface, _) = type_path.rsplit_once('.')?;
        let (pkg, _) = iface.split_once('/')?;
        self.packages.get(pkg)?.ordinals.get(type_path).copied()
    }

    /// The schema hash of a package.
    pub fn schema_hash(&self, package: &str) -> Option<&str> {
        self.packages.get(package).map(|p| p.schema_hash.as_str())
    }
}

impl LockPackage {
    fn hash(&self) -> String {
        #[derive(Serialize)]
        struct Hashed<'a> {
            items: &'a BTreeMap<String, LockItem>,
            ordinals: &'a BTreeMap<String, u32>,
        }
        let body = serde_json::to_vec(&Hashed {
            items: &self.items,
            ordinals: &self.ordinals,
        })
        .unwrap_or_default();
        sha256_tag(&body)
    }
}

// ------------------------------------------------------------------------------------- diff

/// Classification of one change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    /// Fails the gate.
    Forbidden,
    /// Allowed, but a reviewer should look (loosened security-relevant contract, undeprecation).
    Warning,
    /// Allowed within a major.
    Allowed,
}

/// One classified change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub level: Level,
    pub code: &'static str,
    pub item: String,
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let l = match self.level {
            Level::Forbidden => "forbidden",
            Level::Warning => "warning",
            Level::Allowed => "allowed",
        };
        write!(f, "{l}[{}] {}: {}", self.code, self.item, self.message)
    }
}

/// The result of a diff.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// True if the `vn:*` train made a breaking bump (new major; new minor while 0.x).
    pub breaking_bump: bool,
}

impl Report {
    pub fn has_forbidden(&self) -> bool {
        self.findings.iter().any(|f| f.level == Level::Forbidden)
    }
    pub fn forbidden(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.level == Level::Forbidden)
    }
    /// Findings with `code`.
    pub fn with_code(&self, code: &str) -> Vec<&Finding> {
        self.findings.iter().filter(|f| f.code == code).collect()
    }
    /// A Markdown changelog of the allowed changes (ADR-0006 §5 "changelog from IR diffs").
    pub fn changelog(&self) -> String {
        let mut out = String::new();
        for (title, codes) in [
            (
                "Added",
                &[
                    "added",
                    "case-appended",
                    "option-appended",
                    "package-added",
                    "stabilized",
                ][..],
            ),
            ("Deprecated", &["deprecated"][..]),
            (
                "Changed",
                &[
                    "range-widened",
                    "limit-raised",
                    "limit-removed",
                    "doc-tag-changed",
                    "loosened",
                ][..],
            ),
            ("Removed", &["removed-at-major", "unstable-removed"][..]),
        ] {
            let list: Vec<&Finding> = self
                .findings
                .iter()
                .filter(|f| codes.contains(&f.code))
                .collect();
            if list.is_empty() {
                continue;
            }
            out.push_str(&format!("### {title}\n\n"));
            for f in list {
                out.push_str(&format!("- `{}`: {}\n", f.item, f.message));
            }
            out.push('\n');
        }
        out
    }
}

fn version(s: Option<&str>) -> Option<semver::Version> {
    semver::Version::parse(s?).ok()
}

/// True if `new` is a breaking bump of `old` (semver: new major; new minor while 0.x).
pub fn is_breaking_bump(old: Option<&str>, new: Option<&str>) -> bool {
    let (Some(o), Some(n)) = (version(old), version(new)) else {
        return false;
    };
    if n.major > o.major {
        return true;
    }
    n.major == 0 && o.major == 0 && n.minor > o.minor
}

/// `a <= b` as semver, `None` if either does not parse.
fn le(a: &str, b: &str) -> Option<bool> {
    Some(version(Some(a))? <= version(Some(b))?)
}

/// Compare `old` with `api` (ADR-0006 §4.3).
pub fn diff(old: &Lock, api: &Api) -> Report {
    let new = Lock::build(api, Some(old));
    diff_locks(old, &new)
}

/// Compare two locks.
pub fn diff_locks(old: &Lock, new: &Lock) -> Report {
    let breaking = is_breaking_bump(old.train.as_deref(), new.train.as_deref());
    let mut d = Differ {
        out: Vec::new(),
        deprecated: deprecated_paths(old),
    };
    if let (Some(o), Some(n)) = (version(old.train.as_deref()), version(new.train.as_deref()))
        && n < o
    {
        d.push(
            Level::Forbidden,
            "train-backwards",
            "vn:*",
            format!("the train went from {o} back to {n}"),
        );
    }
    for (name, op) in &old.packages {
        match new.packages.get(name) {
            None => {
                let all_unstable = op.items.values().all(|i| i.unstable.is_some());
                let all_deprecated = op.items.keys().all(|k| d.deprecated.contains(k));
                let pkg_breaking = if op.framework { breaking } else { false };
                if all_unstable {
                    d.push(
                        Level::Allowed,
                        "unstable-removed",
                        name,
                        "unstable package removed".into(),
                    );
                } else if pkg_breaking && all_deprecated {
                    d.push(
                        Level::Allowed,
                        "removed-at-major",
                        name,
                        "deprecated package removed at a breaking bump".into(),
                    );
                } else {
                    d.push(Level::Forbidden, "removed", name, "package removed".into());
                }
            }
            Some(np) => {
                let ctx = PkgCtx {
                    framework: op.framework,
                    old_train: if op.framework {
                        old.train.clone()
                    } else {
                        None
                    },
                    breaking: if op.framework {
                        breaking
                    } else {
                        is_breaking_bump(op.version.as_deref(), np.version.as_deref())
                    },
                };
                let before = d.out.len();
                d.package(&ctx, op, np);
                if !op.framework {
                    let changed = d
                        .out
                        .get(before..)
                        .unwrap_or_default()
                        .iter()
                        .any(|f| f.level != Level::Forbidden);
                    let bumped = match (
                        version(op.version.as_deref()),
                        version(np.version.as_deref()),
                    ) {
                        (Some(o), Some(n)) => n > o,
                        _ => op.version != np.version,
                    };
                    if changed && !bumped {
                        d.push(
                            Level::Forbidden,
                            "version-not-bumped",
                            name,
                            "the package changed but its version did not increase (ADR-0006 §4.6)"
                                .into(),
                        );
                    }
                }
            }
        }
    }
    for (name, np) in &new.packages {
        if old.packages.contains_key(name) {
            continue;
        }
        d.push(
            Level::Allowed,
            "package-added",
            name,
            format!("new package {}", np.version.as_deref().unwrap_or("")),
        );
        if np.framework {
            let ctx = PkgCtx {
                framework: true,
                old_train: old.train.clone(),
                breaking,
            };
            for (path, item) in &np.items {
                d.added_gate(&ctx, path, item);
            }
        }
    }
    let mut findings = d.out;
    findings.sort_by(|a, b| (a.level, &a.item, a.code).cmp(&(b.level, &b.item, b.code)));
    findings.dedup();
    Report {
        findings,
        breaking_bump: breaking,
    }
}

struct PkgCtx {
    framework: bool,
    old_train: Option<String>,
    breaking: bool,
}

struct Differ {
    out: Vec<Finding>,
    /// Items the old lock deprecates, directly or by inheritance ([`deprecated_paths`]).
    deprecated: BTreeSet<String>,
}

/// The interface or world an item belongs to (`pkg/iface` of `pkg/iface.t`, `pkg/iface#f`).
fn parent(path: &str) -> Option<&str> {
    let (pkg, rest) = path.split_once('/')?;
    let cut = rest.find(['.', '#', '>'])?;
    Some(
        path.get(..pkg.len().saturating_add(1).saturating_add(cut))
            .unwrap_or(path),
    )
}

/// The interface a world import or export names (`vn:api/sim>import:vn:old/cmds` -> `vn:old/cmds`).
fn world_target(path: &str) -> Option<&str> {
    let (_, entry) = path.split_once('>')?;
    entry.split_once(':').map(|(_, iface)| iface)
}

/// Every item of `lock` that is deprecated: marked `@deprecated` itself, a member of a deprecated interface or world
/// (its types, functions, methods, imports and exports), or a world import/export of a deprecated interface. A
/// deprecation covers what the item carries, so a breaking bump may remove a deprecated interface together with its
/// members and the world entries that name it (ADR-0006 §4.4; the `vn:mgmt/commands` move, revision 4.2 §11).
fn deprecated_paths(lock: &Lock) -> BTreeSet<String> {
    let direct: BTreeSet<&str> = lock
        .packages
        .values()
        .flat_map(|p| p.items.iter())
        .filter(|(_, item)| item.deprecated.is_some())
        .map(|(path, _)| path.as_str())
        .collect();
    lock.packages
        .values()
        .flat_map(|p| p.items.keys())
        .filter(|path| {
            direct.contains(path.as_str())
                || parent(path).is_some_and(|p| p != path.as_str() && direct.contains(p))
                || world_target(path).is_some_and(|t| direct.contains(t))
        })
        .cloned()
        .collect()
}

const DOC_TAGS: &[&str] = &["cost", "replaced-by", "yields"];
const LIMIT_TAGS: &[&str] = &["max-len", "max-bytes", "rate", "burst", "max-results"];

fn tag_of(text: &str) -> Option<Tag> {
    parse_tag_line(text).ok()?.into_iter().next()
}

fn limit_value(key: &str, text: &str) -> Option<u64> {
    let v = tag_of(text)?.value?;
    if key == "rate" {
        parse_rate(&v).ok()
    } else {
        parse_u64(&v).ok()
    }
}

fn range_value(text: &str) -> Option<Range> {
    Range::parse(&tag_of(text)?.value?).ok()
}

impl Differ {
    fn push(&mut self, level: Level, code: &'static str, item: &str, message: String) {
        self.out.push(Finding {
            level,
            code,
            item: item.to_string(),
            message,
        });
    }

    fn package(&mut self, ctx: &PkgCtx, op: &LockPackage, np: &LockPackage) {
        let removed: BTreeSet<&str> = op
            .items
            .keys()
            .filter(|k| !np.items.contains_key(*k))
            .map(String::as_str)
            .collect();
        for (path, oi) in &op.items {
            match np.items.get(path) {
                None => {
                    if parent(path).is_some_and(|p| p != path && removed.contains(p)) {
                        continue; // reported on the parent
                    }
                    self.removed(ctx, path, oi);
                }
                Some(ni) => self.changed(ctx, path, oi, ni),
            }
        }
        for (path, ni) in &np.items {
            if !op.items.contains_key(path) {
                self.added(ctx, path, ni);
            }
        }
    }

    fn removed(&mut self, ctx: &PkgCtx, path: &str, oi: &LockItem) {
        if oi.unstable.is_some() {
            self.push(
                Level::Allowed,
                "unstable-removed",
                path,
                "unstable item removed".into(),
            );
        } else if ctx.breaking && self.deprecated.contains(path) {
            self.push(
                Level::Allowed,
                "removed-at-major",
                path,
                "deprecated item removed at a breaking bump".into(),
            );
        } else {
            let hint = if self.deprecated.contains(path) {
                "deprecated items are removed only at the next major (ADR-0006 §4.4)"
            } else {
                "removed or renamed; add a new item and deprecate this one (ADR-0006 §4.3)"
            };
            self.push(
                Level::Forbidden,
                "removed",
                path,
                format!("{} {hint}", oi.kind),
            );
        }
    }

    fn added_gate(&mut self, ctx: &PkgCtx, path: &str, ni: &LockItem) {
        if !ctx.framework {
            return;
        }
        if let (Some(since), Some(train)) = (&ni.since, &ctx.old_train)
            && le(since, train) == Some(true)
        {
            self.push(
                Level::Forbidden,
                "since-too-old",
                path,
                format!(
                    "new item claims `@since({since})`, but the locked {train} does not have it"
                ),
            );
        }
    }

    fn added(&mut self, ctx: &PkgCtx, path: &str, ni: &LockItem) {
        let before = self.out.len();
        self.added_gate(ctx, path, ni);
        if self.out.len() == before {
            let what = if ni.unstable.is_some() {
                "unstable "
            } else {
                ""
            };
            self.push(
                Level::Allowed,
                "added",
                path,
                format!("new {what}{}", ni.kind),
            );
        }
    }

    fn changed(&mut self, ctx: &PkgCtx, path: &str, oi: &LockItem, ni: &LockItem) {
        // gates
        match (&oi.unstable, &ni.unstable) {
            (Some(_), Some(_)) => {
                if oi != ni {
                    self.push(
                        Level::Allowed,
                        "unstable-changed",
                        path,
                        "unstable item changed".into(),
                    );
                }
                return;
            }
            (Some(f), None) => {
                let before = self.out.len();
                self.added_gate(ctx, path, ni);
                if self.out.len() == before {
                    self.push(
                        Level::Allowed,
                        "stabilized",
                        path,
                        format!("feature `{f}` stabilized"),
                    );
                }
                return;
            }
            (None, Some(f)) => {
                self.push(
                    Level::Forbidden,
                    "destabilized",
                    path,
                    format!("a stable item became `@unstable({f})`"),
                );
                return;
            }
            (None, None) => {}
        }
        if oi.since != ni.since {
            self.push(
                Level::Forbidden,
                "since-changed",
                path,
                format!("`@since` changed from {:?} to {:?}", oi.since, ni.since),
            );
        }
        match (&oi.deprecated, &ni.deprecated) {
            (None, Some(d)) => match (&ctx.old_train, ctx.framework) {
                (Some(train), true) if le(d, train) == Some(true) => self.push(
                    Level::Forbidden,
                    "deprecated-in-past",
                    path,
                    format!(
                        "`@deprecated({d})` names a release the lock ({train}) already describes"
                    ),
                ),
                _ => self.push(
                    Level::Allowed,
                    "deprecated",
                    path,
                    format!("deprecated in {d}"),
                ),
            },
            (Some(_), None) => self.push(
                Level::Warning,
                "undeprecated",
                path,
                "deprecation withdrawn".into(),
            ),
            (Some(a), Some(b)) if a != b => self.push(
                Level::Forbidden,
                "deprecated-changed",
                path,
                format!("`@deprecated` moved from {a} to {b}"),
            ),
            _ => {}
        }
        if oi.kind != ni.kind {
            self.push(
                Level::Forbidden,
                "kind-changed",
                path,
                format!("{} became {}", oi.kind, ni.kind),
            );
            return;
        }
        if oi.target != ni.target {
            self.push(
                Level::Forbidden,
                "type-changed",
                path,
                format!(
                    "alias of {} became {}",
                    oi.target.as_deref().unwrap_or("?"),
                    ni.target.as_deref().unwrap_or("?")
                ),
            );
        }
        if oi.result != ni.result {
            self.push(
                Level::Forbidden,
                "result-changed",
                path,
                format!(
                    "result {} became {} (add a function and deprecate this one)",
                    oi.result.as_deref().unwrap_or("none"),
                    ni.result.as_deref().unwrap_or("none")
                ),
            );
        }
        if oi.is_async != ni.is_async {
            self.push(
                Level::Forbidden,
                "async-changed",
                path,
                "async changed".into(),
            );
        }
        self.members(path, oi, ni);
        self.tags(path, &oi.tags, &ni.tags);
    }

    fn members(&mut self, path: &str, oi: &LockItem, ni: &LockItem) {
        let (what, open_ok, appended_ok): (&str, bool, fn(&LockMember) -> bool) =
            match oi.kind.as_str() {
                "record" => (
                    "field",
                    oi.tags.contains_key("options") && ni.tags.contains_key("options"),
                    |m| m.ty.as_deref().is_some_and(|t| t.starts_with("option<")),
                ),
                "variant" | "enum" | "flags" => ("case", oi.tags.contains_key("open"), |_| true),
                "function" | "method" => ("parameter", false, |_| false),
                _ => return,
            };
        let shared = oi.members.len().min(ni.members.len());
        for n in 0..shared {
            let (Some(a), Some(b)) = (oi.members.get(n), ni.members.get(n)) else {
                continue;
            };
            let mpath = format!("{path}.{}", a.name);
            if a.name != b.name {
                let moved = ni.members.iter().any(|m| m.name == a.name);
                let code = if moved { "reordered" } else { "member-renamed" };
                self.push(
                    Level::Forbidden,
                    code,
                    &mpath,
                    format!(
                        "{what} {} at position {n} became `{}` (frozen shape, W06)",
                        a.name, b.name
                    ),
                );
                continue;
            }
            if a.ty != b.ty {
                let opt_to_req = a.ty.as_deref().is_some_and(|t| t.starts_with("option<"))
                    && b.ty.as_deref().is_some_and(|t| !t.starts_with("option<"));
                let code = if opt_to_req {
                    "optional-to-required"
                } else {
                    "type-changed"
                };
                self.push(
                    Level::Forbidden,
                    code,
                    &mpath,
                    format!(
                        "{what} type {} became {}",
                        a.ty.as_deref().unwrap_or("none"),
                        b.ty.as_deref().unwrap_or("none")
                    ),
                );
            }
            self.tags(&mpath, &a.tags, &b.tags);
        }
        if ni.members.len() < oi.members.len() {
            for m in oi.members.get(shared..).unwrap_or_default() {
                if !ni.members.iter().any(|x| x.name == m.name) {
                    self.push(
                        Level::Forbidden,
                        "member-removed",
                        &format!("{path}.{}", m.name),
                        format!("{what} removed (frozen shape, W06)"),
                    );
                }
            }
        }
        for m in ni.members.get(shared..).unwrap_or_default() {
            let mpath = format!("{path}.{}", m.name);
            if oi.members.iter().any(|x| x.name == m.name) {
                continue; // reported as a reorder
            }
            if open_ok && appended_ok(m) {
                let code = if what == "field" {
                    "option-appended"
                } else {
                    "case-appended"
                };
                self.push(Level::Allowed, code, &mpath, format!("{what} appended"));
            } else {
                let rule = match what {
                    "field" => {
                        "records are frozen (W06); only `@vn options` records take appended option<T> fields"
                    }
                    "case" => "only `@vn open` types take appended cases",
                    _ => "parameters are frozen; add a function and deprecate this one",
                };
                self.push(
                    Level::Forbidden,
                    "member-added",
                    &mpath,
                    format!("{what} added: {rule}"),
                );
            }
        }
    }

    fn tags(&mut self, item: &str, old: &BTreeMap<String, String>, new: &BTreeMap<String, String>) {
        let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
        for key in keys {
            let (o, n) = (old.get(key), new.get(key));
            if o == n {
                continue;
            }
            let show = |v: Option<&String>| v.map_or("(none)".to_string(), |s| format!("`{s}`"));
            let msg = format!("{} -> {}", show(o), show(n));
            let k = key.as_str();
            if DOC_TAGS.contains(&k) {
                self.push(Level::Allowed, "doc-tag-changed", item, msg);
            } else if LIMIT_TAGS.contains(&k) {
                match (o, n) {
                    (Some(a), Some(b)) => match (limit_value(k, a), limit_value(k, b)) {
                        (Some(x), Some(y)) if y >= x => {
                            self.push(Level::Allowed, "limit-raised", item, msg)
                        }
                        (Some(_), Some(_)) => {
                            self.push(Level::Forbidden, "limit-lowered", item, msg)
                        }
                        _ => self.push(Level::Forbidden, "tag-changed", item, msg),
                    },
                    (None, Some(_)) => self.push(Level::Forbidden, "limit-added", item, msg),
                    (Some(_), None) => self.push(Level::Allowed, "limit-removed", item, msg),
                    (None, None) => {}
                }
            } else if k == "range" {
                match (o, n) {
                    (Some(a), Some(b)) => match (range_value(a), range_value(b)) {
                        (Some(x), Some(y)) if y.min <= x.min && y.max >= x.max => {
                            self.push(Level::Allowed, "range-widened", item, msg)
                        }
                        _ => self.push(Level::Forbidden, "range-narrowed", item, msg),
                    },
                    (None, Some(_)) => self.push(Level::Forbidden, "range-narrowed", item, msg),
                    (Some(_), None) => self.push(Level::Allowed, "range-widened", item, msg),
                    (None, None) => {}
                }
            } else if k == "allow-nonfinite" || k == "finite" {
                // Adding `allow-nonfinite` or dropping `finite` accepts more values (loosened);
                // the opposite rejects values old peers send (tightened).
                let loosened = (k == "allow-nonfinite") == n.is_some();
                if loosened {
                    self.push(Level::Warning, "loosened", item, msg);
                } else {
                    self.push(Level::Forbidden, "tightened", item, msg);
                }
            } else {
                self.push(
                    Level::Forbidden,
                    "tag-changed",
                    item,
                    format!("contract tag `{k}`: {msg}"),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parents() {
        assert_eq!(parent("vn:a/b.c"), Some("vn:a/b"));
        assert_eq!(parent("vn:a/b#f"), Some("vn:a/b"));
        assert_eq!(parent("vn:a/b#r.m"), Some("vn:a/b"));
        assert_eq!(parent("vn:a/w>import:vn:x/y"), Some("vn:a/w"));
        assert_eq!(parent("vn:a/b"), None);
    }

    #[test]
    fn bumps() {
        assert!(is_breaking_bump(Some("0.1.0"), Some("0.2.0")));
        assert!(!is_breaking_bump(Some("0.1.0"), Some("0.1.1")));
        assert!(!is_breaking_bump(Some("1.1.0"), Some("1.4.0")));
        assert!(is_breaking_bump(Some("1.9.0"), Some("2.0.0")));
        assert!(!is_breaking_bump(None, Some("2.0.0")));
    }

    #[test]
    fn corrupt_locks_fail_cleanly() {
        assert!(Lock::from_json("").is_err());
        assert!(Lock::from_json("{\"format\": 99, \"packages\": {}}").is_err());
        assert!(Lock::from_json("[1,2,3]").is_err());
        assert!(Lock::from_json("{\"format\": 1, \"packages\": {}}").is_ok());
    }

    #[test]
    fn hex_digest() {
        assert_eq!(
            sha256_tag(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
