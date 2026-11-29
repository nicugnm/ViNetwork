// SPDX-License-Identifier: MIT OR Apache-2.0
//! What every generator needs beyond the raw IR: per-side views of the worlds (merged namespaces,
//! hooks, types), emitted type names, delivery classes (P2) and effective value constraints.

use std::collections::{BTreeMap, BTreeSet};

use crate::ir::{Api, Function, Index, Interface, Package, Ty, TypeDef, TypeKind, TypeRef, World};
use crate::names;
use crate::tags::{Range, Tags};

/// One script-facing namespace: functions from one or more interfaces (`@vn namespace=` merges).
pub struct Namespace<'a> {
    /// camelCase; empty for the module root (`@vn root`).
    pub name: String,
    pub members: Vec<(&'a Interface, &'a Function)>,
}

/// One hook folded into `on(name, fn)`.
pub struct Hook<'a> {
    pub name: String,
    pub iface: &'a Interface,
    pub func: &'a Function,
    /// The exported dispatch function whose signature is the callback's.
    pub target: Option<&'a Function>,
}

/// A side (world) as generators see it.
pub struct SideModel<'a> {
    pub side: String,
    pub world: &'a World,
    pub imports: Vec<&'a Interface>,
    pub exports: Vec<&'a Interface>,
    pub namespaces: Vec<Namespace<'a>>,
    pub hooks: Vec<Hook<'a>>,
}

/// The capabilities granted to one resource (`vn-idl gen --grant`, `vn build`): per-resource
/// typings hold only these, so other use is a type error (ADR-0006 §1, G2). `None` keeps every
/// interface (the published `@vinetwork/types`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grants(pub Option<BTreeSet<String>>);

impl Grants {
    /// Every capability.
    pub fn all() -> Grants {
        Grants(None)
    }
    /// Only `caps` (baseline interfaces are always present).
    pub fn only<I: IntoIterator<Item = S>, S: Into<String>>(caps: I) -> Grants {
        Grants(Some(caps.into_iter().map(Into::into).collect()))
    }
    /// Baseline interfaces always; grant-gated ones (explicit `@vn capability=`) if granted.
    pub fn allows_iface(&self, i: &Interface) -> bool {
        match &self.0 {
            None => true,
            Some(g) => !i.tags.has("capability") || g.contains(i.capability()),
        }
    }
    /// Functions with a function-level `@vn capability=` need that extra grant.
    pub fn allows_fn(&self, f: &Function) -> bool {
        match (&self.0, f.tags.value("capability")) {
            (Some(g), Some(c)) => g.contains(c),
            _ => true,
        }
    }
}

impl<'a> SideModel<'a> {
    pub fn build(index: &Index<'a>, world: &'a World) -> SideModel<'a> {
        SideModel::build_with(index, world, &Grants::all())
    }

    /// The side as a resource with `grants` sees it.
    pub fn build_with(index: &Index<'a>, world: &'a World, grants: &Grants) -> SideModel<'a> {
        let mut seen = BTreeSet::new();
        let mut imports = Vec::new();
        let mut exports = Vec::new();
        for item in &world.imports {
            if let Some(i) = index.iface(&item.iface)
                && grants.allows_iface(i)
                && seen.insert(i.path.clone())
            {
                imports.push(i);
            }
        }
        for item in &world.exports {
            if let Some(i) = index.iface(&item.iface)
                && seen.insert(i.path.clone())
            {
                exports.push(i);
            }
        }
        let mut namespaces: Vec<Namespace<'a>> = Vec::new();
        let mut hooks = Vec::new();
        for i in &imports {
            for f in i.functions.iter().filter(|f| grants.allows_fn(f)) {
                if let Some(h) = f.tags.value("hook") {
                    hooks.push(Hook {
                        name: h.to_string(),
                        iface: i,
                        func: f,
                        target: handler_target(index, i, f),
                    });
                    continue;
                }
                let ns = i.namespace().unwrap_or_default();
                match namespaces.iter_mut().find(|n| n.name == ns) {
                    Some(n) => n.members.push((i, f)),
                    None => namespaces.push(Namespace {
                        name: ns,
                        members: vec![(i, f)],
                    }),
                }
            }
        }
        SideModel {
            side: world.name.clone(),
            world,
            imports,
            exports,
            namespaces,
            hooks,
        }
    }

    /// Every interface of the side, imports first.
    pub fn interfaces(&self) -> impl Iterator<Item = &&'a Interface> {
        self.imports.iter().chain(self.exports.iter())
    }
}

/// The exported function a `@vn handler=` names.
pub fn handler_target<'a>(index: &Index<'a>, i: &Interface, f: &Function) -> Option<&'a Function> {
    let (_, iface, func) = f.handler()?;
    let path = if iface.contains('/') {
        iface.to_string()
    } else {
        let pkg = i.path.split_once('/').map(|(p, _)| p)?;
        format!("{pkg}/{iface}")
    };
    index.iface(&path)?.find_function(func)
}

/// The `vn:api` side worlds in [`crate::SIDES`] order.
pub fn side_worlds(api: &Api) -> Vec<&World> {
    let mut out = Vec::new();
    for side in crate::SIDES {
        for p in &api.packages {
            if p.framework
                && !p.external
                && let Some(w) = p.worlds.iter().find(|w| w.name == *side)
            {
                out.push(w);
            }
        }
    }
    out
}

/// Emitted (PascalCase) type names of a module: unique, qualified by interface only on collision.
pub struct Names {
    map: BTreeMap<TypeRef, String>,
}

impl Names {
    pub fn new<'a>(types: impl IntoIterator<Item = (&'a Interface, &'a TypeDef)>) -> Names {
        let list: Vec<(&Interface, &TypeDef)> = types.into_iter().collect();
        let mut count: BTreeMap<String, u32> = BTreeMap::new();
        for (_, t) in &list {
            let e = count.entry(names::pascal(&t.name)).or_default();
            *e = e.saturating_add(1);
        }
        let mut map = BTreeMap::new();
        for (i, t) in list {
            let base = names::pascal(&t.name);
            let name = if count.get(&base).copied().unwrap_or(0) > 1 {
                format!("{}{}", names::pascal(&i.name), base)
            } else {
                base
            };
            map.insert(
                TypeRef {
                    iface: i.path.clone(),
                    name: t.name.clone(),
                },
                name,
            );
        }
        Names { map }
    }
    pub fn from_map(map: BTreeMap<TypeRef, String>) -> Names {
        Names { map }
    }
    pub fn get(&self, r: &TypeRef) -> String {
        self.map
            .get(r)
            .cloned()
            .unwrap_or_else(|| names::pascal(&r.name))
    }
    pub fn contains(&self, r: &TypeRef) -> bool {
        self.map.contains_key(r)
    }
}

/// Every type of `ifaces` plus the transitive closure of named types they reference.
pub fn type_closure<'a>(
    index: &Index<'a>,
    ifaces: &[&'a Interface],
) -> Vec<(&'a Interface, &'a TypeDef)> {
    let mut out: Vec<(&'a Interface, &'a TypeDef)> = Vec::new();
    let mut seen: BTreeSet<TypeRef> = BTreeSet::new();
    let mut queue: Vec<TypeRef> = Vec::new();
    for i in ifaces {
        for t in &i.types {
            queue.push(TypeRef {
                iface: i.path.clone(),
                name: t.name.clone(),
            });
        }
        for f in &i.functions {
            collect_fn_refs(f, &mut queue);
        }
    }
    let mut guard = 0u32;
    while let Some(r) = queue.pop() {
        guard = guard.saturating_add(1);
        if guard > 100_000 {
            break;
        }
        if !seen.insert(r.clone()) {
            continue;
        }
        let Some(i) = index.iface(&r.iface) else {
            continue;
        };
        let Some(t) = i.find_type(&r.name) else {
            continue;
        };
        collect_type_refs(t, &mut queue);
        out.push((i, t));
    }
    // stable order: by interface order in the API, then declaration order
    let order: BTreeMap<(String, String), usize> = index
        .api
        .packages
        .iter()
        .flat_map(|p| p.interfaces.iter())
        .flat_map(|i| {
            i.types
                .iter()
                .map(move |t| (i.path.clone(), t.name.clone()))
        })
        .enumerate()
        .map(|(n, k)| (k, n))
        .collect();
    out.sort_by_key(|(i, t)| {
        order
            .get(&(i.path.clone(), t.name.clone()))
            .copied()
            .unwrap_or(usize::MAX)
    });
    out
}

fn collect_ty_refs(ty: &Ty, out: &mut Vec<TypeRef>) {
    ty.walk(&mut |t| match t {
        Ty::Named { r#ref } | Ty::Own { r#ref } | Ty::Borrow { r#ref } => out.push(r#ref.clone()),
        _ => {}
    });
}

fn collect_fn_refs(f: &Function, out: &mut Vec<TypeRef>) {
    for p in &f.params {
        collect_ty_refs(&p.ty, out);
    }
    if let Some(r) = &f.result {
        collect_ty_refs(r, out);
    }
}

fn collect_type_refs(t: &TypeDef, out: &mut Vec<TypeRef>) {
    match &t.kind {
        TypeKind::Alias { target } => collect_ty_refs(target, out),
        TypeKind::Record { fields } => fields.iter().for_each(|f| collect_ty_refs(&f.ty, out)),
        TypeKind::Variant { cases } => cases
            .iter()
            .filter_map(|c| c.ty.as_ref())
            .for_each(|t| collect_ty_refs(t, out)),
        TypeKind::Resource { methods } => methods.iter().for_each(|m| collect_fn_refs(m, out)),
        TypeKind::Enum { .. } | TypeKind::Flags { .. } => {}
    }
}

/// The C§5.2 delivery class of a function, derived from the construct (ADR-0006 §1 "Delivery classes").
pub fn delivery(pkg: &Package, i: &Interface, f: &Function) -> &'static str {
    if i.tags.has("plugin-service") || i.tags.has("service") {
        return "at-least-once, one CallId, 20 s deadline";
    }
    if i.tags.has("export") {
        return "synchronous in one executor";
    }
    match (pkg.name.as_str(), i.name.as_str()) {
        ("vn:kv", _) => "durable on ack; single-key linearizable; dedupe on CallId",
        ("vn:http", _) => "at-most-once unless `idempotent`",
        ("vn:events", "cluster") => "at-most-once, rate-limited",
        ("vn:events", "events") => "synchronous in one executor",
        ("vn:net", "client") if f.name == "emit" => {
            "client -> server: at-most-once, reliable within a session"
        }
        ("vn:net", "server") if f.name.starts_with("emit") => {
            "server -> client: reliable within a session"
        }
        ("vn:state", _) => "last committed value; may lose <= C",
        ("vn:entities", "components") => "migrates with the entity; last checkpoint on a crash",
        ("vn:services", "services") | ("vn:services", "plugins") => {
            "at-least-once, one CallId, 20 s deadline"
        }
        ("vn:services", "exports") => "synchronous in one executor",
        _ if f.tags.has("mutating") => "at-least-once, one CallId (P3)",
        _ => "",
    }
}

/// The delivery class of a declared schema record (net-event, component, state).
pub fn schema_delivery(t: &TypeDef) -> &'static str {
    let tags = &t.tags;
    if tags.has("net-event") {
        return match tags.value("dir") {
            Some(d) if d.starts_with("client->") => "at-most-once, reliable within a session",
            _ => "reliable within a session",
        };
    }
    if tags.has("component") {
        return "migrates with the entity; last checkpoint on a crash";
    }
    if tags.has("state") {
        return "last committed value; may lose <= C";
    }
    ""
}

/// The schema kind of a record (`net-event`, `component`, `state`, `ui-message`), if any.
pub fn schema_kind(t: &TypeDef) -> Option<&'static str> {
    if !matches!(t.kind, TypeKind::Record { .. }) {
        return None;
    }
    ["net-event", "component", "state", "ui-message"]
        .into_iter()
        .find(|k| t.tags.has(k))
}

/// Value constraints at one position: the position's own tags plus every alias on the way.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Constraints {
    pub ranges: Vec<Range>,
    pub max_len: Option<u64>,
    pub finite: bool,
    pub allow_nonfinite: bool,
}

impl Constraints {
    pub fn from_tags(tags: &[&Tags]) -> Constraints {
        let mut c = Constraints::default();
        for t in tags {
            if let Some(Ok(r)) = t.range() {
                c.ranges.push(r);
            }
            if let Some(Ok(n)) = t.max_len() {
                c.max_len = Some(c.max_len.map_or(n, |m| m.min(n)));
            }
            c.finite |= t.has("finite");
            c.allow_nonfinite |= t.has("allow-nonfinite");
        }
        c
    }
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty() && self.max_len.is_none() && !self.finite && !self.allow_nonfinite
    }
    /// The intersection of all ranges.
    pub fn range(&self) -> Option<Range> {
        let mut it = self.ranges.iter();
        let first = *it.next()?;
        Some(it.fold(first, |a, b| Range {
            min: a.min.max(b.min),
            max: a.max.min(b.max),
        }))
    }
}

/// Unalias `ty` and gather constraints from `own` tags plus the aliases passed through.
pub fn effective<'a>(
    index: &Index<'a>,
    ty: &'a Ty,
    own: &'a Tags,
) -> (&'a Ty, Constraints, Vec<&'a TypeDef>) {
    let (base, aliases) = index.unalias(ty);
    let mut tags: Vec<&Tags> = vec![own];
    tags.extend(aliases.iter().map(|a| &a.tags));
    (base, Constraints::from_tags(&tags), aliases)
}

/// Header comment lines shared by all generated files.
pub fn header_lines(what: &str) -> Vec<String> {
    vec![
        "SPDX-License-Identifier: MIT OR Apache-2.0".to_string(),
        format!(
            "@generated by vn-idl {} from WIT (ADR-0006); do not edit. {what}",
            crate::VERSION
        ),
    ]
}

/// Doc text as comment lines (trailing whitespace trimmed).
pub fn doc_lines(docs: &str) -> Vec<String> {
    docs.lines().map(|l| l.trim_end().to_string()).collect()
}

/// Badge facts of a function for comments and docs.
pub fn fn_facts(pkg: &Package, i: &Interface, f: &Function) -> Vec<String> {
    let mut v = Vec::new();
    if i.tags.has("plugin-service") {
        let id = names::package_module_id(&pkg.name);
        v.push(format!("grant `plugin:{id}/{}[#{}]`", i.name, f.name));
    } else if i.tags.has("service") || i.tags.has("export") {
        v.push("callers ACL".to_string());
    } else {
        match f.tags.value("capability") {
            Some(extra) => v.push(format!(
                "capability `{}` + `{extra}` (grants)",
                i.capability()
            )),
            None if i.tags.has("capability") => {
                v.push(format!("capability `{}` (grant)", i.capability()))
            }
            None => v.push(format!("baseline (`{}`)", i.capability())),
        }
    }
    let d = delivery(pkg, i, f);
    if !d.is_empty() {
        v.push(format!("delivery: {d}"));
    }
    if let Some(c) = f.tags.value("cost") {
        v.push(format!("cost: {c}"));
    }
    if let Some(c) = f.tags.value("callers") {
        v.push(format!("callers: {c}"));
    }
    for (k, label) in [
        ("mutating", "mutating (idempotency key, P3)"),
        ("fenced", "fenced (P4)"),
        ("spatial", "visibility-bounded (V6)"),
        ("yields", "yields"),
    ] {
        if f.tags.has(k) {
            v.push(label.to_string());
        }
    }
    if let Some(r) = f.tags.value("receipt") {
        v.push(format!("needs a receipt of `{r}` (P6)"));
    }
    if let Some(m) = f.tags.value("max-results") {
        v.push(format!("max results: {m}"));
    }
    v
}
