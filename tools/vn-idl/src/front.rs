// SPDX-License-Identifier: MIT OR Apache-2.0
//! WIT front end: wit-parser 0.263 (W04, W11) -> [`crate::ir::Api`].
//!
//! Profile rules applied here: one package per `.wit` file; `@unstable` items are kept (the IR
//! records their gate; `vn-layers` is unstable until M4) by enabling every feature in the
//! `Resolve`; `use`d types are recorded as uses and canonicalized to their defining interface;
//! resource methods move onto their resource type. WIT input can come from third-party resource
//! schemas, so the parser runs under `catch_unwind` and every conversion is panic-free.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use wit_parser::{
    FunctionKind, Handle, Resolve, Stability, Type, TypeDefKind, TypeId, TypeOwner,
    UnresolvedPackageGroup,
};

use crate::ir::{
    Api, Case, EnumCase, Field, FnKind, Function, Gate, IR_FORMAT, Interface, Package, Param, Ty,
    TypeDef, TypeKind, TypeRef, Use, World, WorldItem,
};
use crate::lint::{Diagnostic, Severity};
use crate::tags::{Tags, parse_tag_line, split_docs};
use crate::{IdlError, MAX_SOURCE_BYTES, MAX_SOURCES};

/// One WIT source file.
#[derive(Clone, Debug)]
pub struct Source {
    /// Path used in diagnostics (keep it relative for reproducible output).
    pub name: String,
    pub text: String,
    /// Loaded only as a dependency (not generated, not linted for profile completeness).
    pub external: bool,
}

/// A loaded API: the IR plus source locations and front-end diagnostics.
#[derive(Clone, Debug, Default)]
pub struct Loaded {
    pub api: Api,
    /// Item path -> `file:line:col`.
    pub locs: HashMap<String, String>,
    /// Tag syntax problems found while building the IR.
    pub diags: Vec<Diagnostic>,
}

impl Loaded {
    pub fn loc(&self, item: &str) -> String {
        self.locs.get(item).cloned().unwrap_or_default()
    }
}

/// Read every `*.wit` file directly in `dir`, sorted by file name. `label` prefixes the names.
pub fn read_dir(dir: &Path, label: &str, external: bool) -> Result<Vec<Source>, IdlError> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| IdlError::Io(dir.display().to_string(), e.to_string()))?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| IdlError::Io(dir.display().to_string(), e.to_string()))?;
        let p = entry.path();
        if p.extension().is_some_and(|e| e == "wit") && p.is_file() {
            paths.push(p);
        }
    }
    paths.sort();
    let mut out = Vec::new();
    for p in paths {
        let meta = std::fs::metadata(&p)
            .map_err(|e| IdlError::Io(p.display().to_string(), e.to_string()))?;
        if meta.len() > MAX_SOURCE_BYTES as u64 {
            return Err(IdlError::Limit(format!(
                "{} is larger than {MAX_SOURCE_BYTES} bytes",
                p.display()
            )));
        }
        let text = std::fs::read_to_string(&p)
            .map_err(|e| IdlError::Io(p.display().to_string(), e.to_string()))?;
        let file = p
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_default();
        let name = if label.is_empty() {
            file
        } else {
            format!("{label}/{file}")
        };
        out.push(Source {
            name,
            text,
            external,
        });
    }
    Ok(out)
}

/// Parse and resolve `sources` into the IR.
pub fn load(sources: &[Source]) -> Result<Loaded, IdlError> {
    if sources.is_empty() {
        return Err(IdlError::Parse("no .wit sources".into()));
    }
    if sources.len() > MAX_SOURCES {
        return Err(IdlError::Limit(format!(
            "more than {MAX_SOURCES} .wit sources"
        )));
    }
    let total: usize = sources
        .iter()
        .map(|s| s.text.len())
        .fold(0usize, usize::saturating_add);
    if total > MAX_SOURCE_BYTES.saturating_mul(4) {
        return Err(IdlError::Limit(
            "WIT sources exceed the total size limit".into(),
        ));
    }
    let result = catch_unwind(AssertUnwindSafe(|| resolve_sources(sources)));
    match result {
        Ok(r) => r,
        Err(_) => Err(IdlError::Panic("wit-parser panicked on this input".into())),
    }
}

fn resolve_sources(sources: &[Source]) -> Result<Loaded, IdlError> {
    let mut groups: Vec<UnresolvedPackageGroup> = Vec::new();
    let mut external_pkgs: BTreeSet<String> = BTreeSet::new();
    for s in sources {
        let text = blank_plain_comments(&s.text);
        let g = UnresolvedPackageGroup::parse(&s.name, &text)
            .map_err(|(map, e)| IdlError::Parse(e.render(&map)))?;
        if !g.nested.is_empty() {
            return Err(IdlError::Parse(format!(
                "{}: nested packages are outside the ViNetwork profile",
                s.name
            )));
        }
        let name = format!("{}:{}", g.main.name.namespace, g.main.name.name);
        if s.external {
            external_pkgs.insert(name);
        }
        groups.push(g);
    }
    let mut resolve = Resolve::new();
    resolve.all_features = true;
    let mut it = groups.into_iter();
    let Some(main) = it.next() else {
        return Err(IdlError::Parse("no packages".into()));
    };
    let deps: Vec<UnresolvedPackageGroup> = it.collect();
    if let Err(e) = resolve.push_groups(main, deps) {
        return Err(IdlError::Resolve(e.render(&resolve.source_map)));
    }
    let mut b = Builder {
        resolve: &resolve,
        loaded: Loaded::default(),
    };
    b.build(&external_pkgs);
    Ok(b.loaded)
}

/// wit-parser 0.263 keeps plain `//` comments in `Docs` together with `///` lines, so licence
/// headers and implementation notes would reach published docs and could break the "tags are the
/// last doc lines" rule. Replace every plain line comment with spaces (byte offsets, and so
/// diagnostics, are unchanged). `///` lines and `/* */` blocks are kept. WIT has no string
/// literals, so a `//` outside a doc line always starts a comment.
pub fn blank_plain_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        match line.find("//") {
            Some(at) if !line.get(at..).is_some_and(|r| r.starts_with("///")) => {
                let (code, comment) = (line.get(..at).unwrap_or(""), line.get(at..).unwrap_or(""));
                out.push_str(code);
                for ch in comment.chars() {
                    if ch == '\n' || ch == '\r' {
                        out.push(ch);
                    } else {
                        // Keep the byte length of multi-byte characters.
                        for _ in 0..ch.len_utf8() {
                            out.push(' ');
                        }
                    }
                }
            }
            _ => out.push_str(line),
        }
    }
    out
}

struct Builder<'r> {
    resolve: &'r Resolve,
    loaded: Loaded,
}

fn gate_of(s: &Stability) -> Gate {
    match s {
        Stability::Unknown => Gate::None,
        Stability::Stable { since, deprecated } => Gate::Stable {
            since: since.to_string(),
            deprecated: deprecated.as_ref().map(|v| v.to_string()),
        },
        Stability::Unstable {
            feature,
            deprecated,
        } => Gate::Unstable {
            feature: feature.clone(),
            deprecated: deprecated.as_ref().map(|v| v.to_string()),
        },
    }
}

impl Builder<'_> {
    fn loc(&mut self, item: &str, span: wit_parser::Span) {
        let l = self.resolve.source_map.render_location(span);
        self.loaded.locs.insert(item.to_string(), l);
    }

    fn tag_error(&mut self, item: &str, message: String) {
        let loc = self.loaded.loc(item);
        self.loaded.diags.push(Diagnostic {
            severity: Severity::Error,
            code: "tag-syntax".into(),
            item: item.to_string(),
            loc,
            message,
        });
    }

    /// Split docs and parse tags; `param=` lines are returned separately keyed by parameter.
    fn docs_tags(
        &mut self,
        item: &str,
        docs: &wit_parser::Docs,
    ) -> (String, Tags, BTreeMap<String, Tags>) {
        let split = split_docs(docs.contents.as_deref());
        if split.misplaced {
            let loc = self.loaded.loc(item);
            self.loaded.diags.push(Diagnostic {
                severity: Severity::Error,
                code: "misplaced-tag".into(),
                item: item.to_string(),
                loc,
                message: "`@vn` lines must be the item's last doc lines".into(),
            });
        }
        let mut tags = Tags::default();
        let mut params: BTreeMap<String, Tags> = BTreeMap::new();
        for line in &split.tag_lines {
            match parse_tag_line(line) {
                Ok(parsed) => {
                    let mut iter = parsed.into_iter();
                    let first = iter.next();
                    match first {
                        Some(t) if t.key == "param" => {
                            let Some(p) = t.value else {
                                self.tag_error(item, "`@vn param` needs `param=<name>`".into());
                                continue;
                            };
                            params.entry(p).or_default().0.extend(iter);
                        }
                        Some(t) => {
                            tags.0.push(t);
                            tags.0.extend(iter);
                        }
                        None => {}
                    }
                }
                Err(e) => self.tag_error(item, e),
            }
        }
        (split.text, tags, params)
    }

    fn iface_path(&self, id: wit_parser::InterfaceId) -> String {
        let Some(iface) = self.resolve.interfaces.get(id) else {
            return "<unknown>".into();
        };
        let pkg = iface
            .package
            .and_then(|p| self.resolve.packages.get(p))
            .map(|p| format!("{}:{}", p.name.namespace, p.name.name))
            .unwrap_or_else(|| "<anon>".into());
        let name = iface
            .name
            .clone()
            .unwrap_or_else(|| format!("<inline-{}>", id.index()));
        format!("{pkg}/{name}")
    }

    fn owner_path(&self, owner: &TypeOwner) -> String {
        match owner {
            TypeOwner::Interface(i) => self.iface_path(*i),
            TypeOwner::World(w) => {
                let name = self
                    .resolve
                    .worlds
                    .get(*w)
                    .map(|w| w.name.clone())
                    .unwrap_or_default();
                format!("<world {name}>")
            }
            TypeOwner::None => "<none>".into(),
        }
    }

    /// True if `id` is a `use` alias: a named `type x = y` whose target lives in another interface.
    fn use_target(&self, id: TypeId) -> Option<TypeId> {
        let td = self.resolve.types.get(id)?;
        td.name.as_ref()?;
        if let TypeDefKind::Type(Type::Id(target)) = td.kind {
            let t = self.resolve.types.get(target)?;
            if t.owner != td.owner {
                return Some(target);
            }
        }
        None
    }

    /// Follow `use` aliases to the defining type (bounded).
    fn canonical(&self, mut id: TypeId) -> TypeId {
        for _ in 0..64 {
            match self.use_target(id) {
                Some(t) => id = t,
                None => break,
            }
        }
        id
    }

    fn type_ref(&self, id: TypeId) -> Option<TypeRef> {
        let id = self.canonical(id);
        let td = self.resolve.types.get(id)?;
        Some(TypeRef {
            iface: self.owner_path(&td.owner),
            name: td.name.clone()?,
        })
    }

    fn ty(&self, t: &Type, depth: u32) -> Ty {
        if depth > 64 {
            return Ty::Unsupported {
                what: "type nesting deeper than 64".into(),
            };
        }
        match t {
            Type::Bool => Ty::Bool,
            Type::U8 => Ty::U8,
            Type::U16 => Ty::U16,
            Type::U32 => Ty::U32,
            Type::U64 => Ty::U64,
            Type::S8 => Ty::S8,
            Type::S16 => Ty::S16,
            Type::S32 => Ty::S32,
            Type::S64 => Ty::S64,
            Type::F32 => Ty::F32,
            Type::F64 => Ty::F64,
            Type::Char => Ty::Char,
            Type::String => Ty::String,
            Type::ErrorContext => Ty::Unsupported {
                what: "error-context".into(),
            },
            Type::Id(id) => self.ty_id(*id, depth.saturating_add(1)),
        }
    }

    fn ty_id(&self, id: TypeId, depth: u32) -> Ty {
        let id = self.canonical(id);
        let Some(td) = self.resolve.types.get(id) else {
            return Ty::Unsupported {
                what: "dangling type".into(),
            };
        };
        if td.name.is_some() {
            return match self.type_ref(id) {
                Some(r) => Ty::Named { r#ref: r },
                None => Ty::Unsupported {
                    what: "unnamed".into(),
                },
            };
        }
        let sub = |t: &Type| Box::new(self.ty(t, depth));
        match &td.kind {
            TypeDefKind::List(t) => Ty::List { elem: sub(t) },
            TypeDefKind::Option(t) => Ty::Option { inner: sub(t) },
            TypeDefKind::Result(r) => Ty::Result {
                ok: r.ok.as_ref().map(sub),
                err: r.err.as_ref().map(sub),
            },
            TypeDefKind::Tuple(t) => Ty::Tuple {
                items: t.types.iter().map(|x| self.ty(x, depth)).collect(),
            },
            TypeDefKind::Handle(Handle::Own(r)) => match self.type_ref(*r) {
                Some(r) => Ty::Own { r#ref: r },
                None => Ty::Unsupported {
                    what: "own of unnamed".into(),
                },
            },
            TypeDefKind::Handle(Handle::Borrow(r)) => match self.type_ref(*r) {
                Some(r) => Ty::Borrow { r#ref: r },
                None => Ty::Unsupported {
                    what: "borrow of unnamed".into(),
                },
            },
            TypeDefKind::Type(t) => self.ty(t, depth),
            TypeDefKind::Map(..) => Ty::Unsupported { what: "map".into() },
            TypeDefKind::FixedLengthList(..) => Ty::Unsupported {
                what: "fixed-length list".into(),
            },
            TypeDefKind::Future(_) => Ty::Unsupported {
                what: "future".into(),
            },
            TypeDefKind::Stream(_) => Ty::Unsupported {
                what: "stream".into(),
            },
            other => Ty::Unsupported {
                what: format!("anonymous {}", other.as_str()),
            },
        }
    }

    fn function(
        &mut self,
        iface_path: &str,
        f: &wit_parser::Function,
        owner_res: Option<&str>,
    ) -> Function {
        let local = match &f.kind {
            FunctionKind::Method(_)
            | FunctionKind::AsyncMethod(_)
            | FunctionKind::Static(_)
            | FunctionKind::AsyncStatic(_) => f
                .name
                .rsplit_once('.')
                .map(|(_, n)| n.to_string())
                .unwrap_or_default(),
            FunctionKind::Constructor(_) => "constructor".to_string(),
            _ => f.name.clone(),
        };
        let item = match owner_res {
            Some(r) => format!("{iface_path}#{r}.{local}"),
            None => format!("{iface_path}#{local}"),
        };
        self.loc(&item, f.span);
        let (docs, tags, mut ptags) = self.docs_tags(&item, &f.docs);
        let (kind, is_async) = match &f.kind {
            FunctionKind::Freestanding => (FnKind::Free, false),
            FunctionKind::AsyncFreestanding => (FnKind::Free, true),
            FunctionKind::Method(_) => (FnKind::Method, false),
            FunctionKind::AsyncMethod(_) => (FnKind::Method, true),
            FunctionKind::Static(_) => (FnKind::Static, false),
            FunctionKind::AsyncStatic(_) => (FnKind::Static, true),
            FunctionKind::Constructor(_) => (FnKind::Constructor, false),
            _ => {
                let loc = self.loaded.loc(&item);
                self.loaded.diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "unsupported-function".into(),
                    item: item.clone(),
                    loc,
                    message: "getters and setters are outside the ViNetwork profile".into(),
                });
                (FnKind::Free, false)
            }
        };
        let mut params = Vec::new();
        for (i, p) in f.params.iter().enumerate() {
            if i == 0 && kind == FnKind::Method {
                continue; // the implicit `self: borrow<T>`
            }
            let tags = ptags.remove(&p.name).unwrap_or_default();
            params.push(Param {
                name: p.name.clone(),
                ty: self.ty(&p.ty, 0),
                tags,
            });
        }
        for name in ptags.keys() {
            let loc = self.loaded.loc(&item);
            self.loaded.diags.push(Diagnostic {
                severity: Severity::Error,
                code: "misplaced-tag".into(),
                item: item.clone(),
                loc,
                message: format!("`@vn param={name}` names no parameter"),
            });
        }
        let mut result = f.result.as_ref().map(|t| self.ty(t, 0));
        if kind == FnKind::Constructor {
            result = None;
        }
        Function {
            name: local,
            docs,
            tags,
            gate: gate_of(&f.stability),
            kind,
            is_async,
            params,
            result,
        }
    }

    fn typedef(&mut self, iface_path: &str, name: &str, id: TypeId) -> Option<TypeDef> {
        let td = self.resolve.types.get(id)?;
        let item = format!("{iface_path}.{name}");
        self.loc(&item, td.span);
        let (docs, tags, _) = self.docs_tags(&item, &td.docs);
        let kind = match &td.kind {
            TypeDefKind::Record(r) => {
                let mut fields = Vec::new();
                for f in &r.fields {
                    let fitem = format!("{item}.{}", f.name);
                    self.loc(&fitem, f.span);
                    let (fd, ft, _) = self.docs_tags(&fitem, &f.docs);
                    fields.push(Field {
                        name: f.name.clone(),
                        docs: fd,
                        tags: ft,
                        ty: self.ty(&f.ty, 0),
                    });
                }
                TypeKind::Record { fields }
            }
            TypeDefKind::Variant(v) => TypeKind::Variant {
                cases: v
                    .cases
                    .iter()
                    .map(|c| Case {
                        name: c.name.clone(),
                        docs: split_docs(c.docs.contents.as_deref()).text,
                        ty: c.ty.as_ref().map(|t| self.ty(t, 0)),
                    })
                    .collect(),
            },
            TypeDefKind::Enum(e) => TypeKind::Enum {
                cases: e
                    .cases
                    .iter()
                    .map(|c| EnumCase {
                        name: c.name.clone(),
                        docs: split_docs(c.docs.contents.as_deref()).text,
                    })
                    .collect(),
            },
            TypeDefKind::Flags(f) => TypeKind::Flags {
                flags: f
                    .flags
                    .iter()
                    .map(|c| EnumCase {
                        name: c.name.clone(),
                        docs: split_docs(c.docs.contents.as_deref()).text,
                    })
                    .collect(),
            },
            TypeDefKind::Resource => TypeKind::Resource {
                methods: Vec::new(),
            },
            TypeDefKind::Type(t) => TypeKind::Alias {
                target: self.ty(t, 0),
            },
            other => TypeKind::Alias {
                target: self.ty_id_anon(other),
            },
        };
        Some(TypeDef {
            name: name.to_string(),
            docs,
            tags,
            gate: gate_of(&td.stability),
            kind,
        })
    }

    fn ty_id_anon(&self, kind: &TypeDefKind) -> Ty {
        match kind {
            TypeDefKind::List(t) => Ty::List {
                elem: Box::new(self.ty(t, 1)),
            },
            TypeDefKind::Option(t) => Ty::Option {
                inner: Box::new(self.ty(t, 1)),
            },
            TypeDefKind::Tuple(t) => Ty::Tuple {
                items: t.types.iter().map(|x| self.ty(x, 1)).collect(),
            },
            TypeDefKind::Result(r) => Ty::Result {
                ok: r.ok.as_ref().map(|t| Box::new(self.ty(t, 1))),
                err: r.err.as_ref().map(|t| Box::new(self.ty(t, 1))),
            },
            other => Ty::Unsupported {
                what: other.as_str().to_string(),
            },
        }
    }

    fn build(&mut self, external: &BTreeSet<String>) {
        let mut api = Api {
            format: IR_FORMAT,
            packages: Vec::new(),
        };
        for pkg_id in self.resolve.topological_packages() {
            let Some(pkg) = self.resolve.packages.get(pkg_id) else {
                continue;
            };
            let name = format!("{}:{}", pkg.name.namespace, pkg.name.name);
            let mut out = Package {
                name: name.clone(),
                namespace: pkg.name.namespace.clone(),
                short: pkg.name.name.clone(),
                version: pkg.name.version.as_ref().map(|v| v.to_string()),
                docs: split_docs(pkg.docs.contents.as_deref()).text,
                framework: pkg.name.namespace == "vn",
                external: external.contains(&name),
                interfaces: Vec::new(),
                worlds: Vec::new(),
            };
            for (iname, iid) in &pkg.interfaces {
                let Some(iface) = self.resolve.interfaces.get(*iid) else {
                    continue;
                };
                let path = format!("{name}/{iname}");
                self.loc(&path, iface.span);
                let (docs, tags, _) = self.docs_tags(&path, &iface.docs);
                let mut types = Vec::new();
                let mut uses = Vec::new();
                for (tname, tid) in &iface.types {
                    if self.use_target(*tid).is_some() {
                        if let Some(target) = self.type_ref(*tid) {
                            uses.push(Use {
                                name: tname.clone(),
                                target,
                            });
                        }
                        continue;
                    }
                    if let Some(td) = self.typedef(&path, tname, *tid) {
                        types.push(td);
                    }
                }
                let mut functions = Vec::new();
                for f in iface.functions.values() {
                    let res_name = match &f.kind {
                        FunctionKind::Method(r)
                        | FunctionKind::AsyncMethod(r)
                        | FunctionKind::Static(r)
                        | FunctionKind::AsyncStatic(r)
                        | FunctionKind::Constructor(r) => {
                            self.resolve.types.get(*r).and_then(|t| t.name.clone())
                        }
                        _ => None,
                    };
                    match res_name {
                        Some(rn) => {
                            let func = self.function(&path, f, Some(&rn));
                            if let Some(TypeDef {
                                kind: TypeKind::Resource { methods },
                                ..
                            }) = types.iter_mut().find(|t| t.name == rn)
                            {
                                methods.push(func);
                            }
                        }
                        None => functions.push(self.function(&path, f, None)),
                    }
                }
                out.interfaces.push(Interface {
                    name: iname.clone(),
                    path,
                    docs,
                    tags,
                    gate: gate_of(&iface.stability),
                    uses,
                    types,
                    functions,
                    sides: BTreeSet::new(),
                    role: String::new(),
                });
            }
            for (wname, wid) in &pkg.worlds {
                let Some(world) = self.resolve.worlds.get(*wid) else {
                    continue;
                };
                let path = format!("{name}/{wname}");
                self.loc(&path, world.span);
                let (docs, tags, _) = self.docs_tags(&path, &world.docs);
                let mut w = World {
                    name: wname.clone(),
                    path: path.clone(),
                    docs,
                    tags,
                    gate: gate_of(&world.stability),
                    imports: Vec::new(),
                    exports: Vec::new(),
                };
                for (export, items) in [(false, &world.imports), (true, &world.exports)] {
                    for (key, item) in items {
                        match item {
                            wit_parser::WorldItem::Interface { id, stability, .. } => {
                                let iface = self.iface_path(*id);
                                let gate = gate_of(stability);
                                let implicit = gate.is_none();
                                let wi = WorldItem {
                                    iface,
                                    gate,
                                    implicit,
                                };
                                if export {
                                    w.exports.push(wi)
                                } else {
                                    w.imports.push(wi)
                                }
                            }
                            wit_parser::WorldItem::Function(f) => {
                                let loc = self.loaded.loc(&path);
                                self.loaded.diags.push(Diagnostic {
                                    severity: Severity::Error,
                                    code: "world-shape".into(),
                                    item: path.clone(),
                                    loc,
                                    message: format!(
                                        "world function `{}`: worlds import and export interfaces only",
                                        f.name
                                    ),
                                });
                            }
                            wit_parser::WorldItem::Type { .. } => {
                                let n = match key {
                                    wit_parser::WorldKey::Name(n) => n.clone(),
                                    wit_parser::WorldKey::Interface(_) => String::new(),
                                };
                                let loc = self.loaded.loc(&path);
                                self.loaded.diags.push(Diagnostic {
                                    severity: Severity::Error,
                                    code: "world-shape".into(),
                                    item: path.clone(),
                                    loc,
                                    message: format!(
                                        "world type `{n}`: define types in interfaces"
                                    ),
                                });
                            }
                        }
                    }
                }
                out.worlds.push(w);
            }
            api.packages.push(out);
        }
        assign_sides(&mut api);
        self.loaded.api = api;
    }
}

/// Fill `Interface::sides` and `Interface::role` from the `vn:api` worlds (and any other world whose
/// name is a side).
pub fn assign_sides(api: &mut Api) {
    let mut sides: BTreeMap<String, (BTreeSet<String>, bool, bool)> = BTreeMap::new();
    for p in &api.packages {
        for w in &p.worlds {
            if !crate::SIDES.contains(&w.name.as_str()) {
                continue;
            }
            for (export, list) in [(false, &w.imports), (true, &w.exports)] {
                for item in list {
                    let e = sides.entry(item.iface.clone()).or_default();
                    e.0.insert(w.name.clone());
                    if export {
                        e.2 = true;
                    } else {
                        e.1 = true;
                    }
                }
            }
        }
    }
    for p in &mut api.packages {
        for i in &mut p.interfaces {
            if let Some((s, imp, exp)) = sides.get(&i.path) {
                i.sides = s.clone();
                i.role = match (imp, exp) {
                    (true, true) => "both",
                    (false, true) => "export",
                    _ => "import",
                }
                .to_string();
            }
        }
    }
}
