// SPDX-License-Identifier: MIT OR Apache-2.0
//! The plugin ABI generators (ADR-0006 §5 M3, ADR-0001 rev 4 §2, contracts §4.2 item 3, §5.3 P8).
//!
//! One schema, four artifacts, all pure functions of the IR:
//!
//! | Module | Artifact |
//! |---|---|
//! | [`c`] | `abi/vn_plugin.h` (the C11 table and types incl. `vn_call_ctx`, the canonical codec, the framework plugin interfaces `vn:connect/identity-provider` and `vn:connect/hooks`) and `<package>.h` per owner plugin package |
//! | [`cpp`] | `abi/vn_plugin.hpp` (header-only C++23: `vn::Result = std::expected`, `vn::Reply`, owning codecs, abstract service classes) and `<package>.hpp` |
//! | [`rust`] | the `vn-plugin-sdk` bindings: types with the canonical codec, one trait per service, the dispatcher and host-resource calls |
//! | [`fuzz`] | a libFuzzer harness per entry point (C++, also a standalone corpus driver) and a cargo-fuzz target per entry point |
//!
//! Every generator emits the same function table: a service is one interface, `fn_index` is the function's position
//! in the interface (IR declaration order), the arguments are the parameters in the canonical encoding of
//! `vn_plugin::wire` and the result is the result type's encoding. The table is identical in-process and over the
//! plugin-host IPC (ADR-0001 §2), so a plugin binary does not know which one it runs under.
//!
//! [`interface_hash`] pins a service's schema: the plugin reports it in its table, and the plugin host refuses a
//! service whose hash differs from the one it computes from the operator's pinned IR.

pub mod c;
pub mod cpp;
pub mod fuzz;
pub mod rust;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::IdlError;
use crate::ir::{Api, FnKind, Function, Index, Interface, Ty, TypeDef, TypeKind, TypeRef};

/// The interfaces of the framework that a plugin may implement (contracts §5.20 J1, J3): identity providers and the
/// connection hooks. `vn_plugin.h` carries exactly these.
pub const FRAMEWORK_PLUGIN_IFACES: &[&str] = &["vn:connect/identity-provider", "vn:connect/hooks"];

/// Upper bound on named types reachable from one unit [INVENTED]; deeper IRs are refused.
pub const MAX_UNIT_TYPES: usize = 4096;

/// The plugin ABI version the generators target (`vn_plugin::abi::ABI_VERSION`).
pub const ABI_MAJOR: u32 = 1;
/// Minor version.
pub const ABI_MINOR: u32 = 0;

/// What one generation covers: the services a plugin implements and every type they reach.
pub struct Unit<'a> {
    pub index: Index<'a>,
    /// A short name for headers and file names: `vn_plugin` for the framework unit, else the package's module id.
    pub name: String,
    /// The package (`vn:connect`, `acme:garage`).
    pub package: String,
    /// The package version, if any.
    pub version: Option<String>,
    /// Interfaces the plugin implements, in package order.
    pub services: Vec<&'a Interface>,
    /// Named types reachable from the services (including resource types), dependencies first.
    pub types: Vec<(&'a Interface, &'a TypeDef)>,
    /// Resource types reached through `own`/`borrow` in a service function: their methods are host calls.
    pub host_resources: Vec<(&'a Interface, &'a TypeDef)>,
    /// Type paths (`iface.name`) that `vn_plugin.h` / `vn_plugin.hpp` already define: an owner unit references them
    /// and does not emit them again (C forbids redefinitions).
    pub framework_types: BTreeSet<String>,
}

impl<'a> Unit<'a> {
    /// Interfaces that define at least one type of the unit, in first-use order (for modules and namespaces).
    pub fn type_ifaces(&self) -> Vec<&'a Interface> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for (i, _) in &self.types {
            if seen.insert(i.path.as_str()) {
                out.push(*i);
            }
        }
        for s in &self.services {
            if seen.insert(s.path.as_str()) {
                out.push(*s);
            }
        }
        out
    }

    /// True if `iface` belongs to the generated package (its module is not a dependency module).
    pub fn is_own(&self, iface: &str) -> bool {
        self.index
            .package_of(iface)
            .is_some_and(|p| p.name == self.package)
    }

    /// The service's functions in table order (free functions only; resource methods are host calls).
    pub fn functions(iface: &'a Interface) -> Vec<&'a Function> {
        iface
            .functions
            .iter()
            .filter(|f| matches!(f.kind, FnKind::Free))
            .collect()
    }

    /// True if the unit emits the named type itself (false for types `vn_plugin.h` already defines).
    pub fn emits(&self, iface: &str, name: &str) -> bool {
        !self.framework_types.contains(&format!("{iface}.{name}"))
    }

    /// True if `r` names a host resource of this unit.
    pub fn is_host_resource(&self, r: &TypeRef) -> bool {
        self.host_resources
            .iter()
            .any(|(i, t)| i.path == r.iface && t.name == r.name)
    }
}

/// The framework unit: the plugin-implementable `vn:connect` interfaces (`vn_plugin.h`).
pub fn framework_unit(api: &Api) -> Result<Unit<'_>, IdlError> {
    let index = Index::new(api);
    let mut services = Vec::new();
    for path in FRAMEWORK_PLUGIN_IFACES {
        let i = index
            .iface(path)
            .ok_or_else(|| IdlError::Resolve(format!("{path} is not in the API")))?;
        services.push(i);
    }
    let version = FRAMEWORK_PLUGIN_IFACES
        .first()
        .and_then(|path| index.package_of(path))
        .and_then(|p| p.version.clone());
    build_unit(
        index,
        "vn_plugin".to_string(),
        "vn:connect".to_string(),
        version,
        services,
    )
}

/// The unit of an owner plugin package: every `@vn plugin-service` interface of `package`.
pub fn package_unit<'a>(api: &'a Api, package: &str) -> Result<Unit<'a>, IdlError> {
    let p = api
        .package(package)
        .ok_or_else(|| IdlError::Resolve(format!("package {package} is not loaded")))?;
    let services: Vec<&Interface> = p
        .interfaces
        .iter()
        .filter(|i| i.tags.has("plugin-service"))
        .collect();
    if services.is_empty() {
        return Err(IdlError::Resolve(format!(
            "package {package} has no `@vn plugin-service` interface"
        )));
    }
    let name = crate::names::package_module_id(package);
    let version = p.version.clone();
    let mut unit = build_unit(
        Index::new(api),
        name,
        package.to_string(),
        version,
        services,
    )?;
    if let Ok(fw) = framework_unit(api) {
        unit.framework_types = fw
            .types
            .iter()
            .map(|(i, t)| format!("{}.{}", i.path, t.name))
            .collect();
    }
    Ok(unit)
}

/// Every owner package of `api` (not `vn:*`, not loaded as a dependency) with a `@vn plugin-service` interface.
pub fn plugin_packages(api: &Api) -> Vec<String> {
    api.packages
        .iter()
        .filter(|p| {
            !p.external && !p.framework && p.interfaces.iter().any(|i| i.tags.has("plugin-service"))
        })
        .map(|p| p.name.clone())
        .collect()
}

fn build_unit<'a>(
    index: Index<'a>,
    name: String,
    package: String,
    version: Option<String>,
    services: Vec<&'a Interface>,
) -> Result<Unit<'a>, IdlError> {
    let mut order: Vec<TypeRef> = Vec::new();
    let mut seen: BTreeSet<TypeRef> = BTreeSet::new();
    let mut host: Vec<TypeRef> = Vec::new();
    for s in &services {
        for f in Unit::functions(s) {
            for p in &f.params {
                collect(&index, &p.ty, &mut seen, &mut order, Some(&mut host))?;
            }
            if let Some(r) = &f.result {
                collect(&index, r, &mut seen, &mut order, Some(&mut host))?;
            }
        }
    }
    // Host resource methods reach their own argument and result types.
    let host_refs = host.clone();
    for r in &host_refs {
        let def = index
            .ty(r)
            .ok_or_else(|| IdlError::Resolve(format!("unknown type {}", r.path())))?;
        if let TypeKind::Resource { methods } = &def.kind {
            for m in methods {
                for p in &m.params {
                    collect(&index, &p.ty, &mut seen, &mut order, None)?;
                }
                if let Some(t) = &m.result {
                    collect(&index, t, &mut seen, &mut order, None)?;
                }
            }
        }
    }
    let mut types = Vec::new();
    for r in &order {
        let i = index
            .iface(&r.iface)
            .ok_or_else(|| IdlError::Resolve(format!("unknown interface {}", r.iface)))?;
        let t = i
            .find_type(&r.name)
            .ok_or_else(|| IdlError::Resolve(format!("unknown type {}", r.path())))?;
        types.push((i, t));
    }
    let mut host_resources = Vec::new();
    for r in &host {
        if let Some((i, t)) = types
            .iter()
            .find(|(i, t)| i.path == r.iface && t.name == r.name)
        {
            host_resources.push((*i, *t));
        }
    }
    Ok(Unit {
        index,
        name,
        package,
        version,
        services,
        types,
        host_resources,
        framework_types: BTreeSet::new(),
    })
}

/// Depth-first collection of the named types `ty` reaches, dependencies before dependents.
fn collect(
    index: &Index<'_>,
    ty: &Ty,
    seen: &mut BTreeSet<TypeRef>,
    order: &mut Vec<TypeRef>,
    mut host: Option<&mut Vec<TypeRef>>,
) -> Result<(), IdlError> {
    let mut stack: Vec<&Ty> = vec![ty];
    let mut pending: Vec<TypeRef> = Vec::new();
    while let Some(t) = stack.pop() {
        match t {
            Ty::List { elem } => stack.push(elem),
            Ty::Option { inner } => stack.push(inner),
            Ty::Result { ok, err } => {
                if let Some(o) = ok {
                    stack.push(o);
                }
                if let Some(e) = err {
                    stack.push(e);
                }
            }
            Ty::Tuple { items } => stack.extend(items.iter()),
            Ty::Own { r#ref } | Ty::Borrow { r#ref } => {
                if let Some(h) = host.as_deref_mut()
                    && !h.contains(r#ref)
                {
                    h.push(r#ref.clone());
                }
                pending.push(r#ref.clone());
            }
            Ty::Named { r#ref } => pending.push(r#ref.clone()),
            Ty::Unsupported { what } => {
                return Err(IdlError::Resolve(format!(
                    "`{what}` is outside the plugin profile"
                )));
            }
            _ => {}
        }
    }
    for r in pending {
        visit(index, &r, seen, order, 0)?;
    }
    Ok(())
}

fn visit(
    index: &Index<'_>,
    r: &TypeRef,
    seen: &mut BTreeSet<TypeRef>,
    order: &mut Vec<TypeRef>,
    depth: usize,
) -> Result<(), IdlError> {
    if seen.contains(r) {
        return Ok(());
    }
    if depth > 64 || seen.len() >= MAX_UNIT_TYPES {
        return Err(IdlError::Limit(format!(
            "type graph of {} is deeper than 64 or larger than {MAX_UNIT_TYPES}",
            r.path()
        )));
    }
    let def = index
        .ty(r)
        .ok_or_else(|| IdlError::Resolve(format!("unknown type {}", r.path())))?;
    seen.insert(r.clone());
    let mut deps: Vec<TypeRef> = Vec::new();
    let mut push = |t: &Ty| refs(t, &mut deps);
    match &def.kind {
        TypeKind::Alias { target } => push(target),
        TypeKind::Record { fields } => fields.iter().for_each(|f| push(&f.ty)),
        TypeKind::Variant { cases } => cases.iter().filter_map(|c| c.ty.as_ref()).for_each(push),
        // A resource's methods (host calls) come before it, so C++ can define them inside the resource's struct.
        TypeKind::Resource { methods } => {
            for m in methods {
                m.params.iter().for_each(|p| push(&p.ty));
                if let Some(r) = &m.result {
                    push(r);
                }
            }
        }
        TypeKind::Enum { .. } | TypeKind::Flags { .. } => {}
    }
    for d in deps {
        visit(index, &d, seen, order, depth.saturating_add(1))?;
    }
    order.push(r.clone());
    Ok(())
}

fn refs(t: &Ty, out: &mut Vec<TypeRef>) {
    t.walk(&mut |x| {
        if let Ty::Named { r#ref } | Ty::Own { r#ref } | Ty::Borrow { r#ref } = x {
            out.push(r#ref.clone());
        }
    });
}

/// The schema hash of one plugin service (`sha256:<hex>`): the interface's functions and resource methods (names,
/// async, parameters, results, tags) and every named type they reach (shape and tags), in a canonical text form.
/// Docs and gates are not part of it. The plugin reports it in `vn_service_v1.schema_hash`; the plugin host
/// recomputes it from the operator's pinned IR and refuses a mismatch.
pub fn interface_hash(api: &Api, iface: &str) -> Result<String, IdlError> {
    let index = Index::new(api);
    let i = index
        .iface(iface)
        .ok_or_else(|| IdlError::Resolve(format!("unknown interface {iface}")))?;
    let mut lines: Vec<String> = vec![format!("vn-plugin-schema 1 {}", i.path)];
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    for f in &i.functions {
        lines.push(fn_line("fn", f));
        for p in &f.params {
            collect(&index, &p.ty, &mut seen, &mut order, None)?;
        }
        if let Some(r) = &f.result {
            collect(&index, r, &mut seen, &mut order, None)?;
        }
    }
    // Types the interface itself defines are part of its contract even when no function reaches them yet, and so
    // are the types its resource methods reach.
    for t in &i.types {
        let r = TypeRef {
            iface: i.path.clone(),
            name: t.name.clone(),
        };
        visit(&index, &r, &mut seen, &mut order, 0)?;
        if let TypeKind::Resource { methods } = &t.kind {
            for m in methods {
                for p in &m.params {
                    collect(&index, &p.ty, &mut seen, &mut order, None)?;
                }
                if let Some(t) = &m.result {
                    collect(&index, t, &mut seen, &mut order, None)?;
                }
            }
        }
    }
    let mut sorted: BTreeMap<String, String> = BTreeMap::new();
    for r in &order {
        if let Some(def) = index.ty(r) {
            sorted.insert(r.path(), type_line(&r.path(), def));
        }
    }
    lines.extend(sorted.into_values());
    let mut text = lines.join("\n");
    text.push('\n');
    Ok(crate::diff::sha256_tag(text.as_bytes()))
}

fn fn_line(word: &str, f: &Function) -> String {
    let mut s = format!(
        "{word} {} kind={:?} async={} tags=[{}] (",
        f.name,
        f.kind,
        f.is_async,
        f.tags.canonical_sorted()
    );
    for (n, p) in f.params.iter().enumerate() {
        if n > 0 {
            s.push_str(", ");
        }
        let _ = write!(
            s,
            "{}: {} [{}]",
            p.name,
            p.ty.canonical(),
            p.tags.canonical_sorted()
        );
    }
    s.push(')');
    if let Some(r) = &f.result {
        let _ = write!(s, " -> {}", r.canonical());
    }
    s
}

fn type_line(path: &str, def: &TypeDef) -> String {
    let mut s = format!(
        "type {path} {} tags=[{}]",
        def.kind.word(),
        def.tags.canonical_sorted()
    );
    match &def.kind {
        TypeKind::Alias { target } => {
            let _ = write!(s, " = {}", target.canonical());
        }
        TypeKind::Record { fields } => {
            for f in fields {
                let _ = write!(
                    s,
                    "; {}: {} [{}]",
                    f.name,
                    f.ty.canonical(),
                    f.tags.canonical_sorted()
                );
            }
        }
        TypeKind::Variant { cases } => {
            for c in cases {
                let t = c.ty.as_ref().map_or("_".to_string(), Ty::canonical);
                let _ = write!(s, "; {}({t})", c.name);
            }
        }
        TypeKind::Enum { cases } | TypeKind::Flags { flags: cases } => {
            for c in cases {
                let _ = write!(s, "; {}", c.name);
            }
        }
        TypeKind::Resource { methods } => {
            for m in methods {
                let _ = write!(s, "; {}", fn_line("method", m));
            }
        }
    }
    s
}

/// Every generated plugin artifact for `api`: `vn_plugin.h` / `vn_plugin.hpp` and the SDK's framework bindings
/// when the API holds `vn:connect`, plus `<id>.h`, `<id>.hpp`, `<id>.rs` and the fuzz harnesses of every owner
/// plugin package. Paths are relative to the output directory.
pub fn generate(api: &Api, rt_path: &str) -> Result<Vec<(String, String)>, IdlError> {
    generate_with(api, rt_path, None)
}

/// [`generate`] with the Rust fuzz targets' plugin crate (`None`: `<id>_plugin`, bindings at `<crate>::bindings`).
pub fn generate_with(
    api: &Api,
    rt_path: &str,
    rust_crate: Option<&str>,
) -> Result<Vec<(String, String)>, IdlError> {
    let mut files = Vec::new();
    // The framework artifacts come out only when `vn:connect` is an input, not a dependency.
    if api.package("vn:connect").is_some_and(|p| !p.external) {
        let unit = framework_unit(api)?;
        files.push(("c/vn_plugin.h".to_string(), c::header(&unit, api)?));
        files.push(("cpp/vn_plugin.hpp".to_string(), cpp::header(&unit, api)?));
        files.push((
            "rust/vn_connect.rs".to_string(),
            rust::module(&unit, api, rt_path)?,
        ));
        let krate = rust_crate.unwrap_or("plugin");
        files.extend(
            fuzz::harnesses(&unit, api, krate)?
                .into_iter()
                .map(|(p, t)| (format!("fuzz/vn_plugin/{p}"), t)),
        );
    }
    for pkg in plugin_packages(api) {
        let unit = package_unit(api, &pkg)?;
        let id = unit.name.clone();
        files.push((
            format!("c/{}.h", c::file_stem(&unit)),
            c::header(&unit, api)?,
        ));
        files.push((
            format!("cpp/{}.hpp", c::file_stem(&unit)),
            cpp::header(&unit, api)?,
        ));
        files.push((
            format!("rust/{}.rs", c::file_stem(&unit)),
            rust::module(&unit, api, rt_path)?,
        ));
        let krate = rust_crate.map_or_else(
            || format!("{}_plugin", crate::names::snake(&id)),
            str::to_string,
        );
        files.extend(
            fuzz::harnesses(&unit, api, &krate)?
                .into_iter()
                .map(|(p, t)| (format!("fuzz/{id}/{p}"), t)),
        );
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// The checked-in framework artifacts, relative to the repository root: `abi/vn_plugin.h`, `abi/vn_plugin.hpp`
/// and `runtime/vn-plugin-sdk/src/connect.rs` (CI regenerates them from `sdk/api` and fails on a diff).
pub fn checked_in(api: &Api) -> Result<Vec<(String, String)>, IdlError> {
    let unit = framework_unit(api)?;
    Ok(vec![
        ("abi/vn_plugin.h".to_string(), c::header(&unit, api)?),
        ("abi/vn_plugin.hpp".to_string(), cpp::header(&unit, api)?),
        (
            "runtime/vn-plugin-sdk/src/connect.rs".to_string(),
            rust::module(&unit, api, "crate::rt")?,
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::front::{Source, load};

    fn api(text: &str) -> Api {
        let src = Source {
            name: "t.wit".into(),
            text: text.into(),
            external: false,
        };
        load(&[src]).unwrap().api
    }

    const PKG: &str = r#"
package acme:t@1.0.0;
interface types {
  record item { /// @vn max-len=8
    name: string, n: u32 }
  enum err { other, bad }
  record shelf { items: list<item> }
}
/// @vn plugin-service
interface svc {
  use types.{item, err, shelf};
  get: async func(id: u32) -> result<list<item>, err>;
  put: async func(s: shelf);
}
"#;

    #[test]
    fn hash_covers_shapes_and_tags_but_not_docs() {
        let a = api(PKG);
        let h = interface_hash(&a, "acme:t/svc").unwrap();
        assert!(h.starts_with("sha256:"));
        let docs = api(&PKG.replace("interface svc {", "interface svc {\n  /// docs only"));
        assert_eq!(interface_hash(&docs, "acme:t/svc").unwrap(), h);
        let tag = api(&PKG.replace("max-len=8", "max-len=9"));
        assert_ne!(interface_hash(&tag, "acme:t/svc").unwrap(), h);
        let shape = api(&PKG.replace("n: u32", "n: u64"));
        assert_ne!(interface_hash(&shape, "acme:t/svc").unwrap(), h);
    }

    fn repo() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// `abi/vn_plugin.h`, `abi/vn_plugin.hpp` and the SDK's `connect.rs` are generated and checked in (ADR-0006 §5):
    /// regenerate with `vn-idl plugin sdk/api --abi-root .`.
    #[test]
    fn checked_in_framework_artifacts_are_fresh() {
        let root = repo();
        let api = crate::load_dirs(&[(root.join("sdk/api").as_path(), "sdk/api", false)])
            .unwrap()
            .api;
        for (rel, text) in checked_in(&api).unwrap() {
            let disk = std::fs::read_to_string(root.join(&rel)).unwrap();
            assert!(
                disk == text,
                "{rel} is stale: run `vn-idl plugin sdk/api --abi-root .`"
            );
        }
    }

    /// The plugin templates' checked-in generated files (C/C++ bindings, fuzz harnesses and corpus) match their WIT
    /// (see their README.md). The Rust template's bindings are generated by its build.rs and are not checked in.
    #[test]
    fn plugin_templates_are_fresh() {
        let root = repo();
        let sdk = root.join("sdk/api");
        for tpl in ["plugin-rust", "plugin-cpp"] {
            let base = format!("sdk/templates/{tpl}");
            let wit = root.join(&base).join("wit");
            let api = crate::load_dirs(&[
                (sdk.as_path(), "sdk/api", true),
                (wit.as_path(), "wit", false),
            ])
            .unwrap()
            .api;
            let files = generate(&api, "::vn_plugin_sdk::rt").unwrap();
            let mut checked = 0;
            for (rel, text) in &files {
                let dest = match (tpl, rel.as_str()) {
                    ("plugin-rust", r) => r
                        .strip_prefix("fuzz/acme-garage/rust/")
                        .or_else(|| r.strip_prefix("fuzz/acme-garage/"))
                        .filter(|f| !f.starts_with("cpp/"))
                        .map(|f| format!("{base}/fuzz/{f}")),
                    ("plugin-cpp", "c/acme_garage.h" | "cpp/acme_garage.hpp") => {
                        Some(format!("{base}/gen/{rel}"))
                    }
                    ("plugin-cpp", r)
                        if r.starts_with("fuzz/acme-garage/cpp/")
                            || r.starts_with("fuzz/acme-garage/corpus/") =>
                    {
                        Some(format!("{base}/gen/{r}"))
                    }
                    _ => None,
                };
                if let Some(dest) = dest {
                    let disk = std::fs::read_to_string(root.join(&dest)).unwrap_or_default();
                    assert!(
                        disk == *text,
                        "{dest} is stale: regenerate it (see {base}/README.md)"
                    );
                    checked += 1;
                }
            }
            assert!(
                checked >= 3,
                "{tpl}: only {checked} generated files checked"
            );
        }
    }

    #[test]
    fn units_collect_reachable_types_dependencies_first() {
        let a = api(PKG);
        let u = package_unit(&a, "acme:t").unwrap();
        assert_eq!(u.services.len(), 1);
        let names: Vec<&str> = u.types.iter().map(|(_, t)| t.name.as_str()).collect();
        // `shelf` holds `item`, so `item` comes first; independent types keep the traversal's fixed order
        // (`result<list<item>, err>` reaches `err` first), which the checked-in headers were generated with.
        assert_eq!(names, vec!["err", "item", "shelf"]);
        let pos = |n: &str| names.iter().position(|x| *x == n).unwrap();
        assert!(pos("item") < pos("shelf"));
        assert!(package_unit(&a, "acme:none").is_err());
    }
}
