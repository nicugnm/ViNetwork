// SPDX-License-Identifier: MIT OR Apache-2.0
//! The run-time half of the plugin ABI schema (ADR-0006 §5 M3, ADR-0001 rev 4 §2, contracts §4.2 item 3, §5.3 P8).
//!
//! [`interface_hash`] pins a service's schema: a plugin reports it in its function table and the plugin host refuses
//! a service whose hash differs from the one it computes from the operator's pinned IR. [`service_functions`] is the
//! function table order (`fn_index`). The generators in `vn-idl` (`codegen::plugin`) use the same type traversal
//! ([`collect`], [`visit`]) so the generated headers and the hash see the same types.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::IrError;
use crate::ir::{Api, FnKind, Function, Index, Interface, Ty, TypeDef, TypeKind, TypeRef};

/// Upper bound on named types reachable from one unit [INVENTED]; deeper IRs are refused.
pub const MAX_UNIT_TYPES: usize = 4096;

/// A service's functions in table order: its free functions in IR declaration order (resource methods are host
/// calls, not table entries).
pub fn service_functions(iface: &Interface) -> Vec<&Function> {
    iface
        .functions
        .iter()
        .filter(|f| matches!(f.kind, FnKind::Free))
        .collect()
}

/// Depth-first collection of the named types `ty` reaches, dependencies before dependents. With `host`, the
/// `own`/`borrow` targets met at the top level are recorded there too (host resources).
pub fn collect(
    index: &Index<'_>,
    ty: &Ty,
    seen: &mut BTreeSet<TypeRef>,
    order: &mut Vec<TypeRef>,
    mut host: Option<&mut Vec<TypeRef>>,
) -> Result<(), IrError> {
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
                return Err(IrError::Resolve(format!(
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

/// Visits the named type `r` and (first) every named type it references; appends to `order` in dependency order.
/// Bounded: deeper than 64 or more than [`MAX_UNIT_TYPES`] types is an error.
pub fn visit(
    index: &Index<'_>,
    r: &TypeRef,
    seen: &mut BTreeSet<TypeRef>,
    order: &mut Vec<TypeRef>,
    depth: usize,
) -> Result<(), IrError> {
    if seen.contains(r) {
        return Ok(());
    }
    if depth > 64 || seen.len() >= MAX_UNIT_TYPES {
        return Err(IrError::Limit(format!(
            "type graph of {} is deeper than 64 or larger than {MAX_UNIT_TYPES}",
            r.path()
        )));
    }
    let def = index
        .ty(r)
        .ok_or_else(|| IrError::Resolve(format!("unknown type {}", r.path())))?;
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
pub fn interface_hash(api: &Api, iface: &str) -> Result<String, IrError> {
    let index = Index::new(api);
    let i = index
        .iface(iface)
        .ok_or_else(|| IrError::Resolve(format!("unknown interface {iface}")))?;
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
    Ok(crate::sha256_tag(text.as_bytes()))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{Field, Package, Param};
    use crate::tags::{Tag, Tags};

    /// A hand-built IR (no WIT front end here): `acme:t/types.item` and a service `acme:t/svc` using it.
    fn api(max_len: &str, n_ty: Ty, docs: &str) -> Api {
        let item = TypeDef {
            name: "item".into(),
            docs: String::new(),
            tags: Tags::default(),
            gate: Default::default(),
            kind: TypeKind::Record {
                fields: vec![
                    Field {
                        name: "name".into(),
                        docs: String::new(),
                        tags: Tags(vec![Tag {
                            key: "max-len".into(),
                            value: Some(max_len.into()),
                            args: None,
                        }]),
                        ty: Ty::String,
                    },
                    Field {
                        name: "n".into(),
                        docs: String::new(),
                        tags: Tags::default(),
                        ty: n_ty,
                    },
                ],
            },
        };
        let types = Interface {
            name: "types".into(),
            path: "acme:t/types".into(),
            types: vec![item],
            ..Default::default()
        };
        let get = Function {
            name: "get".into(),
            docs: String::new(),
            tags: Tags::default(),
            gate: Default::default(),
            kind: FnKind::Free,
            is_async: true,
            params: vec![Param {
                name: "id".into(),
                ty: Ty::U32,
                tags: Tags::default(),
            }],
            result: Some(Ty::List {
                elem: Box::new(Ty::named("acme:t/types", "item")),
            }),
        };
        let svc = Interface {
            name: "svc".into(),
            path: "acme:t/svc".into(),
            docs: docs.into(),
            functions: vec![get],
            ..Default::default()
        };
        Api {
            format: crate::ir::IR_FORMAT,
            packages: vec![Package {
                name: "acme:t".into(),
                namespace: "acme".into(),
                short: "t".into(),
                interfaces: vec![types, svc],
                ..Default::default()
            }],
        }
    }

    #[test]
    fn hash_covers_shapes_and_tags_but_not_docs() {
        let h = interface_hash(&api("8", Ty::U32, ""), "acme:t/svc").unwrap();
        assert!(h.starts_with("sha256:"));
        assert_eq!(
            interface_hash(&api("8", Ty::U32, "docs only"), "acme:t/svc").unwrap(),
            h
        );
        assert_ne!(
            interface_hash(&api("9", Ty::U32, ""), "acme:t/svc").unwrap(),
            h
        );
        assert_ne!(
            interface_hash(&api("8", Ty::U64, ""), "acme:t/svc").unwrap(),
            h
        );
        assert_eq!(
            interface_hash(&api("8", Ty::U32, ""), "acme:t/none"),
            Err(IrError::Resolve("unknown interface acme:t/none".into()))
        );
    }

    #[test]
    fn dangling_and_unsupported_types_are_errors_not_panics() {
        let mut a = api("8", Ty::U32, "");
        if let Some(f) = a.packages[0].interfaces[1].functions.first_mut() {
            f.result = Some(Ty::named("acme:t/types", "missing"));
        }
        assert!(matches!(
            interface_hash(&a, "acme:t/svc"),
            Err(IrError::Resolve(_))
        ));
        if let Some(f) = a.packages[0].interfaces[1].functions.first_mut() {
            f.result = Some(Ty::Unsupported { what: "map".into() });
        }
        assert!(matches!(
            interface_hash(&a, "acme:t/svc"),
            Err(IrError::Resolve(_))
        ));
    }

    #[test]
    fn table_order_is_free_functions_in_declaration_order() {
        let mut a = api("8", Ty::U32, "");
        let svc = &mut a.packages[0].interfaces[1];
        let mut put = svc.functions[0].clone();
        put.name = "put".into();
        let mut ctor = svc.functions[0].clone();
        ctor.name = "[constructor]x".into();
        ctor.kind = FnKind::Constructor;
        svc.functions.insert(0, ctor);
        svc.functions.push(put);
        let names: Vec<&str> = service_functions(&a.packages[0].interfaces[1])
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(names, vec!["get", "put"]);
    }
}
