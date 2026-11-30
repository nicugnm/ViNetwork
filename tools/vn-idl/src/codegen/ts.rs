// SPDX-License-Identifier: MIT OR Apache-2.0
//! TypeScript declarations for TSTL (ADR-0006 §5 "Typings", §6; ADR-0004 §b, W08): `lib.vn.d.ts`
//! (brands, errors, schemas), `@vn/types` (every framework type), one `@vn/<side>` module per world,
//! and `@gen/<resource>` / `@plugin/<id>` modules for resource and plugin packages.
//!
//! Host free functions carry `this: void` and their namespace interfaces `/** @noSelf */`, so TSTL
//! emits `ns.f(x)`; resource methods keep `self` (`h:cancel()`). Options are `T | undefined`
//! (never `null`, X2); trailing options are optional parameters.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::model::{
    Grants, Names, SideModel, doc_lines, fn_facts, handler_target, header_lines, schema_delivery,
    schema_kind, side_worlds, type_closure,
};
use crate::ir::{Api, Function, Index, Interface, Package, Ty, TypeDef, TypeKind, TypeRef};
use crate::names;

/// The static base library.
pub const LIB: &str = r#"/** Brand of opaque ViNetwork values: scripts can read them but never construct them. */
declare const __vnBrand: unique symbol;
declare type VnBrand<T, B extends string> = T & { readonly [__vnBrand]: B };

/** A Luau `buffer` (WIT `list<u8>`); bytes, not a string (X3). */
declare interface Buffer {
    readonly __vnBuffer: never;
}

/** The native Luau `vector` (WIT `vn:types/core.vec3`, `@vn native-type`). */
declare interface Vec3 {
    readonly x: number;
    readonly y: number;
    readonly z: number;
}

/** Results as values (`@vn errors=value`). */
declare type VnResult<T, E> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: E };

/** Thrown by host calls whose WIT result is `result<T, E>` (ADR-0006 §1). */
declare class VnError<E = unknown> {
    readonly error: E;
    readonly message: string;
}
/** The capability is not granted to this resource (the module member is absent at run time). */
declare class CapabilityError extends VnError<string> {}
/** A value failed its IDL constraints (C§5.13). */
declare class ValidationError extends VnError<string> {}
declare class LockedError extends VnError<"locked"> {}
declare class StaleLeaseError extends VnError<"stale-lease"> {}
declare class NotAuthorityError extends VnError<"not-authority"> {}
declare class TimeoutError extends VnError<"timeout"> {}

/** The Luau `buffer` library (part of the vn-tsc host contract): bytes for WIT `list<u8>` values (X3). */
/** @noSelf */
declare namespace buffer {
    function fromstring(s: string): Buffer;
    function tostring(b: Buffer): string;
    function len(b: Buffer): number;
}

/** A declared schema record; generated as a constant per record in `@gen/<resource>`. */
declare interface Schema<T> {
    readonly id: string;
    readonly kind: "net-event" | "component" | "state" | "ui-message" | "event";
    /** Type carrier only; absent at run time. */
    readonly __type?: T;
}
declare interface NetEvent<T> extends Schema<T> {
    readonly kind: "net-event";
}
declare interface Component<T> extends Schema<T> {
    readonly kind: "component";
}
declare interface StateRecord<T> extends Schema<T> {
    readonly kind: "state";
}
declare interface UiMessage<T> extends Schema<T> {
    readonly kind: "ui-message";
}
declare interface LocalEvent<T> extends Schema<T> {
    readonly kind: "event";
}
"#;

fn header(out: &mut String, what: &str) {
    for l in header_lines(what) {
        let _ = writeln!(out, "// {l}");
    }
}

fn jsdoc(out: &mut String, indent: &str, lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    let _ = writeln!(out, "{indent}/**");
    for l in lines {
        let l = l.replace("*/", "* /");
        if l.is_empty() {
            let _ = writeln!(out, "{indent} *");
        } else {
            let _ = writeln!(out, "{indent} * {l}");
        }
    }
    let _ = writeln!(out, "{indent} */");
}

/// Maps IR types to TS type text.
pub struct TsMapper<'a> {
    pub index: &'a Index<'a>,
    pub names: &'a Names,
}

impl TsMapper<'_> {
    fn native(&self, r: &TypeRef) -> Option<String> {
        let def = self.index.ty(r)?;
        let args = def.tags.args("native-type")?;
        args.split(',').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k.trim() == "ts").then(|| v.trim().to_string())
        })
    }

    pub fn name(&self, r: &TypeRef) -> String {
        self.native(r).unwrap_or_else(|| self.names.get(r))
    }

    /// `subst`: replace the payload `list<u8>` with the generic `T`.
    pub fn ty(&self, ty: &Ty, subst: bool) -> String {
        match ty {
            Ty::Bool => "boolean".into(),
            t if t.is_int() || t.is_float() => "number".into(),
            Ty::Char | Ty::String => "string".into(),
            Ty::List { elem } if **elem == Ty::U8 => {
                if subst {
                    "T".into()
                } else {
                    "Buffer".into()
                }
            }
            Ty::List { elem } => format!("readonly {}[]", self.paren(elem, subst)),
            Ty::Option { inner } => format!("{} | undefined", self.paren(inner, subst)),
            Ty::Result { ok, err } => {
                format!(
                    "VnResult<{}, {}>",
                    self.opt(ok.as_deref(), subst),
                    self.opt(err.as_deref(), false)
                )
            }
            Ty::Tuple { items } => {
                format!(
                    "[{}]",
                    items
                        .iter()
                        .map(|t| self.ty(t, subst))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
            Ty::Named { r#ref } | Ty::Own { r#ref } | Ty::Borrow { r#ref } => self.name(r#ref),
            _ => "unknown".into(),
        }
    }

    fn opt(&self, ty: Option<&Ty>, subst: bool) -> String {
        ty.map_or("void".into(), |t| self.ty(t, subst))
    }

    fn paren(&self, ty: &Ty, subst: bool) -> String {
        let s = self.ty(ty, subst);
        if matches!(ty, Ty::Option { .. } | Ty::Result { .. }) {
            format!("({s})")
        } else {
            s
        }
    }

    /// The return type of a host function as scripts see it.
    pub fn ret(&self, f: &Function, subst: bool) -> String {
        let inner = match &f.result {
            None => "void".to_string(),
            Some(Ty::Result { ok, .. }) if !f.errors_as_values() => self.opt(ok.as_deref(), subst),
            Some(Ty::Result { ok, err }) => {
                format!(
                    "VnResult<{}, {}>",
                    self.opt(ok.as_deref(), subst),
                    self.opt(err.as_deref(), false)
                )
            }
            Some(t) => self.ty(t, subst),
        };
        if f.is_async {
            format!("Promise<{inner}>")
        } else {
            inner
        }
    }

    /// Parameter list text for `f`; `handler` parameters become function types of `target`.
    pub fn params(&self, f: &Function, target: Option<&Function>, this_void: bool) -> Vec<String> {
        let typed = f.tags.value("typed");
        let payload = f.tags.value("payload");
        let handler = f.handler().map(|(p, _, _)| p);
        let trailing = trailing_options(f);
        let mut out = Vec::new();
        if this_void {
            out.push("this: void".to_string());
        }
        for (n, p) in f.params.iter().enumerate() {
            let name = names::ts_param(&p.name);
            let ty = if Some(p.name.as_str()) == typed {
                "Schema<T>".to_string()
            } else if Some(p.name.as_str()) == handler {
                match target {
                    Some(t) => self.callback(t, typed.is_some()),
                    None => "(this: void, ...args: unknown[]) => void".into(),
                }
            } else {
                let subst = Some(p.name.as_str()) == payload;
                if n >= trailing
                    && let Ty::Option { inner } = &p.ty
                {
                    out.push(format!("{name}?: {}", self.ty(inner, subst)));
                    continue;
                }
                self.ty(&p.ty, subst)
            };
            out.push(format!("{name}: {ty}"));
        }
        out
    }

    /// The function type of a callback whose signature is the exported dispatch function `t`.
    pub fn callback(&self, t: &Function, subst: bool) -> String {
        let payload = t.tags.value("payload");
        let params: Vec<String> = std::iter::once("this: void".to_string())
            .chain(t.params.iter().map(|p| {
                let s = subst && Some(p.name.as_str()) == payload;
                format!("{}: {}", names::ts_param(&p.name), self.ty(&p.ty, s))
            }))
            .collect();
        let ret = match &t.result {
            None => "void".to_string(),
            Some(r) => self.ty(r, subst && payload == Some("result")),
        };
        let ret = if t.is_async && ret != "void" {
            format!("{ret} | Promise<{ret}>")
        } else if t.is_async {
            "void | Promise<void>".into()
        } else {
            ret
        };
        format!("({}) => {ret}", params.join(", "))
    }
}

/// Index of the first parameter of the trailing run of `option<T>` parameters.
pub fn trailing_options(f: &Function) -> usize {
    let mut n = f.params.len();
    while n > 0 {
        match f.params.get(n.saturating_sub(1)) {
            Some(p) if matches!(p.ty, Ty::Option { .. }) => n = n.saturating_sub(1),
            _ => break,
        }
    }
    n
}

fn type_doc(t: &TypeDef, path: &str) -> Vec<String> {
    let mut lines = doc_lines(&t.docs);
    let mut facts = vec![format!("`{path}`, {}", t.gate.describe())];
    if let Some(k) = schema_kind(t) {
        facts.push(format!("schema: {k}"));
        let d = schema_delivery(t);
        if !d.is_empty() {
            facts.push(format!("delivery: {d}"));
        }
    }
    for k in [
        "dir",
        "rate",
        "burst",
        "max-bytes",
        "replicate",
        "scope",
        "audience",
    ] {
        if let Some(v) = t.tags.value(k) {
            facts.push(format!("{k}: {v}"));
        }
    }
    if t.tags.has("attest") {
        facts.push("attested: handlers get `ctx.receipt` (P6)".into());
    }
    if !lines.is_empty() {
        lines.push(String::new());
    }
    lines.push(facts.join("; "));
    if let Some(d) = t.gate.deprecated() {
        let by = t.tags.value("replaced-by").unwrap_or("");
        lines.push(format!("@deprecated since {d}; use `{by}`"));
    }
    lines
}

/// Emit one type declaration.
pub fn emit_type(out: &mut String, m: &TsMapper<'_>, i: &Interface, t: &TypeDef, indent: &str) {
    let r = TypeRef {
        iface: i.path.clone(),
        name: t.name.clone(),
    };
    if m.native(&r).is_some() {
        return;
    }
    let name = m.names.get(&r);
    jsdoc(out, indent, &type_doc(t, &r.path()));
    let brand = t.tags.has("brand");
    match &t.kind {
        TypeKind::Alias { target } => {
            let base = m.ty(target, false);
            if brand {
                let _ = writeln!(
                    out,
                    "{indent}export type {name} = VnBrand<{base}, {}>;",
                    names::ts_quote(&name)
                );
            } else {
                let _ = writeln!(out, "{indent}export type {name} = {base};");
            }
        }
        TypeKind::Record { fields } => {
            let _ = writeln!(out, "{indent}export interface {name} {{");
            for f in fields {
                let mut doc = doc_lines(&f.docs);
                let tags = f.tags.canonical_sorted();
                if !tags.is_empty() {
                    doc.push(format!("@vn {tags}"));
                }
                jsdoc(out, &format!("{indent}    "), &doc);
                let (opt, ty) = match &f.ty {
                    Ty::Option { inner } => ("?", m.ty(inner, false)),
                    other => ("", m.ty(other, false)),
                };
                let _ = writeln!(
                    out,
                    "{indent}    readonly {}{opt}: {ty};",
                    names::ts_prop(&f.name)
                );
            }
            if brand {
                let _ = writeln!(
                    out,
                    "{indent}    readonly [__vnBrand]: {};",
                    names::ts_quote(&name)
                );
            }
            let _ = writeln!(out, "{indent}}}");
        }
        TypeKind::Variant { cases } => {
            let parts: Vec<String> = cases
                .iter()
                .map(|c| match &c.ty {
                    None => format!("{{ readonly tag: {} }}", names::ts_quote(&c.name)),
                    Some(t) => {
                        format!(
                            "{{ readonly tag: {}; readonly val: {} }}",
                            names::ts_quote(&c.name),
                            m.ty(t, false)
                        )
                    }
                })
                .collect();
            let _ = writeln!(out, "{indent}export type {name} =");
            for (n, p) in parts.iter().enumerate() {
                let end = if n.saturating_add(1) == parts.len() {
                    ";"
                } else {
                    ""
                };
                let _ = writeln!(out, "{indent}    | {p}{end}");
            }
            if parts.is_empty() {
                let _ = writeln!(out, "{indent}    never;");
            }
        }
        TypeKind::Enum { cases } => {
            let parts: Vec<String> = cases.iter().map(|c| names::ts_quote(&c.name)).collect();
            let body = if parts.is_empty() {
                "never".to_string()
            } else {
                parts.join(" | ")
            };
            let _ = writeln!(out, "{indent}export type {name} = {body};");
        }
        TypeKind::Flags { flags } => {
            let parts: Vec<String> = flags
                .iter()
                .map(|c| format!("readonly {}?: boolean", names::ts_prop(&c.name)))
                .collect();
            let _ = writeln!(
                out,
                "{indent}export type {name} = {{ {} }};",
                parts.join("; ")
            );
        }
        TypeKind::Resource { methods } => {
            let _ = writeln!(out, "{indent}export interface {name} {{");
            for f in methods {
                jsdoc(out, &format!("{indent}    "), &doc_lines(&f.docs));
                let params = m.params(f, None, false);
                let _ = writeln!(
                    out,
                    "{indent}    {}({}): {};",
                    names::ts_prop(&f.name),
                    params.join(", "),
                    m.ret(f, false)
                );
            }
            let _ = writeln!(
                out,
                "{indent}    /** Release the handle now (also on garbage collection). */"
            );
            let _ = writeln!(out, "{indent}    dispose(): void;");
            let _ = writeln!(out, "{indent}}}");
        }
    }
}

fn fn_doc(pkg: Option<&Package>, i: &Interface, f: &Function, m: &TsMapper<'_>) -> Vec<String> {
    let mut lines = doc_lines(&f.docs);
    if !lines.is_empty() {
        lines.push(String::new());
    }
    let mut facts = vec![format!("`{}#{}`, {}", i.path, f.name, f.gate.describe())];
    if let Some(p) = pkg {
        facts.extend(fn_facts(p, i, f));
    }
    lines.push(facts.join("; "));
    if f.returns_result() && !f.errors_as_values() {
        let err = f
            .error_ty()
            .map_or("unknown".to_string(), |e| m.ty(e, false));
        lines.push(format!("@throws {{VnError<{err}>}}"));
    }
    if let Some(d) = f.gate.deprecated() {
        let by = f.tags.value("replaced-by").unwrap_or("");
        lines.push(format!("@deprecated since {d}; use `{by}`"));
    }
    lines
}

/// One function member (`prefix` is `export function ` at a module root).
#[allow(clippy::too_many_arguments)]
fn fn_member(
    out: &mut String,
    m: &TsMapper<'_>,
    pkg: Option<&Package>,
    i: &Interface,
    f: &Function,
    target: Option<&Function>,
    indent: &str,
    opts: Option<String>,
    prefix: &str,
) {
    jsdoc(out, indent, &fn_doc(pkg, i, f, m));
    let generic = if f.tags.has("typed") { "<T>" } else { "" };
    let mut params = m.params(f, target, true);
    if let Some(o) = opts {
        params.push(o);
    }
    let subst = f.tags.value("payload") == Some("result");
    let _ = writeln!(
        out,
        "{indent}{prefix}{}{generic}({}): {};",
        names::ts_prop(&f.name),
        params.join(", "),
        m.ret(f, subst)
    );
}

fn framework_types<'a>(index: &Index<'a>, api: &'a Api) -> Vec<(&'a Interface, &'a TypeDef)> {
    let ifaces: Vec<&Interface> = api
        .packages
        .iter()
        .filter(|p| p.framework)
        .flat_map(|p| p.interfaces.iter())
        .collect();
    type_closure(index, &ifaces)
}

/// Every generated `.d.ts` file: `(relative path, contents)`.
pub fn generate(api: &Api) -> Vec<(String, String)> {
    generate_with(api, &Grants::all())
}

/// The files with side modules filtered to `grants` (per-resource typings, ADR-0006 §1).
pub fn generate_with(api: &Api, grants: &Grants) -> Vec<(String, String)> {
    let index = Index::new(api);
    let mut files = Vec::new();
    let fw_types = framework_types(&index, api);
    let fw_names = Names::new(fw_types.iter().copied());
    let m = TsMapper {
        index: &index,
        names: &fw_names,
    };

    let mut lib = String::new();
    header(&mut lib, "Base declarations for TSTL (ViNetwork globals).");
    lib.push_str(LIB);
    files.push(("ts/lib.vn.d.ts".to_string(), lib));

    if api.packages.iter().any(|p| p.framework && !p.external) {
        let mut t = String::new();
        header(&mut t, "Every vn:* type.");
        let _ = writeln!(t, "/// <reference path=\"./lib.vn.d.ts\" />\n");
        let _ = writeln!(t, "declare module \"@vn/types\" {{");
        let mut last = String::new();
        for (i, td) in &fw_types {
            if last != i.path {
                let _ = writeln!(t, "    // ---- {}", i.path);
                last = i.path.clone();
            }
            emit_type(&mut t, &m, i, td, "    ");
        }
        let _ = writeln!(t, "}}");
        files.push(("ts/types.d.ts".to_string(), t));
    }

    for w in side_worlds(api) {
        let side = SideModel::build_with(&index, w, grants);
        files.push((
            format!("ts/{}.d.ts", side.side),
            side_module(&m, &index, &side),
        ));
    }

    for p in api.packages.iter().filter(|p| !p.framework && !p.external) {
        files.extend(resource_modules(&m, &index, p));
    }
    files
}

fn side_module(m: &TsMapper<'_>, index: &Index<'_>, side: &SideModel<'_>) -> String {
    let mut out = String::new();
    header(
        &mut out,
        &format!("The `@vn/{}` module ({}).", side.side, side.world.path),
    );
    let _ = writeln!(out, "/// <reference path=\"./lib.vn.d.ts\" />");
    let _ = writeln!(out, "/// <reference path=\"./types.d.ts\" />\n");
    jsdoc(&mut out, "", &doc_lines(&side.world.docs));
    let _ = writeln!(out, "declare module \"@vn/{}\" {{", side.side);
    let ifaces: Vec<&Interface> = side.interfaces().copied().collect();
    let types = type_closure(index, &ifaces);
    let type_names: BTreeSet<String> = types
        .iter()
        .filter(|(i, t)| {
            m.native(&TypeRef {
                iface: i.path.clone(),
                name: t.name.clone(),
            })
            .is_none()
        })
        .map(|(i, t)| {
            m.name(&TypeRef {
                iface: i.path.clone(),
                name: t.name.clone(),
            })
        })
        .collect();
    if !type_names.is_empty() {
        let joined = type_names
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "    import type {{ {joined} }} from \"@vn/types\";");
        let _ = writeln!(out, "    export type {{ {joined} }} from \"@vn/types\";");
    }
    for ns in &side.namespaces {
        if ns.name.is_empty() {
            let _ = writeln!(out);
            for (i, f) in &ns.members {
                let pkg = index.package_of(&i.path);
                let target = handler_target(index, i, f);
                fn_member(
                    &mut out,
                    m,
                    pkg,
                    i,
                    f,
                    target,
                    "    ",
                    None,
                    "export function ",
                );
            }
            continue;
        }
        let iface_name = format!("{}Namespace", names::pascal(&ns.name));
        let _ = writeln!(out);
        let srcs: Vec<&str> = ns
            .members
            .iter()
            .map(|(i, _)| i.path.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        jsdoc(
            &mut out,
            "    ",
            &[
                format!("Namespace `{}` ({}).", ns.name, srcs.join(", ")),
                "@noSelf".into(),
            ],
        );
        let _ = writeln!(out, "    export interface {iface_name} {{");
        for (i, f) in &ns.members {
            let pkg = index.package_of(&i.path);
            let target = handler_target(index, i, f);
            fn_member(&mut out, m, pkg, i, f, target, "        ", None, "");
        }
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    export const {}: {iface_name};", ns.name);
    }
    if !side.hooks.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "    // ---- lifecycle hooks (C§5.5): on(name, fn, filter?)"
        );
        for h in &side.hooks {
            let mut lines = doc_lines(&h.func.docs);
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.push(format!(
                "Hook `{}` (`{}#{}`), {}.",
                h.name,
                h.iface.path,
                h.func.name,
                h.func.gate.describe()
            ));
            jsdoc(&mut out, "    ", &lines);
            let mut params = vec![
                "this: void".to_string(),
                format!("hook: {}", names::ts_quote(&h.name)),
            ];
            params.extend(m.params(h.func, h.target, false));
            let ret = m.ret(h.func, false);
            let _ = writeln!(out, "    export function on({}): {ret};", params.join(", "));
        }
    }
    // The prelude members the side glue adds (same as the `.d.luau` module): `sleep` on the runtime's scheduler,
    // the error helpers.
    let _ = writeln!(out);
    let _ = writeln!(out, "    // ---- prelude helpers");
    if side.imports.iter().any(|i| i.path == "vn:timers/timers") {
        jsdoc(
            &mut out,
            "    ",
            &["Wait `ms` milliseconds on the runtime's scheduler (`0`: the next tick); settles from the job queue (X13).".to_string()],
        );
        let _ = writeln!(
            out,
            "    export function sleep(this: void, ms: number): Promise<void>;"
        );
    }
    jsdoc(
        &mut out,
        "    ",
        &["Whether `e` is a `VnError` raised by a host call.".to_string()],
    );
    let _ = writeln!(
        out,
        "    export function isError(this: void, e: unknown): e is VnError;"
    );
    jsdoc(
        &mut out,
        "    ",
        &["The case name of a `VnError` (`\"locked\"`, `\"stale-lease\"`, `\"timeout\"`, ...), else `undefined`.".to_string()],
    );
    let _ = writeln!(
        out,
        "    export function kind(this: void, e: unknown): string | undefined;"
    );
    let _ = writeln!(out, "}}");
    out
}

/// Emitted names of the call-option types inside one module.
struct OptNames {
    call_opts: String,
    lease: String,
    receipt: String,
}

/// `opts?: CallOpts`, or a required `opts` with `fence`/`receipt` for fenced and `receipt=` functions.
fn call_opts(f: &Function, n: &OptNames) -> String {
    let mut req = Vec::new();
    if f.tags.has("fenced") {
        req.push(format!("readonly fence: {}", n.lease));
    }
    if f.tags.has("receipt") {
        req.push(format!("readonly receipt: {}", n.receipt));
    }
    if req.is_empty() {
        format!("opts?: {}", n.call_opts)
    } else {
        format!("opts: {} & {{ {} }}", n.call_opts, req.join("; "))
    }
}

fn schema_wrapper(kind: &str) -> &'static str {
    match kind {
        "net-event" => "NetEvent",
        "component" => "Component",
        "state" => "StateRecord",
        "ui-message" => "UiMessage",
        _ => "LocalEvent",
    }
}

/// `@gen/<pkg>` (types, schema constants, exports, services) and `@plugin/<pkg>` (plugin services).
fn resource_modules(fw: &TsMapper<'_>, index: &Index<'_>, p: &Package) -> Vec<(String, String)> {
    let own: Vec<(&Interface, &TypeDef)> = p
        .interfaces
        .iter()
        .flat_map(|i| i.types.iter().map(move |t| (i, t)))
        .collect();
    let local = Names::new(own.iter().copied());
    let local_names: BTreeSet<String> = own
        .iter()
        .map(|(i, t)| {
            local.get(&TypeRef {
                iface: i.path.clone(),
                name: t.name.clone(),
            })
        })
        .collect();
    let ifaces: Vec<&Interface> = p.interfaces.iter().collect();
    let mut closure = type_closure(index, &ifaces);
    let needs_call_opts = p
        .interfaces
        .iter()
        .any(|i| i.tags.has("plugin-service") || i.tags.has("service"));
    let opt_refs = [
        TypeRef {
            iface: "vn:services/call".into(),
            name: "call-opts".into(),
        },
        TypeRef {
            iface: crate::lint::CORE.into(),
            name: "lease".into(),
        },
        TypeRef {
            iface: crate::lint::CORE.into(),
            name: "receipt".into(),
        },
    ];
    if needs_call_opts {
        for r in &opt_refs {
            if let (Some(i), Some(t)) = (index.iface(&r.iface), index.ty(r)) {
                closure.push((i, t));
            }
        }
    }
    // Framework types keep their @vn/types names; a clash with a local name imports `Vn<Name>`.
    let mut map = BTreeMap::new();
    let mut fw_imports: BTreeMap<String, String> = BTreeMap::new();
    for (i, t) in &own {
        let r = TypeRef {
            iface: i.path.clone(),
            name: t.name.clone(),
        };
        let n = local.get(&r);
        map.insert(r, n);
    }
    for (i, t) in &closure {
        let r = TypeRef {
            iface: i.path.clone(),
            name: t.name.clone(),
        };
        if map.contains_key(&r) || fw.native(&r).is_some() {
            continue;
        }
        let n = fw.names.get(&r);
        let alias = if local_names.contains(&n) {
            format!("Vn{n}")
        } else {
            n.clone()
        };
        fw_imports.insert(n, alias.clone());
        map.insert(r, alias);
    }
    let names_map = Names::from_map(map);
    let m = TsMapper {
        index,
        names: &names_map,
    };
    let [r0, r1, r2] = &opt_refs;
    let opt_names = OptNames {
        call_opts: names_map.get(r0),
        lease: names_map.get(r1),
        receipt: names_map.get(r2),
    };
    let id = names::package_module_id(&p.name);
    let has_plugin = p.interfaces.iter().any(|i| i.tags.has("plugin-service"));
    let has_gen = !has_plugin;
    let imports_line = |out: &mut String| {
        if !fw_imports.is_empty() {
            let list = fw_imports
                .iter()
                .map(|(n, a)| {
                    if n == a {
                        n.clone()
                    } else {
                        format!("{n} as {a}")
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "    import type {{ {list} }} from \"@vn/types\";");
        }
    };
    let module = |kind: &str| -> String {
        let mut out = String::new();
        header(
            &mut out,
            &format!("The `@{kind}/{id}` module ({}).", p.name),
        );
        let _ = writeln!(out, "/// <reference path=\"../lib.vn.d.ts\" />");
        let _ = writeln!(out, "/// <reference path=\"../types.d.ts\" />\n");
        jsdoc(&mut out, "", &doc_lines(&p.docs));
        let _ = writeln!(out, "declare module \"@{kind}/{id}\" {{");
        out
    };
    let emit_types = |out: &mut String, schemas: bool| {
        for (i, t) in &own {
            emit_type(out, &m, i, t, "    ");
            if schemas && matches!(t.kind, TypeKind::Record { .. }) {
                let n = m.names.get(&TypeRef {
                    iface: i.path.clone(),
                    name: t.name.clone(),
                });
                let wrapper = schema_wrapper(schema_kind(t).unwrap_or("event"));
                let _ = writeln!(out, "    export const {n}: {wrapper}<{n}>;");
            }
        }
    };
    let mut files = Vec::new();
    if has_gen {
        let mut out = module("gen");
        imports_line(&mut out);
        emit_types(&mut out, true);
        for i in p
            .interfaces
            .iter()
            .filter(|i| !i.tags.has("plugin-service") && !i.functions.is_empty())
        {
            let iname = names::pascal(&i.name);
            let _ = writeln!(out);
            if i.tags.has("service") {
                jsdoc(
                    &mut out,
                    "    ",
                    &[
                        format!(
                            "Service `{}` proxy (at-least-once, one CallId, 20 s deadline).",
                            i.path
                        ),
                        "@noSelf".into(),
                    ],
                );
                let _ = writeln!(out, "    export interface {iname}Proxy {{");
                for f in &i.functions {
                    fn_member(
                        &mut out,
                        &m,
                        Some(p),
                        i,
                        f,
                        None,
                        "        ",
                        Some(call_opts(f, &opt_names)),
                        "",
                    );
                }
                let _ = writeln!(out, "    }}");
                let placement = i.tags.value("placement").unwrap_or("singleton");
                jsdoc(&mut out, "    ", &["@noSelf".into()]);
                let _ = writeln!(out, "    export interface {iname}Service {{");
                if placement == "keyed" {
                    let key = i.tags.value("key").map_or_else(
                        || "string".to_string(),
                        |k| {
                            let r = i
                                .uses
                                .iter()
                                .find(|u| u.name == k)
                                .map(|u| u.target.clone())
                                .unwrap_or(TypeRef {
                                    iface: i.path.clone(),
                                    name: k.to_string(),
                                });
                            m.name(&r)
                        },
                    );
                    let _ = writeln!(out, "        keyed(this: void, key: {key}): {iname}Proxy;");
                } else {
                    let _ = writeln!(out, "        singleton(this: void): {iname}Proxy;");
                }
                let _ = writeln!(out, "    }}");
                let _ = writeln!(
                    out,
                    "    export const {}: {iname}Service;",
                    names::camel(&i.name)
                );
            } else {
                jsdoc(
                    &mut out,
                    "    ",
                    &[
                        format!("Exports of `{}` (synchronous, one executor).", i.path),
                        "@noSelf".into(),
                    ],
                );
                let _ = writeln!(out, "    export interface {iname}Exports {{");
                for f in &i.functions {
                    fn_member(&mut out, &m, Some(p), i, f, None, "        ", None, "");
                }
                let _ = writeln!(out, "    }}");
                let _ = writeln!(
                    out,
                    "    export const {}: {iname}Exports;",
                    names::camel(&i.name)
                );
            }
        }
        let _ = writeln!(out, "}}");
        files.push((format!("ts/gen/{id}.d.ts"), out));
    }
    if has_plugin {
        let mut out = module("plugin");
        imports_line(&mut out);
        emit_types(&mut out, false);
        for i in p.interfaces.iter().filter(|i| i.tags.has("plugin-service")) {
            let iname = names::pascal(&i.name);
            let _ = writeln!(out);
            jsdoc(
                &mut out,
                "    ",
                &[
                    format!(
                        "Plugin service `{}`; needs the grant `plugin:{id}/{}[#<method>]` (P8).",
                        i.path, i.name
                    ),
                    "@noSelf".into(),
                ],
            );
            let _ = writeln!(out, "    export interface {iname}Plugin {{");
            for f in &i.functions {
                fn_member(
                    &mut out,
                    &m,
                    Some(p),
                    i,
                    f,
                    None,
                    "        ",
                    Some(call_opts(f, &opt_names)),
                    "",
                );
            }
            let _ = writeln!(out, "    }}");
            let _ = writeln!(
                out,
                "    export const {}: {iname}Plugin;",
                names::camel(&i.name)
            );
        }
        let _ = writeln!(out, "}}");
        files.push((format!("ts/plugin/{id}.d.ts"), out));
    }
    files
}
