// SPDX-License-Identifier: MIT OR Apache-2.0
//! The binding half of the Rust output (ADR-0006 §5 "Luau binding": mlua glue per side; here the
//! VM-independent part of it). For every named type an `rt::FromVal` / `rt::ToVal` pair converts
//! between the typed Rust value and the runtime's dynamic [`Val`](super::rust::SUPPORT_BIND); for
//! every host function `bind::call` decodes the arguments, runs the generated validators, calls the
//! typed `Host` trait and encodes the reply; `bind::register` decodes registrations (functions that
//! take a `handler`), which the runtime keeps; every `Dispatch` trait is implemented for every
//! `rt::Deliver`, so a runtime delivers typed hooks and events without per-function glue.
//!
//! The runtime only marshals VM values to and from `Val` and owns the handler registry; it never
//! decodes an API type by hand, so the script API cannot drift from the IDL.

use std::fmt::Write as _;

use super::model::{doc_lines, effective};
use super::rust::Gen;
use crate::ir::{Function, Interface, Package, Ty, TypeDef, TypeKind, TypeRef};
use crate::names;

const OPT: &str = "::core::option::Option";
/// The `cur` interface of code emitted in the `bind` module (type paths from the file root).
pub const BIND_SCOPE: &str = "@bind";
const RES: &str = "::core::result::Result";

/// True for registration functions (they take a `handler`; the runtime keeps the handler).
pub fn is_registration(f: &Function) -> bool {
    f.handler().is_some()
        || f.params.iter().any(|p| {
            matches!(&p.ty, Ty::Named { r#ref } if r#ref.iface == "vn:types/core" && r#ref.name == "handler")
        })
}

/// The `iface#fn` key of a function.
pub fn fn_key(i: &Interface, f: &Function) -> String {
    format!("{}#{}", i.path, f.name)
}

/// The dispatch function a registration's handler serves (`iface#fn`), from `@vn handler=`.
pub fn handler_key(i: &Interface, f: &Function) -> Option<String> {
    let (_, iface, func) = f.handler()?;
    let path = if iface.contains('/') {
        iface.to_string()
    } else {
        let pkg = i.path.split_once('/').map(|(p, _)| p)?;
        format!("{pkg}/{iface}")
    };
    Some(format!("{path}#{func}"))
}

fn lit(s: &str) -> String {
    format!("{s:?}")
}

/// The parameter carrying a typed payload (`@vn payload=<param>`): a script value of the schema's
/// type, passed to hosts as `rt::Val` (hosts own the schema codec).
pub fn payload_param(f: &Function) -> Option<&str> {
    f.tags.value("payload").filter(|p| *p != "result")
}

/// True if the function's result carries a typed payload (`@vn payload=result`).
pub fn payload_result(f: &Function) -> bool {
    f.tags.value("payload") == Some("result")
}

impl<'a> Gen<'a> {
    /// The plain alias target of a named type, if it is a plain (non-newtype) alias.
    fn plain_alias(&self, r: &TypeRef) -> Option<&'a Ty> {
        let def = self.index.ty(r)?;
        match &def.kind {
            TypeKind::Alias { target } if !Self::is_newtype(def) => Some(target),
            _ => None,
        }
    }

    /// Rust type text with `list<u8>` replaced by `rt::Val` when `payload` (typed payloads).
    pub(super) fn ty_p(&self, cur: &str, ty: &Ty, payload: bool) -> String {
        if !payload {
            return self.ty(cur, ty);
        }
        match ty {
            t if t.is_bytes() => "rt::Val".into(),
            Ty::Option { inner } => format!("{OPT}<{}>", self.ty_p(cur, inner, true)),
            Ty::Result { ok, err } => {
                let o = ok
                    .as_ref()
                    .map_or("()".to_string(), |t| self.ty_p(cur, t, true));
                let e = err.as_ref().map_or("()".to_string(), |t| self.ty(cur, t));
                format!("{RES}<{o}, {e}>")
            }
            other => self.ty(cur, other),
        }
    }

    /// An expression of type `Result<T, rt::ValidationError>` decoding the `&rt::Val` expression
    /// `src` as `ty` (with a `cx: &mut rt::Cx` in scope).
    pub(super) fn dec(&self, cur: &str, ty: &Ty, src: &str, payload: bool, depth: u32) -> String {
        if depth > 24 {
            return format!(
                "{RES}::Err(cx.fail(\"type\", ::std::string::String::from(\"type nesting too deep\")))"
            );
        }
        let d = depth.saturating_add(1);
        match ty {
            t if payload && t.is_bytes() => format!("rt::d_payload({src}, cx)"),
            Ty::Bool => format!("rt::d_bool({src}, cx)"),
            Ty::U8 => format!("rt::d_u8({src}, cx)"),
            Ty::U16 => format!("rt::d_u16({src}, cx)"),
            Ty::U32 => format!("rt::d_u32({src}, cx)"),
            Ty::U64 => format!("rt::d_u64({src}, cx)"),
            Ty::S8 => format!("rt::d_i8({src}, cx)"),
            Ty::S16 => format!("rt::d_i16({src}, cx)"),
            Ty::S32 => format!("rt::d_i32({src}, cx)"),
            Ty::S64 => format!("rt::d_i64({src}, cx)"),
            Ty::F32 => format!("rt::d_f32({src}, cx)"),
            Ty::F64 => format!("rt::d_f64({src}, cx)"),
            Ty::Char => format!("rt::d_char({src}, cx)"),
            Ty::String => format!("rt::d_string({src}, cx)"),
            t if t.is_bytes() => format!("rt::d_bytes({src}, cx)"),
            Ty::List { elem } => format!(
                "rt::d_list({src}, cx, |v, cx| {})",
                self.dec(cur, elem, "v", false, d)
            ),
            Ty::Option { inner } => format!(
                "rt::d_option({src}, cx, |v, cx| {})",
                self.dec(cur, inner, "v", payload, d)
            ),
            Ty::Tuple { items } => {
                let parts: Vec<String> = items
                    .iter()
                    .enumerate()
                    .map(|(n, t)| {
                        format!(
                            "{{ cx.enter({}); let r = {}; cx.leave(); r? }}",
                            lit(&n.to_string()),
                            self.dec(cur, t, &format!("rt::item(t, {n})"), false, d)
                        )
                    })
                    .collect();
                let tuple = if parts.len() == 1 {
                    format!("({},)", parts.join(""))
                } else {
                    format!("({})", parts.join(", "))
                };
                format!(
                    "rt::d_tuple({src}, cx, {}).and_then(|t| {RES}::Ok({tuple}))",
                    items.len()
                )
            }
            Ty::Named { r#ref } => match self.plain_alias(r#ref) {
                Some(target) => self.dec(cur, target, src, payload, d),
                None => format!(
                    "<{} as rt::FromVal>::from_val({src}, cx)",
                    self.type_path(cur, r#ref)
                ),
            },
            Ty::Result { ok, err } => {
                let o = ok
                    .as_ref()
                    .map_or(format!("{{ let _ = v; {RES}::Ok(()) }}"), |t| {
                        self.dec(cur, t, "v", payload, d)
                    });
                let e = err
                    .as_ref()
                    .map_or(format!("{{ let _ = v; {RES}::Ok(()) }}"), |t| {
                        self.dec(cur, t, "v", false, d)
                    });
                format!(
                    "rt::d_result({src}, cx).and_then(|r| match r {{ {RES}::Ok(v) => {{ cx.enter(\"value\"); let r = {o}; cx.leave(); r.map({RES}::Ok) }} {RES}::Err(v) => {{ cx.enter(\"error\"); let r = {e}; cx.leave(); r.map({RES}::Err) }} }})"
                )
            }
            _ => format!(
                "{RES}::Err(cx.fail(\"type\", ::std::string::String::from(\"this type is not accepted from scripts\")))"
            ),
        }
    }

    /// An `rt::Val` expression encoding the reference expression `x` of type `ty`.
    // `cur` mirrors `dec` (type paths are emitted from the binding scope either way).
    #[allow(clippy::only_used_in_recursion)]
    pub(super) fn enc(&self, cur: &str, ty: &Ty, x: &str, payload: bool, depth: u32) -> String {
        if depth > 24 {
            return "rt::Val::Nil".into();
        }
        let d = depth.saturating_add(1);
        match ty {
            t if payload && t.is_bytes() => format!("({x}).clone()"),
            Ty::Bool => format!("rt::Val::Bool(*{x})"),
            Ty::U8 | Ty::U16 | Ty::U32 | Ty::S8 | Ty::S16 | Ty::S32 | Ty::F32 => {
                format!("rt::Val::Num(f64::from(*{x}))")
            }
            Ty::U64 | Ty::S64 => format!("rt::Val::Num(*{x} as f64)"),
            Ty::F64 => format!("rt::Val::Num(*{x})"),
            Ty::Char => format!("rt::Val::Str(({x}).to_string())"),
            Ty::String => format!("rt::Val::Str(({x}).clone())"),
            t if t.is_bytes() => format!("rt::Val::Bytes(({x}).clone())"),
            Ty::List { elem } => format!(
                "rt::e_list({x}, |v| {})",
                self.enc(cur, elem, "v", false, d)
            ),
            Ty::Option { inner } => format!(
                "rt::e_option({x}, |v| {})",
                self.enc(cur, inner, "v", payload, d)
            ),
            Ty::Tuple { items } => {
                let parts: Vec<String> = items
                    .iter()
                    .enumerate()
                    .map(|(n, t)| self.enc(cur, t, &format!("&({x}).{n}"), false, d))
                    .collect();
                format!("rt::Val::List(::std::vec![{}])", parts.join(", "))
            }
            Ty::Result { ok, err } => {
                let o = ok.as_ref().map_or("rt::Val::Nil".to_string(), |t| {
                    self.enc(cur, t, "v", payload, d)
                });
                let e = err.as_ref().map_or("rt::Val::Nil".to_string(), |t| {
                    self.enc(cur, t, "v", false, d)
                });
                format!(
                    "match {x} {{ {RES}::Ok(v) => rt::Val::map([(\"ok\", rt::Val::Bool(true)), (\"value\", {{ let _ = &v; {o} }})]), {RES}::Err(v) => rt::Val::map([(\"ok\", rt::Val::Bool(false)), (\"error\", {{ let _ = &v; {e} }})]) }}"
                )
            }
            Ty::Named { r#ref } => match self.plain_alias(r#ref) {
                Some(target) => self.enc(cur, target, x, payload, d),
                None => format!("rt::ToVal::to_val({x})"),
            },
            // A resource handle travels as its node-local representation; the glue turns it into the script's
            // object (`prelude.resource`), e.g. the live `pending-join` of `vn:connect/hooks#on-request` (J3).
            Ty::Own { .. } => format!("rt::ToVal::to_val({x})"),
            // `x` references a `&Handle` parameter.
            Ty::Borrow { .. } => format!("rt::ToVal::to_val(&**{x})"),
            _ => "rt::Val::Nil".into(),
        }
    }

    /// `rt::FromVal` and `rt::ToVal` for one named type (plain aliases convert inline instead).
    pub(super) fn conv_impls(&self, out: &mut String, i: &Interface, t: &TypeDef) {
        let name = names::rust_type(&t.name);
        let cur = i.path.as_str();
        let mut from: Vec<String> = Vec::new();
        let mut to: Vec<String> = Vec::new();
        match &t.kind {
            TypeKind::Alias { target } => {
                if !Self::is_newtype(t) {
                    return;
                }
                from.push(format!(
                    "{}.map({name})",
                    self.dec(cur, target, "v", false, 0)
                ));
                to.push(self.enc(cur, target, "&self.0", false, 0));
            }
            TypeKind::Record { fields } => {
                let known: Vec<String> =
                    fields.iter().map(|f| lit(&names::camel(&f.name))).collect();
                from.push(format!(
                    "let f = rt::d_record(v, cx, &[{}])?;",
                    known.join(", ")
                ));
                let mut inits = Vec::new();
                for f in fields {
                    inits.push(format!(
                        "{}: {{ cx.enter({}); let r = {}; cx.leave(); r? }},",
                        names::rust_ident(&f.name),
                        lit(&f.name),
                        self.dec(
                            cur,
                            &f.ty,
                            &format!("rt::field(f, {})", lit(&names::camel(&f.name))),
                            false,
                            0
                        )
                    ));
                }
                from.push(format!("{RES}::Ok({name} {{"));
                for l in inits {
                    from.push(format!("    {l}"));
                }
                from.push("})".into());
                to.push("let mut m = ::std::vec::Vec::new();".into());
                for f in fields {
                    to.push(format!(
                        "let v = {}; if !v.is_empty() {{ m.push((::std::string::String::from({}), v)); }}",
                        self.enc(cur, &f.ty, &format!("&self.{}", names::rust_ident(&f.name)), false, 0),
                        lit(&names::camel(&f.name))
                    ));
                }
                to.push("rt::Val::Map(m)".into());
            }
            TypeKind::Variant { cases } => {
                if cases.is_empty() {
                    from.push("let (tag, _) = rt::d_case(v, cx)?;".into());
                    from.push(format!("{RES}::Err(rt::unknown_case(cx, tag))"));
                    to.push("rt::Val::Nil".into());
                } else {
                    from.push("let (tag, val) = rt::d_case(v, cx)?;".into());
                    from.push("match tag {".into());
                    to.push("match self {".into());
                    for c in cases {
                        let case = names::rust_type(&c.name);
                        match &c.ty {
                            None => {
                                from.push(format!(
                                    "    {} => {RES}::Ok(Self::{case}),",
                                    lit(&c.name)
                                ));
                                to.push(format!(
                                    "    Self::{case} => rt::e_case({}, {OPT}::None),",
                                    lit(&c.name)
                                ));
                            }
                            Some(ct) => {
                                from.push(format!(
                                    "    {} => {{ cx.enter({}); let r = {}; cx.leave(); {RES}::Ok(Self::{case}(r?)) }}",
                                    lit(&c.name),
                                    lit(&c.name),
                                    self.dec(cur, ct, "val", false, 0)
                                ));
                                to.push(format!(
                                    "    Self::{case}(x) => rt::e_case({}, {OPT}::Some({})),",
                                    lit(&c.name),
                                    self.enc(cur, ct, "x", false, 0)
                                ));
                            }
                        }
                    }
                    from.push(format!(
                        "    other => {RES}::Err(rt::unknown_case(cx, other)),"
                    ));
                    from.push("}".into());
                    to.push("}".into());
                }
            }
            TypeKind::Enum { .. } => {
                from.push("let s = rt::d_enum(v, cx)?;".into());
                from.push("Self::parse(s).ok_or_else(|| rt::unknown_case(cx, s))".into());
                to.push("rt::Val::str(self.as_str())".into());
            }
            TypeKind::Flags { flags } => {
                let list: Vec<String> = flags.iter().map(|f| lit(&names::camel(&f.name))).collect();
                let bits = if flags.len() > 32 { "u64" } else { "u32" };
                from.push(format!(
                    "rt::d_flags(v, cx, &[{}]).map(|b| Self(b as {bits}))",
                    list.join(", ")
                ));
                to.push(format!(
                    "rt::e_flags(u64::from(self.0), &[{}])",
                    list.join(", ")
                ));
            }
            TypeKind::Resource { .. } => {
                from.push("rt::d_u32(v, cx).map(|rep| Self { rep })".into());
                to.push("rt::Val::Num(f64::from(self.rep))".into());
            }
        }
        let _ = writeln!(out, "    impl rt::FromVal for {name} {{");
        let _ = writeln!(
            out,
            "        fn from_val(v: &rt::Val, cx: &mut rt::Cx) -> {RES}<Self, rt::ValidationError> {{"
        );
        for l in from {
            let _ = writeln!(out, "            {l}");
        }
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    impl rt::ToVal for {name} {{");
        let _ = writeln!(out, "        fn to_val(&self) -> rt::Val {{");
        for l in to {
            let _ = writeln!(out, "            {l}");
        }
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
    }

    /// `impl<D: rt::Deliver> Dispatch for D`: typed deliveries through the runtime's registry.
    pub(super) fn deliver_impl(&self, out: &mut String, i: &Interface) {
        let cur = i.path.as_str();
        let _ = writeln!(
            out,
            "    /// Every [`rt::Deliver`] (the runtime's executor) delivers `{}` to the handlers scripts registered.",
            i.path
        );
        let _ = writeln!(out, "    impl<D: rt::Deliver + ?Sized> Dispatch for D {{");
        for f in &i.functions {
            let payload = payload_param(f);
            let mut params = vec!["&self".to_string()];
            let mut args = Vec::new();
            for p in &f.params {
                let is_payload = payload == Some(p.name.as_str());
                params.push(format!(
                    "{}: {}",
                    names::rust_ident(&p.name),
                    self.ty_p(cur, &p.ty, is_payload)
                ));
                args.push(self.enc(
                    cur,
                    &p.ty,
                    &format!("&{}", names::rust_ident(&p.name)),
                    is_payload,
                    0,
                ));
            }
            let key = fn_key(i, f);
            let call_args = format!("::std::vec![{}]", args.join(", "));
            match &f.result {
                None if !f.is_async => {
                    let _ = writeln!(
                        out,
                        "        fn {}({}) {{",
                        names::rust_ident(&f.name),
                        params.join(", ")
                    );
                    let _ = writeln!(
                        out,
                        "            let _ = rt::Deliver::deliver(self, {}, {call_args});",
                        lit(&key)
                    );
                    let _ = writeln!(out, "        }}");
                }
                r => {
                    let rty = r
                        .as_ref()
                        .map_or("()".to_string(), |t| self.ty_p(cur, t, payload_result(f)));
                    let decode = r.as_ref().map_or(
                        "{ let _ = v; ::core::result::Result::Ok(()) }".to_string(),
                        |t| self.dec(cur, t, "&v", payload_result(f), 0),
                    );
                    if f.is_async {
                        let _ = writeln!(
                            out,
                            "        fn {}({}) -> rt::HostFuture<{OPT}<{rty}>> {{",
                            names::rust_ident(&f.name),
                            params.join(", ")
                        );
                        let _ = writeln!(
                            out,
                            "            let fut = rt::Deliver::deliver_async(self, {}, {call_args});",
                            lit(&key)
                        );
                        let _ = writeln!(out, "            ::std::boxed::Box::pin(async move {{");
                        let _ = writeln!(out, "                let v = fut.await?;");
                        let _ = writeln!(
                            out,
                            "                let mut cx = rt::Cx::new({}, false);",
                            lit(&key)
                        );
                        let _ = writeln!(out, "                let cx = &mut cx;");
                        let _ = writeln!(out, "                ({decode}).ok()");
                        let _ = writeln!(out, "            }})");
                        let _ = writeln!(out, "        }}");
                    } else {
                        let _ = writeln!(
                            out,
                            "        fn {}({}) -> {OPT}<{rty}> {{",
                            names::rust_ident(&f.name),
                            params.join(", ")
                        );
                        let _ = writeln!(
                            out,
                            "            let v = rt::Deliver::deliver(self, {}, {call_args})?;",
                            lit(&key)
                        );
                        let _ = writeln!(
                            out,
                            "            let mut cx = rt::Cx::new({}, false);",
                            lit(&key)
                        );
                        let _ = writeln!(out, "            let cx = &mut cx;");
                        let _ = writeln!(out, "            ({decode}).ok()");
                        let _ = writeln!(out, "        }}");
                    }
                }
            }
        }
        let _ = writeln!(out, "    }}");
    }

    /// The field name of an interface in `bind::Hosts`.
    pub(super) fn hosts_field(i: &Interface) -> String {
        let (pkg, iface) = i.path.split_once('/').unwrap_or((i.path.as_str(), ""));
        let short = pkg.split_once(':').map_or(pkg, |(_, s)| s);
        names::rust_ident(&format!("{short}-{iface}"))
    }

    /// The `bind::call` arm of one host function.
    fn call_arm(&self, out: &mut String, p: &Package, i: &Interface, f: &Function, modpath: &str) {
        let key = fn_key(i, f);
        let field = Self::hosts_field(i);
        let cur = BIND_SCOPE;
        let payload = payload_param(f);
        let _ = writeln!(out, "        {} => {{", lit(&key));
        let _ = writeln!(
            out,
            "            let h = hosts.{field}.as_ref().ok_or(rt::CallError::Unavailable({}))?;",
            lit(&i.path)
        );
        let mut names_ = Vec::new();
        for (n, prm) in f.params.iter().enumerate() {
            let is_payload = payload == Some(prm.name.as_str());
            let var = format!("a{n}");
            let _ = writeln!(
                out,
                "            cx.enter({}); let {var} = {}; cx.leave(); let {var} = {var}?;",
                lit(&prm.name),
                self.dec(cur, &prm.ty, &format!("rt::item(args, {n})"), is_payload, 0)
            );
            names_.push(var);
        }
        if self.has_arg_validator(i, f) {
            let refs: Vec<String> = names_.iter().map(|v| format!("&{v}")).collect();
            let mut all = vec!["cx".to_string()];
            all.extend(refs);
            let _ = writeln!(
                out,
                "            {modpath}::{}({})?;",
                names::rust_ident(&format!("validate_{}_args", names::snake(&f.name))),
                all.join(", ")
            );
        }
        let mut call = vec!["ctx".to_string()];
        call.extend(names_.iter().cloned());
        let invoke = format!("h.{}({})", names::rust_ident(&f.name), call.join(", "));
        let pres = payload_result(f);
        let encode_result = |val: &str| -> String {
            match &f.result {
                None => "rt::Val::Nil".to_string(),
                Some(t) => self.enc(cur, t, val, pres, 0),
            }
        };
        match (&f.result, f.is_async) {
            (Some(Ty::Result { ok, err }), is_async) => {
                let o = ok.as_ref().map_or("rt::Val::Nil".to_string(), |t| {
                    self.enc(cur, t, "&v", pres, 0)
                });
                let e = err.as_ref().map_or("rt::Val::Nil".to_string(), |t| {
                    self.enc(cur, t, "&e", false, 0)
                });
                let conv = format!(
                    "match r {{ {RES}::Ok(v) => {{ let _ = &v; {RES}::Ok({o}) }} {RES}::Err(e) => {{ let _ = &e; {RES}::Err({e}) }} }}"
                );
                if is_async {
                    let _ = writeln!(out, "            let fut = {invoke};");
                    let _ = writeln!(
                        out,
                        "            {RES}::Ok(rt::Reply::Pending(::std::boxed::Box::pin(async move {{ let r = fut.await; {conv} }})))"
                    );
                } else {
                    let _ = writeln!(out, "            let r = {invoke};");
                    let _ = writeln!(out, "            {RES}::Ok(rt::Reply::Result({conv}))");
                }
            }
            (_, true) => {
                let _ = writeln!(out, "            let fut = {invoke};");
                let enc = encode_result("&v");
                let _ = writeln!(
                    out,
                    "            {RES}::Ok(rt::Reply::Pending(::std::boxed::Box::pin(async move {{ let v = fut.await; let _ = &v; {RES}::Ok({enc}) }})))"
                );
            }
            (_, false) => {
                let _ = writeln!(out, "            let v = {invoke};");
                let enc = encode_result("&v");
                let _ = writeln!(out, "            let _ = &v;");
                let _ = writeln!(out, "            {RES}::Ok(rt::Reply::Value({enc}))");
            }
        }
        let _ = writeln!(out, "        }}");
        let _ = p;
    }

    /// The `bind::register` arm of one registration function.
    fn register_arm(&self, out: &mut String, i: &Interface, f: &Function, modpath: &str) {
        let key = fn_key(i, f);
        let cur = BIND_SCOPE;
        let target = handler_key(i, f).unwrap_or_default();
        let handler_param = f.handler().map(|(p, _, _)| p.to_string());
        let _ = writeln!(out, "        {} => {{", lit(&key));
        let mut vars = Vec::new();
        let mut handler_var = "0u32".to_string();
        let mut rest = Vec::new();
        for (n, prm) in f.params.iter().enumerate() {
            let var = format!("a{n}");
            let _ = writeln!(
                out,
                "            cx.enter({}); let {var} = {}; cx.leave(); let {var} = {var}?;",
                lit(&prm.name),
                self.dec(cur, &prm.ty, &format!("rt::item(args, {n})"), false, 0)
            );
            let is_handler = handler_param.as_deref() == Some(prm.name.as_str())
                || matches!(&prm.ty, Ty::Named { r#ref } if r#ref.name == "handler");
            if is_handler {
                handler_var = var.clone();
            } else {
                rest.push(format!(
                    "({}, {})",
                    lit(&prm.name),
                    self.enc(cur, &prm.ty, &format!("&{var}"), false, 0)
                ));
            }
            vars.push(var);
        }
        if self.has_arg_validator(i, f) {
            let mut all = vec!["cx".to_string()];
            all.extend(vars.iter().map(|v| format!("&{v}")));
            let _ = writeln!(
                out,
                "            {modpath}::{}({})?;",
                names::rust_ident(&format!("validate_{}_args", names::snake(&f.name))),
                all.join(", ")
            );
        }
        let _ = writeln!(out, "            {RES}::Ok(rt::Registration {{");
        let _ = writeln!(out, "                key: {},", lit(&key));
        let _ = writeln!(out, "                target: {},", lit(&target));
        let _ = writeln!(
            out,
            "                hook: {},",
            f.tags
                .value("hook")
                .map_or(format!("{OPT}::None"), |h| format!(
                    "{OPT}::Some({})",
                    lit(h)
                ))
        );
        let _ = writeln!(out, "                handler: {handler_var},");
        let _ = writeln!(
            out,
            "                args: ::std::vec![{}],",
            rest.join(", ")
        );
        let _ = writeln!(out, "            }})");
        let _ = writeln!(out, "        }}");
    }

    /// True if `validate_<fn>_args` was generated for `f`.
    pub(super) fn has_arg_validator(&self, i: &Interface, f: &Function) -> bool {
        let mut var = 0u32;
        f.params.iter().any(|p| {
            let mut lines = Vec::new();
            self.checks(
                &super::rust::Place::Ref(names::rust_ident(&p.name)),
                &p.ty,
                &p.tags,
                (false, false),
                &mut var,
                0,
                &mut lines,
            );
            let _ = i;
            !lines.is_empty()
        })
    }
}

/// One host-function row of `bind::FUNCTIONS`.
struct Row {
    key: String,
    iface: String,
    hook: Option<String>,
    target: Option<String>,
    registration: bool,
    returns_result: bool,
    is_async: bool,
    errors_as_values: bool,
}

/// The `bind` module of `vn_api.rs`: `Hosts`, `FUNCTIONS`, `call`, `register`.
pub(super) fn bind_module(gens: &[Gen<'_>]) -> String {
    let mut out = String::new();
    let mut fields: Vec<(String, String, String)> = Vec::new(); // (field, iface path, trait path)
    let mut rows: Vec<Row> = Vec::new();
    let mut call_arms = String::new();
    let mut reg_arms = String::new();
    for g in gens {
        let pmod = super::rust::pkg_mod(g.pkg);
        for i in &g.pkg.interfaces {
            if Gen::trait_kinds(i).first().copied() != Some("Host") {
                continue;
            }
            let modpath = format!("super::{pmod}::{}", names::rust_mod(&i.name));
            let host_fns: Vec<&Function> =
                i.functions.iter().filter(|f| !is_registration(f)).collect();
            if !host_fns.is_empty() {
                fields.push((
                    Gen::hosts_field(i),
                    i.path.clone(),
                    format!("{modpath}::Host"),
                ));
            }
            for f in &i.functions {
                rows.push(Row {
                    key: fn_key(i, f),
                    iface: i.path.clone(),
                    hook: f.tags.value("hook").map(str::to_owned),
                    target: is_registration(f).then(|| handler_key(i, f)).flatten(),
                    registration: is_registration(f),
                    returns_result: f.returns_result(),
                    is_async: f.is_async,
                    errors_as_values: f.errors_as_values(),
                });
                if is_registration(f) {
                    g.register_arm(&mut reg_arms, i, f, &modpath);
                } else {
                    g.call_arm(&mut call_arms, g.pkg, i, f, &modpath);
                }
            }
        }
    }
    let w = &mut out;
    let _ = writeln!(
        w,
        "/// The VM-independent script binding (ADR-0006 §5): typed host calls and registrations."
    );
    let _ = writeln!(w, "///");
    let _ = writeln!(
        w,
        "/// A runtime marshals a VM's arguments into [`rt::Val`]s and calls [`call`] (host functions) or"
    );
    let _ = writeln!(
        w,
        "/// [`register`] (functions taking a `handler`); both decode every argument against the IDL type,"
    );
    let _ = writeln!(
        w,
        "/// run the generated `validate_*_args` checks, and only then reach a [`Hosts`] entry."
    );
    let _ = writeln!(w, "pub mod bind {{");
    let _ = writeln!(w, "    use super::support as rt;");
    let _ = writeln!(w);
    let _ = writeln!(w, "    /// One host function of the API.");
    let _ = writeln!(w, "    #[derive(Clone, Copy, Debug, PartialEq, Eq)]");
    let _ = writeln!(w, "    pub struct FnRow {{");
    let _ = writeln!(
        w,
        "        /// `iface#fn`, the host-table key of the Luau glue."
    );
    let _ = writeln!(w, "        pub key: &'static str,");
    let _ = writeln!(w, "        /// The interface path (`package/interface`).");
    let _ = writeln!(w, "        pub iface: &'static str,");
    let _ = writeln!(
        w,
        "        /// The C§5.5 hook name a registration folds into `on(name, fn)`."
    );
    let _ = writeln!(w, "        pub hook: {OPT}<&'static str>,");
    let _ = writeln!(
        w,
        "        /// The dispatch function (`iface#fn`) that delivers to a registration's handler."
    );
    let _ = writeln!(w, "        pub target: {OPT}<&'static str>,");
    let _ = writeln!(
        w,
        "        /// It takes a `handler`: [`register`], not [`call`]."
    );
    let _ = writeln!(w, "        pub registration: bool,");
    let _ = writeln!(
        w,
        "        /// It returns `result<T, E>`: the glue expects `(ok, value_or_error)`."
    );
    let _ = writeln!(w, "        pub returns_result: bool,");
    let _ = writeln!(
        w,
        "        /// `async func`: [`call`] returns [`rt::Reply::Pending`]."
    );
    let _ = writeln!(w, "        pub is_async: bool,");
    let _ = writeln!(w, "        /// `@vn errors=value`.");
    let _ = writeln!(w, "        pub errors_as_values: bool,");
    let _ = writeln!(w, "    }}");
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "    /// Every function of every host (`import`) interface, in declaration order."
    );
    let _ = writeln!(w, "    pub const FUNCTIONS: &[FnRow] = &[");
    for r in &rows {
        let _ = writeln!(
            w,
            "        FnRow {{ key: {}, iface: {}, hook: {}, target: {}, registration: {}, returns_result: {}, is_async: {}, errors_as_values: {} }},",
            lit(&r.key),
            lit(&r.iface),
            r.hook
                .as_deref()
                .map_or(format!("{OPT}::None"), |h| format!(
                    "{OPT}::Some({})",
                    lit(h)
                )),
            r.target
                .as_deref()
                .map_or(format!("{OPT}::None"), |t| format!(
                    "{OPT}::Some({})",
                    lit(t)
                )),
            r.registration,
            r.returns_result,
            r.is_async,
            r.errors_as_values
        );
    }
    let _ = writeln!(w, "    ];");
    let _ = writeln!(w);
    let _ = writeln!(w, "    /// The row of `key`.");
    let _ = writeln!(
        w,
        "    pub fn function(key: &str) -> {OPT}<&'static FnRow> {{"
    );
    let _ = writeln!(w, "        FUNCTIONS.iter().find(|r| r.key == key)");
    let _ = writeln!(w, "    }}");
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "    /// The hosts an embedding provides, one per host interface (`None`: not provided, so the"
    );
    let _ = writeln!(
        w,
        "    /// interface's functions are absent from the scripts' modules). `Ctx` is the runtime's"
    );
    let _ = writeln!(
        w,
        "    /// caller context (`vn_runtime_core::host::CallerContext`)."
    );
    let _ = writeln!(w, "    pub struct Hosts<Ctx: ?Sized + 'static> {{");
    for (f, path, tr) in &fields {
        let _ = writeln!(w, "        /// `{path}`.");
        let _ = writeln!(w, "        pub {f}: {OPT}<::std::rc::Rc<dyn {tr}<Ctx>>>,");
    }
    let _ = writeln!(w, "    }}");
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "    impl<Ctx: ?Sized + 'static> ::core::default::Default for Hosts<Ctx> {{"
    );
    let _ = writeln!(w, "        fn default() -> Self {{");
    let _ = writeln!(w, "            Hosts {{");
    for (f, _, _) in &fields {
        let _ = writeln!(w, "                {f}: {OPT}::None,");
    }
    let _ = writeln!(w, "            }}");
    let _ = writeln!(w, "        }}");
    let _ = writeln!(w, "    }}");
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "    impl<Ctx: ?Sized + 'static> ::core::clone::Clone for Hosts<Ctx> {{"
    );
    let _ = writeln!(w, "        fn clone(&self) -> Self {{");
    let _ = writeln!(w, "            Hosts {{");
    for (f, _, _) in &fields {
        let _ = writeln!(w, "                {f}: self.{f}.clone(),");
    }
    let _ = writeln!(w, "            }}");
    let _ = writeln!(w, "        }}");
    let _ = writeln!(w, "    }}");
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "    impl<Ctx: ?Sized + 'static> ::core::fmt::Debug for Hosts<Ctx> {{"
    );
    let _ = writeln!(
        w,
        "        fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {{"
    );
    let _ = writeln!(
        w,
        "            let provided: ::std::vec::Vec<&str> = PROVIDED.iter().filter(|i| self.provides(i)).copied().collect();"
    );
    let _ = writeln!(
        w,
        "            f.debug_struct(\"Hosts\").field(\"provided\", &provided).finish()"
    );
    let _ = writeln!(w, "        }}");
    let _ = writeln!(w, "    }}");
    let _ = writeln!(w);
    let _ = writeln!(w, "    /// Every interface [`Hosts`] has a field for.");
    let _ = writeln!(w, "    pub const PROVIDED: &[&str] = &[");
    for (_, path, _) in &fields {
        let _ = writeln!(w, "        {},", lit(path));
    }
    let _ = writeln!(w, "    ];");
    let _ = writeln!(w);
    let _ = writeln!(w, "    impl<Ctx: ?Sized + 'static> Hosts<Ctx> {{");
    let _ = writeln!(w, "        /// Whether interface `iface` has a host.");
    let _ = writeln!(w, "        pub fn provides(&self, iface: &str) -> bool {{");
    let _ = writeln!(w, "            match iface {{");
    for (f, path, _) in &fields {
        let _ = writeln!(w, "                {} => self.{f}.is_some(),", lit(path));
    }
    let _ = writeln!(w, "                _ => false,");
    let _ = writeln!(w, "            }}");
    let _ = writeln!(w, "        }}");
    let _ = writeln!(
        w,
        "        /// Removes the host of `iface` (the runtime filters ungranted interfaces this way)."
    );
    let _ = writeln!(w, "        pub fn withdraw(&mut self, iface: &str) {{");
    let _ = writeln!(w, "            match iface {{");
    for (f, path, _) in &fields {
        let _ = writeln!(
            w,
            "                {} => self.{f} = {OPT}::None,",
            lit(path)
        );
    }
    let _ = writeln!(w, "                _ => {{}}");
    let _ = writeln!(w, "            }}");
    let _ = writeln!(w, "        }}");
    let _ = writeln!(w, "    }}");
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "    /// Calls host function `key` with the script's arguments: decodes each against its IDL type,"
    );
    let _ = writeln!(
        w,
        "    /// runs the generated validators (ADR-0006 §8), then calls the typed host."
    );
    let _ = writeln!(w, "    pub fn call<Ctx: ?Sized + 'static>(");
    let _ = writeln!(w, "        hosts: &Hosts<Ctx>,");
    let _ = writeln!(w, "        ctx: &Ctx,");
    let _ = writeln!(w, "        key: &str,");
    let _ = writeln!(w, "        args: &[rt::Val],");
    let _ = writeln!(w, "    ) -> {RES}<rt::Reply, rt::CallError> {{");
    let _ = writeln!(w, "        let mut root = rt::Cx::new(key, false);");
    let _ = writeln!(w, "        let cx = &mut root;");
    let _ = writeln!(w, "        match key {{");
    w.push_str(&super::rust::indent_block(&call_arms, ""));
    let _ = writeln!(
        w,
        "            _ if function(key).is_some_and(|r| r.registration) => {RES}::Err(rt::CallError::Registration),"
    );
    let _ = writeln!(
        w,
        "            _ => {RES}::Err(rt::CallError::Unknown(::std::string::String::from(key))),"
    );
    let _ = writeln!(w, "        }}");
    let _ = writeln!(w, "    }}");
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "    /// Decodes and validates a registration (a function taking a `handler`)."
    );
    let _ = writeln!(
        w,
        "    pub fn register(key: &str, args: &[rt::Val]) -> {RES}<rt::Registration, rt::CallError> {{"
    );
    let _ = writeln!(w, "        let mut root = rt::Cx::new(key, false);");
    let _ = writeln!(w, "        let cx = &mut root;");
    let _ = writeln!(w, "        match key {{");
    w.push_str(&super::rust::indent_block(&reg_arms, ""));
    let _ = writeln!(
        w,
        "            _ => {RES}::Err(rt::CallError::Unknown(::std::string::String::from(key))),"
    );
    let _ = writeln!(w, "        }}");
    let _ = writeln!(w, "    }}");
    let _ = writeln!(w, "}}");
    let _ = doc_lines;
    let _ = effective;
    out
}
