// SPDX-License-Identifier: MIT OR Apache-2.0
//! Rust bindings for plugins (`vn-plugin-sdk`, ADR-0006 §5 M3): one module per interface with the types and their
//! canonical codec (`rt::Wire`), one trait per service (each method takes the owned caller context, the decoded
//! arguments and a `rt::Reply` that completes the call once, now or later, from any thread), the dispatcher that
//! decodes arguments in table order, and typed host calls for host resources (`pending-join.defer`, ...).
//!
//! `rt_path` is the path of the SDK runtime module as seen from the generated file: `crate::rt` inside the SDK,
//! `::vn_plugin_sdk::rt` in a plugin crate.

use std::fmt::Write as _;

use super::{ABI_MAJOR, ABI_MINOR, Unit, interface_hash};
use crate::IdlError;
use crate::codegen::model::{doc_lines, header_lines};
use crate::ir::{Api, FnKind, Function, Interface, Ty, TypeDef, TypeKind, TypeRef};
use crate::names;

/// The module name of an interface in the generated file: own interfaces by name, others prefixed `dep_`.
fn module_of(unit: &Unit<'_>, iface: &str) -> String {
    if unit.is_own(iface) {
        let name = iface.rsplit_once('/').map_or(iface, |(_, n)| n);
        names::rust_mod(name)
    } else {
        format!("dep_{}", names::snake(iface))
    }
}

fn type_name(t: &TypeDef) -> String {
    names::rust_type(&t.name)
}

/// The Rust type of `ty` as written inside module `here`.
fn rty(unit: &Unit<'_>, here: &str, ty: &Ty) -> String {
    rty_with(ty, &|r| named(unit, here, r))
}

/// The Rust type of `ty` with absolute paths below `base` (`my_plugin::bindings`), for code outside the module.
pub fn abs_type(unit: &Unit<'_>, base: &str, ty: &Ty) -> String {
    rty_with(ty, &|r| {
        format!(
            "{base}::{}::{}",
            module_of(unit, &r.iface),
            names::rust_type(&r.name)
        )
    })
}

fn rty_with(ty: &Ty, named: &dyn Fn(&TypeRef) -> String) -> String {
    let rty = |_: (), t: &Ty| rty_with(t, named);
    match ty {
        Ty::Bool => "bool".into(),
        Ty::U8 => "u8".into(),
        Ty::U16 => "u16".into(),
        Ty::U32 => "u32".into(),
        Ty::U64 => "u64".into(),
        Ty::S8 => "i8".into(),
        Ty::S16 => "i16".into(),
        Ty::S32 => "i32".into(),
        Ty::S64 => "i64".into(),
        Ty::F32 => "f32".into(),
        Ty::F64 => "f64".into(),
        Ty::Char => "char".into(),
        Ty::String => "::std::string::String".into(),
        Ty::List { elem } => format!("::std::vec::Vec<{}>", rty((), elem)),
        Ty::Option { inner } => format!("::core::option::Option<{}>", rty((), inner)),
        Ty::Result { ok, err } => {
            let o = ok.as_ref().map_or("()".to_string(), |t| rty((), t));
            let e = err.as_ref().map_or("()".to_string(), |t| rty((), t));
            format!("::core::result::Result<{o}, {e}>")
        }
        Ty::Tuple { items } => {
            let mut s = String::from("(");
            for t in items {
                s.push_str(&rty((), t));
                s.push_str(", ");
            }
            s.push(')');
            s
        }
        Ty::Named { r#ref } | Ty::Own { r#ref } | Ty::Borrow { r#ref } => named(r#ref),
        Ty::Unsupported { what } => format!("compile_error!(\"unsupported {what}\")"),
    }
}

fn named(unit: &Unit<'_>, here: &str, r: &TypeRef) -> String {
    let m = module_of(unit, &r.iface);
    let n = names::rust_type(&r.name);
    if m == here {
        n
    } else {
        format!("super::{m}::{n}")
    }
}

/// The Rust module of one generated unit.
pub fn module(unit: &Unit<'_>, api: &Api, rt_path: &str) -> Result<String, IdlError> {
    let mut o = String::new();
    for l in header_lines(&format!(
        "Plugin bindings of `{}` for vn-plugin-sdk (plugin ABI {ABI_MAJOR}.{ABI_MINOR}).",
        unit.package
    )) {
        let _ = writeln!(o, "// {l}");
    }
    let _ = writeln!(
        o,
        "//! Plugin bindings of `{}{}` (ADR-0006 §5 M3, contracts §5.3 P8): types with the canonical codec,",
        unit.package,
        unit.version
            .as_deref()
            .map(|v| format!("@{v}"))
            .unwrap_or_default()
    );
    let _ = writeln!(
        o,
        "//! one trait per service, its dispatcher and typed host calls. Mount with `#[path = \"...\"] mod ...;`."
    );
    let _ = writeln!(
        o,
        "#![allow(dead_code, unused_imports, unused_mut, unused_variables, non_camel_case_types, missing_docs)]"
    );
    let _ = writeln!(
        o,
        "#![allow(clippy::all, clippy::pedantic, clippy::nursery, clippy::arithmetic_side_effects)]"
    );
    let _ = writeln!(o);
    let _ = writeln!(o, "/// The package.");
    let _ = writeln!(
        o,
        "pub const PACKAGE: &str = {};",
        names::quote(&unit.package)
    );
    let _ = writeln!(
        o,
        "/// The package version.\npub const VERSION: &str = {};",
        names::quote(unit.version.as_deref().unwrap_or(""))
    );

    for iface in unit.type_ifaces() {
        let here = module_of(unit, &iface.path);
        let _ = writeln!(o);
        for l in doc_lines(&iface.docs) {
            let _ = writeln!(o, "/// {l}");
        }
        if !iface.docs.is_empty() {
            let _ = writeln!(o, "///");
        }
        let _ = writeln!(o, "/// `{}`.", iface.path);
        let _ = writeln!(o, "pub mod {here} {{");
        let _ = writeln!(o, "    use {rt_path} as rt;");
        let _ = writeln!(o);
        let _ = writeln!(o, "    /// The interface path.");
        let _ = writeln!(
            o,
            "    pub const IFACE: &str = {};",
            names::quote(&iface.path)
        );
        for (_, t) in unit.types.iter().filter(|(i, _)| i.path == iface.path) {
            type_def(&mut o, unit, &here, iface, t);
        }
        if unit.services.iter().any(|s| s.path == iface.path) {
            service(&mut o, unit, api, &here, iface)?;
        }
        let _ = writeln!(o, "}}");
    }
    Ok(o)
}

fn docs(o: &mut String, indent: &str, text: &str) {
    for l in doc_lines(text) {
        if l.is_empty() {
            let _ = writeln!(o, "{indent}///");
        } else {
            let _ = writeln!(o, "{indent}/// {l}");
        }
    }
}

fn type_def(o: &mut String, unit: &Unit<'_>, here: &str, iface: &Interface, t: &TypeDef) {
    let name = type_name(t);
    let _ = writeln!(o);
    docs(o, "    ", &t.docs);
    let _ = writeln!(
        o,
        "    /// `{}.{}` ({}).",
        iface.path,
        t.name,
        t.kind.word()
    );
    match &t.kind {
        TypeKind::Alias { target } => {
            let _ = writeln!(o, "    pub type {name} = {};", rty(unit, here, target));
        }
        TypeKind::Record { fields } => {
            let _ = writeln!(o, "    #[derive(Clone, Debug, PartialEq)]");
            let _ = writeln!(o, "    pub struct {name} {{");
            for f in fields {
                docs(o, "        ", &f.docs);
                let _ = writeln!(
                    o,
                    "        pub {}: {},",
                    names::rust_ident(&f.name),
                    rty(unit, here, &f.ty)
                );
            }
            let _ = writeln!(o, "    }}");
            let _ = writeln!(o, "    impl rt::Wire for {name} {{");
            let mins: Vec<String> = fields
                .iter()
                .map(|f| format!("<{} as rt::Wire>::MIN", rty(unit, here, &f.ty)))
                .collect();
            let _ = writeln!(
                o,
                "        const MIN: usize = rt::min_sum(&[{}]);",
                mins.join(", ")
            );
            let _ = writeln!(o, "        fn encode(&self, w: &mut rt::Writer) {{");
            for f in fields {
                let _ = writeln!(
                    o,
                    "            rt::Wire::encode(&self.{}, w);",
                    names::rust_ident(&f.name)
                );
            }
            let _ = writeln!(o, "        }}");
            let _ = writeln!(
                o,
                "        fn decode(r: &mut rt::Reader<'_>) -> ::core::result::Result<Self, rt::WireError> {{"
            );
            let _ = writeln!(o, "            ::core::result::Result::Ok({name} {{");
            for f in fields {
                let _ = writeln!(
                    o,
                    "                {}: rt::Wire::decode(r)?,",
                    names::rust_ident(&f.name)
                );
            }
            let _ = writeln!(o, "            }})");
            let _ = writeln!(o, "        }}");
            let _ = writeln!(o, "    }}");
        }
        TypeKind::Variant { cases } => {
            let _ = writeln!(o, "    #[derive(Clone, Debug, PartialEq)]");
            let _ = writeln!(o, "    pub enum {name} {{");
            for c in cases {
                docs(o, "        ", &c.docs);
                match &c.ty {
                    Some(ty) => {
                        let _ = writeln!(
                            o,
                            "        {}({}),",
                            names::rust_type(&c.name),
                            rty(unit, here, ty)
                        );
                    }
                    None => {
                        let _ = writeln!(o, "        {},", names::rust_type(&c.name));
                    }
                }
            }
            let _ = writeln!(o, "    }}");
            let _ = writeln!(o, "    impl rt::Wire for {name} {{");
            let _ = writeln!(o, "        const MIN: usize = 4;");
            let _ = writeln!(o, "        fn encode(&self, w: &mut rt::Writer) {{");
            let _ = writeln!(o, "            match self {{");
            for (n, c) in cases.iter().enumerate() {
                let cn = names::rust_type(&c.name);
                if c.ty.is_some() {
                    let _ = writeln!(
                        o,
                        "                Self::{cn}(v) => {{ w.u32({n}); rt::Wire::encode(v, w); }}"
                    );
                } else {
                    let _ = writeln!(o, "                Self::{cn} => w.u32({n}),");
                }
            }
            let _ = writeln!(o, "            }}");
            let _ = writeln!(o, "        }}");
            let _ = writeln!(
                o,
                "        fn decode(r: &mut rt::Reader<'_>) -> ::core::result::Result<Self, rt::WireError> {{"
            );
            let _ = writeln!(o, "            match r.tag32({})? {{", cases.len());
            for (n, c) in cases.iter().enumerate() {
                let cn = names::rust_type(&c.name);
                if c.ty.is_some() {
                    let _ = writeln!(
                        o,
                        "                {n} => ::core::result::Result::Ok(Self::{cn}(rt::Wire::decode(r)?)),"
                    );
                } else {
                    let _ = writeln!(
                        o,
                        "                {n} => ::core::result::Result::Ok(Self::{cn}),"
                    );
                }
            }
            let _ = writeln!(
                o,
                "                _ => ::core::result::Result::Err(rt::WireError::BadTag),"
            );
            let _ = writeln!(o, "            }}");
            let _ = writeln!(o, "        }}");
            let _ = writeln!(o, "    }}");
        }
        TypeKind::Enum { cases } => {
            let _ = writeln!(
                o,
                "    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]"
            );
            let _ = writeln!(o, "    pub enum {name} {{");
            for c in cases {
                docs(o, "        ", &c.docs);
                let _ = writeln!(o, "        {},", names::rust_type(&c.name));
            }
            let _ = writeln!(o, "    }}");
            let _ = writeln!(o, "    impl {name} {{");
            let _ = writeln!(
                o,
                "        /// Every case in declaration order (the wire value is the position)."
            );
            let list: Vec<String> = cases
                .iter()
                .map(|c| format!("Self::{}", names::rust_type(&c.name)))
                .collect();
            let _ = writeln!(
                o,
                "        pub const CASES: &'static [Self] = &[{}];",
                list.join(", ")
            );
            let _ = writeln!(o, "        /// The WIT case name.");
            let _ = writeln!(o, "        pub fn as_str(&self) -> &'static str {{");
            let _ = writeln!(o, "            match self {{");
            for c in cases {
                let _ = writeln!(
                    o,
                    "                Self::{} => {},",
                    names::rust_type(&c.name),
                    names::quote(&c.name)
                );
            }
            let _ = writeln!(o, "            }}");
            let _ = writeln!(o, "        }}");
            let _ = writeln!(o, "    }}");
            let _ = writeln!(o, "    impl rt::Wire for {name} {{");
            let _ = writeln!(o, "        const MIN: usize = 4;");
            let _ = writeln!(o, "        fn encode(&self, w: &mut rt::Writer) {{");
            let _ = writeln!(o, "            w.u32(*self as u32);");
            let _ = writeln!(o, "        }}");
            let _ = writeln!(
                o,
                "        fn decode(r: &mut rt::Reader<'_>) -> ::core::result::Result<Self, rt::WireError> {{"
            );
            let _ = writeln!(o, "            let t = r.tag32({})?;", cases.len());
            let _ = writeln!(
                o,
                "            Self::CASES.get(t as usize).copied().ok_or(rt::WireError::BadTag)"
            );
            let _ = writeln!(o, "        }}");
            let _ = writeln!(o, "    }}");
        }
        TypeKind::Flags { flags } => {
            let _ = writeln!(
                o,
                "    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]"
            );
            let _ = writeln!(o, "    pub struct {name}(pub u64);");
            let _ = writeln!(o, "    impl {name} {{");
            let mut all: u64 = 0;
            for (n, f) in flags.iter().enumerate().take(64) {
                docs(o, "        ", &f.docs);
                let _ = writeln!(
                    o,
                    "        pub const {}: {name} = {name}(1u64 << {n});",
                    names::screaming(&f.name)
                );
                all |= 1u64 << n;
            }
            let _ = writeln!(o, "        /// Every defined bit.");
            let _ = writeln!(o, "        pub const ALL: u64 = {all:#x};");
            let _ = writeln!(o, "        /// True if every bit of `other` is set.");
            let _ = writeln!(
                o,
                "        pub fn contains(self, other: {name}) -> bool {{ self.0 & other.0 == other.0 }}"
            );
            let _ = writeln!(o, "    }}");
            let _ = writeln!(o, "    impl rt::Wire for {name} {{");
            let _ = writeln!(o, "        const MIN: usize = 8;");
            let _ = writeln!(
                o,
                "        fn encode(&self, w: &mut rt::Writer) {{ w.u64(self.0); }}"
            );
            let _ = writeln!(
                o,
                "        fn decode(r: &mut rt::Reader<'_>) -> ::core::result::Result<Self, rt::WireError> {{"
            );
            let _ = writeln!(o, "            let v = r.u64()?;");
            let _ = writeln!(
                o,
                "            if v & !Self::ALL != 0 {{ ::core::result::Result::Err(rt::WireError::BadTag) }} else {{ ::core::result::Result::Ok({name}(v)) }}"
            );
            let _ = writeln!(o, "        }}");
            let _ = writeln!(o, "    }}");
        }
        TypeKind::Resource { methods } => {
            let _ = writeln!(o, "    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]");
            let _ = writeln!(o, "    pub struct {name}(pub rt::Handle);");
            let _ = writeln!(o, "    impl rt::Wire for {name} {{");
            let _ = writeln!(o, "        const MIN: usize = 4;");
            let _ = writeln!(
                o,
                "        fn encode(&self, w: &mut rt::Writer) {{ rt::Wire::encode(&self.0, w); }}"
            );
            let _ = writeln!(
                o,
                "        fn decode(r: &mut rt::Reader<'_>) -> ::core::result::Result<Self, rt::WireError> {{ ::core::result::Result::Ok({name}(rt::Wire::decode(r)?)) }}"
            );
            let _ = writeln!(o, "    }}");
            let host = unit.is_host_resource(&TypeRef {
                iface: iface.path.clone(),
                name: t.name.clone(),
            });
            if host && !methods.is_empty() {
                let _ = writeln!(
                    o,
                    "    /// Host calls: refused unless the plugin's manifest declares `{}`.",
                    iface.path
                );
                let _ = writeln!(o, "    impl {name} {{");
                for m in methods.iter().filter(|m| matches!(m.kind, FnKind::Method)) {
                    host_method(o, unit, here, iface, t, m);
                }
                let _ = writeln!(o, "    }}");
            }
        }
    }
}

fn host_method(
    o: &mut String,
    unit: &Unit<'_>,
    here: &str,
    iface: &Interface,
    t: &TypeDef,
    m: &Function,
) {
    docs(o, "        ", &m.docs);
    let func = format!("{}#{}.{}", iface.path, t.name, m.name);
    let mut sig = String::new();
    for p in &m.params {
        let _ = write!(
            sig,
            ", {}: &{}",
            names::rust_ident(&p.name),
            rty(unit, here, &p.ty)
        );
    }
    let ret = m
        .result
        .as_ref()
        .map_or("()".to_string(), |r| rty(unit, here, r));
    let _ = writeln!(o, "        /// Host call `{func}`.");
    let _ = writeln!(
        o,
        "        pub fn {}(&self, host: &rt::Host, ctx: ::core::option::Option<&rt::Ctx>{sig}) -> ::core::result::Result<{ret}, rt::Status> {{",
        names::rust_ident(&m.name)
    );
    let _ = writeln!(o, "            let mut w = rt::Writer::new();");
    let _ = writeln!(o, "            rt::Wire::encode(self, &mut w);");
    for p in &m.params {
        let _ = writeln!(
            o,
            "            rt::Wire::encode({}, &mut w);",
            names::rust_ident(&p.name)
        );
    }
    let _ = writeln!(
        o,
        "            let args = w.finish().map_err(|_| rt::Status::LIMIT)?;"
    );
    let _ = writeln!(
        o,
        "            let out = host.call(ctx, {}, &args)?;",
        names::quote(&func)
    );
    let _ = writeln!(
        o,
        "            rt::from_bytes::<{ret}>(&out).map_err(|_| rt::Status::INVALID)"
    );
    let _ = writeln!(o, "        }}");
}

fn service(
    o: &mut String,
    unit: &Unit<'_>,
    api: &Api,
    here: &str,
    iface: &Interface,
) -> Result<(), IdlError> {
    let hash = interface_hash(api, &iface.path)?;
    let funcs = Unit::functions(iface);
    let trait_name = names::rust_type(&iface.name);
    let _ = writeln!(o);
    let _ = writeln!(
        o,
        "    /// The service's schema hash (checked by the plugin host against the pinned IR)."
    );
    let _ = writeln!(
        o,
        "    pub const SCHEMA_HASH: &str = {};",
        names::quote(&hash)
    );
    let _ = writeln!(
        o,
        "    /// Function names in table order (`fn_index` is the position)."
    );
    let list: Vec<String> = funcs.iter().map(|f| names::quote(&f.name)).collect();
    let _ = writeln!(
        o,
        "    pub const FUNCTIONS: &[&str] = &[{}];",
        list.join(", ")
    );
    for (n, f) in funcs.iter().enumerate() {
        let _ = writeln!(o, "    /// `fn_index` of `{}`.", f.name);
        let _ = writeln!(
            o,
            "    pub const FN_{}: u32 = {n};",
            names::screaming(&f.name)
        );
    }
    let _ = writeln!(o);
    docs(o, "    ", &iface.docs);
    let _ = writeln!(
        o,
        "    /// Implement this to provide `{}`. Each method completes its `reply` exactly once (dropping it unsent",
        iface.path
    );
    let _ = writeln!(
        o,
        "    /// completes the call with `VN_E_INTERNAL`); arguments arrive decoded and host-validated (ADR-0006 §8)."
    );
    let _ = writeln!(
        o,
        "    pub trait {trait_name}: ::core::marker::Send + ::core::marker::Sync + 'static {{"
    );
    for f in &funcs {
        docs(o, "        ", &f.docs);
        let tags = f.tags.canonical_sorted();
        if !tags.is_empty() {
            let _ = writeln!(o, "        ///");
            let _ = writeln!(o, "        /// `@vn {tags}`");
        }
        let mut sig = String::new();
        for p in &f.params {
            let _ = write!(
                sig,
                ", {}: {}",
                names::rust_ident(&p.name),
                rty(unit, here, &p.ty)
            );
        }
        let ret = f
            .result
            .as_ref()
            .map_or("()".to_string(), |r| rty(unit, here, r));
        let _ = writeln!(
            o,
            "        fn {}(&self, ctx: rt::Ctx{sig}, reply: rt::Reply<{ret}>);",
            names::rust_ident(&f.name)
        );
    }
    let _ = writeln!(o, "    }}");
    let _ = writeln!(o);
    let _ = writeln!(o, "    struct Dispatcher<T>(T);");
    let _ = writeln!(
        o,
        "    impl<T: {trait_name}> rt::Dispatch for Dispatcher<T> {{"
    );
    let _ = writeln!(
        o,
        "        fn invoke(&self, fn_index: u32, ctx: rt::Ctx, args: &[u8], done: rt::Completion) -> rt::Status {{"
    );
    let _ = writeln!(o, "            let mut r = rt::Reader::new(args);");
    let _ = writeln!(o, "            match fn_index {{");
    for (n, f) in funcs.iter().enumerate() {
        let _ = writeln!(o, "                {n} => {{");
        for p in &f.params {
            let _ = writeln!(
                o,
                "                    let {}: {} = match rt::Wire::decode(&mut r) {{ ::core::result::Result::Ok(v) => v, ::core::result::Result::Err(_) => {{ done.cancel(); return rt::Status::INVALID; }} }};",
                names::rust_ident(&p.name),
                rty(unit, here, &p.ty)
            );
        }
        let _ = writeln!(
            o,
            "                    if r.finish().is_err() {{ done.cancel(); return rt::Status::INVALID; }}"
        );
        let args: Vec<String> = f
            .params
            .iter()
            .map(|p| names::rust_ident(&p.name))
            .collect();
        let mut call_args = String::from("ctx");
        for a in &args {
            call_args.push_str(", ");
            call_args.push_str(a);
        }
        let _ = writeln!(
            o,
            "                    self.0.{}({call_args}, rt::Reply::new(done));",
            names::rust_ident(&f.name)
        );
        let _ = writeln!(o, "                    rt::Status::OK");
        let _ = writeln!(o, "                }}");
    }
    let _ = writeln!(
        o,
        "                _ => {{ done.cancel(); rt::Status::NOT_FOUND }}"
    );
    let _ = writeln!(o, "            }}");
    let _ = writeln!(o, "        }}");
    let _ = writeln!(o, "    }}");
    let _ = writeln!(o);
    let _ = writeln!(
        o,
        "    /// The service table entry for `imp` (pass it to `export_plugin!`'s `init`)."
    );
    let _ = writeln!(
        o,
        "    pub fn service<T: {trait_name}>(imp: T) -> rt::Service {{"
    );
    let _ = writeln!(
        o,
        "        rt::Service::new(IFACE, SCHEMA_HASH, FUNCTIONS, Dispatcher(imp))"
    );
    let _ = writeln!(o, "    }}");
    Ok(())
}
