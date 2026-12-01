// SPDX-License-Identifier: MIT OR Apache-2.0
//! Header-only C++23 bindings for plugins (ADR-0006 §5 M3 and §6: `vn::Result = std::expected`, `std::optional`,
//! `std::variant`, `std::vector`, strong handle types; no exceptions across `abi/`).
//!
//! `vn_plugin.hpp` = the fixed runtime ([`RUNTIME`]: `vn::Reader`, `vn::Writer`, `vn::wire::Codec<T>` for every
//! standard shape, `vn::CallCtx`, `vn::Reply<T>`, `vn::Host`, `VN_PLUGIN_DEFINE`) plus the generated framework unit;
//! `<package>.hpp` holds an owner package's unit. Per unit: owning C++ types (records are structs, enums
//! `enum class : std::uint32_t`, variants `std::variant` of one struct per case, flags a struct over `std::uint64_t`,
//! resources a struct holding a `vn::Handle`), a `vn::wire::Codec` specialization per named type, and per service an
//! abstract `Service` class, its dispatcher and `make_service`. A method receives the caller context and the decoded
//! arguments by value and completes its `vn::Reply` once, now or later, from any thread; a `Reply` destroyed unsent
//! completes the call with `VN_E_INTERNAL`, and an exception escaping a method becomes `VN_E_PANIC`.

use std::fmt::Write as _;

use super::c::ascii_docs;
use super::{ABI_MAJOR, ABI_MINOR, Unit, interface_hash};
use crate::IdlError;
use crate::codegen::model::header_lines;
use crate::ir::{Api, FnKind, Function, Interface, Ty, TypeDef, TypeKind, TypeRef};
use crate::names;

const CPP_KEYWORDS: &[&str] = &[
    "alignas",
    "alignof",
    "and",
    "and_eq",
    "asm",
    "auto",
    "bitand",
    "bitor",
    "bool",
    "break",
    "case",
    "catch",
    "char",
    "char8_t",
    "char16_t",
    "char32_t",
    "class",
    "co_await",
    "co_return",
    "co_yield",
    "compl",
    "concept",
    "const",
    "const_cast",
    "consteval",
    "constexpr",
    "constinit",
    "continue",
    "decltype",
    "default",
    "delete",
    "do",
    "double",
    "dynamic_cast",
    "else",
    "enum",
    "explicit",
    "export",
    "extern",
    "false",
    "float",
    "for",
    "friend",
    "goto",
    "if",
    "import",
    "inline",
    "int",
    "long",
    "module",
    "mutable",
    "namespace",
    "new",
    "noexcept",
    "not",
    "not_eq",
    "nullptr",
    "operator",
    "or",
    "or_eq",
    "private",
    "protected",
    "public",
    "register",
    "reinterpret_cast",
    "requires",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "static_assert",
    "static_cast",
    "struct",
    "switch",
    "template",
    "this",
    "thread_local",
    "throw",
    "true",
    "try",
    "typedef",
    "typeid",
    "typename",
    "union",
    "unsigned",
    "using",
    "virtual",
    "void",
    "volatile",
    "wchar_t",
    "while",
    "xor",
    "xor_eq",
];

/// Identifiers the generated code uses itself (parameters, locals, namespaces it names).
const OWN_NAMES: &[&str] = &[
    "std", "vn", "ctx", "reply", "host", "self", "impl", "done", "args", "r", "w",
];

fn ident(kebab: &str) -> String {
    let s = names::snake(kebab);
    if CPP_KEYWORDS.contains(&s.as_str()) || OWN_NAMES.contains(&s.as_str()) {
        format!("{s}_")
    } else {
        s
    }
}

/// A namespace segment (only real keywords are escaped, so `vn:connect` stays `vn::connect`).
fn ns_ident(kebab: &str) -> String {
    let s = names::snake(kebab);
    if CPP_KEYWORDS.contains(&s.as_str()) {
        format!("{s}_")
    } else {
        s
    }
}

/// The C++ namespace of an interface: `acme:garage/types` -> `acme::garage::types`.
fn ns_of(iface: &str) -> String {
    let (pkg, name) = iface.rsplit_once('/').unwrap_or(("", iface));
    let mut parts: Vec<String> = pkg.split(':').map(ns_ident).collect();
    parts.push(ns_ident(name));
    parts.join("::")
}

fn type_name(name: &str) -> String {
    names::pascal(name)
}

fn qual(r: &TypeRef) -> String {
    format!("::{}::{}", ns_of(&r.iface), type_name(&r.name))
}

/// The C++ type of `ty` (fully qualified), as the generated headers spell it.
pub fn type_of(ty: &Ty) -> String {
    cty(ty)
}

fn cty(ty: &Ty) -> String {
    match ty {
        Ty::Bool => "bool".into(),
        Ty::U8 => "std::uint8_t".into(),
        Ty::U16 => "std::uint16_t".into(),
        Ty::U32 => "std::uint32_t".into(),
        Ty::U64 => "std::uint64_t".into(),
        Ty::S8 => "std::int8_t".into(),
        Ty::S16 => "std::int16_t".into(),
        Ty::S32 => "std::int32_t".into(),
        Ty::S64 => "std::int64_t".into(),
        Ty::F32 => "float".into(),
        Ty::F64 => "double".into(),
        Ty::Char => "char32_t".into(),
        Ty::String => "std::string".into(),
        Ty::List { elem } => format!("std::vector<{}>", cty(elem)),
        Ty::Option { inner } => format!("std::optional<{}>", cty(inner)),
        Ty::Result { ok, err } => {
            let o = ok.as_ref().map_or("void".to_string(), |t| cty(t));
            let e = err.as_ref().map_or("::vn::Unit".to_string(), |t| cty(t));
            format!("::vn::Result<{o}, {e}>")
        }
        Ty::Tuple { items } => {
            let parts: Vec<String> = items.iter().map(cty).collect();
            format!("std::tuple<{}>", parts.join(", "))
        }
        Ty::Named { r#ref } | Ty::Own { r#ref } | Ty::Borrow { r#ref } => qual(r#ref),
        Ty::Unsupported { what } => format!("void /* unsupported {what} */"),
    }
}

fn docs(o: &mut String, indent: &str, text: &str) {
    for l in ascii_docs(text) {
        if l.is_empty() {
            let _ = writeln!(o, "{indent}//");
        } else {
            let _ = writeln!(o, "{indent}// {l}");
        }
    }
}

fn type_def(o: &mut String, unit: &Unit<'_>, iface: &Interface, t: &TypeDef) {
    let ns = ns_of(&iface.path);
    let name = type_name(&t.name);
    let q = format!("::{ns}::{name}");
    let _ = writeln!(o, "\nnamespace {ns} {{");
    docs(o, "", &t.docs);
    let _ = writeln!(o, "// `{}.{}` ({}).", iface.path, t.name, t.kind.word());
    let mut codec = String::new();
    match &t.kind {
        TypeKind::Alias { target } => {
            let _ = writeln!(o, "using {name} = {};", cty(target));
        }
        TypeKind::Record { fields } => {
            let _ = writeln!(o, "struct {name} {{");
            for f in fields {
                docs(o, "    ", &f.docs);
                let _ = writeln!(o, "    {} {}{{}};", cty(&f.ty), ident(&f.name));
            }
            let _ = writeln!(
                o,
                "    friend bool operator==(const {name}&, const {name}&) = default;"
            );
            let _ = writeln!(o, "}};");
            let mins: Vec<String> = fields
                .iter()
                .map(|f| format!("Codec<{}>::min", cty(&f.ty)))
                .collect();
            let _ = writeln!(codec, "template <>\nstruct Codec<{q}> {{");
            let _ = writeln!(
                codec,
                "    static constexpr std::size_t min = 0{};",
                mins.iter().map(|m| format!(" + {m}")).collect::<String>()
            );
            let _ = writeln!(codec, "    static void enc(Writer& w, const {q}& v) {{");
            for f in fields {
                let _ = writeln!(
                    codec,
                    "        Codec<{}>::enc(w, v.{});",
                    cty(&f.ty),
                    ident(&f.name)
                );
            }
            if fields.is_empty() {
                let _ = writeln!(codec, "        (void)w;\n        (void)v;");
            }
            let _ = writeln!(codec, "    }}");
            let _ = writeln!(codec, "    static bool dec(Reader& r, {q}& v) {{");
            if fields.is_empty() {
                let _ = writeln!(
                    codec,
                    "        (void)r;\n        (void)v;\n        return true;"
                );
            } else {
                let parts: Vec<String> = fields
                    .iter()
                    .map(|f| format!("Codec<{}>::dec(r, v.{})", cty(&f.ty), ident(&f.name)))
                    .collect();
                let _ = writeln!(
                    codec,
                    "        return {};",
                    parts.join(" &&\n               ")
                );
            }
            let _ = writeln!(codec, "    }}\n}};");
        }
        TypeKind::Variant { cases } => {
            // One struct per case, in a namespace named after the variant (`message::Text`), so case names never
            // collide with other types of the interface.
            let cases_ns = ns_ident(&t.name);
            let mut alts = Vec::new();
            let _ = writeln!(o, "namespace {cases_ns} {{");
            for c in cases {
                let cn = type_name(&c.name);
                docs(o, "", &c.docs);
                match &c.ty {
                    Some(ty) => {
                        let _ = writeln!(
                            o,
                            "struct {cn} {{\n    {} value{{}};\n    friend bool operator==(const {cn}&, const {cn}&) = default;\n}};",
                            cty(ty)
                        );
                    }
                    None => {
                        let _ = writeln!(
                            o,
                            "struct {cn} {{\n    friend bool operator==(const {cn}&, const {cn}&) = default;\n}};"
                        );
                    }
                }
                alts.push(format!("::{ns}::{cases_ns}::{cn}"));
            }
            let _ = writeln!(o, "}} // namespace {cases_ns}");
            let _ = writeln!(o, "using {name} = std::variant<{}>;", alts.join(", "));
            let _ = writeln!(
                codec,
                "template <>\nstruct Codec<{q}> {{\n    static constexpr std::size_t min = 4;"
            );
            let _ = writeln!(codec, "    static void enc(Writer& w, const {q}& v) {{");
            let _ = writeln!(
                codec,
                "        w.u32(static_cast<std::uint32_t>(v.index()));\n        switch (v.index()) {{"
            );
            for (n, c) in cases.iter().enumerate() {
                if let Some(ty) = &c.ty {
                    let _ = writeln!(
                        codec,
                        "        case {n}:\n            Codec<{}>::enc(w, std::get<{n}>(v).value);\n            break;",
                        cty(ty)
                    );
                }
            }
            let _ = writeln!(
                codec,
                "        default:\n            break;\n        }}\n    }}"
            );
            let _ = writeln!(codec, "    static bool dec(Reader& r, {q}& v) {{");
            let _ = writeln!(
                codec,
                "        const std::uint32_t t = r.tag32({});\n        if (!r.ok()) return false;\n        switch (t) {{",
                cases.len()
            );
            for (n, c) in cases.iter().enumerate() {
                let alt = alts.get(n).cloned().unwrap_or_default();
                match &c.ty {
                    Some(ty) => {
                        let _ = writeln!(
                            codec,
                            "        case {n}: {{\n            {alt} x{{}};\n            if (!Codec<{}>::dec(r, x.value)) return false;\n            v = std::move(x);\n            return true;\n        }}",
                            cty(ty)
                        );
                    }
                    None => {
                        let _ = writeln!(
                            codec,
                            "        case {n}:\n            v = {alt}{{}};\n            return true;"
                        );
                    }
                }
            }
            let _ = writeln!(
                codec,
                "        default:\n            return false;\n        }}\n    }}\n}};"
            );
        }
        TypeKind::Enum { cases } => {
            let _ = writeln!(o, "enum class {name} : std::uint32_t {{");
            for (n, c) in cases.iter().enumerate() {
                docs(o, "    ", &c.docs);
                let _ = writeln!(o, "    {} = {n},", type_name(&c.name));
            }
            let _ = writeln!(o, "}};");
            let _ = writeln!(
                codec,
                "template <>\nstruct Codec<{q}> {{\n    static constexpr std::size_t min = 4;"
            );
            let _ = writeln!(
                codec,
                "    static void enc(Writer& w, const {q}& v) {{\n        if (static_cast<std::uint32_t>(v) >= {}u) w.fail();\n        w.u32(static_cast<std::uint32_t>(v));\n    }}",
                cases.len()
            );
            let _ = writeln!(
                codec,
                "    static bool dec(Reader& r, {q}& v) {{\n        const std::uint32_t t = r.tag32({});\n        v = static_cast<{q}>(t);\n        return r.ok();\n    }}\n}};",
                cases.len()
            );
        }
        TypeKind::Flags { flags } => {
            let mut all: u64 = 0;
            let _ = writeln!(o, "struct {name} {{\n    std::uint64_t bits = 0;");
            for (n, f) in flags.iter().enumerate().take(64) {
                docs(o, "    ", &f.docs);
                let _ = writeln!(
                    o,
                    "    static constexpr std::uint64_t k{} = std::uint64_t{{1}} << {n};",
                    type_name(&f.name)
                );
                all |= 1u64 << n;
            }
            let _ = writeln!(o, "    static constexpr std::uint64_t kAll = {all:#x}u;");
            let _ = writeln!(
                o,
                "    friend bool operator==({name}, {name}) = default;\n}};"
            );
            let _ = writeln!(
                codec,
                "template <>\nstruct Codec<{q}> {{\n    static constexpr std::size_t min = 8;"
            );
            let _ = writeln!(
                codec,
                "    static void enc(Writer& w, const {q}& v) {{\n        if ((v.bits & ~{q}::kAll) != 0) w.fail();\n        w.u64(v.bits);\n    }}"
            );
            let _ = writeln!(
                codec,
                "    static bool dec(Reader& r, {q}& v) {{\n        v.bits = r.u64();\n        return r.ok() && (v.bits & ~{q}::kAll) == 0;\n    }}\n}};"
            );
        }
        TypeKind::Resource { methods } => {
            let host = unit.is_host_resource(&TypeRef {
                iface: iface.path.clone(),
                name: t.name.clone(),
            });
            let _ = writeln!(
                o,
                "struct {name} {{\n    ::vn::Handle handle{{}};\n    friend bool operator==({name}, {name}) = default;"
            );
            if host {
                for m in methods.iter().filter(|m| matches!(m.kind, FnKind::Method)) {
                    host_method_decl(o, iface, t, m);
                }
            }
            let _ = writeln!(o, "}};");
            let _ = writeln!(
                codec,
                "template <>\nstruct Codec<{q}> {{\n    static constexpr std::size_t min = 4;"
            );
            let _ = writeln!(
                codec,
                "    static void enc(Writer& w, const {q}& v) {{ w.u32(v.handle.value); }}"
            );
            let _ = writeln!(
                codec,
                "    static bool dec(Reader& r, {q}& v) {{\n        v.handle.value = r.u32();\n        return r.ok();\n    }}\n}};"
            );
        }
    }
    let _ = writeln!(o, "}} // namespace {ns}");
    let _ = writeln!(
        o,
        "\nnamespace vn::wire {{\n{codec}}} // namespace vn::wire"
    );
}

fn host_method_decl(o: &mut String, iface: &Interface, t: &TypeDef, m: &Function) {
    let func = format!("{}#{}.{}", iface.path, t.name, m.name);
    let mut params = String::from("const ::vn::Host& host, const ::vn::CallCtx* ctx");
    for p in &m.params {
        let _ = write!(params, ", const {}& {}", cty(&p.ty), ident(&p.name));
    }
    let ret = m.result.as_ref().map_or("void".to_string(), cty);
    docs(o, "    ", &m.docs);
    let _ = writeln!(
        o,
        "    // Host call `{func}` (VN_E_DENIED unless the manifest declares `{}`).",
        iface.path
    );
    let _ = writeln!(
        o,
        "    ::vn::Result<{ret}, ::vn::Status> {}({params}) const {{",
        ident(&m.name)
    );
    let _ = writeln!(o, "        ::vn::Writer w;\n        w.u32(handle.value);");
    for p in &m.params {
        let _ = writeln!(
            o,
            "        ::vn::wire::Codec<{}>::enc(w, {});",
            cty(&p.ty),
            ident(&p.name)
        );
    }
    let _ = writeln!(
        o,
        "        if (!w.ok()) return std::unexpected(::vn::Status{{VN_E_LIMIT}});"
    );
    let _ = writeln!(
        o,
        "        auto out = host.call(ctx, \"{func}\", w.bytes());"
    );
    let _ = writeln!(o, "        if (!out) return std::unexpected(out.error());");
    match &m.result {
        None => {
            let _ = writeln!(
                o,
                "        if (!out->empty()) return std::unexpected(::vn::Status{{VN_E_INVALID_ARGUMENT}});\n        return {{}};"
            );
        }
        Some(r) => {
            let _ = writeln!(
                o,
                "        ::vn::Reader rd(out->data(), out->size());\n        {} v{{}};",
                cty(r)
            );
            let _ = writeln!(
                o,
                "        if (!::vn::wire::Codec<{}>::dec(rd, v) || !rd.end()) return std::unexpected(::vn::Status{{VN_E_INVALID_ARGUMENT}});\n        return v;",
                cty(r)
            );
        }
    }
    let _ = writeln!(o, "    }}");
}

fn service(o: &mut String, api: &Api, iface: &Interface) -> Result<(), IdlError> {
    let ns = ns_of(&iface.path);
    let hash = interface_hash(api, &iface.path)?;
    let funcs = Unit::functions(iface);
    let _ = writeln!(
        o,
        "\n// -------------------------------------------------------------------------------------------------------------"
    );
    let _ = writeln!(o, "// Service `{}`", iface.path);
    let _ = writeln!(
        o,
        "// -------------------------------------------------------------------------------------------------------------"
    );
    let _ = writeln!(o, "namespace {ns} {{");
    let _ = writeln!(o, "inline constexpr char kIface[] = \"{}\";", iface.path);
    let _ = writeln!(o, "inline constexpr char kSchemaHash[] = \"{hash}\";");
    for (n, f) in funcs.iter().enumerate() {
        let _ = writeln!(
            o,
            "inline constexpr std::uint32_t kFn{} = {n};",
            type_name(&f.name)
        );
    }
    let _ = writeln!(
        o,
        "inline constexpr std::uint32_t kFnCount = {};",
        funcs.len()
    );
    let _ = writeln!(o);
    docs(o, "", &iface.docs);
    let _ = writeln!(
        o,
        "// Implement every method; complete each `reply` exactly once (now or later, from any thread)."
    );
    let _ = writeln!(
        o,
        "class Service {{\npublic:\n    virtual ~Service() = default;"
    );
    for f in &funcs {
        docs(o, "    ", &f.docs);
        let tags = f.tags.canonical_sorted();
        if !tags.is_empty() {
            let _ = writeln!(o, "    // @vn {tags}");
        }
        let mut params = String::from("::vn::CallCtx ctx");
        for p in &f.params {
            let _ = write!(params, ", {} {}", cty(&p.ty), ident(&p.name));
        }
        let ret = f.result.as_ref().map_or("void".to_string(), cty);
        let _ = writeln!(
            o,
            "    virtual void {}({params}, ::vn::Reply<{ret}> reply) = 0;",
            ident(&f.name)
        );
    }
    let _ = writeln!(o, "}};");
    let _ = writeln!(
        o,
        "\n// The generated dispatcher: decodes the arguments of `fn_index` and calls the implementation."
    );
    let _ = writeln!(
        o,
        "inline vn_status invoke(void* self, std::uint32_t fn_index, const vn_call_ctx* ctx, const std::uint8_t* args, std::size_t args_len, vn_completion done) noexcept {{"
    );
    let _ = writeln!(
        o,
        "    auto* impl = static_cast<Service*>(self);\n    if (impl == nullptr) return VN_E_INVALID_ARGUMENT;\n    try {{\n        ::vn::Reader r(args, args_len);\n        switch (fn_index) {{"
    );
    for (n, f) in funcs.iter().enumerate() {
        let _ = writeln!(o, "        case {n}: {{");
        let mut pass = String::from("::vn::CallCtx::from(ctx)");
        for p in &f.params {
            let local = format!("p_{}", ident(&p.name));
            let _ = writeln!(o, "            {} {local}{{}};", cty(&p.ty));
            let _ = writeln!(
                o,
                "            if (!::vn::wire::Codec<{}>::dec(r, {local})) return VN_E_INVALID_ARGUMENT;",
                cty(&p.ty)
            );
            let _ = write!(pass, ", std::move({local})");
        }
        let ret = f.result.as_ref().map_or("void".to_string(), cty);
        let _ = writeln!(o, "            if (!r.end()) return VN_E_INVALID_ARGUMENT;");
        let _ = writeln!(
            o,
            "            impl->{}({pass}, ::vn::Reply<{ret}>(done));\n            return VN_OK;\n        }}",
            ident(&f.name)
        );
    }
    let _ = writeln!(
        o,
        "        default:\n            return VN_E_NOT_FOUND;\n        }}\n    }} catch (...) {{\n        return VN_E_PANIC;\n    }}\n}}"
    );
    let _ = writeln!(
        o,
        "\n// The table entry for `impl` (which must outlive the plugin)."
    );
    let _ = writeln!(
        o,
        "inline vn_service_v1 make_service(Service& impl) noexcept {{"
    );
    let names_list: Vec<String> = funcs
        .iter()
        .map(|f| format!("vn_str{{\"{}\", {}}}", f.name, f.name.len()))
        .collect();
    if names_list.is_empty() {
        let _ = writeln!(
            o,
            "    static const vn_str names[] = {{vn_str{{\"\", 0}}}};"
        );
    } else {
        let _ = writeln!(
            o,
            "    static const vn_str names[] = {{{}}};",
            names_list.join(", ")
        );
    }
    let _ = writeln!(
        o,
        "    vn_service_v1 s{{}};\n    s.struct_size = static_cast<std::uint32_t>(sizeof(vn_service_v1));\n    s.fn_count = kFnCount;"
    );
    let _ = writeln!(
        o,
        "    s.iface = vn_str{{kIface, sizeof(kIface) - 1}};\n    s.schema_hash = vn_str{{kSchemaHash, sizeof(kSchemaHash) - 1}};"
    );
    let _ = writeln!(
        o,
        "    s.fn_names = names;\n    s.self = &impl;\n    s.invoke = &invoke;\n    return s;\n}}"
    );
    let _ = writeln!(o, "}} // namespace {ns}");
    Ok(())
}

/// The header of a unit (`vn_plugin.hpp` for the framework unit, else `<package>.hpp`).
pub fn header(unit: &Unit<'_>, api: &Api) -> Result<String, IdlError> {
    let framework = unit.name == "vn_plugin";
    let stem = super::c::file_stem(unit);
    let mut o = String::new();
    for l in header_lines(&format!(
        "C++23 plugin bindings (ABI {ABI_MAJOR}.{ABI_MINOR}) for `{}{}`.",
        unit.package,
        unit.version
            .as_deref()
            .map(|v| format!("@{v}"))
            .unwrap_or_default()
    )) {
        let _ = writeln!(o, "// {l}");
    }
    let _ = writeln!(o, "//");
    if framework {
        o.push_str(INTRO);
        let _ = writeln!(o, "#pragma once\n\n#include \"vn_plugin.h\"\n");
        o.push_str(RUNTIME);
    } else {
        let _ = writeln!(
            o,
            "// Plugin bindings of the owner package `{}`: types, codecs and one abstract class per service.",
            unit.package
        );
        let _ = writeln!(o, "#pragma once\n\n#include \"vn_plugin.hpp\"");
    }
    for (i, t) in &unit.types {
        // The framework unit's types live in vn_plugin.hpp; an owner unit references them.
        if !unit.emits(&i.path, &t.name) {
            continue;
        }
        type_def(&mut o, unit, i, t);
    }
    for s in &unit.services {
        service(&mut o, api, s)?;
    }
    if o.bytes()
        .any(|b| !(b == b'\n' || b == b'\t' || (0x20..0x7f).contains(&b)))
    {
        return Err(IdlError::Limit(format!(
            "{stem}.hpp would contain non-ASCII bytes"
        )));
    }
    Ok(o)
}

const INTRO: &str = r#"// vn_plugin.hpp: header-only C++23 layer over vn_plugin.h (ADR-0006 sec. 5 M3 and sec. 6; contracts rev 3 sec. 4.2).
// Build plugins with g++-14 or clang -std=c++23 (or MSVC /std:c++23); Q-015 keeps C++20 idioms. Nothing throws across
// the ABI: dispatchers catch every exception (VN_E_PANIC) and an unsent vn::Reply completes with VN_E_INTERNAL.
//
// A plugin implements one abstract `Service` class per interface (generated below for the framework interfaces, and
// in <package>.hpp for owner packages), then exports its table:
//
//     static MyProvider provider;
//     VN_PLUGIN_DEFINE("my-plugin", "1.0.0", [](const vn::Host&) {
//         return std::vector<vn_service_v1>{vn::connect::identity_provider::make_service(provider)};
//     })
"#;

/// The fixed C++ runtime of `vn_plugin.hpp`.
pub const RUNTIME: &str = r#"#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace vn {

using Status = vn_status;

// `result<T>` without an error type uses Unit as its error.
struct Unit {
    friend bool operator==(Unit, Unit) = default;
};

template <class T, class E>
using Result = std::expected<T, E>;

// A node-local resource handle (`own<R>` / `borrow<R>`).
struct Handle {
    std::uint32_t value = 0;
    friend bool operator==(Handle, Handle) = default;
};

// Encoder with the 16 MiB cap of the canonical encoding; a failed write poisons it.
class Writer {
public:
    void raw(const void* p, std::size_t n) {
        if (err_ || n == 0) return;
        if (n > VN_WIRE_MAX_MESSAGE - buf_.size()) {
            err_ = true;
            return;
        }
        const auto* b = static_cast<const std::uint8_t*>(p);
        buf_.insert(buf_.end(), b, b + n);
    }
    void u8(std::uint8_t v) { raw(&v, 1); }
    void u16(std::uint16_t v) {
        const std::uint8_t b[2] = {static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v >> 8)};
        raw(b, 2);
    }
    void u32(std::uint32_t v) {
        const std::uint8_t b[4] = {static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v >> 8),
                                   static_cast<std::uint8_t>(v >> 16), static_cast<std::uint8_t>(v >> 24)};
        raw(b, 4);
    }
    void u64(std::uint64_t v) {
        u32(static_cast<std::uint32_t>(v));
        u32(static_cast<std::uint32_t>(v >> 32));
    }
    void count(std::size_t n) {
        if (n > 0xFFFFFFFFu) {
            err_ = true;
            return;
        }
        u32(static_cast<std::uint32_t>(n));
    }
    void fail() { err_ = true; }
    bool ok() const { return !err_; }
    std::span<const std::uint8_t> bytes() const { return {buf_.data(), buf_.size()}; }
    std::vector<std::uint8_t>& vec() { return buf_; }

private:
    std::vector<std::uint8_t> buf_;
    bool err_ = false;
};

// Bounded decoder over borrowed bytes; never reads past its input.
class Reader {
public:
    Reader(const std::uint8_t* p, std::size_t n) : p_(p), left_(p != nullptr ? n : 0) {}
    const std::uint8_t* take(std::size_t n) {
        if (err_ || n > left_) {
            err_ = true;
            return nullptr;
        }
        const std::uint8_t* q = p_;
        p_ += n;
        left_ -= n;
        return q;
    }
    std::uint8_t u8() {
        const auto* q = take(1);
        return q ? q[0] : 0;
    }
    std::uint16_t u16() {
        const auto* q = take(2);
        return q ? static_cast<std::uint16_t>(q[0] | (q[1] << 8)) : 0;
    }
    std::uint32_t u32() {
        const auto* q = take(4);
        return q ? (static_cast<std::uint32_t>(q[0]) | (static_cast<std::uint32_t>(q[1]) << 8) |
                    (static_cast<std::uint32_t>(q[2]) << 16) | (static_cast<std::uint32_t>(q[3]) << 24))
                 : 0;
    }
    std::uint64_t u64() {
        const std::uint64_t lo = u32();
        const std::uint64_t hi = u32();
        return lo | (hi << 32);
    }
    std::uint8_t tag8(std::uint8_t n) {
        const std::uint8_t t = u8();
        if (t >= n) err_ = true;
        return t;
    }
    std::uint32_t tag32(std::uint32_t n) {
        const std::uint32_t t = u32();
        if (t >= n) err_ = true;
        return t;
    }
    std::size_t count(std::size_t min_elem) {
        const std::uint32_t n = u32();
        if (err_) return 0;
        if (n > VN_WIRE_MAX_ELEMS || (min_elem > 0 && n > left_ / min_elem)) {
            err_ = true;
            return 0;
        }
        return n;
    }
    void fail() { err_ = true; }
    bool ok() const { return !err_; }
    bool end() const { return !err_ && left_ == 0; }
    std::size_t left() const { return left_; }

private:
    const std::uint8_t* p_;
    std::size_t left_;
    bool err_ = false;
};

namespace wire {

// The canonical codec of one C++ type; specialized for every generated type.
template <class T>
struct Codec;

template <class T, class U>
struct Bits {
    static constexpr std::size_t min = sizeof(T);
    static void enc(Writer& w, const T& v) {
        U u;
        std::memcpy(&u, &v, sizeof(T));
        if constexpr (sizeof(T) == 1) w.u8(u);
        else if constexpr (sizeof(T) == 2) w.u16(u);
        else if constexpr (sizeof(T) == 4) w.u32(u);
        else w.u64(u);
    }
    static bool dec(Reader& r, T& v) {
        U u;
        if constexpr (sizeof(T) == 1) u = r.u8();
        else if constexpr (sizeof(T) == 2) u = r.u16();
        else if constexpr (sizeof(T) == 4) u = r.u32();
        else u = r.u64();
        std::memcpy(&v, &u, sizeof(T));
        return r.ok();
    }
};

template <> struct Codec<std::uint8_t> : Bits<std::uint8_t, std::uint8_t> {};
template <> struct Codec<std::uint16_t> : Bits<std::uint16_t, std::uint16_t> {};
template <> struct Codec<std::uint32_t> : Bits<std::uint32_t, std::uint32_t> {};
template <> struct Codec<std::uint64_t> : Bits<std::uint64_t, std::uint64_t> {};
template <> struct Codec<std::int8_t> : Bits<std::int8_t, std::uint8_t> {};
template <> struct Codec<std::int16_t> : Bits<std::int16_t, std::uint16_t> {};
template <> struct Codec<std::int32_t> : Bits<std::int32_t, std::uint32_t> {};
template <> struct Codec<std::int64_t> : Bits<std::int64_t, std::uint64_t> {};
template <> struct Codec<float> : Bits<float, std::uint32_t> {};
template <> struct Codec<double> : Bits<double, std::uint64_t> {};

template <>
struct Codec<bool> {
    static constexpr std::size_t min = 1;
    static void enc(Writer& w, const bool& v) { w.u8(v ? 1 : 0); }
    static bool dec(Reader& r, bool& v) {
        const std::uint8_t b = r.u8();
        if (b > 1) r.fail();
        v = b == 1;
        return r.ok();
    }
};

template <>
struct Codec<char32_t> {
    static constexpr std::size_t min = 4;
    static bool scalar(std::uint32_t c) { return c <= 0x10FFFFu && (c < 0xD800u || c > 0xDFFFu); }
    static void enc(Writer& w, const char32_t& v) {
        if (!scalar(static_cast<std::uint32_t>(v))) w.fail();
        w.u32(static_cast<std::uint32_t>(v));
    }
    static bool dec(Reader& r, char32_t& v) {
        const std::uint32_t c = r.u32();
        if (!scalar(c)) r.fail();
        v = static_cast<char32_t>(c);
        return r.ok();
    }
};

template <>
struct Codec<std::string> {
    static constexpr std::size_t min = 4;
    static void enc(Writer& w, const std::string& v) {
        if (!v.empty() && !vn_utf8_valid(reinterpret_cast<const std::uint8_t*>(v.data()), v.size())) w.fail();
        w.count(v.size());
        w.raw(v.data(), v.size());
    }
    static bool dec(Reader& r, std::string& v) {
        const std::uint32_t n = r.u32();
        if (!r.ok() || n > VN_WIRE_MAX_MESSAGE) return r.fail(), false;
        const std::uint8_t* p = r.take(n);
        if (p == nullptr) return false;
        if (n > 0 && !vn_utf8_valid(p, n)) return r.fail(), false;
        v.assign(reinterpret_cast<const char*>(p), n);
        return true;
    }
};

template <>
struct Codec<std::vector<std::uint8_t>> {
    static constexpr std::size_t min = 4;
    static void enc(Writer& w, const std::vector<std::uint8_t>& v) {
        w.count(v.size());
        w.raw(v.data(), v.size());
    }
    static bool dec(Reader& r, std::vector<std::uint8_t>& v) {
        const std::uint32_t n = r.u32();
        if (!r.ok() || n > VN_WIRE_MAX_MESSAGE) return r.fail(), false;
        const std::uint8_t* p = r.take(n);
        if (p == nullptr) return false;
        v.assign(p, p + n);
        return true;
    }
};

template <class T>
struct Codec<std::vector<T>> {
    static constexpr std::size_t min = 4;
    static void enc(Writer& w, const std::vector<T>& v) {
        w.count(v.size());
        for (const auto& x : v) Codec<T>::enc(w, x);
    }
    static bool dec(Reader& r, std::vector<T>& v) {
        const std::size_t n = r.count(Codec<T>::min);
        if (!r.ok()) return false;
        v.clear();
        v.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
            T x{};
            if (!Codec<T>::dec(r, x)) return false;
            v.push_back(std::move(x));
        }
        return true;
    }
};

template <class T>
struct Codec<std::optional<T>> {
    static constexpr std::size_t min = 1;
    static void enc(Writer& w, const std::optional<T>& v) {
        w.u8(v.has_value() ? 1 : 0);
        if (v) Codec<T>::enc(w, *v);
    }
    static bool dec(Reader& r, std::optional<T>& v) {
        const std::uint8_t t = r.tag8(2);
        if (!r.ok()) return false;
        if (t == 0) {
            v.reset();
            return true;
        }
        T x{};
        if (!Codec<T>::dec(r, x)) return false;
        v = std::move(x);
        return true;
    }
};

template <>
struct Codec<Unit> {
    static constexpr std::size_t min = 0;
    static void enc(Writer&, const Unit&) {}
    static bool dec(Reader& r, Unit&) { return r.ok(); }
};

template <class T, class E>
struct Codec<std::expected<T, E>> {
    static constexpr std::size_t min = 1;
    static void enc(Writer& w, const std::expected<T, E>& v) {
        w.u8(v.has_value() ? 0 : 1);
        if constexpr (std::is_void_v<T>) {
            if (!v) Codec<E>::enc(w, v.error());
        } else {
            if (v) Codec<T>::enc(w, *v);
            else Codec<E>::enc(w, v.error());
        }
    }
    static bool dec(Reader& r, std::expected<T, E>& v) {
        const std::uint8_t t = r.tag8(2);
        if (!r.ok()) return false;
        if (t == 1) {
            E e{};
            if (!Codec<E>::dec(r, e)) return false;
            v = std::unexpected(std::move(e));
            return true;
        }
        if constexpr (std::is_void_v<T>) {
            v = {};
            return true;
        } else {
            T x{};
            if (!Codec<T>::dec(r, x)) return false;
            v = std::move(x);
            return true;
        }
    }
};

template <class... Ts>
struct Codec<std::tuple<Ts...>> {
    static constexpr std::size_t min = (std::size_t{0} + ... + Codec<Ts>::min);
    static void enc(Writer& w, const std::tuple<Ts...>& v) {
        std::apply([&w](const auto&... x) { (Codec<std::decay_t<decltype(x)>>::enc(w, x), ...); }, v);
    }
    static bool dec(Reader& r, std::tuple<Ts...>& v) {
        return std::apply([&r](auto&... x) { return (Codec<std::decay_t<decltype(x)>>::dec(r, x) && ...); }, v);
    }
};

// Encodes one value (std::nullopt if it overflowed the cap).
template <class T>
std::optional<std::vector<std::uint8_t>> encode(const T& v) {
    Writer w;
    Codec<T>::enc(w, v);
    if (!w.ok()) return std::nullopt;
    return std::move(w.vec());
}

// Decodes one value that must span all of `bytes`.
template <class T>
std::optional<T> decode(std::span<const std::uint8_t> bytes) {
    Reader r(bytes.data(), bytes.size());
    T v{};
    if (!Codec<T>::dec(r, v) || !r.end()) return std::nullopt;
    return v;
}

} // namespace wire

struct Lease {
    std::string key;
    std::uint64_t epoch = 0;
};

struct Attested {
    std::uint64_t player = 0;
    std::string event_type;
    std::vector<std::uint8_t> event;
};

// An owned copy of a vn_call_ctx (safe to keep after the call returns).
struct CallCtx {
    std::uint32_t side = 0;
    std::string resource;
    std::uint32_t node = 0;
    std::optional<std::uint64_t> player;
    std::optional<std::uint64_t> entity;
    std::uint64_t space_id = 0;
    std::uint32_t space_kind = 0;
    std::optional<std::uint64_t> session;
    std::string call_id;
    std::string idem;
    std::optional<Lease> fence;
    std::optional<Attested> attested;
    std::uint32_t deadline_ms = 0;
    std::uint32_t attempt = 0;

    static std::string str(vn_str s) { return s.ptr != nullptr ? std::string(s.ptr, s.len) : std::string(); }

    static CallCtx from(const vn_call_ctx* c) {
        CallCtx x;
        if (c == nullptr || c->struct_size < sizeof(vn_call_ctx)) return x;
        x.side = c->side;
        x.resource = str(c->resource);
        x.node = c->node;
        if (c->has_player) x.player = c->player;
        if (c->has_entity) x.entity = c->entity;
        x.space_id = c->space_id;
        x.space_kind = c->space_kind;
        if (c->has_session) x.session = c->session;
        x.call_id = str(c->call_id);
        x.idem = str(c->idem);
        if (c->has_fence) x.fence = Lease{str(c->fence.key), c->fence.epoch};
        if (c->has_attested) {
            Attested a;
            a.player = c->attested.player;
            a.event_type = str(c->attested.event_type);
            if (c->attested.event.ptr != nullptr)
                a.event.assign(c->attested.event.ptr, c->attested.event.ptr + c->attested.event.len);
            x.attested = std::move(a);
        }
        x.deadline_ms = c->deadline_ms;
        x.attempt = c->attempt;
        return x;
    }

    // A vn_call_ctx view of this context (valid while this object lives and is not modified), for host calls.
    vn_call_ctx raw() const noexcept {
        vn_call_ctx c{};
        c.struct_size = static_cast<std::uint32_t>(sizeof(vn_call_ctx));
        c.side = side;
        c.resource = vn_str{resource.data(), resource.size()};
        c.node = node;
        c.has_player = player.has_value() ? 1 : 0;
        c.player = player.value_or(0);
        c.has_entity = entity.has_value() ? 1 : 0;
        c.entity = entity.value_or(0);
        c.space_id = space_id;
        c.space_kind = space_kind;
        c.has_session = session.has_value() ? 1 : 0;
        c.session = session.value_or(0);
        c.call_id = vn_str{call_id.data(), call_id.size()};
        c.idem = vn_str{idem.data(), idem.size()};
        if (fence) {
            c.has_fence = 1;
            c.fence.key = vn_str{fence->key.data(), fence->key.size()};
            c.fence.epoch = fence->epoch;
        }
        if (attested) {
            c.has_attested = 1;
            c.attested.player = attested->player;
            c.attested.event_type = vn_str{attested->event_type.data(), attested->event_type.size()};
            c.attested.event = vn_bytes{attested->event.data(), attested->event.size()};
        }
        c.deadline_ms = deadline_ms;
        c.attempt = attempt;
        return c;
    }
};

// Completes one call exactly once; destroyed unsent, it completes with VN_E_INTERNAL. Movable, not copyable.
template <class T>
class Reply {
public:
    explicit Reply(vn_completion done) noexcept : done_(done), live_(true) {}
    Reply(Reply&& o) noexcept : done_(o.done_), live_(std::exchange(o.live_, false)) {}
    Reply& operator=(Reply&&) = delete;
    Reply(const Reply&) = delete;
    Reply& operator=(const Reply&) = delete;
    ~Reply() { fail(VN_E_INTERNAL); }

    // Completes with `v` (VN_E_LIMIT if its encoding exceeds the cap).
    void send(const T& v) noexcept {
        if (!live_) return;
        live_ = false;
        try {
            Writer w;
            wire::Codec<T>::enc(w, v);
            if (!w.ok()) {
                vn_complete(done_, VN_E_LIMIT, nullptr, 0);
                return;
            }
            const auto b = w.bytes();
            vn_complete(done_, VN_OK, b.data(), b.size());
        } catch (...) {
            vn_complete(done_, VN_E_INTERNAL, nullptr, 0);
        }
    }
    // Completes with an error status (non-negative codes become VN_E_INTERNAL).
    void fail(Status s) noexcept {
        if (!live_) return;
        live_ = false;
        vn_complete(done_, s < 0 ? s : VN_E_INTERNAL, nullptr, 0);
    }

private:
    vn_completion done_;
    bool live_;
};

template <>
class Reply<void> {
public:
    explicit Reply(vn_completion done) noexcept : done_(done), live_(true) {}
    Reply(Reply&& o) noexcept : done_(o.done_), live_(std::exchange(o.live_, false)) {}
    Reply& operator=(Reply&&) = delete;
    Reply(const Reply&) = delete;
    Reply& operator=(const Reply&) = delete;
    ~Reply() { fail(VN_E_INTERNAL); }
    void send() noexcept {
        if (!live_) return;
        live_ = false;
        vn_complete(done_, VN_OK, nullptr, 0);
    }
    void fail(Status s) noexcept {
        if (!live_) return;
        live_ = false;
        vn_complete(done_, s < 0 ? s : VN_E_INTERNAL, nullptr, 0);
    }

private:
    vn_completion done_;
    bool live_;
};

// The host table a plugin received at query time.
class Host {
public:
    Host() = default;
    explicit Host(const vn_host_v1* h) noexcept {
        if (h != nullptr && h->struct_size >= sizeof(vn_host_v1)) raw_ = *h;
    }
    void log(std::uint32_t level, std::string_view msg) const noexcept {
        if (raw_.log != nullptr) raw_.log(raw_.host, level, msg.data(), msg.size());
    }
    // Calls the host function `func` with canonical arguments; the result's canonical bytes, or the status.
    Result<std::vector<std::uint8_t>, Status> call(const CallCtx* ctx, std::string_view func,
                                                   std::span<const std::uint8_t> args) const noexcept {
        if (raw_.call == nullptr) return std::unexpected(Status{VN_E_UNSUPPORTED});
        try {
            std::vector<std::uint8_t> out;
            vn_sink sink{&out, [](void* user, const std::uint8_t* data, std::size_t len) noexcept -> std::int32_t {
                             try {
                                 auto* v = static_cast<std::vector<std::uint8_t>*>(user);
                                 if (len > VN_WIRE_MAX_MESSAGE - v->size()) return VN_E_LIMIT;
                                 v->insert(v->end(), data, data + len);
                                 return VN_OK;
                             } catch (...) {
                                 return VN_E_INTERNAL;
                             }
                         }};
            vn_call_ctx raw{};
            const vn_call_ctx* rp = nullptr;
            if (ctx != nullptr) {
                raw = ctx->raw();
                rp = &raw;
            }
            const vn_status st = raw_.call(raw_.host, rp, vn_str{func.data(), func.size()}, args.data(), args.size(), sink);
            if (st != VN_OK) return std::unexpected(st);
            return out;
        } catch (...) {
            return std::unexpected(Status{VN_E_INTERNAL});
        }
    }
    const vn_host_v1& raw() const noexcept { return raw_; }

private:
    vn_host_v1 raw_{};
};

namespace detail {

using InitFn = std::vector<vn_service_v1> (*)(const Host&);

// Builds the plugin table once (thread-safe); NULL for an unsupported host ABI or a failing init.
inline const vn_plugin_v1* query(std::uint32_t abi, const vn_host_v1* host, const char* id, const char* version,
                                 InitFn init) noexcept {
    if (VN_PLUGIN_ABI_MAJOR_OF(abi) != VN_PLUGIN_ABI_MAJOR || host == nullptr) return nullptr;
    static std::mutex m;
    static bool built = false;
    static Host h;
    static std::vector<vn_service_v1> services;
    static std::vector<const vn_service_v1*> ptrs;
    static vn_plugin_v1 table{};
    try {
        std::lock_guard<std::mutex> lk(m);
        if (!built) {
            h = Host(host);
            services = init(h);
            ptrs.clear();
            for (const auto& s : services) ptrs.push_back(&s);
            table = vn_plugin_make(vn_str{id, std::strlen(id)}, vn_str{version, std::strlen(version)}, ptrs.data(),
                                   static_cast<std::uint32_t>(ptrs.size()));
            built = true;
        }
        return &table;
    } catch (...) {
        return nullptr;
    }
}

} // namespace detail
} // namespace vn

// Exports vn_plugin_query_v1 for a plugin whose table INIT (a captureless lambda or function taking `const vn::Host&`
// and returning std::vector<vn_service_v1>) builds once.
#define VN_PLUGIN_DEFINE(ID, VERSION, INIT)                                                                             \
    extern "C" VN_PLUGIN_EXPORT const vn_plugin_v1* vn_plugin_query_v1(std::uint32_t host_abi_version,                 \
                                                                       const vn_host_v1* host) noexcept {              \
        return ::vn::detail::query(host_abi_version, host, ID, VERSION, INIT);                                         \
    }
"#;
