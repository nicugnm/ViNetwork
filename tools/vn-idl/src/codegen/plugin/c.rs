// SPDX-License-Identifier: MIT OR Apache-2.0
//! C11 headers for plugins (contracts §4.2 item 3, ADR-0001 rev 4 §3, ADR-0006 §5 M3 and §6 type mapping).
//!
//! `vn_plugin.h` = the fixed ABI v1 text ([`ABI`]: status codes, `vn_str`, `vn_bytes`, `vn_lease`, `vn_attested`,
//! `vn_call_ctx`, the completion, the host table, the service and plugin tables, the query symbol, layout asserts),
//! the canonical codec runtime ([`CODEC`]: a bounded reader, a growable writer with a cap, a call-scoped arena) and
//! the generated framework unit (`vn:connect/identity-provider`, `vn:connect/hooks`). `<package>.h` holds an owner
//! package's generated unit and includes `vn_plugin.h`.
//!
//! Per unit: a C type per IDL type (records are structs, enums `uint32_t` constants, flags `uint64_t` masks,
//! variants and results tagged unions, options `{has, value}`, lists `{ptr, len}`, strings `vn_str` and
//! `list<u8>` `vn_bytes`, handles `uint32_t`), an encoder and a decoder per type, and per service: function index
//! constants, a reply type per function (`_ok` encodes and completes, `_fail` completes with an error), an `_impl`
//! table of function pointers the plugin fills, the generated `_invoke` dispatcher and `_service_v1`. Host
//! resources get typed host-call wrappers. Decoded strings and byte lists borrow the argument buffer and lists live in
//! the call's arena: both are valid only until the implementation function returns (copy what you keep).
//!
//! Everything also compiles as C++23 (explicit casts, no compound literals, `noexcept` function pointers).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::{ABI_MAJOR, ABI_MINOR, Unit, interface_hash};
use crate::IdlError;
use crate::codegen::model::{doc_lines, header_lines};

use crate::ir::{Api, FnKind, Function, Interface, Ty, TypeDef, TypeKind, TypeRef};
use crate::names;

const C_KEYWORDS: &[&str] = &[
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
    "restrict",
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
    "self",
    "errno",
    "assert",
    "offsetof",
    "max",
    "min",
];

/// Names the generated functions use for their own parameters and locals.
const RESERVED_PARAMS: &[&str] = &[
    "ctx", "reply", "host", "handle", "out", "a", "r", "w", "wr", "rd", "res", "sink", "st",
    "func", "impl", "done", "args", "args_len", "fn_index", "arena", "copy", "result",
];

/// A C identifier for a kebab name.
pub fn ident(kebab: &str) -> String {
    let s = names::snake(kebab);
    if C_KEYWORDS.contains(&s.as_str()) {
        format!("{s}_")
    } else {
        s
    }
}

/// A C identifier for a parameter (also avoids the generated functions' own names).
pub fn pident(kebab: &str) -> String {
    let s = ident(kebab);
    if RESERVED_PARAMS.contains(&s.as_str()) {
        format!("{s}_")
    } else {
        s
    }
}

/// Doc text as ASCII-only comment lines (MSVC C4819 rejects other bytes without /utf-8).
pub fn ascii_docs(docs: &str) -> Vec<String> {
    doc_lines(docs)
        .into_iter()
        .map(|l| {
            let mut o = String::with_capacity(l.len());
            for ch in l.chars() {
                match ch {
                    '\u{2264}' => o.push_str("<="),
                    '\u{2265}' => o.push_str(">="),
                    '\u{2014}' | '\u{2013}' | '\u{2212}' => o.push('-'),
                    '\u{2192}' => o.push_str("->"),
                    '\u{00d7}' => o.push('x'),
                    '\u{00a7}' => o.push_str("sec. "),
                    '\u{2026}' => o.push_str("..."),
                    '\u{2018}' | '\u{2019}' => o.push('\''),
                    '\u{201c}' | '\u{201d}' => o.push('"'),
                    c if c.is_ascii() && (c == '\t' || !c.is_ascii_control()) => o.push(c),
                    _ => o.push('?'),
                }
            }
            o
        })
        .collect()
}

/// The file stem of a unit's header (`acme_garage` for `acme:garage`).
pub fn file_stem(unit: &Unit<'_>) -> String {
    if unit.name == "vn_plugin" {
        "vn_plugin".to_string()
    } else {
        names::snake(&unit.package)
    }
}

/// The C name of an interface (`vn_connect_hooks`).
pub fn iface_name(path: &str) -> String {
    names::snake(path)
}

/// The C name of a named type (`vn_connect_hooks_message`).
pub fn type_cname(r: &TypeRef) -> String {
    format!("{}_{}", iface_name(&r.iface), names::snake(&r.name))
}

/// Minimum encoded size of a type (bounds list counts, mirrors `vn_plugin::wire::Wire::MIN`).
pub fn min_size(unit: &Unit<'_>, ty: &Ty, depth: usize) -> usize {
    if depth > 64 {
        return 0;
    }
    let d = depth.saturating_add(1);
    match ty {
        Ty::Bool | Ty::U8 | Ty::S8 => 1,
        Ty::U16 | Ty::S16 => 2,
        Ty::U32 | Ty::S32 | Ty::F32 | Ty::Char | Ty::String | Ty::List { .. } => 4,
        Ty::U64 | Ty::S64 | Ty::F64 => 8,
        Ty::Option { .. } | Ty::Result { .. } => 1,
        Ty::Tuple { items } => items
            .iter()
            .fold(0usize, |a, t| a.saturating_add(min_size(unit, t, d))),
        Ty::Own { .. } | Ty::Borrow { .. } => 4,
        Ty::Named { r#ref } => match unit.index.ty(r#ref).map(|t| &t.kind) {
            Some(TypeKind::Alias { target }) => min_size(unit, target, d),
            Some(TypeKind::Record { fields }) => fields
                .iter()
                .fold(0usize, |a, f| a.saturating_add(min_size(unit, &f.ty, d))),
            Some(TypeKind::Flags { .. }) => 8,
            Some(_) => 4,
            None => 0,
        },
        Ty::Unsupported { .. } => 0,
    }
}

/// Generator state for one unit.
struct Gen<'u, 'a> {
    unit: &'u Unit<'a>,
    prefix: String,
    emitted: BTreeSet<String>,
    out: String,
}

fn prim(ty: &Ty) -> Option<(&'static str, &'static str)> {
    // (C type, codec suffix)
    Some(match ty {
        Ty::Bool => ("uint8_t", "bool"),
        Ty::U8 => ("uint8_t", "u8"),
        Ty::U16 => ("uint16_t", "u16"),
        Ty::U32 => ("uint32_t", "u32"),
        Ty::U64 => ("uint64_t", "u64"),
        Ty::S8 => ("int8_t", "s8"),
        Ty::S16 => ("int16_t", "s16"),
        Ty::S32 => ("int32_t", "s32"),
        Ty::S64 => ("int64_t", "s64"),
        Ty::F32 => ("float", "f32"),
        Ty::F64 => ("double", "f64"),
        Ty::Char => ("uint32_t", "char"),
        Ty::String => ("vn_str", "str"),
        Ty::Own { .. } | Ty::Borrow { .. } => ("uint32_t", "u32"),
        Ty::List { elem } if **elem == Ty::U8 => ("vn_bytes", "bytes"),
        _ => return None,
    })
}

impl Gen<'_, '_> {
    /// The C type of `ty`.
    fn ctype(&self, ty: &Ty) -> String {
        if let Some((c, _)) = prim(ty) {
            return c.to_string();
        }
        match ty {
            Ty::Named { r#ref } => type_cname(r#ref),
            _ => format!("{}_anon_{}", self.prefix, self.mangle(ty)),
        }
    }

    fn mangle(&self, ty: &Ty) -> String {
        if let Some((_, s)) = prim(ty) {
            return s.to_string();
        }
        match ty {
            Ty::List { elem } => format!("list_{}", self.mangle(elem)),
            Ty::Option { inner } => format!("opt_{}", self.mangle(inner)),
            Ty::Result { ok, err } => format!(
                "res_{}_{}",
                ok.as_ref().map_or("void".into(), |t| self.mangle(t)),
                err.as_ref().map_or("void".into(), |t| self.mangle(t))
            ),
            Ty::Tuple { items } => {
                let parts: Vec<String> = items.iter().map(|t| self.mangle(t)).collect();
                format!("tup{}_{}", items.len(), parts.join("_"))
            }
            Ty::Named { r#ref } => type_cname(r#ref),
            _ => "unsupported".into(),
        }
    }

    /// A statement encoding `*(ptr)` of type `ty` into `w`.
    fn enc(&self, ty: &Ty, ptr: &str) -> String {
        match prim(ty) {
            Some((_, s)) => format!("vn_wr_{s}(w, *({ptr}));"),
            None => format!("{}_enc(w, {ptr});", self.ctype(ty)),
        }
    }

    /// A statement decoding into `*(ptr)` of type `ty` from `r` (lists into `a`).
    fn dec(&self, ty: &Ty, ptr: &str) -> String {
        match prim(ty) {
            Some((_, s)) => format!("*({ptr}) = vn_rd_{s}(r);"),
            None => format!("{}_dec(r, a, {ptr});", self.ctype(ty)),
        }
    }

    /// Emit the anonymous composites `ty` needs (post-order), then `ty` itself if it is anonymous.
    fn ensure(&mut self, ty: &Ty) {
        if prim(ty).is_some() {
            return;
        }
        match ty {
            Ty::Named { .. } | Ty::Unsupported { .. } => {}
            Ty::List { elem } => {
                self.ensure(elem);
                let name = self.ctype(ty);
                if !self.emitted.insert(name.clone()) {
                    return;
                }
                let et = self.ctype(elem);
                let min = min_size(self.unit, elem, 0);
                let o = &mut self.out;
                let _ = writeln!(o, "\n// `{}`", ty.canonical());
                let _ = writeln!(
                    o,
                    "typedef struct {name} {{\n    const {et}* ptr;\n    size_t len;\n}} {name};"
                );
                let enc = self.enc(elem, "&v->ptr[i]");
                let dec = self.dec(elem, "&items[i]");
                let o = &mut self.out;
                let _ = writeln!(
                    o,
                    "static inline void {name}_enc(vn_writer* w, const {name}* v) VN_PLUGIN_NOEXCEPT {{"
                );
                let _ = writeln!(
                    o,
                    "    size_t i;\n    vn_wr_count(w, v->len);\n    for (i = 0; i < v->len && !w->err; ++i) {{\n        {enc}\n    }}\n}}"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_dec(vn_reader* r, vn_arena* a, {name}* out) VN_PLUGIN_NOEXCEPT {{"
                );
                let _ = writeln!(
                    o,
                    "    size_t i;\n    size_t n = vn_rd_count(r, {min}u);\n    {et}* items;\n    out->ptr = NULL;\n    out->len = 0;\n    if (r->err || n == 0) return;"
                );
                let _ = writeln!(
                    o,
                    "    items = ({et}*)vn_arena_alloc(a, n, sizeof({et}));\n    if (items == NULL) {{ r->err = 1; return; }}"
                );
                let _ = writeln!(
                    o,
                    "    for (i = 0; i < n && !r->err; ++i) {{\n        {dec}\n    }}\n    out->ptr = items;\n    out->len = n;\n}}"
                );
            }
            Ty::Option { inner } => {
                self.ensure(inner);
                let name = self.ctype(ty);
                if !self.emitted.insert(name.clone()) {
                    return;
                }
                let it = self.ctype(inner);
                let enc = self.enc(inner, "&v->value");
                let dec = self.dec(inner, "&out->value");
                let o = &mut self.out;
                let _ = writeln!(o, "\n// `{}`", ty.canonical());
                let _ = writeln!(
                    o,
                    "typedef struct {name} {{\n    uint8_t has;\n    {it} value;\n}} {name};"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_enc(vn_writer* w, const {name}* v) VN_PLUGIN_NOEXCEPT {{"
                );
                let _ = writeln!(
                    o,
                    "    vn_wr_u8(w, v->has ? 1u : 0u);\n    if (v->has) {{\n        {enc}\n    }}\n}}"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_dec(vn_reader* r, vn_arena* a, {name}* out) VN_PLUGIN_NOEXCEPT {{"
                );
                let _ = writeln!(
                    o,
                    "    (void)a;\n    memset(out, 0, sizeof(*out));\n    out->has = vn_rd_tag8(r, 2u);\n    if (out->has && !r->err) {{\n        {dec}\n    }}\n}}"
                );
            }
            Ty::Result { ok, err } => {
                if let Some(t) = ok {
                    self.ensure(t);
                }
                if let Some(t) = err {
                    self.ensure(t);
                }
                let name = self.ctype(ty);
                if !self.emitted.insert(name.clone()) {
                    return;
                }
                let mut members = String::new();
                if let Some(t) = ok {
                    let _ = writeln!(members, "        {} ok;", self.ctype(t));
                }
                if let Some(t) = err {
                    let _ = writeln!(members, "        {} err;", self.ctype(t));
                }
                members.push_str("        uint8_t vn_none_;\n");
                let enc_ok = ok
                    .as_ref()
                    .map(|t| self.enc(t, "&v->val.ok"))
                    .unwrap_or_default();
                let enc_err = err
                    .as_ref()
                    .map(|t| self.enc(t, "&v->val.err"))
                    .unwrap_or_default();
                let dec_ok = ok
                    .as_ref()
                    .map(|t| self.dec(t, "&out->val.ok"))
                    .unwrap_or_default();
                let dec_err = err
                    .as_ref()
                    .map(|t| self.dec(t, "&out->val.err"))
                    .unwrap_or_default();
                let o = &mut self.out;
                let _ = writeln!(o, "\n// `{}`", ty.canonical());
                let _ = writeln!(
                    o,
                    "typedef struct {name} {{\n    uint8_t is_err;\n    union {{\n{members}    }} val;\n}} {name};"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_enc(vn_writer* w, const {name}* v) VN_PLUGIN_NOEXCEPT {{"
                );
                let _ = writeln!(
                    o,
                    "    vn_wr_u8(w, v->is_err ? 1u : 0u);\n    if (v->is_err) {{\n        {enc_err}\n    }} else {{\n        {enc_ok}\n    }}\n}}"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_dec(vn_reader* r, vn_arena* a, {name}* out) VN_PLUGIN_NOEXCEPT {{"
                );
                let _ = writeln!(
                    o,
                    "    (void)a;\n    memset(out, 0, sizeof(*out));\n    out->is_err = vn_rd_tag8(r, 2u);\n    if (r->err) return;\n    if (out->is_err) {{\n        {dec_err}\n    }} else {{\n        {dec_ok}\n    }}\n}}"
                );
            }
            Ty::Tuple { items } => {
                for t in items {
                    self.ensure(t);
                }
                let name = self.ctype(ty);
                if !self.emitted.insert(name.clone()) {
                    return;
                }
                let mut members = String::new();
                let mut encs = String::new();
                let mut decs = String::new();
                for (n, t) in items.iter().enumerate() {
                    let _ = writeln!(members, "    {} f{n};", self.ctype(t));
                    let _ = writeln!(encs, "    {}", self.enc(t, &format!("&v->f{n}")));
                    let _ = writeln!(decs, "    {}", self.dec(t, &format!("&out->f{n}")));
                }
                if items.is_empty() {
                    members.push_str("    uint8_t vn_empty_;\n");
                }
                let o = &mut self.out;
                let _ = writeln!(o, "\n// `{}`", ty.canonical());
                let _ = writeln!(o, "typedef struct {name} {{\n{members}}} {name};");
                let _ = writeln!(
                    o,
                    "static inline void {name}_enc(vn_writer* w, const {name}* v) VN_PLUGIN_NOEXCEPT {{\n    (void)v;\n{encs}}}"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_dec(vn_reader* r, vn_arena* a, {name}* out) VN_PLUGIN_NOEXCEPT {{\n    (void)a;\n    memset(out, 0, sizeof(*out));\n{decs}}}"
                );
            }
            _ => {}
        }
    }

    fn ensure_in_def(&mut self, t: &TypeDef) {
        match &t.kind {
            TypeKind::Alias { target } => self.ensure(target),
            TypeKind::Record { fields } => fields.iter().for_each(|f| self.ensure(&f.ty)),
            TypeKind::Variant { cases } => cases
                .iter()
                .filter_map(|c| c.ty.as_ref())
                .for_each(|ty| self.ensure(ty)),
            _ => {}
        }
    }

    fn named(&mut self, iface: &Interface, t: &TypeDef) {
        self.ensure_in_def(t);
        let r = TypeRef {
            iface: iface.path.clone(),
            name: t.name.clone(),
        };
        let name = type_cname(&r);
        if !self.emitted.insert(name.clone()) {
            return;
        }
        let upper = name.to_uppercase();
        let mut o = String::new();
        let _ = writeln!(o);
        for l in ascii_docs(&t.docs) {
            let _ = writeln!(o, "// {l}");
        }
        let _ = writeln!(o, "// `{}` ({}).", r.path(), t.kind.word());
        match &t.kind {
            TypeKind::Alias { target } => {
                let ct = self.ctype(target);
                let enc = self.enc(target, "v");
                let dec = self.dec(target, "out");
                let _ = writeln!(o, "typedef {ct} {name};");
                let _ = writeln!(
                    o,
                    "static inline void {name}_enc(vn_writer* w, const {name}* v) VN_PLUGIN_NOEXCEPT {{\n    {enc}\n}}"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_dec(vn_reader* r, vn_arena* a, {name}* out) VN_PLUGIN_NOEXCEPT {{\n    (void)a;\n    {dec}\n}}"
                );
            }
            TypeKind::Record { fields } => {
                let _ = writeln!(o, "typedef struct {name} {{");
                for f in fields {
                    for l in ascii_docs(&f.docs) {
                        let _ = writeln!(o, "    // {l}");
                    }
                    let _ = writeln!(o, "    {} {};", self.ctype(&f.ty), ident(&f.name));
                }
                if fields.is_empty() {
                    let _ = writeln!(o, "    uint8_t vn_empty_;");
                }
                let _ = writeln!(o, "}} {name};");
                let _ = writeln!(
                    o,
                    "static inline void {name}_enc(vn_writer* w, const {name}* v) VN_PLUGIN_NOEXCEPT {{\n    (void)v;"
                );
                for f in fields {
                    let _ = writeln!(
                        o,
                        "    {}",
                        self.enc(&f.ty, &format!("&v->{}", ident(&f.name)))
                    );
                }
                let _ = writeln!(o, "}}");
                let _ = writeln!(
                    o,
                    "static inline void {name}_dec(vn_reader* r, vn_arena* a, {name}* out) VN_PLUGIN_NOEXCEPT {{\n    (void)a;\n    memset(out, 0, sizeof(*out));"
                );
                for f in fields {
                    let _ = writeln!(
                        o,
                        "    {}",
                        self.dec(&f.ty, &format!("&out->{}", ident(&f.name)))
                    );
                }
                let _ = writeln!(o, "}}");
            }
            TypeKind::Variant { cases } => {
                for (n, c) in cases.iter().enumerate() {
                    let _ = writeln!(o, "#define {upper}_{} {n}u", names::screaming(&c.name));
                }
                let _ = writeln!(
                    o,
                    "typedef struct {name} {{\n    uint32_t tag;\n    union {{"
                );
                for c in cases {
                    if let Some(ty) = &c.ty {
                        let _ = writeln!(o, "        {} {};", self.ctype(ty), ident(&c.name));
                    }
                }
                let _ = writeln!(o, "        uint8_t vn_none_;\n    }} val;\n}} {name};");
                let _ = writeln!(
                    o,
                    "static inline void {name}_enc(vn_writer* w, const {name}* v) VN_PLUGIN_NOEXCEPT {{"
                );
                let _ = writeln!(o, "    vn_wr_u32(w, v->tag);\n    switch (v->tag) {{");
                for (n, c) in cases.iter().enumerate() {
                    match &c.ty {
                        Some(ty) => {
                            let _ = writeln!(
                                o,
                                "    case {n}u:\n        {}\n        break;",
                                self.enc(ty, &format!("&v->val.{}", ident(&c.name)))
                            );
                        }
                        None => {
                            let _ = writeln!(o, "    case {n}u:\n        break;");
                        }
                    }
                }
                let _ = writeln!(
                    o,
                    "    default:\n        w->err = 1;\n        break;\n    }}\n}}"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_dec(vn_reader* r, vn_arena* a, {name}* out) VN_PLUGIN_NOEXCEPT {{"
                );
                let _ = writeln!(
                    o,
                    "    (void)a;\n    memset(out, 0, sizeof(*out));\n    out->tag = vn_rd_tag32(r, {}u);\n    if (r->err) return;\n    switch (out->tag) {{",
                    cases.len()
                );
                for (n, c) in cases.iter().enumerate() {
                    if let Some(ty) = &c.ty {
                        let _ = writeln!(
                            o,
                            "    case {n}u:\n        {}\n        break;",
                            self.dec(ty, &format!("&out->val.{}", ident(&c.name)))
                        );
                    }
                }
                let _ = writeln!(o, "    default:\n        break;\n    }}\n}}");
            }
            TypeKind::Enum { cases } => {
                let _ = writeln!(o, "typedef uint32_t {name};");
                for (n, c) in cases.iter().enumerate() {
                    let _ = writeln!(o, "#define {upper}_{} {n}u", names::screaming(&c.name));
                }
                let _ = writeln!(o, "#define {upper}_COUNT_ {}u", cases.len());
                let _ = writeln!(
                    o,
                    "static inline void {name}_enc(vn_writer* w, const {name}* v) VN_PLUGIN_NOEXCEPT {{\n    if (*v >= {upper}_COUNT_) w->err = 1;\n    vn_wr_u32(w, *v);\n}}"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_dec(vn_reader* r, vn_arena* a, {name}* out) VN_PLUGIN_NOEXCEPT {{\n    (void)a;\n    *out = vn_rd_tag32(r, {upper}_COUNT_);\n}}"
                );
            }
            TypeKind::Flags { flags } => {
                let _ = writeln!(o, "typedef uint64_t {name};");
                let mut all: u64 = 0;
                for (n, f) in flags.iter().enumerate().take(64) {
                    let _ = writeln!(
                        o,
                        "#define {upper}_{} ((uint64_t)1u << {n})",
                        names::screaming(&f.name)
                    );
                    all |= 1u64 << n;
                }
                let _ = writeln!(o, "#define {upper}_ALL_ ((uint64_t){all:#x}u)");
                let _ = writeln!(
                    o,
                    "static inline void {name}_enc(vn_writer* w, const {name}* v) VN_PLUGIN_NOEXCEPT {{\n    if ((*v & ~{upper}_ALL_) != 0u) w->err = 1;\n    vn_wr_u64(w, *v);\n}}"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_dec(vn_reader* r, vn_arena* a, {name}* out) VN_PLUGIN_NOEXCEPT {{\n    (void)a;\n    *out = vn_rd_u64(r);\n    if ((*out & ~{upper}_ALL_) != 0u) r->err = 1;\n}}"
                );
            }
            TypeKind::Resource { .. } => {
                let _ = writeln!(o, "typedef uint32_t {name};");
                let _ = writeln!(
                    o,
                    "static inline void {name}_enc(vn_writer* w, const {name}* v) VN_PLUGIN_NOEXCEPT {{\n    vn_wr_u32(w, *v);\n}}"
                );
                let _ = writeln!(
                    o,
                    "static inline void {name}_dec(vn_reader* r, vn_arena* a, {name}* out) VN_PLUGIN_NOEXCEPT {{\n    (void)a;\n    *out = vn_rd_u32(r);\n}}"
                );
            }
        }
        self.out.push_str(&o);
    }

    /// The parameter type an implementation function receives (`by value` for primitives, else `const T*`).
    fn param_decl(&self, ty: &Ty, name: &str) -> String {
        if prim(ty).is_some() {
            format!("{} {name}", self.ctype(ty))
        } else {
            format!("const {}* {name}", self.ctype(ty))
        }
    }

    fn param_pass(&self, ty: &Ty, local: &str) -> String {
        if prim(ty).is_some() {
            local.to_string()
        } else {
            format!("&{local}")
        }
    }

    fn service(&mut self, api: &Api, iface: &Interface) -> Result<(), IdlError> {
        let funcs = Unit::functions(iface);
        for f in &funcs {
            for p in &f.params {
                self.ensure(&p.ty);
            }
            if let Some(r) = &f.result {
                self.ensure(r);
            }
        }
        let sp = iface_name(&iface.path);
        let up = sp.to_uppercase();
        let hash = interface_hash(api, &iface.path)?;
        let mut o = String::new();
        let _ = writeln!(
            o,
            "\n// ---------------------------------------------------------------------------------------------------------------"
        );
        let _ = writeln!(o, "// Service `{}`", iface.path);
        for l in ascii_docs(&iface.docs) {
            let _ = writeln!(o, "// {l}");
        }
        let _ = writeln!(
            o,
            "// ---------------------------------------------------------------------------------------------------------------"
        );
        let _ = writeln!(o, "#define {up}_IFACE \"{}\"", iface.path);
        let _ = writeln!(o, "#define {up}_SCHEMA_HASH \"{hash}\"");
        for (n, f) in funcs.iter().enumerate() {
            let _ = writeln!(o, "#define {up}_FN_{} {n}u", names::screaming(&f.name));
        }
        let _ = writeln!(o, "#define {up}_FN_COUNT {}u", funcs.len());
        for f in &funcs {
            let fname = ident(&f.name);
            let reply = format!("{sp}_{fname}_reply");
            let _ = writeln!(
                o,
                "\n// Completes `{}#{}` exactly once.",
                iface.path, f.name
            );
            let _ = writeln!(
                o,
                "typedef struct {reply} {{\n    vn_completion done;\n}} {reply};"
            );
            match &f.result {
                Some(r) => {
                    let decl = self.param_decl(r, "result");
                    let enc = match prim(r) {
                        Some((_, s)) => format!("vn_wr_{s}(&wr, result);"),
                        None => format!("{}_enc(&wr, result);", self.ctype(r)),
                    };
                    let _ = writeln!(
                        o,
                        "static inline void {reply}_ok({reply} reply, {decl}) VN_PLUGIN_NOEXCEPT {{\n    vn_writer wr;\n    vn_writer_init(&wr);\n    {enc}\n    vn_complete_writer(reply.done, &wr);\n}}"
                    );
                }
                None => {
                    let _ = writeln!(
                        o,
                        "static inline void {reply}_ok({reply} reply) VN_PLUGIN_NOEXCEPT {{\n    vn_complete(reply.done, VN_OK, NULL, 0);\n}}"
                    );
                }
            }
            let _ = writeln!(
                o,
                "static inline void {reply}_fail({reply} reply, vn_status status) VN_PLUGIN_NOEXCEPT {{\n    vn_complete(reply.done, status < 0 ? status : VN_E_INTERNAL, NULL, 0);\n}}"
            );
        }
        let _ = writeln!(
            o,
            "\n// Fill one per service instance; `self` is passed back to every function. A function returns VN_OK and"
        );
        let _ = writeln!(
            o,
            "// completes its reply exactly once (now or later, from any thread), or returns an error and never completes."
        );
        let _ = writeln!(o, "typedef struct {sp}_impl {{\n    void* self;");
        for f in &funcs {
            for l in ascii_docs(&f.docs) {
                let _ = writeln!(o, "    // {l}");
            }
            let mut params = String::from("void* self, const vn_call_ctx* ctx");
            for p in &f.params {
                params.push_str(", ");
                params.push_str(&self.param_decl(&p.ty, &pident(&p.name)));
            }
            let _ = writeln!(
                o,
                "    vn_status (*{})({params}, {sp}_{}_reply reply) VN_PLUGIN_NOEXCEPT;",
                ident(&f.name),
                ident(&f.name)
            );
        }
        let _ = writeln!(o, "}} {sp}_impl;");
        let _ = writeln!(
            o,
            "\n// The generated dispatcher: decodes the arguments of `fn_index` and calls the implementation."
        );
        let _ = writeln!(
            o,
            "static inline vn_status {sp}_invoke(void* self, uint32_t fn_index, const vn_call_ctx* ctx, const uint8_t* args, size_t args_len, vn_completion done) VN_PLUGIN_NOEXCEPT {{"
        );
        let _ = writeln!(
            o,
            "    const {sp}_impl* impl = (const {sp}_impl*)self;\n    vn_reader rd = vn_reader_init(args, args_len);\n    vn_reader* r = &rd;\n    vn_arena arena;\n    vn_arena* a = &arena;\n    vn_status st = VN_E_NOT_FOUND;\n    vn_arena_init(a);\n    (void)r;\n    (void)ctx;\n    switch (fn_index) {{"
        );
        for (n, f) in funcs.iter().enumerate() {
            let fname = ident(&f.name);
            let _ = writeln!(o, "    case {n}u: {{");
            let mut pass = String::new();
            for p in &f.params {
                let local = format!("p_{}", ident(&p.name));
                let _ = writeln!(o, "        {} {local};", self.ctype(&p.ty));
                let _ = writeln!(o, "        memset(&{local}, 0, sizeof({local}));");
                pass.push_str(", ");
                pass.push_str(&self.param_pass(&p.ty, &local));
            }
            for p in &f.params {
                let local = format!("p_{}", ident(&p.name));
                let _ = writeln!(o, "        {}", self.dec(&p.ty, &format!("&{local}")));
            }
            let _ = writeln!(
                o,
                "        if (!vn_rd_end(r) || a->err) {{ st = VN_E_INVALID_ARGUMENT; break; }}"
            );
            let _ = writeln!(
                o,
                "        if (impl == NULL || impl->{fname} == NULL) {{ st = VN_E_UNSUPPORTED; break; }}"
            );
            let _ = writeln!(
                o,
                "        {{\n            {sp}_{fname}_reply reply;\n            reply.done = done;\n            st = impl->{fname}(impl->self, ctx{pass}, reply);\n        }}\n        break;\n    }}"
            );
        }
        let _ = writeln!(
            o,
            "    default:\n        break;\n    }}\n    vn_arena_free(a);\n    return st;\n}}"
        );
        let _ = writeln!(
            o,
            "\n// The table entry for `impl` (which must outlive the plugin)."
        );
        let _ = writeln!(
            o,
            "static inline vn_service_v1 {sp}_service_v1(const {sp}_impl* impl) VN_PLUGIN_NOEXCEPT {{"
        );
        let _ = write!(o, "    static const vn_str names[] = {{");
        if funcs.is_empty() {
            let _ = write!(o, "{{\"\", 0}}");
        }
        for (n, f) in funcs.iter().enumerate() {
            if n > 0 {
                let _ = write!(o, ", ");
            }
            let _ = write!(o, "{{\"{}\", {}}}", f.name, f.name.len());
        }
        let _ = writeln!(o, "}};");
        let _ = writeln!(
            o,
            "    vn_service_v1 s;\n    memset(&s, 0, sizeof(s));\n    s.struct_size = (uint32_t)sizeof(vn_service_v1);\n    s.fn_count = {up}_FN_COUNT;"
        );
        let _ = writeln!(
            o,
            "    s.iface = vn_str_from({up}_IFACE, sizeof({up}_IFACE) - 1);\n    s.schema_hash = vn_str_from({up}_SCHEMA_HASH, sizeof({up}_SCHEMA_HASH) - 1);"
        );
        let _ = writeln!(
            o,
            "    s.fn_names = names;\n    s.self = (void*)impl;\n    s.invoke = {sp}_invoke;\n    return s;\n}}"
        );
        self.out.push_str(&o);
        Ok(())
    }

    fn host_resource(&mut self, iface: &Interface, t: &TypeDef) {
        let TypeKind::Resource { methods } = &t.kind else {
            return;
        };
        for m in methods.iter().filter(|m| matches!(m.kind, FnKind::Method)) {
            for p in &m.params {
                self.ensure(&p.ty);
            }
            if let Some(r) = &m.result {
                self.ensure(r);
            }
        }
        let rn = type_cname(&TypeRef {
            iface: iface.path.clone(),
            name: t.name.clone(),
        });
        let mut o = String::new();
        for m in methods.iter().filter(|m| matches!(m.kind, FnKind::Method)) {
            self.host_method(&mut o, iface, t, &rn, m);
        }
        self.out.push_str(&o);
    }

    fn host_method(&self, o: &mut String, iface: &Interface, t: &TypeDef, rn: &str, m: &Function) {
        let func = format!("{}#{}.{}", iface.path, t.name, m.name);
        let mut params = format!("const vn_host_v1* host, const vn_call_ctx* ctx, {rn} handle");
        for p in &m.params {
            params.push_str(", ");
            params.push_str(&self.param_decl(&p.ty, &pident(&p.name)));
        }
        if let Some(r) = &m.result {
            let _ = write!(params, ", vn_arena* a, {}* out", self.ctype(r));
        }
        let _ = writeln!(
            o,
            "\n// Host call `{func}`: refused (VN_E_DENIED) unless the plugin's manifest declares `{}`.",
            iface.path
        );
        for l in ascii_docs(&m.docs) {
            let _ = writeln!(o, "// {l}");
        }
        let _ = writeln!(
            o,
            "static inline vn_status {rn}_{}({params}) VN_PLUGIN_NOEXCEPT {{",
            ident(&m.name)
        );
        let _ = writeln!(
            o,
            "    static const char func[] = \"{func}\";\n    vn_writer wr;\n    vn_writer* w = &wr;\n    vn_status st;"
        );
        if m.result.is_some() {
            let _ = writeln!(o, "    vn_writer res;\n    vn_sink sink;");
        }
        let _ = writeln!(
            o,
            "    if (host == NULL || host->call == NULL) return VN_E_UNSUPPORTED;\n    vn_writer_init(w);\n    vn_wr_u32(w, handle);"
        );
        for p in &m.params {
            let name = pident(&p.name);
            let stmt = match prim(&p.ty) {
                Some((_, s)) => format!("vn_wr_{s}(w, {name});"),
                None => format!("{}_enc(w, {name});", self.ctype(&p.ty)),
            };
            let _ = writeln!(o, "    {stmt}");
        }
        let _ = writeln!(
            o,
            "    if (w->err) {{ vn_writer_free(w); return VN_E_LIMIT; }}"
        );
        match &m.result {
            None => {
                let _ = writeln!(
                    o,
                    "    st = host->call(host->host, ctx, vn_str_from(func, sizeof(func) - 1), w->buf, w->len, vn_sink_discard());\n    vn_writer_free(w);\n    return st;\n}}"
                );
            }
            Some(r) => {
                let dec = self.dec(r, "out");
                let _ = writeln!(
                    o,
                    "    vn_writer_init(&res);\n    sink.user = &res;\n    sink.write = vn_sink_to_writer;"
                );
                let _ = writeln!(
                    o,
                    "    st = host->call(host->host, ctx, vn_str_from(func, sizeof(func) - 1), w->buf, w->len, sink);\n    vn_writer_free(w);"
                );
                let _ = writeln!(
                    o,
                    "    if (st == VN_OK) {{\n        uint8_t* copy = (uint8_t*)vn_arena_alloc(a, res.len ? res.len : 1u, 1u);\n        if (copy == NULL || res.err) {{\n            st = VN_E_LIMIT;\n        }} else {{\n            vn_reader rd;\n            vn_reader* r = &rd;\n            if (res.len) memcpy(copy, res.buf, res.len);\n            rd = vn_reader_init(copy, res.len);\n            {dec}\n            if (!vn_rd_end(r) || a->err) st = VN_E_INVALID_ARGUMENT;\n        }}\n    }}\n    vn_writer_free(&res);\n    return st;\n}}"
                );
            }
        }
    }
}

/// The header of a unit (`vn_plugin.h` for the framework unit, else `<package>.h`).
pub fn header(unit: &Unit<'_>, api: &Api) -> Result<String, IdlError> {
    let framework = unit.name == "vn_plugin";
    let stem = file_stem(unit);
    let guard = format!("{}_H", stem.to_uppercase());
    let mut g = Gen {
        unit,
        prefix: names::snake(&unit.package),
        emitted: BTreeSet::new(),
        out: String::new(),
    };
    for (i, t) in &unit.types {
        if unit.emits(&i.path, &t.name) {
            g.named(i, t);
        }
    }
    for s in &unit.services {
        g.service(api, s)?;
    }
    for (i, t) in &unit.host_resources {
        if unit.emits(&i.path, &t.name) {
            g.host_resource(i, t);
        }
    }
    let mut o = String::new();
    for l in header_lines(&format!(
        "C plugin ABI {ABI_MAJOR}.{ABI_MINOR} for `{}{}`.",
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
    } else {
        let _ = writeln!(
            o,
            "// Plugin bindings of the owner package `{}` (ADR-0006 sec. 5 M3): types, codecs, the service tables.",
            unit.package
        );
        let _ = writeln!(
            o,
            "// Generated with `vn-idl plugin`; include after nothing else (it includes vn_plugin.h)."
        );
    }
    let _ = writeln!(o, "#ifndef {guard}\n#define {guard}\n");
    if framework {
        o.push_str(ABI);
        o.push_str(CODEC);
        let _ = writeln!(
            o,
            "\n// ==============================================================================================================="
        );
        let _ = writeln!(
            o,
            "// Generated from the IDL: the framework interfaces a plugin may implement (contracts sec. 5.20 J1, J3)."
        );
        let _ = writeln!(
            o,
            "// ==============================================================================================================="
        );
        let _ = writeln!(o, "#ifdef __cplusplus\nextern \"C\" {{\n#endif");
    } else {
        let _ = writeln!(
            o,
            "#include \"vn_plugin.h\"\n\n#ifdef __cplusplus\nextern \"C\" {{\n#endif"
        );
    }
    o.push_str(&g.out);
    let _ = writeln!(
        o,
        "\n#ifdef __cplusplus\n}} // extern \"C\"\n#endif\n\n#endif // {guard}"
    );
    if o.bytes()
        .any(|b| !(b == b'\n' || b == b'\t' || (0x20..0x7f).contains(&b)))
    {
        return Err(IdlError::Limit(format!(
            "{stem}.h would contain non-ASCII bytes (MSVC C4819); fix the WIT docs"
        )));
    }
    Ok(o)
}

const INTRO: &str = r#"// vn_plugin.h: the ViNetwork native plugin ABI, v1.0 (contracts rev 3 sec. 4.2 item 3; ADR-0001 rev 4 sec. 2-3;
// ADR-0006 sec. 5 M3, sec. 6). Server only: never loaded by clients. Generated by `vn-idl plugin`; checked in and
// diff-gated (cargo test -p vn-idl); do not edit.
//
// A plugin is a shared library (C, C++ or Rust) exporting exactly one symbol, vn_plugin_query_v1, which returns a
// static table of services. Each service is one IDL interface: a plugin-service of an owner package (`plugin:`
// grants, P8), an identity provider (J1) or the connection hooks (J3). The same table is called in-process (an
// explicit opt-in, "full trust") and, by default, from a plugin-host child over IPC; a plugin cannot tell them apart.
//
// Rules in one place:
//   * Versioning: VN_PLUGIN_ABI_VERSION = major << 16 | minor; majors must match; minors only append fields, which
//     the reader detects through struct_size. vn_service_v1.schema_hash pins each service's IDL schema; the host
//     refuses a service whose hash differs from the operator's pinned IR.
//   * Calls: invoke(self, fn_index, ctx, args, args_len, done). fn_index is the function's position in its interface;
//     args are the parameters in the canonical encoding (below), already decoded and validated by the host (ADR-0006
//     sec. 8). invoke returns VN_OK and completes `done` exactly once (before or after returning, from any thread), or
//     returns an error and never completes. The host ignores unknown and repeated completions.
//   * Ownership: ctx and args are borrowed for the duration of invoke; result bytes passed to a completion are borrowed
//     for the duration of that call. Whoever allocates frees. Nothing unwinds across this ABI: C++ code is noexcept,
//     Rust code catches panics and returns VN_E_PANIC.
//   * Host calls: vn_host_v1.call runs a host function named `<interface>#<function>` (or `#<resource>.<method>`);
//     the host refuses (VN_E_DENIED, logged as a security event) every interface the plugin's manifest does not
//     declare (ADR-0001 sec. 2). Logging is capped and rate-limited.
//   * Canonical encoding (vn_plugin::wire v1): little-endian, no padding, no names. bool 1 byte 0|1; integers 1/2/4/8
//     bytes; floats IEEE 754 bits; char u32 scalar; string and list<u8> u32 length + bytes (strings UTF-8); list<T> u32
//     count + elements; option and result a u8 tag + payload; variant and enum a u32 case index (+ payload); flags u64;
//     record and tuple the members in order; own/borrow a u32 handle. A decoder consumes the whole input; lists hold at
//     most 65,536 elements and messages at most 16 MiB [INVENTED, ADR-0006 sec. 8].
"#;

/// The fixed ABI text of `vn_plugin.h` (mirrored by `vn_plugin::abi`; layouts pinned by its tests and the asserts).
pub const ABI: &str = r#"#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define VN_PLUGIN_ABI_MAJOR 1u
#define VN_PLUGIN_ABI_MINOR 0u
#define VN_PLUGIN_ABI_VERSION ((VN_PLUGIN_ABI_MAJOR << 16) | VN_PLUGIN_ABI_MINOR)
#define VN_PLUGIN_ABI_MAJOR_OF(v) ((uint32_t)(v) >> 16)
#define VN_PLUGIN_QUERY_SYMBOL "vn_plugin_query_v1"

#if defined(_WIN32)
#define VN_PLUGIN_EXPORT __declspec(dllexport)
#else
#define VN_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
#define VN_PLUGIN_NOEXCEPT noexcept
#define VN_PLUGIN_STATIC_ASSERT(c, m) static_assert(c, m)
extern "C" {
#else
#define VN_PLUGIN_NOEXCEPT
#define VN_PLUGIN_STATIC_ASSERT(c, m) _Static_assert(c, m)
#endif

// ---------------------------------------------------------------------------------------------------------------
// Status codes: the shared vn_status space (ADR-0005 sec. 4 owns -1..-12; the plugin ABI appends -13..-15).
// Callers treat unknown negative codes as VN_E_INTERNAL.
// ---------------------------------------------------------------------------------------------------------------
typedef int32_t vn_status;

#define VN_OK 0
#define VN_E_INVALID_ARGUMENT (-1) // malformed arguments or result encoding, null pointer, short struct_size
#define VN_E_UNSUPPORTED (-2)      // function or capability not offered
#define VN_E_VERSION (-3)          // ABI major, table or schema mismatch
#define VN_E_STATE (-4)            // wrong lifecycle state or forbidden re-entrancy
#define VN_E_NOT_FOUND (-7)        // unknown function index, service, plugin or handle
#define VN_E_LIMIT (-8)            // size, count or in-flight cap exceeded
#define VN_E_PANIC (-9)            // a panic or exception was caught at the boundary
#define VN_E_FAULTED (-10)         // the plugin faulted earlier (crash loop); refused until reloaded
#define VN_E_IO (-11)              // I/O failure (the plugin's own backend, or the IPC channel)
#define VN_E_INTERNAL (-12)        // anything else; also every unknown negative code
#define VN_E_DENIED (-13)          // refused by a capability check (missing grant, undeclared host call)
#define VN_E_UNAVAILABLE (-14)     // the callee is not available right now
#define VN_E_TIMEOUT (-15)         // the call's deadline passed

// ---------------------------------------------------------------------------------------------------------------
// Value types (frozen per major).
// ---------------------------------------------------------------------------------------------------------------

// UTF-8 bytes, not NUL-terminated. ptr may be NULL only when len == 0.
typedef struct vn_str {
    const char* ptr;
    size_t len;
} vn_str;

// Bytes. ptr may be NULL only when len == 0.
typedef struct vn_bytes {
    const uint8_t* ptr;
    size_t len;
} vn_bytes;

// A fencing token the host admitted at the lease authority (P4).
typedef struct vn_lease {
    vn_str key;
    uint64_t epoch;
} vn_lease;

// The host-verified player and event of a receipt (P6): act only for this player.
typedef struct vn_attested {
    uint64_t player;
    vn_str event_type; // `<package>/<interface>.<type>`
    vn_bytes event;    // the canonical encoding of the attested event record
} vn_attested;

#define VN_SIDE_CLIENT 0u
#define VN_SIDE_SIM 1u
#define VN_SIDE_SERVICE 2u
#define VN_SIDE_FRAMEWORK 0xFFFFu // framework callers (`auth` for identity providers and hooks); not an IDL side

#define VN_SPACE_OTHER 0u
#define VN_SPACE_BASE 1u
#define VN_SPACE_LAYER 2u
#define VN_SPACE_INTERIOR 3u
#define VN_SPACE_INSTANCE 4u

#define VN_LOG_ERROR 1u
#define VN_LOG_WARN 2u
#define VN_LOG_INFO 3u
#define VN_LOG_DEBUG 4u
#define VN_LOG_TRACE 5u

// The caller context of one call (P6, `vn:types/server.caller-context`), valid for the duration of invoke.
// `player` is asserted by the caller's runtime and bound to assignment by the host (TD5); `attested` is set only after
// the host verified a receipt. Retries after a crash keep `call_id` and `idem` (at-least-once): dedupe on `idem`.
typedef struct vn_call_ctx {
    uint32_t struct_size;
    uint32_t side;     // VN_SIDE_*
    vn_str resource;   // calling resource; empty for framework callers
    uint32_t node;     // calling node
    uint8_t has_player;
    uint64_t player;
    uint8_t has_entity;
    uint64_t entity;
    uint64_t space_id; // logical Space; 0 if none
    uint32_t space_kind; // VN_SPACE_*
    uint8_t has_session;
    uint64_t session;
    vn_str call_id;    // stable across retries
    vn_str idem;       // the idempotency key (P3)
    uint8_t has_fence;
    vn_lease fence;    // the admitted fence of a `fenced` function (P4)
    uint8_t has_attested;
    vn_attested attested;
    uint32_t deadline_ms; // milliseconds left at dispatch (monotonic; never a wall-clock time)
    uint32_t attempt;     // 0 for the first delivery
} vn_call_ctx;

// Completes one call: status VN_OK with the canonical result, or an error with no bytes.
typedef void (*vn_complete_fn)(void* host, uint64_t token, vn_status status, const uint8_t* result,
                               size_t len) VN_PLUGIN_NOEXCEPT;

// Passed by value; copy it, call it once, from any thread.
typedef struct vn_completion {
    void* host;
    uint64_t token;
    vn_complete_fn complete;
} vn_completion;

// A plugin-provided writer for host-call results; write may be NULL to discard.
typedef int32_t (*vn_sink_write_fn)(void* user, const uint8_t* data, size_t len) VN_PLUGIN_NOEXCEPT;
typedef struct vn_sink {
    void* user;
    vn_sink_write_fn write;
} vn_sink;

typedef void (*vn_log_fn)(void* host, uint32_t level, const char* msg, size_t len) VN_PLUGIN_NOEXCEPT;
typedef vn_status (*vn_host_call_fn)(void* host, const vn_call_ctx* ctx, vn_str func, const uint8_t* args,
                                     size_t args_len, vn_sink result) VN_PLUGIN_NOEXCEPT;

// What the host gives the plugin at query time; valid until the plugin is unloaded.
typedef struct vn_host_v1 {
    uint32_t struct_size;
    uint32_t abi_version;
    void* host;
    vn_log_fn log;
    vn_host_call_fn call;
} vn_host_v1;

typedef vn_status (*vn_invoke_fn)(void* self, uint32_t fn_index, const vn_call_ctx* ctx, const uint8_t* args,
                                  size_t args_len, vn_completion done) VN_PLUGIN_NOEXCEPT;

// One IDL interface the plugin implements.
typedef struct vn_service_v1 {
    uint32_t struct_size;
    uint32_t fn_count;
    vn_str iface;         // `<namespace>:<package>/<interface>`
    vn_str schema_hash;   // `sha256:<hex>` of the interface schema it was generated from
    const vn_str* fn_names; // fn_count names; invoke's fn_index indexes this array
    void* self;
    vn_invoke_fn invoke;
} vn_service_v1;

typedef void (*vn_shutdown_fn)(void) VN_PLUGIN_NOEXCEPT;

// What vn_plugin_query_v1 returns; static for the plugin's lifetime.
typedef struct vn_plugin_v1 {
    uint32_t struct_size;
    uint32_t abi_version;
    vn_str id;       // must equal the manifest's plugin id
    vn_str version;  // must equal the manifest's version
    uint32_t service_count;
    uint32_t reserved;
    const vn_service_v1* const* services;
    vn_shutdown_fn shutdown; // may be NULL
} vn_plugin_v1;

// The one exported symbol. Returns NULL to refuse (e.g. an unsupported host ABI major).
typedef const vn_plugin_v1* (*vn_plugin_query_fn)(uint32_t host_abi_version, const vn_host_v1* host) VN_PLUGIN_NOEXCEPT;

#if UINTPTR_MAX == 0xFFFFFFFFFFFFFFFFu
VN_PLUGIN_STATIC_ASSERT(sizeof(vn_str) == 16, "vn_str layout");
VN_PLUGIN_STATIC_ASSERT(sizeof(vn_lease) == 24, "vn_lease layout");
VN_PLUGIN_STATIC_ASSERT(sizeof(vn_attested) == 40, "vn_attested layout");
VN_PLUGIN_STATIC_ASSERT(sizeof(vn_call_ctx) == 200, "vn_call_ctx layout");
VN_PLUGIN_STATIC_ASSERT(offsetof(vn_call_ctx, player) == 32, "vn_call_ctx.player");
VN_PLUGIN_STATIC_ASSERT(offsetof(vn_call_ctx, call_id) == 80, "vn_call_ctx.call_id");
VN_PLUGIN_STATIC_ASSERT(offsetof(vn_call_ctx, fence) == 120, "vn_call_ctx.fence");
VN_PLUGIN_STATIC_ASSERT(offsetof(vn_call_ctx, attested) == 152, "vn_call_ctx.attested");
VN_PLUGIN_STATIC_ASSERT(offsetof(vn_call_ctx, deadline_ms) == 192, "vn_call_ctx.deadline_ms");
VN_PLUGIN_STATIC_ASSERT(sizeof(vn_completion) == 24, "vn_completion layout");
VN_PLUGIN_STATIC_ASSERT(sizeof(vn_host_v1) == 32, "vn_host_v1 layout");
VN_PLUGIN_STATIC_ASSERT(sizeof(vn_service_v1) == 64, "vn_service_v1 layout");
VN_PLUGIN_STATIC_ASSERT(offsetof(vn_service_v1, invoke) == 56, "vn_service_v1.invoke");
VN_PLUGIN_STATIC_ASSERT(sizeof(vn_plugin_v1) == 64, "vn_plugin_v1 layout");
VN_PLUGIN_STATIC_ASSERT(offsetof(vn_plugin_v1, services) == 48, "vn_plugin_v1.services");
#endif

static inline vn_str vn_str_from(const char* p, size_t n) VN_PLUGIN_NOEXCEPT {
    vn_str s;
    s.ptr = p;
    s.len = n;
    return s;
}

// A string literal as a vn_str.
#define VN_STR(lit) vn_str_from((lit), sizeof(lit) - 1)

// Logs through the host (no-op if the host gave no log function).
static inline void vn_host_log(const vn_host_v1* host, uint32_t level, const char* msg) VN_PLUGIN_NOEXCEPT {
    if (host != NULL && host->log != NULL && msg != NULL) host->log(host->host, level, msg, strlen(msg));
}

// Completes `done` (no-op if it has no callback).
static inline void vn_complete(vn_completion done, vn_status status, const uint8_t* result, size_t len) VN_PLUGIN_NOEXCEPT {
    if (done.complete != NULL) done.complete(done.host, done.token, status, result, len);
}

// Fills a plugin table (the services array must be static).
static inline vn_plugin_v1 vn_plugin_make(vn_str id, vn_str version, const vn_service_v1* const* services,
                                         uint32_t count) VN_PLUGIN_NOEXCEPT {
    vn_plugin_v1 p;
    memset(&p, 0, sizeof(p));
    p.struct_size = (uint32_t)sizeof(vn_plugin_v1);
    p.abi_version = VN_PLUGIN_ABI_VERSION;
    p.id = id;
    p.version = version;
    p.service_count = count;
    p.services = services;
    return p;
}

#ifdef __cplusplus
} // extern "C"
#endif
"#;

/// The canonical codec runtime of `vn_plugin.h`.
pub const CODEC: &str = r#"
// ---------------------------------------------------------------------------------------------------------------
// Canonical codec runtime (vn_plugin::wire v1). Decoders never read past their input and set `err` instead of
// failing loudly; writers grow with realloc up to VN_WIRE_MAX_MESSAGE; an arena holds a call's decoded lists.
// ---------------------------------------------------------------------------------------------------------------
#ifdef __cplusplus
extern "C" {
#endif

#define VN_WIRE_MAX_ELEMS 65536u
#define VN_WIRE_MAX_MESSAGE (16u * 1024u * 1024u)

typedef struct vn_reader {
    const uint8_t* p;
    size_t left;
    int err;
} vn_reader;

static inline vn_reader vn_reader_init(const uint8_t* p, size_t n) VN_PLUGIN_NOEXCEPT {
    vn_reader r;
    r.p = p;
    r.left = p != NULL ? n : 0;
    r.err = 0;
    return r;
}

static inline const uint8_t* vn_rd_take(vn_reader* r, size_t n) VN_PLUGIN_NOEXCEPT {
    const uint8_t* q;
    if (r->err || n > r->left) {
        r->err = 1;
        return NULL;
    }
    q = r->p;
    r->p += n;
    r->left -= n;
    return q;
}

// True if the input was decoded completely and without error.
static inline int vn_rd_end(const vn_reader* r) VN_PLUGIN_NOEXCEPT { return !r->err && r->left == 0; }

static inline uint8_t vn_rd_u8(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    const uint8_t* q = vn_rd_take(r, 1);
    return q != NULL ? q[0] : 0u;
}
static inline uint16_t vn_rd_u16(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    const uint8_t* q = vn_rd_take(r, 2);
    return q != NULL ? (uint16_t)(q[0] | (q[1] << 8)) : 0u;
}
static inline uint32_t vn_rd_u32(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    const uint8_t* q = vn_rd_take(r, 4);
    return q != NULL ? ((uint32_t)q[0] | ((uint32_t)q[1] << 8) | ((uint32_t)q[2] << 16) | ((uint32_t)q[3] << 24)) : 0u;
}
static inline uint64_t vn_rd_u64(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    uint64_t lo = vn_rd_u32(r);
    uint64_t hi = vn_rd_u32(r);
    return lo | (hi << 32);
}
static inline int8_t vn_rd_s8(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    uint8_t v = vn_rd_u8(r);
    int8_t s;
    memcpy(&s, &v, 1);
    return s;
}
static inline int16_t vn_rd_s16(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    uint16_t v = vn_rd_u16(r);
    int16_t s;
    memcpy(&s, &v, 2);
    return s;
}
static inline int32_t vn_rd_s32(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    uint32_t v = vn_rd_u32(r);
    int32_t s;
    memcpy(&s, &v, 4);
    return s;
}
static inline int64_t vn_rd_s64(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    uint64_t v = vn_rd_u64(r);
    int64_t s;
    memcpy(&s, &v, 8);
    return s;
}
static inline float vn_rd_f32(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    uint32_t v = vn_rd_u32(r);
    float f;
    memcpy(&f, &v, 4);
    return f;
}
static inline double vn_rd_f64(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    uint64_t v = vn_rd_u64(r);
    double f;
    memcpy(&f, &v, 8);
    return f;
}
static inline uint8_t vn_rd_bool(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    uint8_t v = vn_rd_u8(r);
    if (v > 1u) r->err = 1;
    return v;
}
static inline uint32_t vn_rd_char(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    uint32_t c = vn_rd_u32(r);
    if (c > 0x10FFFFu || (c >= 0xD800u && c <= 0xDFFFu)) r->err = 1;
    return c;
}
static inline uint8_t vn_rd_tag8(vn_reader* r, uint8_t n) VN_PLUGIN_NOEXCEPT {
    uint8_t t = vn_rd_u8(r);
    if (t >= n) r->err = 1;
    return t;
}
static inline uint32_t vn_rd_tag32(vn_reader* r, uint32_t n) VN_PLUGIN_NOEXCEPT {
    uint32_t t = vn_rd_u32(r);
    if (t >= n) r->err = 1;
    return t;
}

// True if p[0..n) is well-formed UTF-8 (no overlongs, no surrogates, at most U+10FFFF).
static inline int vn_utf8_valid(const uint8_t* p, size_t n) VN_PLUGIN_NOEXCEPT {
    size_t i = 0;
    while (i < n) {
        uint8_t c = p[i];
        size_t k;
        uint32_t cp;
        if (c < 0x80u) {
            ++i;
            continue;
        } else if (c >= 0xC2u && c <= 0xDFu) {
            k = 1;
            cp = c & 0x1Fu;
        } else if (c >= 0xE0u && c <= 0xEFu) {
            k = 2;
            cp = c & 0x0Fu;
        } else if (c >= 0xF0u && c <= 0xF4u) {
            k = 3;
            cp = c & 0x07u;
        } else {
            return 0;
        }
        if (n - i <= k) return 0;
        {
            size_t j;
            for (j = 1; j <= k; ++j) {
                uint8_t d = p[i + j];
                if ((d & 0xC0u) != 0x80u) return 0;
                cp = (cp << 6) | (d & 0x3Fu);
            }
        }
        if ((k == 2 && cp < 0x800u) || (k == 3 && (cp < 0x10000u || cp > 0x10FFFFu)) ||
            (cp >= 0xD800u && cp <= 0xDFFFu))
            return 0;
        i += k + 1;
    }
    return 1;
}

static inline vn_bytes vn_rd_bytes(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    vn_bytes b;
    uint32_t n = vn_rd_u32(r);
    b.ptr = NULL;
    b.len = 0;
    if (r->err) return b;
    if (n > VN_WIRE_MAX_MESSAGE) {
        r->err = 1;
        return b;
    }
    b.ptr = vn_rd_take(r, n);
    b.len = b.ptr != NULL ? n : 0;
    return b;
}
static inline vn_str vn_rd_str(vn_reader* r) VN_PLUGIN_NOEXCEPT {
    vn_bytes b = vn_rd_bytes(r);
    vn_str s;
    s.ptr = (const char*)b.ptr;
    s.len = b.len;
    if (!r->err && b.len > 0 && !vn_utf8_valid(b.ptr, b.len)) {
        r->err = 1;
        s.ptr = NULL;
        s.len = 0;
    }
    return s;
}
// A list count whose elements each encode to at least min_elem bytes.
static inline size_t vn_rd_count(vn_reader* r, size_t min_elem) VN_PLUGIN_NOEXCEPT {
    uint32_t n = vn_rd_u32(r);
    if (r->err) return 0;
    if (n > VN_WIRE_MAX_ELEMS || (min_elem > 0 && (size_t)n > r->left / min_elem)) {
        r->err = 1;
        return 0;
    }
    return (size_t)n;
}

typedef struct vn_writer {
    uint8_t* buf;
    size_t len;
    size_t cap;
    size_t limit;
    int err;
} vn_writer;

static inline void vn_writer_init(vn_writer* w) VN_PLUGIN_NOEXCEPT {
    w->buf = NULL;
    w->len = 0;
    w->cap = 0;
    w->limit = VN_WIRE_MAX_MESSAGE;
    w->err = 0;
}
static inline void vn_writer_free(vn_writer* w) VN_PLUGIN_NOEXCEPT {
    free(w->buf);
    w->buf = NULL;
    w->len = 0;
    w->cap = 0;
}
static inline void vn_wr_raw(vn_writer* w, const void* p, size_t n) VN_PLUGIN_NOEXCEPT {
    if (w->err || n == 0) return;
    if (n > w->limit - w->len) {
        w->err = 1;
        return;
    }
    if (w->len + n > w->cap) {
        size_t cap = w->cap ? w->cap : 64u;
        uint8_t* nb;
        while (cap < w->len + n) cap = cap > w->limit / 2u ? w->limit : cap * 2u;
        nb = (uint8_t*)realloc(w->buf, cap);
        if (nb == NULL) {
            w->err = 1;
            return;
        }
        w->buf = nb;
        w->cap = cap;
    }
    memcpy(w->buf + w->len, p, n);
    w->len += n;
}
static inline void vn_wr_u8(vn_writer* w, uint8_t v) VN_PLUGIN_NOEXCEPT { vn_wr_raw(w, &v, 1); }
static inline void vn_wr_u16(vn_writer* w, uint16_t v) VN_PLUGIN_NOEXCEPT {
    uint8_t b[2];
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    vn_wr_raw(w, b, 2);
}
static inline void vn_wr_u32(vn_writer* w, uint32_t v) VN_PLUGIN_NOEXCEPT {
    uint8_t b[4];
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16);
    b[3] = (uint8_t)(v >> 24);
    vn_wr_raw(w, b, 4);
}
static inline void vn_wr_u64(vn_writer* w, uint64_t v) VN_PLUGIN_NOEXCEPT {
    vn_wr_u32(w, (uint32_t)v);
    vn_wr_u32(w, (uint32_t)(v >> 32));
}
static inline void vn_wr_s8(vn_writer* w, int8_t v) VN_PLUGIN_NOEXCEPT {
    uint8_t u;
    memcpy(&u, &v, 1);
    vn_wr_u8(w, u);
}
static inline void vn_wr_s16(vn_writer* w, int16_t v) VN_PLUGIN_NOEXCEPT {
    uint16_t u;
    memcpy(&u, &v, 2);
    vn_wr_u16(w, u);
}
static inline void vn_wr_s32(vn_writer* w, int32_t v) VN_PLUGIN_NOEXCEPT {
    uint32_t u;
    memcpy(&u, &v, 4);
    vn_wr_u32(w, u);
}
static inline void vn_wr_s64(vn_writer* w, int64_t v) VN_PLUGIN_NOEXCEPT {
    uint64_t u;
    memcpy(&u, &v, 8);
    vn_wr_u64(w, u);
}
static inline void vn_wr_f32(vn_writer* w, float v) VN_PLUGIN_NOEXCEPT {
    uint32_t u;
    memcpy(&u, &v, 4);
    vn_wr_u32(w, u);
}
static inline void vn_wr_f64(vn_writer* w, double v) VN_PLUGIN_NOEXCEPT {
    uint64_t u;
    memcpy(&u, &v, 8);
    vn_wr_u64(w, u);
}
static inline void vn_wr_bool(vn_writer* w, uint8_t v) VN_PLUGIN_NOEXCEPT { vn_wr_u8(w, v ? 1u : 0u); }
static inline void vn_wr_char(vn_writer* w, uint32_t c) VN_PLUGIN_NOEXCEPT {
    if (c > 0x10FFFFu || (c >= 0xD800u && c <= 0xDFFFu)) w->err = 1;
    vn_wr_u32(w, c);
}
static inline void vn_wr_count(vn_writer* w, size_t n) VN_PLUGIN_NOEXCEPT {
    if (n > 0xFFFFFFFFu) {
        w->err = 1;
        return;
    }
    vn_wr_u32(w, (uint32_t)n);
}
static inline void vn_wr_bytes(vn_writer* w, vn_bytes b) VN_PLUGIN_NOEXCEPT {
    vn_wr_count(w, b.len);
    vn_wr_raw(w, b.ptr, b.len);
}
static inline void vn_wr_str(vn_writer* w, vn_str s) VN_PLUGIN_NOEXCEPT {
    if (s.len > 0 && !vn_utf8_valid((const uint8_t*)s.ptr, s.len)) w->err = 1;
    vn_wr_count(w, s.len);
    vn_wr_raw(w, s.ptr, s.len);
}

// Completes `done` with the writer's bytes (VN_E_LIMIT if it overflowed) and frees the writer.
static inline void vn_complete_writer(vn_completion done, vn_writer* w) VN_PLUGIN_NOEXCEPT {
    if (w->err)
        vn_complete(done, VN_E_LIMIT, NULL, 0);
    else
        vn_complete(done, VN_OK, w->buf, w->len);
    vn_writer_free(w);
}

static inline int32_t vn_sink_to_writer(void* user, const uint8_t* data, size_t len) VN_PLUGIN_NOEXCEPT {
    vn_writer* w = (vn_writer*)user;
    vn_wr_raw(w, data, len);
    return w->err ? VN_E_LIMIT : VN_OK;
}
static inline vn_sink vn_sink_discard(void) VN_PLUGIN_NOEXCEPT {
    vn_sink s;
    s.user = NULL;
    s.write = NULL;
    return s;
}

// A call-scoped allocator for decoded lists: each block is one malloc, all freed together; capped in total.
typedef struct vn_arena_block {
    struct vn_arena_block* next;
} vn_arena_block;

typedef struct vn_arena {
    vn_arena_block* head;
    size_t used;
    size_t limit;
    int err;
} vn_arena;

static inline void vn_arena_init(vn_arena* a) VN_PLUGIN_NOEXCEPT {
    a->head = NULL;
    a->used = 0;
    a->limit = 4u * VN_WIRE_MAX_MESSAGE;
    a->err = 0;
}
static inline void* vn_arena_alloc(vn_arena* a, size_t count, size_t size) VN_PLUGIN_NOEXCEPT {
    size_t bytes;
    size_t head = (sizeof(vn_arena_block) + 15u) & ~(size_t)15u;
    vn_arena_block* b;
    if (a->err || size == 0 || count > (a->limit - a->used) / size) {
        a->err = 1;
        return NULL;
    }
    bytes = count * size;
    b = (vn_arena_block*)malloc(head + (bytes ? bytes : 1u));
    if (b == NULL) {
        a->err = 1;
        return NULL;
    }
    memset((uint8_t*)b + head, 0, bytes ? bytes : 1u);
    b->next = a->head;
    a->head = b;
    a->used += bytes;
    return (uint8_t*)b + head;
}
static inline void vn_arena_free(vn_arena* a) VN_PLUGIN_NOEXCEPT {
    while (a->head != NULL) {
        vn_arena_block* n = a->head->next;
        free(a->head);
        a->head = n;
    }
    a->used = 0;
}

#ifdef __cplusplus
} // extern "C"
#endif
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_avoid_c_and_cpp_keywords() {
        assert_eq!(ident("class"), "class_");
        assert_eq!(ident("self"), "self_");
        assert_eq!(ident("on-request"), "on_request");
        assert_eq!(
            type_cname(&TypeRef {
                iface: "vn:connect/hooks".into(),
                name: "message".into()
            }),
            "vn_connect_hooks_message"
        );
    }
}
