// SPDX-License-Identifier: MIT OR Apache-2.0
//! Rust output (ADR-0006 §5 "Rust host traits", "Validators", "Wire codec input"; §6 type mapping).
//!
//! - `rust/vn_api.rs`: every `vn:*` package as `<package>::<interface>` modules with the types, one
//!   `Host` trait per imported interface (implemented by the server and the client core; a new
//!   function breaks the build until implemented), one `Dispatch` trait per exported interface
//!   (implemented by the script binding), `Validate` impls for every record and variant, argument
//!   and result validators per function, `Schema` metadata (ordinals, `max-bytes`, `entity-id`
//!   marks) for codecs, and the capability and world tables;
//! - `rust/gen/<id>.rs` and `rust/plugin/<id>.rs` for resource and plugin packages: types, schema
//!   metadata, `Exports` / `Service` / `Plugin` callee traits (taking the `caller-context`),
//!   validators and `receipt-bind` checkers (P6).
//!
//! Mount the files as sibling modules with `#[path = "..."] mod vn_api;` (they carry inner
//! attributes, so `include!` does not work); resource modules reach the framework as
//! `super::super::vn_api`. Generated code uses no indexing, arithmetic, `unwrap` or `panic`, so it
//! compiles under the ADR-0001 §4 I0 deny list.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::model::{delivery, doc_lines, effective, header_lines, schema_kind, side_worlds};
use crate::diff::Lock;
use crate::ir::{Api, FnKind, Function, Index, Interface, Package, Ty, TypeDef, TypeKind, TypeRef};
use crate::names;
use crate::tags::{EMPTY_TAGS, Tags, parse_rate, parse_u64};

/// The `support` module of `vn_api.rs`.
pub const SUPPORT: &str = r#"/// Runtime support of the generated code: validation context and errors, metadata types.
pub mod support {
    use ::core::fmt;

    /// 2^53 - 1, the largest script-safe integer (ADR-0006 G5, X7).
    pub const SAFE_INT_MAX: i128 = 9_007_199_254_740_991;

    /// A boxed host future for `async func`; `'static` so the VM keeps running while it is pending.
    pub type HostFuture<T> =
        ::core::pin::Pin<::std::boxed::Box<dyn ::core::future::Future<Output = T> + Send + 'static>>;

    /// A value failed its IDL constraints (contracts §5.13). Validation is not authorization.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ValidationError {
        /// Where, e.g. `acme:shop/types.buy-request.count`.
        pub path: ::std::string::String,
        /// Which rule: `range`, `max-len`, `finite` or `receipt-bind`.
        pub rule: &'static str,
        /// What was wrong.
        pub detail: ::std::string::String,
    }

    impl fmt::Display for ValidationError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}: {} ({})", self.path, self.detail, self.rule)
        }
    }

    impl ::std::error::Error for ValidationError {}

    /// Validation context: the current value path and whether the value is client input.
    #[derive(Clone, Debug)]
    pub struct Cx {
        segments: ::std::vec::Vec<::std::string::String>,
        /// True for `client->*` events: floats must be finite unless `@vn allow-nonfinite`.
        pub client_input: bool,
    }

    impl Cx {
        /// A context rooted at `root` (a schema id or `iface#function`).
        pub fn new(root: &str, client_input: bool) -> Cx {
            Cx { segments: ::std::vec![::std::string::String::from(root)], client_input }
        }
        /// Descend into a field, case or parameter.
        pub fn enter(&mut self, segment: &str) {
            self.segments.push(::std::format!(".{segment}"));
        }
        /// Descend into a list element.
        pub fn index(&mut self, i: usize) {
            self.segments.push(::std::format!("[{i}]"));
        }
        /// Leave the last `enter` or `index`.
        pub fn leave(&mut self) {
            if self.segments.len() > 1 {
                self.segments.pop();
            }
        }
        /// The current path.
        pub fn path(&self) -> ::std::string::String {
            self.segments.concat()
        }
        /// A [`ValidationError`] at the current path.
        pub fn fail(&self, rule: &'static str, detail: ::std::string::String) -> ValidationError {
            ValidationError { path: self.path(), rule, detail }
        }
    }

    /// Generated for every record and variant.
    pub trait Validate {
        /// Check this value's constraints under `cx`.
        fn validate_in(&self, cx: &mut Cx) -> ::core::result::Result<(), ValidationError>;
        /// Check this value as the root `root`.
        fn validate_as(&self, root: &str, client_input: bool) -> ::core::result::Result<(), ValidationError> {
            let mut cx = Cx::new(root, client_input);
            self.validate_in(&mut cx)
        }
    }

    /// Inclusive integer bounds (`range`, `safe-int`, `entity-id` >= 1).
    pub fn int(cx: &Cx, v: i128, min: i128, max: i128) -> ::core::result::Result<(), ValidationError> {
        if v < min || v > max {
            return Err(cx.fail("range", ::std::format!("{v} is outside {min}..{max}")));
        }
        Ok(())
    }

    /// Finiteness (`finite`, client input unless `allow-nonfinite`) and inclusive float bounds.
    pub fn float(
        cx: &Cx,
        v: f64,
        min: ::core::option::Option<f64>,
        max: ::core::option::Option<f64>,
        finite: bool,
        allow_nonfinite: bool,
    ) -> ::core::result::Result<(), ValidationError> {
        if !v.is_finite() && (finite || (cx.client_input && !allow_nonfinite)) {
            return Err(cx.fail("finite", ::std::format!("{v} is not finite")));
        }
        if let ::core::option::Option::Some(lo) = min.filter(|lo| v.is_nan() || v < *lo) {
            return Err(cx.fail("range", ::std::format!("{v} is below {lo}")));
        }
        if let ::core::option::Option::Some(hi) = max.filter(|hi| v.is_nan() || v > *hi) {
            return Err(cx.fail("range", ::std::format!("{v} is above {hi}")));
        }
        Ok(())
    }

    /// `max-len`: bytes of a string or `list<u8>`, elements of a list.
    pub fn max_len(cx: &Cx, len: usize, max: usize) -> ::core::result::Result<(), ValidationError> {
        if len > max {
            return Err(cx.fail("max-len", ::std::format!("length {len} exceeds {max}")));
        }
        Ok(())
    }

    /// One `receipt-bind(arg = field)` equality (P6): the argument must equal the attested field.
    pub fn bind<T: PartialEq + fmt::Debug>(
        cx: &Cx,
        arg: &str,
        field: &str,
        a: &T,
        b: &T,
    ) -> ::core::result::Result<(), ValidationError> {
        if a != b {
            return Err(cx.fail(
                "receipt-bind",
                ::std::format!("argument `{arg}` ({a:?}) differs from the attested `{field}` ({b:?})"),
            ));
        }
        Ok(())
    }

    /// Metadata of one function (badges, ACLs and primitive markers).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FnInfo {
        /// WIT name; resource methods are `<resource>.<method>`.
        pub name: &'static str,
        /// Function-level extra grant (`@vn capability=` on the function).
        pub capability: ::core::option::Option<&'static str>,
        pub is_async: bool,
        /// Delivery class (contracts §5.2).
        pub delivery: &'static str,
        pub cost: ::core::option::Option<&'static str>,
        /// `callers=` ACL of export and service functions.
        pub callers: &'static [&'static str],
        /// P3: the runtime supplies an idempotency key.
        pub mutating: bool,
        /// P4: needs a `fence`; the receiving host requests admission.
        pub fenced: bool,
        /// V6: visibility-bounded.
        pub spatial: bool,
        pub yields: bool,
        pub errors_as_values: bool,
        /// P6: the `attest` event whose receipt the call spends.
        pub receipt: ::core::option::Option<&'static str>,
        /// P6: `(argument path, event field)` pairs checked before invoking.
        pub receipt_bind: &'static [(&'static str, &'static str)],
        pub max_results: ::core::option::Option<u32>,
        /// The C§5.5 hook name of a registration function.
        pub hook: ::core::option::Option<&'static str>,
        pub since: ::core::option::Option<&'static str>,
        pub unstable: ::core::option::Option<&'static str>,
        pub deprecated: ::core::option::Option<&'static str>,
    }

    /// Metadata of one interface (the capability unit, ADR-0006 §1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct IfaceInfo {
        /// `package/interface`.
        pub path: &'static str,
        /// Capability id (`@vn capability=`, default the interface name).
        pub capability: &'static str,
        /// True if a resource must request it and the operator grant it (an explicit
        /// `@vn capability=`); false for the side's baseline API.
        pub grant: bool,
        /// Never in the client world (G2).
        pub server_only: bool,
        /// Not requestable together with this capability (`script.eval` with `http`).
        pub exclusive_with: ::core::option::Option<&'static str>,
        /// `provenance=first-party`: refused in third-party bundles (TD2).
        pub first_party_only: bool,
        /// Needs the consent prompt (contracts §5.12).
        pub consent: bool,
        /// `host`, `dispatch`, `export`, `service`, `plugin-service` or `types`.
        pub kind: &'static str,
        /// Worlds that import or export it.
        pub sides: &'static [&'static str],
        pub since: ::core::option::Option<&'static str>,
        pub unstable: ::core::option::Option<&'static str>,
        pub deprecated: ::core::option::Option<&'static str>,
        pub functions: &'static [FnInfo],
    }

    /// One interface of a world.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WorldItemInfo {
        pub iface: &'static str,
        /// The feature an `@unstable` import needs (manifest feature plus world opt-in).
        pub unstable: ::core::option::Option<&'static str>,
    }

    /// One side world (`vn:api/client|sim|service|shared`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WorldInfo {
        pub side: &'static str,
        pub imports: &'static [WorldItemInfo],
        pub exports: &'static [WorldItemInfo],
    }

    /// Codec and runtime metadata of a schema record (ADR-0006 §5 "Wire codec input").
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SchemaInfo {
        /// `package/interface.type`.
        pub id: &'static str,
        /// `net-event`, `component`, `state` or `ui-message`.
        pub kind: &'static str,
        pub dir: ::core::option::Option<&'static str>,
        pub rate_per_s: ::core::option::Option<u32>,
        pub burst: ::core::option::Option<u32>,
        pub max_bytes: ::core::option::Option<u32>,
        /// P6 `attest audience=`.
        pub attest_audience: ::core::option::Option<&'static str>,
        /// Append-only wire ordinal from `api.lock.json` (none without a lock).
        pub ordinal: ::core::option::Option<u32>,
        /// Field paths the codec marks as `entity-id` (gateways translate them, C§2.5).
        pub entity_id_fields: &'static [&'static str],
        /// `(field, reach kind)` of V5 claims.
        pub reach_fields: &'static [(&'static str, &'static str)],
        pub replicate: ::core::option::Option<&'static str>,
        pub persist: ::core::option::Option<bool>,
        pub space_change: ::core::option::Option<&'static str>,
        pub scope: ::core::option::Option<&'static str>,
        pub view: ::core::option::Option<bool>,
    }

    impl SchemaInfo {
        /// True for `client->*` events (floats finite unless opted out).
        pub fn client_input(&self) -> bool {
            matches!(self.dir, ::core::option::Option::Some(d) if d.starts_with("client->"))
        }
    }

    /// Generated for every schema record.
    pub trait Schema: Validate {
        /// The record's metadata.
        const INFO: SchemaInfo;
        /// Validate as this schema (client input per its direction).
        fn validate(&self) -> ::core::result::Result<(), ValidationError> {
            self.validate_as(Self::INFO.id, Self::INFO.client_input())
        }
    }
"#;

/// The binding half of the `support` module: the dynamic value, its typed conversions and the
/// call and delivery contract between a script runtime and the generated glue in `bind`.
pub const SUPPORT_BIND: &str = r#"
    // ------------------------------------------------------------------ binding (ADR-0006 §5)

    /// A script value in transit between a VM and the generated glue ([`super::bind`]).
    ///
    /// The runtime builds it from VM values with its bounded marshaller (depth, element and byte
    /// caps, ADR-0006 §8), so every recursion below is bounded by that depth. Luau strings that are
    /// valid UTF-8 are `Str`, other strings and `buffer`s are `Bytes`; sequence tables are `List`,
    /// tables with string keys `Map` (records with camelCase keys, `{ tag, val }` variants, flags).
    #[derive(Clone, Debug, PartialEq, Default)]
    pub enum Val {
        #[default]
        Nil,
        Bool(bool),
        Num(f64),
        Str(::std::string::String),
        Bytes(::std::vec::Vec<u8>),
        List(::std::vec::Vec<Val>),
        Map(::std::vec::Vec<(::std::string::String, Val)>),
    }

    /// `nil`, for absent fields.
    pub const NIL: &Val = &Val::Nil;

    impl Val {
        /// A string value.
        pub fn str(s: &str) -> Val {
            Val::Str(::std::string::String::from(s))
        }
        /// A table with string keys.
        pub fn map<'k>(pairs: impl ::core::iter::IntoIterator<Item = (&'k str, Val)>) -> Val {
            Val::Map(pairs.into_iter().map(|(k, v)| (::std::string::String::from(k), v)).collect())
        }
        /// The value of key `k` of a `Map` (`nil` otherwise).
        pub fn get(&self, k: &str) -> &Val {
            match self {
                Val::Map(m) => m.iter().find(|(n, _)| n == k).map_or(NIL, |(_, v)| v),
                _ => NIL,
            }
        }
        /// The size of the value in a compact encoding, in bytes: what `max-len` bounds for typed
        /// payloads (`@vn payload=`), whose host encoding is the host's (ADR-0006 §5 codec input).
        pub fn len(&self) -> usize {
            match self {
                Val::Nil | Val::Bool(_) => 1,
                Val::Num(_) => 9,
                Val::Str(s) => s.len().saturating_add(5),
                Val::Bytes(b) => b.len().saturating_add(5),
                Val::List(l) => l.iter().fold(5usize, |n, v| n.saturating_add(v.len())),
                Val::Map(m) => m.iter().fold(5usize, |n, (k, v)| {
                    n.saturating_add(k.len()).saturating_add(5).saturating_add(v.len())
                }),
            }
        }
        /// True for `nil`.
        pub fn is_empty(&self) -> bool {
            matches!(self, Val::Nil)
        }
        /// The script type name.
        pub fn kind(&self) -> &'static str {
            match self {
                Val::Nil => "nil",
                Val::Bool(_) => "boolean",
                Val::Num(_) => "number",
                Val::Str(_) => "string",
                Val::Bytes(_) => "buffer",
                Val::List(_) => "list",
                Val::Map(_) => "table",
            }
        }
    }

    fn mismatch(cx: &Cx, want: &str, v: &Val) -> ValidationError {
        cx.fail("type", ::std::format!("expected {want}, got {}", v.kind()))
    }

    /// Generated for every named type: decode from a script value (type and case checks only; the
    /// IDL constraints are [`Validate`] and the `validate_*_args` functions).
    pub trait FromVal: Sized {
        fn from_val(v: &Val, cx: &mut Cx) -> ::core::result::Result<Self, ValidationError>;
    }

    /// Generated for every named type: encode as a script value.
    pub trait ToVal {
        fn to_val(&self) -> Val;
    }

    /// A typed payload (`@vn payload=`): any script value; its schema is the host's to check.
    pub fn d_payload(v: &Val, cx: &mut Cx) -> ::core::result::Result<Val, ValidationError> {
        let _ = cx;
        Ok(v.clone())
    }

    pub fn d_bool(v: &Val, cx: &mut Cx) -> ::core::result::Result<bool, ValidationError> {
        match v {
            Val::Bool(b) => Ok(*b),
            other => Err(mismatch(cx, "a boolean", other)),
        }
    }

    pub fn d_f64(v: &Val, cx: &mut Cx) -> ::core::result::Result<f64, ValidationError> {
        match v {
            Val::Num(n) => Ok(*n),
            other => Err(mismatch(cx, "a number", other)),
        }
    }

    pub fn d_f32(v: &Val, cx: &mut Cx) -> ::core::result::Result<f32, ValidationError> {
        let n = d_f64(v, cx)?;
        let f = n as f32;
        if n.is_finite() && !f.is_finite() {
            return Err(cx.fail("range", ::std::format!("{n} does not fit an f32")));
        }
        Ok(f)
    }

    /// An integral script number within `min..=max` (Luau numbers are doubles; integral floats
    /// are integers, X4-X7).
    pub fn d_int(v: &Val, cx: &mut Cx, min: i128, max: i128) -> ::core::result::Result<i128, ValidationError> {
        let n = d_f64(v, cx)?;
        if !n.is_finite() || n.fract() != 0.0 {
            return Err(cx.fail("type", ::std::format!("{n} is not an integer")));
        }
        // |n| <= 2^127 is exact in i128 after this check; larger values are out of every range.
        if !(-1.0e38..=1.0e38).contains(&n) {
            return Err(cx.fail("range", ::std::format!("{n} is outside {min}..{max}")));
        }
        let i = n as i128;
        if i < min || i > max {
            return Err(cx.fail("range", ::std::format!("{n} is outside {min}..{max}")));
        }
        Ok(i)
    }

    macro_rules! int_decoders {
        ($($name:ident: $t:ty),* $(,)?) => {
            $(
                pub fn $name(v: &Val, cx: &mut Cx) -> ::core::result::Result<$t, ValidationError> {
                    let i = d_int(v, cx, i128::from(<$t>::MIN), i128::from(<$t>::MAX))?;
                    <$t>::try_from(i).map_err(|_| cx.fail("range", ::std::format!("{i} does not fit")))
                }
            )*
        };
    }
    int_decoders!(d_u8: u8, d_u16: u16, d_u32: u32, d_u64: u64, d_i8: i8, d_i16: i16, d_i32: i32, d_i64: i64);

    pub fn d_char(v: &Val, cx: &mut Cx) -> ::core::result::Result<char, ValidationError> {
        match v {
            Val::Str(s) => {
                let mut it = s.chars();
                match (it.next(), it.next()) {
                    (::core::option::Option::Some(c), ::core::option::Option::None) => Ok(c),
                    _ => Err(cx.fail("type", ::std::string::String::from("expected one character"))),
                }
            }
            other => Err(mismatch(cx, "a one-character string", other)),
        }
    }

    pub fn d_string(v: &Val, cx: &mut Cx) -> ::core::result::Result<::std::string::String, ValidationError> {
        match v {
            Val::Str(s) => Ok(s.clone()),
            Val::Bytes(_) => Err(cx.fail("type", ::std::string::String::from("expected UTF-8 text"))),
            other => Err(mismatch(cx, "a string", other)),
        }
    }

    /// `list<u8>`: a `buffer` or a (byte) string (X3).
    pub fn d_bytes(v: &Val, cx: &mut Cx) -> ::core::result::Result<::std::vec::Vec<u8>, ValidationError> {
        match v {
            Val::Bytes(b) => Ok(b.clone()),
            Val::Str(s) => Ok(s.clone().into_bytes()),
            other => Err(mismatch(cx, "a buffer", other)),
        }
    }

    pub fn d_list<T>(
        v: &Val,
        cx: &mut Cx,
        f: impl Fn(&Val, &mut Cx) -> ::core::result::Result<T, ValidationError>,
    ) -> ::core::result::Result<::std::vec::Vec<T>, ValidationError> {
        let items: &[Val] = match v {
            Val::List(l) => l,
            Val::Map(m) if m.is_empty() => &[],
            other => return Err(mismatch(cx, "a list", other)),
        };
        let mut out = ::std::vec::Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            cx.index(i);
            let r = f(item, cx);
            cx.leave();
            out.push(r?);
        }
        Ok(out)
    }

    pub fn d_option<T>(
        v: &Val,
        cx: &mut Cx,
        f: impl Fn(&Val, &mut Cx) -> ::core::result::Result<T, ValidationError>,
    ) -> ::core::result::Result<::core::option::Option<T>, ValidationError> {
        match v {
            Val::Nil => Ok(::core::option::Option::None),
            other => f(other, cx).map(::core::option::Option::Some),
        }
    }

    /// The items of a tuple (a list of exactly `n` values).
    pub fn d_tuple<'v>(v: &'v Val, cx: &mut Cx, n: usize) -> ::core::result::Result<&'v [Val], ValidationError> {
        match v {
            Val::List(l) if l.len() == n => Ok(l),
            other => Err(mismatch(cx, &::std::format!("a list of {n} values"), other)),
        }
    }

    /// A `result<T, E>` returned by a script handler: the `VnResult` shape `{ ok = true, value }` or
    /// `{ ok = false, error }`. Returns the field to decode with `Ok`/`Err`.
    pub fn d_result<'v>(
        v: &'v Val,
        cx: &mut Cx,
    ) -> ::core::result::Result<::core::result::Result<&'v Val, &'v Val>, ValidationError> {
        let fields = d_record(v, cx, &["ok", "value", "error"])?;
        match field(fields, "ok") {
            Val::Bool(true) => Ok(Ok(field(fields, "value"))),
            Val::Bool(false) => Ok(Err(field(fields, "error"))),
            other => Err(mismatch(cx, "a result { ok, value | error }", other)),
        }
    }

    /// Item `i` of a decoded tuple.
    pub fn item(items: &[Val], i: usize) -> &Val {
        items.get(i).unwrap_or(NIL)
    }

    /// The fields of a record table; an empty list is an empty table. Unknown keys are refused, so
    /// a misspelled field is an error instead of a silently absent option (ADR-0006 §8).
    pub fn d_record<'v>(
        v: &'v Val,
        cx: &mut Cx,
        known: &[&str],
    ) -> ::core::result::Result<&'v [(::std::string::String, Val)], ValidationError> {
        let fields: &[(::std::string::String, Val)] = match v {
            Val::Map(m) => m,
            Val::List(l) if l.is_empty() => &[],
            other => return Err(mismatch(cx, "a table", other)),
        };
        if let ::core::option::Option::Some((k, _)) = fields.iter().find(|(k, _)| !known.contains(&k.as_str())) {
            return Err(cx.fail("type", ::std::format!("unknown field `{k}`")));
        }
        Ok(fields)
    }

    /// Field `key` of a record table (`nil` if absent).
    pub fn field<'v>(fields: &'v [(::std::string::String, Val)], key: &str) -> &'v Val {
        fields.iter().find(|(k, _)| k == key).map_or(NIL, |(_, v)| v)
    }

    /// A variant `{ tag, val }`: the case name and the payload (`nil` for payload-less cases).
    pub fn d_case<'v>(v: &'v Val, cx: &mut Cx) -> ::core::result::Result<(&'v str, &'v Val), ValidationError> {
        let fields = d_record(v, cx, &["tag", "val"])?;
        match field(fields, "tag") {
            Val::Str(t) => Ok((t.as_str(), field(fields, "val"))),
            other => Err(mismatch(cx, "a case { tag, val }", other)),
        }
    }

    pub fn unknown_case(cx: &Cx, tag: &str) -> ValidationError {
        cx.fail("case", ::std::format!("unknown case `{tag}`"))
    }

    /// An enum case name.
    pub fn d_enum<'v>(v: &'v Val, cx: &mut Cx) -> ::core::result::Result<&'v str, ValidationError> {
        match v {
            Val::Str(s) => Ok(s.as_str()),
            other => Err(mismatch(cx, "a case name", other)),
        }
    }

    /// Flags: a table of `name = true` (camelCase names, bit `i` for `names[i]`).
    pub fn d_flags(v: &Val, cx: &mut Cx, names: &[&str]) -> ::core::result::Result<u64, ValidationError> {
        let fields = d_record(v, cx, names)?;
        let mut bits = 0u64;
        for (i, n) in names.iter().enumerate() {
            match field(fields, n) {
                Val::Nil | Val::Bool(false) => {}
                Val::Bool(true) => bits |= 1u64.checked_shl(u32::try_from(i).unwrap_or(u32::MAX)).unwrap_or(0),
                other => return Err(mismatch(cx, "a boolean flag", other)),
            }
        }
        Ok(bits)
    }

    /// Encodes flag bits as `{ name = true }`.
    pub fn e_flags(bits: u64, names: &[&str]) -> Val {
        Val::Map(
            names
                .iter()
                .enumerate()
                .filter(|(i, _)| bits & 1u64.checked_shl(u32::try_from(*i).unwrap_or(u32::MAX)).unwrap_or(0) != 0)
                .map(|(_, n)| (::std::string::String::from(*n), Val::Bool(true)))
                .collect(),
        )
    }

    /// A variant case as `{ tag, val }`.
    pub fn e_case(tag: &str, val: ::core::option::Option<Val>) -> Val {
        let mut m = ::std::vec![(::std::string::String::from("tag"), Val::str(tag))];
        if let ::core::option::Option::Some(v) = val {
            m.push((::std::string::String::from("val"), v));
        }
        Val::Map(m)
    }

    pub fn e_list<T>(items: &[T], f: impl Fn(&T) -> Val) -> Val {
        Val::List(items.iter().map(f).collect())
    }

    pub fn e_option<T>(v: &::core::option::Option<T>, f: impl Fn(&T) -> Val) -> Val {
        v.as_ref().map_or(Val::Nil, f)
    }

    /// Why a host call did not reach (or return from) the host.
    #[derive(Clone, Debug, PartialEq)]
    pub enum CallError {
        /// No such function in this API.
        Unknown(::std::string::String),
        /// The embedding provides no host for the function's interface (the binding leaves it out).
        Unavailable(&'static str),
        /// An argument failed decoding or its IDL constraints (C§5.13). Validation is not
        /// authorization.
        Invalid(ValidationError),
        /// A registration function (it takes a `handler`): the runtime keeps the handler.
        Registration,
    }

    impl ::core::convert::From<ValidationError> for CallError {
        fn from(e: ValidationError) -> CallError {
            CallError::Invalid(e)
        }
    }

    impl fmt::Display for CallError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                CallError::Unknown(k) => write!(f, "unknown host function {k}"),
                CallError::Unavailable(i) => write!(f, "{i} is not available in this executor"),
                CallError::Invalid(e) => write!(f, "{e}"),
                CallError::Registration => write!(f, "registration functions are handled by the runtime"),
            }
        }
    }

    impl ::std::error::Error for CallError {}

    /// What a host call produced.
    pub enum Reply {
        /// A function without `result<T, E>`: its value (`nil` for none).
        Value(Val),
        /// A `result<T, E>` function: `Ok(value)` or `Err(the WIT error value)`.
        Result(::core::result::Result<Val, Val>),
        /// An `async func`: completes later (`Err` only for `result<T, E>` functions).
        Pending(HostFuture<::core::result::Result<Val, Val>>),
    }

    impl fmt::Debug for Reply {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Reply::Value(v) => f.debug_tuple("Value").field(v).finish(),
                Reply::Result(r) => f.debug_tuple("Result").field(r).finish(),
                Reply::Pending(_) => f.write_str("Pending"),
            }
        }
    }

    /// A decoded registration (`on`, `after`, `subscribe`, ...): which dispatch function the handler
    /// serves, the hook name, the handler token and the other arguments (decoded and validated,
    /// then re-encoded).
    #[derive(Clone, Debug, PartialEq)]
    pub struct Registration {
        /// The registration function, `iface#fn`.
        pub key: &'static str,
        /// The dispatch function that delivers to the handler, `iface#fn`.
        pub target: &'static str,
        /// The C§5.5 hook name, if the function registers a hook.
        pub hook: ::core::option::Option<&'static str>,
        /// The prelude's handler token.
        pub handler: u32,
        /// The other arguments by WIT name, in declaration order.
        pub args: ::std::vec::Vec<(&'static str, Val)>,
    }

    impl Registration {
        /// Argument `name` (`nil` if absent).
        pub fn arg(&self, name: &str) -> &Val {
            self.args.iter().find(|(n, _)| *n == name).map_or(NIL, |(_, v)| v)
        }
    }

    /// Delivers host -> script calls (hooks, events, timers, dispatch functions) to the handlers
    /// scripts registered. Every generated `Dispatch` trait is implemented for every `Deliver`.
    pub trait Deliver {
        /// Runs the handlers registered for `target` (`iface#fn`) with `args`; returns the first
        /// handler's non-`nil` return value.
        fn deliver(&self, target: &'static str, args: ::std::vec::Vec<Val>) -> ::core::option::Option<Val>;
        /// The same for `async` dispatch functions: completes with the first handler's result.
        fn deliver_async(&self, target: &'static str, args: ::std::vec::Vec<Val>) -> HostFuture<::core::option::Option<Val>>;
    }
}
"#;

const FILE_ATTRS: &str = "#![allow(missing_docs, dead_code, unused_imports, unused_variables, non_camel_case_types)]
#![allow(clippy::too_many_arguments, clippy::type_complexity, clippy::ptr_arg, clippy::module_inception)]
#![allow(clippy::enum_variant_names, clippy::large_enum_variant, clippy::new_without_default)]
#![allow(clippy::collapsible_if, clippy::collapsible_match)]
#![allow(clippy::redundant_closure, clippy::needless_borrow, clippy::deref_addrof, clippy::let_unit_value)]
";

const STR: &str = "::std::string::String";
const VEC: &str = "::std::vec::Vec";
const OPT: &str = "::core::option::Option";
const RES: &str = "::core::result::Result";

/// Every generated Rust file.
pub fn generate(api: &Api, lock: Option<&Lock>) -> Vec<(String, String)> {
    let index = Index::new(api);
    let mut files = Vec::new();
    let fw: Vec<&Package> = api
        .packages
        .iter()
        .filter(|p| p.framework && !p.external)
        .collect();
    if !fw.is_empty() {
        files.push((
            "rust/vn_api.rs".to_string(),
            framework_file(&index, api, &fw, lock),
        ));
    }
    for p in api.packages.iter().filter(|p| !p.framework && !p.external) {
        let id = names::package_module_id(&p.name);
        let kind = if p.interfaces.iter().any(|i| i.tags.has("plugin-service")) {
            "plugin"
        } else {
            "gen"
        };
        files.push((
            format!("rust/{kind}/{id}.rs"),
            package_file(&index, p, lock),
        ));
    }
    files
}

fn rdoc(out: &mut String, indent: &str, lines: &[String]) {
    for l in lines {
        let l = l
            .trim()
            .replace("```", "'''")
            .replace('[', "\\[")
            .replace(']', "\\]");
        if l.is_empty() {
            let _ = writeln!(out, "{indent}///");
        } else {
            let _ = writeln!(out, "{indent}/// {l}");
        }
    }
}

fn lit(s: &str) -> String {
    names::quote(s)
}

fn opt_lit(s: Option<&str>) -> String {
    match s {
        Some(v) => format!("{OPT}::Some({})", lit(v)),
        None => format!("{OPT}::None"),
    }
}

fn opt_num(n: Option<u64>) -> String {
    match n.and_then(|v| u32::try_from(v).ok()) {
        Some(v) => format!("{OPT}::Some({v})"),
        None => format!("{OPT}::None"),
    }
}

fn opt_bool(s: Option<&str>) -> String {
    match s {
        Some("true") => format!("{OPT}::Some(true)"),
        Some("false") => format!("{OPT}::Some(false)"),
        _ => format!("{OPT}::None"),
    }
}

/// A Rust integer literal for an `i128` bound.
fn i128_lit(v: f64) -> String {
    // Bounds are lint-checked integers within the type's range (|v| <= 2^64), so the cast is exact.
    #[allow(clippy::cast_possible_truncation)]
    let n = v as i128;
    format!("{n}_i128")
}

fn f64_lit(v: f64) -> String {
    let s = format!("{v:?}");
    if s.contains('.') || s.contains('e') || s.contains("inf") || s.contains("NaN") {
        s
    } else {
        format!("{s}.0")
    }
}

/// A value position in generated validation code.
#[derive(Clone, Debug)]
pub(super) enum Place {
    /// A place expression of the value's type (`self.item`, `x.0`).
    Owned(String),
    /// A variable holding a reference to the value (a loop or pattern binding, a parameter).
    Ref(String),
}

impl Place {
    /// The value (for `Copy` primitives) after `suffix` (one `.0` per newtype layer).
    fn value(&self, suffix: &str) -> String {
        match self {
            Place::Owned(p) => format!("{p}{suffix}"),
            Place::Ref(r) if suffix.is_empty() => format!("*{r}"),
            Place::Ref(r) => format!("{r}{suffix}"),
        }
    }
    /// A method receiver or field base (auto-deref applies).
    fn recv(&self, suffix: &str) -> String {
        match self {
            Place::Owned(p) => format!("{p}{suffix}"),
            Place::Ref(r) => format!("{r}{suffix}"),
        }
    }
    /// A reference to the value.
    fn reference(&self, suffix: &str) -> String {
        match self {
            Place::Owned(p) => format!("&{p}{suffix}"),
            Place::Ref(r) if suffix.is_empty() => r.clone(),
            Place::Ref(r) => format!("&{r}{suffix}"),
        }
    }
}

pub(super) fn pkg_mod(p: &Package) -> String {
    if p.framework {
        names::rust_mod(&p.short)
    } else {
        names::rust_mod(&names::package_module_id(&p.name))
    }
}

/// Emission context of one package file.
pub(super) struct Gen<'a> {
    pub(super) index: &'a Index<'a>,
    pub(super) lock: Option<&'a Lock>,
    pub(super) pkg: &'a Package,
}

impl<'a> Gen<'a> {
    fn root_fw(&self) -> &'static str {
        if self.pkg.framework {
            "super::super"
        } else {
            "super::super::vn_api"
        }
    }

    pub(super) fn is_newtype(def: &TypeDef) -> bool {
        matches!(def.kind, TypeKind::Alias { .. })
            && (def.tags.has("safe-int") || def.tags.has("brand"))
    }

    /// Path of a named type as seen from interface `cur`.
    pub(super) fn type_path(&self, cur: &str, r: &TypeRef) -> String {
        let name = names::rust_type(&r.name);
        if r.iface == cur {
            return name;
        }
        let (tpkg, tiface) = r.iface.split_once('/').unwrap_or((r.iface.as_str(), ""));
        let iface_mod = names::rust_mod(tiface);
        if cur == super::rust_bind::BIND_SCOPE {
            let pmod = self
                .index
                .package_of(&r.iface)
                .map_or_else(|| names::rust_mod(&names::package_module_id(tpkg)), pkg_mod);
            return format!("super::{pmod}::{iface_mod}::{name}");
        }
        let cur_pkg = cur.split_once('/').map_or(cur, |(p, _)| p);
        if tpkg == cur_pkg {
            return format!("super::{iface_mod}::{name}");
        }
        match self.index.package_of(&r.iface) {
            Some(p) if p.framework => {
                format!("{}::{}::{iface_mod}::{name}", self.root_fw(), pkg_mod(p))
            }
            Some(p) => format!("super::super::{}::{iface_mod}::{name}", pkg_mod(p)),
            None => format!(
                "super::super::{}::{iface_mod}::{name}",
                names::rust_mod(&names::package_module_id(tpkg))
            ),
        }
    }

    pub(super) fn ty(&self, cur: &str, ty: &Ty) -> String {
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
            Ty::String => STR.into(),
            Ty::List { elem } => format!("{VEC}<{}>", self.ty(cur, elem)),
            Ty::Option { inner } => format!("{OPT}<{}>", self.ty(cur, inner)),
            Ty::Result { ok, err } => {
                let o = ok.as_ref().map_or("()".to_string(), |t| self.ty(cur, t));
                let e = err.as_ref().map_or("()".to_string(), |t| self.ty(cur, t));
                format!("{RES}<{o}, {e}>")
            }
            Ty::Tuple { items } => {
                let parts: Vec<String> = items.iter().map(|t| self.ty(cur, t)).collect();
                if parts.len() == 1 {
                    format!("({},)", parts.join(""))
                } else {
                    format!("({})", parts.join(", "))
                }
            }
            Ty::Named { r#ref } | Ty::Own { r#ref } => self.type_path(cur, r#ref),
            Ty::Borrow { r#ref } => format!("&{}", self.type_path(cur, r#ref)),
            Ty::Unsupported { .. } => "()".into(),
        }
    }

    /// The owned form of a parameter type (a `borrow<T>` becomes `T` for validators).
    fn owned(&self, cur: &str, ty: &Ty) -> String {
        match ty {
            Ty::Borrow { r#ref } => self.type_path(cur, r#ref),
            other => self.ty(cur, other),
        }
    }

    // ------------------------------------------------------------------ validation code

    /// Check lines for the value at `place` of type `ty` with the position's own tags.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn checks(
        &self,
        place: &Place,
        ty: &'a Ty,
        own: &'a Tags,
        inherited_finite: (bool, bool),
        var: &mut u32,
        depth: u32,
        out: &mut Vec<String>,
    ) {
        if depth > 32 {
            return;
        }
        let (base, cons, aliases) = effective(self.index, ty, own);
        let suffix: String = aliases
            .iter()
            .filter(|a| Self::is_newtype(a))
            .map(|_| ".0")
            .collect();
        let finite = cons.finite || inherited_finite.0;
        let allow = cons.allow_nonfinite || inherited_finite.1;
        let safe = aliases.iter().any(|a| a.tags.has("safe-int"));
        let entity = aliases.iter().any(|a| a.tags.has("entity-id"));
        let range = cons.range();
        match base {
            t if t.is_int() => {
                let (tmin, tmax): (f64, f64) = match t {
                    Ty::U64 if safe => (if entity { 1.0 } else { 0.0 }, 9_007_199_254_740_991.0),
                    Ty::S64 if safe => (-9_007_199_254_740_991.0, 9_007_199_254_740_991.0),
                    _ => (f64::NEG_INFINITY, f64::INFINITY),
                };
                let lo = range.map_or(tmin, |r| r.min.max(tmin));
                let hi = range.map_or(tmax, |r| r.max.min(tmax));
                if lo.is_finite() || hi.is_finite() {
                    let (lo, hi) = match t {
                        Ty::U8 => (lo.max(0.0), hi.min(255.0)),
                        Ty::U16 => (lo.max(0.0), hi.min(65535.0)),
                        Ty::U32 => (lo.max(0.0), hi.min(4_294_967_295.0)),
                        Ty::U64 => (lo.max(0.0), hi.min(18_446_744_073_709_551_615.0)),
                        Ty::S8 => (lo.max(-128.0), hi.min(127.0)),
                        Ty::S16 => (lo.max(-32768.0), hi.min(32767.0)),
                        Ty::S32 => (lo.max(-2_147_483_648.0), hi.min(2_147_483_647.0)),
                        _ => (
                            lo.max(-9_223_372_036_854_775_808.0),
                            hi.min(9_223_372_036_854_775_807.0),
                        ),
                    };
                    out.push(format!(
                        "rt::int(cx, i128::from({}), {}, {})?;",
                        place.value(&suffix),
                        i128_lit(lo),
                        i128_lit(hi)
                    ));
                }
            }
            t if t.is_float() => {
                // Always emitted: client input requires finiteness at run time (C§5.13).
                let lo = range.map_or(format!("{OPT}::None"), |r| {
                    format!("{OPT}::Some({})", f64_lit(r.min))
                });
                let hi = range.map_or(format!("{OPT}::None"), |r| {
                    format!("{OPT}::Some({})", f64_lit(r.max))
                });
                let v = place.value(&suffix);
                let v = if *t == Ty::F32 {
                    format!("f64::from({v})")
                } else {
                    v
                };
                out.push(format!(
                    "rt::float(cx, {v}, {lo}, {hi}, {finite}, {allow})?;"
                ));
            }
            Ty::String => {
                if let Some(n) = cons.max_len {
                    out.push(format!(
                        "rt::max_len(cx, {}.len(), {n})?;",
                        place.recv(&suffix)
                    ));
                }
            }
            Ty::List { elem } => {
                if let Some(n) = cons.max_len {
                    out.push(format!(
                        "rt::max_len(cx, {}.len(), {n})?;",
                        place.recv(&suffix)
                    ));
                }
                if **elem != Ty::U8 {
                    let i = *var;
                    *var = var.saturating_add(1);
                    let mut inner = Vec::new();
                    let p = Place::Ref(format!("v{i}"));
                    self.checks(
                        &p,
                        elem,
                        &EMPTY_TAGS,
                        (finite, allow),
                        var,
                        depth.saturating_add(1),
                        &mut inner,
                    );
                    if !inner.is_empty() {
                        out.push(format!(
                            "for (i{i}, v{i}) in {}.iter().enumerate() {{",
                            place.recv(&suffix)
                        ));
                        out.push(format!("    cx.index(i{i});"));
                        out.extend(inner.into_iter().map(|l| format!("    {l}")));
                        out.push("    cx.leave();".into());
                        out.push("}".into());
                    }
                }
            }
            Ty::Option { inner } => {
                let i = *var;
                *var = var.saturating_add(1);
                let mut lines = Vec::new();
                let p = Place::Ref(format!("v{i}"));
                self.checks(
                    &p,
                    inner,
                    own,
                    (finite, allow),
                    var,
                    depth.saturating_add(1),
                    &mut lines,
                );
                if !lines.is_empty() {
                    out.push(format!(
                        "if let {OPT}::Some(v{i}) = {} {{",
                        place.reference(&suffix)
                    ));
                    out.extend(lines.into_iter().map(|l| format!("    {l}")));
                    out.push("}".into());
                }
            }
            Ty::Tuple { items } => {
                for (n, t) in items.iter().enumerate() {
                    let mut lines = Vec::new();
                    let p = Place::Owned(format!("{}.{n}", place.recv(&suffix)));
                    self.checks(
                        &p,
                        t,
                        &EMPTY_TAGS,
                        (finite, allow),
                        var,
                        depth.saturating_add(1),
                        &mut lines,
                    );
                    if !lines.is_empty() {
                        out.push(format!("cx.enter(\"{n}\");"));
                        out.extend(lines);
                        out.push("cx.leave();".into());
                    }
                }
            }
            Ty::Result { ok, err } => {
                for (case, t) in [("Ok", ok), ("Err", err)] {
                    let Some(t) = t else { continue };
                    let i = *var;
                    *var = var.saturating_add(1);
                    let mut lines = Vec::new();
                    let p = Place::Ref(format!("v{i}"));
                    self.checks(
                        &p,
                        t,
                        &EMPTY_TAGS,
                        (false, false),
                        var,
                        depth.saturating_add(1),
                        &mut lines,
                    );
                    if !lines.is_empty() {
                        out.push(format!(
                            "if let {RES}::{case}(v{i}) = {} {{",
                            place.reference(&suffix)
                        ));
                        out.extend(lines.into_iter().map(|l| format!("    {l}")));
                        out.push("}".into());
                    }
                }
            }
            Ty::Named { r#ref } => {
                if let Some(def) = self.index.ty(r#ref)
                    && matches!(def.kind, TypeKind::Record { .. } | TypeKind::Variant { .. })
                {
                    out.push(format!(
                        "rt::Validate::validate_in({}, cx)?;",
                        place.reference(&suffix)
                    ));
                }
            }
            _ => {}
        }
    }

    fn validate_impl(&self, out: &mut String, t: &'a TypeDef) {
        let name = names::rust_type(&t.name);
        let mut body: Vec<String> = Vec::new();
        let mut var = 0u32;
        match &t.kind {
            TypeKind::Record { fields } => {
                for f in fields {
                    let mut lines = Vec::new();
                    let place = Place::Owned(format!("self.{}", names::rust_ident(&f.name)));
                    self.checks(
                        &place,
                        &f.ty,
                        &f.tags,
                        (false, false),
                        &mut var,
                        0,
                        &mut lines,
                    );
                    if !lines.is_empty() {
                        body.push(format!("cx.enter({});", lit(&f.name)));
                        body.extend(lines);
                        body.push("cx.leave();".into());
                    }
                }
            }
            TypeKind::Variant { cases } => {
                let mut arms = Vec::new();

                for c in cases {
                    let Some(ct) = &c.ty else { continue };
                    let n = var;
                    var = var.saturating_add(1);
                    let mut lines = Vec::new();
                    let place = Place::Ref(format!("v{n}"));
                    self.checks(
                        &place,
                        ct,
                        &EMPTY_TAGS,
                        (false, false),
                        &mut var,
                        0,
                        &mut lines,
                    );
                    if !lines.is_empty() {
                        arms.push((c.name.clone(), n, lines));
                    }
                }
                if arms.len() == 1 && cases.len() > 1 {
                    if let Some((case, n, lines)) = arms.pop() {
                        body.push(format!(
                            "if let Self::{}(v{n}) = self {{",
                            names::rust_type(&case)
                        ));
                        body.push(format!("    cx.enter({});", lit(&case)));
                        body.extend(lines.into_iter().map(|l| format!("    {l}")));
                        body.push("    cx.leave();".into());
                        body.push("}".into());
                    }
                } else if !arms.is_empty() {
                    body.push("match self {".into());
                    let all = arms.len() == cases.len();
                    for (case, n, lines) in arms {
                        body.push(format!("    Self::{}(v{n}) => {{", names::rust_type(&case)));
                        body.push(format!("        cx.enter({});", lit(&case)));
                        body.extend(lines.into_iter().map(|l| format!("        {l}")));
                        body.push("        cx.leave();".into());
                        body.push("    }".into());
                    }
                    if !all {
                        body.push("    _ => {}".into());
                    }
                    body.push("}".into());
                }
            }
            _ => return,
        }
        let _ = writeln!(out, "    impl rt::Validate for {name} {{");
        let _ = writeln!(
            out,
            "        fn validate_in(&self, cx: &mut rt::Cx) -> {RES}<(), rt::ValidationError> {{"
        );
        if body.is_empty() {
            let _ = writeln!(out, "            let _ = cx;");
        }
        for l in body {
            let _ = writeln!(out, "            {l}");
        }
        let _ = writeln!(out, "            Ok(())");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
    }

    // ------------------------------------------------------------------ types

    fn emit_type(&self, out: &mut String, i: &Interface, t: &'a TypeDef) {
        let name = names::rust_type(&t.name);
        let mut doc = doc_lines(&t.docs);
        if !doc.is_empty() {
            doc.push(String::new());
        }
        doc.push(format!("`{}.{}`, {}.", i.path, t.name, t.gate.describe()));
        let tags = t.tags.canonical_sorted();
        if !tags.is_empty() {
            doc.push(format!("`@vn {tags}`"));
        }
        rdoc(out, "    ", &doc);
        if let Some(d) = t.gate.deprecated() {
            let by = t.tags.value("replaced-by").unwrap_or("");
            let _ = writeln!(
                out,
                "    #[deprecated(since = {}, note = {})]",
                lit(d),
                lit(&format!("use {by}"))
            );
        }
        match &t.kind {
            TypeKind::Alias { target } => {
                if Self::is_newtype(t) {
                    let inner = self.ty(&i.path, target);
                    let (base, _) = self.index.unalias(target);
                    let derives = match base {
                        b if b.is_int() || *b == Ty::Bool || *b == Ty::Char => {
                            "Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash"
                        }
                        b if b.is_float() => "Clone, Copy, Debug, Default, PartialEq, PartialOrd",
                        Ty::String => "Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash",
                        Ty::List { elem } if elem.is_int() => {
                            "Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash"
                        }
                        _ => "Clone, Debug, PartialEq",
                    };
                    let _ = writeln!(out, "    #[derive({derives})]");
                    let _ = writeln!(out, "    pub struct {name}(pub {inner});");
                } else {
                    let _ = writeln!(out, "    pub type {name} = {};", self.ty(&i.path, target));
                }
            }
            TypeKind::Record { fields } => {
                // Records of options only (`@vn options` records) have an all-`None` default.
                let all_options = fields.iter().all(|f| matches!(f.ty, Ty::Option { .. }));
                if all_options {
                    let _ = writeln!(out, "    #[derive(Clone, Debug, PartialEq, Default)]");
                } else {
                    let _ = writeln!(out, "    #[derive(Clone, Debug, PartialEq)]");
                }
                let _ = writeln!(out, "    pub struct {name} {{");
                for f in fields {
                    let mut d = doc_lines(&f.docs);
                    let tags = f.tags.canonical_sorted();
                    if !tags.is_empty() {
                        d.push(format!("`@vn {tags}`"));
                    }
                    rdoc(out, "        ", &d);
                    let _ = writeln!(
                        out,
                        "        pub {}: {},",
                        names::rust_ident(&f.name),
                        self.ty(&i.path, &f.ty)
                    );
                }
                let _ = writeln!(out, "    }}");
                self.validate_impl(out, t);
            }
            TypeKind::Variant { cases } => {
                let _ = writeln!(out, "    #[derive(Clone, Debug, PartialEq)]");
                if t.tags.has("open") {
                    let _ = writeln!(out, "    #[non_exhaustive]");
                }
                let _ = writeln!(out, "    pub enum {name} {{");
                for c in cases {
                    rdoc(out, "        ", &doc_lines(&c.docs));
                    match &c.ty {
                        None => {
                            let _ = writeln!(out, "        {},", names::rust_type(&c.name));
                        }
                        Some(ct) => {
                            let _ = writeln!(
                                out,
                                "        {}({}),",
                                names::rust_type(&c.name),
                                self.ty(&i.path, ct)
                            );
                        }
                    }
                }
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    impl {name} {{");
                let _ = writeln!(out, "        /// The WIT case name.");
                let _ = writeln!(out, "        pub fn case(&self) -> &'static str {{");
                let _ = writeln!(out, "            match self {{");
                for c in cases {
                    let pat = if c.ty.is_some() { "(_)" } else { "" };
                    let _ = writeln!(
                        out,
                        "                Self::{}{pat} => {},",
                        names::rust_type(&c.name),
                        lit(&c.name)
                    );
                }
                if cases.is_empty() {
                    let _ = writeln!(out, "                _ => \"\",");
                }
                let _ = writeln!(out, "            }}");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(out, "    }}");
                self.validate_impl(out, t);
            }
            TypeKind::Enum { cases } => {
                let _ = writeln!(
                    out,
                    "    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]"
                );
                if t.tags.has("open") {
                    let _ = writeln!(out, "    #[non_exhaustive]");
                }
                let _ = writeln!(out, "    pub enum {name} {{");
                for c in cases {
                    rdoc(out, "        ", &doc_lines(&c.docs));
                    let _ = writeln!(out, "        {},", names::rust_type(&c.name));
                }
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    impl {name} {{");
                let list: Vec<String> = cases.iter().map(|c| lit(&c.name)).collect();
                let _ = writeln!(
                    out,
                    "        /// Every WIT case name, in declaration order."
                );
                let _ = writeln!(
                    out,
                    "        pub const CASES: &'static [&'static str] = &[{}];",
                    list.join(", ")
                );
                let _ = writeln!(out, "        /// The WIT case name.");
                let _ = writeln!(out, "        pub fn as_str(&self) -> &'static str {{");
                let _ = writeln!(out, "            match self {{");
                for c in cases {
                    let _ = writeln!(
                        out,
                        "                Self::{} => {},",
                        names::rust_type(&c.name),
                        lit(&c.name)
                    );
                }
                if cases.is_empty() {
                    let _ = writeln!(out, "                _ => \"\",");
                }
                let _ = writeln!(out, "            }}");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(
                    out,
                    "        /// Parse a WIT case name; unknown cases are rejected (ADR-0006 §8)."
                );
                let _ = writeln!(out, "        pub fn parse(s: &str) -> {OPT}<Self> {{");
                let _ = writeln!(out, "            match s {{");
                for c in cases {
                    let _ = writeln!(
                        out,
                        "                {} => {OPT}::Some(Self::{}),",
                        lit(&c.name),
                        names::rust_type(&c.name)
                    );
                }
                let _ = writeln!(out, "                _ => {OPT}::None,");
                let _ = writeln!(out, "            }}");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(out, "    }}");
            }
            TypeKind::Flags { flags } => {
                let bits = if flags.len() > 32 { "u64" } else { "u32" };
                let _ = writeln!(
                    out,
                    "    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]"
                );
                let _ = writeln!(out, "    pub struct {name}(pub {bits});");
                let _ = writeln!(out, "    impl {name} {{");
                for (n, fl) in flags.iter().enumerate() {
                    rdoc(out, "        ", &doc_lines(&fl.docs));
                    let _ = writeln!(
                        out,
                        "        pub const {}: Self = Self(1 << {n});",
                        names::screaming(&fl.name)
                    );
                }
                let list: Vec<String> = flags.iter().map(|c| lit(&c.name)).collect();
                let _ = writeln!(out, "        /// Flag names by bit.");
                let _ = writeln!(
                    out,
                    "        pub const NAMES: &'static [&'static str] = &[{}];",
                    list.join(", ")
                );
                let _ = writeln!(out, "        /// True if every bit of `other` is set.");
                let _ = writeln!(
                    out,
                    "        pub const fn contains(self, other: Self) -> bool {{"
                );
                let _ = writeln!(out, "            self.0 & other.0 == other.0");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(out, "        /// The union of both sets.");
                let _ = writeln!(
                    out,
                    "        pub const fn union(self, other: Self) -> Self {{"
                );
                let _ = writeln!(out, "            Self(self.0 | other.0)");
                let _ = writeln!(out, "        }}");
                let _ = writeln!(out, "    }}");
            }
            TypeKind::Resource { .. } => {
                let _ = writeln!(out, "    #[derive(Clone, Debug, PartialEq, Eq, Hash)]");
                let _ = writeln!(out, "    pub struct {name} {{");
                let _ = writeln!(
                    out,
                    "        /// The host's handle representation (node-local, never on the wire)."
                );
                let _ = writeln!(out, "        pub rep: u32,");
                let _ = writeln!(out, "    }}");
            }
        }
    }

    // ------------------------------------------------------------------ traits

    fn ret(&self, cur: &str, f: &Function) -> String {
        let inner = f.result.as_ref().map(|r| self.ty(cur, r));
        if f.is_async {
            format!(
                " -> rt::HostFuture<{}>",
                inner.unwrap_or_else(|| "()".into())
            )
        } else {
            inner.map_or(String::new(), |r| format!(" -> {r}"))
        }
    }

    fn params(&self, cur: &str, f: &Function) -> Vec<String> {
        f.params
            .iter()
            .map(|p| format!("{}: {}", names::rust_ident(&p.name), self.ty(cur, &p.ty)))
            .collect()
    }

    fn fn_doc(&self, i: &Interface, f: &Function, name: &str) -> Vec<String> {
        let mut lines = doc_lines(&f.docs);
        if !lines.is_empty() {
            lines.push(String::new());
        }
        let mut facts = vec![format!("`{}#{name}`, {}", i.path, f.gate.describe())];
        let d = delivery(self.pkg, i, f);
        if !d.is_empty() {
            facts.push(format!("delivery: {d}"));
        }
        let tags = f.tags.canonical_sorted();
        if !tags.is_empty() {
            facts.push(format!("`@vn {tags}`"));
        }
        lines.push(facts.join("; "));
        lines
    }

    fn deprecated_attr(out: &mut String, indent: &str, f: &Function) {
        if let Some(d) = f.gate.deprecated() {
            let by = f.tags.value("replaced-by").unwrap_or("");
            let _ = writeln!(
                out,
                "{indent}#[deprecated(since = {}, note = {})]",
                lit(d),
                lit(&format!("use {by}"))
            );
        }
    }

    fn caller_ctx(&self, cur: &str) -> Option<String> {
        let r = TypeRef {
            iface: "vn:types/server".into(),
            name: "caller-context".into(),
        };
        self.index.ty(&r).map(|_| self.type_path(cur, &r))
    }

    fn emit_trait(&self, out: &mut String, i: &Interface, kind: &str) {
        let (title, ctx) = match kind {
            "Host" => (
                format!(
                    "Host side of `{}`: implemented by the server and the client core (`Ctx` is the runtime's caller context; registration functions, which take a `handler`, are the runtime's and not part of the trait).",
                    i.path
                ),
                None,
            ),
            "Dispatch" => (
                format!(
                    "Script side of `{}`: the runtime delivers these into the VM (implemented for every `rt::Deliver`; `None` when no handler ran or its result did not decode).",
                    i.path
                ),
                None,
            ),
            "Exports" => (
                format!(
                    "Callee side of the exports `{}` (synchronous, one executor).",
                    i.path
                ),
                self.caller_ctx(&i.path),
            ),
            "Service" => (
                format!(
                    "Callee side of the service `{}` (at-least-once, one CallId, 20 s deadline).",
                    i.path
                ),
                self.caller_ctx(&i.path),
            ),
            _ => (
                format!(
                    "Callee side of the plugin service `{}` (P8); `ctx.attested` is host-verified (P6).",
                    i.path
                ),
                self.caller_ctx(&i.path),
            ),
        };
        let host = kind == "Host";
        let dispatch = kind == "Dispatch";
        let fns: Vec<&Function> = i
            .functions
            .iter()
            .filter(|f| !(host && super::rust_bind::is_registration(f)))
            .collect();
        let has_resources = host
            && i.types
                .iter()
                .any(|t| matches!(t.kind, TypeKind::Resource { .. }));
        if host && fns.is_empty() && !has_resources {
            return;
        }
        rdoc(out, "    ", &[title]);
        if host {
            let _ = writeln!(out, "    pub trait Host<Ctx: ?Sized> {{");
        } else {
            let _ = writeln!(out, "    pub trait {kind} {{");
        }
        for f in fns {
            rdoc(out, "        ", &self.fn_doc(i, f, &f.name));
            Self::deprecated_attr(out, "        ", f);
            let mut params = vec![if host || dispatch {
                "&self".to_string()
            } else {
                "&mut self".to_string()
            }];
            if host {
                params.push("ctx: &Ctx".to_string());
            }
            if let Some(c) = &ctx {
                params.push(format!("ctx: &{c}"));
            }
            params.extend(self.params_p(&i.path, f));
            let ret = if dispatch {
                self.dispatch_ret(&i.path, f)
            } else {
                self.ret_p(&i.path, f)
            };
            let _ = writeln!(
                out,
                "        fn {}({}){ret};",
                names::rust_ident(&f.name),
                params.join(", ")
            );
        }
        if has_resources {
            for t in &i.types {
                let TypeKind::Resource { methods } = &t.kind else {
                    continue;
                };
                let rname = names::rust_type(&t.name);
                let rid = names::snake(&t.name);
                for m in methods {
                    let full = format!("{}.{}", t.name, m.name);
                    rdoc(out, "        ", &self.fn_doc(i, m, &full));
                    Self::deprecated_attr(out, "        ", m);
                    let mut params = vec!["&self".to_string(), "ctx: &Ctx".to_string()];
                    let fname = match m.kind {
                        FnKind::Method => {
                            params.push(format!("this: &{rname}"));
                            format!("{rid}_{}", names::snake(&m.name))
                        }
                        FnKind::Constructor => format!("{rid}_new"),
                        _ => format!("{rid}_{}", names::snake(&m.name)),
                    };
                    params.extend(self.params(&i.path, m));
                    let ret = if m.kind == FnKind::Constructor {
                        format!(" -> {rname}")
                    } else {
                        self.ret(&i.path, m)
                    };
                    let _ = writeln!(
                        out,
                        "        fn {}({}){ret};",
                        names::rust_ident(&fname),
                        params.join(", ")
                    );
                }
                let _ = writeln!(
                    out,
                    "        /// Release a `{}` handle (the script dropped or disposed it).",
                    t.name
                );
                let _ = writeln!(
                    out,
                    "        fn {}(&self, ctx: &Ctx, this: {rname});",
                    names::rust_ident(&format!("{rid}_drop"))
                );
            }
        }
        let _ = writeln!(out, "    }}");
        if dispatch {
            let _ = writeln!(out);
            self.deliver_impl(out, i);
        }
    }

    /// Parameters with typed payloads (`@vn payload=<param>`) as `rt::Val`.
    fn params_p(&self, cur: &str, f: &Function) -> Vec<String> {
        let payload = super::rust_bind::payload_param(f);
        f.params
            .iter()
            .map(|p| {
                format!(
                    "{}: {}",
                    names::rust_ident(&p.name),
                    self.ty_p(cur, &p.ty, payload == Some(p.name.as_str()))
                )
            })
            .collect()
    }

    /// The return type with a typed result payload (`@vn payload=result`) as `rt::Val`.
    fn ret_p(&self, cur: &str, f: &Function) -> String {
        let pres = super::rust_bind::payload_result(f);
        let inner = f.result.as_ref().map(|r| self.ty_p(cur, r, pres));
        if f.is_async {
            format!(
                " -> rt::HostFuture<{}>",
                inner.unwrap_or_else(|| "()".into())
            )
        } else {
            inner.map_or(String::new(), |r| format!(" -> {r}"))
        }
    }

    /// A `Dispatch` return type: `Option<R>` (no handler, or a result that did not decode).
    fn dispatch_ret(&self, cur: &str, f: &Function) -> String {
        let pres = super::rust_bind::payload_result(f);
        let inner = f.result.as_ref().map(|r| self.ty_p(cur, r, pres));
        match (inner, f.is_async) {
            (None, false) => String::new(),
            (None, true) => format!(" -> rt::HostFuture<{OPT}<()>>"),
            (Some(r), false) => format!(" -> {OPT}<{r}>"),
            (Some(r), true) => format!(" -> rt::HostFuture<{OPT}<{r}>>"),
        }
    }

    pub(super) fn trait_kinds(i: &Interface) -> Vec<&'static str> {
        if i.tags.has("plugin-service") {
            return vec!["Plugin"];
        }
        if i.tags.has("service") {
            return vec!["Service"];
        }
        if i.tags.has("export") {
            return vec!["Exports"];
        }
        let has_fns = !i.functions.is_empty()
            || i.types
                .iter()
                .any(|t| matches!(t.kind, TypeKind::Resource { .. }));
        if !has_fns {
            return Vec::new();
        }
        match i.role.as_str() {
            "export" => vec!["Dispatch"],
            "both" => vec!["Host", "Dispatch"],
            _ => vec!["Host"],
        }
    }

    fn iface_kind(i: &Interface) -> &'static str {
        match Self::trait_kinds(i).first().copied() {
            Some("Plugin") => "plugin-service",
            Some("Service") => "service",
            Some("Exports") => "export",
            Some("Dispatch") => "dispatch",
            Some(_) => "host",
            None => "types",
        }
    }

    // ------------------------------------------------------------------ validators

    fn fn_validators(
        &self,
        out: &mut String,
        i: &'a Interface,
        f: &'a Function,
        fname: &str,
        this: Option<&str>,
    ) {
        let mut var = 0u32;
        let mut body = Vec::new();
        for p in &f.params {
            let mut lines = Vec::new();
            let place = Place::Ref(names::rust_ident(&p.name));
            self.checks(
                &place,
                &p.ty,
                &p.tags,
                (false, false),
                &mut var,
                0,
                &mut lines,
            );
            if !lines.is_empty() {
                body.push(format!("cx.enter({});", lit(&p.name)));
                body.extend(lines);
                body.push("cx.leave();".into());
            }
        }
        if !body.is_empty() {
            let mut params = vec!["cx: &mut rt::Cx".to_string()];
            if let Some(t) = this {
                params.push(format!("this: &{t}"));
            }
            let payload = super::rust_bind::payload_param(f);
            for p in &f.params {
                let ty = if payload == Some(p.name.as_str()) {
                    "rt::Val".to_string()
                } else {
                    self.owned(&i.path, &p.ty)
                };
                params.push(format!("{}: &{ty}", names::rust_ident(&p.name)));
            }
            let _ = writeln!(
                out,
                "    /// Validate the arguments of `{}#{fname}` (ADR-0006 §8).",
                i.path
            );
            let _ = writeln!(
                out,
                "    pub fn {}({}) -> {RES}<(), rt::ValidationError> {{",
                names::rust_ident(&format!("validate_{}_args", names::snake(fname))),
                params.join(", ")
            );
            for l in body {
                let _ = writeln!(out, "        {l}");
            }
            let _ = writeln!(out, "        Ok(())");
            let _ = writeln!(out, "    }}");
        }
        if let Some(r) = &f.result {
            let mut lines = Vec::new();

            let place = Place::Ref("result".into());
            self.checks(
                &place,
                r,
                &EMPTY_TAGS,
                (false, false),
                &mut var,
                0,
                &mut lines,
            );
            if !lines.is_empty() {
                let _ = writeln!(
                    out,
                    "    /// Validate a result of `{}#{fname}` (plugin and service results, ADR-0006 §8).",
                    i.path
                );
                let _ = writeln!(
                    out,
                    "    pub fn {}(cx: &mut rt::Cx, result: &{}) -> {RES}<(), rt::ValidationError> {{",
                    names::rust_ident(&format!("validate_{}_result", names::snake(fname))),
                    self.ty_p(&i.path, r, super::rust_bind::payload_result(f))
                );
                for l in lines {
                    let _ = writeln!(out, "        {l}");
                }
                let _ = writeln!(out, "        Ok(())");
                let _ = writeln!(out, "    }}");
            }
        }
        self.receipt_checker(out, i, f, fname);
    }

    /// `check_<fn>_receipt(args, event)`: every `receipt-bind` pair equal (P6), run by the plugin
    /// host or service runtime after verifying the receipt and before invoking.
    fn receipt_checker(&self, out: &mut String, i: &Interface, f: &Function, fname: &str) {
        let Some(event) = f.tags.value("receipt") else {
            return;
        };
        let Some((ev_iface, ev_def)) = self.index.ty_path(event) else {
            return;
        };
        let ev_ref = TypeRef {
            iface: ev_iface.path.clone(),
            name: ev_def.name.clone(),
        };
        let TypeKind::Record { fields: ev_fields } = &ev_def.kind else {
            return;
        };
        let binds: Vec<(String, String)> = f
            .tags
            .args("receipt-bind")
            .map(|a| {
                a.split(',')
                    .filter_map(|p| {
                        p.split_once('=')
                            .map(|(l, r)| (l.trim().to_string(), r.trim().to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut params = vec![];
        for p in &f.params {
            params.push(format!(
                "{}: &{}",
                names::rust_ident(&p.name),
                self.owned(&i.path, &p.ty)
            ));
        }
        params.push(format!("event: &{}", self.type_path(&i.path, &ev_ref)));
        let _ = writeln!(
            out,
            "    /// P6: the arguments of `{}#{fname}` bound to the attested `{event}` (`receipt-bind`).",
            i.path
        );
        let _ = writeln!(
            out,
            "    pub fn {}({}) -> {RES}<(), rt::ValidationError> {{",
            names::rust_ident(&format!("check_{}_receipt", names::snake(fname))),
            params.join(", ")
        );
        let _ = writeln!(
            out,
            "        let cx = rt::Cx::new({}, false);",
            lit(&format!("{}#{fname}", i.path))
        );
        for (lhs, rhs) in &binds {
            let mut parts = lhs.split('.');
            let Some(first) = parts.next() else { continue };
            let Some(param) = f.param(first) else {
                continue;
            };
            let mut expr = names::rust_ident(first);
            let mut ty = &param.ty;
            for part in parts {
                let (base, aliases) = self.index.unalias(ty);
                let _ = aliases;
                let Ty::Named { r#ref } = base else { break };
                let Some(TypeDef {
                    kind: TypeKind::Record { fields },
                    ..
                }) = self.index.ty(r#ref)
                else {
                    break;
                };
                let Some(fl) = fields.iter().find(|x| x.name == part) else {
                    break;
                };
                expr.push('.');
                expr.push_str(&names::rust_ident(part));
                ty = &fl.ty;
            }
            let unwrap = |t: &Ty| -> String {
                let (_, aliases) = self.index.unalias(t);
                aliases
                    .iter()
                    .filter(|a| Self::is_newtype(a))
                    .map(|_| ".0")
                    .collect()
            };
            let Some(ev_field) = ev_fields.iter().find(|x| x.name == *rhs) else {
                continue;
            };
            let a = format!("{expr}{}", unwrap(ty));
            let b = format!("event.{}{}", names::rust_ident(rhs), unwrap(&ev_field.ty));
            let _ = writeln!(
                out,
                "        rt::bind(&cx, {}, {}, &{a}, &{b})?;",
                lit(lhs),
                lit(rhs)
            );
        }
        let _ = writeln!(out, "        let _ = event;");
        let _ = writeln!(out, "        Ok(())");
        let _ = writeln!(out, "    }}");
    }

    // ------------------------------------------------------------------ metadata

    fn fn_info(&self, i: &Interface, f: &Function, name: &str) -> String {
        let t = &f.tags;
        let callers: Vec<String> = t
            .value("callers")
            .map(|c| c.split(',').map(lit).collect())
            .unwrap_or_default();
        let binds: Vec<String> = t
            .args("receipt-bind")
            .map(|a| {
                a.split(',')
                    .filter_map(|p| p.split_once('='))
                    .map(|(l, r)| format!("({}, {})", lit(l.trim()), lit(r.trim())))
                    .collect()
            })
            .unwrap_or_default();
        let max_results = t.value("max-results").and_then(|v| parse_u64(v).ok());
        format!(
            "rt::FnInfo {{ name: {}, capability: {}, is_async: {}, delivery: {}, cost: {}, callers: &[{}], mutating: {}, fenced: {}, spatial: {}, yields: {}, errors_as_values: {}, receipt: {}, receipt_bind: &[{}], max_results: {}, hook: {}, since: {}, unstable: {}, deprecated: {} }}",
            lit(name),
            opt_lit(t.value("capability")),
            f.is_async,
            lit(delivery(self.pkg, i, f)),
            opt_lit(t.value("cost")),
            callers.join(", "),
            t.has("mutating"),
            t.has("fenced"),
            t.has("spatial"),
            t.has("yields"),
            f.errors_as_values(),
            opt_lit(t.value("receipt")),
            binds.join(", "),
            opt_num(max_results),
            opt_lit(t.value("hook")),
            opt_lit(f.gate.since()),
            opt_lit(f.gate.unstable_feature()),
            opt_lit(f.gate.deprecated()),
        )
    }

    fn iface_info(&self, out: &mut String, i: &Interface) {
        let mut fns: Vec<String> = i
            .functions
            .iter()
            .map(|f| self.fn_info(i, f, &f.name))
            .collect();
        for t in &i.types {
            if let TypeKind::Resource { methods } = &t.kind {
                for m in methods {
                    fns.push(self.fn_info(i, m, &format!("{}.{}", t.name, m.name)));
                }
            }
        }
        let sides: Vec<String> = i.sides.iter().map(|s| lit(s)).collect();
        let _ = writeln!(
            out,
            "    /// Capability and badge metadata of `{}`.",
            i.path
        );
        let _ = writeln!(out, "    pub const INFO: rt::IfaceInfo = rt::IfaceInfo {{");
        let _ = writeln!(out, "        path: {},", lit(&i.path));
        let _ = writeln!(out, "        capability: {},", lit(i.capability()));
        let _ = writeln!(out, "        grant: {},", i.tags.has("capability"));
        let _ = writeln!(out, "        server_only: {},", i.is_server_only());
        let _ = writeln!(
            out,
            "        exclusive_with: {},",
            opt_lit(i.tags.value("exclusive-with"))
        );
        let _ = writeln!(
            out,
            "        first_party_only: {},",
            i.tags.value("provenance") == Some("first-party")
        );
        let _ = writeln!(out, "        consent: {},", i.tags.has("consent"));
        let _ = writeln!(out, "        kind: {},", lit(Self::iface_kind(i)));
        let _ = writeln!(out, "        sides: &[{}],", sides.join(", "));
        let _ = writeln!(out, "        since: {},", opt_lit(i.gate.since()));
        let _ = writeln!(
            out,
            "        unstable: {},",
            opt_lit(i.gate.unstable_feature())
        );
        let _ = writeln!(out, "        deprecated: {},", opt_lit(i.gate.deprecated()));
        if fns.is_empty() {
            let _ = writeln!(out, "        functions: &[],");
        } else {
            let _ = writeln!(out, "        functions: &[");
            for f in fns {
                let _ = writeln!(out, "            {f},");
            }
            let _ = writeln!(out, "        ],");
        }
        let _ = writeln!(out, "    }};");
    }

    /// Dotted field paths of `entity-id` values and `reach` claims inside a record.
    fn marks(&self, prefix: &str, ty: &Ty, depth: u32, ids: &mut Vec<String>) {
        if depth > 16 {
            return;
        }
        let (base, aliases) = self.index.unalias(ty);
        if aliases.iter().any(|a| a.tags.has("entity-id")) {
            ids.push(prefix.to_string());
            return;
        }
        match base {
            Ty::Option { inner } => self.marks(prefix, inner, depth.saturating_add(1), ids),
            Ty::List { elem } => {
                self.marks(&format!("{prefix}[]"), elem, depth.saturating_add(1), ids)
            }
            Ty::Tuple { items } => {
                for (n, t) in items.iter().enumerate() {
                    self.marks(&format!("{prefix}.{n}"), t, depth.saturating_add(1), ids);
                }
            }
            Ty::Named { r#ref } => {
                if let Some(def) = self.index.ty(r#ref) {
                    match &def.kind {
                        TypeKind::Record { fields } => {
                            for f in fields {
                                let p = if prefix.is_empty() {
                                    f.name.clone()
                                } else {
                                    format!("{prefix}.{}", f.name)
                                };
                                self.marks(&p, &f.ty, depth.saturating_add(1), ids);
                            }
                        }
                        TypeKind::Variant { cases } => {
                            for c in cases {
                                if let Some(ct) = &c.ty {
                                    let p = if prefix.is_empty() {
                                        c.name.clone()
                                    } else {
                                        format!("{prefix}.{}", c.name)
                                    };
                                    self.marks(&p, ct, depth.saturating_add(1), ids);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn schema_impl(&self, out: &mut String, i: &Interface, t: &TypeDef) {
        let Some(kind) = schema_kind(t) else { return };
        let TypeKind::Record { fields } = &t.kind else {
            return;
        };
        let id = format!("{}.{}", i.path, t.name);
        let mut ids = Vec::new();
        let mut reach = Vec::new();
        for f in fields {
            self.marks(&f.name, &f.ty, 0, &mut ids);
            if let Some(k) = f.tags.value("reach") {
                reach.push(format!("({}, {})", lit(&f.name), lit(k)));
            }
        }
        let tg = &t.tags;
        let rate = tg.value("rate").and_then(|r| parse_rate(r).ok());
        let burst = tg.value("burst").and_then(|r| parse_u64(r).ok());
        let max_bytes = tg.value("max-bytes").and_then(|r| parse_u64(r).ok());
        let ordinal = self.lock.and_then(|l| l.ordinal(&id)).map(u64::from);
        let audience = if tg.has("attest") {
            tg.value("audience")
        } else {
            None
        };
        let ids: Vec<String> = ids.iter().map(|s| lit(s)).collect();
        let name = names::rust_type(&t.name);
        let _ = writeln!(out, "    impl rt::Schema for {name} {{");
        let _ = writeln!(
            out,
            "        const INFO: rt::SchemaInfo = rt::SchemaInfo {{"
        );
        let _ = writeln!(out, "            id: {},", lit(&id));
        let _ = writeln!(out, "            kind: {},", lit(kind));
        let _ = writeln!(out, "            dir: {},", opt_lit(tg.value("dir")));
        let _ = writeln!(out, "            rate_per_s: {},", opt_num(rate));
        let _ = writeln!(out, "            burst: {},", opt_num(burst));
        let _ = writeln!(out, "            max_bytes: {},", opt_num(max_bytes));
        let _ = writeln!(out, "            attest_audience: {},", opt_lit(audience));
        let _ = writeln!(out, "            ordinal: {},", opt_num(ordinal));
        let _ = writeln!(out, "            entity_id_fields: &[{}],", ids.join(", "));
        let _ = writeln!(out, "            reach_fields: &[{}],", reach.join(", "));
        let _ = writeln!(
            out,
            "            replicate: {},",
            opt_lit(if kind == "component" {
                Some(tg.value("replicate").unwrap_or("owner"))
            } else {
                None
            })
        );
        let _ = writeln!(
            out,
            "            persist: {},",
            opt_bool(tg.value("persist"))
        );
        let _ = writeln!(
            out,
            "            space_change: {},",
            opt_lit(tg.value("space-change"))
        );
        let _ = writeln!(out, "            scope: {},", opt_lit(tg.value("scope")));
        let _ = writeln!(out, "            view: {},", opt_bool(tg.value("view")));
        let _ = writeln!(out, "        }};");
        let _ = writeln!(out, "    }}");
    }

    // ------------------------------------------------------------------ modules

    fn iface_module(&self, out: &mut String, i: &'a Interface) {
        let mut doc = doc_lines(&i.docs);
        if !doc.is_empty() {
            doc.push(String::new());
        }
        let mut facts = vec![format!("`{}`, {}", i.path, i.gate.describe())];
        let tags = i.tags.canonical_sorted();
        if !tags.is_empty() {
            facts.push(format!("`@vn {tags}`"));
        }
        if !i.sides.is_empty() {
            facts.push(format!(
                "sides: {}",
                i.sides.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        doc.push(facts.join("; "));
        rdoc(out, "", &doc);
        let _ = writeln!(out, "pub mod {} {{", names::rust_mod(&i.name));
        let _ = writeln!(out, "    use {}::support as rt;", self.root_fw());
        let _ = writeln!(out);
        let _ = writeln!(out, "    /// `{}`.", i.path);
        let _ = writeln!(out, "    pub const PATH: &str = {};", lit(&i.path));
        self.iface_info(out, i);
        for t in &i.types {
            let _ = writeln!(out);
            self.emit_type(out, i, t);
            self.conv_impls(out, i, t);
            self.schema_impl(out, i, t);
        }
        for kind in Self::trait_kinds(i) {
            let _ = writeln!(out);
            self.emit_trait(out, i, kind);
        }
        for f in &i.functions {
            let mut v = String::new();
            self.fn_validators(&mut v, i, f, &f.name, None);
            if !v.is_empty() {
                let _ = writeln!(out);
                out.push_str(&v);
            }
        }
        for t in &i.types {
            let TypeKind::Resource { methods } = &t.kind else {
                continue;
            };
            let rname = names::rust_type(&t.name);
            for m in methods {
                let mut v = String::new();
                let this = (m.kind == FnKind::Method).then_some(rname.as_str());
                self.fn_validators(&mut v, i, m, &format!("{}-{}", t.name, m.name), this);
                if !v.is_empty() {
                    let _ = writeln!(out);
                    out.push_str(&v);
                }
            }
        }
        let _ = writeln!(out, "}}");
    }

    fn package_body(&self, out: &mut String) {
        for (n, i) in self.pkg.interfaces.iter().enumerate() {
            if n > 0 {
                let _ = writeln!(out);
            }
            self.iface_module(out, i);
        }
    }

    fn schema_list(&self, prefix: &str) -> Vec<String> {
        let mut v = Vec::new();
        for i in &self.pkg.interfaces {
            for t in &i.types {
                if schema_kind(t).is_some() {
                    v.push(format!(
                        "&<{prefix}{}::{} as rt::Schema>::INFO",
                        names::rust_mod(&i.name),
                        names::rust_type(&t.name)
                    ));
                }
            }
        }
        v
    }
}

pub(super) fn indent_block(text: &str, by: &str) -> String {
    let mut out = String::new();
    for l in text.lines() {
        if l.is_empty() {
            out.push('\n');
        } else {
            out.push_str(by);
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

fn file_header(out: &mut String, what: &str) {
    for l in header_lines(what) {
        let _ = writeln!(out, "// {l}");
    }
}

fn framework_file(index: &Index<'_>, api: &Api, fw: &[&Package], lock: Option<&Lock>) -> String {
    let mut out = String::new();
    file_header(
        &mut out,
        "Rust host traits, validators and metadata of every vn:* package.",
    );
    let _ = writeln!(
        out,
        "//! The ViNetwork host API (`vn:*`), generated from `sdk/api` (ADR-0006 §5)."
    );
    let _ = writeln!(out, "//!");
    let _ = writeln!(
        out,
        "//! Mount with `#[path = \"<sdk>/types/rust/vn_api.rs\"] mod vn_api;`."
    );
    out.push_str(FILE_ATTRS);
    let _ = writeln!(out);
    let train = fw.iter().find_map(|p| p.version.as_deref()).unwrap_or("");
    let _ = writeln!(out, "/// The `vn:*` version train (ADR-0006 §4.1).");
    let _ = writeln!(out, "pub const TRAIN: &str = {};", lit(train));
    let _ = writeln!(out);
    out.push_str(SUPPORT);
    out.push_str(SUPPORT_BIND);
    let mut infos = Vec::new();
    let mut schemas = Vec::new();
    for p in fw {
        let g = Gen {
            index,
            lock,
            pkg: p,
        };
        let _ = writeln!(out);
        let mut doc = doc_lines(&p.docs);
        if !doc.is_empty() {
            doc.push(String::new());
        }
        doc.push(format!(
            "`{}@{}`.",
            p.name,
            p.version.as_deref().unwrap_or("")
        ));
        rdoc(&mut out, "", &doc);
        let m = pkg_mod(p);
        let _ = writeln!(out, "pub mod {m} {{");
        let mut body = String::new();
        g.package_body(&mut body);
        out.push_str(&indent_block(&body, "    "));
        let _ = writeln!(out, "}}");
        for i in &p.interfaces {
            infos.push(format!("&{m}::{}::INFO", names::rust_mod(&i.name)));
        }
        schemas.extend(g.schema_list(&format!("{m}::")));
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "use self::support as rt;");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/// Every `vn:*` interface (the capability table, ADR-0006 §1)."
    );
    let _ = writeln!(out, "pub const INTERFACES: &[&rt::IfaceInfo] = &[");
    for i in &infos {
        let _ = writeln!(out, "    {i},");
    }
    let _ = writeln!(out, "];");
    let _ = writeln!(out);
    let _ = writeln!(out, "/// Every `vn:*` schema record (codec input).");
    let _ = writeln!(out, "pub const SCHEMAS: &[&rt::SchemaInfo] = &[");
    for s in &schemas {
        let _ = writeln!(out, "    {s},");
    }
    let _ = writeln!(out, "];");
    // exclusions
    let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for p in fw {
        for i in &p.interfaces {
            if let Some(other) = i.tags.value("exclusive-with") {
                let a = i.capability().to_string();
                let b = other.to_string();
                pairs.insert(if a <= b { (a, b) } else { (b, a) });
            }
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/// Capability pairs a resource (with its dependencies and callers) may not hold together."
    );
    let list: Vec<String> = pairs
        .iter()
        .map(|(a, b)| format!("({}, {})", lit(a), lit(b)))
        .collect();
    let _ = writeln!(
        out,
        "pub const EXCLUSIVE: &[(&str, &str)] = &[{}];",
        list.join(", ")
    );
    // worlds
    let _ = writeln!(out);
    let _ = writeln!(out, "/// The side worlds (ADR-0006 §1 \"world = side\").");
    let _ = writeln!(out, "pub const WORLDS: &[rt::WorldInfo] = &[");
    for w in side_worlds(api) {
        let items = |list: &[crate::ir::WorldItem]| -> String {
            list.iter()
                .map(|wi| {
                    format!(
                        "rt::WorldItemInfo {{ iface: {}, unstable: {} }}",
                        lit(&wi.iface),
                        opt_lit(wi.gate.unstable_feature())
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(out, "    rt::WorldInfo {{");
        let _ = writeln!(out, "        side: {},", lit(&w.name));
        let _ = writeln!(out, "        imports: &[{}],", items(&w.imports));
        let _ = writeln!(out, "        exports: &[{}],", items(&w.exports));
        let _ = writeln!(out, "    }},");
    }
    let _ = writeln!(out, "];");
    // binding
    let gens: Vec<Gen<'_>> = fw
        .iter()
        .map(|p| Gen {
            index,
            lock,
            pkg: p,
        })
        .collect();
    let _ = writeln!(out);
    out.push_str(&super::rust_bind::bind_module(&gens));
    // hashes
    if let Some(l) = lock {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "/// Schema hashes per package from `api.lock.json`, checked at Hello (ADR-0006 §5)."
        );
        let _ = writeln!(out, "pub const SCHEMA_HASHES: &[(&str, &str)] = &[");
        for p in fw {
            if let Some(h) = l.schema_hash(&p.name) {
                let _ = writeln!(out, "    ({}, {}),", lit(&p.name), lit(h));
            }
        }
        let _ = writeln!(out, "];");
    }
    out
}

fn package_file(index: &Index<'_>, p: &Package, lock: Option<&Lock>) -> String {
    let g = Gen {
        index,
        lock,
        pkg: p,
    };
    let mut out = String::new();
    file_header(
        &mut out,
        &format!("Rust types, callee traits and validators of `{}`.", p.name),
    );
    let _ = writeln!(
        out,
        "//! `{}@{}` (ADR-0006 §3b, §5).",
        p.name,
        p.version.as_deref().unwrap_or("")
    );
    let _ = writeln!(out, "//!");
    let _ = writeln!(
        out,
        "//! Mount next to `vn_api` (`super::vn_api` must resolve)."
    );
    for l in doc_lines(&p.docs) {
        let _ = writeln!(out, "//! {}", l.trim());
    }
    out.push_str(FILE_ATTRS);
    let _ = writeln!(out);
    let _ = writeln!(out, "/// `{}`.", p.name);
    let _ = writeln!(out, "pub const PACKAGE: &str = {};", lit(&p.name));
    let _ = writeln!(
        out,
        "/// The package version (resource and plugin packages version as a whole)."
    );
    let _ = writeln!(
        out,
        "pub const VERSION: &str = {};",
        lit(p.version.as_deref().unwrap_or(""))
    );
    if let Some(h) = lock.and_then(|l| l.schema_hash(&p.name)) {
        let _ = writeln!(out, "/// Schema hash from the lock file.");
        let _ = writeln!(out, "pub const SCHEMA_HASH: &str = {};", lit(h));
    }
    let _ = writeln!(out);
    g.package_body(&mut out);
    let _ = writeln!(out);
    let _ = writeln!(out, "use super::vn_api::support as rt;");
    let _ = writeln!(out);
    let _ = writeln!(out, "/// Every interface of the package.");
    let _ = writeln!(out, "pub const INTERFACES: &[&rt::IfaceInfo] = &[");
    for i in &p.interfaces {
        let _ = writeln!(out, "    &{}::INFO,", names::rust_mod(&i.name));
    }
    let _ = writeln!(out, "];");
    let _ = writeln!(out);
    let _ = writeln!(out, "/// Every schema record of the package (codec input).");
    let _ = writeln!(out, "pub const SCHEMAS: &[&rt::SchemaInfo] = &[");
    for s in g.schema_list("") {
        let _ = writeln!(out, "    {s},");
    }
    let _ = writeln!(out, "];");
    out
}
