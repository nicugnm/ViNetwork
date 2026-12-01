// SPDX-License-Identifier: MIT OR Apache-2.0
//! IR-driven validators (ADR-0006 §8, contracts §5.13) for schemas known only at run time: resource
//! and plugin packages loaded by gateways, hosts and `vn check`. The generated Rust validators (`vn-idl`
//! `codegen::rust`) apply the same rules to compiled-in types.
//!
//! Checks: shape (every declared field present unless optional, no unknown fields, no duplicates),
//! known variant, enum and flag cases, integer type bounds, `range`, `safe-int` (|v| <= 2^53 - 1) and
//! `entity-id` (>= 1), `max-len` (UTF-8 bytes of strings, bytes of `list<u8>`, list elements),
//! valid UTF-8, finite floats in client input unless `allow-nonfinite` (and wherever `finite`),
//! and the marshalling caps: depth <= 64, <= 65,536 values, <= 16 MiB of string and byte payload
//! [INVENTED, ADR-0006 §8]. [`Value`] is a tree, so it cannot be cyclic; the script binding rejects
//! cyclic tables while marshalling. Every input is untrusted: nothing here panics and the work is
//! bounded by the caps. Validation is not authorization.
//!
//! [`Validator::boundary_corpus`] derives the §8 hostile boundary corpus of a type (min - 1, min,
//! max, max + 1, NaN, +-Inf, -0, `max-len` + 1, invalid UTF-8, unknown case, unknown and missing
//! fields), each case labelled with whether it must be accepted.

use std::collections::BTreeSet;

use crate::constraints::{Constraints, effective};
use crate::ir::{Api, Function, Index, Ty, TypeDef, TypeKind};
use crate::names;
use crate::tags::{EMPTY_TAGS, Tags};

/// A decoded value. Decoders produce these from the wire or from script tables.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Bool(bool),
    /// Any integer (i128 holds every u64 and s64).
    Int(i128),
    Float(f64),
    /// String bytes, checked as UTF-8 here.
    Str(Vec<u8>),
    /// `list<u8>` (a Luau `buffer`).
    Bytes(Vec<u8>),
    List(Vec<Value>),
    /// Field name (WIT kebab-case or script camelCase) and value; absent options are omitted.
    Record(Vec<(String, Value)>),
    /// A variant, enum or result case and its payload.
    Case(String, Option<Box<Value>>),
    Flags(Vec<String>),
    /// `option<T>` (a bare value where an option is expected counts as `Some`).
    Opt(Option<Box<Value>>),
    Tuple(Vec<Value>),
    /// A resource handle (node-local).
    Handle(u32),
}

/// Marshalling caps (ADR-0006 §8 [INVENTED]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_depth: u32,
    pub max_values: u64,
    pub max_bytes: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_depth: 64,
            max_values: 65_536,
            max_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Why a value was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    /// Where, e.g. `acme:shop/types.buy-request.count`.
    pub path: String,
    /// `shape`, `type`, `range`, `max-len`, `utf-8`, `finite`, `unknown-case`, `depth`, `values`, `size`.
    pub rule: &'static str,
    pub detail: String,
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {} ({})", self.path, self.detail, self.rule)
    }
}

/// The largest script-safe integer.
pub const SAFE_INT_MAX: i128 = 9_007_199_254_740_991;

/// Validates [`Value`]s against the types of a loaded [`Api`].
pub struct Validator<'a> {
    index: Index<'a>,
    limits: Limits,
}

struct Walk {
    path: Vec<String>,
    values: u64,
    bytes: u64,
    client: bool,
}

impl Walk {
    fn reject(&self, rule: &'static str, detail: String) -> Rejection {
        Rejection {
            path: self.path.concat(),
            rule,
            detail,
        }
    }
}

/// One boundary-corpus case.
#[derive(Clone, Debug, PartialEq)]
pub struct CorpusCase {
    pub label: String,
    pub value: Value,
    /// True if the validator must accept it.
    pub valid: bool,
}

/// A position's alternatives: (label, value, valid).
type Alts = Vec<(String, Value, bool)>;

/// Upper bound on generated corpus cases per type [INVENTED].
pub const MAX_CORPUS: usize = 10_000;

fn int_bounds(t: &Ty) -> (i128, i128) {
    match t {
        Ty::U8 => (0, 255),
        Ty::U16 => (0, 65_535),
        Ty::U32 => (0, 4_294_967_295),
        Ty::U64 => (0, 18_446_744_073_709_551_615),
        Ty::S8 => (-128, 127),
        Ty::S16 => (-32_768, 32_767),
        Ty::S32 => (-2_147_483_648, 2_147_483_647),
        _ => (-9_223_372_036_854_775_808, 9_223_372_036_854_775_807),
    }
}

/// Effective integer bounds of a position: type, `safe-int`, `entity-id` and `range`.
fn eff_int_bounds(base: &Ty, cons: &Constraints, aliases: &[&TypeDef]) -> (i128, i128) {
    let (mut lo, mut hi) = int_bounds(base);
    if aliases.iter().any(|a| a.tags.has("safe-int")) {
        lo = lo.max(-SAFE_INT_MAX);
        hi = hi.min(SAFE_INT_MAX);
        if aliases.iter().any(|a| a.tags.has("entity-id")) {
            lo = lo.max(1);
        }
    }
    if let Some(r) = cons.range() {
        // Lint guarantees integral bounds within the type; clamp anyway.
        #[allow(clippy::cast_possible_truncation)]
        let (rl, rh) = (r.min.ceil() as i128, r.max.floor() as i128);
        lo = lo.max(rl);
        hi = hi.min(rh);
    }
    (lo, hi)
}

impl<'a> Validator<'a> {
    pub fn new(api: &'a Api) -> Validator<'a> {
        Validator {
            index: Index::new(api),
            limits: Limits::default(),
        }
    }

    pub fn with_limits(api: &'a Api, limits: Limits) -> Validator<'a> {
        Validator {
            index: Index::new(api),
            limits,
        }
    }

    /// The type definition at `pkg/iface.type`.
    pub fn type_def(&self, type_path: &str) -> Option<&'a TypeDef> {
        self.index.ty_path(type_path).map(|(_, t)| t)
    }

    /// True if `type_path` is a `client->*` net event (floats finite unless opted out).
    pub fn is_client_event(&self, type_path: &str) -> bool {
        self.type_def(type_path).is_some_and(|t| {
            t.tags.has("net-event")
                && t.tags
                    .value("dir")
                    .is_some_and(|d| d.starts_with("client->"))
        })
    }

    /// Validate `v` as the named type at `type_path`, as client input if the type is a
    /// `client->*` event or `client_input` is set.
    pub fn validate(
        &self,
        type_path: &str,
        v: &Value,
        client_input: bool,
    ) -> Result<(), Rejection> {
        let Some((iface, def)) = self.index.ty_path(type_path) else {
            return Err(Rejection {
                path: type_path.into(),
                rule: "shape",
                detail: "unknown type".into(),
            });
        };
        let _ = iface;
        let client = client_input || self.is_client_event(type_path);
        let mut w = Walk {
            path: vec![type_path.to_string()],
            values: 1,
            bytes: 0,
            client,
        };
        self.named(&mut w, def, v, 1)
    }

    /// Validate the arguments of `pkg/iface#fn` (or `pkg/iface#res.method`), in parameter order.
    pub fn validate_args(
        &self,
        fn_path: &str,
        args: &[Value],
        client_input: bool,
    ) -> Result<(), Rejection> {
        let Some(f) = self.function(fn_path) else {
            return Err(Rejection {
                path: fn_path.into(),
                rule: "shape",
                detail: "unknown function".into(),
            });
        };
        let mut w = Walk {
            path: vec![fn_path.to_string()],
            values: 0,
            bytes: 0,
            client: client_input,
        };
        if args.len() != f.params.len() {
            return Err(w.reject(
                "shape",
                format!("{} arguments, expected {}", args.len(), f.params.len()),
            ));
        }
        for (p, a) in f.params.iter().zip(args) {
            w.path.push(format!("({})", p.name));
            self.check(&mut w, &p.ty, &p.tags, a, 0, (false, false))?;
            w.path.pop();
        }
        Ok(())
    }

    /// Validate a result of `pkg/iface#fn` (plugin and service results, ADR-0006 §8).
    pub fn validate_result(&self, fn_path: &str, v: &Value) -> Result<(), Rejection> {
        let Some(f) = self.function(fn_path) else {
            return Err(Rejection {
                path: fn_path.into(),
                rule: "shape",
                detail: "unknown function".into(),
            });
        };
        let mut w = Walk {
            path: vec![format!("{fn_path}->")],
            values: 0,
            bytes: 0,
            client: false,
        };
        match &f.result {
            Some(r) => self.check(&mut w, r, &EMPTY_TAGS, v, 0, (false, false)),
            None => Err(w.reject("shape", "the function returns nothing".into())),
        }
    }

    fn function(&self, fn_path: &str) -> Option<&'a Function> {
        let (iface, name) = fn_path.split_once('#')?;
        let i = self.index.iface(iface)?;
        if let Some((res, m)) = name.split_once('.') {
            let t = i.find_type(res)?;
            let TypeKind::Resource { methods } = &t.kind else {
                return None;
            };
            return methods.iter().find(|f| f.name == m);
        }
        i.find_function(name)
    }

    #[allow(clippy::too_many_lines)]
    fn check(
        &self,
        w: &mut Walk,
        ty: &'a Ty,
        own: &'a Tags,
        v: &Value,
        depth: u32,
        inh: (bool, bool),
    ) -> Result<(), Rejection> {
        if depth > self.limits.max_depth {
            return Err(w.reject(
                "depth",
                format!("nested deeper than {}", self.limits.max_depth),
            ));
        }
        w.values = w.values.saturating_add(1);
        if w.values > self.limits.max_values {
            return Err(w.reject(
                "values",
                format!("more than {} values", self.limits.max_values),
            ));
        }
        let (base, cons, aliases) = effective(&self.index, ty, own);
        let finite = cons.finite || inh.0;
        let allow = cons.allow_nonfinite || inh.1;
        let next = depth.saturating_add(1);
        match base {
            Ty::Bool => match v {
                Value::Bool(_) => Ok(()),
                other => Err(w.reject("type", format!("expected a boolean, got {}", kind(other)))),
            },
            t if t.is_int() => {
                let n = match v {
                    Value::Int(n) => *n,
                    Value::Float(f) if f.is_finite() && f.fract() == 0.0 && f.abs() <= 1.0e19 => {
                        #[allow(clippy::cast_possible_truncation)]
                        let n = *f as i128;
                        n
                    }
                    Value::Float(f) => {
                        return Err(w.reject("type", format!("{f} is not an integer")));
                    }
                    other => {
                        return Err(
                            w.reject("type", format!("expected an integer, got {}", kind(other)))
                        );
                    }
                };
                let (tlo, thi) = int_bounds(t);
                if n < tlo || n > thi {
                    return Err(w.reject("type", format!("{n} does not fit {}", t.canonical())));
                }
                let (lo, hi) = eff_int_bounds(t, &cons, &aliases);
                if n < lo || n > hi {
                    return Err(w.reject("range", format!("{n} is outside {lo}..{hi}")));
                }
                Ok(())
            }
            t if t.is_float() => {
                let f = match v {
                    Value::Float(f) => *f,
                    #[allow(clippy::cast_precision_loss)]
                    Value::Int(n) => *n as f64,
                    other => {
                        return Err(
                            w.reject("type", format!("expected a number, got {}", kind(other)))
                        );
                    }
                };
                if !f.is_finite() && (finite || (w.client && !allow)) {
                    return Err(w.reject("finite", format!("{f} is not finite")));
                }
                if *t == Ty::F32 && f.is_finite() && f.abs() > f64::from(f32::MAX) {
                    return Err(w.reject("type", format!("{f} overflows f32")));
                }
                if let Some(r) = cons.range()
                    && (f.is_nan() || f < r.min || f > r.max)
                {
                    return Err(w.reject("range", format!("{f} is outside {}..{}", r.min, r.max)));
                }
                Ok(())
            }
            Ty::Char => match v {
                Value::Str(b) => match std::str::from_utf8(b) {
                    Ok(s) if s.chars().count() == 1 => Ok(()),
                    Ok(_) => Err(w.reject("type", "expected one character".into())),
                    Err(_) => Err(w.reject("utf-8", "invalid UTF-8".into())),
                },
                other => Err(w.reject("type", format!("expected a char, got {}", kind(other)))),
            },
            Ty::String => match v {
                Value::Str(b) => {
                    self.bytes(w, b.len())?;
                    if std::str::from_utf8(b).is_err() {
                        return Err(w.reject("utf-8", "invalid UTF-8".into()));
                    }
                    max_len(w, &cons, b.len())
                }
                other => Err(w.reject("type", format!("expected a string, got {}", kind(other)))),
            },
            Ty::List { elem } if **elem == Ty::U8 => match v {
                Value::Bytes(b) => {
                    self.bytes(w, b.len())?;
                    max_len(w, &cons, b.len())
                }
                other => Err(w.reject("type", format!("expected bytes, got {}", kind(other)))),
            },
            Ty::List { elem } => match v {
                Value::List(items) => {
                    max_len(w, &cons, items.len())?;
                    for (n, item) in items.iter().enumerate() {
                        w.path.push(format!("[{n}]"));
                        self.check(w, elem, &EMPTY_TAGS, item, next, (finite, allow))?;
                        w.path.pop();
                    }
                    Ok(())
                }
                other => Err(w.reject("type", format!("expected a list, got {}", kind(other)))),
            },
            Ty::Option { inner } => match v {
                Value::Opt(None) => Ok(()),
                Value::Opt(Some(x)) => self.check(w, inner, own, x, next, (finite, allow)),
                bare => self.check(w, inner, own, bare, next, (finite, allow)),
            },
            Ty::Tuple { items } => match v {
                Value::Tuple(vals) if vals.len() == items.len() => {
                    for (n, (t, x)) in items.iter().zip(vals).enumerate() {
                        w.path.push(format!(".{n}"));
                        self.check(w, t, &EMPTY_TAGS, x, next, (finite, allow))?;
                        w.path.pop();
                    }
                    Ok(())
                }
                other => Err(w.reject(
                    "type",
                    format!("expected a {}-tuple, got {}", items.len(), kind(other)),
                )),
            },
            Ty::Result { ok, err } => match v {
                Value::Case(c, payload) if c == "ok" || c == "err" => {
                    let t = if c == "ok" { ok } else { err };
                    match (t, payload) {
                        (None, None) => Ok(()),
                        (Some(t), Some(p)) => {
                            w.path.push(format!(".{c}"));
                            self.check(w, t, &EMPTY_TAGS, p, next, (false, false))?;
                            w.path.pop();
                            Ok(())
                        }
                        _ => Err(w.reject("shape", format!("result case `{c}` payload mismatch"))),
                    }
                }
                other => Err(w.reject("type", format!("expected ok or err, got {}", kind(other)))),
            },
            Ty::Own { .. } | Ty::Borrow { .. } => match v {
                Value::Handle(_) => Ok(()),
                other => Err(w.reject("type", format!("expected a handle, got {}", kind(other)))),
            },
            Ty::Named { r#ref } => {
                let Some(def) = self.index.ty(r#ref) else {
                    return Err(w.reject("shape", format!("unknown type {}", r#ref.path())));
                };
                self.named(w, def, v, next)
            }
            Ty::Unsupported { what } => {
                Err(w.reject("type", format!("`{what}` is outside the profile")))
            }
            _ => Err(w.reject("type", "unsupported".into())),
        }
    }

    fn named(
        &self,
        w: &mut Walk,
        def: &'a TypeDef,
        v: &Value,
        depth: u32,
    ) -> Result<(), Rejection> {
        match &def.kind {
            TypeKind::Record { fields } => {
                let Value::Record(given) = v else {
                    return Err(w.reject("type", format!("expected a record, got {}", kind(v))));
                };
                let mut seen: BTreeSet<&str> = BTreeSet::new();
                for (k, _) in given {
                    let known = fields
                        .iter()
                        .find(|f| f.name == *k || names::camel(&f.name) == *k);
                    let Some(f) = known else {
                        return Err(w.reject("shape", format!("unknown field `{k}`")));
                    };
                    if !seen.insert(f.name.as_str()) {
                        return Err(w.reject("shape", format!("duplicate field `{}`", f.name)));
                    }
                }
                for f in fields {
                    let found = given
                        .iter()
                        .find(|(k, _)| f.name == *k || names::camel(&f.name) == *k);
                    w.path.push(format!(".{}", f.name));
                    match found {
                        Some((_, x)) => self.check(w, &f.ty, &f.tags, x, depth, (false, false))?,
                        None => {
                            if !matches!(self.index.unalias(&f.ty).0, Ty::Option { .. }) {
                                return Err(w.reject("shape", "missing field".into()));
                            }
                        }
                    }
                    w.path.pop();
                }
                Ok(())
            }
            TypeKind::Variant { cases } => {
                let Value::Case(c, payload) = v else {
                    return Err(
                        w.reject("type", format!("expected a variant case, got {}", kind(v)))
                    );
                };
                let Some(case) = cases.iter().find(|x| x.name == *c) else {
                    return Err(w.reject("unknown-case", format!("unknown case `{c}`")));
                };
                match (&case.ty, payload) {
                    (None, None) => Ok(()),
                    (Some(t), Some(p)) => {
                        w.path.push(format!(".{c}"));
                        self.check(w, t, &EMPTY_TAGS, p, depth, (false, false))?;
                        w.path.pop();
                        Ok(())
                    }
                    (None, Some(_)) => {
                        Err(w.reject("shape", format!("case `{c}` takes no payload")))
                    }
                    (Some(_), None) => {
                        Err(w.reject("shape", format!("case `{c}` needs a payload")))
                    }
                }
            }
            TypeKind::Enum { cases } => {
                let name = match v {
                    Value::Case(c, None) => c.as_str(),
                    Value::Str(b) => std::str::from_utf8(b)
                        .map_err(|_| w.reject("utf-8", "invalid UTF-8".into()))?,
                    other => {
                        return Err(w.reject(
                            "type",
                            format!("expected an enum case, got {}", kind(other)),
                        ));
                    }
                };
                if cases.iter().any(|c| c.name == name) {
                    Ok(())
                } else {
                    Err(w.reject("unknown-case", format!("unknown case `{name}`")))
                }
            }
            TypeKind::Flags { flags } => {
                let Value::Flags(set) = v else {
                    return Err(w.reject("type", format!("expected flags, got {}", kind(v))));
                };
                let mut seen = BTreeSet::new();
                for s in set {
                    if !flags.iter().any(|f| f.name == *s) {
                        return Err(w.reject("unknown-case", format!("unknown flag `{s}`")));
                    }
                    if !seen.insert(s) {
                        return Err(w.reject("shape", format!("duplicate flag `{s}`")));
                    }
                }
                Ok(())
            }
            TypeKind::Resource { .. } => match v {
                Value::Handle(_) => Ok(()),
                other => Err(w.reject("type", format!("expected a handle, got {}", kind(other)))),
            },
            TypeKind::Alias { target } => {
                self.check(w, target, &def.tags, v, depth, (false, false))
            }
        }
    }

    fn bytes(&self, w: &mut Walk, n: usize) -> Result<(), Rejection> {
        w.bytes = w.bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if w.bytes > self.limits.max_bytes {
            return Err(w.reject(
                "size",
                format!("more than {} bytes of payload", self.limits.max_bytes),
            ));
        }
        Ok(())
    }

    // -------------------------------------------------------------------------- corpus

    /// The §8 boundary corpus of the named type: a valid baseline plus one mutation per boundary.
    pub fn boundary_corpus(&self, type_path: &str, client_input: bool) -> Vec<CorpusCase> {
        let Some((iface, def)) = self.index.ty_path(type_path) else {
            return Vec::new();
        };
        let _ = iface;
        let client = client_input || self.is_client_event(type_path);
        let (base, alts) = self.named_alts(def, client, 1);
        let mut out = vec![CorpusCase {
            label: "baseline".into(),
            value: base,
            valid: true,
        }];
        out.extend(
            alts.into_iter()
                .take(MAX_CORPUS)
                .map(|(label, value, valid)| CorpusCase {
                    label,
                    value,
                    valid,
                }),
        );
        out
    }

    /// (valid baseline, alternatives) for one position.
    #[allow(clippy::too_many_lines)]
    fn alts(
        &self,
        ty: &'a Ty,
        own: &'a Tags,
        client: bool,
        inh: (bool, bool),
        depth: u32,
    ) -> (Value, Alts) {
        let mut alts: Alts = Vec::new();
        if depth > 16 {
            return (Value::Bool(false), alts);
        }
        let (base, cons, aliases) = effective(&self.index, ty, own);
        let finite = cons.finite || inh.0;
        let allow = cons.allow_nonfinite || inh.1;
        let next = depth.saturating_add(1);
        let baseline = match base {
            Ty::Bool => {
                alts.push(("true".into(), Value::Bool(true), true));
                alts.push(("not a boolean".into(), Value::Int(1), false));
                Value::Bool(false)
            }
            t if t.is_int() => {
                let (lo, hi) = eff_int_bounds(t, &cons, &aliases);
                alts.push((format!("min {lo}"), Value::Int(lo), true));
                alts.push((format!("max {hi}"), Value::Int(hi), true));
                alts.push((
                    format!("min-1 {}", lo.saturating_sub(1)),
                    Value::Int(lo.saturating_sub(1)),
                    false,
                ));
                alts.push((
                    format!("max+1 {}", hi.saturating_add(1)),
                    Value::Int(hi.saturating_add(1)),
                    false,
                ));
                alts.push(("fraction".into(), Value::Float(0.5), false));
                alts.push(("NaN".into(), Value::Float(f64::NAN), false));
                Value::Int(lo)
            }
            t if t.is_float() => {
                let r = cons.range();
                let must_finite = finite || (client && !allow);
                let nonfinite_ok = !must_finite && r.is_none();
                alts.push(("NaN".into(), Value::Float(f64::NAN), nonfinite_ok));
                alts.push(("+Inf".into(), Value::Float(f64::INFINITY), nonfinite_ok));
                alts.push(("-Inf".into(), Value::Float(f64::NEG_INFINITY), nonfinite_ok));
                let zero_ok = r.is_none_or(|r| r.min <= 0.0 && r.max >= 0.0);
                alts.push(("-0".into(), Value::Float(-0.0), zero_ok));
                match r {
                    Some(r) => {
                        alts.push((format!("min {}", r.min), Value::Float(r.min), true));
                        alts.push((format!("max {}", r.max), Value::Float(r.max), true));
                        alts.push((
                            format!("min-1 {}", r.min - 1.0),
                            Value::Float(r.min - 1.0),
                            false,
                        ));
                        alts.push((
                            format!("max+1 {}", r.max + 1.0),
                            Value::Float(r.max + 1.0),
                            false,
                        ));
                        Value::Float(r.min)
                    }
                    None => {
                        if *t == Ty::F32 {
                            alts.push((
                                "f32 overflow".into(),
                                Value::Float(f64::from(f32::MAX) * 2.0),
                                false,
                            ));
                        }
                        Value::Float(0.0)
                    }
                }
            }
            Ty::Char => {
                alts.push(("two chars".into(), Value::Str(b"ab".to_vec()), false));
                alts.push(("invalid UTF-8".into(), Value::Str(vec![0xff]), false));
                Value::Str(b"a".to_vec())
            }
            Ty::String => {
                if let Some(n) = cons.max_len.filter(|n| *n <= 1 << 20) {
                    let n = usize::try_from(n).unwrap_or(0);
                    alts.push((format!("max-len {n}"), Value::Str(vec![b'a'; n]), true));
                    alts.push((
                        format!("max-len+1 {}", n.saturating_add(1)),
                        Value::Str(vec![b'a'; n.saturating_add(1)]),
                        false,
                    ));
                }
                alts.push(("invalid UTF-8".into(), Value::Str(vec![0xc3, 0x28]), false));
                alts.push(("not a string".into(), Value::Int(0), false));
                Value::Str(Vec::new())
            }
            Ty::List { elem } if **elem == Ty::U8 => {
                if let Some(n) = cons.max_len.filter(|n| *n <= 1 << 20) {
                    let n = usize::try_from(n).unwrap_or(0);
                    alts.push((format!("max-len {n}"), Value::Bytes(vec![0; n]), true));
                    alts.push((
                        format!("max-len+1 {}", n.saturating_add(1)),
                        Value::Bytes(vec![0; n.saturating_add(1)]),
                        false,
                    ));
                }
                alts.push(("string for bytes".into(), Value::Str(Vec::new()), false));
                Value::Bytes(Vec::new())
            }
            Ty::List { elem } => {
                let (eb, ealts) = self.alts(elem, &EMPTY_TAGS, client, (finite, allow), next);
                for (l, x, ok) in ealts {
                    alts.push((format!("[0] {l}"), Value::List(vec![x]), ok));
                }
                if let Some(n) = cons.max_len.filter(|n| *n <= 1024) {
                    let n = usize::try_from(n).unwrap_or(0);
                    alts.push((
                        format!("max-len {n}"),
                        Value::List(vec![eb.clone(); n]),
                        true,
                    ));
                    alts.push((
                        format!("max-len+1 {}", n.saturating_add(1)),
                        Value::List(vec![eb; n.saturating_add(1)]),
                        false,
                    ));
                }
                Value::List(Vec::new())
            }
            Ty::Option { inner } => {
                let (ib, ialts) = self.alts(inner, own, client, (finite, allow), next);
                alts.push(("some".into(), Value::Opt(Some(Box::new(ib))), true));
                for (l, x, ok) in ialts {
                    alts.push((format!("some {l}"), Value::Opt(Some(Box::new(x))), ok));
                }
                Value::Opt(None)
            }
            Ty::Tuple { items } => {
                let parts: Vec<(Value, Alts)> = items
                    .iter()
                    .map(|t| self.alts(t, &EMPTY_TAGS, client, (finite, allow), next))
                    .collect();
                let base: Vec<Value> = parts.iter().map(|(b, _)| b.clone()).collect();
                for (n, (_, palts)) in parts.iter().enumerate() {
                    for (l, x, ok) in palts {
                        let mut v = base.clone();
                        if let Some(slot) = v.get_mut(n) {
                            *slot = x.clone();
                        }
                        alts.push((format!(".{n} {l}"), Value::Tuple(v), *ok));
                    }
                }
                alts.push((
                    "short tuple".into(),
                    Value::Tuple(Vec::new()),
                    items.is_empty(),
                ));
                Value::Tuple(base)
            }
            Ty::Result { ok, .. } => {
                let b = ok
                    .as_ref()
                    .map(|t| Box::new(self.alts(t, &EMPTY_TAGS, client, (false, false), next).0));
                alts.push((
                    "unknown result case".into(),
                    Value::Case("maybe".into(), None),
                    false,
                ));
                Value::Case("ok".into(), b)
            }
            Ty::Own { .. } | Ty::Borrow { .. } => Value::Handle(1),
            Ty::Named { r#ref } => match self.index.ty(r#ref) {
                Some(def) => return self.named_alts(def, client, next),
                None => Value::Bool(false),
            },
            _ => Value::Bool(false),
        };
        (baseline, alts)
    }

    fn named_alts(&self, def: &'a TypeDef, client: bool, depth: u32) -> (Value, Alts) {
        let mut alts: Alts = Vec::new();
        let baseline = match &def.kind {
            TypeKind::Record { fields } => {
                let parts: Vec<(Value, Alts, bool)> = fields
                    .iter()
                    .map(|f| {
                        let (b, a) = self.alts(&f.ty, &f.tags, client, (false, false), depth);
                        let optional = matches!(self.index.unalias(&f.ty).0, Ty::Option { .. });
                        (b, a, optional)
                    })
                    .collect();
                let base: Vec<(String, Value)> = fields
                    .iter()
                    .zip(&parts)
                    .filter(|(_, (_, _, optional))| !optional)
                    .map(|(f, (b, _, _))| (f.name.clone(), b.clone()))
                    .collect();
                for (f, (_, palts, optional)) in fields.iter().zip(&parts) {
                    for (l, x, ok) in palts {
                        if alts.len() >= MAX_CORPUS {
                            break;
                        }
                        let mut v: Vec<(String, Value)> =
                            base.iter().filter(|(k, _)| *k != f.name).cloned().collect();
                        v.push((f.name.clone(), x.clone()));
                        alts.push((format!(".{} {l}", f.name), Value::Record(v), *ok));
                    }
                    if !optional {
                        let v: Vec<(String, Value)> =
                            base.iter().filter(|(k, _)| *k != f.name).cloned().collect();
                        alts.push((format!(".{} missing", f.name), Value::Record(v), false));
                    }
                }
                let mut extra = base.clone();
                extra.push(("vn-unknown-field".into(), Value::Bool(true)));
                alts.push(("unknown field".into(), Value::Record(extra), false));
                if let Some((k, x)) = base.first() {
                    let mut dup = base.clone();
                    dup.push((k.clone(), x.clone()));
                    alts.push(("duplicate field".into(), Value::Record(dup), false));
                }
                Value::Record(base)
            }
            TypeKind::Variant { cases } => {
                alts.push((
                    "unknown case".into(),
                    Value::Case("vn-unknown-case".into(), None),
                    false,
                ));
                let mut first = None;
                for c in cases {
                    let v = match &c.ty {
                        None => Value::Case(c.name.clone(), None),
                        Some(t) => {
                            let (b, calts) =
                                self.alts(t, &EMPTY_TAGS, client, (false, false), depth);
                            for (l, x, ok) in calts {
                                alts.push((
                                    format!("{} {l}", c.name),
                                    Value::Case(c.name.clone(), Some(Box::new(x))),
                                    ok,
                                ));
                            }
                            alts.push((
                                format!("{} without payload", c.name),
                                Value::Case(c.name.clone(), None),
                                false,
                            ));
                            Value::Case(c.name.clone(), Some(Box::new(b)))
                        }
                    };
                    if first.is_none() {
                        first = Some(v.clone());
                    } else {
                        alts.push((format!("case {}", c.name), v, true));
                    }
                }
                first.unwrap_or(Value::Case(String::new(), None))
            }
            TypeKind::Enum { cases } => {
                alts.push((
                    "unknown case".into(),
                    Value::Case("vn-unknown-case".into(), None),
                    false,
                ));
                for c in cases.iter().skip(1) {
                    alts.push((
                        format!("case {}", c.name),
                        Value::Case(c.name.clone(), None),
                        true,
                    ));
                }
                Value::Case(
                    cases.first().map(|c| c.name.clone()).unwrap_or_default(),
                    None,
                )
            }
            TypeKind::Flags { flags } => {
                alts.push((
                    "unknown flag".into(),
                    Value::Flags(vec!["vn-unknown-flag".into()]),
                    false,
                ));
                if let Some(f) = flags.first() {
                    alts.push((
                        format!("flag {}", f.name),
                        Value::Flags(vec![f.name.clone()]),
                        true,
                    ));
                    alts.push((
                        "duplicate flag".into(),
                        Value::Flags(vec![f.name.clone(), f.name.clone()]),
                        false,
                    ));
                }
                Value::Flags(Vec::new())
            }
            TypeKind::Resource { .. } => Value::Handle(1),
            TypeKind::Alias { target } => {
                return self.alts(target, &def.tags, client, (false, false), depth);
            }
        };
        (baseline, alts)
    }
}

fn max_len(w: &Walk, cons: &Constraints, len: usize) -> Result<(), Rejection> {
    if let Some(n) = cons.max_len
        && u64::try_from(len).unwrap_or(u64::MAX) > n
    {
        return Err(w.reject("max-len", format!("length {len} exceeds {n}")));
    }
    Ok(())
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Bool(_) => "a boolean",
        Value::Int(_) => "an integer",
        Value::Float(_) => "a float",
        Value::Str(_) => "a string",
        Value::Bytes(_) => "bytes",
        Value::List(_) => "a list",
        Value::Record(_) => "a record",
        Value::Case(..) => "a case",
        Value::Flags(_) => "flags",
        Value::Opt(_) => "an option",
        Value::Tuple(_) => "a tuple",
        Value::Handle(_) => "a handle",
    }
}
