// SPDX-License-Identifier: MIT OR Apache-2.0
//! The host side of a plugin call (feature `schema`; ADR-0006 §8, contracts §5.13): decode canonical bytes
//! ([`crate::wire`]) into [`Value`]s directed by the operator's pinned IR, run the vn-idl-ir validators on them, and
//! encode values back.
//!
//! Every argument list the host sends and every result a plugin returns passes [`Schema::check_args`] or
//! [`Schema::check_result`]: a plugin is hostile input to the host just as a caller is hostile input to a plugin.
//! Decoding is bounded (depth [`MAX_DEPTH`], [`MAX_VALUES`] values, list counts never above what the remaining
//! input can encode) and panic-free.
//!
//! Function paths are `<interface>#<function>` for service functions and `<interface>#<resource>.<method>` for
//! host-resource methods, the same strings the vn-idl-ir validator and the plugin host's host calls use.

use vn_idl_ir::ir::{Api, Function, Index, Ty, TypeDef, TypeKind};
use vn_idl_ir::validate::{Rejection, Validator, Value};

use crate::wire::{MAX_ELEMS, MAX_MESSAGE, Reader, WireError, Writer};

/// Maximum nesting depth of one value (ADR-0006 §8 [INVENTED]).
pub const MAX_DEPTH: u32 = 64;
/// Maximum values decoded from one message (ADR-0006 §8 [INVENTED]).
pub const MAX_VALUES: u64 = 65_536;

/// Why a message was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchemaError {
    /// No such function in the pinned IR.
    UnknownFunction(String),
    /// The bytes are not a canonical encoding of the declared types.
    Wire(WireError),
    /// Nested deeper than [`MAX_DEPTH`].
    Depth,
    /// More than [`MAX_VALUES`] values.
    Values,
    /// A type outside the plugin profile, or a dangling type reference in the IR.
    Unsupported(String),
    /// A value does not have the shape of its type (encoding only).
    Shape(String),
    /// The vn-idl-ir validator refused the decoded value (range, max-len, finite, ...).
    Rejected(Rejection),
}

impl core::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SchemaError::UnknownFunction(p) => write!(f, "unknown function {p}"),
            SchemaError::Wire(e) => write!(f, "malformed encoding: {e}"),
            SchemaError::Depth => write!(f, "nested deeper than {MAX_DEPTH}"),
            SchemaError::Values => write!(f, "more than {MAX_VALUES} values"),
            SchemaError::Unsupported(w) => write!(f, "unsupported: {w}"),
            SchemaError::Shape(w) => write!(f, "value does not match its type: {w}"),
            SchemaError::Rejected(r) => write!(f, "rejected by the validator: {r}"),
        }
    }
}

impl std::error::Error for SchemaError {}

impl From<WireError> for SchemaError {
    fn from(e: WireError) -> Self {
        SchemaError::Wire(e)
    }
}

/// A pinned IR: the plugin packages the operator approved plus their dependencies (`sdk/api`).
#[derive(Clone, Debug)]
pub struct Schema {
    api: Api,
}

/// The function of `fn_path` (`iface#fn` or `iface#res.method`) in `ix`.
fn lookup<'a>(ix: &Index<'a>, fn_path: &str) -> Option<&'a Function> {
    let (iface, name) = fn_path.split_once('#')?;
    let i = ix.iface(iface)?;
    if let Some((res, m)) = name.split_once('.') {
        let t = i.find_type(res)?;
        let TypeKind::Resource { methods } = &t.kind else {
            return None;
        };
        return methods.iter().find(|f| f.name == m);
    }
    i.find_function(name)
}

impl Schema {
    /// Pins `api`.
    pub fn new(api: Api) -> Schema {
        Schema { api }
    }

    /// The pinned IR.
    pub fn api(&self) -> &Api {
        &self.api
    }

    /// The function at `fn_path`.
    pub fn function(&self, fn_path: &str) -> Option<&Function> {
        let ix = Index::new(&self.api);
        lookup(&ix, fn_path)
    }

    /// The schema hash of `iface` (`sha256:<hex>`, the value a plugin reports in `vn_service_v1.schema_hash`).
    pub fn interface_hash(&self, iface: &str) -> Result<String, SchemaError> {
        vn_idl_ir::plugin::interface_hash(&self.api, iface)
            .map_err(|e| SchemaError::Unsupported(e.to_string()))
    }

    /// The free functions of `iface` in table order (`fn_index` order), or `None` if the IR lacks it.
    pub fn functions(&self, iface: &str) -> Option<Vec<String>> {
        let ix = Index::new(&self.api);
        let i = ix.iface(iface)?;
        Some(
            vn_idl_ir::plugin::service_functions(i)
                .into_iter()
                .map(|f| f.name.clone())
                .collect(),
        )
    }

    /// Decodes the canonical arguments of `fn_path` (its parameters in order).
    pub fn decode_args(&self, fn_path: &str, bytes: &[u8]) -> Result<Vec<Value>, SchemaError> {
        let ix = Index::new(&self.api);
        let f = lookup(&ix, fn_path).ok_or_else(|| SchemaError::UnknownFunction(fn_path.into()))?;
        let mut d = Dec { ix: &ix, values: 0 };
        let mut r = Reader::new(bytes);
        let mut out = Vec::with_capacity(f.params.len());
        for p in &f.params {
            out.push(d.ty(&mut r, &p.ty, 0)?);
        }
        r.finish()?;
        Ok(out)
    }

    /// Decodes the canonical result of `fn_path`; `None` for a function without a result (the bytes must then be
    /// empty).
    pub fn decode_result(&self, fn_path: &str, bytes: &[u8]) -> Result<Option<Value>, SchemaError> {
        let ix = Index::new(&self.api);
        let f = lookup(&ix, fn_path).ok_or_else(|| SchemaError::UnknownFunction(fn_path.into()))?;
        let mut r = Reader::new(bytes);
        let v = match &f.result {
            Some(t) => Some(Dec { ix: &ix, values: 0 }.ty(&mut r, t, 0)?),
            None => None,
        };
        r.finish()?;
        Ok(v)
    }

    /// Decodes and validates the arguments of `fn_path` (ADR-0006 §8). `client_input` applies the client rules
    /// (finite floats unless `allow-nonfinite`).
    pub fn check_args(
        &self,
        fn_path: &str,
        bytes: &[u8],
        client_input: bool,
    ) -> Result<Vec<Value>, SchemaError> {
        let args = self.decode_args(fn_path, bytes)?;
        Validator::new(&self.api)
            .validate_args(fn_path, &args, client_input)
            .map_err(SchemaError::Rejected)?;
        Ok(args)
    }

    /// Decodes and validates a plugin's result for `fn_path`.
    pub fn check_result(&self, fn_path: &str, bytes: &[u8]) -> Result<Option<Value>, SchemaError> {
        let v = self.decode_result(fn_path, bytes)?;
        if let Some(v) = &v {
            Validator::new(&self.api)
                .validate_result(fn_path, v)
                .map_err(SchemaError::Rejected)?;
        }
        Ok(v)
    }

    /// Encodes `args` as the canonical arguments of `fn_path` (no validation; run [`Schema::check_args`] on the
    /// bytes, or validate the values first).
    pub fn encode_args(&self, fn_path: &str, args: &[Value]) -> Result<Vec<u8>, SchemaError> {
        let ix = Index::new(&self.api);
        let f = lookup(&ix, fn_path).ok_or_else(|| SchemaError::UnknownFunction(fn_path.into()))?;
        if args.len() != f.params.len() {
            return Err(SchemaError::Shape(format!(
                "{} arguments, expected {}",
                args.len(),
                f.params.len()
            )));
        }
        let mut w = Writer::with_limit(MAX_MESSAGE);
        let e = Enc { ix: &ix };
        for (p, a) in f.params.iter().zip(args) {
            e.ty(&mut w, &p.ty, a, 0)?;
        }
        Ok(w.finish()?)
    }

    /// Encodes `v` as the canonical result of `fn_path` (`None` for a function without a result).
    pub fn encode_result(&self, fn_path: &str, v: Option<&Value>) -> Result<Vec<u8>, SchemaError> {
        let ix = Index::new(&self.api);
        let f = lookup(&ix, fn_path).ok_or_else(|| SchemaError::UnknownFunction(fn_path.into()))?;
        let mut w = Writer::with_limit(MAX_MESSAGE);
        match (&f.result, v) {
            (Some(t), Some(v)) => Enc { ix: &ix }.ty(&mut w, t, v, 0)?,
            (None, None) => {}
            (Some(_), None) => return Err(SchemaError::Shape("missing result".into())),
            (None, Some(_)) => {
                return Err(SchemaError::Shape("the function returns nothing".into()));
            }
        }
        Ok(w.finish()?)
    }
}

/// The smallest canonical encoding of `ty` (bounds list counts by the remaining input). Bounded recursion: past
/// [`MAX_DEPTH`] it answers 0, which only weakens the bound (the value budget still applies).
fn min_size(ix: &Index<'_>, ty: &Ty, depth: u32) -> usize {
    if depth > MAX_DEPTH {
        return 0;
    }
    let next = depth.saturating_add(1);
    match ty {
        Ty::Bool | Ty::U8 | Ty::S8 => 1,
        Ty::U16 | Ty::S16 => 2,
        Ty::U32 | Ty::S32 | Ty::F32 | Ty::Char => 4,
        Ty::U64 | Ty::S64 | Ty::F64 => 8,
        Ty::String | Ty::List { .. } => 4,
        Ty::Option { .. } | Ty::Result { .. } => 1,
        Ty::Tuple { items } => items
            .iter()
            .fold(0usize, |a, t| a.saturating_add(min_size(ix, t, next))),
        Ty::Own { .. } | Ty::Borrow { .. } => 4,
        Ty::Named { r#ref } => match ix.ty(r#ref).map(|d| &d.kind) {
            Some(TypeKind::Alias { target }) => min_size(ix, target, next),
            Some(TypeKind::Record { fields }) => fields
                .iter()
                .fold(0usize, |a, f| a.saturating_add(min_size(ix, &f.ty, next))),
            Some(TypeKind::Variant { .. } | TypeKind::Enum { .. } | TypeKind::Resource { .. }) => 4,
            Some(TypeKind::Flags { .. }) => 8,
            None => 0,
        },
        Ty::Unsupported { .. } => 0,
    }
}

struct Dec<'i, 'a> {
    ix: &'i Index<'a>,
    values: u64,
}

impl<'a> Dec<'_, 'a> {
    fn count(&mut self) -> Result<(), SchemaError> {
        self.values = self.values.saturating_add(1);
        if self.values > MAX_VALUES {
            Err(SchemaError::Values)
        } else {
            Ok(())
        }
    }

    fn ty(&mut self, r: &mut Reader<'_>, ty: &'a Ty, depth: u32) -> Result<Value, SchemaError> {
        if depth > MAX_DEPTH {
            return Err(SchemaError::Depth);
        }
        self.count()?;
        let next = depth.saturating_add(1);
        Ok(match ty {
            Ty::Bool => Value::Bool(r.bool()?),
            Ty::U8 => Value::Int(i128::from(r.u8()?)),
            Ty::U16 => Value::Int(i128::from(r.u16()?)),
            Ty::U32 => Value::Int(i128::from(r.u32()?)),
            Ty::U64 => Value::Int(i128::from(r.u64()?)),
            Ty::S8 => Value::Int(i128::from(r.i8()?)),
            Ty::S16 => Value::Int(i128::from(r.i16()?)),
            Ty::S32 => Value::Int(i128::from(r.i32()?)),
            Ty::S64 => Value::Int(i128::from(r.i64()?)),
            Ty::F32 => Value::Float(f64::from(r.f32()?)),
            Ty::F64 => Value::Float(r.f64()?),
            Ty::Char => {
                let c = r.char()?;
                let mut b = [0u8; 4];
                Value::Str(c.encode_utf8(&mut b).as_bytes().to_vec())
            }
            Ty::String => Value::Str(r.str()?.as_bytes().to_vec()),
            Ty::List { elem } if **elem == Ty::U8 => Value::Bytes(r.bytes()?.to_vec()),
            Ty::List { elem } => {
                let n = r.count(min_size(self.ix, elem, next))?;
                if u64::try_from(n).unwrap_or(u64::MAX) > MAX_VALUES.saturating_sub(self.values) {
                    return Err(SchemaError::Values);
                }
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.ty(r, elem, next)?);
                }
                Value::List(items)
            }
            Ty::Option { inner } => match r.tag8(2)? {
                0 => Value::Opt(None),
                _ => Value::Opt(Some(Box::new(self.ty(r, inner, next)?))),
            },
            Ty::Result { ok, err } => {
                let (name, t) = match r.tag8(2)? {
                    0 => ("ok", ok),
                    _ => ("err", err),
                };
                let payload = match t {
                    Some(t) => Some(Box::new(self.ty(r, t, next)?)),
                    None => None,
                };
                Value::Case(name.to_string(), payload)
            }
            Ty::Tuple { items } => {
                let mut vals = Vec::with_capacity(items.len());
                for t in items {
                    vals.push(self.ty(r, t, next)?);
                }
                Value::Tuple(vals)
            }
            Ty::Own { .. } | Ty::Borrow { .. } => Value::Handle(r.u32()?),
            Ty::Named { r#ref } => {
                let def = self.ix.ty(r#ref).ok_or_else(|| {
                    SchemaError::Unsupported(format!("unknown type {}", r#ref.path()))
                })?;
                self.named(r, def, next)?
            }
            Ty::Unsupported { what } => return Err(SchemaError::Unsupported(what.clone())),
        })
    }

    fn named(
        &mut self,
        r: &mut Reader<'_>,
        def: &'a TypeDef,
        depth: u32,
    ) -> Result<Value, SchemaError> {
        if depth > MAX_DEPTH {
            return Err(SchemaError::Depth);
        }
        let next = depth.saturating_add(1);
        Ok(match &def.kind {
            TypeKind::Alias { target } => return self.ty(r, target, next),
            TypeKind::Record { fields } => {
                let mut out = Vec::with_capacity(fields.len());
                for f in fields {
                    out.push((f.name.clone(), self.ty(r, &f.ty, next)?));
                }
                Value::Record(out)
            }
            TypeKind::Variant { cases } => {
                let n = u32::try_from(cases.len())
                    .map_err(|_| SchemaError::Unsupported("too many cases".into()))?;
                let i = r.tag32(n)?;
                let case = cases
                    .get(usize::try_from(i).map_err(|_| WireError::BadTag)?)
                    .ok_or(WireError::BadTag)?;
                let payload = match &case.ty {
                    Some(t) => Some(Box::new(self.ty(r, t, next)?)),
                    None => None,
                };
                Value::Case(case.name.clone(), payload)
            }
            TypeKind::Enum { cases } => {
                let n = u32::try_from(cases.len())
                    .map_err(|_| SchemaError::Unsupported("too many cases".into()))?;
                let i = r.tag32(n)?;
                let case = cases
                    .get(usize::try_from(i).map_err(|_| WireError::BadTag)?)
                    .ok_or(WireError::BadTag)?;
                Value::Case(case.name.clone(), None)
            }
            TypeKind::Flags { flags } => {
                if flags.len() > 64 {
                    return Err(SchemaError::Unsupported("more than 64 flags".into()));
                }
                let mask = r.u64()?;
                let bit = |n: usize| u32::try_from(n).ok().and_then(|n| 1u64.checked_shl(n));
                let known = bit(flags.len()).map_or(u64::MAX, |b| b.wrapping_sub(1));
                if mask & !known != 0 {
                    return Err(SchemaError::Wire(WireError::BadTag));
                }
                let set = flags
                    .iter()
                    .enumerate()
                    .filter(|(n, _)| bit(*n).is_some_and(|b| mask & b != 0))
                    .map(|(_, f)| f.name.clone())
                    .collect();
                Value::Flags(set)
            }
            TypeKind::Resource { .. } => Value::Handle(r.u32()?),
        })
    }
}

struct Enc<'i, 'a> {
    ix: &'i Index<'a>,
}

fn shape(what: &str, ty: &Ty) -> SchemaError {
    SchemaError::Shape(format!("expected {what} for {}", ty.canonical()))
}

fn int_of(v: &Value) -> Option<i128> {
    match v {
        Value::Int(n) => Some(*n),
        Value::Float(f) if f.is_finite() && f.fract() == 0.0 && f.abs() <= 1.0e19 => {
            #[allow(clippy::cast_possible_truncation)]
            let n = *f as i128;
            Some(n)
        }
        _ => None,
    }
}

impl<'a> Enc<'_, 'a> {
    fn int<T: TryFrom<i128>>(&self, v: &Value, ty: &Ty) -> Result<T, SchemaError> {
        int_of(v)
            .and_then(|n| T::try_from(n).ok())
            .ok_or_else(|| shape("an integer in range", ty))
    }

    #[allow(clippy::too_many_lines)]
    fn ty(&self, w: &mut Writer, ty: &'a Ty, v: &Value, depth: u32) -> Result<(), SchemaError> {
        if depth > MAX_DEPTH {
            return Err(SchemaError::Depth);
        }
        let next = depth.saturating_add(1);
        match ty {
            Ty::Bool => match v {
                Value::Bool(b) => w.bool(*b),
                _ => return Err(shape("a boolean", ty)),
            },
            Ty::U8 => w.u8(self.int(v, ty)?),
            Ty::U16 => w.u16(self.int(v, ty)?),
            Ty::U32 => w.u32(self.int(v, ty)?),
            Ty::U64 => w.u64(self.int(v, ty)?),
            Ty::S8 => w.i8(self.int(v, ty)?),
            Ty::S16 => w.i16(self.int(v, ty)?),
            Ty::S32 => w.i32(self.int(v, ty)?),
            Ty::S64 => w.i64(self.int(v, ty)?),
            Ty::F32 | Ty::F64 => {
                let f = match v {
                    Value::Float(f) => *f,
                    #[allow(clippy::cast_precision_loss)]
                    Value::Int(n) => *n as f64,
                    _ => return Err(shape("a number", ty)),
                };
                if *ty == Ty::F32 {
                    #[allow(clippy::cast_possible_truncation)]
                    let g = f as f32;
                    w.f32(g);
                } else {
                    w.f64(f);
                }
            }
            Ty::Char => {
                let Value::Str(b) = v else {
                    return Err(shape("a character", ty));
                };
                let s = core::str::from_utf8(b).map_err(|_| shape("UTF-8", ty))?;
                let mut it = s.chars();
                match (it.next(), it.next()) {
                    (Some(c), None) => w.char(c),
                    _ => return Err(shape("exactly one character", ty)),
                }
            }
            Ty::String => {
                let Value::Str(b) = v else {
                    return Err(shape("a string", ty));
                };
                let s = core::str::from_utf8(b).map_err(|_| shape("UTF-8", ty))?;
                w.str(s);
            }
            Ty::List { elem } if **elem == Ty::U8 => match v {
                Value::Bytes(b) => w.bytes(b),
                _ => return Err(shape("bytes", ty)),
            },
            Ty::List { elem } => {
                let Value::List(items) = v else {
                    return Err(shape("a list", ty));
                };
                if items.len() > MAX_ELEMS {
                    return Err(SchemaError::Wire(WireError::TooMany));
                }
                w.len_prefix(items.len());
                for x in items {
                    self.ty(w, elem, x, next)?;
                }
            }
            Ty::Option { inner } => match v {
                Value::Opt(None) => w.u8(0),
                Value::Opt(Some(x)) => {
                    w.u8(1);
                    self.ty(w, inner, x, next)?;
                }
                bare => {
                    w.u8(1);
                    self.ty(w, inner, bare, next)?;
                }
            },
            Ty::Result { ok, err } => {
                let Value::Case(c, payload) = v else {
                    return Err(shape("ok or err", ty));
                };
                let (tag, t) = match c.as_str() {
                    "ok" => (0u8, ok),
                    "err" => (1u8, err),
                    _ => return Err(shape("ok or err", ty)),
                };
                w.u8(tag);
                match (t, payload) {
                    (None, None) => {}
                    (Some(t), Some(p)) => self.ty(w, t, p, next)?,
                    _ => return Err(shape("a matching result payload", ty)),
                }
            }
            Ty::Tuple { items } => {
                let Value::Tuple(vals) = v else {
                    return Err(shape("a tuple", ty));
                };
                if vals.len() != items.len() {
                    return Err(shape("a tuple of the right arity", ty));
                }
                for (t, x) in items.iter().zip(vals) {
                    self.ty(w, t, x, next)?;
                }
            }
            Ty::Own { .. } | Ty::Borrow { .. } => match v {
                Value::Handle(h) => w.u32(*h),
                _ => return Err(shape("a handle", ty)),
            },
            Ty::Named { r#ref } => {
                let def = self.ix.ty(r#ref).ok_or_else(|| {
                    SchemaError::Unsupported(format!("unknown type {}", r#ref.path()))
                })?;
                self.named(w, ty, def, v, next)?;
            }
            Ty::Unsupported { what } => return Err(SchemaError::Unsupported(what.clone())),
        }
        Ok(())
    }

    fn named(
        &self,
        w: &mut Writer,
        ty: &Ty,
        def: &'a TypeDef,
        v: &Value,
        depth: u32,
    ) -> Result<(), SchemaError> {
        let next = depth.saturating_add(1);
        match &def.kind {
            TypeKind::Alias { target } => self.ty(w, target, v, next)?,
            TypeKind::Record { fields } => {
                let Value::Record(given) = v else {
                    return Err(shape("a record", ty));
                };
                for f in fields {
                    let found = given
                        .iter()
                        .find(|(k, _)| *k == f.name || *k == vn_idl_ir::names::camel(&f.name));
                    match found {
                        Some((_, x)) => self.ty(w, &f.ty, x, next)?,
                        None if matches!(self.ix.unalias(&f.ty).0, Ty::Option { .. }) => {
                            self.ty(w, &f.ty, &Value::Opt(None), next)?;
                        }
                        None => {
                            return Err(SchemaError::Shape(format!("missing field `{}`", f.name)));
                        }
                    }
                }
            }
            TypeKind::Variant { cases } => {
                let Value::Case(c, payload) = v else {
                    return Err(shape("a variant case", ty));
                };
                let (i, case) = cases
                    .iter()
                    .enumerate()
                    .find(|(_, x)| x.name == *c)
                    .ok_or_else(|| SchemaError::Shape(format!("unknown case `{c}`")))?;
                w.u32(u32::try_from(i).map_err(|_| shape("a case index", ty))?);
                match (&case.ty, payload) {
                    (None, None) => {}
                    (Some(t), Some(p)) => self.ty(w, t, p, next)?,
                    _ => return Err(SchemaError::Shape(format!("case `{c}` payload mismatch"))),
                }
            }
            TypeKind::Enum { cases } => {
                let name = match v {
                    Value::Case(c, None) => c.as_str(),
                    Value::Str(b) => core::str::from_utf8(b).map_err(|_| shape("UTF-8", ty))?,
                    _ => return Err(shape("an enum case", ty)),
                };
                let i = cases
                    .iter()
                    .position(|x| x.name == name)
                    .ok_or_else(|| SchemaError::Shape(format!("unknown case `{name}`")))?;
                w.u32(u32::try_from(i).map_err(|_| shape("a case index", ty))?);
            }
            TypeKind::Flags { flags } => {
                let Value::Flags(set) = v else {
                    return Err(shape("flags", ty));
                };
                let mut mask = 0u64;
                for s in set {
                    let i = flags
                        .iter()
                        .position(|f| f.name == *s)
                        .ok_or_else(|| SchemaError::Shape(format!("unknown flag `{s}`")))?;
                    let bit = u32::try_from(i)
                        .ok()
                        .and_then(|i| 1u64.checked_shl(i))
                        .ok_or_else(|| shape("at most 64 flags", ty))?;
                    mask |= bit;
                }
                w.u64(mask);
            }
            TypeKind::Resource { .. } => match v {
                Value::Handle(h) => w.u32(*h),
                _ => return Err(shape("a handle", ty)),
            },
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_idl::front::{Source, load};

    const PKG: &str = r#"
package acme:t@1.0.0;
interface types {
  record item {
    /// @vn max-len=8
    name: string,
    /// @vn range=1..100
    n: u32,
    note: option<string>,
  }
  enum err { other, bad }
  flags perms { read, write }
  variant pick { empty, one(u8), many(list<u16>) }
}
/// @vn plugin-service
interface svc {
  use types.{item, err, perms, pick};
  get: async func(id: u32, p: perms, k: pick) -> result<list<item>, err>;
  put: async func(i: item);
}
"#;

    fn schema() -> Schema {
        let src = Source {
            name: "t.wit".into(),
            text: PKG.into(),
            external: false,
        };
        Schema::new(load(&[src]).unwrap().api)
    }

    fn item(name: &str, n: i128) -> Value {
        Value::Record(vec![
            ("name".into(), Value::Str(name.as_bytes().to_vec())),
            ("n".into(), Value::Int(n)),
            ("note".into(), Value::Opt(None)),
        ])
    }

    #[test]
    fn args_and_results_round_trip_through_the_canonical_encoding() {
        let s = schema();
        let args = vec![
            Value::Int(7),
            Value::Flags(vec!["write".into()]),
            Value::Case(
                "many".into(),
                Some(Box::new(Value::List(vec![Value::Int(1), Value::Int(2)]))),
            ),
        ];
        let b = s.encode_args("acme:t/svc#get", &args).unwrap();
        assert_eq!(&b[..4], &7u32.to_le_bytes());
        assert_eq!(&b[4..12], &2u64.to_le_bytes());
        assert_eq!(s.check_args("acme:t/svc#get", &b, false).unwrap(), args);
        let res = Value::Case("ok".into(), Some(Box::new(Value::List(vec![item("a", 3)]))));
        let rb = s.encode_result("acme:t/svc#get", Some(&res)).unwrap();
        assert_eq!(s.check_result("acme:t/svc#get", &rb).unwrap(), Some(res));
        assert_eq!(
            s.encode_result("acme:t/svc#put", None).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(s.check_result("acme:t/svc#put", &[]).unwrap(), None);
        assert_eq!(
            s.functions("acme:t/svc").unwrap(),
            vec!["get".to_string(), "put".to_string()]
        );
    }

    #[test]
    fn validators_run_on_decoded_values() {
        let s = schema();
        let long = s
            .encode_args("acme:t/svc#put", &[item("much-too-long", 3)])
            .unwrap();
        assert!(matches!(
            s.check_args("acme:t/svc#put", &long, false),
            Err(SchemaError::Rejected(r)) if r.rule == "max-len"
        ));
        let range = s.encode_args("acme:t/svc#put", &[item("ok", 101)]).unwrap();
        assert!(matches!(
            s.check_args("acme:t/svc#put", &range, false),
            Err(SchemaError::Rejected(r)) if r.rule == "range"
        ));
        let bad = Value::Case(
            "ok".into(),
            Some(Box::new(Value::List(vec![item("ok", 0)]))),
        );
        let rb = s.encode_result("acme:t/svc#get", Some(&bad)).unwrap();
        assert!(matches!(
            s.check_result("acme:t/svc#get", &rb),
            Err(SchemaError::Rejected(_))
        ));
    }

    #[test]
    fn malformed_bytes_are_refused() {
        let s = schema();
        // Unknown flag bit, unknown variant case, trailing bytes, an enum case out of range.
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend_from_slice(&4u64.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            s.decode_args("acme:t/svc#get", &b),
            Err(SchemaError::Wire(WireError::BadTag))
        );
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            s.decode_args("acme:t/svc#get", &b),
            Err(SchemaError::Wire(WireError::BadTag))
        );
        assert_eq!(
            s.decode_result("acme:t/svc#put", &[0]),
            Err(SchemaError::Wire(WireError::Trailing))
        );
        assert_eq!(
            s.decode_result("acme:t/svc#get", &[1, 9, 0, 0, 0]),
            Err(SchemaError::Wire(WireError::BadTag))
        );
        // A count the input cannot hold is refused before allocating.
        assert_eq!(
            s.decode_result("acme:t/svc#get", &[0, 0xFF, 0xFF, 0, 0]),
            Err(SchemaError::Wire(WireError::TooMany))
        );
        assert!(matches!(
            s.decode_args("acme:t/svc#nope", &[]),
            Err(SchemaError::UnknownFunction(_))
        ));
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let s = schema();
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for len in 0..512usize {
            let mut b = Vec::with_capacity(len);
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                b.push((seed & 0xFF) as u8);
            }
            let _ = s.check_args("acme:t/svc#get", &b, true);
            let _ = s.check_result("acme:t/svc#get", &b);
            let _ = s.check_args("acme:t/svc#put", &b, false);
        }
    }

    #[test]
    fn interface_hash_matches_vn_idl() {
        let s = schema();
        let h = s.interface_hash("acme:t/svc").unwrap();
        assert_eq!(
            h,
            vn_idl::codegen::plugin::interface_hash(s.api(), "acme:t/svc").unwrap()
        );
    }
}
