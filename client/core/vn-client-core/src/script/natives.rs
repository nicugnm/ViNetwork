// SPDX-License-Identifier: MIT OR Apache-2.0
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))] // parses adapter data and script values
#![allow(unsafe_code)] // AdapterSlot lends the safe point's `&mut dyn GameAdapter`; both blocks carry a SAFETY comment.
//! Natives for client scripts: the adapter's natives file and the [`NativeHost`] over the adapter ABI
//! (ADR-0005 §9 placeholder, ADR-0006 §7, contracts §5.12; D1: no game natives exist).
//!
//! - [`parse_natives_file`] turns the adapter's natives file (adapter ABI v1.1 `natives_file`, JSON with a safety class
//!   and provenance per native) into the runtime's [`NativeDecl`]s. Unknown classes are `unclassified` (never-tier),
//!   natives that take or return adapter handles are dropped (handles never reach script code, ADR-0005 §3), and an
//!   invalid file yields no natives at all (fail closed).
//! - [`AdapterNatives`] is the client executor's [`NativeHost`]: the runtime has already filtered each VM's natives by
//!   the client ceiling and its capabilities ([`vn_runtime_core::ceiling::NativeTable`]); this host re-checks the
//!   never-tier as defence in depth, converts the marshalled arguments to `vn_value`s by the declared parameter
//!   types, and calls the adapter **only while the frame callback runs** ([`AdapterSlot`]).

use core::cell::Cell;
use core::ptr::NonNull;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use serde_json::Value as Json;
use vn_runtime_core::ceiling::{CeilingTier, NativeClass, NativeDecl, NativeThread, native_tier};
use vn_runtime_core::error::{ErrorKind, VnError};
use vn_runtime_core::host::{CallerContext, NativeHost};
use vn_runtime_core::value::{MapKey, Value};

use crate::abi::*;
use crate::adapter::{AdapterError, GameAdapter, MAX_NATIVE_ARGS, NativeValue};

/// Largest natives file [INVENTED].
pub const MAX_FILE_BYTES: usize = 4 << 20;
/// Most natives per file [INVENTED].
pub const MAX_NATIVES: usize = 8192;
/// Longest string argument a script may pass [INVENTED].
pub const MAX_STR_ARG: usize = 4096;
/// Largest integer exchanged with scripts (Luau numbers are doubles; ADR-0006 §6 safe-int).
const SAFE_INT: i64 = (1 << 53) - 1;

/// A declared parameter or result type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeType {
    /// Inferred from the value.
    Any,
    /// Nothing (results only).
    None,
    /// Boolean.
    Bool,
    /// Safe integer.
    I64,
    /// Finite double.
    F64,
    /// `{x, y, z}`.
    Vec3,
    /// UTF-8 string.
    Str,
}

impl NativeType {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "any" => NativeType::Any,
            "none" => NativeType::None,
            "bool" => NativeType::Bool,
            "i64" => NativeType::I64,
            "f64" => NativeType::F64,
            "vec3" => NativeType::Vec3,
            "str" => NativeType::Str,
            _ => return None,
        })
    }
}

/// What the client needs beyond the runtime's declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeMeta {
    /// Parameter types.
    pub params: Vec<NativeType>,
    /// Result type.
    pub result: NativeType,
    /// The file tags the native's behaviour as [ASSUMED] (not [CONFIRMED], not synthetic).
    pub assumed: bool,
}

/// A parsed natives file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeCatalog {
    /// Runtime declarations (classes and ids).
    pub decls: Vec<NativeDecl>,
    /// Types and provenance by name.
    pub meta: BTreeMap<String, NativeMeta>,
    /// Natives dropped while parsing (bad entries, handles, duplicates).
    pub dropped: usize,
}

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.'))
}

/// Parse an adapter's natives file. Errors refuse the whole file.
pub fn parse_natives_file(text: &str) -> Result<NativeCatalog, String> {
    if text.len() > MAX_FILE_BYTES {
        return Err("natives file too large".into());
    }
    let v: Json = serde_json::from_str(text).map_err(|e| format!("natives file: {e}"))?;
    if v.get("format").and_then(Json::as_u64) != Some(1) {
        return Err("natives file: unsupported format".into());
    }
    let list = v
        .get("natives")
        .and_then(Json::as_array)
        .ok_or("natives file: no natives array")?;
    if list.len() > MAX_NATIVES {
        return Err("natives file: too many natives".into());
    }
    let mut cat = NativeCatalog::default();
    let (mut names, mut ids) = (BTreeSet::new(), BTreeSet::new());
    for n in list {
        let entry = (|| -> Option<(NativeDecl, NativeMeta)> {
            let name = n.get("name")?.as_str().filter(|s| name_ok(s))?;
            let id = n.get("id")?.as_u64()?;
            let class = NativeClass::parse(n.get("class")?.as_str()?);
            let thread = match n.get("thread")?.as_str()? {
                "game" => NativeThread::Game,
                "any" => NativeThread::Any,
                _ => return None,
            };
            let params = n
                .get("params")?
                .as_array()?
                .iter()
                .map(|p| NativeType::parse(p.as_str()?).filter(|t| *t != NativeType::None))
                .collect::<Option<Vec<_>>>()?;
            if params.len() > MAX_NATIVE_ARGS {
                return None;
            }
            let result = NativeType::parse(n.get("result")?.as_str()?)?;
            let assumed = n.get("provenance").and_then(Json::as_str) == Some("assumed");
            Some((
                NativeDecl {
                    name: name.to_owned(),
                    id: Some(id),
                    class,
                    thread,
                },
                NativeMeta {
                    params,
                    result,
                    assumed,
                },
            ))
        })();
        match entry {
            Some((d, m)) if names.insert(d.name.clone()) && d.id.is_some_and(|i| ids.insert(i)) => {
                cat.meta.insert(d.name.clone(), m);
                cat.decls.push(d);
            }
            _ => cat.dropped = cat.dropped.saturating_add(1),
        }
    }
    Ok(cat)
}

/// The adapter for the duration of one frame callback (ADR-0005 §5: world functions only at the safe point).
///
/// The client core holds the host's `&mut dyn GameAdapter` only inside `pump`; [`AdapterSlot::enter`] lends it to the
/// script hosts for exactly that call and takes it back (also on unwind) before returning. Outside it every adapter
/// use fails with `VN_E_NOT_SAFE_POINT`; a nested use (an adapter call from inside an adapter call) fails with
/// `VN_E_STATE`, so no two `&mut` to the adapter ever exist.
#[derive(Default)]
pub struct AdapterSlot {
    ptr: Cell<Option<NonNull<dyn GameAdapter + 'static>>>,
    busy: Cell<bool>,
}

impl core::fmt::Debug for AdapterSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AdapterSlot")
            .field("entered", &self.ptr.get().is_some())
            .finish()
    }
}

struct Leave<'a>(&'a AdapterSlot);

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        self.0.ptr.set(None);
        self.0.busy.set(false);
    }
}

impl AdapterSlot {
    /// Run `f` with the adapter lent to this slot.
    pub fn enter<R>(&self, adapter: &mut dyn GameAdapter, f: impl FnOnce() -> R) -> R {
        if self.ptr.get().is_some() {
            // Already entered (a nested pump): keep the outer loan; `f` uses it.
            return f();
        }
        let p: NonNull<dyn GameAdapter + '_> = NonNull::from(adapter);
        // SAFETY: only the trait-object lifetime is erased; the pointer is cleared by `Leave` (also on unwind) before
        // `enter` returns, i.e. before the borrow it came from ends, and `adapter` is not used by the caller while
        // `f` runs (it is mutably borrowed by this call).
        let p: NonNull<dyn GameAdapter + 'static> = unsafe { core::mem::transmute(p) };
        self.ptr.set(Some(p));
        let _leave = Leave(self);
        f()
    }

    /// Use the adapter, if lent.
    pub fn with<R>(
        &self,
        f: impl FnOnce(&mut dyn GameAdapter) -> Result<R, AdapterError>,
    ) -> Result<R, AdapterError> {
        let Some(p) = self.ptr.get() else {
            return Err(AdapterError(VN_E_NOT_SAFE_POINT));
        };
        if self.busy.replace(true) {
            return Err(AdapterError(VN_E_STATE));
        }
        struct Unbusy<'a>(&'a Cell<bool>);
        impl Drop for Unbusy<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _u = Unbusy(&self.busy);
        // SAFETY: `p` was set by `enter` from a live `&mut dyn GameAdapter` that stays borrowed until `enter` returns
        // (and clears it); `busy` guarantees this is the only reference formed from it at a time.
        let a = unsafe { &mut *p.as_ptr() };
        f(a)
    }
}

/// Counters of native calls.
#[derive(Debug, Default)]
pub struct NativeCounters {
    /// Calls that reached the adapter.
    pub calls: Cell<u64>,
    /// Calls refused here (bad arguments, ceiling, outside the safe point, adapter errors).
    pub refused: Cell<u64>,
    /// Calls of natives the file tags [ASSUMED].
    pub assumed: Cell<u64>,
}

fn bump(c: &Cell<u64>) {
    c.set(c.get().saturating_add(1));
}

/// The client executor's [`NativeHost`].
pub struct AdapterNatives {
    slot: Rc<AdapterSlot>,
    meta: BTreeMap<String, NativeMeta>,
    /// Counters.
    pub counters: Rc<NativeCounters>,
}

impl core::fmt::Debug for AdapterNatives {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AdapterNatives")
            .field("natives", &self.meta.len())
            .finish_non_exhaustive()
    }
}

impl AdapterNatives {
    /// A host over `slot` for the natives of `catalog`.
    pub fn new(slot: Rc<AdapterSlot>, catalog: &NativeCatalog) -> Self {
        Self {
            slot,
            meta: catalog.meta.clone(),
            counters: Rc::new(NativeCounters::default()),
        }
    }
}

fn arg_error(name: &str, i: usize, what: &str) -> VnError {
    VnError::validation(format!("{name}: argument {} {what}", i.saturating_add(1)))
}

fn to_native(name: &str, i: usize, ty: NativeType, v: &Value) -> Result<NativeValue, VnError> {
    let int = |n: f64| -> Option<i64> {
        (n.is_finite() && n.fract() == 0.0 && n.abs() <= SAFE_INT as f64).then_some(n as i64)
    };
    let vec3 = |v: &Value| -> Option<[f32; 3]> {
        let Value::Map(m) = v else { return None };
        if m.len() != 3 {
            return None;
        }
        let c = |k: &str| {
            v.get(k)
                .and_then(Value::as_f64)
                .filter(|x| x.is_finite() && x.abs() <= f64::from(f32::MAX))
                .map(|x| x as f32)
        };
        Some([c("x")?, c("y")?, c("z")?])
    };
    let s = |v: &Value| -> Result<String, VnError> {
        match v {
            Value::String(b) if b.len() <= MAX_STR_ARG => core::str::from_utf8(b)
                .map(str::to_owned)
                .map_err(|_| arg_error(name, i, "is not UTF-8")),
            Value::String(_) => Err(arg_error(name, i, "is too long")),
            _ => Err(arg_error(name, i, "must be a string")),
        }
    };
    Ok(match ty {
        NativeType::Bool => NativeValue::Bool(
            v.as_bool()
                .ok_or_else(|| arg_error(name, i, "must be a boolean"))?,
        ),
        NativeType::I64 => NativeValue::I64(
            v.as_f64()
                .and_then(int)
                .ok_or_else(|| arg_error(name, i, "must be a safe integer"))?,
        ),
        NativeType::F64 => NativeValue::F64(
            v.as_f64()
                .filter(|x| x.is_finite())
                .ok_or_else(|| arg_error(name, i, "must be a finite number"))?,
        ),
        NativeType::Vec3 => NativeValue::Vec3(
            vec3(v).ok_or_else(|| arg_error(name, i, "must be {x, y, z} numbers"))?,
        ),
        NativeType::Str => NativeValue::Str(s(v)?),
        NativeType::None => return Err(arg_error(name, i, "is not allowed")),
        NativeType::Any => match v {
            Value::Nil => NativeValue::None,
            Value::Bool(b) => NativeValue::Bool(*b),
            Value::Number(n) if n.is_finite() => NativeValue::F64(*n),
            Value::String(_) => NativeValue::Str(s(v)?),
            Value::Map(_) => NativeValue::Vec3(
                vec3(v).ok_or_else(|| arg_error(name, i, "must be {x, y, z} numbers"))?,
            ),
            _ => return Err(arg_error(name, i, "has an unsupported type")),
        },
    })
}

fn to_value(name: &str, v: NativeValue) -> Result<Value, VnError> {
    Ok(match v {
        NativeValue::None => Value::Nil,
        NativeValue::Bool(b) => Value::Bool(b),
        NativeValue::I64(n) if n.abs() <= SAFE_INT => Value::Number(n as f64),
        NativeValue::I64(_) => {
            return Err(VnError::new(
                ErrorKind::HostFault,
                format!("{name} returned an integer outside the safe range"),
            ));
        }
        NativeValue::F64(x) => Value::Number(x),
        NativeValue::Vec3([x, y, z]) => Value::Map(vec![
            (MapKey::str("x"), Value::Number(f64::from(x))),
            (MapKey::str("y"), Value::Number(f64::from(y))),
            (MapKey::str("z"), Value::Number(f64::from(z))),
        ]),
        NativeValue::Str(s) => Value::String(s.into_bytes()),
        NativeValue::Handle(_) => {
            return Err(VnError::new(
                ErrorKind::HostFault,
                format!("{name} returned an adapter handle, which scripts never see"),
            ));
        }
    })
}

impl NativeHost for AdapterNatives {
    fn invoke(
        &self,
        _ctx: &CallerContext,
        native: &NativeDecl,
        args: &Value,
    ) -> Result<Value, VnError> {
        let refuse = |e: VnError| {
            bump(&self.counters.refused);
            Err(e)
        };
        // Defence in depth: the never-tier is dropped before any VM sees it (NativeTable); refuse it here too.
        if native_tier(native.class) == CeilingTier::Never {
            return refuse(VnError::capability(format!(
                "native {} (above the client ceiling)",
                native.name
            )));
        }
        let (Some(id), Some(meta)) = (native.id, self.meta.get(&native.name)) else {
            return refuse(VnError::new(
                ErrorKind::NotFound,
                format!("native {} is not in this adapter build", native.name),
            ));
        };
        let items: &[Value] = match args {
            Value::Nil => &[],
            Value::Array(a) => a,
            _ => return refuse(VnError::validation("native arguments are a list")),
        };
        if items.len() != meta.params.len() {
            return refuse(VnError::validation(format!(
                "{} takes {} argument(s), got {}",
                native.name,
                meta.params.len(),
                items.len()
            )));
        }
        let mut raw = Vec::with_capacity(items.len());
        for (i, (v, ty)) in items.iter().zip(&meta.params).enumerate() {
            match to_native(&native.name, i, *ty, v) {
                Ok(n) => raw.push(n),
                Err(e) => return refuse(e),
            }
        }
        let out = match self.slot.with(|a| a.natives_invoke(id, &raw)) {
            Ok(v) => v,
            Err(AdapterError(VN_E_NOT_SAFE_POINT)) => {
                return refuse(VnError::new(
                    ErrorKind::Unavailable,
                    "natives run only at the adapter safe point",
                ));
            }
            Err(e) => return refuse(VnError::new(ErrorKind::Unavailable, e.to_string())),
        };
        bump(&self.counters.calls);
        if meta.assumed {
            bump(&self.counters.assumed);
        }
        to_value(&native.name, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"{"format":1,"natives":[
        {"name":"a.echo","id":1,"class":"pure","thread":"game","params":["any"],"result":"any","provenance":"synthetic"},
        {"name":"a.file","id":2,"class":"file-system","thread":"game","params":[],"result":"none"},
        {"name":"a.odd","id":3,"class":"brand-new","thread":"game","params":[],"result":"none"},
        {"name":"a.handle","id":4,"class":"world-read","thread":"game","params":["handle"],"result":"none"},
        {"name":"a.echo","id":5,"class":"pure","thread":"game","params":[],"result":"none"},
        {"name":"a.dupid","id":1,"class":"pure","thread":"game","params":[],"result":"none"},
        {"name":"A.Bad","id":6,"class":"pure","thread":"game","params":[],"result":"none"},
        {"name":"a.guess","id":7,"class":"camera","thread":"any","params":["vec3","i64"],"result":"f64","provenance":"assumed"}
    ]}"#;

    #[test]
    fn parses_and_fails_closed() {
        let c = parse_natives_file(FILE).unwrap();
        let names: Vec<&str> = c.decls.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["a.echo", "a.file", "a.odd", "a.guess"]);
        assert_eq!(
            c.dropped, 4,
            "handle params, duplicate name, duplicate id, bad name"
        );
        let odd = c.decls.iter().find(|d| d.name == "a.odd").unwrap();
        assert_eq!(
            odd.class,
            NativeClass::Unclassified,
            "unknown classes are never-tier"
        );
        assert!(c.meta["a.guess"].assumed);
        assert!(parse_natives_file("{").is_err());
        assert!(parse_natives_file(r#"{"format":2,"natives":[]}"#).is_err());
    }

    #[test]
    fn argument_conversion_is_strict() {
        let n = |ty, v: Value| to_native("t", 0, ty, &v);
        assert_eq!(
            n(NativeType::I64, Value::Number(5.0)),
            Ok(NativeValue::I64(5))
        );
        assert!(n(NativeType::I64, Value::Number(5.5)).is_err());
        assert!(n(NativeType::I64, Value::Number(1e300)).is_err());
        assert!(n(NativeType::F64, Value::Number(f64::NAN)).is_err());
        assert!(n(NativeType::Str, Value::String(vec![0xff])).is_err());
        assert!(n(NativeType::Str, Value::String(vec![b'a'; MAX_STR_ARG + 1])).is_err());
        let v3 = Value::record([
            ("x", Value::Number(1.0)),
            ("y", Value::Number(2.0)),
            ("z", Value::Number(3.0)),
        ]);
        assert_eq!(
            n(NativeType::Vec3, v3),
            Ok(NativeValue::Vec3([1.0, 2.0, 3.0]))
        );
        assert!(n(NativeType::Vec3, Value::record([("x", Value::Number(1.0))])).is_err());
        assert!(
            to_value("t", NativeValue::Handle(9)).is_err(),
            "handles never reach scripts"
        );
        assert!(to_value("t", NativeValue::I64(i64::MAX)).is_err());
    }

    #[test]
    fn the_slot_refuses_outside_the_safe_point() {
        let slot = AdapterSlot::default();
        assert_eq!(
            slot.with(|a| a.local_player()).unwrap_err(),
            AdapterError(VN_E_NOT_SAFE_POINT)
        );
        let mut h = crate::HeadlessAdapter::new(crate::Transform::default());
        let r = slot.enter(&mut h, || {
            // Nested use is refused, never aliased.
            slot.with(|_| slot.with(|a| a.local_player()).map(|_| ()))
        });
        assert_eq!(r, Err(AdapterError(VN_E_STATE)));
        assert_eq!(
            slot.with(|a| a.local_player()).unwrap_err(),
            AdapterError(VN_E_NOT_SAFE_POINT),
            "the loan ends with enter"
        );
    }
}
