// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-call marshalling: Luau values ⇄ [`vn_runtime_core::Value`] (ADR-0004 §h, ADR-0006 §8, ADR-0001 I0).
//!
//! VM heaps are never shared: a value is deep-copied out of the VM into the plain tree and rebuilt in the receiving
//! VM. Every walk is bounded by a [`MarshalBudget`] (depth ≤ 64, ≤ 65,536 elements, ≤ 16 MB), cycles are refused,
//! functions, threads and userdata cannot cross, and tables are read with raw access only, so marshalling never
//! runs script code (no `__index`, `__len`, `__pairs` or `__iter`).
//!
//! A table is an array if its keys are exactly `1..=n`; otherwise it is a map whose keys must be strings or finite
//! numbers. The empty table is the empty array (records accept it as an empty record).

use std::ffi::c_void;

use mlua::{Lua, Table};
use vn_runtime_core::limits::MARSHAL_MAX_DEPTH;
use vn_runtime_core::value::{FiniteF64, MapBuilder, MapKey, MarshalBudget, MarshalError, Value};

/// Copies a Luau value out of the VM.
pub fn from_lua(v: &mlua::Value, budget: &mut MarshalBudget) -> Result<Value, MarshalError> {
    let mut path = Vec::new();
    walk(v, budget, 0, &mut path)
}

/// Copies a Luau value out with the default ADR-0006 §8 caps.
pub fn from_lua_default(v: &mlua::Value) -> Result<Value, MarshalError> {
    from_lua(v, &mut MarshalBudget::default())
}

fn number(n: f64, budget: &mut MarshalBudget) -> Result<Value, MarshalError> {
    budget.scalar()?;
    Ok(Value::Number(n))
}

fn walk(
    v: &mlua::Value,
    budget: &mut MarshalBudget,
    depth: usize,
    path: &mut Vec<*const c_void>,
) -> Result<Value, MarshalError> {
    budget.enter(depth)?;
    match v {
        mlua::Value::Nil => {
            budget.scalar()?;
            Ok(Value::Nil)
        }
        mlua::Value::Boolean(b) => {
            budget.scalar()?;
            Ok(Value::Bool(*b))
        }
        #[allow(clippy::cast_precision_loss)]
        mlua::Value::Integer(i) => number(*i as f64, budget),
        mlua::Value::Number(n) => number(*n, budget),
        mlua::Value::String(s) => {
            let bytes = s.as_bytes().to_vec();
            budget.bytes(bytes.len())?;
            Ok(Value::String(bytes))
        }
        mlua::Value::Buffer(b) => {
            budget.bytes(b.len())?;
            Ok(Value::Buffer(b.to_vec()))
        }
        mlua::Value::Table(t) => table(t, budget, depth, path),
        mlua::Value::Function(_) => Err(MarshalError::Unsupported {
            type_name: "function",
        }),
        mlua::Value::Thread(_) => Err(MarshalError::Unsupported {
            type_name: "thread",
        }),
        mlua::Value::Vector(_) => Err(MarshalError::Unsupported {
            type_name: "vector",
        }),
        mlua::Value::UserData(_) | mlua::Value::LightUserData(_) => {
            Err(MarshalError::Unsupported {
                type_name: "userdata",
            })
        }
        _ => Err(MarshalError::Unsupported { type_name: "value" }),
    }
}

fn key_of(k: &mlua::Value) -> Result<MapKey, MarshalError> {
    match k {
        mlua::Value::String(s) => Ok(MapKey::Str(s.as_bytes().to_vec())),
        #[allow(clippy::cast_precision_loss)]
        mlua::Value::Integer(i) => {
            FiniteF64::new(*i as f64)
                .map(MapKey::Num)
                .ok_or(MarshalError::BadKey {
                    reason: "non-finite number",
                })
        }
        mlua::Value::Number(n) => FiniteF64::new(*n)
            .map(MapKey::Num)
            .ok_or(MarshalError::BadKey {
                reason: "non-finite number",
            }),
        _ => Err(MarshalError::BadKey {
            reason: "keys are strings or finite numbers",
        }),
    }
}

fn table(
    t: &Table,
    budget: &mut MarshalBudget,
    depth: usize,
    path: &mut Vec<*const c_void>,
) -> Result<Value, MarshalError> {
    let ptr = t.to_pointer();
    if path.contains(&ptr) {
        return Err(MarshalError::Cycle);
    }
    path.push(ptr);
    let mut pairs: Vec<(MapKey, mlua::Value)> = Vec::new();
    for pair in t.pairs::<mlua::Value, mlua::Value>() {
        let (k, v) = pair.map_err(|_| MarshalError::BadKey {
            reason: "unreadable table",
        })?;
        budget.element()?;
        let key = key_of(&k)?;
        if let MapKey::Str(s) = &key {
            budget.bytes(s.len())?;
        }
        pairs.push((key, v));
    }
    let n = pairs.len();
    let is_array = n > 0
        && pairs.iter().all(|(k, _)| match k {
            #[allow(clippy::cast_precision_loss)]
            MapKey::Num(f) => {
                let x = f.get();
                x >= 1.0 && x <= n as f64 && x.fract() == 0.0
            }
            MapKey::Str(_) => false,
        });
    let out = if n == 0 {
        Value::Array(Vec::new())
    } else if is_array {
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut items = Vec::with_capacity(n);
        for (_, v) in &pairs {
            items.push(walk(v, budget, depth.saturating_add(1), path)?);
        }
        Value::Array(items)
    } else {
        let mut map = MapBuilder::default();
        for (k, v) in &pairs {
            map.insert(k.clone(), walk(v, budget, depth.saturating_add(1), path)?);
        }
        map.build()
    };
    path.pop();
    Ok(out)
}

/// Rebuilds a value inside a VM. Depth is bounded (values from hosts are not trusted to be shallow); allocations
/// go through the VM's allocator and count against its memory limit.
pub fn to_lua(lua: &Lua, v: &Value) -> mlua::Result<mlua::Value> {
    to_lua_at(lua, v, 0)
}

fn to_lua_at(lua: &Lua, v: &Value, depth: usize) -> mlua::Result<mlua::Value> {
    if depth >= MARSHAL_MAX_DEPTH {
        return Err(mlua::Error::runtime(
            "ValidationError: value nested deeper than 64",
        ));
    }
    Ok(match v {
        Value::Nil => mlua::Value::Nil,
        Value::Bool(b) => mlua::Value::Boolean(*b),
        Value::Number(n) => mlua::Value::Number(*n),
        Value::String(s) => mlua::Value::String(lua.create_string(s)?),
        Value::Buffer(b) => mlua::Value::Buffer(lua.create_buffer(b)?),
        Value::Array(items) => {
            let t = lua.create_table_with_capacity(items.len(), 0)?;
            for (i, item) in items.iter().enumerate() {
                t.raw_set(
                    i.saturating_add(1),
                    to_lua_at(lua, item, depth.saturating_add(1))?,
                )?;
            }
            mlua::Value::Table(t)
        }
        Value::Map(entries) => {
            let t = lua.create_table_with_capacity(0, entries.len())?;
            for (k, item) in entries {
                let key = match k {
                    MapKey::Num(n) => mlua::Value::Number(n.get()),
                    MapKey::Str(s) => mlua::Value::String(lua.create_string(s)?),
                };
                t.raw_set(key, to_lua_at(lua, item, depth.saturating_add(1))?)?;
            }
            mlua::Value::Table(t)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn lua() -> Lua {
        Lua::new()
    }

    fn eval(lua: &Lua, src: &str) -> mlua::Value {
        lua.load(src).eval().unwrap()
    }

    #[test]
    fn tables_become_arrays_or_sorted_maps() {
        let lua = lua();
        let v = from_lua_default(&eval(&lua, "return { 3, 2, 1 }")).unwrap();
        assert_eq!(
            v,
            Value::Array(vec![
                Value::Number(3.0),
                Value::Number(2.0),
                Value::Number(1.0)
            ])
        );
        let v = from_lua_default(&eval(&lua, "return { b = 1, a = 'x', [2] = true }")).unwrap();
        assert_eq!(v.get("a"), Some(&Value::str("x")));
        // A sparse "array" is a map with number keys, never silently truncated.
        let v = from_lua_default(&eval(&lua, "local t = { 1, 2, 3 } t[2] = nil return t")).unwrap();
        assert!(matches!(v, Value::Map(ref e) if e.len() == 2), "{v:?}");
        assert_eq!(
            from_lua_default(&eval(&lua, "return {}")).unwrap(),
            Value::Array(vec![])
        );
        let v = from_lua_default(&eval(&lua, "return buffer.fromstring('ab')")).unwrap();
        assert_eq!(v, Value::Buffer(b"ab".to_vec()));
    }

    #[test]
    fn hostile_values_are_refused_not_aborted() {
        let lua = lua();
        let refused = |src: &str| from_lua_default(&eval(&lua, src)).unwrap_err();
        assert_eq!(
            refused("local t = {} t.self = t return t"),
            MarshalError::Cycle
        );
        assert_eq!(
            refused("local a, b = {}, {} a.b = b b.a = a return a"),
            MarshalError::Cycle
        );
        assert!(matches!(
            refused("return { f = print }"),
            MarshalError::Unsupported { .. }
        ));
        assert!(matches!(
            refused("return coroutine.create(print)"),
            MarshalError::Unsupported { .. }
        ));
        // (NaN keys cannot exist: Luau refuses them at insertion.)
        assert!(matches!(
            refused("return { [true] = 1 }"),
            MarshalError::BadKey { .. }
        ));
        assert!(matches!(
            refused("return { [{}] = 1 }"),
            MarshalError::BadKey { .. }
        ));
        assert!(matches!(
            refused("return { [math.huge] = 1 }"),
            MarshalError::BadKey { .. }
        ));
        assert!(matches!(
            refused("local t = {} local c = t for i = 1, 100 do c.n = {} c = c.n end return t"),
            MarshalError::TooDeep { .. }
        ));
        assert!(matches!(
            refused("local t = table.create(70000, 1) return t"),
            MarshalError::TooManyElements { .. }
        ));
        // Shared (acyclic) subtables are fine: they are copied.
        let v = from_lua_default(&eval(&lua, "local s = { 1 } return { a = s, b = s }")).unwrap();
        assert_eq!(v.get("a"), v.get("b"));
    }

    #[test]
    fn metamethods_never_run_while_marshalling() {
        let lua = lua();
        let v = eval(
            &lua,
            "return setmetatable({ x = 1 }, { __index = function() error('ran') end, __len = function() error('ran') end,
                                             __iter = function() error('ran') end })",
        );
        let out = from_lua_default(&v).unwrap();
        assert_eq!(out.get("x"), Some(&Value::Number(1.0)));
    }

    #[test]
    fn host_values_are_depth_checked_on_the_way_in() {
        let lua = lua();
        let mut v = Value::Nil;
        for _ in 0..100 {
            v = Value::Array(vec![v]);
        }
        assert!(to_lua(&lua, &v).is_err());
    }

    fn leaf() -> impl Strategy<Value = Value> {
        prop_oneof![
            any::<bool>().prop_map(Value::Bool),
            (-1.0e12f64..1.0e12f64).prop_map(Value::Number),
            "[a-z]{0,12}".prop_map(|s| Value::str(&s)),
            proptest::collection::vec(any::<u8>(), 0..16).prop_map(Value::Buffer),
        ]
    }

    fn value() -> impl Strategy<Value = Value> {
        leaf().prop_recursive(4, 64, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 1..6).prop_map(Value::Array),
                proptest::collection::btree_map("[a-z]{1,6}", inner, 1..6).prop_map(|m| {
                    let mut b = MapBuilder::default();
                    for (k, v) in m {
                        b.insert(MapKey::str(&k), v);
                    }
                    b.build()
                }),
            ]
        })
    }

    proptest! {
        #[test]
        fn values_round_trip_through_a_vm(v in value()) {
            let lua = lua();
            let back = from_lua_default(&to_lua(&lua, &v).unwrap()).unwrap();
            prop_assert_eq!(back, v);
        }
    }
}
