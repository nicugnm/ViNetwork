// SPDX-License-Identifier: MIT OR Apache-2.0
//! Luau values ⇄ the generated binding's dynamic value `vn_api::support::Val` (ADR-0006 §5, §8; ADR-0001 I0).
//!
//! The same rules as [`crate::marshal`]: a deep copy bounded by a [`MarshalBudget`] (depth ≤ 64, ≤ 65,536
//! elements, ≤ 16 MB), cycles refused, raw table access only (no metamethod runs), functions, threads and userdata
//! refused. Shapes follow the IDL mapping (ADR-0006 §6):
//!
//! - strings that are valid UTF-8 are `Str`, other strings and `buffer`s are `Bytes`; `Bytes` come back as `buffer`;
//! - a table with keys exactly `1..=n` is a `List` (the empty table is the empty list, which records also accept);
//!   any other table is a `Map` and its keys must be strings;
//! - a Luau `vector` is the record `{ x, y, z }` (`vec3`, `native-type(luau=vector)`), and a `Map` of exactly three
//!   numeric `x`, `y`, `z` fields comes back as a `vector`.

use std::ffi::c_void;

use mlua::{Lua, Table};
use vn_runtime_core::idl::Val;
use vn_runtime_core::limits::MARSHAL_MAX_DEPTH;
use vn_runtime_core::value::{MarshalBudget, MarshalError};

/// Copies a Luau value out of the VM.
pub fn from_lua(v: &mlua::Value, budget: &mut MarshalBudget) -> Result<Val, MarshalError> {
    let mut path = Vec::new();
    walk(v, budget, 0, &mut path)
}

/// Copies a Luau value out with the default ADR-0006 §8 caps.
pub fn from_lua_default(v: &mlua::Value) -> Result<Val, MarshalError> {
    from_lua(v, &mut MarshalBudget::default())
}

fn walk(
    v: &mlua::Value,
    budget: &mut MarshalBudget,
    depth: usize,
    path: &mut Vec<*const c_void>,
) -> Result<Val, MarshalError> {
    budget.enter(depth)?;
    match v {
        mlua::Value::Nil => {
            budget.scalar()?;
            Ok(Val::Nil)
        }
        mlua::Value::Boolean(b) => {
            budget.scalar()?;
            Ok(Val::Bool(*b))
        }
        #[allow(clippy::cast_precision_loss)]
        mlua::Value::Integer(i) => {
            budget.scalar()?;
            Ok(Val::Num(*i as f64))
        }
        mlua::Value::Number(n) => {
            budget.scalar()?;
            Ok(Val::Num(*n))
        }
        mlua::Value::String(s) => {
            let bytes = s.as_bytes();
            budget.bytes(bytes.len())?;
            Ok(match core::str::from_utf8(&bytes) {
                Ok(t) => Val::Str(t.to_owned()),
                Err(_) => Val::Bytes(bytes.to_vec()),
            })
        }
        mlua::Value::Buffer(b) => {
            budget.bytes(b.len())?;
            Ok(Val::Bytes(b.to_vec()))
        }
        mlua::Value::Vector(vec) => {
            budget.element()?;
            Ok(Val::Map(vec![
                ("x".to_owned(), Val::Num(f64::from(vec.x()))),
                ("y".to_owned(), Val::Num(f64::from(vec.y()))),
                ("z".to_owned(), Val::Num(f64::from(vec.z()))),
            ]))
        }
        mlua::Value::Table(t) => table(t, budget, depth, path),
        mlua::Value::Function(_) => Err(MarshalError::Unsupported {
            type_name: "function",
        }),
        mlua::Value::Thread(_) => Err(MarshalError::Unsupported {
            type_name: "thread",
        }),
        mlua::Value::UserData(_) | mlua::Value::LightUserData(_) => {
            Err(MarshalError::Unsupported {
                type_name: "userdata",
            })
        }
        _ => Err(MarshalError::Unsupported { type_name: "value" }),
    }
}

enum Key {
    Index(f64),
    Name(String),
}

fn table(
    t: &Table,
    budget: &mut MarshalBudget,
    depth: usize,
    path: &mut Vec<*const c_void>,
) -> Result<Val, MarshalError> {
    let ptr = t.to_pointer();
    if path.contains(&ptr) {
        return Err(MarshalError::Cycle);
    }
    path.push(ptr);
    let mut pairs: Vec<(Key, mlua::Value)> = Vec::new();
    for pair in t.pairs::<mlua::Value, mlua::Value>() {
        let (k, v) = pair.map_err(|_| MarshalError::BadKey {
            reason: "unreadable table",
        })?;
        budget.element()?;
        let key = match k {
            mlua::Value::String(s) => {
                let b = s.as_bytes();
                budget.bytes(b.len())?;
                Key::Name(
                    core::str::from_utf8(&b)
                        .map_err(|_| MarshalError::BadKey {
                            reason: "map keys must be UTF-8 strings",
                        })?
                        .to_owned(),
                )
            }
            #[allow(clippy::cast_precision_loss)]
            mlua::Value::Integer(i) => Key::Index(i as f64),
            mlua::Value::Number(n) if n.is_finite() => Key::Index(n),
            _ => {
                return Err(MarshalError::BadKey {
                    reason: "keys are strings, or 1..n for lists",
                });
            }
        };
        pairs.push((key, v));
    }
    let n = pairs.len();
    #[allow(clippy::cast_precision_loss)]
    let is_list = n > 0
        && pairs.iter().all(|(k, _)| match k {
            Key::Index(x) => *x >= 1.0 && *x <= n as f64 && x.fract() == 0.0,
            Key::Name(_) => false,
        });
    let out = if n == 0 {
        Val::List(Vec::new())
    } else if is_list {
        pairs.sort_by(|a, b| match (&a.0, &b.0) {
            (Key::Index(x), Key::Index(y)) => x.total_cmp(y),
            _ => core::cmp::Ordering::Equal,
        });
        let mut items = Vec::with_capacity(n);
        for (_, v) in &pairs {
            items.push(walk(v, budget, depth.saturating_add(1), path)?);
        }
        Val::List(items)
    } else {
        let mut fields = Vec::with_capacity(n);
        for (k, v) in &pairs {
            let Key::Name(name) = k else {
                return Err(MarshalError::BadKey {
                    reason: "a table with string keys cannot also have number keys",
                });
            };
            fields.push((
                name.clone(),
                walk(v, budget, depth.saturating_add(1), path)?,
            ));
        }
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        Val::Map(fields)
    };
    path.pop();
    Ok(out)
}

/// The `vector` of a `{ x, y, z }` record, if `fields` is exactly that.
#[allow(clippy::cast_possible_truncation)]
fn as_vector(fields: &[(String, Val)]) -> Option<mlua::Vector> {
    if fields.len() != 3 {
        return None;
    }
    let get = |k: &str| match fields.iter().find(|(n, _)| n == k) {
        Some((_, Val::Num(n))) => Some(*n as f32),
        _ => None,
    };
    Some(mlua::Vector::new(get("x")?, get("y")?, get("z")?))
}

/// Rebuilds a value inside a VM. Depth is bounded (values from hosts are not trusted to be shallow); allocations
/// go through the VM's allocator and count against its memory limit.
pub fn to_lua(lua: &Lua, v: &Val) -> mlua::Result<mlua::Value> {
    to_lua_at(lua, v, 0)
}

fn to_lua_at(lua: &Lua, v: &Val, depth: usize) -> mlua::Result<mlua::Value> {
    if depth >= MARSHAL_MAX_DEPTH {
        return Err(mlua::Error::runtime(
            "validation: value nested deeper than 64",
        ));
    }
    Ok(match v {
        Val::Nil => mlua::Value::Nil,
        Val::Bool(b) => mlua::Value::Boolean(*b),
        Val::Num(n) => mlua::Value::Number(*n),
        Val::Str(s) => mlua::Value::String(lua.create_string(s)?),
        Val::Bytes(b) => mlua::Value::Buffer(lua.create_buffer(b)?),
        Val::List(items) => {
            let t = lua.create_table_with_capacity(items.len(), 0)?;
            for (i, item) in items.iter().enumerate() {
                t.raw_set(
                    i.saturating_add(1),
                    to_lua_at(lua, item, depth.saturating_add(1))?,
                )?;
            }
            mlua::Value::Table(t)
        }
        Val::Map(fields) => {
            if let Some(vec) = as_vector(fields) {
                return Ok(mlua::Value::Vector(vec));
            }
            let t = lua.create_table_with_capacity(0, fields.len())?;
            for (k, item) in fields {
                t.raw_set(k.as_str(), to_lua_at(lua, item, depth.saturating_add(1))?)?;
            }
            mlua::Value::Table(t)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_round_trip() {
        let lua = Lua::new();
        let v: mlua::Value = lua
            .load("return { a = { 1, 2, 3 }, b = 'x', c = buffer.fromstring('\\255'), d = {}, e = vector.create(1, 2, 3) }")
            .eval()
            .unwrap();
        let got = from_lua_default(&v).unwrap();
        assert_eq!(got.get("b"), &Val::str("x"));
        assert_eq!(got.get("c"), &Val::Bytes(vec![0xff]));
        assert_eq!(got.get("d"), &Val::List(vec![]));
        assert_eq!(got.get("e").get("y"), &Val::Num(2.0));
        let back = to_lua(&lua, &got).unwrap();
        let again = from_lua_default(&back).unwrap();
        assert_eq!(again, got);
        let mlua::Value::Table(t) = back else {
            panic!()
        };
        assert!(matches!(
            t.raw_get::<mlua::Value>("e").unwrap(),
            mlua::Value::Vector(_)
        ));
    }

    #[test]
    fn hostile_tables_are_refused() {
        let lua = Lua::new();
        for src in [
            "local t = {} t.self = t return t",
            "return { [true] = 1 }",
            "return { 1, 2, x = 3 }",
            "return { [1.5] = 1 }",
            "return { f = function() end }",
        ] {
            let v: mlua::Value = lua.load(src).eval().unwrap();
            assert!(from_lua_default(&v).is_err(), "{src}");
        }
        let mut deep = String::from("return ");
        for _ in 0..80 {
            deep.push('{');
        }
        for _ in 0..80 {
            deep.push('}');
        }
        let v: mlua::Value = lua.load(deep.as_str()).eval().unwrap();
        assert!(from_lua_default(&v).is_err());
    }
}
