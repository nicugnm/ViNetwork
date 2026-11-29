// SPDX-License-Identifier: MIT OR Apache-2.0
//! Typed records and their validators (P1, contracts §5.13, ADR-0006 §2 `range`, `max-len`, `allow-nonfinite`).
//!
//! TODO(M2-idl): these hand-written schema types stand in for the `vn-idl` IR; the generated validators replace
//! [`RecordSchema::validate`] once the IDL crate exists. The rules are the IDL's: shape, size, UTF-8, enum cases,
//! inclusive ranges, `max-len`, finite floats in `client->*` events unless opted out, unknown fields and cases rejected.
//! Validation is not authorization.

use core::fmt;
use std::collections::BTreeSet;

use crate::value::{MapKey, Value};

const SAFE_INT_MAX: f64 = 9_007_199_254_740_991.0;

/// A field type.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldType {
    /// `bool`.
    Bool,
    /// `f32`/`f64` with an optional inclusive range.
    Number {
        /// Minimum.
        min: Option<f64>,
        /// Maximum.
        max: Option<f64>,
        /// `@vn allow-nonfinite`.
        allow_nonfinite: bool,
    },
    /// An integer type (`u8`..`s32`, or a `safe-int` alias) with its inclusive range.
    Int {
        /// Minimum.
        min: i64,
        /// Maximum.
        max: i64,
    },
    /// `entity-id` (safe-int, 1 ≤ v < 2^53).
    EntityId,
    /// `player-id` (safe-int, 1 ≤ v < 2^53).
    PlayerId,
    /// `string` with `max-len` bytes (valid UTF-8).
    String {
        /// Maximum bytes.
        max_len: usize,
    },
    /// `list<u8>` (a Luau `buffer`) with `max-len` bytes.
    Bytes {
        /// Maximum bytes.
        max_len: usize,
    },
    /// An `enum` (cases are strings).
    Enum(Vec<String>),
    /// `list<T>` with `max-len` elements.
    List {
        /// Element type.
        elem: Box<FieldType>,
        /// Maximum elements.
        max_len: usize,
    },
    /// `option<T>`.
    Optional(Box<FieldType>),
    /// A nested record.
    Record(RecordSchema),
}

/// One record field.
#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    /// Name (camelCase as scripts see it).
    pub name: String,
    /// Type.
    pub ty: FieldType,
}

impl Field {
    /// A field.
    pub fn new(name: &str, ty: FieldType) -> Self {
        Self {
            name: name.to_owned(),
            ty,
        }
    }
}

/// A record schema.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordSchema {
    /// Record name.
    pub name: String,
    /// Fields in declaration order (ordinals for the wire codec).
    pub fields: Vec<Field>,
}

/// A value failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {reason}")]
pub struct ValidationError {
    /// Dotted path to the offending field.
    pub path: String,
    /// Why.
    pub reason: String,
}

fn err(path: &str, reason: impl fmt::Display) -> ValidationError {
    ValidationError {
        path: if path.is_empty() {
            "$".into()
        } else {
            path.to_owned()
        },
        reason: reason.to_string(),
    }
}

impl RecordSchema {
    /// A record.
    pub fn new(name: &str, fields: Vec<Field>) -> Self {
        Self {
            name: name.to_owned(),
            fields,
        }
    }

    /// Validates a marshalled value against the record.
    pub fn validate(&self, v: &Value) -> Result<(), ValidationError> {
        self.validate_at(v, "", true)
    }

    fn validate_at(&self, v: &Value, path: &str, client: bool) -> Result<(), ValidationError> {
        let entries: &[(MapKey, Value)] = match v {
            Value::Map(e) => e,
            Value::Array(a) if a.is_empty() => &[],
            other => {
                return Err(err(
                    path,
                    format!("expected record {}, got {}", self.name, other.type_name()),
                ));
            }
        };
        let mut seen = BTreeSet::new();
        for (k, fv) in entries {
            let MapKey::Str(kb) = k else {
                return Err(err(path, "record keys are strings"));
            };
            let Some(field) = self
                .fields
                .iter()
                .find(|f| f.name.as_bytes() == kb.as_slice())
            else {
                return Err(err(
                    path,
                    format!("unknown field {:?}", String::from_utf8_lossy(kb)),
                ));
            };
            seen.insert(field.name.as_str());
            let sub = if path.is_empty() {
                field.name.clone()
            } else {
                format!("{path}.{}", field.name)
            };
            check_type(&field.ty, fv, &sub, client)?;
        }
        for f in &self.fields {
            if !seen.contains(f.name.as_str()) && !matches!(f.ty, FieldType::Optional(_)) {
                let sub = if path.is_empty() {
                    f.name.clone()
                } else {
                    format!("{path}.{}", f.name)
                };
                return Err(err(&sub, "missing"));
            }
        }
        Ok(())
    }
}

fn check_type(ty: &FieldType, v: &Value, path: &str, client: bool) -> Result<(), ValidationError> {
    match (ty, v) {
        (FieldType::Optional(_), Value::Nil) => Ok(()),
        (FieldType::Optional(inner), v) => check_type(inner, v, path, client),
        (FieldType::Bool, Value::Bool(_)) => Ok(()),
        (
            FieldType::Number {
                min,
                max,
                allow_nonfinite,
            },
            Value::Number(n),
        ) => {
            if !n.is_finite() {
                return if *allow_nonfinite || !client {
                    Ok(())
                } else {
                    Err(err(path, "non-finite number"))
                };
            }
            if min.is_some_and(|m| *n < m) || max.is_some_and(|m| *n > m) {
                return Err(err(path, "out of range"));
            }
            Ok(())
        }
        (FieldType::Int { min, max }, Value::Number(n)) => {
            if n.fract() != 0.0 || !n.is_finite() || n.abs() > SAFE_INT_MAX {
                return Err(err(path, "not an integer"));
            }
            #[allow(clippy::cast_precision_loss)]
            let (lo, hi) = (*min as f64, *max as f64);
            if *n < lo || *n > hi {
                return Err(err(path, "out of range"));
            }
            Ok(())
        }
        (FieldType::EntityId | FieldType::PlayerId, Value::Number(n)) => {
            if n.fract() != 0.0 || *n < 1.0 || *n > SAFE_INT_MAX {
                return Err(err(path, "not an id (1 <= v < 2^53)"));
            }
            Ok(())
        }
        (FieldType::String { max_len }, Value::String(s)) => {
            if s.len() > *max_len {
                return Err(err(path, format!("longer than {max_len} bytes")));
            }
            core::str::from_utf8(s).map_err(|_| err(path, "invalid UTF-8"))?;
            Ok(())
        }
        (FieldType::Bytes { max_len }, Value::Buffer(b) | Value::String(b)) => {
            if b.len() > *max_len {
                return Err(err(path, format!("longer than {max_len} bytes")));
            }
            Ok(())
        }
        (FieldType::Enum(cases), Value::String(s)) => {
            if cases.iter().any(|c| c.as_bytes() == s.as_slice()) {
                Ok(())
            } else {
                Err(err(path, "unknown case"))
            }
        }
        (FieldType::List { elem, max_len }, Value::Array(items)) => {
            if items.len() > *max_len {
                return Err(err(path, format!("more than {max_len} elements")));
            }
            for (i, item) in items.iter().enumerate() {
                check_type(elem, item, &format!("{path}[{i}]"), client)?;
            }
            Ok(())
        }
        (FieldType::List { .. }, Value::Map(m)) if m.is_empty() => Ok(()),
        (FieldType::Record(r), v) => r.validate_at(v, path, client),
        (_, v) => Err(err(path, format!("wrong type {}", v.type_name()))),
    }
}

/// A schema failed the lint rules the IDL would enforce (ADR-0006 §2 lint gate).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("schema {schema}: {reason}")]
pub struct SchemaError {
    /// Schema name.
    pub schema: String,
    /// Why.
    pub reason: String,
}

fn lint_client(ty: &FieldType, schema: &str) -> Result<(), SchemaError> {
    let bad = |r: &str| SchemaError {
        schema: schema.to_owned(),
        reason: r.to_owned(),
    };
    match ty {
        FieldType::Number { min, max, .. } if min.is_none() || max.is_none() => {
            Err(bad("client->* numbers need a range"))
        }
        FieldType::Int { min, max } if min > max => Err(bad("empty range")),
        FieldType::List { elem, .. } | FieldType::Optional(elem) => lint_client(elem, schema),
        FieldType::Record(r) => r.fields.iter().try_for_each(|f| lint_client(&f.ty, schema)),
        _ => Ok(()),
    }
}

/// Event direction (ADR-0006 §2 `net-event dir=...`) plus executor-local resource events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// `client->sim`.
    ClientToSim,
    /// `client->service`.
    ClientToService,
    /// `sim->client`.
    SimToClient,
    /// `service->client`.
    ServiceToClient,
    /// A local resource event (`events.on/emit`), synchronous in one executor.
    Local,
}

impl Direction {
    /// Whether the sender is a client (validation is strict and rate limits apply per player).
    pub const fn from_client(self) -> bool {
        matches!(self, Direction::ClientToSim | Direction::ClientToService)
    }
}

/// A typed event (`net-event` record or local resource event).
#[derive(Debug, Clone, PartialEq)]
pub struct EventSchema {
    /// Name, unique within the declaring resource.
    pub name: String,
    /// Direction.
    pub dir: Direction,
    /// Rate per second (per sender for client events, per resource otherwise).
    pub rate_per_s: u32,
    /// Burst.
    pub burst: u32,
    /// Maximum encoded bytes.
    pub max_bytes: usize,
    /// The payload record.
    pub record: RecordSchema,
    /// `@vn attest audience=...` (P6), if any.
    pub attest: Option<String>,
}

impl EventSchema {
    /// Builds an event schema and applies the IDL lint rules for `client->*` events.
    pub fn new(
        name: &str,
        dir: Direction,
        rate_per_s: u32,
        burst: u32,
        max_bytes: usize,
        record: RecordSchema,
    ) -> Result<Self, SchemaError> {
        if dir.from_client() {
            if rate_per_s == 0 || burst == 0 || max_bytes == 0 {
                return Err(SchemaError {
                    schema: name.to_owned(),
                    reason: "client->* events need rate, burst and max-bytes".into(),
                });
            }
            record
                .fields
                .iter()
                .try_for_each(|f| lint_client(&f.ty, name))?;
        }
        Ok(Self {
            name: name.to_owned(),
            dir,
            rate_per_s,
            burst,
            max_bytes,
            record,
            attest: None,
        })
    }
    /// Marks the event `@vn attest audience=<a>` (≤768 B, ADR-0006 lint).
    pub fn with_attest(mut self, audience: &str) -> Result<Self, SchemaError> {
        if !self.dir.from_client() || self.max_bytes > 768 {
            return Err(SchemaError {
                schema: self.name,
                reason: "attest needs a client->* event of at most 768 bytes".into(),
            });
        }
        self.attest = Some(audience.to_owned());
        Ok(self)
    }
    /// Validates a payload: size first, then shape.
    pub fn validate(&self, v: &Value) -> Result<(), ValidationError> {
        if v.approx_size() > self.max_bytes.saturating_add(64) {
            return Err(err("", format!("larger than {} bytes", self.max_bytes)));
        }
        self.record.validate_at(v, "", self.dir.from_client())
    }
}

/// Schema compatibility for a reload (contracts §5.6, ADR-0006 §4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compat {
    /// Nothing changed.
    Identical,
    /// Only appended optional fields and new events: rolling switch (N and N−1 interoperate).
    AppendOnly,
    /// Anything else: epoch switch at a tick barrier with `migrate()`.
    Incompatible(String),
}

/// Compares two versions of a record.
pub fn record_compat(old: &RecordSchema, new: &RecordSchema) -> Compat {
    if old == new {
        return Compat::Identical;
    }
    if new.fields.len() < old.fields.len() {
        return Compat::Incompatible(format!("{}: fields removed", old.name));
    }
    for (o, n) in old.fields.iter().zip(new.fields.iter()) {
        if o != n {
            return Compat::Incompatible(format!("{}.{}: changed", old.name, o.name));
        }
    }
    for extra in new.fields.iter().skip(old.fields.len()) {
        if !matches!(extra.ty, FieldType::Optional(_)) {
            return Compat::Incompatible(format!(
                "{}.{}: appended fields must be optional",
                new.name, extra.name
            ));
        }
    }
    Compat::AppendOnly
}

/// Compares two event sets (by name).
pub fn events_compat(old: &[EventSchema], new: &[EventSchema]) -> Compat {
    let mut result = Compat::Identical;
    for o in old {
        let Some(n) = new.iter().find(|n| n.name == o.name) else {
            return Compat::Incompatible(format!("event {} removed", o.name));
        };
        if n.dir != o.dir {
            return Compat::Incompatible(format!("event {} changed direction", o.name));
        }
        match record_compat(&o.record, &n.record) {
            Compat::Identical => {}
            Compat::AppendOnly => result = Compat::AppendOnly,
            inc @ Compat::Incompatible(_) => return inc,
        }
        if (n.rate_per_s, n.burst, n.max_bytes) != (o.rate_per_s, o.burst, o.max_bytes) {
            result = Compat::AppendOnly;
        }
    }
    if new.len() > old.len() {
        result = Compat::AppendOnly;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buy() -> RecordSchema {
        RecordSchema::new(
            "BuyRequest",
            vec![
                Field::new("item", FieldType::Int { min: 1, max: 500 }),
                Field::new("count", FieldType::Int { min: 1, max: 10 }),
                Field::new(
                    "note",
                    FieldType::Optional(Box::new(FieldType::String { max_len: 8 })),
                ),
                Field::new(
                    "aim",
                    FieldType::Optional(Box::new(FieldType::Number {
                        min: Some(-1.0),
                        max: Some(1.0),
                        allow_nonfinite: false,
                    })),
                ),
            ],
        )
    }

    fn rec(fields: &[(&str, Value)]) -> Value {
        Value::record(fields.iter().cloned())
    }

    #[test]
    fn boundary_corpus() {
        let s = buy();
        let ok = rec(&[("item", Value::Number(1.0)), ("count", Value::Number(10.0))]);
        assert!(s.validate(&ok).is_ok());
        let cases = [
            rec(&[("item", Value::Number(0.0)), ("count", Value::Number(1.0))]),
            rec(&[
                ("item", Value::Number(501.0)),
                ("count", Value::Number(1.0)),
            ]),
            rec(&[("item", Value::Number(1.5)), ("count", Value::Number(1.0))]),
            rec(&[
                ("item", Value::Number(f64::NAN)),
                ("count", Value::Number(1.0)),
            ]),
            rec(&[("item", Value::Number(1.0))]),
            rec(&[
                ("item", Value::Number(1.0)),
                ("count", Value::Number(1.0)),
                ("extra", Value::Bool(true)),
            ]),
            rec(&[("item", Value::str("1")), ("count", Value::Number(1.0))]),
            rec(&[
                ("item", Value::Number(1.0)),
                ("count", Value::Number(1.0)),
                ("note", Value::str("123456789")),
            ]),
            rec(&[
                ("item", Value::Number(1.0)),
                ("count", Value::Number(1.0)),
                ("note", Value::String(vec![0xff, 0xfe])),
            ]),
            rec(&[
                ("item", Value::Number(1.0)),
                ("count", Value::Number(1.0)),
                ("aim", Value::Number(f64::INFINITY)),
            ]),
            rec(&[
                ("item", Value::Number(1.0)),
                ("count", Value::Number(1.0)),
                ("aim", Value::Number(-0.0 - 1.5)),
            ]),
            Value::Array(vec![Value::Number(1.0)]),
            Value::str("not a record"),
        ];
        for c in &cases {
            assert!(s.validate(c).is_err(), "{c:?}");
        }
    }

    #[test]
    fn client_events_are_linted() {
        let unbounded = RecordSchema::new(
            "R",
            vec![Field::new(
                "x",
                FieldType::Number {
                    min: None,
                    max: None,
                    allow_nonfinite: false,
                },
            )],
        );
        assert!(
            EventSchema::new("e", Direction::ClientToSim, 1, 1, 64, unbounded.clone()).is_err()
        );
        assert!(EventSchema::new("e", Direction::SimToClient, 1, 1, 64, unbounded).is_ok());
        assert!(EventSchema::new("e", Direction::ClientToSim, 0, 1, 64, buy()).is_err());
        let e = EventSchema::new("e", Direction::ClientToSim, 1, 2, 64, buy()).unwrap();
        assert!(e.clone().with_attest("plugin:acme-bank/shop").is_ok());
        let big = EventSchema::new("e", Direction::ClientToSim, 1, 2, 4096, buy()).unwrap();
        assert!(big.with_attest("plugin:x/y").is_err());
    }

    #[test]
    fn compat_rules() {
        let old = buy();
        assert_eq!(record_compat(&old, &old), Compat::Identical);
        let mut appended = old.clone();
        appended.fields.push(Field::new(
            "tag",
            FieldType::Optional(Box::new(FieldType::Bool)),
        ));
        assert_eq!(record_compat(&old, &appended), Compat::AppendOnly);
        let mut required = old.clone();
        required.fields.push(Field::new("tag", FieldType::Bool));
        assert!(matches!(
            record_compat(&old, &required),
            Compat::Incompatible(_)
        ));
        let mut changed = old.clone();
        changed.fields[0].ty = FieldType::Int { min: 1, max: 600 };
        assert!(matches!(
            record_compat(&old, &changed),
            Compat::Incompatible(_)
        ));
        let e1 = EventSchema::new("buy", Direction::ClientToSim, 1, 2, 64, old).unwrap();
        let e2 = EventSchema::new("buy", Direction::ClientToSim, 1, 2, 64, appended).unwrap();
        assert_eq!(
            events_compat(std::slice::from_ref(&e1), std::slice::from_ref(&e2)),
            Compat::AppendOnly
        );
        assert!(matches!(events_compat(&[e1], &[]), Compat::Incompatible(_)));
    }
}
