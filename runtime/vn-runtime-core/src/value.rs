// SPDX-License-Identifier: MIT OR Apache-2.0
//! The marshalled value: what crosses a VM boundary (host calls, exports, events, completions).
//!
//! VM heaps are never shared (contracts A6, ADR-0004 §h): a value is deep-copied into this plain tree on the way out of
//! a VM and rebuilt on the way in. Marshalling enforces ADR-0006 §8 caps through [`MarshalBudget`]: depth ≤64,
//! ≤65,536 elements, ≤16 MB, cycles rejected (by the VM side, which sees references), never an abort.
//!
//! Map keys are strings or finite numbers and maps are kept sorted by key, so a value's encoding and iteration order are
//! deterministic (ADR-0004 §j test mode).

use core::cmp::Ordering;
use core::fmt;

use crate::limits::{MARSHAL_MAX_BYTES, MARSHAL_MAX_DEPTH, MARSHAL_MAX_ELEMENTS};

/// A finite `f64` usable as a map key (NaN and ±Infinity are not keys).
#[derive(Debug, Clone, Copy)]
pub struct FiniteF64(f64);

impl FiniteF64 {
    /// Accepts finite numbers only; `-0.0` is normalised to `0.0` so equal keys compare equal.
    pub fn new(v: f64) -> Option<Self> {
        if v.is_finite() {
            Some(Self(if v == 0.0 { 0.0 } else { v }))
        } else {
            None
        }
    }
    /// The number.
    pub fn get(self) -> f64 {
        self.0
    }
}
impl PartialEq for FiniteF64 {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for FiniteF64 {}
impl PartialOrd for FiniteF64 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for FiniteF64 {
    fn cmp(&self, other: &Self) -> Ordering {
        // Both are finite by construction, so total_cmp equals the numeric order (and -0 was normalised).
        self.0.total_cmp(&other.0)
    }
}

/// A map key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum MapKey {
    /// A finite number key (numbers sort before strings).
    Num(FiniteF64),
    /// A byte-string key (Luau strings are bytes).
    Str(Vec<u8>),
}

impl MapKey {
    /// A string key.
    pub fn str(s: &str) -> Self {
        MapKey::Str(s.as_bytes().to_vec())
    }
}

impl fmt::Display for MapKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MapKey::Num(n) => write!(f, "{}", n.get()),
            MapKey::Str(s) => write!(f, "{}", String::from_utf8_lossy(s)),
        }
    }
}

/// A marshalled script value.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Value {
    /// `nil` / `undefined`.
    #[default]
    Nil,
    /// A boolean.
    Bool(bool),
    /// A number (Luau numbers are doubles; ids are safe-ints, ADR-0006 §2).
    Number(f64),
    /// A byte string.
    String(Vec<u8>),
    /// A Luau `buffer` (`list<u8>` in the IDL).
    Buffer(Vec<u8>),
    /// A sequence `{v1, v2, ...}` without holes.
    Array(Vec<Value>),
    /// A map, sorted by key, keys unique.
    Map(Vec<(MapKey, Value)>),
}

impl Value {
    /// A string value.
    pub fn str(s: &str) -> Self {
        Value::String(s.as_bytes().to_vec())
    }
    /// Builds a map from `(key, value)` pairs with string keys; later duplicates replace earlier ones.
    pub fn record<'a>(fields: impl IntoIterator<Item = (&'a str, Value)>) -> Self {
        let mut map = MapBuilder::default();
        for (k, v) in fields {
            map.insert(MapKey::str(k), v);
        }
        map.build()
    }
    /// The string, if this is valid UTF-8 text.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(b) => core::str::from_utf8(b).ok(),
            _ => None,
        }
    }
    /// The number, if this is one.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Number(n) => Some(*n),
            _ => None,
        }
    }
    /// The boolean, if this is one.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    /// A field of a map by string key.
    pub fn get(&self, field: &str) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries
                .binary_search_by(|(k, _)| k.cmp(&MapKey::str(field)))
                .ok()
                .and_then(|i| entries.get(i))
                .map(|(_, v)| v),
            _ => None,
        }
    }
    /// The type name scripts see.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Nil => "nil",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Buffer(_) => "buffer",
            Value::Array(_) | Value::Map(_) => "table",
        }
    }

    /// Checks the ADR-0006 §8 caps on an already-built value (used for values built by hosts, not VMs).
    pub fn check_limits(&self) -> Result<MarshalStats, MarshalError> {
        let mut budget = MarshalBudget::default();
        self.walk(&mut budget, 0)?;
        Ok(budget.stats())
    }

    fn walk(&self, budget: &mut MarshalBudget, depth: usize) -> Result<(), MarshalError> {
        budget.enter(depth)?;
        match self {
            Value::Nil | Value::Bool(_) | Value::Number(_) => budget.scalar(),
            Value::String(b) | Value::Buffer(b) => budget.bytes(b.len()),
            Value::Array(items) => {
                budget.bytes(0)?;
                for v in items {
                    budget.element()?;
                    v.walk(budget, depth.saturating_add(1))?;
                }
                Ok(())
            }
            Value::Map(entries) => {
                for (k, v) in entries {
                    budget.element()?;
                    match k {
                        MapKey::Str(s) => budget.bytes(s.len())?,
                        MapKey::Num(_) => budget.scalar()?,
                    }
                    v.walk(budget, depth.saturating_add(1))?;
                }
                Ok(())
            }
        }
    }

    /// The approximate encoded size in bytes (strings and buffers by length, 8 per scalar).
    pub fn approx_size(&self) -> usize {
        match self {
            Value::Nil | Value::Bool(_) | Value::Number(_) => 8,
            Value::String(b) | Value::Buffer(b) => b.len().saturating_add(8),
            Value::Array(items) => items
                .iter()
                .fold(8usize, |acc, v| acc.saturating_add(v.approx_size())),
            Value::Map(entries) => entries.iter().fold(8usize, |acc, (k, v)| {
                let ks = match k {
                    MapKey::Str(s) => s.len().saturating_add(8),
                    MapKey::Num(_) => 8,
                };
                acc.saturating_add(ks).saturating_add(v.approx_size())
            }),
        }
    }
}

/// Builds a sorted, duplicate-free map.
#[derive(Debug, Default)]
pub struct MapBuilder {
    entries: Vec<(MapKey, Value)>,
}

impl MapBuilder {
    /// Inserts or replaces.
    pub fn insert(&mut self, key: MapKey, value: Value) {
        match self.entries.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(i) => {
                if let Some(slot) = self.entries.get_mut(i) {
                    slot.1 = value;
                }
            }
            Err(i) => self.entries.insert(i, (key, value)),
        }
    }
    /// The finished map.
    pub fn build(self) -> Value {
        Value::Map(self.entries)
    }
}

/// Why marshalling refused a value (contracts I0: an error, never an abort).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MarshalError {
    /// Nesting deeper than [`MARSHAL_MAX_DEPTH`].
    #[error("value nested deeper than {max}")]
    TooDeep {
        /// The cap.
        max: usize,
    },
    /// More than [`MARSHAL_MAX_ELEMENTS`] elements.
    #[error("value has more than {max} elements")]
    TooManyElements {
        /// The cap.
        max: usize,
    },
    /// More than [`MARSHAL_MAX_BYTES`] bytes.
    #[error("value larger than {max} bytes")]
    TooLarge {
        /// The cap.
        max: usize,
    },
    /// A table references itself.
    #[error("cyclic table")]
    Cycle,
    /// A type that cannot cross a VM boundary (functions, threads, userdata).
    #[error("{type_name} values cannot cross a VM boundary")]
    Unsupported {
        /// The offending type.
        type_name: &'static str,
    },
    /// A key that is neither a string nor a finite number, or a sparse/mixed table.
    #[error("invalid table key: {reason}")]
    BadKey {
        /// Why.
        reason: &'static str,
    },
}

/// Sizes seen while marshalling one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MarshalStats {
    /// Elements (array items and map entries).
    pub elements: usize,
    /// Payload bytes (strings, buffers, 8 per scalar).
    pub bytes: usize,
    /// Deepest nesting.
    pub max_depth: usize,
}

/// The running caps of one marshalling pass. VM marshallers call it as they walk.
#[derive(Debug, Clone)]
pub struct MarshalBudget {
    max_depth: usize,
    max_elements: usize,
    max_bytes: usize,
    stats: MarshalStats,
}

impl Default for MarshalBudget {
    fn default() -> Self {
        Self::new(MARSHAL_MAX_DEPTH, MARSHAL_MAX_ELEMENTS, MARSHAL_MAX_BYTES)
    }
}

impl MarshalBudget {
    /// A budget with explicit caps (never above the ADR-0006 §8 caps).
    pub fn new(max_depth: usize, max_elements: usize, max_bytes: usize) -> Self {
        Self {
            max_depth: max_depth.min(MARSHAL_MAX_DEPTH),
            max_elements: max_elements.min(MARSHAL_MAX_ELEMENTS),
            max_bytes: max_bytes.min(MARSHAL_MAX_BYTES),
            stats: MarshalStats::default(),
        }
    }
    /// Entering a value at `depth` (0 = the root).
    pub fn enter(&mut self, depth: usize) -> Result<(), MarshalError> {
        if depth >= self.max_depth {
            return Err(MarshalError::TooDeep {
                max: self.max_depth,
            });
        }
        self.stats.max_depth = self.stats.max_depth.max(depth);
        Ok(())
    }
    /// One more element.
    pub fn element(&mut self) -> Result<(), MarshalError> {
        self.stats.elements = self.stats.elements.saturating_add(1);
        if self.stats.elements > self.max_elements {
            return Err(MarshalError::TooManyElements {
                max: self.max_elements,
            });
        }
        Ok(())
    }
    /// `n` more payload bytes.
    pub fn bytes(&mut self, n: usize) -> Result<(), MarshalError> {
        self.stats.bytes = self.stats.bytes.saturating_add(n);
        if self.stats.bytes > self.max_bytes {
            return Err(MarshalError::TooLarge {
                max: self.max_bytes,
            });
        }
        Ok(())
    }
    /// One scalar (8 bytes).
    pub fn scalar(&mut self) -> Result<(), MarshalError> {
        self.bytes(8)
    }
    /// What was seen so far.
    pub fn stats(&self) -> MarshalStats {
        self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_sorted_and_deduplicated() {
        let v = Value::record([
            ("b", Value::Number(2.0)),
            ("a", Value::Number(1.0)),
            ("b", Value::Number(3.0)),
        ]);
        let Value::Map(entries) = &v else {
            panic!("not a map")
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(v.get("a"), Some(&Value::Number(1.0)));
        assert_eq!(v.get("b"), Some(&Value::Number(3.0)));
        assert_eq!(v.get("c"), None);
    }

    #[test]
    fn number_keys_exclude_nan_and_normalise_zero() {
        assert!(FiniteF64::new(f64::NAN).is_none());
        assert!(FiniteF64::new(f64::INFINITY).is_none());
        assert_eq!(FiniteF64::new(-0.0), FiniteF64::new(0.0));
        assert!(MapKey::Num(FiniteF64::new(5.0).unwrap()) < MapKey::str("a"));
    }

    #[test]
    fn limits_hold_on_host_built_values() {
        let mut deep = Value::Nil;
        for _ in 0..MARSHAL_MAX_DEPTH {
            deep = Value::Array(vec![deep]);
        }
        assert_eq!(
            deep.check_limits(),
            Err(MarshalError::TooDeep {
                max: MARSHAL_MAX_DEPTH
            })
        );
        let wide = Value::Array(vec![Value::Bool(true); MARSHAL_MAX_ELEMENTS + 1]);
        assert!(matches!(
            wide.check_limits(),
            Err(MarshalError::TooManyElements { .. })
        ));
        let big = Value::String(vec![b'x'; MARSHAL_MAX_BYTES + 1]);
        assert!(matches!(
            big.check_limits(),
            Err(MarshalError::TooLarge { .. })
        ));
        let ok = Value::record([("x", Value::str("y"))]);
        let stats = ok.check_limits().unwrap();
        assert_eq!(stats.elements, 1);
    }
}
