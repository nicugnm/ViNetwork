// SPDX-License-Identifier: MIT OR Apache-2.0
//! `receipt-bind` (ADR-0006 §2 "`receipt=<event>` + `receipt-bind(<arg path> = <event field>, …)`", contracts §5.3
//! P6 "every argument bound by `receipt-bind(...)` equal to its attested field"): the check a receipt verifier (the
//! service runtime, the plugin host, an owner backend) runs **before invoking** a `receipt=` function, after the
//! receipt itself verified (`vn_receipt::Verifier`).
//!
//! Values are the runtime's script values ([`Value`]); the attested record is the canonical script-wire encoding of
//! the event payload the gateway accepted (`crate::wire`), and service arguments travel in the same encoding.
//!
//! Paths are dotted WIT names (`p.item`). A segment is looked up as written and, if absent, in the script-facing
//! spelling the generated binding uses for record fields (kebab-case → camelCase: `ttl-s` → `ttlS`). A missing
//! argument or field compares as `nil`, so a bound field cannot be dropped to escape the comparison: `nil` equals
//! only `nil`.

use crate::value::{MapKey, Value};
use crate::wire;

/// Most bound arguments per function (`[INVENTED]`).
pub const MAX_BINDS: usize = 32;
/// Most segments per path (`[INVENTED]`).
pub const MAX_SEGMENTS: usize = 8;
/// Longest segment (WIT identifiers, `[INVENTED]` cap).
pub const MAX_SEGMENT: usize = 64;

/// One `<arg path> = <event field>` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    /// Path into the call's arguments (first segment: the parameter).
    pub arg: Vec<String>,
    /// Path into the attested event record.
    pub field: Vec<String>,
}

/// Why binds were refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BindError {
    /// The `receipt-bind(...)` text is malformed or over its caps.
    #[error("malformed receipt-bind: {0}")]
    Syntax(String),
    /// A bound argument differs from its attested field (a substituted argument).
    #[error("argument {arg} differs from attested field {field}")]
    Mismatch {
        /// The argument path.
        arg: String,
        /// The event field path.
        field: String,
    },
    /// The arguments or the record do not decode.
    #[error("undecodable {0}")]
    Undecodable(&'static str),
}

fn segment_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SEGMENT
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn path(s: &str) -> Result<Vec<String>, BindError> {
    let segs: Vec<String> = s.trim().split('.').map(str::to_owned).collect();
    if segs.is_empty() || segs.len() > MAX_SEGMENTS || !segs.iter().all(|x| segment_ok(x)) {
        return Err(BindError::Syntax(format!("bad path {:?}", s.trim())));
    }
    Ok(segs)
}

/// Parses the inside of `receipt-bind(...)`: `p.item = item, p.count = count`.
pub fn parse_binds(spec: &str) -> Result<Vec<Bind>, BindError> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for pair in spec.split(',') {
        if out.len() >= MAX_BINDS {
            return Err(BindError::Syntax(format!("more than {MAX_BINDS} binds")));
        }
        let (a, f) = pair
            .split_once('=')
            .ok_or_else(|| BindError::Syntax(format!("no '=' in {:?}", pair.trim())))?;
        out.push(Bind {
            arg: path(a)?,
            field: path(f)?,
        });
    }
    Ok(out)
}

fn camel(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    let mut up = false;
    for c in seg.chars() {
        if c == '-' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn get<'a>(v: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path {
        let Value::Map(entries) = cur else {
            return None;
        };
        let find = |k: &str| {
            let key = MapKey::str(k);
            entries.iter().find(|(kk, _)| *kk == key).map(|(_, v)| v)
        };
        cur = find(seg).or_else(|| find(&camel(seg)))?;
    }
    Some(cur)
}

/// Checks every bind: the argument at `arg` equals the record's `field` (missing compares as `nil`).
pub fn check_binds(binds: &[Bind], args: &Value, record: &Value) -> Result<(), BindError> {
    for b in binds {
        let a = get(args, &b.arg).unwrap_or(&Value::Nil);
        let f = get(record, &b.field).unwrap_or(&Value::Nil);
        if a != f {
            return Err(BindError::Mismatch {
                arg: b.arg.join("."),
                field: b.field.join("."),
            });
        }
    }
    Ok(())
}

/// [`check_binds`] on script-wire bytes (the service call's arguments and the attested record).
pub fn check_binds_wire(binds: &[Bind], args: &[u8], record: &[u8]) -> Result<(), BindError> {
    if binds.is_empty() {
        return Ok(());
    }
    let a = wire::decode_value(args).map_err(|_| BindError::Undecodable("arguments"))?;
    let r = wire::decode_value(record).map_err(|_| BindError::Undecodable("attested record"))?;
    check_binds(binds, &a, &r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(fields: &[(&str, Value)]) -> Value {
        Value::record(fields.iter().map(|(k, v)| (*k, v.clone())))
    }

    #[test]
    fn parse_and_check() {
        let b = parse_binds("p.item = item, p.count = count").unwrap();
        assert_eq!(b.len(), 2);
        let record = rec(&[("item", Value::str("apple")), ("count", Value::Number(2.0))]);
        let args = rec(&[(
            "p",
            rec(&[("item", Value::str("apple")), ("count", Value::Number(2.0))]),
        )]);
        assert_eq!(check_binds(&b, &args, &record), Ok(()));
        // A substituted argument is refused.
        let forged = rec(&[(
            "p",
            rec(&[
                ("item", Value::str("gold-bar")),
                ("count", Value::Number(2.0)),
            ]),
        )]);
        assert!(matches!(
            check_binds(&b, &forged, &record),
            Err(BindError::Mismatch { .. })
        ));
        // Dropping a bound argument does not skip the comparison.
        let dropped = rec(&[("p", rec(&[("count", Value::Number(2.0))]))]);
        assert!(check_binds(&b, &dropped, &record).is_err());
        // Kebab-case WIT names find camelCase script fields.
        let b = parse_binds("p.max-count = max-count").unwrap();
        let record = rec(&[("maxCount", Value::Number(3.0))]);
        let args = rec(&[("p", rec(&[("maxCount", Value::Number(3.0))]))]);
        assert_eq!(check_binds(&b, &args, &record), Ok(()));
    }

    #[test]
    fn wire_form_and_bad_specs() {
        let b = parse_binds("route = route").unwrap();
        let record = wire::encode_value(&rec(&[("route", Value::Number(4.0))]), 4096).unwrap();
        let args = wire::encode_value(&rec(&[("route", Value::Number(4.0))]), 4096).unwrap();
        let other = wire::encode_value(&rec(&[("route", Value::Number(5.0))]), 4096).unwrap();
        assert_eq!(check_binds_wire(&b, &args, &record), Ok(()));
        assert!(check_binds_wire(&b, &other, &record).is_err());
        assert_eq!(
            check_binds_wire(&b, b"\xff", &record),
            Err(BindError::Undecodable("arguments"))
        );
        for bad in ["p.item", "= item", "p..x = y", "p.$ = y"] {
            assert!(parse_binds(bad).is_err(), "{bad}");
        }
        let many = (0..=MAX_BINDS)
            .map(|i| format!("a{i} = b{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_binds(&many).is_err());
        assert_eq!(parse_binds("  ").unwrap(), Vec::new());
    }
}
