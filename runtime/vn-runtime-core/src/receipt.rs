// SPDX-License-Identifier: MIT OR Apache-2.0
//! `receipt-bind` (ADR-0006 §2 "`receipt=<event>` + `receipt-bind(<arg path> = <event field>, …)`", contracts §5.3
//! P6 "every argument bound by `receipt-bind(...)` equal to its attested field"): the check a receipt verifier (the
//! service runtime, the plugin host, an owner backend) runs **before invoking** a `receipt=` function, after the
//! receipt itself verified (`vn_receipt::Verifier`).
//!
//! Values are the runtime's script values ([`Value`]); the attested record is the canonical script-wire encoding of
//! the event payload the gateway accepted (`crate::wire`), and service arguments travel in the same encoding.
//!
//! Paths are dotted WIT names (`p.item`), converted once, when the declarations are parsed, to the one script-wire
//! spelling the generated binding uses for record fields (kebab-case → camelCase: `ttl-s` → `ttlS`; ADR-0006 revision
//! 4.3 §8) and looked up only in that spelling, so a value carrying the WIT spelling of a field never binds. A missing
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
    // ADR-0006 revision 4.3 §8: paths are converted to the script spelling once, here (declarations load), and
    // looked up only in that spelling.
    Ok(segs.iter().map(|x| camel(x)).collect())
}

/// The reserved left side `$key`: the keyed service's activation key (ADR-0006 rev 4.2: keyed `receipt=` methods
/// must bind it, so single use per audience holds per activation).
pub const KEY: &str = "$key";
/// The reserved right side `$player`: the verified receipt's PlayerId.
pub const PLAYER: &str = "$player";

/// One side of a bind: a reserved name, or a path.
fn side(s: &str, reserved: &str) -> Result<Vec<String>, BindError> {
    let t = s.trim();
    if t == reserved {
        return Ok(vec![reserved.to_owned()]);
    }
    if t.starts_with('$') {
        return Err(BindError::Syntax(format!(
            "{t:?}: only {KEY} (left) and {PLAYER} (right) are reserved"
        )));
    }
    path(t)
}

/// Parses the inside of `receipt-bind(...)`: `p.item = item, p.count = count`, with the reserved `$key` on the left
/// and `$player` on the right (`$key = $player`, `$key = item`, `p.owner = $player`).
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
            arg: side(a, KEY)?,
            field: side(f, PLAYER)?,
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
        cur = find(seg)?;
    }
    Some(cur)
}

/// What the reserved bind names stand for in one call: the activation key (canonical bytes, `services.call`
/// `target.key`) and the verified receipt's PlayerId. A bind naming one that is absent fails (fail closed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BindSubjects<'a> {
    /// The keyed activation's key bytes (`None` for a singleton).
    pub key: Option<&'a [u8]>,
    /// The verified PlayerId.
    pub player: Option<u64>,
}

/// The canonical key bytes of a key value (`[INVENTED]` until the IDL fixes key encodings: the script-wire encoding
/// of the value, as `services.call` callers encode `target.key`). `None` if it cannot be encoded within 256 bytes.
pub fn key_bytes(v: &Value) -> Option<Vec<u8>> {
    wire::encode_value(v, 256).ok()
}

/// A PlayerId as a script value (a safe integer, ADR-0006 §2).
#[allow(clippy::cast_precision_loss)]
fn player_value(p: u64) -> Value {
    Value::Number(p as f64)
}

/// Checks every bind: the argument at `arg` equals the record's `field` (missing compares as `nil`). Binds that name
/// `$key` or `$player` fail here (no subjects): use [`check_binds_with`].
pub fn check_binds(binds: &[Bind], args: &Value, record: &Value) -> Result<(), BindError> {
    check_binds_with(binds, args, record, &BindSubjects::default())
}

/// [`check_binds`] with the reserved names: `$key = $player` compares the key bytes with the canonical bytes of the
/// verified PlayerId, `$key = <field>` with those of the attested field, and `<arg> = $player` the argument with the
/// verified PlayerId.
pub fn check_binds_with(
    binds: &[Bind],
    args: &Value,
    record: &Value,
    subjects: &BindSubjects<'_>,
) -> Result<(), BindError> {
    for b in binds {
        let mismatch = || BindError::Mismatch {
            arg: b.arg.join("."),
            field: b.field.join("."),
        };
        let right: Option<Value> = if b.field.first().is_some_and(|s| s == PLAYER) {
            Some(player_value(subjects.player.ok_or_else(mismatch)?))
        } else {
            None
        };
        let f = match &right {
            Some(v) => v,
            None => get(record, &b.field).unwrap_or(&Value::Nil),
        };
        if b.arg.first().is_some_and(|s| s == KEY) {
            let key = subjects.key.ok_or_else(mismatch)?;
            if key_bytes(f).as_deref() != Some(key) {
                return Err(mismatch());
            }
            continue;
        }
        let a = get(args, &b.arg).unwrap_or(&Value::Nil);
        if a != f {
            return Err(mismatch());
        }
    }
    Ok(())
}

/// [`check_binds`] on script-wire bytes (the service call's arguments and the attested record).
pub fn check_binds_wire(binds: &[Bind], args: &[u8], record: &[u8]) -> Result<(), BindError> {
    check_binds_wire_with(binds, args, record, &BindSubjects::default())
}

/// [`check_binds_with`] on script-wire bytes.
pub fn check_binds_wire_with(
    binds: &[Bind],
    args: &[u8],
    record: &[u8],
    subjects: &BindSubjects<'_>,
) -> Result<(), BindError> {
    if binds.is_empty() {
        return Ok(());
    }
    let a = wire::decode_value(args).map_err(|_| BindError::Undecodable("arguments"))?;
    let r = wire::decode_value(record).map_err(|_| BindError::Undecodable("attested record"))?;
    check_binds_with(binds, &a, &r, subjects)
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
        // R0-4 (W6secu-7): the path is canonical once parsed; the WIT spelling in a value is never looked up, so a
        // record or argument spelled `max-count` compares as nil.
        assert_eq!(b[0].arg, vec!["p".to_owned(), "maxCount".to_owned()]);
        let kebab_record = rec(&[("max-count", Value::Number(3.0))]);
        assert!(check_binds(&b, &args, &kebab_record).is_err());
        let kebab_args = rec(&[("p", rec(&[("max-count", Value::Number(3.0))]))]);
        assert!(check_binds(&b, &kebab_args, &record).is_err());
        let to = parse_binds("p.to-account = to-account").unwrap();
        assert_eq!(to[0].arg, vec!["p".to_owned(), "toAccount".to_owned()]);
        assert_eq!(to[0].field, vec!["toAccount".to_owned()]);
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

    /// R1 / ADR-0006 rev 4.2: keyed `receipt=` methods bind `$key`; before the fix `parse_binds` refused every `$`
    /// (so vn-services refused every keyed service following the rule).
    #[test]
    fn reserved_key_and_player_binds_parse_and_compare_with_the_call() {
        let b = parse_binds("$key = $player, x.item = item").unwrap();
        assert_eq!(b[0].arg, vec![KEY.to_owned()]);
        assert_eq!(b[0].field, vec![PLAYER.to_owned()]);
        // Reserved names only on their side; no other `$` name.
        assert!(parse_binds("$player = item").is_err());
        assert!(parse_binds("x.item = $key").is_err());
        assert!(parse_binds("$who = item").is_err());
        assert!(parse_binds("x.$key = item").is_err());

        let record = rec(&[("item", Value::str("apple"))]);
        let args = rec(&[("x", rec(&[("item", Value::str("apple"))]))]);
        let me = key_bytes(&Value::Number(42.0)).unwrap();
        let subjects = BindSubjects {
            key: Some(&me),
            player: Some(42),
        };
        assert_eq!(check_binds_with(&b, &args, &record, &subjects), Ok(()));
        // Another player's activation (key of player 43) with player 42's receipt: refused.
        let other = key_bytes(&Value::Number(43.0)).unwrap();
        let wrong = BindSubjects {
            key: Some(&other),
            player: Some(42),
        };
        assert!(check_binds_with(&b, &args, &record, &wrong).is_err());
        // No key or no verified player: fail closed; the plain check (no subjects) refuses reserved binds too.
        assert!(check_binds_with(&b, &args, &record, &BindSubjects::default()).is_err());
        assert!(check_binds(&b, &args, &record).is_err());
        // `$key = <field>`: the key is the attested field's canonical bytes.
        let by_item = parse_binds("$key = item").unwrap();
        let apple = key_bytes(&Value::str("apple")).unwrap();
        let s = BindSubjects {
            key: Some(&apple),
            player: None,
        };
        assert_eq!(check_binds_with(&by_item, &args, &record, &s), Ok(()));
        let pear = key_bytes(&Value::str("pear")).unwrap();
        let s = BindSubjects {
            key: Some(&pear),
            player: None,
        };
        assert!(check_binds_with(&by_item, &args, &record, &s).is_err());
        // `<arg> = $player`: the argument must be the verified player.
        let owner = parse_binds("x.owner = $player").unwrap();
        let mine = rec(&[("x", rec(&[("owner", Value::Number(42.0))]))]);
        let theirs = rec(&[("x", rec(&[("owner", Value::Number(7.0))]))]);
        let s = BindSubjects {
            key: None,
            player: Some(42),
        };
        assert_eq!(check_binds_with(&owner, &mine, &record, &s), Ok(()));
        assert!(check_binds_with(&owner, &theirs, &record, &s).is_err());
    }
}
