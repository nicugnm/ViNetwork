// SPDX-License-Identifier: MIT OR Apache-2.0
//! JSON Lines for `vn admin kv export|import <resource>` (ADR-0008 §D7: moves KV data to an owner database).
//!
//! One object per line: `{"key":"<hex>","value":"<hex>","version":N}` `[INVENTED]` format. Keys and values are
//! opaque bytes, so they travel hex-encoded; `version` is informational and ignored on import (imports get fresh
//! versions).

use serde::{Deserialize, Serialize};

use crate::core::Entry;
use crate::limits::KvLimits;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    key: String,
    value: String,
    #[serde(default)]
    version: Option<u64>,
}

/// A line failed to import.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {why}")]
pub struct JsonlError {
    /// 1-based line number.
    pub line: usize,
    /// What was wrong.
    pub why: &'static str,
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        s.push(char::from(
            H.get(usize::from(x >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            H.get(usize::from(x & 15)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let nib = |c: u8| (c as char).to_digit(16).and_then(|d| u8::try_from(d).ok());
    pairs
        .iter()
        .map(|[h, l]| Some((nib(*h)? << 4) | nib(*l)?))
        .collect()
}

/// Renders entries as JSON Lines.
pub fn export(entries: &[(Vec<u8>, Entry)]) -> String {
    let mut out = String::new();
    for (k, e) in entries {
        let line = Line {
            key: hex(k),
            value: hex(&e.value),
            version: Some(e.version),
        };
        if let Ok(s) = serde_json::to_string(&line) {
            out.push_str(&s);
            out.push('\n');
        }
    }
    out
}

/// Imported `(key, value)` pairs.
pub type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// Parses JSON Lines, checking key and value sizes; blank lines are skipped.
pub fn parse(text: &str, limits: &KvLimits) -> Result<Pairs, JsonlError> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i.saturating_add(1);
        if raw.trim().is_empty() {
            continue;
        }
        let max_line = limits
            .max_key
            .saturating_add(limits.max_value)
            .saturating_mul(2)
            .saturating_add(128);
        if raw.len() > max_line {
            return Err(JsonlError {
                line,
                why: "line too long",
            });
        }
        let l: Line = serde_json::from_str(raw).map_err(|_| JsonlError {
            line,
            why: "not a kv line",
        })?;
        let key = unhex(&l.key).ok_or(JsonlError {
            line,
            why: "key is not hex",
        })?;
        let value = unhex(&l.value).ok_or(JsonlError {
            line,
            why: "value is not hex",
        })?;
        if key.is_empty() || key.len() > limits.max_key {
            return Err(JsonlError {
                line,
                why: "key length",
            });
        }
        if value.len() > limits.max_value {
            return Err(JsonlError {
                line,
                why: "value too large",
            });
        }
        out.push((key, value));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let e = vec![
            (
                b"a".to_vec(),
                Entry {
                    value: vec![0, 255],
                    version: 3,
                },
            ),
            (
                vec![0xff; 4],
                Entry {
                    value: vec![],
                    version: 9,
                },
            ),
        ];
        let text = export(&e);
        let back = parse(&text, &KvLimits::default()).unwrap();
        assert_eq!(
            back,
            vec![(b"a".to_vec(), vec![0, 255]), (vec![0xff; 4], vec![])]
        );
    }

    #[test]
    fn refuses_bad_lines() {
        let l = KvLimits::default();
        assert!(parse("{\"key\":\"zz\",\"value\":\"\"}", &l).is_err());
        assert!(parse("{\"key\":\"\",\"value\":\"\"}", &l).is_err());
        assert!(parse("{\"key\":\"61\",\"value\":\"\",\"extra\":1}", &l).is_err());
        assert!(parse("not json", &l).is_err());
        let big = format!(
            "{{\"key\":\"61\",\"value\":\"{}\"}}",
            "00".repeat(16 * 1024 + 1)
        );
        assert!(parse(&big, &l).is_err());
    }
}
