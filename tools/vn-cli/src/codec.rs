// SPDX-License-Identifier: MIT OR Apache-2.0
//! Small encodings shared by `vn build`, `vn verify` and the signatures: SHA-256, hex, base64, RFC 8785 canonical
//! JSON and the DSSE pre-authentication encoding (ADR-0004 §g: "RFC 8785 canonical JSON ... Ed25519 in DSSE", the
//! same rule vn-assets signs asset manifests with).
//!
//! Canonical JSON here covers the subset the bundle records use: `null`, booleans, integers in ±(2^53 − 1), strings,
//! arrays and objects. Floats are refused (no record carries one), so number formatting can never differ between
//! implementations. Object members are sorted by their UTF-16 code units (RFC 8785 §3.2.3).

use serde_json::Value;
use sha2::{Digest as _, Sha256};

/// The largest integer canonical JSON may carry (2^53 − 1).
pub const MAX_SAFE_INT: u64 = (1 << 53) - 1;

/// SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 15)]));
    }
    s
}

/// `sha256:<64 lower-case hex>`.
pub fn sha256_tag(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&sha256(bytes)))
}

/// Parses 64 lower-case hex digits.
pub fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let val = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = val(*b.get(i * 2)?)?;
        let lo = val(*b.get(i * 2 + 1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

/// Parses `sha256:<64 hex>`.
pub fn parse_sha256_tag(s: &str) -> Option<[u8; 32]> {
    parse_hex32(s.strip_prefix("sha256:")?)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (RFC 4648 §4), as DSSE uses.
pub fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let idx = |shift: u32| char::from(B64[((n >> shift) & 63) as usize]);
        out.push(idx(18));
        out.push(idx(12));
        out.push(if chunk.len() > 1 { idx(6) } else { '=' });
        out.push(if chunk.len() > 2 { idx(0) } else { '=' });
    }
    out
}

/// Decodes [`base64`] output strictly (canonical padding, no whitespace), refusing anything longer than `max` bytes.
pub fn unbase64(s: &str, max: usize) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) || b.len() / 4 * 3 > max.saturating_add(3) {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    let quads = b.len() / 4;
    for (qi, q) in b.chunks(4).enumerate() {
        let last = qi + 1 == quads;
        let pad = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (i, &c) in q.iter().enumerate() {
            let v = if i >= 4 - pad { 0 } else { val(c)? };
            n = (n << 6) | v;
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        let keep = 3 - pad;
        // Canonical: the bits dropped by padding must be zero.
        if bytes.iter().skip(keep).any(|&x| x != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    if out.len() > max {
        return None;
    }
    Some(out)
}

/// Appends `s` as an RFC 8785 JSON string.
fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Why a value has no canonical form in this subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotCanonical(pub &'static str);

fn write_value(out: &mut String, v: &Value, depth: usize) -> Result<(), NotCanonical> {
    if depth > 64 {
        return Err(NotCanonical("nested deeper than 64"));
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INT {
                    return Err(NotCanonical("integer above 2^53 - 1"));
                }
                out.push_str(&u.to_string());
            } else if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > MAX_SAFE_INT {
                    return Err(NotCanonical("integer below -(2^53 - 1)"));
                }
                out.push_str(&i.to_string());
            } else {
                return Err(NotCanonical("floating-point numbers are refused"));
            }
        }
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (k, item)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, k);
                out.push(':');
                write_value(out, item, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// The RFC 8785 canonical serialization of `v` (UTF-8 bytes).
pub fn canonical(v: &Value) -> Result<Vec<u8>, NotCanonical> {
    let mut s = String::new();
    write_value(&mut s, v, 0)?;
    Ok(s.into_bytes())
}

/// True if `bytes` is exactly the canonical form of the JSON it holds.
pub fn is_canonical(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|v| canonical(&v).ok())
        .is_some_and(|c| c == bytes)
}

/// DSSE v1 pre-authentication encoding: `"DSSEv1" SP len(type) SP type SP len(body) SP body`.
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(payload_type.len()) + 32);
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hex_and_tags() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
        let d = sha256(b"abc");
        assert_eq!(
            hex(&d),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(parse_sha256_tag(&sha256_tag(b"abc")), Some(d));
        assert_eq!(parse_hex32(&hex(&d).to_uppercase()), None);
        assert_eq!(parse_hex32("00"), None);
    }

    #[test]
    fn base64_round_trip_and_strictness() {
        for (raw, enc) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(raw), enc);
            assert_eq!(unbase64(enc, 64).as_deref(), Some(raw));
        }
        for bad in ["Zg", "Zg=", "Z===", "Zh==", "Zm9v\n", "Zg==Zg==", "Zm9*"] {
            assert_eq!(unbase64(bad, 64), None, "{bad:?}");
        }
        assert_eq!(unbase64("Zm9vYmFy", 5), None, "length cap");
    }

    #[test]
    fn canonical_json_sorts_and_escapes() {
        let v = json!({"b": [1, true, null], "a": "x\"\\\n\u{1}é", "\u{e9}": 0, "Z": -5});
        let c = String::from_utf8(canonical(&v).unwrap()).unwrap();
        assert_eq!(
            c,
            "{\"Z\":-5,\"a\":\"x\\\"\\\\\\n\\u0001é\",\"b\":[1,true,null],\"é\":0}"
        );
        assert!(is_canonical(c.as_bytes()));
        assert!(!is_canonical(b"{\"b\":1, \"a\":2}"));
        assert!(canonical(&json!(1.5)).is_err());
        assert!(canonical(&json!(1u64 << 53)).is_err());
        // RFC 8785 §3.2.3 sorts by UTF-16 code units: U+FFFD (one unit) after U+1F600 (a surrogate pair, 0xD83D).
        let c = canonical(&json!({"\u{fffd}": 1, "\u{1f600}": 2})).unwrap();
        assert_eq!(
            String::from_utf8(c).unwrap(),
            "{\"\u{1f600}\":2,\"\u{fffd}\":1}"
        );
    }

    #[test]
    fn dsse_pae_vector() {
        // The example from the DSSE specification (protocol.md).
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec()
        );
    }
}
