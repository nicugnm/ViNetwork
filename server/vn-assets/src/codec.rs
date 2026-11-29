// SPDX-License-Identifier: MIT OR Apache-2.0
//! Small strict codecs: lower-case hex, standard base64 (RFC 4648 §4, padded) and the RFC 8785 (JCS) canonical
//! JSON writer for the value subset manifests use.
//!
//! **JCS subset** `[CONFIRMED]` against RFC 8785 §3.2: objects with ASCII member names sorted by code unit (for ASCII
//! the byte order is the UTF-16 order), no insignificant whitespace, strings escaped as ECMAScript `JSON.stringify`
//! does (`"` `\` and U+0000..U+001F only; `\b \t \n \f \r` short forms, other controls `\u00xx` lower-case; every
//! other character literal UTF-8), and integers in `0..=2^53-1` written in shortest decimal form. Floats are never
//! produced; parsers built on this writer refuse anything that does not re-encode to the same bytes.

/// Largest integer a canonical document carries (I-JSON, RFC 7493 §2.2).
pub const MAX_SAFE_INT: u64 = (1 << 53) - 1;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lower-case hex of `bytes`.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        s.push(char::from(
            HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            HEX.get(usize::from(b & 15)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a' - 10),
        _ => None,
    }
}

/// Decodes exactly 64 lower-case hex characters.
pub fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let (pairs, rest) = b.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, [hi, lo]) in out.iter_mut().zip(pairs) {
        *o = (hex_val(*hi)? << 4) | hex_val(*lo)?;
    }
    Some(out)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard padded base64 (RFC 4648 §4).
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    let sym = |i: u32| char::from(B64.get((i & 63) as usize).copied().unwrap_or(b'A'));
    for chunk in bytes.chunks(3) {
        let (a, b, c) = match *chunk {
            [a] => (a, 0, 0),
            [a, b] => (a, b, 0),
            [a, b, c] => (a, b, c),
            _ => break,
        };
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        s.push(sym(n >> 18));
        s.push(sym(n >> 12));
        s.push(if chunk.len() > 1 { sym(n >> 6) } else { '=' });
        s.push(if chunk.len() > 2 { sym(n) } else { '=' });
    }
    s
}

fn b64_val(c: u8) -> Option<u32> {
    let v = match c {
        b'A'..=b'Z' => c.checked_sub(b'A')?,
        b'a'..=b'z' => c.checked_sub(b'a')?.checked_add(26)?,
        b'0'..=b'9' => c.checked_sub(b'0')?.checked_add(52)?,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

/// Decodes standard padded base64, refusing non-canonical input (bad length, stray padding, non-zero pad bits),
/// so one byte string has exactly one encoding. At most `max` decoded bytes.
pub fn base64_decode(s: &str, max: usize) -> Option<Vec<u8>> {
    let (quads, rest) = s.as_bytes().as_chunks::<4>();
    let upper = quads.len().saturating_mul(3);
    if !rest.is_empty() || upper > max.saturating_add(2) {
        return None;
    }
    let mut out = Vec::with_capacity(upper);
    for (i, &[c0, c1, c2, c3]) in quads.iter().enumerate() {
        let last = i.saturating_add(1) == quads.len();
        let pad = match (c2, c3) {
            (b'=', b'=') if last => 2,
            (_, b'=') if last => 1,
            _ => 0,
        };
        let v0 = b64_val(c0)?;
        let v1 = b64_val(c1)?;
        let v2 = if pad == 2 { 0 } else { b64_val(c2)? };
        let v3 = if pad >= 1 { 0 } else { b64_val(c3)? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        let bytes = n.to_be_bytes();
        let [_, x, y, z] = bytes;
        match pad {
            0 => out.extend_from_slice(&[x, y, z]),
            1 => {
                if z != 0 {
                    return None;
                }
                out.extend_from_slice(&[x, y]);
            }
            _ => {
                if y != 0 || z != 0 {
                    return None;
                }
                out.push(x);
            }
        }
    }
    if out.len() > max {
        return None;
    }
    Some(out)
}

/// Appends `s` as an RFC 8785 JSON string.
pub fn jcs_string(out: &mut String, s: &str) {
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
            c if u32::from(c) < 0x20 => {
                let v = u32::from(c);
                out.push_str("\\u00");
                out.push(char::from(
                    HEX.get((v >> 4) as usize).copied().unwrap_or(b'0'),
                ));
                out.push(char::from(
                    HEX.get((v & 15) as usize).copied().unwrap_or(b'0'),
                ));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A canonical JSON value of the manifest subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Jcs {
    /// A string.
    Str(String),
    /// An integer in `0..=MAX_SAFE_INT` (larger values are clamped by the caller's validation, never written).
    Int(u64),
    /// An array.
    Arr(Vec<Jcs>),
    /// An object; members are sorted on output, names must be ASCII and unique.
    Obj(Vec<(&'static str, Jcs)>),
}

impl Jcs {
    /// Writes the canonical form. Returns `None` for values outside the subset (non-ASCII or duplicate member names,
    /// integers above 2^53-1).
    pub fn write(&self, out: &mut String) -> Option<()> {
        match self {
            Jcs::Str(s) => jcs_string(out, s),
            Jcs::Int(n) => {
                if *n > MAX_SAFE_INT {
                    return None;
                }
                out.push_str(&n.to_string());
            }
            Jcs::Arr(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out)?;
                }
                out.push(']');
            }
            Jcs::Obj(members) => {
                let mut sorted: Vec<&(&'static str, Jcs)> = members.iter().collect();
                sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                if sorted.windows(2).any(|w| matches!(w, [a, b] if a.0 == b.0))
                    || members.iter().any(|(k, _)| !k.is_ascii())
                {
                    return None;
                }
                out.push('{');
                for (i, (k, v)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    jcs_string(out, k);
                    out.push(':');
                    v.write(out)?;
                }
                out.push('}');
            }
        }
        Some(())
    }

    /// The canonical form as a string.
    pub fn to_canonical(&self) -> Option<String> {
        let mut s = String::new();
        self.write(&mut s)?;
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_strictness() {
        let b = [0xabu8; 32];
        let h = hex_encode(&b);
        assert_eq!(h.len(), 64);
        assert_eq!(hex_decode_32(&h), Some(b));
        assert_eq!(hex_decode_32(&h.to_ascii_uppercase()), None);
        assert_eq!(hex_decode_32("zz"), None);
        assert_eq!(hex_decode_32(&"g".repeat(64)), None);
    }

    #[test]
    fn base64_rfc4648_vectors() {
        // RFC 4648 §10 test vectors [CONFIRMED].
        for (plain, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(plain.as_bytes()), enc);
            assert_eq!(base64_decode(enc, 64).as_deref(), Some(plain.as_bytes()));
        }
    }

    #[test]
    fn base64_refuses_non_canonical() {
        assert_eq!(base64_decode("Zg=", 64), None, "bad length");
        assert_eq!(base64_decode("Zh==", 64), None, "non-zero pad bits");
        assert_eq!(base64_decode("Zm9=", 64), None, "non-zero pad bits");
        assert_eq!(base64_decode("Zg==Zg==", 64), None, "padding mid-stream");
        assert_eq!(base64_decode("Z===", 64), None);
        assert_eq!(base64_decode("Zm9v\n", 64), None);
        assert_eq!(base64_decode("Zm9vYmFy", 5), None, "over the cap");
        assert_eq!(base64_decode("-_-_", 64), None, "url alphabet");
    }

    #[test]
    fn jcs_rfc8785_strings_and_ordering() {
        let mut s = String::new();
        jcs_string(&mut s, "a\"b\\c/\u{1}\u{1f}\n\t\u{8}\u{c}\r€");
        assert_eq!(s, "\"a\\\"b\\\\c/\\u0001\\u001f\\n\\t\\b\\f\\r€\"");
        let v = Jcs::Obj(vec![
            ("b", Jcs::Int(2)),
            ("a", Jcs::Arr(vec![Jcs::Str("x".into()), Jcs::Int(0)])),
            ("C", Jcs::Int(MAX_SAFE_INT)),
        ]);
        assert_eq!(
            v.to_canonical().unwrap(),
            "{\"C\":9007199254740991,\"a\":[\"x\",0],\"b\":2}"
        );
        assert_eq!(Jcs::Int(MAX_SAFE_INT + 1).to_canonical(), None);
        assert_eq!(
            Jcs::Obj(vec![("a", Jcs::Int(1)), ("a", Jcs::Int(2))]).to_canonical(),
            None
        );
    }
}
