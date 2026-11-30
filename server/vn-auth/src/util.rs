// SPDX-License-Identifier: MIT OR Apache-2.0
//! Small, panic-free helpers shared by the identity, OIDC and resume code.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Lowercase hex.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            if let Some(&c) = HEX.get(usize::from(nibble)) {
                s.push(char::from(c));
            }
        }
    }
    s
}

/// base64url without padding (RFC 4648 §5, RFC 7515 §2).
pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strict base64url decode (no padding, canonical trailing bits) of at most `max_out` bytes; `None` otherwise.
pub fn b64url_decode(s: &[u8], max_out: usize) -> Option<Vec<u8>> {
    // 4 characters carry 3 bytes; refuse before allocating if the input cannot fit.
    let max_in = max_out.div_ceil(3).saturating_mul(4);
    if s.len() > max_in {
        return None;
    }
    let v = URL_SAFE_NO_PAD.decode(s).ok()?;
    (v.len() <= max_out).then_some(v)
}

/// Longest untrusted text put into a log line (threat model §9: "client-supplied text escaped and ≤256 B").
pub const MAX_LOG_TEXT: usize = 256;

/// `s` escaped (control characters, quotes and backslashes as Rust escapes) and cut to at most
/// [`MAX_LOG_TEXT`] bytes on a character boundary, with `…` when cut.
pub fn log_text(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let esc: String = c.escape_debug().collect();
        if out.len().saturating_add(esc.len()) > MAX_LOG_TEXT {
            out.push('…');
            break;
        }
        out.push_str(&esc);
    }
    out
}

/// Constant-time equality of two byte strings (length is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_b64() {
        assert_eq!(hex_lower(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(b64url_encode(b"\xfb\xff"), "-_8");
        assert_eq!(b64url_decode(b"-_8", 2).unwrap(), b"\xfb\xff");
        assert!(b64url_decode(b"-_8", 1).is_none(), "output cap");
        assert!(b64url_decode(b"-_8=", 4).is_none(), "no padding");
        assert!(
            b64url_decode(b"-_9", 4).is_none(),
            "non-canonical trailing bits"
        );
        assert!(
            b64url_decode(b"+/8", 4).is_none(),
            "standard alphabet refused"
        );
        assert!(
            b64url_decode(&[b'A'; 100], 3).is_none(),
            "refused before decoding"
        );
        assert_eq!(log_text("a\nb\"c"), "a\\nb\\\"c");
        let long = log_text(&"é".repeat(500));
        assert!(long.len() <= MAX_LOG_TEXT + '…'.len_utf8());
        assert!(long.ends_with('…'));
        assert!(ct_eq(b"ab", b"ab"));
        assert!(!ct_eq(b"ab", b"ac"));
        assert!(!ct_eq(b"ab", b"abc"));
    }
}
