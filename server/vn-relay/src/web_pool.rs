// SPDX-License-Identifier: MIT OR Apache-2.0
//! TCP 443 TLS-passthrough web pool (ADR-0002 §D2.6; contracts T11; threat model FZ-17).
//!
//! Relays never hold the world's HTTPS certificate: they peek the unencrypted TLS `ClientHello` (capped at
//! [`MAX_CLIENT_HELLO_PEEK`] = 16 KiB and [`PEEK_TIMEOUT`] = 2 s) solely to read SNI and ALPN, refuse `acme-tls/1`
//! unconditionally (so a relay can never pass TLS-ALPN-01), match the SNI against the signed allow-list of hostnames,
//! prepend a PROXY protocol v2 binary header carrying the real client address on the site-dialled link stream, and
//! forward raw TLS bytes end to end to `front`.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Maximum bytes read when peeking a TLS ClientHello (ADR-0002 §D2.6).
pub const MAX_CLIENT_HELLO_PEEK: usize = 16 * 1024;
/// Maximum time allowed to receive a complete TLS ClientHello (ADR-0002 §D2.6).
pub const PEEK_TIMEOUT: Duration = Duration::from_secs(2);
/// PROXY protocol v2 12-byte binary signature.
pub const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
/// Forbidden ALPN protocol (relays must never forward ACME TLS-ALPN-01 challenges; ADR-0002 §D2.6).
pub const FORBIDDEN_ALPN_ACME: &[u8] = b"acme-tls/1";

/// Result of peeking a TLS ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeekedClientHello {
    /// Extracted SNI hostname (lowercase ASCII), if present.
    pub sni: Option<String>,
    /// Extracted ALPN protocol names.
    pub alpn: Vec<Vec<u8>>,
    /// Exact raw bytes read from the socket (must be replayed verbatim to `front` after PROXY v2).
    pub raw: Vec<u8>,
}

/// Why a web-pool connection was refused before forwarding.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WebPoolError {
    /// I/O error or timeout while reading ClientHello.
    #[error("peek I/O error: {0}")]
    Io(String),
    /// Record is not a valid TLS Handshake / ClientHello.
    #[error("not a valid TLS ClientHello: {0}")]
    MalformedClientHello(&'static str),
    /// ClientHello exceeded 16 KiB.
    #[error("ClientHello exceeds {MAX_CLIENT_HELLO_PEEK} bytes")]
    TooLarge,
    /// Client offered `acme-tls/1` ALPN (forbidden on relays; ADR-0002 §D2.6).
    #[error("acme-tls/1 ALPN is forbidden on relays")]
    AcmeAlpnForbidden,
    /// Missing or disallowed SNI hostname.
    #[error("SNI missing or not in allowed hostname set")]
    SniNotAllowed,
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = buf.get(off..end)?;
    Some(u16::from_be_bytes([*s.first()?, *s.get(1)?]))
}

fn read_u24_be(buf: &[u8], off: usize) -> Option<usize> {
    let end = off.checked_add(3)?;
    let s = buf.get(off..end)?;
    let b0 = usize::from(*s.first()?);
    let b1 = usize::from(*s.get(1)?);
    let b2 = usize::from(*s.get(2)?);
    Some((b0 << 16) | (b1 << 8) | b2)
}

/// Strictly parses SNI and ALPN extensions out of a single TLS record containing a `ClientHello`.
/// Panic-free and bounded on arbitrary untrusted input.
pub fn parse_client_hello(record: &[u8]) -> Result<(Option<String>, Vec<Vec<u8>>), WebPoolError> {
    // TLS record header: type(1) = 0x16 (Handshake), version(2), length(2).
    if record.len() < 5 {
        return Err(WebPoolError::MalformedClientHello(
            "truncated record header",
        ));
    }
    if record.first().copied() != Some(0x16) {
        return Err(WebPoolError::MalformedClientHello(
            "not TLS handshake record",
        ));
    }
    let rec_len = usize::from(
        read_u16_be(record, 3).ok_or(WebPoolError::MalformedClientHello("record len"))?,
    );
    let hs_end = 5usize.checked_add(rec_len).ok_or(WebPoolError::TooLarge)?;
    let hs = record
        .get(5..hs_end)
        .ok_or(WebPoolError::MalformedClientHello(
            "truncated handshake payload",
        ))?;

    // Handshake header: msg_type(1) = 0x01 (ClientHello), length(3).
    if hs.first().copied() != Some(0x01) {
        return Err(WebPoolError::MalformedClientHello("not ClientHello"));
    }
    let ch_len = read_u24_be(hs, 1).ok_or(WebPoolError::MalformedClientHello("hello len"))?;
    let body_end = 4usize.checked_add(ch_len).ok_or(WebPoolError::TooLarge)?;
    let body = hs
        .get(4..body_end)
        .ok_or(WebPoolError::MalformedClientHello(
            "truncated ClientHello body",
        ))?;

    // ClientHello: legacy_version(2) + random(32) = 34 bytes.
    let mut pos: usize = 34;
    // legacy_session_id: 1-byte length + bytes.
    let sid_len = usize::from(
        *body
            .get(pos)
            .ok_or(WebPoolError::MalformedClientHello("session_id"))?,
    );
    pos = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(sid_len))
        .ok_or(WebPoolError::MalformedClientHello("session_id overflow"))?;
    // cipher_suites: 2-byte length + bytes.
    let cs_len = usize::from(
        read_u16_be(body, pos).ok_or(WebPoolError::MalformedClientHello("cipher_suites"))?,
    );
    pos = pos
        .checked_add(2)
        .and_then(|p| p.checked_add(cs_len))
        .ok_or(WebPoolError::MalformedClientHello("cipher_suites overflow"))?;
    // compression_methods: 1-byte length + bytes.
    let cm_len = usize::from(
        *body
            .get(pos)
            .ok_or(WebPoolError::MalformedClientHello("compression"))?,
    );
    pos = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(cm_len))
        .ok_or(WebPoolError::MalformedClientHello("compression overflow"))?;

    if pos == body.len() {
        return Ok((None, Vec::new()));
    }
    // extensions: 2-byte total length + extension list.
    let ext_total = usize::from(
        read_u16_be(body, pos).ok_or(WebPoolError::MalformedClientHello("extensions len"))?,
    );
    pos = pos
        .checked_add(2)
        .ok_or(WebPoolError::MalformedClientHello("extensions offset"))?;
    let ext_end = pos
        .checked_add(ext_total)
        .ok_or(WebPoolError::MalformedClientHello("extensions end"))?;
    let mut exts = body
        .get(pos..ext_end)
        .ok_or(WebPoolError::MalformedClientHello("truncated extensions"))?;

    let mut sni: Option<String> = None;
    let mut alpn: Vec<Vec<u8>> = Vec::new();

    while !exts.is_empty() {
        let ext_ty = read_u16_be(exts, 0).ok_or(WebPoolError::MalformedClientHello("ext type"))?;
        let ext_len =
            usize::from(read_u16_be(exts, 2).ok_or(WebPoolError::MalformedClientHello("ext len"))?);
        let data_end = 4usize
            .checked_add(ext_len)
            .ok_or(WebPoolError::MalformedClientHello("ext overflow"))?;
        let data = exts
            .get(4..data_end)
            .ok_or(WebPoolError::MalformedClientHello("truncated ext data"))?;
        exts = exts
            .get(data_end..)
            .ok_or(WebPoolError::MalformedClientHello("ext advance"))?;

        match ext_ty {
            // server_name (SNI, RFC 6066)
            0x0000 => {
                let list_len = usize::from(
                    read_u16_be(data, 0).ok_or(WebPoolError::MalformedClientHello("sni list"))?,
                );
                let mut list = data
                    .get(2..2usize.saturating_add(list_len))
                    .ok_or(WebPoolError::MalformedClientHello("truncated sni"))?;
                while !list.is_empty() {
                    let name_type = *list
                        .first()
                        .ok_or(WebPoolError::MalformedClientHello("sni name_type"))?;
                    let name_len = usize::from(
                        read_u16_be(list, 1)
                            .ok_or(WebPoolError::MalformedClientHello("sni name_len"))?,
                    );
                    let next = 3usize
                        .checked_add(name_len)
                        .ok_or(WebPoolError::MalformedClientHello("sni overflow"))?;
                    let name_bytes = list
                        .get(3..next)
                        .ok_or(WebPoolError::MalformedClientHello("sni name bytes"))?;
                    list = list
                        .get(next..)
                        .ok_or(WebPoolError::MalformedClientHello("sni advance"))?;
                    if name_type == 0x00
                        && name_bytes.is_ascii()
                        && let Ok(s) = core::str::from_utf8(name_bytes)
                    {
                        sni = Some(s.to_ascii_lowercase());
                    }
                }
            }
            // application_layer_protocol_negotiation (ALPN, RFC 7301)
            0x0010 => {
                let list_len = usize::from(
                    read_u16_be(data, 0).ok_or(WebPoolError::MalformedClientHello("alpn list"))?,
                );
                let mut list = data
                    .get(2..2usize.saturating_add(list_len))
                    .ok_or(WebPoolError::MalformedClientHello("truncated alpn"))?;
                while !list.is_empty() {
                    let proto_len = usize::from(
                        *list
                            .first()
                            .ok_or(WebPoolError::MalformedClientHello("alpn proto_len"))?,
                    );
                    let next = 1usize
                        .checked_add(proto_len)
                        .ok_or(WebPoolError::MalformedClientHello("alpn overflow"))?;
                    let proto = list
                        .get(1..next)
                        .ok_or(WebPoolError::MalformedClientHello("alpn proto"))?;
                    list = list
                        .get(next..)
                        .ok_or(WebPoolError::MalformedClientHello("alpn advance"))?;
                    if alpn.len() < 32 {
                        alpn.push(proto.to_vec());
                    }
                }
            }
            _ => {}
        }
    }

    Ok((sni, alpn))
}

/// Reads and validates a single TLS ClientHello record within `timeout` and `MAX_CLIENT_HELLO_PEEK` (16 KiB).
pub async fn peek_client_hello<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<PeekedClientHello, WebPoolError> {
    let mut header = [0u8; 5];
    tokio::time::timeout(timeout, reader.read_exact(&mut header))
        .await
        .map_err(|_| WebPoolError::Io("peek timeout".to_owned()))?
        .map_err(|e| WebPoolError::Io(e.to_string()))?;

    if header[0] != 0x16 {
        return Err(WebPoolError::MalformedClientHello(
            "not TLS handshake record",
        ));
    }
    let rec_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let total = 5usize.checked_add(rec_len).ok_or(WebPoolError::TooLarge)?;
    if total > MAX_CLIENT_HELLO_PEEK {
        return Err(WebPoolError::TooLarge);
    }

    let mut raw = vec![0u8; total];
    if let Some(hdr_slot) = raw.get_mut(..5) {
        hdr_slot.copy_from_slice(&header);
    }
    if let Some(body_slot) = raw.get_mut(5..) {
        tokio::time::timeout(timeout, reader.read_exact(body_slot))
            .await
            .map_err(|_| WebPoolError::Io("peek body timeout".to_owned()))?
            .map_err(|e| WebPoolError::Io(e.to_string()))?;
    }

    let (sni, alpn) = parse_client_hello(&raw)?;
    Ok(PeekedClientHello { sni, alpn, raw })
}

/// Policy enforcing SNI allow-list and unconditional `acme-tls/1` refusal (ADR-0002 §D2.6).
#[derive(Debug, Clone)]
pub struct WebPoolPolicy {
    allowed_sni: HashSet<String>,
}

impl WebPoolPolicy {
    /// Creates a policy admitting only the given lowercase hostnames.
    pub fn new(hostnames: impl IntoIterator<Item = String>) -> Self {
        Self {
            allowed_sni: hostnames
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
        }
    }

    /// Checks a peeked ClientHello against the policy.
    pub fn check<'a>(&self, hello: &'a PeekedClientHello) -> Result<&'a str, WebPoolError> {
        if hello
            .alpn
            .iter()
            .any(|p| p.eq_ignore_ascii_case(FORBIDDEN_ALPN_ACME))
        {
            return Err(WebPoolError::AcmeAlpnForbidden);
        }
        let Some(sni) = hello.sni.as_deref() else {
            return Err(WebPoolError::SniNotAllowed);
        };
        if !self.allowed_sni.contains(sni) {
            return Err(WebPoolError::SniNotAllowed);
        }
        Ok(sni)
    }
}

/// Encodes a PROXY protocol v2 binary header for a TCP over IPv4 or IPv6 stream (ADR-0002 §D2.6; T11).
///
/// Only emitted on link streams dialled by the site to `front`.
pub fn encode_proxy_v2_tcp(src: SocketAddr, dst: SocketAddr) -> Option<Vec<u8>> {
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut out = Vec::with_capacity(28);
            out.extend_from_slice(&PROXY_V2_SIG);
            out.push(0x21); // v2 + PROXY command
            out.push(0x11); // AF_INET + STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            out.extend_from_slice(&src.port().to_be_bytes());
            out.extend_from_slice(&dst.port().to_be_bytes());
            Some(out)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut out = Vec::with_capacity(52);
            out.extend_from_slice(&PROXY_V2_SIG);
            out.push(0x21); // v2 + PROXY command
            out.push(0x21); // AF_INET6 + STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            out.extend_from_slice(&src.port().to_be_bytes());
            out.extend_from_slice(&dst.port().to_be_bytes());
            Some(out)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal synthetic TLS 1.3 ClientHello with optional SNI and ALPN list.
    fn build_client_hello(sni: Option<&str>, alpns: &[&[u8]]) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(host) = sni {
            let hb = host.as_bytes();
            let list_len = (3 + hb.len()) as u16;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(2 + list_len).to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            exts.extend_from_slice(hb);
        }
        if !alpns.is_empty() {
            let mut list = Vec::new();
            for p in alpns {
                list.push(p.len() as u8);
                list.extend_from_slice(p);
            }
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&((2 + list.len()) as u16).to_be_bytes());
            exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
            exts.extend_from_slice(&list);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1);
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let bl = body.len();
        hs.push(((bl >> 16) & 0xFF) as u8);
        hs.push(((bl >> 8) & 0xFF) as u8);
        hs.push((bl & 0xFF) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[tokio::test]
    async fn peeks_sni_refuses_acme_tls_alpn_and_encodes_proxy_v2() {
        let policy = WebPoolPolicy::new(["join.world.example".to_owned()]);

        // Valid SNI + h2 ALPN -> admitted.
        let good = build_client_hello(Some("JOIN.World.Example"), &[b"h2", b"http/1.1"]);
        let mut cursor = std::io::Cursor::new(good.clone());
        let peeked = peek_client_hello(&mut cursor, PEEK_TIMEOUT).await.unwrap();
        assert_eq!(peeked.raw, good);
        assert_eq!(policy.check(&peeked).unwrap(), "join.world.example");

        // acme-tls/1 ALPN -> refused even for allowed SNI!
        let acme = build_client_hello(Some("join.world.example"), &[b"acme-tls/1"]);
        let mut cursor = std::io::Cursor::new(acme);
        let peeked = peek_client_hello(&mut cursor, PEEK_TIMEOUT).await.unwrap();
        assert_eq!(policy.check(&peeked), Err(WebPoolError::AcmeAlpnForbidden));

        // Unknown SNI -> refused.
        let foreign = build_client_hello(Some("evil.example"), &[b"h2"]);
        let mut cursor = std::io::Cursor::new(foreign);
        let peeked = peek_client_hello(&mut cursor, PEEK_TIMEOUT).await.unwrap();
        assert_eq!(policy.check(&peeked), Err(WebPoolError::SniNotAllowed));

        // PROXY v2 IPv4 and IPv6 headers have exact expected lengths.
        let v4 = encode_proxy_v2_tcp(
            "198.51.100.7:54321".parse().unwrap(),
            "203.0.113.1:443".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(v4.len(), 28);
        assert_eq!(&v4[..12], &PROXY_V2_SIG);

        let v6 = encode_proxy_v2_tcp(
            "[2001:db8::1]:54321".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(v6.len(), 52);
    }
}
