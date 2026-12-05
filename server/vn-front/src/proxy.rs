// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict PROXY protocol v2 parser for site-dialled web-pool relay streams (ADR-0002 §D2.6; contracts T11; FZ-17).
//!
//! `front` accepts PROXY v2 headers **only** on streams arriving over authenticated relay links — never on direct
//! internet-facing TCP listeners (which would allow source-IP spoofing).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

/// PROXY protocol v2 12-byte signature.
pub const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
/// Maximum additional bytes after the 16-byte PROXY v2 header (prevents unbounded TLV allocation; FZ-17).
pub const MAX_PROXY_V2_PAYLOAD: usize = 512;

/// Parsed PROXY protocol v2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyV2Header {
    /// `LOCAL` command (healthcheck / relay-originated; use transport peer address).
    Local,
    /// `PROXY` command carrying the real client source and destination addresses.
    Proxy {
        /// Original client address observed by the relay.
        src: SocketAddr,
        /// Destination address observed by the relay.
        dst: SocketAddr,
    },
}

/// Errors parsing a PROXY protocol v2 header.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyV2Error {
    /// I/O or timeout error.
    #[error("proxy v2 I/O: {0}")]
    Io(String),
    /// Invalid signature or version nibble.
    #[error("invalid PROXY v2 signature or version")]
    BadSignature,
    /// Unsupported command or address family/protocol.
    #[error("unsupported PROXY v2 command or address family")]
    Unsupported,
    /// Payload length exceeds cap or is shorter than the declared address family requires.
    #[error("invalid PROXY v2 address length {0}")]
    BadLength(usize),
}

/// Reads and strictly validates one PROXY protocol v2 header from `reader` within `timeout`.
pub async fn read_proxy_v2<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<ProxyV2Header, ProxyV2Error> {
    let mut fixed = [0u8; 16];
    tokio::time::timeout(timeout, reader.read_exact(&mut fixed))
        .await
        .map_err(|_| ProxyV2Error::Io("timeout reading PROXY v2 header".to_owned()))?
        .map_err(|e| ProxyV2Error::Io(e.to_string()))?;

    if fixed.get(..12) != Some(&PROXY_V2_SIG[..]) {
        return Err(ProxyV2Error::BadSignature);
    }
    let ver_cmd = fixed[12];
    if (ver_cmd & 0xF0) != 0x20 {
        return Err(ProxyV2Error::BadSignature);
    }
    let cmd = ver_cmd & 0x0F;
    let fam_proto = fixed[13];
    let len = usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
    if len > MAX_PROXY_V2_PAYLOAD {
        return Err(ProxyV2Error::BadLength(len));
    }

    let mut payload = vec![0u8; len];
    if len > 0 {
        tokio::time::timeout(timeout, reader.read_exact(&mut payload))
            .await
            .map_err(|_| ProxyV2Error::Io("timeout reading PROXY v2 payload".to_owned()))?
            .map_err(|e| ProxyV2Error::Io(e.to_string()))?;
    }

    match cmd {
        0x00 => Ok(ProxyV2Header::Local),
        0x01 => parse_proxy_addresses(fam_proto, &payload),
        _ => Err(ProxyV2Error::Unsupported),
    }
}

fn parse_proxy_addresses(fam_proto: u8, payload: &[u8]) -> Result<ProxyV2Header, ProxyV2Error> {
    match fam_proto {
        // AF_INET + STREAM (TCP4): 4 + 4 + 2 + 2 = 12 bytes (plus optional TLVs ignored safely).
        0x11 => {
            if payload.len() < 12 {
                return Err(ProxyV2Error::BadLength(payload.len()));
            }
            let src_ip = Ipv4Addr::new(
                *payload.first().ok_or(ProxyV2Error::BadLength(0))?,
                *payload.get(1).ok_or(ProxyV2Error::BadLength(1))?,
                *payload.get(2).ok_or(ProxyV2Error::BadLength(2))?,
                *payload.get(3).ok_or(ProxyV2Error::BadLength(3))?,
            );
            let dst_ip = Ipv4Addr::new(
                *payload.get(4).ok_or(ProxyV2Error::BadLength(4))?,
                *payload.get(5).ok_or(ProxyV2Error::BadLength(5))?,
                *payload.get(6).ok_or(ProxyV2Error::BadLength(6))?,
                *payload.get(7).ok_or(ProxyV2Error::BadLength(7))?,
            );
            let src_port = u16::from_be_bytes([
                *payload.get(8).ok_or(ProxyV2Error::BadLength(8))?,
                *payload.get(9).ok_or(ProxyV2Error::BadLength(9))?,
            ]);
            let dst_port = u16::from_be_bytes([
                *payload.get(10).ok_or(ProxyV2Error::BadLength(10))?,
                *payload.get(11).ok_or(ProxyV2Error::BadLength(11))?,
            ]);
            Ok(ProxyV2Header::Proxy {
                src: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                dst: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
            })
        }
        // AF_INET6 + STREAM (TCP6): 16 + 16 + 2 + 2 = 36 bytes.
        0x21 => {
            if payload.len() < 36 {
                return Err(ProxyV2Error::BadLength(payload.len()));
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(payload.get(..16).ok_or(ProxyV2Error::BadLength(0))?);
            d.copy_from_slice(payload.get(16..32).ok_or(ProxyV2Error::BadLength(16))?);
            let src_port = u16::from_be_bytes([
                *payload.get(32).ok_or(ProxyV2Error::BadLength(32))?,
                *payload.get(33).ok_or(ProxyV2Error::BadLength(33))?,
            ]);
            let dst_port = u16::from_be_bytes([
                *payload.get(34).ok_or(ProxyV2Error::BadLength(34))?,
                *payload.get(35).ok_or(ProxyV2Error::BadLength(35))?,
            ]);
            Ok(ProxyV2Header::Proxy {
                src: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(s)), src_port),
                dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(d)), dst_port),
            })
        }
        _ => Err(ProxyV2Error::Unsupported),
    }
}

/// Convenience helper converting [`ProxyV2Error`] into [`io::Error`].
impl From<ProxyV2Error> for io::Error {
    fn from(e: ProxyV2Error) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_ipv4_ipv6_local_and_rejects_bad_headers() {
        let mut v4 = Vec::new();
        v4.extend_from_slice(&PROXY_V2_SIG);
        v4.push(0x21);
        v4.push(0x11);
        v4.extend_from_slice(&12u16.to_be_bytes());
        v4.extend_from_slice(&[198, 51, 100, 9]);
        v4.extend_from_slice(&[203, 0, 113, 2]);
        v4.extend_from_slice(&44444u16.to_be_bytes());
        v4.extend_from_slice(&443u16.to_be_bytes());
        v4.extend_from_slice(b"TLS_CLIENT_HELLO");

        let mut cur = std::io::Cursor::new(v4);
        let hdr = read_proxy_v2(&mut cur, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(
            hdr,
            ProxyV2Header::Proxy {
                src: "198.51.100.9:44444".parse().unwrap(),
                dst: "203.0.113.2:443".parse().unwrap(),
            }
        );
        // Trailing TLS bytes stay untouched in the stream!
        let mut rem = Vec::new();
        cur.read_to_end(&mut rem).await.unwrap();
        assert_eq!(rem, b"TLS_CLIENT_HELLO");

        // LOCAL command.
        let mut local = Vec::new();
        local.extend_from_slice(&PROXY_V2_SIG);
        local.push(0x20);
        local.push(0x00);
        local.extend_from_slice(&0u16.to_be_bytes());
        let mut cur = std::io::Cursor::new(local);
        assert_eq!(
            read_proxy_v2(&mut cur, Duration::from_secs(1))
                .await
                .unwrap(),
            ProxyV2Header::Local
        );

        // Oversized payload rejected (> 512 B).
        let mut big = Vec::new();
        big.extend_from_slice(&PROXY_V2_SIG);
        big.push(0x21);
        big.push(0x11);
        big.extend_from_slice(&600u16.to_be_bytes());
        let mut cur = std::io::Cursor::new(big);
        assert_eq!(
            read_proxy_v2(&mut cur, Duration::from_secs(1)).await,
            Err(ProxyV2Error::BadLength(600))
        );

        // Wrong signature rejected.
        let mut bad = vec![0u8; 20];
        let mut cur = std::io::Cursor::new(&mut bad);
        assert_eq!(
            read_proxy_v2(&mut cur, Duration::from_secs(1)).await,
            Err(ProxyV2Error::BadSignature)
        );
    }
}
