// SPDX-License-Identifier: MIT OR Apache-2.0
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))] // parses untrusted responses (ADR-0001 §4 I0)
//! A minimal HTTPS/1.1 GET client for asset downloads (contracts §3.1 `assets`, ADR-0002 §D9 "content-addressed,
//! signed manifests over HTTPS").
//!
//! Blocking, one request per connection (`Connection: close`), run only on the asset worker thread, never at the game
//! thread's safe point. rustls with the ring provider (the workspace's only TLS provider, D10), TLS 1.2+ with the
//! web PKI roots or host-given trust anchors (an operator PKI or, in tests, the dev double's certificate). Hostile
//! responses are bounded: response head ≤ [`MAX_HEAD`], only `200` with a `Content-Length` no larger than the
//! caller's cap, no chunked or compressed bodies, per-read timeouts and a total deadline, and a cancel flag checked
//! between reads. Integrity never depends on TLS: callers check every byte against the signed manifest.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Largest response head [INVENTED].
pub const MAX_HEAD: usize = 16 * 1024;
/// Connect timeout [INVENTED].
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Socket read granularity: the cancel flag and the deadline are checked at least this often [INVENTED].
pub const READ_SLICE: Duration = Duration::from_millis(250);
/// Total deadline of one request [INVENTED].
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(60);

/// Why a fetch failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// The origin is not `https://host[:port]`.
    Origin(String),
    /// Resolution, connect, TLS or socket failure.
    Io(String),
    /// The response broke a rule (status, headers, size).
    Protocol(String),
    /// Not found (404).
    NotFound,
    /// Too large for the caller's cap.
    TooLarge,
    /// The deadline passed.
    Timeout,
    /// The pipeline is shutting down.
    Cancelled,
}

impl core::fmt::Display for FetchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FetchError::Origin(s) => write!(f, "bad assets origin: {s}"),
            FetchError::Io(s) => write!(f, "I/O: {s}"),
            FetchError::Protocol(s) => write!(f, "HTTP: {s}"),
            FetchError::NotFound => f.write_str("not found"),
            FetchError::TooLarge => f.write_str("response larger than allowed"),
            FetchError::Timeout => f.write_str("timed out"),
            FetchError::Cancelled => f.write_str("cancelled"),
        }
    }
}

/// A parsed `https://host[:port]` origin (no path, query, user info or fragment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Host name or IP literal (IPv6 without brackets).
    pub host: String,
    /// Port (443 by default).
    pub port: u16,
}

impl Origin {
    /// Parse an origin; only `https` is accepted.
    pub fn parse(s: &str) -> Result<Origin, FetchError> {
        let bad = |why: &str| FetchError::Origin(format!("{why}: {:?}", s.chars().take(80).collect::<String>()));
        let rest = s
            .strip_prefix("https://")
            .ok_or_else(|| bad("only https:// origins"))?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty()
            || rest.len() > 255
            || rest.contains(['/', '?', '#', '@', ' ', '\\'])
            || !rest.is_ascii()
        {
            return Err(bad("expected https://host[:port]"));
        }
        let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
            let (h, tail) = v6.split_once(']').ok_or_else(|| bad("unterminated IPv6"))?;
            let port = match tail {
                "" => 443,
                t => t
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .ok_or_else(|| bad("bad port"))?,
            };
            (h.to_owned(), port)
        } else {
            match rest.rsplit_once(':') {
                Some((h, p)) => (
                    h.to_owned(),
                    p.parse::<u16>().map_err(|_| bad("bad port"))?,
                ),
                None => (rest.to_owned(), 443),
            }
        };
        if host.is_empty() || port == 0 {
            return Err(bad("empty host or port 0"));
        }
        ServerName::try_from(host.clone()).map_err(|_| bad("not a DNS name or IP address"))?;
        Ok(Origin { host, port })
    }
}

/// TLS trust for the assets origin.
pub fn client_config(extra_roots_pem: Option<&[u8]>) -> Result<Arc<ClientConfig>, FetchError> {
    let mut roots = RootCertStore::empty();
    match extra_roots_pem {
        Some(pem) => {
            let mut n = 0usize;
            for c in CertificateDer::pem_slice_iter(pem) {
                let c = c.map_err(|e| FetchError::Origin(format!("trust anchors: {e}")))?;
                roots
                    .add(c)
                    .map_err(|e| FetchError::Origin(format!("trust anchor: {e}")))?;
                n = n.saturating_add(1);
            }
            if n == 0 {
                return Err(FetchError::Origin("no certificate in the trust anchors".into()));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| FetchError::Origin(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// One HTTPS GET of `path` from `origin`; the body must be at most `max_body` bytes.
pub fn get(
    cfg: &Arc<ClientConfig>,
    origin: &Origin,
    path: &str,
    max_body: u64,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, FetchError> {
    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b >= 0x7f) {
        return Err(FetchError::Protocol("bad request path".into()));
    }
    let started = Instant::now();
    let addrs: Vec<_> = (origin.host.as_str(), origin.port)
        .to_socket_addrs()
        .map_err(|e| FetchError::Io(format!("resolving {}: {e}", origin.host)))?
        .collect();
    let mut tcp = None;
    let mut last = String::from("no address");
    for a in addrs.iter().take(4) {
        match TcpStream::connect_timeout(a, CONNECT_TIMEOUT) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last = e.to_string(),
        }
    }
    let tcp = tcp.ok_or_else(|| FetchError::Io(format!("connect: {last}")))?;
    // The handshake and the request run with the connect timeout; the body loop then reads in short slices.
    tcp.set_read_timeout(Some(CONNECT_TIMEOUT))
        .and_then(|()| tcp.set_write_timeout(Some(CONNECT_TIMEOUT)))
        .and_then(|()| tcp.set_nodelay(true))
        .map_err(|e| FetchError::Io(e.to_string()))?;
    let name = ServerName::try_from(origin.host.clone())
        .map_err(|_| FetchError::Origin(origin.host.clone()))?;
    let conn = ClientConnection::new(cfg.clone(), name).map_err(|e| FetchError::Io(e.to_string()))?;
    let mut tls = StreamOwned::new(conn, tcp);
    let host = if origin.host.contains(':') {
        format!("[{}]", origin.host)
    } else {
        origin.host.clone()
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: vn-client-core\r\nAccept: application/octet-stream, \
         application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        origin.port
    );
    tls.write_all(req.as_bytes())
        .and_then(|()| tls.flush())
        .and_then(|()| tls.sock.set_read_timeout(Some(READ_SLICE)))
        .map_err(|e| FetchError::Io(e.to_string()))?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 16 * 1024];
    let mut head_end = None;
    let mut body_len: Option<u64> = None;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(FetchError::Cancelled);
        }
        if started.elapsed() > REQUEST_DEADLINE {
            return Err(FetchError::Timeout);
        }
        if let (Some(h), Some(len)) = (head_end, body_len) {
            let have = u64::try_from(buf.len().saturating_sub(h)).unwrap_or(u64::MAX);
            if have >= len {
                break;
            }
        }
        let n = match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && head_end.is_some() => break,
            Err(e) => return Err(FetchError::Io(e.to_string())),
        };
        buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        if head_end.is_none() {
            if let Some(pos) = find_head_end(&buf) {
                let len = parse_head(buf.get(..pos).unwrap_or(&[]), max_body)?;
                head_end = Some(pos.saturating_add(4));
                body_len = Some(len);
            } else if buf.len() > MAX_HEAD {
                return Err(FetchError::Protocol("response head too large".into()));
            }
        }
        if let (Some(h), Some(len)) = (head_end, body_len) {
            let have = u64::try_from(buf.len().saturating_sub(h)).unwrap_or(u64::MAX);
            if have > len {
                return Err(FetchError::Protocol("body longer than Content-Length".into()));
            }
        }
    }
    let (Some(h), Some(len)) = (head_end, body_len) else {
        return Err(FetchError::Protocol("connection closed before the response head".into()));
    };
    let body = buf.split_off(h);
    if u64::try_from(body.len()).ok() != Some(len) {
        return Err(FetchError::Protocol("body shorter than Content-Length".into()));
    }
    Ok(body)
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Parse a response head: `200` only, a single `Content-Length` ≤ `max_body`, no transfer or content coding.
pub fn parse_head(head: &[u8], max_body: u64) -> Result<u64, FetchError> {
    let text = core::str::from_utf8(head).map_err(|_| FetchError::Protocol("non-UTF-8 head".into()))?;
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("");
    let mut parts = status.splitn(3, ' ');
    let (ver, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return Err(FetchError::Protocol(format!("status line {status:?}")));
    }
    match code {
        "200" => {}
        "404" => return Err(FetchError::NotFound),
        other => return Err(FetchError::Protocol(format!("status {other}"))),
    }
    let mut len = None;
    for line in lines.take(128) {
        let Some((k, v)) = line.split_once(':') else {
            return Err(FetchError::Protocol("malformed header".into()));
        };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("content-length") {
            if len.is_some() {
                return Err(FetchError::Protocol("duplicate Content-Length".into()));
            }
            if v.is_empty() || v.len() > 20 || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FetchError::Protocol("bad Content-Length".into()));
            }
            let n: u64 = v
                .parse()
                .map_err(|_| FetchError::Protocol("bad Content-Length".into()))?;
            if n > max_body {
                return Err(FetchError::TooLarge);
            }
            len = Some(n);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err(FetchError::Protocol("transfer codings are refused".into()));
        } else if k.eq_ignore_ascii_case("content-encoding") && !v.eq_ignore_ascii_case("identity") {
            return Err(FetchError::Protocol("content codings are refused".into()));
        }
    }
    len.ok_or_else(|| FetchError::Protocol("no Content-Length".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert_eq!(
            Origin::parse("https://assets.example.org").unwrap(),
            Origin {
                host: "assets.example.org".into(),
                port: 443
            }
        );
        assert_eq!(Origin::parse("https://127.0.0.1:4443/").unwrap().port, 4443);
        assert_eq!(Origin::parse("https://[::1]:8443").unwrap().host, "::1");
        for bad in [
            "http://x",
            "https://",
            "https://x/path",
            "https://user@x",
            "https://x:0",
            "https://x:99999",
            "https://x?q",
            "ftp://x",
        ] {
            assert!(Origin::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn response_heads() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 12";
        assert_eq!(parse_head(ok, 100), Ok(12));
        assert_eq!(parse_head(ok, 11), Err(FetchError::TooLarge));
        assert_eq!(
            parse_head(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0", 10),
            Err(FetchError::NotFound)
        );
        for bad in [
            &b"HTTP/1.1 200 OK"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Encoding: gzip",
            b"HTTP/1.1 302 Found\r\nLocation: https://evil\r\nContent-Length: 0",
            b"SPDY 200",
            b"HTTP/1.1 200 OK\r\nbroken",
        ] {
            assert!(parse_head(bad, 100).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
