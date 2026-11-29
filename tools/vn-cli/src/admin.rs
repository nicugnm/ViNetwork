// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn admin`: the management client over the local socket (contracts §5.18: before ADR-0007 only a 0600 Unix
//! socket, authorised by peer credentials, no network listener).
//!
//! Wire format: `vn-mgmt`'s JSON Lines protocol as written in `server/vn-mgmt/src/proto.rs` during wave 1: one
//! request line `{"v":1,"id":N,"cmd":"status","args":{}}`, one response line `{"v":1,"id":N,"ok":true,
//! "result":{...}}` or `{"v":1,"id":N,"ok":false,"error":{"code":..,"message":..}}`. It is re-implemented here
//! instead of calling `vn_mgmt::client` because that crate was mid-edit (the workspace did not build) in wave 1.
//! TODO(M1): switch to `vn_mgmt::client::MgmtClient` once it builds (integrator).
//! Responses are capped at [`MAX_RESPONSE`] bytes and the exchange at [`IO_TIMEOUT`].
//!
//! Socket path: `--socket`, else `$VN_MGMT_SOCKET`, else `<world dir>/run/mgmt/mgmt.sock` (as
//! `vn_mgmt::default_socket_path`) with the world dir from `--data-dir`, `$VN_DATA_DIR` or `./vn-data`
//! [INVENTED default].

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

/// Largest accepted response line (bytes): `vn_mgmt::proto::MAX_RESPONSE_LINE` ([INVENTED] there).
pub const MAX_RESPONSE: u64 = 8 * 1024 * 1024;
/// Read/write timeout for one exchange [INVENTED].
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Protocol version (`vn_mgmt::proto::PROTOCOL_VERSION`); readers accept it and its predecessor (B1).
pub const PROTOCOL_VERSION: u64 = 1;
/// Correlation id of the single request per connection.
pub const REQUEST_ID: u64 = 1;
/// Row limit sent with `top` (`vn_mgmt::proto::DEFAULT_LIMIT`).
pub const TOP_LIMIT: u32 = 100;
/// Default world directory [INVENTED].
pub const DEFAULT_DATA_DIR: &str = "vn-data";
/// Socket location inside the world directory (`vn_mgmt::default_socket_path`).
pub const SOCKET_REL: [&str; 3] = ["run", "mgmt", "mgmt.sock"];

/// Why an admin request failed.
#[derive(Debug, PartialEq, Eq)]
pub enum AdminError {
    /// No socket file.
    NotRunning(PathBuf),
    /// The file exists but nobody accepts connections.
    Refused(PathBuf),
    /// The socket is not accessible to this user.
    PermissionDenied(PathBuf),
    /// Other I/O failure.
    Io(PathBuf, String),
    /// The reply was not valid JSON, too large, or not the expected shape.
    BadResponse(String),
    /// The server answered with an error.
    Server(String),
    /// This platform has no transport yet (constructed only off Unix).
    #[cfg_attr(unix, allow(dead_code))]
    Unsupported(&'static str),
}

impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminError::NotRunning(p) => write!(
                f,
                "no management socket at {}: is the world running? (override with --socket, --data-dir or \
                 VN_MGMT_SOCKET; contracts §5.18)",
                p.display()
            ),
            AdminError::Refused(p) => write!(
                f,
                "{} exists but nothing accepts connections (stale socket from a stopped world?)",
                p.display()
            ),
            AdminError::PermissionDenied(p) => write!(
                f,
                "permission denied on {}: the management socket is 0600 for the world's OS account (contracts §5.18)",
                p.display()
            ),
            AdminError::Io(p, e) => write!(f, "{}: {e}", p.display()),
            AdminError::BadResponse(e) => write!(f, "bad response from vn-mgmt: {e}"),
            AdminError::Server(e) => write!(f, "vn-mgmt: {e}"),
            AdminError::Unsupported(e) => f.write_str(e),
        }
    }
}

/// Resolves the socket path from the flags and environment values given.
#[must_use]
pub fn socket_path(
    socket_flag: Option<&Path>,
    env_socket: Option<&str>,
    data_dir_flag: Option<&Path>,
    env_data_dir: Option<&str>,
) -> PathBuf {
    if let Some(p) = socket_flag {
        return p.to_path_buf();
    }
    if let Some(e) = env_socket.filter(|s| !s.is_empty()) {
        return PathBuf::from(e);
    }
    let dir = data_dir_flag
        .map(Path::to_path_buf)
        .or_else(|| env_data_dir.filter(|s| !s.is_empty()).map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
    SOCKET_REL.iter().fold(dir, |p, part| p.join(part))
}

/// The arguments sent with a command.
#[must_use]
pub fn args_for(cmd: &str) -> Value {
    match cmd {
        "top" | "sessions" => serde_json::json!({ "limit": TOP_LIMIT }),
        _ => serde_json::json!({}),
    }
}

/// The request line for a command.
#[must_use]
pub fn request_line(cmd: &str, args: Value) -> String {
    let mut s =
        serde_json::json!({ "v": PROTOCOL_VERSION, "id": REQUEST_ID, "cmd": cmd, "args": args })
            .to_string();
    s.push('\n');
    s
}

fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "-".to_owned(),
        other => other.to_string(),
    }
}

/// Parses a response line into its `result`.
pub fn parse_response(bytes: &[u8]) -> Result<Value, AdminError> {
    let v: Value = serde_json::from_slice(bytes)
        .map_err(|e| AdminError::BadResponse(format!("not JSON: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| AdminError::BadResponse("not a JSON object".to_owned()))?;
    match obj.get("v").and_then(Value::as_u64) {
        Some(ver) if ver == PROTOCOL_VERSION || ver.saturating_add(1) == PROTOCOL_VERSION => {}
        other => {
            return Err(AdminError::BadResponse(format!(
                "unsupported protocol version {other:?} (this vn speaks {PROTOCOL_VERSION})"
            )));
        }
    }
    // id 0 means the server could not parse the request (vn_mgmt::proto::Response).
    match obj.get("id").and_then(Value::as_u64) {
        Some(REQUEST_ID | 0) => {}
        other => {
            return Err(AdminError::BadResponse(format!(
                "response id {other:?} does not match the request"
            )));
        }
    }
    match obj.get("ok").and_then(Value::as_bool) {
        Some(true) => Ok(obj.get("result").cloned().unwrap_or(Value::Null)),
        Some(false) => Err(AdminError::Server(match obj.get("error") {
            Some(Value::Object(e)) => format!(
                "{}: {}",
                e.get("code").map_or_else(|| "error".to_owned(), scalar),
                e.get("message").map_or_else(String::new, scalar)
            ),
            Some(Value::String(m)) => m.clone(),
            _ => "unspecified error".to_owned(),
        })),
        None => Err(AdminError::BadResponse("missing boolean \"ok\"".to_owned())),
    }
}

/// Sends one request and returns the `result`.
#[cfg(unix)]
pub fn request(path: &Path, cmd: &str) -> Result<Value, AdminError> {
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::net::UnixStream;

    let map_io = |e: std::io::Error| match e.kind() {
        ErrorKind::NotFound => AdminError::NotRunning(path.to_path_buf()),
        ErrorKind::ConnectionRefused => AdminError::Refused(path.to_path_buf()),
        ErrorKind::PermissionDenied => AdminError::PermissionDenied(path.to_path_buf()),
        _ => AdminError::Io(path.to_path_buf(), e.to_string()),
    };
    let too_big = || AdminError::BadResponse(format!("response exceeds {MAX_RESPONSE} bytes"));
    let mut stream = UnixStream::connect(path).map_err(map_io)?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(map_io)?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).map_err(map_io)?;
    stream
        .write_all(request_line(cmd, args_for(cmd)).as_bytes())
        .map_err(map_io)?;
    stream.flush().map_err(map_io)?;
    let mut buf = Vec::new();
    // Read one line, at most MAX_RESPONSE + 1 bytes so an oversized reply is detected, not buffered.
    let mut limited = (&mut stream).take(MAX_RESPONSE + 1);
    let mut chunk = [0u8; 8192];
    loop {
        let n = limited.read(&mut chunk).map_err(map_io)?;
        if n == 0 {
            break;
        }
        let part = chunk.get(..n).unwrap_or(&[]);
        if let Some(pos) = part.iter().position(|b| *b == b'\n') {
            buf.extend_from_slice(part.get(..pos).unwrap_or(&[]));
            if buf.len() as u64 > MAX_RESPONSE {
                return Err(too_big());
            }
            return parse_response(&buf);
        }
        buf.extend_from_slice(part);
        if buf.len() as u64 > MAX_RESPONSE {
            return Err(too_big());
        }
    }
    parse_response(&buf)
}

/// Sends one request and returns the `result`.
#[cfg(not(unix))]
pub fn request(_path: &Path, _cmd: &str) -> Result<Value, AdminError> {
    Err(AdminError::Unsupported(
        "vn admin on Windows needs the named-pipe transport (a pipe admitting the world account and Administrators): \
         TODO(M2), contracts §5.18",
    ))
}

/// Renders a `status` result: `key: value` lines, nested objects indented.
#[must_use]
pub fn render_status(v: &Value) -> String {
    fn walk(out: &mut String, v: &Value, indent: usize) {
        match v {
            Value::Object(m) => {
                for (k, val) in m {
                    match val {
                        Value::Object(_) => {
                            out.push_str(&format!("{:indent$}{k}:\n", ""));
                            walk(out, val, indent + 2);
                        }
                        Value::Array(a) => {
                            out.push_str(&format!("{:indent$}{k}: [{} items]\n", "", a.len()));
                        }
                        _ => out.push_str(&format!("{:indent$}{k}: {}\n", "", scalar(val))),
                    }
                }
            }
            other => out.push_str(&format!("{:indent$}{}\n", "", scalar(other))),
        }
    }
    let mut out = String::new();
    walk(&mut out, v, 0);
    out
}

/// Renders a `top` result (`vn_mgmt` `TopReport`: report fields plus `rows`), or a bare array of rows, as a table
/// whose columns are the keys of the first row, identity columns first; anything else falls back to
/// [`render_status`].
#[must_use]
pub fn render_top(v: &Value) -> String {
    let rows = match v {
        Value::Array(a) => Some(a),
        Value::Object(m) => m.get("rows").and_then(Value::as_array),
        _ => None,
    };
    let Some(rows) = rows else {
        return render_status(v);
    };
    let mut out = String::new();
    if let Value::Object(m) = v {
        let head: Vec<String> = m
            .iter()
            .filter(|(k, val)| k.as_str() != "rows" && !val.is_object() && !val.is_array())
            .map(|(k, val)| format!("{k}={}", scalar(val)))
            .collect();
        if !head.is_empty() {
            out.push_str(&head.join("  "));
            out.push('\n');
        }
    }
    let Some(Value::Object(first)) = rows.first() else {
        out.push_str("(no rows)\n");
        return out;
    };
    // JSON objects arrive with sorted keys; show identity columns first, the rest in key order.
    const IDENTITY: [&str; 4] = ["kind", "name", "resource", "id"];
    let mut cols: Vec<&String> = first
        .keys()
        .filter(|k| IDENTITY.contains(&k.as_str()))
        .collect();
    cols.sort_by_key(|k| IDENTITY.iter().position(|i| *i == k.as_str()));
    cols.extend(first.keys().filter(|k| !IDENTITY.contains(&k.as_str())));
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            cols.iter()
                .map(|c| r.get(c.as_str()).map_or_else(|| "-".to_owned(), scalar))
                .collect()
        })
        .collect();
    let widths: Vec<usize> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| {
            cells
                .iter()
                .filter_map(|row| row.get(i).map(String::len))
                .chain(std::iter::once(c.len()))
                .max()
                .unwrap_or(0)
        })
        .collect();
    let fmt_row = |cells: &[String]| -> String {
        let mut line = String::new();
        for (cell, w) in cells.iter().zip(&widths) {
            line.push_str(&format!("{cell:<w$}  "));
        }
        line.trim_end().to_owned() + "\n"
    };
    let header: Vec<String> = cols.iter().map(|c| c.to_uppercase()).collect();
    out.push_str(&fmt_row(&header));
    for row in &cells {
        out.push_str(&fmt_row(row));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_path_precedence() {
        let p = |s: Option<&str>, es: Option<&str>, d: Option<&str>, ed: Option<&str>| {
            socket_path(s.map(Path::new), es, d.map(Path::new), ed)
        };
        assert_eq!(
            p(Some("/a.sock"), Some("/b"), Some("/d"), Some("/e")),
            PathBuf::from("/a.sock")
        );
        assert_eq!(
            p(None, Some("/b.sock"), Some("/d"), None),
            PathBuf::from("/b.sock")
        );
        assert_eq!(
            p(None, Some(""), Some("/d"), Some("/e")),
            PathBuf::from("/d/run/mgmt/mgmt.sock")
        );
        assert_eq!(
            p(None, None, None, Some("/e")),
            PathBuf::from("/e/run/mgmt/mgmt.sock")
        );
        assert_eq!(
            p(None, None, None, None),
            PathBuf::from("vn-data/run/mgmt/mgmt.sock")
        );
    }

    #[test]
    fn request_and_response_shapes() {
        // vn_mgmt::proto's own vector is request_line(7, "top", {"limit": 3}) =
        // {"v":1,"id":7,"cmd":"top","args":{"limit":3}}; serde_json sorts keys, the server does not care.
        assert_eq!(
            request_line("status", args_for("status")),
            "{\"args\":{},\"cmd\":\"status\",\"id\":1,\"v\":1}\n"
        );
        assert_eq!(
            request_line("top", args_for("top")),
            "{\"args\":{\"limit\":100},\"cmd\":\"top\",\"id\":1,\"v\":1}\n"
        );
        assert_eq!(
            parse_response(br#"{"v":1,"id":1,"ok":true,"result":{"world":"w"}}"#),
            Ok(serde_json::json!({"world":"w"}))
        );
        assert_eq!(
            parse_response(
                br#"{"v":1,"id":1,"ok":false,"error":{"code":"not_found","message":"no such session"}}"#
            ),
            Err(AdminError::Server("not_found: no such session".to_owned()))
        );
        assert_eq!(
            parse_response(
                br#"{"v":1,"id":0,"ok":false,"error":{"code":"bad_request","message":"malformed"}}"#
            ),
            Err(AdminError::Server("bad_request: malformed".to_owned()))
        );
        for bad in [
            &b"{"[..],
            b"[1]",
            br#"{"v":1,"id":1,"result":1}"#,
            br#"{"v":9,"id":1,"ok":true}"#,
            br#"{"v":1,"id":5,"ok":true}"#,
            br#"{"id":1,"ok":true}"#,
        ] {
            assert!(
                matches!(parse_response(bad), Err(AdminError::BadResponse(_))),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn renderers() {
        let s = render_status(
            &serde_json::json!({"world": "mock", "uptime_s": 5, "roles": {"cm": "up"}, "nodes": [1, 2]}),
        );
        assert!(s.contains("world: mock"));
        assert!(s.contains("  cm: up"));
        assert!(s.contains("nodes: [2 items]"));
        // The shape of vn_mgmt::backend::TopReport.
        let t = render_top(&serde_json::json!({
            "at_ms": 1, "window_ms": 1000, "tick_p50_us": 900, "tick_p99_us": 4100, "rows": [
            {"kind": "child", "name": "sim-1", "cpu_permille": 310, "mem_bytes": 52_428_800,
             "tick_p99_us": 4100, "entities": 812, "sessions": null},
            {"kind": "resource", "name": "racing@1.2.0", "cpu_permille": 22, "mem_bytes": 1_048_576,
             "tick_p99_us": null, "entities": null, "sessions": null}
        ]}));
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines.len(), 4, "{t}");
        assert!(lines[0].contains("tick_p99_us=4100"), "{t}");
        assert!(lines[1].starts_with("KIND      NAME"), "{t}");
        assert!(lines[3].starts_with("resource  racing@1.2.0"), "{t}");
        assert_eq!(render_top(&serde_json::json!([])), "(no rows)\n");
    }

    #[cfg(unix)]
    mod socket {
        use super::super::*;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        fn temp_dir(name: &str) -> PathBuf {
            let dir =
                std::env::temp_dir().join(format!("vn-cli-test-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }

        fn serve_once(path: &Path, reply: Vec<u8>) -> std::thread::JoinHandle<String> {
            let listener = UnixListener::bind(path).unwrap();
            std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let _ = (&stream).write_all(&reply);
                line
            })
        }

        #[test]
        fn status_round_trip() {
            let path = temp_dir("ok").join("mgmt.sock");
            let h = serve_once(
                &path,
                b"{\"v\":1,\"id\":1,\"ok\":true,\"result\":{\"world\":\"mock\"}}\n".to_vec(),
            );
            let v = request(&path, "status").unwrap();
            assert_eq!(v, serde_json::json!({"world": "mock"}));
            assert_eq!(
                h.join().unwrap(),
                "{\"args\":{},\"cmd\":\"status\",\"id\":1,\"v\":1}\n"
            );
        }

        #[test]
        fn missing_socket_says_not_running() {
            let path = temp_dir("missing").join("run/mgmt/mgmt.sock");
            let e = request(&path, "status").unwrap_err();
            assert_eq!(e, AdminError::NotRunning(path.clone()));
            assert!(e.to_string().contains("is the world running"));
        }

        #[test]
        fn oversized_reply_is_refused() {
            let path = temp_dir("big").join("mgmt.sock");
            let big = vec![b'x'; (MAX_RESPONSE + 10) as usize];
            let h = serve_once(&path, big);
            let e = request(&path, "top").unwrap_err();
            assert!(
                matches!(e, AdminError::BadResponse(ref m) if m.contains("exceeds")),
                "{e:?}"
            );
            let _ = h.join();
        }

        #[test]
        fn stale_socket_is_refused() {
            let path = temp_dir("stale").join("mgmt.sock");
            drop(UnixListener::bind(&path).unwrap());
            assert_eq!(
                request(&path, "status").unwrap_err(),
                AdminError::Refused(path.clone())
            );
        }
    }
}
