// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn admin`: the management client over the local socket (contracts §5.18: before ADR-0007 only a 0600 Unix
//! socket, authorised by peer credentials, no network listener).
//!
//! Transport and wire: [`vn_mgmt::MgmtClient`] (JSON Lines `{v, id, cmd, args}` → `{v, id, ok, result | error}`,
//! bounded response lines, id echo checked). Results are decoded into vn-mgmt's own report types first (so a
//! malformed reply is refused), then rendered as text or printed as JSON with `--json`.
//!
//! | Command | vn-mgmt (M1) |
//! |---|---|
//! | `status`, `top`, `sessions [list]`, `sessions kick`, `leases`, `partitions` | served |
//! | `logs`, `stop` | not served yet (vn-mgmt TODO(M2)); this client sends the [INVENTED] request shapes below and reports "not served by this world yet" when the server answers `unknown_command` / `unsupported` |
//!
//! `logs` → `{"limit": u32, "child": str?, "after": u64?}` ⇒ `{"entries": [{"seq", "at_ms", "child", "level",
//! "target", "message"}], "next": u64}`; `--follow` polls with `after = next`.
//! `stop` → `{"grace_s": u32, "reason": str?}` ⇒ `{"stopping": bool, "grace_s": u32}`; a planned stop writes a final
//! checkpoint at a tick barrier (ADR-0008 §D4).
//!
//! Socket path: `--socket`, else `$VN_MGMT_SOCKET`, else `<world dir>/run/mgmt/mgmt.sock`
//! (`vn_mgmt::default_socket_path`) with the world dir from `--data-dir`, `$VN_DATA_DIR` or `./vn-data`
//! [INVENTED default].

use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Read/write timeout for one exchange [INVENTED].
#[cfg(unix)]
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Row limit for `top`, `sessions` and `logs` (`vn_mgmt::proto::DEFAULT_LIMIT`).
pub const DEFAULT_LIMIT: u32 = 100;
/// Largest row limit (`vn_mgmt::proto::MAX_LIMIT`).
pub const MAX_LIMIT: u32 = 10_000;
/// Longest kick or stop reason (`vn_mgmt::proto::MAX_REASON`).
pub const MAX_REASON: usize = 256;
/// Default grace period of `stop` (seconds) [INVENTED].
pub const DEFAULT_STOP_GRACE_S: u32 = 30;
/// Longest grace period of `stop` (seconds) [INVENTED].
pub const MAX_STOP_GRACE_S: u32 = 3600;
/// Default world directory [INVENTED].
pub const DEFAULT_DATA_DIR: &str = "vn-data";

/// Why an admin request failed. Off Unix only [`AdminError::Usage`] and [`AdminError::Unsupported`] are constructed
/// (no transport yet); the others are matched by callers on every platform.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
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
    /// The server does not serve this command yet.
    NotServed(&'static str),
    /// Bad arguments (caught before anything is sent).
    Usage(String),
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
            AdminError::NotServed(cmd) => write!(
                f,
                "vn admin {cmd}: not implemented yet. TODO(M2): this world's vn-mgmt does not serve `{cmd}` yet \
                 (vn-mgmt proto.rs lists it under TODO(M2); contracts §5.18, ADR-0008 hand-off 1)"
            ),
            AdminError::Usage(m) => f.write_str(m),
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
    world_socket(&dir)
}

/// The management socket of a world directory (`vn_mgmt::default_socket_path`, Unix only there).
#[must_use]
pub fn world_socket(world_dir: &Path) -> PathBuf {
    world_dir.join("run").join("mgmt").join("mgmt.sock")
}

/// `logs` request [INVENTED shape; vn-mgmt TODO(M2)].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogsQuery {
    /// Most entries.
    pub limit: u32,
    /// Only this child (`cm`, `edge`, `sim-0`, ...).
    pub child: Option<String>,
    /// Only entries after this sequence number.
    pub after: Option<u64>,
}

/// One log entry [INVENTED shape].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Sequence number (monotonic per world).
    pub seq: u64,
    /// Time (UTC ms).
    pub at_ms: u64,
    /// Child name.
    pub child: String,
    /// Level.
    pub level: String,
    /// Target.
    #[serde(default)]
    pub target: String,
    /// Message.
    pub message: String,
}

/// `logs` result [INVENTED shape].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsPage {
    /// Entries, oldest first.
    pub entries: Vec<LogEntry>,
    /// Cursor for the next poll.
    pub next: u64,
}

/// `stop` request [INVENTED shape; vn-mgmt TODO(M2)].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StopRequest {
    /// Seconds the world may take to drain sessions and write its final checkpoint.
    pub grace_s: u32,
    /// Reason for the audit log.
    pub reason: Option<String>,
}

/// `stop` result [INVENTED shape].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopOutcome {
    /// True if a stop was started (false if one was already running).
    pub stopping: bool,
    /// Grace period the server applies.
    pub grace_s: u32,
}

/// `backup` request [INVENTED shape; vn-mgmt and the vn-store `vnbak/1` writer are TODO(M2), ADR-0008 §D6, §D10].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BackupRequest {
    /// Include the secrets directory (refused by the server without encryption).
    pub secrets: bool,
    /// Include plugin snapshots.
    pub plugin_data: bool,
    /// Write without encryption (`vn doctor` warns: backups hold personal data).
    pub plaintext: bool,
}

/// `backup` result [INVENTED shape]: the archive the store wrote under `<world>/data/backups/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupOutcome {
    /// File name inside `data/backups/` (a bare name; anything else is refused by the client).
    pub file: String,
    /// Size in bytes.
    pub bytes: u64,
    /// `sha256:<hex>` of the archive.
    pub sha256: String,
    /// Wall time of the consistent cut (UTC ms).
    pub snapshot_unix_ms: u64,
}

/// Checks a row limit.
pub fn check_limit(limit: u32) -> Result<u32, AdminError> {
    if (1..=MAX_LIMIT).contains(&limit) {
        Ok(limit)
    } else {
        Err(AdminError::Usage(format!(
            "--limit must be in [1, {MAX_LIMIT}]"
        )))
    }
}

/// Checks a reason (plain text, bounded).
pub fn check_reason(reason: Option<&str>) -> Result<Option<String>, AdminError> {
    match reason {
        None => Ok(None),
        Some(r) if r.len() <= MAX_REASON && !r.chars().any(char::is_control) => {
            Ok(Some(r.to_owned()))
        }
        Some(_) => Err(AdminError::Usage(format!(
            "--reason must be at most {MAX_REASON} bytes of plain text"
        ))),
    }
}

#[cfg(unix)]
fn to_value<T: Serialize>(v: &T) -> Result<Value, AdminError> {
    serde_json::to_value(v).map_err(|e| AdminError::BadResponse(e.to_string()))
}

#[cfg(unix)]
mod unix {
    use super::*;
    use vn_mgmt::ClientError;
    use vn_mgmt::ErrorCode;
    use vn_mgmt::MgmtClient;

    /// A connected `vn admin` session.
    #[derive(Debug)]
    pub struct Admin {
        client: MgmtClient,
        path: PathBuf,
    }

    fn io_error(path: &Path, e: &std::io::Error) -> AdminError {
        use std::io::ErrorKind;
        match e.kind() {
            ErrorKind::NotFound => AdminError::NotRunning(path.to_path_buf()),
            ErrorKind::ConnectionRefused => AdminError::Refused(path.to_path_buf()),
            ErrorKind::PermissionDenied => AdminError::PermissionDenied(path.to_path_buf()),
            ErrorKind::WouldBlock | ErrorKind::TimedOut => AdminError::Io(
                path.to_path_buf(),
                format!("no answer within {} s", IO_TIMEOUT.as_secs()),
            ),
            _ => AdminError::Io(path.to_path_buf(), e.to_string()),
        }
    }

    /// Longest path `connect(2)` takes in `sun_path` (108 bytes with the NUL on Linux, 104 on the BSDs and macOS).
    pub const SUN_PATH_MAX: usize = if cfg!(target_os = "linux") { 107 } else { 103 };

    /// Runs `f` (a connect or bind) on `path`, also when `path` is longer than `sun_path` allows: on Linux the socket's
    /// directory is opened first and `f` gets the short alias `/proc/self/fd/<dir fd>/<name>`, which names the same
    /// socket. Without that, a world under a long data directory could not be managed at all ("path must be shorter
    /// than SUN_LEN"). Elsewhere a too-long path is a clear error.
    pub fn with_socket_path<T>(
        path: &Path,
        f: impl FnOnce(&Path) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let len = path.as_os_str().len();
        if len <= SUN_PATH_MAX {
            return f(path);
        }
        #[cfg(target_os = "linux")]
        if let (Some(dir), Some(name)) = (path.parent(), path.file_name()) {
            use std::os::fd::AsRawFd;
            // NotFound here (no such directory) reads as "the world is not running", like a missing socket.
            let d = std::fs::File::open(dir)?;
            let alias = PathBuf::from(format!("/proc/self/fd/{}", d.as_raw_fd())).join(name);
            if alias.as_os_str().len() <= SUN_PATH_MAX {
                let r = f(&alias);
                drop(d);
                return r;
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "the socket path is {len} bytes and Unix sockets allow at most {SUN_PATH_MAX}: use a shorter \
                 --data-dir or --socket"
            ),
        ))
    }

    impl Admin {
        /// Connects to the management socket at `path`.
        pub fn connect(path: &Path) -> Result<Admin, AdminError> {
            let client = with_socket_path(path, |p| {
                MgmtClient::connect(p, IO_TIMEOUT).map_err(|e| match e {
                    ClientError::Io(io) => io,
                    other => std::io::Error::other(other.to_string()),
                })
            })
            .map_err(|io| io_error(path, &io))?;
            Ok(Admin {
                client,
                path: path.to_path_buf(),
            })
        }

        fn map(&self, cmd: &'static str, e: ClientError) -> AdminError {
            match e {
                ClientError::Io(io) => io_error(&self.path, &io),
                ClientError::Protocol(m) => AdminError::BadResponse(m),
                ClientError::Remote(w) => {
                    if matches!(w.code, ErrorCode::UnknownCommand | ErrorCode::Unsupported)
                        && matches!(cmd, "logs" | "stop" | "backup")
                    {
                        return AdminError::NotServed(cmd);
                    }
                    let code = serde_json::to_value(w.code)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_else(|| "error".to_owned());
                    AdminError::Server(format!("{code}: {}", w.message))
                }
                other => AdminError::BadResponse(other.to_string()),
            }
        }

        /// `status`.
        pub fn status(&mut self) -> Result<Value, AdminError> {
            let r = self.client.status().map_err(|e| self.map("status", e))?;
            to_value(&r)
        }

        /// `top`.
        pub fn top(&mut self, limit: u32) -> Result<Value, AdminError> {
            let r = self.client.top(limit).map_err(|e| self.map("top", e))?;
            to_value(&r)
        }

        /// `sessions`.
        pub fn sessions(&mut self, limit: u32) -> Result<Value, AdminError> {
            let r = self
                .client
                .sessions(limit)
                .map_err(|e| self.map("sessions", e))?;
            to_value(&r)
        }

        /// `kick` (audited by the server).
        pub fn kick(&mut self, session: u64, reason: Option<&str>) -> Result<Value, AdminError> {
            let r = self
                .client
                .kick(session, reason)
                .map_err(|e| self.map("kick", e))?;
            to_value(&r)
        }

        /// `leases`.
        pub fn leases(&mut self, cell: Option<u32>) -> Result<Value, AdminError> {
            let r = self
                .client
                .leases(cell)
                .map_err(|e| self.map("leases", e))?;
            to_value(&r)
        }

        /// `partitions`.
        pub fn partitions(&mut self) -> Result<Value, AdminError> {
            let r = self
                .client
                .partitions()
                .map_err(|e| self.map("partitions", e))?;
            to_value(&r)
        }

        /// `reload` (dev hot reload of the world's resources, contracts §5.6; audited by the server).
        pub fn reload(&mut self, resource: Option<&str>) -> Result<Value, AdminError> {
            let args = match resource {
                Some(r) => serde_json::json!({ "resource": r }),
                None => serde_json::json!({}),
            };
            self.client
                .call("reload", args)
                .map_err(|e| self.map("reload", e))
        }

        /// `logs` ([INVENTED] shape, see the module docs).
        pub fn logs(&mut self, q: &LogsQuery) -> Result<LogsPage, AdminError> {
            let args = to_value(q)?;
            let v = self
                .client
                .call("logs", args)
                .map_err(|e| self.map("logs", e))?;
            serde_json::from_value(v)
                .map_err(|e| AdminError::BadResponse(format!("bad logs result: {e}")))
        }

        /// `stop` ([INVENTED] shape, see the module docs).
        pub fn stop(&mut self, req: &StopRequest) -> Result<StopOutcome, AdminError> {
            let args = to_value(req)?;
            let v = self
                .client
                .call("stop", args)
                .map_err(|e| self.map("stop", e))?;
            serde_json::from_value(v)
                .map_err(|e| AdminError::BadResponse(format!("bad stop result: {e}")))
        }

        /// `backup` ([INVENTED] shape, see [`BackupRequest`]).
        pub fn backup(&mut self, req: &BackupRequest) -> Result<BackupOutcome, AdminError> {
            let args = to_value(req)?;
            let v = self
                .client
                .call("backup", args)
                .map_err(|e| self.map("backup", e))?;
            serde_json::from_value(v)
                .map_err(|e| AdminError::BadResponse(format!("bad backup result: {e}")))
        }
    }

    /// True while something accepts connections at `path`.
    pub fn socket_alive(path: &Path) -> bool {
        with_socket_path(path, |p| std::os::unix::net::UnixStream::connect(p)).is_ok()
    }
}

#[cfg(unix)]
pub use unix::{Admin, socket_alive};

/// Off Unix: no transport yet.
#[cfg(not(unix))]
#[derive(Debug)]
pub struct Admin;

#[cfg(not(unix))]
#[allow(clippy::unused_self, clippy::missing_const_for_fn)]
impl Admin {
    const MSG: &'static str = "vn admin on Windows needs the named-pipe transport (a pipe admitting the world account \
                               and Administrators): TODO(M2), contracts §5.18";

    /// Not available off Unix yet.
    pub fn connect(_path: &Path) -> Result<Admin, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
    /// Unreachable (no instance can exist).
    pub fn status(&mut self) -> Result<Value, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
    /// Unreachable.
    pub fn top(&mut self, _limit: u32) -> Result<Value, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
    /// Unreachable.
    pub fn sessions(&mut self, _limit: u32) -> Result<Value, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
    /// Unreachable.
    pub fn kick(&mut self, _session: u64, _reason: Option<&str>) -> Result<Value, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
    /// Unreachable.
    pub fn leases(&mut self, _cell: Option<u32>) -> Result<Value, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
    /// Unreachable.
    pub fn partitions(&mut self) -> Result<Value, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
    /// Unreachable.
    pub fn reload(&mut self, _resource: Option<&str>) -> Result<Value, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
    /// Unreachable.
    pub fn logs(&mut self, _q: &LogsQuery) -> Result<LogsPage, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
    /// Unreachable.
    pub fn stop(&mut self, _req: &StopRequest) -> Result<StopOutcome, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
    /// Unreachable.
    pub fn backup(&mut self, _req: &BackupRequest) -> Result<BackupOutcome, AdminError> {
        Err(AdminError::Unsupported(Self::MSG))
    }
}

/// Off Unix: never alive.
#[cfg(not(unix))]
pub fn socket_alive(_path: &Path) -> bool {
    false
}

fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "-".to_owned(),
        other => other.to_string(),
    }
}

/// Renders a `status` result: `key: value` lines, nested objects indented, arrays of objects as tables.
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
                        Value::Array(a) if a.iter().all(Value::is_object) && !a.is_empty() => {
                            out.push_str(&format!("{:indent$}{k}:\n", ""));
                            for line in render_table(a).lines() {
                                out.push_str(&format!("{:w$}{line}\n", "", w = indent + 2));
                            }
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

/// Renders rows (JSON objects) as a table whose columns are the keys of the first row, identity columns first.
#[must_use]
pub fn render_table(rows: &[Value]) -> String {
    let Some(Value::Object(first)) = rows.first() else {
        return "(no rows)\n".to_owned();
    };
    // JSON objects arrive with sorted keys; show identity columns first, the rest in key order.
    const IDENTITY: [&str; 7] = [
        "kind",
        "name",
        "resource",
        "id",
        "session",
        "cell",
        "partition",
    ];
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
    let mut out = fmt_row(&header);
    for row in &cells {
        out.push_str(&fmt_row(row));
    }
    out
}

/// Renders a `top` result (`vn_mgmt` `TopReport`: report fields plus `rows`), or a bare array of rows; anything
/// else falls back to [`render_status`].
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
    out.push_str(&render_table(rows));
    out
}

/// Renders a `leases` result (cell leases, then fenced leases).
#[must_use]
pub fn render_leases(v: &Value) -> String {
    let mut out = String::new();
    for (key, title) in [("cells", "cell leases"), ("fenced", "fenced leases")] {
        let rows = v
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        out.push_str(&format!("{title} ({}):\n", rows.len()));
        out.push_str(&render_table(&rows));
    }
    out
}

/// Renders a `partitions` result (one table per keyed service).
#[must_use]
pub fn render_partitions(v: &Value) -> String {
    let services = v
        .get("services")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if services.is_empty() {
        return "(no keyed services)\n".to_owned();
    }
    let mut out = String::new();
    for s in &services {
        let name = s.get("service").map_or_else(|| "-".to_owned(), scalar);
        let p = s.get("partitions").map_or_else(|| "-".to_owned(), scalar);
        out.push_str(&format!("{name} (P={p}):\n"));
        let rows = s
            .get("assignments")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        out.push_str(&render_table(&rows));
    }
    out
}

/// Renders log entries, one line each.
#[must_use]
pub fn render_logs(page: &LogsPage) -> String {
    let mut out = String::new();
    for e in &page.entries {
        // Control characters from the server are shown escaped, never interpreted by the terminal.
        let msg: String = e.message.chars().flat_map(char::escape_default).collect();
        let target = if e.target.is_empty() {
            String::new()
        } else {
            format!(" {}", e.target)
        };
        out.push_str(&format!(
            "{} {:<5} {}{target}: {msg}\n",
            e.at_ms, e.level, e.child
        ));
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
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
        #[cfg(unix)]
        assert_eq!(
            world_socket(Path::new("/w")),
            vn_mgmt::default_socket_path(Path::new("/w"))
        );
    }

    #[test]
    fn limits_and_reasons() {
        assert!(check_limit(0).is_err());
        assert!(check_limit(MAX_LIMIT + 1).is_err());
        assert_eq!(check_limit(5), Ok(5));
        assert_eq!(check_reason(None), Ok(None));
        assert_eq!(check_reason(Some("spam")), Ok(Some("spam".into())));
        assert!(check_reason(Some("a\nb")).is_err());
        assert!(check_reason(Some(&"x".repeat(MAX_REASON + 1))).is_err());
    }

    #[test]
    fn renderers() {
        let s = render_status(
            &serde_json::json!({"world": "mock", "uptime_s": 5, "roles": {"cm": "up"}, "nodes": [1, 2],
                "children": [{"name": "edge", "pid": 7}]}),
        );
        assert!(s.contains("world: mock"), "{s}");
        assert!(s.contains("  cm: up"), "{s}");
        assert!(s.contains("nodes: [2 items]"), "{s}");
        assert!(s.contains("  NAME  PID"), "{s}");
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
        let l = render_leases(
            &serde_json::json!({"cells": [{"cell": 1, "holder_node": 3}], "fenced": []}),
        );
        assert!(
            l.contains("cell leases (1):\nCELL  HOLDER_NODE\n1     3\n"),
            "{l}"
        );
        assert!(l.contains("fenced leases (0):\n(no rows)"), "{l}");
        let p = render_partitions(
            &serde_json::json!({"services": [{"service": "chat", "partitions": 4,
            "assignments": [{"partition": 0, "holder_node": 2, "lease_epoch": 1}]}]}),
        );
        assert!(
            p.starts_with("chat (P=4):\nPARTITION  HOLDER_NODE  LEASE_EPOCH\n0"),
            "{p}"
        );
        let g = render_logs(&LogsPage {
            entries: vec![LogEntry {
                seq: 1,
                at_ms: 10,
                child: "edge".into(),
                level: "WARN".into(),
                target: "vn_gateway".into(),
                message: "bad\x1b[31m".into(),
            }],
            next: 2,
        });
        assert_eq!(g, "10 WARN  edge vn_gateway: bad\\u{1b}[31m\n");
    }

    /// `vn admin` against vn-mgmt's real server over a real Unix socket (peer-credential check included).
    #[cfg(unix)]
    pub(crate) mod live {
        use super::super::*;
        use std::sync::Arc;
        use std::sync::Mutex;
        use vn_mgmt::backend::{
            BackendError, BoxFuture, CellLeaseInfo, KickOutcome, LeaseReport, MgmtBackend,
            PartitionReport, SessionInfo, StatusReport, TopReport, TopRow,
        };
        use vn_mgmt::{AuditLog, MgmtServer, NoChildren, NullAuditSink, PeerPolicy, ServerConfig};
        use vn_types::{CellId, SessionId};

        /// The archive bytes the backup-serving fake writes.
        pub(crate) const FAKE_ARCHIVE: &[u8] = b"vnbak/1 fake archive for the vn backup tests";

        #[derive(Default)]
        pub(crate) struct Fake {
            pub(crate) kicked: Mutex<Vec<(u64, Option<String>)>>,
            /// Some: serves `backup` by writing [`FAKE_ARCHIVE`] under `<world>/data/backups/` (vn-server's rules:
            /// `plaintext` required, `secrets` refused). None: `backup` is unsupported (the trait default).
            pub(crate) backup_world: Option<PathBuf>,
            /// Report a digest that does not match the archive.
            pub(crate) tamper: Mutex<bool>,
        }

        impl MgmtBackend for Fake {
            fn backup(
                &self,
                req: vn_mgmt::backend::BackupRequest,
            ) -> BoxFuture<'_, Result<vn_mgmt::backend::BackupOutcome, BackendError>> {
                let tamper = *self.tamper.lock().unwrap();
                let world = self.backup_world.clone();
                Box::pin(async move {
                    let Some(world) = world else {
                        return Err(BackendError::Unsupported);
                    };
                    if req.secrets {
                        return Err(BackendError::Refused(
                            "secrets are never written into an unencrypted archive".into(),
                        ));
                    }
                    if !req.plaintext {
                        return Err(BackendError::Refused(
                            "archives are not encrypted yet: pass plaintext (backups hold personal data)"
                                .into(),
                        ));
                    }
                    let file = "vnbak-fake-1.vnbak".to_owned();
                    let dir = world.join("data/backups");
                    std::fs::create_dir_all(&dir).unwrap();
                    std::fs::write(dir.join(&file), FAKE_ARCHIVE).unwrap();
                    let digest = if tamper {
                        crate::codec::sha256_tag(b"something else")
                    } else {
                        crate::codec::sha256_tag(FAKE_ARCHIVE)
                    };
                    Ok(vn_mgmt::backend::BackupOutcome {
                        file,
                        bytes: FAKE_ARCHIVE.len() as u64,
                        sha256: digest,
                        snapshot_unix_ms: 1,
                    })
                })
            }

            fn status(&self) -> BoxFuture<'_, Result<StatusReport, BackendError>> {
                Box::pin(async {
                    Ok(StatusReport {
                        world: "0123456789abcdef".into(),
                        profile: "dev".into(),
                        version: "0.0.0".into(),
                        mode: "cluster-of-one".into(),
                        public: false,
                        uptime_s: 5,
                        tick: 150,
                        sessions: 1,
                        capacity: 2000,
                        reservations: 0,
                        waitlist: 0,
                        children: vec![],
                    })
                })
            }
            fn top(&self, limit: u32) -> BoxFuture<'_, Result<TopReport, BackendError>> {
                Box::pin(async move {
                    let rows = (0..limit.min(3))
                        .map(|i| TopRow {
                            kind: "child".into(),
                            name: format!("sim-{i}"),
                            cpu_permille: 100,
                            mem_bytes: 1 << 20,
                            tick_p99_us: Some(900),
                            entities: None,
                            sessions: None,
                        })
                        .collect();
                    Ok(TopReport {
                        at_ms: 1,
                        window_ms: 1000,
                        tick_p50_us: 400,
                        tick_p99_us: 900,
                        rows,
                    })
                })
            }
            fn sessions(
                &self,
                _limit: u32,
            ) -> BoxFuture<'_, Result<Vec<SessionInfo>, BackendError>> {
                Box::pin(async {
                    Ok(vec![SessionInfo {
                        session: 7,
                        player: 99,
                        gateway: Some(1),
                        build: "vn-mock-client/0.0.0".into(),
                        since_ms: 1,
                    }])
                })
            }
            fn kick(
                &self,
                session: SessionId,
                reason: Option<String>,
            ) -> BoxFuture<'_, Result<KickOutcome, BackendError>> {
                self.kicked.lock().unwrap().push((session.get(), reason));
                Box::pin(async move {
                    if session.get() == 7 {
                        Ok(KickOutcome {
                            session: 7,
                            kicked: true,
                        })
                    } else {
                        Err(BackendError::NotFound("no such session".into()))
                    }
                })
            }
            fn leases(
                &self,
                _cell: Option<CellId>,
            ) -> BoxFuture<'_, Result<LeaseReport, BackendError>> {
                Box::pin(async {
                    Ok(LeaseReport {
                        cells: vec![CellLeaseInfo {
                            cell: 1,
                            auth_space: 10,
                            holder_node: 3,
                            lease_epoch: 4,
                            expires_in_ms: 4000,
                            bounds_m: None,
                            layer: None,
                        }],
                        fenced: vec![],
                    })
                })
            }
            fn partitions(&self) -> BoxFuture<'_, Result<PartitionReport, BackendError>> {
                Box::pin(async { Ok(PartitionReport { services: vec![] }) })
            }
        }

        /// A running vn-mgmt server; dropping it shuts the server down.
        pub(crate) struct Live {
            pub(crate) path: PathBuf,
            /// The world directory the socket lives in.
            pub(crate) world: PathBuf,
            pub(crate) backend: Arc<Fake>,
            stop: Option<tokio::sync::oneshot::Sender<()>>,
            thread: Option<std::thread::JoinHandle<()>>,
            _dir: tempfile::TempDir,
        }

        impl Drop for Live {
            fn drop(&mut self) {
                if let Some(s) = self.stop.take() {
                    let _ = s.send(());
                }
                if let Some(t) = self.thread.take() {
                    let _ = t.join();
                }
            }
        }

        /// A temporary directory with a short path: the vn-mgmt server binds its socket with a plain `bind(2)`,
        /// which fails beyond `sun_path` when `$TMPDIR` is long (CI and agent sandboxes).
        pub(crate) fn short_tempdir() -> tempfile::TempDir {
            tempfile::Builder::new()
                .prefix("vncli")
                .tempdir_in("/tmp")
                .unwrap()
        }

        /// A vn-mgmt server whose backend does not serve `backup`.
        pub(crate) fn start() -> Live {
            start_backend(false)
        }

        /// A vn-mgmt server whose backend serves `backup` into the world directory ([`Live::world`]).
        pub(crate) fn start_with_backup() -> Live {
            start_backend(true)
        }

        fn start_backend(serves_backup: bool) -> Live {
            let dir = short_tempdir();
            let path = world_socket(dir.path());
            let world = dir.path().to_path_buf();
            let backend = Arc::new(Fake {
                backup_world: serves_backup.then(|| world.clone()),
                ..Fake::default()
            });
            let server = MgmtServer::bind(
                ServerConfig::new(path.clone()),
                PeerPolicy::for_world_user(Arc::new(NoChildren)),
                backend.clone(),
                AuditLog::new(Box::new(NullAuditSink)),
            )
            .unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let thread = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let _ = server
                        .serve(async move {
                            let _ = rx.await;
                        })
                        .await;
                });
            });
            Live {
                path,
                world,
                backend,
                stop: Some(tx),
                thread: Some(thread),
                _dir: dir,
            }
        }

        #[test]
        fn admin_commands_round_trip_through_vn_mgmt() {
            let live = start();
            let mut a = Admin::connect(&live.path).unwrap();
            let s = a.status().unwrap();
            assert_eq!(s["world"], "0123456789abcdef");
            assert!(render_status(&s).contains("mode: cluster-of-one"));
            let t = a.top(2).unwrap();
            assert_eq!(t["rows"].as_array().unwrap().len(), 2);
            let ss = a.sessions(10).unwrap();
            assert!(render_table(ss.as_array().unwrap()).contains("vn-mock-client/0.0.0"));
            assert_eq!(a.kick(7, Some("spam")).unwrap()["kicked"], true);
            assert_eq!(
                a.kick(8, None).unwrap_err(),
                AdminError::Server("not_found: no such session".into())
            );
            assert_eq!(
                live.backend.kicked.lock().unwrap().clone(),
                vec![(7, Some("spam".into())), (8, None)]
            );
            assert!(render_leases(&a.leases(None).unwrap()).contains("cell leases (1)"));
            assert_eq!(
                render_partitions(&a.partitions().unwrap()),
                "(no keyed services)\n"
            );
            // Not served by the M1 vn-mgmt: reported as a TODO, and the connection stays usable.
            let q = LogsQuery {
                limit: 10,
                child: None,
                after: None,
            };
            assert_eq!(a.logs(&q).unwrap_err(), AdminError::NotServed("logs"));
            let st = StopRequest {
                grace_s: 30,
                reason: None,
            };
            assert_eq!(a.stop(&st).unwrap_err(), AdminError::NotServed("stop"));
            assert!(a.status().is_ok());
            assert!(socket_alive(&live.path));
        }

        #[test]
        fn missing_and_stale_sockets() {
            let dir = short_tempdir();
            let path = world_socket(dir.path());
            assert_eq!(
                Admin::connect(&path).unwrap_err(),
                AdminError::NotRunning(path.clone())
            );
            assert!(
                AdminError::NotRunning(path.clone())
                    .to_string()
                    .contains("is the world running")
            );
            let stale = dir.path().join("stale.sock");
            drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
            assert_eq!(
                Admin::connect(&stale).unwrap_err(),
                AdminError::Refused(stale.clone())
            );
            assert!(!socket_alive(&stale));
        }

        #[test]
        fn malformed_replies_are_refused() {
            use std::io::{BufRead, BufReader, Write};
            let dir = short_tempdir();
            let path = dir.path().join("bad.sock");
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            let h = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                // Right id, wrong result shape for `status`.
                let _ = (&stream)
                    .write_all(b"{\"v\":1,\"id\":1,\"ok\":true,\"result\":{\"world\":1}}\n");
            });
            let mut a = Admin::connect(&path).unwrap();
            assert!(matches!(a.status(), Err(AdminError::BadResponse(_))));
            h.join().unwrap();
        }

        /// Regression: a world directory deep enough that `<world>/run/mgmt/mgmt.sock` exceeds `sun_path` (108 bytes)
        /// used to fail every `vn admin` command with "path must be shorter than SUN_LEN" (and four tests failed
        /// whenever `$TMPDIR` was long).
        #[cfg(target_os = "linux")]
        #[test]
        fn sockets_beyond_sun_path_are_reachable() {
            use std::io::{BufRead, BufReader, Write};
            use std::os::fd::AsRawFd;
            let dir = short_tempdir();
            let deep = dir.path().join("a".repeat(60)).join("b".repeat(60));
            let sock_dir = deep.join("run").join("mgmt");
            std::fs::create_dir_all(&sock_dir).unwrap();
            let path = sock_dir.join("mgmt.sock");
            assert!(
                path.as_os_str().len() > crate::admin::unix::SUN_PATH_MAX,
                "{}",
                path.display()
            );
            // Missing socket in an existing directory, and a missing directory: "not running", not an I/O error.
            assert_eq!(
                Admin::connect(&path).unwrap_err(),
                AdminError::NotRunning(path.clone())
            );
            let nowhere = deep.join("x".repeat(40)).join("mgmt.sock");
            assert_eq!(
                Admin::connect(&nowhere).unwrap_err(),
                AdminError::NotRunning(nowhere.clone())
            );
            assert!(!socket_alive(&path));
            // A server bound there (through the same directory alias) answers.
            let d = std::fs::File::open(&sock_dir).unwrap();
            let alias = PathBuf::from(format!("/proc/self/fd/{}/mgmt.sock", d.as_raw_fd()));
            let listener = std::os::unix::net::UnixListener::bind(&alias).unwrap();
            drop(d);
            assert!(path.exists());
            let h = std::thread::spawn(move || {
                for _ in 0..2 {
                    let (stream, _) = listener.accept().unwrap();
                    let mut line = String::new();
                    if BufReader::new(&stream).read_line(&mut line).unwrap() == 0 {
                        continue;
                    }
                    let _ = (&stream).write_all(
                        b"{\"v\":1,\"id\":1,\"ok\":false,\"error\":{\"code\":\"unknown_command\",\"message\":\"no\"}}\n",
                    );
                }
            });
            assert!(socket_alive(&path));
            let mut a = Admin::connect(&path).unwrap();
            let q = BackupRequest {
                secrets: false,
                plugin_data: false,
                plaintext: false,
            };
            assert_eq!(a.backup(&q).unwrap_err(), AdminError::NotServed("backup"));
            h.join().unwrap();
            // A file name that alone is too long for any alias: a clear error naming the limit.
            let long_name = sock_dir.join("s".repeat(120));
            match Admin::connect(&long_name).unwrap_err() {
                AdminError::Io(_, m) => assert!(m.contains("at most"), "{m}"),
                other => panic!("{other:?}"),
            }
        }
    }
}
