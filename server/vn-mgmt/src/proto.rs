// SPDX-License-Identifier: MIT OR Apache-2.0
//! The management wire protocol: JSON Lines over the local socket (contracts rev 3 §5.18; consumed by `vn admin`).
//!
//! ```text
//! → {"v":1,"id":7,"cmd":"kick","args":{"session":123,"reason":"spam"}}\n
//! ← {"v":1,"id":7,"ok":true,"result":{"session":123,"kicked":true}}\n
//! ← {"v":1,"id":7,"ok":false,"error":{"code":"not_found","message":"no such session"}}\n
//! ```
//!
//! Commands (M1): `status`, `top` (resource monitor), `sessions`, `kick`, `leases`, `partitions`; (M2) `reload`
//! (dev hot reload of the world's resources, contracts §5.6; audited). Every request
//! line is bounded ([`MAX_REQUEST_LINE`]), nesting is bounded ([`MAX_DEPTH`], ADR-0001 §4 I0), unknown fields and
//! commands are refused, and parsing never panics (threat model FZ-26). The schema version `v` follows B1: readers
//! accept the current version and the previous one.
//!
//! TODO(M2): `resources start|stop`, placement powers (force-move, spectate, freeze; audited), DoS deny
//! lists, backups, config reload, logs, `store|kv|privacy|stop` (contracts §5.18, ADR-0008 hand-off 1).
//! TODO(M5): the network management API with accounts, RBAC and step-up (ADR-0007, RES-15).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Protocol version.
pub const PROTOCOL_VERSION: u8 = 1;
/// Largest request line in bytes, newline excluded `[INVENTED]`.
pub const MAX_REQUEST_LINE: usize = 64 * 1024;
/// Largest response line a client accepts `[INVENTED]`.
pub const MAX_RESPONSE_LINE: usize = 8 * 1024 * 1024;
/// Largest JSON nesting depth (ADR-0001 §4 I0: depth ≤64).
pub const MAX_DEPTH: usize = 64;
/// Default and maximum row limits for list commands `[INVENTED]`.
pub const DEFAULT_LIMIT: u32 = 100;
/// Maximum row limit.
pub const MAX_LIMIT: u32 = 10_000;
/// Longest kick reason.
pub const MAX_REASON: usize = 256;

/// A request as read from the socket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Protocol version.
    pub v: u8,
    /// Caller-chosen correlation id, echoed back.
    pub id: u64,
    /// Command name.
    pub cmd: String,
    /// Command arguments (an object; absent means `{}`).
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub args: Value,
}

/// A validated command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// World and children status.
    Status,
    /// Resource monitor (`vn admin top`).
    Top {
        /// Row limit.
        limit: u32,
    },
    /// Session list.
    Sessions {
        /// Row limit.
        limit: u32,
    },
    /// Kick a session (J5; audited).
    Kick {
        /// Session to kick (validated SessionId).
        session: vn_types::SessionId,
        /// Optional reason (plain text ≤256 B), shown in the audit log.
        reason: Option<String>,
    },
    /// Cell and fenced lease inspection, optionally for one Cell.
    Leases {
        /// Restrict to one Cell.
        cell: Option<vn_types::CellId>,
    },
    /// Keyed-service partition inspection.
    Partitions,
    /// Re-read the world's resources from disk and hot-reload what changed (contracts §5.6; audited).
    Reload {
        /// Only this resource (validated name); `None` = every changed resource.
        resource: Option<vn_types::ResourceId>,
    },
    /// Write a backup archive of the running world (`vnbak/1`, ADR-0008 §D6; audited).
    Backup(crate::backend::BackupRequest),
    /// Issue a host join bundle (`vn cluster enroll`; ADR-0014 §D3; audited).
    ClusterEnroll(crate::backend::ClusterEnrollRequest),
    /// List registered cluster hosts (`vn cluster nodes list`).
    ClusterNodesList,
    /// Drain a cluster host (`vn cluster nodes drain`; audited).
    ClusterNodesDrain {
        /// Target host id.
        host_id: vn_types::HostId,
    },
    /// Permanently revoke a cluster host (`vn cluster nodes revoke`; audited).
    ClusterNodesRevoke {
        /// Target host id.
        host_id: vn_types::HostId,
    },
    /// Register an off-site relay (`vn cluster relays add`; audited).
    ClusterRelaysAdd(crate::backend::ClusterRelayAddRequest),
    /// Add a Raft voter (`vn cluster voters add`; audited).
    ClusterVotersAdd(crate::backend::ClusterVoterRequest),
    /// Remove a Raft voter (`vn cluster voters remove`; audited).
    ClusterVotersRemove(crate::backend::ClusterVoterRequest),
}

impl Command {
    /// The command name.
    pub const fn name(&self) -> &'static str {
        match self {
            Command::Status => "status",
            Command::Top { .. } => "top",
            Command::Sessions { .. } => "sessions",
            Command::Kick { .. } => "kick",
            Command::Leases { .. } => "leases",
            Command::Partitions => "partitions",
            Command::Reload { .. } => "reload",
            Command::Backup(_) => "backup",
            Command::ClusterEnroll(_) => "cluster.enroll",
            Command::ClusterNodesList => "cluster.nodes.list",
            Command::ClusterNodesDrain { .. } => "cluster.nodes.drain",
            Command::ClusterNodesRevoke { .. } => "cluster.nodes.revoke",
            Command::ClusterRelaysAdd(_) => "cluster.relays.add",
            Command::ClusterVotersAdd(_) => "cluster.voters.add",
            Command::ClusterVotersRemove(_) => "cluster.voters.remove",
        }
    }

    /// True if the command changes state (audited).
    pub const fn is_mutating(&self) -> bool {
        matches!(
            self,
            Command::Kick { .. }
                | Command::Reload { .. }
                | Command::Backup(_)
                | Command::ClusterEnroll(_)
                | Command::ClusterNodesDrain { .. }
                | Command::ClusterNodesRevoke { .. }
                | Command::ClusterRelaysAdd(_)
                | Command::ClusterVotersAdd(_)
                | Command::ClusterVotersRemove(_)
        )
    }
}

/// Error codes on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The peer is not authorised (peer credentials).
    Unauthorized,
    /// Too many connections.
    Busy,
    /// Malformed line (JSON, size, depth, fields).
    BadRequest,
    /// Unsupported protocol version.
    BadVersion,
    /// Unknown command.
    UnknownCommand,
    /// Invalid arguments.
    BadArgs,
    /// The target does not exist.
    NotFound,
    /// The backend could not answer in time.
    Timeout,
    /// The backend failed.
    Internal,
    /// The command exists but is not available yet.
    Unsupported,
}

/// An error on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireError {
    /// Machine code.
    pub code: ErrorCode,
    /// Human message (no secrets, no IPs).
    pub message: String,
}

/// A response line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    /// Protocol version.
    pub v: u8,
    /// The request's id (0 if the request could not be parsed).
    pub id: u64,
    /// Success flag.
    pub ok: bool,
    /// Result on success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error on failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<WireError>,
}

impl Response {
    /// A success.
    pub fn ok(id: u64, result: Value) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    /// A failure.
    pub fn err(id: u64, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            ok: false,
            result: None,
            error: Some(WireError {
                code,
                message: message.into(),
            }),
        }
    }

    /// Serialises to one line (no trailing newline).
    pub fn to_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            String::from("{\"v\":1,\"id\":0,\"ok\":false,\"error\":{\"code\":\"internal\",\"message\":\"encode\"}}")
        })
    }
}

/// Why a request line was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ParseError {
    /// Wire code.
    pub code: ErrorCode,
    /// The request id if it could be read.
    pub id: u64,
    /// Message.
    pub message: String,
}

fn perr(code: ErrorCode, id: u64, message: impl Into<String>) -> ParseError {
    ParseError {
        code,
        id,
        message: message.into(),
    }
}

/// True if `s`'s JSON nesting never exceeds `max` (strings and escapes are skipped). Linear, no allocation.
pub fn depth_within(s: &str, max: usize) -> bool {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for b in s.bytes() {
        if in_str {
            match (escaped, b) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max {
                    return false;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitArgs {
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KickArgs {
    session: u64,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseArgs {
    #[serde(default)]
    cell: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReloadArgs {
    #[serde(default)]
    resource: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostIdArgs {
    host_id: String,
}

fn args<T: for<'de> Deserialize<'de>>(id: u64, v: Value) -> Result<T, ParseError> {
    let v = if v.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        v
    };
    if !v.is_object() {
        return Err(perr(ErrorCode::BadArgs, id, "args must be an object"));
    }
    serde_json::from_value(v).map_err(|e| perr(ErrorCode::BadArgs, id, format!("bad args: {e}")))
}

fn limit(id: u64, l: Option<u32>) -> Result<u32, ParseError> {
    match l {
        None => Ok(DEFAULT_LIMIT),
        Some(0) => Err(perr(ErrorCode::BadArgs, id, "limit must be ≥1")),
        Some(n) if n > MAX_LIMIT => Err(perr(ErrorCode::BadArgs, id, "limit too large")),
        Some(n) => Ok(n),
    }
}

/// Parses and validates one request line (without its newline).
pub fn parse_request(line: &str) -> Result<(u64, Command), ParseError> {
    if line.len() > MAX_REQUEST_LINE {
        return Err(perr(ErrorCode::BadRequest, 0, "request line too long"));
    }
    if !depth_within(line, MAX_DEPTH) {
        return Err(perr(ErrorCode::BadRequest, 0, "request nested too deeply"));
    }
    let req: Request = serde_json::from_str(line)
        .map_err(|e| perr(ErrorCode::BadRequest, 0, format!("malformed request: {e}")))?;
    let id = req.id;
    let prev = PROTOCOL_VERSION.saturating_sub(1).max(1);
    if req.v != PROTOCOL_VERSION && req.v != prev {
        return Err(perr(
            ErrorCode::BadVersion,
            id,
            "unsupported protocol version",
        ));
    }
    let cmd = match req.cmd.as_str() {
        "status" => {
            args::<NoArgs>(id, req.args)?;
            Command::Status
        }
        "top" => Command::Top {
            limit: limit(id, args::<LimitArgs>(id, req.args)?.limit)?,
        },
        "sessions" => Command::Sessions {
            limit: limit(id, args::<LimitArgs>(id, req.args)?.limit)?,
        },
        "kick" => {
            let a: KickArgs = args(id, req.args)?;
            let session = vn_types::SessionId::new(a.session)
                .map_err(|_| perr(ErrorCode::BadArgs, id, "session must be 1..2^53"))?;
            if let Some(r) = &a.reason
                && (r.len() > MAX_REASON || r.chars().any(char::is_control))
            {
                return Err(perr(
                    ErrorCode::BadArgs,
                    id,
                    "reason must be ≤256 bytes without control characters",
                ));
            }
            Command::Kick {
                session,
                reason: a.reason,
            }
        }
        "leases" => Command::Leases {
            cell: args::<LeaseArgs>(id, req.args)?
                .cell
                .map(vn_types::CellId::new),
        },
        "partitions" => {
            args::<NoArgs>(id, req.args)?;
            Command::Partitions
        }
        "reload" => {
            let a: ReloadArgs = args(id, req.args)?;
            let resource = match a.resource {
                None => None,
                Some(r) => Some(vn_types::ResourceId::new(&r).map_err(|_| {
                    perr(ErrorCode::BadArgs, id, "resource must be a resource name")
                })?),
            };
            Command::Reload { resource }
        }
        "backup" => Command::Backup(args::<crate::backend::BackupRequest>(id, req.args)?),
        "cluster.enroll" => {
            let a: crate::backend::ClusterEnrollRequest = args(id, req.args)?;
            if a.roles.is_empty() || a.roles.len() > 16 {
                return Err(perr(
                    ErrorCode::BadArgs,
                    id,
                    "roles must be non-empty (≤16)",
                ));
            }
            if let Some(ttl) = a.ttl_secs
                && (ttl == 0 || ttl > 900)
            {
                return Err(perr(ErrorCode::BadArgs, id, "ttl_secs must be in 1..=900"));
            }
            Command::ClusterEnroll(a)
        }
        "cluster.nodes.list" => {
            args::<NoArgs>(id, req.args)?;
            Command::ClusterNodesList
        }
        "cluster.nodes.drain" => {
            let a: HostIdArgs = args(id, req.args)?;
            let host_id: vn_types::HostId = a.host_id.parse().map_err(|_| {
                perr(
                    ErrorCode::BadArgs,
                    id,
                    "invalid host_id (expected 32 hex chars)",
                )
            })?;
            Command::ClusterNodesDrain { host_id }
        }
        "cluster.nodes.revoke" => {
            let a: HostIdArgs = args(id, req.args)?;
            let host_id: vn_types::HostId = a.host_id.parse().map_err(|_| {
                perr(
                    ErrorCode::BadArgs,
                    id,
                    "invalid host_id (expected 32 hex chars)",
                )
            })?;
            Command::ClusterNodesRevoke { host_id }
        }
        "cluster.relays.add" => {
            let a: crate::backend::ClusterRelayAddRequest = args(id, req.args)?;
            if a.endpoint.is_empty() || a.endpoint.len() > 256 {
                return Err(perr(ErrorCode::BadArgs, id, "invalid relay endpoint"));
            }
            if a.fingerprint_sha256.len() != 64
                || !a.fingerprint_sha256.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(perr(
                    ErrorCode::BadArgs,
                    id,
                    "fingerprint_sha256 must be 64 hex characters",
                ));
            }
            Command::ClusterRelaysAdd(a)
        }
        "cluster.voters.add" => {
            let a: crate::backend::ClusterVoterRequest = args(id, req.args)?;
            if a.group.is_empty() || a.group.len() > 64 || a.node == 0 {
                return Err(perr(ErrorCode::BadArgs, id, "invalid voter request"));
            }
            Command::ClusterVotersAdd(a)
        }
        "cluster.voters.remove" => {
            let a: crate::backend::ClusterVoterRequest = args(id, req.args)?;
            if a.group.is_empty() || a.group.len() > 64 || a.node == 0 {
                return Err(perr(ErrorCode::BadArgs, id, "invalid voter request"));
            }
            Command::ClusterVotersRemove(a)
        }
        _ => return Err(perr(ErrorCode::UnknownCommand, id, "unknown command")),
    };
    Ok((id, cmd))
}

/// Builds a request line (client side).
pub fn request_line(id: u64, cmd: &str, args: Value) -> String {
    let r = Request {
        v: PROTOCOL_VERSION,
        id,
        cmd: cmd.to_owned(),
        args,
    };
    serde_json::to_string(&r).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn parses_every_command() {
        assert_eq!(
            parse_request(r#"{"v":1,"id":1,"cmd":"status"}"#),
            Ok((1, Command::Status))
        );
        assert_eq!(
            parse_request(r#"{"v":1,"id":2,"cmd":"top","args":{"limit":5}}"#),
            Ok((2, Command::Top { limit: 5 }))
        );
        assert_eq!(
            parse_request(r#"{"v":1,"id":3,"cmd":"sessions"}"#),
            Ok((
                3,
                Command::Sessions {
                    limit: DEFAULT_LIMIT
                }
            ))
        );
        let (id, k) =
            parse_request(r#"{"v":1,"id":4,"cmd":"kick","args":{"session":9,"reason":"spam"}}"#)
                .unwrap();
        assert_eq!(id, 4);
        assert_eq!(
            k,
            Command::Kick {
                session: vn_types::SessionId::new(9).unwrap(),
                reason: Some("spam".into())
            }
        );
        assert!(k.is_mutating());
        let (_, r) =
            parse_request(r#"{"v":1,"id":8,"cmd":"reload","args":{"resource":"acme-app"}}"#)
                .unwrap();
        assert_eq!(
            r,
            Command::Reload {
                resource: Some(vn_types::ResourceId::new("acme-app").unwrap())
            }
        );
        assert!(r.is_mutating(), "reloads are audited");
        assert_eq!(
            parse_request(r#"{"v":1,"id":9,"cmd":"reload"}"#),
            Ok((9, Command::Reload { resource: None }))
        );
        assert_eq!(
            parse_request(r#"{"v":1,"id":10,"cmd":"reload","args":{"resource":"../x"}}"#)
                .unwrap_err()
                .code,
            ErrorCode::BadArgs
        );
        // `vn backup`'s request shape; audited; unknown fields refused.
        let (_, b) = parse_request(
            r#"{"v":1,"id":11,"cmd":"backup","args":{"secrets":false,"plugin_data":false,"plaintext":true}}"#,
        )
        .unwrap();
        assert_eq!(
            b,
            Command::Backup(crate::backend::BackupRequest {
                secrets: false,
                plugin_data: false,
                plaintext: true
            })
        );
        assert!(b.is_mutating(), "backups are audited");
        assert_eq!(
            parse_request(
                r#"{"v":1,"id":12,"cmd":"backup","args":{"plaintext":true,"to":"/tmp"}}"#
            )
            .unwrap_err()
            .code,
            ErrorCode::BadArgs
        );
        assert_eq!(
            parse_request(r#"{"v":1,"id":5,"cmd":"leases","args":{"cell":3}}"#),
            Ok((
                5,
                Command::Leases {
                    cell: Some(vn_types::CellId::new(3))
                }
            ))
        );
        assert_eq!(
            parse_request(r#"{"v":1,"id":6,"cmd":"partitions","args":{}}"#),
            Ok((6, Command::Partitions))
        );
        assert_eq!(
            request_line(7, "top", json!({"limit": 3})),
            r#"{"v":1,"id":7,"cmd":"top","args":{"limit":3}}"#
        );
    }

    #[test]
    fn refuses_bad_input() {
        let cases = [
            ("", ErrorCode::BadRequest),
            ("not json", ErrorCode::BadRequest),
            (
                r#"{"v":1,"id":1,"cmd":"status","extra":1}"#,
                ErrorCode::BadRequest,
            ),
            (r#"{"v":9,"id":1,"cmd":"status"}"#, ErrorCode::BadVersion),
            (
                r#"{"v":1,"id":1,"cmd":"rm -rf"}"#,
                ErrorCode::UnknownCommand,
            ),
            (
                r#"{"v":1,"id":1,"cmd":"status","args":{"x":1}}"#,
                ErrorCode::BadArgs,
            ),
            (
                r#"{"v":1,"id":1,"cmd":"status","args":[1]}"#,
                ErrorCode::BadArgs,
            ),
            (
                r#"{"v":1,"id":1,"cmd":"kick","args":{"session":0}}"#,
                ErrorCode::BadArgs,
            ),
            (
                r#"{"v":1,"id":1,"cmd":"kick","args":{"session":9007199254740992}}"#,
                ErrorCode::BadArgs,
            ),
            (
                r#"{"v":1,"id":1,"cmd":"kick","args":{"session":-1}}"#,
                ErrorCode::BadArgs,
            ),
            (
                r#"{"v":1,"id":1,"cmd":"kick","args":{"session":1,"reason":"a\u0007"}}"#,
                ErrorCode::BadArgs,
            ),
            (
                r#"{"v":1,"id":1,"cmd":"top","args":{"limit":0}}"#,
                ErrorCode::BadArgs,
            ),
            (
                r#"{"v":1,"id":1,"cmd":"top","args":{"limit":10001}}"#,
                ErrorCode::BadArgs,
            ),
        ];
        for (line, code) in cases {
            assert_eq!(parse_request(line).map_err(|e| e.code), Err(code), "{line}");
        }
        let deep = format!(
            r#"{{"v":1,"id":1,"cmd":"status","args":{}{}}}"#,
            "[".repeat(70),
            "]".repeat(70)
        );
        assert_eq!(
            parse_request(&deep).map_err(|e| e.code),
            Err(ErrorCode::BadRequest)
        );
        let long = format!(
            r#"{{"v":1,"id":1,"cmd":"{}"}}"#,
            "a".repeat(MAX_REQUEST_LINE)
        );
        assert_eq!(
            parse_request(&long).map_err(|e| e.code),
            Err(ErrorCode::BadRequest)
        );
    }

    #[test]
    fn depth_scanner_ignores_strings() {
        assert!(depth_within(r#"{"a":"[[[[[[[[[[[["}"#, 1));
        assert!(depth_within(r#"{"a":"\"[[["}"#, 1));
        assert!(!depth_within("[[[", 2));
        assert!(depth_within("[[]]", 2));
    }

    #[test]
    fn responses_round_trip() {
        let r = Response::err(3, ErrorCode::NotFound, "no such session");
        let back: Response = serde_json::from_str(&r.to_line()).unwrap();
        assert_eq!(back, r);
        let ok = Response::ok(4, json!({"kicked": true}));
        assert_eq!(
            ok.to_line(),
            r#"{"v":1,"id":4,"ok":true,"result":{"kicked":true}}"#
        );
    }

    proptest! {
        #[test]
        fn prop_parser_total(s in "\\PC{0,400}") {
            let _ = parse_request(&s);
        }

        #[test]
        fn prop_parser_total_jsonish(s in r#"[\{\}\[\]":,0-9a-z ]{0,300}"#) {
            let _ = parse_request(&s);
        }
    }
}
