// SPDX-License-Identifier: MIT OR Apache-2.0
//! A blocking client for `vn admin` (contracts rev 3 §4.1 `vn` subcommand `admin` incl. `top`; §5.18).
//!
//! The client trusts the server as little as the server trusts it: response lines are bounded
//! ([`MAX_RESPONSE_LINE`]), must echo the request id and must parse strictly.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::backend::{
    ClusterEnrollOutcome, ClusterEnrollRequest, ClusterHostOpOutcome, ClusterNodesReport,
    ClusterRelayAddRequest, ClusterRelayOutcome, ClusterVoterOutcome, ClusterVoterRequest,
    KickOutcome, LeaseReport, PartitionReport, SessionInfo, StatusReport, TopReport,
};
use crate::proto::{MAX_RESPONSE_LINE, Response, WireError, request_line};

/// A client error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// Socket I/O.
    #[error("management socket: {0}")]
    Io(#[from] io::Error),
    /// The server's reply is malformed or does not match the request.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The server answered with an error.
    #[error("{}: {}", serde_json::to_string(&.0.code).unwrap_or_default(), .0.message)]
    Remote(WireError),
}

/// A connected `vn admin` client.
#[derive(Debug)]
pub struct MgmtClient {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    next_id: u64,
}

impl MgmtClient {
    /// Connects with read/write timeouts.
    pub fn connect(path: &Path, timeout: Duration) -> Result<Self, ClientError> {
        let s = UnixStream::connect(path)?;
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        Ok(Self {
            reader: BufReader::new(s.try_clone()?),
            writer: s,
            next_id: 1,
        })
    }

    /// Reads one bounded response line.
    fn read_response(&mut self) -> Result<Response, ClientError> {
        let mut buf = Vec::new();
        let limit = u64::try_from(MAX_RESPONSE_LINE)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let n = (&mut self.reader).take(limit).read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Err(ClientError::Protocol("connection closed".into()));
        }
        if buf.last() != Some(&b'\n') {
            return Err(ClientError::Protocol(
                "response too long or truncated".into(),
            ));
        }
        buf.pop();
        serde_json::from_slice(&buf)
            .map_err(|e| ClientError::Protocol(format!("bad response: {e}")))
    }

    /// Sends a raw command and returns its result value.
    pub fn call(&mut self, cmd: &str, args: Value) -> Result<Value, ClientError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let mut line = request_line(id, cmd, args);
        line.push('\n');
        self.writer.write_all(line.as_bytes())?;
        self.writer.flush()?;
        let resp = self.read_response()?;
        if !resp.ok {
            return Err(match resp.error {
                Some(e) => ClientError::Remote(e),
                None => ClientError::Protocol("error without detail".into()),
            });
        }
        // Errors sent before the request was read (unauthorized, busy) carry id 0 and were handled above.
        if resp.id != id {
            return Err(ClientError::Protocol("response id mismatch".into()));
        }
        resp.result
            .ok_or_else(|| ClientError::Protocol("result missing".into()))
    }

    fn typed<T: DeserializeOwned>(&mut self, cmd: &str, args: Value) -> Result<T, ClientError> {
        let v = self.call(cmd, args)?;
        serde_json::from_value(v)
            .map_err(|e| ClientError::Protocol(format!("bad {cmd} result: {e}")))
    }

    /// `vn admin status`.
    pub fn status(&mut self) -> Result<StatusReport, ClientError> {
        self.typed("status", Value::Null)
    }
    /// `vn admin top`.
    pub fn top(&mut self, limit: u32) -> Result<TopReport, ClientError> {
        self.typed("top", json!({ "limit": limit }))
    }
    /// `vn admin sessions`.
    pub fn sessions(&mut self, limit: u32) -> Result<Vec<SessionInfo>, ClientError> {
        self.typed("sessions", json!({ "limit": limit }))
    }
    /// `vn admin kick`.
    pub fn kick(&mut self, session: u64, reason: Option<&str>) -> Result<KickOutcome, ClientError> {
        self.typed("kick", json!({ "session": session, "reason": reason }))
    }
    /// `vn admin leases`.
    pub fn leases(&mut self, cell: Option<u32>) -> Result<LeaseReport, ClientError> {
        self.typed("leases", json!({ "cell": cell }))
    }
    /// `vn admin partitions`.
    pub fn partitions(&mut self) -> Result<PartitionReport, ClientError> {
        self.typed("partitions", Value::Null)
    }
    /// `vn cluster enroll`.
    pub fn cluster_enroll(
        &mut self,
        req: &ClusterEnrollRequest,
    ) -> Result<ClusterEnrollOutcome, ClientError> {
        let v = serde_json::to_value(req)
            .map_err(|e| ClientError::Protocol(format!("encode enroll args: {e}")))?;
        self.typed("cluster.enroll", v)
    }
    /// `vn cluster nodes list`.
    pub fn cluster_nodes_list(&mut self) -> Result<ClusterNodesReport, ClientError> {
        self.typed("cluster.nodes.list", Value::Null)
    }
    /// `vn cluster nodes drain`.
    pub fn cluster_nodes_drain(
        &mut self,
        host_id: vn_types::HostId,
    ) -> Result<ClusterHostOpOutcome, ClientError> {
        self.typed(
            "cluster.nodes.drain",
            json!({ "host_id": host_id.to_string() }),
        )
    }
    /// `vn cluster nodes revoke`.
    pub fn cluster_nodes_revoke(
        &mut self,
        host_id: vn_types::HostId,
    ) -> Result<ClusterHostOpOutcome, ClientError> {
        self.typed(
            "cluster.nodes.revoke",
            json!({ "host_id": host_id.to_string() }),
        )
    }
    /// `vn cluster relays add`.
    pub fn cluster_relays_add(
        &mut self,
        req: &ClusterRelayAddRequest,
    ) -> Result<ClusterRelayOutcome, ClientError> {
        let v = serde_json::to_value(req)
            .map_err(|e| ClientError::Protocol(format!("encode relay args: {e}")))?;
        self.typed("cluster.relays.add", v)
    }
    /// `vn cluster voters add`.
    pub fn cluster_voters_add(
        &mut self,
        req: &ClusterVoterRequest,
    ) -> Result<ClusterVoterOutcome, ClientError> {
        let v = serde_json::to_value(req)
            .map_err(|e| ClientError::Protocol(format!("encode voter args: {e}")))?;
        self.typed("cluster.voters.add", v)
    }
    /// `vn cluster voters remove`.
    pub fn cluster_voters_remove(
        &mut self,
        req: &ClusterVoterRequest,
    ) -> Result<ClusterVoterOutcome, ClientError> {
        let v = serde_json::to_value(req)
            .map_err(|e| ClientError::Protocol(format!("encode voter args: {e}")))?;
        self.typed("cluster.voters.remove", v)
    }
}
