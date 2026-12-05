// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn cluster`: multi-host enrollment, node listing/drain/revocation, off-site relays and Raft voters
//! (ADR-0014 §D2–§D3; M3 WP-1/WP-2/WP-3).

use std::path::Path;

use vn_mgmt::backend::{ClusterEnrollRequest, ClusterRelayAddRequest, ClusterVoterRequest};

use crate::admin;

/// Output mode for `vn cluster` subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    Text,
    Json,
}

#[cfg(unix)]
fn connect(data_dir: Option<&Path>) -> Result<vn_mgmt::MgmtClient, String> {
    let env_sock = std::env::var("VN_MGMT_SOCKET").ok();
    let env_dir = std::env::var("VN_DATA_DIR").ok();
    let sock = admin::socket_path(None, env_sock.as_deref(), data_dir, env_dir.as_deref());
    vn_mgmt::MgmtClient::connect(&sock, admin::IO_TIMEOUT)
        .map_err(|e| format!("connect {}: {e}", sock.display()))
}

#[cfg(not(unix))]
fn connect(_data_dir: Option<&Path>) -> Result<vn_mgmt::MgmtClient, String> {
    Err("vn cluster requires a Unix management socket".to_owned())
}

/// `vn cluster enroll --roles ... [--host-key <sha256>] [--ttl-secs N] [--out <file>]`.
#[cfg(unix)]
pub fn enroll(
    data_dir: Option<&Path>,
    roles: Vec<String>,
    host_key: Option<String>,
    ttl_secs: Option<u64>,
    out_file: Option<&Path>,
    mode: OutputMode,
) -> Result<String, String> {
    if roles.is_empty() {
        return Err("at least one role must be passed with --roles".to_owned());
    }
    let mut client = connect(data_dir)?;
    let req = ClusterEnrollRequest {
        roles,
        host_key,
        ttl_secs,
    };
    let res = client
        .cluster_enroll(&req)
        .map_err(|e| format!("cluster.enroll failed: {e}"))?;
    if let Some(path) = out_file {
        write_secret_file(path, &res.join_bundle)?;
    }
    match mode {
        OutputMode::Json => serde_json::to_string_pretty(&res).map_err(|e| e.to_string()),
        OutputMode::Text => {
            if let Some(path) = out_file {
                Ok(format!(
                    "join bundle written (mode 0600) to {}\ntoken_id:   {}\nagent_node: {}\nroles:      {}\nexpires_ms: {}",
                    path.display(),
                    res.token_id,
                    res.agent_node,
                    res.roles.join(","),
                    res.expires_ms,
                ))
            } else {
                Ok(format!(
                    "{}\n# token_id={} agent_node={} roles={} expires_ms={}",
                    res.join_bundle,
                    res.token_id,
                    res.agent_node,
                    res.roles.join(","),
                    res.expires_ms,
                ))
            }
        }
    }
}

#[cfg(unix)]
fn write_secret_file(path: &Path, contents: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    f.write_all(contents.as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// `vn cluster nodes list`.
#[cfg(unix)]
pub fn nodes_list(data_dir: Option<&Path>, mode: OutputMode) -> Result<String, String> {
    let mut client = connect(data_dir)?;
    let rep = client
        .cluster_nodes_list()
        .map_err(|e| format!("cluster.nodes.list failed: {e}"))?;
    match mode {
        OutputMode::Json => serde_json::to_string_pretty(&rep).map_err(|e| e.to_string()),
        OutputMode::Text => {
            let mut out = format!(
                "world={} deployment_gen={} membership_v={}\n",
                rep.world, rep.deployment_gen, rep.membership_version
            );
            if rep.hosts.is_empty() {
                out.push_str("(no registered hosts)");
                return Ok(out);
            }
            out.push_str("HOST_ID                           DOMAIN          STATE          AGENT  CHILDREN  ROLES\n");
            for h in &rep.hosts {
                out.push_str(&format!(
                    "{:<34}{:<16}{:<15}{:<7}{:<10}{}\n",
                    h.host_id,
                    h.failure_domain,
                    h.state,
                    h.agent_node,
                    h.live_children,
                    h.roles.join(","),
                ));
            }
            Ok(out.trim_end().to_owned())
        }
    }
}

/// `vn cluster nodes drain <host-id>`.
#[cfg(unix)]
pub fn nodes_drain(
    data_dir: Option<&Path>,
    host_id: &str,
    mode: OutputMode,
) -> Result<String, String> {
    let parsed: vn_types::HostId = host_id
        .parse()
        .map_err(|_| format!("invalid host_id `{host_id}` (expected 32 hex chars)"))?;
    let mut client = connect(data_dir)?;
    let res = client
        .cluster_nodes_drain(parsed)
        .map_err(|e| format!("cluster.nodes.drain failed: {e}"))?;
    match mode {
        OutputMode::Json => serde_json::to_string_pretty(&res).map_err(|e| e.to_string()),
        OutputMode::Text => Ok(format!("host {} -> {}", res.host_id, res.state)),
    }
}

/// `vn cluster nodes revoke <host-id>`.
#[cfg(unix)]
pub fn nodes_revoke(
    data_dir: Option<&Path>,
    host_id: &str,
    mode: OutputMode,
) -> Result<String, String> {
    let parsed: vn_types::HostId = host_id
        .parse()
        .map_err(|_| format!("invalid host_id `{host_id}` (expected 32 hex chars)"))?;
    let mut client = connect(data_dir)?;
    let res = client
        .cluster_nodes_revoke(parsed)
        .map_err(|e| format!("cluster.nodes.revoke failed: {e}"))?;
    match mode {
        OutputMode::Json => serde_json::to_string_pretty(&res).map_err(|e| e.to_string()),
        OutputMode::Text => Ok(format!(
            "host {} -> {} (deny-listed {} node(s))",
            res.host_id,
            res.state,
            res.denied_nodes.len()
        )),
    }
}

/// `vn cluster relays add <endpoint> --fingerprint <sha256> [--region <tag>]`.
#[cfg(unix)]
pub fn relays_add(
    data_dir: Option<&Path>,
    endpoint: String,
    fingerprint_sha256: String,
    region: Option<String>,
    mode: OutputMode,
) -> Result<String, String> {
    let mut client = connect(data_dir)?;
    let req = ClusterRelayAddRequest {
        endpoint,
        fingerprint_sha256,
        region,
    };
    let res = client
        .cluster_relays_add(&req)
        .map_err(|e| format!("cluster.relays.add failed: {e}"))?;
    match mode {
        OutputMode::Json => serde_json::to_string_pretty(&res).map_err(|e| e.to_string()),
        OutputMode::Text => Ok(format!(
            "relay {} ({}) added={}",
            res.relay_id, res.endpoint, res.added
        )),
    }
}

/// `vn cluster voters add|remove <node> [--group cm|store:N]`.
#[cfg(unix)]
pub fn voters(
    data_dir: Option<&Path>,
    add: bool,
    group: String,
    node_str: &str,
    mode: OutputMode,
) -> Result<String, String> {
    let node: u32 = node_str
        .parse()
        .map_err(|_| format!("invalid voter node id `{node_str}` (expected u32)"))?;
    let mut client = connect(data_dir)?;
    let req = ClusterVoterRequest { group, node };
    let res = if add {
        client
            .cluster_voters_add(&req)
            .map_err(|e| format!("cluster.voters.add failed: {e}"))?
    } else {
        client
            .cluster_voters_remove(&req)
            .map_err(|e| format!("cluster.voters.remove failed: {e}"))?
    };
    match mode {
        OutputMode::Json => serde_json::to_string_pretty(&res).map_err(|e| e.to_string()),
        OutputMode::Text => Ok(format!("group={} voters={:?}", res.group, res.voters)),
    }
}
