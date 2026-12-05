// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bus-backed OpenRaft `RaftNetworkV2` transport (M3 WP-2; contracts B6).
//!
//! Shared by both `vn-store` (`RaftGroupKind::StorePartition`) and `vn-cell-manager`
//! (`RaftGroupKind::ConsensusLog`). Carries `AppendEntries`, `Vote` (on the prioritised Control plane so elections
//! never queue behind bulk replication) and 4 MiB SHA-256-verified snapshot chunks over `vn-bus` mTLS links.

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use openraft::error::{RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{RPCOption, RaftNetworkFactory, v2::RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendError, AppendResult, SnapshotResponse, VoteRequest, VoteResponse,
};
use openraft::storage::RaftStateMachine;
use openraft::type_config::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, VoteOf};
use openraft::{Raft, RaftTypeConfig};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use vn_bus::msg::{
    BusErrorCode, BusMessage, RAFT_APPEND_MAX, RAFT_CONTROL_MAX, RAFT_SNAPSHOT_CHUNK_MAX,
    RaftAppendEntries, RaftAppendReply, RaftGroupKind, RaftSnapshotAck, RaftSnapshotChunk,
    RaftVote, RaftVoteReply,
};
use vn_bus::{Bus, Inbound, SendMeta};
use vn_types::codec::{BoundedBytes, BoundedString};
use vn_types::{NodeId, Tick};

/// Default per-RPC timeout on Raft bus messages.
pub const DEFAULT_RAFT_RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum assembled snapshot size accepted by [`RaftBusDispatcher`] (256 MiB `[INVENTED]`).
pub const MAX_ASSEMBLED_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
/// Maximum concurrent in-flight snapshot assemblies per dispatcher.
pub const MAX_INFLIGHT_SNAPSHOTS: usize = 16;

/// Serializable wire mirror of OpenRaft 0.10's [`AppendResult`].
#[derive(Serialize, serde::Deserialize)]
enum WireAppendResult<L, V> {
    Success(Option<L>),
    Conflict { log_id: L },
    HigherVote(V),
}

impl<C: RaftTypeConfig> From<AppendResult<C>> for WireAppendResult<LogIdOf<C>, VoteOf<C>> {
    fn from(r: AppendResult<C>) -> Self {
        match r {
            Ok(matched) => Self::Success(matched),
            Err(AppendError::Conflict { log_id, .. }) => Self::Conflict { log_id },
            Err(AppendError::HigherVote(v)) => Self::HigherVote(v),
        }
    }
}

impl<C: RaftTypeConfig> From<WireAppendResult<LogIdOf<C>, VoteOf<C>>> for AppendResult<C> {
    fn from(w: WireAppendResult<LogIdOf<C>, VoteOf<C>>) -> Self {
        match w {
            WireAppendResult::Success(matched) => Ok(matched),
            WireAppendResult::Conflict { log_id } => {
                Err(AppendError::Conflict { log_id, hint: None })
            }
            WireAppendResult::HigherVote(v) => Err(AppendError::HigherVote(v)),
        }
    }
}

#[derive(Serialize, serde::Deserialize)]
struct SnapshotHeaderEnvelope<V, M> {
    vote: V,
    meta: M,
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Factory creating [`BusRaftClient`] instances over a shared [`Bus`].
#[derive(Debug, Clone)]
pub struct BusRaftNetworkFactory {
    bus: Bus,
    group_kind: RaftGroupKind,
    group_id: u32,
    rpc_timeout: Duration,
    chunk_size: usize,
}

impl BusRaftNetworkFactory {
    /// Creates a bus-backed Raft network factory for `(group_kind, group_id)`.
    pub fn new(bus: Bus, group_kind: RaftGroupKind, group_id: u32) -> Self {
        Self {
            bus,
            group_kind,
            group_id,
            rpc_timeout: DEFAULT_RAFT_RPC_TIMEOUT,
            chunk_size: RAFT_SNAPSHOT_CHUNK_MAX,
        }
    }

    /// Overrides the per-RPC timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.rpc_timeout = timeout;
        self
    }

    /// Overrides the snapshot chunk size (clamped to `1..=RAFT_SNAPSHOT_CHUNK_MAX`).
    pub fn with_chunk_size(mut self, bytes: usize) -> Self {
        self.chunk_size = bytes.clamp(1, RAFT_SNAPSHOT_CHUNK_MAX);
        self
    }
}

/// One peer-targeted OpenRaft v2 network client over [`Bus`].
#[derive(Debug, Clone)]
pub struct BusRaftClient {
    bus: Bus,
    group_kind: RaftGroupKind,
    group_id: u32,
    target: NodeId,
    rpc_timeout: Duration,
    chunk_size: usize,
}

impl<C> RaftNetworkFactory<C> for BusRaftNetworkFactory
where
    C: RaftTypeConfig<NodeId = u64>,
    AppendEntriesRequest<C>: Serialize + DeserializeOwned,
    LogIdOf<C>: Serialize + DeserializeOwned,
    VoteOf<C>: Serialize + DeserializeOwned,
    VoteRequest<C>: Serialize + DeserializeOwned,
    VoteResponse<C>: Serialize + DeserializeOwned,
    SnapshotMetaOf<C>: Serialize + DeserializeOwned,
    SnapshotResponse<C>: Serialize + DeserializeOwned,
{
    type Network = BusRaftClient;

    async fn new_client(&mut self, target: C::NodeId, _node: &C::Node) -> Self::Network {
        let node = u32::try_from(target).unwrap_or(0);
        BusRaftClient {
            bus: self.bus.clone(),
            group_kind: self.group_kind,
            group_id: self.group_id,
            target: NodeId::new(node),
            rpc_timeout: self.rpc_timeout,
            chunk_size: self.chunk_size,
        }
    }
}

impl<C> RaftNetworkV2<C> for BusRaftClient
where
    C: RaftTypeConfig<NodeId = u64>,
    AppendEntriesRequest<C>: Serialize + DeserializeOwned,
    LogIdOf<C>: Serialize + DeserializeOwned,
    VoteOf<C>: Serialize + DeserializeOwned,
    VoteRequest<C>: Serialize + DeserializeOwned,
    VoteResponse<C>: Serialize + DeserializeOwned,
    SnapshotMetaOf<C>: Serialize + DeserializeOwned,
    SnapshotResponse<C>: Serialize + DeserializeOwned,
{
    type SnapshotData = Vec<u8>;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<C>,
        option: RPCOption,
    ) -> Result<AppendResult<C>, RPCError<C>> {
        let link = self.bus.link_to(self.target).ok_or_else(|| {
            RPCError::Unreachable(Unreachable::from_string(format!(
                "no bus link to raft peer {}",
                self.target
            )))
        })?;
        let raw = postcard::to_allocvec(&rpc).map_err(|e| {
            RPCError::Unreachable(Unreachable::from_string(format!("encode append: {e}")))
        })?;
        let payload = BoundedBytes::<RAFT_APPEND_MAX>::try_from(raw).map_err(|_| {
            RPCError::Unreachable(Unreachable::from_string(
                "AppendEntries exceeds bus frame cap",
            ))
        })?;
        let msg = RaftAppendEntries {
            group_kind: self.group_kind,
            group_id: self.group_id,
            payload,
        };
        let timeout = option
            .hard_ttl()
            .min(self.rpc_timeout)
            .max(Duration::from_millis(50));
        let reply = link
            .request(&msg, SendMeta::at(Tick::ZERO), timeout)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::from_string(e.to_string())))?;
        let wire: WireAppendResult<LogIdOf<C>, VoteOf<C>> =
            postcard::from_bytes(reply.payload.as_slice()).map_err(|e| {
                RPCError::Unreachable(Unreachable::from_string(format!(
                    "decode append reply: {e}"
                )))
            })?;
        Ok(wire.into())
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<C>,
        option: RPCOption,
    ) -> Result<VoteResponse<C>, RPCError<C>> {
        let link = self.bus.link_to(self.target).ok_or_else(|| {
            RPCError::Unreachable(Unreachable::from_string(format!(
                "no bus link to raft peer {}",
                self.target
            )))
        })?;
        let raw = postcard::to_allocvec(&rpc).map_err(|e| {
            RPCError::Unreachable(Unreachable::from_string(format!("encode vote: {e}")))
        })?;
        let payload = BoundedBytes::<RAFT_CONTROL_MAX>::try_from(raw).map_err(|_| {
            RPCError::Unreachable(Unreachable::from_string("VoteRequest exceeds cap"))
        })?;
        let msg = RaftVote {
            group_kind: self.group_kind,
            group_id: self.group_id,
            payload,
        };
        let timeout = option
            .hard_ttl()
            .min(self.rpc_timeout)
            .max(Duration::from_millis(50));
        let reply = link
            .request(&msg, SendMeta::at(Tick::ZERO), timeout)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::from_string(e.to_string())))?;
        postcard::from_bytes(reply.payload.as_slice()).map_err(|e| {
            RPCError::Unreachable(Unreachable::from_string(format!("decode vote reply: {e}")))
        })
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<C>,
        snapshot: SnapshotOf<C, Self::SnapshotData>,
        cancel: impl Future<Output = ReplicationClosed> + openraft::OptionalSend + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<C>, StreamingError<C>> {
        let link = self.bus.link_to(self.target).ok_or_else(|| {
            StreamingError::Unreachable(Unreachable::from_string(format!(
                "no bus link to raft peer {}",
                self.target
            )))
        })?;

        let env = SnapshotHeaderEnvelope {
            vote,
            meta: snapshot.meta,
        };
        let meta_raw = postcard::to_allocvec(&env).map_err(|e| {
            StreamingError::Unreachable(Unreachable::from_string(format!("encode snap meta: {e}")))
        })?;
        // Deterministic unique snapshot id derived from SHA-256(meta_raw)[..16].
        let meta_hash = sha256_bytes(&meta_raw);
        let mut id_hex = String::with_capacity(32);
        for &b in meta_hash.get(..16).unwrap_or(&[]) {
            id_hex.push_str(&format!("{b:02x}"));
        }
        let snap_id = BoundedString::<64>::try_from(id_hex).map_err(|_| {
            StreamingError::Unreachable(Unreachable::from_string("bad snapshot id"))
        })?;
        let meta_first = BoundedBytes::<RAFT_CONTROL_MAX>::try_from(meta_raw).map_err(|_| {
            StreamingError::Unreachable(Unreachable::from_string("snapshot meta exceeds cap"))
        })?;

        let data = snapshot.snapshot;
        let total_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let timeout = option
            .hard_ttl()
            .max(self.rpc_timeout)
            .min(Duration::from_secs(60));

        let mut cancel = Box::pin(cancel);
        let mut offset: usize = 0;
        let mut first = true;

        loop {
            let end = offset.saturating_add(self.chunk_size).min(data.len());
            let slice = data.get(offset..end).unwrap_or(&[]);
            let done = end >= data.len();
            let chunk_sha256 = sha256_bytes(slice);
            let meta_payload = if first {
                first = false;
                meta_first.clone()
            } else {
                BoundedBytes::default()
            };
            let chunk_data = BoundedBytes::<RAFT_SNAPSHOT_CHUNK_MAX>::try_from(slice.to_vec())
                .map_err(|_| {
                    StreamingError::Unreachable(Unreachable::from_string("chunk too large"))
                })?;

            let req = RaftSnapshotChunk {
                group_kind: self.group_kind,
                group_id: self.group_id,
                snapshot_id: snap_id.clone(),
                meta_payload,
                offset: u64::try_from(offset).unwrap_or(u64::MAX),
                total_bytes,
                done,
                chunk_sha256,
                data: chunk_data,
            };

            let ack = tokio::select! {
                closed = &mut cancel => return Err(StreamingError::Closed(closed)),
                res = link.request(&req, SendMeta::at(Tick::ZERO), timeout) => {
                    res.map_err(|e| StreamingError::Unreachable(Unreachable::from_string(e.to_string())))?
                }
            };

            if !ack.accepted {
                return Err(StreamingError::Unreachable(Unreachable::from_string(
                    "peer rejected Raft snapshot chunk (SHA-256 or offset mismatch)",
                )));
            }
            if done {
                return postcard::from_bytes(ack.response_payload.as_slice()).map_err(|e| {
                    StreamingError::Unreachable(Unreachable::from_string(format!(
                        "decode snapshot response: {e}"
                    )))
                });
            }
            offset = end;
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Inbound bus dispatcher (handles AppendEntries, Vote, and SHA-256-verified streamed SnapshotChunk)
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SnapKey {
    peer: NodeId,
    group_id: u32,
    snapshot_id: String,
}

struct SnapBuffer<V, M> {
    vote: V,
    meta: M,
    total_bytes: usize,
    data: Vec<u8>,
}

/// Dispatches inbound `0x24xx` Raft bus RPCs to local OpenRaft groups (store partitions or ConsensusLog).
pub struct RaftBusDispatcher<C, SM>
where
    C: RaftTypeConfig<NodeId = u64>,
    SM: RaftStateMachine<C, SnapshotData = Vec<u8>>,
{
    group_kind: RaftGroupKind,
    groups: HashMap<u32, Raft<C, SM>>,
    inflight: HashMap<SnapKey, SnapBuffer<VoteOf<C>, SnapshotMetaOf<C>>>,
}

impl<C, SM> RaftBusDispatcher<C, SM>
where
    C: RaftTypeConfig<NodeId = u64>,
    SM: RaftStateMachine<C, SnapshotData = Vec<u8>>,
    AppendEntriesRequest<C>: Serialize + DeserializeOwned,
    LogIdOf<C>: Serialize + DeserializeOwned,
    VoteOf<C>: Serialize + DeserializeOwned,
    VoteRequest<C>: Serialize + DeserializeOwned,
    VoteResponse<C>: Serialize + DeserializeOwned,
    SnapshotMetaOf<C>: Serialize + DeserializeOwned,
    SnapshotResponse<C>: Serialize + DeserializeOwned,
{
    /// Creates an empty dispatcher for `group_kind`.
    pub fn new(group_kind: RaftGroupKind) -> Self {
        Self {
            group_kind,
            groups: HashMap::new(),
            inflight: HashMap::new(),
        }
    }

    /// Registers a local Raft group handle under `group_id`.
    pub fn register(&mut self, group_id: u32, raft: Raft<C, SM>) {
        self.groups.insert(group_id, raft);
    }

    /// Handles an inbound bus message if it belongs to this dispatcher's Raft family.
    ///
    /// Returns `true` if the message was consumed, `false` if it belongs to another subsystem.
    pub async fn handle(&mut self, mut inbound: Inbound) -> bool {
        match &inbound.message {
            BusMessage::RaftAppendEntries(req) if req.group_kind == self.group_kind => {
                let group_id = req.group_id;
                let Some(raft) = self.groups.get(&group_id).cloned() else {
                    let _ = inbound.respond_error(BusErrorCode::NoHandler, "unknown raft group");
                    return true;
                };
                let Ok(decoded) =
                    postcard::from_bytes::<AppendEntriesRequest<C>>(req.payload.as_slice())
                else {
                    let _ = inbound.respond_error(BusErrorCode::Refused, "bad append_entries");
                    return true;
                };
                match raft.append_entries(decoded).await {
                    Ok(resp) => {
                        let wire: WireAppendResult<LogIdOf<C>, VoteOf<C>> = resp.into();
                        if let Ok(raw) = postcard::to_allocvec(&wire)
                            && let Ok(payload) = BoundedBytes::<65_536>::try_from(raw)
                        {
                            let _ = inbound.respond(
                                &RaftAppendReply {
                                    group_kind: self.group_kind,
                                    group_id,
                                    payload,
                                },
                                SendMeta::at(Tick::ZERO),
                            );
                        }
                    }
                    Err(_) => {
                        let _ = inbound.respond_error(BusErrorCode::Busy, "raft unavailable");
                    }
                }
                true
            }
            BusMessage::RaftVote(req) if req.group_kind == self.group_kind => {
                let group_id = req.group_id;
                let Some(raft) = self.groups.get(&group_id).cloned() else {
                    let _ = inbound.respond_error(BusErrorCode::NoHandler, "unknown raft group");
                    return true;
                };
                let Ok(decoded) = postcard::from_bytes::<VoteRequest<C>>(req.payload.as_slice())
                else {
                    let _ = inbound.respond_error(BusErrorCode::Refused, "bad vote request");
                    return true;
                };
                match raft.vote(decoded).await {
                    Ok(resp) => {
                        if let Ok(raw) = postcard::to_allocvec(&resp)
                            && let Ok(payload) = BoundedBytes::<RAFT_CONTROL_MAX>::try_from(raw)
                        {
                            let _ = inbound.respond(
                                &RaftVoteReply {
                                    group_kind: self.group_kind,
                                    group_id,
                                    payload,
                                },
                                SendMeta::at(Tick::ZERO),
                            );
                        }
                    }
                    Err(_) => {
                        let _ = inbound.respond_error(BusErrorCode::Busy, "raft unavailable");
                    }
                }
                true
            }
            BusMessage::RaftSnapshotChunk(chunk) if chunk.group_kind == self.group_kind => {
                let ack = self
                    .handle_snapshot_chunk(inbound.peer().node(), chunk)
                    .await;
                let _ = inbound.respond(&ack, SendMeta::at(Tick::ZERO));
                true
            }
            _ => false,
        }
    }

    async fn handle_snapshot_chunk(
        &mut self,
        peer: NodeId,
        chunk: &RaftSnapshotChunk,
    ) -> RaftSnapshotAck {
        let reject = |next_offset: u64| RaftSnapshotAck {
            group_kind: self.group_kind,
            group_id: chunk.group_id,
            next_offset,
            accepted: false,
            response_payload: BoundedBytes::default(),
        };

        // Always verify per-chunk SHA-256 before buffering or installing (M3 WP-2).
        if sha256_bytes(chunk.data.as_slice()) != chunk.chunk_sha256 {
            return reject(chunk.offset);
        }
        let Ok(total_bytes) = usize::try_from(chunk.total_bytes) else {
            return reject(chunk.offset);
        };
        if total_bytes > MAX_ASSEMBLED_SNAPSHOT_BYTES {
            return reject(chunk.offset);
        }
        let Some(raft) = self.groups.get(&chunk.group_id).cloned() else {
            return reject(chunk.offset);
        };

        let key = SnapKey {
            peer,
            group_id: chunk.group_id,
            snapshot_id: chunk.snapshot_id.as_str().to_owned(),
        };

        if chunk.offset == 0 {
            if self.inflight.len() >= MAX_INFLIGHT_SNAPSHOTS && !self.inflight.contains_key(&key) {
                return reject(0);
            }
            let Ok(env) = postcard::from_bytes::<
                SnapshotHeaderEnvelope<VoteOf<C>, SnapshotMetaOf<C>>,
            >(chunk.meta_payload.as_slice()) else {
                return reject(0);
            };
            self.inflight.insert(
                key.clone(),
                SnapBuffer {
                    vote: env.vote,
                    meta: env.meta,
                    total_bytes,
                    data: Vec::with_capacity(total_bytes.min(RAFT_SNAPSHOT_CHUNK_MAX)),
                },
            );
        }

        let Some(buf) = self.inflight.get_mut(&key) else {
            return reject(0);
        };
        let expected_offset = u64::try_from(buf.data.len()).unwrap_or(u64::MAX);
        if chunk.offset != expected_offset {
            return reject(expected_offset);
        }
        if buf.data.len().saturating_add(chunk.data.len()) > buf.total_bytes {
            self.inflight.remove(&key);
            return reject(expected_offset);
        }
        buf.data.extend_from_slice(chunk.data.as_slice());
        let next_offset = u64::try_from(buf.data.len()).unwrap_or(u64::MAX);

        if !chunk.done {
            return RaftSnapshotAck {
                group_kind: self.group_kind,
                group_id: chunk.group_id,
                next_offset,
                accepted: true,
                response_payload: BoundedBytes::default(),
            };
        }

        let Some(completed) = self.inflight.remove(&key) else {
            return reject(next_offset);
        };
        if completed.data.len() != completed.total_bytes {
            return reject(next_offset);
        }
        let snapshot = SnapshotOf::<C, Vec<u8>> {
            meta: completed.meta,
            snapshot: completed.data,
        };
        match raft.install_full_snapshot(completed.vote, snapshot).await {
            Ok(resp) => {
                let raw = postcard::to_allocvec(&resp).unwrap_or_default();
                let response_payload =
                    BoundedBytes::<RAFT_CONTROL_MAX>::try_from(raw).unwrap_or_default();
                RaftSnapshotAck {
                    group_kind: self.group_kind,
                    group_id: chunk.group_id,
                    next_offset,
                    accepted: true,
                    response_payload,
                }
            }
            Err(_) => reject(next_offset),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt;
    use std::sync::Arc;

    use openraft::{BasicNode, Config, SnapshotPolicy};
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, SanType,
    };
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::{TcpListener, TcpStream};
    use vn_bus::testing::{RecordingSink, StaticViews};
    use vn_bus::{
        AuthzViews, BusConfig, BusTls, ExpectedPeer, NodeCredentials, PeerIdentity, TlsSide, tcp,
    };
    use vn_types::{Role, RoleSet, WorldId};

    use crate::envelope::TagKey;
    use crate::error::StorageError;
    use crate::group_commit::{GroupCommitConfig, LogWriter};
    use crate::mem::MemEngine;
    use crate::raft_log::LogStore;
    use crate::raft_sm::{DurablePolicy, SmStore, StateMachineCore};

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    enum KvCmd {
        Put(String, Vec<u8>),
    }

    impl fmt::Display for KvCmd {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                KvCmd::Put(k, _) => write!(f, "Put({k})"),
            }
        }
    }

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    struct KvResp(u64);

    openraft::declare_raft_types!(
        TestCfg: D = KvCmd, R = KvResp, Node = BasicNode
    );

    #[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
    struct KvCore {
        map: BTreeMap<String, Vec<u8>>,
        writes: u64,
    }

    impl StateMachineCore<TestCfg> for KvCore {
        fn apply(&mut self, _log_id: &LogIdOf<TestCfg>, cmd: &KvCmd) -> KvResp {
            match cmd {
                KvCmd::Put(k, v) => {
                    self.map.insert(k.clone(), v.clone());
                    self.writes += 1;
                    KvResp(self.writes)
                }
            }
        }
        fn empty_response(&self) -> KvResp {
            KvResp(self.writes)
        }
        fn encode_state(&self) -> Result<Vec<u8>, StorageError> {
            postcard::to_allocvec(self).map_err(|_| StorageError::Corrupted {
                table: "kv",
                key: String::new(),
                reason: "postcard encode",
            })
        }
        fn restore_state(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
            *self = postcard::from_bytes(bytes).map_err(|_| StorageError::Corrupted {
                table: "kv",
                key: String::new(),
                reason: "postcard decode",
            })?;
            Ok(())
        }
    }

    const WORLD: WorldId = WorldId::new(0xdead_beef_cafe_1234);

    struct TestPki {
        params: CertificateParams,
        key: KeyPair,
        root_der: CertificateDer<'static>,
    }

    impl TestPki {
        fn new() -> Self {
            let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "raft-test-ca");
            params.distinguished_name = dn;
            params.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            let cert = params.self_signed(&key).unwrap();
            Self {
                root_der: cert.der().clone(),
                params,
                key,
            }
        }

        fn tls(&self, id: &PeerIdentity) -> BusTls {
            let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
            let mut params = CertificateParams::default();
            params.subject_alt_names = vec![SanType::URI(id.to_uri().try_into().unwrap())];
            params.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ClientAuth,
                ExtendedKeyUsagePurpose::ServerAuth,
            ];
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let issuer = Issuer::from_params(&self.params, &self.key);
            let cert = params.signed_by(&key, &issuer).unwrap();
            BusTls::new(
                NodeCredentials {
                    chain: vec![cert.der().clone()],
                    key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                },
                std::slice::from_ref(&self.root_der),
            )
            .unwrap()
        }
    }

    struct RaftNode {
        id: u64,
        bus: Bus,
        tls: BusTls,
        raft: Raft<TestCfg, SmStore<TestCfg, KvCore>>,
        sm: SmStore<TestCfg, KvCore>,
        stop: tokio::sync::watch::Sender<bool>,
    }

    async fn spawn_node(pki: &TestPki, id: u64, chunk_size: usize) -> RaftNode {
        let peer_id =
            PeerIdentity::for_roles(WORLD, NodeId::new(id as u32), RoleSet::single(Role::Store))
                .unwrap();
        let tls = pki.tls(&peer_id);
        let views = Arc::new(StaticViews::new());
        let bus = Bus::new(
            peer_id,
            BusConfig::default(),
            AuthzViews::from_one(views),
            Arc::new(RecordingSink::new()),
        );
        let mut inbox = bus.take_inbox().unwrap();

        let tag_key = TagKey::from_bytes([0x11; 32]);
        let log_engine: Arc<dyn crate::Engine> = Arc::new(MemEngine::new());
        let sm_engine: Arc<dyn crate::Engine> = Arc::new(MemEngine::new());
        let writer = LogWriter::spawn(log_engine.clone(), GroupCommitConfig::default());
        let log_store = LogStore::<TestCfg>::with_writer(writer, 1, tag_key.clone());
        let sm = SmStore::<TestCfg, KvCore>::open(
            sm_engine,
            1,
            tag_key,
            KvCore::default(),
            DurablePolicy::default(),
        )
        .unwrap();

        let cfg = Arc::new(
            Config {
                cluster_name: "vn-test-raft".to_owned(),
                election_timeout_min: 150,
                election_timeout_max: 300,
                heartbeat_interval: 50,
                snapshot_policy: SnapshotPolicy::LogsSinceLast(20),
                max_in_snapshot_log_to_keep: 2,
                ..Default::default()
            }
            .validate()
            .unwrap(),
        );
        let net = BusRaftNetworkFactory::new(bus.clone(), RaftGroupKind::StorePartition, 0)
            .with_chunk_size(chunk_size);
        let raft = Raft::new(id, cfg, net, log_store, sm.clone())
            .await
            .unwrap();

        let mut dispatcher = RaftBusDispatcher::<TestCfg, SmStore<TestCfg, KvCore>>::new(
            RaftGroupKind::StorePartition,
        );
        dispatcher.register(0, raft.clone());
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    maybe = inbox.recv() => {
                        let Some(msg) = maybe else { break; };
                        let _ = dispatcher.handle(msg).await;
                    }
                }
            }
        });

        RaftNode {
            id,
            bus,
            tls,
            raft,
            sm,
            stop: stop_tx,
        }
    }

    async fn connect_tcp(a: &RaftNode, b: &RaftNode) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let sa = c.unwrap();
        let (sb, _) = s.unwrap();
        let (la, lb) = tokio::join!(
            tcp::connect(
                &a.bus,
                &a.tls,
                sa,
                TlsSide::Client,
                ExpectedPeer::node(NodeId::new(b.id as u32)),
            ),
            tcp::connect(
                &b.bus,
                &b.tls,
                sb,
                TlsSide::Server,
                ExpectedPeer::node(NodeId::new(a.id as u32)),
            ),
        );
        la.unwrap();
        lb.unwrap();
    }

    async fn wait_leader(nodes: &[&RaftNode]) -> u64 {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            for n in nodes {
                if let Some(l) = n.raft.current_leader().await {
                    return l;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for Raft leader"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn three_voter_tcp_mtls_raft_replication_failover_and_chunked_snapshot() {
        let pki = TestPki::new();
        // Small chunk size (1024 B) forces multi-chunk SHA-256 snapshot streaming!
        let n1 = spawn_node(&pki, 1, 1024).await;
        let n2 = spawn_node(&pki, 2, 1024).await;
        let n3 = spawn_node(&pki, 3, 1024).await;

        connect_tcp(&n1, &n2).await;
        connect_tcp(&n1, &n3).await;
        connect_tcp(&n2, &n3).await;

        // 1. Bootstrap single voter on n1, then grow to 3 voters via add_learner + change_membership.
        let mut init = BTreeMap::new();
        init.insert(1, BasicNode::default());
        n1.raft.initialize(init).await.unwrap();
        assert_eq!(wait_leader(&[&n1]).await, 1);

        n1.raft
            .add_learner(2, BasicNode::default(), true)
            .await
            .unwrap();
        n1.raft
            .add_learner(3, BasicNode::default(), true)
            .await
            .unwrap();
        n1.raft
            .change_membership(BTreeSet::from([1, 2, 3]), false)
            .await
            .unwrap();

        // 2. Write 30 entries (triggers snapshot compaction on n1!) and verify replication.
        for i in 0..30u32 {
            let resp = n1
                .raft
                .client_write(KvCmd::Put(format!("k{i:02}"), vec![i as u8; 256]))
                .await
                .unwrap();
            assert_eq!(resp.data.0, u64::from(i + 1));
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let c2 = n2.sm.read(|c| c.writes);
            let c3 = n3.sm.read(|c| c.writes);
            if c2 == 30 && c3 == 30 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "followers lagged: {c2}, {c3}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 3. Add a 4th fresh learner AFTER compaction -> multi-chunk SHA-256 snapshot install over TCP+mTLS!
        let n4 = spawn_node(&pki, 4, 1024).await;
        connect_tcp(&n1, &n4).await;
        connect_tcp(&n2, &n4).await;
        connect_tcp(&n3, &n4).await;
        n1.raft
            .add_learner(4, BasicNode::default(), true)
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if n4.sm.read(|c| c.writes) == 30 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "learner n4 did not receive snapshot"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            n4.sm.read(|c| c.map.get("k29").cloned()),
            Some(vec![29u8; 256])
        );

        // 4. Kill leader n1 -> remaining quorum {n2, n3} elects a new leader and serves writes!
        let _ = n1.stop.send(true);
        n1.raft.shutdown().await.unwrap();

        let _new_leader_id = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                for n in [&n2, &n3] {
                    if let Some(l) = n.raft.current_leader().await
                        && l != 1
                    {
                        return l;
                    }
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("quorum {n2, n3} must elect a new leader after n1 shutdown");

        // Wait briefly for the new leader to establish its lease and serve linearizable writes.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let resp = loop {
            let leader_id = wait_leader(&[&n2, &n3]).await;
            let leader = if leader_id == 2 { &n2 } else { &n3 };
            match leader
                .raft
                .client_write(KvCmd::Put("after-failover".to_owned(), b"ok".to_vec()))
                .await
            {
                Ok(r) => break r,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
                Err(e) => panic!("write after leader failover failed: {e}"),
            }
        };
        assert_eq!(resp.data.0, 31);

        for n in [n2, n3, n4] {
            let _ = n.stop.send(true);
            let _ = n.raft.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn corrupt_snapshot_chunk_sha256_is_rejected() {
        let pki = TestPki::new();
        let n1 = spawn_node(&pki, 10, 512).await;
        let mut dispatcher = RaftBusDispatcher::<TestCfg, SmStore<TestCfg, KvCore>>::new(
            RaftGroupKind::StorePartition,
        );
        dispatcher.register(0, n1.raft.clone());

        let bad_chunk = RaftSnapshotChunk {
            group_kind: RaftGroupKind::StorePartition,
            group_id: 0,
            snapshot_id: BoundedString::try_from("snap-corrupt".to_owned()).unwrap(),
            meta_payload: BoundedBytes::default(),
            offset: 0,
            total_bytes: 10,
            done: true,
            chunk_sha256: [0xFF; 32],
            data: BoundedBytes::try_from(vec![1u8; 10]).unwrap(),
        };
        let ack = dispatcher
            .handle_snapshot_chunk(NodeId::new(11), &bad_chunk)
            .await;
        assert!(!ack.accepted);

        let _ = n1.stop.send(true);
        let _ = n1.raft.shutdown().await;
    }
}
