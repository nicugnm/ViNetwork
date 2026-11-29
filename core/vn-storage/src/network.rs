// SPDX-License-Identifier: MIT OR Apache-2.0
//! The M1 Raft "network" of a one-voter group (contracts §3.2: openraft in every mode, one voter in a cluster of
//! one). A single voter never sends an RPC; if it ever tries (a learner added before M3), every call fails with
//! `Unreachable` and is logged.
//! TODO(M3): bus-backed `RaftNetworkV2` over mTLS links (contracts B6; ADR-0003 §D3 growth by `add_learner`).

use std::future::Future;

use openraft::RaftTypeConfig;
use openraft::error::{RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{RPCOption, RaftNetworkFactory, v2::RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, VoteRequest, VoteResponse,
};
use openraft::type_config::alias::{SnapshotOf, VoteOf};

const WHY: &str = "no Raft network before M3: this group has one voter (TODO(M3) bus transport)";

/// Factory for [`Unconnected`] clients.
#[derive(Debug, Clone, Copy, Default)]
pub struct SingleVoterNetwork;

/// A client that cannot reach anyone.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unconnected {
    target: u64,
}

impl<C> RaftNetworkFactory<C> for SingleVoterNetwork
where
    C: RaftTypeConfig<NodeId = u64>,
{
    type Network = Unconnected;

    async fn new_client(&mut self, target: C::NodeId, _node: &C::Node) -> Self::Network {
        tracing::warn!(target_node = target, "{WHY}");
        Unconnected { target }
    }
}

impl<C> RaftNetworkV2<C> for Unconnected
where
    C: RaftTypeConfig<NodeId = u64>,
{
    type SnapshotData = Vec<u8>;

    async fn append_entries(
        &mut self,
        _rpc: AppendEntriesRequest<C>,
        _option: RPCOption,
    ) -> Result<AppendResult<C>, RPCError<C>> {
        tracing::debug!(target_node = self.target, "append_entries refused: {WHY}");
        Err(RPCError::Unreachable(Unreachable::from_string(WHY)))
    }

    async fn vote(
        &mut self,
        _rpc: VoteRequest<C>,
        _option: RPCOption,
    ) -> Result<VoteResponse<C>, RPCError<C>> {
        Err(RPCError::Unreachable(Unreachable::from_string(WHY)))
    }

    async fn full_snapshot(
        &mut self,
        _vote: VoteOf<C>,
        _snapshot: SnapshotOf<C, Self::SnapshotData>,
        _cancel: impl Future<Output = ReplicationClosed> + openraft::OptionalSend + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<C>, StreamingError<C>> {
        Err(StreamingError::Unreachable(Unreachable::from_string(WHY)))
    }
}
