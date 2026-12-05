// SPDX-License-Identifier: MIT OR Apache-2.0
//! Raft replication transport messages (`0x24xx`; M3 WP-2).
//!
//! Carries OpenRaft RPCs over the cluster mTLS bus for both `vn-store` partitions (`RaftGroupKind::StorePartition`)
//! and `vn-cell-manager` ConsensusLog (`RaftGroupKind::ConsensusLog`), plus [`StoreRedirect`] leader hints.

use vn_types::NodeId;
use vn_types::codec::{BoundedBytes, BoundedString};

use crate::authz::{NON_RELAY, RAFT_PEERS, STORE};

/// Maximum Raft snapshot chunk payload (4 MiB; M3 WP-2).
pub const RAFT_SNAPSHOT_CHUNK_MAX: usize = 4 * 1024 * 1024;
/// Maximum Raft AppendEntries payload (1 MiB).
pub const RAFT_APPEND_MAX: usize = 1024 * 1024;
/// Maximum Raft Vote or reply payload (16 KiB).
pub const RAFT_CONTROL_MAX: usize = 16 * 1024;

wire_enum_u8! {
    /// Which Raft state-machine family a message targets.
    pub enum RaftGroupKind {
        /// A `vn-store` shard partition (`group_id` = partition index).
        StorePartition = 0,
        /// The `vn-cell-manager` ConsensusLog (`group_id` = 0).
        ConsensusLog = 1,
    }
}

wire_struct! {
    /// Raft `AppendEntries` RPC carrying an encoded OpenRaft request.
    pub struct RaftAppendEntries {
        /// Raft group family.
        pub group_kind: RaftGroupKind,
        /// Group identifier (store partition index, or 0 for ConsensusLog).
        pub group_id: u32,
        /// Encoded OpenRaft `AppendEntriesRequest`.
        pub payload: BoundedBytes<RAFT_APPEND_MAX>,
    }
}
bus_message!(RaftAppendEntries {
    ty: 0x2401,
    max: RAFT_APPEND_MAX + 64,
    plane: Data,
    kind: request(RaftAppendReply),
    from: RAFT_PEERS,
    to: RAFT_PEERS,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "M3 WP-2 bus-backed RaftNetworkV2 AppendEntries",
});

wire_struct! {
    /// Reply to [`RaftAppendEntries`].
    pub struct RaftAppendReply {
        /// Raft group family.
        pub group_kind: RaftGroupKind,
        /// Group identifier.
        pub group_id: u32,
        /// Encoded OpenRaft `AppendEntriesResponse`.
        pub payload: BoundedBytes<65_536>,
    }
}
bus_message!(RaftAppendReply {
    ty: 0x2402,
    max: 65_600,
    plane: Data,
    kind: response,
    from: RAFT_PEERS,
    to: RAFT_PEERS,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "M3 WP-2 bus-backed RaftNetworkV2 AppendEntries reply",
});

wire_struct! {
    /// Raft `Vote` RPC (travels on the prioritised Control plane so elections never queue behind bulk snapshots).
    pub struct RaftVote {
        /// Raft group family.
        pub group_kind: RaftGroupKind,
        /// Group identifier.
        pub group_id: u32,
        /// Encoded OpenRaft `VoteRequest`.
        pub payload: BoundedBytes<RAFT_CONTROL_MAX>,
    }
}
bus_message!(RaftVote {
    ty: 0x2403,
    max: RAFT_CONTROL_MAX + 64,
    plane: Control,
    kind: request(RaftVoteReply),
    from: RAFT_PEERS,
    to: RAFT_PEERS,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "M3 WP-2 bus-backed RaftNetworkV2 Vote",
});

wire_struct! {
    /// Reply to [`RaftVote`].
    pub struct RaftVoteReply {
        /// Raft group family.
        pub group_kind: RaftGroupKind,
        /// Group identifier.
        pub group_id: u32,
        /// Encoded OpenRaft `VoteResponse`.
        pub payload: BoundedBytes<RAFT_CONTROL_MAX>,
    }
}
bus_message!(RaftVoteReply {
    ty: 0x2404,
    max: RAFT_CONTROL_MAX + 64,
    plane: Control,
    kind: response,
    from: RAFT_PEERS,
    to: RAFT_PEERS,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "M3 WP-2 bus-backed RaftNetworkV2 Vote reply",
});

wire_struct! {
    /// Streamed Raft snapshot chunk (≤4 MiB, SHA-256 verified per chunk; M3 WP-2).
    pub struct RaftSnapshotChunk {
        /// Raft group family.
        pub group_kind: RaftGroupKind,
        /// Group identifier.
        pub group_id: u32,
        /// Snapshot identifier.
        pub snapshot_id: BoundedString<64>,
        /// Encoded OpenRaft `Vote` and `SnapshotMeta` (sent on chunk 0, empty on subsequent chunks).
        pub meta_payload: BoundedBytes<RAFT_CONTROL_MAX>,
        /// Byte offset of `data` inside the snapshot stream.
        pub offset: u64,
        /// Total byte length of the snapshot.
        pub total_bytes: u64,
        /// True if this is the final chunk of the snapshot.
        pub done: bool,
        /// SHA-256 digest of `data` (verified before writing to disk).
        pub chunk_sha256: [u8; 32],
        /// Chunk bytes.
        pub data: BoundedBytes<RAFT_SNAPSHOT_CHUNK_MAX>,
    }
}
bus_message!(RaftSnapshotChunk {
    ty: 0x2405,
    max: RAFT_SNAPSHOT_CHUNK_MAX + RAFT_CONTROL_MAX + 256,
    plane: Data,
    kind: request(RaftSnapshotAck),
    from: RAFT_PEERS,
    to: RAFT_PEERS,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "M3 WP-2 bus-backed RaftNetworkV2 full_snapshot chunk",
});

wire_struct! {
    /// Acknowledgement for [`RaftSnapshotChunk`].
    pub struct RaftSnapshotAck {
        /// Raft group family.
        pub group_kind: RaftGroupKind,
        /// Group identifier.
        pub group_id: u32,
        /// Next expected byte offset.
        pub next_offset: u64,
        /// True if the chunk passed SHA-256 verification and was accepted.
        pub accepted: bool,
        /// Encoded OpenRaft `SnapshotResponse` (present when `done` was true or on vote rejection).
        pub response_payload: BoundedBytes<RAFT_CONTROL_MAX>,
    }
}
bus_message!(RaftSnapshotAck {
    ty: 0x2406,
    max: RAFT_CONTROL_MAX + 64,
    plane: Data,
    kind: response,
    from: RAFT_PEERS,
    to: RAFT_PEERS,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "M3 WP-2 bus-backed RaftNetworkV2 snapshot chunk ack",
});

wire_struct! {
    /// Hint sent by a follower `store` node directing callers to the current Raft leader for `partition`.
    pub struct StoreRedirect {
        /// Store partition index.
        pub partition: u16,
        /// Known leader node id, if elected.
        pub leader: Option<NodeId>,
        /// Leader's Raft term.
        pub term: u64,
    }
}
bus_message!(StoreRedirect {
    ty: 0x2407,
    max: 32,
    plane: Control,
    kind: oneway,
    from: STORE,
    to: NON_RELAY,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "M3 WP-2 store partition leader redirect",
});
