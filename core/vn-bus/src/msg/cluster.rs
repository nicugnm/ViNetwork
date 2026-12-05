// SPDX-License-Identifier: MIT OR Apache-2.0
//! Multi-host fabric control-plane messages (`0x23xx`; ADR-0014 §D1–§D6).
//!
//! Host agents (`Role::Host`) register their host with `cell-manager`, allocate [`NodeId`]s for local children,
//! request child certificates from `ca`, report child exits, and every non-relay node receives cm-signed
//! [`MembershipPush`], [`AssignmentPush`] and [`SignedDenyListPush`] snapshots.

use vn_types::codec::{BoundedBytes, BoundedString};
use vn_types::{HostId, NodeId, RoleSet, UnixMillis};

use crate::authz::{CA, CELL_MANAGER, HOST, NON_RELAY};
use crate::membership::{MAX_ARTEFACT_BYTES, SignedArtefact};

wire_struct! {
    /// Host agent registers (or re-registers on restart) with the cell manager (ADR-0014 §D1, §D8).
    pub struct HostRegister {
        /// Stable host identity (`SHA-256("vn-host/1" || WorldId || pubkey)[..16]`).
        pub host: HostId,
        /// Advertised `ip:port` cluster bus listener address.
        pub advertise: BoundedString<256>,
        /// Failure-domain label (rack / AZ / host; defaults to hex `host`).
        pub failure_domain: BoundedString<64>,
        /// Roles this host is configured to run (validated against host's grant).
        pub roles: RoleSet,
        /// Canonical SHA-256 digest of world configuration (`vn-server.toml`, ADR-0014 §D8).
        pub config_digest: [u8; 32],
        /// Canonical SHA-256 digest of resource lockfile (`vn.lock`, ADR-0014 §D8).
        pub lock_digest: [u8; 32],
        /// Per-boot random nonce so the cell manager detects a restarted host agent.
        pub boot_nonce: u64,
    }
}
bus_message!(HostRegister {
    ty: 0x2301,
    max: 512,
    plane: Control,
    kind: request(HostRegisterAck),
    from: HOST,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0014 §D1 host identity; §D8 config/lock digest match",
});

wire_struct! {
    /// Cell manager response to [`HostRegister`].
    pub struct HostRegisterAck {
        /// True if the host is admitted to the cluster.
        pub accepted: bool,
        /// Human-readable refusal reason (empty when accepted).
        pub reason: BoundedString<128>,
        /// Latest committed membership snapshot version.
        pub membership_version: u64,
        /// Latest committed assignment snapshot version.
        pub assignment_version: u64,
        /// Latest committed deny-list snapshot version.
        pub denylist_version: u64,
    }
}
bus_message!(HostRegisterAck {
    ty: 0x2302,
    max: 256,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: HOST,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0014 §D1, §D8",
});

wire_struct! {
    /// Host agent asks the cell manager to allocate a unique monotonic [`NodeId`] for a local child (ADR-0014 §D2).
    pub struct HostAllocNode {
        /// The host owning the child.
        pub host: HostId,
        /// Roles the child will hold (subset of the host's granted roles).
        pub roles: RoleSet,
        /// Child's freshly generated Ed25519 public key.
        pub pubkey: [u8; 32],
        /// Optional dedicated resource or plugin target (`""` for shared pool).
        pub dedicated_target: BoundedString<128>,
    }
}
bus_message!(HostAllocNode {
    ty: 0x2303,
    max: 256,
    plane: Control,
    kind: request(HostAllocNodeAck),
    from: HOST,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0014 §D2 monotonic NodeId allocation in ConsensusLog",
});

wire_struct! {
    /// Cell manager allocates a new [`NodeId`] committed to the ConsensusLog.
    pub struct HostAllocNodeAck {
        /// Newly allocated monotonic node id.
        pub node: NodeId,
        /// Membership version that records this node.
        pub membership_version: u64,
    }
}
bus_message!(HostAllocNodeAck {
    ty: 0x2304,
    max: 32,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: HOST,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0014 §D2",
});

wire_struct! {
    /// Host agent requests a short-lived bus certificate from `ca` for a child (ADR-0014 §D2).
    ///
    /// The CA checks `roles ⊆ host_grant(host)` and per-host issuance rate limits before signing.
    pub struct HostIssueCert {
        /// The host requesting the certificate.
        pub host: HostId,
        /// The allocated child [`NodeId`].
        pub node: NodeId,
        /// The child's roles (must be a subset of the host's granted role set).
        pub roles: RoleSet,
        /// PKCS#10 DER CSR carrying the child's Ed25519 public key.
        pub csr_der: BoundedBytes<2048>,
    }
}
bus_message!(HostIssueCert {
    ty: 0x2305,
    max: 2560,
    plane: Control,
    kind: request(HostIssueCertAck),
    from: HOST,
    to: CA,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0014 §D2 CA-enforced host role-grant subset",
});

wire_struct! {
    /// CA response carrying the signed DER leaf certificate.
    pub struct HostIssueCertAck {
        /// Signed X.509 DER certificate.
        pub cert_der: BoundedBytes<4096>,
        /// Expiry timestamp.
        pub not_after_ms: UnixMillis,
    }
}
bus_message!(HostIssueCertAck {
    ty: 0x2306,
    max: 4200,
    plane: Control,
    kind: response,
    from: CA,
    to: HOST,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0014 §D2",
});

wire_struct! {
    /// Host agent reports that a local child exited so `cell-manager` deny-lists its [`NodeId`] (B11; ADR-0014 §D5).
    pub struct HostChildExited {
        /// Host reporting the exit.
        pub host: HostId,
        /// The exited child's node id.
        pub node: NodeId,
        /// Short diagnostic reason.
        pub reason: BoundedString<128>,
    }
}
bus_message!(HostChildExited {
    ty: 0x2307,
    max: 200,
    plane: Control,
    kind: oneway,
    from: HOST,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "B11; ADR-0014 §D5 child exit deny-listing",
});

wire_struct! {
    /// Cm-signed cluster membership snapshot pushed to every non-relay node (ADR-0014 §D5).
    pub struct MembershipPush {
        /// Monotonic snapshot version (consumers also verify the signed body's version).
        pub version: u64,
        /// Signed membership artefact verified by every consumer against the cm public key.
        pub artefact: SignedArtefact,
    }
}
bus_message!(MembershipPush {
    ty: 0x2308,
    max: MAX_ARTEFACT_BYTES + 128,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: NON_RELAY,
    lease: none,
    stream: None,
    monotonic: true,
    delivery: AtMostOnce,
    clause: "ADR-0014 §D5 signed membership snapshot",
});

wire_struct! {
    /// Cm-signed per-node assignment snapshot pushed to every non-relay node (TD5 replacement; ADR-0014 §D5–§D6).
    pub struct AssignmentPush {
        /// Monotonic snapshot version (consumers also verify the signed body's version).
        pub version: u64,
        /// Signed assignment artefact verified by every consumer against the cm public key.
        pub artefact: SignedArtefact,
    }
}
bus_message!(AssignmentPush {
    ty: 0x2309,
    max: MAX_ARTEFACT_BYTES + 128,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: NON_RELAY,
    lease: none,
    stream: None,
    monotonic: true,
    delivery: AtMostOnce,
    clause: "TD5; ADR-0014 §D5–§D6 signed assignment snapshot",
});

wire_struct! {
    /// Cm-signed deny-list snapshot pushed to every non-relay node (B11; ADR-0014 §D5).
    pub struct SignedDenyListPush {
        /// Monotonic snapshot version (consumers also verify the signed body's version).
        pub version: u64,
        /// Signed deny-list artefact verified by every consumer against the cm public key.
        pub artefact: SignedArtefact,
    }
}
bus_message!(SignedDenyListPush {
    ty: 0x230A,
    max: MAX_ARTEFACT_BYTES + 128,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: NON_RELAY,
    lease: none,
    stream: None,
    monotonic: true,
    delivery: AtMostOnce,
    clause: "B11; ADR-0014 §D5 signed deny-list snapshot",
});
