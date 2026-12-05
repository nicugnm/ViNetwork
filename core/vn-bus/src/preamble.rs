// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed 32-byte cross-host bus routing preamble and role link matrix (ADR-0014 §D4; DQ-2).
//!
//! Before passing an accepted TCP socket to a local child, the host agent reads exactly [`PREAMBLE_LEN`] (32) bytes
//! within [`PREAMBLE_TIMEOUT`] (2 s). The preamble **routes and narrows exposure**; it never authorizes — the target
//! child runs end-to-end mTLS expecting the claimed dialler and authorizes solely by certificate (ADR-0014 §D4).
//!
//! Wire layout (little-endian, exact 32 bytes):
//!
//! | Offset | Field | Type | Rule |
//! |---|---|---|---|
//! | 0 | `magic` | `[u8; 4]` | `b"VNB2"` |
//! | 4 | `version` | `u8` | `1` |
//! | 5 | `kind` | `u8` | `0 = Data`, `1 = Control`, `2 = Enroll` |
//! | 6 | `flags` | `u16` | `0` (unknown bits refused) |
//! | 8 | `world` | `u64` | world id (must equal this host's world) |
//! | 16 | `dialler` | `u32` | dialler `NodeId` (`0` allowed only for `Enroll`) |
//! | 20 | `target` | `u32` | target `NodeId` (`0` allowed only for `Enroll`) |
//! | 24 | `nonce` | `u64` | random per-connection nonce |

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use vn_types::{NodeId, Role, RoleSet, WorldId};

/// Exact preamble byte length.
pub const PREAMBLE_LEN: usize = 32;
/// Magic prefix (`VNB2` = ViNetwork Bus v2).
pub const PREAMBLE_MAGIC: [u8; 4] = *b"VNB2";
/// Preamble format version.
pub const PREAMBLE_VERSION: u8 = 1;
/// Maximum time a host agent waits for a preamble before closing the socket (ADR-0014 §D4).
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(2);

/// Connection class carried by the preamble (ADR-0014 §D3, §D4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PreambleKind {
    /// Bulk/data bus link (checkpoints, cell streams, Raft snapshots, service calls).
    Data = 0,
    /// Dedicated control connection (heartbeats, time probes, leases, membership; ADR-0014 §D4.6).
    Control = 1,
    /// Unauthenticated-TCP host enrollment connection (terminated by the CA host's agent, ALPN `vn-enroll/1`).
    Enroll = 2,
}

impl PreambleKind {
    /// Decodes from its wire tag.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(PreambleKind::Data),
            1 => Some(PreambleKind::Control),
            2 => Some(PreambleKind::Enroll),
            _ => None,
        }
    }
}

/// Decoded 32-byte routing preamble.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Preamble {
    /// Connection kind.
    pub kind: PreambleKind,
    /// World id.
    pub world: WorldId,
    /// Claimed dialler node id (`NodeId(0)` allowed only when `kind == PreambleKind::Enroll`).
    pub dialler: NodeId,
    /// Target local child node id (`NodeId(0)` allowed only when `kind == PreambleKind::Enroll`).
    pub target: NodeId,
    /// Random per-connection nonce.
    pub nonce: u64,
}

/// Why a preamble was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PreambleError {
    /// Wrong byte length (not 32 bytes).
    #[error("preamble must be {PREAMBLE_LEN} bytes, got {0}")]
    BadLength(usize),
    /// Wrong magic bytes.
    #[error("bad preamble magic")]
    BadMagic,
    /// Unsupported preamble version.
    #[error("unsupported preamble version {0}")]
    UnsupportedVersion(u8),
    /// Unknown connection kind.
    #[error("unknown preamble kind {0}")]
    UnknownKind(u8),
    /// Non-zero reserved flags.
    #[error("non-zero preamble flags {0:#06x}")]
    NonZeroFlags(u16),
    /// Zero dialler or target node on a non-enrollment link, or non-zero on an enrollment link.
    #[error("invalid node ids for preamble kind")]
    InvalidNodeIds,
    /// Target equals dialler on a bus link.
    #[error("preamble dialler and target are identical")]
    SelfTarget,
}

impl Preamble {
    /// Encodes into the exact 32-byte wire representation.
    pub fn encode(&self) -> [u8; PREAMBLE_LEN] {
        let [m0, m1, m2, m3] = PREAMBLE_MAGIC;
        let w = self.world.get().to_le_bytes();
        let d = self.dialler.get().to_le_bytes();
        let t = self.target.get().to_le_bytes();
        let n = self.nonce.to_le_bytes();
        [
            m0,
            m1,
            m2,
            m3,
            PREAMBLE_VERSION,
            self.kind as u8,
            0,
            0,
            w[0],
            w[1],
            w[2],
            w[3],
            w[4],
            w[5],
            w[6],
            w[7],
            d[0],
            d[1],
            d[2],
            d[3],
            t[0],
            t[1],
            t[2],
            t[3],
            n[0],
            n[1],
            n[2],
            n[3],
            n[4],
            n[5],
            n[6],
            n[7],
        ]
    }

    /// Total, panic-free decoder for a 32-byte routing preamble.
    pub fn decode(bytes: &[u8]) -> Result<Self, PreambleError> {
        let arr: [u8; PREAMBLE_LEN] = bytes
            .try_into()
            .map_err(|_| PreambleError::BadLength(bytes.len()))?;
        let [
            m0,
            m1,
            m2,
            m3,
            ver,
            kind_raw,
            f0,
            f1,
            w0,
            w1,
            w2,
            w3,
            w4,
            w5,
            w6,
            w7,
            d0,
            d1,
            d2,
            d3,
            t0,
            t1,
            t2,
            t3,
            n0,
            n1,
            n2,
            n3,
            n4,
            n5,
            n6,
            n7,
        ] = arr;
        if [m0, m1, m2, m3] != PREAMBLE_MAGIC {
            return Err(PreambleError::BadMagic);
        }
        if ver != PREAMBLE_VERSION {
            return Err(PreambleError::UnsupportedVersion(ver));
        }
        let kind = PreambleKind::from_u8(kind_raw).ok_or(PreambleError::UnknownKind(kind_raw))?;
        let flags = u16::from_le_bytes([f0, f1]);
        if flags != 0 {
            return Err(PreambleError::NonZeroFlags(flags));
        }
        let world = WorldId::new(u64::from_le_bytes([w0, w1, w2, w3, w4, w5, w6, w7]));
        let dialler = NodeId::new(u32::from_le_bytes([d0, d1, d2, d3]));
        let target = NodeId::new(u32::from_le_bytes([t0, t1, t2, t3]));
        let nonce = u64::from_le_bytes([n0, n1, n2, n3, n4, n5, n6, n7]);
        match kind {
            PreambleKind::Enroll => {
                if dialler.get() != 0 || target.get() != 0 {
                    return Err(PreambleError::InvalidNodeIds);
                }
            }
            PreambleKind::Data | PreambleKind::Control => {
                if dialler.get() == 0 || target.get() == 0 {
                    return Err(PreambleError::InvalidNodeIds);
                }
                if dialler == target {
                    return Err(PreambleError::SelfTarget);
                }
            }
        }
        Ok(Self {
            kind,
            world,
            dialler,
            target,
            nonce,
        })
    }
}

/// Errors reading or writing a preamble on a stream.
#[derive(Debug, thiserror::Error)]
pub enum PreambleIoError {
    /// Timeout waiting for the 32 bytes.
    #[error("preamble timed out")]
    Timeout,
    /// Invalid preamble contents.
    #[error(transparent)]
    Invalid(#[from] PreambleError),
    /// Underlying stream I/O error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Writes `preamble` onto `stream` and flushes it.
pub async fn write_preamble<W: AsyncWrite + Unpin>(
    stream: &mut W,
    preamble: &Preamble,
) -> io::Result<()> {
    let bytes = preamble.encode();
    stream.write_all(&bytes).await?;
    stream.flush().await
}

/// Reads and decodes one 32-byte preamble within `timeout`.
pub async fn read_preamble<R: AsyncRead + Unpin>(
    stream: &mut R,
    timeout: Duration,
) -> Result<Preamble, PreambleIoError> {
    let mut buf = [0u8; PREAMBLE_LEN];
    tokio::time::timeout(timeout, stream.read_exact(&mut buf))
        .await
        .map_err(|_| PreambleIoError::Timeout)??;
    Ok(Preamble::decode(&buf)?)
}

/// Allowed cross-host role pairs and dial direction (ADR-0014 §D4, §D2).
///
/// The host agent checks `pair_allowed(dialler_roles, target_roles)` before passing an inbound TCP socket to a local
/// child, so a core child's TLS stack is reachable only from hosts whose own nodes may link to it, and `ca`'s only
/// from `host` agents.
pub struct LinkMatrix;

impl LinkMatrix {
    /// True if a node holding `dialler` roles is allowed to hold a bus link with a node holding `target` roles.
    ///
    /// Symmetric relation for non-enrollment links (both directions pass because either side may hold the lower
    /// `NodeId` on symmetric pairs, and `should_dial` picks the unique dialler).
    pub fn pair_allowed(a: RoleSet, b: RoleSet) -> bool {
        for ra in a.iter() {
            for rb in b.iter() {
                if Self::single_pair_allowed(ra, rb) {
                    return true;
                }
            }
        }
        false
    }

    /// True if `(a, b)` is an allowed unordered role pair on the intra-cluster bus.
    pub const fn single_pair_allowed(a: Role, b: Role) -> bool {
        use Role::*;
        // Order-independent check by canonicalising on enum discriminant order.
        let (x, y) = if (a as u8) <= (b as u8) {
            (a, b)
        } else {
            (b, a)
        };
        matches!(
            (x, y),
            // Relays never participate in the intra-cluster bus (B11: link control session only).
            // Host agent links to cm, ca, and other host agents (dial-back / cluster fabric).
            (CellManager, Host)
                | (Ca, Host)
                | (Host, Host)
                // CellManager connects to every bus role (non-relay, non-ca).
                | (Gateway, CellManager)
                | (Front, CellManager)
                | (Egress, CellManager)
                | (Assets, CellManager)
                | (CellWorker, CellManager)
                | (Services, CellManager)
                | (PluginHost, CellManager)
                | (CellManager, CellManager)
                | (CellManager, Auth)
                | (CellManager, Store)
                | (CellManager, Mgmt)
                // Store connects to store peers (Raft), cell workers (checkpoints), services (KV/idem), auth, mgmt.
                | (CellWorker, Store)
                | (Services, Store)
                | (Auth, Store)
                | (Store, Store)
                | (Store, Mgmt)
                // Cell workers mesh with each other, gateways, services, plugin hosts, auth (receipt keys).
                | (Gateway, CellWorker)
                | (CellWorker, CellWorker)
                | (CellWorker, Services)
                | (CellWorker, PluginHost)
                | (CellWorker, Auth)
                // Gateways talk to auth, services (client->service), mgmt.
                | (Gateway, Services)
                | (Gateway, Auth)
                | (Gateway, Mgmt)
                // Front talks to auth (and assets).
                | (Front, Auth)
                | (Front, Assets)
                // Services talk to services, plugin hosts, auth (J3/J4 hooks & receipt keys), egress, mgmt.
                | (Services, Services)
                | (Services, PluginHost)
                | (Services, Auth)
                | (Egress, Services)
                | (Services, Mgmt)
                // Plugin host talks to auth (hooks/receipt keys) and egress.
                | (PluginHost, Auth)
                | (Egress, PluginHost)
                // Auth and mgmt.
                | (Auth, Mgmt)
                // CA talks to cm (for local/CA-host operations) and host agents (above).
                | (CellManager, Ca)
        )
    }

    /// Picks the unique dialling side for an allowed link between `local` and `peer` (ADR-0014 §D4):
    /// - `Host` always dials `CellManager` and `Ca`;
    /// - `CellWorker`, `Services`, `PluginHost`, `Gateway`, `Front`, `Auth`, `Store`, `Mgmt` dial `CellManager` and
    ///   `Store` (subscribers dial publishers / servers);
    /// - `Gateway` dials `CellWorker` and `Auth`; `Front` dials `Auth`;
    /// - `CellWorker` dials `Services` and `PluginHost`; `Services` dials `PluginHost`;
    /// - Symmetric pairs (same role class): the strictly lower `NodeId` dials.
    pub fn should_dial(
        local_node: NodeId,
        local_roles: RoleSet,
        peer_node: NodeId,
        peer_roles: RoleSet,
    ) -> bool {
        if local_node == peer_node || !Self::pair_allowed(local_roles, peer_roles) {
            return false;
        }
        let rank = |rs: RoleSet| -> u8 {
            if rs.contains(Role::Ca) {
                0
            } else if rs.contains(Role::CellManager) {
                1
            } else if rs.contains(Role::Store) {
                2
            } else if rs.contains(Role::Auth) {
                3
            } else if rs.contains(Role::PluginHost) {
                4
            } else if rs.contains(Role::Services) {
                5
            } else if rs.contains(Role::CellWorker) {
                6
            } else if rs.contains(Role::Gateway) {
                7
            } else if rs.contains(Role::Front) {
                8
            } else if rs.contains(Role::Host) {
                9
            } else {
                10
            }
        };
        let lr = rank(local_roles);
        let pr = rank(peer_roles);
        if lr != pr {
            // Higher rank (client/subscriber) dials lower rank (server/publisher).
            lr > pr
        } else {
            local_node.get() < peer_node.get()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preamble_round_trips_and_rejects_bad_inputs() {
        let p = Preamble {
            kind: PreambleKind::Control,
            world: WorldId::new(0x0102_0304_0506_0708),
            dialler: NodeId::new(10),
            target: NodeId::new(1),
            nonce: 0xdead_beef_cafe_babe,
        };
        let bytes = p.encode();
        assert_eq!(bytes.len(), PREAMBLE_LEN);
        assert_eq!(Preamble::decode(&bytes), Ok(p));

        // Enroll permits zero node ids and rejects non-zero.
        let enroll = Preamble {
            kind: PreambleKind::Enroll,
            world: p.world,
            dialler: NodeId::new(0),
            target: NodeId::new(0),
            nonce: 99,
        };
        assert_eq!(Preamble::decode(&enroll.encode()), Ok(enroll));

        let mut bad_magic = bytes;
        bad_magic[0] = b'X';
        assert_eq!(Preamble::decode(&bad_magic), Err(PreambleError::BadMagic));

        let mut bad_ver = bytes;
        bad_ver[4] = 2;
        assert_eq!(
            Preamble::decode(&bad_ver),
            Err(PreambleError::UnsupportedVersion(2))
        );

        let mut bad_kind = bytes;
        bad_kind[5] = 9;
        assert_eq!(
            Preamble::decode(&bad_kind),
            Err(PreambleError::UnknownKind(9))
        );

        let mut bad_flags = bytes;
        bad_flags[6] = 1;
        assert_eq!(
            Preamble::decode(&bad_flags),
            Err(PreambleError::NonZeroFlags(1))
        );

        let self_target = Preamble {
            target: p.dialler,
            ..p
        };
        assert_eq!(
            Preamble::decode(&self_target.encode()),
            Err(PreambleError::SelfTarget)
        );
        assert_eq!(
            Preamble::decode(&bytes[..31]),
            Err(PreambleError::BadLength(31))
        );
    }

    #[test]
    fn link_matrix_blocks_relays_and_ca_from_non_host_roles() {
        let relay = RoleSet::single(Role::Relay);
        let ca = RoleSet::single(Role::Ca);
        let host = RoleSet::single(Role::Host);
        let cw = RoleSet::single(Role::CellWorker);
        let cm = RoleSet::single(Role::CellManager);
        assert!(!LinkMatrix::pair_allowed(relay, cm));
        assert!(!LinkMatrix::pair_allowed(relay, cw));
        assert!(!LinkMatrix::pair_allowed(cw, ca));
        assert!(LinkMatrix::pair_allowed(host, ca));
        assert!(LinkMatrix::pair_allowed(host, cm));
        assert!(LinkMatrix::pair_allowed(cw, cw));
        // Exactly one side dials any allowed pair.
        for (a, b) in [
            (cw, cm),
            (cw, cw),
            (host, ca),
            (RoleSet::single(Role::Gateway), cw),
        ] {
            let d1 = LinkMatrix::should_dial(NodeId::new(10), a, NodeId::new(20), b);
            let d2 = LinkMatrix::should_dial(NodeId::new(20), b, NodeId::new(10), a);
            assert_ne!(d1, d2, "exactly one side dials {a:?} <-> {b:?}");
        }
    }

    #[tokio::test]
    async fn async_read_write_and_timeout() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let p = Preamble {
            kind: PreambleKind::Data,
            world: WorldId::new(42),
            dialler: NodeId::new(7),
            target: NodeId::new(2),
            nonce: 123,
        };
        write_preamble(&mut a, &p).await.unwrap();
        let got = read_preamble(&mut b, Duration::from_secs(1)).await.unwrap();
        assert_eq!(got, p);

        // No bytes -> timeout.
        let (_a2, mut b2) = tokio::io::duplex(64);
        assert!(matches!(
            read_preamble(&mut b2, Duration::from_millis(20)).await,
            Err(PreambleIoError::Timeout)
        ));
    }
}
