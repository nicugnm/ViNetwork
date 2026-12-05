// SPDX-License-Identifier: MIT OR Apache-2.0
//! The supervisor ↔ child control channel (ADR-0001 rev 4 §4 I5 "control-pipe messages are fixed-format").
//!
//! One `SOCK_SEQPACKET` Unix socket pair per child (message boundaries kept; descriptors ride `SCM_RIGHTS` on the
//! message they belong to). The child inherits its end as the only extra descriptor; the number is passed in argv
//! (not a secret). Every bus link descriptor, certificate and command arrives over it.
//!
//! Encoding (`[INVENTED]` v2): `type u8` then fixed fields, little-endian; byte strings are `u32 len ‖ bytes`;
//! at most [`MAX_MESSAGE`] bytes and [`MAX_FDS`] descriptors per message. [`Msg::decode`] is total (never panics,
//! never allocates more than its input) because the supervisor parses child messages and children are not trusted.
//! `Start` carries the child's specification as JSON; only children parse it (the supervisor is trusted by them).
//!
//! v2 (wave 3): requests the supervisor relays (`AllocNode`, `Issue`) carry a request id that their answers
//! (`NodeAllocated`, `Issued`, `Failed`) echo, so a late or lost answer can never reach another child (T4code-16).
//! The supervisor sends with `MSG_DONTWAIT` ([`Sender::try_send`]): a child that stops reading is killed, never
//! waited for (T4secu-6).

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
};

/// Largest control message (bytes).
pub const MAX_MESSAGE: usize = 256 * 1024;
/// Most descriptors per message.
pub const MAX_FDS: usize = 4;
/// Largest byte string in a message.
const MAX_BYTES: usize = 128 * 1024;
/// Most certificates in a chain.
const MAX_CHAIN: usize = 4;
/// Most rows in a [`Msg::Children`] table.
pub const MAX_CHILD_ROWS: usize = 256;
/// Longest child name in a [`Msg::Children`] row.
pub const MAX_CHILD_NAME: usize = 32;
/// Most NodeIds in one [`Msg::Deny`].
pub const MAX_DENY: usize = 4096;
/// Largest resource name in a reload request (`vn_types::ResourceId` is at most 64 bytes).
pub const MAX_RELOAD_ONLY: usize = 64;
/// Largest reload outcome (JSON, [`crate::scripts::ReloadReport`] or `vn_mgmt::backend::ReloadOutcome`).
pub const MAX_RELOAD_OUTCOME: usize = 16 * 1024;
/// Largest [`Msg::Backup`] body (the cell manager's part, `crate::backup::MAX_CM_PART`, plus its header).
pub const MAX_BACKUP_BODY: usize = 248 * 1024;
/// [`Msg::Backup`] step: mgmt asks for a backup.
pub const BACKUP_REQUEST: u8 = 1;
/// [`Msg::Backup`] step: the supervisor asks cm for its image.
pub const BACKUP_CM_IMAGE: u8 = 2;
/// [`Msg::Backup`] step: cm's part.
pub const BACKUP_CM_PART: u8 = 3;
/// [`Msg::Backup`] step: the supervisor asks store to cut and write.
pub const BACKUP_WRITE: u8 = 4;
/// [`Msg::Backup`] step: the outcome.
pub const BACKUP_RESULT: u8 = 5;
/// [`Msg::Backup`] step: cm could not take its image (body: message).
pub const BACKUP_FAILED: u8 = 6;
/// [`Msg::KickResult`]: the session was live and is kicked.
pub const KICK_DONE: u8 = 1;
/// [`Msg::KickResult`]: no such live session.
pub const KICK_NOT_FOUND: u8 = 2;
/// [`Msg::KickResult`]: no `auth` could be asked.
pub const KICK_UNAVAILABLE: u8 = 3;

/// One row of the supervisor's child table, as the `mgmt` child receives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildRow {
    /// Name (`cm`, `sim-0`, ...; ≤ [`MAX_CHILD_NAME`] bytes).
    pub name: Vec<u8>,
    /// Kind code ([`crate::plan::ChildKind::code`]).
    pub kind: u8,
    /// OS pid (0 when not running).
    pub pid: u32,
    /// [`ChildState`] code.
    pub state: u8,
    /// Restarts since the world started.
    pub restarts: u32,
}

/// A child's state in [`ChildRow::state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildState {
    /// Spawned, not ready yet.
    Starting = 0,
    /// Ready.
    Ready = 1,
    /// Dead, being restarted.
    Restarting = 2,
    /// Not restarted again (scoped safe mode) or failed to restart.
    Failed = 3,
}

impl ChildState {
    /// From a wire code.
    pub const fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => ChildState::Starting,
            1 => ChildState::Ready,
            2 => ChildState::Restarting,
            3 => ChildState::Failed,
            _ => return None,
        })
    }
    /// The spelling `vn admin status` shows.
    pub const fn as_str(self) -> &'static str {
        match self {
            ChildState::Starting => "starting",
            ChildState::Ready => "ready",
            ChildState::Restarting => "restarting",
            ChildState::Failed => "failed",
        }
    }
}

/// One control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    // --- supervisor → child -------------------------------------------------------------------------------
    /// The child's specification (JSON, [`crate::child::ChildSpec`]).
    Start(Vec<u8>),
    /// The child's certificate chain (leaf first) and the world root.
    Credentials {
        /// Leaf, then intermediates.
        chain: Vec<Vec<u8>>,
        /// Root certificate.
        root: Vec<u8>,
    },
    /// A bus link to `peer` (one descriptor attached).
    Link {
        /// Peer node.
        peer: u32,
        /// Peer child kind ([`crate::plan::ChildKind`] code).
        peer_kind: u8,
        /// This end runs the TLS client.
        client: bool,
    },
    /// Stop gracefully.
    Stop,
    /// (to `cm`) allocate a NodeId for a new child of `kind`.
    AllocNode {
        /// Request id (echoed by the answer).
        req: u32,
        /// Child kind code.
        kind: u8,
    },
    /// (to `ca`) issue a per-spawn child certificate for `node` of `kind` answering `csr`.
    Issue {
        /// Request id (echoed by the answer).
        req: u32,
        /// Node.
        node: u32,
        /// Child kind code.
        kind: u8,
        /// The child's CSR (DER).
        csr: Vec<u8>,
    },
    /// (to `cm`, `ca`) a child exited: deny-list its NodeId everywhere (contracts B11). To `cm`, a script child's
    /// crash ring rides along as one descriptor (ADR-0001 I3; the supervisor never reads it).
    ChildExited {
        /// Node.
        node: u32,
        /// Child kind code.
        kind: u8,
    },
    /// (to `edge`) every self-test passed: public listeners may open (contracts TD4).
    GoPublic,
    /// (to `cm`) the store is `store`: start the bus endpoint (leases, sweeps) once its link is up (T4code-1).
    Serve {
        /// The store's node.
        store: u32,
    },
    /// (to `mgmt`) the supervisor's child table (`vn admin status`, and the pids refused as peers, §5.18).
    Children(Vec<ChildRow>),
    /// (to every bus child) these NodeIds exited: merge them into the CA peer verifier's deny-list (B11).
    Deny {
        /// Denied nodes.
        nodes: Vec<u32>,
    },
    /// (to `auth`) quarantine `session` (Q2: disconnect, rejoin delay), attributed by `cm` from a crash ring (Q5).
    Quarantine {
        /// The session.
        session: u64,
        /// Why (1 = crash-ring attribution).
        reason: u8,
    },
    /// (test hook, `--seed-abort`) abort the process while handling the next attributed input (ADR-0001 I3).
    SeedAbort,
    /// (to `edge`, `sim-N`) re-read `<world>/resources/` and apply what changed (dev hot reload, contracts §5.6);
    /// `only`: one resource name, empty for every changed one. Answered by [`Msg::Reloaded`].
    Reload {
        /// Request id (echoed by the answer).
        req: u32,
        /// Resource name or empty (≤ [`MAX_RELOAD_ONLY`] bytes).
        only: Vec<u8>,
    },
    /// An auth lane to `peer` (one `SOCK_SEQPACKET` descriptor attached; [`crate::lane`]): to `auth` naming an
    /// `edge` or `front` child, to those naming `auth`.
    Lane {
        /// The peer's node (0 for `front`, which is not on the bus).
        peer: u32,
        /// The peer's kind ([`crate::plan::ChildKind`] code).
        peer_kind: u8,
    },
    /// (from the edge, every second; relayed by the supervisor to `mgmt`) the sessions bound at the gateway now, for
    /// `vn admin status` in the child layout (W3code-10).
    Load {
        /// Bound sessions.
        sessions: u32,
    },
    /// `vn admin backup` in the child layout (`crate::backup`): `step` [`BACKUP_REQUEST`] (mgmt → supervisor, a
    /// JSON `BackupRequest`), [`BACKUP_CM_IMAGE`] (supervisor → cm), [`BACKUP_CM_PART`] (cm → supervisor, the
    /// encoded part or [`BACKUP_FAILED`] with a message), [`BACKUP_WRITE`] (supervisor → store, the part),
    /// [`BACKUP_RESULT`] (store → supervisor → mgmt, a JSON `crate::backup::Reply`).
    Backup {
        /// Request id (the supervisor's between it and cm/store; mgmt's between mgmt and the supervisor).
        req: u32,
        /// The step.
        step: u8,
        /// The step's body (≤ [`MAX_BACKUP_BODY`] bytes).
        body: Vec<u8>,
    },
    /// (to `plugins`) the plugin worker of its [`Msg::PluginSpawn`] runs as `pid` (a sandboxed `plugin-N` child).
    PluginSpawned {
        /// The request.
        req: u32,
        /// The worker's pid.
        pid: u32,
    },
    /// (to `plugins`) the plugin worker `pid` exited (the plugin host restarts it; the supervisor never does).
    PluginExited {
        /// The worker's pid.
        pid: u32,
    },
    /// (to `plugins`) the resources' names and `plugin:` grants of resources `generation` (ADR-0013 §D4): one sealed
    /// memfd attached holding `len` bytes of JSON ([`crate::plugins::GrantTable`], ≤
    /// [`crate::plugins::MAX_GRANT_TABLE`]). Sent after `Start` and after every reload the supervisor accepted; the
    /// `plugins` child reads no resource file.
    PluginGrants {
        /// The table's generation (a newer one replaces an older one; an older one is ignored).
        generation: u64,
        /// Bytes in the memfd.
        len: u32,
    },
    /// Certificate renewal of a running child (ADR-0001 §4 I5, contracts §5.7: child certificates live ≤24 h): (from
    /// a child, `req` 0) a CSR of its own key and its current leaf; (to `ca`) the same with the supervisor's request
    /// id, answered by [`Msg::Issued`] or [`Msg::Failed`]; the child gets the new chain as [`Msg::Credentials`].
    Renew {
        /// Request id (0 from the child).
        req: u32,
        /// The child's NodeId (must be the one the supervisor allocated it).
        node: u32,
        /// The child's current leaf certificate (DER).
        presented: Vec<u8>,
        /// The CSR (DER).
        csr: Vec<u8>,
    },
    /// `vn admin kick` (J5, W6code-24): (from `mgmt`) kick `session`; (to `auth`) kick it: close it at once (receivers
    /// despawn its avatar) and evict it from its gateway.
    Kick {
        /// Request id (echoed by [`Msg::KickResult`]).
        req: u32,
        /// The session.
        session: u64,
    },
    /// The answer to [`Msg::Kick`] (from `auth`, then to `mgmt`): [`KICK_DONE`], [`KICK_NOT_FOUND`] or
    /// [`KICK_UNAVAILABLE`].
    KickResult {
        /// The request.
        req: u32,
        /// The outcome.
        outcome: u8,
    },
    /// (to `mgmt`) the answer to its [`Msg::ReloadRequest`]: a `vn_mgmt::backend::ReloadOutcome` (JSON).
    ReloadResult {
        /// The request.
        req: u32,
        /// JSON (≤ [`MAX_RELOAD_OUTCOME`] bytes).
        outcome: Vec<u8>,
    },
    // --- child → supervisor -------------------------------------------------------------------------------
    /// The child's CSR for `node`.
    Csr {
        /// Node.
        node: u32,
        /// CSR DER.
        der: Vec<u8>,
    },
    /// The child is ready; its self-test result.
    Ready {
        /// Node (0 for `ca`).
        node: u32,
        /// World t0 (`cm` only; else 0).
        t0_ms: u64,
        /// Self-test failures (bit set = check failed; [`crate::sandbox::Check`]).
        selftest_failed: u32,
        /// Sandbox barriers in force ([`crate::sandbox::Barriers`] bits).
        barriers: u32,
    },
    /// (from `cm`) the allocated node.
    NodeAllocated {
        /// The request.
        req: u32,
        /// Node.
        node: u32,
    },
    /// (from `ca`) the issued chain.
    Issued {
        /// The request.
        req: u32,
        /// Leaf, then intermediates.
        chain: Vec<Vec<u8>>,
        /// Root.
        root: Vec<u8>,
    },
    /// (from `sim-N`) tick statistics (fixed-format; the supervisor's run summary).
    TickStats {
        /// Ticks run.
        ticks: u64,
        /// p50 (µs).
        p50_us: u32,
        /// p99 (µs).
        p99_us: u32,
        /// p99.9 (µs).
        p999_us: u32,
        /// Longest (µs).
        max_us: u32,
        /// Hosted entities.
        entities: u32,
        /// Avatars spawned.
        avatars: u64,
        /// Cell changes seen.
        cell_changes: u64,
        /// Overrunning ticks.
        overruns: u64,
        /// XOR of a hash of every hosted EntityId (the entity census: 0 lost, 0 duplicated).
        census_xor: u64,
        /// Wrapping sum of the same hashes.
        census_sum: u64,
        /// Entities this worker is handing off (OFFERING holdings, not in its census: a census short by n while the
        /// workers offer n is a handoff in flight, not a loss; A4).
        offering: u64,
    },
    /// (from `sim-N`) the sim executor's script counters (fixed-format; the supervisor's run summary, M2).
    ScriptStats {
        /// `player.joined` deliveries.
        joined: u64,
        /// Client events delivered to handlers.
        events_in: u64,
        /// Client events refused.
        events_refused: u64,
        /// Server events sent (per session).
        events_out: u64,
        /// Server events dropped.
        events_dropped: u64,
        /// Entities scripts spawned.
        spawned: u64,
        /// Script component writes.
        component_writes: u64,
        /// Unenforceable-deadline escalations.
        escalations: u64,
    },
    /// (from `edge`) the client listener: bound (`ok`) or the bind failed.
    Listening {
        /// Bound.
        ok: bool,
    },
    /// (from `cm`) the bus endpoint runs (answer to [`Msg::Serve`]).
    Serving,
    /// (from `cm`) a dead child's crash ring attributed the fault to `session` and the Cell was the child's (Q5).
    Attributed {
        /// The dead child's node.
        node: u32,
        /// The session.
        session: u64,
        /// The entity whose input was being applied.
        entity: u64,
        /// The Cell (held by `node` at its exit).
        cell: u32,
    },
    /// (from `mgmt`) `vn admin reload`: reload the world's resources in every child that runs them.
    ReloadRequest {
        /// Request id (echoed by [`Msg::ReloadResult`]).
        req: u32,
        /// Resource name or empty (≤ [`MAX_RELOAD_ONLY`] bytes).
        only: Vec<u8>,
    },
    /// (from `edge`, `sim-N`) the answer to [`Msg::Reload`]: a [`crate::scripts::ReloadReport`] (JSON).
    Reloaded {
        /// The request.
        req: u32,
        /// JSON (≤ [`MAX_RELOAD_OUTCOME`] bytes).
        outcome: Vec<u8>,
    },
    /// (from `plugins`) start the plugin worker of `group` (its index in `[[plugins.plugin]]` group order) with the
    /// attached descriptor as its IPC socket (one descriptor attached). Answered by [`Msg::PluginSpawned`] or
    /// [`Msg::Failed`].
    PluginSpawn {
        /// Request id (echoed by the answer).
        req: u32,
        /// The group's index.
        group: u16,
    },
    /// (from `plugins`) kill the plugin worker `pid` (only a worker of this world's plugin host).
    PluginKill {
        /// The worker's pid.
        pid: u32,
    },
    /// A request failed.
    Failed {
        /// The request (0: none).
        req: u32,
        /// Code.
        code: u16,
        /// Message (UTF-8, ≤ 1 KiB, control characters stripped by the reader).
        message: Vec<u8>,
    },
}

/// A malformed message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed control message: {0}")]
pub struct Malformed(pub &'static str);

struct R<'a> {
    b: &'a [u8],
}

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        if self.b.len() < n {
            return Err(Malformed("truncated"));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8, Malformed> {
        self.take(1)?.first().copied().ok_or(Malformed("truncated"))
    }
    fn u16(&mut self) -> Result<u16, Malformed> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes(
            s.try_into().map_err(|_| Malformed("u16"))?,
        ))
    }
    fn u32(&mut self) -> Result<u32, Malformed> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes(
            s.try_into().map_err(|_| Malformed("u32"))?,
        ))
    }
    fn u64(&mut self) -> Result<u64, Malformed> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes(
            s.try_into().map_err(|_| Malformed("u64"))?,
        ))
    }
    fn bool(&mut self) -> Result<bool, Malformed> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed("bool")),
        }
    }
    fn bytes(&mut self, max: usize) -> Result<Vec<u8>, Malformed> {
        let n = usize::try_from(self.u32()?).map_err(|_| Malformed("length"))?;
        if n > max {
            return Err(Malformed("byte string too long"));
        }
        Ok(self.take(n)?.to_vec())
    }
    fn chain(&mut self) -> Result<Vec<Vec<u8>>, Malformed> {
        let n = usize::from(self.u8()?);
        if n == 0 || n > MAX_CHAIN {
            return Err(Malformed("chain length"));
        }
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(self.bytes(MAX_BYTES)?);
        }
        Ok(v)
    }
    fn end(&self) -> Result<(), Malformed> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Malformed("trailing bytes"))
        }
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    let n = u32::try_from(b.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(b);
}

fn put_chain(out: &mut Vec<u8>, chain: &[Vec<u8>]) {
    out.push(u8::try_from(chain.len()).unwrap_or(u8::MAX));
    for c in chain {
        put_bytes(out, c);
    }
}

impl Msg {
    /// Encodes the message.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        let u32le = |o: &mut Vec<u8>, v: u32| o.extend_from_slice(&v.to_le_bytes());
        let u64le = |o: &mut Vec<u8>, v: u64| o.extend_from_slice(&v.to_le_bytes());
        match self {
            Msg::Start(spec) => {
                o.push(1);
                put_bytes(&mut o, spec);
            }
            Msg::Credentials { chain, root } => {
                o.push(2);
                put_chain(&mut o, chain);
                put_bytes(&mut o, root);
            }
            Msg::Link {
                peer,
                peer_kind,
                client,
            } => {
                o.push(3);
                u32le(&mut o, *peer);
                o.push(*peer_kind);
                o.push(u8::from(*client));
            }
            Msg::Stop => o.push(4),
            Msg::AllocNode { req, kind } => {
                o.push(5);
                u32le(&mut o, *req);
                o.push(*kind);
            }
            Msg::Issue {
                req,
                node,
                kind,
                csr,
            } => {
                o.push(6);
                u32le(&mut o, *req);
                u32le(&mut o, *node);
                o.push(*kind);
                put_bytes(&mut o, csr);
            }
            Msg::ChildExited { node, kind } => {
                o.push(7);
                u32le(&mut o, *node);
                o.push(*kind);
            }
            Msg::GoPublic => o.push(8),
            Msg::Serve { store } => {
                o.push(9);
                u32le(&mut o, *store);
            }
            Msg::Children(rows) => {
                o.push(10);
                let n = rows.len().min(MAX_CHILD_ROWS);
                o.extend_from_slice(&u16::try_from(n).unwrap_or(0).to_le_bytes());
                for r in rows.iter().take(n) {
                    let name = r
                        .name
                        .get(..r.name.len().min(MAX_CHILD_NAME))
                        .unwrap_or_default();
                    o.push(u8::try_from(name.len()).unwrap_or(0));
                    o.extend_from_slice(name);
                    o.push(r.kind);
                    u32le(&mut o, r.pid);
                    o.push(r.state);
                    u32le(&mut o, r.restarts);
                }
            }
            Msg::Deny { nodes } => {
                o.push(11);
                let n = nodes.len().min(MAX_DENY);
                o.extend_from_slice(&u16::try_from(n).unwrap_or(0).to_le_bytes());
                for v in nodes.iter().take(n) {
                    u32le(&mut o, *v);
                }
            }
            Msg::Quarantine { session, reason } => {
                o.push(12);
                u64le(&mut o, *session);
                o.push(*reason);
            }
            Msg::SeedAbort => o.push(13),
            Msg::Reload { req, only } => {
                o.push(14);
                u32le(&mut o, *req);
                put_bytes(
                    &mut o,
                    only.get(..only.len().min(MAX_RELOAD_ONLY))
                        .unwrap_or_default(),
                );
            }
            Msg::Lane { peer, peer_kind } => {
                o.push(28);
                u32le(&mut o, *peer);
                o.push(*peer_kind);
            }
            Msg::Load { sessions } => {
                o.push(29);
                u32le(&mut o, *sessions);
            }
            Msg::PluginSpawn { req, group } => {
                o.push(31);
                u32le(&mut o, *req);
                o.extend_from_slice(&group.to_le_bytes());
            }
            Msg::PluginSpawned { req, pid } => {
                o.push(32);
                u32le(&mut o, *req);
                u32le(&mut o, *pid);
            }
            Msg::PluginKill { pid } => {
                o.push(33);
                u32le(&mut o, *pid);
            }
            Msg::PluginExited { pid } => {
                o.push(34);
                u32le(&mut o, *pid);
            }
            Msg::PluginGrants { generation, len } => {
                o.push(37);
                u64le(&mut o, *generation);
                u32le(&mut o, *len);
            }
            Msg::Renew {
                req,
                node,
                presented,
                csr,
            } => {
                o.push(38);
                u32le(&mut o, *req);
                u32le(&mut o, *node);
                put_bytes(&mut o, presented);
                put_bytes(&mut o, csr);
            }
            Msg::Backup { req, step, body } => {
                o.push(30);
                u32le(&mut o, *req);
                o.push(*step);
                put_bytes(
                    &mut o,
                    body.get(..body.len().min(MAX_BACKUP_BODY))
                        .unwrap_or_default(),
                );
            }
            Msg::Kick { req, session } => {
                o.push(35);
                u32le(&mut o, *req);
                u64le(&mut o, *session);
            }
            Msg::KickResult { req, outcome } => {
                o.push(36);
                u32le(&mut o, *req);
                o.push(*outcome);
            }
            Msg::ReloadResult { req, outcome } => {
                o.push(15);
                u32le(&mut o, *req);
                put_bytes(
                    &mut o,
                    outcome
                        .get(..outcome.len().min(MAX_RELOAD_OUTCOME))
                        .unwrap_or_default(),
                );
            }
            Msg::ReloadRequest { req, only } => {
                o.push(25);
                u32le(&mut o, *req);
                put_bytes(
                    &mut o,
                    only.get(..only.len().min(MAX_RELOAD_ONLY))
                        .unwrap_or_default(),
                );
            }
            Msg::Reloaded { req, outcome } => {
                o.push(26);
                u32le(&mut o, *req);
                put_bytes(
                    &mut o,
                    outcome
                        .get(..outcome.len().min(MAX_RELOAD_OUTCOME))
                        .unwrap_or_default(),
                );
            }
            Msg::Csr { node, der } => {
                o.push(16);
                u32le(&mut o, *node);
                put_bytes(&mut o, der);
            }
            Msg::Ready {
                node,
                t0_ms,
                selftest_failed,
                barriers,
            } => {
                o.push(17);
                u32le(&mut o, *node);
                u64le(&mut o, *t0_ms);
                u32le(&mut o, *selftest_failed);
                u32le(&mut o, *barriers);
            }
            Msg::NodeAllocated { req, node } => {
                o.push(18);
                u32le(&mut o, *req);
                u32le(&mut o, *node);
            }
            Msg::Issued { req, chain, root } => {
                o.push(19);
                u32le(&mut o, *req);
                put_chain(&mut o, chain);
                put_bytes(&mut o, root);
            }
            Msg::Failed { req, code, message } => {
                o.push(20);
                u32le(&mut o, *req);
                o.extend_from_slice(&code.to_le_bytes());
                put_bytes(
                    &mut o,
                    message.get(..message.len().min(1024)).unwrap_or_default(),
                );
            }
            Msg::TickStats {
                ticks,
                p50_us,
                p99_us,
                p999_us,
                max_us,
                entities,
                avatars,
                cell_changes,
                overruns,
                census_xor,
                census_sum,
                offering,
            } => {
                o.push(21);
                u64le(&mut o, *ticks);
                for v in [p50_us, p99_us, p999_us, max_us, entities] {
                    u32le(&mut o, *v);
                }
                for v in [
                    avatars,
                    cell_changes,
                    overruns,
                    census_xor,
                    census_sum,
                    offering,
                ] {
                    u64le(&mut o, *v);
                }
            }
            Msg::ScriptStats {
                joined,
                events_in,
                events_refused,
                events_out,
                events_dropped,
                spawned,
                component_writes,
                escalations,
            } => {
                o.push(27);
                for v in [
                    joined,
                    events_in,
                    events_refused,
                    events_out,
                    events_dropped,
                    spawned,
                    component_writes,
                    escalations,
                ] {
                    u64le(&mut o, *v);
                }
            }
            Msg::Listening { ok } => {
                o.push(22);
                o.push(u8::from(*ok));
            }
            Msg::Serving => o.push(23),
            Msg::Attributed {
                node,
                session,
                entity,
                cell,
            } => {
                o.push(24);
                u32le(&mut o, *node);
                u64le(&mut o, *session);
                u64le(&mut o, *entity);
                u32le(&mut o, *cell);
            }
        }
        o
    }

    /// Decodes one message (total: every input either decodes exactly or is refused).
    pub fn decode(b: &[u8]) -> Result<Msg, Malformed> {
        if b.len() > MAX_MESSAGE {
            return Err(Malformed("too long"));
        }
        let mut r = R { b };
        let m = match r.u8()? {
            1 => Msg::Start(r.bytes(MAX_BYTES)?),
            2 => Msg::Credentials {
                chain: r.chain()?,
                root: r.bytes(MAX_BYTES)?,
            },
            3 => Msg::Link {
                peer: r.u32()?,
                peer_kind: r.u8()?,
                client: r.bool()?,
            },
            4 => Msg::Stop,
            5 => Msg::AllocNode {
                req: r.u32()?,
                kind: r.u8()?,
            },
            6 => Msg::Issue {
                req: r.u32()?,
                node: r.u32()?,
                kind: r.u8()?,
                csr: r.bytes(MAX_BYTES)?,
            },
            7 => Msg::ChildExited {
                node: r.u32()?,
                kind: r.u8()?,
            },
            8 => Msg::GoPublic,
            9 => Msg::Serve { store: r.u32()? },
            10 => {
                let n = usize::from(r.u16()?);
                if n > MAX_CHILD_ROWS {
                    return Err(Malformed("too many child rows"));
                }
                // Each row is at least 11 bytes: never reserve more than the input can hold.
                let mut rows = Vec::with_capacity(n.min(r.b.len() / 11));
                for _ in 0..n {
                    let len = usize::from(r.u8()?);
                    if len > MAX_CHILD_NAME {
                        return Err(Malformed("child name too long"));
                    }
                    rows.push(ChildRow {
                        name: r.take(len)?.to_vec(),
                        kind: r.u8()?,
                        pid: r.u32()?,
                        state: r.u8()?,
                        restarts: r.u32()?,
                    });
                }
                Msg::Children(rows)
            }
            11 => {
                let n = usize::from(r.u16()?);
                if n > MAX_DENY {
                    return Err(Malformed("deny list too long"));
                }
                let mut nodes = Vec::with_capacity(n.min(r.b.len() / 4));
                for _ in 0..n {
                    nodes.push(r.u32()?);
                }
                Msg::Deny { nodes }
            }
            12 => Msg::Quarantine {
                session: r.u64()?,
                reason: r.u8()?,
            },
            13 => Msg::SeedAbort,
            14 => Msg::Reload {
                req: r.u32()?,
                only: r.bytes(MAX_RELOAD_ONLY)?,
            },
            15 => Msg::ReloadResult {
                req: r.u32()?,
                outcome: r.bytes(MAX_RELOAD_OUTCOME)?,
            },
            35 => Msg::Kick {
                req: r.u32()?,
                session: r.u64()?,
            },
            36 => Msg::KickResult {
                req: r.u32()?,
                outcome: r.u8()?,
            },
            16 => Msg::Csr {
                node: r.u32()?,
                der: r.bytes(MAX_BYTES)?,
            },
            17 => Msg::Ready {
                node: r.u32()?,
                t0_ms: r.u64()?,
                selftest_failed: r.u32()?,
                barriers: r.u32()?,
            },
            18 => Msg::NodeAllocated {
                req: r.u32()?,
                node: r.u32()?,
            },
            19 => Msg::Issued {
                req: r.u32()?,
                chain: r.chain()?,
                root: r.bytes(MAX_BYTES)?,
            },
            20 => Msg::Failed {
                req: r.u32()?,
                code: r.u16()?,
                message: r.bytes(1024)?,
            },
            21 => Msg::TickStats {
                ticks: r.u64()?,
                p50_us: r.u32()?,
                p99_us: r.u32()?,
                p999_us: r.u32()?,
                max_us: r.u32()?,
                entities: r.u32()?,
                avatars: r.u64()?,
                cell_changes: r.u64()?,
                overruns: r.u64()?,
                census_xor: r.u64()?,
                census_sum: r.u64()?,
                offering: r.u64()?,
            },
            22 => Msg::Listening { ok: r.bool()? },
            23 => Msg::Serving,
            24 => Msg::Attributed {
                node: r.u32()?,
                session: r.u64()?,
                entity: r.u64()?,
                cell: r.u32()?,
            },
            27 => Msg::ScriptStats {
                joined: r.u64()?,
                events_in: r.u64()?,
                events_refused: r.u64()?,
                events_out: r.u64()?,
                events_dropped: r.u64()?,
                spawned: r.u64()?,
                component_writes: r.u64()?,
                escalations: r.u64()?,
            },
            28 => Msg::Lane {
                peer: r.u32()?,
                peer_kind: r.u8()?,
            },
            29 => Msg::Load { sessions: r.u32()? },
            31 => Msg::PluginSpawn {
                req: r.u32()?,
                group: u16::from_le_bytes(r.take(2)?.try_into().map_err(|_| Malformed("u16"))?),
            },
            32 => Msg::PluginSpawned {
                req: r.u32()?,
                pid: r.u32()?,
            },
            33 => Msg::PluginKill { pid: r.u32()? },
            34 => Msg::PluginExited { pid: r.u32()? },
            37 => Msg::PluginGrants {
                generation: r.u64()?,
                len: r.u32()?,
            },
            38 => Msg::Renew {
                req: r.u32()?,
                node: r.u32()?,
                presented: r.bytes(MAX_BYTES)?,
                csr: r.bytes(MAX_BYTES)?,
            },
            30 => Msg::Backup {
                req: r.u32()?,
                step: r.u8()?,
                body: r.bytes(MAX_BACKUP_BODY)?,
            },
            25 => Msg::ReloadRequest {
                req: r.u32()?,
                only: r.bytes(MAX_RELOAD_ONLY)?,
            },
            26 => Msg::Reloaded {
                req: r.u32()?,
                outcome: r.bytes(MAX_RELOAD_OUTCOME)?,
            },
            _ => return Err(Malformed("unknown type")),
        };
        r.end()?;
        Ok(m)
    }
}

/// A control-channel failure.
#[derive(Debug, thiserror::Error)]
pub enum CtlError {
    /// I/O.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The peer closed the channel.
    #[error("control channel closed")]
    Closed,
    /// The peer's receive queue is full (non-blocking send).
    #[error("control channel full: the peer is not reading")]
    Full,
    /// A malformed message.
    #[error(transparent)]
    Malformed(#[from] Malformed),
}

#[cfg(target_os = "linux")]
const SEND_NOSIGNAL: SendFlags = SendFlags::NOSIGNAL;
#[cfg(not(target_os = "linux"))]
const SEND_NOSIGNAL: SendFlags = SendFlags::empty();

#[cfg(not(target_os = "linux"))]
fn set_cloexec_and_nosigpipe(fd: &OwnedFd) -> std::io::Result<()> {
    rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC).map_err(std::io::Error::from)?;
    #[cfg(target_vendor = "apple")]
    rustix::net::sockopt::set_socket_nosigpipe(fd, true).map_err(std::io::Error::from)?;
    Ok(())
}

/// A connected `SOCK_SEQPACKET` pair (close-on-exec; the spawner clears it on the child's end only while spawning).
pub fn pair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    #[cfg(target_os = "linux")]
    {
        rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(std::io::Error::from)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // macOS/BSD do not support AF_UNIX + SOCK_SEQPACKET (EPROTONOSUPPORT); SOCK_DGRAM preserves message
        // boundaries and SCM_RIGHTS for local unit tests while Linux keeps SOCK_SEQPACKET.
        let (a, b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::empty(),
            None,
        )
        .map_err(std::io::Error::from)?;
        set_cloexec_and_nosigpipe(&a)?;
        set_cloexec_and_nosigpipe(&b)?;
        let _ = rustix::net::sockopt::set_socket_send_buffer_size(&a, MAX_MESSAGE);
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size(&a, MAX_MESSAGE);
        let _ = rustix::net::sockopt::set_socket_send_buffer_size(&b, MAX_MESSAGE);
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size(&b, MAX_MESSAGE);
        Ok((a, b))
    }
}

/// A connected `SOCK_STREAM` pair for one bus link (close-on-exec).
pub fn stream_pair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    #[cfg(target_os = "linux")]
    {
        rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(std::io::Error::from)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (a, b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::empty(),
            None,
        )
        .map_err(std::io::Error::from)?;
        set_cloexec_and_nosigpipe(&a)?;
        set_cloexec_and_nosigpipe(&b)?;
        Ok((a, b))
    }
}

/// Sends `msg` with `fds` attached (blocking while the peer's receive queue is full).
pub fn send(sock: BorrowedFd<'_>, msg: &Msg, fds: &[BorrowedFd<'_>]) -> Result<(), CtlError> {
    send_with(sock, msg, fds, SEND_NOSIGNAL)
}

/// Sends `msg` with `fds` without waiting: a full receive queue is [`CtlError::Full`] (the supervisor kills a child
/// that stops reading instead of blocking its only event thread, T4secu-6).
pub fn try_send(sock: BorrowedFd<'_>, msg: &Msg, fds: &[BorrowedFd<'_>]) -> Result<(), CtlError> {
    send_with(sock, msg, fds, SEND_NOSIGNAL | SendFlags::DONTWAIT)
}

fn send_with(
    sock: BorrowedFd<'_>,
    msg: &Msg,
    fds: &[BorrowedFd<'_>],
    flags: SendFlags,
) -> Result<(), CtlError> {
    let bytes = msg.encode();
    if bytes.len() > MAX_MESSAGE || fds.len() > MAX_FDS {
        return Err(CtlError::Malformed(Malformed("too large to send")));
    }
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut anc = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !anc.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(CtlError::Malformed(Malformed("ancillary space")));
    }
    let n = match rustix::net::sendmsg(sock, &[IoSlice::new(&bytes)], &mut anc, flags) {
        Ok(n) => n,
        #[cfg(target_os = "linux")]
        Err(rustix::io::Errno::AGAIN) => return Err(CtlError::Full),
        #[cfg(not(target_os = "linux"))]
        Err(rustix::io::Errno::AGAIN | rustix::io::Errno::NOBUFS) => return Err(CtlError::Full),
        Err(e) => return Err(CtlError::Io(e.into())),
    };
    if n != bytes.len() {
        return Err(CtlError::Malformed(Malformed("short send")));
    }
    Ok(())
}

/// Receives one message and its descriptors (blocking). Extra descriptors beyond [`MAX_FDS`] are closed.
pub fn recv(sock: BorrowedFd<'_>) -> Result<(Msg, Vec<OwnedFd>), CtlError> {
    let mut buf = vec![0u8; MAX_MESSAGE];
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut anc = RecvAncillaryBuffer::new(&mut space);
    #[cfg(target_os = "linux")]
    let recv_flags = RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let recv_flags = RecvFlags::empty();
    let r = match rustix::net::recvmsg(sock, &mut [IoSliceMut::new(&mut buf)], &mut anc, recv_flags)
    {
        Ok(r) => r,
        #[cfg(not(target_os = "linux"))]
        Err(
            rustix::io::Errno::CONNRESET | rustix::io::Errno::NOTCONN | rustix::io::Errno::PIPE,
        ) => return Err(CtlError::Closed),
        Err(e) => return Err(CtlError::Io(e.into())),
    };
    let mut fds = Vec::new();
    for m in anc.drain() {
        if let RecvAncillaryMessage::ScmRights(it) = m {
            for fd in it {
                if fds.len() < MAX_FDS {
                    #[cfg(not(target_os = "linux"))]
                    let _ = rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC);
                    fds.push(fd);
                }
            }
        }
    }
    if r.bytes == 0 {
        return Err(CtlError::Closed);
    }
    if r.flags.contains(rustix::net::ReturnFlags::TRUNC) {
        return Err(CtlError::Malformed(Malformed("truncated datagram")));
    }
    let msg = Msg::decode(buf.get(..r.bytes).unwrap_or_default())?;
    Ok((msg, fds))
}

/// A clonable sending half (the receiving half is read by one thread).
#[derive(Debug, Clone)]
pub struct Sender(std::sync::Arc<OwnedFd>);

impl Sender {
    /// Wraps a channel end.
    pub fn new(fd: std::sync::Arc<OwnedFd>) -> Self {
        Self(fd)
    }
    /// Sends `msg` with `fds`.
    pub fn send(&self, msg: &Msg, fds: &[BorrowedFd<'_>]) -> Result<(), CtlError> {
        send(self.0.as_fd(), msg, fds)
    }
    /// Sends `msg` with `fds` without waiting ([`try_send`]).
    pub fn try_send(&self, msg: &Msg, fds: &[BorrowedFd<'_>]) -> Result<(), CtlError> {
        try_send(self.0.as_fd(), msg, fds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Msg> {
        vec![
            Msg::Start(b"{}".to_vec()),
            Msg::Credentials {
                chain: vec![vec![1, 2], vec![3]],
                root: vec![4],
            },
            Msg::Link {
                peer: 7,
                peer_kind: 3,
                client: true,
            },
            Msg::Lane {
                peer: 9,
                peer_kind: 6,
            },
            Msg::Load { sessions: 12 },
            Msg::PluginSpawn { req: 5, group: 2 },
            Msg::PluginSpawned { req: 5, pid: 4242 },
            Msg::PluginKill { pid: 4242 },
            Msg::PluginExited { pid: 4242 },
            Msg::PluginGrants {
                generation: 7,
                len: 1 << 20,
            },
            Msg::Renew {
                req: 0,
                node: 9,
                presented: vec![3; 40],
                csr: vec![4; 50],
            },
            Msg::Backup {
                req: 4,
                step: BACKUP_WRITE,
                body: vec![7; 300],
            },
            Msg::Stop,
            Msg::AllocNode { req: 3, kind: 2 },
            Msg::Issue {
                req: 4,
                node: 9,
                kind: 1,
                csr: vec![5; 10],
            },
            Msg::ChildExited { node: 4, kind: 7 },
            Msg::GoPublic,
            Msg::Serve { store: 5 },
            Msg::Children(vec![
                ChildRow {
                    name: b"sim-0".to_vec(),
                    kind: 7,
                    pid: 1234,
                    state: 1,
                    restarts: 2,
                },
                ChildRow {
                    name: Vec::new(),
                    kind: 1,
                    pid: 0,
                    state: 3,
                    restarts: 0,
                },
            ]),
            Msg::Deny {
                nodes: vec![3, 4, 9],
            },
            Msg::Quarantine {
                session: 77,
                reason: 1,
            },
            Msg::SeedAbort,
            Msg::Reload {
                req: 5,
                only: b"example-freeroam-luau".to_vec(),
            },
            Msg::Reload {
                req: 6,
                only: Vec::new(),
            },
            Msg::ReloadResult {
                req: 7,
                outcome: b"{}".to_vec(),
            },
            Msg::Kick {
                req: 11,
                session: 1 << 40,
            },
            Msg::KickResult {
                req: 11,
                outcome: KICK_DONE,
            },
            Msg::ReloadRequest {
                req: 8,
                only: Vec::new(),
            },
            Msg::Reloaded {
                req: 9,
                outcome: b"{\"reloaded\":[]}".to_vec(),
            },
            Msg::ScriptStats {
                joined: 1,
                events_in: 2,
                events_refused: 3,
                events_out: 4,
                events_dropped: 5,
                spawned: 6,
                component_writes: 7,
                escalations: 8,
            },
            Msg::Csr {
                node: 3,
                der: vec![1],
            },
            Msg::Ready {
                node: 2,
                t0_ms: 77,
                selftest_failed: 0,
                barriers: 3,
            },
            Msg::NodeAllocated { req: 3, node: 11 },
            Msg::Issued {
                req: 4,
                chain: vec![vec![9]],
                root: vec![8],
            },
            Msg::Failed {
                req: 4,
                code: 3,
                message: b"no".to_vec(),
            },
            Msg::Listening { ok: true },
            Msg::Serving,
            Msg::Attributed {
                node: 9,
                session: 42,
                entity: 1 << 40,
                cell: 3,
            },
            Msg::TickStats {
                ticks: 1,
                p50_us: 2,
                p99_us: 3,
                p999_us: 4,
                max_us: 5,
                entities: 6,
                avatars: 7,
                cell_changes: 8,
                overruns: 9,
                census_xor: 10,
                census_sum: 11,
                offering: 12,
            },
        ]
    }

    #[test]
    fn round_trip_every_message() {
        for m in all() {
            assert_eq!(Msg::decode(&m.encode()).unwrap(), m);
        }
    }

    #[test]
    fn reload_messages_refuse_oversized_names_and_outcomes() {
        // A hand-built Reload (type 14) whose name exceeds MAX_RELOAD_ONLY.
        let mut b = vec![14u8];
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&u32::try_from(MAX_RELOAD_ONLY + 1).unwrap().to_le_bytes());
        b.extend(std::iter::repeat_n(b'a', MAX_RELOAD_ONLY + 1));
        assert!(Msg::decode(&b).is_err());
        // Reloaded (type 26) above MAX_RELOAD_OUTCOME.
        let mut b = vec![26u8];
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&u32::try_from(MAX_RELOAD_OUTCOME + 1).unwrap().to_le_bytes());
        b.extend(std::iter::repeat_n(b'{', MAX_RELOAD_OUTCOME + 1));
        assert!(Msg::decode(&b).is_err());
        // The encoder never writes more than the decoder accepts.
        let m = Msg::Reloaded {
            req: 1,
            outcome: vec![b'x'; MAX_RELOAD_OUTCOME + 10],
        };
        match Msg::decode(&m.encode()).unwrap() {
            Msg::Reloaded { outcome, .. } => assert_eq!(outcome.len(), MAX_RELOAD_OUTCOME),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn decoder_is_total_on_prefixes_and_flips() {
        for m in all() {
            let b = m.encode();
            for n in 0..b.len() {
                let _ = Msg::decode(&b[..n]); // must not panic
                assert!(Msg::decode(&b[..n]).is_err() || n == b.len());
            }
            for i in 0..b.len() {
                for bit in 0..8 {
                    let mut c = b.clone();
                    c[i] ^= 1 << bit;
                    let _ = Msg::decode(&c);
                }
            }
            let mut long = b.clone();
            long.push(0);
            assert!(Msg::decode(&long).is_err(), "trailing bytes refused");
        }
        assert!(Msg::decode(&[2, 0]).is_err(), "empty chain refused");
        assert!(Msg::decode(&[2, 9]).is_err(), "long chain refused");
        let mut huge = vec![1u8];
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(Msg::decode(&huge).is_err());
        // Row and deny counts above the caps are refused before anything is read.
        assert!(Msg::decode(&[10, 0xFF, 0xFF]).is_err(), "too many rows");
        assert!(
            Msg::decode(&[11, 0xFF, 0xFF]).is_err(),
            "deny list too long"
        );
        assert!(Msg::decode(&[10, 1, 0, 33]).is_err(), "child name too long");
    }

    #[test]
    fn a_child_that_stops_reading_is_reported_full_not_waited_for() {
        let (a, _b) = pair().unwrap();
        // Nobody reads `_b`: the queue fills and the non-blocking send reports it instead of blocking.
        let big = Msg::Start(vec![0u8; 64 * 1024]);
        let mut full = false;
        for _ in 0..10_000 {
            match try_send(a.as_fd(), &big, &[]) {
                Ok(()) => {}
                Err(CtlError::Full) => {
                    full = true;
                    break;
                }
                Err(e) => panic!("unexpected error {e}"),
            }
        }
        assert!(full, "the queue never filled");
    }

    #[test]
    fn descriptors_cross_the_channel() {
        let (a, b) = pair().unwrap();
        let (x, y) = stream_pair().unwrap();
        send(
            a.as_fd(),
            &Msg::Link {
                peer: 5,
                peer_kind: 1,
                client: false,
            },
            &[x.as_fd()],
        )
        .unwrap();
        let (m, fds) = recv(b.as_fd()).unwrap();
        assert!(matches!(m, Msg::Link { peer: 5, .. }));
        assert_eq!(fds.len(), 1);
        // The received descriptor is the same socket: bytes written on y arrive on it.
        use std::io::{Read, Write};
        let mut got = std::os::unix::net::UnixStream::from(fds.into_iter().next().unwrap());
        let mut other = std::os::unix::net::UnixStream::from(y);
        other.write_all(b"hi").unwrap();
        let mut buf = [0u8; 2];
        got.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hi");
        drop(x);
        drop(a);
        assert!(matches!(recv(b.as_fd()), Err(CtlError::Closed)));
    }
}
