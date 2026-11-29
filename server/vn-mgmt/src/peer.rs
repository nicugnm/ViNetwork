// SPDX-License-Identifier: MIT OR Apache-2.0
//! Peer-credential authorisation of the management socket (contracts rev 3 §5.18 "authorised by peer
//! credentials"; ADR-0001 rev 4 §4 I5 self-test "connecting to the management socket or pipe fails"; threat model
//! FZ-26 "peer-credential checks precede parsing").
//!
//! The kernel reports the connecting process's credentials at `connect()` time (Linux `SO_PEERCRED`; BSD/macOS
//! `getpeereid`, read through Tokio's `UnixStream::peer_cred`). A peer is admitted only if:
//!
//! 1. its uid is the world user (the server's effective uid) or root (only if `allow_root`; mirrors "the world
//!    account and Administrators" on Windows), or an explicitly configured operator uid; and
//! 2. it is **not a child of this world** (no child identity may manage the world, §5.18). Children running under
//!    their own uids are excluded by rule 1; children sharing the world uid (Landlock mode) are excluded by pid via
//!    the supervisor's [`ChildPids`] view. Where the platform reports no pid, the peer is refused unless the policy
//!    explicitly allows it (macOS developer tier).
//!
//! The socket itself is 0600 inside a 0700 directory owned by the world user (defence in depth; see
//! [`crate::server`]).

use std::sync::Arc;

/// Credentials of a connected peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Effective uid.
    pub uid: u32,
    /// Effective gid.
    pub gid: u32,
    /// Process id, if the platform reports one.
    pub pid: Option<i32>,
}

/// The supervisor's live child pids (wired by `vn-server`).
pub trait ChildPids: Send + Sync {
    /// True if `pid` is one of this world's children (script, edge or core).
    fn is_child(&self, pid: i32) -> bool;
}

/// No children known (single-process dev profile, tests).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoChildren;

impl ChildPids for NoChildren {
    fn is_child(&self, _pid: i32) -> bool {
        false
    }
}

/// Why a peer was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Refusal {
    /// The uid is not allowed.
    #[error("uid {0} is not allowed to manage this world")]
    Uid(u32),
    /// The peer is one of the world's children.
    #[error("process {0} is a world child")]
    Child(i32),
    /// The platform reported no pid and the policy requires one.
    #[error("peer pid unavailable")]
    NoPid,
    /// The peer's credentials could not be read.
    #[error("peer credentials unavailable")]
    Unavailable,
}

/// The authorisation policy.
#[derive(Clone)]
pub struct PeerPolicy {
    world_uid: u32,
    allow_root: bool,
    operator_uids: Vec<u32>,
    require_pid: bool,
    children: Arc<dyn ChildPids>,
}

impl core::fmt::Debug for PeerPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeerPolicy")
            .field("world_uid", &self.world_uid)
            .field("allow_root", &self.allow_root)
            .field("operator_uids", &self.operator_uids)
            .field("require_pid", &self.require_pid)
            .finish_non_exhaustive()
    }
}

impl PeerPolicy {
    /// The world user is the server's effective uid; root allowed; pid required on Linux.
    #[cfg(unix)]
    pub fn for_world_user(children: Arc<dyn ChildPids>) -> Self {
        Self::new(rustix::process::geteuid().as_raw(), children)
    }

    /// A policy for an explicit world uid.
    pub fn new(world_uid: u32, children: Arc<dyn ChildPids>) -> Self {
        Self {
            world_uid,
            allow_root: true,
            operator_uids: Vec::new(),
            require_pid: cfg!(any(target_os = "linux", target_os = "android")),
            children,
        }
    }

    /// Allows or refuses uid 0.
    pub fn allow_root(mut self, allow: bool) -> Self {
        self.allow_root = allow;
        self
    }

    /// Adds operator uids (e.g. an admin account that is not the world user).
    pub fn with_operator_uids(mut self, uids: impl IntoIterator<Item = u32>) -> Self {
        self.operator_uids.extend(uids);
        self
    }

    /// Requires (or not) a peer pid.
    pub fn require_pid(mut self, require: bool) -> Self {
        self.require_pid = require;
        self
    }

    /// The world uid.
    pub const fn world_uid(&self) -> u32 {
        self.world_uid
    }

    /// Decides on a peer.
    pub fn authorize(&self, peer: &PeerCredentials) -> Result<(), Refusal> {
        let uid_ok = peer.uid == self.world_uid
            || (self.allow_root && peer.uid == 0)
            || self.operator_uids.contains(&peer.uid);
        if !uid_ok {
            return Err(Refusal::Uid(peer.uid));
        }
        match peer.pid {
            Some(pid) if self.children.is_child(pid) => Err(Refusal::Child(pid)),
            Some(_) => Ok(()),
            None if self.require_pid => Err(Refusal::NoPid),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Kids(Vec<i32>);
    impl ChildPids for Kids {
        fn is_child(&self, pid: i32) -> bool {
            self.0.contains(&pid)
        }
    }

    fn peer(uid: u32, pid: Option<i32>) -> PeerCredentials {
        PeerCredentials { uid, gid: uid, pid }
    }

    #[test]
    fn authorisation_matrix() {
        let p = PeerPolicy::new(1000, Arc::new(Kids(vec![4242]))).require_pid(true);
        assert_eq!(p.authorize(&peer(1000, Some(1))), Ok(()));
        assert_eq!(
            p.authorize(&peer(0, Some(1))),
            Ok(()),
            "root ≈ Administrators"
        );
        assert_eq!(p.authorize(&peer(1001, Some(1))), Err(Refusal::Uid(1001)));
        assert_eq!(
            p.authorize(&peer(1000, Some(4242))),
            Err(Refusal::Child(4242)),
            "no child identity"
        );
        assert_eq!(p.authorize(&peer(0, Some(4242))), Err(Refusal::Child(4242)));
        assert_eq!(p.authorize(&peer(1000, None)), Err(Refusal::NoPid));
        let p = p
            .allow_root(false)
            .with_operator_uids([1500])
            .require_pid(false);
        assert_eq!(p.authorize(&peer(0, Some(1))), Err(Refusal::Uid(0)));
        assert_eq!(p.authorize(&peer(1500, None)), Ok(()));
    }
}
