// SPDX-License-Identifier: MIT OR Apache-2.0
//! Session, identity and lock records (ADR-0008 §D3 table, §D10 M1 row): framework-internal metadata, never an owner
//! database (D11) and never keys or credentials (S3).
//!
//! | Record | Key (partition key) | Writer | Rule at apply |
//! |---|---|---|---|
//! | [`SessionEntry`] | `(PlayerId, SessionId)` (PlayerId) | `auth` (bus `SessionRecord`) | the highest `version` per session wins; ≤ [`MAX_SESSIONS_PER_PLAYER`] per player, oldest closed first |
//! | [`IdentityLink`] | `hash(provider, subject)` | `auth` | insert once; a different account for the same subject is a `Conflict` (never overwritten) |
//! | [`LockRecord`] | `PlayerId` | the placer (cm) / the Cell at linger end (L11) | `version` must increase; `ClearLock` only at the stored version |
//!
//! Retention: sessions are pruned 30 days after their last update `[INVENTED]`; identity links live until erased
//! (§D9, `TODO(M2)` privacy hooks); locks until cleared. Every record is bounded and encoded with the `vn-types`
//! codec inside the partition state (record-envelope tags apply to the whole snapshot, ADR-0008 §D2).

use std::collections::BTreeMap;

use vn_types::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use vn_types::{BoundedBytes, BoundedString, NodeId, PlayerId, SessionId, UnixMillis};

/// Session records kept per player `[INVENTED]` (reconnect storms create several).
pub const MAX_SESSIONS_PER_PLAYER: usize = 16;
/// Session retention after the last update: 30 days `[INVENTED]` (ADR-0008 §D3).
pub const SESSION_RETENTION_MS: u64 = 30 * 24 * 3600 * 1000;
/// Largest lock payload (ADR-0008 §D3: ≤1 KB).
pub const MAX_LOCK_BYTES: usize = 1024;
/// Most records of each kind in one partition state `[INVENTED]` (50k players × 16 sessions / 16 partitions).
pub const MAX_RECORDS: usize = 1 << 20;

/// Session state as `auth` publishes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionState {
    /// Bound and active.
    Active,
    /// Disconnected, lingering (resume possible).
    Linger,
    /// Closed.
    Closed,
}

impl SessionState {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Linger => 1,
            Self::Closed => 2,
        }
    }
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Active),
            1 => Some(Self::Linger),
            2 => Some(Self::Closed),
            _ => None,
        }
    }
}

/// One session record: no IP, no key (S3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionEntry {
    /// Session.
    pub session: SessionId,
    /// Player.
    pub player: PlayerId,
    /// Bound gateway.
    pub gateway: NodeId,
    /// State.
    pub state: SessionState,
    /// `auth`'s per-session version (the highest wins).
    pub version: u64,
    /// When the store applied the newest version.
    pub updated: UnixMillis,
}

/// `(provider, subject) → AccountId → PlayerId` with an audit token (ADR-0008 §D3). The key is a keyed hash of the
/// provider and subject computed by `auth`; the subject itself never reaches the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityLink {
    /// Account.
    pub account: u64,
    /// Player.
    pub player: PlayerId,
    /// Audit token (opaque, ≤32 bytes).
    pub audit: BoundedBytes<32>,
}

/// A lock record (L11): who holds a player's placement lock and until when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockRecord {
    /// Monotonic version per player.
    pub version: u64,
    /// Writer-chosen kind (e.g. `"linger"`), ≤32 bytes.
    pub kind: BoundedString<32>,
    /// Lock state (opaque to the store, ≤1 KB).
    pub payload: BoundedBytes<MAX_LOCK_BYTES>,
    /// Expiry.
    pub until: UnixMillis,
}

/// A record command (inside [`crate::checkpoint::StoreCommand::Record`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordCommand {
    /// Upsert a session record (highest version wins).
    PutSession(SessionEntry),
    /// Insert an identity link once.
    PutIdentity {
        /// `hash(provider, subject)`.
        key: [u8; 32],
        /// The link.
        link: IdentityLink,
    },
    /// Set a player's lock (version must increase).
    PutLock {
        /// Player.
        player: PlayerId,
        /// Lock.
        lock: LockRecord,
    },
    /// Clear a player's lock at `version`.
    ClearLock {
        /// Player.
        player: PlayerId,
        /// The version being cleared.
        version: u64,
    },
    /// Drop sessions last updated before `before` (retention).
    PruneSessions {
        /// Cut-off.
        before: UnixMillis,
    },
}

/// The outcome of a [`RecordCommand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// Applied.
    Applied,
    /// Older than (or equal to) the stored version: nothing changed.
    Stale,
    /// An identity link for this key maps to another account (never overwritten), or a lock clear at a version
    /// that is not the stored one.
    Conflict,
    /// The partition is at its record cap.
    Full,
}

/// The records of one partition.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FrameworkRecords {
    sessions: BTreeMap<(PlayerId, SessionId), SessionEntry>,
    identities: BTreeMap<[u8; 32], IdentityLink>,
    locks: BTreeMap<PlayerId, LockRecord>,
}

impl FrameworkRecords {
    /// Applies one command deterministically; `now` comes from the command (the leader's clock), never from here.
    pub fn apply(&mut self, cmd: &RecordCommand) -> RecordOutcome {
        match cmd {
            RecordCommand::PutSession(e) => {
                let key = (e.player, e.session);
                if let Some(old) = self.sessions.get(&key)
                    && old.version >= e.version
                {
                    return RecordOutcome::Stale;
                }
                if !self.sessions.contains_key(&key) {
                    if self.sessions.len() >= MAX_RECORDS {
                        return RecordOutcome::Full;
                    }
                    self.evict_player_sessions(e.player);
                }
                self.sessions.insert(key, *e);
                RecordOutcome::Applied
            }
            RecordCommand::PutIdentity { key, link } => match self.identities.get(key) {
                Some(old) if old == link => RecordOutcome::Stale,
                Some(_) => RecordOutcome::Conflict,
                None if self.identities.len() >= MAX_RECORDS => RecordOutcome::Full,
                None => {
                    self.identities.insert(*key, link.clone());
                    RecordOutcome::Applied
                }
            },
            RecordCommand::PutLock { player, lock } => {
                if self
                    .locks
                    .get(player)
                    .is_some_and(|l| l.version >= lock.version)
                {
                    return RecordOutcome::Stale;
                }
                if !self.locks.contains_key(player) && self.locks.len() >= MAX_RECORDS {
                    return RecordOutcome::Full;
                }
                self.locks.insert(*player, lock.clone());
                RecordOutcome::Applied
            }
            RecordCommand::ClearLock { player, version } => match self.locks.get(player) {
                Some(l) if l.version == *version => {
                    self.locks.remove(player);
                    RecordOutcome::Applied
                }
                Some(_) => RecordOutcome::Conflict,
                None => RecordOutcome::Stale,
            },
            RecordCommand::PruneSessions { before } => {
                self.sessions.retain(|_, s| s.updated >= *before);
                RecordOutcome::Applied
            }
        }
    }

    /// Keeps at most [`MAX_SESSIONS_PER_PLAYER`] − 1 sessions of `player` before an insert: closed first, then oldest.
    fn evict_player_sessions(&mut self, player: PlayerId) {
        let mut mine: Vec<SessionEntry> = self
            .sessions
            .range((player, SessionId::MIN)..=(player, SessionId::MAX))
            .map(|(_, s)| *s)
            .collect();
        while mine.len() >= MAX_SESSIONS_PER_PLAYER {
            mine.sort_by_key(|s| (s.state != SessionState::Closed, s.updated, s.session));
            let Some(victim) = mine.first().copied() else {
                break;
            };
            self.sessions.remove(&(victim.player, victim.session));
            mine.remove(0);
        }
    }

    /// The sessions of `player`.
    pub fn sessions_of(&self, player: PlayerId) -> Vec<SessionEntry> {
        self.sessions
            .range((player, SessionId::MIN)..=(player, SessionId::MAX))
            .map(|(_, s)| *s)
            .collect()
    }
    /// The identity link for `key`.
    pub fn identity(&self, key: &[u8; 32]) -> Option<&IdentityLink> {
        self.identities.get(key)
    }
    /// The lock of `player`.
    pub fn lock(&self, player: PlayerId) -> Option<&LockRecord> {
        self.locks.get(&player)
    }
    /// Record counts `(sessions, identities, locks)`.
    pub fn counts(&self) -> (usize, usize, usize) {
        (self.sessions.len(), self.identities.len(), self.locks.len())
    }
    /// Every identity link, in key order (backup restore).
    pub fn identities(&self) -> impl Iterator<Item = (&[u8; 32], &IdentityLink)> {
        self.identities.iter()
    }
    /// The highest SessionId recorded (backup high-water mark).
    pub fn max_session(&self) -> Option<SessionId> {
        self.sessions.keys().map(|(_, s)| *s).max()
    }
}

// --- codecs -------------------------------------------------------------------------------------------------

impl Encode for SessionEntry {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.session.encode(w)?;
        self.player.encode(w)?;
        self.gateway.encode(w)?;
        w.write_u8(self.state.to_u8())?;
        w.write_u64(self.version)?;
        self.updated.encode(w)
    }
}
impl<'de> Decode<'de> for SessionEntry {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            session: SessionId::decode(r)?,
            player: PlayerId::decode(r)?,
            gateway: NodeId::decode(r)?,
            state: SessionState::from_u8(r.read_u8()?).ok_or(DecodeError::InvalidValue {
                what: "SessionState",
            })?,
            version: r.read_u64()?,
            updated: UnixMillis::decode(r)?,
        })
    }
}

impl Encode for IdentityLink {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u64(self.account)?;
        self.player.encode(w)?;
        self.audit.encode(w)
    }
}
impl<'de> Decode<'de> for IdentityLink {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            account: r.read_u64()?,
            player: PlayerId::decode(r)?,
            audit: BoundedBytes::decode(r)?,
        })
    }
}

impl Encode for LockRecord {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u64(self.version)?;
        self.kind.encode(w)?;
        self.payload.encode(w)?;
        self.until.encode(w)
    }
}
impl<'de> Decode<'de> for LockRecord {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            version: r.read_u64()?,
            kind: BoundedString::decode(r)?,
            payload: BoundedBytes::decode(r)?,
            until: UnixMillis::decode(r)?,
        })
    }
}

impl Encode for RecordCommand {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::PutSession(e) => {
                w.write_u8(1)?;
                e.encode(w)
            }
            Self::PutIdentity { key, link } => {
                w.write_u8(2)?;
                key.encode(w)?;
                link.encode(w)
            }
            Self::PutLock { player, lock } => {
                w.write_u8(3)?;
                player.encode(w)?;
                lock.encode(w)
            }
            Self::ClearLock { player, version } => {
                w.write_u8(4)?;
                player.encode(w)?;
                w.write_u64(*version)
            }
            Self::PruneSessions { before } => {
                w.write_u8(5)?;
                before.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for RecordCommand {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            1 => Ok(Self::PutSession(SessionEntry::decode(r)?)),
            2 => Ok(Self::PutIdentity {
                key: <[u8; 32]>::decode(r)?,
                link: IdentityLink::decode(r)?,
            }),
            3 => Ok(Self::PutLock {
                player: PlayerId::decode(r)?,
                lock: LockRecord::decode(r)?,
            }),
            4 => Ok(Self::ClearLock {
                player: PlayerId::decode(r)?,
                version: r.read_u64()?,
            }),
            5 => Ok(Self::PruneSessions {
                before: UnixMillis::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue {
                what: "RecordCommand",
            }),
        }
    }
}

impl RecordOutcome {
    pub(crate) const fn to_u8(self) -> u8 {
        match self {
            Self::Applied => 0,
            Self::Stale => 1,
            Self::Conflict => 2,
            Self::Full => 3,
        }
    }
    pub(crate) const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Applied),
            1 => Some(Self::Stale),
            2 => Some(Self::Conflict),
            3 => Some(Self::Full),
            _ => None,
        }
    }
}

impl Encode for FrameworkRecords {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_seq_len(self.sessions.len(), MAX_RECORDS)?;
        for s in self.sessions.values() {
            s.encode(w)?;
        }
        w.write_seq_len(self.identities.len(), MAX_RECORDS)?;
        for (k, l) in &self.identities {
            k.encode(w)?;
            l.encode(w)?;
        }
        w.write_seq_len(self.locks.len(), MAX_RECORDS)?;
        for (p, l) in &self.locks {
            p.encode(w)?;
            l.encode(w)?;
        }
        Ok(())
    }
}
impl<'de> Decode<'de> for FrameworkRecords {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let mut out = Self::default();
        let n = r.read_seq_len(MAX_RECORDS)?;
        for _ in 0..n {
            let s = SessionEntry::decode(r)?;
            if out.sessions.insert((s.player, s.session), s).is_some() {
                return Err(DecodeError::InvalidValue {
                    what: "duplicate session record",
                });
            }
        }
        let n = r.read_seq_len(MAX_RECORDS)?;
        for _ in 0..n {
            let k = <[u8; 32]>::decode(r)?;
            if out.identities.insert(k, IdentityLink::decode(r)?).is_some() {
                return Err(DecodeError::InvalidValue {
                    what: "duplicate identity link",
                });
            }
        }
        let n = r.read_seq_len(MAX_RECORDS)?;
        for _ in 0..n {
            let p = PlayerId::decode(r)?;
            if out.locks.insert(p, LockRecord::decode(r)?).is_some() {
                return Err(DecodeError::InvalidValue {
                    what: "duplicate lock record",
                });
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(s: u64, v: u64, state: SessionState, at: u64) -> SessionEntry {
        SessionEntry {
            session: SessionId::new(s).unwrap(),
            player: PlayerId::new(7).unwrap(),
            gateway: NodeId::new(3),
            state,
            version: v,
            updated: UnixMillis::new(at),
        }
    }

    #[test]
    fn sessions_keep_the_highest_version_and_are_bounded() {
        let mut r = FrameworkRecords::default();
        assert_eq!(
            r.apply(&RecordCommand::PutSession(session(
                1,
                2,
                SessionState::Active,
                10
            ))),
            RecordOutcome::Applied
        );
        assert_eq!(
            r.apply(&RecordCommand::PutSession(session(
                1,
                1,
                SessionState::Closed,
                11
            ))),
            RecordOutcome::Stale
        );
        for s in 2..40 {
            r.apply(&RecordCommand::PutSession(session(
                s,
                1,
                SessionState::Closed,
                s,
            )));
        }
        let mine = r.sessions_of(PlayerId::new(7).unwrap());
        assert_eq!(mine.len(), MAX_SESSIONS_PER_PLAYER);
        // The active session survives eviction (closed ones go first).
        assert!(mine.iter().any(|s| s.session.get() == 1));
        r.apply(&RecordCommand::PruneSessions {
            before: UnixMillis::new(30),
        });
        assert!(
            r.sessions_of(PlayerId::new(7).unwrap())
                .iter()
                .all(|s| s.updated.get() >= 30)
        );
    }

    #[test]
    fn identity_links_are_never_overwritten_and_locks_are_versioned() {
        let mut r = FrameworkRecords::default();
        let link = IdentityLink {
            account: 1,
            player: PlayerId::new(9).unwrap(),
            audit: BoundedBytes::empty(),
        };
        let put = |l: IdentityLink| RecordCommand::PutIdentity {
            key: [5; 32],
            link: l,
        };
        assert_eq!(r.apply(&put(link.clone())), RecordOutcome::Applied);
        assert_eq!(r.apply(&put(link.clone())), RecordOutcome::Stale);
        let other = IdentityLink {
            account: 2,
            ..link.clone()
        };
        assert_eq!(r.apply(&put(other)), RecordOutcome::Conflict);
        assert_eq!(r.identity(&[5; 32]), Some(&link));

        let p = PlayerId::new(9).unwrap();
        let lock = |v| LockRecord {
            version: v,
            kind: BoundedString::try_from("linger").unwrap(),
            payload: BoundedBytes::empty(),
            until: UnixMillis::new(1000),
        };
        assert_eq!(
            r.apply(&RecordCommand::PutLock {
                player: p,
                lock: lock(2)
            }),
            RecordOutcome::Applied
        );
        assert_eq!(
            r.apply(&RecordCommand::PutLock {
                player: p,
                lock: lock(1)
            }),
            RecordOutcome::Stale
        );
        assert_eq!(
            r.apply(&RecordCommand::ClearLock {
                player: p,
                version: 1
            }),
            RecordOutcome::Conflict
        );
        assert_eq!(
            r.apply(&RecordCommand::ClearLock {
                player: p,
                version: 2
            }),
            RecordOutcome::Applied
        );
        assert!(r.lock(p).is_none());
        let bytes = vn_types::codec::encode_to_vec(&r, 1 << 20).unwrap();
        assert_eq!(
            vn_types::codec::decode_exact::<FrameworkRecords>(&bytes).unwrap(),
            r
        );
    }
}
