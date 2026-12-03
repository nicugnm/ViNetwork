// SPDX-License-Identifier: MIT OR Apache-2.0
//! Identity links, AccountIds and PlayerIds (contracts rev 3 §2.4 "Identity link → AccountId → PlayerId", §2.5;
//! §5.20 J1; ADR-0008 §D3).
//!
//! - `auth` maps `(provider, subject)` to an opaque [`AccountId`] (global, visible to `auth` only) and to a
//!   per-world [`PlayerId`] assigned at the first join, stable afterwards, unlinkable across worlds.
//! - PlayerId derivation (ADR-0008 §D3 `[INVENTED]`): `PlayerId = 1 + (keyed BLAKE3(k_pid, primary identity link ‖
//!   counter) mod (2^53 − 1))`, `counter` 0 unless that id is taken or tombstoned. The link encoding here is
//!   `u16 len ‖ provider ‖ u16 len ‖ subject ‖ u32 counter` (little-endian) `[INVENTED]`, which is unambiguous.
//! - AccountIds are derived like PlayerIds, under a key derived from `k_pid` for that purpose
//!   ([`derive_account_id`], W6code-8): with the persisted `k_pid` both are stable across `auth` restarts. Residual: a
//!   PlayerId collision (counter > 0, ~5e-7 at 100,000 accounts) is resolved against this process's links only, so
//!   after a restart the two colliding identities may swap counters until the store-backed directory exists.
//! - [`MemoryDirectory`] is the M1 in-memory implementation behind the [`IdentityDirectory`] trait.
//!   TODO(M1-integration): back it by `vn-store` identity-link and session records (ADR-0008 §D3); `vn-store`'s API
//!   is frozen this wave, so the adapter lives in `vn-server`.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use vn_types::{ID53_MAX, PlayerId};

use crate::keys::{Key, KeyGeneration, PlayerIdKey, RngError};

/// An opaque account (never sent to scripts, metrics or clients; §5.8).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId(pub [u8; 16]);

impl core::fmt::Debug for AccountId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AccountId(…)")
    }
}

/// Encodes the primary identity link with a collision counter.
fn link_bytes(provider: &str, subject: &str, counter: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(
        provider
            .len()
            .saturating_add(subject.len())
            .saturating_add(8),
    );
    for part in [provider.as_bytes(), subject.as_bytes()] {
        let len = u16::try_from(part.len()).unwrap_or(u16::MAX);
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(part.get(..usize::from(len)).unwrap_or(part));
    }
    v.extend_from_slice(&counter.to_le_bytes());
    v
}

/// ADR-0008 §D3 derivation.
pub fn derive_player_id(
    k_pid: &Key<PlayerIdKey>,
    provider: &str,
    subject: &str,
    counter: u32,
) -> PlayerId {
    let h = blake3::keyed_hash(k_pid.expose(), &link_bytes(provider, subject, counter));
    let mut first = [0u8; 8];
    if let Some(src) = h.as_bytes().get(..8) {
        first.copy_from_slice(src);
    }
    let raw = u64::from_le_bytes(first) % ID53_MAX; // ID53_MAX = 2^53 − 1 > 0
    // 1 + (x mod (2^53 − 1)) ∈ [1, 2^53 − 1]: always a valid PlayerId.
    PlayerId::new(raw.saturating_add(1)).unwrap_or(PlayerId::MIN)
}

/// BLAKE3 `derive_key` context of the AccountId key (domain-separated from the PlayerId derivation under `k_pid`)
/// `[INVENTED]`.
const ACCOUNT_KEY_CONTEXT: &str = "vinetwork 2026-12-02 auth account-id v1";

/// The AccountId of an identity link (W6code-8): the first 16 bytes of keyed BLAKE3 of the link (counter 0) under a
/// key derived from `k_pid` for this purpose only. With the persisted `k_pid` the same identity has the same account
/// across every `auth` restart and world start, so per-account caps and sessions carried over a restart match.
pub fn derive_account_id(k_pid: &Key<PlayerIdKey>, provider: &str, subject: &str) -> AccountId {
    let k_acct = blake3::derive_key(ACCOUNT_KEY_CONTEXT, k_pid.expose());
    let h = blake3::keyed_hash(&k_acct, &link_bytes(provider, subject, 0));
    let mut a = [0u8; 16];
    if let Some(src) = h.as_bytes().get(..16) {
        a.copy_from_slice(src);
    }
    AccountId(a)
}

/// A linked identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Linked {
    /// The account.
    pub account: AccountId,
    /// The world's PlayerId for it.
    pub player: PlayerId,
    /// True on the first join in this world.
    pub first_join: bool,
}

/// Directory errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DirectoryError {
    /// The directory is full (bounded M1 memory implementation).
    #[error("identity directory full")]
    Full,
    /// No free PlayerId after many counters (astronomically unlikely).
    #[error("PlayerId space exhausted for this link")]
    Exhausted,
    /// RNG failure.
    #[error(transparent)]
    Rng(#[from] RngError),
    /// The PlayerId was erased (privacy hook, ADR-0008 §D9) and is never reissued.
    #[error("this identity was erased")]
    Erased,
}

/// Where identity links and PlayerIds live.
pub trait IdentityDirectory: Send + Sync {
    /// Links `(provider, subject)`, creating the account and PlayerId on first sight.
    fn link(&self, provider: &str, subject: &str) -> Result<Linked, DirectoryError>;
}

#[derive(Debug, Default)]
struct DirState {
    links: HashMap<(String, String), (AccountId, PlayerId)>,
    taken: HashSet<PlayerId>,
}

/// The in-memory M1 directory (bounded).
#[derive(Debug)]
pub struct MemoryDirectory {
    k_pid: Key<PlayerIdKey>,
    state: Mutex<DirState>,
    max: usize,
}

impl MemoryDirectory {
    /// A directory using `k_pid` (from `secrets/auth/k_pid`), holding at most `max` links.
    pub fn new(k_pid: Key<PlayerIdKey>, max: usize) -> Self {
        Self {
            k_pid,
            state: Mutex::new(DirState::default()),
            max,
        }
    }

    /// A directory with an ephemeral `k_pid` (tests, dev).
    pub fn ephemeral(max: usize) -> Result<Self, RngError> {
        Ok(Self::new(Key::generate(KeyGeneration(1))?, max))
    }

    /// Marks a PlayerId taken (restored data, tombstones) so derivation skips it.
    pub fn reserve_player_id(&self, id: PlayerId) {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.taken.insert(id);
    }
}

impl IdentityDirectory for MemoryDirectory {
    fn link(&self, provider: &str, subject: &str) -> Result<Linked, DirectoryError> {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&(account, player)) = s.links.get(&(provider.to_owned(), subject.to_owned())) {
            return Ok(Linked {
                account,
                player,
                first_join: false,
            });
        }
        if s.links.len() >= self.max {
            return Err(DirectoryError::Full);
        }
        let mut player = None;
        for counter in 0..64u32 {
            let candidate = derive_player_id(&self.k_pid, provider, subject, counter);
            if !s.taken.contains(&candidate) {
                player = Some(candidate);
                break;
            }
        }
        let player = player.ok_or(DirectoryError::Exhausted)?;
        let account = derive_account_id(&self.k_pid, provider, subject);
        s.taken.insert(player);
        s.links
            .insert((provider.to_owned(), subject.to_owned()), (account, player));
        Ok(Linked {
            account,
            player,
            first_join: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn stable_per_world_and_unlinkable_across_worlds() {
        let world_a = Key::<PlayerIdKey>::from_bytes([1; 32], KeyGeneration(1));
        let world_b = Key::<PlayerIdKey>::from_bytes([2; 32], KeyGeneration(1));
        let a1 = derive_player_id(&world_a, "device-key", "abc", 0);
        assert_eq!(a1, derive_player_id(&world_a, "device-key", "abc", 0));
        assert_ne!(a1, derive_player_id(&world_b, "device-key", "abc", 0));
        assert_ne!(a1, derive_player_id(&world_a, "device-key", "abc", 1));
        // Unambiguous encoding: moving bytes between provider and subject changes the id.
        assert_ne!(
            derive_player_id(&world_a, "ab", "c", 0),
            derive_player_id(&world_a, "a", "bc", 0)
        );
    }

    #[test]
    fn directory_links_once_and_skips_taken_ids() {
        let d = MemoryDirectory::new(Key::from_bytes([3; 32], KeyGeneration(1)), 10);
        let first = d.link("dev", "bot-1").unwrap();
        assert!(first.first_join);
        let again = d.link("dev", "bot-1").unwrap();
        assert!(!again.first_join);
        assert_eq!((again.account, again.player), (first.account, first.player));
        // A taken id is skipped via the counter.
        let d2 = MemoryDirectory::new(Key::from_bytes([3; 32], KeyGeneration(1)), 10);
        d2.reserve_player_id(first.player);
        let other = d2.link("dev", "bot-1").unwrap();
        assert_ne!(other.player, first.player);
        assert_eq!(
            other.player,
            derive_player_id(
                &Key::from_bytes([3; 32], KeyGeneration(1)),
                "dev",
                "bot-1",
                1
            )
        );
    }

    #[test]
    fn a_directory_with_the_same_k_pid_gives_the_same_account_and_player_after_a_restart() {
        // W6code-8: the AccountId used to be random per process, so per-account state did not survive `auth`.
        let k = || Key::<PlayerIdKey>::from_bytes([5; 32], KeyGeneration(1));
        let before = MemoryDirectory::new(k(), 10)
            .link("device-key", "abc")
            .unwrap();
        let after = MemoryDirectory::new(k(), 10)
            .link("device-key", "abc")
            .unwrap();
        assert_eq!(
            (before.account, before.player),
            (after.account, after.player)
        );
        let other_world = MemoryDirectory::new(Key::from_bytes([6; 32], KeyGeneration(1)), 10)
            .link("device-key", "abc")
            .unwrap();
        assert_ne!(other_world.account, before.account);
        assert_ne!(other_world.player, before.player);
        assert_ne!(
            MemoryDirectory::new(k(), 10)
                .link("device-key", "abd")
                .unwrap()
                .account,
            before.account
        );
    }

    #[test]
    fn bounded() {
        let d = MemoryDirectory::ephemeral(1).unwrap();
        d.link("dev", "a").unwrap();
        assert_eq!(d.link("dev", "b"), Err(DirectoryError::Full));
        assert!(d.link("dev", "a").is_ok());
    }

    proptest! {
        #[test]
        fn prop_player_ids_in_range(p in "[a-z]{0,10}", s in "\\PC{0,50}", c in any::<u32>()) {
            let k = Key::<PlayerIdKey>::from_bytes([9; 32], KeyGeneration(1));
            let id = derive_player_id(&k, &p, &s, c);
            prop_assert!(id.get() >= 1 && id.get() <= ID53_MAX);
        }
    }
}
