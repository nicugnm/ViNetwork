// SPDX-License-Identifier: MIT OR Apache-2.0
//! P6 gateway receipts in the live world (contracts §5.3 P6, §3.1; `vn-receipt`).
//!
//! | Piece | Where | What |
//! |---|---|---|
//! | [`GatewaySigner`] | the edge | a fresh Ed25519 receipt key per edge process (never written anywhere), rotated every [`KEY_ROTATE`]; `attest_seq` continues across rotations and starts above every value an earlier process under the same NodeId issued ([`attest_floor`]); the public half goes to `auth` as `ReceiptKeyAnnounce` every [`ANNOUNCE_EVERY`] |
//! | [`KeySetAuthority`] | `auth` | collects the announced keys (the gateway is the authenticated bus sender), signs the `vn_receipt::KeySet` under the per-world attestation root and broadcasts `ReceiptKeySet` (0x2105) on every change and at least every [`BROADCAST_EVERY`]; the signed bytes are what owner backends fetch over HTTPS |
//! | [`attestation_root`] | supervisor / one process | the attestation root `secrets/auth/attestation-root.key` (created on first start, 0600); its public key is pinned by every verifier (passed to children in their start spec) and written to `run/attestation-root.pub` for owner backends |
//!
//! Key-set versions strictly increase across `auth` restarts and wall-clock steps: the next version is
//! `max(last + 1, wall ms)` and the last one is kept in `secrets/auth/receipt-keyset.version` (verifiers refuse a
//! rollback, so a restarted `auth` must never sign a lower version).
//!
//! `ReceiptKeySet` is a monotonic bus type (B11): a receiver raises `bus.version_regression` when one link carries a
//! version that is not above the last one it carried. [`KeySetAuthority::pass`] is the only way `auth` sends the set:
//! one pass over ONE snapshot of the verifier links, which records the version each link got and forgets only the
//! links missing from that same snapshot (wave 5, P4: the loop used to enumerate the links twice, so a link that
//! connected in between got version V, was forgotten as "not live", and got V again one tick later).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use vn_bus::msg::{ReceiptKeyAnnounce, ReceiptKeySet};
use vn_receipt::{GatewayKey, KeySet, Minter};
use vn_types::{NodeId, UnixMillis, WorldId};

/// A gateway re-announces its key this often (an `auth` restart loses nothing for longer) `[INVENTED]`.
pub const ANNOUNCE_EVERY: Duration = Duration::from_secs(10);
/// `auth` re-signs and broadcasts the set at least this often, also with no key change (contracts P6 revision 4.4
/// "Key-set freshness": ≤60 s; the version is the signing instant, so verifiers can refuse a set older than 10 min)
/// `[INVENTED]`.
pub const BROADCAST_EVERY: Duration = Duration::from_secs(30);
/// A gateway whose key was not re-announced for this long is dropped from the set (W6secu-4: a killed gateway's key
/// stops verifying within this bound plus one broadcast, even if no deny-list reaches `auth`) `[INVENTED]`.
pub const KEY_LIVENESS: Duration = Duration::from_secs(45);
/// New keys one gateway may add in a burst, then one per [`NEW_KEY_EVERY`] (a rotation is daily; a restart adds one)
/// `[INVENTED]`.
pub const NEW_KEY_BURST: u32 = 4;
/// The refill period of the new-key budget.
pub const NEW_KEY_EVERY: Duration = Duration::from_secs(300);
/// Announcements one gateway may make per second (beyond: refused unprocessed) `[INVENTED]`.
pub const ANNOUNCES_PER_S: u32 = 4;
/// Deny-listed gateways remembered (their later announcements are refused) `[INVENTED]`.
pub const MAX_REVOKED: usize = 4096;
/// A gateway receipt key is replaced after this long (contracts P6: "keys rotate daily") `[INVENTED]`.
pub const KEY_ROTATE: Duration = Duration::from_secs(24 * 3600);
/// A key is announced valid for the rotation period plus this overlap (receipts signed just before a rotation
/// still verify) `[INVENTED]`.
pub const KEY_OVERLAP: Duration = Duration::from_secs(3600);
/// Keys kept per gateway (current and previous) `[INVENTED]`.
pub const KEYS_PER_GATEWAY: usize = 2;
/// Gateways in one key set (the bus message's cap is 1,024 keys).
pub const MAX_GATEWAYS: usize = 512;
/// The attestation root's file under `secrets/auth/`.
pub const ROOT_FILE: &str = "attestation-root.key";
/// The last signed key-set version under `secrets/auth/`.
pub const VERSION_FILE: &str = "receipt-keyset.version";
/// The root's public key for owner backends (hex), under the world directory.
pub const ROOT_PUB_FILE: &str = "run/attestation-root.pub";

fn wall_ms() -> u64 {
    UnixMillis::now().get()
}

/// The world's attestation root (created on first start) and its public key; the public key is also written to
/// `run/attestation-root.pub` (hex) for owner backends to pin.
pub fn attestation_root(
    world_dir: &Path,
) -> Result<(SigningKey, [u8; 32]), crate::roles::SecretError> {
    let secrets = crate::roles::secrets(world_dir)?;
    let seed = crate::roles::key32(&secrets, "auth", ROOT_FILE)?;
    let key = SigningKey::from_bytes(&seed);
    let public = key.verifying_key().to_bytes();
    let pub_path = world_dir.join(ROOT_PUB_FILE);
    if let Some(dir) = pub_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let text = format!("{}\n", crate::roles::hex32(&public));
    if std::fs::read_to_string(&pub_path).ok().as_deref() != Some(text.as_str()) {
        let _ = std::fs::write(&pub_path, text);
    }
    Ok((key, public))
}

/// A floor for `attest_seq` of a gateway process (see `vn_receipt::Minter::resuming`): `wall ms × 2^20`, so a
/// process restarting under the same NodeId (the one-process layout reuses its gateway NodeId) continues above every
/// value the previous process issued, unless the wall clock stepped back by more than the restart took.
pub fn attest_floor(wall_ms: u64) -> u64 {
    wall_ms.saturating_mul(1 << 20)
}

/// The edge's receipt signer: the minter the gateway uses and the key announcement for `auth`.
#[derive(Debug)]
pub struct GatewaySigner {
    world: WorldId,
    node: NodeId,
    created: Instant,
    not_before_ms: u64,
    not_after_ms: u64,
    public: [u8; 32],
}

impl GatewaySigner {
    /// A fresh key for gateway `node` of `world`; returns the signer and the minter to install in the gateway.
    /// `last_seq` is the previous minter's `attest_seq` on a rotation (0 at start: the time-derived floor applies).
    pub fn new(world: WorldId, node: NodeId, last_seq: u64) -> (Self, Minter) {
        let seed: [u8; 32] = rand::random();
        let now = wall_ms();
        let floor = attest_floor(now).max(last_seq);
        let minter = Minter::resuming(world, node, &seed, floor);
        let valid = KEY_ROTATE.saturating_add(KEY_OVERLAP);
        let me = Self {
            world,
            node,
            created: Instant::now(),
            // A key is usable from a little before now (verifier skew is applied on top by the verifier).
            not_before_ms: now.saturating_sub(60_000),
            not_after_ms: now.saturating_add(u64::try_from(valid.as_millis()).unwrap_or(u64::MAX)),
            public: minter.public_key(),
        };
        (me, minter)
    }

    /// True when the key should be replaced.
    pub fn due(&self) -> bool {
        self.created.elapsed() >= KEY_ROTATE
    }

    /// The announcement `auth` turns into the key set.
    pub fn announce(&self) -> ReceiptKeyAnnounce {
        ReceiptKeyAnnounce {
            public_key: self.public,
            not_before: UnixMillis::new(self.not_before_ms),
            not_after: UnixMillis::new(self.not_after_ms),
        }
    }

    /// The world and node (logs).
    pub fn ids(&self) -> (WorldId, NodeId) {
        (self.world, self.node)
    }
}

/// Why an announcement was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AnnounceError {
    /// The validity window is empty, already over, starts in the future, or is longer than a rotation plus its
    /// overlap (plus a minute of slack).
    #[error("receipt key validity window refused")]
    Window,
    /// Too many gateways.
    #[error("too many gateways in the receipt key set")]
    Full,
    /// Not a valid Ed25519 point, or a weak (small-order) key that verifies forged signatures (W6secu-4).
    #[error("weak or invalid receipt key refused")]
    WeakKey,
    /// The gateway announces too often or adds new keys too fast (W6secu-4).
    #[error("receipt key announcements of this gateway are rate-limited")]
    RateLimited,
    /// The gateway was deny-listed (its child exited); it announces nothing any more (W6secu-4).
    #[error("receipt key of a deny-listed gateway refused")]
    Revoked,
}

/// Per-gateway announcement budget.
#[derive(Debug, Clone, Copy)]
struct Budget {
    /// Announcements in the current second.
    window_start: Instant,
    in_window: u32,
    /// New-key tokens.
    new_keys: f64,
    refilled: Instant,
}

impl Budget {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            in_window: 0,
            new_keys: f64::from(NEW_KEY_BURST),
            refilled: now,
        }
    }
}

/// Verifier links remembered at most (the bus has far fewer links; a bound against a misbehaving caller).
const MAX_LINKS: usize = 4096;

/// `auth`'s receipt key set: the announced gateway keys, signed under the attestation root. `L` identifies a bus
/// link (`vn_bus::LinkId` in `auth`; any ordered id in tests).
#[derive(Debug)]
pub struct KeySetAuthority<L = vn_bus::LinkId> {
    root: SigningKey,
    keys: BTreeMap<NodeId, Vec<GatewayKey>>,
    version: u64,
    version_file: Option<PathBuf>,
    signed: Option<ReceiptKeySet>,
    dirty: bool,
    last_broadcast: Option<Instant>,
    /// The version last sent on each link: `ReceiptKeySet` is a monotonic bus type (B11), so a link never gets the
    /// same version twice (receivers raise `bus.version_regression` otherwise).
    sent: BTreeMap<L, u64>,
    /// When each gateway last announced (its keys leave the set after [`KEY_LIVENESS`] without one).
    last_seen: BTreeMap<NodeId, Instant>,
    /// Announcement budgets per gateway.
    budgets: BTreeMap<NodeId, Budget>,
    /// Deny-listed gateways (bounded; oldest forgotten first).
    revoked: std::collections::VecDeque<NodeId>,
}

impl<L: Copy + Ord> KeySetAuthority<L> {
    /// An authority signing with `root`; `version_file` keeps the last signed version across restarts.
    pub fn new(root: SigningKey, version_file: Option<PathBuf>) -> Self {
        let version = version_file
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        Self {
            root,
            keys: BTreeMap::new(),
            version,
            version_file,
            signed: None,
            dirty: true,
            last_broadcast: None,
            sent: BTreeMap::new(),
            last_seen: BTreeMap::new(),
            budgets: BTreeMap::new(),
            revoked: std::collections::VecDeque::new(),
        }
    }

    /// Revokes the receipt keys of `nodes` (W6secu-4; called with the cell manager's deny-list, `CertDenyList`: their
    /// children exited): their keys leave the set, the set is re-signed at once (the next [`KeySetAuthority::pass`]
    /// broadcasts it) and their later announcements are refused. Returns true if a key was dropped.
    pub fn revoke(&mut self, nodes: &[NodeId]) -> bool {
        let mut dropped = false;
        for n in nodes {
            if self.keys.remove(n).is_some() {
                dropped = true;
                tracing::info!(gateway = %n, "auth: receipt keys of a deny-listed gateway revoked");
            }
            self.last_seen.remove(n);
            self.budgets.remove(n);
            if !self.revoked.contains(n) {
                if self.revoked.len() >= MAX_REVOKED {
                    self.revoked.pop_front();
                }
                self.revoked.push_back(*n);
            }
        }
        if dropped {
            self.dirty = true;
            self.resign();
        }
        dropped
    }

    /// Drops the keys of gateways that stopped announcing (W6secu-4: a dead gateway's key stops verifying even when no
    /// deny-list reaches `auth`). Returns true if a key was dropped.
    fn expire_silent(&mut self, now: Instant) -> bool {
        let silent: Vec<NodeId> = self
            .keys
            .keys()
            .filter(|g| {
                self.last_seen
                    .get(g)
                    .is_none_or(|t| now.saturating_duration_since(*t) >= KEY_LIVENESS)
            })
            .copied()
            .collect();
        for g in &silent {
            self.keys.remove(g);
            self.last_seen.remove(g);
            tracing::info!(gateway = %g, "auth: receipt keys of a gateway that stopped announcing dropped");
        }
        if !silent.is_empty() {
            self.dirty = true;
        }
        !silent.is_empty()
    }

    /// True (and records it) if `link` has not been sent version `version` or a newer one yet.
    fn mark_sent(&mut self, link: L, version: u64) -> bool {
        match self.sent.get(&link) {
            Some(v) if *v >= version => false,
            _ => {
                if self.sent.len() >= MAX_LINKS && !self.sent.contains_key(&link) {
                    // Bounded: forget the oldest links (closed links are pruned by `pass`).
                    if let Some(k) = self.sent.keys().next().copied() {
                        self.sent.remove(&k);
                    }
                }
                self.sent.insert(link, version);
                true
            }
        }
    }

    /// One housekeeping pass of `auth` (call about once a second and after a key announcement): expires keys, then
    /// returns what to send on `verifiers` — ONE snapshot of the open links whose peers verify receipts. Every
    /// verifier ends the pass holding the current version exactly once: the broadcast when one is due (a change or
    /// [`BROADCAST_EVERY`]), else the current set if the link has not had it (a new link, or a set the HTTPS endpoint
    /// signed since the last pass). Links missing from `verifiers` are forgotten (closed; the bus never reuses a link
    /// id). Sending is the caller's; a send that fails is not retried at the same version (the link gets the next).
    pub fn pass(&mut self, verifiers: &[L], now: Instant) -> Vec<(L, ReceiptKeySet)> {
        self.expire();
        self.expire_silent(now);
        let mut out = Vec::new();
        if let Some(m) = self.due(now) {
            for l in verifiers {
                if self.mark_sent(*l, m.version) {
                    out.push((*l, m.clone()));
                }
            }
        }
        if let Some(m) = self.current() {
            for l in verifiers {
                if self.mark_sent(*l, m.version) {
                    out.push((*l, m.clone()));
                }
            }
        }
        let live: std::collections::BTreeSet<L> = verifiers.iter().copied().collect();
        self.sent.retain(|l, _| live.contains(l));
        out
    }

    /// A gateway's announcement (`gateway` = the authenticated sender). Idempotent for a key already held.
    pub fn announce(
        &mut self,
        gateway: NodeId,
        a: &ReceiptKeyAnnounce,
    ) -> Result<bool, AnnounceError> {
        self.announce_at(gateway, a, Instant::now())
    }

    /// [`KeySetAuthority::announce`] at monotonic `now`. Refuses (W6secu-4): a deny-listed gateway; more than
    /// [`ANNOUNCES_PER_S`] announcements a second; a weak or invalid key; a validity window that is empty, already
    /// over, starts more than a minute ahead or lasts longer than a rotation plus its overlap (plus a minute); a new
    /// key beyond the gateway's new-key budget. A key already held only refreshes the gateway's liveness.
    pub fn announce_at(
        &mut self,
        gateway: NodeId,
        a: &ReceiptKeyAnnounce,
        now: Instant,
    ) -> Result<bool, AnnounceError> {
        if self.revoked.contains(&gateway) {
            return Err(AnnounceError::Revoked);
        }
        if !self.budgets.contains_key(&gateway) && self.budgets.len() >= MAX_GATEWAYS {
            return Err(AnnounceError::Full);
        }
        let budget = self
            .budgets
            .entry(gateway)
            .or_insert_with(|| Budget::new(now));
        if now.saturating_duration_since(budget.window_start) >= Duration::from_secs(1) {
            budget.window_start = now;
            budget.in_window = 0;
        }
        budget.in_window = budget.in_window.saturating_add(1);
        if budget.in_window > ANNOUNCES_PER_S {
            return Err(AnnounceError::RateLimited);
        }
        let weak =
            ed25519_dalek::VerifyingKey::from_bytes(&a.public_key).map_or(true, |vk| vk.is_weak());
        if weak {
            return Err(AnnounceError::WeakKey);
        }
        let (nb, na) = (a.not_before.get(), a.not_after.get());
        let slack_ms = 60_000u64;
        let max_ms = u64::try_from(KEY_ROTATE.saturating_add(KEY_OVERLAP).as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(slack_ms);
        let wall = wall_ms();
        if na <= nb
            || na <= wall
            || nb > wall.saturating_add(slack_ms)
            || na.saturating_sub(nb) > max_ms
            || na > wall.saturating_add(max_ms)
        {
            return Err(AnnounceError::Window);
        }
        if !self.keys.contains_key(&gateway) && self.keys.len() >= MAX_GATEWAYS {
            return Err(AnnounceError::Full);
        }
        if self
            .keys
            .get(&gateway)
            .is_some_and(|l| l.iter().any(|k| k.key == a.public_key))
        {
            self.last_seen.insert(gateway, now);
            return Ok(false);
        }
        // A new key: within the gateway's new-key budget.
        let refill = now.saturating_duration_since(budget.refilled).as_secs_f64()
            / NEW_KEY_EVERY.as_secs_f64();
        budget.new_keys = (budget.new_keys + refill).min(f64::from(NEW_KEY_BURST));
        budget.refilled = now;
        if budget.new_keys < 1.0 {
            return Err(AnnounceError::RateLimited);
        }
        budget.new_keys -= 1.0;
        self.last_seen.insert(gateway, now);
        let list = self.keys.entry(gateway).or_default();
        list.push(GatewayKey {
            gateway,
            key: a.public_key,
            not_before_ms: nb,
            not_after_ms: na,
        });
        // Newest last; keep the current and the previous key.
        list.sort_by_key(|k| k.not_before_ms);
        while list.len() > KEYS_PER_GATEWAY {
            list.remove(0);
        }
        self.dirty = true;
        Ok(true)
    }

    /// Drops expired keys (a key past its window cannot verify anything).
    pub fn expire(&mut self) {
        let now = wall_ms();
        let before: usize = self.keys.values().map(Vec::len).sum();
        for list in self.keys.values_mut() {
            list.retain(|k| k.not_after_ms > now);
        }
        self.keys.retain(|_, l| !l.is_empty());
        let after: usize = self.keys.values().map(Vec::len).sum();
        if after != before {
            self.dirty = true;
        }
    }

    /// The signed set to broadcast now, if it changed or [`BROADCAST_EVERY`] passed (`None`: nothing to send).
    pub fn due(&mut self, now: Instant) -> Option<ReceiptKeySet> {
        let periodic = self
            .last_broadcast
            .is_none_or(|t| now.saturating_duration_since(t) >= BROADCAST_EVERY);
        if !self.dirty && !periodic {
            return None;
        }
        // Every broadcast carries a new version (a monotonic bus type is never re-sent at one version).
        self.resign();
        self.last_broadcast = Some(now);
        self.signed.clone()
    }

    /// The current signed set (for new links and the HTTPS endpoint), signing first if needed.
    pub fn current(&mut self) -> Option<ReceiptKeySet> {
        if self.dirty || self.signed.is_none() {
            self.resign();
        }
        self.signed.clone()
    }

    /// The current signed set, encoded (`vn_receipt::KeySet::sign` bytes: what owner backends verify).
    pub fn current_bytes(&mut self) -> Option<Vec<u8>> {
        let msg = self.current()?;
        vn_types::codec::encode_to_vec(&msg, vn_receipt::keyset::MAX_ENCODED).ok()
    }

    fn resign(&mut self) {
        let version = self.version.saturating_add(1).max(wall_ms());
        let set = KeySet {
            version,
            keys: self.keys.values().flatten().cloned().collect(),
        };
        match set.sign_message(&self.root) {
            Ok(m) => {
                if let Some(p) = &self.version_file
                    && let Err(e) = crate::roles::auth::write_text_0600(p, &version.to_string())
                {
                    // Not durable: a restart could sign a version at or below this one, and verifiers would refuse
                    // it until wall time passes it. Keep serving the set; the next change retries.
                    tracing::warn!(error = %e, "auth: receipt key-set version not persisted");
                }
                self.version = version;
                self.signed = Some(m);
                self.dirty = false;
            }
            Err(e) => tracing::error!(error = %e, "auth: receipt key set not signed"),
        }
    }

    /// The signed version (0 before the first signature).
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Gateways with keys.
    pub fn gateways(&self) -> usize {
        self.keys.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> SigningKey {
        SigningKey::from_bytes(&[5u8; 32])
    }

    #[test]
    fn announced_keys_are_signed_under_the_root_and_verify_receipts_of_that_gateway_only() {
        let w = WorldId::new(9);
        let gw = NodeId::new(77);
        let (signer, mut minter) = GatewaySigner::new(w, gw, 0);
        assert!(minter.last_seq() >= attest_floor(wall_ms().saturating_sub(10_000)));
        let mut ks: KeySetAuthority<u32> = KeySetAuthority::new(root(), None);
        assert_eq!(ks.announce(gw, &signer.announce()), Ok(true));
        assert_eq!(ks.announce(gw, &signer.announce()), Ok(false), "idempotent");
        let msg = ks.due(Instant::now()).unwrap();
        let set = KeySet::verify_message(&msg, &root().verifying_key().to_bytes()).unwrap();
        assert_eq!(set.keys.len(), 1);
        assert_eq!(set.keys[0].gateway, gw);
        // A receipt of this gateway verifies under the broadcast set; the same key claimed by another gateway does
        // not exist in the set (the gateway is the authenticated sender, never a body field).
        let record = vn_runtime_core::wire::encode_value(
            &vn_runtime_core::Value::record([("n", vn_runtime_core::Value::Number(1.0))]),
            768,
        )
        .unwrap();
        let env = minter
            .mint(&vn_receipt::MintRequest {
                session: vn_types::SessionId::new(5).unwrap(),
                player: vn_types::PlayerId::new(6).unwrap(),
                resource: &vn_types::ResourceId::new("acme-app").unwrap(),
                event_type: "acme:app/t.e",
                audience: "service:acme-app/s",
                record: &record,
                tick: vn_types::Tick::new(1),
                now_wall_ms: wall_ms(),
                lifetime_ms: 30_000,
            })
            .unwrap();
        let mut v = vn_receipt::Verifier::new(
            vn_receipt::VerifierConfig::new(
                w,
                "service:acme-app/s",
                root().verifying_key().to_bytes(),
            ),
            Instant::now() - Duration::from_secs(5),
        );
        v.install_keyset_message(&msg, wall_ms()).unwrap();
        let expect = |g| vn_receipt::Spend {
            event_type: "acme:app/t.e",
            bound_gateway: Some(g),
            player: None,
            spend_as: None,
        };
        assert!(
            v.verify(
                &env,
                &expect(NodeId::new(78)),
                vn_receipt::WallAndMono::now()
            )
            .is_err(),
            "bound to another gateway"
        );
        let ok = v.verify(&env, &expect(gw), vn_receipt::WallAndMono::now());
        assert!(ok.is_ok(), "{ok:?}");
        // Nothing changed: no broadcast before BROADCAST_EVERY; a new key re-signs at once with a higher version.
        assert!(ks.due(Instant::now()).is_none());
        let v1 = ks.version();
        let (s2, _) = GatewaySigner::new(w, gw, minter.last_seq());
        assert_eq!(ks.announce(gw, &s2.announce()), Ok(true));
        let m2 = ks.due(Instant::now()).unwrap();
        assert!(m2.version > v1);
        assert_eq!(m2.keys.len(), 2, "current and previous key of the gateway");
    }

    #[test]
    fn versions_survive_a_restart_and_bad_windows_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join(VERSION_FILE);
        std::fs::write(&f, format!("{}", u64::MAX / 2)).unwrap();
        let mut ks: KeySetAuthority<u32> = KeySetAuthority::new(root(), Some(f.clone()));
        let m = ks.current().unwrap();
        assert_eq!(
            m.version,
            u64::MAX / 2 + 1,
            "never at or below the persisted version"
        );
        assert_eq!(
            std::fs::read_to_string(&f).unwrap().trim(),
            (u64::MAX / 2 + 1).to_string()
        );
        let now = wall_ms();
        let bad = |nb: u64, na: u64| ReceiptKeyAnnounce {
            public_key: SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
            not_before: UnixMillis::new(nb),
            not_after: UnixMillis::new(na),
        };
        let gw = NodeId::new(3);
        assert_eq!(ks.announce(gw, &bad(now, now)), Err(AnnounceError::Window));
        assert_eq!(
            ks.announce(gw, &bad(now - 10, now - 5)),
            Err(AnnounceError::Window)
        );
        assert_eq!(
            ks.announce(gw, &bad(now, now + 400 * 86_400_000)),
            Err(AnnounceError::Window)
        );
        assert_eq!(ks.announce(gw, &bad(now, now + 60_000)), Ok(true));
    }

    /// What each link received, in order (a B11 receiver's view: versions must strictly increase per link).
    #[derive(Default)]
    struct Receivers(BTreeMap<u32, Vec<u64>>);

    impl Receivers {
        fn take(&mut self, out: Vec<(u32, ReceiptKeySet)>) -> usize {
            let n = out.len();
            for (l, m) in out {
                let got = self.0.entry(l).or_default();
                if let Some(last) = got.last() {
                    assert!(
                        m.version > *last,
                        "link {l}: version {} is not above {last} (bus.version_regression, B11)",
                        m.version
                    );
                }
                got.push(m.version);
            }
            n
        }
    }

    fn key(n: u8) -> ReceiptKeyAnnounce {
        let now = wall_ms();
        ReceiptKeyAnnounce {
            public_key: SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes(),
            not_before: UnixMillis::new(now.saturating_sub(1_000)),
            not_after: UnixMillis::new(now + 3_600_000),
        }
    }

    /// P4 (wave 5, QA5-exit `children.rs:400`): a freshly started `auth` (an `auth` restart) signs its first set while
    /// every verifier connects at once. Every link gets each version at most once and, at the end of each pass, holds
    /// the current one; links come and go between passes; a set signed for the HTTPS endpoint is broadcast at the next
    /// pass (it used to wait for `BROADCAST_EVERY`). The live failure was the auth loop enumerating the links twice per
    /// pass (a link connecting during the version file's fsync got version V, was then forgotten as "not live" and got
    /// V again a second later); [`KeySetAuthority::pass`] takes one snapshot, so that sequence no longer exists.
    #[test]
    fn every_verifier_link_gets_each_key_set_version_once_through_restarts_and_reconnects() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join(VERSION_FILE);
        let t0 = Instant::now();
        let mut rx = Receivers::default();
        // The first auth: links 1 and 2 at start, a gateway key, then link 3 connects.
        let mut ks: KeySetAuthority<u32> = KeySetAuthority::new(root(), Some(f.clone()));
        assert_eq!(ks.announce(NodeId::new(4), &key(1)), Ok(true));
        assert_eq!(rx.take(ks.pass(&[1, 2], t0)), 2);
        assert_eq!(rx.take(ks.pass(&[1, 2], t0 + Duration::from_secs(1))), 0);
        assert_eq!(
            rx.take(ks.pass(&[1, 2, 3], t0 + Duration::from_secs(2))),
            1,
            "the new link gets the current set once"
        );
        assert_eq!(rx.take(ks.pass(&[1, 2, 3], t0 + Duration::from_secs(3))), 0);
        let last_of_first = ks.version();
        // An owner backend fetches the set over HTTPS after a new key: signed there, broadcast at the next pass.
        assert_eq!(ks.announce(NodeId::new(4), &key(2)), Ok(true));
        let fetched = ks.current().unwrap().version;
        let out = ks.pass(&[1, 2, 3], t0 + Duration::from_secs(4));
        assert!(out.iter().all(|(_, m)| m.version == fetched), "{out:?}");
        assert_eq!(rx.take(out), 3, "the HTTPS-signed set reached every link");
        // Link 2 closes; its peer reconnects as link 4 (the bus never reuses a link id).
        assert_eq!(rx.take(ks.pass(&[1, 3], t0 + Duration::from_secs(5))), 0);
        assert_eq!(rx.take(ks.pass(&[1, 3, 4], t0 + Duration::from_secs(6))), 1);
        assert_eq!(rx.take(ks.pass(&[1, 3, 4], t0 + Duration::from_secs(7))), 0);
        // The periodic broadcast: a new version for everyone, once.
        let later = t0 + Duration::from_secs(7) + BROADCAST_EVERY;
        assert_eq!(rx.take(ks.pass(&[1, 3, 4], later)), 3);
        assert_eq!(rx.take(ks.pass(&[1, 3, 4], later)), 0);
        let before_kill = ks.version();
        assert!(before_kill > last_of_first);
        drop(ks);

        // The auth restart: a new authority on the same version file; the verifiers' new links (B11 tracks a link)
        // connect at once, during the first pass and the pass after it.
        let mut rx2 = Receivers::default();
        let mut ks: KeySetAuthority<u32> = KeySetAuthority::new(root(), Some(f.clone()));
        let t1 = later + Duration::from_secs(1);
        assert_eq!(ks.announce(NodeId::new(4), &key(2)), Ok(true));
        assert_eq!(rx2.take(ks.pass(&[10, 11], t1)), 2);
        assert_eq!(
            rx2.take(ks.pass(&[10, 11, 12, 13], t1 + Duration::from_secs(1))),
            2
        );
        assert_eq!(
            rx2.take(ks.pass(&[10, 11, 12, 13], t1 + Duration::from_secs(2))),
            0
        );
        let first_after = rx2.0[&10][0];
        assert!(
            first_after > before_kill,
            "a restarted auth signs above every version before it: {first_after} <= {before_kill}"
        );
        for (l, versions) in &rx2.0 {
            assert_eq!(versions.len(), 1, "link {l}: {versions:?}");
        }
    }

    fn listed(m: &ReceiptKeySet, gw: NodeId) -> bool {
        KeySet::verify_message(m, &root().verifying_key().to_bytes())
            .unwrap()
            .keys
            .iter()
            .any(|k| k.gateway == gw)
    }

    /// W6secu-4: a deny-listed gateway's keys leave the set at once (re-signed with a newer version, broadcast at the
    /// next pass), its later announcements are refused, and a gateway that stops announcing (killed, no deny-list) is
    /// dropped after [`KEY_LIVENESS`]. Before the fix the keys stayed until their 25 h window ended.
    #[test]
    fn deny_listed_and_silent_gateways_lose_their_keys() {
        let t0 = Instant::now();
        let mut ks: KeySetAuthority<u32> = KeySetAuthority::new(root(), None);
        let (dead, alive, silent) = (NodeId::new(20), NodeId::new(21), NodeId::new(22));
        assert_eq!(ks.announce_at(dead, &key(1), t0), Ok(true));
        assert_eq!(ks.announce_at(alive, &key(2), t0), Ok(true));
        assert_eq!(ks.announce_at(silent, &key(3), t0), Ok(true));
        let first = ks.pass(&[1], t0);
        assert!(listed(&first[0].1, dead));
        let v1 = ks.version();
        // The cell manager deny-lists `dead` (its child exited).
        assert!(ks.revoke(&[dead]));
        assert!(ks.version() > v1, "re-signed at once");
        let out = ks.pass(&[1], t0 + Duration::from_secs(1));
        assert_eq!(out.len(), 1, "broadcast at the next pass");
        assert!(!listed(&out[0].1, dead));
        assert!(listed(&out[0].1, alive));
        assert_eq!(
            ks.announce_at(dead, &key(1), t0 + Duration::from_secs(2)),
            Err(AnnounceError::Revoked)
        );
        // `alive` keeps announcing every 10 s; `silent` stops.
        for s in [10, 20, 30, 40] {
            assert_eq!(
                ks.announce_at(alive, &key(2), t0 + Duration::from_secs(s)),
                Ok(false)
            );
        }
        let out = ks.pass(&[1], t0 + KEY_LIVENESS + Duration::from_secs(1));
        assert_eq!(out.len(), 1);
        assert!(!listed(&out[0].1, silent), "a silent gateway is dropped");
        assert!(listed(&out[0].1, alive));
    }

    /// W6secu-4: weak keys, over-long windows and announcement floods are refused.
    #[test]
    fn weak_keys_long_windows_and_floods_are_refused() {
        let t0 = Instant::now();
        let mut ks: KeySetAuthority<u32> = KeySetAuthority::new(root(), None);
        let gw = NodeId::new(30);
        let now = wall_ms();
        let with = |public_key: [u8; 32], nb: u64, na: u64| ReceiptKeyAnnounce {
            public_key,
            not_before: UnixMillis::new(nb),
            not_after: UnixMillis::new(na),
        };
        // The identity point (small order): any signature of the form (R = identity, s = 0) verifies non-strictly.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(
            ks.announce_at(gw, &with(identity, now, now + 60_000), t0),
            Err(AnnounceError::WeakKey)
        );
        let good = SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        let rotation = u64::try_from(KEY_ROTATE.saturating_add(KEY_OVERLAP).as_millis()).unwrap();
        // A window of rotation + overlap + 2 min, or one starting an hour ahead: refused (was: up to 49 h).
        assert_eq!(
            ks.announce_at(gw, &with(good, now, now + rotation + 120_000), t0),
            Err(AnnounceError::Window)
        );
        assert_eq!(
            ks.announce_at(gw, &with(good, now + 3_600_000, now + 7_200_000), t0),
            Err(AnnounceError::Window)
        );
        // Five announcements in one second: the fifth is refused.
        let t1 = t0 + Duration::from_secs(5);
        let ok = with(good, now - 1_000, now + rotation);
        assert_eq!(ks.announce_at(gw, &ok, t1), Ok(true));
        for _ in 0..3 {
            assert_eq!(ks.announce_at(gw, &ok, t1), Ok(false));
        }
        assert_eq!(ks.announce_at(gw, &ok, t1), Err(AnnounceError::RateLimited));
        // New keys: a burst of four (one already used), then one per NEW_KEY_EVERY.
        let mut t = t1;
        for n in 10..13u8 {
            t += Duration::from_secs(1);
            let k = SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
            assert_eq!(
                ks.announce_at(gw, &with(k, now - 1_000, now + 60_000), t),
                Ok(true)
            );
        }
        t += Duration::from_secs(1);
        let k = SigningKey::from_bytes(&[20; 32]).verifying_key().to_bytes();
        assert_eq!(
            ks.announce_at(gw, &with(k, now - 1_000, now + 60_000), t),
            Err(AnnounceError::RateLimited)
        );
        assert_eq!(
            ks.announce_at(gw, &with(k, now - 1_000, now + 60_000), t + NEW_KEY_EVERY),
            Ok(true)
        );
    }

    /// R0-8 (W6secu-11): the version is the signing instant (UTC ms), and `auth` re-signs with a newer version within
    /// 60 s even when no key changed, so verifiers can refuse sets older than 10 min.
    #[test]
    fn the_set_is_re_signed_with_its_signing_instant_at_least_every_minute() {
        let t0 = Instant::now();
        let mut ks: KeySetAuthority<u32> = KeySetAuthority::new(root(), None);
        assert_eq!(ks.announce_at(NodeId::new(4), &key(1), t0), Ok(true));
        let before = wall_ms();
        let first = ks.pass(&[1], t0);
        let v1 = first[0].1.version;
        assert!(
            v1 >= before && v1 <= wall_ms() + 1,
            "version {v1} is the signing instant"
        );
        // No change for BROADCAST_EVERY (≤ 60 s): a newer version anyway.
        let mut t = t0;
        let mut newer = None;
        while t <= t0 + Duration::from_secs(60) {
            t += Duration::from_secs(1);
            let _ = ks.announce_at(NodeId::new(4), &key(1), t);
            if let Some((_, m)) = ks.pass(&[1], t).into_iter().next() {
                newer = Some((t, m.version));
                break;
            }
        }
        let (at, v2) = newer.expect("re-signed within 60 s");
        assert!(at.saturating_duration_since(t0) <= Duration::from_secs(60));
        assert!(v2 > v1);
        // A verifier accepts it as fresh.
        let mut v = vn_receipt::Verifier::new(
            vn_receipt::VerifierConfig::new(
                WorldId::new(1),
                "x",
                root().verifying_key().to_bytes(),
            ),
            t0,
        );
        assert!(
            v.install_keyset_message(&ks.current().unwrap(), wall_ms())
                .is_ok()
        );
    }
}
