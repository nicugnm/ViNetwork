// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end `/join` pipeline tests (contracts §5.20 J1-J5, §5.7 T4, T8, T12).

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use vn_auth::capacity::WaitlistHook;
use vn_auth::hook::{
    ConnectionHook, HookDecision, HookError, HookRequest, JoinProgress, Message, PendingJoin,
};
use vn_auth::identity::{
    BoxFuture, DevLoopbackProvider, DeviceKeyProvider, IdentityError, Profile, ProviderRegistry,
};
use vn_auth::join::{
    Denial, JoinConfig, JoinDeps, JoinOutcome, JoinRequest, JoinService, ManualClock,
    StaticAddresses,
};
use vn_auth::session::{BindError, GatewayId};
use vn_auth::{FailPolicy, MemoryDirectory};
use vn_types::{PlayerId, UnixMillis, WorldId};

const WORLD: WorldId = WorldId::new(0xabcd);
const T0: UnixMillis = UnixMillis::new(1_764_400_000_000);

struct Setup {
    cfg: JoinConfig,
    hook: Option<Arc<dyn ConnectionHook>>,
    waitlist: Option<Arc<dyn WaitlistHook>>,
    profile: Profile,
}

impl Setup {
    fn dev() -> Self {
        Self {
            cfg: JoinConfig::new(WORLD, Profile::Dev),
            hook: None,
            waitlist: None,
            profile: Profile::Dev,
        }
    }

    fn build(self) -> (Arc<JoinService>, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new(T0));
        let mut providers = ProviderRegistry::new(self.profile);
        if self.profile == Profile::Dev {
            providers
                .enable(Arc::new(DevLoopbackProvider::new(Profile::Dev).unwrap()))
                .unwrap();
        }
        providers
            .enable(Arc::new(DeviceKeyProvider::new()))
            .unwrap();
        let deps = JoinDeps {
            clock: clock.clone(),
            providers,
            directory: Arc::new(MemoryDirectory::ephemeral(1000).unwrap()),
            addresses: Arc::new(StaticAddresses(vec![(
                "127.0.0.1:40000".parse().unwrap(),
                "127.0.0.1:40000".parse().unwrap(),
            )])),
            hook: self.hook,
            waitlist_hook: self.waitlist,
            session_floor: 0,
        };
        (Arc::new(JoinService::new(self.cfg, deps).unwrap()), clock)
    }
}

/// A valid Ed25519 resume public key (`/join` refuses keys that could never resume, T5).
/// The client build these joins announce (and their Hello repeats, T4).
const BUILD: &str = "vn-mock-client/0.0.0";

fn resume_key() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[5; 32])
        .verifying_key()
        .to_bytes()
}

fn req(svc: &JoinService, name: &str) -> JoinRequest {
    JoinRequest {
        provider: "dev".into(),
        proof: name.as_bytes().to_vec(),
        nonce: svc.nonce().unwrap(),
        resume_key: resume_key(),
        build: BUILD.into(),
        peer: "127.0.0.1".parse().unwrap(),
    }
}

fn admitted(o: JoinOutcome) -> Box<vn_auth::JoinGrant> {
    match o {
        JoinOutcome::Admitted(g) => g,
        JoinOutcome::Denied(d) => panic!("denied: {d:?}"),
    }
}

fn denied(o: JoinOutcome) -> Denial {
    match o {
        JoinOutcome::Denied(d) => d,
        JoinOutcome::Admitted(g) => panic!("admitted: {:?}", g.session),
    }
}

#[tokio::test]
async fn dev_join_issues_a_token_the_gateway_opens() {
    let (svc, _) = Setup::dev().build();
    let g = admitted(svc.join(req(&svc, "bot-1"), None).await);
    assert!(g.first_join);
    let opened = svc.open_token(&g.token.bytes[..]).unwrap();
    assert_eq!(opened.user.session, g.session);
    assert_eq!(opened.user.world, WORLD);
    assert_eq!(opened.private.client_id, g.session.get());
    // T4 + T12: the join record's MAC binds; the first gateway wins; a second bind is refused quietly.
    assert_eq!(
        svc.session_bind(g.session, GatewayId(1), &g.token.mac, BUILD)
            .map(|b| b.player),
        Ok(g.player)
    );
    assert_eq!(
        svc.session_bind(g.session, GatewayId(2), &g.token.mac, BUILD),
        Err(BindError::AlreadyBound)
    );
    assert_eq!(
        svc.session_bind(g.session, GatewayId(1), &[0; 16], BUILD),
        Err(BindError::Mismatch)
    );
    // T4: the Hello's build must be the one the `/join` record holds (a token replayed by another client build,
    // or minted by a compromised gateway for a session it invents, does not bind).
    let g3 = admitted(svc.join(req(&svc, "bot-3"), None).await);
    assert_eq!(
        svc.session_bind(
            g3.session,
            GatewayId(1),
            &g3.token.mac,
            "vn-mock-client/9.9.9"
        ),
        Err(BindError::Mismatch)
    );
    assert!(BindError::Mismatch.is_security_event());
    assert_eq!(
        svc.session_bind(g3.session, GatewayId(1), &g3.token.mac, BUILD)
            .map(|b| b.player),
        Ok(g3.player),
        "a refused Hello does not burn the bind"
    );
    // Same identity again: same PlayerId, not a first join.
    let g2 = admitted(svc.join(req(&svc, "bot-1"), None).await);
    assert_eq!(g2.player, g.player);
    assert!(!g2.first_join);
    assert!(g2.session > g.session);
}

#[tokio::test]
async fn nonces_are_single_use() {
    let (svc, _) = Setup::dev().build();
    let r = req(&svc, "bot-1");
    admitted(svc.join(r.clone(), None).await);
    assert!(matches!(denied(svc.join(r, None).await), Denial::Nonce(_)));
    let mut forged = req(&svc, "bot-2");
    forged.nonce = vn_auth::nonce::AuthNonce([0; 32]);
    assert!(matches!(
        denied(svc.join(forged, None).await),
        Denial::Nonce(_)
    ));
}

#[tokio::test]
async fn production_has_no_dev_provider_and_device_key_verifies() {
    let setup = Setup {
        cfg: JoinConfig::new(WORLD, Profile::Production),
        profile: Profile::Production,
        ..Setup::dev()
    };
    let (svc, _) = setup.build();
    assert_eq!(
        denied(svc.join(req(&svc, "bot-1"), None).await),
        Denial::Identity(IdentityError::UnknownProvider)
    );
    let mut r = req(&svc, "x");
    r.provider = "device-key".into();
    r.proof = vec![0; 96];
    assert_eq!(
        denied(svc.join(r, None).await),
        Denial::Identity(IdentityError::Invalid),
        "device-key verifies signatures now: an all-zero proof is invalid"
    );
}

#[tokio::test]
async fn a_resume_key_that_could_never_resume_is_refused_at_join() {
    let (svc, _) = Setup::dev().build();
    let mut r = req(&svc, "a");
    // The identity point has small order (a weak key): no strict signature could ever verify under it.
    let mut weak = [0u8; 32];
    weak[0] = 1;
    r.resume_key = weak;
    assert_eq!(
        denied(svc.join(r, None).await),
        Denial::BadRequest("resume key")
    );
}

#[tokio::test]
async fn dev_provider_refuses_non_loopback_peers() {
    let (svc, _) = Setup::dev().build();
    let mut r = req(&svc, "bot-1");
    r.peer = "192.168.0.10".parse::<IpAddr>().unwrap();
    assert_eq!(
        denied(svc.join(r, None).await),
        Denial::Identity(IdentityError::NotPermitted)
    );
}

#[tokio::test]
async fn world_full_refuses_at_login_with_retry() {
    let mut s = Setup::dev();
    s.cfg.capacity.max_players = 1;
    let (svc, _) = s.build();
    let g = admitted(svc.join(req(&svc, "a"), None).await);
    let d = denied(svc.join(req(&svc, "b"), None).await);
    assert_eq!(d.wire_reason(), "world_full");
    assert_eq!(d.retry_after(), Some(Duration::from_secs(15)));
    svc.session_ended(g.session);
    admitted(svc.join(req(&svc, "b"), None).await);
}

struct RankByName;
impl WaitlistHook for RankByName {
    fn on_waitlist(
        &self,
        player: PlayerId,
        _since: UnixMillis,
    ) -> BoxFuture<'static, Result<i32, String>> {
        Box::pin(async move { Ok(i32::try_from(player.get() % 1000).unwrap()) })
    }
}

#[tokio::test]
async fn waitlist_defers_at_login_and_admits_when_a_slot_frees() {
    let mut s = Setup::dev();
    s.cfg.capacity.max_players = 1;
    s.waitlist = Some(Arc::new(RankByName));
    let (svc, _) = s.build();
    let first = admitted(svc.join(req(&svc, "a"), None).await);
    let progress = Arc::new(watch::channel(JoinProgress::Checking).0);
    let mut rx = progress.subscribe();
    let svc2 = svc.clone();
    let r = req(&svc, "b");
    let waiting = tokio::spawn(async move { svc2.join(r, Some(progress)).await });
    // The join is deferred at login with a position, never admitted into the world.
    rx.wait_for(|p| matches!(p, JoinProgress::Waitlisted { position: 1 }))
        .await
        .unwrap();
    assert_eq!(svc.load(), (1, 0, 1));
    svc.session_ended(first.session);
    let g = admitted(waiting.await.unwrap());
    assert!(svc.open_token(&g.token.bytes[..]).is_ok());
    assert_eq!(svc.load(), (1, 0, 0));
}

#[derive(Clone)]
struct ScriptedHook {
    seen: Arc<Mutex<Vec<HookRequest>>>,
    answer: Result<HookDecision, HookError>,
    defer_for: Option<Duration>,
}

impl ConnectionHook for ScriptedHook {
    fn on_request(
        &self,
        req: HookRequest,
        join: PendingJoin,
    ) -> BoxFuture<'static, Result<HookDecision, HookError>> {
        self.seen.lock().unwrap().push(req);
        let answer = self.answer.clone();
        let defer_for = self.defer_for;
        Box::pin(async move {
            if let Some(d) = defer_for {
                join.defer(Message::text("Checking the whitelist…"));
                tokio::time::sleep(d).await;
            }
            answer
        })
    }
}

fn hooked(
    answer: Result<HookDecision, HookError>,
    defer_for: Option<Duration>,
) -> (Setup, Arc<Mutex<Vec<HookRequest>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut s = Setup::dev();
    s.hook = Some(Arc::new(ScriptedHook {
        seen: seen.clone(),
        answer,
        defer_for,
    }));
    (s, seen)
}

#[tokio::test]
async fn owner_hook_denies_with_message_and_frees_the_slot() {
    let (mut s, seen) = hooked(
        Ok(HookDecision::Deny(Message::text("Whitelist only"))),
        None,
    );
    s.cfg.capacity.max_players = 1;
    let (svc, _) = s.build();
    assert_eq!(
        denied(svc.join(req(&svc, "a"), None).await),
        Denial::Owner(Message::text("Whitelist only"))
    );
    assert_eq!(svc.load(), (0, 0, 0), "a denied join holds no reservation");
    let r = &seen.lock().unwrap()[0];
    assert!(
        r.claims.is_empty(),
        "no claims without the identity.claims grant"
    );
    assert_eq!(r.ip, None, "no IP without the identity.ip grant");
    assert_eq!(r.build, "vn-mock-client/0.0.0");
}

#[tokio::test]
async fn hook_grants_filter_claims_and_ip() {
    let (mut s, seen) = hooked(Ok(HookDecision::Accept), None);
    s.cfg.grants.claims = vec!["dev".into()];
    s.cfg.grants.ip = true;
    let (svc, _) = s.build();
    admitted(svc.join(req(&svc, "a"), None).await);
    let r = &seen.lock().unwrap()[0];
    assert_eq!(r.claims.len(), 1);
    assert_eq!(r.ip, Some("127.0.0.1".parse().unwrap()));
}

#[tokio::test(start_paused = true)]
async fn deferred_hook_shows_a_message_then_admits() {
    let (s, _) = hooked(Ok(HookDecision::Accept), Some(Duration::from_secs(90)));
    let (svc, _) = s.build();
    let progress = Arc::new(watch::channel(JoinProgress::Checking).0);
    let mut rx = progress.subscribe();
    let svc2 = svc.clone();
    let r = req(&svc, "a");
    let task = tokio::spawn(async move { svc2.join(r, Some(progress)).await });
    rx.wait_for(|p| matches!(p, JoinProgress::Deferred(_)))
        .await
        .unwrap();
    admitted(task.await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn hook_timeout_fails_closed() {
    let (s, _) = hooked(Ok(HookDecision::Accept), Some(Duration::from_secs(400)));
    let (svc, _) = s.build();
    let d = denied(svc.join(req(&svc, "a"), None).await);
    assert!(matches!(d, Denial::HookFailed(_)));
    assert_eq!(d.wire_reason(), "retry");
}

/// Accepts its first `accept_first` calls, then fails (an owner backend that goes down).
struct FlakyHook {
    calls: std::sync::atomic::AtomicUsize,
    accept_first: usize,
}

impl ConnectionHook for FlakyHook {
    fn on_request(
        &self,
        _req: HookRequest,
        _join: PendingJoin,
    ) -> BoxFuture<'static, Result<HookDecision, HookError>> {
        let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let accept = n < self.accept_first;
        Box::pin(async move {
            if accept {
                Ok(HookDecision::Accept)
            } else {
                Err(HookError::Failed("db down".into()))
            }
        })
    }
}

/// Threat model F-1: `fail = open` admits only accounts the hook accepted within the last 7 days, never new or
/// unknown ones (before the fix every account was admitted on a hook failure, so a banned player who slowed the
/// owner's ban backend got in).
#[tokio::test]
async fn fail_open_admits_only_recently_accepted_accounts() {
    let mut s = Setup::dev();
    s.hook = Some(Arc::new(FlakyHook {
        calls: std::sync::atomic::AtomicUsize::new(0),
        accept_first: 1,
    }));
    s.cfg.hook.fail = FailPolicy::Open;
    let (svc, clock) = s.build();
    // "known" is accepted once by a healthy hook.
    admitted(svc.join(req(&svc, "known"), None).await);
    // The hook is down now: the known account still gets in (fail = open) ...
    admitted(svc.join(req(&svc, "known"), None).await);
    // ... a never-accepted account does not: retry denial.
    let d = denied(svc.join(req(&svc, "stranger"), None).await);
    assert_eq!(d.wire_reason(), "retry");
    assert!(matches!(d, Denial::HookFailed(_)));
    // Eight days later the old acceptance no longer counts.
    clock.advance(Duration::from_secs(8 * 24 * 3600));
    let d = denied(svc.join(req(&svc, "known"), None).await);
    assert_eq!(d.wire_reason(), "retry");
}

#[tokio::test]
async fn issuance_caps_per_account() {
    let (svc, clock) = Setup::dev().build();
    admitted(svc.join(req(&svc, "a"), None).await);
    admitted(svc.join(req(&svc, "a"), None).await);
    let d = denied(svc.join(req(&svc, "a"), None).await);
    assert_eq!(
        d.wire_reason(),
        "rate_limited",
        "≤2 unexpired tokens per account (T8)"
    );
    // After the tokens expire (30 s) the account may join again.
    clock.advance(Duration::from_secs(30));
    admitted(svc.join(req(&svc, "a"), None).await);
}

#[tokio::test]
async fn kick_frees_capacity() {
    let mut s = Setup::dev();
    s.cfg.capacity.max_players = 1;
    let (svc, _) = s.build();
    let g = admitted(svc.join(req(&svc, "a"), None).await);
    svc.session_bind(g.session, GatewayId(3), &g.token.mac, BUILD)
        .unwrap();
    assert!(svc.kick(g.session));
    assert!(!svc.kick(g.session));
    let fx = svc.drain_effects();
    assert!(
        fx.contains(&vn_auth::SessionEffect::Evict(vn_auth::Eviction {
            session: g.session,
            gateway: GatewayId(3),
            reason: vn_auth::EvictionReason::Kick,
        }))
    );
    assert!(fx.iter().any(|e| matches!(
        e,
        vn_auth::SessionEffect::Record(c)
            if c.session == g.session && c.status == vn_auth::SessionStatus::Closed
    )));
    admitted(svc.join(req(&svc, "b"), None).await);
}

#[tokio::test]
async fn malformed_requests_refused_before_any_state() {
    let (svc, _) = Setup::dev().build();
    let mut r = req(&svc, "a");
    r.build = "bad build\n".into();
    assert!(matches!(
        denied(svc.join(r, None).await),
        Denial::BadRequest(_)
    ));
    let mut r = req(&svc, "a");
    r.proof = vec![0; 9000];
    assert!(matches!(
        denied(svc.join(r, None).await),
        Denial::BadRequest(_)
    ));
    let mut r = req(&svc, "a");
    r.provider = "x".repeat(65);
    assert!(matches!(
        denied(svc.join(r, None).await),
        Denial::BadRequest(_)
    ));
}

#[tokio::test]
async fn token_key_rotation_is_published() {
    let mut s = Setup::dev();
    s.cfg.tokens.rotation = vn_auth::keys::RotationPolicy {
        period: Duration::from_secs(100),
        lead: Duration::from_secs(10),
        overlap: Duration::from_secs(60),
    };
    let (svc, clock) = s.build();
    assert_eq!(svc.gateway_key_set().len(), 1);
    clock.advance(Duration::from_secs(95));
    assert_eq!(svc.rotate_keys().len(), 1);
    assert_eq!(
        svc.gateway_key_set().len(),
        2,
        "prepared key distributed before it seals"
    );
    let before = admitted(svc.join(req(&svc, "a"), None).await);
    clock.advance(Duration::from_secs(5));
    svc.rotate_keys();
    assert!(
        svc.open_token(&before.token.bytes[..]).is_ok(),
        "overlap keeps outstanding tokens valid"
    );
}
