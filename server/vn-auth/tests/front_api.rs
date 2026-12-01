// SPDX-License-Identifier: MIT OR Apache-2.0
//! What `front` forwards to (contracts §3.1; J2-J4): deferral and wait-list progress are answered at login by
//! polling, an uncollected admission frees its slot, and the pending-join registry is bounded.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Client, build};
use vn_auth::capacity::WaitlistHook;
use vn_auth::hook::{
    ConnectionHook, HookDecision, HookError, HookRequest, JoinProgress, Message, PendingJoin,
};
use vn_auth::identity::BoxFuture;
use vn_auth::{FrontApi, FrontApiConfig, FrontJoinReply, JoinId, JoinOutcome};
use vn_types::{PlayerId, UnixMillis};

/// Defers with a message, waits `for_`, then answers.
struct Deferring {
    for_: Duration,
    answer: HookDecision,
}

impl ConnectionHook for Deferring {
    fn on_request(
        &self,
        _req: HookRequest,
        join: PendingJoin,
    ) -> BoxFuture<'static, Result<HookDecision, HookError>> {
        let (d, a) = (self.for_, self.answer.clone());
        Box::pin(async move {
            join.defer(Message::text("Checking the whitelist…"));
            tokio::time::sleep(d / 2).await;
            join.update(Message::text("Almost there…"));
            tokio::time::sleep(d / 2).await;
            Ok(a)
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_deferred_join_answers_pending_with_messages_then_admits() {
    // The hook defers, updates its message after 15 s (inside one 20 s poll) and accepts after 30 s.
    let hook: Arc<dyn ConnectionHook> = Arc::new(Deferring {
        for_: Duration::from_secs(30),
        answer: HookDecision::Accept,
    });
    let (svc, _) = build(|_| {}, Some(hook));
    let api = FrontApi::new(svc.clone(), FrontApiConfig::default());
    let c = Client::new(1, 2);
    let reply = api
        .begin_join(
            c.join_request(api.join_nonce().unwrap()),
            Duration::from_secs(2),
        )
        .await;
    let FrontJoinReply::Pending { id, progress } = reply else {
        panic!("expected pending, got {reply:?}");
    };
    assert_eq!(
        progress,
        JoinProgress::Deferred(Message::text("Checking the whitelist…"))
    );
    // A poll returns as soon as the message changes (at 15 s, before its 20 s budget).
    let t = tokio::time::Instant::now();
    let FrontJoinReply::Pending { progress, .. } = api.poll_join(id, Duration::from_secs(20)).await
    else {
        panic!("expected pending");
    };
    assert_eq!(
        progress,
        JoinProgress::Deferred(Message::text("Almost there…"))
    );
    assert!(
        t.elapsed() < Duration::from_secs(20),
        "returned on the change, not the budget"
    );
    // Then the admission.
    let mut admitted = None;
    for _ in 0..10 {
        match api.poll_join(id, Duration::from_secs(20)).await {
            FrontJoinReply::Done(JoinOutcome::Admitted(g)) => {
                admitted = Some(g);
                break;
            }
            FrontJoinReply::Pending { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    let g = admitted.expect("admitted after the deferral");
    assert!(svc.open_token(&g.token.bytes[..]).is_ok());
    // Collected once; the id is gone afterwards.
    assert!(matches!(
        api.poll_join(id, Duration::ZERO).await,
        FrontJoinReply::UnknownJoin
    ));
    assert_eq!(api.pending_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_deferred_join_can_end_in_a_denial_with_the_owners_message() {
    let hook: Arc<dyn ConnectionHook> = Arc::new(Deferring {
        for_: Duration::from_secs(10),
        answer: HookDecision::Deny(Message::text("Whitelist only")),
    });
    let (svc, _) = build(|_| {}, Some(hook));
    let api = FrontApi::new(svc.clone(), FrontApiConfig::default());
    let c = Client::new(1, 2);
    let FrontJoinReply::Pending { id, .. } = api
        .begin_join(
            c.join_request(api.join_nonce().unwrap()),
            Duration::from_secs(1),
        )
        .await
    else {
        panic!("expected pending");
    };
    loop {
        match api.poll_join(id, Duration::from_secs(20)).await {
            FrontJoinReply::Done(JoinOutcome::Denied(d)) => {
                assert_eq!(d.wire_reason(), "denied");
                assert_eq!(d.message(), Some(&Message::text("Whitelist only")));
                break;
            }
            FrontJoinReply::Pending { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(svc.load(), (0, 0, 0));
}

#[tokio::test]
async fn a_fast_join_answers_directly() {
    let (svc, _) = build(|_| {}, None);
    let api = FrontApi::new(svc, FrontApiConfig::default());
    let c = Client::new(1, 2);
    let r = api
        .begin_join(
            c.join_request(api.join_nonce().unwrap()),
            Duration::from_secs(2),
        )
        .await;
    assert!(matches!(r, FrontJoinReply::Done(JoinOutcome::Admitted(_))));
    assert!(matches!(
        api.poll_join(JoinId([7; 16]), Duration::ZERO).await,
        FrontJoinReply::UnknownJoin
    ));
}

struct RankZero;
impl WaitlistHook for RankZero {
    fn on_waitlist(
        &self,
        _player: PlayerId,
        _since: UnixMillis,
    ) -> BoxFuture<'static, Result<i32, HookError>> {
        Box::pin(async { Ok(0) })
    }
}

fn waitlisted_world(max_players: u32) -> Arc<vn_auth::JoinService> {
    // The harness has no wait-list parameter: build the service by hand with one.
    let clock = Arc::new(vn_auth::join::ManualClock::new(common::T0));
    let mut providers =
        vn_auth::identity::ProviderRegistry::new(vn_auth::identity::Profile::Production);
    providers
        .enable(Arc::new(vn_auth::DeviceKeyProvider::new()))
        .unwrap();
    let mut cfg = vn_auth::JoinConfig::new(common::WORLD, vn_auth::identity::Profile::Production);
    cfg.capacity.max_players = max_players;
    let deps = vn_auth::JoinDeps {
        clock,
        providers,
        directory: Arc::new(vn_auth::MemoryDirectory::ephemeral(100).unwrap()),
        addresses: Arc::new(vn_auth::join::StaticAddresses(vec![(
            "198.51.100.1:40000".parse().unwrap(),
            "10.0.0.1:40000".parse().unwrap(),
        )])),
        hook: None,
        waitlist_hook: Some(Arc::new(RankZero)),
        session_floor: 0,
    };
    Arc::new(vn_auth::JoinService::new(cfg, deps).unwrap())
}

/// J4: the wait-list position a deferred client sees follows the list as it moves (it is not frozen at entry).
#[tokio::test]
async fn waitlist_positions_move_up_as_players_ahead_are_admitted() {
    let svc = waitlisted_world(1);
    let api = FrontApi::new(svc.clone(), FrontApiConfig::default());
    let mut first = Client::new(1, 2);
    let g = first.join(&svc).await;
    let (a, b) = (Client::new(3, 4), Client::new(5, 6));
    let FrontJoinReply::Pending { id: id_a, progress } = api
        .begin_join(
            a.join_request(api.join_nonce().unwrap()),
            Duration::from_millis(200),
        )
        .await
    else {
        panic!("expected pending");
    };
    assert_eq!(progress, JoinProgress::Waitlisted { position: 1 });
    let FrontJoinReply::Pending { id: id_b, progress } = api
        .begin_join(
            b.join_request(api.join_nonce().unwrap()),
            Duration::from_millis(200),
        )
        .await
    else {
        panic!("expected pending");
    };
    assert_eq!(progress, JoinProgress::Waitlisted { position: 2 });
    // The slot frees: `a` is admitted; after the next housekeeping tick `b` is first in line.
    svc.session_ended(g.session);
    let FrontJoinReply::Done(JoinOutcome::Admitted(_)) =
        api.poll_join(id_a, Duration::from_secs(5)).await
    else {
        panic!("a not admitted after the slot freed");
    };
    svc.tick();
    let FrontJoinReply::Pending { progress, .. } = api.poll_join(id_b, Duration::ZERO).await else {
        panic!("b still waits");
    };
    assert_eq!(progress, JoinProgress::Waitlisted { position: 1 });
}

#[tokio::test]
async fn a_full_world_with_a_waitlist_answers_pending_with_the_position() {
    let clock_setup = |cfg: &mut vn_auth::JoinConfig| cfg.capacity.max_players = 1;
    let (svc, _) = {
        // The harness has no wait-list parameter: build the service by hand with one.
        let clock = Arc::new(vn_auth::join::ManualClock::new(common::T0));
        let mut providers =
            vn_auth::identity::ProviderRegistry::new(vn_auth::identity::Profile::Production);
        providers
            .enable(Arc::new(vn_auth::DeviceKeyProvider::new()))
            .unwrap();
        let mut cfg =
            vn_auth::JoinConfig::new(common::WORLD, vn_auth::identity::Profile::Production);
        clock_setup(&mut cfg);
        let deps = vn_auth::JoinDeps {
            clock: clock.clone(),
            providers,
            directory: Arc::new(vn_auth::MemoryDirectory::ephemeral(100).unwrap()),
            addresses: Arc::new(vn_auth::join::StaticAddresses(vec![(
                "198.51.100.1:40000".parse().unwrap(),
                "10.0.0.1:40000".parse().unwrap(),
            )])),
            hook: None,
            waitlist_hook: Some(Arc::new(RankZero)),
            session_floor: 0,
        };
        (
            Arc::new(vn_auth::JoinService::new(cfg, deps).unwrap()),
            clock,
        )
    };
    let api = FrontApi::new(svc.clone(), FrontApiConfig::default());
    let mut first = Client::new(1, 2);
    let g = first.join(&svc).await;
    let c = Client::new(3, 4);
    let FrontJoinReply::Pending { id, progress } = api
        .begin_join(
            c.join_request(api.join_nonce().unwrap()),
            Duration::from_millis(200),
        )
        .await
    else {
        panic!("expected pending");
    };
    assert_eq!(progress, JoinProgress::Waitlisted { position: 1 });
    svc.session_ended(g.session);
    let FrontJoinReply::Done(JoinOutcome::Admitted(_)) =
        api.poll_join(id, Duration::from_secs(5)).await
    else {
        panic!("not admitted after the slot freed");
    };
}

#[tokio::test(start_paused = true)]
async fn an_uncollected_admission_ends_its_session_and_frees_the_slot() {
    let hook: Arc<dyn ConnectionHook> = Arc::new(Deferring {
        for_: Duration::from_secs(4),
        answer: HookDecision::Accept,
    });
    let (svc, clock) = build(|cfg| cfg.capacity.max_players = 1, Some(hook));
    let api = FrontApi::new(svc.clone(), FrontApiConfig::default());
    let c = Client::new(1, 2);
    let FrontJoinReply::Pending { .. } = api
        .begin_join(
            c.join_request(api.join_nonce().unwrap()),
            Duration::from_secs(1),
        )
        .await
    else {
        panic!("expected pending");
    };
    // The client never polls. The join finishes in the background and holds the only slot.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(svc.load().0, 1);
    assert_eq!(api.tick(), 0, "inside the result TTL");
    clock.advance(Duration::from_secs(61));
    assert_eq!(api.tick(), 1);
    assert_eq!(svc.load().0, 0, "slot freed");
    assert_eq!(api.pending_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_pending_registry_is_bounded() {
    let hook: Arc<dyn ConnectionHook> = Arc::new(Deferring {
        for_: Duration::from_secs(100),
        answer: HookDecision::Accept,
    });
    let (svc, _) = build(|_| {}, Some(hook));
    let api = FrontApi::new(
        svc,
        FrontApiConfig {
            max_pending: 2,
            result_ttl: Duration::from_secs(60),
        },
    );
    for seed in 1..=2u8 {
        let c = Client::new(seed, 50 + seed);
        assert!(matches!(
            api.begin_join(c.join_request(api.join_nonce().unwrap()), Duration::ZERO)
                .await,
            FrontJoinReply::Pending { .. }
        ));
    }
    let c = Client::new(9, 59);
    let r = api
        .begin_join(c.join_request(api.join_nonce().unwrap()), Duration::ZERO)
        .await;
    assert!(
        matches!(&r, FrontJoinReply::Done(JoinOutcome::Denied(d)) if d.wire_reason() == "unavailable"),
        "{r:?}"
    );
}
