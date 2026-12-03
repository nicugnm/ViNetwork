// SPDX-License-Identifier: MIT OR Apache-2.0
//! An `auth` restart within one world boot (W6code-7, W6code-8): `JoinService::restore` continues the sessions in
//! their phases, their capacity slots and per-account counts, both key rings (tokens and resume tickets issued before
//! the restart open), and the identity directory derives the same AccountIds and PlayerIds from the same `k_pid`.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;

use common::{BUILD, Client, T0, WORLD};
use vn_auth::identity::{DeviceKeyProvider, Profile, ProviderRegistry};
use vn_auth::join::{ManualClock, StaticAddresses};
use vn_auth::keys::{Key, KeyGeneration, PlayerIdKey};
use vn_auth::{
    EvictionReason, GatewayId, JoinConfig, JoinDeps, JoinService, MemoryDirectory, SessionEffect,
};

const GW1: GatewayId = GatewayId(11);
const GW2: GatewayId = GatewayId(12);

/// What a (re)started `auth` builds its service from: the world's persisted `k_pid` and the shared clock.
fn parts(clock: &Arc<ManualClock>) -> (JoinConfig, JoinDeps) {
    let mut providers = ProviderRegistry::new(Profile::Production);
    providers
        .enable(Arc::new(DeviceKeyProvider::new()))
        .unwrap();
    let deps = JoinDeps {
        clock: clock.clone(),
        providers,
        directory: Arc::new(MemoryDirectory::new(
            Key::<PlayerIdKey>::from_bytes([7; 32], KeyGeneration(1)),
            10_000,
        )),
        addresses: Arc::new(StaticAddresses(vec![(
            "198.51.100.1:40000".parse().unwrap(),
            "10.0.0.1:40000".parse().unwrap(),
        )])),
        hook: None,
        waitlist_hook: None,
        session_floor: 0,
    };
    (JoinConfig::new(WORLD, Profile::Production), deps)
}

fn keys(svc: &JoinService) -> Vec<[u8; 32]> {
    svc.gateway_key_set().into_iter().map(|(_, k)| *k).collect()
}

/// W6code-7 regression: the restarted service used to be empty (capacity and per-account counts zero, `/resume`
/// finding no session, the bound session unknown, a new key ring); W6code-8: and the same identity got another
/// PlayerId.
#[tokio::test]
async fn a_restarted_auth_continues_sessions_capacity_tickets_keys_and_ids() {
    let clock = Arc::new(ManualClock::new(T0));
    let (cfg, deps) = parts(&clock);
    let before = JoinService::new(cfg, deps).unwrap();
    let mut a = Client::new(1, 2);
    let ga = a.join(&before).await;
    before
        .session_bind(ga.session, GW1, &ga.token.mac, BUILD)
        .unwrap();
    let mut b = Client::new(3, 4);
    let gb = b.join(&before).await; // issued, not bound yet
    let ring = keys(&before);
    let state = before.export_state();
    drop(before);

    let (cfg, deps) = parts(&clock);
    let after = JoinService::restore(cfg, deps, &state).unwrap();
    // The bound session is still bound there; the issued one binds with its pre-restart token (T4 MAC kept).
    assert_eq!(after.bound_gateway(ga.session), Some(GW1));
    assert_eq!(
        after
            .session_bind(gb.session, GW2, &gb.token.mac, BUILD)
            .unwrap()
            .player,
        gb.player
    );
    // Capacity counts both sessions.
    assert_eq!(after.load().0, 2);
    // The connect-token ring continued: the gateways' key set is the same, tokens sealed before open.
    assert_eq!(keys(&after), ring);
    assert_eq!(
        after.open_token(&ga.token.bytes[..]).unwrap().user.session,
        ga.session
    );
    // `/resume` with the ticket issued before the restart (the resume-ticket ring continued).
    assert!(after.session_closed(ga.session, GW1));
    let r = a.resume(&after, 5);
    assert_eq!(r.session, ga.session);
    assert_eq!(r.player, ga.player);
    // W6code-8: the same identity, the same PlayerId; the per-account count continued: with the cap of 2, the
    // account's third session supersedes its oldest.
    let _ = after.drain_effects();
    let mut a2 = Client::new(1, 9);
    let again = a2.join(&after).await;
    assert_eq!(again.player, ga.player);
    let mut a3 = Client::new(1, 10);
    let third = a3.join(&after).await;
    assert_eq!(third.player, ga.player);
    let fx = after.drain_effects();
    let superseded = fx.iter().any(|e| match e {
        SessionEffect::Record(c) => c.session == ga.session,
        SessionEffect::Evict(ev) => {
            ev.session == ga.session && ev.reason == EvictionReason::Superseded
        }
    });
    assert!(
        superseded,
        "the oldest session of the account was superseded: {fx:?}"
    );
    assert_eq!(after.load().0, 3, "gb, again, third (ga ended)");
    // SessionIds continue above everything issued before.
    assert!(third.session > gb.session && again.session > gb.session);
}
