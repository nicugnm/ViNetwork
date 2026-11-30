// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared harness: a production `auth` with the `device-key` provider and a client that holds a device key and a
//! resume key (contracts §5.20 J1, §5.7 T5).
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use vn_auth::hook::ConnectionHook;
use vn_auth::identity::{DeviceKeyProvider, Profile, ProviderRegistry, device_key_message};
use vn_auth::join::{ManualClock, StaticAddresses};
use vn_auth::nonce::AuthNonce;
use vn_auth::resume::resume_message;
use vn_auth::{
    JoinConfig, JoinDeps, JoinGrant, JoinOutcome, JoinRequest, JoinService, MemoryDirectory,
    ResumeGrant, ResumeOutcome, ResumeRequest,
};
use vn_types::{UnixMillis, WorldId};

pub const WORLD: WorldId = WorldId::new(0x5157);
pub const T0: UnixMillis = UnixMillis::new(1_800_000_000_000);
/// The client build of every join here (and of its Hello at SessionBind, T4).
pub const BUILD: &str = "vn-client/1.0.0";

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn build(
    cfg: impl FnOnce(&mut JoinConfig),
    hook: Option<Arc<dyn ConnectionHook>>,
) -> (Arc<JoinService>, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(T0));
    let mut providers = ProviderRegistry::new(Profile::Production);
    providers
        .enable(Arc::new(DeviceKeyProvider::new()))
        .unwrap();
    let mut c = JoinConfig::new(WORLD, Profile::Production);
    cfg(&mut c);
    let deps = JoinDeps {
        clock: clock.clone(),
        providers,
        directory: Arc::new(MemoryDirectory::ephemeral(10_000).unwrap()),
        addresses: Arc::new(StaticAddresses(vec![(
            "198.51.100.1:40000".parse().unwrap(),
            "10.0.0.1:40000".parse().unwrap(),
        )])),
        hook,
        waitlist_hook: None,
        session_floor: 0,
    };
    (Arc::new(JoinService::new(c, deps).unwrap()), clock)
}

/// A client: its device key (identity) and its current resume key (T5).
pub struct Client {
    pub device: SigningKey,
    pub resume: SigningKey,
    pub ticket: Vec<u8>,
    pub ticket_id: [u8; 16],
}

impl Client {
    pub fn new(device_seed: u8, resume_seed: u8) -> Self {
        Self {
            device: key(device_seed),
            resume: key(resume_seed),
            ticket: Vec::new(),
            ticket_id: [0; 16],
        }
    }

    /// A signed `/join` request for `nonce`.
    pub fn join_request(&self, nonce: AuthNonce) -> JoinRequest {
        let rk = self.resume.verifying_key().to_bytes();
        let msg = device_key_message(&nonce, WORLD, &rk);
        let mut proof = self.device.verifying_key().to_bytes().to_vec();
        proof.extend_from_slice(&self.device.sign(&msg).to_bytes());
        JoinRequest {
            provider: "device-key".into(),
            proof,
            nonce,
            resume_key: rk,
            build: BUILD.into(),
            peer: "203.0.113.20".parse().unwrap(),
        }
    }

    pub async fn join(&mut self, svc: &JoinService) -> Box<JoinGrant> {
        let req = self.join_request(svc.nonce().unwrap());
        match svc.join(req, None).await {
            JoinOutcome::Admitted(g) => {
                self.ticket = g.resume_ticket.to_vec();
                self.ticket_id = g.ticket_id;
                g
            }
            JoinOutcome::Denied(d) => panic!("join denied: {d:?}"),
        }
    }

    /// A signed `/resume` request moving to `next` (does not change `self`).
    pub fn resume_request(&self, nonce: AuthNonce, next: &SigningKey) -> ResumeRequest {
        let ticket_id = self.ticket_id;
        let next_key = next.verifying_key().to_bytes();
        let msg = resume_message(&ticket_id, WORLD, &nonce, &next_key);
        ResumeRequest {
            ticket: self.ticket.clone(),
            next_key,
            nonce,
            signature: self.resume.sign(&msg).to_bytes(),
            peer: "203.0.113.20".parse().unwrap(),
        }
    }

    /// Resumes and adopts the next key and ticket.
    pub fn resume(&mut self, svc: &JoinService, next_seed: u8) -> Box<ResumeGrant> {
        let next = key(next_seed);
        let req = self.resume_request(svc.resume_nonce().unwrap(), &next);
        match svc.resume(req) {
            ResumeOutcome::Resumed(g) => {
                self.resume = next;
                self.ticket = g.resume_ticket.to_vec();
                self.ticket_id = g.ticket_id;
                g
            }
            ResumeOutcome::Denied(d) => panic!("resume denied: {d:?}"),
        }
    }
}
