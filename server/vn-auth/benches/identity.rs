// SPDX-License-Identifier: MIT OR Apache-2.0
//! Identity and resume hot paths (ADR-0002 §D3: `/join` bursts ≥5,000 issuances/s; T7 gateway-loss re-admission
//! through `/resume`): device-key proof check, OIDC ID-token validation (ES256, RS256), resume-ticket open, the
//! proof-of-possession signature check, and the whole `/join` pipeline with the device-key provider.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use criterion::{Criterion, criterion_group, criterion_main};
use ed25519_dalek::{Signer, SigningKey};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair, RsaKeyPair};
use serde_json::{Value, json};
use vn_auth::identity::{
    DeviceKeyProvider, Profile, ProofContext, ProviderRegistry, device_key_message,
    ed25519_verify_strict,
};
use vn_auth::join::{ManualClock, StaticAddresses};
use vn_auth::nonce::AuthNonce;
use vn_auth::oidc::{IdTokenCheck, Jwks, JwsAlg, OidcConfig, oidc_nonce, validate_id_token};
use vn_auth::resume::{MAX_TICKET_LIFETIME, RESUME_KEY_POLICY, ResumeTicketKeys, resume_message};
use vn_auth::{JoinConfig, JoinDeps, JoinOutcome, JoinRequest, JoinService, MemoryDirectory};
use vn_types::{SessionId, UnixMillis, WorldId};

const WORLD: WorldId = WorldId::new(0x5157);
const NOW: UnixMillis = UnixMillis::new(1_800_000_000_000);
const ISSUER: &str = "https://id.example.test";
const CLIENT: &str = "world-client";

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn rsa_vector() -> (RsaKeyPair, Value) {
    let mut pkcs8 = None;
    let mut jwks = None;
    for l in include_str!("../tests/vectors/oidc_rs256.txt").lines() {
        if let Some(v) = l.strip_prefix("pkcs8_b64: ") {
            pkcs8 = Some(STANDARD.decode(v).unwrap());
        }
        if let Some(v) = l.strip_prefix("jwks: ") {
            jwks = Some(serde_json::from_str::<Value>(v).unwrap());
        }
    }
    let rsa = RsaKeyPair::from_pkcs8(&pkcs8.unwrap()).unwrap();
    let mut k = jwks.unwrap()["keys"][0].clone();
    k["kid"] = json!("rsa-1");
    (rsa, k)
}

fn bench(c: &mut Criterion) {
    let nonce = AuthNonce([5; 32]);
    let rk = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
    let ctx = ProofContext {
        world: WORLD,
        nonce: &nonce,
        resume_key: &rk,
        peer: "203.0.113.9".parse().unwrap(),
        profile: Profile::Production,
        now: NOW,
    };

    // device-key: pk ‖ Sig(domain ‖ nonce ‖ WorldId ‖ rk).
    let device = SigningKey::from_bytes(&[1; 32]);
    let mut proof = device.verifying_key().to_bytes().to_vec();
    proof.extend_from_slice(
        &device
            .sign(&device_key_message(&nonce, WORLD, &rk))
            .to_bytes(),
    );
    c.bench_function("auth/device_key_check", |b| {
        b.iter(|| DeviceKeyProvider::check(black_box(&ctx), black_box(&proof)).unwrap())
    });

    // OIDC: ES256 and RS256 ID tokens against a parsed JWKS.
    let rng = SystemRandom::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let es = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .unwrap();
    let p = es.public_key().as_ref();
    let (rsa, rsa_jwk) = rsa_vector();
    let jwks = Jwks::parse(
        &serde_json::to_vec(&json!({"keys": [
            {"kty":"EC","crv":"P-256","kid":"es-1","use":"sig","x":b64(&p[1..33]),"y":b64(&p[33..65])},
            rsa_jwk,
        ]}))
        .unwrap(),
    )
    .unwrap();
    let expected = oidc_nonce(&nonce, WORLD, &rk);
    let now_s = NOW.get() / 1000;
    let claims = json!({
        "iss": ISSUER, "sub": "user-1", "aud": CLIENT, "exp": now_s + 300, "iat": now_s - 5,
        "nonce": expected,
    });
    let sign = |alg: &str, kid: &str| -> Vec<u8> {
        let si = format!(
            "{}.{}",
            b64(&serde_json::to_vec(&json!({"alg": alg, "kid": kid, "typ": "JWT"})).unwrap()),
            b64(&serde_json::to_vec(&claims).unwrap())
        );
        let sig = if alg == "ES256" {
            es.sign(&rng, si.as_bytes()).unwrap().as_ref().to_vec()
        } else {
            let mut s = vec![0u8; rsa.public().modulus_len()];
            rsa.sign(&signature::RSA_PKCS1_SHA256, &rng, si.as_bytes(), &mut s)
                .unwrap();
            s
        };
        format!("{si}.{}", b64(&sig)).into_bytes()
    };
    let mut cfg = OidcConfig::new(ISSUER, CLIENT);
    cfg.algorithms = vec![JwsAlg::Es256, JwsAlg::Rs256];
    let check = IdTokenCheck {
        cfg: &cfg,
        expected_nonce: &expected,
        now: NOW,
    };
    let es_token = sign("ES256", "es-1");
    let rs_token = sign("RS256", "rsa-1");
    validate_id_token(check, &jwks, &es_token).unwrap();
    validate_id_token(check, &jwks, &rs_token).unwrap();
    c.bench_function("auth/oidc_validate_es256", |b| {
        b.iter(|| validate_id_token(check, &jwks, black_box(&es_token)).unwrap())
    });
    c.bench_function("auth/oidc_validate_rs256", |b| {
        b.iter(|| validate_id_token(check, &jwks, black_box(&rs_token)).unwrap())
    });

    // Resume: open the ticket, verify the proof of possession.
    let keys = ResumeTicketKeys::new(WORLD, RESUME_KEY_POLICY, MAX_TICKET_LIFETIME, NOW).unwrap();
    let (ticket, _) = keys
        .seal([9; 16], SessionId::new(77).unwrap(), rk, NOW)
        .unwrap();
    c.bench_function("auth/resume_ticket_open", |b| {
        b.iter(|| keys.open(black_box(&ticket[..]), NOW).unwrap())
    });
    let resume_key = SigningKey::from_bytes(&[2; 32]);
    let next = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
    let msg = resume_message(&[9; 16], WORLD, &nonce, &next);
    let sig = resume_key.sign(&msg).to_bytes();
    c.bench_function("auth/resume_pop_verify", |b| {
        b.iter(|| ed25519_verify_strict(&rk, black_box(&msg), black_box(&sig)).unwrap())
    });

    // The whole `/join` pipeline (nonce, device-key proof, account link, caps, capacity, token, ticket).
    let clock = Arc::new(ManualClock::new(NOW));
    let mut providers = ProviderRegistry::new(Profile::Production);
    providers
        .enable(Arc::new(DeviceKeyProvider::new()))
        .unwrap();
    let mut jc = JoinConfig::new(WORLD, Profile::Production);
    jc.issuance.tokens_per_account = usize::MAX;
    jc.issuance.joins_per_account = u32::MAX;
    jc.issuance.joins_per_ip = u32::MAX;
    jc.capacity.max_players = 50_000;
    let svc = JoinService::new(
        jc,
        JoinDeps {
            clock,
            providers,
            directory: Arc::new(MemoryDirectory::ephemeral(10_000).unwrap()),
            addresses: Arc::new(StaticAddresses(vec![(
                "198.51.100.1:40000".parse().unwrap(),
                "10.0.0.1:40000".parse().unwrap(),
            )])),
            hook: None,
            waitlist_hook: None,
            session_floor: 0,
        },
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    c.bench_function("auth/join_pipeline_device_key", |b| {
        b.iter(|| {
            let n = svc.nonce().unwrap();
            let mut proof = device.verifying_key().to_bytes().to_vec();
            proof.extend_from_slice(&device.sign(&device_key_message(&n, WORLD, &rk)).to_bytes());
            let req = JoinRequest {
                provider: "device-key".into(),
                proof,
                nonce: n,
                resume_key: rk,
                build: "vn-client/1.0.0".into(),
                peer: "203.0.113.9".parse().unwrap(),
            };
            match rt.block_on(svc.join(req, None)) {
                JoinOutcome::Admitted(g) => black_box(g),
                JoinOutcome::Denied(d) => panic!("denied: {d:?}"),
            }
        })
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
