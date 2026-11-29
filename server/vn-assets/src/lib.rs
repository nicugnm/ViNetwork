// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-assets: content-addressed client files (`assets` role, edge domain)
//!
//! Resources ship client files (Luau sources, UI documents, images, audio) that players' clients download. This crate
//! stores them **content-addressed** (SHA-256), describes each resource version's files in a **signed manifest**
//! (DSSE over RFC 8785 canonical JSON, Ed25519) that carries every file's hash, and serves both over **HTTPS**
//! (rustls). Contracts §3.1 (`assets`: content-addressed bundles, replaceable by any static host; edge; via
//! `front`), ADR-0002 §D9 ("content-addressed, signed manifests over HTTPS via `front` or any static host"), ADR-0004
//! §g (signing), threat model FZ-21.
//!
//! | Module | What |
//! |---|---|
//! | [`digest`] | `sha256:<hex>` content addresses (interconvertible with `vn_types::BundleDigest`) |
//! | [`path`] | client-file path grammar (no escapes, no Windows aliases, no case collisions) |
//! | [`codec`] | strict hex, base64 and the RFC 8785 canonical JSON writer |
//! | [`manifest`] | manifests, DSSE envelopes, signer (operator tooling) and verifier (assets, clients) |
//! | [`store`] | the on-disk store: atomic writes, verified reads, quarantine, ingest, collection, scrub |
//! | [`mod@publish`] | build + sign + ingest a resource version's files (operator tooling) |
//! | [`cache`] | byte-bounded LRU of verified bytes |
//! | [`service`] | routes and response headers over parsed requests (shared by `front` and [`https`]) |
//! | [`https`] | the rustls + hyper listener with connection, handshake, header and lifetime caps |
//! | [`security`] | `supply.signature_fail` events |
//!
//! ## Trust model
//!
//! Integrity never depends on the transport or the host: a client knows the manifest digest from its
//! session-signed resource list (contracts §5.7), checks the envelope's payload hash and signature, and checks every
//! file against the manifest's hash, so `assets` can be replaced by any static host or CDN. HTTPS adds
//! confidentiality and keeps the world's origin unspoofable. The `assets` role holds no signing key (edge holds only
//! its own keys): manifests are signed by operator tooling and only verified here.
//!
//! ## Safety rules
//!
//! Manifests, envelopes and request lines are hostile input: parsers are bounded and never panic (the ADR-0001 rev 4
//! §4 I0 deny list below), every cache and queue is bounded, and every refusal is immediate.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]
#![warn(missing_docs)]

pub mod cache;
pub mod codec;
pub mod digest;
pub mod https;
pub mod limits;
pub mod manifest;
pub mod path;
pub mod publish;
pub mod security;
pub mod service;
pub mod store;

pub use digest::Digest;
pub use https::{CertResolver, HttpsServer, server_config};
pub use limits::AssetLimits;
pub use manifest::{
    AssetManifest, FileEntry, ManifestError, ManifestSigner, SignedManifest, TrustedKeys,
    verify_envelope,
};
pub use path::AssetPath;
pub use publish::{ClientFile, build, publish};
pub use service::{AssetRequest, AssetResponse, AssetService, ServeError};
pub use store::{AssetStore, GcReport, StoreError};
