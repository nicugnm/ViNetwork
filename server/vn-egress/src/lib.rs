// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-egress: the outbound broker (`egress` role, edge domain)
//!
//! Resource code never opens a socket (contracts §3.1 TD3): every `http` call (P7) and every plugin
//! `connect(destination)` grant (P8, ADR-0008 §D8 (a)) goes through this broker, which owns the SSRF defences of
//! contracts §5.12 and threat model T-23 / F-6.
//!
//! | Module | What | Governing text |
//! |---|---|---|
//! | [`addr`] | address classes; allow rule for resolved and literal addresses; operator blocks | §5.12; T-23; FZ-20 |
//! | [`url`] | strict URL / origin parser (no userinfo, no numeric-host ambiguity, own port parsing) | §5.12; FZ-20 |
//! | [`policy`] | per-principal allow-lists, caps, plugin approvals and raw grants | P7, P8, §5.12; ADR-0004 §h |
//! | [`credential`] | per-(principal, origin) credentials injected by `egress` | §9 hand-off; F-6; ADR-0008 §D8 |
//! | [`net`] | resolver and connector seams (the connector only ever sees checked addresses) | T-23 |
//! | [`broker`] | the per-hop pipeline: allow-list, DNS once, check, pinned connect, TLS SNI = Host, caps, redirects | P7, §5.2, F-6 |
//! | [`proto`] | bounded wire schemas of the script-host ↔ `egress` calls | §3.3 B1; §5.14 fuzzing |
//! | [`security`] | `sbx.egress_refused` security events | threat model §9 |
//!
//! ## What is enforced elsewhere
//!
//! That script children *cannot* create sockets is the I5 sandbox's job (Landlock / seccomp, ADR-0001 rev 4 §4,
//! TD4 self-test, owned by `vn-server`); this crate makes the broker the only path that exists and refuses raw
//! descriptors to resource principals ([`broker::EgressBroker::connect_raw`]).
//!
//! ## Safety rules
//!
//! URLs, headers and DNS answers from scripts and the internet are hostile: no panics (ADR-0001 rev 4 §4 I0 deny
//! list below), every buffer capped, every refusal a typed error and, where it is an SSRF signal, a security event.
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

pub mod addr;
pub mod broker;
pub mod credential;
pub mod net;
pub mod policy;
pub mod proto;
pub mod security;
pub mod url;

pub use addr::{AddrClass, AddressRule, Approval, Cidr};
pub use broker::{
    BrokerConfig, Caller, EgressBroker, EgressError, FenceAdmission, HttpRequest, HttpResponse,
    NoLeaseAuthority,
};
pub use credential::{Credential, CredentialStore, Secret};
pub use net::{Connector, Resolver, SystemResolver, TcpConnector};
pub use policy::{Destination, EgressPolicy, Principal, PrincipalPolicy, RawGrant};
