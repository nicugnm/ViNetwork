// SPDX-License-Identifier: MIT OR Apache-2.0
//! Provenance classification and the `script.eval` gate (contracts §3.1 TD2, §5.12; ADR-0004 §h; RES-14).
//!
//! TD2: classification is by role, never by signer. Provenance (the operator-signed record of every upstream publisher
//! and source digest, written by `vn build`) gates only `script.eval` and the non-public opt-out; **first-party means
//! every source package is the operator's own**. The record's DSSE signature is verified by the deploy path before it
//! reaches this module (`vn verify` / node intake); a missing record classifies as [`ProvenanceClass::Unknown`], which
//! is treated as third party (fail closed).
//!
//! `script.eval` rules implemented by [`check_eval`]:
//! - never on clients;
//! - in production only for first-party provenance and never together with `http` (the world-level extension to
//!   dependencies, callers and RES-14 KV grants is [`crate::capability::check_world_policy`]);
//! - eval'd chunks get pure modules only, unless the manifest lists operator-approved `script.eval.grants`, which never
//!   include `http`, `plugin:*` or `script.eval`;
//! - every eval is logged; eval'd chunks pass the ingestion caps (the VM's job).
//! - dev profile: allowed (still never on clients).

use std::collections::BTreeSet;

use crate::capability::{Capability, EffectiveCaps, eval_grant_allowed};
use crate::side::{Profile, Side};

/// A publisher identity (the key id or name in the provenance record).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherId(pub String);

/// One source package in the provenance record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePackage {
    /// Package name (npm name, resource name, ...).
    pub name: String,
    /// Upstream publisher.
    pub publisher: PublisherId,
    /// Source digest (SHA-256).
    pub digest: [u8; 32],
}

/// A verified provenance record (signature checked upstream).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceRecord {
    /// The operator that signed it.
    pub operator: PublisherId,
    /// Every source package of the bundle.
    pub packages: Vec<SourcePackage>,
}

/// TD2 classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenanceClass {
    /// Every package is the operator's own.
    FirstParty,
    /// At least one package comes from someone else.
    ThirdParty,
    /// No record (treated as third party).
    Unknown,
}

/// Classifies a bundle for the world's operator.
pub fn classify(record: Option<&ProvenanceRecord>, operator: &PublisherId) -> ProvenanceClass {
    match record {
        None => ProvenanceClass::Unknown,
        Some(r) if &r.operator != operator => ProvenanceClass::ThirdParty,
        Some(r) if r.packages.is_empty() => ProvenanceClass::Unknown,
        Some(r) if r.packages.iter().all(|p| &p.publisher == operator) => {
            ProvenanceClass::FirstParty
        }
        Some(_) => ProvenanceClass::ThirdParty,
    }
}

/// What eval'd chunks may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalPolicy {
    /// Capabilities eval'd chunks may use (empty = pure modules only).
    pub grants: BTreeSet<Capability>,
}

/// Why `script.eval` is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvalRefusal {
    /// The capability is not bound.
    #[error("script.eval is not granted")]
    NotGranted,
    /// Never on clients.
    #[error("script.eval never runs on clients")]
    Client,
    /// Production needs first-party provenance.
    #[error("script.eval in production needs first-party provenance (found {0:?})")]
    Provenance(ProvenanceClass),
    /// Never together with `http`.
    #[error("script.eval and http are exclusive")]
    WithHttp,
    /// A grant is never allowed.
    #[error("eval grant {0} is not allowed: {1}")]
    Grant(String, &'static str),
}

/// Decides whether a VM gets a `script.eval` entry point, and with which grants.
pub fn check_eval(
    side: Side,
    caps: &EffectiveCaps,
    profile: Profile,
    provenance: ProvenanceClass,
) -> Result<EvalPolicy, EvalRefusal> {
    if side == Side::Client {
        return Err(EvalRefusal::Client);
    }
    if !caps.has(&Capability::ScriptEval) {
        return Err(EvalRefusal::NotGranted);
    }
    if caps.has(&Capability::Http) {
        return Err(EvalRefusal::WithHttp);
    }
    if profile == Profile::Production && provenance != ProvenanceClass::FirstParty {
        return Err(EvalRefusal::Provenance(provenance));
    }
    let mut grants = BTreeSet::new();
    for g in caps.eval_grants() {
        eval_grant_allowed(g).map_err(|e| EvalRefusal::Grant(g.to_string(), e))?;
        if !caps.has(g) {
            continue;
        }
        grants.insert(g.clone());
    }
    Ok(EvalPolicy { grants })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op() -> PublisherId {
        PublisherId("operator-key-1".into())
    }
    fn pkg(publisher: &str) -> SourcePackage {
        SourcePackage {
            name: "x".into(),
            publisher: PublisherId(publisher.into()),
            digest: [0; 32],
        }
    }

    #[test]
    fn classification() {
        let own = ProvenanceRecord {
            operator: op(),
            packages: vec![pkg("operator-key-1"), pkg("operator-key-1")],
        };
        assert_eq!(classify(Some(&own), &op()), ProvenanceClass::FirstParty);
        let mixed = ProvenanceRecord {
            operator: op(),
            packages: vec![pkg("operator-key-1"), pkg("npm:left-pad")],
        };
        assert_eq!(classify(Some(&mixed), &op()), ProvenanceClass::ThirdParty);
        let other_operator = ProvenanceRecord {
            operator: PublisherId("someone".into()),
            packages: vec![pkg("someone")],
        };
        assert_eq!(
            classify(Some(&other_operator), &op()),
            ProvenanceClass::ThirdParty
        );
        assert_eq!(classify(None, &op()), ProvenanceClass::Unknown);
    }

    #[test]
    fn eval_gate() {
        let eval = EffectiveCaps::from_caps(Side::Sim, [Capability::ScriptEval, Capability::Kv])
            .with_eval_grants([Capability::Kv, Capability::Http]);
        // Dev: allowed with the allowed grants only (http was filtered).
        let p = check_eval(Side::Sim, &eval, Profile::Dev, ProvenanceClass::Unknown).unwrap();
        assert_eq!(p.grants, [Capability::Kv].into_iter().collect());
        // Production: first party only.
        assert_eq!(
            check_eval(
                Side::Sim,
                &eval,
                Profile::Production,
                ProvenanceClass::ThirdParty
            ),
            Err(EvalRefusal::Provenance(ProvenanceClass::ThirdParty))
        );
        assert!(
            check_eval(
                Side::Sim,
                &eval,
                Profile::Production,
                ProvenanceClass::FirstParty
            )
            .is_ok()
        );
        // Never on clients, never without the grant, never with http.
        assert_eq!(
            check_eval(
                Side::Client,
                &eval,
                Profile::Dev,
                ProvenanceClass::FirstParty
            ),
            Err(EvalRefusal::Client)
        );
        let plain = EffectiveCaps::from_caps(Side::Sim, [Capability::Kv]);
        assert_eq!(
            check_eval(Side::Sim, &plain, Profile::Dev, ProvenanceClass::FirstParty),
            Err(EvalRefusal::NotGranted)
        );
        let both = EffectiveCaps::from_caps(Side::Sim, [Capability::ScriptEval, Capability::Http]);
        assert_eq!(
            check_eval(Side::Sim, &both, Profile::Dev, ProvenanceClass::FirstParty),
            Err(EvalRefusal::WithHttp)
        );
    }
}
