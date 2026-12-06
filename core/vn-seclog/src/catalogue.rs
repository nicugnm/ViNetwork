// SPDX-License-Identifier: MIT OR Apache-2.0
//! The security-event type catalogue (threat model §9 table "Family | Types (all mandatory)"), each type with its
//! default severity, whether it belongs to a hash-chained audit family, and whether it is a pre-authentication type
//! (sampled per type under flood, §9 "Flood control").
//!
//! The writer refuses a type that is not listed here (§9 "unknown types refused by the writer").
//!
//! **Extensions.** Types the §9 table of threat model v0 does not list but its "Catalogue extension" tables (revision
//! 4.2 and 4.3) do (types the framework emits, or that a ruling names) carry [`Origin::Extension`] and name their
//! emitter or the rule that introduced them. The types those tables reserve until their ADRs are accepted (`voice.*`
//! other than the ratified `voice.limit_changed`, and the reserved `mgmt.*` names) are not listed: the writer refuses
//! them until they are. Default severities are `[INVENTED]` (the threat model gives none per type). The audit flag
//! follows §9: the families mgmt, supply, node and `sbx.selftest_*`, plus the extension types marked audit
//! (`log.chain_broken`, `repl.equivocation`, `auth.hook_unconfigured`; revision 4.3: `plugin.seal_failed`,
//! `plugin.unsealed`, `voice.limit_changed`).
//!
//! `core/vn-seclog/tests/catalogue_scan.rs` scans the workspace's sources for every type an emitter can produce, so
//! an emitted type missing here fails a test instead of being dropped at run time (threat model §9 rev 4.2).

use crate::event::Severity;

/// Where a type comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Listed in the §9 table of threat model v0.
    ThreatModel,
    /// Listed in the §9 "Catalogue extension, revision 4.2" table (emitted by framework code or named by a ruling).
    Extension,
}

/// One catalogue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeInfo {
    /// `<family>.<name>`.
    pub name: &'static str,
    /// Default severity.
    pub sev: Severity,
    /// Hash-chained audit type (mgmt, supply, sbx.selftest_*, node, and the audit extension types): `chain` is set,
    /// records are never aggregated, sampled or rate-dropped (written from the writer's reserve), and also go to the
    /// store's audit log (by the embedder).
    pub audit: bool,
    /// Pre-authentication event: sampled per type under flood.
    pub pre_auth: bool,
    /// Origin.
    pub origin: Origin,
    /// For extensions: the emitter that uses the type, or the rule that introduced it.
    pub emitter: &'static str,
}

const fn tm(name: &'static str, sev: Severity) -> TypeInfo {
    TypeInfo {
        name,
        sev,
        audit: false,
        pre_auth: false,
        origin: Origin::ThreatModel,
        emitter: "",
    }
}

const fn pre(name: &'static str, sev: Severity) -> TypeInfo {
    TypeInfo {
        pre_auth: true,
        ..tm(name, sev)
    }
}

const fn audit(name: &'static str, sev: Severity) -> TypeInfo {
    TypeInfo {
        audit: true,
        ..tm(name, sev)
    }
}

const fn ext(name: &'static str, sev: Severity, emitter: &'static str) -> TypeInfo {
    TypeInfo {
        origin: Origin::Extension,
        emitter,
        ..tm(name, sev)
    }
}

const fn ext_audit(name: &'static str, sev: Severity, emitter: &'static str) -> TypeInfo {
    TypeInfo {
        audit: true,
        ..ext(name, sev, emitter)
    }
}

use Severity::{Critical, High, Info, Low, Medium};

/// The catalogue, sorted by name (binary-searchable; a unit test keeps it sorted and unique).
pub static CATALOGUE: &[TypeInfo] = &[
    tm("auth.floor_denied", Low),
    tm("auth.hook_error", Medium),
    tm("auth.hook_fail_open", High),
    ext_audit(
        "auth.hook_unconfigured",
        Info,
        "threat model §9 rev 4.2 (W6secu-8): no resource approved for connection.hook; no emitter yet",
    ),
    tm("auth.issuance_cap", Medium),
    pre("auth.join_denied", Low),
    ext(
        "auth.quarantine",
        High,
        "vn-server roles/auth.rs (Q2 quarantine of a session)",
    ),
    tm("auth.resume_fail", Medium),
    tm("auth.sessionbind_refused", High),
    tm("auth.token_replay", High),
    ext(
        "bus.assignment_denied",
        High,
        "vn-bus security.rs (B4 receiver-side authorization of bus frames)",
    ),
    ext(
        "bus.bad_response",
        Medium,
        "vn-bus security.rs (B4 receiver-side authorization of bus frames)",
    ),
    ext(
        "bus.body_mismatch",
        High,
        "vn-bus security.rs (B4 receiver-side authorization of bus frames)",
    ),
    ext(
        "bus.cert_invalid",
        High,
        "vn-bus security.rs (B4 receiver-side authorization of bus frames)",
    ),
    ext(
        "bus.domain_denied",
        High,
        "vn-bus security.rs (B4 receiver-side authorization of bus frames)",
    ),
    ext(
        "bus.kind_violation",
        Medium,
        "vn-bus security.rs (B4 receiver-side authorization of bus frames)",
    ),
    ext(
        "bus.misrouted",
        Low,
        "vn-bus security.rs (B4 receiver-side authorization of bus frames)",
    ),
    ext(
        "bus.role_denied",
        High,
        "vn-bus security.rs (B4 receiver-side authorization of bus frames)",
    ),
    ext(
        "bus.session_denied",
        High,
        "vn-bus security.rs (B4 receiver-side authorization of bus frames)",
    ),
    ext(
        "bus.version_regression",
        Medium,
        "vn-bus security.rs (B4 receiver-side authorization of bus frames)",
    ),
    ext(
        "flt.child_abort",
        High,
        "vn-server child.rs (crash-ring attribution of an aborted child)",
    ),
    tm("flt.poison", High),
    tm("flt.quarantine", High),
    ext(
        "flt.quarantine_kick",
        High,
        "vn-server (kick of a quarantined session)",
    ),
    ext(
        "flt.ring_refused",
        Medium,
        "vn-server child.rs (crash-ring record refused; the catalogue spells it ring_reject)",
    ),
    tm("flt.ring_reject", Medium),
    tm("flt.safe_mode", Critical),
    tm("flt.vm_taint", Medium),
    ext(
        "lane.malformed",
        Medium,
        "vn-server lane.rs (unreadable message on a child lane; dropped or the lane closed)",
    ),
    ext_audit(
        "log.chain_broken",
        High,
        "vn-server supervisor.rs (a child's audit chain does not verify at (re)spawn; files moved aside)",
    ),
    tm("log.dropped", Medium),
    audit("mgmt.backup", Medium),
    ext_audit(
        "mgmt.cluster_drain",
        High,
        "vn-mgmt server.rs (ADR-0014 cluster.nodes.drain operator audit event)",
    ),
    ext_audit(
        "mgmt.cluster_enroll",
        High,
        "vn-mgmt server.rs (ADR-0014 cluster.enroll operator audit event)",
    ),
    ext_audit(
        "mgmt.cluster_relay_add",
        Medium,
        "vn-mgmt server.rs (ADR-0014 cluster.relays.add operator audit event)",
    ),
    ext_audit(
        "mgmt.cluster_revoke",
        High,
        "vn-mgmt server.rs (ADR-0014 cluster.nodes.revoke operator audit event)",
    ),
    ext_audit(
        "mgmt.cluster_voter_add",
        High,
        "vn-mgmt server.rs (ADR-0014 cluster.voters.add operator audit event)",
    ),
    ext_audit(
        "mgmt.cluster_voter_remove",
        High,
        "vn-mgmt server.rs (ADR-0014 cluster.voters.remove operator audit event)",
    ),
    audit("mgmt.config_reload", Medium),
    audit("mgmt.grant_change", High),
    audit("mgmt.kick", Medium),
    audit("mgmt.login", Info),
    audit("mgmt.mass_action", High),
    audit("mgmt.placement_power", High),
    ext_audit(
        "mgmt.reload",
        Medium,
        "vn-mgmt server.rs (resource hot reload; the catalogue has config_reload)",
    ),
    audit("mgmt.restore", High),
    audit("mgmt.step_up", Medium),
    tm("net.attack_mode", High),
    pre("net.cap_exceeded", Low),
    pre("net.decode_error", Low),
    tm("net.deny_added", Medium),
    pre("net.handshake_reject", Low),
    tm("net.path_promote_fail", Low),
    pre("net.rebind_reject", Low),
    tm("net.rebind_supersede", Medium),
    audit("node.cert_revoked", High),
    audit("node.child_exit", Medium),
    ext_audit(
        "node.clock_drift",
        Medium,
        "vn-cell-manager manager.rs (B8 node tick offset / drift)",
    ),
    ext_audit(
        "node.config_mismatch",
        Medium,
        "vn-cell-manager cluster.rs (ADR-0014 §D8 host config/lock digest mismatch)",
    ),
    ext_audit(
        "node.denied_heartbeat",
        High,
        "vn-cell-manager manager.rs (heartbeat from a deny-listed node)",
    ),
    audit("node.enroll", Info),
    ext_audit(
        "node.host_duplicate",
        High,
        "vn-cell-manager cluster.rs (ADR-0014 §D3 duplicate live session for HostId)",
    ),
    ext_audit(
        "node.issue_rate",
        Medium,
        "vn-ca service.rs (ADR-0014 §D3 host child certificate issuance rate/live-node limit)",
    ),
    audit("node.membership_change", Info),
    ext_audit(
        "node.unknown_heartbeat",
        Medium,
        "vn-cell-manager manager.rs (heartbeat from an unknown node)",
    ),
    ext_audit(
        "plugin.seal_failed",
        High,
        "threat model §9 rev 4.3 (ADR-0013 §D2: a plugin worker's seal or seal self-test failed; its plugins are \
         marked failed; audit like sbx.selftest_fail); no emitter yet",
    ),
    ext_audit(
        "plugin.unsealed",
        Info,
        "threat model §9 rev 4.3 (ADR-0013 §D3: an approved exec_memory plugin's worker started unsealed, one record \
         per spawn); no emitter yet",
    ),
    tm("repl.bounds_fail", High),
    ext_audit(
        "repl.equivocation",
        Critical,
        "threat model §9 rev 4.2 (T-31g: a proof P1-P3 with both artefacts); no emitter yet",
    ),
    ext(
        "repl.future_tick",
        Low,
        "threat model §9 rev 4.2 (ADR-0012 §D10, T-43a: a frame stamped more than 1 s ahead); no emitter yet",
    ),
    tm("repl.pair_violation", High),
    tm("repl.resolve_fail", High),
    tm("repl.stale_lease", Medium),
    ext(
        "repl.transfer_conflict",
        Medium,
        "threat model §9 rev 4.2 (two accepting targets without a proof); no emitter yet",
    ),
    tm("repl.unseen_id_reject", High),
    tm("sbx.capability_denied", Medium),
    tm("sbx.egress_refused", Medium),
    tm("sbx.eval_run", Low),
    ext(
        "sbx.plugin_malformed",
        Medium,
        "vn-plugin-host host.rs (malformed result, frame, channel or host-call arguments from a plugin worker)",
    ),
    tm("sbx.plugin_undeclared_call", High),
    audit("sbx.selftest_fail", Critical),
    audit("sbx.selftest_pass", Info),
    tm("sbx.syscall_denied", High),
    ext(
        "sup.child_not_reading",
        High,
        "vn-server supervisor.rs (child stopped reading its control channel)",
    ),
    ext(
        "sup.control_flood",
        High,
        "vn-server supervisor.rs (child flooded its control channel)",
    ),
    ext(
        "sup.control_malformed",
        High,
        "vn-server supervisor.rs (child sent unreadable control messages; killed)",
    ),
    ext(
        "sup.control_violation",
        High,
        "vn-server supervisor.rs (child broke the control protocol)",
    ),
    audit("supply.attestation_missing", High),
    audit("supply.floor_update", Info),
    audit("supply.lualib_unknown", High),
    audit("supply.plugin_hash_mismatch", High),
    audit("supply.signature_fail", High),
    ext(
        "svc.idem_full",
        High,
        "vn-server idem_lane.rs (the durable idempotency table refuses new service calls, P3)",
    ),
    ext(
        "svc.idem_replay",
        Medium,
        "vn-server roles/services.rs (a call claimed before a restart is refused, never run twice; rule P3)",
    ),
    tm("val.attest_invalid", Medium),
    tm("val.attest_replay", High),
    tm("val.damage_deficit", Low),
    ext(
        "val.fence_refused",
        Medium,
        "vn-server plugins.rs (a fenced call refused at admission; rule P4.fence)",
    ),
    tm("val.hit_reject", Low),
    tm("val.idl_reject", Low),
    ext(
        "val.kick",
        High,
        "vn-gateway gateway.rs, vn-cell-worker (ADR-0003 §D8 kick after the action ladder)",
    ),
    tm("val.move_reject", Low),
    tm("val.ownership_revoked", Medium),
    tm("val.promote_reject", Low),
    tm("val.reach_reject", Low),
    tm("val.review", Info),
    tm("val.shot_reject", Low),
    ext_audit(
        "voice.limit_changed",
        Info,
        "threat model §9 rev 4.3 (ADR-0011 rev 2.1, ratified: one audit record per talk-limits.set-spurt-limit \
         call, capability voice.long-spurt, never aggregated); no emitter yet (slice V4/V5)",
    ),
];

/// The entry of `name`.
pub fn lookup(name: &str) -> Option<&'static TypeInfo> {
    CATALOGUE
        .binary_search_by(|t| t.name.cmp(name))
        .ok()
        .and_then(|i| CATALOGUE.get(i))
}

/// The family of a type name (`val` of `val.kick`).
pub fn family(name: &str) -> &str {
    name.split_once('.').map_or(name, |(f, _)| f)
}

/// Families whose records carry `rule` (threat model §9: "required for val, net, sbx").
pub fn rule_required(name: &str) -> bool {
    matches!(family(name), "val" | "net" | "sbx")
}

/// The extensions (types emitted by framework code but not in threat model §9).
pub fn extensions() -> impl Iterator<Item = &'static TypeInfo> {
    CATALOGUE.iter().filter(|t| t.origin == Origin::Extension)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Extension types threat model §9 rev 4.2 and rev 4.3 mark "audit".
    const AUDIT_EXTENSIONS: [&str; 6] = [
        "log.chain_broken",
        "repl.equivocation",
        "auth.hook_unconfigured",
        "plugin.seal_failed",
        "plugin.unsealed",
        "voice.limit_changed",
    ];

    #[test]
    fn sorted_unique_and_well_formed() {
        for w in CATALOGUE.windows(2) {
            assert!(w[0].name < w[1].name, "{} !< {}", w[0].name, w[1].name);
        }
        for t in CATALOGUE {
            let (f, n) = t.name.split_once('.').unwrap();
            assert!(
                !f.is_empty() && !n.is_empty() && !n.contains('.'),
                "{}",
                t.name
            );
            assert!(
                t.name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'.'),
                "{}",
                t.name
            );
            assert_eq!(
                t.origin == Origin::Extension,
                !t.emitter.is_empty(),
                "{}",
                t.name
            );
            // Audit families per §9: mgmt, supply, sbx.selftest, node; plus the extension types §9 rev 4.2 marks
            // audit.
            let audit_family = matches!(family(t.name), "mgmt" | "supply" | "node")
                || t.name.starts_with("sbx.selftest")
                || AUDIT_EXTENSIONS.contains(&t.name);
            assert_eq!(t.audit, audit_family, "{}", t.name);
            // Audit types are never pre-authentication types (they are never sampled).
            assert!(!(t.audit && t.pre_auth), "{}", t.name);
        }
    }

    #[test]
    fn every_threat_model_type_is_present() {
        // The §9 table, verbatim (threat model v0, 2026-11-29).
        let table: &[(&str, &str)] = &[
            (
                "net",
                "handshake_reject rebind_reject rebind_supersede path_promote_fail cap_exceeded decode_error deny_added attack_mode",
            ),
            (
                "auth",
                "join_denied token_replay resume_fail sessionbind_refused floor_denied issuance_cap hook_error hook_fail_open",
            ),
            (
                "val",
                "move_reject ownership_revoked shot_reject hit_reject reach_reject promote_reject idl_reject attest_invalid attest_replay damage_deficit review",
            ),
            (
                "repl",
                "pair_violation bounds_fail resolve_fail unseen_id_reject stale_lease",
            ),
            ("flt", "quarantine poison safe_mode ring_reject vm_taint"),
            (
                "sbx",
                "selftest_pass selftest_fail syscall_denied capability_denied egress_refused eval_run plugin_undeclared_call",
            ),
            (
                "supply",
                "signature_fail attestation_missing lualib_unknown plugin_hash_mismatch floor_update",
            ),
            (
                "mgmt",
                "login step_up placement_power mass_action kick grant_change config_reload backup restore",
            ),
            ("node", "enroll cert_revoked child_exit membership_change"),
            ("log", "dropped"),
        ];
        let mut n = 0;
        for (fam, types) in table {
            for t in types.split(' ') {
                let name = format!("{fam}.{t}");
                let info = lookup(&name).unwrap_or_else(|| panic!("{name} missing"));
                assert_eq!(info.origin, Origin::ThreatModel, "{name}");
                n += 1;
            }
        }
        // The §9 "Catalogue extension, revision 4.2" table (2026-12-02, R2-security-review-w6), without the types it
        // reserves until their ADRs are accepted. `flt.ring_refused` is the emitter's misspelling of `ring_reject`
        // that the table says the writer accepts until the emitter is renamed.
        let extension: &[(&str, &str, Severity)] = &[
            ("auth", "quarantine", High),
            (
                "bus",
                "assignment_denied body_mismatch cert_invalid domain_denied role_denied session_denied",
                High,
            ),
            (
                "bus",
                "bad_response kind_violation version_regression",
                Medium,
            ),
            ("bus", "misrouted", Low),
            ("flt", "child_abort quarantine_kick", High),
            ("flt", "ring_refused", Medium),
            ("lane", "malformed", Medium),
            ("mgmt", "reload", Medium),
            ("node", "clock_drift unknown_heartbeat", Medium),
            ("node", "denied_heartbeat", High),
            (
                "sup",
                "child_not_reading control_flood control_malformed control_violation",
                High,
            ),
            ("val", "kick", High),
            ("val", "fence_refused", Medium),
            ("svc", "idem_replay", Medium),
            ("svc", "idem_full", High),
            ("log", "chain_broken", High),
            ("repl", "equivocation", Critical),
            ("repl", "transfer_conflict", Medium),
            ("repl", "future_tick", Low),
            ("sbx", "plugin_malformed", Medium),
            ("auth", "hook_unconfigured", Info),
            // The §9 "Catalogue extension, revision 4.3" table (2026-12-03, S2-security): ADR-0013 §D2/§D3 and the
            // ratified ADR-0011 rev 2.1 audit record.
            ("plugin", "seal_failed", High),
            ("plugin", "unsealed", Info),
            ("voice", "limit_changed", Info),
            // The §9 "Catalogue extension, revision 4.4" table (ADR-0014 multi-host cluster ops & host agent gates).
            (
                "mgmt",
                "cluster_drain cluster_enroll cluster_revoke cluster_voter_add cluster_voter_remove",
                High,
            ),
            ("mgmt", "cluster_relay_add", Medium),
            ("node", "config_mismatch issue_rate", Medium),
            ("node", "host_duplicate", High),
        ];
        let mut x = 0;
        for (fam, types, sev) in extension {
            for t in types.split(' ') {
                let name = format!("{fam}.{t}");
                let info = lookup(&name).unwrap_or_else(|| panic!("{name} missing"));
                assert_eq!(info.origin, Origin::Extension, "{name}");
                assert_eq!(
                    info.sev, *sev,
                    "{name}: default severity of the §9 rev 4.2 table"
                );
                x += 1;
            }
        }
        assert_eq!(
            x,
            extensions().count(),
            "every extension is in the §9 rev 4.2 table"
        );
        assert_eq!(
            n + x,
            CATALOGUE.len(),
            "every entry is either in the §9 table or its rev 4.2 extension"
        );
        // Reserved until their ADRs are accepted: refused (`voice.limit_changed` alone was ratified ahead of ADR-0011,
        // rev 2.1; the rest of the family stays reserved).
        for reserved in [
            "voice.frame_reject",
            "voice.report",
            "voice.mute_applied",
            "voice.route_mismatch",
            "mgmt.key_rotate",
            "mgmt.stop",
        ] {
            assert!(lookup(reserved).is_none(), "{reserved} is reserved");
        }
        // Revision 4.3 audit types: chained, never aggregated or sampled, never pre-authentication, and outside the
        // families whose records require `rule` (§9: val, net and sbx only).
        for t in [
            "plugin.seal_failed",
            "plugin.unsealed",
            "voice.limit_changed",
        ] {
            let info = lookup(t).unwrap();
            assert!(info.audit && !info.pre_auth, "{t}");
            assert!(!rule_required(t), "{t}");
        }
        assert!(lookup("x.y").is_none());
        assert!(lookup("").is_none());
    }
}
