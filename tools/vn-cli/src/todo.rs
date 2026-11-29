// SPDX-License-Identifier: MIT OR Apache-2.0
//! Subcommands that exist in the CLI tree (contracts §4.1) but are not implemented yet: each names its milestone
//! and the document that specifies it, so the message is a pointer, not a dead end.

/// A not-yet-implemented subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Todo {
    /// Command as typed.
    pub command: &'static str,
    /// Milestone that delivers it.
    pub milestone: &'static str,
    /// What it will do and where it is specified.
    pub what: &'static str,
}

impl Todo {
    /// The user-facing message.
    #[must_use]
    pub fn message(&self) -> String {
        format!(
            "vn {}: not implemented yet. TODO({}): {}",
            self.command, self.milestone, self.what
        )
    }
}

/// Every placeholder, in contracts §4.1 order.
pub const TODOS: &[Todo] = &[
    Todo {
        command: "new",
        milestone: "M2",
        what: "create a resource from sdk/templates (Luau or TypeScript, client/sim/service/shared sides; contracts §5.1, ADR-0006)",
    },
    Todo {
        command: "build",
        milestone: "M2",
        what: "build a resource bundle (vn-tsc for TypeScript, content digest, operator-signed provenance record; contracts §2.5, TD2, §5.17)",
    },
    Todo {
        command: "check",
        milestone: "M2",
        what: "static checks of a resource: manifest, capabilities, IDL validation, eval reachability (contracts §5.12-§5.13, RES-14)",
    },
    Todo {
        command: "verify",
        milestone: "M2",
        what: "reproduce a bundle and compare digests and attestations (contracts §6 M2 `vn verify`)",
    },
    Todo {
        command: "deploy",
        milestone: "M3",
        what: "deploy a world to hosts with the generic manifests in deploy/ (contracts §4.1, ADR-0001 §8)",
    },
    Todo {
        command: "world init",
        milestone: "M1",
        what: "create the WorldId, the offline per-world root CA, the secrets and data directories and a default config (ADR-0001 rev 4 §8)",
    },
    Todo {
        command: "cluster enroll",
        milestone: "M3",
        what: "issue a single-use, role- and domain-bound enrollment token valid <= 15 min (contracts §3.3 B11)",
    },
    Todo {
        command: "cluster voters",
        milestone: "M3",
        what: "add or remove consensus voters (openraft add_learner + change_membership; contracts §3.2)",
    },
    Todo {
        command: "backup",
        milestone: "M2",
        what: "online consistent snapshot over the management socket, secrets only with --secrets (contracts §3.6 S6, ADR-0008 §D6)",
    },
    Todo {
        command: "restore",
        milestone: "M2",
        what: "restore a stopped world and advance every id high-water mark and fenced-lease epoch (contracts §3.6 S6, ADR-0008 §D6)",
    },
    Todo {
        command: "plugin fuzz",
        milestone: "M3",
        what: "run the generated fuzz harness of a native plugin (contracts §5.14, ADR-0001 follow-up 5)",
    },
    Todo {
        command: "doctor",
        milestone: "M2",
        what: "check isolation barriers, exposure and hosting setup (--hosting, --exposure; contracts TD4, B10, RES-6)",
    },
];

/// Admin subcommands beyond `status` and `top` (contracts §5.18 scope, ADR-0008 hand-off 1).
pub const ADMIN_TODOS: &[Todo] = &[
    Todo {
        command: "admin resources",
        milestone: "M2",
        what: "start, stop and reload resources over the management socket (contracts §5.18, §5.6)",
    },
    Todo {
        command: "admin sessions",
        milestone: "M1",
        what: "list sessions and kick (contracts §5.18, J5)",
    },
    Todo {
        command: "admin placement",
        milestone: "M4",
        what: "force-move, spectate, freeze; audited (contracts §5.18, L3)",
    },
    Todo {
        command: "admin deny",
        milestone: "M3",
        what: "DoS deny lists (contracts §5.15, J5)",
    },
    Todo {
        command: "admin config",
        milestone: "M2",
        what: "configuration reload (contracts §5.18)",
    },
    Todo {
        command: "admin logs",
        milestone: "M1",
        what: "tail logs (contracts §5.18)",
    },
    Todo {
        command: "admin store",
        milestone: "M2",
        what: "framework store check and salvage (ADR-0008 §D2)",
    },
    Todo {
        command: "admin kv",
        milestone: "M2",
        what: "per-resource KV purge, export and import (ADR-0008 §D7, contracts P9)",
    },
    Todo {
        command: "admin privacy",
        milestone: "M2",
        what: "privacy export and erase of a player's data (ADR-0008 §D9)",
    },
    Todo {
        command: "admin stop",
        milestone: "M1",
        what: "planned stop with a final checkpoint at a tick barrier (ADR-0008 §D4)",
    },
];

/// Looks up a placeholder by command.
#[must_use]
pub fn find(command: &str) -> Option<&'static Todo> {
    TODOS
        .iter()
        .chain(ADMIN_TODOS)
        .find(|t| t.command == command)
}
