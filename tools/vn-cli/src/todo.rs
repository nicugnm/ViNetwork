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

/// Every placeholder, in contracts §4.1 order (`new`, `build`, `check`, `verify`, `doctor`, `backup` and `restore` are
/// implemented; `backup`/`restore` report their own server-side TODO).
pub const TODOS: &[Todo] = &[
    Todo {
        command: "deploy",
        milestone: "M3",
        what: "deploy a world to hosts with the generic manifests in deploy/ (contracts §4.1, ADR-0001 §8)",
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
        command: "plugin fuzz",
        milestone: "M3",
        what: "run the generated fuzz harness of a native plugin (contracts §5.14, ADR-0001 follow-up 5)",
    },
];

/// Admin subcommands not in the M1 management API (contracts §5.18 scope, ADR-0008 hand-off 1). `logs` and `stop`
/// are implemented client-side and report "not served yet" from the server instead (see `admin`).
pub const ADMIN_TODOS: &[Todo] = &[
    Todo {
        command: "admin resources",
        milestone: "M2",
        what: "start, stop and reload resources over the management socket (contracts §5.18, §5.6)",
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
];

/// Looks up a placeholder by command.
#[must_use]
pub fn find(command: &str) -> Option<&'static Todo> {
    TODOS
        .iter()
        .chain(ADMIN_TODOS)
        .find(|t| t.command == command)
}
