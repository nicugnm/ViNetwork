// SPDX-License-Identifier: MIT OR Apache-2.0
//! The process tree of a cluster of one (ADR-0001 rev 4 §4 I5) and the death table.
//!
//! | Child | Domain | Roles | Secrets | Data |
//! |---|---|---|---|---|
//! | `ca` | core | ca | `secrets/ca/` | — |
//! | `cm` | core | cell-manager | `secrets/cm/` | `data/raft/` |
//! | `store` | core | store | `secrets/store/` | `data/store/`, `data/privacy/`, `data/backups/` |
//! | `auth` | core | auth | `secrets/auth/` | — |
//! | `mgmt` | core | mgmt | `secrets/mgmt/` | `run/mgmt/` (socket) |
//! | `edge` | edge | gateway (+ in-process relay) | `secrets/edge/` | `run/dev/` (dev key) |
//! | `sim-N` | script | cell-worker | — | — |
//!
//! `services`, `front`, `egress` and plugin hosts are not started in M1 (`TODO(M2)`).
//!
//! **Restarts.** NodeIds are never reused (B11), and the role libraries take their peers' NodeIds at start
//! (`vn_cell_worker::BindingConfig`, `vn_cell_manager::CmBusConfig::store`, the gateway's `cm` and `auth`). A dead
//! child whose NodeId others hold therefore restarts together with exactly those holders
//! ([`ChildKind::restarts_with`]); everyone else keeps running (TODO(M2): runtime peer updates in those crates,
//! NEEDS in the wave-3 report, would remove the cascade).

use std::time::Duration;

use vn_types::{Role, RoleSet, TrustDomain};

/// A child kind (its code travels on the control channel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ChildKind {
    /// The intermediate CA.
    Ca,
    /// The cell manager.
    Cm,
    /// The framework store.
    Store,
    /// `auth`.
    Auth,
    /// The management socket.
    Mgmt,
    /// Gateway (+ relay).
    Edge,
    /// A cell worker.
    Sim,
}

/// What happens when a child dies (ADR-0001 rev 4 §4 I5 death table; RTOs `[INVENTED]` there, measured here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeathPolicy {
    /// The effect, as the ADR states it.
    pub effect: &'static str,
    /// Target recovery time.
    pub rto: Duration,
}

impl ChildKind {
    /// Every kind, in start order (supervisor → ca → cm → store → auth → mgmt → edge → script children).
    pub const START_ORDER: [ChildKind; 7] = [
        ChildKind::Ca,
        ChildKind::Cm,
        ChildKind::Store,
        ChildKind::Auth,
        ChildKind::Mgmt,
        ChildKind::Edge,
        ChildKind::Sim,
    ];

    /// Wire code.
    pub const fn code(self) -> u8 {
        match self {
            ChildKind::Ca => 1,
            ChildKind::Cm => 2,
            ChildKind::Store => 3,
            ChildKind::Auth => 4,
            ChildKind::Mgmt => 5,
            ChildKind::Edge => 6,
            ChildKind::Sim => 7,
        }
    }
    /// From a wire code.
    pub const fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => ChildKind::Ca,
            2 => ChildKind::Cm,
            3 => ChildKind::Store,
            4 => ChildKind::Auth,
            5 => ChildKind::Mgmt,
            6 => ChildKind::Edge,
            7 => ChildKind::Sim,
            _ => return None,
        })
    }
    /// Name (`--kind`, logs, `vn admin status`).
    pub const fn name(self) -> &'static str {
        match self {
            ChildKind::Ca => "ca",
            ChildKind::Cm => "cm",
            ChildKind::Store => "store",
            ChildKind::Auth => "auth",
            ChildKind::Mgmt => "mgmt",
            ChildKind::Edge => "edge",
            ChildKind::Sim => "sim",
        }
    }
    /// From a name.
    pub fn parse(s: &str) -> Option<Self> {
        Self::START_ORDER.iter().copied().find(|k| k.name() == s)
    }
    /// Roles in its certificate.
    pub const fn roles(self) -> RoleSet {
        match self {
            ChildKind::Ca => RoleSet::single(Role::Ca),
            ChildKind::Cm => RoleSet::single(Role::CellManager),
            ChildKind::Store => RoleSet::single(Role::Store),
            ChildKind::Auth => RoleSet::single(Role::Auth),
            ChildKind::Mgmt => RoleSet::single(Role::Mgmt),
            ChildKind::Edge => RoleSet::single(Role::Gateway),
            ChildKind::Sim => RoleSet::single(Role::CellWorker),
        }
    }
    /// Trust domain.
    pub const fn domain(self) -> TrustDomain {
        match self {
            ChildKind::Ca
            | ChildKind::Cm
            | ChildKind::Store
            | ChildKind::Auth
            | ChildKind::Mgmt => TrustDomain::Core,
            ChildKind::Edge => TrustDomain::Edge,
            ChildKind::Sim => TrustDomain::Script,
        }
    }
    /// True if the child joins the bus (the `ca` and `mgmt` children answer only their control channel in M1).
    pub const fn on_bus(self) -> bool {
        !matches!(self, ChildKind::Ca | ChildKind::Mgmt)
    }
    /// True if the child writes a crash ring that `cm` reads after an abort (ADR-0001 I3: the children that run
    /// attributed client input; M1: the cell workers).
    pub const fn has_ring(self) -> bool {
        matches!(self, ChildKind::Sim)
    }
    /// The kinds that hold this kind's NodeId in their start configuration and so restart with it (transitively
    /// closed: `store` names `cm`, whose holders restart too). `auth` keeps its session table through every
    /// restart but its own.
    pub const fn restarts_with(self) -> &'static [ChildKind] {
        match self {
            // cm: store (StoreService), edge (fetches, cm key), workers (heartbeats, leases).
            // store: cm (CmBusConfig::store), workers (checkpoints) -> and cm's holders.
            ChildKind::Cm | ChildKind::Store => &[
                ChildKind::Cm,
                ChildKind::Store,
                ChildKind::Edge,
                ChildKind::Sim,
            ],
            // auth: the gateway (SessionBind).
            ChildKind::Auth => &[ChildKind::Auth, ChildKind::Edge],
            ChildKind::Ca => &[ChildKind::Ca],
            ChildKind::Mgmt => &[ChildKind::Mgmt],
            ChildKind::Edge => &[ChildKind::Edge],
            ChildKind::Sim => &[ChildKind::Sim],
        }
    }
    /// Its `secrets/<dir>/`, if any.
    pub const fn secrets_dir(self) -> Option<&'static str> {
        match self {
            ChildKind::Ca => Some("ca"),
            ChildKind::Cm => Some("cm"),
            ChildKind::Store => Some("store"),
            ChildKind::Auth => Some("auth"),
            ChildKind::Mgmt => Some("mgmt"),
            ChildKind::Edge => Some("edge"),
            ChildKind::Sim => None,
        }
    }
    /// Its directories under `data/` (or the world directory for `run/…`), read-write.
    pub const fn data_dirs(self) -> &'static [&'static str] {
        match self {
            ChildKind::Cm => &["data/raft"],
            ChildKind::Store => &["data/store", "data/privacy", "data/backups"],
            ChildKind::Mgmt => &["run/mgmt"],
            // `assets/`: the dev assets origin's content-addressed store (client bundles, M2).
            ChildKind::Edge => &["run/dev", "assets"],
            ChildKind::Ca | ChildKind::Auth | ChildKind::Sim => &[],
        }
    }
    /// The death table row (RTOs as ADR-0001 rev 4 §4 I5 states them, `[INVENTED]` there; measured by
    /// `tests/children.rs`).
    pub const fn death(self) -> DeathPolicy {
        match self {
            ChildKind::Sim => DeathPolicy {
                effect: "its Cells are fenced at once (supervisor report) and swept; leases reassigned",
                rto: Duration::from_secs(8),
            },
            ChildKind::Edge => DeathPolicy {
                effect: "its sessions linger, then end; clients reconnect through auth",
                rto: Duration::from_secs(5),
            },
            ChildKind::Ca | ChildKind::Mgmt => DeathPolicy {
                effect: "enrollment or management pause; live sessions continue",
                rto: Duration::from_secs(2),
            },
            ChildKind::Auth => DeathPolicy {
                effect: "new binds pause; the gateway restarts with the new auth node",
                rto: Duration::from_secs(2),
            },
            ChildKind::Store => DeathPolicy {
                effect: "checkpoint writes stall; cm, the gateway and the workers restart with the new store node",
                rto: Duration::from_secs(5),
            },
            ChildKind::Cm => DeathPolicy {
                effect: "every node self-fences at 4 s; the world restarts from the log",
                rto: Duration::from_secs(20),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_names_and_domains_are_consistent() {
        for k in ChildKind::START_ORDER {
            assert_eq!(ChildKind::from_code(k.code()), Some(k));
            assert_eq!(ChildKind::parse(k.name()), Some(k));
            assert_eq!(k.roles().domain().unwrap(), k.domain(), "{k:?}");
        }
        assert_eq!(ChildKind::from_code(0), None);
        // TD1: no child mixes domains; script children hold no secrets.
        assert_eq!(ChildKind::Sim.secrets_dir(), None);
        assert!(ChildKind::Sim.data_dirs().is_empty());
    }

    #[test]
    fn restart_sets_contain_the_dead_kind_and_are_closed_under_their_own_holders() {
        for k in ChildKind::START_ORDER {
            let set = k.restarts_with();
            assert!(set.contains(&k), "{k:?} restarts itself");
            for m in set {
                for h in m.restarts_with() {
                    assert!(set.contains(h), "{k:?}: {m:?} needs {h:?}");
                }
            }
        }
        // auth survives every restart but its own (the session table is its state).
        for k in [
            ChildKind::Cm,
            ChildKind::Store,
            ChildKind::Edge,
            ChildKind::Sim,
        ] {
            assert!(!k.restarts_with().contains(&ChildKind::Auth), "{k:?}");
        }
        // A worker or the gateway restarts alone.
        assert_eq!(ChildKind::Sim.restarts_with(), &[ChildKind::Sim]);
        assert_eq!(ChildKind::Edge.restarts_with(), &[ChildKind::Edge]);
    }
}
