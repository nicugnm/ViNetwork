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
//! | `front` | edge | front | `secrets/front/` (TLS) | `run/front/` (dev CA, origin) |
//! | `edge` | edge | gateway (+ in-process relay) | `secrets/edge/` | `run/dev/` (dev key) |
//! | `sim-N` | script | cell-worker | — | — |
//! | `services` | script | services | — | — |
//! | `plugins` | script | plugin-host | — | — (reads `plugins/` only) |
//! | `plugin-N` | script | (plugin worker, not on the bus) | `secrets/plugins/<id>/` (ro) | `data/plugins/<id>/` |
//!
//! `front` runs only when `[front] bind` is set; it is not on the bus: it reaches `auth` over an auth lane
//! (`crate::lane`, a descriptor pair the supervisor passes to both). `services` (script domain, sandboxed like a sim
//! child) runs the resources' service sides (`crate::roles::services`). `plugins` (only with `[[plugins.plugin]]`,
//! Linux) is the plugin host (`crate::plugins`): it validates calls and grants and asks the supervisor to start one
//! sandboxed `plugin-N` worker child per plugin group, which loads the native plugins (ADR-0001 §2 "isolated by
//! default"); the plugin host restarts its workers, the supervisor never does. `egress` is not started yet
//! (`TODO(M2)`).
//!
//! **Restarts.** NodeIds are never reused (B11). The cell worker and cell manager libraries take their peers'
//! NodeIds at start (`vn_cell_worker::BindingConfig`, `vn_cell_manager::CmBusConfig::store`), so a dead `cm` or
//! `store` restarts together with exactly those holders ([`ChildKind::restarts_with`]: `cm`, `store`, the workers;
//! TODO: runtime peer updates in those crates would remove that cascade). The edge follows `auth` and the cell
//! manager by role (the newest bus peer holding it, `crate::edge`), and `auth` keeps its session table on disk, so
//! neither an `auth`, a `store` nor a `cm` death restarts the edge: connected clients stay connected (ADR-0001 I5
//! death table, W3code-3). `auth` and `front` restart alone and get new auth lanes.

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
    /// The HTTPS `/join` front (only with `[front] bind`).
    Front,
    /// Gateway (+ relay).
    Edge,
    /// A cell worker.
    Sim,
    /// The services node: the resources' service sides (contracts §5.1 `service`).
    Services,
    /// The plugin host (`[[plugins.plugin]]`, Linux): grants, validators and the workers' lifecycle.
    Plugins,
    /// A plugin worker (`plugin-N`): one plugin group's native code, started for `plugins` by the supervisor.
    PluginWorker,
    /// The per-host cluster fabric agent (ADR-0014 §D2): owns the cluster TCP listener and cross-host dials.
    Host,
    /// The outbound egress proxy child (P7 `http` + plugin brokered sockets; ADR-0014 §D2).
    Egress,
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
    /// Every kind, in start order (supervisor → host → ca → cm → store → auth → mgmt → egress → front → edge → script children).
    pub const START_ORDER: [ChildKind; 13] = [
        ChildKind::Host,
        ChildKind::Ca,
        ChildKind::Cm,
        ChildKind::Store,
        ChildKind::Auth,
        ChildKind::Mgmt,
        ChildKind::Egress,
        ChildKind::Front,
        ChildKind::Edge,
        ChildKind::Sim,
        ChildKind::Services,
        ChildKind::Plugins,
        ChildKind::PluginWorker,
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
            ChildKind::Front => 8,
            ChildKind::Services => 9,
            ChildKind::Plugins => 10,
            ChildKind::PluginWorker => 11,
            ChildKind::Host => 12,
            ChildKind::Egress => 13,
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
            8 => ChildKind::Front,
            9 => ChildKind::Services,
            10 => ChildKind::Plugins,
            11 => ChildKind::PluginWorker,
            12 => ChildKind::Host,
            13 => ChildKind::Egress,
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
            ChildKind::Front => "front",
            ChildKind::Services => "services",
            ChildKind::Plugins => "plugins",
            ChildKind::PluginWorker => "plugin-worker",
            ChildKind::Host => "host",
            ChildKind::Egress => "egress",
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
            ChildKind::Front => RoleSet::single(Role::Front),
            ChildKind::Services => RoleSet::single(Role::Services),
            ChildKind::Plugins | ChildKind::PluginWorker => RoleSet::single(Role::PluginHost),
            ChildKind::Host => RoleSet::single(Role::Host),
            ChildKind::Egress => RoleSet::single(Role::Egress),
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
            ChildKind::Edge | ChildKind::Front | ChildKind::Host | ChildKind::Egress => {
                TrustDomain::Edge
            }
            ChildKind::Sim | ChildKind::Services | ChildKind::Plugins | ChildKind::PluginWorker => {
                TrustDomain::Script
            }
        }
    }
    /// True if the child joins the bus (the `ca` and `mgmt` children answer only their control channel in M1;
    /// `front` talks to `auth` over its auth lane only).
    pub const fn on_bus(self) -> bool {
        !matches!(
            self,
            ChildKind::Ca | ChildKind::Mgmt | ChildKind::Front | ChildKind::PluginWorker
        )
    }
    /// True if the child has an auth lane to `auth` (`crate::lane`): the gateway and the front.
    pub const fn has_auth_lane(self) -> bool {
        matches!(self, ChildKind::Edge | ChildKind::Front)
    }
    /// True if the child writes a crash ring that `cm` reads after an abort (ADR-0001 I3: the children that run
    /// attributed client input; M1: the cell workers).
    pub const fn has_ring(self) -> bool {
        matches!(self, ChildKind::Sim)
    }
    /// The kinds that hold this kind's NodeId in their start configuration and so restart with it (transitively
    /// closed: `store` names `cm`, whose holders restart too). The edge is in no set but its own: it follows `auth`
    /// and the cell manager by role, so its clients stay connected (W3code-3). `auth` keeps its session table
    /// through every restart, its own included (the table is snapshotted to `secrets/auth/`).
    pub const fn restarts_with(self) -> &'static [ChildKind] {
        match self {
            // cm: store (StoreService), workers (heartbeats, leases).
            // store: cm (CmBusConfig::store), workers (checkpoints) -> and cm's holders.
            ChildKind::Cm | ChildKind::Store => &[ChildKind::Cm, ChildKind::Store, ChildKind::Sim],
            ChildKind::Auth => &[ChildKind::Auth],
            ChildKind::Ca => &[ChildKind::Ca],
            ChildKind::Mgmt => &[ChildKind::Mgmt],
            ChildKind::Front => &[ChildKind::Front],
            ChildKind::Edge => &[ChildKind::Edge],
            ChildKind::Sim => &[ChildKind::Sim],
            // It follows the cell manager by role and takes re-grants at higher epochs: it restarts alone.
            ChildKind::Services => &[ChildKind::Services],
            // Its workers end with it (end of their IPC stream) and the new host starts new ones.
            ChildKind::Plugins => &[ChildKind::Plugins],
            // Never restarted by the supervisor: the plugin host restarts its workers (with its own backoff).
            ChildKind::PluginWorker => &[ChildKind::PluginWorker],
            // Host agent reuses its host key & node cert on restart; established child links continue (ADR-0014 §D2).
            ChildKind::Host => &[ChildKind::Host],
            // Egress restarts alone without affecting sim or store children.
            ChildKind::Egress => &[ChildKind::Egress],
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
            ChildKind::Front => Some("front"),
            ChildKind::Edge => Some("edge"),
            ChildKind::Host => Some("host"),
            ChildKind::Egress => Some("egress"),
            // A worker's `secrets/plugins/<id>/` is per plugin (`crate::plugins`), not per kind.
            ChildKind::Sim | ChildKind::Services | ChildKind::Plugins | ChildKind::PluginWorker => {
                None
            }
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
            // The dev certificate's CA and the origin (`crate::front`).
            ChildKind::Front => &["run/front"],
            ChildKind::Ca
            | ChildKind::Auth
            | ChildKind::Host
            | ChildKind::Egress
            | ChildKind::Sim
            | ChildKind::Services
            | ChildKind::Plugins
            | ChildKind::PluginWorker => &[],
        }
    }
    /// The death table row (RTOs as ADR-0001 rev 4 §4 I5 states them, `[INVENTED]` there; measured by
    /// `tests/children.rs`).
    pub const fn death(self) -> DeathPolicy {
        match self {
            ChildKind::Host => DeathPolicy {
                effect: "new cross-host links, enrollment, renewal and remote spawn pause; established links continue",
                rto: Duration::from_secs(2),
            },
            ChildKind::Egress => DeathPolicy {
                effect: "in-flight outbound HTTP and brokered plugin sockets reset; callers retry",
                rto: Duration::from_secs(2),
            },
            ChildKind::Services => DeathPolicy {
                effect: "service calls wait: callers retry under the same CallId until their 20 s deadline; the restarted node gets the partitions again",
                rto: Duration::from_secs(5),
            },
            ChildKind::Plugins => DeathPolicy {
                effect: "plugin calls wait: callers retry under the same CallId until their 20 s deadline; its workers end with it and the new host starts new ones",
                rto: Duration::from_secs(5),
            },
            ChildKind::PluginWorker => DeathPolicy {
                effect: "the plugin host restarts it with backoff; calls in flight are retried once under their CallId (at least once)",
                rto: Duration::from_secs(2),
            },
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
            ChildKind::Front => DeathPolicy {
                effect: "HTTPS /join and /resume pause; live sessions continue",
                rto: Duration::from_secs(2),
            },
            ChildKind::Auth => DeathPolicy {
                effect: "new binds pause; live sessions continue and keep their avatars (the session table is restored)",
                rto: Duration::from_secs(2),
            },
            ChildKind::Store => DeathPolicy {
                effect: "checkpoint writes stall; cm and the workers restart with the new store node; live sessions continue",
                rto: Duration::from_secs(5),
            },
            ChildKind::Cm => DeathPolicy {
                effect: "every node self-fences at 4 s; cm, the store and the workers restart from the log; live sessions continue",
                rto: Duration::from_secs(20),
            },
        }
    }
}

/// The children the supervisor starts for `cfg`, as `(kind, index)` (the process tree of the module docs): the core
/// and edge children, `front` with `[front] bind`, one `sim-N` per worker, `services`, and `plugins` with approved
/// plugins on Linux. Plugin workers (`plugin-N`) are not listed: the plugin host asks for them later.
pub fn children(cfg: &crate::config::RunConfig) -> Vec<(ChildKind, u32)> {
    let mut v = vec![
        (ChildKind::Ca, 0),
        (ChildKind::Cm, 0),
        (ChildKind::Store, 0),
        (ChildKind::Auth, 0),
        (ChildKind::Mgmt, 0),
        (ChildKind::Edge, 0),
    ];
    if cfg.front_bind.is_some() {
        v.push((ChildKind::Front, 0));
    }
    for i in 0..cfg.worker_count() {
        v.push((ChildKind::Sim, i));
    }
    // The services node (resources' service sides): after the workers, so sim callers find it soon after.
    v.push((ChildKind::Services, 0));
    // The plugin host (Linux; only with approved plugins): its workers are started on its request.
    if cfg!(target_os = "linux") && !cfg.plugins.is_empty() {
        v.push((ChildKind::Plugins, 0));
    }
    v
}

/// A child's name in logs, the census and `vn admin status` (`sim-0`, `plugin-1`, `auth`, ...).
pub fn child_name(kind: ChildKind, index: u32) -> String {
    match kind {
        ChildKind::Sim => format!("sim-{index}"),
        ChildKind::PluginWorker => format!("plugin-{index}"),
        _ => kind.name().to_owned(),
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
            ChildKind::Front,
        ] {
            assert!(!k.restarts_with().contains(&ChildKind::Auth), "{k:?}");
        }
        // A worker, the gateway, the front and auth restart alone.
        assert_eq!(ChildKind::Sim.restarts_with(), &[ChildKind::Sim]);
        assert_eq!(ChildKind::Edge.restarts_with(), &[ChildKind::Edge]);
        assert_eq!(ChildKind::Front.restarts_with(), &[ChildKind::Front]);
        assert_eq!(ChildKind::Auth.restarts_with(), &[ChildKind::Auth]);
    }

    #[test]
    fn no_core_death_restarts_the_edge_so_connected_clients_stay_connected() {
        // W3code-3 regression: an auth, store or cm death restarted the edge and kicked every client (ADR-0001 I5:
        // live sessions continue for these deaths).
        for k in [
            ChildKind::Auth,
            ChildKind::Store,
            ChildKind::Cm,
            ChildKind::Ca,
            ChildKind::Mgmt,
            ChildKind::Front,
            ChildKind::Sim,
        ] {
            assert!(
                !k.restarts_with().contains(&ChildKind::Edge),
                "{k:?} restarts the edge"
            );
        }
        // Only edge and front children have auth lanes; front is not a bus child.
        assert!(ChildKind::Edge.has_auth_lane() && ChildKind::Front.has_auth_lane());
        assert!(!ChildKind::Front.on_bus());
        assert_eq!(ChildKind::Front.domain(), TrustDomain::Edge);
    }

    /// P3 (wave 5): the plan the supervisor starts (and the tests count from): services always, front with
    /// `[front] bind`, one sim per worker.
    #[test]
    fn the_plan_has_services_one_sim_per_worker_and_front_only_when_bound() {
        let names = |toml: &str| {
            let d = tempfile::tempdir().unwrap();
            std::fs::write(d.path().join("world.toml"), toml).unwrap();
            let o = crate::config::Overrides {
                profile: Some(crate::config::Profile::Dev),
                workers: Some(2),
                single_process: Some(false),
                ..crate::config::Overrides::default()
            };
            let cfg = crate::config::resolve(d.path(), &o).unwrap();
            children(&cfg)
                .into_iter()
                .map(|(k, i)| child_name(k, i))
                .collect::<Vec<_>>()
        };
        let world = "format = 1\n[world]\nid = \"00000000000a11ce\"\nname = \"p\"\nprofile = \"dev\"\n\
                     created_unix_ms = 0\n";
        assert_eq!(
            names(world),
            [
                "ca", "cm", "store", "auth", "mgmt", "edge", "sim-0", "sim-1", "services"
            ]
        );
        let fronted = names(&format!("{world}[front]\nbind = \"127.0.0.1:0\"\n"));
        assert_eq!(fronted.len(), 10);
        assert!(fronted.contains(&"front".to_owned()), "{fronted:?}");
        assert_eq!(child_name(ChildKind::PluginWorker, 3), "plugin-3");
    }
}
