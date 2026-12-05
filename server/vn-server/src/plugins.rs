// SPDX-License-Identifier: MIT OR Apache-2.0
//! Native plugins in a world (ADR-0001 rev 4 §2 and §4 I5 `plugin-N`, contracts §3.1 `plugin-host`, §5.2, §5.3
//! P4/P6/P8; the role API of `vn-plugin-host`, `instruction/handoff/wave4/H4-plugin-host.md`).
//!
//! ```text
//! <world>/world.toml   [plugins] schema = "api.json"       the pinned IR, in <world>/plugins/ (`vn-idl ir --deps
//!                                                          <sdk>/api <plugin wit>... -o plugins/api.json`)
//!                      [[plugins.plugin]] id version library sha256 provides host_calls egress net_direct
//!                                         data_dir secrets isolation group deps = [{ library, sha256 }]
//! <world>/plugins/              the approved libraries (file names) and the pinned IR: operator input, read only
//! <world>/data/plugins/<id>/    the plugin's data (its worker only, read-write)
//! <world>/secrets/plugins/<id>/ the plugin's secrets (its worker only, read only)
//! ```
//!
//! **Layout.** The plugin host ([`vn_plugin_host::PluginHost`]) runs in the `plugins` node: a sandboxed script child
//! in the child layout (Linux), a thread of the one process in the dev layout. It holds no plugin code: every plugin
//! group runs in its own worker process that `dlopen`s the sealed image (isolated by default). In the child layout a
//! worker is a supervisor child `plugin-N` (N = the group's index), sandboxed like every script child plus its
//! plugins' directories and executable mappings (`crate::sandbox`); the plugin host asks the supervisor for it over
//! the control channel ([`SupervisorSpawner`]) and restarts it with backoff when it crashes (the supervisor never
//! does). In the dev layout the worker is `vn-server plugin-worker` without a sandbox (like every dev process).
//! `isolation = "in-process"` and `net_direct` are refused here (`TODO(M3)`).
//!
//! **Calls.** A sim or service script calls `vn.plugins.call({ plugin, service }, method, args, opts)`: a bus
//! `ServiceCall` to the plugin-host role (`target` = plugin id, `service` = interface name), at least once under one
//! CallId until the 20 s deadline (`crate::scripts::calls`). The plugins node takes the caller context the bus bound
//! to the sender (TD5), refuses client-side callers, builds a [`vn_plugin_host::CallRequest`] (resource caller, the
//! asserted player or entity, the receipt's session, the CallId as call id and default idempotency key, the attempt)
//! and answers with the services node's error codes (`crate::roles::services::code`). The plugin host checks the
//! resource's `plugin:` grant, validates the arguments and the result against the pinned IR, and runs the gate below.
//!
//! **Grants** are the resources' approved `plugin:` capabilities (`[resources.grants]`; dev: the manifests'
//! requests), re-read whenever the resources generation changes.
//!
//! **Gate** ([`Gate`]): `fenced` functions are admitted at the cell manager's lease authority for the TD5-bound entity
//! (`vn_services::fence_host::admit_fenced`); `receipt=` functions spend the receipt with a `vn_receipt::Verifier` per
//! `plugin:<id>/<interface>` audience (the declaring resource and the function's `receipt=` event checked, contracts
//! revision 4.4) against `auth`'s key set and the session's bound gateway (T12), under the CallId; every verifier
//! starts at the node's start (W6code-13). Any other function checks a carried receipt as **evidence** only, and the
//! plugin sees `ctx.player`/`ctx.session` only from a receipt that passed either check and names the asserted player
//! (P6 "Evidence", P8; W6secu-2). A `receipt=` function's `receipt-bind(...)` is checked after the spend: every bound
//! argument (validated against the pinned IR) must equal its field of the attested record (`check_plugin_binds`;
//! wave 7, before which such functions were refused outright).
//!
//! **Data and secrets directories** exist per plugin and only its worker reaches them; their delivery to the plugin
//! (`LoadConfig`) is not built in `vn-plugin-host` yet, so a plugin finds them by convention (`data/plugins/<id>/`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The world's plugin directory (libraries and the pinned IR).
pub const PLUGINS_DIR: &str = "plugins";
/// Most plugins in one world `[INVENTED]`.
pub const MAX_PLUGINS: usize = 64;
/// Largest pinned IR file `[INVENTED]` (the SDK's `api.json` is far smaller).
pub const MAX_SCHEMA_BYTES: u64 = 16 << 20;
/// The canary file written in every plugin directory (the other workers' self-test probes it).
pub const CANARY: &str = crate::sandbox::CANARY;

/// `[plugins]` of `world.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct PluginsSection {
    /// The pinned IR (`api.json`) in `<world>/plugins/`: every approved plugin WIT, with the SDK's packages.
    pub schema: Option<String>,
    /// Approved plugins.
    pub plugin: Vec<PluginEntry>,
}

/// One approved plugin (`[[plugins.plugin]]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginEntry {
    /// Plugin id (`acme-garage`).
    pub id: String,
    /// Version (the plugin's table must report the same).
    pub version: String,
    /// The library's file name in `<world>/plugins/`.
    pub library: String,
    /// Its pinned SHA-256 (hex).
    pub sha256: String,
    /// Interfaces it implements (`acme:garage/garage`).
    #[serde(default)]
    pub provides: Vec<String>,
    /// Host interfaces it may call.
    #[serde(default)]
    pub host_calls: Vec<String>,
    /// Egress destinations (enforced by `egress`).
    #[serde(default)]
    pub egress: Vec<String>,
    /// `net.direct` destinations (refused here: `TODO(M3)`).
    #[serde(default)]
    pub net_direct: Vec<String>,
    /// It keeps data in `data/plugins/<id>/`.
    #[serde(default)]
    pub data_dir: bool,
    /// It reads `secrets/plugins/<id>/`.
    #[serde(default)]
    pub secrets: bool,
    /// `process` (default); `in-process` is refused by vn-server.
    #[serde(default)]
    pub isolation: Option<String>,
    /// Plugins of one group share one worker (default: the plugin's own).
    #[serde(default)]
    pub group: Option<String>,
    /// Shared objects preloaded before the plugin (RES-13), pinned like it.
    #[serde(default)]
    pub deps: Vec<DepEntry>,
    /// The plugin maps executable memory after start (JIT, late `dlopen`; ADR-0013 §D3): its worker is never sealed
    /// and hosts no plugin without the flag. This entry is the operator's approval of it (`execve` stays denied).
    #[serde(default)]
    pub exec_memory: bool,
}

/// A pinned dependency library.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DepEntry {
    /// File name in `<world>/plugins/`.
    pub library: String,
    /// SHA-256 (hex).
    pub sha256: String,
}

/// A plain file name (no directory part, not `.`/`..`, no NUL), ≤ 255 bytes.
fn plain_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s != "." && s != ".." && !s.contains(['/', '\\', '\0'])
}

impl PluginsSection {
    /// No plugin is approved.
    pub fn is_empty(&self) -> bool {
        self.plugin.is_empty()
    }

    /// The plugin groups in order of first appearance: `(group name, plugin ids)`. A group's index is its position
    /// (the `N` of its `plugin-N` worker).
    pub fn groups(&self) -> Vec<(String, Vec<String>)> {
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for p in &self.plugin {
            let g = p.group.clone().unwrap_or_else(|| p.id.clone());
            match out.iter_mut().find(|(n, _)| *n == g) {
                Some((_, ids)) => ids.push(p.id.clone()),
                None => out.push((g, vec![p.id.clone()])),
            }
        }
        out
    }

    /// The approved plugin `id`.
    pub fn get(&self, id: &str) -> Option<&PluginEntry> {
        self.plugin.iter().find(|p| p.id == id)
    }

    /// Checks what vn-server can run: valid unique ids and group names, plain file names, pinned hashes, a schema,
    /// process isolation, no `net_direct`, at most [`MAX_PLUGINS`].
    pub fn check(&self) -> Result<(), String> {
        if self.plugin.is_empty() {
            return Ok(());
        }
        if self.plugin.len() > MAX_PLUGINS {
            return Err(format!("more than {MAX_PLUGINS} plugins"));
        }
        match &self.schema {
            Some(s) if plain_name(s) => {}
            Some(s) => return Err(format!("schema {s:?}: a file name in {PLUGINS_DIR}/")),
            None => {
                return Err(
                    "plugins need the pinned IR: schema = \"api.json\" (in plugins/)".to_owned(),
                );
            }
        }
        let mut ids = BTreeSet::new();
        for p in &self.plugin {
            if !vn_plugin_host::config::valid_id(&p.id) {
                return Err(format!("plugin id {:?} is not valid", p.id));
            }
            if !ids.insert(p.id.as_str()) {
                return Err(format!("plugin {} is listed twice", p.id));
            }
            if p.group
                .as_deref()
                .is_some_and(|g| !vn_plugin_host::config::valid_id(g))
            {
                return Err(format!("{}: group name is not valid", p.id));
            }
            for (lib, sha) in std::iter::once((&p.library, &p.sha256))
                .chain(p.deps.iter().map(|d| (&d.library, &d.sha256)))
            {
                if !plain_name(lib) {
                    return Err(format!(
                        "{}: library {lib:?} must be a file name in {PLUGINS_DIR}/",
                        p.id
                    ));
                }
                if crate::roles::parse_hex32(sha).is_none() {
                    return Err(format!("{}: sha256 of {lib} is not 64 hex digits", p.id));
                }
            }
            match p.isolation.as_deref() {
                None | Some("process") => {}
                Some("in-process") => {
                    return Err(format!(
                        "{}: isolation = \"in-process\" is not supported by vn-server (every plugin runs in a worker child)",
                        p.id
                    ));
                }
                Some(o) => return Err(format!("{}: unknown isolation {o:?}", p.id)),
            }
            if !p.net_direct.is_empty() {
                return Err(format!(
                    "{}: net_direct is not supported yet (plugin workers create no sockets)",
                    p.id
                ));
            }
            if p.provides.is_empty() {
                return Err(format!("{}: provides lists no interface", p.id));
            }
        }
        let groups = self.groups();
        if groups.len() > usize::from(u16::MAX) {
            return Err("too many plugin groups".to_owned());
        }
        // ADR-0013 §D3: an `exec_memory` plugin's worker is never sealed, so it shares it with no sealed plugin.
        for (g, ids) in &groups {
            let exec = ids
                .iter()
                .filter(|id| self.get(id).is_some_and(|p| p.exec_memory))
                .count();
            if exec > 0 && exec < ids.len() {
                return Err(format!(
                    "group {g} mixes exec_memory plugins with plugins that do not declare it: an exec_memory plugin's \
                     worker is never sealed, so it needs a group of its own (ADR-0013 §D3)"
                ));
            }
        }
        Ok(())
    }

    /// The interface of plugin `id` named `service` (the part after `/`, without a version) from its `provides`.
    pub fn interface(&self, id: &str, service: &str) -> Option<&str> {
        self.get(id)?
            .provides
            .iter()
            .map(String::as_str)
            .find(|i| interface_name(i) == Some(service))
    }
}

/// The interface name of an interface path (`acme:garage/garage@0.1.0` → `garage`).
pub fn interface_name(path: &str) -> Option<&str> {
    let (_, rest) = path.rsplit_once('/')?;
    Some(rest.split_once('@').map_or(rest, |(n, _)| n))
}

/// The directories of plugin `id`: `(data/plugins/<id>, secrets/plugins/<id>)`.
pub fn plugin_dirs(world: &Path, id: &str) -> (PathBuf, PathBuf) {
    (
        world.join("data").join("plugins").join(id),
        world.join("secrets").join("plugins").join(id),
    )
}

/// Creates the directories of `ids` (0700) and writes their canaries (a plugin worker before its sandbox closes).
pub fn prepare_plugin_dirs(world: &Path, ids: &[String]) -> std::io::Result<()> {
    for id in ids {
        let (data, secrets) = plugin_dirs(world, id);
        for d in [&data, &secrets] {
            std::fs::create_dir_all(d)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                for q in [d.as_path(), d.parent().unwrap_or(world)] {
                    std::fs::set_permissions(q, std::fs::Permissions::from_mode(0o700))?;
                }
            }
            let c = d.join(CANARY);
            if !c.exists() {
                let mut o = std::fs::OpenOptions::new();
                o.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    o.mode(0o600);
                }
                o.open(&c)?;
            }
        }
    }
    Ok(())
}

/// A worker's Landlock paths (its plugins' directories, the system libraries) and the foreign canaries its
/// self-test probes (every other plugin's directories that exist).
pub fn worker_sandbox(
    world: &Path,
    section: &PluginsSection,
    mine: &[String],
) -> (crate::sandbox::ExtraPaths, Vec<(PathBuf, bool)>) {
    let mut extra = crate::sandbox::ExtraPaths::default();
    for id in mine {
        let (data, secrets) = plugin_dirs(world, id);
        extra.rw.push(data);
        extra.ro.push(secrets);
    }
    extra.ro.extend(
        crate::sandbox::SYSTEM_LIBRARY_DIRS
            .iter()
            .map(PathBuf::from),
    );
    let mut foreign = Vec::new();
    for p in &section.plugin {
        if mine.contains(&p.id) {
            continue;
        }
        let (data, secrets) = plugin_dirs(world, &p.id);
        if data.join(CANARY).exists() || secrets.join(CANARY).exists() {
            foreign.push((data.join(CANARY), false));
            foreign.push((secrets.join(CANARY), true));
        }
    }
    (extra, foreign)
}

/// The `plugin:` grants of the world's resources (their approved capabilities).
pub fn grants_of(res: &crate::resources::WorldResources) -> vn_plugin_host::Grants {
    let mut g = vn_plugin_host::Grants::new();
    for (resource, approval) in &res.approvals {
        for c in &approval.capabilities {
            if let vn_runtime_core::capability::Capability::Plugin {
                plugin,
                service,
                method,
            } = c
            {
                g.grant(
                    resource.as_str(),
                    vn_plugin_host::Grant {
                        plugin: plugin.clone(),
                        service: service.clone(),
                        method: method.clone(),
                    },
                );
            }
        }
    }
    g
}

/// Largest encoded [`GrantTable`] (ADR-0013 §D4, `[INVENTED]`): a larger table refuses the start or the reload.
pub const MAX_GRANT_TABLE: usize = 1 << 20;

/// What the `plugins` child needs of the world's resources (ADR-0013 §D4): the loaded resources' names (the TD5
/// interim assignment, [`follow_script_nodes`]) and each resource's `plugin:<plugin>/<service>[#<method>]` grants
/// after world config (what [`grants_of`] computes). The supervisor builds it from the resources it loaded and
/// validated, and pushes it ([`crate::control::Msg::PluginGrants`]) with `Start` and after every reload it accepted,
/// before it relays the reload; the `plugins` child reads no resource file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantTable {
    /// The supervisor's resources generation (a newer table replaces an older one).
    pub generation: u64,
    /// The loaded resources, in start order.
    pub resources: Vec<String>,
    /// `plugin:` grants per resource (only resources with at least one).
    pub grants: std::collections::BTreeMap<String, Vec<String>>,
}

impl GrantTable {
    /// The table of `res` at `generation`.
    pub fn of(generation: u64, res: &crate::resources::WorldResources) -> GrantTable {
        let mut grants: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        for (resource, approval) in &res.approvals {
            for c in &approval.capabilities {
                if let vn_runtime_core::capability::Capability::Plugin {
                    plugin,
                    service,
                    method,
                } = c
                {
                    let g = vn_plugin_host::Grant {
                        plugin: plugin.clone(),
                        service: service.clone(),
                        method: method.clone(),
                    };
                    grants
                        .entry(resource.as_str().to_owned())
                        .or_default()
                        .push(g.to_string());
                }
            }
        }
        GrantTable {
            generation,
            resources: res.names().iter().map(|r| r.as_str().to_owned()).collect(),
            grants,
        }
    }

    /// The encoded table (JSON), refused above [`MAX_GRANT_TABLE`] (fail closed: the start or reload is refused).
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let b = serde_json::to_vec(self).map_err(|e| format!("plugin grant table: {e}"))?;
        if b.len() > MAX_GRANT_TABLE {
            return Err(format!(
                "plugin grant table of {} bytes is larger than {MAX_GRANT_TABLE} (ADR-0013 §D4): too many resources \
                 or plugin: grants",
                b.len()
            ));
        }
        Ok(b)
    }

    /// Decodes and checks a pushed table (bounded; every name and grant must parse).
    pub fn decode(b: &[u8]) -> Result<GrantTable, String> {
        if b.len() > MAX_GRANT_TABLE {
            return Err(format!("grant table larger than {MAX_GRANT_TABLE} bytes"));
        }
        let t: GrantTable = serde_json::from_slice(b).map_err(|e| format!("grant table: {e}"))?;
        for r in t.resources.iter().chain(t.grants.keys()) {
            vn_types::ResourceId::new(r).map_err(|e| format!("grant table: {r:?}: {e}"))?;
        }
        t.grants_checked()?;
        Ok(t)
    }

    fn grants_checked(&self) -> Result<vn_plugin_host::Grants, String> {
        let mut g = vn_plugin_host::Grants::new();
        for (resource, list) in &self.grants {
            for s in list {
                let grant: vn_plugin_host::Grant = s
                    .parse()
                    .map_err(|e| format!("grant table: {resource}: {e}"))?;
                g.grant(resource, grant);
            }
        }
        Ok(g)
    }

    /// The grants (a table that failed [`GrantTable::decode`] never gets here; a bad entry grants nothing).
    pub fn plugin_grants(&self) -> vn_plugin_host::Grants {
        self.grants_checked().unwrap_or_default()
    }

    /// The loaded resources as ids (names that do not parse are skipped; [`GrantTable::decode`] refused them).
    pub fn resource_ids(&self) -> Vec<vn_types::ResourceId> {
        self.resources
            .iter()
            .filter_map(|r| vn_types::ResourceId::new(r).ok())
            .collect()
    }
}

/// The grant table the supervisor pushed to the `plugins` child (newest generation wins).
#[derive(Debug, Default)]
pub struct PushedGrants {
    table: std::sync::RwLock<Option<GrantTable>>,
}

impl PushedGrants {
    /// Applies `t` atomically if it is newer than the current table; returns whether it was applied.
    pub fn apply(&self, t: GrantTable) -> bool {
        let mut cur = self
            .table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cur.as_ref().is_some_and(|c| c.generation >= t.generation) {
            return false;
        }
        *cur = Some(t);
        true
    }
    /// The current table, if one arrived.
    pub fn current(&self) -> Option<GrantTable> {
        self.table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    /// The current generation (0: none yet).
    pub fn generation(&self) -> u64 {
        self.table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, |t| t.generation)
    }
}

/// Where the plugins node reads the resources' names and `plugin:` grants.
#[derive(Clone)]
pub enum Grantor {
    /// No resources: no resource may call a plugin.
    Nothing,
    /// The one-process dev layout: the world's resource hub (ADR-0013 §D4: unchanged).
    Hub(std::sync::Arc<crate::scripts::ResourceHub>),
    /// The child layout: the table the supervisor pushes ([`PushedGrants`]).
    Pushed(std::sync::Arc<PushedGrants>),
}

impl core::fmt::Debug for Grantor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let kind = match self {
            Grantor::Nothing => "nothing",
            Grantor::Hub(_) => "hub",
            Grantor::Pushed(_) => "pushed",
        };
        f.debug_struct("Grantor")
            .field("kind", &kind)
            .field("generation", &self.generation())
            .finish()
    }
}

impl Grantor {
    /// Changes whenever the grants or the resource set may have changed.
    pub fn generation(&self) -> u64 {
        match self {
            Grantor::Nothing => 0,
            Grantor::Hub(h) => h.generation(),
            Grantor::Pushed(p) => p.generation(),
        }
    }
    /// The current grants.
    pub fn grants(&self) -> vn_plugin_host::Grants {
        match self {
            Grantor::Nothing => vn_plugin_host::Grants::new(),
            Grantor::Hub(h) => grants_of(&h.current().1),
            Grantor::Pushed(p) => p.current().map(|t| t.plugin_grants()).unwrap_or_default(),
        }
    }
    /// The loaded resources.
    pub fn resources(&self) -> Vec<vn_types::ResourceId> {
        match self {
            Grantor::Nothing => Vec::new(),
            Grantor::Hub(h) => h.current().1.names(),
            Grantor::Pushed(p) => p.current().map(|t| t.resource_ids()).unwrap_or_default(),
        }
    }
}

/// A sealed memfd holding `bytes` (the supervisor's side of [`crate::control::Msg::PluginGrants`]).
#[cfg(target_os = "linux")]
pub fn sealed_memfd(name: &std::ffi::CStr, bytes: &[u8]) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::io::Write as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    // SAFETY: `name` is NUL-terminated and outlives the call; memfd_create only reads it.
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created by memfd_create and nothing else owns it.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    let mut f = std::fs::File::from(fd);
    f.write_all(bytes)?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: F_ADD_SEALS on our own memfd with an integer argument.
    if unsafe { libc::fcntl(f.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(std::os::fd::OwnedFd::from(f))
}

/// Reads a pushed grant table from its sealed memfd (the `plugins` child's side): `len` bytes, at most
/// [`MAX_GRANT_TABLE`], sealed against writes and size changes (so nobody can change it while it is read).
#[cfg(target_os = "linux")]
pub fn read_grant_table(fd: std::os::fd::OwnedFd, len: u32) -> Result<GrantTable, String> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::FileExt as _;
    let len = usize::try_from(len).map_err(|_| "grant table length")?;
    if len > MAX_GRANT_TABLE {
        return Err(format!(
            "grant table of {len} bytes is larger than {MAX_GRANT_TABLE}"
        ));
    }
    let f = std::fs::File::from(fd);
    // SAFETY: F_GET_SEALS on a descriptor we own; integer result only.
    let seals = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GET_SEALS) };
    let need = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if seals < 0 || seals & need != need {
        return Err("grant table descriptor is not a sealed memfd".to_owned());
    }
    let size = f.metadata().map_err(|e| format!("grant table: {e}"))?.len();
    if u64::try_from(len).ok() != Some(size) {
        return Err(format!("grant table holds {size} bytes, {len} announced"));
    }
    let mut b = vec![0u8; len];
    f.read_exact_at(&mut b, 0)
        .map_err(|e| format!("grant table: {e}"))?;
    GrantTable::decode(&b)
}

/// `vn-server plugin-worker` (dev layout): the worker of one plugin group on the descriptor named by
/// `VN_PLUGIN_WORKER_FD` (no sandbox: the dev layout runs every role in one unsandboxed process tree).
pub fn worker_main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::FromRawFd as _;
        let fd = std::env::var(vn_plugin_host::worker::ENV_FD)
            .ok()
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|fd| *fd >= 3);
        let Some(fd) = fd else {
            eprintln!(
                "plugin-worker: {} names no descriptor",
                vn_plugin_host::worker::ENV_FD
            );
            return std::process::ExitCode::from(2);
        };
        // SAFETY: the plugin host's spawner placed its socket end on this descriptor for this process; nothing else
        // in the process owns it, so taking ownership once is sound.
        let sock = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let code = vn_plugin_host::worker::run(sock);
        std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("plugin-worker: native plugins run on Linux only");
        std::process::ExitCode::from(2)
    }
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, HashSet};
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::path::Path;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, PoisonError, RwLock};
    use std::time::{Duration, Instant};

    use tokio::sync::watch;
    use vn_bus::msg::{Actor, ScriptSide, ServiceReply, ServiceResult, SessionState};
    use vn_bus::{Bus, BusMessage, Inbound, SendMeta};
    use vn_idl_ir::ir::Api;
    use vn_idl_ir::validate::Value;
    use vn_plugin_host::{
        AttestedWire, CallCtxWire, CallError, CallRequest, Caller, Failure, Gatekeeper, PluginHost,
        PluginSpec, Spawner, SpentReceipt, Status, WorkerProcess,
    };
    use vn_receipt::{ReceiptEnvelope, Spend, Verifier, VerifierConfig, WallAndMono};
    use vn_services::fence_host::AuthorityClient;
    use vn_types::{
        EntityId, FenceEpoch, FencedLease, LeaseKey, NodeId, PlayerId, ResourceId, Role, SessionId,
        SpaceKind, SpaceRef, WorldId,
    };

    use super::{MAX_SCHEMA_BYTES, PLUGINS_DIR, PluginsSection};
    use crate::control::{Msg, Sender};
    use crate::roles::services::code;

    /// Calls running at once in the plugins node (beyond: `Overloaded`) `[INVENTED]`.
    pub const MAX_CONCURRENT: usize = 256;
    /// Sessions in the bound-gateway directory (auth's table cap).
    const MAX_SESSIONS: usize = 1 << 20;
    /// How long a fence admission may take at the lease authority `[INVENTED]`.
    const FENCE_WAIT: Duration = Duration::from_secs(2);
    /// How long the supervisor may take to start a worker `[INVENTED]`.
    const SPAWN_WAIT: Duration = Duration::from_secs(20);
    /// Exited worker pids remembered `[INVENTED]`.
    const MAX_EXITED: usize = 4096;

    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the pinned IR (`[plugins] schema` in `<world>/plugins/`).
    pub fn load_api(world: &Path, section: &PluginsSection) -> Result<Api, String> {
        let name = section.schema.as_deref().ok_or("no [plugins] schema")?;
        let path = world.join(PLUGINS_DIR).join(name);
        let meta = std::fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.len() > MAX_SCHEMA_BYTES {
            return Err(format!(
                "{}: larger than {MAX_SCHEMA_BYTES} bytes",
                path.display()
            ));
        }
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let api: Api =
            serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        if api.format != vn_idl_ir::ir::IR_FORMAT {
            return Err(format!(
                "{}: IR format {} (this server reads {})",
                path.display(),
                api.format,
                vn_idl_ir::ir::IR_FORMAT
            ));
        }
        Ok(api)
    }

    /// The host's plugin specifications.
    pub fn specs(world: &Path, section: &PluginsSection) -> Result<Vec<PluginSpec>, String> {
        let dir = world.join(PLUGINS_DIR);
        let mut out = Vec::new();
        for p in &section.plugin {
            let sha = |s: &str| {
                crate::roles::parse_hex32(s).ok_or_else(|| format!("{}: bad sha256", p.id))
            };
            let mut deps = Vec::new();
            for d in &p.deps {
                deps.push(vn_plugin_host::Dependency {
                    path: dir.join(&d.library),
                    sha256: sha(&d.sha256)?,
                });
            }
            out.push(PluginSpec {
                manifest: vn_plugin_host::Manifest {
                    id: p.id.clone(),
                    version: p.version.clone(),
                    provides: p.provides.clone(),
                    host_calls: p.host_calls.clone(),
                    egress: p.egress.clone(),
                    net_direct: p.net_direct.clone(),
                    data_dir: p.data_dir,
                    secrets: p.secrets,
                    exec_memory: p.exec_memory,
                },
                path: dir.join(&p.library),
                sha256: sha(&p.sha256)?,
                deps,
                isolation: vn_plugin_host::Isolation::Process,
                group: p.group.clone(),
            });
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------------------------- the spawners

    /// The child layout's spawner: the supervisor starts each worker as a sandboxed `plugin-N` child
    /// ([`Msg::PluginSpawn`] with the worker's socket end) and reports its exit ([`Msg::PluginExited`]).
    pub struct SupervisorSpawner {
        ctl: Sender,
        groups: Vec<String>,
        next: AtomicU32,
        waiting: Mutex<HashMap<u32, std::sync::mpsc::SyncSender<Result<u32, String>>>>,
        exited: Arc<Mutex<HashSet<u32>>>,
    }

    impl core::fmt::Debug for SupervisorSpawner {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("SupervisorSpawner")
                .field("groups", &self.groups)
                .finish_non_exhaustive()
        }
    }

    impl SupervisorSpawner {
        /// Spawns through the supervisor on `ctl`; `groups` in [`PluginsSection::groups`] order.
        pub fn new(ctl: Sender, groups: Vec<String>) -> Self {
            Self {
                ctl,
                groups,
                next: AtomicU32::new(1),
                waiting: Mutex::new(HashMap::new()),
                exited: Arc::new(Mutex::new(HashSet::new())),
            }
        }
        /// The supervisor's answer to request `req` (from the child's control loop).
        pub fn answer(&self, req: u32, r: Result<u32, String>) {
            if let Some(tx) = lock(&self.waiting).remove(&req) {
                let _ = tx.try_send(r);
            }
        }
        /// The supervisor saw worker `pid` exit.
        pub fn exited(&self, pid: u32) {
            let mut e = lock(&self.exited);
            if e.len() >= MAX_EXITED {
                e.clear();
            }
            e.insert(pid);
        }
    }

    struct SupervisedWorker {
        pid: u32,
        ctl: Sender,
        killed: bool,
        exited: Arc<Mutex<HashSet<u32>>>,
    }

    impl WorkerProcess for SupervisedWorker {
        fn id(&self) -> u32 {
            self.pid
        }
        fn kill(&mut self) {
            if !self.killed {
                self.killed = true;
                if let Err(e) = self.ctl.send(&Msg::PluginKill { pid: self.pid }, &[]) {
                    tracing::warn!(pid = self.pid, error = %e, "plugins: kill request not sent");
                }
            }
        }
        fn exited(&mut self) -> bool {
            lock(&self.exited).contains(&self.pid)
        }
    }

    impl Spawner for SupervisorSpawner {
        fn spawn(&self, group: &str, sock: OwnedFd) -> std::io::Result<Box<dyn WorkerProcess>> {
            let Some(idx) = self.groups.iter().position(|g| g == group) else {
                return Err(std::io::Error::other(format!(
                    "unknown plugin group {group}"
                )));
            };
            let idx = u16::try_from(idx).map_err(|_| std::io::Error::other("group index"))?;
            let req = self.next.fetch_add(1, Ordering::Relaxed).max(1);
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            lock(&self.waiting).insert(req, tx);
            if let Err(e) = self
                .ctl
                .send(&Msg::PluginSpawn { req, group: idx }, &[sock.as_fd()])
            {
                lock(&self.waiting).remove(&req);
                return Err(std::io::Error::other(format!("spawn request: {e}")));
            }
            drop(sock);
            let r = rx.recv_timeout(SPAWN_WAIT);
            lock(&self.waiting).remove(&req);
            match r {
                Ok(Ok(pid)) => Ok(Box::new(SupervisedWorker {
                    pid,
                    ctl: self.ctl.clone(),
                    killed: false,
                    exited: self.exited.clone(),
                })),
                Ok(Err(e)) => Err(std::io::Error::other(e)),
                Err(_) => Err(std::io::Error::other(
                    "the supervisor did not start the worker",
                )),
            }
        }
    }

    /// The dev layout's spawner: `vn-server plugin-worker` (no sandbox).
    pub fn dev_spawner() -> Result<Arc<dyn Spawner>, String> {
        let exe = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
        Ok(Arc::new(
            vn_plugin_host::CommandSpawner::new(exe).arg("plugin-worker"),
        ))
    }

    // ------------------------------------------------------------------------------------------- the gate

    /// The P4 / P6 gate of the plugin host (see the module docs).
    pub struct Gate {
        world: WorldId,
        root: [u8; 32],
        api: Api,
        authority: Option<Arc<dyn AuthorityClient>>,
        rt: tokio::runtime::Handle,
        keyset: Mutex<Option<vn_bus::msg::ReceiptKeySet>>,
        verifiers: Mutex<HashMap<String, Verifier>>,
        /// The evidence verifier (contracts P6 "Evidence": no audience, no state; its audience is unused).
        evidence: Mutex<Verifier>,
        sessions: RwLock<HashMap<SessionId, NodeId>>,
        /// When this plugins node started: the start of every audience's replay cache, also of verifiers created
        /// later at first use (W6code-13: a verifier started at its first use refused that first receipt, which is
        /// always issued before the call carrying it, as `IssuedBeforeStart`).
        started: Instant,
    }

    impl core::fmt::Debug for Gate {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("Gate").finish_non_exhaustive()
        }
    }

    fn space_ref(id: u64, kind: u32) -> Option<SpaceRef> {
        use vn_plugin::abi::space_kind as k;
        let kind = match kind {
            k::BASE => SpaceKind::Base,
            k::LAYER => SpaceKind::Layer,
            k::INTERIOR => SpaceKind::Interior,
            k::INSTANCE => SpaceKind::Instance,
            _ => return None,
        };
        if kind == SpaceKind::Base {
            return Some(SpaceRef::BASE);
        }
        SpaceRef::new(vn_types::SpaceId::new(id).ok()?, kind).ok()
    }

    fn space_wire(s: SpaceRef) -> (u64, u32) {
        use vn_plugin::abi::space_kind as k;
        let kind = match s.kind() {
            SpaceKind::Base => k::BASE,
            SpaceKind::Layer => k::LAYER,
            SpaceKind::Interior => k::INTERIOR,
            SpaceKind::Instance => k::INSTANCE,
        };
        (s.id().get(), kind)
    }

    /// `-` → camelCase: the one script spelling of WIT names in bind paths and attested records (ADR-0006 revision
    /// 4.3 §8; the rule `vn_runtime_core::receipt::parse_binds` applies to the paths). WIT identifiers have no `_`.
    fn script_name(wit: &str) -> String {
        let mut out = String::with_capacity(wit.len());
        let mut up = false;
        for c in wit.chars() {
            if c == '-' {
                up = true;
            } else if up {
                out.extend(c.to_uppercase());
                up = false;
            } else {
                out.push(c);
            }
        }
        out
    }

    /// A validated plugin argument (or a part of one) as the script value it is compared with in the attested record:
    /// booleans, numbers (integers within ±2^53), strings, buffers, lists, records and options. `None` for what a
    /// binding cannot compare (variants, flags, tuples, handles, larger integers): such a bind is refused.
    fn script_value(v: &Value) -> Option<vn_runtime_core::Value> {
        use vn_runtime_core::Value as S;
        const SAFE: i128 = 1 << 53;
        Some(match v {
            Value::Bool(b) => S::Bool(*b),
            Value::Int(i) if (-SAFE..=SAFE).contains(i) => S::Number(*i as f64),
            Value::Float(f) => S::Number(*f),
            Value::Str(s) => S::String(s.clone()),
            Value::Bytes(b) => S::Buffer(b.clone()),
            Value::List(l) => S::Array(l.iter().map(script_value).collect::<Option<Vec<_>>>()?),
            Value::Record(fields) => {
                let conv = fields
                    .iter()
                    .map(|(k, v)| Some((script_name(k), script_value(v)?)))
                    .collect::<Option<Vec<_>>>()?;
                S::record(conv.iter().map(|(k, v)| (k.as_str(), v.clone())))
            }
            Value::Opt(None) => S::Nil,
            Value::Opt(Some(v)) => script_value(v)?,
            Value::Case(..)
            | Value::Flags(_)
            | Value::Tuple(_)
            | Value::Handle(_)
            | Value::Int(_) => {
                return None;
            }
        })
    }

    /// `receipt-bind` over plugin arguments (contracts P6: "every argument bound by `receipt-bind(...)` equal to its
    /// attested field"; ADR-0006 §2), after the receipt verified: each bound argument path (first segment: the
    /// parameter, by its script name) equals the attested record's field (`record`: the canonical script-wire payload
    /// the gateway accepted); `$player` on the right is the verified player; `$key` binds nothing here (a plugin call
    /// has no service key) and is refused. A missing argument or field compares as `nil`, so a bound field cannot be
    /// dropped to escape the comparison. Before wave 7 every `receipt-bind` function was refused (fail closed).
    pub(crate) fn check_plugin_binds(
        binds: &[vn_runtime_core::receipt::Bind],
        f: &vn_idl_ir::ir::Function,
        args: &[Value],
        record: &[u8],
        player: u64,
    ) -> Result<(), String> {
        use vn_runtime_core::Value as S;
        use vn_runtime_core::receipt::{KEY, PLAYER};
        use vn_runtime_core::value::MapKey;
        if binds.is_empty() {
            return Ok(());
        }
        let rec = vn_runtime_core::wire::decode_value(record)
            .map_err(|_| "undecodable attested record".to_owned())?;
        for b in binds {
            let (Some(first), Some(_)) = (b.arg.first(), b.field.first()) else {
                return Err("empty bind path".into());
            };
            if first == KEY {
                return Err("`$key` binds nothing in a plugin call".into());
            }
            // The argument: the parameter by its script name, then record fields by theirs.
            let mut a: Option<&Value> = f
                .params
                .iter()
                .position(|p| script_name(&p.name) == *first)
                .and_then(|i| args.get(i));
            for seg in b.arg.iter().skip(1) {
                a = match a {
                    Some(Value::Record(fields)) => fields
                        .iter()
                        .find(|(k, _)| script_name(k) == *seg)
                        .map(|(_, v)| v),
                    Some(Value::Opt(Some(inner))) => match inner.as_ref() {
                        Value::Record(fields) => fields
                            .iter()
                            .find(|(k, _)| script_name(k) == *seg)
                            .map(|(_, v)| v),
                        _ => None,
                    },
                    _ => None,
                };
            }
            let left = match a {
                None => S::Nil,
                Some(v) => script_value(v)
                    .ok_or_else(|| format!("argument {} cannot be bound", b.arg.join(".")))?,
            };
            // The attested field (`$player`: the verified player).
            let right = if b.field.first().is_some_and(|s| s == PLAYER) {
                S::Number(player as f64)
            } else {
                let mut r: Option<&S> = Some(&rec);
                for seg in &b.field {
                    r = match r {
                        Some(S::Map(m)) => {
                            let k = MapKey::str(seg);
                            m.iter().find(|(mk, _)| *mk == k).map(|(_, v)| v)
                        }
                        _ => None,
                    };
                }
                r.cloned().unwrap_or(S::Nil)
            };
            if left != right {
                return Err(format!(
                    "argument {} differs from attested field {}",
                    b.arg.join("."),
                    b.field.join(".")
                ));
            }
        }
        Ok(())
    }

    impl Gate {
        /// A gate for `world` (receipt key sets verify under `root`; fences go to `authority`).
        pub fn new(
            world: WorldId,
            root: [u8; 32],
            api: Api,
            authority: Option<Arc<dyn AuthorityClient>>,
            rt: tokio::runtime::Handle,
        ) -> Self {
            let started = Instant::now();
            Self {
                world,
                root,
                api,
                authority,
                rt,
                keyset: Mutex::new(None),
                verifiers: Mutex::new(HashMap::new()),
                evidence: Mutex::new(Verifier::new(VerifierConfig::new(world, "", root), started)),
                sessions: RwLock::new(HashMap::new()),
                started,
            }
        }

        /// `auth`'s receipt key set (every audience's verifier; newer versions only, not older than 10 min).
        pub fn install_keyset(&self, m: &vn_bus::msg::ReceiptKeySet) {
            let set = match vn_receipt::KeySet::verify_message(m, &self.root) {
                Ok(s) => s,
                Err(_) => {
                    tracing::warn!(target: "vn::security", r#type = "val.attest_invalid", action = "reject", rule = "P6.keyset", "plugins: receipt key set refused");
                    return;
                }
            };
            let wall = vn_receipt::verify::wall_now_ms();
            if set
                .check_fresh(
                    wall,
                    vn_receipt::KEYSET_MAX_AGE_MS,
                    vn_receipt::DEFAULT_SKEW_MS,
                )
                .is_err()
            {
                tracing::warn!(
                    version = m.version,
                    "plugins: stale receipt key set not installed (P6.keyset_stale)"
                );
                return;
            }
            let mut held = lock(&self.keyset);
            if held.as_ref().is_some_and(|h| h.version >= m.version) {
                return;
            }
            for v in lock(&self.verifiers).values_mut() {
                let _ = v.install_keyset_message(m, wall);
            }
            let _ = lock(&self.evidence).install_keyset_message(m, wall);
            *held = Some(m.clone());
        }

        /// Spends `receipt` for `audience` expecting `event_type` (contracts P6 "Verification"): the verifier of the
        /// audience is created at first use with the **node's** start instant (W6code-13).
        fn spend(
            &self,
            audience: &str,
            event_type: &str,
            receipt: &[u8],
            player: Option<PlayerId>,
            spend_as: [u8; 16],
            now: WallAndMono,
        ) -> Result<vn_receipt::Verified, vn_receipt::ReceiptError> {
            let env = ReceiptEnvelope::decode(receipt)
                .map_err(|_| vn_receipt::ReceiptError::Malformed)?;
            let bound = self
                .sessions
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&env.receipt.session)
                .copied()
                .ok_or(vn_receipt::ReceiptError::ForeignGateway)?;
            let mut verifiers = lock(&self.verifiers);
            if !verifiers.contains_key(audience) {
                let mut v = Verifier::new(
                    VerifierConfig::new(self.world, audience, self.root),
                    self.started,
                );
                if let Some(k) = lock(&self.keyset).as_ref() {
                    let _ = v.install_keyset_message(k, now.wall_ms);
                }
                verifiers.insert(audience.to_owned(), v);
            }
            let v = verifiers
                .get_mut(audience)
                .ok_or(vn_receipt::ReceiptError::NoKeySet)?;
            v.verify(
                receipt,
                &Spend {
                    event_type,
                    bound_gateway: Some(bound),
                    player,
                    spend_as: Some(spend_as),
                },
                now,
            )
        }

        /// The evidence check of a receipt carried to a function without `receipt=` (contracts P6 "Evidence").
        fn check_evidence(
            &self,
            receipt: &[u8],
            player: PlayerId,
            now: WallAndMono,
        ) -> Result<vn_receipt::Verified, vn_receipt::ReceiptError> {
            let env = ReceiptEnvelope::decode(receipt)
                .map_err(|_| vn_receipt::ReceiptError::Malformed)?;
            let bound = self
                .sessions
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&env.receipt.session)
                .copied()
                .ok_or(vn_receipt::ReceiptError::ForeignGateway)?;
            lock(&self.evidence).evidence(receipt, Some(bound), Some(player), now)
        }

        /// `auth`'s session records: the gateway each live session is bound to (T12).
        pub fn session(&self, r: &vn_bus::msg::SessionRecord) {
            let mut d = self
                .sessions
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            match r.state {
                SessionState::Closed => {
                    d.remove(&r.session);
                }
                SessionState::Active | SessionState::Linger => {
                    if d.len() < MAX_SESSIONS || d.contains_key(&r.session) {
                        d.insert(r.session, r.gateway);
                    }
                }
            }
        }

        fn function(&self, fn_path: &str) -> Option<&vn_idl_ir::ir::Function> {
            let (iface, func) = fn_path.split_once('#')?;
            self.api
                .packages
                .iter()
                .flat_map(|p| p.interfaces.iter())
                .find(|i| i.path == iface)?
                .functions
                .iter()
                .find(|f| f.name == func)
        }
    }

    fn call_id_bytes(s: &str) -> Option<[u8; 16]> {
        let b = s.as_bytes();
        if b.len() != 32 {
            return None;
        }
        let mut out = [0u8; 16];
        for (i, o) in out.iter_mut().enumerate() {
            let h = std::str::from_utf8(b.get(2 * i..2 * i + 2)?).ok()?;
            *o = u8::from_str_radix(h, 16).ok()?;
        }
        Some(out)
    }

    fn call_id_text(id: &[u8; 16]) -> String {
        id.iter().map(|b| format!("{b:02x}")).collect()
    }

    impl Gatekeeper for Gate {
        fn admit_fence(
            &self,
            plugin: &str,
            fn_path: &str,
            ctx: &CallCtxWire,
        ) -> Result<(), Status> {
            let refuse = |why: &str| {
                tracing::warn!(target: "vn::security", r#type = "val.fence_refused", action = "reject", rule = "P4.fence", plugin, func = fn_path, detail = why, "plugin call: fence not admitted");
                Status::DENIED
            };
            let client = self
                .authority
                .as_ref()
                .ok_or_else(|| refuse("no lease authority"))?;
            let (key, epoch) = ctx.fence.clone().ok_or_else(|| refuse("no fence"))?;
            let resource = ResourceId::new(&ctx.resource).map_err(|_| refuse("caller resource"))?;
            let key = LeaseKey::new(&key).map_err(|_| refuse("lease key"))?;
            let entity = ctx
                .entity
                .and_then(|e| EntityId::new(e).ok())
                .ok_or_else(|| refuse("no acting entity"))?;
            let space =
                space_ref(ctx.space_id, ctx.space_kind).ok_or_else(|| refuse("no Space"))?;
            let fut = vn_services::fence_host::admit_fenced(
                client.as_ref(),
                FencedLease {
                    resource,
                    key,
                    epoch: FenceEpoch::new(epoch),
                },
                entity,
                space,
            );
            // Called on the plugins node's blocking call threads (never a runtime worker).
            match self.rt.block_on(tokio::time::timeout(FENCE_WAIT, fut)) {
                Ok(true) => Ok(()),
                Ok(false) => Err(refuse("stale or foreign fence")),
                Err(_) => Err(refuse("the lease authority did not answer")),
            }
        }

        fn verify_receipt(
            &self,
            plugin: &str,
            fn_path: &str,
            receipt: &[u8],
            args: &[Value],
            ctx: &CallCtxWire,
        ) -> Result<SpentReceipt, Status> {
            let refuse = |rule: &str, ty: &str| {
                tracing::warn!(target: "vn::security", r#type = ty, action = "reject", rule, plugin, func = fn_path, "plugin call: receipt refused");
                Status::DENIED
            };
            let Some(f) = self.function(fn_path) else {
                return Err(refuse("P6.function", "val.attest_invalid"));
            };
            // `receipt-bind(...)` (ADR-0006 §2, contracts P6): parsed before anything is spent; a malformed one
            // refuses every call (fail closed).
            let binds = match f.tags.args("receipt-bind") {
                Some(spec) => match vn_runtime_core::receipt::parse_binds(spec) {
                    Ok(b) => b,
                    Err(_) => return Err(refuse("P6.bind", "val.attest_invalid")),
                },
                None if f.tags.has("receipt-bind") => {
                    return Err(refuse("P6.bind", "val.attest_invalid"));
                }
                None => Vec::new(),
            };
            // The event type is required (ADR-0006 revision 4.3): the function's `receipt=` names it.
            let Some(event_type) = f.tags.value("receipt").map(str::to_owned) else {
                return Err(refuse("P6.event", "val.attest_invalid"));
            };
            let iface = fn_path.split_once('#').map_or("", |(i, _)| i);
            let Some(name) = super::interface_name(iface) else {
                return Err(refuse("P6.audience", "val.attest_invalid"));
            };
            let audience = format!("plugin:{plugin}/{name}");
            let spend = call_id_bytes(&ctx.call_id)
                .ok_or_else(|| refuse("P6.call_id", "val.attest_invalid"))?;
            let player = ctx.player.and_then(|p| PlayerId::new(p).ok());
            match self.spend(
                &audience,
                &event_type,
                receipt,
                player,
                spend,
                WallAndMono::now(),
            ) {
                Ok(ok) => {
                    // Every bound argument equals its attested field (a substituted argument is refused).
                    if let Err(why) =
                        check_plugin_binds(&binds, f, args, &ok.record, ok.player.get())
                    {
                        tracing::warn!(target: "vn::security", r#type = "val.attest_invalid", action = "reject", rule = "P6.bind", plugin, func = fn_path, session = ok.session.get(), player = ok.player.get(), detail = %why, "plugin call: bound argument differs from the attested event");
                        return Err(Status::DENIED);
                    }
                    Ok(SpentReceipt {
                        attested: AttestedWire {
                            player: ok.player.get(),
                            event_type: ok.event_type,
                            event: ok.record,
                        },
                        session: ok.session.get(),
                    })
                }
                Err(e) => Err(refuse(e.rule(), e.event_type())),
            }
        }

        fn evidence(
            &self,
            plugin: &str,
            fn_path: &str,
            receipt: &[u8],
            player: u64,
        ) -> Option<(u64, u64)> {
            let asserted = PlayerId::new(player).ok()?;
            match self.check_evidence(receipt, asserted, WallAndMono::now()) {
                Ok(v) => Some((v.player.get(), v.session.get())),
                Err(e) => {
                    // A forgery is a security event; an expiry, a moved session or a missing key set only strips.
                    if e.is_forgery() {
                        tracing::warn!(target: "vn::security", r#type = "val.attest_invalid", action = "strip", rule = "P6.evidence", check = e.rule(), plugin, func = fn_path, "plugin call: carried receipt failed the evidence check; no acting player");
                    }
                    None
                }
            }
        }
    }

    // ------------------------------------------------------------------------------------------- the node

    /// What the plugins node needs.
    pub struct NodeSpec {
        /// This node.
        pub node: NodeId,
        /// The world.
        pub world: WorldId,
        /// The world directory.
        pub world_dir: std::path::PathBuf,
        /// `[plugins]`.
        pub section: PluginsSection,
        /// The pinned attestation root public key.
        pub attestation_root: [u8; 32],
        /// The resources' names and `plugin:` grants (dev: the hub; child layout: the supervisor's pushed table).
        pub grants: super::Grantor,
        /// Starts the workers.
        pub spawner: Arc<dyn Spawner>,
        /// The P4 lease authority client (`None`: every fenced function is refused).
        pub authority: Option<Arc<dyn AuthorityClient>>,
    }

    impl core::fmt::Debug for NodeSpec {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("NodeSpec")
                .field("node", &self.node)
                .finish_non_exhaustive()
        }
    }

    /// Live counters of the plugins node.
    #[derive(Debug, Default)]
    pub struct PluginsStats {
        /// Calls received.
        pub calls: AtomicU64,
        /// Calls answered successfully.
        pub ok: AtomicU64,
        /// Calls answered with an error.
        pub errors: AtomicU64,
        /// Set once [`serve`] loaded the API and started the host, cleared when it ends: the child reports ready
        /// only then (W6code-25).
        pub running: std::sync::atomic::AtomicBool,
    }

    /// Builds and starts the plugin host (blocking: workers boot). Returns it with each plugin's state.
    pub fn start_host(
        spec: &NodeSpec,
        gate: Arc<Gate>,
        api: Api,
    ) -> Result<Arc<PluginHost>, String> {
        let mut b = PluginHost::builder(api)
            .spawner(spec.spawner.clone())
            .gatekeeper(gate)
            .grants(spec.grants.grants());
        for p in specs(&spec.world_dir, &spec.section)? {
            b = b.plugin(p);
        }
        let host = Arc::new(b.build().map_err(|e| format!("plugin host: {e:?}"))?);
        for (id, state) in host.start() {
            tracing::info!(plugin = %id, state = ?state, "plugins: plugin state after start");
        }
        Ok(host)
    }

    fn side_of(s: ScriptSide) -> Option<u32> {
        match s {
            ScriptSide::Sim => Some(vn_plugin::abi::side::SIM),
            ScriptSide::Service => Some(vn_plugin::abi::side::SERVICE),
            ScriptSide::Client => None,
        }
    }

    /// The `ServiceResult` of a plugin call (codes of `crate::roles::services::code`).
    pub fn result_of(r: Result<Vec<u8>, CallError>) -> ServiceResult {
        let err = |code: u16, m: &str| ServiceResult::Err {
            code,
            message: vn_types::BoundedString::from_str_bounded(m).unwrap_or_default(),
        };
        match r {
            Ok(v) => match vn_types::BoundedBytes::new(v) {
                Ok(b) => ServiceResult::Ok(b),
                Err(_) => err(code::OTHER, "result too large"),
            },
            Err(e) => match e.failure {
                Failure::UnknownPlugin => err(code::UNKNOWN_SERVICE, ""),
                Failure::UnknownFunction => err(code::UNKNOWN_METHOD, ""),
                Failure::Denied => err(code::NOT_PERMITTED, ""),
                // Not run; the caller retries under the same CallId until its deadline.
                Failure::Unavailable | Failure::Busy => err(code::OVERLOADED, ""),
                // May have run (the host already retried once): at least once, the plugin dedupes on the CallId.
                Failure::Crashed => err(code::FAULTED, ""),
                Failure::Refused(_) | Failure::Faulted => err(code::APP, "unavailable"),
                Failure::InvalidArgs(_) => err(code::INVALID_ARGUMENTS, ""),
                Failure::Gate(why) if why.starts_with("fence") => err(code::FENCE_REFUSED, ""),
                Failure::Gate(why) => err(code::RECEIPT_REJECTED, &why),
                Failure::Timeout => err(code::DEADLINE, ""),
                Failure::MalformedResult(_) => err(code::APP, "invalid-result"),
                Failure::Plugin => err(code::APP, &format!("{:?}", e.status)),
            },
        }
    }

    /// The plugin call of a bus `ServiceCall` (or the refusal to answer at once).
    pub fn request_of(
        section: &PluginsSection,
        m: &vn_bus::msg::ServiceCall,
        peer: NodeId,
    ) -> Result<CallRequest, ServiceResult> {
        let err = |code: u16| ServiceResult::Err {
            code,
            message: vn_types::BoundedString::default(),
        };
        // The bus bound the asserted context to the sender (TD5): a resource the sender hosts, a player with that
        // player's receipt, an entity of a cell worker.
        let resource = m.ctx.resource.as_ref().ok_or(err(code::NOT_PERMITTED))?;
        let side = side_of(m.ctx.side).ok_or(err(code::NOT_PERMITTED))?;
        let plugin = m.target.as_str();
        let iface = section
            .interface(plugin, m.service.as_str())
            .ok_or(err(code::UNKNOWN_SERVICE))?;
        let (player, entity) = match m.ctx.actor {
            Some(Actor::Player(p)) => (Some(p.get()), None),
            Some(Actor::Entity(e)) => (None, Some(e.get())),
            None => (None, None),
        };
        let (space_id, space_kind) = m.ctx.space.map(space_wire).unwrap_or((0, 0));
        let fence = match &m.fence {
            Some(f) if f.resource != *resource => return Err(err(code::FENCE_REFUSED)),
            Some(f) => Some((f.key.as_str().to_owned(), f.epoch.get())),
            None => None,
        };
        let receipt = match (&m.receipt, &m.attested_record) {
            (Some(r), Some(rec)) => vn_receipt::ReceiptEnvelope {
                receipt: r.clone(),
                record: rec.as_slice().to_vec(),
            }
            .encode()
            .ok(),
            _ => None,
        };
        let call_id = call_id_text(m.call_id.as_bytes());
        Ok(CallRequest {
            caller: Caller::Resource(resource.as_str().to_owned()),
            plugin: plugin.to_owned(),
            iface: iface.to_owned(),
            func: m.method.as_str().to_owned(),
            ctx: CallCtxWire {
                side,
                resource: resource.as_str().to_owned(),
                node: peer.get(),
                player,
                entity,
                space_id,
                space_kind,
                // A claim only: the host keeps it only if the receipt proves it (P6 "Evidence", `Gatekeeper::evidence`).
                session: m.receipt.as_ref().map(|r| r.session.get()),
                // P3: the caller's owner key when it sent one (`ServiceCall.idem`), else the CallId, which is stable
                // across the caller's retries. Plugins dedupe on it in the owner's system.
                idem: m
                    .idem
                    .as_ref()
                    .map_or_else(|| call_id.clone(), |k| k.as_str().to_owned()),
                call_id,
                fence,
                attested: None,
                deadline_ms: 0,
                attempt: m.attempt,
            },
            args: m.args.as_slice().to_vec(),
            receipt,
            deadline: Some(crate::scripts::calls::CALL_DEADLINE),
        })
    }

    /// Serves plugin calls on `bus` until `stop` (call on the node's tokio runtime).
    pub async fn serve(
        spec: NodeSpec,
        bus: Bus,
        mut stop: watch::Receiver<bool>,
        stats: Arc<PluginsStats>,
    ) -> anyhow::Result<()> {
        let Some(mut inbox) = bus.take_inbox() else {
            anyhow::bail!("plugins: bus inbox already taken");
        };
        let api = load_api(&spec.world_dir, &spec.section).map_err(|e| anyhow::anyhow!(e))?;
        let gate = Arc::new(Gate::new(
            spec.world,
            spec.attestation_root,
            api.clone(),
            spec.authority.clone(),
            tokio::runtime::Handle::current(),
        ));
        let spec = Arc::new(spec);
        let host = {
            let (spec, gate) = (spec.clone(), gate.clone());
            tokio::task::spawn_blocking(move || start_host(&spec, gate, api))
                .await
                .map_err(|e| anyhow::anyhow!("plugins: start: {e}"))?
                .map_err(|e| anyhow::anyhow!(e))?
        };
        tracing::info!(node = %spec.node, plugins = spec.section.plugin.len(), "plugins node running");
        stats.running.store(true, Ordering::Release);
        let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT));
        let mut generation = spec.grants.generation();
        // Grants changes apply without touching a worker (ADR-0013: reloads never restart plugin workers).
        let mut every = tokio::time::interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                m = inbox.recv() => {
                    let Some(inb) = m else { break };
                    handle(&spec, &host, &gate, &permits, &stats, inb);
                }
                _ = stop.changed() => {
                    if *stop.borrow() {
                        break;
                    }
                }
                _ = every.tick() => {
                    if spec.grants.generation() != generation {
                        generation = spec.grants.generation();
                        host.set_grants(spec.grants.grants());
                        tracing::info!(generation, "plugins: grants re-read");
                    }
                }
            }
        }
        stats.running.store(false, Ordering::Release);
        let h = host.clone();
        let _ = tokio::task::spawn_blocking(move || h.shutdown()).await;
        tracing::info!(node = %spec.node, "plugins node stopped");
        Ok(())
    }

    fn handle(
        spec: &Arc<NodeSpec>,
        host: &Arc<PluginHost>,
        gate: &Arc<Gate>,
        permits: &Arc<tokio::sync::Semaphore>,
        stats: &Arc<PluginsStats>,
        mut inb: Inbound,
    ) {
        let peer = *inb.peer();
        match &inb.message {
            BusMessage::ServiceCall(m) => {
                stats.calls.fetch_add(1, Ordering::Relaxed);
                let call_id = m.call_id;
                let answer =
                    move |mut inb: Inbound, result: ServiceResult, stats: &PluginsStats| {
                        if matches!(result, ServiceResult::Ok(_)) {
                            stats.ok.fetch_add(1, Ordering::Relaxed);
                        } else {
                            stats.errors.fetch_add(1, Ordering::Relaxed);
                        }
                        let _ = inb.respond(&ServiceReply { call_id, result }, SendMeta::default());
                    };
                let req = match request_of(&spec.section, m, peer.node()) {
                    Ok(r) => r,
                    Err(r) => return answer(inb, r, stats),
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    return answer(
                        inb,
                        ServiceResult::Err {
                            code: code::OVERLOADED,
                            message: vn_types::BoundedString::default(),
                        },
                        stats,
                    );
                };
                let (host, stats) = (host.clone(), stats.clone());
                tokio::spawn(async move {
                    // `call` runs the gate (a fence admission blocks on the authority): off the runtime's workers.
                    let r = tokio::task::spawn_blocking(move || host.call(req).wait()).await;
                    let result = match r {
                        Ok(r) => result_of(r),
                        Err(_) => ServiceResult::Err {
                            code: code::FAULTED,
                            message: vn_types::BoundedString::default(),
                        },
                    };
                    answer(inb, result, &stats);
                    drop(permit);
                });
            }
            BusMessage::ReceiptKeySet(m) if peer.has_role(Role::Auth) => gate.install_keyset(m),
            BusMessage::SessionRecord(r) if peer.has_role(Role::Auth) => gate.session(r),
            _ => {
                let _ = inb.respond_error(vn_bus::msg::BusErrorCode::Refused, "not served here");
            }
        }
    }

    /// Keeps `assign` current: linked cell workers (entity actors) and services nodes may assert the world's
    /// resources (TD5 interim of a cluster of one, as the services node's view).
    pub async fn follow_script_nodes(
        bus: Bus,
        assign: Arc<crate::roles::services::ScriptAssignment>,
        grants: super::Grantor,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut generation = u64::MAX;
        loop {
            if grants.generation() != generation {
                generation = grants.generation();
                assign.set_resources(grants.resources());
            }
            for l in bus.links() {
                let p = l.peer();
                if p.has_role(Role::CellWorker) {
                    assign.add_node(p.node(), true);
                } else if p.has_role(Role::Services) {
                    assign.add_node(p.node(), false);
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                _ = stop.changed() => {
                    if *stop.borrow() {
                        return;
                    }
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn call_ids_round_trip_as_hex() {
            let id = [0xab; 16];
            assert_eq!(call_id_bytes(&call_id_text(&id)), Some(id));
            assert_eq!(call_id_bytes("zz"), None);
            assert_eq!(call_id_bytes(&"g".repeat(32)), None);
        }

        #[test]
        fn failures_map_to_the_services_codes_the_sim_retries_or_reports() {
            let e = |f| Err(CallError::new(f));
            let code_of = |r| match result_of(r) {
                ServiceResult::Err { code, .. } => code,
                ServiceResult::Ok(_) => 0,
            };
            assert_eq!(code_of(e(Failure::Denied)), code::NOT_PERMITTED);
            // A restarting worker is "not run": retried by the caller (contained crash, P3 at least once).
            assert!(code::retryable(code_of(e(Failure::Unavailable))));
            assert!(code::retryable(code_of(e(Failure::Crashed))));
            assert!(!code::retryable(code_of(e(Failure::Faulted))));
            assert_eq!(
                code_of(e(Failure::Gate("fence not admitted".into()))),
                code::FENCE_REFUSED
            );
            assert_eq!(
                code_of(e(Failure::Gate("receipt refused".into()))),
                code::RECEIPT_REJECTED
            );
            assert_eq!(
                code_of(e(Failure::InvalidArgs("x".into()))),
                code::INVALID_ARGUMENTS
            );
            assert_eq!(code_of(Ok(vec![0])), 0);
        }

        /// The garage's `receipt=` functions as the template declares them (ADR-0006 rev 4.3: `park` binds the plate,
        /// `model`/`fuel` are `unbound`; `take` binds its plate), in a pinned IR.
        fn garage_api() -> Api {
            let f =
                |name: &str, event: &str, bind: &str, params: &[&str]| vn_idl_ir::ir::Function {
                    name: name.into(),
                    tags: vn_idl_ir::tags::Tags(vec![
                        vn_idl_ir::tags::Tag {
                            key: "mutating".into(),
                            value: None,
                            args: None,
                        },
                        vn_idl_ir::tags::Tag {
                            key: "receipt".into(),
                            value: Some(event.into()),
                            args: None,
                        },
                        vn_idl_ir::tags::Tag {
                            key: "receipt-bind".into(),
                            value: None,
                            args: Some(bind.into()),
                        },
                    ]),
                    docs: String::new(),
                    gate: vn_idl_ir::ir::Gate::default(),
                    kind: vn_idl_ir::ir::FnKind::default(),
                    is_async: true,
                    result: None,
                    params: params
                        .iter()
                        .map(|p| vn_idl_ir::ir::Param {
                            name: (*p).into(),
                            ty: vn_idl_ir::ir::Ty::String,
                            tags: vn_idl_ir::tags::Tags::default(),
                        })
                        .collect(),
                };
            Api {
                format: 1,
                packages: vec![vn_idl_ir::ir::Package {
                    name: "acme:garage".into(),
                    namespace: "acme".into(),
                    short: "garage".into(),
                    interfaces: vec![vn_idl_ir::ir::Interface {
                        name: "garage".into(),
                        path: "acme:garage/garage".into(),
                        functions: vec![
                            f(
                                "park",
                                "acme:parking/types.park-request",
                                "v.plate = plate",
                                &["v"],
                            ),
                            f(
                                "take",
                                "acme:parking/types.take-request",
                                "plate = plate",
                                &["plate"],
                            ),
                            f(
                                "lot",
                                "acme:parking/types.park-request",
                                "lot-id = lot-id",
                                &["lot-id"],
                            ),
                            f(
                                "keyed",
                                "acme:parking/types.park-request",
                                "$key = plate",
                                &["v"],
                            ),
                        ],
                        ..vn_idl_ir::ir::Interface::default()
                    }],
                    ..vn_idl_ir::ir::Package::default()
                }],
            }
        }

        /// A receipt of session 7 (player 70) for the garage, attesting `event` with `record`.
        fn mint_event(
            m: &mut vn_receipt::Minter,
            event: &str,
            record: &vn_runtime_core::Value,
        ) -> Vec<u8> {
            let record = vn_runtime_core::wire::encode_value(record, 512).unwrap();
            m.mint(&vn_receipt::MintRequest {
                session: SessionId::new(7).unwrap(),
                player: PlayerId::new(70).unwrap(),
                resource: &ResourceId::new("acme-parking").unwrap(),
                event_type: event,
                audience: "plugin:acme-garage/garage",
                record: &record,
                tick: vn_types::Tick::new(1),
                now_wall_ms: vn_receipt::verify::wall_now_ms(),
                lifetime_ms: 30_000,
            })
            .unwrap()
        }

        /// G4 follow-up (wave 7): `receipt-bind` over plugin arguments. A `receipt=` function with bindings runs only
        /// when every bound argument equals its attested field: the honest call gets `ctx.attested`; a substituted
        /// plate, a binding through a field the event lacks, and `$key` (no key in a plugin call) are refused.
        /// Before, every function with `receipt-bind` was refused (`P6.bind_unsupported`), so the template's garage
        /// could not bind its plate and acted for nobody (`no-player`).
        #[test]
        fn receipt_bind_admits_only_arguments_equal_to_the_attested_event() {
            use vn_runtime_core::Value as S;
            let rt = tokio::runtime::Runtime::new().unwrap();
            let (gate, mut minter) = new_gate(&rt);
            let gate = Gate {
                api: garage_api(),
                ..gate
            };
            // The bind check alone, on the attested record's script wire.
            let api = garage_api();
            let park_fn = &api.packages[0].interfaces[0].functions[0];
            let binds = vn_runtime_core::receipt::parse_binds("v.plate = plate").unwrap();
            let rec =
                vn_runtime_core::wire::encode_value(&S::record([("plate", S::str("VN1"))]), 512)
                    .unwrap();
            let car = |p: &str| {
                vec![Value::Record(vec![
                    ("plate".into(), Value::Str(p.as_bytes().to_vec())),
                    ("model".into(), Value::Int(42)),
                ])]
            };
            assert_eq!(
                check_plugin_binds(&binds, park_fn, &car("VN1"), &rec, 70),
                Ok(())
            );
            assert!(check_plugin_binds(&binds, park_fn, &car("VN2"), &rec, 70).is_err());
            // Receipts issued within the 2 s skew of the node's start are refused (W6code-13 test): wait past it.
            std::thread::sleep(Duration::from_millis(2_500));
            let ctx = |n: u8| CallCtxWire {
                call_id: call_id_text(&[n; 16]),
                player: Some(70),
                session: Some(7),
                ..CallCtxWire::default()
            };
            let vehicle = |plate: &str| {
                vec![Value::Record(vec![
                    ("plate".into(), Value::Str(plate.as_bytes().to_vec())),
                    ("model".into(), Value::Int(42)),
                    ("fuel".into(), Value::Int(500)),
                ])]
            };
            let park = S::record([("plate", S::str("VN1"))]);
            // Honest: the plate the player sent.
            let r = mint_event(&mut minter, "acme:parking/types.park-request", &park);
            let ok = Gatekeeper::verify_receipt(
                &gate,
                "acme-garage",
                "acme:garage/garage#park",
                &r,
                &vehicle("VN1"),
                &ctx(1),
            )
            .expect("the bound plate equals the attested one");
            assert_eq!(ok.attested.player, 70);
            // Substituted: another plate under the same kind of receipt.
            let r = mint_event(&mut minter, "acme:parking/types.park-request", &park);
            assert_eq!(
                Gatekeeper::verify_receipt(
                    &gate,
                    "acme-garage",
                    "acme:garage/garage#park",
                    &r,
                    &vehicle("XX9"),
                    &ctx(2)
                )
                .err(),
                Some(Status::DENIED)
            );
            // A scalar parameter bound to the event's field.
            let take = S::record([("plate", S::str("VN1"))]);
            let r = mint_event(&mut minter, "acme:parking/types.take-request", &take);
            let plate = |p: &str| vec![Value::Str(p.as_bytes().to_vec())];
            assert!(
                Gatekeeper::verify_receipt(
                    &gate,
                    "acme-garage",
                    "acme:garage/garage#take",
                    &r,
                    &plate("VN1"),
                    &ctx(3)
                )
                .is_ok()
            );
            let r = mint_event(&mut minter, "acme:parking/types.take-request", &take);
            assert!(
                Gatekeeper::verify_receipt(
                    &gate,
                    "acme-garage",
                    "acme:garage/garage#take",
                    &r,
                    &plate("VN2"),
                    &ctx(4)
                )
                .is_err()
            );
            // Kebab-case names compare in their one script spelling (`lot-id` → `lotId`).
            let lot = S::record([("lotId", S::str("L7"))]);
            let r = mint_event(&mut minter, "acme:parking/types.park-request", &lot);
            assert!(
                Gatekeeper::verify_receipt(
                    &gate,
                    "acme-garage",
                    "acme:garage/garage#lot",
                    &r,
                    &plate("L7"),
                    &ctx(5)
                )
                .is_ok()
            );
            // The event has no `lotId` here: `nil` never equals the argument.
            let r = mint_event(&mut minter, "acme:parking/types.park-request", &park);
            assert!(
                Gatekeeper::verify_receipt(
                    &gate,
                    "acme-garage",
                    "acme:garage/garage#lot",
                    &r,
                    &plate("L7"),
                    &ctx(6)
                )
                .is_err()
            );
            // `$key` binds nothing in a plugin call.
            let r = mint_event(&mut minter, "acme:parking/types.park-request", &park);
            assert!(
                Gatekeeper::verify_receipt(
                    &gate,
                    "acme-garage",
                    "acme:garage/garage#keyed",
                    &r,
                    &vehicle("VN1"),
                    &ctx(7)
                )
                .is_err()
            );
        }

        const W: WorldId = WorldId::new(42);
        const GW: NodeId = NodeId::new(10);

        /// A gate with a fresh key set for gateway 10 and session 7 bound to it; returns the gate and the gateway's
        /// minter.
        fn new_gate(rt: &tokio::runtime::Runtime) -> (Gate, vn_receipt::Minter) {
            let root = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
            let gate = Gate::new(
                W,
                root.verifying_key().to_bytes(),
                Api::default(),
                None,
                rt.handle().clone(),
            );
            let minter = vn_receipt::Minter::new(W, GW, &[10; 32]);
            let now = vn_receipt::verify::wall_now_ms();
            let set = vn_receipt::KeySet {
                version: now,
                keys: vec![vn_receipt::GatewayKey {
                    gateway: GW,
                    key: minter.public_key(),
                    not_before_ms: now - 60_000,
                    not_after_ms: now + 3_600_000,
                }],
            }
            .sign_message(&root)
            .unwrap();
            gate.install_keyset(&set);
            gate.session(&vn_bus::msg::SessionRecord {
                session: SessionId::new(7).unwrap(),
                player: PlayerId::new(70).unwrap(),
                gateway: GW,
                state: SessionState::Active,
                version: 1,
            });
            (gate, minter)
        }

        fn mint(m: &mut vn_receipt::Minter, audience: &str) -> Vec<u8> {
            m.mint(&vn_receipt::MintRequest {
                session: SessionId::new(7).unwrap(),
                player: PlayerId::new(70).unwrap(),
                resource: &ResourceId::new("test-plug").unwrap(),
                event_type: "test:plug/types.park",
                audience,
                record: b"x",
                tick: vn_types::Tick::new(1),
                now_wall_ms: vn_receipt::verify::wall_now_ms(),
                lifetime_ms: 30_000,
            })
            .unwrap()
        }

        /// W6code-13: the first `receipt=` call of an audience after a plugins-node start is accepted. The audience's
        /// verifier is created at first use; before the fix it started then, so the receipt (always issued before the
        /// call carrying it) was refused `IssuedBeforeStart`.
        #[test]
        fn the_first_receipt_of_an_audience_after_a_node_start_is_accepted() {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let (gate, mut minter) = new_gate(&rt);
            // Issued 2.5 s after the node started (beyond the 2 s skew), spent at the audience's first call later.
            std::thread::sleep(Duration::from_millis(2_500));
            let receipt = mint(&mut minter, "plugin:garage/garage");
            std::thread::sleep(Duration::from_millis(200));
            let ok = gate.spend(
                "plugin:garage/garage",
                "test:plug/types.park",
                &receipt,
                Some(PlayerId::new(70).unwrap()),
                [1; 16],
                WallAndMono::now(),
            );
            assert!(ok.is_ok(), "{ok:?}");
            // A receipt issued before the node (re)started may have been spent by its previous incarnation: still
            // refused (the in-memory replay cache rule is unchanged).
            let old = mint(&mut minter, "plugin:garage/garage");
            std::thread::sleep(Duration::from_millis(1_100));
            let (restarted, _) = new_gate(&rt);
            assert_eq!(
                restarted.spend(
                    "plugin:garage/garage",
                    "test:plug/types.park",
                    &old,
                    None,
                    [2; 16],
                    WallAndMono::now(),
                ),
                Err(vn_receipt::ReceiptError::IssuedBeforeStart)
            );
        }

        /// R0-3 / W6secu-2: a hand-built envelope naming another player with a zero signature proves nothing (the
        /// plugin sees no player; `P6.evidence` logged); an honest receipt of another audience proves its player; an
        /// expired one strips without being a forgery.
        #[test]
        fn evidence_sets_the_player_only_from_a_verified_receipt() {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let (gate, mut minter) = new_gate(&rt);
            let honest = mint(&mut minter, "service:test-prim/vault");
            assert_eq!(
                Gatekeeper::evidence(&gate, "garage", "acme:garage/garage#list", &honest, 70),
                Some((70, 7))
            );
            // Not the asserted player.
            assert_eq!(
                Gatekeeper::evidence(&gate, "garage", "acme:garage/garage#list", &honest, 71),
                None
            );
            // R2's forgery: another player, zero signature.
            let mut forged = ReceiptEnvelope::decode(&honest).unwrap();
            forged.receipt.player = PlayerId::new(71).unwrap();
            forged.receipt.sig = vn_bus::msg::Signature::ZERO;
            let forged = forged.encode().unwrap();
            assert_eq!(
                Gatekeeper::evidence(&gate, "garage", "acme:garage/garage#list", &forged, 71),
                None
            );
            assert_eq!(
                gate.check_evidence(&forged, PlayerId::new(71).unwrap(), WallAndMono::now()),
                Err(vn_receipt::ReceiptError::BadSignature)
            );
            // Expired: stripped, not a forgery.
            let mut later = WallAndMono::now();
            later.wall_ms += 40_000;
            let e = gate
                .check_evidence(&honest, PlayerId::new(70).unwrap(), later)
                .unwrap_err();
            assert_eq!(e, vn_receipt::ReceiptError::Expired);
            assert!(!e.is_forgery());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> PluginEntry {
        PluginEntry {
            id: id.to_owned(),
            version: "0.1.0".into(),
            library: format!("lib{id}.so"),
            sha256: "00".repeat(32),
            provides: vec![format!("acme:{id}/{id}")],
            host_calls: Vec::new(),
            egress: Vec::new(),
            net_direct: Vec::new(),
            data_dir: false,
            secrets: false,
            isolation: None,
            group: None,
            deps: Vec::new(),
            exec_memory: false,
        }
    }

    /// ADR-0013 §D3: an `exec_memory` plugin's (never sealed) worker is shared with no plugin that does not declare
    /// it; alone, or grouped with its kind, it is accepted (the world entry is the operator's approval).
    #[test]
    fn exec_memory_plugins_never_share_a_worker_with_sealed_ones() {
        let mut jit = entry("jit");
        jit.exec_memory = true;
        jit.group = Some("g".into());
        let mut plain = entry("plain");
        plain.group = Some("g".into());
        let mixed = PluginsSection {
            schema: Some("api.json".into()),
            plugin: vec![jit.clone(), plain.clone()],
        };
        assert!(mixed.check().unwrap_err().contains("exec_memory"));
        plain.group = None;
        let apart = PluginsSection {
            schema: Some("api.json".into()),
            plugin: vec![jit.clone(), plain],
        };
        assert_eq!(apart.check(), Ok(()));
        let s: PluginsSection = toml::from_str(
            "schema = \"api.json\"\n[[plugin]]\nid = \"jit\"\nversion = \"0.1.0\"\nlibrary = \"libjit.so\"\n\
             sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\nprovides = \
             [\"acme:jit/jit\"]\nexec_memory = true\n",
        )
        .unwrap();
        assert!(s.plugin[0].exec_memory);
    }

    /// ADR-0013 §D4: the pushed grant table carries what `grants_of` computes and the loaded names, round-trips,
    /// is bounded, refuses malformed names and grants, and the child applies only a newer generation.
    #[test]
    fn the_grant_table_carries_the_grants_and_names_and_only_newer_tables_apply() {
        use vn_runtime_core::capability::{Approval, Capability};
        let mut res = crate::resources::WorldResources::default();
        let mut approval = Approval::default();
        approval.capabilities.insert(Capability::Plugin {
            plugin: "acme-garage".into(),
            service: "garage".into(),
            method: Some("park".into()),
        });
        approval.capabilities.insert(Capability::Plugin {
            plugin: "acme-bank".into(),
            service: "shop".into(),
            method: None,
        });
        res.approvals
            .insert(vn_types::ResourceId::new("parking").unwrap(), approval);
        let t = GrantTable::of(3, &res);
        assert_eq!(t.generation, 3);
        assert_eq!(t.plugin_grants(), grants_of(&res));
        let back = GrantTable::decode(&t.encode().unwrap()).unwrap();
        assert_eq!(back, t);
        assert!(
            back.plugin_grants()
                .allows("parking", "acme-garage", "garage", "park")
        );
        assert!(
            !back
                .plugin_grants()
                .allows("parking", "acme-garage", "garage", "take")
        );
        // Malformed input is refused whole.
        for bad in [
            r#"{"generation":1,"resources":["Bad Name"],"grants":{}}"#,
            r#"{"generation":1,"resources":[],"grants":{"parking":["plugin:"]}}"#,
            r#"{"generation":1,"resources":[],"grants":{},"extra":1}"#,
        ] {
            assert!(GrantTable::decode(bad.as_bytes()).is_err(), "{bad}");
        }
        // Too large: refused at encode (the supervisor refuses the start or reload) and at decode.
        let mut huge = t.clone();
        huge.grants.insert(
            "parking".into(),
            vec!["plugin:acme-garage/garage".to_owned(); MAX_GRANT_TABLE / 20],
        );
        assert!(huge.encode().unwrap_err().contains("larger than"));
        assert!(GrantTable::decode(&vec![b' '; MAX_GRANT_TABLE + 1]).is_err());
        // Newer generations apply atomically; older or equal ones are ignored.
        let p = PushedGrants::default();
        assert_eq!(p.generation(), 0);
        assert!(p.apply(GrantTable::of(2, &res)));
        assert!(!p.apply(GrantTable::of(
            2,
            &crate::resources::WorldResources::default()
        )));
        assert!(!p.apply(GrantTable {
            generation: 1,
            ..GrantTable::default()
        }));
        assert_eq!(p.generation(), 2);
        let g = Grantor::Pushed(std::sync::Arc::new(p));
        assert!(g.grants().allows("parking", "acme-bank", "shop", "buy"));
    }

    /// ADR-0013 §D4: the table travels in a sealed memfd; the reader refuses an unsealed descriptor or a length that
    /// does not match.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_grant_table_crosses_in_a_sealed_memfd_only() {
        let t = GrantTable {
            generation: 9,
            resources: vec!["parking".into()],
            grants: Default::default(),
        };
        let b = t.encode().unwrap();
        let len = u32::try_from(b.len()).unwrap();
        let fd = sealed_memfd(c"vn-test-grants", &b).unwrap();
        assert_eq!(read_grant_table(fd, len).unwrap(), t);
        let fd = sealed_memfd(c"vn-test-grants", &b).unwrap();
        assert!(read_grant_table(fd, len + 1).is_err());
        // A plain file is not a sealed memfd.
        let mut f = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut f, &b).unwrap();
        assert!(
            read_grant_table(std::os::fd::OwnedFd::from(f), len)
                .unwrap_err()
                .contains("sealed")
        );
    }

    #[test]
    fn the_section_parses_from_world_toml_and_refuses_what_vn_server_cannot_run() {
        let s: PluginsSection = toml::from_str(
            r#"
            schema = "api.json"
            [[plugin]]
            id = "acme-garage"
            version = "0.1.0"
            library = "libacme_garage_plugin.so"
            sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
            provides = ["acme:garage/garage"]
            "#,
        )
        .unwrap();
        assert_eq!(s.check(), Ok(()));
        assert_eq!(
            s.interface("acme-garage", "garage"),
            Some("acme:garage/garage")
        );
        assert_eq!(s.interface("acme-garage", "other"), None);
        assert_eq!(
            s.groups(),
            vec![("acme-garage".to_owned(), vec!["acme-garage".to_owned()])]
        );

        let bad = |f: &dyn Fn(&mut PluginsSection)| {
            let mut s = PluginsSection {
                schema: Some("api.json".into()),
                plugin: vec![entry("a")],
            };
            f(&mut s);
            s.check().unwrap_err()
        };
        assert!(bad(&|s| s.schema = None).contains("pinned IR"));
        assert!(bad(&|s| s.schema = Some("../api.json".into())).contains("file name"));
        assert!(bad(&|s| s.plugin[0].library = "../../etc/x.so".into()).contains("file name"));
        assert!(bad(&|s| s.plugin[0].sha256 = "12".into()).contains("sha256"));
        assert!(bad(&|s| s.plugin[0].isolation = Some("in-process".into())).contains("in-process"));
        assert!(bad(&|s| s.plugin[0].net_direct = vec!["db:5432".into()]).contains("net_direct"));
        assert!(bad(&|s| s.plugin.push(entry("a"))).contains("twice"));
        assert!(bad(&|s| s.plugin[0].id = "Bad Id".into()).contains("not valid"));
    }

    #[test]
    fn groups_keep_first_appearance_order_and_share_one_worker() {
        let mut a = entry("a");
        let b = entry("b");
        let mut c = entry("c");
        a.group = Some("db".into());
        c.group = Some("db".into());
        let s = PluginsSection {
            schema: Some("api.json".into()),
            plugin: vec![a, b, c],
        };
        assert_eq!(
            s.groups(),
            vec![
                ("db".to_owned(), vec!["a".to_owned(), "c".to_owned()]),
                ("b".to_owned(), vec!["b".to_owned()]),
            ]
        );
    }

    #[test]
    fn a_worker_reaches_its_own_plugin_directories_and_probes_the_others() {
        let d = tempfile::tempdir().unwrap();
        let s = PluginsSection {
            schema: Some("api.json".into()),
            plugin: vec![entry("a"), entry("b")],
        };
        prepare_plugin_dirs(d.path(), &["a".to_owned(), "b".to_owned()]).unwrap();
        let (extra, foreign) = worker_sandbox(d.path(), &s, &["a".to_owned()]);
        assert!(extra.rw.contains(&d.path().join("data/plugins/a")));
        assert!(extra.ro.contains(&d.path().join("secrets/plugins/a")));
        assert!(!extra.rw.iter().chain(&extra.ro).any(|p| p.ends_with("b")));
        assert_eq!(
            foreign,
            vec![
                (d.path().join("data/plugins/b").join(CANARY), false),
                (d.path().join("secrets/plugins/b").join(CANARY), true),
            ]
        );
        assert_eq!(interface_name("acme:garage/garage@0.1.0"), Some("garage"));
    }
}
