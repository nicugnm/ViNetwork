// SPDX-License-Identifier: MIT OR Apache-2.0
//! Run configuration: the world directory `vn world init` creates, its `world.toml`, and the command line.
//!
//! Layout (ADR-0001 rev 4 §4 I5, ADR-0008 §D1; file names `[INVENTED]` by `vn world init`, read here):
//!
//! ```text
//! <world>/world.toml   format 1: [world] id name profile created_unix_ms; [store] partitions; [edge] bind public
//!                      + optional vn-server sections: [map] (crate::world::MapSpec), [cluster] workers,
//!                      [resources] (crate::resources::ResourcesSection), [front] (crate::front::FrontSection),
//!                      [identity] (vn_auth::IdentitySection), [connection] (crate::hooks::ConnectionSection, R0-5)
//! <world>/resources/<name>/     built resource bundles (`vn build --out`; crate::resources)
//! <world>/assets/               the vn-assets store of client bundles (crate::assets)
//! <world>/data/{raft,store,privacy,backups,plugins}
//! <world>/secrets/<child>/      (vn_ca::SecretsDir; ca/ holds the intermediate)
//! <world>/run/mgmt/mgmt.sock    (vn_mgmt::default_socket_path)
//! <world>/run/dev/              dev-profile only: token.key (0600) for loopback bots and dev clients
//! <world>/logs/
//! <world>/dev-world.id          a dev world without world.toml: its WorldId, created on the first run
//! ```
//!
//! Secrets never appear here, in the environment or in argv (contracts §5.7).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use vn_types::WorldId;

use crate::world::MapSpec;

/// The config format this reader understands (`vn world init` writes 1).
pub const CONFIG_FORMAT: u32 = 1;
/// Default edge bind `[INVENTED]` (as `vn world init` writes it).
pub const DEFAULT_EDGE_BIND: &str = "127.0.0.1:47000";
/// Largest config file read (bytes).
const MAX_CONFIG_BYTES: u64 = 1 << 20;
/// Where a dev world without `world.toml` keeps its WorldId (`[INVENTED]` name; 16 hex digits).
pub const DEV_WORLD_FILE: &str = "dev-world.id";

/// The run profile (contracts §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// `vn dev`: may run as one process, loopback only unless `--lan`, announces `dev` at `Hello`.
    Dev,
    /// Default: supervisor plus core, edge and script children.
    Production,
}

impl Profile {
    /// The spelling in configs and the management API.
    pub const fn as_str(self) -> &'static str {
        match self {
            Profile::Dev => "dev",
            Profile::Production => "production",
        }
    }
    /// Parses `dev` or `production`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "dev" => Some(Profile::Dev),
            "production" => Some(Profile::Production),
            _ => None,
        }
    }
}

/// `world.toml` as vn-server reads it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldFile {
    /// Schema version.
    pub format: u32,
    /// `[world]`.
    pub world: WorldSection,
    /// `[store]`.
    #[serde(default)]
    pub store: StoreSection,
    /// `[edge]`.
    #[serde(default)]
    pub edge: EdgeSection,
    /// `[map]` (vn-server).
    #[serde(default)]
    pub map: MapSpec,
    /// `[cluster]` (vn-server).
    #[serde(default)]
    pub cluster: ClusterSection,
    /// `[resources]` (vn-server).
    #[serde(default)]
    pub resources: crate::resources::ResourcesSection,
    /// `[front]` (vn-server): the HTTPS `/join` front (`crate::front`).
    #[serde(default)]
    pub front: crate::front::FrontSection,
    /// `[identity]`: the identity providers (`vn_auth::IdentitySection`).
    #[serde(default)]
    pub identity: Option<vn_auth::IdentitySection>,
    /// `[plugins]`: approved native plugins (`crate::plugins`).
    #[serde(default)]
    pub plugins: crate::plugins::PluginsSection,
    /// `[connection]`: the configured connection hook (contracts J3 "Configured", R0-5; `crate::hooks`).
    #[serde(default)]
    pub connection: crate::hooks::ConnectionSection,
    /// `[node]`: multi-host node configuration (ADR-0014 §D1–§D4).
    #[serde(default)]
    pub node: NodeSection,
}

/// `[node]` multi-host fabric settings (ADR-0014 §D1–§D4).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NodeSection {
    /// Cluster bus TCP listener bind address (when set, starts `ChildKind::Host`).
    pub bind: Option<String>,
    /// Advertised `ip:port` cluster bus address (defaults to `bind` when omitted).
    pub advertise: Option<String>,
    /// Failure-domain label (rack / AZ / host; defaults to hex `HostId`).
    pub failure_domain: String,
    /// Resources pinned to dedicated `services` children on this host (ADR-0014 §D6 R2).
    pub dedicated: Vec<String>,
    /// Native plugin ids enabled on this host.
    pub plugins: Vec<String>,
    /// Optional explicit role subset when running a multi-host node.
    pub roles: Vec<String>,
}

/// `[world]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldSection {
    /// 16 hex digits.
    pub id: String,
    /// Name.
    pub name: String,
    /// Profile.
    pub profile: Profile,
    /// Creation time (UTC ms).
    #[serde(default)]
    pub created_unix_ms: u64,
}

/// `[store]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StoreSection {
    /// Store partitions (ADR-0008 §D5).
    pub partitions: u32,
}
impl Default for StoreSection {
    fn default() -> Self {
        Self { partitions: 16 }
    }
}

/// `[edge]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EdgeSection {
    /// UDP bind of the edge child.
    pub bind: String,
    /// The operator's intent to be public (TD4 decides whether it may).
    pub public: bool,
}
impl Default for EdgeSection {
    fn default() -> Self {
        Self {
            bind: DEFAULT_EDGE_BIND.to_owned(),
            public: false,
        }
    }
}

/// `[cluster]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ClusterSection {
    /// Cell workers (`0` = `max(2, cores − 2)`, contracts §3.2 `[INVENTED]`).
    pub workers: u32,
}

/// A config problem.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// I/O.
    #[error("{path}: {source}")]
    Io {
        /// File.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// Parse.
    #[error("{path}: {message}")]
    Parse {
        /// File.
        path: PathBuf,
        /// Message.
        message: String,
    },
    /// A value is invalid.
    #[error("{0}")]
    Invalid(String),
}

/// The resolved settings of one run.
#[derive(Debug, Clone)]
pub struct RunConfig {
    /// World directory.
    pub world_dir: PathBuf,
    /// World id.
    pub world: WorldId,
    /// World name.
    pub name: String,
    /// Profile.
    pub profile: Profile,
    /// Store partitions.
    pub partitions: u16,
    /// Edge UDP bind.
    pub edge_bind: SocketAddr,
    /// `--lan` (dev): allow a non-loopback bind.
    pub lan: bool,
    /// Map.
    pub map: MapSpec,
    /// Cell workers.
    pub workers: u32,
    /// Accept loopback dev tokens minted with `run/dev/token.key` (dev profile; production only with a loopback
    /// bind and `--dev-tokens`, never public).
    pub dev_tokens: bool,
    /// Run every role in this process over the in-process bus (dev only; contracts §3.2 "MAY run as one process").
    pub single_process: bool,
    /// `[resources]`: which built bundles under `resources/` run, their approvals and config.
    pub resources: crate::resources::ResourcesSection,
    /// `[plugins]`: approved native plugins (checked by [`crate::plugins::PluginsSection::check`]).
    pub plugins: crate::plugins::PluginsSection,
    /// `[front] bind`: the HTTPS `/join` front (`crate::front`), if configured.
    pub front_bind: Option<SocketAddr>,
    /// `[identity]` (default: device-key on).
    pub identity: vn_auth::IdentitySection,
    /// `[node]`: multi-host node configuration (cluster listener, failure domain, dedicated resources).
    pub node: NodeSection,
    /// Resolved `[node] bind` cluster TCP listener address, if configured.
    pub cluster_bind: Option<SocketAddr>,
    /// Join target address passed via `--join`, if joining an existing distributed world.
    pub join_addr: Option<SocketAddr>,
    /// Path to out-of-band join bundle passed via `--join-file`.
    pub join_file: Option<PathBuf>,
    /// Explicit role filter passed via `--roles`.
    pub node_roles: Vec<String>,
    /// `--no-supervisor` mode for edge/core-only standalone hosts (ADR-0014 §D2; never script or `ca`).
    pub no_supervisor: bool,
}

impl RunConfig {
    /// `data/`.
    pub fn data_dir(&self) -> PathBuf {
        self.world_dir.join("data")
    }
    /// `secrets/`.
    pub fn secrets_dir(&self) -> PathBuf {
        self.world_dir.join("secrets")
    }
    /// `run/`.
    pub fn run_dir(&self) -> PathBuf {
        self.world_dir.join("run")
    }
    /// The dev connect-token key file.
    pub fn dev_token_key_path(&self) -> PathBuf {
        self.run_dir().join("dev").join("token.key")
    }
    /// The management socket.
    pub fn mgmt_socket(&self) -> PathBuf {
        vn_mgmt::server::default_socket_path(&self.world_dir)
    }
    /// True if the edge listens only on loopback.
    pub fn loopback_only(&self) -> bool {
        self.edge_bind.ip().is_loopback()
    }
    /// Worker count to run.
    pub fn worker_count(&self) -> u32 {
        if self.workers > 0 {
            return self.workers.min(64);
        }
        let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
        u32::try_from(cores.saturating_sub(2).max(2))
            .unwrap_or(2)
            .min(64)
    }
}

/// Parses a 16-hex-digit WorldId.
pub fn parse_world_id(s: &str) -> Result<WorldId, ConfigError> {
    if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ConfigError::Invalid(format!(
            "world.id must be 16 hex digits, got {s:?}"
        )));
    }
    let v =
        u64::from_str_radix(s, 16).map_err(|e| ConfigError::Invalid(format!("world.id: {e}")))?;
    if v == 0 {
        return Err(ConfigError::Invalid("world.id must be non-zero".to_owned()));
    }
    Ok(WorldId::new(v))
}

/// Reads `<world_dir>/world.toml`, if present.
pub fn read_world_file(world_dir: &Path) -> Result<Option<WorldFile>, ConfigError> {
    let path = world_dir.join("world.toml");
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(ConfigError::Io { path, source }),
    };
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::Invalid(format!(
            "{} is larger than {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(&path).map_err(|source| ConfigError::Io {
        path: path.clone(),
        source,
    })?;
    let f: WorldFile = toml::from_str(&text).map_err(|e| ConfigError::Parse {
        path: path.clone(),
        message: e.to_string(),
    })?;
    if f.format != CONFIG_FORMAT {
        return Err(ConfigError::Invalid(format!(
            "{}: unsupported config format {} (expected {CONFIG_FORMAT})",
            path.display(),
            f.format
        )));
    }
    Ok(Some(f))
}

/// Command-line overrides for [`resolve`].
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    /// `--profile`.
    pub profile: Option<Profile>,
    /// `--bind`.
    pub bind: Option<SocketAddr>,
    /// `--lan`.
    pub lan: bool,
    /// `--workers`.
    pub workers: Option<u32>,
    /// `--dev-tokens` (production, loopback only).
    pub dev_tokens: bool,
    /// `--single-process` / `--children` choice for dev (`None` = profile default).
    pub single_process: Option<bool>,
    /// `--roles` comma-separated role subset for a distributed host.
    pub roles: Vec<String>,
    /// `--join` CA host cluster address.
    pub join: Option<SocketAddr>,
    /// `--join-file` path to out-of-band join bundle (never argv secret).
    pub join_file: Option<PathBuf>,
    /// `--no-supervisor` standalone host mode (never for script roles or `ca`).
    pub no_supervisor: bool,
}

/// True for an address `--lan` may bind in one process: loopback, IPv4 private (RFC 1918) or link-local, IPv6
/// unique-local (fc00::/7) or link-local (fe80::/10). Unspecified and public addresses are not.
pub fn lan_address(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
        std::net::IpAddr::V6(v) => {
            let s = v.segments()[0];
            v.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

/// The WorldId of a dev world without `world.toml`: read from [`DEV_WORLD_FILE`], or chosen at random and written
/// there (exclusively, 0600, synced) on the first run, so the data directory stays this world's (T4code-11).
pub fn dev_world_id(world_dir: &Path) -> Result<WorldId, ConfigError> {
    let path = world_dir.join(DEV_WORLD_FILE);
    let io = |source| ConfigError::Io {
        path: path.clone(),
        source,
    };
    match std::fs::read_to_string(&path) {
        Ok(s) => parse_world_id(s.trim()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let id = loop {
                let v: u64 = rand::random();
                if v != 0 {
                    break v;
                }
            };
            std::fs::create_dir_all(world_dir).map_err(io)?;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            match o.open(&path) {
                Ok(mut f) => {
                    use std::io::Write;
                    writeln!(f, "{id:016x}").map_err(io)?;
                    f.sync_all().map_err(io)?;
                    Ok(WorldId::new(id))
                }
                // Another run created it first: use that one.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let s = std::fs::read_to_string(&path).map_err(io)?;
                    parse_world_id(s.trim())
                }
                Err(e) => Err(io(e)),
            }
        }
        Err(e) => Err(io(e)),
    }
}

/// Resolves the configuration of a run in `world_dir`. Without `world.toml` only the dev profile may start; it
/// uses the directory's dev world ([`dev_world_id`]: created on the first run, the same on every later run) with
/// the map defaults.
pub fn resolve(world_dir: &Path, o: &Overrides) -> Result<RunConfig, ConfigError> {
    let file = read_world_file(world_dir)?;
    let mut resources = file
        .as_ref()
        .map(|f| f.resources.clone())
        .unwrap_or_default();
    let identity = file
        .as_ref()
        .and_then(|f| f.identity.clone())
        .unwrap_or_default();
    let plugins = file.as_ref().map(|f| f.plugins.clone()).unwrap_or_default();
    plugins
        .check()
        .map_err(|e| ConfigError::Invalid(format!("[plugins]: {e}")))?;
    // R0-5: `[connection]` is checked here and travels with `[resources]` to every load (start and reload, every
    // child), where its resource rules apply (`crate::hooks::apply_connection`).
    if resources.connection.is_some() {
        return Err(ConfigError::Invalid(
            "[resources] has no `connection` key: the connection hook is configured in [connection]".to_owned(),
        ));
    }
    // `[resources.<r>] idem_keys` / `idem_horizon_h` (contracts P3 revision 4.4): ranges here, names at every load.
    resources.check_limits().map_err(ConfigError::Invalid)?;
    let connection = file
        .as_ref()
        .map(|f| f.connection.clone())
        .unwrap_or_default();
    let plugin_ids: Vec<String> = plugins.plugin.iter().map(|p| p.id.clone()).collect();
    connection
        .check(&plugin_ids)
        .map_err(ConfigError::Invalid)?;
    resources.connection = Some(connection);
    let front_bind = match file.as_ref().map(|f| f.front.bind.trim()) {
        None | Some("") => None,
        Some(b) => Some(
            b.parse::<SocketAddr>()
                .map_err(|e| ConfigError::Invalid(format!("front.bind {b:?}: {e}")))?,
        ),
    };
    let (world, name, file_profile, partitions, bind, map, workers) = match &file {
        Some(f) => (
            parse_world_id(&f.world.id)?,
            f.world.name.clone(),
            Some(f.world.profile),
            f.store.partitions,
            f.edge.bind.clone(),
            f.map.clone(),
            f.cluster.workers,
        ),
        None => {
            if o.profile != Some(Profile::Dev) {
                return Err(ConfigError::Invalid(format!(
                    "{} has no world.toml: run `vn world init` first (only --profile dev starts without one)",
                    world_dir.display()
                )));
            }
            (
                dev_world_id(world_dir)?,
                "dev".to_owned(),
                None,
                16,
                DEFAULT_EDGE_BIND.to_owned(),
                MapSpec::default(),
                0,
            )
        }
    };
    let profile = o.profile.or(file_profile).unwrap_or(Profile::Production);
    if !partitions.is_power_of_two() || !(4..=256).contains(&partitions) {
        return Err(ConfigError::Invalid(format!(
            "store.partitions must be a power of two from 4 to 256, got {partitions}"
        )));
    }
    let edge_bind: SocketAddr = match o.bind {
        Some(b) => b,
        None => bind
            .parse()
            .map_err(|e| ConfigError::Invalid(format!("edge.bind {bind:?}: {e}")))?,
    };
    if profile == Profile::Dev && !edge_bind.ip().is_loopback() && !o.lan {
        return Err(ConfigError::Invalid(format!(
            "the dev profile binds loopback only; {edge_bind} needs --lan (contracts §3.2)"
        )));
    }
    if let Some(f) = front_bind
        && profile == Profile::Dev
        && !f.ip().is_loopback()
        && !o.lan
    {
        return Err(ConfigError::Invalid(format!(
            "the dev profile binds loopback only; front.bind {f} needs --lan (contracts §3.2)"
        )));
    }
    if o.dev_tokens && profile == Profile::Production && !edge_bind.ip().is_loopback() {
        return Err(ConfigError::Invalid(
            "--dev-tokens needs a loopback edge bind (a world with dev tokens is never public)"
                .to_owned(),
        ));
    }
    let single_process = match (profile, o.single_process) {
        (Profile::Production, Some(true)) => {
            return Err(ConfigError::Invalid(
                "the production profile always runs children (ADR-0001 rev 4 §4 I5)".to_owned(),
            ));
        }
        (Profile::Production, _) => false,
        (Profile::Dev, s) => s.unwrap_or(true),
    };
    // W3secu-8 (interim until the chief-architect rules on `--lan`, contracts §3.2 / TD4): one process has no
    // sandbox barrier and runs no self-test, so `--lan` there may only bind a private, link-local or loopback
    // address (a LAN party), never an unspecified or public one; the child layout (`--children`) is the way to
    // listen beyond that.
    if single_process && o.lan {
        for (what, addr) in
            std::iter::once(("edge", edge_bind)).chain(front_bind.map(|f| ("front", f)))
        {
            if !lan_address(addr.ip()) {
                return Err(ConfigError::Invalid(format!(
                    "--lan in one process binds private (LAN) addresses only, not {what} {addr}: one process has \
                     no sandbox barrier; use --children to listen on {}",
                    addr.ip()
                )));
            }
        }
        tracing::warn!(edge = %edge_bind, front = ?front_bind, "--lan in one process: no sandbox barrier and no self-test protect this world; keep it on a trusted LAN");
    }
    let node = file.as_ref().map(|f| f.node.clone()).unwrap_or_default();
    let cluster_bind = match node.bind.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(b) => Some(
            b.parse::<SocketAddr>()
                .map_err(|e| ConfigError::Invalid(format!("node.bind {b:?}: {e}")))?,
        ),
    };
    let node_roles = if !o.roles.is_empty() {
        o.roles.clone()
    } else {
        node.roles.clone()
    };
    if o.no_supervisor {
        for r in &node_roles {
            if matches!(
                r.as_str(),
                "cell-worker" | "services" | "plugin-host" | "ca"
            ) {
                return Err(ConfigError::Invalid(format!(
                    "--no-supervisor is forbidden for role `{r}` (ADR-0014 §D2)"
                )));
            }
        }
    }
    Ok(RunConfig {
        world_dir: world_dir.to_path_buf(),
        world,
        name,
        profile,
        partitions: u16::try_from(partitions).unwrap_or(16),
        edge_bind,
        lan: o.lan,
        map,
        workers: o.workers.unwrap_or(workers),
        dev_tokens: profile == Profile::Dev || o.dev_tokens,
        single_process,
        resources,
        plugins,
        front_bind,
        identity,
        node,
        cluster_bind,
        join_addr: o.join,
        join_file: o.join_file.clone(),
        node_roles,
        no_supervisor: o.no_supervisor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORLD_TOML: &str = r#"
format = 1
[world]
id = "00000000deadbeef"
name = "demo"
profile = "dev"
created_unix_ms = 1
[store]
partitions = 16
[edge]
bind = "127.0.0.1:47000"
public = false
"#;

    #[test]
    fn reads_the_file_vn_world_init_writes() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("world.toml"), WORLD_TOML).unwrap();
        let c = resolve(d.path(), &Overrides::default()).unwrap();
        assert_eq!(c.world, WorldId::new(0xdead_beef));
        assert_eq!(c.profile, Profile::Dev);
        assert!(c.single_process && c.dev_tokens && c.loopback_only());
        assert_eq!(c.partitions, 16);
    }

    #[test]
    fn dev_refuses_public_binds_without_lan_and_production_needs_a_world() {
        let d = tempfile::tempdir().unwrap();
        assert!(resolve(d.path(), &Overrides::default()).is_err());
        let dev = Overrides {
            profile: Some(Profile::Dev),
            bind: Some("0.0.0.0:47000".parse().unwrap()),
            ..Overrides::default()
        };
        assert!(resolve(d.path(), &dev).is_err());
        // W3secu-8: `--lan` in one process (no sandbox, no self-test) binds private addresses only; the child
        // layout may listen on every interface.
        let lan = Overrides {
            lan: true,
            ..dev.clone()
        };
        assert!(resolve(d.path(), &lan).is_err(), "0.0.0.0 in one process");
        let lan_private = Overrides {
            lan: true,
            bind: Some("192.168.1.20:47000".parse().unwrap()),
            ..dev.clone()
        };
        assert!(resolve(d.path(), &lan_private).is_ok());
        let lan_public = Overrides {
            lan: true,
            bind: Some("203.0.113.9:47000".parse().unwrap()),
            ..dev.clone()
        };
        assert!(resolve(d.path(), &lan_public).is_err());
        let lan_children = Overrides {
            lan: true,
            single_process: Some(false),
            ..dev.clone()
        };
        assert!(resolve(d.path(), &lan_children).is_ok());
        assert!(super::lan_address("fd12::1".parse().unwrap()));
        assert!(super::lan_address("fe80::1".parse().unwrap()));
        assert!(!super::lan_address("2001:db8::1".parse().unwrap()));
        assert!(!super::lan_address("::".parse().unwrap()));
        std::fs::write(d.path().join("world.toml"), WORLD_TOML).unwrap();
        let p = Overrides {
            profile: Some(Profile::Production),
            single_process: Some(true),
            ..Overrides::default()
        };
        assert!(resolve(d.path(), &p).is_err());
        let p = Overrides {
            profile: Some(Profile::Production),
            dev_tokens: true,
            bind: Some("0.0.0.0:1".parse().unwrap()),
            ..Overrides::default()
        };
        assert!(resolve(d.path(), &p).is_err());
    }

    #[test]
    fn a_dev_world_without_world_toml_keeps_its_world_id_across_runs() {
        // T4code-11: every run used to pick a new WorldId and then refuse its own data directory.
        let d = tempfile::tempdir().unwrap();
        let dev = Overrides {
            profile: Some(Profile::Dev),
            ..Overrides::default()
        };
        let a = resolve(d.path(), &dev).unwrap().world;
        let b = resolve(d.path(), &dev).unwrap().world;
        assert_eq!(a, b);
        assert_ne!(a.get(), 0);
        // Another directory is another world.
        let e = tempfile::tempdir().unwrap();
        assert_ne!(resolve(e.path(), &dev).unwrap().world, a);
        // A corrupt id file is an error, never a silent new world.
        std::fs::write(d.path().join(DEV_WORLD_FILE), "nope").unwrap();
        assert!(resolve(d.path(), &dev).is_err());
    }

    #[test]
    fn world_ids_are_checked() {
        assert!(parse_world_id("0000000000000000").is_err());
        assert!(parse_world_id("xyz").is_err());
        assert_eq!(
            parse_world_id("0000000000000010").unwrap(),
            WorldId::new(16)
        );
    }
}
