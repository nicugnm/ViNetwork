// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn world init`: creates a world (ADR-0001 rev 4 §8 "`vn world init` creates the WorldId, the offline per-world
//! root CA, the secrets directory with one subdirectory per child kind, the data directory and a default config").
//!
//! Layout (directory names from ADR-0001 rev 4 §4 I5 and ADR-0008 §D1; file names marked [INVENTED] are this tool's):
//!
//! ```text
//! <world>/                     0700
//!   world.toml                 0600  default config, written last (its presence means "initialised") [INVENTED]
//!   root-ca.crt.pem            0644  public trust anchor of the world PKI, for operators and enrollment [INVENTED]
//!   data/                      0700  raft/ store/ privacy/ backups/ plugins/ (each 0700)
//!   secrets/                   0700  vn_ca::SecretsDir (strict): one 0700 subdirectory per child kind;
//!     ca/                            intermediate.key.pem 0600, intermediate.crt.pem, root.crt.pem (vn_ca::Ca)
//!   run/mgmt/                  0700  the management socket directory (vn_mgmt::default_socket_path)
//!   logs/                      0700  [INVENTED]
//!   offline/root-ca.key.pem    0600  dev profile only, by default: the root CA key (`vn doctor` warns until it moves)
//! ```
//!
//! The running world never reads the root key: `ca` signs with the intermediate in `secrets/ca/` (vn-ca). Nothing is
//! overwritten: an existing `world.toml`, `secrets/`, `data/` or `run/` refuses the command, and every file is created
//! with `O_EXCL`. Secrets never go into the config (contracts §5.7).
//!
//! **Root key placement (T4secu-13, T-35).** A production world has no default: `--root-key-out` must name a new file
//! outside the world directory (removable media, a vault mount) or `-` (stdout, printed once). Anything that later
//! reaches the world uid outside Landlock (the supervisor, a backup job) must not find the key that signs
//! intermediates. Only the dev profile keeps the old default `<world>/offline/root-ca.key.pem`, which `vn doctor`
//! reports.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vn_types::{UnixMillis, WorldId};
use zeroize::Zeroizing;

/// Config schema version written by this tool [INVENTED].
pub const CONFIG_FORMAT: u32 = 1;
/// Config file name inside the world directory [INVENTED].
pub const CONFIG_FILE: &str = "world.toml";
/// Public root certificate file name inside the world directory [INVENTED].
pub const ROOT_CERT_FILE: &str = "root-ca.crt.pem";
/// Default root-key location, relative to the world directory [INVENTED].
pub const DEFAULT_ROOT_KEY: [&str; 2] = ["offline", "root-ca.key.pem"];
/// Data subdirectories (ADR-0008 §D1; ADR-0001 rev 4 §4 I5 table: `data/backups/` belongs to `store`).
pub const DATA_DIRS: [&str; 5] = ["raft", "store", "privacy", "backups", "plugins"];
/// Store partitions by default (ADR-0008 §D5: default 16, a power of two from 4 to 256 [INVENTED there]).
pub const DEFAULT_PARTITIONS: u32 = 16;
/// Partition bounds (ADR-0008 §D5).
pub const PARTITIONS_RANGE: (u32, u32) = (4, 256);
/// Default edge bind: loopback, so a fresh world is not reachable from the network until the operator says so
/// [INVENTED port].
pub const DEFAULT_EDGE_BIND: &str = "127.0.0.1:47000";
/// Longest world name.
pub const MAX_NAME: usize = 64;

/// World profile (contracts §5.18 status `profile`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Developer world (loopback, relaxed store durability allowed by ADR-0008 §D2).
    Dev,
    /// Production world.
    Production,
}

impl Profile {
    /// Name as written in the config.
    pub const fn as_str(self) -> &'static str {
        match self {
            Profile::Dev => "dev",
            Profile::Production => "production",
        }
    }
}

/// Where the root CA key goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootKeyOut {
    /// `<world>/offline/root-ca.key.pem` (dev profile only; production refuses it).
    Default,
    /// A file that must not exist yet (created 0600). Production refuses a path inside the world directory.
    File(PathBuf),
    /// The PEM is returned to the caller (printed on stdout, e.g. piped into a vault); nothing on disk.
    Stdout,
}

/// `vn world init` options.
#[derive(Debug, Clone)]
pub struct InitOptions {
    /// World directory.
    pub world_dir: PathBuf,
    /// World name (lower-case letters, digits, '-' and '_').
    pub name: String,
    /// Store partitions.
    pub partitions: u32,
    /// Profile.
    pub profile: Profile,
    /// Root key destination.
    pub root_key: RootKeyOut,
    /// WorldId; `None` draws a random non-zero one (contracts §2.5 "u64 random").
    pub world_id: Option<WorldId>,
    /// Creation time.
    pub now: UnixMillis,
}

/// `world.toml` [INVENTED schema, format 1; vn-server owns the reader].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldConfig {
    /// Schema version.
    pub format: u32,
    /// `[world]`.
    pub world: WorldSection,
    /// `[store]`.
    pub store: StoreSection,
    /// `[edge]`.
    pub edge: EdgeSection,
}

/// `[world]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldSection {
    /// WorldId as 16 hex digits (the form `vn admin status` shows).
    pub id: String,
    /// Name.
    pub name: String,
    /// Profile.
    pub profile: Profile,
    /// Creation time (UTC ms).
    pub created_unix_ms: u64,
}

/// `[store]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSection {
    /// Store partitions, fixed at init (ADR-0008 §D5).
    pub partitions: u32,
}

/// `[edge]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeSection {
    /// UDP bind of the edge child.
    pub bind: String,
    /// Public world (TD4 isolation requirements apply).
    pub public: bool,
}

impl WorldConfig {
    /// Parses and validates a config.
    pub fn parse(text: &str) -> Result<WorldConfig, String> {
        let c: WorldConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        if c.format != CONFIG_FORMAT {
            return Err(format!("unsupported config format {}", c.format));
        }
        parse_world_id(&c.world.id).ok_or_else(|| "world.id must be 16 hex digits".to_owned())?;
        validate_name(&c.world.name)?;
        validate_partitions(c.store.partitions)?;
        c.edge
            .bind
            .parse::<std::net::SocketAddr>()
            .map_err(|e| format!("edge.bind: {e}"))?;
        Ok(c)
    }
}

/// What was created.
#[derive(Debug)]
pub struct InitReport {
    /// The new world.
    pub world: WorldId,
    /// World directory.
    pub world_dir: PathBuf,
    /// Config file.
    pub config: PathBuf,
    /// Public root certificate.
    pub root_cert: PathBuf,
    /// Root key file, if written to disk.
    pub root_key_file: Option<PathBuf>,
    /// Root key PEM when [`RootKeyOut::Stdout`] was asked for.
    pub root_key_pem: Option<Zeroizing<String>>,
}

/// Why `vn world init` failed.
#[derive(Debug)]
pub enum InitError {
    /// Bad option.
    Invalid(String),
    /// The directory already holds a world (or parts of one).
    AlreadyInitialised(PathBuf),
    /// A path exists with unsafe type, owner or mode.
    Insecure(PathBuf, &'static str),
    /// I/O on a path.
    Io(PathBuf, io::Error),
    /// Secrets directory rules (vn-ca).
    Secrets(vn_ca::SecretsError),
    /// PKI creation (vn-ca).
    Ca(vn_ca::CaError),
}

impl std::fmt::Display for InitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InitError::Invalid(m) => f.write_str(m),
            InitError::AlreadyInitialised(p) => write!(
                f,
                "{} already exists: this directory already holds a world (nothing was changed; pick a new directory)",
                p.display()
            ),
            InitError::Insecure(p, why) => write!(f, "{}: insecure: {why}", p.display()),
            InitError::Io(p, e) => write!(f, "{}: {e}", p.display()),
            InitError::Secrets(e) => write!(f, "secrets directory: {e}"),
            InitError::Ca(e) => write!(f, "world PKI: {e}"),
        }
    }
}

/// Validates a world name.
pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid world name {name:?}: 1-{MAX_NAME} of a-z, 0-9, '-', '_', starting with a letter or digit"
        ))
    }
}

/// Validates the partition count (ADR-0008 §D5).
pub fn validate_partitions(p: u32) -> Result<(), String> {
    let (lo, hi) = PARTITIONS_RANGE;
    if p.is_power_of_two() && (lo..=hi).contains(&p) {
        Ok(())
    } else {
        Err(format!(
            "--partitions must be a power of two from {lo} to {hi} (ADR-0008 §D5), got {p}"
        ))
    }
}

/// 16 lower-case hex digits.
pub fn world_id_hex(w: WorldId) -> String {
    format!("{:016x}", w.get())
}

/// Parses [`world_id_hex`] output.
pub fn parse_world_id(s: &str) -> Option<WorldId> {
    if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(s, 16).ok().map(WorldId::new)
}

/// A random non-zero WorldId from the OS generator.
fn random_world_id() -> WorldId {
    loop {
        let mut b = [0u8; 8];
        rand::fill(&mut b);
        let v = u64::from_le_bytes(b);
        if v != 0 {
            return WorldId::new(v);
        }
    }
}

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> InitError + '_ {
    move |e| InitError::Io(path.to_path_buf(), e)
}

/// Creates `dir` with mode 0700 (it must not exist), or checks an existing world root.
#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<(), InitError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(io_at(dir))?;
    // The umask may have removed bits but never adds any; set the mode explicitly anyway.
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_at(dir))?;
    let m = fs::symlink_metadata(dir).map_err(io_at(dir))?;
    if !m.file_type().is_dir() {
        return Err(InitError::Insecure(dir.to_path_buf(), "not a directory"));
    }
    if m.uid() != effective_uid() {
        return Err(InitError::Insecure(
            dir.to_path_buf(),
            "not owned by this user",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> Result<(), InitError> {
    // TODO(M2): Windows ACLs (contracts §5.7, as vn-ca's secrets directory).
    fs::create_dir(dir).map_err(io_at(dir))
}

/// The effective uid (owner of everything this process creates).
#[cfg(unix)]
fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Refuses to touch a directory that already holds (parts of) a world.
fn check_world_root(dir: &Path) -> Result<bool, InitError> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(InitError::Io(dir.to_path_buf(), e)),
        Ok(m) if !m.file_type().is_dir() => Err(InitError::Insecure(
            dir.to_path_buf(),
            "world directory is not a directory (or is a symlink)",
        )),
        Ok(_) => {
            for part in [CONFIG_FILE, "secrets", "data", "run", ROOT_CERT_FILE] {
                let p = dir.join(part);
                match fs::symlink_metadata(&p) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(InitError::Io(p, e)),
                    Ok(_) => return Err(InitError::AlreadyInitialised(p)),
                }
            }
            Ok(true)
        }
    }
}

/// Makes an existing world root private (owner only) after checking it.
#[cfg(unix)]
fn secure_existing_root(dir: &Path) -> Result<(), InitError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = fs::symlink_metadata(dir).map_err(io_at(dir))?;
    if m.uid() != effective_uid() {
        return Err(InitError::Insecure(
            dir.to_path_buf(),
            "world directory not owned by this user",
        ));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_at(dir))
}

#[cfg(not(unix))]
fn secure_existing_root(_dir: &Path) -> Result<(), InitError> {
    Ok(())
}

/// Writes a new file (never replaces one) with `mode` on Unix, fsynced.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), InitError> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        o.mode(mode);
        let mut f = o.open(path).map_err(io_at(path))?;
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(io_at(path))?;
        f.write_all(bytes).map_err(io_at(path))?;
        f.sync_all().map_err(io_at(path))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        let mut f = o.open(path).map_err(io_at(path))?;
        f.write_all(bytes).map_err(io_at(path))?;
        f.sync_all().map_err(io_at(path))?;
    }
    Ok(())
}

/// The default config text.
pub fn default_config(world: WorldId, opts: &InitOptions) -> Result<String, InitError> {
    let cfg = WorldConfig {
        format: CONFIG_FORMAT,
        world: WorldSection {
            id: world_id_hex(world),
            name: opts.name.clone(),
            profile: opts.profile,
            created_unix_ms: opts.now.get(),
        },
        store: StoreSection {
            partitions: opts.partitions,
        },
        edge: EdgeSection {
            bind: DEFAULT_EDGE_BIND.to_owned(),
            public: false,
        },
    };
    let body = toml::to_string(&cfg).map_err(|e| InitError::Invalid(format!("config: {e}")))?;
    Ok(format!(
        "# ViNetwork world configuration, written by `vn world init` (format {CONFIG_FORMAT}, [INVENTED] schema pending\n\
         # the vn-server config reader). Never put secrets here: they live in secrets/ (contracts §5.7).\n\n{body}"
    ))
}

/// `path` resolved through every existing ancestor (symlinks included) and made absolute; the missing tail is
/// appended lexically. `..` in the missing tail is refused (returns `None`).
fn resolve_prefix(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = abs.as_path();
    loop {
        if let Ok(c) = fs::canonicalize(cur) {
            let mut out = c;
            for t in tail.iter().rev() {
                out.push(t);
            }
            return Some(out);
        }
        match (cur.file_name(), cur.parent()) {
            (Some(name), Some(parent)) => {
                if name == ".." {
                    return None;
                }
                tail.push(name.to_os_string());
                cur = parent;
            }
            _ => return None,
        }
    }
}

/// Production root-key rule (T4secu-13): an explicit destination, never inside the world directory.
fn check_root_key_destination(opts: &InitOptions) -> Result<(), InitError> {
    if opts.profile != Profile::Production {
        return Ok(());
    }
    match &opts.root_key {
        RootKeyOut::Stdout => Ok(()),
        RootKeyOut::Default => Err(InitError::Invalid(
            "a production world needs --root-key-out: a new file outside the world directory (offline storage, \
             removable media) or - to print the key once on stdout. The root CA key signs intermediates; it must not \
             stay on the host the world runs on (T-35)"
                .to_owned(),
        )),
        RootKeyOut::File(p) => {
            let (Some(key), Some(world)) = (resolve_prefix(p), resolve_prefix(&opts.world_dir)) else {
                return Err(InitError::Invalid(format!(
                    "--root-key-out {}: cannot resolve the path",
                    p.display()
                )));
            };
            if key.starts_with(&world) {
                Err(InitError::Invalid(format!(
                    "--root-key-out {} is inside the world directory {}: a production world's root CA key must \
                     live outside it (T-35)",
                    p.display(),
                    opts.world_dir.display()
                )))
            } else {
                Ok(())
            }
        }
    }
}

/// `vn world init`.
pub fn init(opts: &InitOptions) -> Result<InitReport, InitError> {
    validate_name(&opts.name).map_err(InitError::Invalid)?;
    validate_partitions(opts.partitions).map_err(InitError::Invalid)?;
    check_root_key_destination(opts)?;
    let root = opts.world_dir.as_path();
    let key_file = match &opts.root_key {
        RootKeyOut::Default => Some(
            DEFAULT_ROOT_KEY
                .iter()
                .fold(root.to_path_buf(), |p, s| p.join(s)),
        ),
        RootKeyOut::File(p) => Some(p.clone()),
        RootKeyOut::Stdout => None,
    };
    if let Some(k) = &key_file
        && fs::symlink_metadata(k).is_ok()
    {
        return Err(InitError::AlreadyInitialised(k.clone()));
    }
    if check_world_root(root)? {
        secure_existing_root(root)?;
    } else {
        create_private_dir(root)?;
    }
    let world = opts.world_id.unwrap_or_else(random_world_id);

    // Data directory (ADR-0008 §D1: 0700, world uid).
    let data = root.join("data");
    create_private_dir(&data)?;
    for d in DATA_DIRS {
        create_private_dir(&data.join(d))?;
    }

    // Secrets directory with one subdirectory per child kind (vn-ca enforces the modes and ownership).
    #[cfg(unix)]
    let enforcement = vn_ca::Enforcement::Strict;
    #[cfg(not(unix))]
    let enforcement = vn_ca::Enforcement::DevUnchecked;
    let secrets = vn_ca::SecretsDir::open_or_create(root.join("secrets"), enforcement)
        .map_err(InitError::Secrets)?;
    for child in vn_ca::secrets::KNOWN_CHILDREN {
        secrets.child(child).map_err(InitError::Secrets)?;
    }

    // World PKI: the intermediate goes into secrets/ca/, the root key leaves.
    let root_ca = vn_ca::Ca::init_world(world, &secrets, opts.now).map_err(InitError::Ca)?;
    let key_pem = root_ca.key_pem();
    let mut root_key_pem = None;
    if let Some(k) = &key_file {
        if opts.root_key == RootKeyOut::Default
            && let Some(parent) = k.parent()
        {
            create_private_dir(parent)?;
        }
        write_new(k, key_pem.as_bytes(), 0o600)?;
    } else {
        root_key_pem = Some(key_pem);
    }
    let root_cert = root.join(ROOT_CERT_FILE);
    write_new(&root_cert, root_ca.certificate_pem().as_bytes(), 0o644)?;

    // Runtime directories: the management socket directory vn-mgmt expects (0700) and logs.
    let run = root.join("run");
    create_private_dir(&run)?;
    create_private_dir(&run.join("mgmt"))?;
    create_private_dir(&root.join("logs"))?;

    // The config last: its presence marks a complete world.
    let config = root.join(CONFIG_FILE);
    write_new(&config, default_config(world, opts)?.as_bytes(), 0o600)?;

    Ok(InitReport {
        world,
        world_dir: root.to_path_buf(),
        config,
        root_cert,
        root_key_file: key_file,
        root_key_pem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(dir: &Path) -> InitOptions {
        InitOptions {
            world_dir: dir.to_path_buf(),
            name: "test-world".into(),
            partitions: DEFAULT_PARTITIONS,
            profile: Profile::Dev,
            root_key: RootKeyOut::Default,
            world_id: Some(WorldId::new(0x0123_4567_89ab_cdef)),
            now: UnixMillis::new(1_900_000_000_000),
        }
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn names_partitions_and_ids() {
        assert!(validate_name("my-world_2").is_ok());
        for bad in [
            "",
            "-x",
            "UPPER",
            "a b",
            "x/y",
            "..",
            &"a".repeat(MAX_NAME + 1),
        ] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
        for ok in [4, 8, 16, 256] {
            assert!(validate_partitions(ok).is_ok());
        }
        for bad in [0, 2, 3, 12, 512] {
            assert!(validate_partitions(bad).is_err(), "{bad}");
        }
        let w = WorldId::new(0xab);
        assert_eq!(world_id_hex(w), "00000000000000ab");
        assert_eq!(parse_world_id("00000000000000ab"), Some(w));
        assert_eq!(parse_world_id("ab"), None);
        assert_eq!(parse_world_id("zz000000000000ab"), None);
        assert_ne!(random_world_id().get(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn init_creates_the_layout_with_private_modes_and_a_loadable_ca() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("w");
        let r = init(&opts(&dir)).unwrap();
        assert_eq!(r.world, WorldId::new(0x0123_4567_89ab_cdef));
        assert_eq!(mode(&dir), 0o700);
        for d in ["data", "secrets", "run", "run/mgmt", "logs", "offline"] {
            assert_eq!(mode(&dir.join(d)), 0o700, "{d}");
        }
        for d in DATA_DIRS {
            assert_eq!(mode(&dir.join("data").join(d)), 0o700, "data/{d}");
        }
        for c in vn_ca::secrets::KNOWN_CHILDREN {
            assert_eq!(mode(&dir.join("secrets").join(c)), 0o700, "secrets/{c}");
        }
        assert_eq!(mode(&dir.join("secrets/ca/intermediate.key.pem")), 0o600);
        assert_eq!(mode(&dir.join(CONFIG_FILE)), 0o600);
        assert_eq!(mode(&dir.join(ROOT_CERT_FILE)), 0o644);
        let key = r.root_key_file.clone().unwrap();
        assert_eq!(key, dir.join("offline/root-ca.key.pem"));
        assert_eq!(mode(&key), 0o600);
        let key_text = fs::read_to_string(&key).unwrap();
        assert!(key_text.contains("PRIVATE KEY"));
        // The root key never lands in the secrets directory or the config.
        for f in [
            "secrets/ca/intermediate.key.pem",
            "secrets/ca/intermediate.crt.pem",
            CONFIG_FILE,
        ] {
            assert!(
                !fs::read_to_string(dir.join(f))
                    .unwrap()
                    .contains(key_text.trim()),
                "{f}"
            );
        }
        // The config round-trips and names the world.
        let cfg = WorldConfig::parse(&fs::read_to_string(dir.join(CONFIG_FILE)).unwrap()).unwrap();
        assert_eq!(cfg.world.id, "0123456789abcdef");
        assert_eq!(cfg.world.name, "test-world");
        assert_eq!(cfg.world.profile, Profile::Dev);
        assert_eq!(cfg.store.partitions, 16);
        assert!(!cfg.edge.public);
        // The ca child can start from what init wrote.
        let secrets =
            vn_ca::SecretsDir::open_or_create(dir.join("secrets"), vn_ca::Enforcement::Strict)
                .unwrap();
        let inter = vn_ca::IntermediateCa::load(r.world, &secrets.child("ca").unwrap()).unwrap();
        assert_eq!(inter.world(), r.world);
    }

    #[cfg(unix)]
    #[test]
    fn init_refuses_an_existing_world_and_changes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("w");
        init(&opts(&dir)).unwrap();
        let before = fs::read(dir.join(CONFIG_FILE)).unwrap();
        let mut o = opts(&dir);
        o.root_key = RootKeyOut::Stdout;
        assert!(matches!(init(&o), Err(InitError::AlreadyInitialised(_))));
        assert_eq!(fs::read(dir.join(CONFIG_FILE)).unwrap(), before);
        // A pre-existing key file is never overwritten either.
        let other = tmp.path().join("w2");
        let key = tmp.path().join("k.pem");
        fs::write(&key, b"keep").unwrap();
        let mut o = opts(&other);
        o.root_key = RootKeyOut::File(key.clone());
        assert!(matches!(init(&o), Err(InitError::AlreadyInitialised(_))));
        assert_eq!(fs::read(&key).unwrap(), b"keep");
        assert!(!other.exists());
    }

    #[cfg(unix)]
    #[test]
    fn init_into_an_empty_existing_dir_with_stdout_key() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("w");
        fs::create_dir(&dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut o = opts(&dir);
        o.root_key = RootKeyOut::Stdout;
        o.world_id = None;
        o.profile = Profile::Production;
        o.partitions = 64;
        let r = init(&o).unwrap();
        assert_ne!(r.world.get(), 0);
        assert!(r.root_key_file.is_none());
        assert!(r.root_key_pem.as_ref().unwrap().contains("PRIVATE KEY"));
        assert!(!dir.join("offline").exists());
        assert_eq!(mode(&dir), 0o700, "an existing world dir is made private");
        let cfg = WorldConfig::parse(&fs::read_to_string(dir.join(CONFIG_FILE)).unwrap()).unwrap();
        assert_eq!(cfg.world.profile, Profile::Production);
        assert_eq!(cfg.store.partitions, 64);
        assert_eq!(parse_world_id(&cfg.world.id), Some(r.world));
    }

    /// T4secu-13: a production world never gets its root CA key inside the world directory, however the path is
    /// spelled; dev worlds keep the old default.
    #[cfg(unix)]
    #[test]
    fn production_worlds_keep_the_root_key_out_of_the_world_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("w");
        let mut o = opts(&dir);
        o.profile = Profile::Production;
        // No destination: refused (the old default was <world>/offline/root-ca.key.pem).
        o.root_key = RootKeyOut::Default;
        assert!(matches!(init(&o), Err(InitError::Invalid(m)) if m.contains("--root-key-out")));
        // Inside, directly, through `..`, or through a symlink into the world directory: refused.
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(tmp.path().join("media")).unwrap();
        std::os::unix::fs::symlink(&dir, tmp.path().join("alias")).unwrap();
        for inside in [
            dir.join("offline").join("root-ca.key.pem"),
            dir.join("root.pem"),
            tmp.path()
                .join("media")
                .join("..")
                .join("w")
                .join("root.pem"),
            tmp.path().join("alias").join("root.pem"),
        ] {
            o.root_key = RootKeyOut::File(inside.clone());
            assert!(
                matches!(init(&o), Err(InitError::Invalid(_))),
                "{} must be refused",
                inside.display()
            );
            assert!(!inside.exists(), "{}", inside.display());
        }
        assert!(
            !dir.join(CONFIG_FILE).exists(),
            "a refused init writes nothing"
        );
        // Outside: accepted, and nothing private is left in the world directory.
        let key = tmp.path().join("media").join("root.pem");
        o.root_key = RootKeyOut::File(key.clone());
        let r = init(&o).unwrap();
        assert_eq!(r.root_key_file.as_deref(), Some(key.as_path()));
        assert!(fs::read_to_string(&key).unwrap().contains("PRIVATE KEY"));
        assert!(!dir.join("offline").exists());
        // Dev worlds still default to <world>/offline/.
        let dev = tmp.path().join("d");
        let r = init(&opts(&dev)).unwrap();
        assert_eq!(
            r.root_key_file,
            Some(dev.join("offline").join("root-ca.key.pem"))
        );
    }

    #[test]
    fn bad_options_create_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("w");
        let mut o = opts(&dir);
        o.partitions = 3;
        assert!(matches!(init(&o), Err(InitError::Invalid(_))));
        let mut o = opts(&dir);
        o.name = "Bad Name".into();
        assert!(matches!(init(&o), Err(InitError::Invalid(_))));
        assert!(!dir.exists());
    }

    #[test]
    fn config_parser_refuses_bad_values() {
        let w = WorldId::new(1);
        let o = opts(Path::new("/nonexistent"));
        let good = default_config(w, &o).unwrap();
        assert!(WorldConfig::parse(&good).is_ok());
        for (from, to) in [
            ("format = 1", "format = 2"),
            ("partitions = 16", "partitions = 17"),
            ("id = \"0000000000000001\"", "id = \"1\""),
            ("bind = \"127.0.0.1:47000\"", "bind = \"nowhere\""),
            ("public = false", "public = false\nextra = 1"),
        ] {
            let bad = good.replace(from, to);
            assert_ne!(bad, good, "{from}");
            assert!(WorldConfig::parse(&bad).is_err(), "{to}");
        }
    }
}
