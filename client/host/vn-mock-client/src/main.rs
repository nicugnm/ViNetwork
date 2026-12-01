// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-mock-client: the headless ViNetwork client
//!
//! Loads a Game Adapter shared library at run time (default: `vn-adapter-mock` next to this executable), creates the
//! client core through its C ABI (`abi/vn_client_core.h`, the same entry points a C++ host uses), connects to a
//! server and runs a mock-world scenario frame by frame, pumping the core inside the adapter's frame callback
//! (ADR-0005 sec. 5).
//!
//! ```text
//! vn-mock-client --dev-server --scenario circle --frames 600            # in-process dev-server double
//! vn-mock-client --token-file join.token --session 17 --scenario wander  # a token from a server's /join
//! vn-mock-client --dev-server --script-dir my-resource --frames 300      # + a client resource from a directory
//! ```
//!
//! Client scripting (`vn_core_scripts_enable`, core ABI 1.2; the dev-origins flag is 1.3): with
//! `--dev-server --script-dir <dir>` the double lists each directory as a resource (named by its `vn-resource.toml`),
//! serves its files from a loopback HTTPS assets double under a manifest signed with a fresh key, and sends each
//! resource a `greeting` event; the client downloads, verifies and runs them. Against another server pass its
//! manifest keys (`--manifest-key`) and, for an origin with its own CA, that CA (`--assets-ca`). A private (loopback
//! or LAN) assets origin is used only in the dev/loopback modes (`--dev-server`, `--server` with a dev token key),
//! where this host sets `VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS`; with `--token-file` assets come from
//! public addresses only (W3secu-2).
//!
//! The session runs over vn-net (netcode 1.03 handshake from a 2,048-byte connect token, ChaCha20-Poly1305). Until
//! `vn-server run` serves clients and `auth`'s `/join` hands out tokens (wave-2 hand-off), `--dev-server` starts the
//! client crate's test double of the server side on 127.0.0.1, mints a loopback token for it and connects;
//! `--token-file` takes a token obtained elsewhere (raw 2,048 bytes or 4,096 hex digits).
//! contracts §4.1 lists `vn-mock-client` under `client/host`; ADR-0001 rev 4 §1 sketches it in C++23. This wave keeps
//! the Rust binary the scaffold created and adds the C++ `vn::host` + `vn_host_smoke` next to it (client/host/cpp).
#![allow(unsafe_code)] // loading the adapter and calling both C ABIs; every block carries a SAFETY comment.

use std::ffi::c_void;
use std::mem::size_of;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::Parser;
use vn_client_core::abi::*;
use vn_client_core::devassets::{AssetsDouble, DevResource, ManifestSigner};
use vn_client_core::devserver::{DEV_WORLD_ID, DevScripts, DevServerConfig, UdpDevServer};
use vn_client_core::ffi::*;
use vn_client_core::scriptwire::{ResourceList, ScriptEvent};
use vn_runtime_core::schema::{Direction, EventSchema, Field, FieldType, RecordSchema};
use vn_runtime_core::value::Value;

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Headless ViNetwork client over the mock Game Adapter"
)]
struct Args {
    /// Adapter shared library (default: the vn_adapter_mock library next to this executable).
    #[arg(long)]
    adapter: Option<PathBuf>,
    /// Connect token file (raw 2,048 bytes, or 4,096 hex digits); the server addresses are inside the token.
    #[arg(long, conflicts_with = "dev_server")]
    token_file: Option<PathBuf>,
    /// SessionId `/join` returned with the token (reported in the connected event; 0 if unknown).
    #[arg(long, default_value_t = 0)]
    session: u64,
    /// Start the in-process dev-server double on 127.0.0.1 and connect to it.
    #[arg(long)]
    dev_server: bool,
    /// A running server's loopback address (e.g. `vn-server run --profile dev`); with --token-key-file the client
    /// mints its own loopback dev token (dev worlds only: `vn_net::DevTokenMint`).
    #[arg(long, conflicts_with_all = ["dev_server", "token_file"], requires = "token_key_file")]
    server: Option<std::net::SocketAddr>,
    /// The server's dev connect-token key file (64 hex digits; `vn-server` writes `<world>/run/dev/token.key`).
    #[arg(long, requires = "server")]
    token_key_file: Option<PathBuf>,
    /// World id for the dev token's user data (`vn-server` prints it as `--world-id`).
    #[arg(long, default_value_t = 0)]
    world_id: u64,
    /// Dev-server NPC count.
    #[arg(long, default_value_t = 4)]
    npcs: u32,
    /// Mock scenario for the local player: idle | line | circle | wander.
    #[arg(long, default_value = "circle")]
    scenario: String,
    /// Scripted local-player speed (m/s).
    #[arg(long, default_value_t = 3.0)]
    speed: f32,
    /// Drive the local player from a vn-mockworld scenario on the built-in synthetic map instead of `--scenario`:
    /// walk | drive | fly | crowd-gather | mixed.
    #[arg(long)]
    world: Option<String>,
    /// Adapter seed (deterministic mock world).
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Frames to run.
    #[arg(long, default_value_t = 600)]
    frames: u64,
    /// Frame rate (Hz).
    #[arg(long, default_value_t = 60)]
    fps: u32,
    /// Do not sleep between frames (the server still runs on wall-clock time).
    #[arg(long)]
    fast: bool,
    /// Exit non-zero unless the session reached IN_SESSION with at least this many remote entities.
    #[arg(long)]
    expect_remote: Option<u32>,
    /// Print every core event.
    #[arg(long)]
    verbose: bool,
    /// With --dev-server: serve this resource directory to the client (repeatable; see the crate docs).
    #[arg(long = "script-dir", requires = "dev_server")]
    script_dirs: Vec<PathBuf>,
    /// Ed25519 public key (64 hex digits) trusted to sign the server's asset manifests; enables client scripting
    /// (repeatable).
    #[arg(long = "manifest-key")]
    manifest_keys: Vec<String>,
    /// PEM trust anchors of the server's assets origin (default: the web PKI roots).
    #[arg(long)]
    assets_ca: Option<PathBuf>,
    /// Local asset cache directory for client scripting.
    #[arg(long)]
    script_cache: Option<PathBuf>,
    /// Exit non-zero unless at least this many client resources were running at the end and each one's server
    /// events reached it.
    #[arg(long)]
    expect_scripts: Option<u64>,
    /// Run a client script command at a frame: `FRAME:NAME [ARGS...]`, e.g. `--script-command "300:say hello"` types
    /// `/say hello` at frame 300 (repeatable; needs client scripting).
    #[arg(long = "script-command")]
    script_commands: Vec<String>,
    /// Exit non-zero unless at least this many server script events reached the client's resources (`events_delivered`).
    #[arg(long)]
    expect_script_events: Option<u64>,
}

/// One `--script-command`.
struct ScriptCommand {
    frame: u64,
    name: String,
    args: Vec<String>,
}

fn parse_script_command(s: &str) -> Result<ScriptCommand> {
    let (frame, rest) = s
        .split_once(':')
        .context("--script-command is FRAME:NAME [ARGS...]")?;
    let frame: u64 = frame
        .trim()
        .parse()
        .context("--script-command: FRAME is a frame number")?;
    let mut words = rest.split_whitespace().map(str::to_owned);
    let name = words
        .next()
        .context("--script-command: a command name after FRAME:")?;
    Ok(ScriptCommand {
        frame,
        name: name.trim_start_matches('/').to_owned(),
        args: words.collect(),
    })
}

/// Client scripting the host enables on the core.
struct ScriptSetup {
    keys: Vec<[u8; 32]>,
    roots_pem: Vec<u8>,
    world_id: u64,
    /// `vn_core_scripts_config.flags` ([`scripts_flags`]).
    flags: u32,
    /// The greetings the dev-server double sends (one per served resource).
    greetings: u64,
    /// Resources whose net events the host declares (the `--script-dir` ones).
    served: Vec<vn_types::ResourceId>,
}

/// `vn_core_scripts_config.flags` for this run (W3secu-2). The host's dev flag
/// (`VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS`: a dev world may serve assets from a loopback or private origin)
/// only in the dev/loopback modes, where the world is the developer's own: `--dev-server` (the in-process double on
/// 127.0.0.1) and `--server` with a dev connect-token key (loopback only, `mint_dev_token`). Never with
/// `--token-file`: a token from some server's `/join` says nothing the client can trust about that world, and
/// `--assets-ca` alone does not make a host a development host.
fn scripts_flags(args: &Args) -> u32 {
    if args.dev_server || (args.server.is_some() && args.token_key_file.is_some()) {
        VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS
    } else {
        0
    }
}

/// The net events of a `--script-dir` resource [INVENTED test protocol of the dev-server double]: `greeting
/// {text: string}` from the server, `ping {n: 0..1000}` back. Declared by the host until the IDL ships each resource's
/// compiled schemas (TODO(M2-idl)).
fn dev_events() -> Result<Vec<EventSchema>> {
    let greeting = EventSchema::new(
        "greeting",
        Direction::SimToClient,
        10,
        10,
        1024,
        RecordSchema::new(
            "Greeting",
            vec![Field::new("text", FieldType::String { max_len: 256 })],
        ),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let ping = EventSchema::new(
        "ping",
        Direction::ClientToSim,
        10,
        10,
        64,
        RecordSchema::new(
            "Ping",
            vec![Field::new("n", FieldType::Int { min: 0, max: 1000 })],
        ),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(vec![greeting, ping])
}

fn parse_key(hex: &str) -> Result<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("--manifest-key: an Ed25519 public key is 64 hex digits");
    }
    let mut key = [0u8; 32];
    for (i, k) in key.iter_mut().enumerate() {
        *k = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).context("hex")?;
    }
    Ok(key)
}

/// Sign and publish the `--script-dir` resources: the assets double, the resource list and the greetings.
fn dev_scripts(dirs: &[PathBuf]) -> Result<(AssetsDouble, DevScripts, [u8; 32])> {
    let signer = ManifestSigner::from_seed(rand::random());
    let assets = AssetsDouble::spawn().context("starting the HTTPS assets double")?;
    let mut list = ResourceList {
        origin: assets.origin(),
        resources: Vec::new(),
    };
    let mut greet = Vec::new();
    for dir in dirs {
        let res = DevResource::from_dir(dir)
            .map_err(|e| anyhow::anyhow!("--script-dir {}: {e}", dir.display()))?;
        let signed = signer
            .sign(&res)
            .map_err(|e| anyhow::anyhow!("--script-dir {}: {e}", dir.display()))?;
        assets.publish(&signed);
        list.resources.push(signed.entry(&[]));
        greet.push(ScriptEvent {
            resource: res.name.clone(),
            event: "greeting".into(),
            payload: Value::record([("text", Value::str("hello from the dev server"))]),
        });
        eprintln!(
            "vn-mock-client: serving resource {} ({} files) from {}",
            res.name,
            res.files.len(),
            assets.origin()
        );
    }
    Ok((
        assets,
        DevScripts {
            list: Some(list),
            greet,
        },
        signer.public_key(),
    ))
}

/// State the frame callback touches. Reached only through a raw pointer (see `main`), so the callback's `&mut`
/// never aliases another live reference.
struct HostState {
    core: *mut vn_core,
    last_status: vn_status,
    last_out: vn_core_pump_out,
    pumps: u64,
    pump_errors: u64,
}

unsafe extern "C" fn on_frame(user: *mut c_void, frame: *const vn_adapter_frame) {
    // Never unwind into the adapter: a panic here would abort anyway (extern "C"), but contain it explicitly.
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: `user` is the HostState registered in `main`; no other reference to it is live during a step.
        let h = unsafe { &mut *user.cast::<HostState>() };
        // SAFETY: the adapter passes a valid frame for the duration of the callback.
        let f = unsafe { &*frame };
        let input = vn_core_pump_in {
            struct_size: size_of::<vn_core_pump_in>() as u32,
            frame_flags: f.flags,
            frame_index: f.frame_index,
            time_us: f.time_us,
            dt_us: f.dt_us,
            reserved: 0,
        };
        let mut out = vn_core_pump_out {
            struct_size: size_of::<vn_core_pump_out>() as u32,
            ..Default::default()
        };
        // SAFETY: live core; valid in/out structs; we are inside the adapter's safe point (ADR-0005 sec. 5).
        h.last_status = unsafe { vn_core_pump(h.core, &raw const input, &raw mut out) };
        h.last_out = out;
        h.pumps += 1;
        if h.last_status != VN_OK {
            h.pump_errors += 1;
        }
    });
}

unsafe extern "C" fn on_log(_user: *mut c_void, level: u32, message: vn_str) {
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: the message is borrowed for this call (header contract).
        let text = unsafe { message.as_str() }.unwrap_or("<non-UTF-8 log message>");
        let tag = match level {
            VN_LOG_ERROR => "error",
            VN_LOG_WARN => "warn",
            VN_LOG_INFO => "info",
            _ => "debug",
        };
        eprintln!("[{tag}] {text}");
    });
}

fn last_error() -> String {
    let mut buf = vec![0u8; 512];
    let mut len = 0usize;
    // SAFETY: valid 512-byte buffer and length slot.
    let s = unsafe { vn_core_last_error(buf.as_mut_ptr().cast(), buf.len(), &raw mut len) };
    if s != VN_OK {
        return String::new();
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(buf.get(..end).unwrap_or(&[])).into_owned()
}

fn status(s: vn_status) -> &'static str {
    status_name(s)
}

fn default_adapter() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("current_exe")?;
    let dir = exe.parent().context("executable has no directory")?;
    let name = format!(
        "{}vn_adapter_mock{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    // cargo puts binaries in target/<profile>/ and cdylibs there too; tests run from target/<profile>/deps/; with
    // cargo's build-dir layout a dependency's cdylib stays in target/<profile>/build/<pkg>/<hash>/out/.
    for cand in [
        dir.join(&name),
        dir.join("deps").join(&name),
        dir.join("..").join(&name),
    ] {
        if cand.exists() {
            return Ok(cand);
        }
    }
    if let Some(p) = newest_build_out(dir, "vn-adapter-mock", &name) {
        return Ok(p);
    }
    bail!(
        "{name} not found next to {}; build it with `cargo build -p vn-adapter-mock` or pass --adapter",
        exe.display()
    )
}

/// The newest `<dir>/build/<package>/<hash>/out/<file>` (cargo's build-dir layout keeps dependency cdylibs there).
fn newest_build_out(dir: &std::path::Path, package: &str, file: &str) -> Option<PathBuf> {
    let rd = std::fs::read_dir(dir.join("build").join(package)).ok()?;
    rd.filter_map(Result::ok)
        .map(|e| e.path().join("out").join(file))
        .filter_map(|p| {
            let t = std::fs::metadata(&p).and_then(|m| m.modified()).ok()?;
            Some((t, p))
        })
        .max()
        .map(|(_, p)| p)
}

fn event_name(kind: u32) -> &'static str {
    match kind {
        VN_CORE_EVENT_CONNECTED => "connected",
        VN_CORE_EVENT_DISCONNECTED => "disconnected",
        VN_CORE_EVENT_ENTITY_SPAWNED => "entity_spawned",
        VN_CORE_EVENT_ENTITY_DESPAWNED => "entity_despawned",
        VN_CORE_EVENT_OWNERSHIP_GRANTED => "ownership_granted",
        VN_CORE_EVENT_OWNERSHIP_REVOKED => "ownership_revoked",
        VN_CORE_EVENT_CORRECTED => "corrected",
        VN_CORE_EVENT_ENTITY_LOST => "entity_lost",
        _ => "unknown",
    }
}

/// A connect token from a file: raw 2,048 bytes, or 4,096 hex digits (whitespace ignored).
/// A loopback dev token for `session` at `addr`, sealed with the server's dev key (dev worlds only).
fn mint_dev_token(
    addr: std::net::SocketAddr,
    key_file: &std::path::Path,
    world: u64,
    session: u64,
) -> Result<(Vec<u8>, u64, String)> {
    if !addr.ip().is_loopback() {
        bail!("dev tokens are loopback-only (vn_net::DevTokenMint)");
    }
    if world == 0 {
        bail!("--world-id is required with --token-key-file (vn-server prints it)");
    }
    let text = std::fs::read_to_string(key_file)
        .with_context(|| format!("reading {}", key_file.display()))?;
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!(
            "{}: a connect-token key is 64 hex digits",
            key_file.display()
        );
    }
    let mut key = [0u8; 32];
    for (i, k) in key.iter_mut().enumerate() {
        *k = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).context("hex")?;
    }
    let session = if session == 0 {
        // A session id from the clock (dev only; two clients in the same millisecond would collide).
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| u64::try_from(d.as_millis()).unwrap_or(1))
    } else {
        session
    };
    let id = vn_types::SessionId::new(session).map_err(|e| anyhow::anyhow!("session id: {e}"))?;
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mint = vn_net::DevTokenMint::new(
        vn_net::crypto::Key::from_bytes(key),
        vn_types::WorldId::new(world),
    );
    let token = mint
        .mint(id, &[addr], unix, &mut rand::rng())
        .map_err(|e| anyhow::anyhow!("minting: {e}"))?;
    Ok((token.to_vec(), session, addr.to_string()))
}

fn read_token(path: &std::path::Path) -> Result<Vec<u8>> {
    let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if raw.len() == VN_CORE_CONNECT_TOKEN_BYTES {
        return Ok(raw);
    }
    let hex: Vec<u8> = raw
        .into_iter()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if hex.len() != VN_CORE_CONNECT_TOKEN_BYTES * 2 {
        bail!(
            "{}: expected {VN_CORE_CONNECT_TOKEN_BYTES} raw bytes or {} hex digits",
            path.display(),
            VN_CORE_CONNECT_TOKEN_BYTES * 2
        );
    }
    let nib = |c: u8| -> Result<u8> {
        Ok(match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => bail!("{}: not hex", path.display()),
        })
    };
    hex.chunks(2)
        .map(|p| match p {
            [h, l] => Ok((nib(*h)? << 4) | nib(*l)?),
            _ => bail!("odd hex length"),
        })
        .collect()
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.fps == 0 || args.fps > 1000 {
        bail!("--fps must be 1..=1000");
    }
    let mut commands: Vec<ScriptCommand> = args
        .script_commands
        .iter()
        .map(|c| parse_script_command(c))
        .collect::<Result<_>>()?;
    commands.sort_by_key(|c| c.frame);
    let mut commands = std::collections::VecDeque::from(commands);
    let adapter_path = match &args.adapter {
        Some(p) => p.clone(),
        None => default_adapter()?,
    };
    let (assets, dev_scripts, dev_key) = if args.script_dirs.is_empty() {
        (None, DevScripts::default(), None)
    } else {
        let (a, d, k) = dev_scripts(&args.script_dirs)?;
        (Some(a), d, Some(k))
    };
    let scripts = if dev_key.is_some() || !args.manifest_keys.is_empty() {
        let mut keys = args
            .manifest_keys
            .iter()
            .map(|k| parse_key(k))
            .collect::<Result<Vec<_>>>()?;
        keys.extend(dev_key);
        let mut roots_pem = match &args.assets_ca {
            Some(p) => std::fs::read(p).with_context(|| format!("reading {}", p.display()))?,
            None => Vec::new(),
        };
        if let Some(a) = &assets {
            roots_pem.extend_from_slice(&a.ca_pem());
        }
        let world_id = if args.dev_server {
            DEV_WORLD_ID
        } else {
            args.world_id
        };
        if world_id == 0 {
            bail!("--world-id is required with --manifest-key (consent records are per world)");
        }
        Some(ScriptSetup {
            keys,
            roots_pem,
            world_id,
            flags: scripts_flags(&args),
            greetings: dev_scripts.greet.len() as u64,
            served: dev_scripts
                .greet
                .iter()
                .map(|g| g.resource.clone())
                .collect(),
        })
    } else {
        None
    };
    let server = if args.dev_server {
        Some(
            UdpDevServer::spawn(DevServerConfig {
                npcs: args.npcs,
                scripts: dev_scripts,
                ..DevServerConfig::default()
            })
            .context("starting the dev-server double")?,
        )
    } else {
        None
    };
    let minted = match (&args.server, &args.token_key_file) {
        (Some(addr), Some(key_file)) => Some(mint_dev_token(
            *addr,
            key_file,
            args.world_id,
            args.session,
        )?),
        _ => None,
    };
    let (token, session, address) = match (&args.token_file, &server) {
        _ if minted.is_some() => {
            let (t, session, addr) = minted.context("dev token")?;
            (t, session, addr)
        }
        (Some(path), _) => {
            let token = read_token(path)?;
            let t = vn_proto::netcode::ConnectToken::decode(&token)
                .with_context(|| format!("{}: not a connect token", path.display()))?;
            let first = t
                .server_addresses
                .as_slice()
                .first()
                .map_or_else(|| "?".to_owned(), ToString::to_string);
            (token, args.session, first)
        }
        (None, Some(s)) => {
            let (t, session) = s.mint_token().context("minting a dev token")?;
            (t.to_vec(), session, s.addr().to_string())
        }
        (None, None) => bail!(
            "pass --token-file <file>, --server <addr> --token-key-file <file>, or --dev-server"
        ),
    };

    // SAFETY: loading a shared library runs its initialisers; the adapter is a trusted, locally built artefact here
    // (signed-channel loading policy is the launcher's job, ADR-0005 sec. 1).
    let lib = unsafe { libloading::Library::new(&adapter_path) }
        .with_context(|| format!("loading {}", adapter_path.display()))?;
    // SAFETY: the symbol has the vn_adapter_query_fn signature (ADR-0005 sec. 1).
    let query: libloading::Symbol<'_, vn_adapter_query_fn> =
        unsafe { lib.get(b"vn_adapter_query\0") }
            .context("the adapter does not export vn_adapter_query")?;
    let mut api_ptr: *const vn_adapter_api = std::ptr::null();
    // SAFETY: valid out slot.
    let s = unsafe { query(VN_ADAPTER_ABI_VERSION, &raw mut api_ptr) };
    if s != VN_OK || api_ptr.is_null() {
        bail!(
            "vn_adapter_query refused ABI {VN_ADAPTER_ABI_VERSION:#x}: {}",
            status(s)
        );
    }
    // SAFETY: non-null static table, valid until `lib` is dropped (which happens after everything below).
    let api = unsafe { &*api_ptr };
    let (Some(create), Some(destroy), Some(set_cb), Some(step)) =
        (api.create, api.destroy, api.set_frame_callback, api.step)
    else {
        bail!("the adapter table lacks lifecycle entry points");
    };

    let config = match &args.world {
        Some(w) => format!("world={w}"),
        None => format!("scenario={};speed={}", args.scenario, args.speed),
    };
    let ci = vn_adapter_create_info {
        seed: args.seed,
        config: vn_str::of(&config),
        log: Some(on_log),
        ..vn_adapter_create_info::default()
    };
    let mut inst: *mut vn_adapter_instance = std::ptr::null_mut();
    // SAFETY: valid create info (config borrowed for the call) and out slot.
    let s = unsafe { create(&raw const ci, &raw mut inst) };
    if s != VN_OK {
        bail!("adapter create failed: {}", status(s));
    }

    let build = concat!("vn-mock-client/", env!("CARGO_PKG_VERSION"));
    let cfg = vn_core_config {
        struct_size: size_of::<vn_core_config>() as u32,
        flags: 0,
        interp_delay_ms: 0,
        owner_send_hz: 0,
        client_build: vn_str::of(build),
        log: Some(on_log),
        log_user: std::ptr::null_mut(),
    };
    let mut core: *mut vn_core = std::ptr::null_mut();
    // SAFETY: valid config; table and instance from the same adapter; out slot.
    let s = unsafe { vn_core_create(&raw const cfg, api_ptr, inst, &raw mut core) };
    if s != VN_OK {
        // SAFETY: live instance, no core uses it.
        unsafe { destroy(inst) };
        bail!("vn_core_create: {} ({})", status(s), last_error());
    }
    if let Some(sc) = &scripts {
        let keys: Vec<u8> = sc.keys.iter().flatten().copied().collect();
        let cache = args
            .script_cache
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let roots =
            String::from_utf8(sc.roots_pem.clone()).context("--assets-ca is not PEM text")?;
        let world_name = if args.dev_server {
            "dev-server double"
        } else {
            ""
        };
        eprintln!(
            "vn-mock-client: private assets origins of dev worlds: {}",
            if sc.flags & VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS != 0 {
                "allowed (dev/loopback mode)"
            } else {
                "refused (public origins only)"
            }
        );
        let cfg = vn_core_scripts_config {
            struct_size: size_of::<vn_core_scripts_config>() as u32,
            flags: sc.flags,
            world_id: sc.world_id,
            world_name: vn_str::of(world_name),
            trusted_keys: keys.as_ptr(),
            trusted_key_count: u32::try_from(sc.keys.len()).unwrap_or(u32::MAX),
            reserved: 0,
            cache_dir: vn_str::of(&cache),
            tls_roots_pem: vn_str::of(&roots),
        };
        // SAFETY: live core; the config, keys and strings are borrowed for the call.
        let s = unsafe { vn_core_scripts_enable(core, &raw const cfg) };
        if s != VN_OK {
            bail!("vn_core_scripts_enable: {} ({})", status(s), last_error());
        }
        for r in &sc.served {
            // SAFETY: live core, its thread, outside vn_core_pump.
            let s = unsafe { declare_script_events(core, r.clone(), dev_events()?) };
            if s != VN_OK {
                bail!(
                    "declaring the events of {r}: {} ({})",
                    status(s),
                    last_error()
                );
            }
        }
    }
    // SAFETY: live core; the token is borrowed for the call.
    let s = unsafe { vn_core_connect_token(core, token.as_ptr(), token.len(), session) };
    if s != VN_OK {
        bail!(
            "vn_core_connect_token {address}: {} ({})",
            status(s),
            last_error()
        );
    }

    let state = Box::into_raw(Box::new(HostState {
        core,
        last_status: VN_OK,
        last_out: vn_core_pump_out::default(),
        pumps: 0,
        pump_errors: 0,
    }));
    // SAFETY: `state` stays allocated until after the callback is removed below.
    let s = unsafe { set_cb(inst, Some(on_frame), state.cast()) };
    if s != VN_OK {
        bail!("set_frame_callback: {}", status(s));
    }

    eprintln!(
        "vn-mock-client: adapter {} -> {address}, scenario {config}",
        adapter_path.display()
    );
    let dt_us = 1_000_000 / args.fps;
    let start = Instant::now();
    let mut events = vec![vn_core_event::default(); 256];
    let (mut spawned, mut corrections, mut connected_at, mut max_remote) = (0u64, 0u64, None, 0u32);
    for frame in 0..args.frames {
        while commands.front().is_some_and(|c| c.frame <= frame) {
            let Some(c) = commands.pop_front() else { break };
            if scripts.is_none() {
                bail!("--script-command needs client scripting (--manifest-key or --script-dir)");
            }
            // SAFETY: live core, its thread, outside vn_core_pump.
            let s =
                unsafe { vn_client_core::ffi::run_script_command(core, &c.name, c.args.clone()) };
            eprintln!(
                "frame {frame}: script command /{} {} -> {}",
                c.name,
                c.args.join(" "),
                status(s)
            );
        }
        // SAFETY: live instance; not inside the callback; nothing else references `state` during the step.
        let s = unsafe { step(inst, dt_us) };
        if s != VN_OK {
            bail!("adapter step failed at frame {frame}: {}", status(s));
        }
        // SAFETY: the step returned, so the callback's reference is gone; short shared read.
        let out = unsafe { (*state).last_out };
        if out.state == VN_CORE_STATE_IN_SESSION {
            connected_at.get_or_insert(frame);
            max_remote = max_remote.max(out.entities.saturating_sub(out.owned));
        }
        let mut n = 0u32;
        // SAFETY: live core; 256-slot buffer; count slot.
        let s = unsafe {
            vn_core_events_take(core, events.as_mut_ptr(), events.len() as u32, &raw mut n)
        };
        if s == VN_OK {
            for e in events.iter().take(n as usize) {
                match e.kind {
                    VN_CORE_EVENT_ENTITY_SPAWNED => spawned += 1,
                    VN_CORE_EVENT_CORRECTED => corrections += 1,
                    _ => {}
                }
                if args.verbose
                    || matches!(e.kind, VN_CORE_EVENT_CONNECTED | VN_CORE_EVENT_DISCONNECTED)
                {
                    eprintln!(
                        "frame {frame}: {} wire_id={} value={}",
                        event_name(e.kind),
                        e.wire_id,
                        e.value
                    );
                }
            }
        }
        if !args.fast {
            let due = start + Duration::from_micros(u64::from(dt_us).saturating_mul(frame + 1));
            if let Some(wait) = due.checked_duration_since(Instant::now()) {
                std::thread::sleep(wait);
            }
        }
    }

    let mut stats = vn_core_stats {
        struct_size: size_of::<vn_core_stats>() as u32,
        ..Default::default()
    };
    // SAFETY: live core; valid out struct.
    let _ = unsafe { vn_core_get_stats(core, &raw mut stats) };
    // Script counters before the disconnect below stops every resource.
    let script_stats = scripts.as_ref().map(|_| {
        let mut ss = vn_core_script_stats {
            struct_size: size_of::<vn_core_script_stats>() as u32,
            ..Default::default()
        };
        // SAFETY: live core; valid out struct.
        let s = unsafe { vn_core_get_script_stats(core, &raw mut ss) };
        (s, ss)
    });
    // SAFETY: the loop is over; nothing else references `state`.
    let snapshot = unsafe { &*state };
    let (pumps, pump_errors, last) = (snapshot.pumps, snapshot.pump_errors, snapshot.last_out);
    // SAFETY: live core; then one more frame so the core despawns remote entities from the adapter.
    let _ = unsafe { vn_core_disconnect(core) };
    // SAFETY: live instance, not inside the callback.
    let _ = unsafe { step(inst, dt_us) };
    // SAFETY: remove the callback before freeing its state; then core before instance (ADR-0005 sec. 10).
    let _ = unsafe { set_cb(inst, None, std::ptr::null_mut()) };
    // SAFETY: allocated with Box::into_raw above; the adapter no longer references it.
    drop(unsafe { Box::from_raw(state) });
    // SAFETY: live core.
    unsafe { vn_core_destroy(core) };
    // SAFETY: live instance; the core that borrowed it is gone.
    unsafe { destroy(inst) };
    drop(lib);
    let server_stats = server.map(UdpDevServer::stop);
    drop(assets);

    println!(
        "vn-mock-client: frames={} pumps={pumps} pump_errors={pump_errors} state={} connected_at_frame={} \
         entities={} owned={} max_remote={max_remote} spawned_events={spawned} corrections={corrections} \
         owner_updates={} datagrams_in={} datagrams_out={} decode_errors={} rtt_us={} interp_delay_ms={}",
        args.frames,
        last.state,
        connected_at.map_or_else(|| "never".to_owned(), |f| f.to_string()),
        last.entities,
        last.owned,
        stats.owner_updates,
        stats.datagrams_in,
        stats.datagrams_out,
        stats.decode_errors,
        stats.rtt_us,
        last.interp_delay_ms
    );
    if let Some((s, n)) = server_stats {
        println!(
            "dev-server: sessions_opened={} owner_accepted={} owner_rejected={} snapshots={} dropped_auth={} \
             dropped_replay={} resource_lists={} script_events_out={} script_events_in={}",
            s.sessions_opened,
            s.owner_accepted,
            s.owner_rejected,
            s.snapshots,
            n.dropped_auth,
            n.dropped_replay,
            s.resource_lists,
            s.script_events_out,
            s.script_events_in
        );
    }
    if let Some((s, ss)) = &script_stats {
        if *s != VN_OK {
            bail!("vn_core_get_script_stats: {}", status(*s));
        }
        println!(
            "scripts: resources_running={} resources_failed={} integrity_failures={} bytes_downloaded={} \
             cache_hits={} native_calls={} native_refused={} events_in={} events_routed={} events_delivered={} \
             events_undeliverable={} events_dropped={} events_out={} entries_killed={} frames_over_budget={} \
             last_frame_us={}",
            ss.resources_running,
            ss.resources_failed,
            ss.integrity_failures,
            ss.bytes_downloaded,
            ss.cache_hits,
            ss.native_calls,
            ss.native_refused,
            ss.events_in,
            ss.events_routed,
            ss.events_delivered,
            ss.events_undeliverable,
            ss.events_dropped,
            ss.events_out,
            ss.entries_killed,
            ss.frames_over_budget,
            ss.last_frame_us
        );
    }
    if let Some(want) = args.expect_scripts {
        let (running, delivered) = script_stats.as_ref().map_or((0, 0), |(_, ss)| {
            (ss.resources_running, ss.events_delivered)
        });
        let greetings = scripts.as_ref().map_or(0, |s| s.greetings);
        if running < want || delivered < greetings {
            bail!(
                "expected >= {want} running client resources and {greetings} server events delivered to them, saw \
                 {running} running and {delivered} delivered"
            );
        }
    }
    if let Some(want) = args.expect_script_events {
        let delivered = script_stats
            .as_ref()
            .map_or(0, |(_, ss)| ss.events_delivered);
        if delivered < want {
            bail!(
                "expected >= {want} server script events delivered to client resources, saw {delivered}"
            );
        }
    }
    if let Some(want) = args.expect_remote
        && (connected_at.is_none() || max_remote < want)
    {
        bail!("expected a session with >= {want} remote entities, saw {max_remote}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags_of(argv: &[&str]) -> u32 {
        let args =
            Args::try_parse_from(std::iter::once("vn-mock-client").chain(argv.iter().copied()))
                .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        scripts_flags(&args)
    }

    /// W3secu-2: the host dev flag only in the dev/loopback modes. A token from a server's `/join` never gets it, with
    /// or without the server's assets CA.
    #[test]
    fn the_private_dev_origins_flag_is_set_only_in_dev_and_loopback_modes() {
        let key = "ab".repeat(32);
        let dev = VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS;
        assert_eq!(flags_of(&["--dev-server"]), dev);
        assert_eq!(flags_of(&["--dev-server", "--manifest-key", &key]), dev);
        assert_eq!(
            flags_of(&[
                "--server",
                "127.0.0.1:30120",
                "--token-key-file",
                "token.key",
                "--world-id",
                "7",
                "--manifest-key",
                &key,
                "--assets-ca",
                "ca.pem",
            ]),
            dev
        );
        for argv in [
            &[
                "--token-file",
                "join.token",
                "--manifest-key",
                &key,
                "--world-id",
                "7",
            ][..],
            &[
                "--token-file",
                "join.token",
                "--manifest-key",
                &key,
                "--world-id",
                "7",
                "--assets-ca",
                "ca.pem",
            ][..],
        ] {
            assert_eq!(flags_of(argv), 0, "{argv:?}");
        }
    }
}
