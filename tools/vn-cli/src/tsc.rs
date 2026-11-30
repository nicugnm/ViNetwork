// SPDX-License-Identifier: MIT OR Apache-2.0
//! Driving `vn-tsc` over its versioned JSON protocol (tools/vn-tsc/README.md, "How `vn build` and `vn verify` call
//! vn-tsc"; protocol version 1).
//!
//! - Node: `$VN_NODE`, else `node` on `$PATH`. Node is a build-machine tool only; nodes and clients never need it
//!   (contracts §5.6).
//! - vn-tsc: `$VN_TSC_HOME/stage/build/vn-tsc/cli.js`, `$VN_TSC_HOME` defaulting to `~/.cache/vinetwork/vn-tsc` (what
//!   `node tools/vn-tsc/scripts/build.mjs` writes).
//! - `vn build` and `vn verify` never pass `--allow-unpinned`: the toolchain must report `pinned: true`, and its digests
//!   must equal the SDK's `tools/vn-tsc/digests.lock.json` (refusing unknown digests, ADR-0004 §b.6).
//! - `NODE_OPTIONS` and `NODE_PATH` are removed from the child's environment, so nothing preloads code into the
//!   compiler or changes module resolution between two builds.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::sdk::{PinnedDigests, Sdk};

/// Longest one vn-tsc run may take [INVENTED].
pub const RUN_TIMEOUT: Duration = Duration::from_secs(300);
/// Most stdout bytes read from vn-tsc [INVENTED].
const MAX_OUTPUT: usize = 64 * 1024 * 1024;

/// A located vn-tsc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tsc {
    /// The Node binary.
    pub node: PathBuf,
    /// `cli.js` of the staged build.
    pub cli: PathBuf,
}

/// The four digests a TS build records (ADR-0004 §b.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Digests {
    /// SHA-256 of vn-tsc (fork and driver).
    pub vn_tsc: String,
    /// SHA-256 of TypeScript 6.0.2.
    pub typescript: String,
    /// SHA-256 of the audited lualib.
    pub lualib: String,
    /// SHA-256 of the declaration inputs (`@vinetwork/types` and the resource's `@gen` typings).
    pub types: String,
}

/// `toolchain` output.
#[derive(Debug, Clone, Deserialize)]
pub struct Toolchain {
    /// The running toolchain's digests.
    pub digests: PinnedDigests,
    /// Whether they equal vn-tsc's own lock.
    pub pinned: bool,
}

/// `compile` request (protocol version 1).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompileRequest {
    /// Always 1.
    pub v: u32,
    /// Absolute resource directory.
    pub root: String,
    /// `client`, `sim` or `service`.
    pub side: String,
    /// Root-relative `.ts` entries.
    pub entries: Vec<String>,
    /// Declaration inputs (absolute).
    pub types: Vec<String>,
    /// Root-relative shared directories.
    pub shared_roots: Vec<String>,
    /// Emit source maps.
    pub source_maps: bool,
    /// Lint profile.
    pub lint: String,
}

/// One output file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputFile {
    /// Root-relative path.
    pub path: String,
    /// Module id (absent for source maps).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Hex SHA-256.
    pub sha256: String,
    /// Size.
    pub bytes: u64,
}

/// One diagnostic.
#[derive(Debug, Clone, Deserialize)]
pub struct TscDiagnostic {
    /// `error` or `warning`.
    pub severity: String,
    /// `TS<n>`, `TSTL<n>` or `VNTS<n>`.
    pub code: String,
    /// Root-relative file.
    #[serde(default)]
    pub file: Option<String>,
    /// 1-based line.
    #[serde(default)]
    pub line: Option<u32>,
    /// 1-based column.
    #[serde(default)]
    pub column: Option<u32>,
    /// Text.
    pub message: String,
}

/// The toolchain part of a response.
#[derive(Debug, Clone, Deserialize)]
pub struct ResponseToolchain {
    /// Digests, including `types`.
    pub digests: Digests,
    /// Pinned.
    pub pinned: bool,
}

/// `compile` response.
#[derive(Debug, Clone, Deserialize)]
pub struct CompileResponse {
    /// Protocol version.
    pub v: u32,
    /// No errors.
    pub ok: bool,
    /// The side.
    pub side: String,
    /// Toolchain and declaration digests.
    pub toolchain: ResponseToolchain,
    /// Outputs.
    pub files: Vec<OutputFile>,
    /// Findings.
    pub diagnostics: Vec<TscDiagnostic>,
}

/// `verify` report.
#[derive(Debug, Clone, Deserialize)]
pub struct VerifyReport {
    /// Byte-identical.
    pub ok: bool,
    /// What differed.
    #[serde(default)]
    pub problems: Vec<String>,
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// `$VN_TSC_HOME` or `~/.cache/vinetwork/vn-tsc`.
pub fn tsc_home() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("VN_TSC_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(h));
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(
        PathBuf::from(home)
            .join(".cache")
            .join("vinetwork")
            .join("vn-tsc"),
    )
}

/// Output of one child run.
struct Ran {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run(mut cmd: Command, timeout: Duration) -> Result<Ran, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH");
    let mut child = cmd.spawn().map_err(|e| format!("cannot start node: {e}"))?;
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let t_out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(o) = out.as_mut() {
            let _ = o.take(MAX_OUTPUT as u64).read_to_end(&mut buf);
        }
        buf
    });
    let t_err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(e) = err.as_mut() {
            let _ = e.take(1024 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "vn-tsc did not finish within {} s",
                    timeout.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(format!("waiting for vn-tsc: {e}")),
        }
    };
    Ok(Ran {
        code: status.code(),
        stdout: t_out.join().unwrap_or_default(),
        stderr: t_err.join().unwrap_or_default(),
    })
}

fn tail(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    let s = s.trim();
    let start = s.len().saturating_sub(2000);
    let start = (start..=s.len())
        .find(|&i| s.is_char_boundary(i))
        .unwrap_or(s.len());
    s[start..].to_owned()
}

impl Tsc {
    /// Finds Node and the staged vn-tsc, or says what is missing and how to get it.
    pub fn locate() -> Result<Tsc, String> {
        let node_name = if cfg!(windows) { "node.exe" } else { "node" };
        let node = match std::env::var_os("VN_NODE").filter(|v| !v.is_empty()) {
            Some(p) => PathBuf::from(p),
            None => find_on_path(node_name).ok_or_else(|| {
                "TypeScript needs Node 22 LTS at build time: `node` is not on $PATH (or set $VN_NODE)".to_owned()
            })?,
        };
        let home = tsc_home().ok_or("cannot tell where vn-tsc is: set $VN_TSC_HOME")?;
        let cli = home
            .join("stage")
            .join("build")
            .join("vn-tsc")
            .join("cli.js");
        if !cli.is_file() {
            return Err(format!(
                "vn-tsc is not built ({} is missing): run `node tools/vn-tsc/scripts/build.mjs` in the SDK, or set \
                 $VN_TSC_HOME",
                cli.display()
            ));
        }
        Ok(Tsc { node, cli })
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(&self.node);
        c.arg(&self.cli);
        c
    }

    /// `vn-tsc toolchain`.
    pub fn toolchain(&self) -> Result<Toolchain, String> {
        let mut c = self.cmd();
        c.arg("toolchain");
        let r = run(c, RUN_TIMEOUT)?;
        if r.code != Some(0) {
            return Err(format!("vn-tsc toolchain failed: {}", tail(&r.stderr)));
        }
        serde_json::from_slice(&r.stdout).map_err(|e| format!("vn-tsc toolchain: bad output: {e}"))
    }

    /// Refuses a toolchain that is not pinned or not the one the SDK pins (ADR-0004 §b.6).
    pub fn check_pinned(&self, sdk: &Sdk) -> Result<PinnedDigests, String> {
        let tc = self.toolchain()?;
        let want = sdk.pinned_tsc()?;
        if !tc.pinned {
            return Err(format!(
                "the vn-tsc at {} is not the pinned toolchain (its digests differ from its digests.lock.json); \
                 rebuild it with `node tools/vn-tsc/scripts/build.mjs`",
                self.cli.display()
            ));
        }
        if tc.digests != want {
            return Err(format!(
                "the vn-tsc at {} is pinned to other digests than this SDK's {} (running vn_tsc {}, SDK vn_tsc {}); \
                 rebuild it from this SDK",
                self.cli.display(),
                sdk.tsc_lock_path().display(),
                tc.digests.vn_tsc,
                want.vn_tsc
            ));
        }
        Ok(tc.digests)
    }

    /// `vn-tsc compile --request <work>/request-<side>.json --out <out>`. Returns the response and the request file.
    pub fn compile(
        &self,
        req: &CompileRequest,
        work: &Path,
        out: &Path,
    ) -> Result<(CompileResponse, PathBuf), String> {
        let req_path = work.join(format!("request-{}.json", req.side));
        let body = serde_json::to_vec_pretty(req).map_err(|e| e.to_string())?;
        std::fs::write(&req_path, body).map_err(|e| format!("{}: {e}", req_path.display()))?;
        let mut c = self.cmd();
        c.arg("compile")
            .arg("--request")
            .arg(&req_path)
            .arg("--out")
            .arg(out);
        let r = run(c, RUN_TIMEOUT)?;
        match r.code {
            Some(0 | 1) => {}
            Some(3) => {
                return Err(format!(
                    "vn-tsc refused to compile: the toolchain is not pinned: {}",
                    tail(&r.stderr)
                ));
            }
            _ => return Err(format!("vn-tsc compile failed: {}", tail(&r.stderr))),
        }
        let resp: CompileResponse = serde_json::from_slice(&r.stdout)
            .map_err(|e| format!("vn-tsc compile: bad response: {e}"))?;
        if resp.v != 1 {
            return Err(format!(
                "vn-tsc speaks protocol {}, this vn speaks 1",
                resp.v
            ));
        }
        Ok((resp, req_path))
    }

    /// `vn-tsc verify --request <req> --expect <expect> --bundle <dir>`.
    pub fn verify(&self, req: &Path, expect: &Path, bundle: &Path) -> Result<VerifyReport, String> {
        let mut c = self.cmd();
        c.arg("verify")
            .arg("--request")
            .arg(req)
            .arg("--expect")
            .arg(expect)
            .arg("--bundle")
            .arg(bundle);
        let r = run(c, RUN_TIMEOUT)?;
        if !matches!(r.code, Some(0 | 1)) {
            return Err(format!("vn-tsc verify failed: {}", tail(&r.stderr)));
        }
        serde_json::from_slice(&r.stdout).map_err(|e| format!("vn-tsc verify: bad report: {e}"))
    }
}
