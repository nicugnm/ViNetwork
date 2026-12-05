// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn new` → `vn build` → `vn check` → `vn verify` on every template in `sdk/templates` and every example in
//! `sdk/examples`, through the real `vn` binary.
//!
//! Each round trip signs the bundle with a fresh operator key, checks the DSSE signature over `bundle.json` and the
//! attestation `vn verify` writes into `resources.lock` with an independent verifier (below), rebuilds from another
//! directory and requires the same bytes, and requires `vn verify` to refuse the bundle once one byte changes.
//!
//! TypeScript cases need Node and the pinned vn-tsc (`node tools/vn-tsc/scripts/build.mjs`, which installs into
//! `$VN_TSC_HOME`, default `~/.cache/vinetwork/vn-tsc`). When that toolchain is missing, or was built from other
//! sources than this checkout's `tools/vn-tsc/digests.lock.json`, those cases print `SKIPPED ...` and return;
//! with `VN_REQUIRE_TSC=1` they fail instead. Luau cases always run.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const VN: &str = env!("CARGO_BIN_EXE_vn");
/// `(template, resource name, has TypeScript)`.
const TEMPLATES: &[(&str, &str, bool)] = &[
    ("luau-basic", "acme-luaubasic", false),
    ("mixed", "acme-mixed", true),
    ("ts-basic", "acme-tsbasic", true),
];
/// Templates in `sdk/templates` that are not resource templates, with the reason. Native plugin templates
/// (ADR-0001 §2, ADR-0006 §5 M3) build a shared library with cargo or CMake, not a resource bundle, so
/// `vn build`/`check`/`verify` do not apply; their own gates are `cargo test -p acme-garage-plugin` (Rust), the
/// template's ctest smoke and fuzz replays (C++), and vn-idl's `plugin_templates_are_fresh` (generated files match the
/// WIT). `vn new` writes them as standalone projects built against the located SDK (`template::adapt_plugin`): every
/// file as is except the in-repository relative SDK paths, which point at the SDK by absolute path, plus a
/// `[workspace]` table and the SDK's `Cargo.lock` for the Rust crate (`plugin_templates_become_standalone_projects_
/// through_vn_new`); `plugin_projects_from_vn_new_build_and_test_outside_the_repository` (ignored: cargo and CMake
/// builds, `tests/ci/exit-suites.sh plugins`) builds and tests both copies outside the repository.
const NOT_VN_NEW: &[(&str, &str)] = &[
    (
        "plugin-cpp",
        "native C++23 plugin template (CMake), not a resource bundle; tested by its ctest",
    ),
    (
        "plugin-rust",
        "native Rust plugin template (cargo cdylib), not a resource bundle; tested by cargo test",
    ),
];
/// `(example directory, resource name, has TypeScript)`.
const EXAMPLES: &[(&str, &str, bool)] = &[
    ("economy-safely", "example-economy-safely", true),
    ("freeroam-luau", "example-freeroam-luau", false),
    ("freeroam-ts", "example-freeroam-ts", true),
    ("metrics-telemetry", "example-metrics-telemetry", false),
];
const BUNDLE_PAYLOAD: &str = "application/vnd.vinetwork.resource-bundle.v1+json";
const ATTESTATION_PAYLOAD: &str = "application/vnd.vinetwork.verify-attestation.v1+json";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .unwrap()
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn ok(self, what: &str) -> Run {
        assert_eq!(
            self.code,
            Some(0),
            "{what} failed\n--- stdout\n{}\n--- stderr\n{}",
            self.stdout,
            self.stderr
        );
        self
    }

    fn fails(self, what: &str, needle: &str) -> Run {
        assert_eq!(
            self.code,
            Some(1),
            "{what} must fail\n--- stdout\n{}\n--- stderr\n{}",
            self.stdout,
            self.stderr
        );
        assert!(
            self.stderr.contains(needle),
            "{what}: expected {needle:?} in\n{}",
            self.stderr
        );
        self
    }
}

/// Runs `vn` against this checkout's SDK, with no operator key or world from the caller's environment.
fn vn_env<I, S>(args: I, env: &[(&str, &OsStr)]) -> Run
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut c = Command::new(VN);
    c.args(args)
        .env("VN_SDK_DIR", repo())
        .env_remove("VN_OPERATOR_KEY_FILE")
        .env_remove("VN_DATA_DIR");
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn vn<I, S>(args: I) -> Run
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    vn_env(args, &[])
}

fn p(path: &Path) -> &OsStr {
    path.as_os_str()
}

// ---- the TypeScript toolchain ------------------------------------------------------------------------------------

fn node() -> Option<PathBuf> {
    if let Some(n) = std::env::var_os("VN_NODE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(n));
    }
    let name = if cfg!(windows) { "node.exe" } else { "node" };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// Why vn-tsc cannot be used here, if it cannot (the same lookup `vn` does).
fn tsc_problem() -> Option<String> {
    let Some(node) = node() else {
        return Some("node is not on $PATH (or set $VN_NODE)".into());
    };
    let home = match std::env::var_os("VN_TSC_HOME").filter(|v| !v.is_empty()) {
        Some(h) => PathBuf::from(h),
        None => match std::env::var_os("HOME") {
            Some(h) => PathBuf::from(h)
                .join(".cache")
                .join("vinetwork")
                .join("vn-tsc"),
            None => return Some("neither $VN_TSC_HOME nor $HOME is set".into()),
        },
    };
    let cli = home
        .join("stage")
        .join("build")
        .join("vn-tsc")
        .join("cli.js");
    if !cli.is_file() {
        return Some(format!(
            "{} is missing (run `node tools/vn-tsc/scripts/build.mjs`)",
            cli.display()
        ));
    }
    let out = match Command::new(&node).arg(&cli).arg("toolchain").output() {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            return Some(format!(
                "vn-tsc toolchain failed: {}",
                String::from_utf8_lossy(&o.stderr)
            ));
        }
        Err(e) => return Some(format!("cannot run {}: {e}", node.display())),
    };
    let running: Value = match serde_json::from_slice(&out.stdout) {
        Ok(v) => v,
        Err(e) => return Some(format!("vn-tsc toolchain: {e}")),
    };
    let lock: Value = serde_json::from_slice(
        &std::fs::read(repo().join("tools/vn-tsc/digests.lock.json")).unwrap(),
    )
    .unwrap();
    if running["pinned"] != Value::Bool(true) || running["digests"] != lock["digests"] {
        return Some(format!(
            "the vn-tsc at {} was built from other sources than this checkout (its digests differ from \
             tools/vn-tsc/digests.lock.json): rebuild it with `node tools/vn-tsc/scripts/build.mjs`",
            cli.display()
        ));
    }
    None
}

/// Reports a skipped case on the real stderr (libtest captures `eprintln!` of passing tests, which would hide it).
fn skipped(test: &str, why: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "SKIPPED {test}: {why}");
}

/// True if TypeScript cases can run; otherwise reports the skip (or fails with `VN_REQUIRE_TSC=1`).
fn typescript_available(test: &str) -> bool {
    static PROBLEM: OnceLock<Option<String>> = OnceLock::new();
    match PROBLEM.get_or_init(tsc_problem) {
        None => true,
        Some(why) if std::env::var("VN_REQUIRE_TSC").as_deref() == Ok("1") => {
            panic!("{test}: VN_REQUIRE_TSC=1, but {why}")
        }
        Some(why) => {
            skipped(
                test,
                &format!("{why} (set VN_REQUIRE_TSC=1 to make this a failure)"),
            );
            false
        }
    }
}

// ---- an independent DSSE verifier --------------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn unbase64(s: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64: {c:#x}"),
        }
    };
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    assert_eq!(bytes.len() % 4, 0, "base64 length");
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let mut n = 0u32;
        for &c in chunk {
            n = (n << 6) | if c == b'=' { 0 } else { val(c) };
        }
        let three = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&three[..3 - pad]);
    }
    out
}

/// DSSE v1 pre-authentication encoding.
fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut m = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        payload.len()
    )
    .into_bytes();
    m.extend_from_slice(payload);
    m
}

/// Checks that `env` carries a valid signature by `vk` and returns `(payloadType, payload)`.
fn signed_payload(env: &Value, vk: &VerifyingKey) -> (String, Vec<u8>) {
    let t = env["payloadType"].as_str().unwrap().to_owned();
    let payload = unbase64(env["payload"].as_str().unwrap());
    let keyid = hex(&sha256(vk.as_bytes()));
    let sig = env["signatures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["keyid"].as_str() == Some(keyid.as_str()))
        .unwrap_or_else(|| panic!("no signature by {keyid} in {env}"));
    let sig = Signature::from_slice(&unbase64(sig["sig"].as_str().unwrap())).unwrap();
    vk.verify_strict(&pae(&t, &payload), &sig)
        .expect("the signature verifies");
    (t, payload)
}

// ---- fixtures ----------------------------------------------------------------------------------------------------

/// A fresh Ed25519 operator key (PKCS#8 PEM, mode 0600) in `dir`.
fn operator_key(dir: &Path) -> (PathBuf, VerifyingKey) {
    let k = vn_ca::NodeKey::generate().unwrap();
    let path = dir.join("operator.pem");
    std::fs::write(&path, k.private_key_pem().as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let vk = SigningKey::from_bytes(&k.ed25519_seed().unwrap()).verifying_key();
    (path, vk)
}

/// Every regular file under `dir` (skipping hidden entries and `dist/`), by `/` path.
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn go(d: &Path, base: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(d).unwrap() {
            let e = e.unwrap();
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            if name.starts_with('.') || (d == base && name == "dist") {
                continue;
            }
            if e.file_type().unwrap().is_dir() {
                go(&path, base, out);
            } else {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    go(dir, dir, &mut out);
    out
}

fn json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap())
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn subdirs(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let e = e.unwrap();
            e.file_type()
                .unwrap()
                .is_dir()
                .then(|| e.file_name().to_string_lossy().into_owned())
        })
        .collect();
    v.sort();
    v
}

/// What a round trip established.
struct Trip {
    dist: PathBuf,
    record: Vec<u8>,
}

/// `vn build` (signed) → `vn check` → `vn verify` (attested) of the resource at `src`, then the tamper checks.
fn round_trip(src: &Path, work: &Path, name: &str, typescript: bool) -> Trip {
    std::fs::create_dir_all(work).unwrap();
    let (key, vk) = operator_key(work);
    let dist = work.join("dist");
    let lock = work.join("resources.lock");

    let built = vn([
        "build".as_ref(),
        p(src),
        "--out".as_ref(),
        p(&dist),
        "--key".as_ref(),
        p(&key),
    ])
    .ok("vn build");
    assert!(built.stdout.contains("signed by"), "{}", built.stdout);
    let checked = vn(["check".as_ref(), p(src)]).ok("vn check");
    assert!(
        checked.stdout.contains("check passed"),
        "{}",
        checked.stdout
    );
    let verified = vn([
        "verify".as_ref(),
        p(src),
        "--bundle".as_ref(),
        p(&dist),
        "--key".as_ref(),
        p(&key),
        "--lock".as_ref(),
        p(&lock),
    ])
    .ok("vn verify");
    assert!(
        verified.stdout.contains("byte-identical"),
        "{}",
        verified.stdout
    );
    assert!(
        verified.stdout.contains("attested in"),
        "{}",
        verified.stdout
    );
    assert!(
        verified.stderr.contains("signed by the operator key"),
        "{}",
        verified.stderr
    );

    // The record names the resource, and only TypeScript bundles carry toolchain digests (the pinned ones).
    let record = std::fs::read(dist.join("bundle.json")).unwrap();
    let rec: Value = serde_json::from_slice(&record).unwrap();
    assert_eq!(rec["format"], "vn-bundle/1");
    assert_eq!(rec["resource"], name);
    let reference = format!("{name}@{}", rec["version"].as_str().unwrap());
    if typescript {
        let pinned = json(&repo().join("tools/vn-tsc/digests.lock.json"));
        for k in ["vn_tsc", "typescript", "lualib"] {
            assert_eq!(
                rec["toolchain"][k].as_str().unwrap(),
                format!("sha256:{}", pinned["digests"][k].as_str().unwrap()),
                "{k}"
            );
        }
        assert!(
            rec["toolchain"]["types"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
    } else {
        assert!(
            rec.get("toolchain").is_none(),
            "a Luau-only bundle has no vn-tsc digests"
        );
    }

    // The bundle signature: DSSE over exactly bundle.json, by the operator key.
    let (t, payload) = signed_payload(&json(&dist.join("bundle.dsse.json")), &vk);
    assert_eq!(t, BUNDLE_PAYLOAD);
    assert_eq!(payload, record);

    // The attestation in resources.lock: this bundle digest, signed by the operator key.
    let digest = format!("sha256:{}", hex(&sha256(&record)));
    let entry = &json(&lock)["resources"][&reference];
    assert_eq!(entry["bundle"].as_str(), Some(digest.as_str()), "{entry}");
    let (t, payload) = signed_payload(&entry["attestation"], &vk);
    assert_eq!(t, ATTESTATION_PAYLOAD);
    let stmt: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(stmt["type"], "vn-verify/1");
    assert_eq!(stmt["resource"], name);
    assert_eq!(stmt["bundle"].as_str(), Some(digest.as_str()));
    assert_eq!(stmt["source"], rec["source"]["sha256"]);

    // One byte appended to a side file: refused. Restored: verified again.
    let victim = rec["sides"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|s| s["files"].as_array().unwrap())
        .map(|f| f["path"].as_str().unwrap().to_owned())
        .find(|p| p.ends_with(".luau"))
        .unwrap();
    let victim = dist.join(victim);
    let original = std::fs::read(&victim).unwrap();
    let mut tampered = original.clone();
    tampered.push(b' ');
    std::fs::write(&victim, &tampered).unwrap();
    let relock = work.join("relock");
    vn([
        "verify".as_ref(),
        p(src),
        "--bundle".as_ref(),
        p(&dist),
        "--lock".as_ref(),
        p(&relock),
    ])
    .fails(
        "vn verify of a tampered bundle",
        "differs from the digest in the record",
    );
    std::fs::write(&victim, &original).unwrap();
    vn([
        "verify".as_ref(),
        p(src),
        "--bundle".as_ref(),
        p(&dist),
        "--lock".as_ref(),
        p(&relock),
    ])
    .ok("vn verify after restoring");

    Trip { dist, record }
}

fn template_round_trip(template: &str, name: &str, typescript: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let created = vn([
        "new".as_ref(),
        template.as_ref(),
        name.as_ref(),
        "--dir".as_ref(),
        p(tmp.path()),
    ])
    .ok("vn new");
    assert!(
        created
            .stdout
            .contains(&format!("from template {template}")),
        "{}",
        created.stdout
    );
    let src = tmp.path().join(name);
    let files = tree(&src);
    assert!(files.contains_key("vn-resource.toml") && files.contains_key("README.md"));
    for (path, bytes) in &files {
        let text = std::str::from_utf8(bytes).unwrap();
        assert!(
            !text.contains("{{"),
            "{path}: a placeholder survived `vn new`"
        );
    }
    assert!(
        std::str::from_utf8(&files["vn-resource.toml"])
            .unwrap()
            .contains(&format!("name = \"{name}\""))
    );
    let trip = round_trip(&src, &tmp.path().join("work"), name, typescript);

    // Deterministic across directories: the same template created elsewhere builds to the same bytes.
    let elsewhere = tmp.path().join("elsewhere");
    vn([
        "new".as_ref(),
        template.as_ref(),
        name.as_ref(),
        "--dir".as_ref(),
        p(&elsewhere),
    ])
    .ok("vn new (2)");
    let dist2 = tmp.path().join("dist2");
    vn([
        "build".as_ref(),
        p(&elsewhere.join(name)),
        "--out".as_ref(),
        p(&dist2),
    ])
    .ok("vn build (2)");
    let mut first = tree(&trip.dist);
    first.remove("bundle.dsse.json"); // the second build is unsigned
    assert_eq!(first, tree(&dist2), "two builds of one source tree differ");
    assert_eq!(
        std::fs::read(dist2.join("bundle.json")).unwrap(),
        trip.record
    );
}

fn example_round_trip(example: &str, name: &str, typescript: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let examples = repo().join("sdk").join("examples");
    let checkout = examples.join(example);
    // `vn new` from the examples tree: examples carry no placeholders, so this is an exact copy.
    vn([
        "new".as_ref(),
        example.as_ref(),
        name.as_ref(),
        "--templates".as_ref(),
        p(&examples),
        "--dir".as_ref(),
        p(tmp.path()),
    ])
    .ok("vn new --templates sdk/examples");
    let copy = tmp.path().join(name);
    assert_eq!(
        tree(&copy),
        tree(&checkout),
        "the copy differs from sdk/examples/{example}"
    );
    assert!(
        copy.join("README.md").is_file(),
        "every example has a README"
    );
    let trip = round_trip(&copy, &tmp.path().join("work"), name, typescript);

    // The checkout itself builds (out of tree) to the same bundle, and verifies against the copy's bundle.
    let from_checkout = tmp.path().join("from-checkout");
    vn([
        "build".as_ref(),
        p(&checkout),
        "--out".as_ref(),
        p(&from_checkout),
    ])
    .ok("vn build sdk/examples");
    assert_eq!(
        std::fs::read(from_checkout.join("bundle.json")).unwrap(),
        trip.record
    );
    let lock = tmp.path().join("checkout.lock");
    vn([
        "verify".as_ref(),
        p(&checkout),
        "--bundle".as_ref(),
        p(&trip.dist),
        "--lock".as_ref(),
        p(&lock),
    ])
    .ok("vn verify sdk/examples against the copy's bundle");
}

// ---- the round trips ---------------------------------------------------------------------------------------------

#[test]
fn template_luau_basic_round_trip() {
    template_round_trip("luau-basic", "acme-luaubasic", false);
}

#[test]
fn template_ts_basic_round_trip() {
    if typescript_available("template_ts_basic_round_trip") {
        template_round_trip("ts-basic", "acme-tsbasic", true);
    }
}

#[test]
fn template_mixed_round_trip() {
    if typescript_available("template_mixed_round_trip") {
        template_round_trip("mixed", "acme-mixed", true);
    }
}

#[test]
fn example_freeroam_luau_round_trip() {
    example_round_trip("freeroam-luau", "example-freeroam-luau", false);
}

#[test]
fn example_metrics_telemetry_round_trip() {
    example_round_trip("metrics-telemetry", "example-metrics-telemetry", false);
}

#[test]
fn example_freeroam_ts_round_trip() {
    if typescript_available("example_freeroam_ts_round_trip") {
        example_round_trip("freeroam-ts", "example-freeroam-ts", true);
    }
}

#[test]
fn example_economy_safely_round_trip() {
    if typescript_available("example_economy_safely_round_trip") {
        example_round_trip("economy-safely", "example-economy-safely", true);
    }
}

/// A new template or example without a round trip above fails here.
#[test]
fn every_template_and_example_has_a_round_trip() {
    let sdk = repo().join("sdk");
    let templates: Vec<&str> = TEMPLATES.iter().map(|t| t.0).collect();
    let mut on_disk: Vec<&str> = templates.clone();
    on_disk.extend(NOT_VN_NEW.iter().map(|t| t.0));
    on_disk.sort_unstable();
    assert_eq!(subdirs(&sdk.join("templates")), on_disk);
    for (dir, why) in NOT_VN_NEW {
        let base = sdk.join("templates").join(dir);
        assert!(
            base.join("README.md").is_file() && base.join("wit").is_dir(),
            "{dir} ({why}) needs a README.md and its wit/"
        );
    }
    let examples: Vec<&str> = EXAMPLES.iter().map(|e| e.0).collect();
    assert_eq!(subdirs(&sdk.join("examples")), examples);
    let listed = vn(["new", "--list"]).ok("vn new --list");
    let listed: Vec<&str> = listed.stdout.lines().collect();
    // Every resource template, and the plugin templates either not at all or all of them (vn embeds every
    // directory today; see NOT_VN_NEW).
    assert!(
        listed == templates || listed == on_disk,
        "the templates built into vn: {listed:?} (resource templates {templates:?}, all {on_disk:?})"
    );
    for (dir, name, _) in EXAMPLES {
        let manifest =
            std::fs::read_to_string(sdk.join("examples").join(dir).join("vn-resource.toml"))
                .unwrap();
        assert!(manifest.contains(&format!("name = \"{name}\"")), "{dir}");
        assert!(
            sdk.join("examples").join(dir).join("README.md").is_file(),
            "{dir} has no README"
        );
    }
}

/// Files `vn new` rewrites in each plugin template (their in-repository SDK paths), and the files it adds.
const PLUGIN_REWRITES: &[(&str, &[&str], &[&str])] = &[
    ("plugin-cpp", &["CMakeLists.txt"], &[]),
    (
        "plugin-rust",
        &["Cargo.toml", "build.rs", "fuzz/Cargo.toml"],
        &["Cargo.lock"],
    ),
];

/// The repository root as the plugin build files spell it (forward slashes, no verbatim prefix).
fn repo_in_build_files() -> String {
    let r = repo();
    let s = r.to_str().unwrap();
    s.strip_prefix(r"\\?\").unwrap_or(s).replace('\\', "/")
}

/// `vn new plugin-*` into `parent` against this checkout as the SDK.
fn vn_new_plugin(tpl: &str, parent: &Path) -> PathBuf {
    let r = vn([
        "new".as_ref(),
        tpl.as_ref(),
        "acme-garage".as_ref(),
        "--dir".as_ref(),
        p(parent),
        "--sdk".as_ref(),
        p(&repo()),
    ])
    .ok(&format!("vn new {tpl}"));
    assert!(r.stdout.contains("next: "), "{}", r.stdout);
    parent.join("acme-garage")
}

/// The plugin templates through `vn new` (see NOT_VN_NEW): every file of the template is written byte for byte (the
/// shipped generated bindings, harnesses and seed corpus included), except the build files whose in-repository
/// relative SDK paths now point at the SDK by absolute path; the Rust crate also gets the SDK's Cargo.lock. Without
/// an SDK, `vn new` refuses instead of writing a project that only builds inside this repository.
#[test]
fn plugin_templates_become_standalone_projects_through_vn_new() {
    let listed = vn(["new", "--list"]).ok("vn new --list");
    let sdk_templates = repo().join("sdk").join("templates");
    let abs = repo_in_build_files();
    for (tpl, why) in NOT_VN_NEW {
        assert!(
            listed.stdout.lines().any(|l| l == *tpl),
            "vn new --list must offer {tpl} ({why})"
        );
        let (_, rewritten, added) = PLUGIN_REWRITES
            .iter()
            .find(|(t, _, _)| t == tpl)
            .unwrap_or_else(|| panic!("{tpl}: list its rewrites in PLUGIN_REWRITES"));
        let tmp = tempfile::tempdir().unwrap();
        let out = vn_new_plugin(tpl, tmp.path());
        let want = files_under(&sdk_templates.join(tpl));
        let got = files_under(&out);
        assert!(want.len() > 5, "{tpl}: {} files", want.len());
        for (rel, bytes) in &want {
            let g = got
                .get(rel)
                .unwrap_or_else(|| panic!("{tpl}: vn new did not write {rel}"));
            if rewritten.contains(&rel.as_str()) {
                let text = String::from_utf8(g.clone()).unwrap();
                assert_ne!(g, bytes, "{tpl}/{rel} must point at the SDK");
                assert!(text.contains(&abs), "{tpl}/{rel}:\n{text}");
                assert!(
                    !text.contains("../../../"),
                    "{tpl}/{rel} still points into the repository:\n{text}"
                );
            } else {
                assert_eq!(g, bytes, "{tpl}/{rel} must be copied byte for byte");
            }
        }
        let extra: Vec<&str> = got
            .keys()
            .filter(|k| !want.contains_key(*k))
            .map(String::as_str)
            .collect();
        assert_eq!(extra, *added, "{tpl}: files vn new adds");
        // No SDK: refused, nothing written.
        let tmp2 = tempfile::tempdir().unwrap();
        vn([
            "new".as_ref(),
            tpl.as_ref(),
            "acme-garage".as_ref(),
            "--dir".as_ref(),
            p(tmp2.path()),
            "--sdk".as_ref(),
            p(&tmp2.path().join("no-sdk")),
        ])
        .fails(&format!("vn new {tpl} without an SDK"), "--sdk");
        assert!(!tmp2.path().join("acme-garage").exists());
    }
}

/// The `vn new` plugin projects build and pass their own tests outside this repository: `cargo test` for the Rust
/// crate (offline, from the SDK's Cargo.lock) and CMake + ctest (smoke test and fuzz replays) for the C++ one.
#[test]
#[ignore = "builds both plugin projects with cargo and CMake outside the repository (minutes): \
            `sh tests/ci/exit-suites.sh plugins`"]
fn plugin_projects_from_vn_new_build_and_test_outside_the_repository() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(
        !tmp.path().starts_with(repo()),
        "the projects must lie outside the repository"
    );
    let run = |cmd: &mut Command, what: &str| {
        let o = cmd.output().unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(
            o.status.success(),
            "{what} failed\n--- stdout\n{}\n--- stderr\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
    };
    // Rust: its own workspace and target directory.
    let rust = vn_new_plugin("plugin-rust", &tmp.path().join("rust"));
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("vn-new-plugin-rust");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    for sub in ["build", "test"] {
        run(
            Command::new(&cargo)
                .args([sub, "--offline"])
                .current_dir(&rust)
                .env("CARGO_TARGET_DIR", &target)
                .env_remove("RUSTFLAGS"),
            &format!("cargo {sub} (vn new plugin-rust)"),
        );
    }
    if cfg!(target_os = "linux") {
        assert!(target.join("debug/libacme_garage_plugin.so").is_file());
    }
    // C++: g++-14 when installed (std::expected), else $CXX, else CMake's default.
    let cpp = vn_new_plugin("plugin-cpp", &tmp.path().join("cpp"));
    let build = cpp.join("build");
    let mut configure = Command::new("cmake");
    configure.arg("-S").arg(&cpp).arg("-B").arg(&build);
    let gxx14 = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join("g++-14"))
        .find(|p| p.is_file());
    if let Some(cxx) = gxx14.or_else(|| std::env::var_os("CXX").map(PathBuf::from)) {
        configure.arg(format!("-DCMAKE_CXX_COMPILER={}", cxx.display()));
    }
    run(&mut configure, "cmake configure (vn new plugin-cpp)");
    run(
        Command::new("cmake").arg("--build").arg(&build),
        "cmake --build (vn new plugin-cpp)",
    );
    run(
        Command::new("ctest")
            .arg("--test-dir")
            .arg(&build)
            .arg("--output-on-failure"),
        "ctest (vn new plugin-cpp)",
    );
}

/// Every file under `dir`: relative path (with `/`) and bytes.
fn files_under(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path.strip_prefix(dir).unwrap();
                let rel: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                out.insert(rel.join("/"), std::fs::read(&path).unwrap());
            }
        }
    }
    out
}

// ---- what vn check refuses ---------------------------------------------------------------------------------------

#[test]
fn check_refuses_bad_manifests_api_versions_capabilities_and_luau() {
    let tmp = tempfile::tempdir().unwrap();
    vn([
        "new".as_ref(),
        "luau-basic".as_ref(),
        "acme-neg".as_ref(),
        "--dir".as_ref(),
        p(tmp.path()),
    ])
    .ok("vn new");
    let src = tmp.path().join("acme-neg");
    let manifest_path = src.join("vn-resource.toml");
    let manifest = std::fs::read_to_string(&manifest_path).unwrap();
    vn(["check".as_ref(), p(&src)]).ok("vn check of the fresh template");
    for (from, to, needle) in [
        ("api = \"0.2\"", "api = \"0.3\"", "not served by this SDK"),
        // A resource built for the previous train (0.1: commands in `vn:mgmt`) is refused too: 0.x minors break.
        ("api = \"0.2\"", "api = \"0.1\"", "not served by this SDK"),
        ("api = \"0.2\"", "api = \"one\"", "manifest field"),
        (
            "name = \"acme-neg\"",
            "name = \"Acme-Neg\"",
            "manifest field",
        ),
        (
            "entry = \"src/sim/main.luau\"",
            "entry = \"src/sim/missing.luau\"",
            "does not exist",
        ),
        (
            "entry = \"src/sim/main.luau\"",
            "entry = \"../outside.luau\"",
            "manifest field",
        ),
        (
            "[sides.sim]",
            "[capabilities]\nrequest = [\"mgmt.stop\"]\n\n[sides.sim]",
            "reserved",
        ),
        (
            "[sides.sim]",
            "[capabilities]\nrequest = [\"teleport-anyone\"]\n\n[sides.sim]",
            "unknown capability",
        ),
        (
            "[sides.sim]",
            "[surprise]\nkey = 1\n\n[sides.sim]",
            "manifest syntax",
        ),
    ] {
        assert!(manifest.contains(from), "{from}");
        std::fs::write(&manifest_path, manifest.replacen(from, to, 1)).unwrap();
        vn(["check".as_ref(), p(&src)]).fails(&format!("vn check with {to:?}"), needle);
        vn([
            "build".as_ref(),
            p(&src),
            "--out".as_ref(),
            p(&tmp.path().join("never")),
        ])
        .fails(&format!("vn build with {to:?}"), needle);
        assert!(
            !tmp.path().join("never").exists(),
            "a failed build writes nothing"
        );
    }
    std::fs::write(&manifest_path, &manifest).unwrap();

    // The schema package must be the resource's own (`@gen/acme-neg`).
    let schema_path = src.join("schema.wit");
    let schema = std::fs::read_to_string(&schema_path).unwrap();
    std::fs::write(
        &schema_path,
        schema.replace("package acme:neg@", "package acme:other@"),
    )
    .unwrap();
    vn(["check".as_ref(), p(&src)]).fails("vn check with a foreign package", "@gen/acme-other");
    // A client event without a rate is refused by the schema lint.
    std::fs::write(&schema_path, schema.replace(" rate=1/s burst=2", "")).unwrap();
    vn(["check".as_ref(), p(&src)]).fails("vn check without rate limits", "client-event-limits");
    std::fs::write(&schema_path, &schema).unwrap();

    // Luau that does not compile fails the check and the build (the node would refuse it).
    let sim = src.join("src/sim/main.luau");
    let code = std::fs::read_to_string(&sim).unwrap();
    std::fs::write(&sim, format!("{code}\nlocal function (\n")).unwrap();
    vn(["check".as_ref(), p(&src)]).fails("vn check with a Luau syntax error", "Luau (sim side)");
    std::fs::write(&sim, &code).unwrap();

    // A symlink out of the resource is never followed into a bundle.
    #[cfg(unix)]
    {
        std::fs::write(tmp.path().join("host-secret.luau"), "return 'secret'\n").unwrap();
        std::os::unix::fs::symlink(
            tmp.path().join("host-secret.luau"),
            src.join("src/sim/leak.luau"),
        )
        .unwrap();
        vn([
            "build".as_ref(),
            p(&src),
            "--out".as_ref(),
            p(&tmp.path().join("never")),
        ])
        .fails("vn build with a symlink", "symlinks are refused");
        std::fs::remove_file(src.join("src/sim/leak.luau")).unwrap();
    }
    vn(["check".as_ref(), p(&src)]).ok("vn check after restoring everything");
}

#[test]
fn typescript_calls_to_ungranted_apis_fail_to_type_check() {
    if !typescript_available("typescript_calls_to_ungranted_apis_fail_to_type_check") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    vn([
        "new".as_ref(),
        "ts-basic".as_ref(),
        "acme-caps".as_ref(),
        "--dir".as_ref(),
        p(tmp.path()),
    ])
    .ok("vn new");
    let src = tmp.path().join("acme-caps");
    let main = src.join("src/sim/main.ts");
    let code = std::fs::read_to_string(&main).unwrap();
    std::fs::write(
        &main,
        format!(
            "{code}\nimport {{ http }} from \"@vn/sim\";\nexport async function probe(): Promise<number> {{\n    \
             const r = await http.fetch(\"https://api.acme.example/status\");\n    return r.ok ? r.value.status : 0;\n}}\n"
        ),
    )
    .unwrap();
    // `http` is not requested: the typings have no `http`, as the module has no `http` at run time.
    let refused = vn(["check".as_ref(), p(&src)])
        .fails("vn check calling ungranted http", "has no exported member");
    assert!(refused.stderr.contains("'http'"), "{}", refused.stderr);
    let manifest_path = src.join("vn-resource.toml");
    let manifest = std::fs::read_to_string(&manifest_path).unwrap();
    std::fs::write(
        &manifest_path,
        format!("{manifest}\n[capabilities]\nrequest = [\"http\"]\n\n[capabilities.http]\ndestinations = [\"api.acme.example\"]\n"),
    )
    .unwrap();
    let checked = vn(["check".as_ref(), p(&src)]).ok("vn check with http requested");
    assert!(
        checked
            .stderr
            .contains("requests capabilities the operator must grant in world config: http")
    );
    vn([
        "build".as_ref(),
        p(&src),
        "--out".as_ref(),
        p(&tmp.path().join("dist")),
    ])
    .ok("vn build with http");
    // The dialect is enforced too: `Date` does not exist on Luau.
    std::fs::write(
        &main,
        format!("{code}\nexport const started = Date.now();\n"),
    )
    .unwrap();
    vn(["check".as_ref(), p(&src)]).fails("vn check using Date", "VNTS1005");
}

/// `vn build` and `vn verify` refuse a vn-tsc that is not the pinned toolchain, before compiling anything.
#[test]
fn typescript_builds_refuse_an_unpinned_or_foreign_toolchain() {
    if node().is_none() {
        skipped(
            "typescript_builds_refuse_an_unpinned_or_foreign_toolchain",
            "node is not on $PATH",
        );
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    vn([
        "new".as_ref(),
        "ts-basic".as_ref(),
        "acme-pin".as_ref(),
        "--dir".as_ref(),
        p(tmp.path()),
    ])
    .ok("vn new");
    let src = tmp.path().join("acme-pin");
    let lock = json(&repo().join("tools/vn-tsc/digests.lock.json"));
    for (pinned, vn_tsc, needle) in [
        (
            false,
            lock["digests"]["vn_tsc"].clone(),
            "not the pinned toolchain",
        ),
        (
            true,
            Value::String("f".repeat(64)),
            "pinned to other digests",
        ),
    ] {
        // A stand-in vn-tsc that answers `toolchain` and records any compile it is asked for.
        let home = tmp.path().join(format!("home-{pinned}"));
        let stage = home.join("stage/build/vn-tsc");
        std::fs::create_dir_all(&stage).unwrap();
        let answer = serde_json::json!({
            "schema": "vn-tsc/toolchain/1",
            "digests": {"vn_tsc": vn_tsc, "typescript": lock["digests"]["typescript"], "lualib": lock["digests"]["lualib"]},
            "pinned": pinned,
        });
        let marker = home.join("compiled");
        std::fs::write(
            stage.join("cli.js"),
            format!(
                "// SPDX-License-Identifier: MIT OR Apache-2.0\nconst fs = require('fs');\n\
                 if (process.argv[2] === 'toolchain') {{ process.stdout.write({answer:?}); process.exit(0); }}\n\
                 fs.writeFileSync({marker:?}, 'x'); process.exit(2);\n",
                answer = answer.to_string(),
                marker = marker.to_string_lossy(),
            ),
        )
        .unwrap();
        let env = [("VN_TSC_HOME", home.as_os_str())];
        vn_env(
            [
                "build".as_ref(),
                p(&src),
                "--out".as_ref(),
                p(&tmp.path().join("never")),
            ],
            &env,
        )
        .fails("vn build with a foreign vn-tsc", needle);
        vn_env(["check".as_ref(), p(&src)], &env).fails("vn check with a foreign vn-tsc", needle);
        assert!(
            !marker.exists(),
            "nothing was compiled by a refused toolchain"
        );
        assert!(!tmp.path().join("never").exists());
    }
}
