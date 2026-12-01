// SPDX-License-Identifier: MIT OR Apache-2.0
//! M2 exit (contracts §6 M2 row): "example gamemode in both languages on both sides".
//!
//! The non-normative freeroam example exists in Luau (`sdk/examples/freeroam-luau`) and TypeScript
//! (`sdk/examples/freeroam-ts`), each with a `sim` and a `client` side. For each of the four (language, side) cells:
//!
//! 1. the real `vn build` builds the example (vn-tsc for TypeScript, the Luau check, the `vn-bundle/1` layout);
//! 2. the built side is loaded into the real runtime (`Executor` + Luau VMs + the generated binding, see
//!    `vn_it::runtime`) on an executor of that side;
//! 3. it must load, run `resource.start` and log no error; the sim side must log its start line
//!    (`freeroam started`).
//!
//! Two tests:
//!
//! - `example_gamemode_runs_in_both_languages_on_both_sides`: the runtime level, each built side on an executor
//!   with the production host API version (`vn_it::runtime::HOST_API`) and the runtime's fake hosts (plus, on the
//!   client side, a stand-in for the client core's world view, `vn_it::runtime::ClientViewStandIn`); the bundle and
//!   its declared net events are read by `vn_it::runtime::built_request`.
//! - `binary_examples_run_on_both_sides_in_vn_server_and_reload_under_one_second`: the binary level through the
//!   integrator's API (wave 3, in progress in parallel with this suite): `<world>/resources/` loaded by
//!   `vn-server run --profile dev` on every worker's sim executor, the client sides fetched from the dev assets
//!   origin by the real client core (`vn-mock-client`), the examples' typed net events in both directions (the
//!   sim's welcome line on `player.joined`; a typed `/respawn` command → `RespawnRequest` → the hosting sim's
//!   answer), and `vn admin reload` timed (contracts §5.6).
//!
//! `#[ignore]`: needs the `vn` binary (`cargo build -p vn-cli`) and, for TypeScript, Node 22 with a vn-tsc built for
//! the current lock (`VN_TSC_HOME=<dir> node tools/vn-tsc/scripts/build.mjs`; pass the same `VN_TSC_HOME`). Run:
//! `cargo test -p vn-it --test m2_examples -- --ignored --nocapture`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;

use vn_it::process::vn_binary;
use vn_it::runtime::{Embedder, HOST_API, built_request, hosts_for};
use vn_runtime_core::manifest::ApiVersion;
use vn_runtime_core::side::Side;

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/examples")
}

/// `vn build <example> --out <out>`; `Err` with the output if it failed.
fn build(example: &str, out: &Path) -> Result<String, String> {
    let vn = vn_binary().unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    // Build from a copy: `vn build` writes nothing into the checkout, but a copy keeps that independent of it.
    let src = tempfile::tempdir().unwrap();
    let dst = src.path().join(example);
    copy_dir(&examples_dir().join(example), &dst);
    let o = Command::new(&vn)
        .arg("build")
        .arg(&dst)
        .arg("--out")
        .arg(out)
        .output()
        .map_err(|e| format!("spawn vn: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    if o.status.success() {
        Ok(text)
    } else {
        Err(format!("vn build {example} failed ({}):\n{text}", o.status))
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let p = e.path();
        let name = e.file_name();
        if name == "dist" || name.to_string_lossy().starts_with('.') {
            continue;
        }
        if p.is_dir() {
            copy_dir(&p, &to.join(&name));
        } else {
            std::fs::copy(&p, to.join(&name)).unwrap();
        }
    }
}

/// Loads `side` of the built bundle in `out` on a fresh executor of that side with host API `api`; `Err` names the
/// failure.
fn run_side(
    out: &Path,
    side: Side,
    resource: &str,
    api: ApiVersion,
) -> Result<Vec<String>, String> {
    let req = built_request(out, side.as_str())?;
    let e = Embedder::with_api(side, Some(100_000_000), api, |f| hosts_for(side, f));
    e.exec
        .load(req)
        .map_err(|err| format!("Executor::load: {err:?}\nlog: {:#?}", e.logs()))?;
    e.step(std::time::Duration::from_millis(100));
    let errors = e.errors();
    if !errors.is_empty() {
        return Err(format!("loaded, but logged errors: {errors:#?}"));
    }
    let infos = e.infos(resource);
    if side == Side::Sim && !infos.iter().any(|l| l == "freeroam started") {
        return Err(format!("resource.start did not run: {:#?}", e.logs()));
    }
    Ok(infos)
}

#[test]
#[ignore = "needs the vn binary and, for TypeScript, a vn-tsc built for the current lock; run with --ignored"]
fn example_gamemode_runs_in_both_languages_on_both_sides() {
    let mut matrix: Vec<(String, Result<String, String>)> = Vec::new();
    for (example, resource) in [
        ("freeroam-luau", "example-freeroam-luau"),
        ("freeroam-ts", "example-freeroam-ts"),
    ] {
        let out = tempfile::tempdir().unwrap();
        let built = build(example, out.path());
        for side in [Side::Sim, Side::Client] {
            let cell = format!("{example} {}", side.as_str());
            let r = match &built {
                Err(e) => Err(e.clone()),
                Ok(_) => run_side(out.path(), side, resource, HOST_API)
                    .map(|infos| format!("loaded and started; info lines {infos:?}")),
            };
            // Diagnostic only (not asserted): when the production host API refuses the bundle's `api`, what would
            // happen on a host whose API version matched it.
            if let (Ok(_), Err(e)) = (&built, &r)
                && e.contains("Executor::load: Api(")
                && let Ok(req) = built_request(out.path(), side.as_str())
            {
                let d = run_side(out.path(), side, resource, req.manifest.api);
                eprintln!(
                    "diagnostic {cell} on a host at the bundle's api {}: {d:?}",
                    req.manifest.api
                );
            }
            matrix.push((cell, r));
        }
    }
    for (cell, r) in &matrix {
        match r {
            Ok(m) => eprintln!("PASS {cell}: {m}"),
            Err(e) => eprintln!("FAIL {cell}: {e}"),
        }
    }
    let failed: Vec<&str> = matrix
        .iter()
        .filter(|(_, r)| r.is_err())
        .map(|(c, _)| c.as_str())
        .collect();
    assert!(failed.is_empty(), "failed cells: {failed:?}");
}

/// The Luau example's welcome line as its sim source writes it, and what the reload check changes it to.
const WELCOME: &str = "Welcome to freeroam.";
const RELOADED_WELCOME: &str = "Welcome to RELOADED freeroam.";
/// The mock client's session before the reload, and the new player's that joins after it.
const FIRST_CLIENT: u64 = 9;
const RELOAD_CLIENT: u64 = 10;

/// Copies `example`, optionally replaces `edit.0` by `edit.1` in its sim entry (a behaviour change for a reload), and
/// builds it into `out` with the real `vn build`. `Err` if the text to replace is not in the source.
fn build_variant(example: &str, out: &Path, edit: Option<(&str, &str)>) -> Result<String, String> {
    let vn = vn_binary().unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    let src = tempfile::tempdir().unwrap();
    let dst = src.path().join(example);
    copy_dir(&examples_dir().join(example), &dst);
    if let Some((from, to)) = edit {
        let entry = ["src/sim/main.luau", "src/sim/main.ts"]
            .iter()
            .map(|e| dst.join(e))
            .find(|p| p.is_file())
            .unwrap();
        let text = std::fs::read_to_string(&entry).unwrap();
        if !text.contains(from) {
            return Err(format!(
                "{example}: the sim source no longer contains {from:?}: update the reload check"
            ));
        }
        std::fs::write(&entry, text.replace(from, to)).unwrap();
    }
    let o = Command::new(&vn)
        .arg("build")
        .arg(&dst)
        .arg("--out")
        .arg(out)
        .output()
        .map_err(|e| format!("spawn vn: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    if o.status.success() {
        Ok(text)
    } else {
        Err(format!("vn build {example} failed ({}):\n{text}", o.status))
    }
}

/// Binary level, through the integrator's API (wave 3, `vn_server::scripts`, `vn_server::resources`,
/// `vn_server::assets`): both examples, built by the real `vn build` into `<world>/resources/`, run in
/// `vn-server run --profile dev`:
///
/// - **sim side**: every cell worker's sim executor loads both and logs their start line (`freeroam started`), and no
///   script error is logged;
/// - **client side**: the real client core (`vn-mock-client` against the server, trusting the dev assets origin
///   through `run/dev/assets-ca.pem` and `run/dev/assets-manifest.pub`) downloads, verifies and runs both client
///   sides (`--expect-scripts 2`);
/// - **net events, per language**: the client's script log shows the sim side's welcome line (sim → client) and,
///   after a typed `/respawn` (`--script-command`), the hosting sim's `Respawning in N s.` answer (client → sim →
///   client);
/// - **reload < 1 s** (contracts §5.6): the Luau example's welcome line changes in its sim source, is rebuilt in
///   place, and `vn admin reload` must report it reloaded on every executor; a client joining afterwards must
///   receive the new line and not the old one (W3code-7: the new code runs). The management answer's `took_ms`
///   (request → last executor applied) and the time the test measures around the call are the numbers. Gated only on
///   a release `vn-server` (timing; the serial perf step), printed otherwise;
/// - **honest client never flagged** (W3code-4): no security event names either client's session.
#[test]
#[ignore = "needs the vn, vn-server and vn-mock-client binaries and a vn-tsc for the current lock; run with --ignored"]
fn binary_examples_run_on_both_sides_in_vn_server_and_reload_under_one_second() {
    use vn_it::server::{Launch, World, free_udp, security_events_for, wait_for};
    let dir = tempfile::tempdir().unwrap();
    let world = dir.path().join("w");
    let resources = world.join("resources");
    for (example, name) in [
        ("freeroam-luau", "example-freeroam-luau"),
        ("freeroam-ts", "example-freeroam-ts"),
    ] {
        build_variant(example, &resources.join(name), None).unwrap_or_else(|e| panic!("{e}"));
    }
    let mut w = World::start(&world, free_udp(), &Launch::dev(90))
        .unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    if let Err(e) = w.wait_ready(std::time::Duration::from_secs(90)) {
        panic!("FAIL: {e}");
    }
    // Sim side: 2 workers × 2 resources start lines.
    let started = wait_for(std::time::Duration::from_secs(20), || {
        w.log().matches("freeroam started").count() >= 4
    });
    let log = w.log();
    let script_errors: Vec<&str> = log
        .lines()
        .filter(|l| {
            (l.contains("vn_server::script") || l.contains("vn_server::scripts"))
                && (l.contains(" ERROR ") || l.contains(" WARN "))
        })
        .collect();
    let starts = log.matches("freeroam started").count();
    eprintln!(
        "sim side: {starts} start lines after {started:?}; script warnings/errors {:#?}",
        script_errors
    );
    // Client side: the real client core with the dev assets trust files.
    let client = vn_it::process::mock_client_binary();
    let client_result = match &client {
        Err(e) => Err(format!("BLOCKED: {e}")),
        Ok(bin) => {
            let dev = world.join("run/dev");
            let key = std::fs::read_to_string(dev.join("assets-manifest.pub")).unwrap_or_default();
            let out = vn_it::process::probe(
                bin,
                &[
                    "--server",
                    &w.addr.to_string(),
                    "--token-key-file",
                    dev.join("token.key").to_str().unwrap(),
                    "--world-id",
                    &w.world_id().unwrap_or(0).to_string(),
                    "--session",
                    &FIRST_CLIENT.to_string(),
                    "--manifest-key",
                    key.trim(),
                    "--assets-ca",
                    dev.join("assets-ca.pem").to_str().unwrap(),
                    "--frames",
                    "900",
                    "--expect-scripts",
                    "2",
                    // A typed `/respawn` at 8 s: every client side that registered it emits RespawnRequest.
                    "--script-command",
                    "480:respawn",
                ],
                std::time::Duration::from_secs(90),
            );
            eprintln!("vn-mock-client exit {:?}:\n{}", out.code, out.output);
            if out.code == Some(0) {
                Ok(out.output)
            } else {
                Err(format!("vn-mock-client exit {:?}", out.code))
            }
        }
    };
    // Both directions of the examples' typed net events, per language, as the client's script log shows them
    // (`[info] script <resource>: <line>`): sim → client (the welcome line the sim side sends on player.joined) and
    // client → sim → client (`/respawn` → RespawnRequest → the hosting sim's answer line).
    let mut net: Vec<(String, bool)> = Vec::new();
    if let Ok(text) = &client_result {
        for name in ["example-freeroam-luau", "example-freeroam-ts"] {
            for (what, line) in [
                ("sim → client", "[server] Welcome to freeroam."),
                ("client → sim → client", "[server] Respawning in "),
            ] {
                let pat = format!("script {name}: {line}");
                net.push((format!("{name} {what}"), text.contains(&pat)));
            }
        }
    }
    eprintln!("net events seen by the client: {net:?}");
    // Reload (W3code-7): change what the Luau example's sim side says to a joining player, rebuild in place,
    // `vn admin reload`, then a client joining afterwards must receive the new line (new code runs).
    build_variant(
        "freeroam-luau",
        &resources.join("example-freeroam-luau"),
        Some((WELCOME, RELOADED_WELCOME)),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let path = vn_mgmt::default_socket_path(&world);
    let reload = vn_mgmt::MgmtClient::connect(&path, std::time::Duration::from_secs(5))
        .map_err(|e| format!("mgmt connect: {e}"))
        .and_then(|mut c| {
            let t = std::time::Instant::now();
            c.call("reload", serde_json::Value::Null)
                .map(|v| (v, t.elapsed()))
                .map_err(|e| format!("reload: {e}"))
        });
    eprintln!("vn admin reload → {reload:?}");
    let reloaded_lines = wait_for(std::time::Duration::from_secs(5), || {
        w.log().matches("freeroam reloaded").count() >= 2
    });
    let after_reload = match &client {
        Err(e) => Err(format!("BLOCKED: {e}")),
        Ok(bin) => {
            let dev = world.join("run/dev");
            let key = std::fs::read_to_string(dev.join("assets-manifest.pub")).unwrap_or_default();
            let out = vn_it::process::probe(
                bin,
                &[
                    "--server",
                    &w.addr.to_string(),
                    "--token-key-file",
                    dev.join("token.key").to_str().unwrap(),
                    "--world-id",
                    &w.world_id().unwrap_or(0).to_string(),
                    "--session",
                    &RELOAD_CLIENT.to_string(),
                    "--manifest-key",
                    key.trim(),
                    "--assets-ca",
                    dev.join("assets-ca.pem").to_str().unwrap(),
                    "--frames",
                    "420",
                    "--expect-scripts",
                    "2",
                ],
                std::time::Duration::from_secs(90),
            );
            eprintln!(
                "vn-mock-client after the reload exit {:?}:\n{}",
                out.code, out.output
            );
            if out.code == Some(0) {
                Ok(out.output)
            } else {
                Err(format!(
                    "vn-mock-client after the reload exit {:?}",
                    out.code
                ))
            }
        }
    };
    let release = vn_it::process::server_binary()
        .map(|p| p.to_string_lossy().contains("/release/"))
        .unwrap_or(false);
    let final_log = w.log();
    let flagged: Vec<String> = security_events_for(&final_log, &[FIRST_CLIENT, RELOAD_CLIENT])
        .into_iter()
        .map(str::to_owned)
        .collect();
    let (code, _v, orphans) = w.stop();
    eprintln!(
        "binary examples: sim start lines {starts}; client {:?}; reload {reload:?}; 'freeroam reloaded' lines after \
         {reloaded_lines:?}; exit {code:?}",
        client_result.as_ref().map(|_| "ok")
    );
    assert!(orphans.is_empty());
    assert!(
        started.is_some(),
        "the sim sides did not start on every worker ({starts} start lines)"
    );
    assert!(script_errors.is_empty(), "{script_errors:#?}");
    // W3code-4: the honest client is never flagged.
    assert!(
        flagged.is_empty(),
        "{} security events against the honest client (W3code-4), first {:#?}",
        flagged.len(),
        flagged.iter().take(10).collect::<Vec<_>>()
    );
    let (v, measured) = reload.unwrap_or_else(|e| panic!("{e}"));
    let reloaded: Vec<&str> = v["reloaded"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    assert!(
        reloaded.contains(&"example-freeroam-luau"),
        "not reloaded: {v}"
    );
    assert_eq!(
        v["applied"], v["executors"],
        "every executor applied it: {v}"
    );
    assert!(v["errors"].as_array().is_some_and(Vec::is_empty), "{v}");
    let took = v["took_ms"].as_u64().unwrap_or(u64::MAX);
    if release {
        assert!(took < 1000, "reload took {took} ms");
        assert!(
            measured < std::time::Duration::from_secs(1),
            "the reload call took {measured:?} as the test measured it"
        );
    } else {
        eprintln!(
            "reload took {took} ms by the server's answer, {measured:?} measured by the test: NOT GATED (debug \
             vn-server; the gate runs on a release build)"
        );
    }
    assert!(
        reloaded_lines.is_some(),
        "no 'freeroam reloaded' line on both workers"
    );
    // The new code runs: a client joining after the reload got the changed line from the Luau sim side, not the old.
    let after_reload = after_reload.unwrap_or_else(|e| panic!("client after the reload: {e}"));
    let luau = "script example-freeroam-luau:";
    let new_line = format!("[server] {RELOADED_WELCOME}");
    let old_line = format!("[server] {WELCOME}");
    assert!(
        after_reload
            .lines()
            .any(|l| l.contains(luau) && l.contains(&new_line)),
        "a client joining after the reload never got {new_line:?} from the Luau sim side (the old code still runs?)"
    );
    assert!(
        !after_reload
            .lines()
            .any(|l| l.contains(luau) && l.contains(&old_line)),
        "a client joining after the reload still got the old {old_line:?}"
    );
    client_result.unwrap_or_else(|e| panic!("client side: {e}"));
    let missing: Vec<&str> = net
        .iter()
        .filter(|(_, seen)| !seen)
        .map(|(n, _)| n.as_str())
        .collect();
    assert!(
        missing.is_empty(),
        "typed net events that never reached the client: {missing:?}"
    );
}
