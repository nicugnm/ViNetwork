// SPDX-License-Identifier: MIT OR Apache-2.0
//! M2 scripted demo (contracts §6 M2 row: "example gamemode in both languages on both sides"), at the binary level
//! and with net events in both directions.
//!
//! The non-normative freeroam example in Luau and in TypeScript (`sdk/examples/freeroam-{luau,ts}`) is built by the
//! real `vn build` into `<world>/resources/` and run by `vn-server run --profile dev` (the one-process layout and
//! the production child layout). Then:
//!
//! - **vn-bot** fleet: real clients (vn-client-core over vn-net) join; every join reaches the examples' sim
//!   handlers (`player.joined`), which answer each player with a `chat-line` net event (sim → client);
//! - **vn-mock-client**: the real client core downloads both client sides from the world's assets origin, verifies
//!   them and runs them; the scripted commands `/say`, `/car 1` and `/respawn` make the client scripts emit
//!   `chat-say`, `vehicle-request` and `respawn-request` (client → sim, validated at the gateway and in the sim);
//!   the sim handlers answer (`Respawning in 3 s.`, a vehicle spawned next to the ped), and the client scripts log
//!   the server's lines.
//!
//! What is asserted (the scripts' own observable behaviour, not log noise):
//!
//! | Side | Check |
//! |---|---|
//! | client (both resources) | the welcome line and the respawn answer reached the client script (`[server] ...`) |
//! | client core | both resources running, every server event delivered, every scripted command emitted |
//! | server (`--stats-out`) | joins delivered for every client, client events handled (≥ 3 per resource), 2 vehicles spawned, welcome lines sent to every bot, no event refused |
//! | server log | no script error or warning; no security event naming the scripted player or a bot (W3code-4: honest clients are never flagged, e.g. `D9.owner_only` after `/car 1`) |
//! | hot reload | `vn admin reload` after the Luau sim side's welcome line changed: reloaded on both workers' executors, no refusal, and a client joining afterwards receives the **new** line and not the old one (W3code-7: new code runs, not old code registered again); `took_ms` and the time the test measures around the call < 1 s on a release `vn-server` (contracts §5.6), printed otherwise |
//!
//! `#[ignore]`: needs the `vn`, `vn-server` and `vn-mock-client` binaries (`cargo build -p vn-cli -p vn-server
//! -p vn-mock-client -p vn-adapter-mock`) and, for TypeScript, Node 22 with a vn-tsc built for the current lock
//! (`VN_TSC_HOME=<dir> node tools/vn-tsc/scripts/build.mjs`; pass the same `VN_TSC_HOME`). Run:
//! `cargo test -p vn-it --test m2_demo -- --ignored --nocapture --test-threads 1`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use vn_it::process::{mock_client_binary, probe, vn_binary};
use vn_it::server::{Launch, World, free_udp, security_events_for, wait_for};

const EXAMPLES: [(&str, &str); 2] = [
    ("freeroam-luau", "example-freeroam-luau"),
    ("freeroam-ts", "example-freeroam-ts"),
];
const BOTS: usize = 6;
/// The Luau example's welcome line as its sim source writes it, and what the reload check changes it to.
const WELCOME: &str = "Welcome to freeroam.";
const RELOADED_WELCOME: &str = "Welcome to RELOADED freeroam.";

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/examples")
}

/// `vn build <example> --out <out>` (the checkout is read only, nothing is written into it).
fn build(example: &str, out: &Path) {
    build_at(&examples_dir().join(example), out);
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else {
            std::fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

/// `vn build <dir> --out <out>`.
fn build_at(dir: &Path, out: &Path) {
    let example = dir.display();
    let vn = vn_binary().unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    let o = Command::new(&vn)
        .arg("build")
        .arg(dir)
        .arg("--out")
        .arg(out)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "vn build {example}: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

fn num(v: &serde_json::Value, k: &str) -> u64 {
    v["scripts"][k].as_u64().unwrap_or(0)
}

/// The `key=value` counter of the client's `scripts:` stats line.
fn client_stat(out: &str, key: &str) -> u64 {
    line_stat(out, "scripts:", key)
}

/// The `key=value` counter of the client core's `vn-mock-client:` stats line (`owned`, `corrections`, ...).
fn core_stat(out: &str, key: &str) -> u64 {
    line_stat(out, "vn-mock-client:", key)
}

/// A counter of the edge's `GatewayStats` (`edge stopped stats=GatewayStats { …, key: N, … }`), summed over every
/// edge that stopped; `None` if no edge logged its stats.
fn gateway_stat(log: &str, key: &str) -> Option<u64> {
    let pat = format!(" {key}: ");
    let mut total = None;
    for l in log
        .lines()
        .filter(|l| l.contains("edge stopped stats=GatewayStats"))
    {
        let n = l
            .split(&pat)
            .nth(1)
            .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|v| v.parse::<u64>().ok());
        if let Some(n) = n {
            total = Some(total.unwrap_or(0) + n);
        }
    }
    total
}

fn line_stat(out: &str, prefix: &str, key: &str) -> u64 {
    out.lines()
        .find(|l| l.starts_with(prefix))
        .and_then(|l| {
            l.split_whitespace()
                .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
        })
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn demo(children: bool) {
    let layout = if children {
        "child layout"
    } else {
        "one process"
    };
    let dir = tempfile::tempdir().unwrap();
    let world = dir.path().join("w");
    for (example, name) in EXAMPLES {
        build(example, &world.join("resources").join(name));
    }
    let launch = if children {
        Launch::children(120)
    } else {
        Launch::dev(120)
    };
    let mut w =
        World::start(&world, free_udp(), &launch).unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    w.wait_ready(Duration::from_secs(90))
        .unwrap_or_else(|e| panic!("FAIL ({layout}): {e}\n{}", w.tail(40)));
    // Both resources start on both workers' sim executors.
    let started = wait_for(Duration::from_secs(30), || {
        w.log().matches("freeroam started").count() >= 4
    });
    assert!(
        started.is_some(),
        "{layout}: the sim sides did not start on every worker:\n{}",
        w.tail(60)
    );
    // vn-bot: real clients join while the scripted player plays.
    let bots = w
        .fleet_in_background(1000, BOTS, 25.0)
        .unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    // The scripted client's commands go out at fixed client frames (240 = 4 s after it starts), and the gateway drops
    // a client event that arrives before the sender's avatar exists ("not placed yet", at-most-once; Q2-regress,
    // wave 5). Since wave 6 (S1-api02) the examples' client sides hold their events until `localPed()` exists (at most
    // 8, then sent 1 s apart), like the `prim` fixture's client, and the world places an avatar only once a worker
    // holds the Cell it goes into: 3.2-3.6 s after the start on loaded child-layout runs (A1/A2, wave 5). The scripted
    // client still starts only once a worker holds the Cell of session 7's placement, so its avatar is placed on the
    // tick after it binds, long before frame 240, and the test does not depend on the examples' own hold.
    let placement_cell = w
        .wait_placement_cell(7, Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("FAIL ({layout}): {e}"));
    eprintln!(
        "{layout}: Cell {placement_cell} (session 7's placement) is held; starting the scripted client"
    );
    // vn-mock-client: the client sides from the assets origin, driven by script commands.
    let client = mock_client_binary().unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    let dev = world.join("run/dev");
    let key = std::fs::read_to_string(dev.join("assets-manifest.pub"))
        .unwrap_or_else(|e| panic!("{layout}: no run/dev/assets-manifest.pub: {e}"));
    let key_file = dev.join("token.key");
    let ca = dev.join("assets-ca.pem");
    let world_id = w.world_id().unwrap_or(0).to_string();
    let addr = w.addr.to_string();
    let out = probe(
        &client,
        &[
            "--server",
            &addr,
            "--token-key-file",
            key_file.to_str().unwrap(),
            "--world-id",
            &world_id,
            "--session",
            "7",
            "--manifest-key",
            key.trim(),
            "--assets-ca",
            ca.to_str().unwrap(),
            "--scenario",
            "idle",
            "--frames",
            "900",
            "--expect-scripts",
            "2",
            "--expect-script-events",
            "4",
            "--script-command",
            "240:say hello from the demo",
            "--script-command",
            "300:car 1",
            "--script-command",
            "360:respawn",
        ],
        Duration::from_secs(120),
    );
    eprintln!(
        "{layout}: vn-mock-client exit {:?}:\n{}",
        out.code, out.output
    );
    let report = bots.join().unwrap();
    eprintln!("{layout}: vn-bot fleet: {report:?}");
    // Hot reload (contracts §5.6, W3code-7): the Luau example's welcome line changes in its sim source, the example is
    // rebuilt in place and `vn admin reload` answers once every sim executor applied it. A client that joins after the
    // reload must receive the new line: the new code runs, not the old code registered again.
    let src = tempfile::tempdir().unwrap();
    let copy = src.path().join("freeroam-luau");
    copy_dir(&examples_dir().join("freeroam-luau"), &copy);
    let entry = copy.join("src/sim/main.luau");
    let text = std::fs::read_to_string(&entry).unwrap();
    assert!(
        text.contains(WELCOME),
        "{layout}: the Luau example's sim side no longer says {WELCOME:?}: update the reload check"
    );
    std::fs::write(&entry, text.replace(WELCOME, RELOADED_WELCOME)).unwrap();
    build_at(&copy, &world.join("resources/example-freeroam-luau"));
    let mark = w.log().len();
    let reload = vn_mgmt::MgmtClient::connect(
        &vn_mgmt::default_socket_path(&world),
        Duration::from_secs(5),
    )
    .map_err(|e| format!("mgmt connect: {e}"))
    .and_then(|mut c| {
        let t = Instant::now();
        c.call("reload", serde_json::Value::Null)
            .map(|v| (v, t.elapsed()))
            .map_err(|e| format!("reload: {e}"))
    });
    let reloaded_lines = wait_for(Duration::from_secs(10), || {
        w.log_since(mark).matches("freeroam reloaded").count() >= 2
    });
    eprintln!("{layout}: vn admin reload -> {reload:?}; reload lines after {reloaded_lines:?}");
    // A new player (session 8) joins after the reload: the Luau sim side greets it with the changed line.
    let after_reload = probe(
        &client,
        &[
            "--server",
            &addr,
            "--token-key-file",
            key_file.to_str().unwrap(),
            "--world-id",
            &world_id,
            "--session",
            "8",
            "--manifest-key",
            key.trim(),
            "--assets-ca",
            ca.to_str().unwrap(),
            "--scenario",
            "idle",
            "--frames",
            "420",
            "--expect-scripts",
            "2",
        ],
        Duration::from_secs(90),
    );
    eprintln!(
        "{layout}: vn-mock-client after the reload exit {:?}:\n{}",
        after_reload.code, after_reload.output
    );
    let log = w.log();
    let log_file = w.log_file.clone();
    let (code, v, orphans) = w.stop();
    eprintln!(
        "{layout}: vn-server exit {code:?}; scripts summary {}",
        v["scripts"]
    );
    let script_problems: Vec<&str> = log
        .lines()
        .filter(|l| {
            (l.contains("vn_server::script") || l.contains("vn_server::scripts"))
                && (l.contains(" ERROR ") || l.contains(" WARN "))
        })
        .collect();

    // The gateway's count of client events it could not route (e.g. sent before the sender's avatar existed): named
    // in the failure messages below so a dropped event is told apart from a script that did not answer. The edge logs
    // its stats when it stops, so they are read from the full log on disk.
    let rejected = gateway_stat(
        &std::fs::read_to_string(&log_file).unwrap_or_default(),
        "inputs_rejected",
    );
    eprintln!("{layout}: gateway inputs_rejected {rejected:?}");
    // The client core ran both client sides and delivered every server event to them.
    assert_eq!(
        out.code,
        Some(0),
        "{layout}: vn-mock-client failed (gateway inputs_rejected: {rejected:?})"
    );
    let text = &out.output;
    for (_, name) in EXAMPLES {
        for line in [
            "[server] Welcome to freeroam.",
            "[server] Respawning in 3 s.",
        ] {
            assert!(
                text.lines()
                    .any(|l| l.contains(&format!("script {name}:")) && l.contains(line)),
                "{layout}: {name}'s client script never logged {line:?} (gateway inputs_rejected: {rejected:?})"
            );
        }
    }
    assert_eq!(client_stat(text, "resources_running"), 2, "{layout}");
    assert_eq!(client_stat(text, "integrity_failures"), 0, "{layout}");
    assert_eq!(client_stat(text, "events_undeliverable"), 0, "{layout}");
    assert!(client_stat(text, "events_delivered") >= 4, "{layout}");
    // say + car + respawn, from each of the two resources.
    assert!(client_stat(text, "events_out") >= 6, "{layout}");
    // W3code-4, the ownership grant flow for script-spawned owned vehicles: each resource's `/car 1` spawns a vehicle
    // with `owner = player`, so the scripted client simulates its ped and both vehicles at the end of its run.
    assert!(
        core_stat(text, "owned") >= 3,
        "{layout}: the scripted client owns {} entities, not its ped and both vehicles spawned for it (W3code-4)",
        core_stat(text, "owned")
    );
    // The bots joined and stayed.
    let report = report.unwrap_or_else(|e| panic!("{layout}: vn-bot fleet: {e}"));
    assert_eq!(report.connected, BOTS, "{layout}: {report:?}");
    // The server's script counters (every executor of the run).
    assert_eq!(code, Some(0), "{layout}: vn-server exit");
    assert!(orphans.is_empty(), "{layout}: orphans {orphans:?}");
    let sessions = 1 + BOTS as u64;
    assert!(
        num(&v, "joined") >= sessions,
        "{layout}: player.joined for every client: {}",
        v["scripts"]
    );
    assert!(
        num(&v, "events_in") >= 6,
        "{layout}: client events handled: {} (gateway inputs_rejected: {rejected:?})",
        v["scripts"]
    );
    assert_eq!(num(&v, "events_refused"), 0, "{layout}: {}", v["scripts"]);
    assert!(
        num(&v, "spawned") >= 2,
        "{layout}: one vehicle per resource: {}",
        v["scripts"]
    );
    // A welcome line per session per resource, plus the two respawn answers.
    assert!(
        num(&v, "events_out") >= 2 * sessions + 2,
        "{layout}: server events sent: {}",
        v["scripts"]
    );
    assert!(script_problems.is_empty(), "{layout}: {script_problems:#?}");
    // W3code-4: honest clients are never flagged. No security event names the scripted player (sessions 7 and 8) or
    // a bot (sessions 1000..), e.g. `val.ownership_revoked` / `D9.owner_only` after `/car 1`.
    let sessions: Vec<u64> = [7, 8].into_iter().chain(1000..1000 + BOTS as u64).collect();
    let flagged = security_events_for(&log, &sessions);
    assert!(
        flagged.is_empty(),
        "{layout}: {} security events against honest clients (W3code-4), first {:#?}",
        flagged.len(),
        flagged.iter().take(10).collect::<Vec<_>>()
    );
    // The reload reached every sim executor, with no refusal, and the new code runs.
    let (v, measured) = reload.unwrap_or_else(|e| panic!("{layout}: {e}"));
    assert_eq!(
        after_reload.code,
        Some(0),
        "{layout}: vn-mock-client after the reload failed"
    );
    let luau = "script example-freeroam-luau:";
    let new_line = format!("[server] {RELOADED_WELCOME}");
    let old_line = format!("[server] {WELCOME}");
    assert!(
        after_reload
            .output
            .lines()
            .any(|l| l.contains(luau) && l.contains(&new_line)),
        "{layout}: a client joining after the reload never got {new_line:?} from the Luau sim side (the old code \
         still runs?)"
    );
    assert!(
        !after_reload
            .output
            .lines()
            .any(|l| l.contains(luau) && l.contains(&old_line)),
        "{layout}: a client joining after the reload still got the old {old_line:?}"
    );
    let names: Vec<&str> = v["reloaded"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    assert_eq!(names, ["example-freeroam-luau"], "{layout}: {v}");
    // Both workers' sim executors and the services node's executor (wave 5: service sides run in a services node).
    assert_eq!(
        v["applied"], 3,
        "{layout}: both workers' and the services node's executors: {v}"
    );
    assert_eq!(v["applied"], v["executors"], "{layout}: {v}");
    assert!(
        v["errors"].as_array().is_some_and(Vec::is_empty),
        "{layout}: {v}"
    );
    assert!(
        reloaded_lines.is_some(),
        "{layout}: no 'freeroam reloaded' on both workers"
    );
    let took = v["took_ms"].as_u64().unwrap_or(u64::MAX);
    let release = vn_it::process::server_binary()
        .map(|p| p.to_string_lossy().contains("/release/"))
        .unwrap_or(false);
    if release {
        assert!(
            took < 1000,
            "{layout}: reload took {took} ms (contracts §5.6: < 1 s)"
        );
        assert!(
            measured < Duration::from_secs(1),
            "{layout}: the reload call took {measured:?} as the test measured it (contracts §5.6: < 1 s)"
        );
    }
    eprintln!(
        "{layout}: reload took {took} ms by the server's answer, {measured:?} measured by the test ({} vn-server; the \
         < 1 s gate is asserted on release builds)",
        if release { "release" } else { "debug" }
    );
}

#[test]
#[ignore = "needs the vn, vn-server and vn-mock-client binaries and a vn-tsc for the current lock; run with --ignored"]
fn scripted_demo_in_one_process_exchanges_net_events_both_ways() {
    demo(false);
}

#[test]
#[ignore = "needs the vn, vn-server and vn-mock-client binaries and a vn-tsc for the current lock; run with --ignored"]
fn scripted_demo_in_the_child_layout_exchanges_net_events_both_ways() {
    demo(true);
}
