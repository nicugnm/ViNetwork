// SPDX-License-Identifier: MIT OR Apache-2.0
//! Client scripting end to end: resources named by the server's resource list, downloaded over HTTPS (or an
//! in-memory origin), verified against the signed manifest, run in sandboxed Luau VMs on the client executor at the
//! adapter's safe point, under the client capability ceiling (contracts §5.12, ADR-0006 §7) with consent prompts
//! through the adapter (ABI v1.1), and script net events both ways through the session.
//!
//! Native names and classes are the mock adapter's synthetic natives file ([INVENTED], D1: no game natives).

mod common;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use vn_adapter_mock::natives::{
    NATIVE_CONSENT_INDICATOR, NATIVE_CONSENT_PROMPTS, NATIVE_ECHO, NATIVE_FORBIDDEN_CALLS,
};
use vn_client_core::assets::https::FetchError;
use vn_client_core::assets::{Fetch, MemFetch};
use vn_client_core::devassets::{AssetsDouble, DevResource, SignedResource};
use vn_client_core::devserver::{DevScripts, DevServerConfig};
use vn_client_core::scriptwire::{ResourceList, ScriptEvent};
use vn_client_core::{ConsentKind, DisconnectReason, NativeValue, ResourceStatus};
use vn_runtime_core::capability::Capability;
use vn_runtime_core::schema::{Direction, EventSchema, Field, FieldType, RecordSchema};
use vn_runtime_core::value::Value;
use vn_types::ResourceId;

const WAIT: Duration = Duration::from_secs(30);

fn rid(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
}

/// The typed net events of the `hello` test resource (declared by the host until the IDL ships compiled schemas).
fn hello_events() -> Vec<EventSchema> {
    let text = || {
        RecordSchema::new(
            "Text",
            vec![Field::new("text", FieldType::String { max_len: 256 })],
        )
    };
    vec![
        EventSchema::new("greeting", Direction::SimToClient, 50, 50, 1024, text()).unwrap(),
        EventSchema::new("news", Direction::SimToClient, 50, 50, 1024, text()).unwrap(),
        EventSchema::new(
            "ping",
            Direction::ClientToSim,
            10,
            10,
            64,
            RecordSchema::new(
                "Ping",
                vec![Field::new("n", FieldType::Int { min: 0, max: 100 })],
            ),
        )
        .unwrap(),
    ]
}

/// Hand the resources to the host as the server's list would (in-memory origin), with these approvals.
fn list(
    signed: &[vn_client_core::devassets::SignedResource],
    approved: &[&[&str]],
) -> ResourceList {
    ResourceList {
        origin: "https://assets.test".into(),
        resources: signed
            .iter()
            .zip(approved)
            .map(|(s, a)| s.entry(a))
            .collect(),
    }
}

fn running(rig: &mut Rig, name: &str) {
    let id = rid(name);
    rig.until(WAIT, &format!("{name} running"), |st| {
        st.scripts.status(&id) == Some(ResourceStatus::Running)
    });
}

const HELLO: &str = r#"
local vn = require("@vn/client")
local natives = require("@vn/natives")
vn.on("resource.start", function()
    vn.log.info("start echo=" .. tostring(natives.invoke("mock.echo", { 42 })))
    natives.invoke("mock.hud_text", { "hello" })
end)
if vn.net then
    vn.net.on({ id = "greeting" }, function(payload)
        vn.log.info("greeting: " .. payload.text)
        vn.net.emit({ id = "ping" }, { n = 7 })
    end)
    vn.net.on({ id = "news" }, function(payload)
        vn.log.info("news: " .. payload.text)
    end)
end
"#;

#[test]
fn a_client_resource_runs_in_session_and_script_events_travel_both_ways() {
    let hello = client_resource("hello", "", HELLO);
    let signed = signer().sign(&hello).unwrap();
    let assets = AssetsDouble::spawn().unwrap();
    assets.publish(&signed);
    let greeting = ScriptEvent {
        resource: rid("hello"),
        event: "greeting".into(),
        payload: Value::record([("text", Value::str("welcome"))]),
    };
    let server = DevServerConfig {
        scripts: DevScripts {
            list: Some(ResourceList {
                origin: assets.origin(),
                resources: vec![signed.entry(&[])],
            }),
            greet: vec![greeting],
        },
        ..DevServerConfig::default()
    };
    let cache = std::env::temp_dir().join(format!("vn-scripts-session-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    let mut cfg = scripts_config(None);
    cfg.tls_roots_pem = Some(assets.ca_pem());
    // A development host on a local dev world: its loopback assets origin needs the host's dev flag (W3secu-2).
    cfg.allow_private_dev_origins = true;
    cfg.cache_dir = Some(cache.clone());
    let mut rig = Rig::with_server("scenario=idle", cfg, server);
    rig.scripts().declare_events(rid("hello"), hello_events());

    // The list arrives after Welcome; the files come over real TLS from the assets double; the resource starts; the
    // greeting, which arrived while the resource was still downloading, is held, routed and delivered into the
    // client VM, whose `net.on` handler logs it and answers with a `net.emit` to the server.
    rig.until(WAIT, "hello running and its greeting delivered", |st| {
        st.scripts.status(&rid("hello")) == Some(ResourceStatus::Running)
            && st.scripts.stats().events_delivered == 1
    });
    rig.frames(30);
    assert_eq!(rig.logs_of("hello"), ["start echo=42", "greeting: welcome"]);
    assert_eq!(
        rig.native_calls(3),
        1,
        "mock.hud_text reached the adapter once"
    );
    let s = rig.scripts().stats();
    assert_eq!(
        (
            s.resources_running,
            s.resources_failed,
            s.integrity_failures
        ),
        (1, 0, 0),
        "{s:?}"
    );
    assert!(s.bytes_downloaded > 0 && assets.requests() >= 3, "{s:?}");
    assert_eq!(
        (
            s.events_in,
            s.events_routed,
            s.events_delivered,
            s.events_undeliverable,
            s.events_dropped
        ),
        (1, 1, 1, 0, 0),
        "{s:?}"
    );
    assert_eq!(rig.server().stats().resource_lists, 1);
    assert_eq!(rig.server().stats().script_events_out, 1);
    // The VM's answer went out on EVENTS and reached the server.
    let session = rig.session;
    let vm_ping = ScriptEvent {
        resource: rid("hello"),
        event: "ping".into(),
        payload: Value::record([("n", Value::Number(7.0))]),
    };
    assert_eq!(
        rig.server().script_mailbox().take_received(),
        vec![(session, vm_ping)]
    );

    // The host's emit seam: queued, sent by the pump on EVENTS, received by the server double.
    let ping = Value::record([("n", Value::Number(1.0))]);
    rig.scripts()
        .emit(&rid("hello"), "ping", ping.clone())
        .unwrap();
    rig.frames(30);
    let got = rig.server().script_mailbox().take_received();
    assert_eq!(
        got,
        vec![(
            session,
            ScriptEvent {
                resource: rid("hello"),
                event: "ping".into(),
                payload: ping,
            }
        )]
    );
    // Refused before the wire: unknown or stopped resources, names outside the grammar, payloads over 16 KB.
    assert!(
        rig.scripts()
            .emit(&rid("other"), "ping", Value::Nil)
            .is_err()
    );
    assert!(
        rig.scripts()
            .emit(&rid("hello"), "Bad Name", Value::Nil)
            .is_err()
    );
    let big = Value::String(vec![b'x'; 17 * 1024]);
    assert!(rig.scripts().emit(&rid("hello"), "ping", big).is_err());

    // A later server event reaches the running resource's VM at once.
    let later = ScriptEvent {
        resource: rid("hello"),
        event: "news".into(),
        payload: Value::record([("text", Value::str("later"))]),
    };
    assert!(rig.server().script_mailbox().send(session, later));
    rig.until(WAIT, "the second event delivered and logged", |st| {
        st.scripts.stats().events_delivered == 2
            && st.logs.iter().any(|l| l.message == "news: later")
    });
    assert_eq!(
        rig.logs_of("hello"),
        ["start echo=42", "greeting: welcome", "news: later"]
    );
    // The runtime refuses events the resource does not declare and payloads that break the schema; neither runs a
    // handler.
    for (event, payload) in [
        ("undeclared", Value::record([("text", Value::str("x"))])),
        ("news", Value::record([("text", Value::Number(5.0))])),
    ] {
        let ev = ScriptEvent {
            resource: rid("hello"),
            event: event.into(),
            payload,
        };
        assert!(rig.server().script_mailbox().send(session, ev));
    }
    rig.until(WAIT, "two events refused", |st| {
        st.scripts.stats().events_undeliverable == 2
    });
    assert_eq!(rig.logs_of("hello").len(), 3, "no handler ran");
    // An event for a resource the list does not name is dropped.
    let stray = ScriptEvent {
        resource: rid("not-listed"),
        event: "x".into(),
        payload: Value::Nil,
    };
    assert!(rig.server().script_mailbox().send(session, stray));
    rig.until(WAIT, "the stray event dropped", |st| {
        st.scripts.stats().events_dropped == 1
    });

    // The session ends: every resource stops with it.
    rig.st()
        .core
        .as_mut()
        .unwrap()
        .disconnect(DisconnectReason::Requested);
    rig.frames(2);
    let s = rig.scripts().stats();
    assert_eq!((s.sessions_ended, s.resources_running), (1, 0), "{s:?}");
    assert_eq!(rig.scripts().status(&rid("hello")), None);
    assert!(
        rig.scripts().executor().is_none(),
        "the executor and its VMs are gone"
    );
    let _ = std::fs::remove_dir_all(&cache);
}

/// Without declared schemas (the IDL does not ship them with resources yet, TODO(M2-idl)), a resource's VM can
/// register `net.on` but receives nothing, and its `net.emit` is refused by the runtime before the wire.
#[test]
fn a_resource_without_declared_events_neither_receives_nor_sends() {
    let src = r#"
local vn = require("@vn/client")
vn.net.on({ id = "greeting" }, function(payload)
    vn.log.info("greeting: " .. payload.text)
end)
vn.on("resource.start", function()
    local ok, e = pcall(vn.net.emit, { id = "ping" }, { n = 1 })
    vn.log.info("emit " .. (if ok then "sent" else tostring(e.error)))
end)
"#;
    let hello = client_resource("hello", "", src);
    let (mem, signed) = mem_world(&[hello]);
    let mut rig = Rig::new("scenario=idle", scripts_config(Some(mem)));
    rig.scripts().on_resource_list(list(&signed, &[&[]]));
    running(&mut rig, "hello");
    rig.scripts().on_server_event(ScriptEvent {
        resource: rid("hello"),
        event: "greeting".into(),
        payload: Value::record([("text", Value::str("welcome"))]),
    });
    rig.frames(2);
    let logs = rig.logs_of("hello");
    assert_eq!(logs.len(), 1, "{logs:?}");
    assert!(
        logs[0].starts_with("emit ") && logs[0] != "emit sent",
        "{logs:?}"
    );
    let s = rig.scripts().stats();
    assert_eq!(
        (s.events_routed, s.events_delivered, s.events_undeliverable),
        (1, 0, 1),
        "{s:?}"
    );
    assert!(
        rig.scripts().take_outbound().is_empty(),
        "nothing queued for the server"
    );
}

#[test]
fn a_typescript_resource_runs_its_vn_tsc_output() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ts-client");
    let res = DevResource::from_dir(&dir).unwrap();
    assert!(
        res.files.contains_key("client/main.ts") && res.files.contains_key("lualib_bundle.luau")
    );
    let (mem, signed) = mem_world(&[res]);
    let mut rig = Rig::new("scenario=idle", scripts_config(Some(mem)));
    rig.scripts().on_resource_list(list(&signed, &[&[]]));
    running(&mut rig, "ts-hello");
    rig.frames(1);
    assert_eq!(rig.logs_of("ts-hello"), ["hello ts #3 sum=42"]);
}

#[test]
fn verified_files_come_from_the_cache_on_the_next_load() {
    let cache = std::env::temp_dir().join(format!("vn-scripts-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    let hello = client_resource("hello", "", HELLO);
    let (mem, signed) = mem_world(&[hello]);
    {
        let mut cfg = scripts_config(Some(mem));
        cfg.cache_dir = Some(cache.clone());
        let mut rig = Rig::new("scenario=idle", cfg);
        rig.scripts().on_resource_list(list(&signed, &[&[]]));
        running(&mut rig, "hello");
        let s = rig.scripts().stats();
        assert_eq!(s.cache_hits, 0);
        assert!(s.bytes_downloaded > 0);
    }
    // An origin that serves nothing: the manifest (re-verified) and both files come from the cache.
    let mut cfg = scripts_config(Some(MemFetch::default()));
    cfg.cache_dir = Some(cache.clone());
    let mut rig = Rig::new("scenario=idle", cfg);
    rig.scripts().on_resource_list(list(&signed, &[&[]]));
    running(&mut rig, "hello");
    let s = rig.scripts().stats();
    assert_eq!((s.cache_hits, s.bytes_downloaded), (3, 0), "{s:?}");
    // A tampered cache entry is detected, removed and fetched again (here: refused, the origin is empty).
    let blob = cache
        .join("sha256")
        .join(vn_client_core::assets::verify::hex(
            &vn_client_core::assets::verify::sha256(HELLO.as_bytes()),
        ));
    std::fs::write(&blob, b"print('pwned')").unwrap();
    let mut cfg = scripts_config(Some(MemFetch::default()));
    cfg.cache_dir = Some(cache.clone());
    let mut rig = Rig::new("scenario=idle", cfg);
    rig.scripts().on_resource_list(list(&signed, &[&[]]));
    rig.until(WAIT, "the tampered resource refused", |st| {
        matches!(
            st.scripts.status(&rid("hello")),
            Some(ResourceStatus::Failed(_))
        )
    });
    assert!(!blob.exists(), "the corrupt entry was removed");
    assert_eq!(
        rig.native_calls(NATIVE_ECHO),
        0,
        "the tampered code never ran"
    );
    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn tampered_or_unsigned_assets_never_run() {
    let hello = client_resource("hello", "", HELLO);
    // Swapped file bytes under the right digest.
    let (mut mem, signed) = mem_world(std::slice::from_ref(&hello));
    let path = format!(
        "/v1/blobs/sha256/{}",
        vn_client_core::assets::verify::hex(&vn_client_core::assets::verify::sha256(
            HELLO.as_bytes()
        ))
    );
    mem.objects.insert(path, b"print('evil')".to_vec());
    let mut rig = Rig::new("scenario=idle", scripts_config(Some(mem)));
    rig.scripts().on_resource_list(list(&signed, &[&[]]));
    rig.until(WAIT, "integrity refusal", |st| {
        st.scripts.stats().integrity_failures == 1
    });
    assert!(matches!(
        rig.scripts().status(&rid("hello")),
        Some(ResourceStatus::Failed(_))
    ));
    assert_eq!(rig.native_calls(NATIVE_ECHO), 0);
    // A manifest signed by a key the client does not trust.
    let other = vn_client_core::devassets::ManifestSigner::from_seed([9; 32]);
    let s2 = other.sign(&hello).unwrap();
    let mut mem = MemFetch::default();
    mem.add_manifest(&s2.digest, s2.envelope.clone());
    for b in s2.files.values() {
        mem.add_blob(b.clone());
    }
    let mut rig = Rig::new("scenario=idle", scripts_config(Some(mem)));
    rig.scripts().on_resource_list(list(&[s2], &[&[]]));
    rig.until(WAIT, "untrusted signer refused", |st| {
        st.scripts.stats().integrity_failures == 1
    });
    assert_eq!(rig.native_calls(NATIVE_ECHO), 0);
}

const PROBE_NATIVES: &str = r#"
local vn = require("@vn/client")
local natives = require("@vn/natives")
vn.on("resource.start", function()
    local out = {}
    for _, n in {
        "mock.echo", "mock.entity_count", "mock.hud_text", "mock.camera_shake", "mock.play_sound",
        "mock.input_state", "mock.local_effect", "mock.set_owned_velocity", "mock.warp_player",
        "mock.write_file", "mock.open_socket", "mock.friends_list", "mock.save_game", "mock.telemetry_ping",
        "mock.spawn_process", "mock.mystery",
    } do
        if natives.has(n) then
            table.insert(out, n)
        else
            local ok, e = pcall(natives.invoke, n, { "x" })
            table.insert(out, n .. ":" .. (if ok then "ok" else tostring(e.error)))
        end
    end
    vn.log.info(table.concat(out, " "))
    vn.log.info(type(vn.http) .. " " .. type(vn.kv) .. " " .. type(vn.eval) .. " " .. type(vn.net))
end)
"#;

#[test]
fn the_client_ceiling_drops_never_tier_natives_and_server_capabilities() {
    // The resource asks for server-scope capabilities next to a grantable client one; the operator approved only
    // the client one. Server scopes never bind on the client (and need no client approval).
    let probe = resource_with(
        "probe",
        "[sides.sim]\nentry = \"sim/main.luau\"\n",
        "\n[capabilities]\nrequest = [\"kv\", \"http\", \"player-control\"]\n[capabilities.http]\ndestinations = [\"api.example.org\"]\n",
        &[
            ("client/main.luau", PROBE_NATIVES),
            (
                "sim/main.luau",
                "local vn = require('@vn/sim')\nvn.log.info('sim side: never on clients')\n",
            ),
        ],
    );
    let plain = client_resource("plain", "", PROBE_NATIVES);
    let (mem, signed) = mem_world(&[probe, plain]);
    let mut rig = Rig::new("scenario=idle", scripts_config(Some(mem)));
    rig.scripts()
        .on_resource_list(list(&signed, &[&["player-control"], &[]]));
    running(&mut rig, "probe");
    running(&mut rig, "plain");
    let never = "mock.write_file:capability mock.open_socket:capability \
                 mock.friends_list:capability mock.save_game:capability \
                 mock.telemetry_ping:capability mock.spawn_process:capability \
                 mock.mystery:capability";
    let always = "mock.echo mock.entity_count mock.hud_text mock.camera_shake mock.play_sound mock.input_state \
                  mock.local_effect";
    assert_eq!(
        rig.logs_of("probe"),
        [
            format!("{always} mock.set_owned_velocity:capability mock.warp_player {never}"),
            "nil nil nil table".to_owned()
        ],
        "always-tier natives resolve; player-control only with its approval; never-tier natives never resolve; \
         http, kv and eval are absent; net is the client net (emit/on)"
    );
    assert_eq!(
        rig.logs_of("plain"),
        [
            format!(
                "{always} mock.set_owned_velocity:capability mock.warp_player:capability {never}"
            ),
            "nil nil nil table".to_owned()
        ]
    );
    match rig.native(NATIVE_FORBIDDEN_CALLS, vec![]) {
        NativeValue::I64(n) => assert_eq!(n, 0, "no never-tier native ever reached the adapter"),
        other => panic!("{other:?}"),
    }
    let s = rig.scripts().stats();
    assert_eq!(
        s.natives_dropped, 7,
        "the seven never-tier natives of the mock's file: {s:?}"
    );
}

#[test]
fn a_grantable_capability_without_the_operator_approval_refuses_the_load() {
    let driver = client_resource(
        "driver",
        "\n[capabilities]\nrequest = [\"world-owned-write\"]\n",
        PROBE_NATIVES,
    );
    let (mem, signed) = mem_world(&[driver]);
    let mut rig = Rig::new("scenario=idle", scripts_config(Some(mem)));
    // The operator approved something else, and a server-scope capability, which cannot approve client code.
    rig.scripts()
        .on_resource_list(list(&signed, &[&["player-control", "kv"]]));
    rig.until(WAIT, "driver refused", |st| {
        matches!(
            st.scripts.status(&rid("driver")),
            Some(ResourceStatus::Failed(_))
        )
    });
    let Some(ResourceStatus::Failed(why)) = rig.scripts().status(&rid("driver")) else {
        unreachable!()
    };
    assert!(why.contains("world-owned-write"), "{why}");
    assert_eq!(rig.native_calls(NATIVE_ECHO), 0);
}

const MIC: &str = "\n[capabilities]\nrequest = [\"microphone\"]\n";

fn consent_rig(adapter: &str, dev_world: bool) -> Rig {
    let voice = client_resource(
        "voice",
        MIC,
        "local vn = require('@vn/client')\nvn.log.info('voice up')\n",
    );
    let (mem, signed) = mem_world(&[voice]);
    let mut rig = Rig::new(adapter, scripts_config(Some(mem)));
    assert!(rig.scripts().set_profile(dev_world));
    rig.scripts()
        .on_resource_list(list(&signed, &[&["microphone"]]));
    rig
}

fn indicator(rig: &mut Rig) -> i64 {
    match rig.native(NATIVE_CONSENT_INDICATOR, vec![]) {
        NativeValue::I64(n) => n,
        other => panic!("{other:?}"),
    }
}

fn prompts(rig: &mut Rig) -> i64 {
    match rig.native(NATIVE_CONSENT_PROMPTS, vec![]) {
        NativeValue::I64(n) => n,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_consent_gated_capability_binds_after_a_deliberate_confirm() {
    let mut rig = consent_rig("scenario=idle;consent=grant;consent_after_ms=700", false);
    rig.until(WAIT, "the prompt", |st| {
        st.scripts.status(&rid("voice")) == Some(ResourceStatus::AwaitingConsent)
    });
    // The resource does not start while the prompt is up.
    rig.frames(20);
    assert_eq!(
        rig.scripts().status(&rid("voice")),
        Some(ResourceStatus::AwaitingConsent)
    );
    assert!(rig.logs_of("voice").is_empty());
    running(&mut rig, "voice");
    assert_eq!(
        rig.scripts().consented(&rid("voice")),
        BTreeSet::from([Capability::Microphone])
    );
    rig.frames(1);
    assert_eq!(
        indicator(&mut rig),
        i64::from(ConsentKind::Microphone.bit()),
        "the in-use indicator is on"
    );
    assert_eq!(prompts(&mut rig), 1);
    let s = rig.scripts().stats();
    assert_eq!(
        (s.consent_prompts, s.consent_granted, s.consent_refused),
        (1, 1, 0)
    );
    // Unloading the resource turns the indicator off.
    rig.scripts().on_resource_list(ResourceList {
        origin: "https://assets.test".into(),
        resources: vec![],
    });
    rig.frames(2);
    assert_eq!(indicator(&mut rig), 0);
}

#[test]
fn a_confirm_within_500_ms_of_the_prompt_is_refused() {
    // The adapter claims the player confirmed after 100 ms: not a deliberate confirm (contracts §5.12).
    let mut rig = consent_rig("scenario=idle;consent=grant;consent_after_ms=100", false);
    running(&mut rig, "voice");
    assert!(rig.scripts().consented(&rid("voice")).is_empty());
    let s = rig.scripts().stats();
    assert_eq!(
        (s.consent_prompts, s.consent_granted, s.consent_refused),
        (1, 0, 1)
    );
    rig.frames(1);
    assert_eq!(indicator(&mut rig), 0);
}

#[test]
fn refused_and_impossible_prompts_fail_closed() {
    // Denied by the player.
    let mut rig = consent_rig("scenario=idle;consent=deny;consent_after_ms=700", false);
    running(&mut rig, "voice");
    assert!(rig.scripts().consented(&rid("voice")).is_empty());
    assert_eq!(rig.scripts().stats().consent_refused, 1);
    // An adapter that cannot prompt: nothing is shown, nothing is granted.
    let mut rig = consent_rig("scenario=idle;consent=none", false);
    running(&mut rig, "voice");
    assert!(rig.scripts().consented(&rid("voice")).is_empty());
    assert_eq!(prompts(&mut rig), 0);
    // A prompt nobody answers is refused after the timeout (120 s of frame time).
    let mut rig = consent_rig("scenario=idle;consent=pending", false);
    rig.until(WAIT, "the prompt", |st| {
        st.scripts.status(&rid("voice")) == Some(ResourceStatus::AwaitingConsent)
    });
    rig.frames(60);
    assert_eq!(
        rig.scripts().status(&rid("voice")),
        Some(ResourceStatus::AwaitingConsent)
    );
    let frames =
        (vn_client_core::script::consent::PROMPT_TIMEOUT.as_micros() / u128::from(DT)) as u32;
    rig.frames(frames);
    running(&mut rig, "voice");
    assert!(rig.scripts().consented(&rid("voice")).is_empty());
    assert_eq!(rig.scripts().stats().consent_refused, 1);
}

#[test]
fn dev_worlds_never_grant_consent_gated_capabilities() {
    let mut rig = consent_rig("scenario=idle;consent=grant;consent_after_ms=700", true);
    running(&mut rig, "voice");
    assert!(rig.scripts().consented(&rid("voice")).is_empty());
    assert_eq!(prompts(&mut rig), 0, "no prompt is even shown");
    assert_eq!(rig.scripts().stats().consent_refused, 1);
}

#[test]
fn a_session_shows_at_most_eight_consent_prompts() {
    // Ten resources each ask for the microphone: the first eight get a prompt, the rest are refused without one.
    let resources: Vec<DevResource> = (0..10)
        .map(|i| {
            client_resource(
                &format!("voice{i}"),
                MIC,
                "local vn = require('@vn/client')\nvn.log.info('up')\n",
            )
        })
        .collect();
    let (mem, signed) = mem_world(&resources);
    let mut rig = Rig::new(
        "scenario=idle;consent=grant;consent_after_ms=600",
        scripts_config(Some(mem)),
    );
    let approvals: Vec<&[&str]> = vec![&["microphone"]; 10];
    rig.scripts().on_resource_list(list(&signed, &approvals));
    for i in 0..10 {
        running(&mut rig, &format!("voice{i}"));
    }
    let max = vn_client_core::script::consent::MAX_PROMPTS_PER_SESSION;
    let s = rig.scripts().stats();
    assert_eq!(
        (s.consent_prompts, s.consent_granted, s.consent_refused),
        (u64::from(max), u64::from(max), 10 - u64::from(max)),
        "{s:?}"
    );
    assert_eq!(prompts(&mut rig), i64::from(max));
    let granted = (0..10)
        .filter(|i| {
            !rig.scripts()
                .consented(&rid(&format!("voice{i}")))
                .is_empty()
        })
        .count();
    assert_eq!(granted, max as usize);
}

#[test]
fn production_worlds_never_fetch_assets_from_private_addresses() {
    let hello = client_resource("hello", "", HELLO);
    let signed = signer().sign(&hello).unwrap();
    let assets = AssetsDouble::spawn().unwrap();
    assets.publish(&signed);
    let origin_list = ResourceList {
        origin: assets.origin(),
        resources: vec![signed.entry(&[])],
    };
    // Production (the default): 127.0.0.1 is refused before any connection.
    let mut cfg = scripts_config(None);
    cfg.tls_roots_pem = Some(assets.ca_pem());
    let mut rig = Rig::new("scenario=idle", cfg);
    rig.scripts().on_resource_list(origin_list.clone());
    rig.until(WAIT, "the private origin refused", |st| {
        matches!(
            st.scripts.status(&rid("hello")),
            Some(ResourceStatus::Failed(_))
        )
    });
    let Some(ResourceStatus::Failed(why)) = rig.scripts().status(&rid("hello")) else {
        unreachable!()
    };
    assert!(why.contains("non-public"), "{why}");
    assert_eq!(assets.requests(), 0, "no request reached the origin");
    assert_eq!(assets.connections(), 0, "nothing dialled the origin");
    assert_eq!(rig.scripts().stats().integrity_failures, 0);
    // A dev world on a development host (the host's explicit flag) may use a loopback origin.
    let mut cfg = scripts_config(None);
    cfg.tls_roots_pem = Some(assets.ca_pem());
    cfg.allow_private_dev_origins = true;
    let mut rig = Rig::new("scenario=idle", cfg);
    assert!(rig.scripts().set_profile(true));
    rig.scripts().on_resource_list(origin_list);
    running(&mut rig, "hello");
    assert!(assets.requests() >= 3);
}

/// A transport that records what each request asked for and serves nothing. A naive transport would honour
/// `allow_private` as given, so this shows exactly what the script host asks for (W3secu-2: the job-level rule).
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<(String, bool)>>>);

impl Fetch for Recorder {
    fn get(
        &self,
        origin: &str,
        _path: &str,
        _max: u64,
        allow_private: bool,
        _cancel: &AtomicBool,
    ) -> Result<Vec<u8>, FetchError> {
        if let Ok(mut v) = self.0.lock() {
            v.push((origin.to_owned(), allow_private));
        }
        Err(FetchError::NotFound)
    }
}

impl Recorder {
    fn asked(&self) -> Vec<(String, bool)> {
        self.0.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

/// The dev-server double (it always announces the dev profile in `Welcome`) listing `signed` at `origin`.
fn dev_world_listing(origin: String, signed: &SignedResource) -> DevServerConfig {
    DevServerConfig {
        scripts: DevScripts {
            list: Some(ResourceList {
                origin,
                resources: vec![signed.entry(&[])],
            }),
            greet: Vec::new(),
        },
        ..DevServerConfig::default()
    }
}

/// Run until `name` failed; its reason.
fn refused(rig: &mut Rig, name: &str) -> String {
    let id = rid(name);
    rig.until(WAIT, &format!("{name} refused"), |st| {
        matches!(st.scripts.status(&id), Some(ResourceStatus::Failed(_)))
    });
    match rig.scripts().status(&id) {
        Some(ResourceStatus::Failed(why)) => why,
        other => panic!("{name}: {other:?}"),
    }
}

/// A world on the internet (the in-memory network places the game server on a public address).
fn public_server() -> SocketAddr {
    SocketAddr::from(([1, 1, 1, 1], 40_000))
}

/// W3secu-2 regression: a server announcing `dev` names an assets origin on the player's own machine. A client with
/// the web PKI roots and no host flag never dials it, whether the game server is on loopback (the HTTPS transport's
/// gate) or on the internet (there the script host does not even ask for a private origin).
#[test]
fn a_server_claiming_dev_never_gets_a_private_origin_fetch_from_a_web_pki_client() {
    let hello = client_resource("hello", "", HELLO);
    let signed = signer().sign(&hello).unwrap();
    let assets = AssetsDouble::spawn().unwrap();
    assets.publish(&signed);

    // The real HTTPS transport with the web PKI roots, a local game server claiming dev.
    let mut rig = Rig::with_server(
        "scenario=idle",
        scripts_config(None),
        dev_world_listing(assets.origin(), &signed),
    );
    let why = refused(&mut rig, "hello");
    assert!(why.contains("non-public"), "{why}");
    assert_eq!(rig.scripts().stats().integrity_failures, 0);
    drop(rig);

    // A public game server claiming dev: the script host asks for public addresses only.
    let rec = Recorder::default();
    let mut cfg = scripts_config(None);
    cfg.fetch = Some(Box::new(rec.clone()));
    let mut rig = Rig::with_server_at(
        "scenario=idle",
        cfg,
        dev_world_listing(assets.origin(), &signed),
        public_server(),
    );
    refused(&mut rig, "hello");
    assert!(!rig.scripts().private_origins_allowed());
    let asked = rec.asked();
    assert!(!asked.is_empty(), "the job reached the transport");
    assert!(
        asked
            .iter()
            .all(|(o, private)| *o == assets.origin() && !private),
        "a public world's dev claim asked for a private origin: {asked:?}"
    );
    drop(rig);

    // The same world over HTTPS: refused before any connection.
    let mut rig = Rig::with_server_at(
        "scenario=idle",
        scripts_config(None),
        dev_world_listing(assets.origin(), &signed),
        public_server(),
    );
    let why = refused(&mut rig, "hello");
    assert!(why.contains("non-public"), "{why}");
    assert_eq!(
        (assets.requests(), assets.connections()),
        (0, 0),
        "nothing ever dialled the private origin"
    );
}

/// W3secu-2 regression (wave 5): a host that pins the assets roots but did not set its dev flag never dials a private
/// origin, even for a dev world on loopback with the right CA. Before the fix `HttpsFetch` inferred the dev
/// permission from pinned roots and the script host asked whenever `Welcome` said `dev`: the resource below ran.
/// The job-level rule is checked too: a public world claiming dev makes a pinned-roots host ask for nothing private.
#[test]
fn pinned_roots_without_the_host_dev_flag_never_dial_a_private_origin() {
    let hello = client_resource("hello", "", HELLO);
    let signed = signer().sign(&hello).unwrap();
    let assets = AssetsDouble::spawn().unwrap();
    assets.publish(&signed);

    let mut cfg = scripts_config(None);
    cfg.tls_roots_pem = Some(assets.ca_pem());
    let mut rig = Rig::with_server(
        "scenario=idle",
        cfg,
        dev_world_listing(assets.origin(), &signed),
    );
    let why = refused(&mut rig, "hello");
    assert!(why.contains("non-public"), "{why}");
    assert_eq!(
        (assets.requests(), assets.connections()),
        (0, 0),
        "nothing ever dialled the private origin"
    );
    let s = rig.scripts().stats();
    assert_eq!((s.resources_running, s.integrity_failures), (0, 0), "{s:?}");
    drop(rig);

    // Before the fix the job asked for a private origin on the server's word alone (`profile == Dev`).
    let rec = Recorder::default();
    let mut cfg = scripts_config(None);
    cfg.tls_roots_pem = Some(assets.ca_pem());
    cfg.fetch = Some(Box::new(rec.clone()));
    let mut rig = Rig::with_server_at(
        "scenario=idle",
        cfg,
        dev_world_listing(assets.origin(), &signed),
        public_server(),
    );
    refused(&mut rig, "hello");
    assert!(!rig.scripts().private_origins_allowed());
    let asked = rec.asked();
    assert!(
        !asked.is_empty() && asked.iter().all(|(_, private)| !private),
        "{asked:?}"
    );
}

/// A true local dev world still works: a development host (pinned CA and the explicit dev flag) in session with a
/// dev world on loopback downloads, verifies and runs its resources from the loopback origin. The flag is the host's
/// explicit choice, so it also holds for a dev world at any other address.
#[test]
fn a_local_dev_world_on_a_development_host_runs_its_resources() {
    let hello = client_resource("hello", "", HELLO);
    let signed = signer().sign(&hello).unwrap();
    let assets = AssetsDouble::spawn().unwrap();
    assets.publish(&signed);

    let mut cfg = scripts_config(None);
    cfg.tls_roots_pem = Some(assets.ca_pem());
    cfg.allow_private_dev_origins = true;
    let mut rig = Rig::with_server(
        "scenario=idle",
        cfg,
        dev_world_listing(assets.origin(), &signed),
    );
    running(&mut rig, "hello");
    assert!(rig.scripts().private_origins_allowed());
    assert!(assets.requests() >= 3 && assets.connections() >= 3);
    let s = rig.scripts().stats();
    assert_eq!(
        (
            s.resources_running,
            s.resources_failed,
            s.integrity_failures
        ),
        (1, 0, 0),
        "{s:?}"
    );
    drop(rig);

    let rec = Recorder::default();
    let mut cfg = scripts_config(None);
    cfg.allow_private_dev_origins = true;
    cfg.fetch = Some(Box::new(rec.clone()));
    let mut rig = Rig::with_server_at(
        "scenario=idle",
        cfg,
        dev_world_listing(assets.origin(), &signed),
        public_server(),
    );
    refused(&mut rig, "hello");
    assert!(rig.scripts().private_origins_allowed());
    assert!(rec.asked().iter().all(|(_, private)| *private));
}
