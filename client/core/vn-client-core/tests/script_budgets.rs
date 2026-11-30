// SPDX-License-Identifier: MIT OR Apache-2.0
//! Client script budgets (contracts §5.10, all [INVENTED] there): 8 ms per entry hard (the CPU watchdog kills the
//! entry), 3 kills in 60 s suspend the resource on this client, and 2 ms of script time per frame soft: above it,
//! work beyond a resource's reservation is deferred to the next frame and a resource whose 1 s average exceeds its
//! class ceiling is throttled.
//!
//! These tests measure real CPU time, so they run one at a time (a process-wide lock) and calibrate the busy loop
//! against this machine instead of assuming its speed.

mod common;

use std::sync::Mutex;
use std::time::Duration;

use common::*;
use vn_client_core::ResourceStatus;
use vn_client_core::script::{ENTRY_HARD_DEADLINE, FRAME_SOFT_BUDGET};
use vn_client_core::scriptwire::ResourceList;
use vn_types::ResourceId;

static SERIAL: Mutex<()> = Mutex::new(());
const WAIT: Duration = Duration::from_secs(30);

fn rid(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
}

/// A rig running `resources` (in-memory origin, no approvals).
fn rig_with(resources: &[vn_client_core::devassets::DevResource]) -> Rig {
    let (mem, signed) = mem_world(resources);
    let mut rig = Rig::new("scenario=idle", scripts_config(Some(mem)));
    rig.scripts().on_resource_list(ResourceList {
        origin: "https://assets.test".into(),
        resources: signed.iter().map(|s| s.entry(&[])).collect(),
    });
    for r in resources {
        let id = r.name.clone();
        rig.until(WAIT, &format!("{id} running"), |st| {
            st.scripts.status(&id) == Some(ResourceStatus::Running)
        });
    }
    rig
}

fn cpu_of(rig: &mut Rig, name: &str) -> Duration {
    let id = rid(name);
    rig.scripts()
        .executor()
        .unwrap()
        .monitor()
        .into_iter()
        .find(|r| r.resource == id)
        .map(|r| r.counters.cpu)
        .unwrap()
}

/// Busy-loop iterations that take about `target` of script time on this machine (measured with a calibration
/// resource whose single entry runs a fixed loop).
fn iterations_for(target: Duration) -> u64 {
    const CAL: u64 = 200_000;
    let src = format!(
        "local vn = require('@vn/client')\nvn.on('resource.start', function()\n local x = 0\n for i = 1, {CAL} do x = x + i % 7 end\n vn.log.info(tostring(x > 0))\nend)\n"
    );
    let cal = client_resource("calibrate", "\n[budget]\nclass = \"heavy\"\n", &src);
    let mut rig = rig_with(&[cal]);
    let used = cpu_of(&mut rig, "calibrate").max(Duration::from_micros(10));
    let per_iter = used.as_nanos() as f64 / CAL as f64;
    (target.as_nanos() as f64 / per_iter) as u64
}

#[test]
fn an_endless_entry_is_killed_at_8_ms_and_three_kills_suspend_the_resource() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let spin = client_resource(
        "spin",
        "",
        "local vn = require('@vn/client')\nvn.timers.every(33, function() while true do end end)\n",
    );
    let steady = client_resource(
        "steady",
        "",
        "local vn = require('@vn/client')\nlocal n = 0\nvn.timers.every(33, function() n = n + 1 end)\n",
    );
    let mut rig = rig_with(&[spin, steady]);
    // The first tick may already have fired (and been killed) while the rig waited for both resources to start.
    let mut kills_seen = rig.scripts().stats().entries_killed;
    for _ in 0..240 {
        let before = rig.scripts().stats().entries_killed;
        rig.frame();
        let s = rig.scripts().stats();
        if s.entries_killed > before {
            kills_seen += 1;
            // The kill frame ran the entry up to the hard deadline, not much longer.
            assert!(
                Duration::from_micros(s.last_frame_us) >= ENTRY_HARD_DEADLINE,
                "killed after {} us",
                s.last_frame_us
            );
        }
        if s.resources_suspended == 1 {
            break;
        }
    }
    let s = rig.scripts().stats();
    assert_eq!(kills_seen, 3, "every kill was seen: {s:?}");
    assert_eq!(
        (s.entries_killed, s.resources_suspended, s.escalations),
        (3, 1, 0),
        "{s:?}"
    );
    assert!(rig.scripts().executor().unwrap().is_suspended(&rid("spin")));
    // Suspended: it never runs again; its neighbour keeps running.
    let steady_cpu = cpu_of(&mut rig, "steady");
    rig.frames(60);
    assert_eq!(rig.scripts().stats().entries_killed, 3);
    assert!(
        cpu_of(&mut rig, "steady") > steady_cpu,
        "the other resource still runs"
    );
    assert_eq!(
        rig.scripts().status(&rid("steady")),
        Some(ResourceStatus::Running)
    );
}

#[test]
fn script_time_above_the_2_ms_frame_budget_is_deferred_then_throttled() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // Each entry burns about 4 ms: over the 2 ms soft budget, under the 8 ms hard deadline.
    let n = iterations_for(Duration::from_millis(4));
    let src = format!(
        "local vn = require('@vn/client')\nlocal function burn()\n local x = 0\n for i = 1, {n} do x = x + i % 7 end\n return x\nend\nvn.timers.every(33, burn)\nvn.timers.every(33, burn)\n"
    );
    let hog = client_resource("hog", "\n[budget]\nclass = \"heavy\"\n", &src);
    let mut rig = rig_with(&[hog]);
    let frames = 120u32;
    let start_cpu = cpu_of(&mut rig, "hog");
    rig.frames(frames);
    let used = cpu_of(&mut rig, "hog").saturating_sub(start_cpu);
    let s = rig.scripts().stats();
    let deferred = rig
        .scripts()
        .executor()
        .unwrap()
        .monitor()
        .into_iter()
        .find(|r| r.resource == rid("hog"))
        .map(|r| r.counters.deferred)
        .unwrap();
    assert!(
        s.frames_over_budget > 0,
        "frames over {FRAME_SOFT_BUDGET:?}: {s:?}"
    );
    assert!(
        deferred > 0,
        "the second timer's entry is deferred once the frame is over budget"
    );
    // Both 33 ms timers fire on every other frame: unthrottled that is about 4 ms of script time per frame; the
    // heavy class's 1 ms per frame ceiling (1 s average) holds it near 1 ms per frame.
    let unthrottled = Duration::from_millis(4) * frames;
    assert!(
        used < unthrottled / 3,
        "used {used:?} of script time in {frames} frames (unthrottled ~{unthrottled:?})"
    );
    assert_eq!((s.entries_killed, s.escalations), (0, 0), "{s:?}");
    assert_eq!(
        rig.scripts().status(&rid("hog")),
        Some(ResourceStatus::Running)
    );
}
