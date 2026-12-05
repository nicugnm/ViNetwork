// SPDX-License-Identifier: MIT OR Apache-2.0
//! Client script budgets (contracts §5.10, all [INVENTED] there): 8 ms per entry hard (the CPU watchdog kills the
//! entry), 3 kills in 60 s suspend the resource on this client, and 2 ms of script time per frame soft: above it,
//! work beyond a resource's reservation is deferred to the next frame and a resource whose 1 s average exceeds its
//! class ceiling is throttled.
//!
//! These tests measure real CPU time, so they run one at a time (a process-wide lock) and calibrate the busy loop
//! against this machine instead of assuming its speed. A calibration is only a rough guide on a loaded host: the
//! thread CPU clock may charge the same loop several times its calibrated cost (another core type, a hypervisor that
//! takes the CPU away), so workloads keep a wide margin to every threshold they must not cross.

mod common;

use std::sync::Mutex;
use std::time::Duration;

use common::*;
use vn_client_core::ResourceStatus;
use vn_client_core::script::{ENTRY_HARD_DEADLINE, FRAME_SOFT_BUDGET};
use vn_client_core::scriptwire::ResourceList;
use vn_runtime_core::executor::LogLevel;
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

/// The busy loop's speed on this machine, measured with a calibration resource whose single entry runs a fixed loop.
#[derive(Debug, Clone, Copy)]
struct Calibration {
    /// Iterations of the calibration loop.
    iterations: u64,
    /// The calibration entry's CPU time.
    cpu: Duration,
}

impl Calibration {
    fn measure() -> Calibration {
        const CAL: u64 = 200_000;
        let src = format!(
            "local vn = require('@vn/client')\nvn.on('resource.start', function()\n local x = 0\n for i = 1, {CAL} do x = x + i % 7 end\n vn.log.info(tostring(x > 0))\nend)\n"
        );
        let cal = client_resource("calibrate", "\n[budget]\nclass = \"heavy\"\n", &src);
        let mut rig = rig_with(&[cal]);
        let cpu = cpu_of(&mut rig, "calibrate").max(Duration::from_micros(10));
        Calibration {
            iterations: CAL,
            cpu,
        }
    }

    /// Busy-loop iterations that take about `target` of script time at the calibrated speed.
    fn iterations_for(&self, target: Duration) -> u64 {
        let per_iter = self.cpu.as_nanos() as f64 / self.iterations as f64;
        (target.as_nanos() as f64 / per_iter) as u64
    }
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

/// The hog's timers (all 33 ms, so all fire on the same frame, every other frame).
const HOG_TIMERS: u32 = 16;
/// Script time of one hog entry at the calibrated speed. 16 x 0.5 ms = 8 ms of script time per firing frame, 4 x the
/// 2 ms soft budget; each entry stays 16 x under the 8 ms hard deadline. Small entries on purpose (C2-budgets, wave
/// 8): the thread CPU clock that enforces the deadline charged the same loop 2.0-2.45 x its calibrated cost under the
/// full workspace test run (hybrid cores, hypervisor time counted as running), so the earlier two 4 ms entries (a 2 x
/// margin) were killed at 8.3-9.8 ms of CPU now and then. The kill threshold itself is checked by the endless-entry
/// test (a kill frame lasts at least the hard deadline).
const HOG_ENTRY: Duration = Duration::from_micros(500);

#[test]
fn script_time_above_the_2_ms_frame_budget_is_deferred_then_throttled() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let cal = Calibration::measure();
    let n = cal.iterations_for(HOG_ENTRY);
    let src = format!(
        "local vn = require('@vn/client')\nlocal function burn()\n local x = 0\n for i = 1, {n} do x = x + i % 7 end\n return x\nend\nfor _ = 1, {HOG_TIMERS} do vn.timers.every(33, burn) end\n"
    );
    let hog = client_resource("hog", "\n[budget]\nclass = \"heavy\"\n", &src);
    let mut rig = rig_with(&[hog]);
    let frames = 120u32;
    let start_cpu = cpu_of(&mut rig, "hog");
    rig.frames(frames);
    let used = cpu_of(&mut rig, "hog").saturating_sub(start_cpu);
    let s = rig.scripts().stats();
    let row = rig
        .scripts()
        .executor()
        .unwrap()
        .monitor()
        .into_iter()
        .find(|r| r.resource == rid("hog"))
        .map(|r| r.counters)
        .unwrap();
    let deferred = row.deferred;
    // What the host said about the hog (a kill names the CPU time the entry used against its deadline).
    let host_said: Vec<String> = rig
        .scripts()
        .executor()
        .unwrap()
        .logs()
        .into_iter()
        .filter(|(r, level, _)| *r == rid("hog") && *level != LogLevel::Info)
        .map(|(_, _, m)| m)
        .collect();
    let why = format!(
        "{s:?}; {n} iterations from {cal:?}; hog: {} entries, cpu {:?}, peak entry {:?}, {} kills, {} deferred; \
         host: {host_said:?}",
        row.entries, row.cpu, row.cpu_peak_entry, row.kills, row.deferred
    );
    eprintln!("used {used:?} in {frames} frames; {why}");
    assert!(
        s.frames_over_budget > 0,
        "frames over {FRAME_SOFT_BUDGET:?}: {why}"
    );
    assert!(
        deferred > 0,
        "the timers' entries past the frame's budget are deferred: {why}"
    );
    // All timers fire on every other frame: unthrottled that is about 4 ms of script time per frame; the heavy
    // class's 1 ms per frame ceiling (1 s average) holds it near 1 ms per frame.
    let unthrottled = HOG_ENTRY * HOG_TIMERS / 2 * frames;
    assert!(
        used < unthrottled / 3,
        "used {used:?} of script time in {frames} frames (unthrottled ~{unthrottled:?}): {why}"
    );
    assert_eq!((s.entries_killed, s.escalations), (0, 0), "{why}");
    assert_eq!(
        rig.scripts().status(&rid("hog")),
        Some(ResourceStatus::Running)
    );
}
