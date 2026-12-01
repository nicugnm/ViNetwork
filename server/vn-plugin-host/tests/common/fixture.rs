// SPDX-License-Identifier: MIT OR Apache-2.0
//! Finds the fault-injection fixture plugin (`libvn_plugin_host_fixture.so`) that cargo built as a dev-dependency
//! cdylib of this crate. Shared by the integration tests and the bench (`#[path]`-mounted).
//!
//! Cargo does not expose a dependency's cdylib path to tests (artifact dependencies are unstable), and its target
//! layout changed (cargo ≥ 1.9x puts every unit in `<profile>/build/<package>/<hash>/out/`; older ones use
//! `<profile>/deps/`). So: walk up from the running binary to the profile directory (the one holding `.cargo-lock`)
//! and take the newest `libvn_plugin_host_fixture*.so` from either layout.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

const STEM: &str = "libvn_plugin_host_fixture";

fn candidates(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with(STEM) && n.ends_with(".so") {
            out.push(e.path());
        }
    }
}

/// The fixture plugin's shared object; panics with a clear message if cargo did not build it.
pub fn fixture_so() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let profile = exe
        .ancestors()
        .skip(1)
        .find(|a| a.join(".cargo-lock").exists())
        .unwrap_or_else(|| panic!("no cargo profile directory above {}", exe.display()))
        .to_path_buf();
    let mut found = Vec::new();
    candidates(&profile, &mut found);
    candidates(&profile.join("deps"), &mut found);
    if let Ok(rd) = std::fs::read_dir(profile.join("build").join("vn-plugin-host-fixture")) {
        for e in rd.flatten() {
            candidates(&e.path().join("out"), &mut found);
        }
    }
    found
        .into_iter()
        .filter_map(|p| {
            let t = std::fs::metadata(&p).and_then(|m| m.modified()).ok()?;
            Some((t, p))
        })
        .max_by_key(|(t, _): &(SystemTime, PathBuf)| *t)
        .map(|(_, p)| p)
        .unwrap_or_else(|| {
            panic!(
                "{STEM}.so was not built (dev-dependency cdylib) under {}",
                profile.display()
            )
        })
}
