// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn deploy`: hosting artefacts for a world (contracts §4.1 `deploy/`, §5.15 "Delivery"; ADR-0001 rev 4 §8).
//!
//! | Command | State |
//! |---|---|
//! | `vn deploy render <systemd\|compose\|k8s>` | the generic manifests plus this world's overlay from `world.toml` ([`render`]) |
//! | `vn deploy lint [path...]` | settings that defeat the sandbox, TD4 or B10 in deployment files ([`lint`]) |
//! | `vn deploy` | the resource rollout to a running world (contracts §5.6 "Cluster deploy"): `TODO(M3)`, it needs the server-side rolling and epoch switch |
//!
//! `<world>/deploy.toml` ([`topology`]) describes how the internet reaches the world, for `vn doctor --exposure`.
//! The generic manifests are compiled into `vn` ([`GENERIC`]), byte for byte the files in `deploy/`, so rendering
//! needs no checkout.

pub mod lint;
pub mod render;
pub mod topology;

use std::path::{Path, PathBuf};

/// The generic manifests in `deploy/`, by path relative to it.
pub const GENERIC: &[(&str, &str)] = &[
    (
        "container/Dockerfile",
        include_str!("../../../deploy/container/Dockerfile"),
    ),
    (
        "compose/compose.yaml",
        include_str!("../../../deploy/compose/compose.yaml"),
    ),
    (
        "compose/compose.front.yaml",
        include_str!("../../../deploy/compose/compose.front.yaml"),
    ),
    (
        "k8s/statefulset.yaml",
        include_str!("../../../deploy/k8s/statefulset.yaml"),
    ),
    (
        "k8s/service.yaml",
        include_str!("../../../deploy/k8s/service.yaml"),
    ),
    (
        "k8s/networkpolicy.yaml",
        include_str!("../../../deploy/k8s/networkpolicy.yaml"),
    ),
    (
        "k8s/kustomization.yaml",
        include_str!("../../../deploy/k8s/kustomization.yaml"),
    ),
    (
        "k8s/selftest-job.yaml",
        include_str!("../../../deploy/k8s/selftest-job.yaml"),
    ),
    (
        "systemd/vn-world@.service",
        include_str!("../../../deploy/systemd/vn-world@.service"),
    ),
    (
        "systemd/90-vinetwork.conf",
        include_str!("../../../deploy/systemd/90-vinetwork.conf"),
    ),
];

/// One embedded generic manifest.
pub fn generic(rel: &str) -> Result<&'static str, String> {
    GENERIC
        .iter()
        .find(|(p, _)| *p == rel)
        .map(|(_, t)| *t)
        .ok_or_else(|| format!("internal: deploy/{rel} is not embedded"))
}

/// The message of `vn deploy` without a subcommand: the resource rollout is not implemented.
#[must_use]
pub fn rollout_todo() -> String {
    crate::todo::Todo {
        command: "deploy",
        milestone: "M3",
        what: "roll verified resources out to a running world: signatures and resources.lock attestations on every \
               node, schema diff, rolling switch (N and N-1) or epoch switch (contracts §5.6); vn-server has no \
               deploy API yet. Available now: `vn deploy render <systemd|compose|k8s>` and `vn deploy lint`",
    }
    .message()
}

/// `vn deploy render`: renders and writes; returns the report to print.
pub fn render_cmd(o: &render::Options, out: &Path, force: bool) -> Result<String, String> {
    let view = crate::doctor::WorldView::load(&o.world)
        .map_err(|e| format!("{}: {e}", o.world.join(crate::world::CONFIG_FILE).display()))?;
    let r = render::render(o, &view)?;
    let written = render::write(out, &r, force)?;
    let mut s = String::new();
    for w in &r.warnings {
        s.push_str(&format!("warning: {w}\n"));
    }
    for p in &written {
        s.push_str(&format!("wrote {}\n", p.display()));
    }
    s.push_str("next:\n");
    for n in &r.next {
        s.push_str(&format!("  {n}\n"));
    }
    Ok(s)
}

/// `vn deploy lint`: (report, any error). No paths: the generic manifests embedded in `vn`.
#[must_use]
pub fn lint_cmd(paths: &[PathBuf]) -> (String, bool) {
    let (findings, checked) = if paths.is_empty() {
        let mut n = 0usize;
        let f: Vec<lint::Finding> = GENERIC
            .iter()
            .filter_map(|(rel, text)| {
                let p = Path::new("deploy").join(rel);
                lint::kind_of(&p).map(|k| {
                    n += 1;
                    lint::lint_text(&p, k, text)
                })
            })
            .flatten()
            .collect();
        (f, n)
    } else {
        lint::lint_paths(paths)
    };
    let errors = findings.iter().any(|f| f.level == lint::Level::Error);
    (lint::render(&findings, checked), errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    fn repo_deploy() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy")
    }

    #[test]
    fn embedded_manifests_are_the_files_in_deploy() {
        for (rel, text) in GENERIC {
            let disk = std::fs::read_to_string(repo_deploy().join(rel)).unwrap();
            assert_eq!(&disk, text, "{rel}");
            assert!(
                text.contains("SPDX-License-Identifier: MIT OR Apache-2.0"),
                "{rel}"
            );
        }
    }

    #[test]
    fn the_repository_deploy_tree_lints_clean() {
        let (report, errors) = lint_cmd(&[repo_deploy()]);
        assert!(!errors, "{report}");
        assert!(report.contains(": 0 error(s), 0 warning(s)"), "{report}");
        let (report, errors) = lint_cmd(&[]);
        assert!(
            !errors && report.contains("0 error(s), 0 warning(s)"),
            "{report}"
        );
    }

    #[test]
    fn deploy_subcommands_parse_and_bare_deploy_stays_a_todo() {
        for args in [
            &["deploy"][..],
            &["deploy", "render", "compose"],
            &[
                "deploy", "render", "k8s", "--out", "x", "--image", "r/i:1", "--uid", "20001",
                "--memory", "4G", "--pids", "100", "--force",
            ],
            &["deploy", "render", "systemd", "--user", "vn-a"],
            &["deploy", "lint"],
            &["deploy", "lint", "deploy/", "x.service"],
        ] {
            assert!(
                crate::Cli::try_parse_from(std::iter::once("vn").chain(args.iter().copied()))
                    .is_ok(),
                "vn {args:?}"
            );
        }
        let m = rollout_todo();
        assert!(
            m.contains("TODO(M3)")
                && m.contains("not implemented yet")
                && m.contains("deploy render"),
            "{m}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn render_command_reads_world_toml_and_writes_files() {
        let t = tempfile::tempdir().unwrap();
        let w = t.path().join("w");
        crate::world::init(&crate::world::InitOptions {
            world_dir: w.clone(),
            name: "alpha".into(),
            partitions: crate::world::DEFAULT_PARTITIONS,
            profile: crate::world::Profile::Production,
            root_key: crate::world::RootKeyOut::File(t.path().join("root.pem")),
            world_id: Some(vn_types::WorldId::new(11)),
            now: vn_types::UnixMillis::new(1_900_000_000_000),
        })
        .unwrap();
        let mut o = render::Options {
            world: w.clone(),
            target: render::Target::Compose,
            image: render::DEFAULT_IMAGE.into(),
            uid: render::DEFAULT_UID,
            user: None,
            memory: render::parse_size(render::DEFAULT_MEMORY).unwrap(),
            pids: render::DEFAULT_PIDS,
        };
        // A fresh world binds loopback: refused for containers, with the fix in the message.
        let e = render_cmd(&o, &t.path().join("out"), false).unwrap_err();
        assert!(e.contains("0.0.0.0:47000"), "{e}");
        // systemd accepts it (a staging world) and writes the drop-in.
        o.target = render::Target::Systemd;
        let out = t.path().join("sd");
        let report = render_cmd(&o, &out, false).unwrap();
        assert!(
            report.contains("warning:") && report.contains("systemctl"),
            "{report}"
        );
        assert!(out.join("vn-world@alpha.service.d/10-world.conf").is_file());
        assert!(render_cmd(&o, &out, false).unwrap_err().contains("--force"));
        // A missing world names its config file.
        o.world = t.path().join("nope");
        assert!(
            render_cmd(&o, &out, true)
                .unwrap_err()
                .contains("world.toml")
        );
    }
}
