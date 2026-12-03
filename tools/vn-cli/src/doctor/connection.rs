// SPDX-License-Identifier: MIT OR Apache-2.0
//! The configured connection hook and the resource grants (contracts J3 "Configured", ADR-0004 revision 4.3 item 4,
//! step-0 ruling R0-5 / W6secu-8): what `vn-server` refuses at start and reload, said before it is started.
//!
//! | Check | Fails when |
//! |---|---|
//! | `connection.hook` | `[connection] hook` names a resource that is not loaded, has no service side or is not approved for `connection.hook`; names a plugin (`plugin:<id>`) that `[[plugins.plugin]]` does not approve; is missing while a loaded resource requests `connection.hook`; `fail` is neither `closed` nor `open`. Warning: `fail = "open"` (admits on hook failure); `hook = "none"` while a loaded resource requests `connection.hook` (vn-server admits joins, J3; orchestrator ruling, wave 7). `hook = "none"` otherwise: ok, noting that every identity is admitted without an owner hook (`auth.hook_unconfigured`) |
//! | `resources.grants` | a `[resources.grants]` key names no loaded resource, or a grant is not a known capability |
//!
//! "Loaded" follows vn-server's `WorldResources::load`: the `[resources] load` directories, or in a dev world with an
//! empty `load` every directory of `resources/`. A dev world approves what each manifest requests plus its grants; a
//! production world only its grants. A resource's name, sides and requests come from its built manifest
//! (`resources/<dir>/vn-resource.toml`). The world file is parsed loosely here (vn-server's strict reader decides at
//! start); a section of the wrong shape is reported, never a panic.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use vn_runtime_core::capability::Capability;
use vn_runtime_core::manifest::Manifest;

use super::{Check, Status, check};
use crate::world;

/// Largest manifest read (bytes) `[INVENTED]`, as vn-server's bundle reader.
const MAX_MANIFEST: u64 = 1 << 20;

/// One loaded resource as far as these checks need it.
#[derive(Debug, Clone)]
struct Loaded {
    dir: String,
    name: String,
    has_service: bool,
    requests_hook: bool,
}

/// What the checks read from `world.toml` and `resources/`.
#[derive(Debug, Default)]
struct View {
    dev: bool,
    hook: Option<String>,
    fail: Option<String>,
    connection_problem: Option<String>,
    grants: BTreeMap<String, Vec<String>>,
    grants_problem: Option<String>,
    plugins: BTreeSet<String>,
    loaded: Vec<Loaded>,
    unreadable: Vec<String>,
}

fn strings(v: &toml::Value) -> Option<Vec<String>> {
    v.as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect()
}

fn view(world_dir: &Path, text: &str) -> Result<View, String> {
    let t: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut v = View {
        dev: t
            .get("world")
            .and_then(|w| w.get("profile"))
            .and_then(toml::Value::as_str)
            == Some("dev"),
        ..View::default()
    };
    match t.get("connection") {
        None => {}
        Some(toml::Value::Table(c)) => {
            for (k, x) in c {
                match (k.as_str(), x.as_str()) {
                    ("hook", Some(s)) => v.hook = Some(s.to_owned()),
                    ("fail", Some(s)) => v.fail = Some(s.to_owned()),
                    ("hook" | "fail", None) => {
                        v.connection_problem = Some(format!("[connection] {k} is not a string"));
                    }
                    _ => {}
                }
            }
        }
        Some(_) => v.connection_problem = Some("[connection] is not a table".into()),
    }
    let resources = match t.get("resources") {
        None => None,
        Some(toml::Value::Table(r)) => Some(r),
        Some(_) => return Err("[resources] is not a table".into()),
    };
    let load = match resources.and_then(|r| r.get("load")) {
        None => Vec::new(),
        Some(l) => strings(l).ok_or("[resources] load is not a list of directory names")?,
    };
    match resources.and_then(|r| r.get("grants")) {
        None => {}
        Some(toml::Value::Table(g)) => {
            for (name, caps) in g {
                match strings(caps) {
                    Some(c) => {
                        v.grants.insert(name.clone(), c);
                    }
                    None => {
                        v.grants_problem = Some(format!(
                            "[resources.grants] {name} is not a list of strings"
                        ));
                    }
                }
            }
        }
        Some(_) => v.grants_problem = Some("[resources.grants] is not a table".into()),
    }
    if let Some(list) = t
        .get("plugins")
        .and_then(|p| p.get("plugin"))
        .and_then(toml::Value::as_array)
    {
        for p in list {
            if let Some(id) = p.get("id").and_then(toml::Value::as_str) {
                v.plugins.insert(id.to_owned());
            }
        }
    }
    // The loaded set (vn-server `WorldResources::load`).
    let root = world_dir.join("resources");
    let mut dirs: Vec<String> = if load.is_empty() && v.dev {
        std::fs::read_dir(&root)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| !n.starts_with('.'))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        load
    };
    dirs.sort();
    dirs.dedup();
    for d in dirs {
        let path = root.join(&d).join("vn-resource.toml");
        let text = match std::fs::metadata(&path) {
            Ok(m) if m.len() <= MAX_MANIFEST && !d.contains(['/', '\\']) && d != ".." => {
                std::fs::read_to_string(&path).ok()
            }
            _ => None,
        };
        match text.as_deref().map(Manifest::parse) {
            Some(Ok(m)) => v.loaded.push(Loaded {
                dir: d,
                name: m.name.as_str().to_owned(),
                has_service: !m.services.is_empty(),
                requests_hook: m.request.capabilities.contains(&Capability::ConnectionHook),
            }),
            Some(Err(e)) => v.unreadable.push(format!("{d} ({e})")),
            None => v
                .unreadable
                .push(format!("{d} (no readable resources/{d}/vn-resource.toml)")),
        }
    }
    Ok(v)
}

/// True if `r` may register `connection.onRequest` / `onWaitlist` under this world's approvals.
fn approved_for_hook(v: &View, r: &Loaded) -> bool {
    (v.dev && r.requests_hook)
        || v.grants
            .get(&r.name)
            .is_some_and(|g| g.iter().any(|c| c == "connection.hook"))
}

fn hook_check(v: &View) -> Check {
    let name = "connection.hook";
    if let Some(p) = &v.connection_problem {
        return check(name, Status::Fail, p.clone());
    }
    let requesters: Vec<&str> = v
        .loaded
        .iter()
        .filter(|r| r.requests_hook)
        .map(|r| r.name.as_str())
        .collect();
    let fail_open = match v.fail.as_deref() {
        None | Some("closed") => false,
        Some("open") => true,
        Some(other) => {
            return check(
                name,
                Status::Fail,
                format!(
                    "[connection] fail = {other:?}: must be \"closed\" or \"open\" (contracts J3)"
                ),
            );
        }
    };
    let hook = v.hook.as_deref().map(str::trim);
    match hook {
        None if !requesters.is_empty() => check(
            name,
            Status::Fail,
            format!(
                "{} request connection.hook but [connection] hook is missing: vn-server refuses to start (contracts \
                 J3; name the resource that handles connection requests, e.g. hook = \"{}\", or hook = \"none\")",
                requesters.join(", "),
                requesters.first().copied().unwrap_or_default()
            ),
        ),
        // Orchestrator ruling (wave 7, G3/G5): vn-server admits joins with `none` (J3); a resource asking for the
        // hook under `none` is a likely misconfiguration, not an error.
        Some("none") if !requesters.is_empty() => check(
            name,
            Status::Warn,
            format!(
                "hook = \"none\" while {} request connection.hook: every identity is admitted without an owner hook \
                 and their handlers never run (auth.hook_unconfigured is logged); name the handler, e.g. hook = \"{}\"",
                requesters.join(", "),
                requesters.first().copied().unwrap_or_default()
            ),
        ),
        None => check(
            name,
            Status::Ok,
            "no connection hook configured and no resource requests one",
        ),
        Some("none") => check(
            name,
            Status::Ok,
            "hook = \"none\": every identity is admitted without an owner hook (auth.hook_unconfigured is logged at \
             start and at every reload)",
        ),
        Some("") => check(name, Status::Fail, "[connection] hook is empty"),
        Some(h) => {
            let problem = if let Some(id) = h.strip_prefix("plugin:") {
                (!v.plugins.contains(id)).then(|| {
                    format!("hook = {h:?}: no [[plugins.plugin]] with id {id:?} is approved in world.toml")
                })
            } else {
                match v.loaded.iter().find(|r| r.name == h) {
                    None => Some(format!(
                        "hook = {h:?}: no loaded resource has that name ({})",
                        if v.loaded.is_empty() {
                            "no resource is loaded".to_owned()
                        } else {
                            format!(
                                "loaded: {}",
                                v.loaded
                                    .iter()
                                    .map(|r| r.name.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        }
                    )),
                    Some(r) if !r.has_service => Some(format!(
                        "hook = {h:?}: resources/{} has no service side (connection.onRequest runs on the service \
                         side only)",
                        r.dir
                    )),
                    Some(r) if !approved_for_hook(v, r) => Some(format!(
                        "hook = {h:?} is not approved for connection.hook (add it to [resources.grants] {h})"
                    )),
                    Some(_) => None,
                }
            };
            if let Some(p) = problem {
                return check(
                    name,
                    Status::Fail,
                    format!("{p}: vn-server refuses to start (contracts J3, R0-5)"),
                );
            }
            let others: Vec<&str> = requesters.iter().copied().filter(|r| *r != h).collect();
            if fail_open {
                check(
                    name,
                    Status::Warn,
                    format!(
                        "hook = {h:?} with fail = \"open\": when the hook fails, identities it accepted recently are \
                         admitted without it (F-1)"
                    ),
                )
            } else if !others.is_empty() {
                check(
                    name,
                    Status::Warn,
                    format!(
                        "hook = {h:?}; {} also request connection.hook, which only the named handler may use",
                        others.join(", ")
                    ),
                )
            } else {
                check(name, Status::Ok, format!("hook = {h:?}, fail = closed"))
            }
        }
    }
}

fn grants_check(v: &View) -> Check {
    let name = "resources.grants";
    if let Some(p) = &v.grants_problem {
        return check(name, Status::Fail, p.clone());
    }
    let mut problems = Vec::new();
    for (res, caps) in &v.grants {
        if !v.loaded.iter().any(|r| &r.name == res) {
            problems.push(format!("{res:?} names no loaded resource"));
        }
        for c in caps {
            if let Err(e) = Capability::parse(c) {
                problems.push(format!("{res}: {c:?} ({e})"));
            }
        }
    }
    if !problems.is_empty() {
        return check(
            name,
            Status::Fail,
            format!(
                "[resources.grants]: {}: vn-server refuses to start (a misspelled grant must not silently leave a \
                 hook or a capability unapproved, R0-5)",
                problems.join("; ")
            ),
        );
    }
    if !v.unreadable.is_empty() {
        return check(
            name,
            Status::Warn,
            format!(
                "loaded resource directories without a readable built manifest: {}",
                v.unreadable.join(", ")
            ),
        );
    }
    check(
        name,
        Status::Ok,
        format!(
            "{} grant key(s) for {} loaded resource(s)",
            v.grants.len(),
            v.loaded.len()
        ),
    )
}

/// `connection.hook` and `resources.grants` for the world at `world_dir` (skipped without a readable `world.toml`;
/// `world.config` reports that).
pub fn checks(world_dir: &Path) -> Vec<Check> {
    let path = world_dir.join(world::CONFIG_FILE);
    let text = match std::fs::metadata(&path) {
        Ok(m) if m.len() <= MAX_MANIFEST => std::fs::read_to_string(&path).ok(),
        _ => None,
    };
    let Some(text) = text else {
        return vec![
            check("connection.hook", Status::Skip, "no readable world.toml"),
            check("resources.grants", Status::Skip, "no readable world.toml"),
        ];
    };
    match view(world_dir, &text) {
        Ok(v) => vec![hook_check(&v), grants_check(&v)],
        Err(e) => vec![
            check("connection.hook", Status::Skip, format!("world.toml: {e}")),
            check("resources.grants", Status::Fail, format!("world.toml: {e}")),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A world directory with `world.toml` and built manifests (`(dir, manifest text)`).
    fn world(toml: &str, resources: &[(&str, &str)]) -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join(world::CONFIG_FILE), toml).unwrap();
        for (dir, manifest) in resources {
            let d = t.path().join("resources").join(dir);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("vn-resource.toml"), manifest).unwrap();
        }
        t
    }

    fn manifest(name: &str, service: bool, hook: bool) -> String {
        let mut m = format!("[resource]\nname = \"{name}\"\nversion = \"1.0.0\"\napi = \"0.2\"\n");
        if hook {
            m.push_str("[capabilities]\nrequest = [\"connection.hook\"]\n");
        }
        if service {
            m.push_str("[sides.service.gate]\nentry = \"gate.luau\"\nplacement = \"singleton\"\n");
        } else {
            m.push_str("[sides.sim]\nentry = \"main.luau\"\n");
        }
        m
    }

    fn run(toml: &str, resources: &[(&str, &str)]) -> (Check, Check) {
        let w = world(toml, resources);
        let mut c = checks(w.path());
        let g = c.pop().unwrap();
        (c.pop().unwrap(), g)
    }

    const PROD: &str = "format = 1\n[world]\nprofile = \"production\"\n";
    const DEV: &str = "format = 1\n[world]\nprofile = \"dev\"\n";

    #[test]
    fn a_named_hook_that_is_loaded_served_and_approved_passes() {
        let gate = manifest("gate", true, true);
        let toml = format!(
            "{PROD}[connection]\nhook = \"gate\"\nfail = \"closed\"\n[resources]\nload = [\"gate\"]\n\
             [resources.grants]\ngate = [\"connection.hook\"]\n"
        );
        let (h, g) = run(&toml, &[("gate", &gate)]);
        assert_eq!(h.status, Status::Ok, "{}", h.detail);
        assert_eq!(g.status, Status::Ok, "{}", g.detail);
        // fail = "open": a warning.
        let (h, _) = run(&toml.replace("\"closed\"", "\"open\""), &[("gate", &gate)]);
        assert_eq!(h.status, Status::Warn, "{}", h.detail);
        // A dev world approves what the manifest requests.
        let dev = format!("{DEV}[connection]\nhook = \"gate\"\n");
        let (h, _) = run(&dev, &[("gate", &gate)]);
        assert_eq!(h.status, Status::Ok, "{}", h.detail);
    }

    /// R0-5 doctor fixtures: each case vn-server refuses at start fails here first.
    #[test]
    fn every_case_vn_server_refuses_fails_the_doctor() {
        let gate = manifest("gate", true, true);
        let sim_only = manifest("gate", false, true);
        let plain = manifest("shop", true, false);
        let fails = |toml: &str, res: &[(&str, &str)], want: &str| {
            let (h, _) = run(toml, res);
            assert_eq!(h.status, Status::Fail, "{toml}: {}", h.detail);
            assert!(h.detail.contains(want), "{toml}: {}", h.detail);
        };
        // Named resource not loaded.
        fails(
            &format!("{PROD}[connection]\nhook = \"gate\"\n[resources]\nload = [\"shop\"]\n"),
            &[("shop", &plain), ("gate", &gate)],
            "no loaded resource",
        );
        // Named resource without a service side.
        fails(
            &format!(
                "{PROD}[connection]\nhook = \"gate\"\n[resources]\nload = [\"gate\"]\n[resources.grants]\n\
                 gate = [\"connection.hook\"]\n"
            ),
            &[("gate", &sim_only)],
            "no service side",
        );
        // Named resource not approved (production: the manifest's request is not an approval).
        fails(
            &format!("{PROD}[connection]\nhook = \"gate\"\n[resources]\nload = [\"gate\"]\n"),
            &[("gate", &gate)],
            "not approved",
        );
        // A misspelled grant key leaves the hook unapproved (and fails resources.grants, below).
        fails(
            &format!(
                "{PROD}[connection]\nhook = \"gate\"\n[resources]\nload = [\"gate\"]\n[resources.grants]\n\
                 gaet = [\"connection.hook\"]\n"
            ),
            &[("gate", &gate)],
            "not approved",
        );
        // No hook key while a loaded resource requests connection.hook.
        fails(
            &format!(
                "{PROD}[resources]\nload = [\"gate\"]\n[resources.grants]\ngate = [\"connection.hook\"]\n"
            ),
            &[("gate", &gate)],
            "is missing",
        );
        // `none` while a resource requests the hook: vn-server admits joins (J3, orchestrator ruling), so a warning.
        let (h, _) = run(
            &format!("{DEV}[connection]\nhook = \"none\"\n"),
            &[("gate", &gate)],
        );
        assert_eq!(h.status, Status::Warn, "{}", h.detail);
        assert!(
            h.detail.contains("hook = \"none\" while gate"),
            "{}",
            h.detail
        );
        // A plugin hook that no [[plugins.plugin]] approves; an unknown fail policy.
        fails(
            &format!("{PROD}[connection]\nhook = \"plugin:acme-auth\"\n"),
            &[],
            "no [[plugins.plugin]]",
        );
        fails(
            &format!("{PROD}[connection]\nhook = \"none\"\nfail = \"lenient\"\n"),
            &[],
            "must be",
        );
        let ok_plugin = format!(
            "{PROD}[connection]\nhook = \"plugin:acme-auth\"\n[[plugins.plugin]]\nid = \"acme-auth\"\n\
             version = \"1.0.0\"\nlibrary = \"x.so\"\nsha256 = \"00\"\n"
        );
        let (h, _) = run(&ok_plugin, &[]);
        assert_eq!(h.status, Status::Ok, "{}", h.detail);
        // `none` with nobody requesting the capability: ok, and it says what that means.
        let (h, _) = run(&format!("{PROD}[connection]\nhook = \"none\"\n"), &[]);
        assert_eq!(h.status, Status::Ok, "{}", h.detail);
        assert!(h.detail.contains("auth.hook_unconfigured"), "{}", h.detail);
    }

    #[test]
    fn grant_keys_and_capabilities_must_validate() {
        let gate = manifest("gate", true, true);
        let base = format!("{PROD}[connection]\nhook = \"gate\"\n[resources]\nload = [\"gate\"]\n");
        let (_, g) = run(
            &format!("{base}[resources.grants]\ngate = [\"connection.hook\"]\ngaet = [\"http\"]\n"),
            &[("gate", &gate)],
        );
        assert_eq!(g.status, Status::Fail, "{}", g.detail);
        assert!(
            g.detail.contains("\"gaet\" names no loaded resource"),
            "{}",
            g.detail
        );
        let (_, g) = run(
            &format!(
                "{base}[resources.grants]\ngate = [\"connection.hook\", \"conection.hook\"]\n"
            ),
            &[("gate", &gate)],
        );
        assert_eq!(g.status, Status::Fail, "{}", g.detail);
        assert!(g.detail.contains("conection.hook"), "{}", g.detail);
        let (_, g) = run(
            &format!("{base}[resources.grants]\ngate = \"http\"\n"),
            &[("gate", &gate)],
        );
        assert_eq!(g.status, Status::Fail, "{}", g.detail);
    }
}
