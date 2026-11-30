// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn deploy lint`: settings in deployment files that defeat vn-server's sandbox, the TD4 fail-closed gate or the
//! B10 tenant rules. A line-oriented check of our own manifest shapes (Dockerfiles, Compose and Kubernetes YAML,
//! systemd units), not a YAML or Dockerfile parser: it reads what operators typically write and says where.
//!
//! | Code | Level | Finding |
//! |---|---|---|
//! | `DL001` | error | the final image stage runs as root (no `USER`, or `USER root`/`0`) |
//! | `DL002` | warn | a base image without a tag, or `:latest` |
//! | `DL003` | error | `ADD` from a URL (an unverified download in the image) |
//! | `DL004` | error | a set-uid or file-capability bit is set in the image (`chmod u+s`, `setcap`) |
//! | `DL101` | error | `privileged: true` |
//! | `DL102` | error | seccomp or AppArmor unconfined (Compose `security_opt`, Kubernetes `type: Unconfined`) |
//! | `DL103` | error | an added capability that reaches other processes or the kernel (`SYS_ADMIN`, `SYS_PTRACE`, `ALL`, ...) |
//! | `DL104` | error | host PID or IPC namespace |
//! | `DL105` | warn | host network: every listener of the world, loopback ones included, is on the host |
//! | `DL106` | error | runs as root (`user: root`/`0`, `runAsUser: 0`, `runAsNonRoot: false`) |
//! | `DL107` | error | `allowPrivilegeEscalation: true` |
//! | `DL108` | warn | a writable root filesystem (`read_only: false`, `readOnlyRootFilesystem: false`) |
//! | `DL109` | error | the container runtime's socket is mounted (root on the host) |
//! | `DL201` | error | a systemd service without `User=`, or `User=root` |
//! | `DL202` | error | ambient capabilities, or a bounding set with `CAP_SYS_ADMIN`/`CAP_SYS_PTRACE` |
//! | `DL203` | warn | `SystemCallFilter=`: must keep `seccomp`, `prctl` and `landlock_*`; prove it with the self-test |
//! | `DL204` | warn | no `MemoryMax=` or no `TasksMax=` (B10) |
//! | `DL205` | warn | `PrivateTmp=no`: `/tmp` shared with other services and worlds (B10) |
//!
//! Files: `Dockerfile*` and `*.dockerfile`; `*.yaml`/`*.yml`; `*.service`. Everything else is skipped.

use std::path::{Path, PathBuf};

/// Severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Worth a look.
    Warn,
    /// Breaks an invariant; `vn deploy lint` exits 1.
    Error,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// File (as given, or found under a given directory).
    pub path: PathBuf,
    /// 1-based line (0: the file as a whole).
    pub line: usize,
    /// Rule.
    pub code: &'static str,
    /// Severity.
    pub level: Level,
    /// Why.
    pub message: String,
}

/// The kind of file, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A Dockerfile.
    Dockerfile,
    /// Compose or Kubernetes YAML.
    Yaml,
    /// A systemd service unit.
    Service,
}

/// The kind of `path`, or `None` when lint does not read it.
#[must_use]
pub fn kind_of(path: &Path) -> Option<Kind> {
    let name = path.file_name()?.to_str()?;
    if name.ends_with(".dockerignore") {
        None
    } else if name.starts_with("Dockerfile") || name.ends_with(".dockerfile") {
        Some(Kind::Dockerfile)
    } else if name.ends_with(".yaml") || name.ends_with(".yml") {
        Some(Kind::Yaml)
    } else if name.ends_with(".service") {
        Some(Kind::Service)
    } else {
        None
    }
}

/// Largest file read.
const MAX_FILE: u64 = 4 << 20;
/// Most files read under one directory.
const MAX_FILES: usize = 10_000;

/// Capabilities that reach other processes, other files or the kernel.
const DANGEROUS_CAPS: [&str; 9] = [
    "ALL",
    "SYS_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "SYS_RAWIO",
    "DAC_READ_SEARCH",
    "DAC_OVERRIDE",
    "NET_ADMIN",
    "BPF",
];

fn finding(
    path: &Path,
    line: usize,
    code: &'static str,
    level: Level,
    message: impl Into<String>,
) -> Finding {
    Finding {
        path: path.to_path_buf(),
        line,
        code,
        level,
        message: message.into(),
    }
}

/// The text before a `#` comment (YAML, Dockerfile and unit comments; good enough for these keys).
fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (i, c) in line.char_indices() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return line.get(..i).unwrap_or(line),
            _ => {}
        }
    }
    line
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '"' || c == '\'').trim()
}

/// Lints one file's text.
#[must_use]
pub fn lint_text(path: &Path, kind: Kind, text: &str) -> Vec<Finding> {
    match kind {
        Kind::Dockerfile => dockerfile(path, text),
        Kind::Yaml => yaml(path, text),
        Kind::Service => service(path, text),
    }
}

fn dockerfile(path: &Path, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut stages: Vec<String> = Vec::new();
    // (line of the final stage's FROM, its last USER value and line)
    let mut last_from = 0usize;
    let mut user: Option<(String, usize)> = None;
    // Continuation lines joined into one instruction.
    let mut joined = String::new();
    let mut start = 0usize;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        if joined.is_empty() {
            start = i + 1;
            if line.trim_start().starts_with('#') {
                continue;
            }
        }
        if let Some(body) = line.strip_suffix('\\') {
            joined.push_str(body);
            joined.push(' ');
            continue;
        }
        joined.push_str(line);
        let instr = std::mem::take(&mut joined);
        let mut words = instr.split_whitespace();
        let Some(op) = words.next().map(str::to_ascii_uppercase) else {
            continue;
        };
        let args: Vec<&str> = words.collect();
        match op.as_str() {
            "FROM" => {
                last_from = start;
                user = None;
                let image = args
                    .iter()
                    .find(|a| !a.starts_with("--"))
                    .copied()
                    .unwrap_or("");
                if let Some(pos) = args.iter().position(|a| a.eq_ignore_ascii_case("AS"))
                    && let Some(name) = args.get(pos + 1)
                {
                    stages.push(name.to_ascii_lowercase());
                }
                let is_stage = stages.iter().any(|s| s == &image.to_ascii_lowercase());
                let variable = image.contains('$');
                if !is_stage && !variable && image != "scratch" {
                    let last = image.rsplit('/').next().unwrap_or(image);
                    if !last.contains(':') && !image.contains('@') {
                        out.push(finding(
                            path,
                            start,
                            "DL002",
                            Level::Warn,
                            format!(
                                "FROM {image}: no tag; pin a version (and a digest in releases)"
                            ),
                        ));
                    } else if last.ends_with(":latest") {
                        out.push(finding(
                            path,
                            start,
                            "DL002",
                            Level::Warn,
                            format!("FROM {image}: `latest` is not a version"),
                        ));
                    }
                }
            }
            "USER" => {
                user = args.first().map(|u| ((*u).to_owned(), start));
            }
            "ADD" => {
                if args
                    .iter()
                    .any(|a| a.starts_with("http://") || a.starts_with("https://"))
                {
                    out.push(finding(path, start, "DL003", Level::Error, "ADD from a URL downloads without verification; fetch in a build stage and check a digest"));
                }
            }
            "RUN" => {
                let r = instr.to_ascii_lowercase();
                if r.contains("setcap ")
                    || r.contains("chmod u+s")
                    || r.contains("chmod +s")
                    || r.contains("chmod g+s")
                    || r.contains(" chmod 4")
                    || r.contains(" chmod 2")
                {
                    out.push(finding(path, start, "DL004", Level::Error, "set-uid, set-gid or file capabilities in the image: the world needs none (contracts B10)"));
                }
            }
            _ => {}
        }
    }
    if last_from > 0 {
        match &user {
            None => out.push(finding(
                path,
                last_from,
                "DL001",
                Level::Error,
                "the final stage sets no USER: the world would run as root (contracts B10)",
            )),
            Some((u, line)) => {
                let name = u.split(':').next().unwrap_or("");
                if name == "root" || name == "0" {
                    out.push(finding(
                        path,
                        *line,
                        "DL001",
                        Level::Error,
                        format!("USER {u}: the world never runs as root (contracts B10)"),
                    ));
                }
            }
        }
    }
    out
}

/// `key: value` of a YAML line (key without quotes and list dash), when the line has one.
fn yaml_kv(line: &str) -> Option<(String, String)> {
    let l = strip_comment(line).trim();
    let l = l.strip_prefix("- ").unwrap_or(l).trim();
    let (k, v) = l.split_once(':')?;
    let k = unquote(k);
    if k.is_empty() || k.contains(' ') {
        return None;
    }
    Some((k.to_owned(), v.trim().to_owned()))
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn yaml(path: &Path, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    // The list key (`cap_add` / `add`) whose items follow, with its indent.
    let mut cap_list: Option<usize> = None;
    // The indent of a `seccompProfile`/`appArmorProfile` block.
    let mut profile_block: Option<usize> = None;
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let code = strip_comment(raw);
        if code.trim().is_empty() {
            continue;
        }
        let ind = indent(code);
        let item = code.trim().strip_prefix('-').map(unquote);
        if let Some(li) = cap_list {
            match item {
                Some(cap) if ind >= li => {
                    check_cap(path, n, cap, &mut out);
                    continue;
                }
                _ => cap_list = None,
            }
        }
        if profile_block.is_some_and(|pi| ind <= pi) {
            profile_block = None;
        }
        let lower = code.to_ascii_lowercase();
        if lower.contains("seccomp:unconfined")
            || lower.contains("seccomp=unconfined")
            || lower.contains("apparmor:unconfined")
            || lower.contains("apparmor=unconfined")
        {
            out.push(finding(path, n, "DL102", Level::Error, "seccomp or AppArmor unconfined: keep the runtime's default profile (vn-server's own filters run inside it)"));
        }
        if lower.contains("docker.sock")
            || lower.contains("containerd.sock")
            || lower.contains("podman.sock")
            || lower.contains("crio.sock")
        {
            out.push(finding(
                path,
                n,
                "DL109",
                Level::Error,
                "the container runtime's socket is mounted: that is root on the host",
            ));
        }
        let Some((k, v)) = yaml_kv(code) else {
            continue;
        };
        let v_l = unquote(&v).to_ascii_lowercase();
        match k.as_str() {
            "privileged" if v_l == "true" => out.push(finding(path, n, "DL101", Level::Error, "privileged: true disables every isolation the sandbox and the runtime give")),
            "seccompProfile" | "appArmorProfile" => profile_block = Some(ind),
            "type" if profile_block.is_some() && v_l == "unconfined" => out.push(finding(path, n, "DL102", Level::Error, "type: Unconfined: use RuntimeDefault (or a Localhost profile that keeps the sandbox's syscalls)")),
            "cap_add" | "add" => {
                let inline = v.trim();
                if inline.starts_with('[') {
                    for cap in inline.trim_matches(|c| c == '[' || c == ']').split(',') {
                        check_cap(path, n, unquote(cap), &mut out);
                    }
                } else if inline.is_empty() {
                    cap_list = Some(ind);
                } else {
                    check_cap(path, n, unquote(inline), &mut out);
                }
            }
            "pid" | "ipc" if v_l == "host" => out.push(finding(path, n, "DL104", Level::Error, format!("{k}: host shares the host's {k} namespace with the world"))),
            "hostPID" | "hostIPC" if v_l == "true" => out.push(finding(path, n, "DL104", Level::Error, format!("{k}: true shares a host namespace with the world"))),
            "network_mode" if v_l == "host" => out.push(finding(path, n, "DL105", Level::Warn, "network_mode: host puts every listener of the world, loopback ones included, on the host")),
            "hostNetwork" if v_l == "true" => out.push(finding(path, n, "DL105", Level::Warn, "hostNetwork: true puts every listener of the world, loopback ones included, on the host")),
            "user" => {
                let name = v_l.split(':').next().unwrap_or("");
                if name == "root" || name == "0" {
                    out.push(finding(path, n, "DL106", Level::Error, format!("user: {v}: the world never runs as root (contracts B10)")));
                }
            }
            "runAsUser" | "runAsGroup" if v_l == "0" => out.push(finding(path, n, "DL106", Level::Error, format!("{k}: 0: the world never runs as root (contracts B10)"))),
            "runAsNonRoot" if v_l == "false" => out.push(finding(path, n, "DL106", Level::Error, "runAsNonRoot: false")),
            "allowPrivilegeEscalation" if v_l == "true" => out.push(finding(path, n, "DL107", Level::Error, "allowPrivilegeEscalation: true")),
            "read_only" | "readOnlyRootFilesystem" if v_l == "false" => out.push(finding(path, n, "DL108", Level::Warn, format!("{k}: false: keep the root filesystem read-only and give /tmp a tmpfs"))),
            _ => {}
        }
    }
    out
}

fn check_cap(path: &Path, line: usize, cap: &str, out: &mut Vec<Finding>) {
    let c = cap.trim().to_ascii_uppercase();
    let c = c.strip_prefix("CAP_").unwrap_or(&c);
    if DANGEROUS_CAPS.contains(&c) {
        out.push(finding(path, line, "DL103", Level::Error, format!("capability {cap} added: vn-server needs none (Landlock and seccomp are unprivileged)")));
    }
}

fn service(path: &Path, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut section = String::new();
    let mut seen_service = false;
    let mut user = None;
    let (mut mem, mut tasks) = (false, false);
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if l.starts_with('[') {
            section = l.to_owned();
            seen_service |= section == "[Service]";
            continue;
        }
        if section != "[Service]" {
            continue;
        }
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        let v_l = v.to_ascii_lowercase();
        match k {
            "User" => user = Some((v.to_owned(), n)),
            "MemoryMax" if !v.is_empty() && v_l != "infinity" => mem = true,
            "TasksMax" if !v.is_empty() && v_l != "infinity" => tasks = true,
            "AmbientCapabilities" if !v.is_empty() => out.push(finding(path, n, "DL202", Level::Error, format!("AmbientCapabilities={v}: the world needs no capability"))),
            "CapabilityBoundingSet" if v_l.contains("cap_sys_admin") || v_l.contains("cap_sys_ptrace") => out.push(finding(path, n, "DL202", Level::Error, format!("CapabilityBoundingSet={v}: leave it empty"))),
            "SystemCallFilter" if !v.is_empty() => out.push(finding(path, n, "DL203", Level::Warn, "SystemCallFilter=: it must keep seccomp, prctl and landlock_*, or the world stays off the internet; prove it with `vn-server self-test` under this unit")),
            "PrivateTmp" if matches!(v_l.as_str(), "no" | "false" | "0" | "off") => out.push(finding(path, n, "DL205", Level::Warn, "PrivateTmp=no shares /tmp with other services and worlds (contracts B10)")),
            _ => {}
        }
    }
    if !seen_service {
        return out;
    }
    match user {
        None => out.push(finding(path, 0, "DL201", Level::Error, "no User=: the service would run as root (contracts B10: one unprivileged user per world)")),
        Some((u, n)) if u == "root" || u == "0" => out.push(finding(path, n, "DL201", Level::Error, "User=root: one unprivileged user per world (contracts B10)")),
        Some(_) => {}
    }
    if !mem || !tasks {
        out.push(finding(path, 0, "DL204", Level::Warn, "no MemoryMax= or TasksMax=: one world can starve the host and its neighbours (contracts B10)"));
    }
    out
}

/// Lints files and directories (directories recursively, bounded): the findings and the number of files read.
/// Unreadable inputs are findings, not panics.
#[must_use]
pub fn lint_paths(paths: &[PathBuf]) -> (Vec<Finding>, usize) {
    let mut out = Vec::new();
    let mut files = Vec::new();
    for p in paths {
        collect(p, 0, &mut files, &mut out);
    }
    files.sort();
    files.dedup();
    let n = files.len();
    for (f, kind) in files {
        match read_bounded(&f) {
            Ok(text) => out.extend(lint_text(&f, kind, &text)),
            Err(e) => out.push(finding(&f, 0, "DL000", Level::Error, e)),
        }
    }
    (out, n)
}

fn collect(p: &Path, depth: usize, files: &mut Vec<(PathBuf, Kind)>, out: &mut Vec<Finding>) {
    let meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) => {
            out.push(finding(p, 0, "DL000", Level::Error, e.to_string()));
            return;
        }
    };
    if meta.is_dir() {
        if depth > 6 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(p) else {
            out.push(finding(
                p,
                0,
                "DL000",
                Level::Error,
                "directory not readable",
            ));
            return;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for e in entries {
            if files.len() >= MAX_FILES {
                return;
            }
            collect(&e, depth + 1, files, out);
        }
    } else if meta.is_file() {
        if let Some(k) = kind_of(p) {
            files.push((p.to_path_buf(), k));
        } else if depth == 0 {
            out.push(finding(
                p,
                0,
                "DL000",
                Level::Warn,
                "not a Dockerfile, YAML file or systemd service: skipped",
            ));
        }
    }
}

fn read_bounded(p: &Path) -> Result<String, String> {
    use std::io::Read as _;
    let f = std::fs::File::open(p).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(MAX_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_FILE {
        return Err(format!("larger than {MAX_FILE} bytes"));
    }
    String::from_utf8(buf).map_err(|_| "not UTF-8".to_owned())
}

/// Renders findings, one per line, plus a summary.
#[must_use]
pub fn render(findings: &[Finding], files: usize) -> String {
    let mut s = String::new();
    for f in findings {
        let level = match f.level {
            Level::Warn => "warning",
            Level::Error => "error",
        };
        if f.line > 0 {
            s.push_str(&format!(
                "{}:{}: {level}[{}]: {}\n",
                f.path.display(),
                f.line,
                f.code,
                f.message
            ));
        } else {
            s.push_str(&format!(
                "{}: {level}[{}]: {}\n",
                f.path.display(),
                f.code,
                f.message
            ));
        }
    }
    let errors = findings.iter().filter(|f| f.level == Level::Error).count();
    s.push_str(&format!(
        "{} file(s) checked: {errors} error(s), {} warning(s)\n",
        files,
        findings.len() - errors
    ));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(kind: Kind, text: &str) -> Vec<(&'static str, usize)> {
        lint_text(Path::new("f"), kind, text)
            .into_iter()
            .map(|f| (f.code, f.line))
            .collect()
    }

    #[test]
    fn the_shipped_manifests_are_clean() {
        for (rel, text) in super::super::GENERIC {
            let Some(kind) = kind_of(Path::new(rel)) else {
                continue;
            };
            let f = lint_text(Path::new(rel), kind, text);
            assert!(f.is_empty(), "{rel}: {f:?}");
        }
    }

    #[test]
    fn dockerfile_rules_fire_on_seeded_violations() {
        assert_eq!(
            codes(Kind::Dockerfile, "FROM debian:13\nRUN true\n"),
            vec![("DL001", 1)]
        );
        assert_eq!(
            codes(Kind::Dockerfile, "FROM debian:13\nUSER 0:0\n"),
            vec![("DL001", 2)]
        );
        assert_eq!(
            codes(
                Kind::Dockerfile,
                "FROM debian AS b\nUSER 1000\nFROM b\nUSER root\n"
            ),
            vec![("DL002", 1), ("DL001", 4)]
        );
        assert_eq!(
            codes(Kind::Dockerfile, "FROM x/y:latest\nUSER 1\n"),
            vec![("DL002", 1)]
        );
        assert_eq!(
            codes(
                Kind::Dockerfile,
                "FROM scratch\nADD https://x.example/a /a\nUSER 10\n"
            ),
            vec![("DL003", 2)]
        );
        // Continuation lines count as one instruction at its first line.
        assert_eq!(
            codes(
                Kind::Dockerfile,
                "FROM scratch\nRUN a \\\n && chmod u+s /b\nUSER 10\n"
            ),
            vec![("DL004", 2)]
        );
        // Stage names, ARG images and registry ports are not untagged images.
        assert!(
            codes(
                Kind::Dockerfile,
                "ARG I=x\nFROM ${I} AS b\nFROM reg:5000/x:1 AS c\nFROM b\nUSER 9\n"
            )
            .is_empty()
        );
    }

    #[test]
    fn yaml_rules_fire_on_seeded_violations() {
        let compose = "services:\n  w:\n    privileged: true\n    user: \"0:0\"\n    pid: host\n    network_mode: host\n    \
                       read_only: false\n    security_opt:\n      - seccomp:unconfined\n    cap_add:\n      - SYS_PTRACE\n      \
                       - NET_BIND_SERVICE\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n";
        let c = codes(Kind::Yaml, compose);
        for want in [
            ("DL101", 3),
            ("DL106", 4),
            ("DL104", 5),
            ("DL105", 6),
            ("DL108", 7),
            ("DL102", 9),
            ("DL103", 11),
            ("DL109", 14),
        ] {
            assert!(c.contains(&want), "{want:?} missing: {c:?}");
        }
        assert!(
            !c.iter().any(|(_, l)| *l == 12),
            "NET_BIND_SERVICE is harmless: {c:?}"
        );
        let k8s = "spec:\n  hostPID: true\n  securityContext:\n    runAsUser: 0\n    runAsNonRoot: false\n    seccompProfile:\n      \
                   type: Unconfined\n  containers:\n    - securityContext:\n        allowPrivilegeEscalation: true\n        \
                   capabilities:\n          add: [\"SYS_ADMIN\", NET_RAW]\n        readOnlyRootFilesystem: false\n";
        let c = codes(Kind::Yaml, k8s);
        for want in [
            ("DL104", 2),
            ("DL106", 4),
            ("DL106", 5),
            ("DL102", 7),
            ("DL107", 10),
            ("DL103", 12),
            ("DL108", 13),
        ] {
            assert!(c.contains(&want), "{want:?} missing: {c:?}");
        }
        // `type: Unconfined` outside a profile block (e.g. a Service type) is not a seccomp finding, and comments
        // never count.
        assert!(
            codes(
                Kind::Yaml,
                "spec:\n  type: Unconfined\n  # privileged: true\n"
            )
            .is_empty()
        );
    }

    #[test]
    fn service_rules_fire_on_seeded_violations() {
        let c = codes(
            Kind::Service,
            "[Unit]\nDescription=x\n[Service]\nExecStart=/x\nPrivateTmp=no\nSystemCallFilter=@system-service\nAmbientCapabilities=CAP_NET_ADMIN\n",
        );
        for want in [
            ("DL205", 5),
            ("DL203", 6),
            ("DL202", 7),
            ("DL201", 0),
            ("DL204", 0),
        ] {
            assert!(c.contains(&want), "{want:?} missing: {c:?}");
        }
        let c = codes(
            Kind::Service,
            "[Service]\nUser=root\nMemoryMax=1G\nTasksMax=10\n",
        );
        assert_eq!(c, vec![("DL201", 2)]);
        // A file without [Service] (a timer, a drop-in of another section) is not judged.
        assert!(codes(Kind::Service, "[Unit]\nDescription=x\n").is_empty());
    }

    #[test]
    fn paths_are_walked_and_unknown_files_reported() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("a/b")).unwrap();
        std::fs::write(
            t.path().join("a/b/x.service"),
            "[Service]\nUser=root\nMemoryMax=1G\nTasksMax=1\n",
        )
        .unwrap();
        std::fs::write(t.path().join("a/Dockerfile"), "FROM scratch\nUSER 1\n").unwrap();
        std::fs::write(t.path().join("a/notes.txt"), "privileged: true").unwrap();
        let (f, n) = lint_paths(&[t.path().to_path_buf()]);
        assert_eq!((f.len(), n), (1, 2), "{f:?}");
        assert_eq!(f[0].code, "DL201");
        let (f, n) = lint_paths(&[t.path().join("a/notes.txt"), t.path().join("missing")]);
        assert_eq!(n, 0);
        assert_eq!(
            f.iter().map(|x| x.code).collect::<Vec<_>>(),
            vec!["DL000", "DL000"]
        );
        assert!(render(&f, 0).contains("1 error(s), 1 warning(s)"));
    }
}
