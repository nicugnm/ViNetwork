// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn deploy render <systemd|compose|k8s>`: the generic manifests of `deploy/` plus this world's overlay, derived
//! from its `world.toml`, so ports, names and limits cannot drift from the world's configuration.
//!
//! | Target | Writes |
//! |---|---|
//! | `systemd` | `vn-world@.service`, `90-vinetwork.conf`, `vn-world@<world>.service.d/10-world.conf` (limits; user and paths when they differ from the template's) |
//! | `compose` | `compose.yaml`, `compose.front.yaml` (only with a `[front]`), `.env` |
//! | `k8s` | `base/` (the generic manifests), `kustomization.yaml` (name prefix, labels, image, port, limit and uid patches), `front-service.yaml` (only with a `[front]`) |
//!
//! Refused, because the result could not work: a dev world (dev worlds run with `vn dev`); a container target whose
//! edge binds loopback (nobody outside the container could reach it); a front on port 80 (contracts T11). The base
//! files are the ones embedded in `vn` ([`super::GENERIC`]), byte for byte.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::doctor::WorldView;
use crate::world::Profile;

/// What to render.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// `deploy/systemd`.
    Systemd,
    /// `deploy/compose`.
    Compose,
    /// `deploy/k8s`.
    K8s,
}

impl Target {
    /// Parses a target name.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "systemd" => Ok(Self::Systemd),
            "compose" => Ok(Self::Compose),
            "k8s" | "kubernetes" => Ok(Self::K8s),
            other => Err(format!("unknown target {other:?}: systemd, compose or k8s")),
        }
    }
}

/// `vn deploy render` options.
#[derive(Debug, Clone)]
pub struct Options {
    /// World directory.
    pub world: PathBuf,
    /// Target.
    pub target: Target,
    /// Image reference (containers).
    pub image: String,
    /// The world's uid (containers).
    pub uid: u32,
    /// The world's OS user (systemd; default `vn-<world>`).
    pub user: Option<String>,
    /// Memory limit in bytes.
    pub memory: u64,
    /// Process and thread limit.
    pub pids: u32,
}

/// Default image reference.
pub const DEFAULT_IMAGE: &str = "vinetwork/vn-server:dev";
/// Default world uid in the image (deploy/container/Dockerfile `VN_UID`).
pub const DEFAULT_UID: u32 = 10001;
/// Default memory limit [INVENTED]: 8 GiB.
pub const DEFAULT_MEMORY: &str = "8G";
/// Default pids limit [INVENTED].
pub const DEFAULT_PIDS: u32 = 4096;
/// The edge port the generic manifests use.
const GENERIC_EDGE_PORT: u16 = 47000;
/// The memory request of deploy/k8s/statefulset.yaml (4Gi).
const K8S_BASE_REQUEST: u64 = 4 << 30;
/// The data directory parent the systemd template uses.
const SYSTEMD_ROOT: &str = "/srv/vinetwork";
/// Longest Linux user name `useradd` accepts.
const MAX_USER: usize = 32;
/// Smallest memory limit accepted (64 MiB): below it the children cannot start.
const MIN_MEMORY: u64 = 64 << 20;

/// One output file: a path relative to the output directory and its contents.
pub type File = (PathBuf, String);

/// What [`render`] produced: the files and the next steps for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// Files to write.
    pub files: Vec<File>,
    /// Warnings.
    pub warnings: Vec<String>,
    /// Commands to run next.
    pub next: Vec<String>,
}

/// Parses `8G`, `512M`, `8Gi`, `1048576` (binary units) into bytes.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    let (num, unit) = t.split_at(digits);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("{s:?}: expected a number with K, M, G or T"))?;
    let shift = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 0,
        "k" | "ki" | "kib" => 10,
        "m" | "mi" | "mib" => 20,
        "g" | "gi" | "gib" => 30,
        "t" | "ti" | "tib" => 40,
        other => return Err(format!("{s:?}: unknown unit {other:?}")),
    };
    let bytes = n
        .checked_mul(1u64 << shift)
        .ok_or_else(|| format!("{s:?} is too large"))?;
    if bytes < MIN_MEMORY {
        return Err(format!("{s:?}: at least 64M"));
    }
    Ok(bytes)
}

/// `bytes` in the largest exact binary unit: (value, unit exponent 0..=4).
fn split_size(bytes: u64) -> (u64, usize) {
    let mut v = bytes;
    let mut e = 0;
    while e < 4 && v != 0 && v.is_multiple_of(1024) {
        v /= 1024;
        e += 1;
    }
    (v, e)
}

/// systemd `MemoryMax=` (K, M, G, T are base 1024).
fn systemd_size(bytes: u64) -> String {
    let (v, e) = split_size(bytes);
    format!(
        "{v}{}",
        ["", "K", "M", "G", "T"].get(e).copied().unwrap_or("")
    )
}

/// Compose `mem_limit` (b, k, m, g are base 1024).
fn compose_size(bytes: u64) -> String {
    let (v, e) = split_size(bytes);
    match e {
        0 => format!("{v}b"),
        4 => format!("{}g", v.saturating_mul(1024)),
        _ => format!("{v}{}", ["b", "k", "m", "g"].get(e).copied().unwrap_or("b")),
    }
}

/// Kubernetes quantity (Ki, Mi, Gi, Ti).
fn k8s_size(bytes: u64) -> String {
    let (v, e) = split_size(bytes);
    format!(
        "{v}{}",
        ["", "Ki", "Mi", "Gi", "Ti"].get(e).copied().unwrap_or("")
    )
}

/// A DNS-1123 label from a world name (`_` becomes `-`), as Kubernetes and Compose names need.
fn dns_label(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c == '_' {
                '-'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    s.trim_matches('-').to_owned()
}

/// Checks an image reference: no spaces, quotes or control characters (it lands in YAML and `.env` verbatim).
fn check_image(image: &str) -> Result<(), String> {
    let ok = !image.is_empty()
        && image.len() <= 512
        && image
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"./:@_-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "--image {image:?}: an image reference of A-Z a-z 0-9 . / : @ _ -"
        ))
    }
}

/// Splits `repo[:tag][@sha256:...]` for a kustomize `images:` entry.
fn split_image(image: &str) -> (String, Option<String>, Option<String>) {
    let (rest, digest) = match image.split_once('@') {
        Some((r, d)) => (r, Some(d.to_owned())),
        None => (image, None),
    };
    // A ':' after the last '/' is a tag; before it, a registry port.
    let slash = rest.rfind('/').map_or(0, |i| i + 1);
    match rest.get(slash..).and_then(|tail| tail.rfind(':')) {
        Some(i) => {
            let at = slash + i;
            (
                rest.get(..at).unwrap_or(rest).to_owned(),
                rest.get(at + 1..).map(str::to_owned),
                digest,
            )
        }
        None => (rest.to_owned(), None, digest),
    }
}

/// A path systemd and a shell accept unquoted: absolute, `A-Z a-z 0-9 / . _ -` only.
fn plain_path(p: &Path) -> Result<String, String> {
    let s = p.to_str().unwrap_or("");
    let ok = p.is_absolute()
        && !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b));
    if ok {
        Ok(s.to_owned())
    } else {
        Err(format!(
            "{}: the systemd unit needs an absolute world path of A-Z a-z 0-9 / . _ - only",
            p.display()
        ))
    }
}

fn edge_of(v: &WorldView) -> Result<SocketAddr, String> {
    v.edge_bind
        .ok_or_else(|| format!("[edge] bind {:?} is not an address", v.edge_bind_raw))
}

fn header(tool_comment: &str, v: &WorldView) -> String {
    format!(
        "{tool_comment} SPDX-License-Identifier: MIT OR Apache-2.0\n{tool_comment} Written by `vn deploy render` \
         from world.toml of world {} ({}). Re-render after changing world.toml.\n",
        v.id, v.name
    )
}

/// Renders `o.target` for the world described by `v`.
pub fn render(o: &Options, v: &WorldView) -> Result<Rendered, String> {
    if v.profile == Profile::Dev {
        return Err(
            "this is a dev world: deploy artefacts are for production worlds (dev worlds run with `vn dev`, \
             loopback only)"
                .to_owned(),
        );
    }
    let edge = edge_of(v)?;
    if let Some(f) = v.front_bind
        && f.port() == 80
    {
        return Err(format!(
            "[front] bind {f}: port 80 is never served (contracts T11: certificates only via ACME DNS-01 or the \
             operator's PKI)"
        ));
    }
    if !(1..=4_194_304).contains(&o.pids) {
        return Err(format!("--pids {}: 1 to 4194304", o.pids));
    }
    if o.memory < MIN_MEMORY {
        return Err("--memory: at least 64M".to_owned());
    }
    match o.target {
        Target::Systemd => systemd(o, v, edge),
        Target::Compose => compose(o, v, edge),
        Target::K8s => k8s(o, v, edge),
    }
}

/// Checks shared by the container targets; returns their warnings.
fn container_checks(o: &Options, edge: SocketAddr) -> Result<Vec<String>, String> {
    check_image(&o.image)?;
    if o.uid == 0 {
        return Err("--uid 0: the world never runs as root (contracts B10)".to_owned());
    }
    if edge.ip().is_loopback() {
        return Err(format!(
            "[edge] bind {edge} is loopback: inside a container nobody outside can reach it. Set [edge] bind = \
             \"0.0.0.0:{}\" and public = true; the world opens it only after every child's self-test passed (TD4)",
            edge.port()
        ));
    }
    let mut warnings = Vec::new();
    if o.uid != DEFAULT_UID {
        // The image's /etc/passwd, /etc/group and the owner of its world directory come from the build argument
        // VN_UID: a named volume copies that owner on first use, and `hosting.fs` accepts a group-writable volume
        // root only when /etc/group shows the group belongs to the world user alone.
        warnings.push(format!(
            "--uid {} differs from the image default {DEFAULT_UID}: build the image with --build-arg VN_UID={} \
             (deploy/container/Dockerfile), or the world directory and the image's user entries belong to another \
             uid",
            o.uid, o.uid
        ));
    }
    Ok(warnings)
}

fn systemd(o: &Options, v: &WorldView, edge: SocketAddr) -> Result<Rendered, String> {
    let user = o.user.clone().unwrap_or_else(|| format!("vn-{}", v.name));
    let user_ok = !user.is_empty()
        && user.len() <= MAX_USER
        && user != "root"
        && user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !user.starts_with('-');
    if !user_ok {
        return Err(format!(
            "user {user:?}: 1-{MAX_USER} of a-z 0-9 - _, not root (pass --user for long world names)"
        ));
    }
    let world = std::fs::canonicalize(&o.world).unwrap_or_else(|_| o.world.clone());
    let world_s = plain_path(&world)?;
    let template_dir = format!("{SYSTEMD_ROOT}/{}", v.name);
    let mut drop_in = header("#", v);
    drop_in.push_str("[Service]\n");
    if user != format!("vn-{}", v.name) {
        let _ = writeln!(drop_in, "User={user}\nGroup={user}");
    }
    if world_s != template_dir {
        let _ = writeln!(
            drop_in,
            "Environment=VN_DATA_DIR={world_s}\nExecStart=\nExecStart=/usr/local/bin/vn-server run --data-dir \
             {world_s}\nReadWritePaths=\nReadWritePaths={world_s}"
        );
    }
    let _ = writeln!(
        drop_in,
        "MemoryMax={}\nTasksMax={}",
        systemd_size(o.memory),
        o.pids
    );
    let unit = format!("vn-world@{}.service", v.name);
    let mut warnings = Vec::new();
    if edge.ip().is_loopback() && v.front_bind.is_none_or(|f| f.ip().is_loopback()) {
        warnings.push(format!(
            "[edge] bind {edge} is loopback: this world is reachable from this host only"
        ));
    }
    let files = vec![
        (
            PathBuf::from("vn-world@.service"),
            super::generic("systemd/vn-world@.service")?.to_owned(),
        ),
        (
            PathBuf::from("90-vinetwork.conf"),
            super::generic("systemd/90-vinetwork.conf")?.to_owned(),
        ),
        (
            PathBuf::from(format!("{unit}.d")).join("10-world.conf"),
            drop_in,
        ),
    ];
    let next = vec![
        format!(
            "useradd --system --user-group --no-create-home --home-dir {world_s} --shell /usr/sbin/nologin {user}"
        ),
        "install -m 0644 vn-world@.service /etc/systemd/system/".to_owned(),
        format!(
            "install -d /etc/systemd/system/{unit}.d && install -m 0644 {unit}.d/10-world.conf /etc/systemd/system/{unit}.d/"
        ),
        "install -m 0644 90-vinetwork.conf /etc/sysctl.d/ && sysctl --system".to_owned(),
        format!("sudo -u {user} vn --data-dir {world_s} doctor --hosting --exposure"),
        format!("systemctl daemon-reload && systemctl enable --now {unit}"),
    ];
    Ok(Rendered {
        files,
        warnings,
        next,
    })
}

fn compose(o: &Options, v: &WorldView, edge: SocketAddr) -> Result<Rendered, String> {
    let warnings = container_checks(o, edge)?;
    let project = dns_label(&v.name);
    let mut env = header("#", v);
    let _ = writeln!(env, "VN_WORLD={project}");
    let _ = writeln!(env, "VN_IMAGE={}", o.image);
    let _ = writeln!(env, "VN_UID={}", o.uid);
    let _ = writeln!(env, "VN_EDGE_PORT={}", edge.port());
    let _ = writeln!(env, "VN_EDGE_PUBLISH={}", edge.port());
    let _ = writeln!(env, "VN_MEMORY={}", compose_size(o.memory));
    let _ = writeln!(env, "VN_PIDS={}", o.pids);
    let mut files = vec![(
        PathBuf::from("compose.yaml"),
        super::generic("compose/compose.yaml")?.to_owned(),
    )];
    let mut up = "docker compose --env-file .env up -d".to_owned();
    if let Some(f) = v.front_bind {
        let _ = writeln!(env, "VN_FRONT_PORT={}", f.port());
        let _ = writeln!(env, "VN_FRONT_PUBLISH=443");
        files.push((
            PathBuf::from("compose.front.yaml"),
            super::generic("compose/compose.front.yaml")?.to_owned(),
        ));
        up =
            "docker compose --env-file .env -f compose.yaml -f compose.front.yaml up -d".to_owned();
    }
    files.push((PathBuf::from(".env"), env));
    let next = vec![
        "create the world in the volume first (deploy/container/README.md, \"Creating the world\")"
            .to_owned(),
        "docker compose --env-file .env run --rm world self-test --json".to_owned(),
        up,
        // `exec` into the running world: a separate `run` container sees neither its processes, cgroup nor sockets.
        "docker compose --env-file .env exec world /usr/local/bin/vn doctor --hosting --exposure"
            .to_owned(),
    ];
    Ok(Rendered {
        files,
        warnings,
        next,
    })
}

fn k8s(o: &Options, v: &WorldView, edge: SocketAddr) -> Result<Rendered, String> {
    let warnings = container_checks(o, edge)?;
    let name = dns_label(&v.name);
    if name.is_empty() || name.len() > 40 {
        return Err(format!(
            "world name {:?}: Kubernetes names need 1-40 characters here",
            v.name
        ));
    }
    let mut files: Vec<File> = Vec::new();
    for f in [
        "statefulset.yaml",
        "service.yaml",
        "networkpolicy.yaml",
        "kustomization.yaml",
        "selftest-job.yaml",
    ] {
        files.push((
            PathBuf::from("base").join(f),
            super::generic(&format!("k8s/{f}"))?.to_owned(),
        ));
    }
    let (img, tag, digest) = split_image(&o.image);
    let mut k = header("#", v);
    k.push_str(
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - base\n",
    );
    if v.front_bind.is_some() {
        k.push_str("  - front-service.yaml\n");
    }
    let _ = writeln!(k, "namePrefix: {name}-");
    let _ = writeln!(
        k,
        "labels:\n  - pairs:\n      app.kubernetes.io/instance: {name}\n    includeSelectors: true"
    );
    let _ = writeln!(
        k,
        "images:\n  - name: vinetwork/vn-server\n    newName: {img}"
    );
    if let Some(t) = tag {
        let _ = writeln!(k, "    newTag: \"{t}\"");
    }
    if let Some(d) = digest {
        let _ = writeln!(k, "    digest: {d}");
    }
    let port = edge.port();
    let mut sts_ops = vec![format!(
        "      - op: replace\n        path: /spec/template/spec/containers/0/resources/limits/memory\n        value: {}",
        k8s_size(o.memory)
    )];
    // A limit below the base's request (4 GiB) would be refused by the API server: request what is allowed.
    if o.memory < K8S_BASE_REQUEST {
        sts_ops.push(format!(
            "      - op: replace\n        path: /spec/template/spec/containers/0/resources/requests/memory\n        value: {}",
            k8s_size(o.memory)
        ));
    }
    if port != GENERIC_EDGE_PORT {
        sts_ops.push(format!(
            "      - op: replace\n        path: /spec/template/spec/containers/0/ports/0/containerPort\n        value: {port}"
        ));
    }
    if o.uid != DEFAULT_UID {
        for p in ["runAsUser", "runAsGroup", "fsGroup"] {
            sts_ops.push(format!(
                "      - op: replace\n        path: /spec/template/spec/securityContext/{p}\n        value: {}",
                o.uid
            ));
        }
    }
    if let Some(f) = v.front_bind {
        sts_ops.push(format!(
            "      - op: add\n        path: /spec/template/spec/containers/0/ports/-\n        value: {{name: front, \
             containerPort: {}, protocol: TCP}}",
            f.port()
        ));
    }
    k.push_str("patches:\n");
    let _ = writeln!(
        k,
        "  - target:\n      kind: StatefulSet\n      name: vn-world\n    patch: |-\n{}",
        sts_ops.join("\n")
    );
    let mut np_ops = Vec::new();
    if port != GENERIC_EDGE_PORT {
        for svc in ["vn-world", "vn-world-game"] {
            let _ = writeln!(
                k,
                "  - target:\n      kind: Service\n      name: {svc}\n    patch: |-\n      - op: replace\n        \
                 path: /spec/ports/0/port\n        value: {port}"
            );
        }
        np_ops.push(format!(
            "      - op: replace\n        path: /spec/ingress/0/ports/0/port\n        value: {port}"
        ));
    }
    if let Some(f) = v.front_bind {
        np_ops.push(format!(
            "      - op: add\n        path: /spec/ingress/0/ports/-\n        value: {{port: {}, protocol: TCP}}",
            f.port()
        ));
        let mut svc = header("#", v);
        let _ = write!(
            svc,
            "# The HTTPS front ([front] bind): TCP 443 outside, never port 80 (contracts T11).\napiVersion: v1\n\
             kind: Service\nmetadata:\n  name: vn-world-front\n  labels:\n    app.kubernetes.io/name: vn-world\n    \
             app.kubernetes.io/part-of: vinetwork\nspec:\n  type: LoadBalancer\n  externalTrafficPolicy: Local\n  \
             selector:\n    app.kubernetes.io/name: vn-world\n  ports:\n    - name: front\n      port: 443\n      \
             targetPort: front\n      protocol: TCP\n"
        );
        files.push((PathBuf::from("front-service.yaml"), svc));
    }
    if !np_ops.is_empty() {
        let _ = writeln!(
            k,
            "  - target:\n      kind: NetworkPolicy\n      name: vn-world\n    patch: |-\n{}",
            np_ops.join("\n")
        );
    }
    files.push((PathBuf::from("kustomization.yaml"), k));
    let next = vec![
        "load the world directory into the volume first (deploy/k8s/README.md, \"Creating the world\")".to_owned(),
        "kubectl apply -f base/selftest-job.yaml && kubectl logs -f job/vn-selftest   # must report \"public_refused\": null"
            .to_owned(),
        "kubectl apply -k .".to_owned(),
        format!(
            "kubectl exec {name}-vn-world-0 -- /usr/local/bin/vn doctor --hosting --exposure"
        ),
    ];
    Ok(Rendered {
        files,
        warnings,
        next,
    })
}

/// Writes `r.files` under `out` (new files only unless `force`), 0644, directories 0755.
pub fn write(out: &Path, r: &Rendered, force: bool) -> Result<Vec<PathBuf>, String> {
    let mut written = Vec::new();
    for (rel, text) in &r.files {
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err(format!("internal: bad output path {}", rel.display()));
        }
        let p = out.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        if !force && std::fs::symlink_metadata(&p).is_ok() {
            return Err(format!(
                "{} exists (pass --force to replace the rendered files)",
                p.display()
            ));
        }
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!("{} is a symlink: not replaced", p.display()));
        }
        std::fs::write(&p, text).map_err(|e| format!("{}: {e}", p.display()))?;
        written.push(p);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(profile: Profile, edge: &str, front: Option<&str>) -> WorldView {
        WorldView {
            id: "00000000000000aa".into(),
            name: "my_world".into(),
            profile,
            edge_bind: edge.parse().ok(),
            edge_bind_raw: edge.into(),
            edge_public: true,
            front_bind: front.and_then(|f| f.parse().ok()),
            http_resources: vec![],
            plugin_resources: vec![],
        }
    }

    fn opts(target: Target, world: &Path) -> Options {
        Options {
            world: world.to_path_buf(),
            target,
            image: DEFAULT_IMAGE.to_owned(),
            uid: DEFAULT_UID,
            user: None,
            memory: parse_size(DEFAULT_MEMORY).unwrap(),
            pids: DEFAULT_PIDS,
        }
    }

    fn file<'a>(r: &'a Rendered, rel: &str) -> &'a str {
        r.files
            .iter()
            .find(|(p, _)| p == Path::new(rel))
            .map(|(_, t)| t.as_str())
            .unwrap_or_else(|| {
                panic!(
                    "{rel} not rendered: {:?}",
                    r.files.iter().map(|f| &f.0).collect::<Vec<_>>()
                )
            })
    }

    #[test]
    fn sizes_parse_and_format_per_target() {
        assert_eq!(parse_size("8G").unwrap(), 8 << 30);
        assert_eq!(parse_size("512Mi").unwrap(), 512 << 20);
        assert_eq!(parse_size("1073741824").unwrap(), 1 << 30);
        for bad in ["", "G", "8X", "1k", "99999999999999T", "-1G"] {
            assert!(parse_size(bad).is_err(), "{bad:?}");
        }
        assert_eq!(systemd_size(8 << 30), "8G");
        assert_eq!(compose_size(8 << 30), "8g");
        assert_eq!(compose_size(2 << 40), "2048g");
        assert_eq!(k8s_size(1536 << 20), "1536Mi");
        assert_eq!(k8s_size(100_000_001), "100000001");
    }

    #[test]
    fn images_split_for_kustomize() {
        assert_eq!(
            split_image("reg.example:5000/vn/vn-server:1.2"),
            (
                "reg.example:5000/vn/vn-server".into(),
                Some("1.2".into()),
                None
            )
        );
        assert_eq!(
            split_image("vn-server@sha256:ab"),
            ("vn-server".into(), None, Some("sha256:ab".into()))
        );
        assert_eq!(
            split_image("reg.example:5000/x"),
            ("reg.example:5000/x".into(), None, None)
        );
        assert!(
            check_image("x y").is_err() && check_image("a\"b").is_err() && check_image("").is_err()
        );
    }

    #[test]
    fn worlds_that_cannot_work_are_refused() {
        let w = Path::new("/srv/vinetwork/my_world");
        let e = render(
            &opts(Target::Compose, w),
            &view(Profile::Dev, "0.0.0.0:47000", None),
        )
        .unwrap_err();
        assert!(e.contains("dev world"), "{e}");
        let e = render(
            &opts(Target::Compose, w),
            &view(Profile::Production, "127.0.0.1:47000", None),
        )
        .unwrap_err();
        assert!(e.contains("loopback") && e.contains("0.0.0.0:47000"), "{e}");
        let e = render(
            &opts(Target::K8s, w),
            &view(Profile::Production, "127.0.0.1:47000", None),
        )
        .unwrap_err();
        assert!(e.contains("loopback"), "{e}");
        let e = render(
            &opts(Target::Systemd, w),
            &view(Profile::Production, "0.0.0.0:47000", Some("0.0.0.0:80")),
        )
        .unwrap_err();
        assert!(e.contains("T11"), "{e}");
        let mut root = opts(Target::Compose, w);
        root.uid = 0;
        assert!(render(&root, &view(Profile::Production, "0.0.0.0:47000", None)).is_err());
        let mut sys = opts(Target::Systemd, w);
        sys.user = Some("root".into());
        assert!(render(&sys, &view(Profile::Production, "0.0.0.0:47000", None)).is_err());
        let mut img = opts(Target::Compose, w);
        img.image = "x\ny".into();
        assert!(render(&img, &view(Profile::Production, "0.0.0.0:47000", None)).is_err());
        // systemd on loopback is allowed (a staging world), with a warning. The unit needs a Unix world path.
        if cfg!(unix) {
            let r = render(
                &opts(Target::Systemd, w),
                &view(Profile::Production, "127.0.0.1:47000", None),
            )
            .unwrap();
            assert!(r.warnings.iter().any(|x| x.contains("loopback")));
        }
    }

    #[test]
    fn compose_env_follows_world_toml() {
        let w = Path::new("/srv/vinetwork/my_world");
        let mut o = opts(Target::Compose, w);
        o.memory = 4 << 30;
        let r = render(
            &o,
            &view(Profile::Production, "0.0.0.0:47123", Some("0.0.0.0:47443")),
        )
        .unwrap();
        let env = file(&r, ".env");
        for line in [
            "VN_WORLD=my-world",
            "VN_EDGE_PORT=47123",
            "VN_EDGE_PUBLISH=47123",
            "VN_FRONT_PORT=47443",
            "VN_MEMORY=4g",
            "VN_UID=10001",
        ] {
            assert!(env.lines().any(|l| l == line), "{line} missing:\n{env}");
        }
        assert_eq!(
            file(&r, "compose.yaml"),
            super::super::generic("compose/compose.yaml").unwrap()
        );
        assert!(file(&r, "compose.front.yaml").contains("VN_FRONT_PORT"));
        assert!(r.next.iter().any(|n| n.contains("compose.front.yaml")));
        // Without a front: no front override.
        let r = render(&o, &view(Profile::Production, "0.0.0.0:47000", None)).unwrap();
        assert!(
            !r.files
                .iter()
                .any(|(p, _)| p == Path::new("compose.front.yaml"))
        );
    }

    // The systemd target renders for the Linux host the world runs on: its paths are Unix paths.
    #[cfg(unix)]
    #[test]
    fn systemd_drop_in_carries_limits_user_and_paths() {
        let t = tempfile::tempdir().unwrap();
        let w = t.path().join("w");
        std::fs::create_dir(&w).unwrap();
        let mut o = opts(Target::Systemd, &w);
        o.pids = 2048;
        let r = render(&o, &view(Profile::Production, "0.0.0.0:47000", None)).unwrap();
        let d = file(&r, "vn-world@my_world.service.d/10-world.conf");
        assert!(
            d.contains("MemoryMax=8G") && d.contains("TasksMax=2048"),
            "{d}"
        );
        // The world is not under /srv/vinetwork/<name>: ExecStart, the environment and the writable path move.
        let canon = std::fs::canonicalize(&w).unwrap();
        if plain_path(&canon).is_ok() {
            assert!(
                d.contains(&format!("--data-dir {}", canon.display())),
                "{d}"
            );
            assert!(
                d.contains("ExecStart=\n") && d.contains("ReadWritePaths=\n"),
                "{d}"
            );
        }
        assert!(!d.contains("User="), "{d}");
        assert_eq!(
            file(&r, "vn-world@.service"),
            super::super::generic("systemd/vn-world@.service").unwrap()
        );
        // A long name needs --user; a given user lands in the drop-in.
        let mut long = view(Profile::Production, "0.0.0.0:47000", None);
        long.name = "a".repeat(40);
        assert!(render(&o, &long).unwrap_err().contains("--user"));
        o.user = Some("vn-long".into());
        let r = render(&o, &long).unwrap();
        assert!(
            file(
                &r,
                &format!("vn-world@{}.service.d/10-world.conf", "a".repeat(40))
            )
            .contains("User=vn-long")
        );
        // A path systemd would need quoting for is refused.
        let mut odd = opts(Target::Systemd, Path::new("/srv/my world"));
        odd.user = None;
        assert!(render(&odd, &view(Profile::Production, "0.0.0.0:47000", None)).is_err());
    }

    #[test]
    fn k8s_overlay_patches_ports_image_uid_and_front() {
        let w = Path::new("/srv/vinetwork/my_world");
        let mut o = opts(Target::K8s, w);
        o.image = "reg.example/vn/vn-server@sha256:0123".into();
        o.uid = 20001;
        let r = render(
            &o,
            &view(Profile::Production, "0.0.0.0:47123", Some("0.0.0.0:47443")),
        )
        .unwrap();
        let k = file(&r, "kustomization.yaml");
        for needle in [
            "namePrefix: my-world-",
            "newName: reg.example/vn/vn-server",
            "digest: sha256:0123",
            "path: /spec/template/spec/containers/0/ports/0/containerPort\n        value: 47123",
            "path: /spec/template/spec/securityContext/runAsUser\n        value: 20001",
            "name: vn-world-game",
            "path: /spec/ingress/0/ports/0/port\n        value: 47123",
            "containerPort: 47443, protocol: TCP",
            "- front-service.yaml",
        ] {
            assert!(k.contains(needle), "{needle} missing:\n{k}");
        }
        assert!(file(&r, "front-service.yaml").contains("targetPort: front"));
        // A uid other than the image's needs an image built for it.
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("--build-arg VN_UID=20001")),
            "{:?}",
            r.warnings
        );
        assert_eq!(
            file(&r, "base/statefulset.yaml"),
            super::super::generic("k8s/statefulset.yaml").unwrap()
        );
        // The generic port and uid need no patch.
        let r = render(
            &opts(Target::K8s, w),
            &view(Profile::Production, "0.0.0.0:47000", None),
        )
        .unwrap();
        let k = file(&r, "kustomization.yaml");
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert!(
            !k.contains("containerPort")
                && !k.contains("runAsUser")
                && !k.contains("NetworkPolicy"),
            "{k}"
        );
        assert!(
            k.contains("newTag: \"dev\"") && !k.contains("requests/memory"),
            "{k}"
        );
        // A limit below the base's 4Gi request lowers the request too (requests may not exceed limits).
        let mut small = opts(Target::K8s, w);
        small.memory = 2 << 30;
        let r = render(&small, &view(Profile::Production, "0.0.0.0:47000", None)).unwrap();
        let k = file(&r, "kustomization.yaml");
        assert!(
            k.contains("resources/requests/memory\n        value: 2Gi"),
            "{k}"
        );
        assert!(
            super::super::generic("k8s/statefulset.yaml")
                .unwrap()
                .contains("memory: 4Gi")
        );
    }

    #[test]
    fn writing_refuses_to_overwrite_without_force() {
        let t = tempfile::tempdir().unwrap();
        let r = Rendered {
            files: vec![(PathBuf::from("a/b.txt"), "x".into())],
            warnings: vec![],
            next: vec![],
        };
        assert_eq!(write(t.path(), &r, false).unwrap().len(), 1);
        assert!(write(t.path(), &r, false).unwrap_err().contains("--force"));
        assert!(write(t.path(), &r, true).is_ok());
        let bad = Rendered {
            files: vec![(PathBuf::from("../escape"), "x".into())],
            warnings: vec![],
            next: vec![],
        };
        assert!(write(t.path(), &bad, true).is_err());
    }
}
