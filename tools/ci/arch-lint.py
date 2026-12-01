#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Architecture lint over `cargo metadata` (contracts rev 3 §3.1, §3.3 B2, §4.1, §4.4;
ADR-0001 rev 4 §6 "the architecture lint (contracts B2)").

Rules (data in tools/ci/arch-lint.toml):
    AL001  dependency direction: core/* may not depend on server/* or client/*;
           client/* may not depend on server/* (transitively through workspace crates)
    AL002  trust domains: a script-domain crate (vn-cell-worker, vn-services,
           vn-plugin-host) may not depend, transitively, on a secret-holding crate
           (vn-ca, vn-auth, and the other core-domain roles); more generally no role
           crate may reach a role crate of another trust domain (TD1)
    AL003  B2: a role crate depends (directly, inside the workspace) only on core/*,
           runtime/* or a crate of its own role; only vn-server combines roles
    AL004  retired or reserved-not-built names (package, target or directory name)
    W-AL005 (warning) workspace `vn-*` package not in the contracts §4.1 table (nor accepted as
           pending a contracts entry or as test-only), or a shipping crate that links a
           test-only crate through a normal or build edge

Only normal and build dependency edges count by default (they are what ships);
--include-dev adds dev-dependencies.

Usage:
    arch-lint.py [--manifest-path Cargo.toml] [--metadata FILE.json] [--include-dev]
    arch-lint.py --self-test
Exit status: 0 clean (warnings allowed), 1 violations, 2 usage or environment error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

if sys.version_info < (3, 11):
    sys.exit("arch-lint: Python >= 3.11 is required (tomllib)")
import tomllib  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
RULES = HERE / "arch-lint.toml"
FIXTURES = HERE / "fixtures" / "arch"


@dataclass
class Crate:
    pkg_id: str
    name: str
    rel_dir: str  # manifest directory relative to the workspace root, posix, with trailing '/'
    layer: str | None
    role: str | None
    domain: str | None
    targets: list[str]
    deps: dict[str, set[str]] = field(default_factory=dict)  # dep pkg_id -> kinds


@dataclass(frozen=True)
class Finding:
    code: str
    crate: str
    message: str

    def is_error(self) -> bool:
        return not self.code.startswith("W-")


def load_rules(path: Path = RULES) -> dict:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def cargo_metadata(manifest: Path, cwd: Path, offline: bool) -> dict:
    cmd = ["cargo", "metadata", "--format-version", "1", "--manifest-path", str(manifest)]
    if offline:
        cmd.append("--offline")
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, check=False)
    except OSError as err:
        raise SystemExit(f"arch-lint: cannot run cargo: {err}") from err
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(f"arch-lint: cargo metadata failed for {manifest} (exit {proc.returncode})")
    return json.loads(proc.stdout)


def layer_of(rel_dir: str, rules: dict) -> str | None:
    for layer, prefixes in rules["layers"].items():
        if any(rel_dir.startswith(p) for p in prefixes):
            return layer
    return None


def build_graph(meta: dict, rules: dict) -> dict[str, Crate]:
    root = Path(meta["workspace_root"])
    members = set(meta["workspace_members"])
    roles = rules.get("roles", {})
    crates: dict[str, Crate] = {}
    for pkg in meta["packages"]:
        if pkg["id"] not in members:
            continue
        manifest_dir = Path(pkg["manifest_path"]).parent
        try:
            rel = manifest_dir.relative_to(root).as_posix()
        except ValueError:
            rel = manifest_dir.as_posix()
        rel_dir = "" if rel == "." else rel + "/"
        info = roles.get(pkg["name"], {})
        crates[pkg["id"]] = Crate(
            pkg_id=pkg["id"], name=pkg["name"], rel_dir=rel_dir, layer=layer_of(rel_dir, rules),
            role=info.get("role"), domain=info.get("domain"),
            targets=[t["name"] for t in pkg.get("targets", [])],
        )
    resolve = meta.get("resolve") or {}
    for node in resolve.get("nodes", []):
        src = crates.get(node["id"])
        if src is None:
            continue
        for dep in node.get("deps", []):
            if dep["pkg"] not in crates:
                continue  # external crate: cannot be a layer or role crate
            kinds = {k.get("kind") or "normal" for k in dep.get("dep_kinds", [])} or {"normal"}
            src.deps.setdefault(dep["pkg"], set()).update(kinds)
    return crates


def edges(crate: Crate, include_dev: bool) -> list[str]:
    wanted = {"normal", "build"} | ({"dev"} if include_dev else set())
    return [dep for dep, kinds in sorted(crate.deps.items()) if kinds & wanted]


def reach(crates: dict[str, Crate], start: str, include_dev: bool) -> dict[str, list[str]]:
    """Breadth-first: every workspace crate reachable from start, with one shortest path."""
    paths: dict[str, list[str]] = {start: [start]}
    queue = deque([start])
    while queue:
        cur = queue.popleft()
        for nxt in edges(crates[cur], include_dev):
            if nxt not in paths:
                paths[nxt] = paths[cur] + [nxt]
                queue.append(nxt)
    paths.pop(start)
    return paths


def chain(crates: dict[str, Crate], path: list[str]) -> str:
    return " -> ".join(crates[p].name for p in path)


def name_tokens(name: str) -> list[str]:
    return [t for t in re.split(r"[-_]", name.lower()) if t]


def lint(crates: dict[str, Crate], rules: dict, include_dev: bool = False) -> list[Finding]:
    found: list[Finding] = []

    # AL001: layer direction, transitive.
    for crate in crates.values():
        for rule in rules.get("direction", []):
            if crate.layer != rule["from"]:
                continue
            for dep_id, path in reach(crates, crate.pkg_id, include_dev).items():
                dep = crates[dep_id]
                if dep.layer in rule["to"]:
                    found.append(Finding("AL001", crate.name,
                                         f"{rule['why']}: {chain(crates, path)} "
                                         f"({crate.layer} -> {dep.layer})"))

    # AL002: trust domains, transitive.
    trust = rules.get("trust", {})
    script = set(trust.get("script", []))
    secret = set(trust.get("secret_holding", []))
    for crate in crates.values():
        if crate.domain is None and crate.name not in script:
            continue
        for dep_id, path in reach(crates, crate.pkg_id, include_dev).items():
            dep = crates[dep_id]
            if crate.name in script and dep.name in secret:
                found.append(Finding("AL002", crate.name,
                                     f"script-domain crate reaches secret-holding crate {dep.name}: "
                                     f"{chain(crates, path)} (contracts §3.1 TD1)"))
            elif dep.domain is not None and crate.domain is not None and dep.domain != crate.domain:
                found.append(Finding("AL002", crate.name,
                                     f"{crate.domain}-domain crate reaches {dep.domain}-domain crate "
                                     f"{dep.name}: {chain(crates, path)} (contracts §3.1 TD1)"))

    # AL003: B2, direct workspace edges of role crates.
    b2 = rules.get("b2", {})
    allowed_layers = set(b2.get("allowed_layers", []))
    for crate in crates.values():
        if crate.role is None:
            continue
        for dep_id in edges(crate, include_dev):
            dep = crates[dep_id]
            if dep.layer in allowed_layers or (dep.role is not None and dep.role == crate.role):
                continue
            found.append(Finding("AL003", crate.name,
                                 f"role crate depends on {dep.name} ({dep.layer or 'unclassified'}"
                                 f"{', role ' + dep.role if dep.role else ''}); B2 allows only "
                                 f"{'/'.join(sorted(allowed_layers))} crates or its own role; only "
                                 f"{b2.get('all_roles_binary', 'vn-server')} combines roles (contracts §3.3 B2)"))

    # AL004: retired / reserved names.
    retired = rules.get("retired", {})
    exact = set(retired.get("exact", []))
    prefixes = tuple(retired.get("prefixes", []))
    tokens = set(retired.get("tokens", []))
    reserved = set(retired.get("reserved_not_built", []))
    for crate in crates.values():
        dirname = crate.rel_dir.rstrip("/").split("/")[-1] if crate.rel_dir else ""
        names = {crate.name} | {t.replace("_", "-") for t in crate.targets} | ({dirname} if dirname else set())
        for n in sorted(names):
            if n in reserved:
                why = "reserved, not built (contracts §4.1, D8)"
            elif n in exact or n.startswith(prefixes):
                why = "retired name (contracts §4.4)"
            elif tokens & set(name_tokens(n)):
                why = f"retired concept '{sorted(tokens & set(name_tokens(n)))[0]}' (contracts §4.4, D9, D11)"
            else:
                continue
            found.append(Finding("AL004", crate.name, f"'{n}': {why}"))

    # W-AL005: unknown vn-* package names (warning only). Accepted: the §4.1 packages, the shipping crates listed as
    # pending a contracts update (report() names them), and test-only crates, which must stay test-only: a shipping
    # crate that links one through a normal or build edge is a W-AL005 too.
    canon = rules.get("canonical", {})
    test_only = set(canon.get("test_packages", []))
    accepted = set(canon.get("packages", [])) | set(canon.get("pending_contracts", [])) | test_only
    for crate in crates.values():
        if crate.name.startswith("vn-") and crate.name not in accepted and \
                not any(f.code == "AL004" and f.crate == crate.name for f in found):
            found.append(Finding("W-AL005", crate.name, "not in the contracts §4.1 crate table"))
    for crate in crates.values():
        if crate.name in test_only:
            continue
        for dep in edges(crate, include_dev=False):
            if dep in crates and crates[dep].name in test_only:
                found.append(Finding("W-AL005", crate.name,
                                     f"links the test-only crate {crates[dep].name} (normal or build dependency)"))

    return sorted(set(found), key=lambda f: (f.code, f.crate, f.message))


def report(findings: list[Finding], crates: dict[str, Crate], rules: dict | None = None) -> int:
    for f in findings:
        print(f"{f.code} {f.crate}: {f.message}")
    # Shipping crates accepted ahead of the contracts sheet stay visible until §4.1 lists them.
    names = {c.name for c in crates.values()}
    pending = sorted(n for n in (rules or {}).get("canonical", {}).get("pending_contracts", []) if n in names)
    if pending:
        print(f"arch-lint: pending a contracts §4.1 entry (accepted, owner chief-architect): {', '.join(pending)}")
    errors = sum(1 for f in findings if f.is_error())
    warnings = len(findings) - errors
    print(f"arch-lint: {len(crates)} workspace crates, {errors} violation(s), {warnings} warning(s)")
    return 1 if errors else 0


def parse_expect(path: Path) -> list[tuple[str, str | None]]:
    out: list[tuple[str, str | None]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        out.append((parts[0], parts[1] if len(parts) > 1 else None))
    return out


def self_test() -> int:
    if shutil.which("cargo") is None:
        print("arch-lint self-test: cargo not found on PATH")
        return 2
    rules = load_rules()
    ok = True
    cases = sorted(p for p in FIXTURES.iterdir() if (p / "Cargo.toml").is_file()) if FIXTURES.is_dir() else []
    if not cases:
        print(f"arch-lint self-test: no fixtures under {FIXTURES}")
        return 2
    with tempfile.TemporaryDirectory(prefix="vn-arch-lint-") as tmp:
        for case in cases:
            expect = parse_expect(case / "EXPECT")
            work = Path(tmp) / case.name
            shutil.copytree(case, work)
            # cwd = repo root so rustup resolves the pinned toolchain from rust-toolchain.toml.
            meta = cargo_metadata(work / "Cargo.toml", cwd=REPO, offline=True)
            findings = lint(build_graph(meta, rules), rules)
            errors = [f for f in findings if f.is_error()]
            if expect == [("PASS", None)]:
                good = not errors
            else:
                good = bool(errors) and all(
                    any(f.code == code and (crate is None or f.crate == crate) for f in errors)
                    for code, crate in expect)
            codes = ", ".join(f"{f.code}:{f.crate}" for f in errors) or "no violations"
            print(f"self-test {'ok' if good else 'FAIL'}: {case.name} -> {codes}")
            ok &= good
            # The CLI must agree (exit 1 on violations, 0 on the clean fixture).
            rc = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--offline",
                                 "--manifest-path", str(work / "Cargo.toml")],
                                cwd=REPO, capture_output=True).returncode
            want = 0 if expect == [("PASS", None)] else 1
            if rc != want:
                ok = False
                print(f"self-test FAIL: CLI on {case.name} exited {rc}, expected {want}")
    print("arch-lint self-test:", "PASS (seeded violations fail)" if ok else "FAILED")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest-path", type=Path, default=REPO / "Cargo.toml")
    ap.add_argument("--metadata", type=Path, help="read `cargo metadata --format-version 1` JSON from a file")
    ap.add_argument("--rules", type=Path, default=RULES)
    ap.add_argument("--include-dev", action="store_true", help="also count dev-dependency edges")
    ap.add_argument("--offline", action="store_true", help="pass --offline to cargo metadata")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    rules = load_rules(args.rules)
    if args.metadata:
        meta = json.loads(args.metadata.read_text(encoding="utf-8"))
    else:
        if not args.manifest_path.is_file():
            print(f"arch-lint: no such manifest: {args.manifest_path}", file=sys.stderr)
            return 2
        meta = cargo_metadata(args.manifest_path, cwd=Path(os.getcwd()), offline=args.offline)
    crates = build_graph(meta, rules)
    return report(lint(crates, rules, args.include_dev), crates, rules)


if __name__ == "__main__":
    sys.exit(main())
