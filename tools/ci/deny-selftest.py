#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Self-test of deny.toml (ADR-0001 rev 4 §3, §11; D8, D10; contracts rev 3 §6 M0 exit
criterion "seeded ... licence violations fail").

Runs `cargo deny --offline check <checks>` with the repository's deny.toml against the
fixture workspaces under tools/ci/fixtures/deny/ (path crates only, no network):

    licences-bad   GPL, GPL-or-later, AGPL, LGPL, a conjunction with GPL, CDLA and OFL
                   outside their scoped exceptions, unlisted MPL, SSPL, BUSL, no licence
    bans-bad       cxx, autocxx, v8, and an mlua dialect other than luau
    sources-bad    a git source, an alternative registry, a wildcard version requirement
    licences-good  must pass licenses + bans + sources (dual licence, a disjunction with
                   one allowed part, allowed conjunctions, LLVM exception, the scoped CDLA
                   exception for webpki-roots, mlua with the luau dialect)

EXPECT grammar, one directive per line ('#' at line start is a comment):
    CHECK <check>...            cargo-deny checks to run (default: licenses bans sources)
    PASS                        no error diagnostic and exit status 0
    FAIL <crate> [<code>]       an error diagnostic for <crate> (with this code) must appear
    SOURCE <crate> <source>     rewrite the crate's source in `cargo metadata` before
                                cargo-deny reads it (git and registry sources cannot be
                                resolved offline)
    REQ <crate> <requirement>   rewrite every dependency requirement on <crate>

Usage: deny-selftest.py [--config DENY.toml]   (needs cargo and cargo-deny on PATH;
       exit 0 = the policy behaves; --config tests a candidate policy instead of ./deny.toml)
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FIXTURES = HERE / "fixtures" / "deny"
DEFAULT_CHECKS = ["licenses", "bans", "sources"]


@dataclass
class Expect:
    checks: list[str] = field(default_factory=lambda: list(DEFAULT_CHECKS))
    passes: bool = False
    must_fail: set[tuple[str, str | None]] = field(default_factory=set)
    sources: dict[str, str] = field(default_factory=dict)
    reqs: dict[str, str] = field(default_factory=dict)


def parse_expect(path: Path) -> Expect:
    exp = Expect()
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        word, *args = line.split()
        if word == "CHECK" and args:
            exp.checks = args
        elif word == "PASS" and not args:
            exp.passes = True
        elif word == "FAIL" and 1 <= len(args) <= 2:
            exp.must_fail.add((args[0], args[1] if len(args) == 2 else None))
        elif word == "SOURCE" and len(args) == 2:
            exp.sources[args[0]] = args[1]
        elif word == "REQ" and len(args) == 2:
            exp.reqs[args[0]] = args[1]
        else:
            raise SystemExit(f"deny-selftest: {path}:{n}: cannot parse '{line}'")
    if exp.passes == bool(exp.must_fail):
        raise SystemExit(f"deny-selftest: {path}: give either PASS or FAIL lines")
    return exp


def kid_key(pkg: dict) -> tuple[str, str, str]:
    # krates orders package ids by (name, version, source) and binary-searches them.
    return (pkg["name"], pkg["version"], pkg["id"].split("#", 1)[0])


def patched_metadata(manifest: Path, exp: Expect, out: Path) -> Path:
    """`cargo metadata` for the fixture with SOURCE/REQ rewrites applied."""
    proc = subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1",
                           "--manifest-path", str(manifest)], cwd=REPO, capture_output=True)
    if proc.returncode != 0:
        raise SystemExit("deny-selftest: cargo metadata failed:\n" + proc.stderr.decode("utf-8", "replace"))
    meta = json.loads(proc.stdout)
    renamed: dict[str, str] = {}
    for pkg in meta["packages"]:
        src = exp.sources.get(pkg["name"])
        if src is None:
            continue
        new_id = f"{src.split('#', 1)[0]}#{pkg['name']}@{pkg['version']}"
        renamed[pkg["id"]] = new_id
        pkg["id"], pkg["source"] = new_id, src
    missing = set(exp.sources) - {p["name"] for p in meta["packages"] if p["id"] in renamed.values()}
    if missing:
        raise SystemExit(f"deny-selftest: SOURCE names not in the fixture: {sorted(missing)}")
    for pkg in meta["packages"]:
        for dep in pkg["dependencies"]:
            if dep["name"] in exp.sources:
                dep["source"] = exp.sources[dep["name"]].split("#", 1)[0]
                dep.pop("path", None)
            if dep["name"] in exp.reqs:
                dep["req"] = exp.reqs[dep["name"]]
    resolve = meta["resolve"]
    for node in resolve["nodes"]:
        node["id"] = renamed.get(node["id"], node["id"])
        node["dependencies"] = [renamed.get(d, d) for d in node["dependencies"]]
        for dep in node["deps"]:
            dep["pkg"] = renamed.get(dep["pkg"], dep["pkg"])
    keys = {p["id"]: kid_key(p) for p in meta["packages"]}
    meta["packages"].sort(key=lambda p: keys[p["id"]])
    resolve["nodes"].sort(key=lambda n: keys[n["id"]])
    for k in ("workspace_members", "workspace_default_members"):
        if k in meta:
            meta[k] = [renamed.get(i, i) for i in meta[k]]
    out.write_text(json.dumps(meta), encoding="utf-8")
    return out


def run_deny(manifest: Path, exp: Expect, tmp: Path, config: Path) -> tuple[int, set[tuple[str, str]], list[str]]:
    cmd = ["cargo", "deny", "--offline", "--format", "json", "--color", "never",
           "--manifest-path", str(manifest), "--config", str(config)]
    if exp.sources or exp.reqs:
        cmd += ["--metadata-path", str(patched_metadata(manifest, exp, tmp / "metadata.json"))]
    cmd += ["check", *exp.checks]
    proc = subprocess.run(cmd, cwd=REPO, capture_output=True)
    rejected: set[tuple[str, str]] = set()
    messages: list[str] = []
    for line in proc.stderr.decode("utf-8", "replace").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            if line.strip():
                messages.append(line.strip())  # a panic or a config error is not JSON
            continue
        fields = item.get("fields", {}) if isinstance(item, dict) else {}
        if item.get("type") == "diagnostic" and fields.get("severity") == "error":
            code = str(fields.get("code"))
            for graph in fields.get("graphs", []):
                name = graph.get("Krate", {}).get("name")
                if name:
                    rejected.add((name, code))
            messages.append(f"{code}: {fields.get('message')}")
    return proc.returncode, rejected, messages


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", type=Path, default=REPO / "deny.toml", help="cargo-deny policy to test")
    args = ap.parse_args()
    config = args.config.resolve()
    if not config.is_file():
        print(f"deny-selftest: no such file: {config}")
        return 2
    for tool in ("cargo", "cargo-deny"):
        if shutil.which(tool) is None:
            print(f"deny-selftest: {tool} not found (tools/ci/install-tools.sh toolchain cargo-deny)")
            return 2
    cases = sorted(p for p in FIXTURES.iterdir() if (p / "Cargo.toml").is_file()) if FIXTURES.is_dir() else []
    if not cases:
        print(f"deny-selftest: no fixtures under {FIXTURES}")
        return 2
    ok = True
    with tempfile.TemporaryDirectory(prefix="vn-deny-") as tmp:
        for case in cases:
            exp = parse_expect(case / "EXPECT")
            scratch = Path(tmp) / f"{case.name}.scratch"
            scratch.mkdir()
            work = Path(tmp) / case.name
            shutil.copytree(case, work)
            rc, rejected, messages = run_deny(work / "Cargo.toml", exp, scratch, config)
            label = f"{case.name} [{' '.join(exp.checks)}]"
            if exp.passes:
                good = rc == 0 and not rejected
                detail = "clean" if good else f"rc={rc}, rejected {sorted(rejected)} {messages}"
            else:
                missed = {(c, code) for c, code in exp.must_fail
                          if not any(r == c and (code is None or rc_code == code) for r, rc_code in rejected)}
                good = rc != 0 and not missed
                detail = f"rejected {len(exp.must_fail) - len(missed)}/{len(exp.must_fail)}"
                if missed:
                    detail += f", NOT rejected: {sorted(missed, key=str)}; got {sorted(rejected)} {messages[-3:]}"
            print(f"self-test {'ok' if good else 'FAIL'}: {label} -> {detail}")
            ok &= good
    print("deny self-test:", "PASS (seeded licence, ban and source violations fail)" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
