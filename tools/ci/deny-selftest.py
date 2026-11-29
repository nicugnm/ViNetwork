#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Self-test of deny.toml (ADR-0001 rev 4 §11; contracts rev 3 §6 M0 exit criterion
"seeded ... licence violations fail").

Runs `cargo deny --offline check licenses bans sources` with the repository's deny.toml
against fixture workspaces under tools/ci/fixtures/deny/ (path crates only, no network):

    licences-bad   every crate listed as 'FAIL <crate>' in EXPECT must be rejected
                   (GPL, AGPL, LGPL, a conjunction with GPL, CDLA/OFL outside their scoped
                   exceptions, unlisted MPL, SSPL, BUSL, no licence)
    licences-good  must pass (dual licence, a disjunction with one allowed part, allowed
                   conjunctions, LLVM exception, the scoped CDLA exception for webpki-roots)

Usage: deny-selftest.py   (needs cargo-deny on PATH; exit 0 = deny.toml behaves)
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FIXTURES = HERE / "fixtures" / "deny"


def parse_expect(path: Path) -> tuple[bool, set[str]]:
    must_fail: set[str] = set()
    passes = False
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line == "PASS":
            passes = True
        elif line.startswith("FAIL "):
            must_fail.add(line.split()[1])
    return passes, must_fail


def run_deny(manifest: Path) -> tuple[int, set[str], list[str]]:
    cmd = ["cargo", "deny", "--offline", "--format", "json", "--color", "never",
           "--manifest-path", str(manifest), "--config", str(REPO / "deny.toml"),
           "check", "licenses", "bans", "sources"]
    proc = subprocess.run(cmd, cwd=REPO, capture_output=True)
    rejected: set[str] = set()
    messages: list[str] = []
    for line in proc.stderr.decode("utf-8", "replace").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        fields = item.get("fields", {}) if isinstance(item, dict) else {}
        if item.get("type") == "diagnostic" and fields.get("severity") == "error":
            for graph in fields.get("graphs", []):
                name = graph.get("Krate", {}).get("name")
                if name:
                    rejected.add(name)
            messages.append(f"{fields.get('code')}: {fields.get('message')}")
    return proc.returncode, rejected, messages


def main() -> int:
    if shutil.which("cargo-deny") is None:
        print("deny-selftest: cargo-deny not found (tools/ci/install-tools.sh cargo-deny)")
        return 2
    cases = sorted(p for p in FIXTURES.iterdir() if (p / "Cargo.toml").is_file()) if FIXTURES.is_dir() else []
    if not cases:
        print(f"deny-selftest: no fixtures under {FIXTURES}")
        return 2
    ok = True
    with tempfile.TemporaryDirectory(prefix="vn-deny-") as tmp:
        for case in cases:
            passes, must_fail = parse_expect(case / "EXPECT")
            work = Path(tmp) / case.name
            shutil.copytree(case, work)
            rc, rejected, messages = run_deny(work / "Cargo.toml")
            if passes:
                good = rc == 0 and not rejected
                detail = "clean" if good else f"rc={rc}, rejected {sorted(rejected)} {messages}"
            else:
                missed = must_fail - rejected
                good = rc != 0 and not missed
                detail = f"rejected {len(rejected & must_fail)}/{len(must_fail)}" + \
                         (f", NOT rejected: {sorted(missed)}" if missed else "")
            print(f"self-test {'ok' if good else 'FAIL'}: {case.name} -> {detail}")
            ok &= good
    print("deny self-test:", "PASS (seeded licence violations fail)" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
