#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""SPDX header check (ADR-0001 rev 4 §11, contracts rev 3 §5.16, D10).

Every source file must start with the project licence expression:

    .rs .c .h .cc .cpp .cxx .hh .hpp .hxx .inl .ipp .ts .tsx .mts .cts
        line 1:  // SPDX-License-Identifier: MIT OR Apache-2.0
    .luau .lua
        line 1:  -- SPDX-License-Identifier: MIT OR Apache-2.0
    .py .sh .toml .cmake CMakeLists.txt .yml .yaml
        line 1 (or line 2 after a "#!" shebang):
                 # SPDX-License-Identifier: MIT OR Apache-2.0

Rules (one code per finding):
    SPDX001  header missing (not on the required line)
    SPDX002  header present but with another licence expression or comment style
    SPDX003  a GPL-*/AGPL-*/LGPL-* SPDX identifier anywhere in the file
    SPDX004  file is not valid UTF-8, or starts with a byte-order mark

Usage:
    spdx-check.py [--root DIR] [--no-git] [--exclude PREFIX ...]
    spdx-check.py --self-test

Files come from `git ls-files --cached --others --exclude-standard` (so ignored build
output is skipped), falling back to a directory walk. tools/ci/fixtures/ is always
excluded from the real-tree scan because it holds seeded violations.
Exit status: 0 clean, 1 violations found, 2 usage or environment error.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

EXPRESSION = "MIT OR Apache-2.0"
SLASH = "// SPDX-License-Identifier: " + EXPRESSION
DASH = "-- SPDX-License-Identifier: " + EXPRESSION
HASH = "# SPDX-License-Identifier: " + EXPRESSION

SLASH_EXT = {
    ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".inl", ".ipp",
    ".ts", ".tsx", ".mts", ".cts",
}
DASH_EXT = {".luau", ".lua"}
HASH_EXT = {".py", ".sh", ".toml", ".cmake", ".yml", ".yaml"}
HASH_NAMES = {"CMakeLists.txt"}

# Generated or third-party files that carry their own terms and are not ours to stamp.
ALWAYS_EXCLUDED_NAMES = {"Cargo.lock"}
DEFAULT_EXCLUDES = (
    "tools/ci/fixtures/",  # seeded violations for the self-tests
    "target/",
    "node_modules/",
    ".git/",
    ".idea/",
)

SPDX_LINE = re.compile(r"^\s*(?://|#|--|/\*+|\*)\s*SPDX-License-Identifier:\s*(?P<expr>.*?)\s*(?:\*/)?\s*$")
COPYLEFT = re.compile(r"\b(?:A?GPL|LGPL)-[0-9]")

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "spdx"


def required_header(path: Path) -> str | None:
    """The exact header line a file needs, or None if the file type is not checked."""
    if path.name in ALWAYS_EXCLUDED_NAMES:
        return None
    if path.name in HASH_NAMES:
        return HASH
    ext = path.suffix.lower()
    if ext in SLASH_EXT:
        return SLASH
    if ext in DASH_EXT:
        return DASH
    if ext in HASH_EXT:
        return HASH
    return None


def check_file(path: Path, rel: str) -> list[tuple[str, str, int, str]]:
    """Return findings as (code, rel_path, line_no, message)."""
    header = required_header(path)
    if header is None:
        return []
    try:
        raw = path.read_bytes()
    except OSError as err:
        return [("SPDX004", rel, 0, f"unreadable: {err}")]
    if raw.startswith(b"\xef\xbb\xbf"):
        return [("SPDX004", rel, 1, "starts with a UTF-8 byte-order mark; save as UTF-8 without BOM")]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as err:
        return [("SPDX004", rel, 0, f"not valid UTF-8: {err}")]

    lines = text.splitlines()
    findings: list[tuple[str, str, int, str]] = []

    # Which line must hold the header: line 1, or line 2 after a shebang for hash files.
    idx = 0
    if header == HASH and lines and lines[0].startswith("#!"):
        idx = 1
    actual = lines[idx].rstrip() if idx < len(lines) else ""
    if actual != header:
        m = SPDX_LINE.match(actual)
        if m:
            findings.append(("SPDX002", rel, idx + 1,
                             f"expected '{header}', found '{actual.strip()}'"))
        else:
            # Point at a misplaced header if there is one, to make the fix obvious.
            where = next((n for n, line in enumerate(lines[:20], 1) if SPDX_LINE.match(line)), None)
            hint = f" (an SPDX line is on line {where}; move it to line {idx + 1})" if where else ""
            findings.append(("SPDX001", rel, idx + 1, f"missing '{header}'{hint}"))

    for n, line in enumerate(lines, 1):
        m = SPDX_LINE.match(line)
        if m and COPYLEFT.search(m.group("expr")):
            findings.append(("SPDX003", rel, n,
                             f"copyleft SPDX identifier '{m.group('expr')}' is denied (ADR-0001 §11)"))
    return findings


def list_files(root: Path, use_git: bool) -> list[str]:
    if use_git:
        try:
            out = subprocess.run(
                ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                check=True, capture_output=True,
            ).stdout
            names = sorted({n for n in out.decode("utf-8", "surrogateescape").split("\0") if n})
            return [n for n in names if (root / n).is_file()]
        except (OSError, subprocess.CalledProcessError):
            pass  # not a git checkout: fall back to walking the tree
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "target", "node_modules"}]
        for name in filenames:
            found.append(Path(dirpath, name).relative_to(root).as_posix())
    return sorted(found)


def run(root: Path, use_git: bool, excludes: tuple[str, ...]) -> int:
    findings: list[tuple[str, str, int, str]] = []
    checked = 0
    for rel in list_files(root, use_git):
        if any(rel == e.rstrip("/") or rel.startswith(e) for e in excludes):
            continue
        path = root / rel
        if required_header(path) is None:
            continue
        checked += 1
        findings.extend(check_file(path, rel))
    for code, rel, line, msg in findings:
        print(f"{rel}:{line}: {code} {msg}")
    print(f"spdx-check: {checked} files checked, {len(findings)} violation(s)")
    return 1 if findings else 0


def self_test() -> int:
    """Each file under fixtures/spdx/bad must be flagged, every file under good must pass,
    and the CLI must exit 1 on the bad tree and 0 on the good tree."""
    ok = True
    bad, good = FIXTURES / "bad", FIXTURES / "good"
    for directory in (bad, good):
        if not directory.is_dir():
            print(f"self-test: missing fixture directory {directory}")
            return 2
    for path in sorted(bad.iterdir()):
        if required_header(path) is None:
            continue
        got = check_file(path, path.name)
        if not got:
            ok = False
            print(f"self-test FAIL: seeded violation not detected: {path.name}")
        else:
            print(f"self-test ok: {path.name} -> {', '.join(sorted({c for c, *_ in got}))}")
    for path in sorted(good.iterdir()):
        got = check_file(path, path.name)
        if got:
            ok = False
            print(f"self-test FAIL: clean fixture flagged: {path.name}: {got}")
    me = [sys.executable, str(Path(__file__).resolve())]
    for directory, want in ((bad, 1), (good, 0)):
        rc = subprocess.run(me + ["--root", str(directory), "--no-git", "--exclude"],
                            capture_output=True).returncode
        if rc != want:
            ok = False
            print(f"self-test FAIL: CLI on {directory.name} exited {rc}, expected {want}")
    print("spdx-check self-test:", "PASS (seeded violations fail)" if ok else "FAILED")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--no-git", action="store_true", help="walk the directory instead of git ls-files")
    ap.add_argument("--exclude", nargs="*", default=None,
                    help="path prefixes to skip (default: fixtures, target, node_modules, .git, .idea)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.root.is_dir():
        print(f"spdx-check: no such directory: {args.root}", file=sys.stderr)
        return 2
    excludes = DEFAULT_EXCLUDES if args.exclude is None else tuple(args.exclude)
    return run(args.root.resolve(), not args.no_git, excludes)


if __name__ == "__main__":
    sys.exit(main())
