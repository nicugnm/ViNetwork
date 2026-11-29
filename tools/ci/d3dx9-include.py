#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""D3DX9 include lint (user rule; ADR-0001 rev 4 §10, contracts rev 3 §4.3).

If D3DX9 is used at all, it is included exactly as

    #include <directxsdk/d3dx9.h>

Any other spelling fails: <d3dx9.h>, "d3dx9.h", "directxsdk/d3dx9.h", a different case,
backslashes, or a direct sub-header such as <d3dx9math.h> or <directxsdk/d3dx9math.h>.
The include root comes from the CMake interface target vn::directxsdk (ADR-0001 §10).

Scanned: C and C++ sources and headers (.c .h .cc .cpp .cxx .c++ .hh .hpp .hxx .h++
.inl .ipp .ixx .cppm .tpp .rc). Checked constructs:

    D3DX001  a preprocessor directive (#include, #include_next, #import, #define, ...)
             naming a D3DX9 header in any form other than the canonical one
    D3DX002  __has_include / __has_include_next naming a D3DX9 header non-canonically

Usage:
    d3dx9-include.py [--root DIR] [--no-git] [--exclude PREFIX ...]
    d3dx9-include.py --self-test

Exit status: 0 clean, 1 violations found, 2 usage or environment error.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

CANONICAL = "directxsdk/d3dx9.h"
EXTENSIONS = {
    ".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++",
    ".inl", ".ipp", ".ixx", ".cppm", ".tpp", ".rc",
}
DEFAULT_EXCLUDES = ("tools/ci/fixtures/", "target/", "node_modules/", ".git/", ".idea/")

# A header token: <...> or "..." (no nesting, no newlines).
HEADER_TOKEN = re.compile(r'(?P<open>[<"])(?P<path>[^<>"\n]+)(?P<close>[>"])')
# Basename of any D3DX9 header, case-insensitive: d3dx9.h, d3dx9math.h, d3dx9math.inl, ...
D3DX9_BASENAME = re.compile(r"^d3dx9[a-z0-9_]*\.(?:h|hpp|inl)$", re.IGNORECASE)
DIRECTIVE = re.compile(r"^\s*#\s*(?P<kw>[A-Za-z_]+)")
CANONICAL_INCLUDE = re.compile(r"^\s*#\s*include\s+<directxsdk/d3dx9\.h>\s*(?://.*|/\*.*)?$")
HAS_INCLUDE = re.compile(r"__has_include(?:_next)?\s*\(\s*(?P<arg>[^)]*)\)")

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "d3dx9"


def is_d3dx9_header(path_text: str) -> bool:
    base = re.split(r"[\\/]", path_text.strip())[-1]
    return bool(D3DX9_BASENAME.match(base))


def is_canonical_token(match: re.Match[str]) -> bool:
    return match.group("open") == "<" and match.group("close") == ">" and match.group("path") == CANONICAL


def check_text(text: str, rel: str) -> list[tuple[str, str, int, str]]:
    findings: list[tuple[str, str, int, str]] = []
    for n, line in enumerate(text.splitlines(), 1):
        directive = DIRECTIVE.match(line)
        if directive:
            if directive.group("kw") == "include" and CANONICAL_INCLUDE.match(line):
                pass  # the one accepted form
            else:
                # __has_include(...) probes are judged by D3DX002 alone.
                rest = HAS_INCLUDE.sub(" ", line)
                for tok in HEADER_TOKEN.finditer(rest):
                    if is_d3dx9_header(tok.group("path")):
                        findings.append(("D3DX001", rel, n,
                                         f"write '#include <{CANONICAL}>' (user rule, ADR-0001 §10); "
                                         f"found: {line.strip()}"))
                        break
        for has in HAS_INCLUDE.finditer(line):
            tok = HEADER_TOKEN.search(has.group("arg"))
            if tok and is_d3dx9_header(tok.group("path")) and not is_canonical_token(tok):
                findings.append(("D3DX002", rel, n,
                                 f"probe '<{CANONICAL}>' only (user rule, ADR-0001 §10); found: {has.group(0)}"))
    return findings


def check_file(path: Path, rel: str) -> list[tuple[str, str, int, str]]:
    try:
        text = path.read_bytes().decode("utf-8", "replace")
    except OSError as err:
        return [("D3DX001", rel, 0, f"unreadable: {err}")]
    return check_text(text, rel)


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
            pass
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
        if any(rel.startswith(e) for e in excludes):
            continue
        path = root / rel
        if path.suffix.lower() not in EXTENSIONS:
            continue
        checked += 1
        findings.extend(check_file(path, rel))
    for code, rel, line, msg in findings:
        print(f"{rel}:{line}: {code} {msg}")
    print(f"d3dx9-include: {checked} C/C++ files checked, {len(findings)} violation(s)")
    return 1 if findings else 0


def self_test() -> int:
    ok = True
    bad, good = FIXTURES / "bad", FIXTURES / "good"
    for directory in (bad, good):
        if not directory.is_dir():
            print(f"self-test: missing fixture directory {directory}")
            return 2
    for path in sorted(bad.iterdir()):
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
    print("d3dx9-include self-test:", "PASS (seeded violations fail)" if ok else "FAILED")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--no-git", action="store_true")
    ap.add_argument("--exclude", nargs="*", default=None)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.root.is_dir():
        print(f"d3dx9-include: no such directory: {args.root}", file=sys.stderr)
        return 2
    excludes = DEFAULT_EXCLUDES if args.exclude is None else tuple(args.exclude)
    return run(args.root.resolve(), not args.no_git, excludes)


if __name__ == "__main__":
    sys.exit(main())
