#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Release-binary dynamic-dependency check (ADR-0001 rev 4 §11, contracts rev 3 §5.16).

Lists every ELF binary's dynamic dependencies and fails on anything not on the allow-list
in tools/ci/dyn-deps.toml (glibc and the GCC runtime exceptions recorded in ADR-0001 §11,
plus musl). GPL-* and AGPL-* are denied in any form; LGPL needs its own ADR.

Sources of dependencies:
    DT_NEEDED and the program interpreter, read with `readelf` (never executes the file);
    with --closure also the transitive set resolved by `ldd`. ldd may run the binary's
    loader, so use --closure only on artefacts we built ourselves.

Rules:
    DD001  GPL-licensed library (denied in any form)
    DD002  LGPL library without an ADR entry
    DD003  library not on the allow-list (also: unrecorded GCC runtime libraries)
    DD004  artefact missing, unreadable, unresolved by ldd, or readelf failed
    DD005  PE or Mach-O artefact: not supported by this Linux check yet
           (TODO(M1): PE import check on the Windows runner, ADR-0001 §5/§11)

Usage:
    dyn-deps.py [--closure] FILE...
    dyn-deps.py --cargo-release [--manifest-path Cargo.toml] [--target TRIPLE] [--closure]
    dyn-deps.py --self-test
Exit status: 0 clean, 1 violations, 2 usage or environment error.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

if sys.version_info < (3, 11):
    sys.exit("dyn-deps: Python >= 3.11 is required (tomllib)")
import tomllib  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
POLICY = HERE / "dyn-deps.toml"
FIXTURES = HERE / "fixtures" / "dyn-deps"

NEEDED = re.compile(r"\(NEEDED\)\s+Shared library:\s*\[(?P<so>[^\]]+)\]")
INTERP = re.compile(r"Requesting program interpreter:\s*(?P<path>[^\]\s]+)\]")
LDD_ARROW = re.compile(r"^\s*(?P<so>\S+)\s+=>\s+(?P<path>.+?)\s*(?:\(0x[0-9a-f]+\))?\s*$")
LDD_PLAIN = re.compile(r"^\s*(?P<path>\S+)\s+\(0x[0-9a-f]+\)\s*$")
VIRTUAL = {"linux-vdso.so.1", "linux-gate.so.1", "linux-vdso64.so.1"}
C_ENV = dict(os.environ, LC_ALL="C", LANG="C")


def load_policy(path: Path = POLICY) -> dict:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def matches(soname: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(soname, p) for p in patterns)


def classify(soname: str, policy: dict) -> tuple[str | None, str]:
    """(None, component) when allowed, else (rule code, reason)."""
    for entry in policy.get("allow", []):
        if matches(soname, entry["sonames"]):
            return None, f"{entry['component']} ({entry['licence']})"
    for entry in policy.get("known", []):
        if matches(soname, entry["sonames"]):
            cat = entry["category"]
            if cat == "GPL":
                return "DD001", "GPL library: denied in any form (ADR-0001 rev 4 §11)"
            if cat == "LGPL":
                return "DD002", "LGPL library: needs an ADR and the human's approval (ADR-0001 rev 4 §11)"
            return "DD003", f"{cat}: not on the allow-list"
    return "DD003", "not on the dynamic-dependency allow-list (tools/ci/dyn-deps.toml, ADR-0001 rev 4 §11)"


def file_kind(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
    except OSError:
        return "unreadable"
    if magic == b"\x7fELF":
        return "elf"
    if magic[:2] == b"MZ":
        return "pe"
    if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho"
    return "other"


def elf_deps(path: Path, closure: bool) -> tuple[list[str], list[str]]:
    """(sonames, errors) for one ELF file."""
    errors: list[str] = []
    deps: set[str] = set()
    try:
        dyn = subprocess.run(["readelf", "--wide", "--dynamic", str(path)], capture_output=True, env=C_ENV)
        prog = subprocess.run(["readelf", "--wide", "--program-headers", str(path)], capture_output=True,
                              env=C_ENV)
    except OSError as err:
        return [], [f"cannot run readelf: {err}"]
    if dyn.returncode != 0 or prog.returncode != 0:
        return [], [f"readelf failed: {(dyn.stderr or prog.stderr).decode('utf-8', 'replace').strip()}"]
    deps.update(m.group("so") for m in NEEDED.finditer(dyn.stdout.decode("utf-8", "replace")))
    interp = INTERP.search(prog.stdout.decode("utf-8", "replace"))
    if interp:
        deps.add(Path(interp.group("path")).name)
    if closure and deps:
        try:
            ldd = subprocess.run(["ldd", str(path)], capture_output=True, env=C_ENV)
        except OSError as err:
            return sorted(deps), [f"cannot run ldd: {err}"]
        for line in ldd.stdout.decode("utf-8", "replace").splitlines():
            m = LDD_ARROW.match(line)
            if m:
                if m.group("path").startswith("not found"):
                    errors.append(f"ldd: {m.group('so')} not found")
                deps.add(Path(m.group("so")).name)
                continue
            m = LDD_PLAIN.match(line)
            if m:
                deps.add(Path(m.group("path")).name)
    return sorted(d for d in deps if d not in VIRTUAL), errors


def check(paths: list[Path], policy: dict, closure: bool) -> list[tuple[str, str, str]]:
    findings: list[tuple[str, str, str]] = []
    for path in paths:
        kind = file_kind(path) if path.exists() else "missing"
        if kind in ("missing", "unreadable"):
            findings.append(("DD004", str(path), f"artefact {kind}"))
            continue
        if kind in ("pe", "macho"):
            findings.append(("DD005", str(path),
                             f"{kind} artefact: TODO(M1) check PE imports on the Windows runner"))
            continue
        if kind != "elf":
            findings.append(("DD004", str(path), "not an ELF file"))
            continue
        deps, errors = elf_deps(path, closure)
        for err in errors:
            findings.append(("DD004", str(path), err))
        for so in deps:
            code, why = classify(so, policy)
            if code:
                findings.append((code, str(path), f"{so}: {why}"))
        print(f"  {path.name}: {', '.join(deps) if deps else '(no dynamic dependencies)'}")
    return findings


def cargo_release_artefacts(manifest: Path, triple: str | None) -> list[Path]:
    proc = subprocess.run(["cargo", "metadata", "--format-version", "1", "--no-deps",
                           "--manifest-path", str(manifest)], capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(2)
    meta = json.loads(proc.stdout)
    out_dir = Path(meta["target_directory"]) / (triple or "") / "release"
    artefacts: list[Path] = []
    for pkg in meta["packages"]:
        for target in pkg.get("targets", []):
            kinds = set(target.get("kind", []))
            if "bin" in kinds:
                artefacts.append(out_dir / target["name"])
            if "cdylib" in kinds:
                artefacts.append(out_dir / f"lib{target['name'].replace('-', '_')}.so")
    return sorted(set(artefacts))


def report(findings: list[tuple[str, str, str]], count: int) -> int:
    for code, path, msg in findings:
        print(f"{code} {path}: {msg}")
    print(f"dyn-deps: {count} artefact(s) checked, {len(findings)} violation(s)")
    return 1 if findings else 0


def self_test() -> int:
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
    if not cc or shutil.which("readelf") is None or shutil.which("ldd") is None:
        print("dyn-deps self-test: needs a C compiler (CC/cc/gcc), readelf and ldd")
        return 2
    policy = load_policy()
    ok = True
    with tempfile.TemporaryDirectory(prefix="vn-dyn-deps-") as tmp:
        t = Path(tmp)

        def run(cmd: list[str]) -> None:
            proc = subprocess.run(cmd, cwd=t, capture_output=True)
            if proc.returncode != 0:
                raise SystemExit(f"dyn-deps self-test: build step failed: {' '.join(cmd)}\n"
                                 f"{proc.stderr.decode('utf-8', 'replace')}")

        # Seeded libraries: our own trivial code, given the sonames of libraries the policy
        # must refuse. No real GPL/LGPL code is involved.
        seeded = {"gpl": "libreadline.so.8", "lgpl": "libgcrypt.so.20",
                  "unknown": "libvnfixture-unknown.so.1", "gccrt": "libatomic.so.1"}
        for soname in seeded.values():
            run([cc, "-shared", "-fPIC", f"-Wl,-soname,{soname}", "-o", soname, str(FIXTURES / "fake-lib.c")])
        # An allowed soname whose own DT_NEEDED is a GPL library: only --closure can see it.
        run([cc, "-shared", "-fPIC", "-Wl,-soname,libstdc++.so.6", "-o", "libstdc++.so.6",
             str(FIXTURES / "fake-lib.c"), "-L.", "-Wl,--no-as-needed", "-l:libreadline.so.8",
             "-Wl,-rpath,$ORIGIN"])
        run([cc, "-o", "transitive", str(FIXTURES / "main.c"), "-L.", "-Wl,--no-as-needed",
             "-l:libstdc++.so.6", "-Wl,-rpath,$ORIGIN"])
        run([cc, "-o", "clean", str(FIXTURES / "main.c")])
        for case, soname in seeded.items():
            run([cc, "-o", case, str(FIXTURES / "main.c"), "-L.", "-Wl,--no-as-needed", f"-l:{soname}",
                 "-Wl,-rpath,$ORIGIN"])
        expectations = [("clean", False, None), ("clean", True, None),
                        ("gpl", False, "DD001"), ("gpl", True, "DD001"),
                        ("lgpl", False, "DD002"), ("unknown", False, "DD003"), ("gccrt", False, "DD003"),
                        ("transitive", False, None), ("transitive", True, "DD001")]
        for name, closure, want in expectations:
            got = check([t / name], policy, closure)
            codes = sorted({c for c, *_ in got})
            good = (not got) if want is None else (want in codes)
            label = f"{name}{' --closure' if closure else ''}"
            print(f"self-test {'ok' if good else 'FAIL'}: {label} -> {', '.join(codes) or 'clean'}")
            ok &= good
        me = [sys.executable, str(Path(__file__).resolve())]
        for name, want in (("clean", 0), ("gpl", 1)):
            rc = subprocess.run(me + [str(t / name)], capture_output=True).returncode
            if rc != want:
                ok = False
                print(f"self-test FAIL: CLI on {name} exited {rc}, expected {want}")
    print("dyn-deps self-test:", "PASS (seeded violations fail)" if ok else "FAILED")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", type=Path)
    ap.add_argument("--cargo-release", action="store_true",
                    help="check the bin and cdylib artefacts of `cargo build --release`")
    ap.add_argument("--manifest-path", type=Path, default=REPO / "Cargo.toml")
    ap.add_argument("--target", help="target triple used for the release build, if any")
    ap.add_argument("--closure", action="store_true", help="also check the ldd-resolved transitive set")
    ap.add_argument("--policy", type=Path, default=POLICY)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if shutil.which("readelf") is None:
        print("dyn-deps: readelf (binutils) not found", file=sys.stderr)
        return 2
    policy = load_policy(args.policy)
    paths = list(args.files)
    if args.cargo_release:
        paths += cargo_release_artefacts(args.manifest_path, args.target)
        if not paths:
            print("dyn-deps: the workspace has no bin or cdylib targets yet; nothing to check")
            return 0
    if not paths:
        ap.error("give FILE arguments or --cargo-release")
    return report(check(paths, policy, args.closure), len(paths))


if __name__ == "__main__":
    sys.exit(main())
