#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Regenerate abi/vn_client_core.h from client/core/vn-client-core/src/ffi.rs with the pinned cbindgen
# (ADR-0001 rev 4 sec. 3: generated, checked in, CI diff gate).
#
# Usage: sh abi/gen-headers.sh [--check]
#   --check   regenerate into a temporary file and exit 1 if abi/vn_client_core.h differs (the CI diff gate).
#
# cbindgen is taken from $CBINDGEN, else PATH, else $HOME/.cache/vinetwork/tools/bin/cbindgen. Install the pin with
#   cargo install --locked cbindgen --version 0.29.4 [--root <dir outside the repo>]
# cbindgen parses src/ffi.rs directly (no cargo metadata), so the script works while other crates are mid-edit.
# The output must be ASCII-only (MSVC /W4 /WX raises C4819 on non-ASCII bytes without /utf-8).
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/.." && pwd)
crate="$root/client/core/vn-client-core"
header="$root/abi/vn_client_core.h"
want="cbindgen 0.29.4"

check=0
for arg in "$@"; do
    case $arg in
        --check) check=1 ;;
        -h | --help) sed -n '3,13p' "$0"; exit 0 ;;
        *) echo "gen-headers: unknown argument: $arg" >&2; exit 2 ;;
    esac
done

if [ -z "${CBINDGEN:-}" ]; then
    if command -v cbindgen >/dev/null 2>&1; then
        CBINDGEN=$(command -v cbindgen)
    else
        CBINDGEN="$HOME/.cache/vinetwork/tools/bin/cbindgen"
    fi
fi
if [ ! -x "$CBINDGEN" ] && ! command -v "$CBINDGEN" >/dev/null 2>&1; then
    echo "gen-headers: cbindgen not found; install: cargo install --locked cbindgen --version 0.29.4" >&2
    exit 2
fi
got=$("$CBINDGEN" --version)
if [ "$got" != "$want" ]; then
    echo "gen-headers: need '$want', found '$got' ($CBINDGEN)" >&2
    exit 2
fi

tmp=$(mktemp "${TMPDIR:-/tmp}/vn_client_core.h.XXXXXX")
trap 'rm -f "$tmp"' EXIT INT TERM
(cd "$crate" && "$CBINDGEN" --quiet --config cbindgen.toml --lang c src/ffi.rs --output "$tmp")

if LC_ALL=C grep -n '[^	 -~]' "$tmp" >&2; then
    echo "gen-headers: non-ASCII bytes in the generated header (fix the doc comments in src/ffi.rs)" >&2
    exit 1
fi

if [ "$check" -eq 1 ]; then
    if ! cmp -s "$tmp" "$header"; then
        echo "gen-headers: abi/vn_client_core.h is stale; run: sh abi/gen-headers.sh" >&2
        diff -u "$header" "$tmp" >&2 || true
        exit 1
    fi
    echo "gen-headers: abi/vn_client_core.h is up to date"
else
    cp "$tmp" "$header"
    echo "gen-headers: wrote abi/vn_client_core.h"
fi
