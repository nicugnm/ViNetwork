#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Runs the self-test of every CI lint. Each lint must FAIL on its seeded violation fixtures
# under tools/ci/fixtures/ and pass on the clean ones; a lint that stops detecting its
# violations turns this red. Usage: sh tools/ci/selftest.sh
# Needs: Python >= 3.11, cargo (arch-lint), cargo-deny (deny), a C compiler + binutils (dyn-deps).
set -u

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
PY=${PYTHON:-python3}

"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' || {
    echo "selftest: Python >= 3.11 is required (found: $("$PY" --version 2>&1))" >&2
    exit 2
}

rc=0
for lint in spdx-check d3dx9-include arch-lint dyn-deps; do
    printf -- '--- %s --self-test\n' "$lint"
    "$PY" "$here/$lint.py" --self-test || rc=1
done
printf -- '--- deny-selftest\n'
"$PY" "$here/deny-selftest.py" || rc=1

if [ "$rc" -eq 0 ]; then
    echo "selftest: all lint self-tests PASS"
else
    echo "selftest: FAILED" >&2
fi
exit "$rc"
