#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Container-layout smoke test without a container runtime: stages the image's root filesystem
# (stage-rootfs.sh) from local binaries, then runs `vn-server self-test --json` chrooted into it, as an unprivileged
# user in new user, mount and PID namespaces (no capabilities after exec), like a rootless container.
# It proves the image layout (no shell, only the ELF closure) is enough for the supervisor, its children and their
# sandbox. It does not apply a runtime's seccomp or AppArmor profile: run the real image for that
# (deploy/container/README.md, "Proof").
#
# Usage: selftest-rootfs.sh <vn-server> [<vn>] [<scratch dir>]
# Needs: util-linux unshare with --map-current-user (2.38+), unprivileged user namespaces, Linux with Landlock.
# Exit status: vn-server's (0 = every child passed and public exposure is allowed); 77 = cannot run here.
set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: selftest-rootfs.sh <vn-server> [<vn>] [<scratch dir>]" >&2
    exit 2
fi
server=$1
cli=${2:-}
scratch=${3:-$(mktemp -d)}
here=$(cd "$(dirname "$0")" && pwd)
root="$scratch/rootfs"

if ! unshare --map-current-user true 2>/dev/null; then
    echo "selftest-rootfs: unprivileged user namespaces (or unshare --map-current-user) unavailable: skipped" >&2
    exit 77
fi

rm -rf "$root"
# stdout carries only the self-test's JSON; staging reports on stderr.
if [ -n "$cli" ]; then
    sh "$here/stage-rootfs.sh" "$root" "$server" "$cli" >&2
else
    sh "$here/stage-rootfs.sh" "$root" "$server" >&2
fi
install -d -m 0755 "$root/proc" "$root/dev"
# A device node needs CAP_MKNOD in the initial namespace; an empty regular file stands in for /dev/null here (the
# children read EOF from it and Landlock grants it as a path either way). A container runtime provides the device.
: > "$root/dev/null"
chmod 0666 "$root/dev/null"

set +e
unshare --map-current-user --mount --pid --fork --mount-proc --root="$root" \
    /usr/local/bin/vn-server self-test --json > "$scratch/selftest.json" 2> "$scratch/selftest.log"
code=$?
set -e
cat "$scratch/selftest.json"
echo "selftest-rootfs: vn-server self-test exited $code (log: $scratch/selftest.log)" >&2
exit "$code"
