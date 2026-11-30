#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Stages the root filesystem of the vn-server image (deploy/container/Dockerfile): the given binaries in
# /usr/local/bin, their ELF dependency closure at the paths the loader expects, /etc/passwd and /etc/group with the
# world user (no login shell), and /tmp (1777; mount a tmpfs there at run time, the root filesystem is read-only).
#
# Usage: VN_UID=10001 stage-rootfs.sh <rootfs> <binary>...
# Runs in the build stage only; never executes the binaries (ldd on GNU systems runs the loader in trace mode,
# which is fine for artefacts we built ourselves, as tools/ci/dyn-deps.py --closure notes).
set -eu

if [ "$#" -lt 2 ]; then
    echo "usage: stage-rootfs.sh <rootfs> <binary>..." >&2
    exit 2
fi
root=$1
shift
uid=${VN_UID:-10001}
case $uid in
    '' | *[!0-9]*) echo "stage-rootfs: VN_UID must be a number" >&2; exit 2 ;;
esac
if [ "$uid" -eq 0 ]; then
    echo "stage-rootfs: the world user must not be root (contracts B10)" >&2
    exit 2
fi

install -d -m 0755 "$root" "$root/etc" "$root/usr/local/bin" "$root/var/lib/vinetwork"
install -d -m 1777 "$root/tmp"

for bin in "$@"; do
    install -m 0755 "$bin" "$root/usr/local/bin/"
done

# The closure: "name => /path (addr)" and "/path/to/ld.so (addr)" lines; vdso has no path.
for bin in "$@"; do
    if ldd "$bin" | grep -q 'not found'; then
        echo "stage-rootfs: unresolved dependency of $bin:" >&2
        ldd "$bin" >&2
        exit 1
    fi
    ldd "$bin" | awk '$2 == "=>" && $3 ~ /^\// { print $3 } $1 ~ /^\// { print $1 }' | while read -r lib; do
        dest="$root$lib"
        if [ ! -e "$dest" ]; then
            install -d -m 0755 "$(dirname "$dest")"
            # -L: copy the file a symlink names (the loader path is usually a symlink).
            cp -L "$lib" "$dest"
            chmod 0755 "$dest"
        fi
    done
done

cat > "$root/etc/passwd" <<EOF
root:x:0:0:root:/nonexistent:/usr/sbin/nologin
vinetwork:x:$uid:$uid:ViNetwork world:/var/lib/vinetwork:/usr/sbin/nologin
EOF
cat > "$root/etc/group" <<EOF
root:x:0:
vinetwork:x:$uid:
EOF
chmod 0644 "$root/etc/passwd" "$root/etc/group"

echo "stage-rootfs: staged $(find "$root" -type f | wc -l) files in $root"
