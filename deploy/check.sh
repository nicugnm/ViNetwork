#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Offline validation of deploy/: lints and schema checks that need no container daemon, no cluster and no systemd
# PID 1. Each check names its tool; a missing tool is "skip" (with --strict: a failure, for CI).
#
#   hadolint            deploy/container/Dockerfile
#   ShellCheck (sh)     deploy/check.sh, deploy/container/*.sh
#   docker compose      `config -q` of compose.yaml, alone and with compose.front.yaml (no daemon is contacted:
#                       DOCKER_HOST points at a socket that does not exist)
#   kustomize           `build` of deploy/k8s; kubeconform -strict on the result and on selftest-job.yaml
#                       (kubeconform downloads the Kubernetes JSON schemas on first use unless KUBECONFORM_FLAGS
#                       names a local -schema-location)
#   systemd-analyze     `verify` and `security --offline` of vn-world@a.service under a scratch --root that holds
#                       the stock units and vn-server (the --server binary, or an empty stand-in)
#   vn (--vn)           `vn deploy lint deploy/`, then a production world made public with a front, rendered for
#                       systemd, compose and k8s, each output checked by the tools above
#
# Usage: deploy/check.sh [--strict] [--vn <vn>] [--server <vn-server>]
# Exit status: 0 when nothing failed; 1 otherwise.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
strict=0
vn=""
server=""
while [ "$#" -gt 0 ]; do
    case $1 in
        --strict) strict=1 ;;
        --vn) vn=$2; shift ;;
        --server) server=$2; shift ;;
        *) echo "usage: check.sh [--strict] [--vn <vn>] [--server <vn-server>]" >&2; exit 2 ;;
    esac
    shift
done

fails=0
skips=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
DOCKER_HOST=unix:///nonexistent/vinetwork-check/docker.sock
export DOCKER_HOST

ok() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
skip() {
    if [ "$strict" -eq 1 ]; then
        fail "$1 (--strict)"
    else
        echo "skip  $1"
        skips=$((skips + 1))
    fi
}
have() { command -v "$1" >/dev/null 2>&1; }
have_compose() { have docker && docker compose version >/dev/null 2>&1; }
have_systemd_analyze() { have systemd-analyze && [ -d /usr/lib/systemd/system ]; }

# check <name> <command...>: runs the command; its output is shown only on failure.
check() {
    name=$1
    shift
    if "$@" >"$tmp/out" 2>&1; then
        ok "$name"
    else
        fail "$name"
        sed 's/^/      /' "$tmp/out"
    fi
}

# compose_config <dir> <compose args...>: `docker compose <args> config -q` in <dir>.
compose_config() {
    dir=$1
    shift
    (cd "$dir" && docker compose "$@" config -q)
}

# kustomize_build <dir> <out>
kustomize_build() {
    kustomize build "$1" >"$2"
}

kube_validate() {
    # shellcheck disable=SC2086 # KUBECONFORM_FLAGS is a list of flags
    kubeconform -strict -summary ${KUBECONFORM_FLAGS:-} "$@"
}

# sd_root <unit file>: a scratch root with the stock units, the template and a vn-server at /usr/local/bin.
sd_root() {
    root=$tmp/sdroot
    rm -rf "$root"
    mkdir -p "$root/etc/systemd/system" "$root/usr/local/bin" "$root/usr/lib/systemd"
    cp -a /usr/lib/systemd/system "$root/usr/lib/systemd/"
    cp "$1" "$root/etc/systemd/system/vn-world@.service"
    chmod 0644 "$root/etc/systemd/system/vn-world@.service"
    if [ -n "$server" ]; then
        cp "$server" "$root/usr/local/bin/vn-server"
    else
        : >"$root/usr/local/bin/vn-server"
    fi
    chmod 0755 "$root/usr/local/bin/vn-server"
}

# sd_verify <unit>: `systemd-analyze verify`, then the offline exposure score (printed, not judged).
sd_verify() {
    check "systemd-analyze verify $1" systemd-analyze verify --root="$tmp/sdroot" "$1"
    echo "      $(systemd-analyze security --offline=true --root="$tmp/sdroot" "$1" 2>&1 | tail -1)"
}

# --- the files in deploy/ -----------------------------------------------------------------------------------------
if have hadolint; then
    check "hadolint container/Dockerfile" hadolint "$here/container/Dockerfile"
else
    skip "hadolint: not installed"
fi

if have shellcheck; then
    check "shellcheck check.sh container/*.sh" shellcheck -s sh "$here/check.sh" "$here"/container/*.sh
else
    skip "shellcheck: not installed"
fi

if have_compose; then
    check "docker compose config compose.yaml" compose_config "$here/compose" -f compose.yaml
    check "docker compose config compose.yaml + compose.front.yaml" \
        compose_config "$here/compose" -f compose.yaml -f compose.front.yaml
else
    skip "docker compose: not installed"
fi

if have kustomize && have kubeconform; then
    check "kustomize build k8s" kustomize_build "$here/k8s" "$tmp/k8s.yaml"
    check "kubeconform k8s (built base)" kube_validate "$tmp/k8s.yaml"
    check "kubeconform k8s/selftest-job.yaml" kube_validate "$here/k8s/selftest-job.yaml"
else
    skip "kustomize and kubeconform: not installed"
fi

if have_systemd_analyze; then
    sd_root "$here/systemd/vn-world@.service"
    sd_verify vn-world@a.service
else
    skip "systemd-analyze: not installed"
fi

# --- vn: lint, and the overlays it renders ------------------------------------------------------------------------
if [ -z "$vn" ]; then
    skip "vn deploy lint and render: no --vn given"
else
    check "vn deploy lint deploy/" "$vn" deploy lint "$here"
    w=$tmp/world
    if "$vn" world init check --dir "$w" --profile production --root-key-out "$tmp/root-ca.key.pem" >/dev/null 2>&1; then
        sed 's/^bind = "127.0.0.1:47000"/bind = "0.0.0.0:47123"/; s/^public = false/public = true/' \
            "$w/world.toml" >"$tmp/world.toml"
        printf '\n[front]\nbind = "0.0.0.0:47443"\n' >>"$tmp/world.toml"
        cat "$tmp/world.toml" >"$w/world.toml"
        for target in systemd compose k8s; do
            check "vn deploy render $target" "$vn" --data-dir "$w" deploy render "$target" --out "$tmp/r-$target"
        done
        check "vn deploy lint (rendered)" "$vn" deploy lint "$tmp/r-systemd" "$tmp/r-compose" "$tmp/r-k8s"
        if have_compose; then
            check "docker compose config (rendered, with .env)" \
                compose_config "$tmp/r-compose" --env-file .env -f compose.yaml -f compose.front.yaml
        fi
        if have kustomize && have kubeconform; then
            check "kustomize build (rendered overlay)" kustomize_build "$tmp/r-k8s" "$tmp/overlay.yaml"
            check "kubeconform (rendered overlay)" kube_validate "$tmp/overlay.yaml"
        fi
        if have_systemd_analyze; then
            sd_root "$tmp/r-systemd/vn-world@.service"
            mkdir -p "$tmp/sdroot/etc/systemd/system/vn-world@check.service.d"
            cp "$tmp/r-systemd/vn-world@check.service.d/10-world.conf" \
                "$tmp/sdroot/etc/systemd/system/vn-world@check.service.d/"
            sd_verify vn-world@check.service
        fi
    else
        fail "vn world init (scratch production world)"
    fi
fi

echo "deploy/check.sh: $fails failed, $skips skipped"
[ "$fails" -eq 0 ]
