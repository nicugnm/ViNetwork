#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Installs the pinned CI tools. Usage:
#   sh tools/ci/install-tools.sh [toolchain] [cargo-deny] [cargo-nextest] [deploy-validators] | all
#
#   toolchain          rustup toolchain from rust-toolchain.toml (+ rustfmt, clippy)
#   cargo-deny         0.22.2 (ADR-0001 rev 4 §6 [CONFIRMED V32])
#   cargo-nextest      0.9.152 (tier-0 test runner, ADR-0001 rev 4 §6 T0)
#   deploy-validators  the five tools `deploy/check.sh --strict` needs besides ShellCheck and systemd-analyze
#                      (the versions deploy/README.md was validated with), each also installable alone:
#                        docker          Docker CLI 29.10.1 (`docker` from the static tarball; no daemon)
#                        docker-compose  Docker Compose v5.8.1 (CLI plugin)
#                        hadolint        hadolint 2.15.1 (GPL-3.0: an external dev tool, never vendored or linked)
#                        kustomize       kustomize v5.8.3
#                        kubeconform     kubeconform v0.8.0
#
# On x86_64 Linux every download's SHA-256 is checked against the digest pinned below; a mismatch aborts.
# Sources: cargo-deny and cargo-nextest from the GitHub release API and the project's own .sha256 file
# (2026-11-29); the validators from the GitHub release API `digest` field and the project's checksum file
# (compose checksums.txt, kustomize checksums.txt, kubeconform CHECKSUMS, docker's .tgz.sha256 on
# download.docker.com; hadolint publishes no .sha256 for this asset, its second source is the binary
# deploy/check.sh was validated with) on 2026-12-01. Elsewhere cargo-deny and cargo-nextest fall back to
# `cargo install --locked --version <pin>`; the validators have no fallback (use your package manager).
# cargo tools go to ${CARGO_HOME:-$HOME/.cargo}/bin; the validators to ${VN_TOOLS_BIN:-$HOME/.local/bin} (put it
# on PATH ahead of any system copy), the compose plugin to ${DOCKER_CONFIG:-$HOME/.docker}/cli-plugins.
# Already-installed tools at the pinned version are left alone.
set -eu

DENY_VERSION=0.22.2
DENY_URL="https://github.com/EmbarkStudios/cargo-deny/releases/download/${DENY_VERSION}/cargo-deny-${DENY_VERSION}-x86_64-unknown-linux-musl.tar.gz"
DENY_SHA256=9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf

NEXTEST_VERSION=0.9.152
NEXTEST_URL="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}/cargo-nextest-${NEXTEST_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
NEXTEST_SHA256=d039b43c3e0958441b6ad0a39c8884d018b3d2e8fb9928f209074b1100b5e17a

DOCKER_VERSION=29.10.1
DOCKER_URL="https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_VERSION}.tgz"
DOCKER_SHA256=061642059fa7f2ed9b2f04a327a951cff4249585cf04b2661c2a6539197c9962

COMPOSE_VERSION=5.8.1
COMPOSE_URL="https://github.com/docker/compose/releases/download/v${COMPOSE_VERSION}/docker-compose-linux-x86_64"
COMPOSE_SHA256=cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359

HADOLINT_VERSION=2.15.1
HADOLINT_URL="https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-linux-x86_64"
HADOLINT_SHA256=c7187db94eeeeca956519a6af171adc31453941a1e777961f6e680f697c8c507

KUSTOMIZE_VERSION=5.8.3
KUSTOMIZE_URL="https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv${KUSTOMIZE_VERSION}/kustomize_v${KUSTOMIZE_VERSION}_linux_amd64.tar.gz"
KUSTOMIZE_SHA256=cb9e31198d3f63b44848bd0afc4c8efc56e6cfef9c93a4a39a211940e6decd61

KUBECONFORM_VERSION=0.8.0
KUBECONFORM_URL="https://github.com/yannh/kubeconform/releases/download/v${KUBECONFORM_VERSION}/kubeconform-linux-amd64.tar.gz"
KUBECONFORM_SHA256=9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
bindir="${CARGO_HOME:-$HOME/.cargo}/bin"
toolbin="${VN_TOOLS_BIN:-$HOME/.local/bin}"
plugdir="${DOCKER_CONFIG:-$HOME/.docker}/cli-plugins"

log() { printf 'install-tools: %s\n' "$*"; }
die() { printf 'install-tools: error: %s\n' "$*" >&2; exit 1; }

is_linux_x86_64() {
    [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ]
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        die "neither sha256sum nor shasum is available"
    fi
}

# fetch_verified URL SHA256 DEST
fetch_verified() {
    command -v curl >/dev/null 2>&1 || die "curl is required"
    curl --proto '=https' --tlsv1.2 -sSfL --retry 3 -o "$3" "$1"
    got=$(sha256_of "$3")
    [ "$got" = "$2" ] || die "SHA-256 mismatch for $1: expected $2, got $got"
    log "verified $(basename "$1") sha256=$got"
}

# place SOURCE DEST_DIR NAME: installs SOURCE as DEST_DIR/NAME (mode 0755) by an atomic rename.
place() {
    mkdir -p "$2"
    cp "$1" "$2/$3.tmp.$$"
    chmod 0755 "$2/$3.tmp.$$"
    mv -f "$2/$3.tmp.$$" "$2/$3"
    log "installed $2/$3"
}

# install_archive BINARY_NAME URL SHA256 [DEST_DIR]: the file BINARY_NAME from a verified .tar.gz.
install_archive() {
    tmp=$(mktemp -d)
    # shellcheck disable=SC2064  # expand $tmp now
    trap "rm -rf '$tmp'" EXIT
    fetch_verified "$2" "$3" "$tmp/archive.tar.gz"
    mkdir "$tmp/x"
    tar -xzf "$tmp/archive.tar.gz" -C "$tmp/x"
    bin=$(find "$tmp/x" -type f -name "$1" | head -n 1)
    [ -n "$bin" ] || die "$1 not found in archive"
    place "$bin" "${4:-$bindir}" "$1"
    rm -rf "$tmp"
    trap - EXIT
}

# install_binary NAME URL SHA256 DEST_DIR: a verified single-file release asset.
install_binary() {
    tmp=$(mktemp -d)
    # shellcheck disable=SC2064  # expand $tmp now
    trap "rm -rf '$tmp'" EXIT
    fetch_verified "$2" "$3" "$tmp/$1"
    place "$tmp/$1" "$4" "$1"
    rm -rf "$tmp"
    trap - EXIT
}

install_toolchain() {
    command -v rustup >/dev/null 2>&1 || die "rustup is required (https://rustup.rs)"
    channel=$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$root/rust-toolchain.toml" | head -n 1)
    [ -n "$channel" ] || die "no channel in $root/rust-toolchain.toml"
    log "rust toolchain $channel"
    rustup toolchain install "$channel" --profile minimal --component rustfmt,clippy
    (cd "$root" && rustc --version && cargo --version)
}

install_deny() {
    if [ "$(cargo deny --version 2>/dev/null | head -n 1 | cut -d' ' -f2)" = "$DENY_VERSION" ]; then
        log "cargo-deny $DENY_VERSION already installed"; return 0
    fi
    if is_linux_x86_64; then
        install_archive cargo-deny "$DENY_URL" "$DENY_SHA256"
    else
        cargo install --locked --version "$DENY_VERSION" cargo-deny
    fi
    cargo deny --version
}

install_nextest() {
    if [ "$(cargo nextest --version 2>/dev/null | head -n 1 | cut -d' ' -f2)" = "$NEXTEST_VERSION" ]; then
        log "cargo-nextest $NEXTEST_VERSION already installed"; return 0
    fi
    if is_linux_x86_64; then
        install_archive cargo-nextest "$NEXTEST_URL" "$NEXTEST_SHA256"
    else
        cargo install --locked --version "$NEXTEST_VERSION" cargo-nextest
    fi
    cargo nextest --version | head -n 1
}

# version_of FILE NAME: the version the installed FILE reports (not whatever PATH finds first); empty if none.
version_of() {
    [ -x "$1" ] || return 0
    case $2 in
        docker) "$1" --version 2>/dev/null | sed -n 's/^Docker version \([^,]*\),.*/\1/p' ;;
        docker-compose) "$1" version 2>/dev/null | sed -n 's/^Docker Compose version v\{0,1\}\([^ ]*\).*/\1/p' ;;
        hadolint) "$1" --version 2>/dev/null | sed -n 's/.*Linter \([0-9][0-9.]*\).*/\1/p' ;;
        kustomize) "$1" version 2>/dev/null | sed -n 's/^v\{0,1\}\([0-9][0-9.]*\).*/\1/p' ;;
        kubeconform) "$1" -v 2>/dev/null | sed -n 's/^v\{0,1\}\([0-9][0-9.]*\).*/\1/p' ;;
    esac
}

# install_validator NAME VERSION URL SHA256 archive|binary DEST_DIR
install_validator() {
    if [ "$(version_of "$6/$1" "$1")" = "$2" ]; then
        log "$1 $2 already installed in $6"
    elif is_linux_x86_64; then
        if [ "$5" = archive ]; then
            install_archive "$1" "$3" "$4" "$6"
        else
            install_binary "$1" "$3" "$4" "$6"
        fi
        got=$(version_of "$6/$1" "$1")
        [ "$got" = "$2" ] || die "$6/$1 reports version '$got', expected $2"
    else
        die "$1 $2: pinned downloads exist for x86_64 Linux only; install it from your package manager"
    fi
    if [ "$1" != docker-compose ]; then
        found=$(command -v "$1" 2>/dev/null || true)
        [ "$found" = "$6/$1" ] || log "note: PATH finds '${found:-nothing}' for $1; put $6 first on PATH"
    fi
}

install_validators() {
    for v in "$@"; do
        case $v in
            docker) install_validator docker "$DOCKER_VERSION" "$DOCKER_URL" "$DOCKER_SHA256" archive "$toolbin" ;;
            docker-compose) install_validator docker-compose "$COMPOSE_VERSION" "$COMPOSE_URL" "$COMPOSE_SHA256" binary "$plugdir" ;;
            hadolint) install_validator hadolint "$HADOLINT_VERSION" "$HADOLINT_URL" "$HADOLINT_SHA256" binary "$toolbin" ;;
            kustomize) install_validator kustomize "$KUSTOMIZE_VERSION" "$KUSTOMIZE_URL" "$KUSTOMIZE_SHA256" archive "$toolbin" ;;
            kubeconform) install_validator kubeconform "$KUBECONFORM_VERSION" "$KUBECONFORM_URL" "$KUBECONFORM_SHA256" archive "$toolbin" ;;
        esac
    done
}

[ $# -gt 0 ] || set -- all
for tool in "$@"; do
    case $tool in
        toolchain) install_toolchain ;;
        cargo-deny) install_deny ;;
        cargo-nextest) install_nextest ;;
        docker | docker-compose | hadolint | kustomize | kubeconform) install_validators "$tool" ;;
        deploy-validators) install_validators docker docker-compose hadolint kustomize kubeconform ;;
        all) install_toolchain; install_deny; install_nextest ;;
        *) die "unknown tool: $tool (toolchain, cargo-deny, cargo-nextest, deploy-validators, docker, docker-compose, hadolint, kustomize, kubeconform, all)" ;;
    esac
done
