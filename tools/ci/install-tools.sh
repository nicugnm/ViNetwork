#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Installs the pinned CI tools. Usage:
#   sh tools/ci/install-tools.sh [toolchain] [cargo-deny] [cargo-nextest] | all
#
#   toolchain      rustup toolchain from rust-toolchain.toml (+ rustfmt, clippy)
#   cargo-deny     0.22.2 (ADR-0001 rev 4 §6 [CONFIRMED V32])
#   cargo-nextest  0.9.152 (tier-0 test runner, ADR-0001 rev 4 §6 T0)
#
# On x86_64 Linux the release archive is downloaded and its SHA-256 is checked against the
# digest pinned below (taken from the GitHub release API and the project's own .sha256
# file on 2026-11-29); a mismatch aborts. Elsewhere it falls back to
# `cargo install --locked --version <pin>`. Binaries go to ${CARGO_HOME:-$HOME/.cargo}/bin.
# Already-installed tools at the pinned version are left alone.
set -eu

DENY_VERSION=0.22.2
DENY_URL="https://github.com/EmbarkStudios/cargo-deny/releases/download/${DENY_VERSION}/cargo-deny-${DENY_VERSION}-x86_64-unknown-linux-musl.tar.gz"
DENY_SHA256=9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf

NEXTEST_VERSION=0.9.152
NEXTEST_URL="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}/cargo-nextest-${NEXTEST_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
NEXTEST_SHA256=d039b43c3e0958441b6ad0a39c8884d018b3d2e8fb9928f209074b1100b5e17a

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
bindir="${CARGO_HOME:-$HOME/.cargo}/bin"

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

# install_archive BINARY_NAME URL SHA256
install_archive() {
    tmp=$(mktemp -d)
    # shellcheck disable=SC2064  # expand $tmp now
    trap "rm -rf '$tmp'" EXIT
    fetch_verified "$2" "$3" "$tmp/archive.tar.gz"
    mkdir "$tmp/x"
    tar -xzf "$tmp/archive.tar.gz" -C "$tmp/x"
    bin=$(find "$tmp/x" -type f -name "$1" | head -n 1)
    [ -n "$bin" ] || die "$1 not found in archive"
    mkdir -p "$bindir"
    cp "$bin" "$bindir/$1.tmp.$$"
    chmod 0755 "$bindir/$1.tmp.$$"
    mv -f "$bindir/$1.tmp.$$" "$bindir/$1"
    rm -rf "$tmp"
    trap - EXIT
    log "installed $bindir/$1"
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

[ $# -gt 0 ] || set -- all
for tool in "$@"; do
    case $tool in
        toolchain) install_toolchain ;;
        cargo-deny) install_deny ;;
        cargo-nextest) install_nextest ;;
        all) install_toolchain; install_deny; install_nextest ;;
        *) die "unknown tool: $tool (toolchain, cargo-deny, cargo-nextest, all)" ;;
    esac
done
