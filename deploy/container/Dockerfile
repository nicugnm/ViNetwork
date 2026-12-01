# SPDX-License-Identifier: MIT OR Apache-2.0
#
# ViNetwork server image (contracts §5.15 "Delivery", ADR-0001 rev 4 §8): vn-server and vn on an empty
# root filesystem holding only their ELF dependency closure (glibc, libgcc_s, libstdc++: the D10 carve-outs of
# ADR-0001 §11, checked by tools/ci/dyn-deps.py during the build), a passwd entry for uid 10001 and /tmp.
# No shell, no package manager, no GPL userland, non-root, read-only root filesystem friendly.
#
# Needs BuildKit (the default builder since Docker 23; its built-in frontend supports RUN --mount). No `# syntax=`
# directive: it would have to precede the SPDX line and pull a frontend image.
# Build (from the repository root; BuildKit reads deploy/container/Dockerfile.dockerignore):
#   docker build -f deploy/container/Dockerfile -t vinetwork/vn-server:dev .
# Release builds pin the lockfile and the epoch (ADR-0001 §5 reproducible builds):
#   docker build -f deploy/container/Dockerfile --build-arg CARGO_FLAGS=--locked \
#     --build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) -t vinetwork/vn-server:<version> .
# Multi-arch: docker buildx build --platform linux/amd64,linux/arm64 ... (each platform builds natively or under
# emulation; there is no cross-compilation step).
#
# Running it with the sandbox working: deploy/container/README.md. Proof on the target runtime:
#   docker run --rm --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges:true \
#     vinetwork/vn-server:dev self-test --json

# [ASSUMED] tag: the official Rust image publishes <version>-slim-<debian codename> tags; pin by digest in release
# pipelines. Its Rust must equal rust-toolchain.toml (1.100.1), or rustup downloads the pinned toolchain.
ARG RUST_IMAGE=docker.io/library/rust:1.100.1-slim-trixie

FROM ${RUST_IMAGE} AS build
# Empty by default; release builds pass --locked (the lockfile must then match the manifests exactly).
ARG CARGO_FLAGS=""
ARG SOURCE_DATE_EPOCH=0
ARG VN_UID=10001
# g++: Luau is C++ (mlua's luau0-src); binutils: readelf for the dependency check; python3: tools/ci/dyn-deps.py.
# Build tools of the build stage only; none of them reaches the image. Not version-pinned: Debian replaces versions
# with security updates, so exact pins break builds. They follow the archive at build time, so the compiler that
# builds Luau can differ between builds (a reproducible release would fetch from snapshot.debian.org; not done yet).
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++ binutils python3 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . /src
ENV CARGO_TARGET_DIR=/build/target \
    CARGO_INCREMENTAL=0 \
    CARGO_TERM_COLOR=never \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    RUSTFLAGS="--remap-path-prefix=/src=/vinetwork --remap-path-prefix=/usr/local/cargo=/cargo"
# The target directory is a cache mount, so the binaries are copied out in the same step.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release ${CARGO_FLAGS} -p vn-server -p vn-cli \
 && install -D -m 0755 /build/target/release/vn-server /out/bin/vn-server \
 && install -D -m 0755 /build/target/release/vn /out/bin/vn
# D10: every dynamic dependency must be glibc, the GCC runtime or musl (fails the build otherwise).
RUN python3 tools/ci/dyn-deps.py --closure /out/bin/vn-server /out/bin/vn
RUN VN_UID=${VN_UID} sh deploy/container/stage-rootfs.sh /out/rootfs /out/bin/vn-server /out/bin/vn \
 && install -d -m 0700 /out/world

FROM scratch
ARG VN_UID=10001
COPY --from=build /out/rootfs/ /
# The world directory: a volume owned by the world user (contracts B10: one OS user per world).
COPY --from=build --chown=${VN_UID}:${VN_UID} /out/world /var/lib/vinetwork/world
ENV VN_DATA_DIR=/var/lib/vinetwork/world
USER ${VN_UID}:${VN_UID}
WORKDIR /var/lib/vinetwork
VOLUME ["/var/lib/vinetwork/world"]
# Game UDP (world.toml [edge] bind); the HTTPS front, when configured, is TCP (usually 443 outside).
EXPOSE 47000/udp
STOPSIGNAL SIGTERM
# `vn admin status` over the 0600 management socket in <world>/run/mgmt (contracts §5.18); exits non-zero when the
# world does not answer.
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD ["/usr/local/bin/vn", "admin", "status"]
LABEL org.opencontainers.image.title="vn-server" \
      org.opencontainers.image.description="ViNetwork world server (supervisor and sandboxed children)" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
ENTRYPOINT ["/usr/local/bin/vn-server"]
CMD ["run", "--data-dir", "/var/lib/vinetwork/world"]
