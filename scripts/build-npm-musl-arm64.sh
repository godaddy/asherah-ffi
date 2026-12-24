#!/usr/bin/env bash
# Build the asherah-node addon for aarch64-unknown-linux-musl with a GNU musl
# cross toolchain (not Zig).
#
# Why not Zig: since Rust 1.98, rustc passes `-Wl,--fix-cortex-a53-843419`
# when linking AArch64 Linux targets (Cortex-A53 erratum 843419 mitigation,
# rust-lang/rust#155453). `zig cc` rejects that flag, and the tools that make
# Zig links pass again (cargo-zigbuild >= 0.23, Rust >= 1.101's automatic
# retry) do so by dropping the mitigation. GNU ld applies it.
#
# Must run inside the ghcr.io/rust-cross/rust-musl-cross:aarch64-musl
# container (pinned by digest in the workflows), which provides
# aarch64-unknown-linux-musl-gcc and presets TARGET_CC / TARGET_CXX /
# TARGET_AR for C dependencies.
#
# Used by:
#   - .github/workflows/ci.yml          (publish-dry-run-npm-musl-arm64)
#   - .github/workflows/publish-npm.yml (aarch64-unknown-linux-musl)
# Both call this script so the dry-run cannot drift from the publish build.
set -euo pipefail

TARGET=aarch64-unknown-linux-musl
LINKER="${TARGET}-gcc"
READELF="${TARGET}-readelf"
ERRATUM_FLAG="-Wl,--fix-cortex-a53-843419"
WORKSPACE="${GITHUB_WORKSPACE:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

# @napi-rs/cli 2.x links through Zig whenever `zig` is on PATH for a Linux
# cross build, even without `--zig`, overriding the Cargo linker set below.
if command -v zig >/dev/null 2>&1; then
    echo "::error::zig is on PATH; napi would link with it and bypass ${LINKER}"
    exit 1
fi

for tool in "$LINKER" "$READELF"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "::error::${tool} not found; run this in the rust-musl-cross aarch64-musl container"
        exit 1
    fi
done

# Rust >= 1.101 silently retries a link without the erratum flag when the
# linker rejects it, so a successful build alone does not prove the
# mitigation was applied. Prove this linker accepts the flag up front.
PROBE_DIR="$(mktemp -d)"
trap 'rm -rf "$PROBE_DIR"' EXIT
echo 'int asherah_link_probe(void) { return 0; }' > "$PROBE_DIR/probe.c"
if ! "$LINKER" -shared -fPIC "$ERRATUM_FLAG" -o "$PROBE_DIR/probe.so" "$PROBE_DIR/probe.c"; then
    echo "::error::${LINKER} rejected ${ERRATUM_FLAG}; the Cortex-A53 mitigation would be lost"
    exit 1
fi
echo "${LINKER} accepts ${ERRATUM_FLAG}"

ARCH=aarch64 source "$WORKSPACE/scripts/download-musl-openssl.sh"

export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$LINKER"

cd "$WORKSPACE/asherah-node"
rustup target add "$TARGET"
npm ci
npm run build -- --target "$TARGET"

shopt -s nullglob
NODE_FILES=(*.node)
if [ "${#NODE_FILES[@]}" -eq 0 ]; then
    echo "::error::No .node file produced"
    exit 1
fi

for f in "${NODE_FILES[@]}"; do
    echo "--- ${f}"
    if ! "$READELF" -h "$f" | grep -q 'Machine:.*AArch64'; then
        echo "::error::${f} is not an AArch64 ELF"
        exit 1
    fi
    NEEDED="$("$READELF" -d "$f" | grep 'NEEDED' || true)"
    echo "$NEEDED"
    if echo "$NEEDED" | grep -q 'libc\.so\.6\|ld-linux'; then
        echo "::error::${f} links against glibc, expected musl"
        exit 1
    fi
done
