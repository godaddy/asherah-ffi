#!/usr/bin/env bash
# Load and exercise a musl build of the asherah-node addon on Alpine.
#
# The npm musl dry-runs only prove the addon links. This runs the real
# `npm test` suite against it inside a Node Alpine container, so a binary
# that builds but cannot be loaded (missing shared library, wrong libc,
# bad relocation) fails CI instead of failing for users on Alpine.
#
# Usage: scripts/smoke-test-npm-alpine.sh <linux/arm64|linux/amd64>
#   Expects the addon at asherah-node/index.node.
#   linux/arm64 on an x86_64 host needs QEMU binfmt registered first.
#
# Inputs (env):
#   NODE_ALPINE_IMAGE — container image (default: node:24-alpine)
set -euo pipefail

PLATFORM="${1:?usage: smoke-test-npm-alpine.sh <linux/arm64|linux/amd64>}"
case "$PLATFORM" in
    linux/arm64) EXPECT_ARCH=arm64 ;;
    linux/amd64) EXPECT_ARCH=x64 ;;
    *)
        echo "::error::smoke-test-npm-alpine.sh: unsupported platform $PLATFORM"
        exit 1
        ;;
esac

IMAGE="${NODE_ALPINE_IMAGE:-node:24-alpine}"
ROOT="${GITHUB_WORKSPACE:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
ADDON="$ROOT/asherah-node/index.node"

if [ ! -f "$ADDON" ]; then
    echo "::error::$ADDON not found; build or download the musl addon first"
    exit 1
fi

# The source tree is mounted read-only and copied inside the container so
# the tests cannot leave root-owned files in the workspace.
docker run --rm -i \
    --platform "$PLATFORM" \
    -e EXPECT_ARCH="$EXPECT_ARCH" \
    -v "$ROOT/asherah-node:/src:ro" \
    "$IMAGE" sh -eu <<'CONTAINER'
mkdir /work
cp -R /src/npm /src/test /src/package.json /src/index.node /work/
cd /work

echo "--- environment"
cat /etc/alpine-release
node --version
echo "--- shared library resolution"
# musl ldd exits non-zero here even for a good addon: the napi_* symbols
# are exported by the node executable and only resolve once node loads the
# addon. Hide those lines, and fail only on a missing shared library.
LDD_OUT="$(ldd index.node 2>&1 || true)"
echo "$LDD_OUT" | grep -v 'napi_.*symbol not found' || true
if echo "$LDD_OUT" | grep -q 'Error loading shared library\|=> not found'; then
  echo "::error::index.node needs a shared library this image does not provide"
  exit 1
fi

echo "--- load through the npm wrapper"
node -e '
const report = process.report.getReport();
if (report.header.glibcVersionRuntime) {
  throw new Error("expected a musl runtime, found glibc " + report.header.glibcVersionRuntime);
}
if (process.arch !== process.env.EXPECT_ARCH) {
  throw new Error("expected arch " + process.env.EXPECT_ARCH + ", got " + process.arch);
}
const asherah = require("./npm/index.js");
console.log("loaded", asherah.__binary, "on", process.platform, process.arch, "musl");
'

echo "--- npm test"
npm test
CONTAINER
