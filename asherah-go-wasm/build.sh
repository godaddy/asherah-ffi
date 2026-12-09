#!/usr/bin/env bash
# Builds asherah-wasm into asherah.wasm, which the package embeds. Needs the wasm32-wasip1 target
# (rustup target add wasm32-wasip1); wasm-opt (binaryen) is used when installed.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/.." && pwd)"

# Remap paths so the module is reproducible and carries no build-machine paths.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${root}=/src --remap-path-prefix=$(cd "${root}" && rustc --print sysroot)=/rustc"

(cd "${root}" && cargo build --locked -p asherah-wasm --target wasm32-wasip1 --profile wasm)
out="${root}/target/wasm32-wasip1/wasm/asherah_wasm.wasm"

if command -v wasm-opt >/dev/null; then
    # Only the features wazero implements: --all-features emits instructions it rejects.
    wasm-opt -O3 --enable-simd --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
        --enable-mutable-globals --enable-multivalue --strip-debug "${out}" -o "${here}/asherah.wasm"
else
    cp "${out}" "${here}/asherah.wasm"
fi

ls -l "${here}/asherah.wasm"
