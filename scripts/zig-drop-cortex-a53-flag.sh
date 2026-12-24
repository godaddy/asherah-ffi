#!/usr/bin/env bash
# Put a `zig` shim on PATH that drops the Cortex-A53 erratum 843419 linker
# flag before calling the real Zig.
#
# Why: since Rust 1.98, rustc passes `-Wl,--fix-cortex-a53-843419` when
# linking AArch64 Linux targets (rust-lang/rust#155453). `zig cc` rejects it
# ("unsupported linker arg"), and @napi-rs/cli 2.x links through its own Zig
# wrapper, which does not strip it. cargo-zigbuild >= 0.23 strips the same
# flag internally (rust-cross/cargo-zigbuild#452), but napi 2.x never calls
# cargo-zigbuild. Rust 1.101 spells the flag `-mfix-cortex-a53-843419`
# (rust-lang/rust#164752), so both spellings are dropped.
#
# Consequence: the arm64 musl npm addon is linked WITHOUT that mitigation,
# the same as on Rust <= 1.97, which never passed the flag. The erratum only
# affects Cortex-A53 cores. See godaddy/asherah-ffi#408.
#
# Usage (must be sourced so the PATH change reaches the build that follows):
#   source "$GITHUB_WORKSPACE/scripts/zig-drop-cortex-a53-flag.sh"
#
# Used by the aarch64-unknown-linux-musl npm build in:
#   - .github/workflows/ci.yml          (publish-dry-run-npm-musl-arm64)
#   - .github/workflows/publish-npm.yml
#
# Outputs:
#   - PATH with the shim directory first
#   - ZIG_A53_SHIM_LOG: file the shim appends to each time it drops the flag

_zig_a53_real="$(command -v zig || true)"
if [ -z "$_zig_a53_real" ]; then
    echo "::error::zig-drop-cortex-a53-flag.sh: zig not found on PATH; install Zig first"
    # Sourced: return to the caller, whose `set -e` stops the build.
    # Executed directly by mistake: `return` fails, so exit instead.
    return 1 2>/dev/null
    exit 1
fi

_zig_a53_dir="${RUNNER_TEMP:-/tmp}/zig-a53-shim"
mkdir -p "$_zig_a53_dir"
export ZIG_A53_SHIM_LOG="$_zig_a53_dir/dropped.log"
: > "$ZIG_A53_SHIM_LOG"

cat > "$_zig_a53_dir/zig" <<SHIM
#!/usr/bin/env bash
args=()
for arg in "\$@"; do
    case "\$arg" in
        -Wl,--fix-cortex-a53-843419|-mfix-cortex-a53-843419)
            echo "dropped \$arg" >> "$ZIG_A53_SHIM_LOG"
            ;;
        *)
            args+=("\$arg")
            ;;
    esac
done
exec "$_zig_a53_real" "\${args[@]}"
SHIM
chmod +x "$_zig_a53_dir/zig"

export PATH="$_zig_a53_dir:$PATH"
echo "zig shim installed at $_zig_a53_dir/zig (real zig: $_zig_a53_real)"
unset _zig_a53_real _zig_a53_dir
