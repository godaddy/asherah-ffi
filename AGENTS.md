# Repository Guidelines

## Project Overview

Asherah is an envelope encryption library with automatic key rotation. This
repository contains the Rust implementation plus language bindings for Node.js,
Python, Java, .NET, Ruby, and Go.

## Directory Structure

- `asherah/` — Core Rust crate: encryption engine, key management, metastore adapters, memguard
- `asherah-config/` — Configuration types shared across crates
- `asherah-ffi/` — C ABI (cobhan buffer format) for language bindings
- `asherah-cobhan/` — Cobhan compatibility layer (drop-in for Go cobhan library)
- `asherah-server/` — gRPC sidecar server
- `asherah-node/` — Node.js bindings (napi-rs)
- `asherah-py/` — Python bindings (PyO3/maturin)
- `asherah-java/` — Java bindings (JNI)
- `asherah-dotnet/` — .NET bindings (P/Invoke)
- `asherah-ruby/` — Ruby bindings (FFI gem)
- `asherah-go/` — Go bindings (purego, no cgo)
- `benchmarks/` — Cross-language benchmarks
- `samples/` — Usage examples for each language
- `e2e/` — End-to-end tests against published packages
- `interop/` — Cross-language interoperability tests
- `scripts/` — CI and development scripts
- `docker/` — Dockerfiles for CI test environments
- `fuzz/` — Cargo-fuzz targets

## Build & Test

```bash
# Build workspace
cargo build

# Run all tests (unit, integration, bindings, lint)
scripts/test.sh --all

# Individual test modes
scripts/test.sh --unit
scripts/test.sh --integration    # requires Docker (MySQL, Postgres, DynamoDB)
scripts/test.sh --bindings       # requires language toolchains
scripts/test.sh --interop
scripts/test.sh --lint
scripts/test.sh --sanitizers     # Miri, AddressSanitizer, Valgrind
scripts/test.sh --fuzz           # requires nightly
```

### Feature-gated adapters

```bash
cargo test -p asherah --features sqlite
cargo test -p asherah --features mysql      # requires MYSQL_URL
cargo test -p asherah --features postgres   # requires POSTGRES_URL
cargo test -p asherah --features dynamodb   # requires AWS creds + DDB_TABLE
```

### Examples

```bash
cargo run -p asherah --example simple
cargo run -p asherah --features sqlite --example sqlite
KMS_KEY_ID=... AWS_REGION=... cargo run -p asherah --example aws_kms
```

## CI/CD Architecture

### Release flow
1. Create a GitHub Release (tag like `v0.6.64`)
2. This triggers simultaneously: `release-cobhan.yml`, `publish-pypi.yml`, `publish-npm.yml`, `publish-server.yml`
3. `release-cobhan.yml` builds native FFI + JNI libraries for 6 platforms and uploads to the release
4. When release-cobhan completes, `workflow_run` triggers: `publish-rubygems.yml`, `publish-nuget.yml`, `publish-maven.yml`
5. These downstream workflows download pre-built binaries from the release and package them

### Publish dry-runs
CI runs 11 `publish-dry-run-*` jobs on every PR that replicate every unique compilation
path in the publish workflows. These MUST exactly match the publish workflows — if they
diverge, they won't catch failures. Specific rules:

- All PyPI dry-runs use `source scripts/maturin-before-script-linux.sh` — the same
  shared script as `publish-pypi.yml`. Never inline the logic.
- All npm musl dry-runs use `source "$GITHUB_WORKSPACE/scripts/download-musl-openssl.sh"` —
  same shared script as `publish-npm.yml`. Always use `$GITHUB_WORKSPACE` prefix since
  build steps may run with `working-directory: asherah-node`.
- The npm arm64 musl build does NOT use Zig. Both `ci.yml` and `publish-npm.yml` run
  `scripts/build-npm-musl-arm64.sh` inside the same digest-pinned
  `ghcr.io/rust-cross/rust-musl-cross` (aarch64-musl) container. `zig cc` rejects the
  Cortex-A53 erratum flag rustc >= 1.98 passes for AArch64 Linux, and the Zig-side
  workarounds drop the mitigation. Zig must not be on PATH in that job. When bumping the
  image digest, change both workflows together.
- The `npm-musl-alpine-smoke` job loads both npm musl addons in `node:24-alpine`
  (arm64 under QEMU) and runs `npm test` via `scripts/smoke-test-npm-alpine.sh`. It is the
  only CI coverage that executes a musl build of asherah-node; do not remove it.
- The dry-run for a target must use the same `working-directory`, `env`, `docker-options`,
  and `before-script-linux` as the publish workflow. No shortcuts.

### Shared CI scripts (single source of truth)
- `scripts/maturin-before-script-linux.sh` — OpenSSL setup for maturin Docker builds
- `scripts/download-musl-openssl.sh` — Alpine OpenSSL packages for musl builds
- `scripts/build-npm-musl-arm64.sh` — npm arm64 musl build with the GNU musl cross toolchain
- `scripts/install-sccache.sh` — sccache install for container jobs
- `scripts/set-pypi-version.sh` — version patching for PyPI builds

Changing any of these affects all publish workflows AND dry-runs simultaneously.
That's the point — they can't drift.

### Rust toolchain
- `rust-toolchain.toml` pins the workspace to 1.100.1 with Linux targets only
- `dtolnay/rust-toolchain` in CI MUST use the `@1.100.1` SHA (`be52e43a62bf64eb2a436df752ae83cd2f34e88b`),
  not `@stable`. Using `@stable` installs cross-compile targets for the wrong toolchain
  since `rust-toolchain.toml` overrides which toolchain cargo actually uses.
- arm64 container jobs use `rust:1.100-bookworm` image
- Fuzz and sanitizer jobs use `nightly` (independent of the pinned version)

## CI/CD Rules (hard-won, do not violate)

### OpenSSL configuration
- **Native manylinux (yum)**: install `openssl-devel`, export `OPENSSL_NO_VENDOR=1`
- **Native musllinux (apk)**: install `openssl-dev`, export `OPENSSL_NO_VENDOR=1`
- **Cross-compile glibc (apt-get, manylinux-cross)**: let openssl-sys vendor from source
- **Cross-compile musl (apt-get, rust-musl-cross)**: download Alpine OpenSSL packages via shared script
- **macOS**: let openssl-sys vendor (no `OPENSSL_NO_VENDOR` — it breaks x86_64 cross-compile)
- **Windows**: install via vcpkg, set `OPENSSL_DIR` + `OPENSSL_NO_VENDOR=1`
- **Windows arm64**: use `openssl:arm64-windows-static-md` triplet (NOT x64)
- NEVER set `OPENSSL_NO_VENDOR` globally via `env:` or `docker-options:` — it applies to
  platforms where system OpenSSL isn't available. Set it inside `before-script-linux` only.

### GitHub Actions workflow rules
- Every job MUST have `permissions:` block (top-level `contents: read` + per-job escalation)
- Publish workflow matrices MUST use `fail-fast: false`
- All publish workflows MUST have `concurrency:` groups to prevent races
- Pin tool versions everywhere: `maturin==1.9.4`, `sccache v0.8.1`, action SHAs
- Use `$GITHUB_WORKSPACE/scripts/` (absolute paths) for all shared script references
- Pip in Bookworm containers needs `--break-system-packages` — detect support first:
  `PIP_BSP=""; python3 -m pip install --break-system-packages --help &>/dev/null && PIP_BSP="--break-system-packages"`

### Cross-compilation gotchas
- macOS runners (`macos-latest`) are ARM64; x86_64 builds are cross-compiled
- arm64 Linux builds use cross-compilation containers (`manylinux-cross`, `rust-musl-cross`),
  NOT QEMU emulation. These are Debian-based (apt-get), not yum/apk.
- The `before-script-linux` in maturin-action handles 3 container types:
  yum (native manylinux), apk (native musllinux), apt-get (cross-compile)
- `docker/tests.Dockerfile` must use the same Debian version as build containers
  (currently bookworm) or binaries will fail with glibc version mismatch

## Performance Notes

### Benchmarking requirements
- **Apple Silicon**: Set System Settings → Energy → High Performance mode. Without
  this, the scheduler may run benchmarks on E-cores (40% slower) giving misleading
  results. All earlier benchmarking conclusions were tainted by variable power states.
- **ALL Rust optimizations MUST be verified with
  `scripts/benchmark.sh --rust-only --memory`** before and after the change.
  Run at least 2x and compare. If numbers don't improve, revert.
- For metastore/DB changes, also run `scripts/benchmark.sh --rust-only --warm`.
- Do not rely on microbenchmarks alone — they can show 20%+ improvements that
  disappear or regress in end-to-end benchmarks due to code layout effects.

### Verified optimizations (keep these)
- `#[inline(always)]` on AEAD hot-path functions: ~6% encrypt improvement
- Metrics disabled by default + `Instant::now()` gated: ~6% encrypt, ~10% decrypt
- `DataRowRecord::to_json_fast`: ~2% faster than serde at 64B for FFI encrypt path
- `EnvelopeKeyRecord::to_json_fast` / `from_json_fast`: used in metastore paths
  (MySQL/Postgres load/store), 19-24% faster than serde in microbenchmarks —
  awaiting --warm re-validation

### Confirmed regressions (do NOT re-attempt)
- Lazy `.with_context(|| format!(...))` in session.rs: +5% encrypt regression.
  The closure setup across 10 call sites perturbs inlining. Keep eager `.context()`.
- Adding fields to `SessionFactory` struct: causes massive regression (~40%) due
  to cache line / struct layout changes. Use global atomics instead.
- `#[inline]` on `PublicSession::encrypt/decrypt`: these are too large to inline;
  bloats the caller's instruction cache.

### Untested (need --warm with DB containers)
- Postgres `$3::jsonb` text cast (eliminates double serialization)
- Postgres `query_opt` (avoids Vec<Row> allocation)
- Lazy `.with_context()` in metastore files
- Stack-allocated epoch formatting for MySQL
- Cobhan zero-copy borrows (Go/Ruby FFI only)

## Coding Conventions

- Rust edition 2021; minimum supported version 1.94.1 (toolchain pinned to 1.100.1)
- Keep changes minimal and focused
- Use existing types and JSON field names in `types.rs` for cross-language compatibility
- Never log sensitive material; locked buffers scrub on free
- Async AWS SDK calls are behind an internal `tokio::runtime::Runtime` to present a sync API

## Testing Guidelines

- `memcall` / `memguard` modules: validate allocate/lock/protect/unlock/free cycles, buffer guards, canaries, enclave open/close
- Core: JSON shape tests, session roundtrips, region suffix precedence, cache behavior, metastore contract tests
- DB/AWS integration tests are opt-in via feature flags and environment variables; tests skip when config is absent
- All CI dry-run jobs must match publish workflow configuration exactly

## Security Notes

- All secret buffers use embedded memguard to lock/protect/wipe
- memguard attempts to disable core dumps on init
- Static master keys are for testing only — production must use AWS KMS

## Async Design Principles

Two rules govern all async work in this project:

1. **Best possible performance** — never sacrifice latency for async purity.
   If a sync driver (e.g., the `mysql` crate) is faster than an async driver
   (e.g., sqlx) for the same operation, use the sync driver. tokio reactor
   overhead per query is real and measurable (~300μs penalty for MySQL warm).

2. **Never lie to async callers** — when a language binding returns a
   Promise/Future/CompletableFuture, the caller's dispatch thread (event loop,
   thread pool, etc.) must not be blocked. Use `std::thread::spawn` + oneshot
   channel to offload blocking work if needed. The caller doesn't care whether
   the I/O runs on a tokio reactor or a plain OS thread — they care that their
   event loop stays responsive.

These principles apply to all language bindings, not just Node.js. The C FFI
async callback functions (`asherah_encrypt_to_json_async`, etc.) follow the
same pattern for .NET (TaskCompletionSource), Java (CompletableFuture), and
Ruby (Queue + callback).

## PR Guidelines

- Concise, imperative commit messages
- Describe scope, rationale, and any behavioral changes
- Run `scripts/test.sh --lint` and `scripts/test.sh --unit` before pushing
- CI must pass before merge — no exceptions
