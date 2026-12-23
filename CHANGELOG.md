# Changelog

This project uses [GitHub Releases](https://github.com/godaddy/asherah-ffi/releases)
to track changes. Each release includes native libraries for all platforms and
triggers automated publishing to npm, PyPI, NuGet, Maven, and RubyGems.

See the [releases page](https://github.com/godaddy/asherah-ffi/releases) for
the full history of changes, including release notes and binary assets.

## Unreleased

### Rust crates

- Prepare `asherah` and `asherah-ffi` 1.1.0. `asherah-ffi` now requires
  `asherah` 1.1.0 or newer within the 1.x series; consumers may need to update
  their lockfiles or conflicting dependency constraints. The default FFI build
  does not enable Vault.

### Fixed

- Fixed async Vault client initialization and cleanup in the `asherah` crate so
  they do not block the caller's async executor.

### Rust dependency requirements

- Raised the minimum `serde_json` version to 1.0.157 to address
  [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649),
  [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650), and
  [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659).
  Consumers locked to an older version may need to update their lockfile or
  adjust conflicting dependency constraints.
- Raised the minimum `scc` version to 3.9.8 to include the fix for
  [RUSTSEC-2026-0205](https://rustsec.org/advisories/RUSTSEC-2026-0205).
  Consumers locked to an older version may need to update their lockfile or
  adjust conflicting dependency constraints.
- Raised the minimum `anyhow` version to 1.0.105 to include the fix for
  [RUSTSEC-2026-0190](https://rustsec.org/advisories/RUSTSEC-2026-0190).
  Consumers locked to an older version may need to update their lockfile or
  adjust conflicting dependency constraints.
- Raised the minimum `tokio` version to 1.54.2 to include the changes addressing
  [RUSTSEC-2026-0386](https://rustsec.org/advisories/RUSTSEC-2026-0386).
  Consumers locked to an older version may need to update their lockfile or
  adjust conflicting dependency constraints.
- Moved `libc` to development dependencies because Asherah uses it directly only
  in tests. Other runtime dependencies may still require it.
- Removed the unused direct `signal-hook` dependency.
- Updated `rusqlite` from 0.38 to 0.44 to address the bundled SQLite issue
  [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459).
  Consumers using the `sqlite` feature alongside other SQLite bindings may need
  to update those dependencies to resolve their shared native SQLite library.
- Raised the minimum `postgres` version to 0.19.15, requiring PostgreSQL client
  dependencies with fixes for
  [RUSTSEC-2026-0178](https://rustsec.org/advisories/RUSTSEC-2026-0178),
  [RUSTSEC-2026-0179](https://rustsec.org/advisories/RUSTSEC-2026-0179), and
  [RUSTSEC-2026-0180](https://rustsec.org/advisories/RUSTSEC-2026-0180).
  Consumers using the `postgres` feature may need to update their lockfile or
  adjust conflicting dependency constraints.
- Raised the minimum AWS SDK dependency versions for a coordinated update.
  Consumers may need to update their lockfile or adjust conflicting dependency
  constraints. AWS's [credential refresh announcement](https://github.com/awslabs/aws-sdk-rust/discussions/1489)
  describes the updated default behavior.
