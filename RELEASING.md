# Releasing

Creating a GitHub Release triggers the native-library and language-package
publishing workflows. Rust crates have a separate crates.io workflow that also
runs on qualifying pushes to `main`; see [Rust Crates](#rust-crates).

## How to Release

1. Ensure all PRs are merged and CI passes on `main`.
2. Create a [GitHub Release](https://github.com/godaddy/asherah-ffi/releases/new):
   - Tag: `v0.6.86` (increment from latest release)
   - Target: `main`
   - Title: same as tag
   - Click "Publish release"

Or via CLI:
```bash
gh release create v0.6.86 --target main --generate-notes
```

## What Happens Automatically

Creating a release triggers two waves of workflows:

### Wave 1 (triggered by `release: published`)

Each workflow waits up to 20 minutes for CI (`lint`, `rust-tests`,
`integration-tests`) to pass before building.

| Workflow | Publishes to |
|----------|-------------|
| `release-cobhan` | Native libraries uploaded to the GitHub Release |
| `publish-npm` | [npmjs.com](https://www.npmjs.com/package/asherah) |
| `publish-pypi` | [pypi.org](https://pypi.org/project/asherah) |
| `publish-server` | [GHCR](https://github.com/godaddy/asherah-ffi/pkgs/container/asherah-server) |

### Wave 2 (triggered by `release-cobhan` completion)

These download pre-built native libraries from the release, package them, and
publish:

| Workflow | Publishes to |
|----------|-------------|
| `publish-nuget` | [nuget.org](https://www.nuget.org/packages/GoDaddy.Asherah.Encryption) (`NUGET_TOKEN` secret) |
| `publish-maven` | [GitHub Packages (Maven)](https://github.com/godaddy/asherah-ffi/packages) |
| `publish-rubygems` | [GitHub Packages (RubyGems)](https://github.com/godaddy/asherah-ffi/packages) |

## Rust Crates

The crates.io workflow is separate from the repository-wide GitHub Release. It
runs when a push to `main` changes any `Cargo.toml` or
`.github/workflows/publish-crates.yml`, when a GitHub Release is published, or
when manually dispatched. A push or release publishes for real; only manual
dispatch offers a dry run. This workflow does not wait for CI, so confirm CI
and release readiness before merging a version bump.

The workflow requires the `CARGO_REGISTRY_TOKEN` repository secret and checks
all four crates, skipping versions already on crates.io. It publishes new
versions in dependency order: `asherah`, `asherah-config`, `asherah-cobhan`,
then `asherah-ffi`. It waits 30 seconds after each publish for registry index
propagation, but the next crate can still fail to resolve the new version. A
dry run does not publish prerequisites, so dependent crate verification may
fail until the new dependency version is available on crates.io.

## Version Numbers

Rust crate versions are taken from their `Cargo.toml` manifests. A new version
must be unused on crates.io, and dependent crates must specify an appropriate
minimum version for any newly required dependency.

Some language package versions are managed by repository variables. Their
publish workflows read these variables and auto-increment the patch version
after each successful publish.

| Package | Version source | Variable |
|---------|---------------|----------|
| Rust crates | Each crate's `Cargo.toml` | n/a |
| npm | Repo variable | `NPM_VERSION` |
| PyPI | Repo variable | `PYPI_VERSION` |
| NuGet | Repo variable | `NUGET_VERSION` |
| RubyGems | Repo variable | `RUBYGEMS_VERSION` |
| Maven | Release tag (`v0.6.86` → `0.6.86`) | n/a |
| Server | Release tag | n/a |
| Cobhan | Release tag | n/a |

For the language packages, consult the corresponding publishing workflow for
how its version is selected; do not assume the Rust crate version applies.

## Verifying a Release

Check that all 7 publish workflows succeeded:

```bash
gh run list --limit 10 --json name,status,conclusion,headBranch \
  --jq '.[] | select(.headBranch | startswith("v")) | "\(.name)\t\(.conclusion)"'
```

## Re-running Failed Jobs

Wave 1 workflows can be re-run from the Actions tab or via CLI:
```bash
gh run rerun <run-id> --failed
```

Wave 2 workflows (NuGet, Maven, RubyGems) can be triggered manually:
```bash
gh workflow run publish-nuget.yml -f version=0.50.10
gh workflow run publish-maven.yml -f version=0.6.86
gh workflow run publish-rubygems.yml -f version=0.9.55
```
