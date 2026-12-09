# asherah-go-wasm

asherah-go with the Rust core compiled to WebAssembly and run in-process by [wazero](https://wazero.io). It has the same `Config`, `Factory`/`Session`, global `Setup`/`Encrypt`/`Decrypt` and canonical `SessionFactory` API as [asherah-go](../asherah-go), and it reads and writes the same rows: either build decrypts what the other wrote, on MySQL and DynamoDB, region suffix and drift guard included. Requires Go 1.27.

```sh
go get github.com/godaddy/asherah-ffi/asherah-go-wasm
```

There is no native library, `install-native` or `ASHERAH_GO_NATIVE`, and no CGO: the core is embedded in the package, so `go build` (any `GOOS`/`GOARCH`, `CGO_ENABLED=0`) produces a self-contained binary.

```go
import asherah "github.com/godaddy/asherah-ffi/asherah-go-wasm"

db, _ := otelsql.Open("mysql", dsn) // or sql.Open; the core never sees the DSN
awsCfg, _ := config.LoadDefaultConfig(ctx)
otelaws.AppendMiddlewares(&awsCfg.APIOptions)

f, err := asherah.NewFactory(asherah.Config{
	ServiceName: "svc", ProductID: "prod", Metastore: "rdbms", KMS: "aws",
	RegionMap: map[string]string{"us-west-2": westARN, "us-east-1": eastARN}, PreferredRegion: &west,
}, asherah.WithDB(db), asherah.WithAWSConfig(awsCfg), asherah.WithLogger(slog.Default()))
defer f.Close()

s, _ := f.GetSession(partition)
drr, err := s.EncryptContext(ctx, plaintext)
```

## What is different from asherah-go

- **I/O is the application's.** The rdbms metastore runs on the `*sql.DB` you pass to `WithDB`, DynamoDB on aws-sdk-go-v2 (`WithDynamoDB`, or built from `WithAWSConfig`), and AWS KMS on aws-sdk-go-v2. Tracing, pools, credentials and retries are therefore yours. `ConnectionString` only picks the SQL dialect.
- **Context.** Every `Session` method and the global functions have a `...Context` variant. The context reaches the metastore and KMS calls made during key creation, rotation and cache misses.
- **Logging.** The core's `log` records go to a `*slog.Logger` (`WithLogger`, default `slog.Default()`) with each call's context. `SetLogHook` and the metrics hooks are not provided.
- **Supported backends.** Metastores: `memory`, `rdbms` (MySQL/MariaDB/Aurora, Postgres) and `dynamodb`. KMS: `static`/`test-debug-static` and `aws` (single key or multi-region `RegionMap`). `sqlite`, `secrets-manager` and `vault` are not supported.
- **Sessions.** A `Session` is a partition handle. The core caches sessions and keys itself (`SessionCacheMaxSize`, `SessionCacheDuration`), so there is no Go-side session LRU.

## Key memory

The FFI build keeps keys in `hardware-enclave`'s locked pages (`mlock`, guard pages, `MADV_DONTDUMP`) and disables core dumps. **Under WebAssembly none of that applies.** The core's linear memory is ordinary Go heap, so key material is not locked, can be swapped, and can appear in a core dump. The core still wipes keys and plaintext after use, and the host wipes KMS data keys and the buffers it hands over. If your threat model needs locked key memory, use asherah-go.

Go 1.27's experimental [`runtime/secret`](https://pkg.go.dev/runtime/secret) (`GOEXPERIMENT=runtimesecret`, `secret.Do`, linux/amd64 and linux/arm64 only) erases registers, stack and heap allocations made inside a call. It does not lock pages, and it does not cover a wazero memory that outlives the call. We'll revisit this with Go 1.28.

## Tuning

| Setting | Default | |
|---|---|---|
| `WithInstances(n)` / `WASM_INSTANCES` | 2 | Core instances serving calls at once. Each has its own key caches; raise it for CPU-bound services with many cores. |
| `WithCompilationCache(dir)` / `WAZERO_CACHE_DIR` | none | Keeps the compiled core between processes. Fill it at image build time for Lambda. |

`RECOVERY_REGION_SUFFIXES`, `SELF_HEAL_RECOVERED_KEYS`, `ASHERAH_CONFIG_DRIFT_FORCE_RUN` and `ASHERAH_CONFIG_DRIFT_FORCE_UPDATE` are passed to the core. It sees no other environment.

## Building the core

`asherah.wasm` is built from [`asherah-wasm`](../asherah-wasm) and committed, so `go get` works without a Rust toolchain. After changing the Rust core:

```sh
rustup target add wasm32-wasip1
./build.sh   # wasm-opt (binaryen) is used when installed
```

Tests that need a database are skipped unless `ASHERAH_TEST_MYSQL_DSN` (go-sql-driver form, with an `encryption_key` table) and `ASHERAH_TEST_DYNAMODB_ENDPOINT` (DynamoDB Local with an `EncryptionKey` table) are set.
