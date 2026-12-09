package asherah

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strconv"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

// asherah.wasm is asherah-wasm, built by build.sh and embedded so the module needs nothing on disk at runtime.
//
//go:embed asherah.wasm
var wasmCore []byte

// core is one compiled module and a pool of instances. Each instance runs one call at a time with its own factory
// and key caches; all of them share the host's metastore and KMS.
type core struct {
	rt   wazero.Runtime
	pool chan *instance
}

type instance struct {
	mod                   api.Module
	alloc, free, enc, dec api.Function
}

// defaultInstances is WASM_INSTANCES, else min(2, GOMAXPROCS).
func defaultInstances() int {
	if n, err := strconv.Atoi(os.Getenv("WASM_INSTANCES")); err == nil && n > 0 {
		return n
	}

	return min(2, runtime.GOMAXPROCS(0))
}

// runtimeConfig keeps compiled machine code in WAZERO_CACHE_DIR (or dir) between processes: startup drops from
// about a second to tens of milliseconds.
func runtimeConfig(dir string) wazero.RuntimeConfig {
	cfg := wazero.NewRuntimeConfig()
	if dir == "" {
		dir = os.Getenv("WAZERO_CACHE_DIR")
	}

	if dir != "" {
		if c, err := wazero.NewCompilationCacheWithDir(dir); err == nil {
			cfg = cfg.WithCompilationCache(c)
		}
	}

	return cfg
}

// runtimeEnv is the environment the core sees: only asherah-config's runtime overrides, never the process's.
var runtimeEnv = []string{
	"RECOVERY_REGION_SUFFIXES", "SELF_HEAL_RECOVERED_KEYS", "ASHERAH_CONFIG_DRIFT_FORCE_RUN",
	"ASHERAH_CONFIG_DRIFT_FORCE_UPDATE",
}

func newCore(ctx context.Context, h *host, instances int, cacheDir string, config []byte) (*core, error) {
	c := &core{rt: wazero.NewRuntimeWithConfig(ctx, runtimeConfig(cacheDir)), pool: make(chan *instance, instances)}
	wasi_snapshot_preview1.MustInstantiate(ctx, c.rt)

	if err := h.export(ctx, c.rt); err != nil {
		_ = c.rt.Close(ctx)

		return nil, err
	}

	compiled, err := c.rt.CompileModule(ctx, wasmCore)
	if err != nil {
		_ = c.rt.Close(ctx)

		return nil, fmt.Errorf("asherah-go: compile core: %w", err)
	}

	for range instances {
		// Anonymous instances: clocks, crypto/rand (wazero's default random source is a fixed seed) and the override
		// variables above. No files, arguments or other environment.
		mc := wazero.NewModuleConfig().WithName("").WithSysWalltime().WithSysNanotime().WithRandSource(rand.Reader).
			WithStartFunctions("_initialize")
		for _, k := range runtimeEnv {
			if v, ok := os.LookupEnv(k); ok {
				mc = mc.WithEnv(k, v)
			}
		}

		mod, err := c.rt.InstantiateModule(ctx, compiled, mc)
		if err != nil {
			_ = c.rt.Close(ctx)

			return nil, fmt.Errorf("asherah-go: instantiate core: %w", err)
		}

		in := &instance{
			mod: mod, alloc: mod.ExportedFunction("asherah_alloc"), free: mod.ExportedFunction("asherah_free"),
			enc: mod.ExportedFunction("encrypt"), dec: mod.ExportedFunction("decrypt"),
		}

		if _, err := in.call(ctx, mod.ExportedFunction("init"), config); err != nil {
			_ = c.rt.Close(ctx)

			return nil, fmt.Errorf("asherah-go: factory creation failed: %w", err)
		}

		c.pool <- in
	}

	return c, nil
}

func (c *core) close(ctx context.Context) error { return c.rt.Close(ctx) }

// do runs fn on a free instance. ctx reaches the host imports: the metastore and KMS calls carry its deadline,
// cancellation and trace.
func (c *core) do(ctx context.Context, fn func(*instance) api.Function, args ...[]byte) (json.RawMessage, error) {
	select {
	case in := <-c.pool:
		defer func() { c.pool <- in }()

		return in.call(ctx, fn(in), args...)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (in *instance) call(ctx context.Context, fn api.Function, args ...[]byte) (json.RawMessage, error) {
	params := make([]uint64, 0, 2*len(args))
	for _, a := range args {
		if len(a) == 0 {
			params = append(params, 0, 0)

			continue
		}

		p, err := in.alloc.Call(ctx, uint64(len(a)))
		if err != nil {
			return nil, err
		}

		in.mod.Memory().Write(uint32(p[0]), a)
		params = append(params, p[0], uint64(len(a)))
		defer in.free.Call(ctx, p[0], uint64(len(a))) //nolint:errcheck // a free can't fail
	}

	r, err := fn.Call(ctx, params...)
	if err != nil {
		return nil, err
	}

	ptr, n := uint32(r[0]>>32), uint32(r[0])
	b, ok := in.mod.Memory().Read(ptr, n)
	if !ok {
		return nil, errors.New("asherah-go: core result out of bounds")
	}

	var res struct {
		OK  json.RawMessage `json:"ok"`
		Err *string         `json:"err"`
	}

	err = json.Unmarshal(b, &res)
	// The result can hold plaintext, so the guest wipes it on free; res.OK is a copy.
	in.free.Call(ctx, uint64(ptr), uint64(n)) //nolint:errcheck // a free can't fail

	switch {
	case err != nil:
		return nil, fmt.Errorf("asherah-go: decoding core result: %w", err)
	case res.Err != nil:
		return nil, errors.New(*res.Err)
	}

	return res.OK, nil
}

// reply hands body to the guest through out (two u32s: an asherah_alloc pointer, whose ownership passes to the
// guest, and the length) and returns code.
func reply(ctx context.Context, m api.Module, out, code uint32, body []byte) uint32 {
	var ptr uint32
	if len(body) > 0 {
		r, err := m.ExportedFunction("asherah_alloc").Call(ctx, uint64(len(body)))
		if err != nil {
			return codeErr
		}

		ptr = uint32(r[0])
		m.Memory().Write(ptr, body)
	}

	var b [8]byte
	binary.LittleEndian.PutUint32(b[:4], ptr)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(body)))
	m.Memory().Write(out, b[:])

	return code
}

func replyErr(ctx context.Context, m api.Module, out uint32, err error) uint32 {
	return reply(ctx, m, out, codeErr, []byte(err.Error()))
}

const (
	codeOK   = 0
	codeNone = 1
	codeErr  = 2
)

// read copies n bytes at p out of guest memory.
func read(m api.Module, p, n uint32) []byte {
	b, _ := m.Memory().Read(p, n)

	return append([]byte(nil), b...)
}

// logImport is the asherah.log import: the core's `log` records, at log::Level 1 (error) to 5 (trace).
func logImport(logger *slog.Logger) func(ctx context.Context, m api.Module, level, tp, tl, mp, ml uint32) {
	return func(ctx context.Context, m api.Module, level, tp, tl, mp, ml uint32) {
		lvl := LevelTrace

		switch level {
		case 1:
			lvl = slog.LevelError
		case 2:
			lvl = slog.LevelWarn
		case 3:
			lvl = slog.LevelInfo
		case 4:
			lvl = slog.LevelDebug
		}

		if logger.Enabled(ctx, lvl) {
			logger.Log(ctx, lvl, string(read(m, mp, ml)), "target", string(read(m, tp, tl)))
		}
	}
}

// LevelTrace is one step below [slog.LevelDebug], for the core's trace records (as in asherah-go).
const LevelTrace = slog.Level(-8)
