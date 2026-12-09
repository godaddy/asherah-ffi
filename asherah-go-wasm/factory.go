// Package asherah is asherah-go with the Rust core compiled to WebAssembly and run in-process by wazero: the same
// Config, Factory, Session and global API, with no native library, no CGO and nothing to install.
//
// The core keeps the key hierarchy, rotation, key and session caches, region suffixes, recovery and the config drift
// guard. This package does its I/O: the metastore through the application's *sql.DB or DynamoDB client, and AWS KMS
// through aws-sdk-go-v2, so both carry the caller's context, credentials and instrumentation. Every Session method
// has a ...Context variant.
package asherah

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/tetratelabs/wazero/api"
)

// Option configures a Factory's I/O and runtime.
type Option func(*options)

type options struct {
	db        *sql.DB
	dialect   *SQLDialect
	ddb       *dynamodb.Client
	aws       *aws.Config
	logger    *slog.Logger
	instances int
	cacheDir  string
}

// WithDB is the rdbms metastore's database (Metastore "rdbms"): open it with the driver you use (go-sql-driver/mysql,
// pgx, ...), wrapped by otelsql or similar to trace it. ConnectionString is then only used to pick the dialect.
func WithDB(db *sql.DB) Option { return func(o *options) { o.db = db } }

// WithSQLDialect overrides the rdbms dialect (default: from ConnectionString and SQLMetastoreDBType, else MySQL).
func WithSQLDialect(d SQLDialect) Option { return func(o *options) { o.dialect = &d } }

// WithDynamoDB is the DynamoDB metastore's client (Metastore "dynamodb"). The default is built from the AWS config
// with DynamoDBRegion/DynamoDBEndpoint applied.
func WithDynamoDB(c *dynamodb.Client) Option { return func(o *options) { o.ddb = c } }

// WithAWSConfig is the AWS config for KMS (and the default DynamoDB client): credentials, HTTP client, retries and
// otelaws middleware. The default is config.LoadDefaultConfig with AwsProfileName.
func WithAWSConfig(c aws.Config) Option { return func(o *options) { o.aws = &c } }

// WithLogger receives the core's log records with each call's context (default slog.Default()).
func WithLogger(l *slog.Logger) Option { return func(o *options) { o.logger = l } }

// WithInstances sets how many core instances serve calls concurrently (default 2, or WASM_INSTANCES).
func WithInstances(n int) Option { return func(o *options) { o.instances = n } }

// WithCompilationCache keeps the compiled core in dir between processes (default WAZERO_CACHE_DIR).
func WithCompilationCache(dir string) Option { return func(o *options) { o.cacheDir = dir } }

// Factory creates sessions. It is safe for concurrent use and must be closed when no longer needed.
type Factory struct {
	mu   sync.RWMutex
	core *core
}

// NewFactory creates a Factory from cfg.
func NewFactory(cfg Config, opts ...Option) (*Factory, error) {
	return NewFactoryContext(context.Background(), cfg, opts...)
}

// NewFactoryContext is NewFactory; ctx bounds loading AWS config and the core's start-up metastore reads (the
// config drift guard).
func NewFactoryContext(ctx context.Context, cfg Config, opts ...Option) (*Factory, error) {
	if cfg.ServiceName == "" {
		return nil, errors.New("asherah-go: ServiceName is required")
	}

	if cfg.ProductID == "" {
		return nil, errors.New("asherah-go: ProductID is required")
	}

	if cfg.Metastore == "" {
		return nil, errors.New("asherah-go: Metastore is required")
	}

	o := options{instances: defaultInstances(), logger: slog.Default()}
	for _, opt := range opts {
		opt(&o)
	}

	if o.instances < 1 {
		return nil, errors.New("asherah-go: instances must be at least 1")
	}

	h := &host{logger: o.logger}

	kind := strings.ToLower(cfg.Metastore)
	core := cfg
	if o.aws != nil {
		h.aws = *o.aws
	} else if strings.EqualFold(cfg.KMS, "aws") || kind == "dynamodb" {
		var lo []func(*awsconfig.LoadOptions) error
		if cfg.AwsProfileName != nil {
			lo = append(lo, awsconfig.WithSharedConfigProfile(*cfg.AwsProfileName))
		}

		var err error
		if h.aws, err = awsconfig.LoadDefaultConfig(ctx, lo...); err != nil {
			return nil, fmt.Errorf("asherah-go: loading AWS config: %w", err)
		}
	}

	switch kind {
	case "memory", "test-debug-memory":
		h.store = &memStore{}
	case "rdbms":
		if o.db == nil {
			return nil, errors.New("asherah-go: Metastore rdbms needs WithDB(*sql.DB)")
		}

		d := dialectOf(deref(cfg.ConnectionString), "")
		if o.dialect != nil {
			d = *o.dialect
		}

		h.store = &sqlStore{db: o.db, dialect: d}

		// The core only classifies the connection (its drift guard records mysql or postgres, never the DSN):
		// it never sees credentials, which stay in the *sql.DB.
		placeholder := "mysql://host/db"
		if d == Postgres {
			placeholder = "postgres://host/db"
		}

		core.ConnectionString = &placeholder
	case "dynamodb":
		h.store = newDynamo(h.aws, o.ddb, cfg)
	}

	payload, err := core.toJSON()
	if err != nil {
		return nil, fmt.Errorf("asherah-go: failed to encode config: %w", err)
	}

	c, err := newCore(ctx, h, o.instances, o.cacheDir, payload)
	if err != nil {
		return nil, err
	}

	return &Factory{core: c}, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}

	return *s
}

func newDynamo(base aws.Config, client *dynamodb.Client, cfg Config) *dynamoStore {
	d := &dynamoStore{client: client, table: "EncryptionKey"}
	if cfg.DynamoDBTableName != nil {
		d.table = *cfg.DynamoDBTableName
	}

	// The signing region (asherah-config's DynamoDBSigningRegion, else DynamoDBRegion, else the AWS config's).
	d.region = base.Region
	if cfg.DynamoDBRegion != nil {
		d.region = *cfg.DynamoDBRegion
	}

	if cfg.DynamoDBSigningRegion != nil {
		d.region = *cfg.DynamoDBSigningRegion
	}

	if d.client == nil {
		d.client = dynamodb.NewFromConfig(base, func(o *dynamodb.Options) {
			o.Region = d.region
			if cfg.DynamoDBEndpoint != nil {
				o.BaseEndpoint = cfg.DynamoDBEndpoint
			} else if cfg.DynamoDBRegion != nil && cfg.DynamoDBSigningRegion != nil &&
				*cfg.DynamoDBRegion != *cfg.DynamoDBSigningRegion {
				// asherah-config's two-knob contract: the URL from DynamoDBRegion, signed for the signing region.
				o.BaseEndpoint = aws.String("https://dynamodb." + *cfg.DynamoDBRegion + "." + awsDNSSuffix(*cfg.DynamoDBRegion))
			}
		})
	}

	return d
}

func awsDNSSuffix(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "amazonaws.com.cn"
	case strings.HasPrefix(region, "us-iso-"):
		return "c2s.ic.gov"
	case strings.HasPrefix(region, "us-isob-"):
		return "sc2s.sgov.gov"
	}

	return "amazonaws.com"
}

// GetSession returns a Session for partitionID.
func (f *Factory) GetSession(partitionID string) (*Session, error) {
	if partitionID == "" {
		return nil, errors.New("asherah-go: partition ID cannot be empty")
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.core == nil {
		return nil, errors.New("asherah-go: factory is closed")
	}

	return &Session{f: f, partition: partitionID}, nil
}

// Close releases the core. Sessions from this factory fail afterwards.
func (f *Factory) Close() {
	f.mu.Lock()
	c := f.core
	f.core = nil
	f.mu.Unlock()

	if c != nil {
		_ = c.close(context.Background())
	}
}

func (f *Factory) do(ctx context.Context, fn func(*instance) api.Function, partition string, data []byte) (json.RawMessage, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.core == nil {
		return nil, errors.New("asherah-go: factory is closed")
	}

	return f.core.do(ctx, fn, []byte(partition), data)
}

// Session encrypts and decrypts for one partition. It holds nothing in the core (the core caches sessions itself),
// so it is cheap; Close is kept for API parity.
type Session struct {
	mu        sync.RWMutex
	f         *Factory
	partition string
	closed    bool
}

func (s *Session) open() error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return errors.New("asherah-go: session is closed")
	}

	return nil
}

// Encrypt encrypts plaintext and returns the DataRowRecord JSON.
func (s *Session) Encrypt(plaintext []byte) ([]byte, error) {
	return s.EncryptContext(context.Background(), plaintext)
}

// EncryptContext is Encrypt. ctx reaches the metastore and KMS calls a key rotation or cache miss makes.
func (s *Session) EncryptContext(ctx context.Context, plaintext []byte) ([]byte, error) {
	if err := s.open(); err != nil {
		return nil, err
	}

	out, err := s.f.do(ctx, func(in *instance) api.Function { return in.enc }, s.partition, plaintext)
	if err != nil {
		return nil, fmt.Errorf("asherah-go: encrypt failed: %w", err)
	}

	if len(out) == 0 {
		return nil, errors.New("asherah-go: encrypt returned an empty result")
	}

	return out, nil
}

// EncryptString encrypts a UTF-8 string and returns a JSON string.
func (s *Session) EncryptString(plaintext string) (string, error) {
	return s.EncryptStringContext(context.Background(), plaintext)
}

// EncryptStringContext is EncryptString.
func (s *Session) EncryptStringContext(ctx context.Context, plaintext string) (string, error) {
	b, err := s.EncryptContext(ctx, []byte(plaintext))

	return string(b), err
}

// Decrypt decrypts the DataRowRecord JSON.
func (s *Session) Decrypt(dataRowRecord []byte) ([]byte, error) {
	return s.DecryptContext(context.Background(), dataRowRecord)
}

// DecryptContext is Decrypt.
func (s *Session) DecryptContext(ctx context.Context, dataRowRecord []byte) ([]byte, error) {
	if err := s.open(); err != nil {
		return nil, err
	}

	if len(dataRowRecord) == 0 {
		return nil, errors.New("asherah-go: decrypt failed: empty DataRowRecord")
	}

	out, err := s.f.do(ctx, func(in *instance) api.Function { return in.dec }, s.partition, dataRowRecord)
	if err != nil {
		return nil, fmt.Errorf("asherah-go: decrypt failed: %w", err)
	}

	var b64 string
	if err := json.Unmarshal(out, &b64); err != nil {
		return nil, fmt.Errorf("asherah-go: decrypt failed: %w", err)
	}

	pt, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("asherah-go: decrypt failed: %w", err)
	}

	return pt, nil
}

// Zeroize overwrites b with zeros. Best effort: the GC may already have copied it.
func Zeroize(b []byte) { clear(b) }

// DecryptString decrypts the DataRowRecord JSON and returns a UTF-8 string.
func (s *Session) DecryptString(dataRowRecord string) (string, error) {
	return s.DecryptStringContext(context.Background(), dataRowRecord)
}

// DecryptStringContext is DecryptString.
func (s *Session) DecryptStringContext(ctx context.Context, dataRowRecord string) (string, error) {
	b, err := s.DecryptContext(ctx, []byte(dataRowRecord))

	return string(b), err
}

// Close marks the session closed.
func (s *Session) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// Global API, as asherah-go's Setup/Encrypt/Decrypt/Shutdown.

var (
	globalMu      sync.RWMutex
	globalFactory *Factory
)

// Setup configures the global factory.
func Setup(cfg Config, opts ...Option) error {
	f, err := NewFactory(cfg, opts...)
	if err != nil {
		return err
	}

	globalMu.Lock()
	defer globalMu.Unlock()

	if globalFactory != nil {
		f.Close()

		return errors.New("asherah-go: setup already completed; call Shutdown first")
	}

	globalFactory = f

	return nil
}

// Shutdown releases the global factory.
func Shutdown() {
	globalMu.Lock()
	f := globalFactory
	globalFactory = nil
	globalMu.Unlock()

	if f != nil {
		f.Close()
	}
}

// GetSetupStatus reports whether Setup has been called successfully.
func GetSetupStatus() bool {
	globalMu.RLock()
	defer globalMu.RUnlock()

	return globalFactory != nil
}

func globalSession(partition string) (*Session, error) {
	globalMu.RLock()
	f := globalFactory
	globalMu.RUnlock()

	if f == nil {
		return nil, errors.New("asherah-go: Setup must be called before use")
	}

	return f.GetSession(partition)
}

// Encrypt encrypts plaintext with the global factory.
func Encrypt(partition string, plaintext []byte) ([]byte, error) {
	return EncryptContext(context.Background(), partition, plaintext)
}

// EncryptContext is Encrypt.
func EncryptContext(ctx context.Context, partition string, plaintext []byte) ([]byte, error) {
	s, err := globalSession(partition)
	if err != nil {
		return nil, err
	}

	return s.EncryptContext(ctx, plaintext)
}

// EncryptString encrypts a UTF-8 string with the global factory.
func EncryptString(partition, plaintext string) (string, error) {
	return EncryptStringContext(context.Background(), partition, plaintext)
}

// EncryptStringContext is EncryptString.
func EncryptStringContext(ctx context.Context, partition, plaintext string) (string, error) {
	b, err := EncryptContext(ctx, partition, []byte(plaintext))

	return string(b), err
}

// Decrypt decrypts a DataRowRecord JSON with the global factory.
func Decrypt(partition string, dataRowRecord []byte) ([]byte, error) {
	return DecryptContext(context.Background(), partition, dataRowRecord)
}

// DecryptContext is Decrypt.
func DecryptContext(ctx context.Context, partition string, dataRowRecord []byte) ([]byte, error) {
	s, err := globalSession(partition)
	if err != nil {
		return nil, err
	}

	return s.DecryptContext(ctx, dataRowRecord)
}

// DecryptString decrypts a DataRowRecord JSON with the global factory and returns a UTF-8 string.
func DecryptString(partition, dataRowRecord string) (string, error) {
	return DecryptStringContext(context.Background(), partition, dataRowRecord)
}

// DecryptStringContext is DecryptString.
func DecryptStringContext(ctx context.Context, partition, dataRowRecord string) (string, error) {
	b, err := DecryptContext(ctx, partition, []byte(dataRowRecord))

	return string(b), err
}
