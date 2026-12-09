package asherah

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// host implements the core's imports: the metastore, AWS KMS and the log forwarder, with the caller's context.
type host struct {
	store  metastore
	logger *slog.Logger

	aws     aws.Config // the base config: credentials, HTTP client, retries; region per call
	kmsMu   sync.Mutex
	kmsByRg map[string]*kms.Client
}

func (h *host) export(ctx context.Context, rt wazero.Runtime) error {
	_, err := rt.NewHostModuleBuilder("asherah").
		NewFunctionBuilder().WithFunc(h.load).Export("metastore_load").
		NewFunctionBuilder().WithFunc(h.loadLatest).Export("metastore_load_latest").
		NewFunctionBuilder().WithFunc(h.storeImport).Export("metastore_store").
		NewFunctionBuilder().WithFunc(h.upsert).Export("metastore_upsert").
		NewFunctionBuilder().WithFunc(h.defaultRegion).Export("default_region").
		NewFunctionBuilder().WithFunc(h.generateDataKey).Export("kms_generate_data_key").
		NewFunctionBuilder().WithFunc(h.kmsEncrypt).Export("kms_encrypt").
		NewFunctionBuilder().WithFunc(h.kmsDecrypt).Export("kms_decrypt").
		NewFunctionBuilder().WithFunc(logImport(h.logger)).Export("log").
		Instantiate(ctx)

	return err
}

func (h *host) metastore() (metastore, error) {
	if h.store == nil {
		return nil, errors.New("asherah-go: no metastore: pass WithDB or WithDynamoDB for Metastore rdbms or dynamodb")
	}

	return h.store, nil
}

func (h *host) record(ctx context.Context, m api.Module, out uint32, rec []byte, err error) uint32 {
	switch {
	case err != nil:
		return replyErr(ctx, m, out, err)
	case rec == nil:
		return reply(ctx, m, out, codeNone, nil)
	}

	return reply(ctx, m, out, codeOK, rec)
}

func (h *host) load(ctx context.Context, m api.Module, idPtr, idLen uint32, created int64, out uint32) uint32 {
	s, err := h.metastore()
	if err != nil {
		return replyErr(ctx, m, out, err)
	}

	rec, err := s.load(ctx, string(read(m, idPtr, idLen)), created)

	return h.record(ctx, m, out, rec, err)
}

func (h *host) loadLatest(ctx context.Context, m api.Module, idPtr, idLen, out uint32) uint32 {
	s, err := h.metastore()
	if err != nil {
		return replyErr(ctx, m, out, err)
	}

	rec, err := s.loadLatest(ctx, string(read(m, idPtr, idLen)))

	return h.record(ctx, m, out, rec, err)
}

func (h *host) storeImport(ctx context.Context, m api.Module, idPtr, idLen uint32, created int64, ekrPtr, ekrLen, out uint32) uint32 {
	s, err := h.metastore()
	if err != nil {
		return replyErr(ctx, m, out, err)
	}

	ok, err := s.store(ctx, string(read(m, idPtr, idLen)), created, read(m, ekrPtr, ekrLen))

	switch {
	case err != nil:
		return replyErr(ctx, m, out, err)
	case !ok:
		return reply(ctx, m, out, codeNone, nil)
	}

	return reply(ctx, m, out, codeOK, nil)
}

func (h *host) upsert(ctx context.Context, m api.Module, idPtr, idLen uint32, created int64, ekrPtr, ekrLen, out uint32) uint32 {
	s, err := h.metastore()
	if err == nil {
		err = s.upsert(ctx, string(read(m, idPtr, idLen)), created, read(m, ekrPtr, ekrLen))
	}

	if err != nil {
		return replyErr(ctx, m, out, err)
	}

	return reply(ctx, m, out, codeOK, nil)
}

func (h *host) defaultRegion(ctx context.Context, m api.Module, out uint32) uint32 {
	if d, ok := h.store.(*dynamoStore); ok && d.region != "" {
		return reply(ctx, m, out, codeOK, []byte(d.region))
	}

	return reply(ctx, m, out, codeOK, []byte(h.aws.Region))
}

// kmsClient is a KMS client for region, from the base AWS config.
func (h *host) kmsClient(region string) *kms.Client {
	h.kmsMu.Lock()
	defer h.kmsMu.Unlock()

	if c, ok := h.kmsByRg[region]; ok {
		return c
	}

	c := kms.NewFromConfig(h.aws, func(o *kms.Options) {
		if region != "" {
			o.Region = region
		}
	})

	if h.kmsByRg == nil {
		h.kmsByRg = map[string]*kms.Client{}
	}

	h.kmsByRg[region] = c

	return c
}

func (h *host) generateDataKey(ctx context.Context, m api.Module, rp, rl, kp, kl, out uint32) uint32 {
	r, err := h.kmsClient(string(read(m, rp, rl))).GenerateDataKey(ctx, &kms.GenerateDataKeyInput{
		KeyId: aws.String(string(read(m, kp, kl))), KeySpec: kmstypes.DataKeySpecAes256,
	})
	if err != nil {
		return replyErr(ctx, m, out, fmt.Errorf("KMS GenerateDataKey: %w", err))
	}

	if r.Plaintext == nil || r.CiphertextBlob == nil {
		return replyErr(ctx, m, out, errors.New("KMS GenerateDataKey: missing plaintext or ciphertext_blob"))
	}

	b, err := json.Marshal(struct {
		Plaintext  string `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
		KeyID      string `json:"keyId"`
	}{base64.StdEncoding.EncodeToString(r.Plaintext), base64.StdEncoding.EncodeToString(r.CiphertextBlob), aws.ToString(r.KeyId)})
	clear(r.Plaintext)

	if err != nil {
		return replyErr(ctx, m, out, err)
	}

	code := reply(ctx, m, out, codeOK, b)
	clear(b)

	return code
}

func (h *host) kmsEncrypt(ctx context.Context, m api.Module, rp, rl, kp, kl, pp, pl, out uint32) uint32 {
	pt := read(m, pp, pl)
	defer clear(pt)

	r, err := h.kmsClient(string(read(m, rp, rl))).Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String(string(read(m, kp, kl))), Plaintext: pt})
	if err != nil {
		return replyErr(ctx, m, out, fmt.Errorf("KMS Encrypt: %w", err))
	}

	return reply(ctx, m, out, codeOK, r.CiphertextBlob)
}

func (h *host) kmsDecrypt(ctx context.Context, m api.Module, rp, rl, kp, kl, cp, cl, out uint32) uint32 {
	r, err := h.kmsClient(string(read(m, rp, rl))).Decrypt(ctx, &kms.DecryptInput{
		KeyId: aws.String(string(read(m, kp, kl))), CiphertextBlob: read(m, cp, cl),
	})
	if err != nil {
		return replyErr(ctx, m, out, fmt.Errorf("KMS Decrypt: %w", err))
	}

	if r.Plaintext == nil {
		return replyErr(ctx, m, out, errors.New("KMS Decrypt: no plaintext"))
	}

	code := reply(ctx, m, out, codeOK, r.Plaintext)
	clear(r.Plaintext)

	return code
}
