package asherah_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	asherah "github.com/godaddy/asherah-ffi/asherah-go-wasm"
)

// fakeKMS is enough of AWS KMS's JSON protocol for the envelope: GenerateDataKey, Encrypt and Decrypt, with one
// AES-GCM key per region so a KEK only decrypts in its own region.
type fakeKMS struct {
	mu    sync.Mutex
	keys  map[string]cipher.AEAD
	calls []string
}

func (f *fakeKMS) aead(region string) cipher.AEAD {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.keys == nil {
		f.keys = map[string]cipher.AEAD{}
	}

	if a, ok := f.keys[region]; ok {
		return a
	}

	k := make([]byte, 32)
	_, _ = rand.Read(k)
	b, _ := aes.NewCipher(k)
	a, _ := cipher.NewGCM(b)
	f.keys[region] = a

	return a
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The SigV4 credential scope names the region: .../<date>/<region>/kms/aws4_request.
	scope := strings.Split(strings.SplitN(r.Header.Get("Authorization"), "Credential=", 2)[1], "/")
	region, op := scope[2], strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")

	f.mu.Lock()
	f.calls = append(f.calls, op+" "+region)
	f.mu.Unlock()

	var in struct {
		KeyID          string `json:"KeyId"`
		Plaintext      []byte `json:"Plaintext"`
		CiphertextBlob []byte `json:"CiphertextBlob"`
	}

	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &in)

	a := f.aead(region)
	seal := func(pt []byte) []byte {
		n := make([]byte, a.NonceSize())
		_, _ = rand.Read(n)

		return a.Seal(n, n, pt, nil)
	}

	var out any

	switch op {
	case "GenerateDataKey":
		pt := make([]byte, 32)
		_, _ = rand.Read(pt)
		out = map[string]any{"KeyId": "arn:aws:kms:" + region + ":1:key/" + in.KeyID, "Plaintext": pt, "CiphertextBlob": seal(pt)}
	case "Encrypt":
		out = map[string]any{"KeyId": in.KeyID, "CiphertextBlob": seal(in.Plaintext)}
	case "Decrypt":
		pt, err := a.Open(nil, in.CiphertextBlob[:a.NonceSize()], in.CiphertextBlob[a.NonceSize():], nil)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"InvalidCiphertextException","message":"bad"}`))

			return
		}

		out = map[string]any{"KeyId": in.KeyID, "Plaintext": pt}
	}

	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_ = json.NewEncoder(w).Encode(out)
}

func awsConfig(endpoint string) aws.Config {
	return aws.Config{
		Region:       "us-west-2",
		Credentials:  credentials.NewStaticCredentialsProvider("AKID", "secret", ""),
		BaseEndpoint: aws.String(endpoint),
	}
}

func TestAwsKmsMultiRegionEnvelope(t *testing.T) {
	kms := &fakeKMS{}
	srv := httptest.NewServer(kms)
	defer srv.Close()

	pref := "us-west-2"
	cfg := asherah.Config{
		ServiceName: "kms-env", ProductID: "prod", Metastore: "memory", KMS: "aws", PreferredRegion: &pref,
		RegionMap: map[string]string{"us-west-2": "west-key", "us-east-1": "east-key"},
	}

	f, err := asherah.NewFactory(cfg, asherah.WithAWSConfig(awsConfig(srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	s, _ := f.GetSession("p")

	ct, err := s.EncryptString("multi-region")
	if err != nil {
		t.Fatal(err)
	}

	pt, err := s.DecryptString(ct)
	if err != nil || pt != "multi-region" {
		t.Fatalf("got %q, %v", pt, err)
	}

	kms.mu.Lock()
	calls := strings.Join(kms.calls, ",")
	kms.mu.Unlock()

	// The system key's data key comes from the preferred region and is wrapped for the other one.
	if !strings.Contains(calls, "GenerateDataKey us-west-2") || !strings.Contains(calls, "Encrypt us-east-1") {
		t.Fatalf("unexpected KMS calls %s", calls)
	}

	// A process preferring the other region decrypts the same row through its own KEK. It needs the system key
	// from the shared metastore, so this part runs on DynamoDB below; here, check the envelope's shape.
	var drr struct {
		Key struct {
			ParentKeyMeta struct {
				KeyID string `json:"KeyId"`
			}
		}
	}

	if err := json.Unmarshal([]byte(ct), &drr); err != nil || !strings.HasPrefix(drr.Key.ParentKeyMeta.KeyID, "_IK_p_kms-env_prod") {
		t.Fatalf("DataRowRecord %s: %v", ct, err)
	}
}

func TestDynamoDBMetastoreWithRegionFailover(t *testing.T) {
	endpoint := os.Getenv("ASHERAH_TEST_DYNAMODB_ENDPOINT")
	if endpoint == "" {
		t.Skip("ASHERAH_TEST_DYNAMODB_ENDPOINT unset (DynamoDB Local with an EncryptionKey table)")
	}

	kms := &fakeKMS{}
	srv := httptest.NewServer(kms)
	defer srv.Close()

	base := asherah.Config{
		ServiceName: "ddb-" + strings.ReplaceAll(t.Name(), "/", "-") + "-" + base64.RawURLEncoding.EncodeToString(rnd(6)),
		ProductID:   "prod", Metastore: "dynamodb", KMS: "aws", DynamoDBEndpoint: &endpoint,
		RegionMap: map[string]string{"us-west-2": "west-key", "us-east-1": "east-key"},
	}

	// The drift guard records the KMS identity (preferred region included), so both processes share a config.
	pref := "us-west-2"
	base.PreferredRegion = &pref

	open := func() *asherah.Session {
		c := base

		f, err := asherah.NewFactoryContext(context.Background(), c, asherah.WithAWSConfig(awsConfig(srv.URL)))
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(f.Close)

		s, _ := f.GetSession("p")

		return s
	}

	west := open()

	ct, err := west.EncryptString("from west")
	if err != nil {
		t.Fatal(err)
	}

	// A second process (empty key caches) reads the row's keys from DynamoDB. With us-west-2's KMS key gone, it
	// falls back to the us-east-1 KEK in the envelope.
	kms.mu.Lock()
	delete(kms.keys, "us-west-2")
	kms.mu.Unlock()

	pt, err := open().DecryptString(ct)
	if err != nil || pt != "from west" {
		t.Fatalf("failover decrypt: %q, %v", pt, err)
	}
}

func rnd(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return b
}
