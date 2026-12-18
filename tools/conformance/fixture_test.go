package conformance

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"testing/cryptotest"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
)

const (
	fixtureRoot     = "../../Tests/ClairveilCoreTests/Fixtures"
	v061FixtureDir  = "ClairveilV061"
	auditFixtureDir = "AuditField"

	generatedFixtureFileMode = 0o644
	generatedFixtureIndent   = "  "
)

func readFixture(t *testing.T, relative string, target any) {
	t.Helper()
	readFixtureFile(t, filepath.Join(fixtureRoot, relative), relative, target)
}

func readFixtureFile(t *testing.T, location string, relative string, target any) {
	t.Helper()
	payload, err := os.ReadFile(location)
	if err != nil {
		t.Fatalf("read %s: %v", relative, err)
	}
	if err := rejectDuplicateKeys(payload); err != nil {
		t.Fatalf("%s: %v", relative, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		t.Fatalf("decode %s: %v", relative, err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		t.Fatalf("%s: trailing JSON content", relative)
	}
	assertNoMissingFields(t, relative, payload, target)
}

func assertNoMissingFields(t *testing.T, relative string, payload []byte, decoded any) {
	t.Helper()
	reencoded, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("re-encode %s: %v", relative, err)
	}
	original, err := genericJSON(payload)
	if err != nil {
		t.Fatalf("%s: %v", relative, err)
	}
	roundTrip, err := genericJSON(reencoded)
	if err != nil {
		t.Fatalf("%s: %v", relative, err)
	}
	if !reflect.DeepEqual(original, roundTrip) {
		t.Fatalf("%s: fixture shape differs from the verifier model (missing or retyped fields)", relative)
	}
}

func genericJSON(payload []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var value any
	err := decoder.Decode(&value)
	return value, err
}

func rejectDuplicateKeys(payload []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	return walkJSONValue(decoder)
}

func walkJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		if delim == '{' {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key := keyToken.(string)
			if _, exists := seen[key]; exists {
				return &duplicateKeyError{key: key}
			}
			seen[key] = struct{}{}
		}
		if err := walkJSONValue(decoder); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}

type duplicateKeyError struct{ key string }

func (e *duplicateKeyError) Error() string { return "duplicate JSON key " + e.key }

func decodeHex(t *testing.T, label, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("%s: invalid hex: %v", label, err)
	}
	return decoded
}

func decodeOptionalHex(t *testing.T, label, value string) []byte {
	t.Helper()
	if value == "" {
		return nil
	}
	return decodeHex(t, label, value)
}

func fieldHex(value interface{ FillBytes([]byte) []byte }) string {
	return hex.EncodeToString(value.FillBytes(make([]byte, auditfield.FieldSize)))
}

func regenerateFixture(t *testing.T, relative string, writeEnv string, seed uint64, generate func(t *testing.T) any) {
	t.Helper()
	cryptotest.SetGlobalRandom(t, seed)
	regenerateDeterministicFixture(t, relative, writeEnv, generate)
}

func regenerateDeterministicFixture(t *testing.T, relative string, writeEnv string, generate func(t *testing.T) any) {
	t.Helper()
	regenerateFixtureIn(t, fixtureRoot, relative, writeEnv, generate)
}

func regenerateFixtureIn(t *testing.T, root string, relative string, writeEnv string, generate func(t *testing.T) any) {
	t.Helper()
	encoded, err := json.MarshalIndent(generate(t), "", generatedFixtureIndent)
	if err != nil {
		t.Fatalf("encode %s: %v", relative, err)
	}
	generated := append(encoded, '\n')
	target := filepath.Join(root, relative)
	if os.Getenv(writeEnv) != "" {
		if err := os.WriteFile(target, generated, generatedFixtureFileMode); err != nil {
			t.Fatalf("write %s: %v", relative, err)
		}
	}
	stored, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read %s: %v", relative, err)
	}
	if !bytes.Equal(stored, generated) {
		t.Fatalf("%s differs from its go generator; regenerate with %s=1", relative, writeEnv)
	}
}
