package conformance

import (
	"bytes"
	"encoding/hex"
	"path"
	"testing"

	privacyaudit "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/audit"
	privacycrypto "github.com/DELIGHT-LABS/clairveil/x/privacy/crypto"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
)

const (
	ownerIntentFixture  = "owner_intent_signature.json"
	ownerIntentWriteEnv = "CLAIRVEIL_WRITE_OWNER_INTENT"
	ownerIntentCase     = "transfer"
	ownerIntentSeed     = 7
	ownerSpendScalar    = 11
	ownerNonceSeedByte  = 3
)

type ownerIntentFixtureModel struct {
	Kind         uint8    `json:"kind"`
	PublicInputs []string `json:"public_inputs"`
	Envelope     string   `json:"envelope"`
	OwnerIntent  string   `json:"owner_intent"`
	SpendScalar  string   `json:"spend_scalar"`
	NonceSeed    string   `json:"nonce_seed"`
	Nonce        string   `json:"nonce"`
	Signature    string   `json:"signature"`
}

func TestOwnerIntentSignatureRegeneratesFromGo(t *testing.T) {
	regenerateFixture(t, path.Join(v061FixtureDir, auditFixtureDir, ownerIntentFixture), ownerIntentWriteEnv, ownerIntentSeed, generateOwnerIntent)
}

func generateOwnerIntent(t *testing.T) any {
	t.Helper()
	prepared := preparedOwnerIntentCase(t)
	defer prepared.Clear()
	intent, err := prepared.OwnerIntent()
	if err != nil {
		t.Fatalf("owner intent: %v", err)
	}
	envelope, err := prepared.EnvelopeBytes()
	if err != nil {
		t.Fatalf("envelope: %v", err)
	}
	scalar := make([]byte, auditfield.FieldSize)
	scalar[auditfield.FieldSize-1] = ownerSpendScalar
	seed := bytes.Repeat([]byte{ownerNonceSeedByte}, auditfield.FieldSize)
	nonce, err := privacycrypto.SampleSecretScalar(bytes.NewReader(seed))
	if err != nil {
		t.Fatalf("sample nonce: %v", err)
	}
	nonceBytes := nonce.Bytes()
	fixture := ownerIntentFixtureModel{
		Kind:        uint8(prepared.Kind()),
		Envelope:    hex.EncodeToString(envelope),
		OwnerIntent: hex.EncodeToString(intent[:]),
		SpendScalar: hex.EncodeToString(scalar),
		NonceSeed:   hex.EncodeToString(seed),
		Nonce:       hex.EncodeToString(nonceBytes[:]),
	}
	for _, input := range prepared.PublicInputs() {
		fixture.PublicInputs = append(fixture.PublicInputs, hex.EncodeToString(input[:]))
	}
	fixture.Signature = ownerSignature(t, fixture.OwnerIntent, fixture.SpendScalar, seed)
	return fixture
}

func preparedOwnerIntentCase(t *testing.T) *privacyaudit.Prepared {
	t.Helper()
	fixture := loadContextInputs(t)
	item, ok := fixture.Cases[ownerIntentCase]
	if !ok {
		t.Fatalf("context_inputs fixture has no %s case", ownerIntentCase)
	}
	prepared, err := privacyaudit.Prepare(prepareInput(t, auditSnapshot(t, fixture), item))
	if err != nil {
		t.Fatalf("go Prepare rejected the %s case: %v", ownerIntentCase, err)
	}
	return prepared
}

func ownerSignature(t *testing.T, intentHex, scalarHex string, seed []byte) string {
	t.Helper()
	secret, err := privacycrypto.ImportNonzeroScalarBE32(decodeHex(t, "spend_scalar", scalarHex))
	if err != nil {
		t.Fatalf("import spend scalar: %v", err)
	}
	var intent [auditfield.FieldSize]byte
	copy(intent[:], decodeHex(t, "owner_intent", intentHex))
	signature, err := privacycrypto.SignOwnerIntent(intent, secret, bytes.NewReader(seed))
	if err != nil {
		t.Fatalf("sign owner intent: %v", err)
	}
	return hex.EncodeToString(signature)
}
