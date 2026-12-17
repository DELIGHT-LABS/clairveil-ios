package conformance

import (
	"path"
	"testing"

	privacyaudit "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/audit"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacyv2 "github.com/DELIGHT-LABS/clairveil/x/privacy/types/v2"
)

const (
	contextInputsFixture   = "context_inputs.json"
	auditSecretScalar      = 7
	syntheticCreator       = "clair1conformancecreator"
	syntheticRecipient     = "clair1conformancerecipient"
	transparentAmountDenom = "uclair"
	syntheticArtifactByte  = 1
)

type contextInputsFixtureModel struct {
	AuditKey     string                      `json:"audit_key"`
	ChainID      string                      `json:"chain_id"`
	Epoch        uint64                      `json:"epoch"`
	NetworkNonce string                      `json:"network_nonce"`
	Cases        map[string]auditContextCase `json:"cases"`
}

type auditContextCase struct {
	Kind          uint8                `json:"kind"`
	ExpiresAtUnix int64                `json:"expires_at_unix"`
	Root          string               `json:"root"`
	Nullifiers    []string             `json:"nullifiers"`
	Outputs       []auditContextOutput `json:"outputs"`
	Amount        string               `json:"amount"`
	Asset         string               `json:"asset"`
	Principal     string               `json:"principal"`
	ContextInputs []string             `json:"context_inputs"`
}

type auditContextOutput struct {
	Commitment                 string `json:"commitment"`
	Ciphertext                 string `json:"ciphertext"`
	ViewTag                    string `json:"view_tag"`
	UserPrivacyPolicy          uint32 `json:"user_privacy_policy"`
	UserDisclosureMode         uint32 `json:"user_disclosure_mode"`
	UserDisclosureDigest       string `json:"user_disclosure_digest"`
	UserDisclosureTargetPubkey string `json:"user_disclosure_target_pubkey"`
	UserDisclosurePayload      string `json:"user_disclosure_payload"`
	SelfFullDisclosureDigest   string `json:"self_full_disclosure_digest"`
	SelfViewDisclosurePayload  string `json:"self_view_disclosure_payload"`
}

func loadContextInputs(t *testing.T) contextInputsFixtureModel {
	t.Helper()
	var fixture contextInputsFixtureModel
	readFixture(t, path.Join(v061FixtureDir, auditFixtureDir, contextInputsFixture), &fixture)
	if len(fixture.Cases) == 0 {
		t.Fatal("context_inputs fixture has no cases")
	}
	return fixture
}

func auditSnapshot(t *testing.T, fixture contextInputsFixtureModel) privacyaudit.Snapshot {
	t.Helper()
	key, err := auditfield.NewAuditKeyFromPoint64(decodeHex(t, "audit_key", fixture.AuditKey))
	if err != nil {
		t.Fatalf("audit_key: %v", err)
	}
	rawNonce := decodeHex(t, "network_nonce", fixture.NetworkNonce)
	if len(rawNonce) != auditfield.FieldSize {
		t.Fatalf("network_nonce must be %d bytes, got %d", auditfield.FieldSize, len(rawNonce))
	}
	var nonce [auditfield.FieldSize]byte
	copy(nonce[:], rawNonce)
	network, err := auditfield.NetworkDigest(fixture.ChainID, nonce)
	if err != nil {
		t.Fatalf("network digest: %v", err)
	}
	var artifact [auditfield.FieldSize]byte
	artifact[0] = syntheticArtifactByte
	return privacyaudit.Snapshot{Network: network, Epoch: fixture.Epoch, Key: key, ArtifactHash: artifact}
}

func prepareInput(t *testing.T, snapshot privacyaudit.Snapshot, item auditContextCase) privacyaudit.PrepareInput {
	t.Helper()
	kind := auditfield.Kind(item.Kind)
	plainFields, err := kind.PlaintextFieldCount()
	if err != nil {
		t.Fatalf("kind %d: %v", item.Kind, err)
	}
	input := privacyaudit.PrepareInput{
		Snapshot:      snapshot,
		Kind:          kind,
		Creator:       syntheticCreator,
		ExpiresAtUnix: item.ExpiresAtUnix,
		Root:          decodeOptionalHex(t, "root", item.Root),
		Outputs:       make([]*privacyv2.OutputEffect, len(item.Outputs)),
		PublicAsset:   decodeOptionalHex(t, "asset", item.Asset),
		Principal:     decodeOptionalHex(t, "principal", item.Principal),
		Plaintext:     make([]auditfield.Field32, plainFields),
	}
	for _, nullifier := range item.Nullifiers {
		input.Inputs = append(input.Inputs, decodeHex(t, "nullifier", nullifier))
	}
	for index, output := range item.Outputs {
		input.Outputs[index] = outputEffect(t, output)
	}
	if item.Amount != "" {
		input.Amount = item.Amount + transparentAmountDenom
	}
	if kind == auditfield.KindWithdraw {
		input.Recipient = syntheticRecipient
	}
	return input
}

func outputEffect(t *testing.T, output auditContextOutput) *privacyv2.OutputEffect {
	t.Helper()
	return &privacyv2.OutputEffect{
		Commitment:                 decodeHex(t, "commitment", output.Commitment),
		Ciphertext:                 decodeHex(t, "ciphertext", output.Ciphertext),
		ViewTag:                    decodeHex(t, "view_tag", output.ViewTag),
		UserPrivacyPolicy:          output.UserPrivacyPolicy,
		UserDisclosureMode:         output.UserDisclosureMode,
		UserDisclosureDigest:       decodeOptionalHex(t, "user_disclosure_digest", output.UserDisclosureDigest),
		UserDisclosureTargetPubkey: decodeOptionalHex(t, "user_disclosure_target_pubkey", output.UserDisclosureTargetPubkey),
		UserDisclosurePayload:      decodeOptionalHex(t, "user_disclosure_payload", output.UserDisclosurePayload),
		SelfFullDisclosureDigest:   decodeOptionalHex(t, "self_full_disclosure_digest", output.SelfFullDisclosureDigest),
		SelfViewDisclosurePayload:  decodeOptionalHex(t, "self_view_disclosure_payload", output.SelfViewDisclosurePayload),
	}
}
