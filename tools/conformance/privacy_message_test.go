package conformance

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"path"
	"path/filepath"
	"sort"
	"testing"

	privacyaudit "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/audit"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacyv2 "github.com/DELIGHT-LABS/clairveil/x/privacy/types/v2"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/gogoproto/proto"
)

const (
	privacyMessagesFixture  = "privacy_messages_v2.json"
	privacyMessagesWriteEnv = "CLAIRVEIL_WRITE_PRIVACY_MESSAGES"
	finalTranscriptLength   = 25
	transcriptKindIndex     = 2
	transcriptContextOffset = 3
	keyEpochInputIndex      = 4
)

type finalTranscriptFixtureModel struct {
	EphemeralXY []json.Number `json:"E_xy"`
	Transcript  []json.Number `json:"T"`
	Case        string        `json:"case"`
	EnvelopeHex string        `json:"envelope_hex"`
	P           string        `json:"p"`
	Plain       []json.Number `json:"plain"`
	Q           string        `json:"q"`
	Root        []json.Number `json:"root"`
	SharedXY    []json.Number `json:"shared_xy"`
}

type privacyMessagesFixtureModel struct {
	Source sourcePin            `json:"source"`
	Cases  []privacyMessageCase `json:"cases"`
}

type privacyMessageCase struct {
	Name          string               `json:"name"`
	TypeURL       string               `json:"type_url"`
	Creator       string               `json:"creator"`
	Amount        string               `json:"amount"`
	Recipient     string               `json:"recipient"`
	Root          string               `json:"root"`
	Nullifiers    []string             `json:"nullifiers"`
	Outputs       []auditContextOutput `json:"outputs"`
	Proof         string               `json:"proof"`
	ExpiresAtUnix int64                `json:"expires_at_unix"`
	Audit         privacyMessageAudit  `json:"audit"`
	MessageHex    string               `json:"message_hex"`
	AnyHex        string               `json:"any_hex"`
}

type privacyMessageAudit struct {
	KeyID    string `json:"key_id"`
	Epoch    uint64 `json:"epoch"`
	Envelope string `json:"envelope"`
}

func TestPrivacyMessagesRegenerateFromGo(t *testing.T) {
	regenerateDeterministicFixture(t, path.Join(v061FixtureDir, privacyMessagesFixture), privacyMessagesWriteEnv, generatePrivacyMessages)
}

func generatePrivacyMessages(t *testing.T) any {
	t.Helper()
	contexts := loadContextInputs(t)
	snapshot := auditSnapshot(t, contexts)
	proof := canonicalProof(t)
	finals, err := filepath.Glob(filepath.Join(fixtureRoot, v061FixtureDir, auditFixtureDir, auditFieldCopyPattern))
	if err != nil {
		t.Fatalf("list final transcripts: %v", err)
	}
	if len(finals) == 0 {
		t.Fatalf("no %s transcripts under %s", auditFieldCopyPattern, auditFixtureDir)
	}
	sort.Strings(finals)
	fixture := privacyMessagesFixtureModel{Source: pinnedSource(t)}
	for _, final := range finals {
		var transcript finalTranscriptFixtureModel
		readFixture(t, path.Join(v061FixtureDir, auditFixtureDir, filepath.Base(final)), &transcript)
		kind, audit := finalAuthorization(t, transcript)
		prepared, err := privacyaudit.Prepare(prepareInput(t, snapshot, contextCase(t, contexts, kind)))
		if err != nil {
			t.Fatalf("%s: go Prepare rejected stored inputs: %v", transcript.Case, err)
		}
		message, err := prepared.BuildMessage(proof)
		prepared.Clear()
		if err != nil {
			t.Fatalf("%s: go BuildMessage: %v", transcript.Case, err)
		}
		fixture.Cases = append(fixture.Cases, privacyMessageFixtureCase(t, transcript.Case, authorized(t, message, audit)))
	}
	return fixture
}

func canonicalProof(t *testing.T) []byte {
	t.Helper()
	var fixture bn254VectorsFixtureModel
	readFixture(t, bn254VectorsFixture, &fixture)
	for _, vector := range fixture.Vectors {
		if vector.Valid {
			return decodeHex(t, vector.Name, vector.ProofHex)
		}
	}
	t.Fatalf("%s has no valid proof", bn254VectorsFixture)
	return nil
}

func finalAuthorization(t *testing.T, transcript finalTranscriptFixtureModel) (auditfield.Kind, *privacyv2.AuditAuthorization) {
	t.Helper()
	if len(transcript.Transcript) != finalTranscriptLength {
		t.Fatalf("%s: transcript has %d fields, expected %d", transcript.Case, len(transcript.Transcript), finalTranscriptLength)
	}
	fields := make([]auditfield.Field32, len(transcript.Transcript))
	for index, number := range transcript.Transcript {
		fields[index] = transcriptField(t, transcript.Case, number)
	}
	kind := auditfield.Kind(fieldUint64(t, transcript.Case, fields[transcriptKindIndex]))
	context, err := auditfield.NewAuditContext(kind, fields[transcriptContextOffset:transcriptContextOffset+auditfield.AuditContextPublicFieldCount])
	if err != nil {
		t.Fatalf("%s: audit context: %v", transcript.Case, err)
	}
	return kind, &privacyv2.AuditAuthorization{
		KeyId:    context.AuditKey().IDBytes(),
		Epoch:    fieldUint64(t, transcript.Case, context.PublicInputs()[keyEpochInputIndex]),
		Envelope: decodeHex(t, transcript.Case, transcript.EnvelopeHex),
	}
}

func transcriptField(t *testing.T, label string, number json.Number) auditfield.Field32 {
	t.Helper()
	value, ok := new(big.Int).SetString(string(number), decimalBase)
	if !ok || value.Sign() < 0 {
		t.Fatalf("%s: invalid transcript integer %s", label, number)
	}
	field, err := auditfield.ParseField32(value.FillBytes(make([]byte, auditfield.FieldSize)))
	if err != nil {
		t.Fatalf("%s: transcript field: %v", label, err)
	}
	return field
}

func fieldUint64(t *testing.T, label string, field auditfield.Field32) uint64 {
	t.Helper()
	value := new(big.Int).SetBytes(field.Bytes())
	if !value.IsUint64() {
		t.Fatalf("%s: field %x exceeds uint64", label, field.Bytes())
	}
	return value.Uint64()
}

func contextCase(t *testing.T, fixture contextInputsFixtureModel, kind auditfield.Kind) auditContextCase {
	t.Helper()
	var matches []auditContextCase
	for _, item := range fixture.Cases {
		if auditfield.Kind(item.Kind) == kind {
			matches = append(matches, item)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("context_inputs has %d cases of kind %d, expected 1", len(matches), kind)
	}
	return matches[0]
}

func authorized(t *testing.T, message sdk.Msg, audit *privacyv2.AuditAuthorization) sdk.Msg {
	t.Helper()
	switch typed := message.(type) {
	case *privacyv2.MsgDeposit:
		typed.Audit = audit
	case *privacyv2.MsgWithdraw:
		typed.Audit = audit
	case *privacyv2.MsgTransfer:
		typed.Audit = audit
	case *privacyv2.MsgBatchTransfer:
		typed.Audit = audit
	default:
		t.Fatalf("unexpected message %T", message)
	}
	return message
}

func privacyMessageFixtureCase(t *testing.T, name string, message sdk.Msg) privacyMessageCase {
	t.Helper()
	encoded, err := proto.Marshal(message)
	if err != nil {
		t.Fatalf("%s: marshal: %v", name, err)
	}
	wrapped, err := codectypes.NewAnyWithValue(message)
	if err != nil {
		t.Fatalf("%s: any: %v", name, err)
	}
	encodedAny, err := wrapped.Marshal()
	if err != nil {
		t.Fatalf("%s: marshal any: %v", name, err)
	}
	item := privacyMessageCase{Name: name, TypeURL: wrapped.TypeUrl, Nullifiers: []string{}, Outputs: []auditContextOutput{}, MessageHex: hex.EncodeToString(encoded), AnyHex: hex.EncodeToString(encodedAny)}
	switch typed := message.(type) {
	case *privacyv2.MsgDeposit:
		item.Creator, item.Amount, item.Proof, item.ExpiresAtUnix = typed.Creator, typed.Amount, hex.EncodeToString(typed.Proof), typed.ExpiresAtUnix
		item.Outputs = append(item.Outputs, fixtureEffect(typed.Output))
		item.Audit = fixtureAudit(typed.Audit)
	case *privacyv2.MsgWithdraw:
		item.Creator, item.Amount, item.Recipient, item.Proof, item.ExpiresAtUnix = typed.Creator, typed.Amount, typed.Recipient, hex.EncodeToString(typed.Proof), typed.ExpiresAtUnix
		item.Root, item.Nullifiers = hex.EncodeToString(typed.Root), append(item.Nullifiers, hex.EncodeToString(typed.Nullifier))
		item.Audit = fixtureAudit(typed.Audit)
	case *privacyv2.MsgTransfer:
		item.Creator, item.Root, item.Proof, item.ExpiresAtUnix = typed.Creator, hex.EncodeToString(typed.Root), hex.EncodeToString(typed.Proof), typed.ExpiresAtUnix
		item.Nullifiers, item.Outputs = hexList(item.Nullifiers, typed.Nullifiers), contextOutputs(item.Outputs, typed.Outputs)
		item.Audit = fixtureAudit(typed.Audit)
	case *privacyv2.MsgBatchTransfer:
		item.Creator, item.Root, item.Proof, item.ExpiresAtUnix = typed.Creator, hex.EncodeToString(typed.Root), hex.EncodeToString(typed.Proof), typed.ExpiresAtUnix
		item.Nullifiers, item.Outputs = hexList(item.Nullifiers, typed.Nullifiers), contextOutputs(item.Outputs, typed.Outputs)
		item.Audit = fixtureAudit(typed.Audit)
	default:
		t.Fatalf("%s: unexpected message %T", name, message)
	}
	return item
}

func hexList(target []string, values [][]byte) []string {
	for _, value := range values {
		target = append(target, hex.EncodeToString(value))
	}
	return target
}

func contextOutputs(target []auditContextOutput, outputs []*privacyv2.OutputEffect) []auditContextOutput {
	for _, output := range outputs {
		target = append(target, fixtureEffect(output))
	}
	return target
}

func fixtureAudit(audit *privacyv2.AuditAuthorization) privacyMessageAudit {
	return privacyMessageAudit{KeyID: hex.EncodeToString(audit.KeyId), Epoch: audit.Epoch, Envelope: hex.EncodeToString(audit.Envelope)}
}
