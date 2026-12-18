package conformance

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"path"
	"testing"

	privacyaudit "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/audit"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
)

const (
	contextInputsWriteEnv  = "CLAIRVEIL_WRITE_CONTEXT_INPUTS"
	contextInputsSeed      = 3
	prepareRejectsWriteEnv = "CLAIRVEIL_WRITE_PREPARE_REJECTS"
	prepareRejectsSeed     = 4

	contextExpiresAtBase      = 1900000000
	contextDepositAmount      = "1000000"
	contextWithdrawAmount     = "7"
	contextPrincipalHex       = "be1ec3fd5b521ce1ec375337b4c24e5525c13ba6"
	contextFirstNullifier     = 501
	contextRootBase           = 75
	contextDepositOutputs     = 100
	contextTransferOutputs    = 200
	contextBatchOutputs       = 300
	contextUserDigestOffset   = 1000
	contextFullDigestOffset   = 2000
	contextPrivateFullOffset  = 3000
	contextDisclosedTagPrefix = 0xaa
	contextPrivateTagPrefix   = 0xbb
	contextChangeTagPrefix    = 0xcc
	contextDisclosureTarget   = 1
	contextUserDisclosureFill = 0x33
	contextSelfViewFill       = 0x44
	contextShortViewTagBytes  = 1
	contextWithdrawInputs     = 1
	contextSpendInputs        = 2
	contextCaseDeposit        = "deposit"
	contextCaseWithdraw       = "withdraw"
	contextCaseTransfer       = "transfer"
	contextCaseBatch          = "batch"
)

type contextOutputRole int

const (
	contextDepositRole contextOutputRole = iota
	contextDisclosedRole
	contextPrivateRole
	contextChangeRole
)

func contextField(value uint64) string {
	return hex.EncodeToString(new(big.Int).SetUint64(value).FillBytes(make([]byte, auditfield.FieldSize)))
}

func contextEnvelope(t *testing.T, kind privacytypes.EncryptedEnvelopeKindV1, fill byte) string {
	t.Helper()
	size, err := privacytypes.EncryptedEnvelopeV1Size(kind)
	if err != nil {
		t.Fatalf("envelope kind %d size: %v", kind, err)
	}
	wrapped, err := privacytypes.WrapEncryptedEnvelopeV1(kind, bytes.Repeat([]byte{fill}, size-privacytypes.EncryptedEnvelopeV1HeaderSize))
	if err != nil {
		t.Fatalf("wrap envelope kind %d: %v", kind, err)
	}
	return hex.EncodeToString(wrapped)
}

func syntheticOutput(t *testing.T, base uint64, index int, role contextOutputRole) auditContextOutput {
	t.Helper()
	commitment := base + uint64(index) + 1
	if role == contextDepositRole {
		return auditContextOutput{Commitment: contextField(commitment), Ciphertext: contextEnvelope(t, privacytypes.EnvelopeDepositNoteV1, byte(commitment))}
	}
	output := auditContextOutput{Commitment: contextField(commitment), Ciphertext: contextEnvelope(t, privacytypes.EnvelopeTransferNoteV1, byte(commitment))}
	switch role {
	case contextDisclosedRole:
		output.ViewTag = hex.EncodeToString([]byte{contextDisclosedTagPrefix, byte(commitment)})
		output.UserPrivacyPolicy = privacytypes.TransferPrivacyPolicyDiscloseAmount
		output.UserDisclosureMode = uint32(privacytypes.UserDisclosureMode_USER_DISCLOSURE_MODE_RECIPIENT_ENCRYPTED)
		output.UserDisclosureDigest = contextField(commitment + contextUserDigestOffset)
		target := scalarPoint(t, contextDisclosureTarget).Bytes()
		output.UserDisclosureTargetPubkey = hex.EncodeToString(target[:])
		output.UserDisclosurePayload = contextEnvelope(t, privacytypes.EnvelopeUserDisclosureV1, contextUserDisclosureFill)
		output.SelfFullDisclosureDigest = contextField(commitment + contextFullDigestOffset)
		output.SelfViewDisclosurePayload = contextEnvelope(t, privacytypes.EnvelopeSelfViewDisclosureV1, contextSelfViewFill)
	case contextPrivateRole:
		output.ViewTag = hex.EncodeToString([]byte{contextPrivateTagPrefix, byte(commitment)})
		output.SelfFullDisclosureDigest = contextField(commitment + contextPrivateFullOffset)
	case contextChangeRole:
		output.ViewTag = hex.EncodeToString([]byte{contextChangeTagPrefix, byte(index)})
	}
	return output
}

func syntheticOutputs(t *testing.T, base uint64, roles ...contextOutputRole) []auditContextOutput {
	t.Helper()
	outputs := make([]auditContextOutput, 0, len(roles))
	for index, role := range roles {
		outputs = append(outputs, syntheticOutput(t, base, index, role))
	}
	return outputs
}

func newContextCase(kind auditfield.Kind, inputs int) auditContextCase {
	item := auditContextCase{Kind: uint8(kind), ExpiresAtUnix: contextExpiresAtBase + int64(kind-auditfield.KindDeposit), Nullifiers: []string{}}
	for index := range inputs {
		item.Nullifiers = append(item.Nullifiers, contextField(contextFirstNullifier+uint64(index)))
	}
	if kind != auditfield.KindDeposit {
		item.Root = contextField(contextRootBase + uint64(kind))
	}
	return item
}

func contextCases(t *testing.T) map[string]auditContextCase {
	t.Helper()
	asset := fieldHex(privacytypes.ComputeAssetIDV1(transparentAmountDenom))
	deposit := newContextCase(auditfield.KindDeposit, 0)
	deposit.Outputs = syntheticOutputs(t, contextDepositOutputs, contextDepositRole)
	deposit.Amount, deposit.Asset, deposit.Principal = contextDepositAmount, asset, contextPrincipalHex
	withdraw := newContextCase(auditfield.KindWithdraw, contextWithdrawInputs)
	withdraw.Outputs = []auditContextOutput{}
	withdraw.Amount, withdraw.Asset, withdraw.Principal = contextWithdrawAmount, asset, contextPrincipalHex
	transfer := newContextCase(auditfield.KindTransfer2x2, contextSpendInputs)
	transfer.Outputs = syntheticOutputs(t, contextTransferOutputs, contextDisclosedRole, contextChangeRole)
	batch := newContextCase(auditfield.KindBatch16x32, contextSpendInputs)
	batch.Outputs = syntheticOutputs(t, contextBatchOutputs, contextPrivateRole, contextDisclosedRole, contextPrivateRole)
	return map[string]auditContextCase{contextCaseDeposit: deposit, contextCaseWithdraw: withdraw, contextCaseTransfer: transfer, contextCaseBatch: batch}
}

func generateContextInputs(t *testing.T) any {
	t.Helper()
	_, key := auditSecret(t)
	nonce, _ := keyRecordNetwork(t)
	fixture := contextInputsFixtureModel{
		AuditKey: hex.EncodeToString(key.Point().Bytes()), ChainID: keyRecordChainID, Epoch: genesisAuditEpoch,
		NetworkNonce: hex.EncodeToString(nonce[:]), Cases: contextCases(t),
	}
	snapshot := auditSnapshot(t, fixture)
	for name, item := range fixture.Cases {
		prepared, err := privacyaudit.Prepare(prepareInput(t, snapshot, item))
		if err != nil {
			t.Fatalf("%s: go Prepare: %v", name, err)
		}
		for _, input := range prepared.PublicInputs()[:auditfield.AuditContextPublicFieldCount] {
			item.ContextInputs = append(item.ContextInputs, hex.EncodeToString(input.Bytes()))
		}
		prepared.Clear()
		fixture.Cases[name] = item
	}
	return fixture
}

func withOutputs(base auditContextCase, mutate func([]auditContextOutput)) *[]auditContextOutput {
	outputs := append([]auditContextOutput(nil), base.Outputs...)
	mutate(outputs)
	return &outputs
}

func prepareRejectMutations(cases map[string]auditContextCase) []prepareRejectCase {
	zero := contextField(0)
	noPlaintext := 0
	transfer, deposit, withdraw, batch := cases[contextCaseTransfer], cases[contextCaseDeposit], cases[contextCaseWithdraw], cases[contextCaseBatch]
	disclosed := transfer.Outputs[0]
	return []prepareRejectCase{
		{Name: "duplicate input", Base: contextCaseTransfer, Nullifiers: []string{transfer.Nullifiers[0], transfer.Nullifiers[0]}},
		{Name: "zero input", Base: contextCaseWithdraw, Nullifiers: []string{zero}},
		{Name: "zero merkle root", Base: contextCaseWithdraw, Root: &zero},
		{Name: "deposit with merkle root", Base: contextCaseDeposit, Root: &withdraw.Root},
		{Name: "duplicate output commitment", Base: contextCaseTransfer, Outputs: withOutputs(transfer, func(o []auditContextOutput) { o[1].Commitment = o[0].Commitment })},
		{Name: "zero output commitment", Base: contextCaseDeposit, Outputs: withOutputs(deposit, func(o []auditContextOutput) { o[0].Commitment = zero })},
		{Name: "deposit output with transfer ciphertext", Base: contextCaseDeposit, Outputs: withOutputs(deposit, func(o []auditContextOutput) { o[0].Ciphertext = disclosed.Ciphertext })},
		{Name: "zero batch self full disclosure digest", Base: contextCaseBatch, Outputs: withOutputs(batch, func(o []auditContextOutput) { o[0].SelfFullDisclosureDigest = zero })},
		{Name: "transfer change output with self disclosure", Base: contextCaseTransfer, Outputs: withOutputs(transfer, func(o []auditContextOutput) {
			o[1].SelfFullDisclosureDigest = disclosed.SelfFullDisclosureDigest
		})},
		{Name: "deposit output with self disclosure", Base: contextCaseDeposit, Outputs: withOutputs(deposit, func(o []auditContextOutput) {
			o[0].SelfFullDisclosureDigest = disclosed.SelfFullDisclosureDigest
		})},
		{Name: "short transfer view tag", Base: contextCaseTransfer, Outputs: withOutputs(transfer, func(o []auditContextOutput) {
			o[0].ViewTag = o[0].ViewTag[:hex.EncodedLen(contextShortViewTagBytes)]
		})},
		{Name: "deposit with view tag", Base: contextCaseDeposit, Outputs: withOutputs(deposit, func(o []auditContextOutput) { o[0].ViewTag = disclosed.ViewTag })},
		{Name: "transfer with one input", Base: contextCaseTransfer, Nullifiers: transfer.Nullifiers[:contextWithdrawInputs]},
		{Name: "withdraw without plaintext", Base: contextCaseWithdraw, PlaintextFieldCount: &noPlaintext},
		{Name: "zero artifact hash", Base: contextCaseWithdraw, ArtifactHash: &zero},
	}
}

func generatePrepareRejects(t *testing.T) any {
	t.Helper()
	contexts := generateContextInputs(t).(contextInputsFixtureModel)
	rejects := prepareRejectMutations(contexts.Cases)
	for index, reject := range rejects {
		prepared, err := privacyaudit.Prepare(rejectInput(t, contexts, contexts.Cases[reject.Base], reject))
		if err == nil {
			prepared.Clear()
			t.Fatalf("%s: go Prepare accepted the mutated input", reject.Name)
		}
		rejects[index].GoError = err.Error()
	}
	return prepareRejectsFixtureModel{Cases: rejects}
}

func TestAuditContextInputsRegenerateFromGo(t *testing.T) {
	regenerateFixture(t, path.Join(v061FixtureDir, auditFixtureDir, contextInputsFixture), contextInputsWriteEnv, contextInputsSeed, generateContextInputs)
}

func TestAuditPrepareRejectsRegenerateFromGo(t *testing.T) {
	regenerateFixture(t, path.Join(v061FixtureDir, auditFixtureDir, prepareRejectsFixture), prepareRejectsWriteEnv, prepareRejectsSeed, generatePrepareRejects)
}
