package conformance

import (
	"bytes"
	"context"
	"encoding/hex"
	"math/big"
	"path"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/batchtransfer"
	privacycrypto "github.com/DELIGHT-LABS/clairveil/x/privacy/crypto"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacykeeper "github.com/DELIGHT-LABS/clairveil/x/privacy/keeper"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyv2 "github.com/DELIGHT-LABS/clairveil/x/privacy/types/v2"
	crypto_tedwards "github.com/consensys/gnark-crypto/ecc/bn254/twistededwards"
)

const (
	batchTransferFixture  = "batch_transfer.json"
	batchTransferWriteEnv = "CLAIRVEIL_WRITE_BATCH_TRANSFER"
	batchTransferSeed     = 6
	batchMerkleZeroNode   = "0"
	batchRootValue        = 5
	batchExpiresAtUnix    = 1900000003
	batchOwnerSpend       = 11
	batchOwnerView        = 13
	batchSelfView         = 43
	batchDisclosureTarget = 41
)

type batchTransferFixtureModel struct {
	Denom            string                `json:"denom"`
	ExpiresAtUnix    int64                 `json:"expires_at_unix"`
	Root             string                `json:"root"`
	OwnerSpendScalar uint64                `json:"owner_spend_scalar"`
	OwnerViewScalar  uint64                `json:"owner_view_scalar"`
	SelfViewScalar   uint64                `json:"self_view_scalar"`
	Inputs           []batchFixtureInput   `json:"inputs"`
	Payments         []batchFixturePayment `json:"payments"`
	Secrets          []batchFixtureSecret  `json:"secrets"`
	PlanOutputs      []batchFixturePlanned `json:"plan_outputs"`
	Effects          []auditContextOutput  `json:"effects"`
	ContextInputs    []string              `json:"context_inputs"`
}

type batchFixtureInput struct {
	Amount     string `json:"amount"`
	Randomness string `json:"randomness"`
}

type batchFixturePayment struct {
	SpendScalar  uint64  `json:"spend_scalar"`
	ViewScalar   uint64  `json:"view_scalar"`
	Amount       string  `json:"amount"`
	Policy       uint32  `json:"policy"`
	Mode         uint32  `json:"mode"`
	TargetScalar *uint64 `json:"target_scalar,omitempty"`
}

type batchFixtureSecret struct {
	Randomness   string `json:"randomness"`
	UserBlinding string `json:"user_blinding"`
	FullBlinding string `json:"full_blinding"`
}

type batchFixturePlanned struct {
	Kind        string `json:"kind"`
	SpendPubKey string `json:"spend_pubkey"`
	ViewPubKey  string `json:"view_pubkey"`
	Amount      string `json:"amount"`
	Policy      uint32 `json:"policy"`
	Mode        uint32 `json:"mode"`
	Target      string `json:"target,omitempty"`
}

type fixedMerklePath struct{ root []byte }

func (p fixedMerklePath) LookupMerklePath(context.Context, string) (*batchtransfer.MerklePathResult, error) {
	path := make([]string, privacykeeper.MerkleDepth)
	for index := range path {
		path[index] = batchMerkleZeroNode
	}
	return &batchtransfer.MerklePathResult{Root: bytes.Clone(p.root), Path: path, PathHelper: make([]uint32, privacykeeper.MerkleDepth)}, nil
}

func batchTransferParameters() batchTransferFixtureModel {
	target := uint64(batchDisclosureTarget)
	return batchTransferFixtureModel{
		Denom:            transparentAmountDenom,
		ExpiresAtUnix:    batchExpiresAtUnix,
		Root:             fieldHex(big.NewInt(batchRootValue)),
		OwnerSpendScalar: batchOwnerSpend,
		OwnerViewScalar:  batchOwnerView,
		SelfViewScalar:   batchSelfView,
		Inputs: []batchFixtureInput{
			{Amount: "40", Randomness: "101"},
			{Amount: "25", Randomness: "102"},
			{Amount: "10", Randomness: "103"},
		},
		Payments: []batchFixturePayment{
			{SpendScalar: 17, ViewScalar: 19, Amount: "30", Policy: privacytypes.TransferPrivacyPolicyAllPrivate, Mode: uint32(privacytypes.UserDisclosureMode_USER_DISCLOSURE_MODE_NONE)},
			{SpendScalar: 23, ViewScalar: 29, Amount: "20", Policy: privacytypes.TransferPrivacyPolicyDiscloseAmountTo, Mode: uint32(privacytypes.UserDisclosureMode_USER_DISCLOSURE_MODE_PUBLIC)},
			{SpendScalar: 31, ViewScalar: 37, Amount: "15", Policy: privacytypes.TransferPrivacyPolicyDiscloseAmountToFrom, Mode: uint32(privacytypes.UserDisclosureMode_USER_DISCLOSURE_MODE_RECIPIENT_ENCRYPTED), TargetScalar: &target},
		},
		Secrets: []batchFixtureSecret{
			{Randomness: "1001", UserBlinding: "0", FullBlinding: "1002"},
			{Randomness: "1011", UserBlinding: "1013", FullBlinding: "1012"},
			{Randomness: "1021", UserBlinding: "1023", FullBlinding: "1022"},
			{Randomness: "1031", UserBlinding: "0", FullBlinding: "1032"},
		},
	}
}

func TestBatchTransferRegeneratesFromGo(t *testing.T) {
	regenerateFixture(t, path.Join(v061FixtureDir, auditFixtureDir, batchTransferFixture), batchTransferWriteEnv, batchTransferSeed, generateBatchTransfer)
}

func generateBatchTransfer(t *testing.T) any {
	t.Helper()
	fixture := batchTransferParameters()
	plan := batchPlan(t, fixture)
	fixture.PlanOutputs = plannedOutputs(plan)
	payload := batchPayload(t, fixture, plan)
	prepared, err := batchtransfer.PrepareAuditV2FromPreparedAuditV2Payload(auditSnapshot(t, loadContextInputs(t)), payload)
	if err != nil {
		t.Fatalf("go PrepareAuditV2FromPreparedAuditV2Payload: %v", err)
	}
	defer prepared.Clear()
	for _, effect := range payload.Effects {
		fixture.Effects = append(fixture.Effects, fixtureEffect(effect))
	}
	for _, input := range prepared.PublicInputs()[:auditfield.AuditContextPublicFieldCount] {
		fixture.ContextInputs = append(fixture.ContextInputs, hex.EncodeToString(input[:]))
	}
	return fixture
}

func batchPlan(t *testing.T, fixture batchTransferFixtureModel) *batchtransfer.BatchTransferPlan {
	t.Helper()
	ownerSpend, ownerView := scalarPoint(t, fixture.OwnerSpendScalar), scalarPoint(t, fixture.OwnerViewScalar)
	input := batchtransfer.PlanBatchTransferInput{OwnerSpendPubKey: ownerSpend, OwnerViewPubKey: ownerView, Mode: batchtransfer.OutputModeCompact}
	for _, item := range fixture.Inputs {
		input.Inputs = append(input.Inputs, batchtransfer.InputNote{Note: batchNote(t, ownerSpend, ownerView, fixture.Denom, item.Amount, item.Randomness)})
	}
	for _, item := range fixture.Payments {
		payment := batchtransfer.Payment{
			SpendPubKey: scalarPoint(t, item.SpendScalar), ViewPubKey: scalarPoint(t, item.ViewScalar), Amount: decimal(t, item.Amount),
			PrivacyPolicy: item.Policy, DisclosureMode: privacytypes.UserDisclosureMode(item.Mode),
		}
		if item.TargetScalar != nil {
			payment.DisclosureTargetPubKey = scalarPoint(t, *item.TargetScalar)
		}
		input.Payments = append(input.Payments, payment)
	}
	plan, err := batchtransfer.PlanBatchTransfer(input)
	if err != nil {
		t.Fatalf("go PlanBatchTransfer: %v", err)
	}
	return plan
}

func batchPayload(t *testing.T, fixture batchTransferFixtureModel, plan *batchtransfer.BatchTransferPlan) *batchtransfer.PreparedAuditV2BatchTransferPayload {
	t.Helper()
	prepared, err := batchtransfer.PrepareBatchTransfer(context.Background(), fixedMerklePath{root: decodeHex(t, "root", fixture.Root)}, plan)
	if err != nil {
		t.Fatalf("go PrepareBatchTransfer: %v", err)
	}
	if len(fixture.Secrets) != len(prepared.Outputs) {
		t.Fatalf("secrets: fixture %d, plan outputs %d", len(fixture.Secrets), len(prepared.Outputs))
	}
	for index, secret := range fixture.Secrets {
		output := &prepared.Outputs[index]
		output.Note.Randomness = fieldValue(t, secret.Randomness)
		output.UserDisclosureBlinding = fieldValue(t, secret.UserBlinding)
		output.FullDisclosureBlinding = fieldValue(t, secret.FullBlinding)
	}
	payload, err := batchtransfer.BuildPreparedAuditV2BatchTransferPayload(prepared, batchtransfer.BuildPreparedAuditV2BatchTransferPayloadInput{
		Creator: syntheticCreator, ChainID: loadContextInputs(t).ChainID, ExpiresAtUnix: fixture.ExpiresAtUnix,
		SelfViewDisclosureTargetPubKey: scalarPoint(t, fixture.SelfViewScalar),
	})
	if err != nil {
		t.Fatalf("go BuildPreparedAuditV2BatchTransferPayload: %v", err)
	}
	return payload
}

func plannedOutputs(plan *batchtransfer.BatchTransferPlan) []batchFixturePlanned {
	outputs := make([]batchFixturePlanned, len(plan.Outputs))
	for index, output := range plan.Outputs {
		spend, view := output.SpendPubKey.Bytes(), output.ViewPubKey.Bytes()
		outputs[index] = batchFixturePlanned{
			Kind: string(output.Kind), SpendPubKey: hex.EncodeToString(spend[:]), ViewPubKey: hex.EncodeToString(view[:]),
			Amount: output.Amount.String(), Policy: output.PrivacyPolicy, Mode: uint32(output.DisclosureMode),
		}
		if output.DisclosureTargetPubKey != nil {
			target := output.DisclosureTargetPubKey.Bytes()
			outputs[index].Target = hex.EncodeToString(target[:])
		}
	}
	return outputs
}

func fixtureEffect(effect *privacyv2.OutputEffect) auditContextOutput {
	return auditContextOutput{
		Commitment:                 hex.EncodeToString(effect.Commitment),
		Ciphertext:                 hex.EncodeToString(effect.Ciphertext),
		ViewTag:                    hex.EncodeToString(effect.ViewTag),
		UserPrivacyPolicy:          effect.UserPrivacyPolicy,
		UserDisclosureMode:         effect.UserDisclosureMode,
		UserDisclosureDigest:       hex.EncodeToString(effect.UserDisclosureDigest),
		UserDisclosureTargetPubkey: hex.EncodeToString(effect.UserDisclosureTargetPubkey),
		UserDisclosurePayload:      hex.EncodeToString(effect.UserDisclosurePayload),
		SelfFullDisclosureDigest:   hex.EncodeToString(effect.SelfFullDisclosureDigest),
		SelfViewDisclosurePayload:  hex.EncodeToString(effect.SelfViewDisclosurePayload),
	}
}

func batchNote(t *testing.T, spend, view *crypto_tedwards.PointAffine, denom, amount, randomness string) privacytypes.SecretNoteV1 {
	t.Helper()
	sx, sy, err := privacycrypto.PublicPointFieldValues(*spend)
	if err != nil {
		t.Fatalf("spend point: %v", err)
	}
	vx, vy, err := privacycrypto.PublicPointFieldValues(*view)
	if err != nil {
		t.Fatalf("view point: %v", err)
	}
	native, err := privacytypes.Amount128FromBigInt(decimal(t, amount))
	if err != nil {
		t.Fatalf("amount: %v", err)
	}
	return privacytypes.SecretNoteV1{
		ReceiverSpendPubKeyX: sx, ReceiverSpendPubKeyY: sy, ReceiverViewPubKeyX: vx, ReceiverViewPubKeyY: vy,
		Amount: native, AssetID: privacytypes.ComputeSecretAssetIDV1(denom), Randomness: fieldValue(t, randomness),
	}
}

func scalarPoint(t *testing.T, scalar uint64) *crypto_tedwards.PointAffine {
	t.Helper()
	secret, err := privacycrypto.ImportNonzeroScalarBE32(new(big.Int).SetUint64(scalar).FillBytes(make([]byte, auditfield.FieldSize)))
	if err != nil {
		t.Fatalf("import scalar %d: %v", scalar, err)
	}
	point, err := privacycrypto.PublicKey(secret)
	if err != nil {
		t.Fatalf("public key %d: %v", scalar, err)
	}
	return point
}

func fieldValue(t *testing.T, decimalValue string) privacycrypto.FieldValue {
	t.Helper()
	value, err := privacycrypto.ParseFieldValueBE32(decimal(t, decimalValue).FillBytes(make([]byte, auditfield.FieldSize)))
	if err != nil {
		t.Fatalf("field %s: %v", decimalValue, err)
	}
	return value
}

func decimal(t *testing.T, value string) *big.Int {
	t.Helper()
	parsed, ok := new(big.Int).SetString(value, decimalBase)
	if !ok {
		t.Fatalf("invalid decimal %q", value)
	}
	return parsed
}
