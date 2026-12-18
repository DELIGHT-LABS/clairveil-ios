package conformance

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"path"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provider"
	auditfield "github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/cosmos/gogoproto/jsonpb"
	"github.com/cosmos/gogoproto/proto"
)

const (
	scanPagesWriteEnv                = "CLAIRVEIL_WRITE_SCAN_PAGES"
	scanFirstHeight            int64 = 10
	scanFirstSequence                = 1
	scanPageLimit                    = 10
	scanEventsPerPage                = 1
	scanAuditEpoch                   = 1
	scanFullDigest                   = 3
	scanEncryptedDigest              = 4
	scanForeignIdentity              = 99
	scanMalformedValue               = 1
	scanMalformedKeyID               = "bad"
	scanLegacyAuditKeyID             = "audit-default"
	scanRetiredSchema                = "privacy-scan-v1"
	scanRetiredPayload               = "privacy-fixed-v1"
	scanEnvelopeVersionOffset        = 16
	scanRetiredEnvelopeVersion       = 1
	scanDepositOutputs               = 1
	scanTransferOutputs              = 2
	scanTransferInputs               = 2
	scanBatchOutputs                 = 3
	scanBatchInputs                  = 1
	scanWithdrawInputs               = 1
	scanChangeOutputIndex            = 1
)

type scanEvent struct {
	height   int64
	sequence uint64
}

var (
	scanFirstEvent  = scanEvent{height: scanFirstHeight, sequence: scanFirstSequence}
	scanSecondEvent = scanEvent{height: scanFirstHeight + 1, sequence: scanFirstSequence + 1}
	scanEventTypes  = []string{privacytypes.EventTypeDeposit, privacytypes.EventTypeShieldedTransfer, privacytypes.EventTypeBatchTransferV1}
)

type scanPage struct {
	request  *privacytypes.QueryPrivacyScanRequest
	response *privacytypes.QueryPrivacyScanResponse
}

type scanPageBuilder struct {
	reference      referenceFixtureModel
	auditKeyID     string
	auditPoint     []byte
	compressedView []byte
}

func newScanPageBuilder(t *testing.T) scanPageBuilder {
	t.Helper()
	reference := loadReference(t)
	keys := deriveWalletKeys(t, reference)
	point := append(keys.viewX.FillBytes(make([]byte, auditfield.FieldSize)), keys.viewY.FillBytes(make([]byte, auditfield.FieldSize))...)
	key, err := auditfield.NewAuditKeyFromPoint64(point)
	if err != nil {
		t.Fatalf("audit key from view point: %v", err)
	}
	compressed := keys.viewPub.Bytes()
	return scanPageBuilder{reference: reference, auditKeyID: hex.EncodeToString(key.IDBytes()), auditPoint: point, compressedView: compressed[:]}
}

func scanField(value uint64) []byte {
	return new(big.Int).SetUint64(value).FillBytes(make([]byte, auditfield.FieldSize))
}

func scanFields(count int) [][]byte {
	fields := make([][]byte, count)
	for index := range fields {
		fields[index] = scanField(uint64(index + 1))
	}
	return fields
}

func (b scanPageBuilder) summary(event scanEvent, eventType string, inputs, outputs int) *privacytypes.PrivacyScanSummaryV2 {
	return &privacytypes.PrivacyScanSummaryV2{
		GlobalSequence: event.sequence, Height: event.height, TxHash: scanField(event.sequence), EventType: eventType,
		Nullifiers: scanFields(inputs), OutputCount: uint32(outputs),
		CircuitSetId: auditfield.CircuitSetID, PayloadVersion: privacytypes.FixedPayloadVersionV1, ScanSchemaVersion: privacytypes.PrivacyScanSchemaVersionV2,
		AuditKeyId: b.auditKeyID, AuditKeyEpoch: scanAuditEpoch, AuditTargetPubkey: b.auditPoint, EffectId: scanField(event.sequence),
	}
}

func (b scanPageBuilder) output(t *testing.T, summary *privacytypes.PrivacyScanSummaryV2, index uint32) *privacytypes.PrivacyScanOutputV2 {
	t.Helper()
	return &privacytypes.PrivacyScanOutputV2{
		GlobalSequence: summary.GlobalSequence, Height: summary.Height, OutputIndex: index, EffectId: summary.EffectId,
		Commitment: decodeHex(t, "commitment_hex", b.reference.Notes[index].CommitmentHex), LeafIndex: uint64(index), LeafIndexFound: true,
		CircuitSetId: summary.CircuitSetId, PayloadVersion: summary.PayloadVersion, ScanSchemaVersion: summary.ScanSchemaVersion,
		AuditKeyId: summary.AuditKeyId, AuditKeyEpoch: summary.AuditKeyEpoch, AuditTargetPubkey: summary.AuditTargetPubkey,
		TxHash: summary.TxHash, EventType: summary.EventType,
	}
}

func (b scanPageBuilder) depositOutput(t *testing.T, summary *privacytypes.PrivacyScanSummaryV2) *privacytypes.PrivacyScanOutputV2 {
	t.Helper()
	output := b.output(t, summary, 0)
	output.EncryptedNote = decodeHex(t, "deposit_envelope_hex", b.reference.Notes[0].DepositEnvelopeHex)
	return output
}

func (b scanPageBuilder) directOutput(t *testing.T, summary *privacytypes.PrivacyScanSummaryV2, index uint32) *privacytypes.PrivacyScanOutputV2 {
	t.Helper()
	output := b.output(t, summary, index)
	output.Ciphertext = decodeHex(t, "transfer_envelope_hex", b.reference.Notes[index].TransferEnvelopeHex)
	output.ViewTag = decodeHex(t, "view_tag_hex", b.reference.Notes[index].ViewTagHex)
	return output
}

func (b scanPageBuilder) recoveryOutput(t *testing.T, summary *privacytypes.PrivacyScanSummaryV2, index uint32) *privacytypes.PrivacyScanOutputV2 {
	t.Helper()
	output := b.directOutput(t, summary, index)
	output.UserDisclosureMode = privacytypes.UserDisclosureMode_USER_DISCLOSURE_MODE_NONE.String()
	output.FullDisclosureDigest = scanField(scanFullDigest)
	return output
}

func (b scanPageBuilder) publicDisclosure(t *testing.T, output *privacytypes.PrivacyScanOutputV2) {
	t.Helper()
	note := b.reference.Notes[output.OutputIndex]
	zero := new(big.Int)
	plaintext := &privacytypes.DisclosurePlaintextV1{
		Plane: privacytypes.DisclosurePlaneUserV1, OutputIndex: output.OutputIndex,
		Policy: privacytypes.TransferPrivacyPolicyDiscloseAmount, DisclosedFieldBitmap: privacytypes.TransferPrivacyPolicyDiscloseAmount,
		Commitment: new(big.Int).SetBytes(output.Commitment), Amount: decimal(t, note.Amount),
		AssetID:         new(big.Int).SetBytes(decodeHex(t, "asset_id_hex", b.reference.AssetIDHex)),
		SenderSpendKeyX: zero, SenderSpendKeyY: zero, SenderViewKeyX: zero, SenderViewKeyY: zero,
		RecipientSpendKeyX: zero, RecipientSpendKeyY: zero, RecipientViewKeyX: zero, RecipientViewKeyY: zero,
		DisclosureBlinding: big.NewInt(referenceDisclosureBlinding),
	}
	encoded, err := privacytypes.MarshalDisclosurePlaintextV1(plaintext)
	if err != nil {
		t.Fatalf("marshal public disclosure: %v", err)
	}
	output.UserPrivacyPolicy = plaintext.Policy
	output.UserDisclosureMode = privacytypes.UserDisclosureMode_USER_DISCLOSURE_MODE_PUBLIC.String()
	output.UserDisclosurePayload = encoded
	output.UserDisclosureDigest = publicDisclosureDigest(t, output.EventType, plaintext)
}

func publicDisclosureDigest(t *testing.T, eventType string, plaintext *privacytypes.DisclosurePlaintextV1) []byte {
	t.Helper()
	if eventType == privacytypes.EventTypeBatchTransferV1 {
		digest, err := privacytypes.ComputeBatchUserDisclosureDigestV1(privacytypes.BatchUserDisclosureV1Input{
			OutputIndex: plaintext.OutputIndex, Commitment: plaintext.Commitment, Policy: plaintext.Policy, DisclosedFieldBitmap: plaintext.DisclosedFieldBitmap,
			SelectedAmount: plaintext.Amount, AssetID: plaintext.AssetID, SelectedFromSpendKeyX: plaintext.SenderSpendKeyX, SelectedFromSpendKeyY: plaintext.SenderSpendKeyY,
			SelectedFromViewKeyX: plaintext.SenderViewKeyX, SelectedFromViewKeyY: plaintext.SenderViewKeyY, SelectedToSpendKeyX: plaintext.RecipientSpendKeyX,
			SelectedToSpendKeyY: plaintext.RecipientSpendKeyY, SelectedToViewKeyX: plaintext.RecipientViewKeyX, SelectedToViewKeyY: plaintext.RecipientViewKeyY,
			UserDisclosureBlinding: plaintext.DisclosureBlinding,
		})
		if err != nil {
			t.Fatalf("batch user disclosure digest: %v", err)
		}
		return digest.FillBytes(make([]byte, auditfield.FieldSize))
	}
	digest, err := privacytypes.ComputeTransferDisclosureDigestBytes(plaintext.Policy, plaintext.OutputIndex, plaintext.Commitment.FillBytes(make([]byte, auditfield.FieldSize)),
		plaintext.Amount, plaintext.AssetID, plaintext.SenderSpendKeyX, plaintext.SenderSpendKeyY, plaintext.SenderViewKeyX, plaintext.SenderViewKeyY,
		plaintext.RecipientSpendKeyX, plaintext.RecipientSpendKeyY, plaintext.RecipientViewKeyX, plaintext.RecipientViewKeyY, plaintext.DisclosureBlinding)
	if err != nil {
		t.Fatalf("transfer user disclosure digest: %v", err)
	}
	return digest
}

func placeholderEnvelope(t *testing.T, kind privacytypes.EncryptedEnvelopeKindV1) []byte {
	t.Helper()
	size, err := privacytypes.EncryptedEnvelopeV1Size(kind)
	if err != nil {
		t.Fatalf("envelope kind %d size: %v", kind, err)
	}
	return wrapEnvelope(t, kind, make([]byte, size-privacytypes.EncryptedEnvelopeV1HeaderSize))
}

func scanRequest(eventTypes []string) *privacytypes.QueryPrivacyScanRequest {
	return &privacytypes.QueryPrivacyScanRequest{OutputLimit: scanPageLimit, EventLimit: scanPageLimit, EventTypes: eventTypes}
}

func outputCursorOf(output *privacytypes.PrivacyScanOutputV2) *privacytypes.PrivacyScanCursorV1 {
	return &privacytypes.PrivacyScanCursorV1{Height: output.Height, GlobalSequence: output.GlobalSequence, OutputIndex: output.OutputIndex}
}

func eventCursor(event scanEvent) *privacytypes.PrivacyScanCursorV1 {
	return &privacytypes.PrivacyScanCursorV1{Height: event.height, GlobalSequence: event.sequence}
}

func newScanPage(eventTypes []string, summaries []*privacytypes.PrivacyScanSummaryV2, outputs []*privacytypes.PrivacyScanOutputV2) scanPage {
	response := &privacytypes.QueryPrivacyScanResponse{
		Summaries: summaries, Outputs: outputs, NextCursor: &privacytypes.PrivacyScanCursorV1{}, ScanSchemaVersion: privacytypes.PrivacyScanSchemaVersionV2,
	}
	if len(summaries) > 0 {
		response.ScannedEventCount = scanEventsPerPage
	}
	if len(outputs) > 0 {
		response.NextCursor = outputCursorOf(outputs[len(outputs)-1])
	}
	return scanPage{request: scanRequest(eventTypes), response: response}
}

func (p scanPage) with(mutate func(request *privacytypes.QueryPrivacyScanRequest, response *privacytypes.QueryPrivacyScanResponse)) scanPage {
	clone := scanPage{
		request:  proto.Clone(p.request).(*privacytypes.QueryPrivacyScanRequest),
		response: proto.Clone(p.response).(*privacytypes.QueryPrivacyScanResponse),
	}
	mutate(clone.request, clone.response)
	return clone
}

type namedScanPage struct {
	name string
	page scanPage
}

func (b scanPageBuilder) acceptedPages(t *testing.T) (map[string]scanPage, []namedScanPage) {
	t.Helper()
	deposit := b.summary(scanFirstEvent, privacytypes.EventTypeDeposit, 0, scanDepositOutputs)
	transfer := b.summary(scanFirstEvent, privacytypes.EventTypeShieldedTransfer, scanTransferInputs, scanTransferOutputs)
	batch := b.summary(scanFirstEvent, privacytypes.EventTypeBatchTransferV1, scanBatchInputs, scanBatchOutputs)
	single := b.summary(scanFirstEvent, privacytypes.EventTypeBatchTransferV1, scanBatchInputs, scanDepositOutputs)
	firstWithdraw := b.summary(scanFirstEvent, privacytypes.EventTypeWithdraw, scanWithdrawInputs, 0)
	secondWithdraw := b.summary(scanSecondEvent, privacytypes.EventTypeWithdraw, scanWithdrawInputs, 0)
	transferOutputs := []*privacytypes.PrivacyScanOutputV2{b.recoveryOutput(t, transfer, 0), b.directOutput(t, transfer, scanChangeOutputIndex)}
	batchOutputs := make([]*privacytypes.PrivacyScanOutputV2, scanBatchOutputs)
	for index := range batchOutputs {
		batchOutputs[index] = b.recoveryOutput(t, batch, uint32(index))
	}
	singleOutput := b.recoveryOutput(t, single, 0)
	singleBatch := newScanPage(scanEventTypes, []*privacytypes.PrivacyScanSummaryV2{single}, []*privacytypes.PrivacyScanOutputV2{singleOutput})

	pages := []namedScanPage{
		{"deposit", newScanPage(scanEventTypes, []*privacytypes.PrivacyScanSummaryV2{deposit}, []*privacytypes.PrivacyScanOutputV2{b.depositOutput(t, deposit)})},
		{"transfer", newScanPage(scanEventTypes, []*privacytypes.PrivacyScanSummaryV2{transfer}, transferOutputs)},
		{"batch", newScanPage(scanEventTypes, []*privacytypes.PrivacyScanSummaryV2{batch}, batchOutputs)},
		{"transfer_first_page", newScanPage(scanEventTypes, []*privacytypes.PrivacyScanSummaryV2{transfer}, transferOutputs[:1]).with(func(_ *privacytypes.QueryPrivacyScanRequest, r *privacytypes.QueryPrivacyScanResponse) {
			r.HasMore = true
		})},
		{"transfer_second_page", newScanPage(scanEventTypes, []*privacytypes.PrivacyScanSummaryV2{transfer}, transferOutputs[scanChangeOutputIndex:]).with(func(q *privacytypes.QueryPrivacyScanRequest, _ *privacytypes.QueryPrivacyScanResponse) {
			q.After = outputCursorOf(transferOutputs[0])
		})},
		{"empty", newScanPage(scanEventTypes, nil, nil)},
		{"filtered_empty_advance", newScanPage(scanEventTypes, nil, nil).with(func(_ *privacytypes.QueryPrivacyScanRequest, r *privacytypes.QueryPrivacyScanResponse) {
			r.NextCursor, r.HasMore = eventCursor(scanFirstEvent), true
		})},
		{"withdraw_boundary", newScanPage(nil, []*privacytypes.PrivacyScanSummaryV2{firstWithdraw}, nil).with(func(_ *privacytypes.QueryPrivacyScanRequest, r *privacytypes.QueryPrivacyScanResponse) {
			r.NextCursor = eventCursor(scanFirstEvent)
		})},
		{"deposit_then_withdraw", newScanPage(nil, []*privacytypes.PrivacyScanSummaryV2{deposit, secondWithdraw}, []*privacytypes.PrivacyScanOutputV2{b.depositOutput(t, deposit)}).with(func(_ *privacytypes.QueryPrivacyScanRequest, r *privacytypes.QueryPrivacyScanResponse) {
			r.NextCursor = eventCursor(scanSecondEvent)
		})},
		{"public_transfer", newScanPage(scanEventTypes, []*privacytypes.PrivacyScanSummaryV2{transfer}, transferOutputs).with(func(_ *privacytypes.QueryPrivacyScanRequest, r *privacytypes.QueryPrivacyScanResponse) {
			b.publicDisclosure(t, r.Outputs[0])
		})},
		{"public_batch", singleBatch.with(func(_ *privacytypes.QueryPrivacyScanRequest, r *privacytypes.QueryPrivacyScanResponse) {
			b.publicDisclosure(t, r.Outputs[0])
		})},
		{"recipient_encrypted", singleBatch.with(func(_ *privacytypes.QueryPrivacyScanRequest, r *privacytypes.QueryPrivacyScanResponse) {
			output := r.Outputs[0]
			output.UserPrivacyPolicy = privacytypes.TransferPrivacyPolicyDiscloseAmount
			output.UserDisclosureMode = privacytypes.UserDisclosureMode_USER_DISCLOSURE_MODE_RECIPIENT_ENCRYPTED.String()
			output.UserDisclosureDigest = scanField(scanEncryptedDigest)
			output.UserDisclosureTargetPubkey = b.compressedView
			output.UserDisclosurePayload = placeholderEnvelope(t, privacytypes.EnvelopeUserDisclosureV1)
		})},
		{"legacy_circuit_with_v2_payload", singleBatch.with(func(_ *privacytypes.QueryPrivacyScanRequest, r *privacytypes.QueryPrivacyScanResponse) {
			r.Summaries[0].CircuitSetId, r.Summaries[0].AuditKeyId, r.Summaries[0].AuditTargetPubkey = privacytypes.ActiveCircuitSetID, scanLegacyAuditKeyID, b.compressedView
			output := r.Outputs[0]
			output.CircuitSetId, output.AuditKeyId, output.AuditTargetPubkey = privacytypes.ActiveCircuitSetID, scanLegacyAuditKeyID, b.compressedView
			output.AuditDisclosurePayload = placeholderEnvelope(t, privacytypes.EnvelopeAuditDisclosureV1)
		})},
	}
	byName := make(map[string]scanPage, len(pages))
	for _, item := range pages {
		byName[item.name] = item.page
	}
	byName["single_batch"] = singleBatch
	return byName, pages
}

type scanMutation struct {
	name   string
	base   string
	mutate func(request *privacytypes.QueryPrivacyScanRequest, response *privacytypes.QueryPrivacyScanResponse)
}

type scanResponse = privacytypes.QueryPrivacyScanResponse
type scanQuery = privacytypes.QueryPrivacyScanRequest

func scanMutations(b scanPageBuilder, t *testing.T) []scanMutation {
	malformed := []byte{scanMalformedValue}
	return []scanMutation{
		{"schema", "deposit", func(_ *scanQuery, r *scanResponse) { r.ScanSchemaVersion = scanRetiredSchema }},
		{"missing_cursor", "deposit", func(_ *scanQuery, r *scanResponse) { r.NextCursor = nil }},
		{"cursor_before_output", "deposit", func(_ *scanQuery, r *scanResponse) { r.NextCursor = &privacytypes.PrivacyScanCursorV1{} }},
		{"has_more_without_progress", "empty", func(_ *scanQuery, r *scanResponse) { r.HasMore = true }},
		{"missing_summary", "deposit", func(_ *scanQuery, r *scanResponse) { r.Summaries = nil }},
		{"duplicate_summary", "deposit", func(_ *scanQuery, r *scanResponse) { r.Summaries = append(r.Summaries, r.Summaries[0]) }},
		{"duplicate_output", "deposit", func(_ *scanQuery, r *scanResponse) { r.Outputs = append(r.Outputs, r.Outputs[0]) }},
		{"new_event_index_one", "transfer", func(_ *scanQuery, r *scanResponse) { r.Outputs = r.Outputs[scanChangeOutputIndex:] }},
		{"output_gap", "batch", func(_ *scanQuery, r *scanResponse) { r.Outputs = append(r.Outputs[:1], r.Outputs[2:]...) }},
		{"cursor_skips_incomplete_event", "transfer_first_page", func(_ *scanQuery, r *scanResponse) {
			r.Summaries = append(r.Summaries, b.summary(scanSecondEvent, privacytypes.EventTypeWithdraw, scanWithdrawInputs, 0))
			r.NextCursor = eventCursor(scanSecondEvent)
		}},
		{"summary_version", "deposit", func(_ *scanQuery, r *scanResponse) { r.Summaries[0].PayloadVersion = scanRetiredPayload }},
		{"summary_key_id", "deposit", func(_ *scanQuery, r *scanResponse) { r.Summaries[0].AuditKeyId = scanMalformedKeyID }},
		{"summary_key_epoch", "deposit", func(_ *scanQuery, r *scanResponse) { r.Summaries[0].AuditKeyEpoch = 0 }},
		{"summary_audit_point", "deposit", func(_ *scanQuery, r *scanResponse) {
			r.Summaries[0].AuditTargetPubkey = make([]byte, auditfield.PointSize)
		}},
		{"summary_counts", "deposit", func(_ *scanQuery, r *scanResponse) { r.Summaries[0].OutputCount++ }},
		{"summary_nullifiers", "transfer", func(_ *scanQuery, r *scanResponse) { r.Summaries[0].Nullifiers[1] = r.Summaries[0].Nullifiers[0] }},
		{"tx_identity", "deposit", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].TxHash = scanField(scanForeignIdentity) }},
		{"effect_identity", "deposit", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].EffectId = scanField(scanForeignIdentity) }},
		{"output_version", "deposit", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].PayloadVersion = scanRetiredPayload }},
		{"output_audit_identity", "deposit", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].AuditKeyEpoch = scanForeignIdentity }},
		{"leaf_absent", "deposit", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].LeafIndexFound = false }},
		{"commitment_zero", "deposit", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].Commitment = make([]byte, auditfield.FieldSize) }},
		{"commitment_noncanonical", "deposit", func(_ *scanQuery, r *scanResponse) {
			r.Outputs[0].Commitment = fr.Modulus().FillBytes(make([]byte, auditfield.FieldSize))
		}},
		{"deposit_ciphertext_sentinel", "deposit", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].Ciphertext = malformed }},
		{"deposit_envelope_truncated", "deposit", func(_ *scanQuery, r *scanResponse) {
			r.Outputs[0].EncryptedNote = r.Outputs[0].EncryptedNote[:len(r.Outputs[0].EncryptedNote)-1]
		}},
		{"deposit_envelope_version", "deposit", func(_ *scanQuery, r *scanResponse) {
			binary.BigEndian.PutUint16(r.Outputs[0].EncryptedNote[scanEnvelopeVersionOffset:], scanRetiredEnvelopeVersion)
		}},
		{"view_tag_length", "transfer", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].ViewTag = malformed }},
		{"change_disclosure", "transfer", func(_ *scanQuery, r *scanResponse) {
			r.Outputs[scanChangeOutputIndex].FullDisclosureDigest = scanField(scanFullDigest)
		}},
		{"legacy_audit_ciphertext", "single_batch", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].AuditDisclosurePayload = malformed }},
		{"full_digest_zero", "single_batch", func(_ *scanQuery, r *scanResponse) {
			r.Outputs[0].FullDisclosureDigest = make([]byte, auditfield.FieldSize)
		}},
		{"privacy_policy", "single_batch", func(_ *scanQuery, r *scanResponse) {
			r.Outputs[0].UserPrivacyPolicy = privacytypes.TransferPrivacyPolicyDiscloseAmountToFrom + 1
		}},
		{"all_private_payload", "single_batch", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].UserDisclosurePayload = malformed }},
		{"public_digest_mismatch", "public_transfer", func(_ *scanQuery, r *scanResponse) { r.Outputs[0].UserDisclosureDigest = scanField(scanMalformedValue) }},
		{"public_metadata_mismatch", "public_batch", func(_ *scanQuery, r *scanResponse) {
			plaintext, err := privacytypes.UnmarshalDisclosurePlaintextV1(r.Outputs[0].UserDisclosurePayload)
			if err != nil {
				t.Fatalf("decode public disclosure: %v", err)
			}
			plaintext.OutputIndex++
			encoded, err := privacytypes.MarshalDisclosurePlaintextV1(plaintext)
			if err != nil {
				t.Fatalf("encode public disclosure: %v", err)
			}
			r.Outputs[0].UserDisclosurePayload = encoded
		}},
		{"encrypted_target", "recipient_encrypted", func(_ *scanQuery, r *scanResponse) {
			r.Outputs[0].UserDisclosureTargetPubkey = make([]byte, auditfield.FieldSize)
		}},
		{"output_limit", "transfer", func(q *scanQuery, r *scanResponse) { q.OutputLimit = uint32(len(r.Outputs) - 1) }},
		{"event_limit", "deposit", func(q *scanQuery, r *scanResponse) { r.ScannedEventCount = q.EventLimit + 1 }},
		{"unfiltered_cursor_skips_outputs", "deposit", func(q *scanQuery, r *scanResponse) {
			q.EventTypes, r.Outputs, r.NextCursor = nil, nil, eventCursor(scanFirstEvent)
		}},
	}
}

func protoJSON(t *testing.T, message proto.Message) json.RawMessage {
	t.Helper()
	encoded, err := (&jsonpb.Marshaler{OrigName: true, EmitDefaults: true}).MarshalToString(message)
	if err != nil {
		t.Fatalf("encode %T as protobuf JSON: %v", message, err)
	}
	return json.RawMessage(encoded)
}

func scanPageVector(t *testing.T, name string, page scanPage) scanPageCase {
	t.Helper()
	vector := scanPageCase{Name: name, Request: protoJSON(t, page.request), Response: protoJSON(t, page.response), Accepted: true}
	if err := provider.ValidatePrivacyScanPage(page.request, page.response); err != nil {
		vector.Accepted, vector.Error = false, err.Error()
	}
	return vector
}

func generateScanPages(t *testing.T) any {
	t.Helper()
	builder := newScanPageBuilder(t)
	byName, accepted := builder.acceptedPages(t)
	fixture := scanPagesFixtureModel{Source: pinnedSource(t)}
	for _, item := range accepted {
		fixture.Cases = append(fixture.Cases, scanPageVector(t, item.name, item.page))
	}
	for _, mutation := range scanMutations(builder, t) {
		fixture.Cases = append(fixture.Cases, scanPageVector(t, mutation.name, byName[mutation.base].with(mutation.mutate)))
	}
	return fixture
}

func TestScanPagesRegenerateFromGo(t *testing.T) {
	regenerateDeterministicFixture(t, path.Join(v061FixtureDir, scanPagesFixture), scanPagesWriteEnv, generateScanPages)
}
