package conformance

import (
	"encoding/hex"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/scan"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
)

const tagOnlyFastMode = true

func TestReferenceScanProcessingRecoversNote(t *testing.T) {
	fixture := loadReference(t)
	keys := deriveWalletKeys(t, fixture)
	for _, vector := range fixture.Notes {
		commitment := decodeHex(t, "commitment_hex", vector.CommitmentHex)
		outputs := []struct {
			name   string
			output *privacytypes.PrivacyScanOutputV2
		}{
			{"deposit", &privacytypes.PrivacyScanOutputV2{
				EventType:     privacytypes.EventTypeDeposit,
				Commitment:    commitment,
				EncryptedNote: decodeHex(t, "deposit_envelope_hex", vector.DepositEnvelopeHex),
			}},
			{"transfer", &privacytypes.PrivacyScanOutputV2{
				EventType:   privacytypes.EventTypeShieldedTransfer,
				OutputIndex: transferOutputIndex,
				Commitment:  commitment,
				Ciphertext:  decodeHex(t, "transfer_envelope_hex", vector.TransferEnvelopeHex),
				ViewTag:     decodeHex(t, "view_tag_hex", vector.ViewTagHex),
			}},
		}
		for _, item := range outputs {
			t.Run(vector.Name+"/"+item.name, func(t *testing.T) {
				found, err := scan.ProcessPrivacyScanOutput(item.output, keys.rootSeed, &keys.spend, &keys.view, tagOnlyFastMode)
				if err != nil {
					t.Fatalf("go scan rejected output: %v", err)
				}
				if found.Commitment != vector.CommitmentHex {
					t.Errorf("commitment_hex: fixture %s, go scan %s", vector.CommitmentHex, found.Commitment)
				}
				if found.Nullifier != vector.NullifierHex {
					t.Errorf("nullifier_hex: fixture %s, go scan %s", vector.NullifierHex, found.Nullifier)
				}
				recovered, err := privacytypes.MarshalSecretNotePlaintextV1(&found.Note)
				if err != nil {
					t.Fatalf("marshal recovered note: %v", err)
				}
				if got := hex.EncodeToString(recovered); got != vector.PlaintextHex {
					t.Errorf("plaintext_hex: fixture %s, go scan %s", vector.PlaintextHex, got)
				}
			})
		}
	}
}
