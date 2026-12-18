package conformance

import (
	"testing"

	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
)

func TestReferenceRejectedAmounts(t *testing.T) {
	for _, value := range loadReference(t).RejectedAmounts {
		t.Run(value, func(t *testing.T) {
			if _, err := privacytypes.ParseCanonicalShieldedAmount(noteAmountLabel, value); err == nil {
				t.Errorf("go accepted amount %s", value)
			}
		})
	}
}

func TestReferenceRejectedNotes(t *testing.T) {
	for _, vector := range loadReference(t).RejectedNotes {
		t.Run(vector.Name, func(t *testing.T) {
			if _, err := privacytypes.UnmarshalNotePlaintextV1(decodeHex(t, vector.Name, vector.Hex)); err == nil {
				t.Errorf("go accepted rejected note %s", vector.Name)
			}
		})
	}
}
