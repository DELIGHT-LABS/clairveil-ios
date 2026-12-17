package conformance

import (
	"bytes"
	"os"
	"testing"

	privacycrypto "github.com/DELIGHT-LABS/clairveil/x/privacy/crypto"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
)

const swiftEnvelopesExport = "CLAIRVEIL_SWIFT_ENVELOPES"

type swiftEnvelopeVectors struct {
	OutputIndex uint32                `json:"output_index"`
	Notes       []swiftEnvelopeVector `json:"notes"`
}

type swiftEnvelopeVector struct {
	Name                string `json:"name"`
	DepositEnvelopeHex  string `json:"deposit_envelope_hex"`
	TransferEnvelopeHex string `json:"transfer_envelope_hex"`
	ViewTagHex          string `json:"view_tag_hex"`
}

func loadSwiftEnvelopes(t *testing.T) swiftEnvelopeVectors {
	t.Helper()
	location := os.Getenv(swiftEnvelopesExport)
	if location == "" {
		t.Skipf("%s names the Swift-generated envelope export; the swift job in .github/workflows/ci.yml sets it", swiftEnvelopesExport)
	}
	var fixture swiftEnvelopeVectors
	readFixtureFile(t, location, swiftEnvelopesExport, &fixture)
	return fixture
}

func TestSwiftEnvelopesDecryptInGo(t *testing.T) {
	reference := loadReference(t)
	keys := deriveWalletKeys(t, reference)
	fixture := loadSwiftEnvelopes(t)
	if len(fixture.Notes) != len(reference.Notes) {
		t.Fatalf("notes: %d swift envelopes for %d reference notes", len(fixture.Notes), len(reference.Notes))
	}
	for index, vector := range fixture.Notes {
		note := reference.Notes[index]
		t.Run(vector.Name, func(t *testing.T) {
			if vector.Name != note.Name {
				t.Fatalf("name: swift %q, reference %q", vector.Name, note.Name)
			}
			if vector.DepositEnvelopeHex == note.DepositEnvelopeHex || vector.TransferEnvelopeHex == note.TransferEnvelopeHex {
				t.Fatal("swift envelopes repeat the Go reference envelopes")
			}
			plaintext := decodeHex(t, "plaintext_hex", note.PlaintextHex)
			deposit, err := privacytypes.UnwrapEncryptedEnvelopeV1(decodeHex(t, "deposit_envelope_hex", vector.DepositEnvelopeHex), privacytypes.EnvelopeDepositNoteV1)
			if err != nil {
				t.Fatalf("unwrap swift deposit envelope: %v", err)
			}
			depositPlain, err := privacycrypto.Decrypt(deposit, keys.rootSeed)
			if err != nil {
				t.Fatalf("decrypt swift deposit envelope: %v", err)
			}
			if !bytes.Equal(depositPlain, plaintext) {
				t.Errorf("swift deposit envelope decrypts to %x", depositPlain)
			}
			transfer, err := privacytypes.UnwrapEncryptedEnvelopeV1(decodeHex(t, "transfer_envelope_hex", vector.TransferEnvelopeHex), privacytypes.EnvelopeTransferNoteV1)
			if err != nil {
				t.Fatalf("unwrap swift transfer envelope: %v", err)
			}
			transferPlain, err := privacycrypto.AsymDecryptWithViewTag(transfer, keys.view,
				decodeHex(t, "commitment_hex", note.CommitmentHex), fixture.OutputIndex, decodeHex(t, "view_tag_hex", vector.ViewTagHex))
			if err != nil {
				t.Fatalf("decrypt swift transfer envelope with view tag: %v", err)
			}
			if !bytes.Equal(transferPlain, plaintext) {
				t.Errorf("swift transfer envelope decrypts to %x", transferPlain)
			}
		})
	}
}
