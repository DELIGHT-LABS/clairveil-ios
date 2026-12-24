package conformance

import (
	"encoding/hex"
	"math/big"
	"path"
	"testing"

	privacycrypto "github.com/DELIGHT-LABS/clairveil/x/privacy/crypto"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
)

const (
	referenceWriteEnv            = "CLAIRVEIL_WRITE_REFERENCE"
	referenceSeed                = 5
	referenceRootSeedHex         = "a297395fe08e3ff538cb49711ea24a9394108970cd738d8496bf77a7079b7cec"
	referenceMemo                = "fixture 노트"
	referenceFirstRandomness     = 23
	referenceDisclosureBlinding  = 31
	referenceAmountBits          = 128
	referenceUint64Bits          = 64
	referenceDecimalUnit         = 18
	referenceHundred             = 100
	referenceNegativeAmount      = "-1"
	referenceDomainByte          = 0
	referenceVersionByte         = 17
	referenceReservedByte        = 18
	referenceUnsupportedVersion  = 1
	referenceReservedFlag        = 1
	referenceFlipMask            = 0xff
	referenceMemoPaddingNonzero  = 1
	referenceTrailingByte        = 0
	referenceDisclosureOutputIdx = 0
)

type referenceAmount struct {
	name   string
	amount *big.Int
}

func referenceAmounts() []referenceAmount {
	one := big.NewInt(1)
	uint64Max := new(big.Int).Sub(new(big.Int).Lsh(one, referenceUint64Bits), one)
	return []referenceAmount{
		{"zero", new(big.Int)},
		{"one", one},
		{"uint64_max", uint64Max},
		{"above_uint64", new(big.Int).Add(uint64Max, one)},
		{"hundred_at_18_decimals", new(big.Int).Mul(big.NewInt(referenceHundred), new(big.Int).Exp(big.NewInt(decimalBase), big.NewInt(referenceDecimalUnit), nil))},
		{"uint128_max", new(big.Int).Sub(new(big.Int).Lsh(one, referenceAmountBits), one)},
	}
}

type referenceWallet struct {
	keys walletKeys
}

func newReferenceWallet(t *testing.T) referenceWallet {
	t.Helper()
	return referenceWallet{keys: deriveWalletKeys(t, referenceFixtureModel{RootSeedHex: referenceRootSeedHex})}
}

func (w referenceWallet) note(amount *big.Int, randomness int64) *privacytypes.Note {
	return &privacytypes.Note{
		ReceiverSpendPubKeyX: w.keys.spendX, ReceiverSpendPubKeyY: w.keys.spendY,
		ReceiverViewPubKeyX: w.keys.viewX, ReceiverViewPubKeyY: w.keys.viewY,
		Amount: amount, AssetID: privacytypes.ComputeAssetIDV1(transparentAmountDenom), Randomness: big.NewInt(randomness), Memo: referenceMemo,
	}
}

func (w referenceWallet) disclosure(t *testing.T, note *privacytypes.Note) []byte {
	t.Helper()
	encoded, err := privacytypes.MarshalDisclosurePlaintextV1(&privacytypes.DisclosurePlaintextV1{
		Plane: privacytypes.DisclosurePlaneFullV1, OutputIndex: referenceDisclosureOutputIdx, Policy: privacytypes.DisclosureFullMarkerV1,
		DisclosedFieldBitmap: privacytypes.TransferPrivacyPolicyDiscloseAmountToFrom,
		Commitment:           note.ComputeCommitment(), Amount: note.Amount, AssetID: note.AssetID,
		SenderSpendKeyX: w.keys.spendX, SenderSpendKeyY: w.keys.spendY, SenderViewKeyX: w.keys.viewX, SenderViewKeyY: w.keys.viewY,
		RecipientSpendKeyX: w.keys.spendX, RecipientSpendKeyY: w.keys.spendY, RecipientViewKeyX: w.keys.viewX, RecipientViewKeyY: w.keys.viewY,
		DisclosureBlinding: big.NewInt(referenceDisclosureBlinding),
	})
	if err != nil {
		t.Fatalf("marshal disclosure plaintext: %v", err)
	}
	return encoded
}

func (w referenceWallet) depositEnvelope(t *testing.T, plaintext []byte) []byte {
	t.Helper()
	cipher, err := privacycrypto.Encrypt(plaintext, w.keys.rootSeed)
	if err != nil {
		t.Fatalf("encrypt deposit note: %v", err)
	}
	return wrapEnvelope(t, privacytypes.EnvelopeDepositNoteV1, cipher)
}

func (w referenceWallet) transferEnvelope(t *testing.T, plaintext []byte, commitment []byte, outputIndex uint32) ([]byte, []byte) {
	t.Helper()
	cipher, tag, err := privacycrypto.AsymEncryptWithViewTag(plaintext, w.keys.viewPub, commitment, outputIndex)
	if err != nil {
		t.Fatalf("encrypt transfer note: %v", err)
	}
	return wrapEnvelope(t, privacytypes.EnvelopeTransferNoteV1, cipher), tag
}

func wrapEnvelope(t *testing.T, kind privacytypes.EncryptedEnvelopeKindV1, cipher []byte) []byte {
	t.Helper()
	wrapped, err := privacytypes.WrapEncryptedEnvelopeV1(kind, cipher)
	if err != nil {
		t.Fatalf("wrap envelope kind %d: %v", kind, err)
	}
	return wrapped
}

func marshalNote(t *testing.T, note *privacytypes.Note) []byte {
	t.Helper()
	encoded, err := privacytypes.MarshalNotePlaintextV1(note)
	if err != nil {
		t.Fatalf("marshal note plaintext: %v", err)
	}
	return encoded
}

func referenceRejectedNotes(plaintext []byte) []rejectedNoteHex {
	mutated := func(mutate func([]byte) []byte) string {
		return hex.EncodeToString(mutate(append([]byte(nil), plaintext...)))
	}
	return []rejectedNoteHex{
		{"trailing_byte", mutated(func(b []byte) []byte { return append(b, referenceTrailingByte) })},
		{"reserved_flag", mutated(func(b []byte) []byte { b[referenceReservedByte] = referenceReservedFlag; return b })},
		{"unsupported_version", mutated(func(b []byte) []byte { b[referenceVersionByte] = referenceUnsupportedVersion; return b })},
		{"wrong_domain", mutated(func(b []byte) []byte { b[referenceDomainByte] ^= referenceFlipMask; return b })},
		{"nonzero_memo_padding", mutated(func(b []byte) []byte { b[len(b)-1] = referenceMemoPaddingNonzero; return b })},
	}
}

func generateReference(t *testing.T) any {
	t.Helper()
	wallet := newReferenceWallet(t)
	fixture := referenceFixtureModel{
		Source:      pinnedSource(t),
		Codec:       privacytypes.FixedPayloadVersionV1,
		RootSeedHex: referenceRootSeedHex,
		AssetIDHex:  fieldHex(privacytypes.ComputeAssetIDV1(transparentAmountDenom)),
		Denom:       transparentAmountDenom,
	}
	var zeroPlaintext []byte
	for index, item := range referenceAmounts() {
		note := wallet.note(item.amount, referenceFirstRandomness+int64(index))
		plaintext := marshalNote(t, note)
		if zeroPlaintext == nil {
			zeroPlaintext = plaintext
		}
		commitment := note.ComputeCommitment().FillBytes(make([]byte, auditfield.FieldSize))
		transfer, tag := wallet.transferEnvelope(t, plaintext, commitment, transferOutputIndex)
		fixture.Notes = append(fixture.Notes, referenceNote{
			Name: item.name, Amount: item.amount.String(), Randomness: note.Randomness.String(), Memo: note.Memo,
			PlaintextHex: hex.EncodeToString(plaintext), DisclosurePlaintextHex: hex.EncodeToString(wallet.disclosure(t, note)),
			CommitmentHex: hex.EncodeToString(commitment), NullifierHex: fieldHex(note.ComputeNullifier()),
			DepositEnvelopeHex: hex.EncodeToString(wallet.depositEnvelope(t, plaintext)), TransferEnvelopeHex: hex.EncodeToString(transfer),
			ViewTagHex: hex.EncodeToString(tag),
		})
	}
	tooLarge := new(big.Int).Lsh(big.NewInt(1), referenceAmountBits)
	fixture.RejectedAmounts = []string{referenceNegativeAmount, tooLarge.String()}
	fixture.RejectedNotes = referenceRejectedNotes(zeroPlaintext)
	return fixture
}

func TestReferenceRegenerateFromGo(t *testing.T) {
	regenerateFixture(t, path.Join(v061FixtureDir, referenceFixture), referenceWriteEnv, referenceSeed, generateReference)
}
