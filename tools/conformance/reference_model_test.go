package conformance

import (
	"math/big"
	"path"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/identity"
	privacycrypto "github.com/DELIGHT-LABS/clairveil/x/privacy/crypto"
	crypto_tedwards "github.com/consensys/gnark-crypto/ecc/bn254/twistededwards"
)

const (
	referenceFixture           = "reference.json"
	decimalBase                = 10
	noteAmountLabel            = "note amount"
	transferOutputIndex uint32 = 0
)

type sourcePin struct {
	Commit     string `json:"commit"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
}

type referenceFixtureModel struct {
	Source          sourcePin         `json:"source"`
	Codec           string            `json:"codec"`
	RootSeedHex     string            `json:"root_seed_hex"`
	AssetIDHex      string            `json:"asset_id_hex"`
	Denom           string            `json:"denom"`
	Notes           []referenceNote   `json:"notes"`
	RejectedAmounts []string          `json:"rejected_amounts"`
	RejectedNotes   []rejectedNoteHex `json:"rejected_notes"`
}

type referenceNote struct {
	Name                   string `json:"name"`
	Amount                 string `json:"amount"`
	Randomness             string `json:"randomness"`
	Memo                   string `json:"memo"`
	PlaintextHex           string `json:"plaintext_hex"`
	DisclosurePlaintextHex string `json:"disclosure_plaintext_hex"`
	CommitmentHex          string `json:"commitment_hex"`
	NullifierHex           string `json:"nullifier_hex"`
	DepositEnvelopeHex     string `json:"deposit_envelope_hex"`
	TransferEnvelopeHex    string `json:"transfer_envelope_hex"`
	ViewTagHex             string `json:"view_tag_hex"`
}

type rejectedNoteHex struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
}

type walletKeys struct {
	rootSeed []byte
	spend    privacycrypto.SecretScalar
	view     privacycrypto.SecretScalar
	spendX   *big.Int
	spendY   *big.Int
	viewX    *big.Int
	viewY    *big.Int
	viewPub  crypto_tedwards.PointAffine
}

func loadReference(t *testing.T) referenceFixtureModel {
	t.Helper()
	var fixture referenceFixtureModel
	readFixture(t, path.Join(v061FixtureDir, referenceFixture), &fixture)
	if len(fixture.Notes) == 0 {
		t.Fatal("reference fixture has no notes")
	}
	return fixture
}

func deriveWalletKeys(t *testing.T, fixture referenceFixtureModel) walletKeys {
	t.Helper()
	rootSeed := decodeHex(t, "root_seed_hex", fixture.RootSeedHex)
	spend, spendPub, _, err := identity.DeriveSpendKeys(rootSeed)
	if err != nil {
		t.Fatalf("derive spend keys: %v", err)
	}
	view, viewPub, _, err := identity.DeriveViewKeys(rootSeed)
	if err != nil {
		t.Fatalf("derive view keys: %v", err)
	}
	return walletKeys{
		rootSeed: rootSeed, spend: spend, view: view,
		spendX: spendPub.X.BigInt(new(big.Int)), spendY: spendPub.Y.BigInt(new(big.Int)),
		viewX: viewPub.X.BigInt(new(big.Int)), viewY: viewPub.Y.BigInt(new(big.Int)), viewPub: *viewPub,
	}
}
