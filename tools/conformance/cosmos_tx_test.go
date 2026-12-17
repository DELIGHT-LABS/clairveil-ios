package conformance

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"strings"
	"testing"

	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	signingtypes "github.com/cosmos/cosmos-sdk/types/tx/signing"
)

const (
	cosmosTxFixtureRoot   = "../../Tests/ClairveilCosmosTests/Fixtures"
	cosmosTxFixture       = "cosmos_tx_v2.json"
	cosmosTxWriteEnv      = "CLAIRVEIL_WRITE_COSMOS_TX"
	cosmosTxChainID       = "clairveil-vector-1"
	cosmosTxAccountNumber = 7
	cosmosTxSequence      = 3
	cosmosTxFeeDenom      = "uclair"
	cosmosTxFeeAmount     = 1
	cosmosTxGasLimit      = 300000
	cosmosTxNoMemo        = ""
	cosmosTxPrivateKeyHex = "0101010101010101010101010101010101010101010101010101010101010101"
	cosmosTxAccountPrefix = "clair"
)

type cosmosTxFixtureModel struct {
	Source        sourcePin      `json:"source"`
	ChainID       string         `json:"chain_id"`
	AccountNumber uint64         `json:"account_number"`
	Sequence      uint64         `json:"sequence"`
	FeeDenom      string         `json:"fee_denom"`
	FeeAmount     string         `json:"fee_amount"`
	GasLimit      uint64         `json:"gas_limit"`
	PrivateKeyHex string         `json:"private_key_hex"`
	PublicKeyHex  string         `json:"public_key_hex"`
	AccountPrefix string         `json:"account_prefix"`
	AccountAddr   string         `json:"account_address"`
	Cases         []cosmosTxCase `json:"cases"`
}

type cosmosTxCase struct {
	Name         string `json:"name"`
	TypeURL      string `json:"type_url"`
	MessageHex   string `json:"message_hex"`
	Memo         string `json:"memo"`
	BodyHex      string `json:"body_hex"`
	AuthInfoHex  string `json:"auth_info_hex"`
	SignDocHex   string `json:"sign_doc_hex"`
	SignatureHex string `json:"signature_hex"`
	TxRawHex     string `json:"tx_raw_hex"`
	TxHash       string `json:"tx_hash"`
}

func TestCosmosTransactionsRegenerateFromGo(t *testing.T) {
	regenerateFixtureIn(t, cosmosTxFixtureRoot, cosmosTxFixture, cosmosTxWriteEnv, generateCosmosTransactions)
}

func generateCosmosTransactions(t *testing.T) any {
	t.Helper()
	var messages privacyMessagesFixtureModel
	readFixture(t, path.Join(v061FixtureDir, privacyMessagesFixture), &messages)
	key := &secp256k1.PrivKey{Key: decodeHex(t, "private key", cosmosTxPrivateKeyHex)}
	publicKey, err := codectypes.NewAnyWithValue(key.PubKey())
	if err != nil {
		t.Fatalf("public key any: %v", err)
	}
	fee := sdk.NewCoins(sdk.NewInt64Coin(cosmosTxFeeDenom, cosmosTxFeeAmount))
	authInfo, err := (&txtypes.AuthInfo{
		SignerInfos: []*txtypes.SignerInfo{{
			PublicKey: publicKey,
			ModeInfo:  &txtypes.ModeInfo{Sum: &txtypes.ModeInfo_Single_{Single: &txtypes.ModeInfo_Single{Mode: signingtypes.SignMode_SIGN_MODE_DIRECT}}},
			Sequence:  cosmosTxSequence,
		}},
		Fee: &txtypes.Fee{Amount: fee, GasLimit: cosmosTxGasLimit},
	}).Marshal()
	if err != nil {
		t.Fatalf("marshal auth info: %v", err)
	}
	accountAddress, err := sdk.Bech32ifyAddressBytes(cosmosTxAccountPrefix, key.PubKey().Address())
	if err != nil {
		t.Fatalf("account address: %v", err)
	}
	fixture := cosmosTxFixtureModel{
		Source:        pinnedSource(t),
		ChainID:       cosmosTxChainID,
		AccountNumber: cosmosTxAccountNumber,
		Sequence:      cosmosTxSequence,
		FeeDenom:      cosmosTxFeeDenom,
		FeeAmount:     fee.AmountOf(cosmosTxFeeDenom).String(),
		GasLimit:      cosmosTxGasLimit,
		PrivateKeyHex: cosmosTxPrivateKeyHex,
		PublicKeyHex:  hex.EncodeToString(key.PubKey().Bytes()),
		AccountPrefix: cosmosTxAccountPrefix,
		AccountAddr:   accountAddress,
	}
	for _, message := range messages.Cases {
		fixture.Cases = append(fixture.Cases, cosmosTxFixtureCase(t, key, authInfo, message))
	}
	return fixture
}

func cosmosTxFixtureCase(t *testing.T, key *secp256k1.PrivKey, authInfo []byte, message privacyMessageCase) cosmosTxCase {
	t.Helper()
	body, err := (&txtypes.TxBody{
		Messages: []*codectypes.Any{{TypeUrl: message.TypeURL, Value: decodeHex(t, message.Name, message.MessageHex)}},
		Memo:     cosmosTxNoMemo,
	}).Marshal()
	if err != nil {
		t.Fatalf("%s: marshal body: %v", message.Name, err)
	}
	signDoc, err := (&txtypes.SignDoc{BodyBytes: body, AuthInfoBytes: authInfo, ChainId: cosmosTxChainID, AccountNumber: cosmosTxAccountNumber}).Marshal()
	if err != nil {
		t.Fatalf("%s: marshal sign doc: %v", message.Name, err)
	}
	signature, err := key.Sign(signDoc)
	if err != nil {
		t.Fatalf("%s: sign: %v", message.Name, err)
	}
	raw, err := (&txtypes.TxRaw{BodyBytes: body, AuthInfoBytes: authInfo, Signatures: [][]byte{signature}}).Marshal()
	if err != nil {
		t.Fatalf("%s: marshal raw: %v", message.Name, err)
	}
	hash := sha256.Sum256(raw)
	return cosmosTxCase{
		Name:         message.Name,
		TypeURL:      message.TypeURL,
		MessageHex:   message.MessageHex,
		Memo:         cosmosTxNoMemo,
		BodyHex:      hex.EncodeToString(body),
		AuthInfoHex:  hex.EncodeToString(authInfo),
		SignDocHex:   hex.EncodeToString(signDoc),
		SignatureHex: hex.EncodeToString(signature),
		TxRawHex:     hex.EncodeToString(raw),
		TxHash:       strings.ToUpper(hex.EncodeToString(hash[:])),
	}
}
