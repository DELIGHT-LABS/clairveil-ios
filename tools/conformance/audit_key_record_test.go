package conformance

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"path"
	"testing"

	privacyaudit "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/audit"
	privacycrypto "github.com/DELIGHT-LABS/clairveil/x/privacy/crypto"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
)

const (
	keyRecordsFixture          = "key_records.json"
	keyRecordsWriteEnv         = "CLAIRVEIL_WRITE_KEY_RECORDS"
	keyRecordsSeed             = 1
	keyRecordVersion           = 1
	keyRecordChainID           = "clairveil-local-1"
	keyRecordInitialHeight     = 1
	keyRecordNonceByte         = 0x11
	keyRecordAnchorByte        = 0x22
	keyRecordGenesisName       = "genesis"
	keyRecordTransactionName   = "transaction"
	keyRecordGenesisOrigin     = 3
	keyRecordTransactionOrigin = 1
	genesisAuditEpoch          = 1
	keyRecordTransactionEpoch  = 2
	keyRecordRegisteredHeight  = 10
	keyRecordActivationHeight  = 20
)

type keyRecordsFixtureModel struct {
	AuditKey      string                   `json:"audit_key"`
	ChainID       string                   `json:"chain_id"`
	InitialHeight uint64                   `json:"initial_height"`
	NetworkNonce  string                   `json:"network_nonce"`
	Records       map[string]keyRecordCase `json:"records"`
}

type keyRecordCase struct {
	Record           string `json:"record"`
	Epoch            uint64 `json:"epoch"`
	ActivationHeight uint64 `json:"activation_height"`
	RegisteredHeight uint64 `json:"registered_height"`
	OriginKind       uint8  `json:"origin_kind"`
}

func TestAuditKeyRecordsParseInGo(t *testing.T) {
	var fixture keyRecordsFixtureModel
	readFixture(t, path.Join(v061FixtureDir, auditFixtureDir, keyRecordsFixture), &fixture)
	if len(fixture.Records) == 0 {
		t.Fatal("key_records fixture has no records")
	}
	rawNonce := decodeHex(t, "network_nonce", fixture.NetworkNonce)
	if len(rawNonce) != auditfield.FieldSize {
		t.Fatalf("network_nonce must be %d bytes, got %d", auditfield.FieldSize, len(rawNonce))
	}
	var nonce [auditfield.FieldSize]byte
	copy(nonce[:], rawNonce)
	network, err := auditfield.NetworkDigest(fixture.ChainID, nonce)
	if err != nil {
		t.Fatalf("network digest: %v", err)
	}
	for name, item := range fixture.Records {
		t.Run(name, func(t *testing.T) {
			record, err := privacyaudit.ParseKeyRecord(decodeHex(t, "record", item.Record), network, fixture.InitialHeight)
			if err != nil {
				t.Fatalf("go ParseKeyRecord rejected the fixture: %v", err)
			}
			if record.Epoch != item.Epoch || record.ActivationHeight != item.ActivationHeight ||
				record.RegisteredHeight != item.RegisteredHeight || record.Origin.Kind != item.OriginKind {
				t.Errorf("parsed record %+v differs from fixture %+v", record, item)
			}
			if got := hex.EncodeToString(record.Key.Point().Bytes()); got != fixture.AuditKey {
				t.Errorf("audit_key: fixture %s, go %s", fixture.AuditKey, got)
			}
		})
	}
}

func keyRecordNetwork(t *testing.T) ([auditfield.FieldSize]byte, [auditfield.FieldSize]byte) {
	t.Helper()
	nonce := [auditfield.FieldSize]byte(bytes.Repeat([]byte{keyRecordNonceByte}, auditfield.FieldSize))
	network, err := auditfield.NetworkDigest(keyRecordChainID, nonce)
	if err != nil {
		t.Fatalf("network digest: %v", err)
	}
	return nonce, network
}

func encodeKeyRecord(t *testing.T, secret privacycrypto.AuditSecretKey, key privacycrypto.AuditKey, network [auditfield.FieldSize]byte, item keyRecordCase) string {
	t.Helper()
	pop, err := privacycrypto.CreateAuditPoP96(secret, network, item.Epoch, item.ActivationHeight)
	if err != nil {
		t.Fatalf("go CreateAuditPoP96: %v", err)
	}
	proof, err := pop.Bytes()
	if err != nil {
		t.Fatalf("encode possession proof: %v", err)
	}
	id := key.ID()
	record := binary.BigEndian.AppendUint16(nil, keyRecordVersion)
	record = binary.BigEndian.AppendUint64(record, item.Epoch)
	record = append(record, id[:]...)
	record = binary.BigEndian.AppendUint16(record, auditfield.AuditSuite)
	record = append(record, key.Point().Bytes()...)
	record = binary.BigEndian.AppendUint64(record, item.ActivationHeight)
	record = binary.BigEndian.AppendUint64(record, item.RegisteredHeight)
	record = append(record, item.OriginKind)
	record = append(record, bytes.Repeat([]byte{keyRecordAnchorByte}, auditfield.FieldSize)...)
	record = binary.BigEndian.AppendUint64(record, item.RegisteredHeight)
	return hex.EncodeToString(append(record, proof...))
}

func auditSecret(t *testing.T) (privacycrypto.AuditSecretKey, privacycrypto.AuditKey) {
	t.Helper()
	raw := make([]byte, auditfield.FieldSize)
	raw[auditfield.FieldSize-1] = auditSecretScalar
	secret, err := privacycrypto.ImportAuditSecretKeyBE32(raw)
	if err != nil {
		t.Fatalf("import audit secret: %v", err)
	}
	key, err := privacycrypto.AuditKeyFromSecret(secret)
	if err != nil {
		t.Fatalf("derive audit key: %v", err)
	}
	return secret, key
}

func generateKeyRecords(t *testing.T) any {
	t.Helper()
	secret, key := auditSecret(t)
	nonce, network := keyRecordNetwork(t)
	genesisHeight := uint64(keyRecordInitialHeight - 1)
	genesis := keyRecordCase{Epoch: genesisAuditEpoch, ActivationHeight: genesisHeight, RegisteredHeight: genesisHeight, OriginKind: keyRecordGenesisOrigin}
	genesis.Record = encodeKeyRecord(t, secret, key, network, genesis)
	transaction := keyRecordCase{Epoch: keyRecordTransactionEpoch, ActivationHeight: keyRecordActivationHeight,
		RegisteredHeight: keyRecordRegisteredHeight, OriginKind: keyRecordTransactionOrigin}
	transaction.Record = encodeKeyRecord(t, secret, key, network, transaction)
	records := map[string]keyRecordCase{keyRecordGenesisName: genesis, keyRecordTransactionName: transaction}
	return keyRecordsFixtureModel{
		AuditKey: hex.EncodeToString(key.Point().Bytes()), ChainID: keyRecordChainID, InitialHeight: keyRecordInitialHeight,
		NetworkNonce: hex.EncodeToString(nonce[:]), Records: records,
	}
}

func TestAuditKeyRecordsRegenerateFromGo(t *testing.T) {
	regenerateFixture(t, path.Join(v061FixtureDir, auditFixtureDir, keyRecordsFixture), keyRecordsWriteEnv, keyRecordsSeed, generateKeyRecords)
}
