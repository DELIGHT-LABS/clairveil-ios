package conformance

import (
	"encoding/hex"
	"path"
	"reflect"
	"sort"
	"strings"
	"testing"

	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/cosmos/gogoproto/proto"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	circuitIdentityFixture  = "circuit_identity.json"
	circuitIdentityWriteEnv = "CLAIRVEIL_WRITE_CIRCUIT_IDENTITY"
	identitySchemaField     = 1
	identitySetIDField      = 2
	identityCurveField      = 3
	identityCircuitsField   = 4
	circuitIDField          = 1
	unknownVarintField      = 15
	unknownBytesField       = 16
	unknownFixed32Field     = 17
	unknownFixed64Field     = 18
	unknownGroupField       = 19
	strayEndGroupField      = 20
	unknownPayload          = "unknown"
	staleSchemaVersion      = "v0"
	foreignCurve            = "BLS12-381"
)

type circuitIdentityFixtureModel struct {
	CircuitSetIdentity *privacytypes.CircuitSetIdentity `json:"circuit_set_identity"`
	Protobuf           string                           `json:"protobuf"`
	Equivalent         map[string]string                `json:"equivalent"`
	Mismatched         map[string]string                `json:"mismatched"`
}

var artifactManifestVerifyingKeySHA256 = []string{
	"d16de8aa67da20affe2e6e5265e5354273c7ef8221c551966d52c495651db744",
	"27b27000c3fabf44ea2c712ddaf6e84c9d3d2d62306c3dfb74f23a7ab1cbc1a1",
	"d588ccb261476dd1a8848653cc25b38b51f40e1fe253f5204a01cc5e29a86d2c",
	"098b563e4a6520b2e1ff43fc88fa0321e6c270794e08125ae83e9f72bd9f07bb",
}

func circuitIdentityParameters(t *testing.T) *privacytypes.CircuitSetIdentity {
	t.Helper()
	identity := &privacytypes.CircuitSetIdentity{
		SchemaVersion: privacytypes.CircuitSetIdentitySchemaVersion,
		CircuitSetId:  privacytypes.AuditFieldCircuitSetID,
		Curve:         privacytypes.CircuitCurveBN254,
	}
	for index, circuitID := range privacytypes.RequiredAuditCircuitIdentityOrder {
		schema, err := privacyzk.PublicInputSchemaSHA256(circuitID)
		if err != nil {
			t.Fatalf("public input schema %s: %v", circuitID, err)
		}
		identity.Circuits = append(identity.Circuits, &privacytypes.CircuitIdentity{
			CircuitId: circuitID, VerifyingKeySha256: artifactManifestVerifyingKeySHA256[index], PublicInputSchemaSha256: schema,
		})
	}
	return identity
}

func appendField(buffer []byte, field protowire.Number, payload []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(buffer, field, protowire.BytesType), payload)
}

func marshalIdentity(t *testing.T, identity *privacytypes.CircuitSetIdentity) []byte {
	t.Helper()
	encoded, err := proto.Marshal(identity)
	if err != nil {
		t.Fatalf("marshal circuit identity: %v", err)
	}
	return encoded
}

func marshalCircuit(t *testing.T, circuit *privacytypes.CircuitIdentity) []byte {
	t.Helper()
	encoded, err := proto.Marshal(circuit)
	if err != nil {
		t.Fatalf("marshal circuit: %v", err)
	}
	return encoded
}

func unknownFields() []byte {
	var buffer []byte
	buffer = protowire.AppendVarint(protowire.AppendTag(buffer, unknownVarintField, protowire.VarintType), 1)
	buffer = appendField(buffer, unknownBytesField, []byte(unknownPayload))
	buffer = protowire.AppendFixed32(protowire.AppendTag(buffer, unknownFixed32Field, protowire.Fixed32Type), 0)
	buffer = protowire.AppendFixed64(protowire.AppendTag(buffer, unknownFixed64Field, protowire.Fixed64Type), 1)
	buffer = protowire.AppendTag(buffer, unknownGroupField, protowire.StartGroupType)
	buffer = protowire.AppendVarint(protowire.AppendTag(buffer, circuitIDField, protowire.VarintType), 1)
	return protowire.AppendTag(buffer, unknownGroupField, protowire.EndGroupType)
}

func mutatedIdentity(identity *privacytypes.CircuitSetIdentity, mutate func(*privacytypes.CircuitSetIdentity)) *privacytypes.CircuitSetIdentity {
	clone := privacytypes.CloneCircuitSetIdentity(identity)
	mutate(clone)
	return clone
}

func flipLastHexDigit(value string) string {
	last := value[len(value)-1]
	replacement := byte('0')
	if last == replacement {
		replacement = '1'
	}
	return value[:len(value)-1] + string(replacement)
}

func equivalentIdentityEncodings(t *testing.T, identity *privacytypes.CircuitSetIdentity) map[string][]byte {
	t.Helper()
	canonical := marshalIdentity(t, identity)
	var reordered []byte
	var circuitsWithUnknown []byte
	for _, circuit := range identity.Circuits {
		reordered = appendField(reordered, identityCircuitsField, marshalCircuit(t, circuit))
		circuitsWithUnknown = appendField(circuitsWithUnknown, identityCircuitsField, append(marshalCircuit(t, circuit), unknownFields()...))
	}
	reordered = appendField(reordered, identityCurveField, []byte(identity.Curve))
	reordered = appendField(reordered, identitySetIDField, []byte(identity.CircuitSetId))
	reordered = appendField(reordered, identitySchemaField, []byte(identity.SchemaVersion))
	header := appendField(nil, identitySchemaField, []byte(identity.SchemaVersion))
	header = appendField(header, identitySetIDField, []byte(identity.CircuitSetId))
	header = appendField(header, identityCurveField, []byte(identity.Curve))
	return map[string][]byte{
		"fields_reordered":          reordered,
		"unknown_fields_skipped":    append(append([]byte(nil), canonical...), unknownFields()...),
		"unknown_circuit_fields":    append(header, circuitsWithUnknown...),
		"repeated_scalar_last_wins": append(appendField(nil, identitySchemaField, []byte(staleSchemaVersion)), canonical...),
	}
}

func mismatchedIdentityEncodings(t *testing.T, identity *privacytypes.CircuitSetIdentity) map[string][]byte {
	t.Helper()
	canonical := marshalIdentity(t, identity)
	return map[string][]byte{
		"verifying_key_changed": marshalIdentity(t, mutatedIdentity(identity, func(clone *privacytypes.CircuitSetIdentity) {
			clone.Circuits[0].VerifyingKeySha256 = flipLastHexDigit(clone.Circuits[0].VerifyingKeySha256)
		})),
		"uppercase_digest": marshalIdentity(t, mutatedIdentity(identity, func(clone *privacytypes.CircuitSetIdentity) {
			clone.Circuits[0].VerifyingKeySha256 = strings.ToUpper(clone.Circuits[0].VerifyingKeySha256)
		})),
		"missing_circuit": marshalIdentity(t, mutatedIdentity(identity, func(clone *privacytypes.CircuitSetIdentity) {
			clone.Circuits = clone.Circuits[1:]
		})),
		"circuits_reordered": marshalIdentity(t, mutatedIdentity(identity, func(clone *privacytypes.CircuitSetIdentity) {
			clone.Circuits[0], clone.Circuits[1] = clone.Circuits[1], clone.Circuits[0]
		})),
		"foreign_curve": marshalIdentity(t, mutatedIdentity(identity, func(clone *privacytypes.CircuitSetIdentity) {
			clone.Curve = foreignCurve
		})),
		"wrong_wire_type":     protowire.AppendVarint(protowire.AppendTag(nil, identitySchemaField, protowire.VarintType), 1),
		"truncated":           canonical[:len(canonical)-1],
		"unmatched_end_group": protowire.AppendTag(append([]byte(nil), canonical...), strayEndGroupField, protowire.EndGroupType),
		"illegal_tag_zero":    protowire.AppendVarint(append([]byte(nil), canonical...), 0),
		"empty":               {},
	}
}

func hexEncodings(encodings map[string][]byte) map[string]string {
	encoded := make(map[string]string, len(encodings))
	for name, value := range encodings {
		encoded[name] = hex.EncodeToString(value)
	}
	return encoded
}

func generateCircuitIdentity(t *testing.T) any {
	t.Helper()
	identity := circuitIdentityParameters(t)
	return circuitIdentityFixtureModel{
		CircuitSetIdentity: identity,
		Protobuf:           hex.EncodeToString(marshalIdentity(t, identity)),
		Equivalent:         hexEncodings(equivalentIdentityEncodings(t, identity)),
		Mismatched:         hexEncodings(mismatchedIdentityEncodings(t, identity)),
	}
}

func goAcceptsConsensusIdentity(encoded []byte, expected *privacytypes.CircuitSetIdentity) bool {
	var identity privacytypes.CircuitSetIdentity
	return proto.Unmarshal(encoded, &identity) == nil && privacytypes.ValidateAuditCircuitSetIdentity(&identity) == nil && reflect.DeepEqual(&identity, expected)
}

func sortedNames(cases map[string]string) []string {
	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func TestCircuitIdentityMatchesGo(t *testing.T) {
	relative := path.Join(v061FixtureDir, auditFixtureDir, circuitIdentityFixture)
	regenerateDeterministicFixture(t, relative, circuitIdentityWriteEnv, generateCircuitIdentity)
	var fixture circuitIdentityFixtureModel
	readFixture(t, relative, &fixture)
	if !goAcceptsConsensusIdentity(decodeHex(t, "protobuf", fixture.Protobuf), fixture.CircuitSetIdentity) {
		t.Errorf("go rejects the canonical protobuf")
	}
	for _, name := range sortedNames(fixture.Equivalent) {
		if !goAcceptsConsensusIdentity(decodeHex(t, name, fixture.Equivalent[name]), fixture.CircuitSetIdentity) {
			t.Errorf("equivalent %s: go rejects it", name)
		}
	}
	for _, name := range sortedNames(fixture.Mismatched) {
		if goAcceptsConsensusIdentity(decodeOptionalHex(t, name, fixture.Mismatched[name]), fixture.CircuitSetIdentity) {
			t.Errorf("mismatched %s: go accepts it", name)
		}
	}
}
