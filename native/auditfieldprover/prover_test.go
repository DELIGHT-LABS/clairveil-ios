package auditfieldprover

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	clairveiltypes "github.com/DELIGHT-LABS/clairveil/types"
	privacyaudit "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/audit"
	privacydeposit "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/deposit"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provertransport"
	privacycrypto "github.com/DELIGHT-LABS/clairveil/x/privacy/crypto"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyv2 "github.com/DELIGHT-LABS/clairveil/x/privacy/types/v2"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/consensys/gnark-crypto/ecc"
	crypto_tedwards "github.com/consensys/gnark-crypto/ecc/bn254/twistededwards"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/cosmos/gogoproto/proto"
	"github.com/stretchr/testify/require"
)

const (
	artifactDirEnv        = "CLAIRVEIL_AUDIT_ARTIFACT_DIR"
	fixtureDirEnv         = "AUDITFIELDPROVER_FIXTURE_DIR"
	requestFixtureSuffix  = "_request.json"
	responseFixtureSuffix = "_response.json"
	identityFixture       = "consensus_circuit_identity.pb"
)

func TestMain(m *testing.M) {
	clairveiltypes.SetConfig()
	os.Exit(m.Run())
}

func TestNewProverRejectsAnInvalidManifest(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, privacyzk.ArtifactManifestFile), []byte("{}"), artifactFileMode))
	_, err := NewProver(dir)
	require.Error(t, err)
}

func TestArtifactHashIsTheManifestSHA256(t *testing.T) {
	dir := artifactDir(t)
	prover, err := NewProver(dir)
	require.NoError(t, err)
	manifest, err := os.ReadFile(filepath.Join(dir, privacyzk.ArtifactManifestFile))
	require.NoError(t, err)
	expected := sha256.Sum256(manifest)
	require.Equal(t, expected[:], prover.ArtifactHash())
	prover.ArtifactHash()[0] ^= 1
	require.Equal(t, expected[:], prover.ArtifactHash())
}

func TestDecodeWitnessBindsExactPI23(t *testing.T) {
	inputs := make([]auditfield.Field32, publicInputCount)
	values := make(chan any, len(inputs))
	for i := range inputs {
		inputs[i] = auditfield.Field32FromUint64(uint64(i + 1))
		values <- new(big.Int).SetBytes(inputs[i][:])
	}
	close(values)
	full, err := witness.New(ecc.BN254.ScalarField())
	require.NoError(t, err)
	require.NoError(t, full.Fill(len(inputs), 0, values))
	var encoded bytes.Buffer
	_, err = full.WriteTo(&encoded)
	require.NoError(t, err)

	request := proofRequest{
		Version: proofRequestVersion, CircuitSetID: privacyzk.AuditFieldCircuitSetID,
		CircuitID: string(privacyzk.CircuitDepositAuditField), ArtifactHash: bytes.Repeat([]byte{1}, artifactHashSize),
		PublicInputs: fieldBytes(inputs), Witness: encoded.Bytes(),
	}
	decoded, err := decodeWitness(request)
	require.NoError(t, err)
	require.NotNil(t, decoded)

	request.PublicInputs[0] = auditfield.Field32FromUint64(99).Bytes()
	_, err = decodeWitness(request)
	require.Error(t, err)
}

func TestProofRequestJSONIsStrict(t *testing.T) {
	var request proofRequest
	require.Error(t, decodeStrictJSON([]byte(`{"version":"v1","unexpected":true}`), &request))
	require.Error(t, decodeStrictJSON([]byte(`{"version":"v1","version":"v1"}`), &request))
	require.Error(t, decodeStrictJSON([]byte(`{"version":"v1"}{"version":"v1"}`), &request))
}

func TestProveRejectsForeignArtifactHash(t *testing.T) {
	dir := artifactDir(t)
	prover, err := NewProver(dir)
	require.NoError(t, err)
	prepared, full := preparedDeposit(t, sha256.Sum256([]byte("foreign manifest")))
	defer prepared.Clear()
	request, err := provertransport.NewAuditFieldProofRequest(prepared, full)
	require.NoError(t, err)
	requestJSON, err := json.Marshal(request)
	require.NoError(t, err)
	_, err = prover.Prove(requestJSON)
	require.ErrorContains(t, err, "artifact hash")
}

func TestPrepareRequiresConsensusCircuitIdentity(t *testing.T) {
	dir := artifactDir(t)
	prover, err := NewProver(dir)
	require.NoError(t, err)
	identity, err := artifactRegistry(t, dir).LocalCircuitSetIdentity()
	require.NoError(t, err)
	consensus, err := proto.Marshal(identity)
	require.NoError(t, err)
	require.NoError(t, prover.Prepare(string(privacyzk.CircuitDepositAuditField), consensus))

	foreign := privacytypes.CloneCircuitSetIdentity(identity)
	foreign.Circuits[0].VerifyingKeySha256 = fmt.Sprintf("%x", sha256.Sum256([]byte("foreign setup")))
	foreignConsensus, err := proto.Marshal(foreign)
	require.NoError(t, err)
	require.ErrorContains(t, prover.Prepare(string(privacyzk.CircuitDepositAuditField), foreignConsensus), "consensus circuit identity")
}

func TestDeviceResponsesVerifyAndMatchReferenceProver(t *testing.T) {
	fixtureDir := fixtureDir(t)
	registry := artifactRegistry(t, artifactDir(t))
	identity, err := registry.LocalCircuitSetIdentity()
	require.NoError(t, err)
	consensus, err := identity.Marshal()
	require.NoError(t, err)
	deviceConsensus, err := os.ReadFile(filepath.Join(fixtureDir, identityFixture))
	require.NoError(t, err)
	require.Equal(t, consensus, deviceConsensus)
	reference := provertransport.ReferenceAuditFieldProver{Artifacts: registryArtifacts{registry}, Runner: groth16Runner{}}
	for _, circuit := range privacyzk.AuditFieldCircuitIDs() {
		t.Run(string(circuit), func(t *testing.T) {
			requestJSON, err := os.ReadFile(filepath.Join(fixtureDir, string(circuit)+requestFixtureSuffix))
			require.NoError(t, err)
			responseJSON, err := os.ReadFile(filepath.Join(fixtureDir, string(circuit)+responseFixtureSuffix))
			require.NoError(t, err)
			request, err := provertransport.DecodeAuditFieldProofRequestJSON(requestJSON)
			require.NoError(t, err)
			response, err := provertransport.DecodeAuditFieldProofResponseJSON(responseJSON)
			require.NoError(t, err)
			require.NoError(t, provertransport.ValidateAuditFieldProofResponseFraming(*request, *response))

			public, err := publicWitness(bytes.Join(request.PublicInputs, nil))
			require.NoError(t, err)
			require.NoError(t, registry.VerifyProof(privacyzk.CircuitID(response.CircuitID), response.Proof, public, identity))

			referenceResponse, err := reference.ProveAuditField(*request)
			require.NoError(t, err)
			require.NoError(t, registry.VerifyProof(privacyzk.CircuitID(referenceResponse.CircuitID), referenceResponse.Proof, public, identity))
			response.Proof = nil
			referenceResponse.Proof = nil
			require.Equal(t, referenceResponse, response)
		})
	}
}

type registryArtifacts struct{ registry *privacyzk.ArtifactRegistry }

func (a registryArtifacts) AuditFieldR1CS(id privacyzk.CircuitID) (constraint.ConstraintSystem, error) {
	return a.registry.R1CS(id)
}

func (a registryArtifacts) AuditFieldProvingKey(id privacyzk.CircuitID) (groth16.ProvingKey, error) {
	return a.registry.ProvingKey(id)
}

type groth16Runner struct{}

func (groth16Runner) ProveAuditField(r1cs constraint.ConstraintSystem, pk groth16.ProvingKey, full witness.Witness) (groth16.Proof, error) {
	return groth16.Prove(r1cs, pk, full)
}

func artifactDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv(artifactDirEnv)
	if dir == "" {
		t.Skipf("set %s to an audit-field artifact bundle", artifactDirEnv)
	}
	_, err := os.Stat(filepath.Join(dir, privacyzk.ArtifactManifestFile))
	require.NoError(t, err)
	return dir
}

func fixtureDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv(fixtureDirEnv)
	if dir == "" {
		t.Skipf("set %s to exchange fixtures with the iOS prover", fixtureDirEnv)
	}
	return dir
}

func artifactRegistry(t *testing.T, dir string) *privacyzk.ArtifactRegistry {
	t.Helper()
	registry, err := privacyzk.NewArtifactRegistry(privacyzk.ArtifactRegistryConfig{
		ArtifactDir: dir, CircuitSetID: privacyzk.AuditFieldCircuitSetID, RuntimeEnvironment: privacyzk.ZKRuntimeEnvironmentDevelopment,
	})
	require.NoError(t, err)
	return registry
}

func preparedDeposit(t *testing.T, artifactHash [artifactHashSize]byte) (*privacyaudit.Prepared, witness.Witness) {
	t.Helper()
	note := ownedNote(t, ownerKey(t), depositAmount, depositRandomness)
	commitment, err := note.CommitmentV1()
	require.NoError(t, err)
	commitmentBytes := commitment.Bytes()
	cipherSize, err := privacytypes.EncryptedEnvelopeV1Size(privacytypes.EnvelopeDepositNoteV1)
	require.NoError(t, err)
	cipher, err := privacytypes.WrapEncryptedEnvelopeV1(privacytypes.EnvelopeDepositNoteV1, make([]byte, cipherSize-privacytypes.EncryptedEnvelopeV1HeaderSize))
	require.NoError(t, err)
	prepared, err := privacydeposit.PrepareAuditV2FromNormalNote(proofSnapshot(t, artifactHash), proofCreator(), fmt.Sprintf("%d%s", depositAmount, proofDenom), note,
		&privacyv2.OutputEffect{Commitment: commitmentBytes[:], Ciphertext: cipher}, proofExpiry())
	require.NoError(t, err)
	full, err := privacydeposit.BuildAuditV2Witness(prepared, note)
	require.NoError(t, err)
	return prepared, full
}

func depositAuditKey(t *testing.T) auditfield.AuditKey {
	t.Helper()
	raw := make([]byte, auditfield.FieldSize)
	raw[auditfield.FieldSize-1] = auditKeyScalar
	secret, err := privacycrypto.ImportAuditSecretKeyBE32(raw)
	require.NoError(t, err)
	key, err := privacycrypto.AuditKeyFromSecret(secret)
	require.NoError(t, err)
	return key
}

func depositPoint(scalar int64) crypto_tedwards.PointAffine {
	curve := crypto_tedwards.GetEdwardsCurve()
	var point crypto_tedwards.PointAffine
	point.ScalarMultiplication(&curve.Base, big.NewInt(scalar))
	return point
}

func fieldBytes(inputs []auditfield.Field32) [][]byte {
	result := make([][]byte, len(inputs))
	for i, input := range inputs {
		result[i] = input.Bytes()
	}
	return result
}
