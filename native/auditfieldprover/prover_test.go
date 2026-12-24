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
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/localprover"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provertransport"
	privacycrypto "github.com/DELIGHT-LABS/clairveil/x/privacy/crypto"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyv2 "github.com/DELIGHT-LABS/clairveil/x/privacy/types/v2"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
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

func TestOnlyLocalProvingRequiresThePinnedManifest(t *testing.T) {
	dir := t.TempDir()
	manifest, err := os.ReadFile(filepath.Join(artifactDir(t), privacyzk.ArtifactManifestFile))
	require.NoError(t, err)
	// A trailing space preserves the circuit identity but changes the file hash.
	manifest = append(manifest, ' ')
	require.NoError(t, os.WriteFile(filepath.Join(dir, privacyzk.ArtifactManifestFile), manifest, artifactFileMode))
	prover, err := NewProver(dir)
	require.ErrorContains(t, err, "unsupported local proving manifest")
	require.Nil(t, prover)
	verifier, err := NewVerifier(dir)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(manifest), verifier.artifactHash)
}

func TestProofRequestJSONIsStrict(t *testing.T) {
	for _, invalid := range []string{
		`{"version":"v1","unexpected":true}`,
		`{"version":"v1","version":"v1"}`,
		`{"version":"v1"}{"version":"v1"}`,
	} {
		_, err := new(Prover).Prove([]byte(invalid))
		require.ErrorContains(t, err, "invalid audit-field proof request JSON")
	}
}

func TestProveRejectsForeignArtifactHash(t *testing.T) {
	prover := Prover{artifactHash: localprover.ManifestHash()}
	prepared, full := preparedDeposit(t, sha256.Sum256([]byte("foreign manifest")))
	defer prepared.Clear()
	defer clearWitness(full)
	request, err := provertransport.NewAuditFieldProofRequest(prepared, full)
	require.NoError(t, err)
	defer clear(request.Witness)
	requestJSON, err := json.Marshal(request)
	require.NoError(t, err)
	defer clear(requestJSON)
	_, err = prover.Prove(requestJSON)
	require.ErrorContains(t, err, "artifact hash")
}

func TestPrepareRequiresConsensusCircuitIdentity(t *testing.T) {
	dir := artifactDir(t)
	identity, err := artifactRegistry(t, dir).LocalCircuitSetIdentity()
	require.NoError(t, err)
	consensus, err := proto.Marshal(identity)
	require.NoError(t, err)

	foreign := privacytypes.CloneCircuitSetIdentity(identity)
	foreign.Circuits[0].VerifyingKeySha256 = fmt.Sprintf("%x", sha256.Sum256([]byte("foreign setup")))
	foreignConsensus, err := proto.Marshal(foreign)
	require.NoError(t, err)

	// Exercise identity checks even when CI only has development artifacts.
	prover := Prover{identity: identity, wallet: walletCircuits(dir)}
	circuit := prover.wallet[localprover.Deposit]
	circuit.load = func(string, string) (*localprover.Prover, error) { return &localprover.Prover{}, nil }
	require.ErrorContains(t, prover.Prepare(localprover.Deposit, foreignConsensus), "consensus circuit identity")
	require.Nil(t, circuit.prover)
	require.NoError(t, prover.Prepare(localprover.Deposit, consensus))
	require.NotNil(t, circuit.prover)
	require.ErrorContains(t, prover.Prepare(localprover.Deposit, foreignConsensus), "consensus circuit identity")
}

func TestDeviceResponsesVerifyAndMatchReferenceProver(t *testing.T) {
	fixtureDir := fixtureDir(t)
	registry, hash, err := openArtifactRegistry(artifactDir(t))
	require.NoError(t, err)
	require.Equal(t, localprover.ManifestHash(), hash)
	identity, err := registry.LocalCircuitSetIdentity()
	require.NoError(t, err)
	consensus, err := identity.Marshal()
	require.NoError(t, err)
	deviceConsensus, err := os.ReadFile(filepath.Join(fixtureDir, identityFixture))
	require.NoError(t, err)
	require.Equal(t, consensus, deviceConsensus)
	reference := referenceProver(registry)
	for _, circuit := range []string{localprover.Deposit, localprover.Transfer, localprover.Withdraw} {
		t.Run(circuit, func(t *testing.T) {
			requestJSON, err := os.ReadFile(filepath.Join(fixtureDir, circuit+requestFixtureSuffix))
			require.NoError(t, err)
			defer clear(requestJSON)
			responseJSON, err := os.ReadFile(filepath.Join(fixtureDir, circuit+responseFixtureSuffix))
			require.NoError(t, err)
			request, err := provertransport.DecodeAuditFieldProofRequestJSON(requestJSON)
			require.NoError(t, err)
			defer clear(request.Witness)
			require.Equal(t, circuit, request.CircuitID)
			require.Equal(t, hash[:], request.ArtifactHash)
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

// The independent reference runner is only compiled into tests.
func referenceProver(registry *privacyzk.ArtifactRegistry) provertransport.ReferenceAuditFieldProver {
	return provertransport.ReferenceAuditFieldProver{Artifacts: registryArtifacts{registry}, Runner: groth16Runner{}}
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

func clearWitness(full witness.Witness) {
	if values, ok := full.Vector().(bn254fr.Vector); ok {
		clear(values)
	}
}
