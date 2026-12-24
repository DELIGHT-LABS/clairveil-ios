package auditfieldprover

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provertransport"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/cosmos/gogoproto/proto"
	"github.com/stretchr/testify/require"
)

type verifiedDeposit struct {
	verifier  *Verifier
	circuitID string
	consensus []byte
	hash      []byte
	inputs    []byte
	proof     []byte
}

const (
	verifyingKeyArtifactType = "verifying_key"
	artifactFileMode         = 0o600
)

func provedDeposit(t *testing.T) verifiedDeposit {
	t.Helper()
	dir := artifactDir(t)
	prover, err := NewProver(dir)
	require.NoError(t, err)
	verifier, err := NewVerifier(dir)
	require.NoError(t, err)
	prepared, full := preparedDeposit(t, prover.artifactHash)
	defer prepared.Clear()
	request, err := provertransport.NewAuditFieldProofRequest(prepared, full)
	require.NoError(t, err)
	requestJSON, err := json.Marshal(request)
	require.NoError(t, err)
	responseJSON, err := prover.Prove(requestJSON)
	require.NoError(t, err)
	response, err := provertransport.DecodeAuditFieldProofResponseJSON(responseJSON)
	require.NoError(t, err)
	consensus := verifier.CircuitSetIdentity()
	var inputs []byte
	for _, input := range response.PublicInputs {
		inputs = append(inputs, input...)
	}
	return verifiedDeposit{verifier, response.CircuitID, consensus, response.ArtifactHash, inputs, response.Proof}
}

func (d verifiedDeposit) verify() error {
	return d.verifier.Verify(d.circuitID, d.consensus, d.hash, d.inputs, d.proof)
}

func TestVerifierRejectsATamperedProof(t *testing.T) {
	deposit := provedDeposit(t)
	tampered := append([]byte(nil), deposit.proof...)
	tampered[len(tampered)-1] ^= 1
	deposit.proof = tampered
	require.Error(t, deposit.verify())
}

func TestVerifierRejectsAnotherPublicInput(t *testing.T) {
	deposit := provedDeposit(t)
	inputs := append([]byte(nil), deposit.inputs...)
	inputs[len(inputs)-1] ^= 1
	deposit.inputs = inputs
	require.Error(t, deposit.verify())
}

func TestVerifierRejectsAnotherCircuit(t *testing.T) {
	deposit := provedDeposit(t)
	deposit.circuitID = string(privacyzk.CircuitSpendAuditField)
	require.Error(t, deposit.verify())
}

func TestVerifierRejectsAForeignArtifactHash(t *testing.T) {
	deposit := provedDeposit(t)
	foreign := sha256.Sum256([]byte("foreign manifest"))
	deposit.hash = foreign[:]
	require.ErrorContains(t, deposit.verify(), "artifact hash")
}

func TestVerifierRejectsAForeignConsensusIdentity(t *testing.T) {
	deposit := provedDeposit(t)
	var identity privacytypes.CircuitSetIdentity
	require.NoError(t, proto.Unmarshal(deposit.consensus, &identity))
	identity.Circuits[0].VerifyingKeySha256 = fmt.Sprintf("%x", sha256.Sum256([]byte("foreign setup")))
	foreign, err := proto.Marshal(&identity)
	require.NoError(t, err)
	deposit.consensus = foreign
	require.ErrorContains(t, deposit.verify(), "consensus circuit identity")
}

func TestVerifierReportsTheLocalCircuitSetIdentity(t *testing.T) {
	dir := artifactDir(t)
	verifier, err := NewVerifier(dir)
	require.NoError(t, err)
	identity, err := artifactRegistry(t, dir).LocalCircuitSetIdentity()
	require.NoError(t, err)
	expected, err := proto.Marshal(identity)
	require.NoError(t, err)
	require.Equal(t, expected, verifier.CircuitSetIdentity())
}

func verifierBundleWithout(t *testing.T, dir string, missing privacyzk.CircuitID) (string, string) {
	t.Helper()
	manifest, err := privacyzk.LoadAuditFieldArtifactManifest(filepath.Join(dir, privacyzk.ArtifactManifestFile))
	require.NoError(t, err)
	bundle := t.TempDir()
	files := []string{privacyzk.ArtifactManifestFile}
	missingFile := ""
	for _, descriptor := range manifest.Artifacts {
		if descriptor.ArtifactType != verifyingKeyArtifactType {
			continue
		}
		if descriptor.CircuitID == string(missing) {
			missingFile = descriptor.Filename
			continue
		}
		files = append(files, descriptor.Filename)
	}
	require.NotEmpty(t, missingFile)
	for _, name := range files {
		contents, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(bundle, name), contents, artifactFileMode))
	}
	return bundle, missingFile
}

func TestAVerifierLoadsWithoutTheVerifyingKeysOfCircuitsItDoesNotVerify(t *testing.T) {
	deposit := provedDeposit(t)
	dir := artifactDir(t)
	missing := privacyzk.AuditFieldCircuitIDs()[len(privacyzk.AuditFieldCircuitIDs())-1]
	bundle, missingFile := verifierBundleWithout(t, dir, missing)

	verifier, err := NewVerifier(bundle)
	require.NoError(t, err)
	identity, err := artifactRegistry(t, dir).LocalCircuitSetIdentity()
	require.NoError(t, err)
	expected, err := proto.Marshal(identity)
	require.NoError(t, err)
	require.Equal(t, expected, verifier.CircuitSetIdentity())

	require.NoError(t, verifier.Verify(deposit.circuitID, verifier.CircuitSetIdentity(), deposit.hash, deposit.inputs, deposit.proof))
	require.ErrorContains(t, verifier.Verify(string(missing), verifier.CircuitSetIdentity(), deposit.hash, deposit.inputs, deposit.proof), missingFile)
}
