//go:build wallet_integration

package auditfieldprover

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/localprover"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provertransport"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	"github.com/stretchr/testify/require"
)

// Run with -tags=clairveil_wallet,wallet_integration and the compressed testnet bundle.
func TestWalletSDKProverIntegration(t *testing.T) {
	dir := os.Getenv(artifactDirEnv)
	require.NotEmpty(t, dir, "set %s to the extracted Maroo v0.11.1 compressed bundle", artifactDirEnv)
	prover, err := NewProver(dir)
	require.NoError(t, err)
	expected := localprover.ManifestHash()
	require.Equal(t, expected, prover.artifactHash, "expected the pinned Maroo v0.11.1 manifest")
	prover.ArtifactHash()[0] ^= 1
	require.Equal(t, expected[:], prover.ArtifactHash())
	verifier, err := NewVerifier(dir)
	require.NoError(t, err)
	consensus := verifier.CircuitSetIdentity()
	foreign := privacytypes.CloneCircuitSetIdentity(prover.identity)
	foreign.Circuits[0].VerifyingKeySha256 = foreign.Circuits[1].VerifyingKeySha256
	foreignConsensus, err := foreign.Marshal()
	require.NoError(t, err)

	for _, tc := range walletProofCases {
		t.Run(tc.name, func(t *testing.T) {
			circuit := prover.wallet[tc.circuit]
			require.NotNil(t, circuit, "expected SDK routing for %s", tc.circuit)
			require.NoError(t, prover.Prepare(tc.circuit, consensus))
			cached, ok := circuit.prover.(*localprover.Prover)
			require.True(t, ok)
			require.NotNil(t, cached, "warm-up must cache the SDK prover")
			require.ErrorContains(t, prover.Prepare(tc.circuit, foreignConsensus), "consensus circuit identity")
			require.NoError(t, prover.Prepare(tc.circuit, consensus))
			require.Same(t, cached, circuit.prover)

			prepared, full := tc.build(t, prover.artifactHash)
			defer prepared.Clear()
			defer clearWitness(full)
			request, err := provertransport.NewAuditFieldProofRequest(prepared, full)
			require.NoError(t, err)
			defer clear(request.Witness)
			require.Equal(t, tc.circuit, request.CircuitID)
			encoded, err := json.Marshal(request)
			require.NoError(t, err)
			defer clear(encoded)

			result, err := prover.Prove(encoded)
			require.NoError(t, err)
			require.Same(t, cached, circuit.prover)
			response, err := provertransport.DecodeAuditFieldProofResponseJSON(result)
			require.NoError(t, err)
			require.NoError(t, provertransport.ValidateAuditFieldProofResponseFraming(*request, *response))
			require.NoError(t, verifier.Verify(tc.circuit, consensus, request.ArtifactHash, bytes.Join(request.PublicInputs, nil), response.Proof))

			version := request.Version
			request.Version = "unsupported"
			invalid, err := json.Marshal(request)
			require.NoError(t, err)
			defer clear(invalid)
			_, err = prover.Prove(invalid)
			require.ErrorIs(t, err, localprover.ErrWitness)
			request.Version = version

			// Keep the witness intact and change one canonical public input.
			first := request.PublicInputs[0]
			first[len(first)-1] ^= 1
			mismatched, err := json.Marshal(request)
			require.NoError(t, err)
			defer clear(mismatched)
			_, err = prover.Prove(mismatched)
			require.ErrorIs(t, err, localprover.ErrWitness)

			// Replaying the original request must use the exact cached instance.
			cached.Close()
			_, err = prover.Prove(encoded)
			require.ErrorIs(t, err, localprover.ErrClosed)
		})
	}
}
