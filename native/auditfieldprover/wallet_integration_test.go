//go:build wallet_integration

package auditfieldprover

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/localprover"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provertransport"
	"github.com/stretchr/testify/require"
)

// Run with -tags=clairveil_wallet,wallet_integration and the compressed testnet bundle.
// The development artifacts generated in CI exercise the registry instead.
func TestWalletSDKProverIntegration(t *testing.T) {
	dir := os.Getenv(artifactDirEnv)
	require.NotEmpty(t, dir, "set %s to the extracted Maroo v0.11.1 compressed bundle", artifactDirEnv)
	prover, err := NewProver(dir)
	require.NoError(t, err)
	require.Equal(t, localprover.ManifestHash(), prover.artifactHash, "expected the pinned Maroo v0.11.1 manifest")
	verifier, err := NewVerifier(dir)
	require.NoError(t, err)
	consensus := verifier.CircuitSetIdentity()

	for _, tc := range []struct {
		name    string
		circuit string
		build   witnessBuilder
	}{
		{"deposit", localprover.Deposit, preparedDeposit},
		{"transfer", localprover.Transfer, preparedTransfer},
		{"withdraw", localprover.Withdraw, preparedWithdraw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			circuit := prover.wallet[tc.circuit]
			require.NotNil(t, circuit, "expected SDK routing for %s", tc.circuit)
			require.NoError(t, prover.Prepare(tc.circuit, consensus))
			cached := circuit.prover
			require.NotNil(t, cached, "warm-up must cache the SDK prover")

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

			// Both implementations produce valid proofs. Only the cached SDK
			// prover can return ErrClosed when we repeat the same request.
			cached.Close()
			_, err = prover.Prove(encoded)
			require.ErrorIs(t, err, localprover.ErrClosed)
		})
	}
}
