package auditfieldprover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/localprover"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/prover"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provertransport"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/stretchr/testify/require"
)

var walletProofCases = []struct {
	name    string
	circuit string
	build   witnessBuilder
}{
	{"deposit", localprover.Deposit, preparedDeposit},
	{"transfer", localprover.Transfer, preparedTransfer},
	{"withdraw", localprover.Withdraw, preparedWithdraw},
}

func TestWalletSDKRequestAndResponse(t *testing.T) {
	for _, tc := range walletProofCases {
		t.Run(tc.name, func(t *testing.T) {
			p := Prover{artifactHash: localprover.ManifestHash(), wallet: walletCircuits(t.TempDir())}
			prepared, full := tc.build(t, p.artifactHash)
			defer prepared.Clear()
			defer clearWitness(full)
			request, err := provertransport.NewAuditFieldProofRequest(prepared, full)
			require.NoError(t, err)
			defer clear(request.Witness)
			require.Equal(t, tc.circuit, request.CircuitID)
			encoded, err := json.Marshal(request)
			require.NoError(t, err)
			defer clear(encoded)

			// Only the SDK execution is stubbed. Exercise the binding's JSON,
			// circuit selection and full request without loading a proving key.
			circuit := p.wallet[tc.circuit]
			require.NotNil(t, circuit)
			reply := request.Reply(bytes.Repeat([]byte{0x42}, localprover.ProofSize))
			calls := 0
			circuit.prover = prover.ExecutorFunc(func(ctx context.Context, got prover.Request) (*prover.Response, error) {
				calls++
				require.NoError(t, ctx.Err())
				require.Equal(t, request.Version, got.Version)
				require.Equal(t, request.CircuitSetID, got.CircuitSetID)
				require.Equal(t, tc.circuit, got.CircuitID)
				require.Equal(t, request.ArtifactHash, got.ArtifactHash)
				require.Len(t, got.PublicInputs, 23)
				require.Equal(t, request.PublicInputs, got.PublicInputs)
				require.True(t, bytes.Equal(request.Witness, got.Witness), "SDK witness differs from the request")
				return reply, nil
			})
			result, err := p.Prove(encoded)
			require.NoError(t, err)
			require.Equal(t, 1, calls)
			response, err := prover.DecodeResponseJSON(result)
			require.NoError(t, err)
			require.Equal(t, reply, response)

			circuit.prover = prover.ExecutorFunc(func(context.Context, prover.Request) (*prover.Response, error) {
				return nil, localprover.ErrWitness
			})
			result, err = p.Prove(encoded)
			require.ErrorIs(t, err, localprover.ErrWitness)
			require.Nil(t, result)
		})
	}
}

func TestWalletRejectsBatchEvenWithoutWarmUp(t *testing.T) {
	identity := &privacytypes.CircuitSetIdentity{CircuitSetId: privacyzk.AuditFieldCircuitSetID}
	consensus, err := identity.Marshal()
	require.NoError(t, err)
	p := Prover{identity: identity, artifactHash: localprover.ManifestHash(), wallet: walletCircuits(t.TempDir())}
	prepared, full := preparedBatchTransfer(t, p.artifactHash)
	defer prepared.Clear()
	defer clearWitness(full)
	request, err := provertransport.NewAuditFieldProofRequest(prepared, full)
	require.NoError(t, err)
	defer clear(request.Witness)
	encoded, err := json.Marshal(request)
	require.NoError(t, err)
	defer clear(encoded)

	_, err = p.Prove(encoded)
	require.ErrorContains(t, err, "unsupported local proving circuit")
	require.ErrorContains(t, p.Prepare(request.CircuitID, consensus), "unsupported local proving circuit")
}

func TestWalletCircuitsCacheOneProverPerCircuit(t *testing.T) {
	dir := t.TempDir()
	circuits := walletCircuits(dir)
	require.Len(t, circuits, 3)

	for _, id := range []string{localprover.Transfer, localprover.Deposit, localprover.Withdraw} {
		c := circuits[id]
		require.NotNil(t, c)
		require.Nil(t, c.prover)
		// Both SDK loaders reject a missing manifest identically. Check the
		// selected top-level function before substituting the test loader.
		require.Equal(t, reflect.ValueOf(localprover.LoadCompressed).Pointer(), reflect.ValueOf(c.load).Pointer(),
			"%s must use the compressed wallet bundle", id)
		var loads atomic.Int32
		c.load = func(gotDir, gotID string) (*localprover.Prover, error) {
			loads.Add(1)
			if gotDir != dir || gotID != id {
				return nil, errors.New("incorrect wallet artifact directory or circuit ID")
			}
			return &localprover.Prover{}, nil
		}
		var got [4]prover.Executor
		var errs [4]error
		var group sync.WaitGroup
		for i := range got {
			group.Go(func() { got[i], errs[i] = c.get() })
		}
		group.Wait()
		for i := range got {
			require.NoError(t, errs[i])
			require.NotNil(t, got[i])
			require.Same(t, got[0], got[i])
		}
		require.Equal(t, int32(1), loads.Load())
	}
	first := circuits[localprover.Transfer].prover
	require.NotSame(t, first, circuits[localprover.Deposit].prover)
	again, err := circuits[localprover.Transfer].get()
	require.NoError(t, err)
	require.Same(t, first, again)
}

func TestWalletLoadFailurePropagatesAndCanBeRetried(t *testing.T) {
	identity := &privacytypes.CircuitSetIdentity{CircuitSetId: privacyzk.AuditFieldCircuitSetID}
	p := Prover{identity: identity, artifactHash: localprover.ManifestHash(), wallet: walletCircuits(t.TempDir())}
	c := p.wallet[localprover.Deposit]
	loadErr := errors.New("compressed key unavailable")
	c.load = func(string, string) (*localprover.Prover, error) { return nil, loadErr }
	prepared, full := preparedDeposit(t, p.artifactHash)
	defer prepared.Clear()
	defer clearWitness(full)
	request, err := provertransport.NewAuditFieldProofRequest(prepared, full)
	require.NoError(t, err)
	defer clear(request.Witness)
	encoded, err := json.Marshal(request)
	require.NoError(t, err)
	defer clear(encoded)
	_, err = p.Prove(encoded)
	require.ErrorIs(t, err, loadErr)

	consensus, err := p.identity.Marshal()
	require.NoError(t, err)
	require.ErrorIs(t, p.Prepare(localprover.Deposit, consensus), loadErr)
	expected := &localprover.Prover{}
	c.load = func(string, string) (*localprover.Prover, error) { return expected, nil }
	require.NoError(t, p.Prepare(localprover.Deposit, consensus))
	require.Same(t, expected, c.prover)
	require.ErrorContains(t, p.Prepare(localprover.Deposit, nil), "consensus circuit identity")
}
