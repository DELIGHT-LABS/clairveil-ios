package auditfieldprover

import (
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/localprover"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provertransport"
	"github.com/stretchr/testify/require"
)

func TestWalletCircuitsCacheOneProverPerCircuit(t *testing.T) {
	hash := localprover.ManifestHash()
	circuits := walletCircuits(t.TempDir(), hash)
	hash[0] ^= 1
	require.Nil(t, walletCircuits(t.TempDir(), hash))
	require.Len(t, circuits, 3)

	for _, id := range []string{localprover.Transfer, localprover.Deposit, localprover.Withdraw} {
		c := circuits[id]
		require.NotNil(t, c)
		require.Nil(t, c.prover)
		var loads atomic.Int32
		c.load = func() (*localprover.Prover, error) {
			loads.Add(1)
			return &localprover.Prover{}, nil
		}
		var got [4]*localprover.Prover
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
	dir := artifactDir(t)
	p, err := NewProver(dir)
	require.NoError(t, err)
	// Development setups also exercise SDK routing without downloading release keys.
	p.wallet = walletCircuits(dir, localprover.ManifestHash())
	c := p.wallet[localprover.Deposit]
	loadErr := errors.New("compressed key unavailable")
	c.load = func() (*localprover.Prover, error) { return nil, loadErr }
	prepared, full := preparedDeposit(t, p.artifactHash)
	defer prepared.Clear()
	request, err := provertransport.NewAuditFieldProofRequest(prepared, full)
	require.NoError(t, err)
	encoded, err := json.Marshal(request)
	require.NoError(t, err)
	_, err = p.Prove(encoded)
	require.ErrorIs(t, err, loadErr)

	identity, err := p.registry.LocalCircuitSetIdentity()
	require.NoError(t, err)
	consensus, err := identity.Marshal()
	require.NoError(t, err)
	require.ErrorIs(t, p.Prepare(localprover.Deposit, consensus), loadErr)
	expected := &localprover.Prover{}
	c.load = func() (*localprover.Prover, error) { return expected, nil }
	require.NoError(t, p.Prepare(localprover.Deposit, consensus))
	require.Same(t, expected, c.prover)
	require.ErrorContains(t, p.Prepare(localprover.Deposit, nil), "consensus circuit identity")
}
