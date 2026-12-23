package auditfieldprover

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/localprover"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provertransport"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/stretchr/testify/require"
)

func TestWalletRejectsUnsupportedLocalProving(t *testing.T) {
	identity := &privacytypes.CircuitSetIdentity{CircuitSetId: privacyzk.AuditFieldCircuitSetID}
	consensus, err := identity.Marshal()
	require.NoError(t, err)
	for _, tc := range []struct {
		name  string
		hash  [artifactHashSize]byte
		build witnessBuilder
		want  string
	}{
		{"unpinned manifest", sha256.Sum256([]byte("development setup")), preparedDeposit, "unsupported local proving manifest"},
		{"batch", localprover.ManifestHash(), preparedBatchTransfer, "unsupported local proving circuit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Prover{identity: identity, artifactHash: tc.hash, wallet: walletCircuits(t.TempDir(), tc.hash)}
			prepared, full := tc.build(t, tc.hash)
			defer prepared.Clear()
			defer clearWitness(full)
			request, err := provertransport.NewAuditFieldProofRequest(prepared, full)
			require.NoError(t, err)
			defer clear(request.Witness)
			encoded, err := json.Marshal(request)
			require.NoError(t, err)
			defer clear(encoded)

			// A direct request must enforce the same limits even without warm-up.
			_, err = p.Prove(encoded)
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, p.Prepare(request.CircuitID, consensus), tc.want)
		})
	}
}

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
	c.load = func() (*localprover.Prover, error) { return expected, nil }
	require.NoError(t, p.Prepare(localprover.Deposit, consensus))
	require.Same(t, expected, c.prover)
	require.ErrorContains(t, p.Prepare(localprover.Deposit, nil), "consensus circuit identity")
}
