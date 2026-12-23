package auditfieldprover

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"
	"time"

	privacyamount "github.com/DELIGHT-LABS/clairveil/x/privacy/amount"
	privacycircuit "github.com/DELIGHT-LABS/clairveil/x/privacy/circuit"
	privacyaudit "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/audit"
	privacybatch "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/batchtransfer"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/localprover"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provertransport"
	privacyscan "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/scan"
	privacytransfer "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/transfer"
	privacywithdraw "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/withdraw"
	privacycrypto "github.com/DELIGHT-LABS/clairveil/x/privacy/crypto"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	cryptoeddsa "github.com/consensys/gnark-crypto/ecc/bn254/twistededwards/eddsa"
	"github.com/consensys/gnark/backend/witness"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/gogoproto/proto"
	"github.com/stretchr/testify/require"
)

const (
	ownerKeySeedByte      = 0x42
	ownerKeySeedSize      = 32
	ownerViewScalar       = 13
	recipientScalar       = 29
	secondRecipientScalar = 31
	creatorAddressByte    = 3
	recipientAddressByte  = 5
	addressSize           = 20
	proofChainID          = "clairveil-audit-proof-1"
	proofDenom            = "uclair"
	withdrawAmount        = 7
	withdrawRandomness    = 19
	transferInputAmounts  = 5
	transferAmount        = 6
	batchInputAmounts     = 9
	batchPaymentAmount    = 4
	firstInputRandomness  = 37
	secondInputRandomness = 41
	proofLifetime         = time.Hour
	depositAmount         = 7
	depositRandomness     = 17
	auditKeyScalar        = 23
)

type witnessBuilder func(t *testing.T, artifactHash [artifactHashSize]byte) (*privacyaudit.Prepared, witness.Witness)

var auditCircuitWitnesses = []struct {
	circuit privacyzk.CircuitID
	build   witnessBuilder
}{
	{privacyzk.CircuitDepositAuditField, preparedDeposit},
	{privacyzk.CircuitSpendAuditField, preparedWithdraw},
	{privacyzk.CircuitJoinSplitAuditField, preparedTransfer},
	{privacyzk.CircuitBatchJoinSplitAuditField, preparedBatchTransfer},
}

func TestEveryAuditCircuitIsCovered(t *testing.T) {
	covered := make([]privacyzk.CircuitID, len(auditCircuitWitnesses))
	for i, entry := range auditCircuitWitnesses {
		covered[i] = entry.circuit
	}
	require.Equal(t, privacyzk.AuditFieldCircuitIDs(), covered)
}

func TestReferenceProofsVerifyLikeTheChain(t *testing.T) {
	dir := artifactDir(t)
	verifier, err := NewVerifier(dir)
	require.NoError(t, err)
	registry := artifactRegistry(t, dir)
	reference := referenceProver(registry)
	identity, err := registry.LocalCircuitSetIdentity()
	require.NoError(t, err)
	consensus, err := proto.Marshal(identity)
	require.NoError(t, err)
	for _, entry := range auditCircuitWitnesses {
		// The pinned wallet bundle omits batch proving keys. Development
		// setups exercise the verifier against all four reference proofs.
		if entry.circuit == privacyzk.CircuitBatchJoinSplitAuditField && verifier.artifactHash == localprover.ManifestHash() {
			continue
		}
		t.Run(string(entry.circuit), func(t *testing.T) {
			prepared, full := entry.build(t, verifier.artifactHash)
			defer prepared.Clear()
			defer clearWitness(full)
			request, err := provertransport.NewAuditFieldProofRequest(prepared, full)
			require.NoError(t, err)
			defer clear(request.Witness)
			require.Equal(t, string(entry.circuit), request.CircuitID)
			response, err := reference.ProveAuditField(*request)
			require.NoError(t, err)
			require.NoError(t, provertransport.ValidateAuditFieldProofResponseFraming(*request, *response))

			public, err := publicWitness(bytes.Join(fieldBytes(prepared.PublicInputs()), nil))
			require.NoError(t, err)
			require.NoError(t, registry.VerifyProof(entry.circuit, response.Proof, public, identity))
			require.NoError(t, verifier.Verify(response.CircuitID, consensus, response.ArtifactHash, bytes.Join(response.PublicInputs, nil), response.Proof))
			_, err = prepared.BuildMessage(response.Proof)
			require.NoError(t, err)
		})
	}
}

func preparedWithdraw(t *testing.T, artifactHash [artifactHashSize]byte) (*privacyaudit.Prepared, witness.Witness) {
	t.Helper()
	owner := ownerKey(t)
	note := ownedNote(t, owner, withdrawAmount, withdrawRandomness)
	tree := noteTree(t, note)
	recipient := sdk.AccAddress(bytes.Repeat([]byte{recipientAddressByte}, addressSize))
	normal, err := privacywithdraw.PrepareSpendWithdraw(context.Background(), withdrawPaths{tree}, ownerSigner{owner}, privacywithdraw.PrepareSpendWithdrawInput{
		Note: privacyscan.SecretFoundNote{Note: note}, RecipientBytes: recipient, ChainID: proofChainID, ExpiresAtUnix: proofExpiry(),
	})
	require.NoError(t, err)
	amount := fmt.Sprintf("%d%s", withdrawAmount, proofDenom)
	prepared, err := privacywithdraw.PrepareAuditV2FromSpend(proofSnapshot(t, artifactHash), normal, proofCreator(), recipient.String(), amount)
	require.NoError(t, err)
	full, err := privacywithdraw.BuildAuditV2Witness(prepared, normal, ownerSigner{owner}.SignSpendIntent)
	require.NoError(t, err)
	return prepared, full
}

func preparedTransfer(t *testing.T, artifactHash [artifactHashSize]byte) (*privacyaudit.Prepared, witness.Witness) {
	t.Helper()
	owner := ownerKey(t)
	first := ownedNote(t, owner, transferInputAmounts, firstInputRandomness)
	second := ownedNote(t, owner, transferInputAmounts, secondInputRandomness)
	recipient := depositPoint(recipientScalar)
	ownerView := depositPoint(ownerViewScalar)
	prepared, full, err := privacytransfer.PrepareAuditV2Transfer(context.Background(), transferPaths{noteTree(t, first, second)}, proofSnapshot(t, artifactHash), proofCreator(), proofExpiry(),
		privacytransfer.PrepareJoinSplitInput{
			Inputs:               [2]privacyscan.SecretFoundNote{{Note: first}, {Note: second}},
			RecipientSpendPubKey: &recipient, RecipientViewPubKey: &recipient, TransferAmount: big.NewInt(transferAmount),
			SenderSpendPubKey: &owner.PublicKey.A, SenderViewPubKey: &ownerView,
		}, proofDenom, privacytransfer.AuditV2DisclosureConfig{DisableSelfViewDisclosure: true}, ownerSigner{owner}.SignSpendIntent)
	require.NoError(t, err)
	return prepared, full
}

func preparedBatchTransfer(t *testing.T, artifactHash [artifactHashSize]byte) (*privacyaudit.Prepared, witness.Witness) {
	t.Helper()
	owner := ownerKey(t)
	first := ownedNote(t, owner, batchInputAmounts, firstInputRandomness)
	second := ownedNote(t, owner, batchInputAmounts, secondInputRandomness)
	recipient := depositPoint(recipientScalar)
	secondRecipient := depositPoint(secondRecipientScalar)
	ownerView := depositPoint(ownerViewScalar)
	plan, err := privacybatch.PlanBatchTransfer(privacybatch.PlanBatchTransferInput{
		Inputs: []privacybatch.InputNote{{Note: first}, {Note: second}},
		Payments: []privacybatch.Payment{
			{SpendPubKey: &recipient, ViewPubKey: &recipient, Amount: big.NewInt(batchPaymentAmount)},
			{SpendPubKey: &secondRecipient, ViewPubKey: &secondRecipient, Amount: big.NewInt(batchPaymentAmount)},
		},
		OwnerSpendPubKey: &owner.PublicKey.A, OwnerViewPubKey: &ownerView, Mode: privacybatch.OutputModeCompact,
	})
	require.NoError(t, err)
	normal, err := privacybatch.PrepareBatchTransfer(context.Background(), batchPaths{noteTree(t, first, second)}, plan)
	require.NoError(t, err)
	payload, err := privacybatch.BuildPreparedAuditV2BatchTransferPayload(normal, privacybatch.BuildPreparedAuditV2BatchTransferPayloadInput{
		Creator: proofCreator(), ChainID: proofChainID, ExpiresAtUnix: proofExpiry(), DisableSelfViewDisclosure: true,
	})
	require.NoError(t, err)
	prepared, err := privacybatch.PrepareAuditV2FromPreparedAuditV2Payload(proofSnapshot(t, artifactHash), payload)
	require.NoError(t, err)
	require.Equal(t, auditfield.KindBatch16x32, prepared.Kind())
	full, err := privacybatch.BuildAuditV2WitnessFromPayload(prepared, payload, ownerSigner{owner}.SignSpendIntent)
	require.NoError(t, err)
	return prepared, full
}

func proofSnapshot(t *testing.T, artifactHash [artifactHashSize]byte) privacyaudit.Snapshot {
	t.Helper()
	return privacyaudit.Snapshot{Network: [32]byte{1}, Epoch: 1, Key: depositAuditKey(t), StateHeight: 1, ArtifactHash: artifactHash}
}

func proofCreator() string {
	return sdk.AccAddress(bytes.Repeat([]byte{creatorAddressByte}, addressSize)).String()
}

func proofExpiry() int64 {
	return time.Now().Add(proofLifetime).Unix()
}

func ownerKey(t *testing.T) *cryptoeddsa.PrivateKey {
	t.Helper()
	key, err := cryptoeddsa.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{ownerKeySeedByte}, ownerKeySeedSize)))
	require.NoError(t, err)
	return key
}

func ownedNote(t *testing.T, owner *cryptoeddsa.PrivateKey, amount uint64, randomness uint64) privacytypes.SecretNoteV1 {
	t.Helper()
	spendX, spendY, err := privacycrypto.PublicPointFieldValues(owner.PublicKey.A)
	require.NoError(t, err)
	viewX, viewY, err := privacycrypto.PublicPointFieldValues(depositPoint(ownerViewScalar))
	require.NoError(t, err)
	note, err := privacytypes.NewSecretNoteV1(spendX, spendY, viewX, viewY, privacyamount.FromUint64(amount), privacytypes.ComputeSecretAssetIDV1(proofDenom), privacycrypto.FieldValueFromUint64(randomness), "")
	require.NoError(t, err)
	return *note
}

type ownerSigner struct{ key *cryptoeddsa.PrivateKey }

func (s ownerSigner) SignSpendIntent(intent *big.Int) ([]byte, error) {
	return s.key.Sign(intent.FillBytes(make([]byte, auditfield.FieldSize)), mimc.NewMiMC())
}

type merklePath struct {
	root   []byte
	path   []string
	helper []uint32
}

type sparseNoteTree map[string]merklePath

func noteTree(t *testing.T, notes ...privacytypes.SecretNoteV1) sparseNoteTree {
	t.Helper()
	empty := privacytypes.EmptyNoteTreeRootsV1(privacycircuit.MerkleDepth)
	level := make([]*big.Int, len(notes))
	for i, note := range notes {
		commitment, err := note.CommitmentV1()
		require.NoError(t, err)
		raw := commitment.Bytes()
		level[i] = new(big.Int).SetBytes(raw[:])
	}
	keys := make([]string, len(notes))
	paths := make([]merklePath, len(notes))
	positions := make([]int, len(notes))
	for i, leaf := range level {
		keys[i] = hex.EncodeToString(leaf.FillBytes(make([]byte, auditfield.FieldSize)))
		positions[i] = i
		paths[i] = merklePath{path: make([]string, privacycircuit.MerkleDepth), helper: make([]uint32, privacycircuit.MerkleDepth)}
	}
	for depth := 0; depth < privacycircuit.MerkleDepth; depth++ {
		for i := range paths {
			position := positions[i]
			sibling := empty[depth]
			if position^1 < len(level) {
				sibling = level[position^1]
			}
			paths[i].path[depth] = hex.EncodeToString(sibling.FillBytes(make([]byte, auditfield.FieldSize)))
			paths[i].helper[depth] = uint32(position & 1)
			positions[i] = position >> 1
		}
		parents := make([]*big.Int, (len(level)+1)/2)
		for j := range parents {
			right := empty[depth]
			if 2*j+1 < len(level) {
				right = level[2*j+1]
			}
			parents[j] = privacytypes.ComputeNoteTreeNodeV1(uint32(depth), level[2*j], right)
		}
		level = parents
	}
	root := level[0].FillBytes(make([]byte, auditfield.FieldSize))
	tree := make(sparseNoteTree, len(notes))
	for i, key := range keys {
		paths[i].root = root
		tree[key] = paths[i]
	}
	return tree
}

func (tree sparseNoteTree) find(commitmentHex string) (merklePath, error) {
	path, ok := tree[commitmentHex]
	if !ok {
		return merklePath{}, fmt.Errorf("commitment %s is not a leaf of the proof tree", commitmentHex)
	}
	return path, nil
}

type withdrawPaths struct{ tree sparseNoteTree }

func (p withdrawPaths) LookupMerklePath(_ context.Context, commitmentHex string) (*privacywithdraw.MerklePathResult, error) {
	path, err := p.tree.find(commitmentHex)
	if err != nil {
		return nil, err
	}
	return &privacywithdraw.MerklePathResult{Root: path.root, Path: path.path, PathHelper: path.helper}, nil
}

type transferPaths struct{ tree sparseNoteTree }

func (p transferPaths) LookupMerklePath(_ context.Context, commitmentHex string) (*privacytransfer.MerklePathResult, error) {
	path, err := p.tree.find(commitmentHex)
	if err != nil {
		return nil, err
	}
	return &privacytransfer.MerklePathResult{Root: path.root, Path: path.path, PathHelper: path.helper}, nil
}

type batchPaths struct{ tree sparseNoteTree }

func (p batchPaths) LookupMerklePath(_ context.Context, commitmentHex string) (*privacybatch.MerklePathResult, error) {
	path, err := p.tree.find(commitmentHex)
	if err != nil {
		return nil, err
	}
	return &privacybatch.MerklePathResult{Root: path.root, Path: path.path, PathHelper: path.helper}, nil
}
