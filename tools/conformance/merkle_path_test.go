package conformance

import (
	"encoding/hex"
	"fmt"
	"reflect"
	"testing"

	privacykeeper "github.com/DELIGHT-LABS/clairveil/x/privacy/keeper"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	"github.com/cosmos/cosmos-sdk/runtime"
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	"github.com/cosmos/cosmos-sdk/testutil"
	sdk "github.com/cosmos/cosmos-sdk/types"
	paramtypes "github.com/cosmos/cosmos-sdk/x/params/types"
)

const (
	merklePathFixture       = v061FixtureDir + "/merkle-paths.json"
	merkleTransientStoreKey = "transient_merkle_conformance"
)

type merklePathVectors struct {
	Source     sourcePin          `json:"source"`
	Depth      int                `json:"depth"`
	EmptyRoots []string           `json:"empty_roots"`
	Leaves     []string           `json:"leaves"`
	RootHex    string             `json:"root_hex"`
	Paths      []merklePathVector `json:"paths"`
}

type merklePathVector struct {
	LeafIndex     int      `json:"leaf_index"`
	CommitmentHex string   `json:"commitment_hex"`
	Path          []string `json:"path"`
	PathHelper    []uint32 `json:"path_helper"`
}

func loadMerklePaths(t *testing.T) merklePathVectors {
	t.Helper()
	var fixture merklePathVectors
	readFixture(t, merklePathFixture, &fixture)
	assertSourcePin(t, fixture.Source)
	return fixture
}

func merkleKeeper() (*privacykeeper.Keeper, sdk.Context) {
	storeKey := storetypes.NewKVStoreKey(privacytypes.StoreKey)
	ctx := testutil.DefaultContext(storeKey, storetypes.NewTransientStoreKey(merkleTransientStoreKey))
	return privacykeeper.NewKeeper(nil, runtime.NewKVStoreService(storeKey), paramtypes.Subspace{}, nil), ctx
}

func TestMerkleEmptyRootsMatchGo(t *testing.T) {
	fixture := loadMerklePaths(t)
	if fixture.Depth != privacykeeper.MerkleDepth {
		t.Fatalf("depth: fixture %d, go %d", fixture.Depth, privacykeeper.MerkleDepth)
	}
	roots := privacytypes.EmptyNoteTreeRootsV1(uint32(fixture.Depth))
	got := make([]string, len(roots))
	for level, root := range roots {
		got[level] = fieldHex(root)
	}
	if !reflect.DeepEqual(got, fixture.EmptyRoots) {
		t.Errorf("empty_roots: fixture %v, go %v", fixture.EmptyRoots, got)
	}
}

func TestMerklePathsMatchGoKeeper(t *testing.T) {
	fixture := loadMerklePaths(t)
	keeper, ctx := merkleKeeper()
	for index, leaf := range fixture.Leaves {
		if err := keeper.AppendCommitment(ctx, decodeHex(t, fmt.Sprintf("leaves[%d]", index), leaf)); err != nil {
			t.Fatalf("append leaf %d: %v", index, err)
		}
	}
	if len(fixture.Paths) != len(fixture.Leaves) {
		t.Fatalf("paths: fixture has %d paths for %d leaves", len(fixture.Paths), len(fixture.Leaves))
	}
	for _, vector := range fixture.Paths {
		t.Run(fmt.Sprintf("leaf_%d", vector.LeafIndex), func(t *testing.T) {
			if vector.CommitmentHex != fixture.Leaves[vector.LeafIndex] {
				t.Fatalf("commitment_hex %s is not leaf %d", vector.CommitmentHex, vector.LeafIndex)
			}
			path, helper, root, err := keeper.GetPath(ctx, decodeHex(t, "commitment_hex", vector.CommitmentHex))
			if err != nil {
				t.Fatalf("go GetPath: %v", err)
			}
			if !reflect.DeepEqual(path, vector.Path) {
				t.Errorf("path: fixture %v, go %v", vector.Path, path)
			}
			if !reflect.DeepEqual(helper, vector.PathHelper) {
				t.Errorf("path_helper: fixture %v, go %v", vector.PathHelper, helper)
			}
			if got := hex.EncodeToString(root); got != fixture.RootHex {
				t.Errorf("root_hex: fixture %s, go %s", fixture.RootHex, got)
			}
		})
	}
}
