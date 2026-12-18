package conformance

import (
	"testing"

	privacyaudit "github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/audit"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
)

const prepareRejectsFixture = "prepare_rejects.json"

type prepareRejectsFixtureModel struct {
	Cases []prepareRejectCase `json:"cases"`
}

type prepareRejectCase struct {
	Name                string                `json:"name"`
	Base                string                `json:"base"`
	GoError             string                `json:"go_error"`
	Root                *string               `json:"root,omitempty"`
	Nullifiers          []string              `json:"nullifiers,omitempty"`
	Outputs             *[]auditContextOutput `json:"outputs,omitempty"`
	PlaintextFieldCount *int                  `json:"plaintext_field_count,omitempty"`
	ArtifactHash        *string               `json:"artifact_hash,omitempty"`
}

func rejectInput(t *testing.T, contexts contextInputsFixtureModel, base auditContextCase, reject prepareRejectCase) privacyaudit.PrepareInput {
	t.Helper()
	item := base
	if reject.Root != nil {
		item.Root = *reject.Root
	}
	if reject.Nullifiers != nil {
		item.Nullifiers = reject.Nullifiers
	}
	if reject.Outputs != nil {
		item.Outputs = *reject.Outputs
	}
	snapshot := auditSnapshot(t, contexts)
	if reject.ArtifactHash != nil {
		raw := decodeHex(t, "artifact_hash", *reject.ArtifactHash)
		if len(raw) != auditfield.FieldSize {
			t.Fatalf("artifact_hash must be %d bytes, got %d", auditfield.FieldSize, len(raw))
		}
		copy(snapshot.ArtifactHash[:], raw)
	}
	input := prepareInput(t, snapshot, item)
	if reject.PlaintextFieldCount != nil {
		input.Plaintext = make([]auditfield.Field32, *reject.PlaintextFieldCount)
	}
	return input
}
