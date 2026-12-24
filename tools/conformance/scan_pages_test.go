package conformance

import (
	"bytes"
	"encoding/json"
	"path"
	"testing"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/provider"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	"github.com/cosmos/gogoproto/jsonpb"
	"github.com/cosmos/gogoproto/proto"
)

const scanPagesFixture = "scan-pages.json"

type scanPagesFixtureModel struct {
	Source sourcePin      `json:"source"`
	Cases  []scanPageCase `json:"cases"`
}

type scanPageCase struct {
	Name     string          `json:"name"`
	Request  json.RawMessage `json:"request"`
	Response json.RawMessage `json:"response"`
	Accepted bool            `json:"accepted"`
	Error    string          `json:"error,omitempty"`
}

func TestScanPagesMatchGoValidation(t *testing.T) {
	var fixture scanPagesFixtureModel
	readFixture(t, path.Join(v061FixtureDir, scanPagesFixture), &fixture)
	assertSourcePin(t, fixture.Source)
	if len(fixture.Cases) == 0 {
		t.Fatal("scan-pages fixture has no cases")
	}
	for _, item := range fixture.Cases {
		t.Run(item.Name, func(t *testing.T) {
			if item.Accepted == (item.Error != "") {
				t.Fatalf("case must carry an error exactly when rejected: accepted=%t error=%q", item.Accepted, item.Error)
			}
			request := &privacytypes.QueryPrivacyScanRequest{}
			unmarshalProtoJSON(t, "request", item.Request, request)
			response := &privacytypes.QueryPrivacyScanResponse{}
			unmarshalProtoJSON(t, "response", item.Response, response)
			err := provider.ValidatePrivacyScanPage(request, response)
			if item.Accepted {
				if err != nil {
					t.Errorf("fixture accepted, go rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("fixture rejected with %q, go accepted", item.Error)
			}
			if err.Error() != item.Error {
				t.Errorf("error: fixture %q, go %q", item.Error, err.Error())
			}
		})
	}
}

func unmarshalProtoJSON(t *testing.T, label string, raw json.RawMessage, target proto.Message) {
	t.Helper()
	unmarshaler := jsonpb.Unmarshaler{}
	if err := unmarshaler.Unmarshal(bytes.NewReader(raw), target); err != nil {
		t.Fatalf("decode %s as protobuf JSON: %v", label, err)
	}
}
