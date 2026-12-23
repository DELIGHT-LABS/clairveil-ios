package auditfieldprover

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/localprover"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/cosmos/gogoproto/proto"
)

const (
	proofRequestVersion  = "v1"
	proofResponseVersion = "v1"
	artifactHashSize     = sha256.Size
)

var publicInputCount = len(auditfield.PublicInputSchema())

type proofRequest struct {
	Version      string   `json:"version"`
	CircuitSetID string   `json:"circuit_set_id"`
	CircuitID    string   `json:"circuit_id"`
	ArtifactHash []byte   `json:"artifact_hash"`
	PublicInputs [][]byte `json:"public_inputs"`
	Witness      []byte   `json:"witness"`
}

type proofResponse struct {
	Version      string   `json:"version"`
	CircuitSetID string   `json:"circuit_set_id"`
	CircuitID    string   `json:"circuit_id"`
	ArtifactHash []byte   `json:"artifact_hash"`
	PublicInputs [][]byte `json:"public_inputs"`
	Proof        []byte   `json:"proof"`
}

type Prover struct {
	identity     *privacytypes.CircuitSetIdentity
	artifactHash [artifactHashSize]byte
	wallet       map[string]*walletCircuit
}

// The SDK owns the decoded R1CS and PK. Keep one successful load per circuit
// for the lifetime of this binding, shared by preload and on-demand proving.
type walletCircuit struct {
	mu     sync.Mutex
	load   func() (*localprover.Prover, error)
	prover *localprover.Prover
}

func (c *walletCircuit) get() (*localprover.Prover, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.prover == nil {
		loaded, err := c.load()
		if err != nil {
			return nil, err
		}
		c.prover = loaded
	}
	return c.prover, nil
}

func walletCircuits(dir string, hash [artifactHashSize]byte) map[string]*walletCircuit {
	if hash != localprover.ManifestHash() {
		return nil
	}
	circuits := make(map[string]*walletCircuit)
	for _, id := range []string{localprover.Deposit, localprover.Transfer, localprover.Withdraw} {
		circuits[id] = &walletCircuit{load: func() (*localprover.Prover, error) {
			return localprover.LoadCompressed(dir, id)
		}}
	}
	return circuits
}

func NewProver(artifactDir string) (*Prover, error) {
	registry, artifactHash, err := openArtifactRegistry(artifactDir)
	if err != nil {
		return nil, err
	}
	identity, err := registry.LocalCircuitSetIdentity()
	if err != nil {
		return nil, err
	}
	return &Prover{identity: identity, artifactHash: artifactHash, wallet: walletCircuits(artifactDir, artifactHash)}, nil
}

func openArtifactRegistry(artifactDir string) (*privacyzk.ArtifactRegistry, [artifactHashSize]byte, error) {
	manifest, err := os.ReadFile(filepath.Join(artifactDir, privacyzk.ArtifactManifestFile))
	if err != nil {
		return nil, [artifactHashSize]byte{}, fmt.Errorf("read artifact manifest: %w", err)
	}
	registry, err := privacyzk.NewArtifactRegistry(privacyzk.ArtifactRegistryConfig{
		CircuitSetID:       privacyzk.AuditFieldCircuitSetID,
		ArtifactDir:        artifactDir,
		RuntimeEnvironment: privacyzk.ZKRuntimeEnvironmentDevelopment,
		ReadFile: func(path string) ([]byte, error) {
			if filepath.Base(path) == privacyzk.ArtifactManifestFile {
				return bytes.Clone(manifest), nil
			}
			return os.ReadFile(path)
		},
	})
	if err != nil {
		return nil, [artifactHashSize]byte{}, err
	}
	return registry, sha256.Sum256(manifest), nil
}

func (p *Prover) ArtifactHash() []byte {
	return bytes.Clone(p.artifactHash[:])
}

// Preparation and direct proof requests share the SDK's release and circuit limits.
func (p *Prover) sdkProver(circuitID string) (*localprover.Prover, error) {
	if p.wallet == nil {
		return nil, fmt.Errorf("unsupported local proving manifest")
	}
	circuit := p.wallet[circuitID]
	if circuit == nil {
		return nil, fmt.Errorf("unsupported local proving circuit %q", circuitID)
	}
	return circuit.get()
}

func (p *Prover) Prepare(circuitID string, consensusCircuitIdentity []byte) error {
	var consensus privacytypes.CircuitSetIdentity
	if err := proto.Unmarshal(consensusCircuitIdentity, &consensus); err != nil {
		return fmt.Errorf("invalid consensus circuit identity: %w", err)
	}
	// Recheck the complete identity even when the circuit is already cached.
	if !reflect.DeepEqual(&consensus, p.identity) {
		return fmt.Errorf("local circuit identity does not match consensus circuit identity")
	}
	_, err := p.sdkProver(circuitID)
	return err
}

func (p *Prover) Prove(requestJSON []byte) ([]byte, error) {
	var request proofRequest
	if err := decodeStrictJSON(requestJSON, &request); err != nil {
		return nil, fmt.Errorf("invalid audit-field proof request JSON: %w", err)
	}
	defer clear(request.Witness)
	if !bytes.Equal(request.ArtifactHash, p.artifactHash[:]) {
		return nil, fmt.Errorf("audit-field proof request artifact hash does not match the local artifact manifest")
	}
	if err := validateRequest(request); err != nil {
		return nil, err
	}
	prover, err := p.sdkProver(request.CircuitID)
	if err != nil {
		return nil, err
	}
	// The SDK checks the witness against Swift's public inputs and verifies the proof.
	encoded, err := prover.Prove(request.Witness, bytes.Join(request.PublicInputs, nil))
	if err != nil {
		return nil, err
	}
	return json.Marshal(proofResponse{
		Version:      proofResponseVersion,
		CircuitSetID: request.CircuitSetID,
		CircuitID:    request.CircuitID,
		ArtifactHash: request.ArtifactHash,
		PublicInputs: request.PublicInputs,
		Proof:        encoded,
	})
}

func validateRequest(request proofRequest) error {
	if !isAuditCircuitID(request.CircuitID) || request.Version != proofRequestVersion || request.CircuitSetID != privacyzk.AuditFieldCircuitSetID {
		return fmt.Errorf("unsupported audit-field proof request identity")
	}
	if len(request.ArtifactHash) != artifactHashSize || bytes.Equal(request.ArtifactHash, make([]byte, artifactHashSize)) || len(request.Witness) == 0 {
		return fmt.Errorf("audit-field proof request artifact hash and witness are required")
	}
	if len(request.PublicInputs) != publicInputCount {
		return fmt.Errorf("audit-field proof request requires final PI23")
	}
	for i, raw := range request.PublicInputs {
		if _, err := auditfield.ParseField32(raw); err != nil {
			return fmt.Errorf("audit-field public input %d is not canonical", i)
		}
	}
	return nil
}
