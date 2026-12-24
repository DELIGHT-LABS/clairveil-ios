package auditfieldprover

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/localprover"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/client/sdk/prover"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/cosmos/gogoproto/proto"
)

const artifactHashSize = sha256.Size

type Prover struct {
	identity     *privacytypes.CircuitSetIdentity
	artifactHash [artifactHashSize]byte
	wallet       map[string]*walletCircuit
}

// The SDK owns the decoded R1CS and PK. Keep one successful load per circuit
// for the lifetime of this binding, shared by preload and on-demand proving.
type walletCircuit struct {
	dir    string
	id     string
	load   func(dir, id string) (*localprover.Prover, error)
	mu     sync.Mutex
	prover prover.Executor
}

func (c *walletCircuit) get() (prover.Executor, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.prover == nil {
		loaded, err := c.load(c.dir, c.id)
		if err != nil {
			return nil, err
		}
		c.prover = loaded
	}
	return c.prover, nil
}

func walletCircuits(dir string) map[string]*walletCircuit {
	circuits := make(map[string]*walletCircuit)
	for _, id := range []string{localprover.Deposit, localprover.Transfer, localprover.Withdraw} {
		circuits[id] = &walletCircuit{dir: dir, id: id, load: localprover.LoadCompressed}
	}
	return circuits
}

func NewProver(artifactDir string) (*Prover, error) {
	registry, artifactHash, err := openArtifactRegistry(artifactDir)
	if err != nil {
		return nil, err
	}
	if artifactHash != localprover.ManifestHash() {
		return nil, fmt.Errorf("unsupported local proving manifest")
	}
	identity, err := registry.LocalCircuitSetIdentity()
	if err != nil {
		return nil, err
	}
	return &Prover{identity: identity, artifactHash: artifactHash, wallet: walletCircuits(artifactDir)}, nil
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

// Preparation and direct proof requests share the same circuit cache.
func (p *Prover) sdkProver(circuitID string) (prover.Executor, error) {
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
	var request prover.Request
	err := decodeStrictJSON(requestJSON, &request)
	defer clear(request.Witness)
	if err != nil {
		return nil, fmt.Errorf("invalid audit-field proof request JSON: %w", err)
	}
	// Reject a foreign bundle before loading a circuit's proving key.
	if !bytes.Equal(request.ArtifactHash, p.artifactHash[:]) {
		return nil, fmt.Errorf("audit-field proof request artifact hash does not match the local artifact manifest")
	}
	circuit, err := p.sdkProver(request.CircuitID)
	if err != nil {
		return nil, err
	}
	response, err := circuit.ProveAuditField(context.Background(), request)
	if err != nil {
		return nil, err
	}
	return json.Marshal(response)
}
