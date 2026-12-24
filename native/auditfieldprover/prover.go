package auditfieldprover

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	_ "github.com/DELIGHT-LABS/clairveil/x/privacy/circuit"
	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/consensys/gnark-crypto/ecc"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	gnarklogger "github.com/consensys/gnark/logger"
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
	registry     *privacyzk.ArtifactRegistry
	artifactHash [artifactHashSize]byte
}

func NewProver(artifactDir string) (*Prover, error) {
	registry, artifactHash, err := openArtifactRegistry(artifactDir)
	if err != nil {
		return nil, err
	}
	if _, err := registry.LocalCircuitSetIdentity(); err != nil {
		return nil, err
	}
	return &Prover{registry: registry, artifactHash: artifactHash}, nil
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
	gnarklogger.Set(gnarklogger.Logger().Output(io.Discard))
	return registry, sha256.Sum256(manifest), nil
}

func (p *Prover) ArtifactHash() []byte {
	return bytes.Clone(p.artifactHash[:])
}

func (p *Prover) Prepare(circuitID string, consensusCircuitIdentity []byte) error {
	var consensus privacytypes.CircuitSetIdentity
	if err := proto.Unmarshal(consensusCircuitIdentity, &consensus); err != nil {
		return fmt.Errorf("invalid consensus circuit identity: %w", err)
	}
	return p.registry.CheckReadiness(privacyzk.ArtifactRoleProver, []privacyzk.CircuitID{privacyzk.CircuitID(circuitID)}, &consensus)
}

func (p *Prover) Prove(requestJSON []byte) ([]byte, error) {
	var request proofRequest
	if err := decodeStrictJSON(requestJSON, &request); err != nil {
		return nil, fmt.Errorf("invalid audit-field proof request JSON: %w", err)
	}
	defer clear(request.Witness)
	full, err := decodeWitness(request)
	if err != nil {
		return nil, err
	}
	defer clearWitness(full)
	if !bytes.Equal(request.ArtifactHash, p.artifactHash[:]) {
		return nil, fmt.Errorf("audit-field proof request artifact hash does not match the local artifact manifest")
	}
	circuitID := privacyzk.CircuitID(request.CircuitID)
	r1cs, err := p.registry.R1CS(circuitID)
	if err != nil {
		return nil, err
	}
	provingKey, err := p.registry.ProvingKey(circuitID)
	if err != nil {
		return nil, err
	}
	proof, err := groth16.Prove(r1cs, provingKey, full)
	if err != nil {
		return nil, err
	}
	var encoded bytes.Buffer
	if _, err := proof.WriteTo(&encoded); err != nil {
		return nil, err
	}
	return json.Marshal(proofResponse{
		Version:      proofResponseVersion,
		CircuitSetID: request.CircuitSetID,
		CircuitID:    request.CircuitID,
		ArtifactHash: request.ArtifactHash,
		PublicInputs: request.PublicInputs,
		Proof:        encoded.Bytes(),
	})
}

func decodeWitness(request proofRequest) (witness.Witness, error) {
	inputs, err := validateRequest(request)
	if err != nil {
		return nil, err
	}
	full, err := witness.New(ecc.BN254.ScalarField())
	if err != nil {
		return nil, err
	}
	reader := bytes.NewReader(request.Witness)
	if _, err := full.ReadFrom(reader); err != nil || reader.Len() != 0 {
		return nil, fmt.Errorf("invalid audit full witness")
	}
	if err := validateWitnessPublicInputs(full, inputs); err != nil {
		clearWitness(full)
		return nil, err
	}
	return full, nil
}

func validateRequest(request proofRequest) ([]auditfield.Field32, error) {
	if !isAuditCircuitID(request.CircuitID) || request.Version != proofRequestVersion || request.CircuitSetID != privacyzk.AuditFieldCircuitSetID {
		return nil, fmt.Errorf("unsupported audit-field proof request identity")
	}
	if len(request.ArtifactHash) != artifactHashSize || bytes.Equal(request.ArtifactHash, make([]byte, artifactHashSize)) || len(request.Witness) == 0 {
		return nil, fmt.Errorf("audit-field proof request artifact hash and witness are required")
	}
	if len(request.PublicInputs) != publicInputCount {
		return nil, fmt.Errorf("audit-field proof request requires final PI23")
	}
	inputs := make([]auditfield.Field32, len(request.PublicInputs))
	for i, raw := range request.PublicInputs {
		field, err := auditfield.ParseField32(raw)
		if err != nil {
			return nil, fmt.Errorf("audit-field public input %d is not canonical", i)
		}
		inputs[i] = field
	}
	return inputs, nil
}

func validateWitnessPublicInputs(full witness.Witness, expected []auditfield.Field32) error {
	public, err := full.Public()
	if err != nil {
		return fmt.Errorf("audit witness has no public part: %w", err)
	}
	values, ok := public.Vector().(bn254fr.Vector)
	if !ok || len(values) != len(expected) {
		return fmt.Errorf("audit witness public input count mismatch")
	}
	for i, value := range values {
		encoded := value.Bytes()
		if !bytes.Equal(encoded[:], expected[i][:]) {
			return fmt.Errorf("audit witness public input %d mismatch", i)
		}
	}
	return nil
}

func clearWitness(full witness.Witness) {
	if values, ok := full.Vector().(bn254fr.Vector); ok {
		for i := range values {
			values[i].SetZero()
		}
	}
}
