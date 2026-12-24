package auditfieldprover

import (
	"bytes"
	"fmt"
	"math/big"

	"github.com/DELIGHT-LABS/clairveil/x/privacy/crypto/auditfield"
	privacytypes "github.com/DELIGHT-LABS/clairveil/x/privacy/types"
	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/witness"
	"github.com/cosmos/gogoproto/proto"
)

var publicInputCount = len(auditfield.PublicInputSchema())

type Verifier struct {
	registry     *privacyzk.ArtifactRegistry
	artifactHash [artifactHashSize]byte
	identity     []byte
}

func NewVerifier(artifactDir string) (*Verifier, error) {
	registry, artifactHash, err := openArtifactRegistry(artifactDir)
	if err != nil {
		return nil, err
	}
	identity, err := registry.LocalCircuitSetIdentity()
	if err != nil {
		return nil, err
	}
	encoded, err := proto.Marshal(identity)
	if err != nil {
		return nil, err
	}
	return &Verifier{registry: registry, artifactHash: artifactHash, identity: encoded}, nil
}

func (v *Verifier) CircuitSetIdentity() []byte {
	return bytes.Clone(v.identity)
}

func (v *Verifier) Verify(circuitID string, consensusCircuitIdentity []byte, artifactHash []byte, publicInputs []byte, proof []byte) error {
	if !bytes.Equal(artifactHash, v.artifactHash[:]) {
		return fmt.Errorf("audit-field proof artifact hash does not match the local artifact manifest")
	}
	var consensus privacytypes.CircuitSetIdentity
	if err := proto.Unmarshal(consensusCircuitIdentity, &consensus); err != nil {
		return fmt.Errorf("invalid consensus circuit identity: %w", err)
	}
	if !isAuditCircuitID(circuitID) {
		return fmt.Errorf("unsupported audit circuit %q", circuitID)
	}
	public, err := publicWitness(publicInputs)
	if err != nil {
		return err
	}
	return v.registry.VerifyProof(privacyzk.CircuitID(circuitID), proof, public, &consensus)
}

func publicWitness(publicInputs []byte) (witness.Witness, error) {
	if len(publicInputs) != publicInputCount*auditfield.FieldSize {
		return nil, fmt.Errorf("audit-field proof verification requires final PI23")
	}
	values := make(chan any, publicInputCount)
	for i := 0; i < publicInputCount; i++ {
		field, err := auditfield.ParseField32(publicInputs[i*auditfield.FieldSize : (i+1)*auditfield.FieldSize])
		if err != nil {
			return nil, fmt.Errorf("audit-field public input %d is not canonical", i)
		}
		values <- new(big.Int).SetBytes(field[:])
	}
	close(values)
	public, err := witness.New(ecc.BN254.ScalarField())
	if err != nil {
		return nil, err
	}
	if err := public.Fill(publicInputCount, 0, values); err != nil {
		return nil, err
	}
	return public, nil
}

func isAuditCircuitID(circuitID string) bool {
	for _, candidate := range privacyzk.AuditFieldCircuitIDs() {
		if circuitID == string(candidate) {
			return true
		}
	}
	return false
}
