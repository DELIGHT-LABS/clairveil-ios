package conformance

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"

	privacyzk "github.com/DELIGHT-LABS/clairveil/x/privacy/zk"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

const (
	bn254VectorsFixture  = "privacy_bn254_proof_frame_vectors.json"
	bn254VectorsWriteEnv = "CLAIRVEIL_WRITE_BN254_PROOF_FRAMES"
	bn254VectorsSeed     = 2

	bn254CompressionMask   = 0b11 << 6
	bn254CompressedFlag    = 0b10 << 6
	bn254InfinityFlag      = 0b01 << 6
	bn254SmallScalarOne    = 1
	bn254SmallScalarThree  = 3
	bn254TwistA0           = 9
	bn254CurveB            = 3
	bn254DirtyTailByte     = 1
	bn254AbsentCommitments = 0
	bn254OneCommitment     = 1
)

type bn254ProofFrame struct {
	ar  [bn254.SizeOfG1AffineCompressed]byte
	bs  [bn254.SizeOfG2AffineCompressed]byte
	krs [bn254.SizeOfG1AffineCompressed]byte
	pok [bn254.SizeOfG1AffineCompressed]byte
}

func (f bn254ProofFrame) bytes(commitments uint32) []byte {
	encoded := append(append(append([]byte(nil), f.ar[:]...), f.bs[:]...), f.krs[:]...)
	encoded = binary.BigEndian.AppendUint32(encoded, commitments)
	return append(encoded, f.pok[:]...)
}

func bn254ScaledFrame(t *testing.T, ar, bs, krs, pok *big.Int) bn254ProofFrame {
	t.Helper()
	_, _, g1, g2 := bn254.Generators()
	scaledG1 := func(scalar *big.Int) [bn254.SizeOfG1AffineCompressed]byte {
		if scalar == nil {
			return (&bn254.G1Affine{}).Bytes()
		}
		var point bn254.G1Affine
		return point.ScalarMultiplication(&g1, scalar).Bytes()
	}
	var b bn254.G2Affine
	return bn254ProofFrame{ar: scaledG1(ar), bs: b.ScalarMultiplication(&g2, bs).Bytes(), krs: scaledG1(krs), pok: scaledG1(pok)}
}

func bn254RandomScalar(t *testing.T) *big.Int {
	t.Helper()
	scalar, err := rand.Int(rand.Reader, fr.Modulus())
	if err != nil {
		t.Fatalf("sample scalar: %v", err)
	}
	return scalar
}

func bn254ModulusBytes() [fp.Bytes]byte {
	var encoded [fp.Bytes]byte
	fp.Modulus().FillBytes(encoded[:])
	encoded[0] |= bn254CompressedFlag
	return encoded
}

func bn254DirtyInfinity(encoded []byte) {
	clear(encoded)
	encoded[0] = bn254InfinityFlag
	encoded[len(encoded)-1] = bn254DirtyTailByte
}

func bn254OffCurveX() [bn254.SizeOfG1AffineCompressed]byte {
	var x, rhs fp.Element
	for x.SetOne(); ; x.Add(&x, new(fp.Element).SetOne()) {
		rhs.Square(&x).Mul(&rhs, &x).Add(&rhs, new(fp.Element).SetUint64(bn254CurveB))
		if rhs.Legendre() < 0 {
			encoded := x.Bytes()
			encoded[0] |= bn254CompressedFlag
			return encoded
		}
	}
}

func bn254TwistPointOutsideSubgroup() [bn254.SizeOfG2AffineCompressed]byte {
	var twist, coefficient bn254.E2
	twist.A0.SetUint64(bn254TwistA0)
	twist.A1.SetOne()
	coefficient.Inverse(&twist).MulByElement(&coefficient, new(fp.Element).SetUint64(bn254CurveB))
	var point bn254.G2Affine
	for point.X.A0.SetOne(); ; point.X.A0.Add(&point.X.A0, new(fp.Element).SetOne()) {
		var rhs bn254.E2
		rhs.Square(&point.X).Mul(&rhs, &point.X).Add(&rhs, &coefficient)
		if rhs.Legendre() < 0 {
			continue
		}
		point.Y.Sqrt(&rhs)
		if point.IsOnCurve() && !point.IsInSubGroup() {
			return point.Bytes()
		}
	}
}

func bn254Vectors(t *testing.T) []bn254Vector {
	t.Helper()
	one := big.NewInt(bn254SmallScalarOne)
	three := big.NewInt(bn254SmallScalarThree)
	base := bn254ScaledFrame(t, one, one, one, one)
	mutated := func(mutate func(*bn254ProofFrame)) []byte {
		frame := base
		mutate(&frame)
		return frame.bytes(bn254AbsentCommitments)
	}
	encoded := []struct {
		name  string
		proof []byte
	}{
		{"random_points_without_commitments", bn254ScaledFrame(t, bn254RandomScalar(t), bn254RandomScalar(t), bn254RandomScalar(t), nil).bytes(bn254AbsentCommitments)},
		{"small_scalars_1", base.bytes(bn254AbsentCommitments)},
		{"small_scalars_3", bn254ScaledFrame(t, three, three, three, three).bytes(bn254AbsentCommitments)},
		{"g1_infinity_ar", mutated(func(f *bn254ProofFrame) { f.ar = (&bn254.G1Affine{}).Bytes() })},
		{"g1_infinity_krs", mutated(func(f *bn254ProofFrame) { f.krs = (&bn254.G1Affine{}).Bytes() })},
		{"g2_infinity_bs", mutated(func(f *bn254ProofFrame) { f.bs = (&bn254.G2Affine{}).Bytes() })},
		{"all_zero", make([]byte, len(base.bytes(bn254AbsentCommitments)))},
		{"short_163", base.bytes(bn254AbsentCommitments)[:len(base.bytes(bn254AbsentCommitments))-1]},
		{"commitment_count_one", base.bytes(bn254OneCommitment)},
		{"bs_uncompressed_mask", mutated(func(f *bn254ProofFrame) { f.bs[0] &^= bn254CompressionMask })},
		{"krs_uncompressed_mask", mutated(func(f *bn254ProofFrame) { f.krs[0] &^= bn254CompressionMask })},
		{"pok_uncompressed_mask", mutated(func(f *bn254ProofFrame) { f.pok[0] &^= bn254CompressionMask })},
		{"ar_infinity_dirty_tail", mutated(func(f *bn254ProofFrame) { bn254DirtyInfinity(f.ar[:]) })},
		{"bs_infinity_dirty_tail", mutated(func(f *bn254ProofFrame) { bn254DirtyInfinity(f.bs[:]) })},
		{"ar_x_equals_modulus", mutated(func(f *bn254ProofFrame) { f.ar = bn254ModulusBytes() })},
		{"bs_x_a1_equals_modulus", mutated(func(f *bn254ProofFrame) { modulus := bn254ModulusBytes(); copy(f.bs[:fp.Bytes], modulus[:]) })},
		{"bs_x_a0_equals_modulus", mutated(func(f *bn254ProofFrame) {
			modulus := bn254ModulusBytes()
			modulus[0] &^= bn254CompressionMask
			copy(f.bs[fp.Bytes:], modulus[:])
		})},
		{"ar_x_not_on_curve", mutated(func(f *bn254ProofFrame) { f.ar = bn254OffCurveX() })},
		{"bs_not_in_subgroup", mutated(func(f *bn254ProofFrame) { f.bs = bn254TwistPointOutsideSubgroup() })},
	}
	vectors := make([]bn254Vector, 0, len(encoded))
	for _, item := range encoded {
		vector := bn254Vector{Name: item.name, ProofHex: hex.EncodeToString(item.proof), Valid: true}
		if err := privacyzk.ValidateCanonicalProofBN254(item.proof); err != nil {
			vector.Valid, vector.Error = false, err.Error()
		}
		vectors = append(vectors, vector)
	}
	return vectors
}

func generateBN254Vectors(t *testing.T) any {
	t.Helper()
	return bn254VectorsFixtureModel{Source: pinnedSource(t), Vectors: bn254Vectors(t)}
}

func TestBN254ProofFramesRegenerateFromGo(t *testing.T) {
	regenerateFixture(t, bn254VectorsFixture, bn254VectorsWriteEnv, bn254VectorsSeed, generateBN254Vectors)
}

type bn254VectorsFixtureModel struct {
	Source  sourcePin     `json:"source"`
	Vectors []bn254Vector `json:"vectors"`
}

type bn254Vector struct {
	Name     string `json:"name"`
	ProofHex string `json:"proof_hex"`
	Valid    bool   `json:"valid"`
	Error    string `json:"error,omitempty"`
}
