package worker

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cf/gnark-plonky2-verifier/types"
	"github.com/consensys/gnark-crypto/ecc"
	g16 "github.com/consensys/gnark/backend/groth16/bls12-381"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"golang.org/x/crypto/sha3"
)

// PSY_GROTH16_FIXTURE points at <output>/<cohort> from
// regenerate-groth16-keystore --compile-only.
// Load only trusted local fixtures. The ephemeral setup is never exported.
func TestBLS381NodeFixture(t *testing.T) {
	dir := os.Getenv("PSY_GROTH16_FIXTURE")
	if dir == "" {
		t.Skip("requires psy-node fixture")
	}
	read := func(base, name string) string {
		b, err := os.ReadFile(filepath.Join(base, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	common := read(dir, "common_circuit_data")
	proof := read(dir, "proof_with_public_inputs")
	verifier := read(dir, "verifier_only_circuit_data")
	bn := os.Getenv("PSY_BN254_FIXTURE")
	words := types.ReadProofWithPublicInputsRaw(proof).PublicInputs
	if bn != "" && !slices.Equal(words, types.ReadProofWithPublicInputsRaw(read(bn, "proof_with_public_inputs")).PublicInputs) {
		t.Fatal("public inputs differ between curves")
	}
	if types.ReadCommonCircuitDataRaw(common).PublicInputEncoding != packedUint32 || len(words) == 0 || len(words)%2 != 0 {
		t.Fatal("expected packed u32 pairs")
	}
	h := sha3.NewLegacyKeccak256()
	for i := 0; i < len(words); i += 2 {
		if words[i]>>32 != 0 || words[i+1]>>32 != 0 {
			t.Fatal("invalid public input")
		}
		if err := binary.Write(h, binary.BigEndian, [2]uint32{uint32(words[i+1]), uint32(words[i])}); err != nil {
			t.Fatal(err)
		}
	}
	expected := [32]byte(h.Sum(nil))
	r, err := ReadCircuit(ecc.BLS12_381, filepath.Join(dir, CIRCUIT_PATH))
	if err != nil {
		t.Fatal(err)
	}
	cc := r.(*cs.R1CS)
	n := cc.GetNbConstraints()
	t.Logf("constraints=%d public=%d commitments=%d domain=2^%d words=%d", n, cc.GetNbPublicVariables()-1, len(cc.GetCommitments().CommitmentIndexes()), bits.Len(uint(n-1)), len(words))
	t.Run("inner_proof", func(t *testing.T) {
		// Change a committed Merkle root without changing the public digest.
		assignment, _, err := circuitFromJSON(ecc.BLS12_381, common, proof, verifier)
		if err != nil {
			t.Fatal(err)
		}
		assignment.PublicInputs = blsPublic(expected)
		solve := func() error {
			w, err := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			return cc.IsSolved(w)
		}
		if err := solve(); err != nil {
			t.Fatal(err)
		}
		assignment.Proof.WiresCap[0] = 0
		var unsatisfied *cs.UnsatisfiedConstraintError
		if err := solve(); !errors.As(err, &unsatisfied) {
			t.Fatalf("expected constraint failure after changing wires cap, got %v", err)
		}
	})
	t.Run("groth16", func(t *testing.T) {
		var pk g16.ProvingKey
		var vk g16.VerifyingKey
		start := time.Now()
		if err = g16.Setup(cc, &pk, &vk); err != nil {
			t.Fatal(err)
		}
		t.Logf("setup=%s", time.Since(start))
		start = time.Now()
		p, d, err := ProveBLS381(cc, &pk, &vk, common, proof, verifier)
		if err != nil {
			t.Fatal(err)
		}
		if d != expected {
			t.Fatal("digest mismatch")
		}
		t.Logf("prove and self-verify=%s", time.Since(start))
		start = time.Now()
		if err = VerifyBLS381(p, &vk, expected); err != nil {
			t.Fatal(err)
		}
		t.Logf("verify=%s", time.Since(start))
		for _, i := range []int{0, 16} {
			bad := expected
			bad[i] ^= 1
			if VerifyBLS381(p, &vk, bad) == nil {
				t.Fatalf("accepted modified byte %d", i)
			}
		}
	})
}
