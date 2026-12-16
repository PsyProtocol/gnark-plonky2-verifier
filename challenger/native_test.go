package challenger

import (
	"strings"
	"testing"

	"github.com/cf/gnark-plonky2-verifier/fri"
	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/cf/gnark-plonky2-verifier/types"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type nativeTranscriptVector struct {
	Word, Digest frontend.Variable
}

func (v *nativeTranscriptVector) Define(api frontend.API) error {
	version := types.BN254PoseidonV1
	first := uint64(590614735438885421)
	next := []uint64{4183441491652392366, 3368158291739547510, 8395597197267162609, 1661483074701724476}
	if api.Compiler().Field().Cmp(ecc.BLS12_381.ScalarField()) == 0 {
		version = types.BLS381PoseidonV1
		first = 13024771769853557622
		next = []uint64{4892412717721176109, 14172717941395660635, 14250448456164154256, 9744981909589256447, 4756276889070007505}
	}
	c := NewChipForTranscript(api, version)
	for _, x := range []frontend.Variable{0, 1, v.Word, 0} {
		c.observeElement(gl.NewVariable(x), checkCanonicalInput)
	}
	c.ObserveNativeHash(v.Digest)
	// From the Rust Challenger with Goldilocks words [0, 1, p-1, 0] and digest 123.
	api.AssertIsEqual(c.GetChallenge().Limb, first)
	c.ObserveElement(gl.Zero())
	for _, want := range next {
		api.AssertIsEqual(c.GetChallenge().Limb, want)
	}
	return nil
}

func TestBN254TranscriptVector(t *testing.T) {
	checkVector(t, ecc.BN254)
}
func TestBLSWrapperTranscript(t *testing.T) { checkVector(t, ecc.BLS12_381) }
func checkVector(t *testing.T, curve ecc.ID) {
	field := curve.ScalarField()
	cs, err := frontend.Compile(field, r1cs.NewBuilder, &nativeTranscriptVector{})
	if err != nil {
		t.Fatal(err)
	}
	witness, err := frontend.NewWitness(&nativeTranscriptVector{Word: gl.MODULUS.Uint64() - 1, Digest: 123}, field)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.IsSolved(witness); err != nil {
		t.Fatal(err)
	}
}

type bn254CheckedOpening struct {
	Real, Imag frontend.Variable
}

func (v *bn254CheckedOpening) Define(api frontend.API) error {
	c := NewChipForTranscript(api, types.BN254PoseidonV1)
	opening := gl.NewQuadraticExtensionVariable(gl.NewVariable(v.Real), gl.NewVariable(v.Imag))
	c.ObserveCheckedOpenings(fri.Openings{Batches: []fri.OpeningBatch{
		{Values: []gl.QuadraticExtensionVariable{opening}},
	}})
	// Squeeze to absorb both buffered words. Any resulting challenge is valid here.
	c.GetChallenge()
	return nil
}

func TestBN254CheckedOpeningRange(t *testing.T) {
	field := ecc.BN254.ScalarField()
	cs, err := frontend.Compile(field, r1cs.NewBuilder, &bn254CheckedOpening{})
	if err != nil {
		t.Fatal(err)
	}
	p := gl.MODULUS.Uint64()
	for _, tc := range []struct {
		name       string
		real, imag uint64
		valid      bool
	}{
		{"zero", 0, 0, true},
		{"largest canonical", p - 1, p - 1, true},
		{"real at modulus", p, p - 1, false},
		{"imaginary at modulus", p - 1, p, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			witness, err := frontend.NewWitness(&bn254CheckedOpening{Real: tc.real, Imag: tc.imag}, field)
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.IsSolved(witness); (err == nil) != tc.valid {
				t.Fatalf("real=%#x imaginary=%#x: expected valid=%t, solver error=%v", tc.real, tc.imag, tc.valid, err)
			}
		})
	}
}

type mismatchedTranscript struct {
	Version string `gnark:"-"`
}

func (c *mismatchedTranscript) Define(api frontend.API) error {
	NewChipForTranscript(api, c.Version)
	return nil
}

func TestTranscriptFieldMismatch(t *testing.T) {
	for curve, version := range map[ecc.ID]string{ecc.BN254: types.BLS381PoseidonV1, ecc.BLS12_381: types.BN254PoseidonV1} {
		_, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &mismatchedTranscript{Version: version})
		if err == nil || !strings.Contains(err.Error(), "wrapper field and transcript mismatch") {
			t.Fatalf("curve %v, transcript %s: %v", curve, version, err)
		}
	}
}
