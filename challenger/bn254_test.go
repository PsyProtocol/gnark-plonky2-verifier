package challenger

import (
	"testing"

	"github.com/cf/gnark-plonky2-verifier/fri"
	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/cf/gnark-plonky2-verifier/types"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/zilong-dai/gnark/frontend"
	"github.com/zilong-dai/gnark/frontend/cs/r1cs"
)

type bn254Vector struct {
	Word, Digest frontend.Variable
}

func (v *bn254Vector) Define(api frontend.API) error {
	c := NewChipForTranscript(api, types.BN254PoseidonV1)
	for _, x := range []frontend.Variable{0, 1, v.Word, 0} {
		c.observeElement(gl.NewVariable(x), checkCanonicalInput)
	}
	c.ObserveBN254Hash(v.Digest)
	// From the Rust Challenger with Goldilocks words [0, 1, p-1, 0] and digest 123.
	api.AssertIsEqual(c.GetChallenge().Limb, uint64(590614735438885421))
	c.ObserveElement(gl.Zero())
	for _, want := range []uint64{4183441491652392366, 3368158291739547510, 8395597197267162609, 1661483074701724476} {
		api.AssertIsEqual(c.GetChallenge().Limb, want)
	}
	return nil
}

func TestBN254TranscriptVector(t *testing.T) {
	field := ecc.BN254.ScalarField()
	cs, err := frontend.Compile(field, r1cs.NewBuilder, &bn254Vector{})
	if err != nil {
		t.Fatal(err)
	}
	witness, err := frontend.NewWitness(&bn254Vector{Word: gl.MODULUS.Uint64() - 1, Digest: 123}, field)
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
