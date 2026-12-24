package fri

import (
	"math/big"
	"testing"

	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type subgroupExponentCircuit struct {
	Bits     [8]frontend.Variable
	Expected frontend.Variable
}

func (c *subgroupExponentCircuit) Define(api frontend.API) error {
	f := &Chip{api: api, gl: gl.New(api)}
	result := f.scaledExpFromBits(goldilocks.One(), gl.PrimitiveRootOfUnity(16), c.Bits[:])
	api.AssertIsEqual(result.Limb, c.Expected)
	return nil
}

func TestSubgroupExponent(t *testing.T) {
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &subgroupExponentCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.GetCommitments().CommitmentIndexes()) != 0 {
		t.Fatal("unexpected commitment")
	}
	base := gl.PrimitiveRootOfUnity(16)
	var baseInt big.Int
	base.BigInt(&baseInt)
	var assignment subgroupExponentCircuit
	for _, exponent := range []int{0, 1, 2, 17, 85, 127, 128, 255} {
		for i := range assignment.Bits {
			assignment.Bits[i] = (exponent >> i) & 1
		}
		assignment.Expected = new(big.Int).Exp(&baseInt, big.NewInt(int64(exponent)), gl.MODULUS)
		w, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		if err := cs.IsSolved(w); err != nil {
			t.Fatalf("exponent %d: %v", exponent, err)
		}
	}
	assignment.Bits[0] = 2
	w, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.IsSolved(w); err == nil {
		t.Fatal("accepted a non-boolean exponent bit")
	}
	assignment.Bits[0] = 1
	w, err = frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := groth16.Setup(cs)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := groth16.Prove(cs, pk, w)
	if err != nil {
		t.Fatal(err)
	}
	public, err := w.Public()
	if err != nil {
		t.Fatal(err)
	}
	if err := groth16.Verify(proof, vk, public); err != nil {
		t.Fatal(err)
	}
}

// Check the generator coset and bit order for every possible tail width.
type subgroupPointCircuit struct {
	Bits   [9]frontend.Variable
	Points [10]frontend.Variable
}

func (c *subgroupPointCircuit) Define(api frontend.API) error {
	f := &Chip{api: api, gl: gl.New(api)}
	for width, expected := range c.Points {
		point := f.calculateSubgroupX(c.Bits[:width], 16)
		api.AssertIsEqual(point.Limb, expected)
	}
	return nil
}

func TestSubgroupPointWindowTails(t *testing.T) {
	t.Setenv("USE_BIT_DECOMPOSITION_RANGE_CHECK", "true")
	field := ecc.BN254.ScalarField()
	cs, err := frontend.Compile(field, r1cs.NewBuilder, &subgroupPointCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	root := gl.PrimitiveRootOfUnity(16)
	for index := 0; index < 512; index++ {
		var assignment subgroupPointCircuit
		exponent := int64(0)
		assignment.Points[0] = gl.MULTIPLICATIVE_GROUP_GENERATOR.Uint64()
		for i := range assignment.Bits {
			bit := int64(index >> i & 1)
			assignment.Bits[i] = bit
			exponent = 2*exponent + bit
			var point goldilocks.Element
			point.Exp(root, big.NewInt(exponent))
			point.Mul(&point, &gl.MULTIPLICATIVE_GROUP_GENERATOR)
			assignment.Points[i+1] = point.Uint64()
		}
		witness, err := frontend.NewWitness(&assignment, field)
		if err != nil {
			t.Fatal(err)
		}
		if err := cs.IsSolved(witness); err != nil {
			t.Fatalf("index %d: %v", index, err)
		}
	}
}

type friLookupCircuit struct {
	Bits [5]frontend.Variable
	Index frontend.Variable
}

func (c *friLookupCircuit) Define(api frontend.API) error {
	chip := gl.New(api)
	for width := 0; width <= len(c.Bits); width++ {
		cap := make([]frontend.Variable, 1<<width)
		evals := make([]gl.QuadraticExtensionVariable, len(cap))
		for i := range cap {
			cap[i] = i
			evals[i] = gl.NewQuadraticExtensionVariable(gl.NewVariable(i), gl.NewVariable(i+1))
		}
		index := c.Bits[:width]
		entry := lookupCap(api, index, cap)
		eval := lookup(index, evals, chip.Lookup2, chip.Lookup)
		want := frontend.Variable(0)
		if width != 0 {
			want = api.FromBinary(index...)
		}
		api.AssertIsEqual(entry, want)
		api.AssertIsEqual(eval[0].Limb, want)
		api.AssertIsEqual(eval[1].Limb, api.Add(want, 1))
		if width == len(c.Bits) {
			api.AssertIsEqual(entry, c.Index)
		}
	}
	return nil
}

func TestFriLookup(t *testing.T) {
	field := ecc.BN254.ScalarField()
	cs, err := frontend.Compile(field, r1cs.NewBuilder, &friLookupCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 32; i++ {
		assignment := friLookupCircuit{Index: i}
		for j := range assignment.Bits {
			assignment.Bits[j] = (i >> j) & 1
		}
		w, err := frontend.NewWitness(&assignment, field)
		if err != nil {
			t.Fatal(err)
		}
		if err := cs.IsSolved(w); err != nil {
			t.Fatalf("index %d: %v", i, err)
		}
	}
}
