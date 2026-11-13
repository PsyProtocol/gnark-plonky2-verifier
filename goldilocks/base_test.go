package goldilocks

import (
	"fmt"
	"math/big"
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/zilong-dai/gnark/backend"
	"github.com/zilong-dai/gnark/backend/groth16"
	"github.com/zilong-dai/gnark/frontend"
	"github.com/zilong-dai/gnark/frontend/cs/r1cs"
	"github.com/zilong-dai/gnark/frontend/cs/scs"
	"github.com/zilong-dai/gnark/profile"
	"github.com/zilong-dai/gnark/test"
)

type canonicalAddCircuit struct {
	A, B, Sum frontend.Variable
}

func (c *canonicalAddCircuit) Define(api frontend.API) error {
	chip := New(api)
	result := chip.Add(NewVariable(c.A), NewVariable(c.B))
	api.AssertIsEqual(result.Limb, c.Sum)
	return nil
}

func TestCanonicalAddBoundaries(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &canonicalAddCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	max := new(big.Int).Sub(MODULUS, big.NewInt(1))
	values := []*big.Int{big.NewInt(0), big.NewInt(1), max}
	for _, a := range values {
		for _, b := range values {
			sum := new(big.Int).Add(a, b)
			sum.Mod(sum, MODULUS)
			witness, err := frontend.NewWitness(&canonicalAddCircuit{A: a, B: b, Sum: sum}, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err := ccs.IsSolved(witness); err != nil {
				t.Errorf("%s + %s: %v", a, b, err)
			}
		}
	}
	witness, err := frontend.NewWitness(&canonicalAddCircuit{A: max, B: 1, Sum: 1}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := ccs.IsSolved(witness); err == nil {
		t.Fatal("accepted an incorrect modular sum")
	}
}

type canonicalSubCircuit struct {
	A, B, Difference frontend.Variable
}

func (c *canonicalSubCircuit) Define(api frontend.API) error {
	chip := New(api)
	optimized := chip.Sub(NewVariable(c.A), NewVariable(c.B))
	legacy := chip.MulAdd(NewVariable(c.B), NegOne(), NewVariable(c.A))
	api.AssertIsEqual(optimized.Limb, legacy.Limb)
	api.AssertIsEqual(optimized.Limb, c.Difference)
	return nil
}

func TestCanonicalSubBoundaries(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &canonicalSubCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	max := new(big.Int).Sub(MODULUS, big.NewInt(1))
	values := []*big.Int{big.NewInt(0), big.NewInt(1), big.NewInt(2), max}
	for _, a := range values {
		for _, b := range values {
			difference := new(big.Int).Mod(new(big.Int).Sub(a, b), MODULUS)
			w, err := frontend.NewWitness(&canonicalSubCircuit{A: a, B: b, Difference: difference}, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err := ccs.IsSolved(w); err != nil {
				t.Errorf("%s - %s: %v", a, b, err)
			}
		}
	}
	w, err := frontend.NewWitness(&canonicalSubCircuit{A: 0, B: 1, Difference: 0}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := ccs.IsSolved(w); err == nil {
		t.Fatal("accepted an incorrect modular difference")
	}
}

func TestCanonicalSubGroth16(t *testing.T) {
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &canonicalSubCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.GetCommitments().CommitmentIndexes()) != 0 {
		t.Fatal("unexpected commitment")
	}
	w, err := frontend.NewWitness(&canonicalSubCircuit{A: 0, B: 1, Difference: new(big.Int).Sub(MODULUS, big.NewInt(1))}, ecc.BN254.ScalarField())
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

type TestGoldilocksRangeCheckCircuit struct {
	X frontend.Variable
}

func (c *TestGoldilocksRangeCheckCircuit) Define(api frontend.API) error {
	glApi := New(api)
	glApi.RangeCheck(NewVariable(c.X))
	return nil
}
func TestGoldilocksRangeCheck(t *testing.T) {
	assert := test.NewAssert(t)

	var circuit, witness TestGoldilocksRangeCheckCircuit

	witness.X = 1
	assert.ProverSucceeded(&circuit, &witness, test.WithCurves(ecc.BN254), test.WithBackends(backend.GROTH16), test.NoSerializationChecks())

	witness.X = 0
	assert.ProverSucceeded(&circuit, &witness, test.WithCurves(ecc.BN254), test.WithBackends(backend.GROTH16), test.NoSerializationChecks())

	witness.X = MODULUS
	assert.ProverFailed(&circuit, &witness, test.WithCurves(ecc.BN254), test.WithBackends(backend.GROTH16), test.NoSerializationChecks())

	one := big.NewInt(1)
	maxValidVal := new(big.Int).Sub(MODULUS, one)
	witness.X = maxValidVal
	assert.ProverSucceeded(&circuit, &witness, test.WithCurves(ecc.BN254), test.WithBackends(backend.GROTH16))
}

type uint32RangeCircuit struct {
	X frontend.Variable
}

func (c *uint32RangeCircuit) Define(api frontend.API) error {
	New(api).RangeCheckWithMaxBits(NewVariable(c.X), 32)
	return nil
}

func TestNativeRangeCheckUint32(t *testing.T) {
	t.Setenv("USE_BIT_DECOMPOSITION_RANGE_CHECK", "")
	field := ecc.BN254.ScalarField()
	cs, err := frontend.Compile(field, r1cs.NewBuilder, &uint32RangeCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []uint64{1<<32 - 1, 1 << 32} {
		witness, err := frontend.NewWitness(&uint32RangeCircuit{X: x}, field)
		if err != nil {
			t.Fatal(err)
		}
		if ok := cs.IsSolved(witness) == nil; ok != (x < 1<<32) {
			t.Errorf("x=%d: solved=%t", x, ok)
		}
	}
}

type TestGoldilocksRangeCheckBenchmarkCircuit struct {
	X []frontend.Variable
}

func (c *TestGoldilocksRangeCheckBenchmarkCircuit) Define(api frontend.API) error {
	glApi := New(api)
	for _, x := range c.X {
		glApi.RangeCheck(NewVariable(x))
		glApi.Reduce(NewVariable(x))

	}
	return nil
}

func BenchmarkGoldilocksRangeCheck(b *testing.B) {
	var sizes = []int{5, 10, 15}
	for i := 0; i < len(sizes); i++ {
		var circuit, witness TestGoldilocksRangeCheckBenchmarkCircuit
		circuit.X = make([]frontend.Variable, 2<<sizes[i])
		witness.X = make([]frontend.Variable, 2<<sizes[i])
		for j := 0; j < len(circuit.X); j++ {
			witness.X[j] = 1
		}
		p := profile.Start()
		r1cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &circuit)
		if err != nil {
			fmt.Println("error in building circuit", err)
			os.Exit(1)
		}
		p.Stop()
		p.Top()
		println("r1cs.GetNbCoefficients(): ", r1cs.GetNbCoefficients())
		println("r1cs.GetNbConstraints(): ", r1cs.GetNbConstraints())
		println("r1cs.GetNbSecretVariables(): ", r1cs.GetNbSecretVariables())
		println("r1cs.GetNbPublicVariables(): ", r1cs.GetNbPublicVariables())
		println("r1cs.GetNbInternalVariables(): ", r1cs.GetNbInternalVariables())
	}
}

type TestGoldilocksMulAddCircuit struct {
	X, Y, Z        frontend.Variable
	ExpectedResult frontend.Variable
}

func (c *TestGoldilocksMulAddCircuit) Define(api frontend.API) error {
	glApi := New(api)
	calculateValue := glApi.MulAdd(NewVariable(c.X), NewVariable(c.Y), NewVariable(c.Z))
	api.AssertIsEqual(calculateValue.Limb, c.ExpectedResult)
	return nil
}

func TestGoldilocksMulAdd(t *testing.T) {
	assert := test.NewAssert(t)

	var circuit, witness TestGoldilocksMulAddCircuit

	witness.X = 1
	witness.Y = 2
	witness.Z = 3
	witness.ExpectedResult = 5
	assert.ProverSucceeded(&circuit, &witness, test.WithCurves(ecc.BN254), test.WithBackends(backend.GROTH16), test.NoFuzzing())

	bigOperand := new(big.Int).SetUint64(9223372036854775808)
	expectedValue, _ := new(big.Int).SetString("18446744068340842500", 10)

	witness.X = bigOperand
	witness.Y = bigOperand
	witness.Z = 3
	witness.ExpectedResult = expectedValue
	assert.ProverSucceeded(&circuit, &witness, test.WithCurves(ecc.BN254), test.WithBackends(backend.GROTH16), test.NoFuzzing())
}
