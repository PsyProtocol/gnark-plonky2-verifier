package gates

import (
	"testing"

	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/zilong-dai/gnark/frontend"
	"github.com/zilong-dai/gnark/frontend/cs/r1cs"
)

type filteredColumnsCircuit struct {
	Selector, Wire gl.QuadraticExtensionVariable
}

func (c *filteredColumnsCircuit) Define(api frontend.API) error {
	chip := gl.New(api)
	chip.RangeCheckQE(c.Selector)
	chip.RangeCheckQE(c.Wire)
	// Exercise a single group and multiple groups, including a singleton.
	// Vary gate widths so the three columns have different term counts.
	gateList := []Gate{NewConstantGate(2), NewConstantGate(1), NewConstantGate(1), NewConstantGate(2)}
	for _, info := range []*SelectorsInfo{
		NewSelectorsInfo([]uint64{0, 0, 0, 0}, []uint64{0}, []uint64{4}),
		NewSelectorsInfo([]uint64{0, 0, 0, 1}, []uint64{0, 3}, []uint64{3, 4}),
	} {
		evaluator := NewEvaluateGatesChip(api, gateList, 3, *info)
		constants := make([]gl.QuadraticExtensionVariable, info.NumSelectors())
		for i := range constants {
			constants[i] = c.Selector
		}
		constants = append(constants, gl.ZeroExtension(), gl.OneExtension())
		vars := EvaluationVars{localConstants: constants, localWires: []gl.QuadraticExtensionVariable{c.Wire, c.Wire}}
		actual := evaluator.EvaluateGateConstraints(vars)
		vars.RemovePrefix(info.NumSelectors())
		expected := [3]gl.QuadraticExtensionVariable{gl.ZeroExtension(), gl.ZeroExtension(), gl.ZeroExtension()}
		for row, gate := range gateList {
			group := info.groups[info.selectorIndices[row]]
			filter := evaluator.computeFilter(uint64(row), group, c.Selector, info.NumSelectors() > 1)
			for col, term := range gate.EvalUnfiltered(api, chip, vars) {
				expected[col] = chip.AddExtension(expected[col], chip.MulExtension(term, filter))
			}
		}
		for col := range actual {
			chip.AssertIsEqualExtension(actual[col], expected[col])
		}
	}
	return nil
}

func TestFilteredColumnsMatchRowProducts(t *testing.T) {
	t.Setenv("USE_BIT_DECOMPOSITION_RANGE_CHECK", "true")
	field := ecc.BN254.ScalarField()
	cs, err := frontend.Compile(field, r1cs.NewBuilder, &filteredColumnsCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	for _, selector := range [][2]uint64{{0, 0}, {1, 0}, {2, 0}, {3, 0}, {UNUSED_SELECTOR, 0}, {gl.MODULUS.Uint64() - 1, gl.MODULUS.Uint64() - 1}} {
		assignment := filteredColumnsCircuit{
			Selector: gl.NewQuadraticExtensionVariable(gl.NewVariable(selector[0]), gl.NewVariable(selector[1])),
			Wire:     gl.NewQuadraticExtensionVariable(gl.One(), gl.One()),
		}
		w, err := frontend.NewWitness(&assignment, field)
		if err != nil {
			t.Fatal(err)
		}
		if err := cs.IsSolved(w); err != nil {
			t.Fatalf("selector %v: %v", selector, err)
		}
	}
}
