package gates

import (
	"math/bits"

	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/zilong-dai/gnark/frontend"
)

type EvaluateGatesChip struct {
	api frontend.API

	gates              []Gate
	numGateConstraints uint64

	selectorsInfo SelectorsInfo
}

func NewEvaluateGatesChip(
	api frontend.API,
	gates []Gate,
	numGateConstraints uint64,
	selectorsInfo SelectorsInfo,
) *EvaluateGatesChip {
	return &EvaluateGatesChip{
		api: api,

		gates:              gates,
		numGateConstraints: numGateConstraints,

		selectorsInfo: selectorsInfo,
	}
}

func (g *EvaluateGatesChip) computeFilter(
	row uint64,
	groupRange Range,
	s gl.QuadraticExtensionVariable,
	manySelector bool,
) gl.QuadraticExtensionVariable {
	glApi := gl.New(g.api)
	product := gl.OneExtension()
	for i := groupRange.start; i < groupRange.end; i++ {
		if i == uint64(row) {
			continue
		}
		tmp := gl.NewQuadraticExtensionVariable(gl.NewVariable(i), gl.Zero())
		product = glApi.MulExtension(product, glApi.SubExtension(tmp, s))
	}

	if manySelector {
		tmp := gl.NewQuadraticExtensionVariable(gl.NewVariable(UNUSED_SELECTOR), gl.Zero())
		product = glApi.MulExtension(product, glApi.SubExtension(tmp, s))
	}

	return product
}

// selectorFilters returns the product excluding each row in the group. The
// prefix may also contain the unused-selector factor. No divisions are used,
// so the products remain defined when the selector equals a row or the sentinel.
func selectorFilters(chip *gl.Chip, group Range, selector gl.QuadraticExtensionVariable, multiple bool) []gl.QuadraticExtensionVariable {
	size := int(group.end - group.start)
	filters := make([]gl.QuadraticExtensionVariable, size)
	if size == 1 && !multiple {
		filters[0] = gl.OneExtension()
		return filters
	}
	negativeImag := chip.Sub(gl.Zero(), selector[1])
	factor := func(row uint64) gl.QuadraticExtensionVariable {
		return gl.NewQuadraticExtensionVariable(chip.Sub(gl.NewVariable(row), selector[0]), negativeImag)
	}
	filters[0] = gl.OneExtension()
	if multiple {
		filters[0] = factor(UNUSED_SELECTOR)
	}
	if size == 1 {
		return filters
	}
	factors := make([]gl.QuadraticExtensionVariable, size)
	for i := range factors {
		factors[i] = factor(group.start + uint64(i))
	}
	// Initially filters[i] is the product strictly to the left of i.
	for i := 1; i < size; i++ {
		if i == 1 && !multiple {
			filters[i] = factors[0]
		} else {
			filters[i] = chip.MulExtension(filters[i-1], factors[i-1])
		}
	}
	suffix := factors[size-1]
	for i := size - 2; i > 0; i-- {
		filters[i] = chip.MulExtension(filters[i], suffix)
		suffix = chip.MulExtension(factors[i], suffix)
	}
	if multiple {
		filters[0] = chip.MulExtension(filters[0], suffix)
	} else {
		filters[0] = suffix
	}
	return filters
}

func (g *EvaluateGatesChip) EvaluateGateConstraints(vars EvaluationVars) []gl.QuadraticExtensionVariable {
	chip := gl.New(g.api)
	sums := make([]gl.QuadraticExtensionVariable, g.numGateConstraints)
	counts := make([]uint64, len(sums))
	for i := range sums {
		sums[i] = gl.ZeroExtension()
	}

	selectors := vars.localConstants
	groups := g.selectorsInfo.groups
	filters := make([][]gl.QuadraticExtensionVariable, len(groups))
	vars.RemovePrefix(g.selectorsInfo.NumSelectors())
	for row, gate := range g.gates {
		index := g.selectorsInfo.selectorIndices[row]
		group := groups[index]
		var filter gl.QuadraticExtensionVariable
		if uint64(row) >= group.start && uint64(row) < group.end {
			if filters[index] == nil {
				filters[index] = selectorFilters(chip, group, selectors[index], len(groups) > 1)
			}
			filter = filters[index][uint64(row)-group.start]
		} else {
			filter = g.computeFilter(uint64(row), group, selectors[index], len(groups) > 1)
		}
		terms := gate.EvalUnfiltered(g.api, chip, vars)
		if len(terms) > len(sums) {
			panic("num_constraints() gave too low of a number")
		}
		for col, term := range terms {
			sums[col] = chip.MulAddExtensionNoReduce(term, filter, sums[col])
			counts[col]++
		}
	}

	// A canonical extension product has coefficients below 8*p² and 2*p².
	// Summing n products needs at most ceil(log2(n)) extra quotient bits.
	// Even for a uint64 count, the rounded quotient fits 144 bits, so the
	// reduction equality fits 208 bits on the supported host fields.
	for col, n := range counts {
		if n > 0 {
			extra := uint64(bits.Len64(n - 1))
			sums[col] = gl.NewQuadraticExtensionVariable(
				chip.ReduceWithBound(sums[col][0], 67+extra),
				chip.ReduceWithBound(sums[col][1], 65+extra),
			)
		}
	}
	return sums
}
