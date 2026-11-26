package poseidon

import (
	"math/big"

	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/zilong-dai/gnark/frontend"
)

// Between S-boxes every lane is affine in the initial state and the S-box
// outputs seen so far. Column zero holds the constant term.
const firstSBoxColumn = 1 + SPONGE_WIDTH

type partialCoefficients [firstSBoxColumn + N_PARTIAL_ROUNDS]goldilocks.Element

type partialRoundRow struct {
	coefficients [firstSBoxColumn + N_PARTIAL_ROUNDS]uint64
	quotientBits uint64
}

// The first rows yield the input to each partial S-box. The last rows yield
// the state entering the next group of full rounds.
type partialRoundPlan [N_PARTIAL_ROUNDS + SPONGE_WIDTH]partialRoundRow

func buildPartialRoundPlan() *partialRoundPlan {
	validateMdsCoefficients()
	var state [SPONGE_WIDTH]partialCoefficients
	for lane := range state {
		state[lane][1+lane] = goldilocks.One()
	}
	plan := new(partialRoundPlan)
	for round := 0; round < N_PARTIAL_ROUNDS; round++ {
		for lane := range state {
			index := (HALF_N_FULL_ROUNDS+round)*SPONGE_WIDTH + lane
			constant := canonicalRoundConstant(ALL_ROUND_CONSTANTS[index])
			value := goldilocks.NewElement(constant)
			state[lane][0].Add(&state[lane][0], &value)
		}
		plan[round] = boundPartialRow(state[0])
		state[0] = partialCoefficients{}
		state[0][firstSBoxColumn+round] = goldilocks.One()

		var next [SPONGE_WIDTH]partialCoefficients
		for dst := range next {
			for src := range state {
				weight := MDS_MATRIX_CIRC_VARS[(src+SPONGE_WIDTH-dst)%SPONGE_WIDTH].(uint64)
				if src == dst {
					weight += MDS_MATRIX_DIAG_VARS[dst].(uint64)
				}
				coefficient := goldilocks.NewElement(weight)
				for col := range state[src] {
					var product goldilocks.Element
					product.Mul(&state[src][col], &coefficient)
					next[dst][col].Add(&next[dst][col], &product)
				}
			}
		}
		state = next
	}
	for lane := range state {
		plan[N_PARTIAL_ROUNDS+lane] = boundPartialRow(state[lane])
	}
	return plan
}

func boundPartialRow(coefficients partialCoefficients) partialRoundRow {
	// The preceding lazy MDS has row sum <= 264 and 64-bit inputs.
	// Partial S-box outputs also fit in 64 bits, including noncanonical
	// representatives. Bound the actual integer sum before reducing it.
	max64 := new(big.Int).SetUint64(^uint64(0))
	maxMDS := new(big.Int).Mul(max64, big.NewInt(264))
	var row partialRoundRow
	var sum, term big.Int
	for col := range coefficients {
		value := coefficients[col].Uint64()
		row.coefficients[col] = value
		term.SetUint64(value)
		switch {
		case col >= firstSBoxColumn:
			term.Mul(&term, max64)
		case col > 0:
			term.Mul(&term, maxMDS)
		}
		sum.Add(&sum, &term)
	}
	row.quotientBits = uint64(sum.Quo(&sum, gl.MODULUS).BitLen())
	if row.quotientBits > 80 {
		panic("partial-round quotient exceeds 80 bits")
	}
	return row
}

func (c *GoldilocksChip) partialRounds(state GoldilocksState, roundCounter *int) GoldilocksState {
	if c.partialPlan == nil {
		c.partialPlan = buildPartialRoundPlan()
	}
	var values [firstSBoxColumn + N_PARTIAL_ROUNDS]frontend.Variable
	for lane := range state {
		values[1+lane] = state[lane].Limb
	}
	for i, row := range c.partialPlan {
		var sum frontend.Variable = row.coefficients[0]
		for col, coefficient := range row.coefficients[1:] {
			if coefficient != 0 {
				sum = c.api.MulAcc(sum, values[col+1], coefficient)
			}
		}
		reduced := c.gl.ReduceWithBound(gl.NewVariable(sum), row.quotientBits)
		if i < N_PARTIAL_ROUNDS {
			values[firstSBoxColumn+i] = c.sBoxMonomialWithOutputBound(reduced, true, true).Limb
		} else {
			state[i-N_PARTIAL_ROUNDS] = reduced
		}
	}
	*roundCounter += N_PARTIAL_ROUNDS
	return state
}
