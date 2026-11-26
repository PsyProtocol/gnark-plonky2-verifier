package poseidon

import gl "github.com/cf/gnark-plonky2-verifier/goldilocks"

func (c *GoldilocksChip) refFullRounds(state GoldilocksState, roundCounter *int) GoldilocksState {
	for i := 0; i < HALF_N_FULL_ROUNDS; i++ {
		state = c.refConstantLayer(state, roundCounter)
		state = c.sBoxLayer(state)
		state = c.mdsLayer(state)
		*roundCounter += 1
	}
	return state
}

func (c *GoldilocksChip) refPartialRounds(state GoldilocksState, roundCounter *int) GoldilocksState {
	if SPONGE_WIDTH != 12 || N_PARTIAL_ROUNDS != 22 || c.api.Compiler().FieldBitLen() < 209 {
		panic("lazy partial-round bounds require width 12, 22 rounds and a host field larger than 2^208")
	}
	state = c.refPartialFirstConstantLayer(state)
	state = c.mdsPartialLayerInit(state)

	for i := 0; i < N_PARTIAL_ROUNDS; i++ {
		state[0] = c.refSBoxMonomial(state[0])
		state[0] = c.gl.Add(state[0], gl.NewVariable(FAST_PARTIAL_ROUND_CONSTANTS[i]))
		state = c.mdsPartialLayerFast(state, i)
	}

	// Lanes 1..11 start canonical and gain at most 22 products of two
	// uint64-sized values; each is below 2^133 and its quotient is <2^70.
	for i := 1; i < SPONGE_WIDTH; i++ {
		state[i] = c.gl.ReduceWithMaxBits(state[i], 80)
	}

	*roundCounter += N_PARTIAL_ROUNDS

	return state
}

func (c *GoldilocksChip) refConstantLayer(state GoldilocksState, roundCounter *int) GoldilocksState {
	for i := 0; i < 12; i++ {
		if i < SPONGE_WIDTH {
			roundConstant := ALL_ROUND_CONSTANTS[i+SPONGE_WIDTH*(*roundCounter)]
			state[i] = c.gl.Add(state[i], gl.NewVariable(roundConstant))
		}
	}
	return state
}

func (c *GoldilocksChip) refPartialFirstConstantLayer(state GoldilocksState) GoldilocksState {
	for i := 0; i < 12; i++ {
		if i < SPONGE_WIDTH {
			state[i] = c.gl.Add(state[i], gl.NewVariable(FAST_PARTIAL_FIRST_ROUND_CONSTANT[i]))
		}
	}
	return state
}

func (c *GoldilocksChip) refSBoxMonomial(x gl.Variable) gl.Variable {
	// The S-box input and each reduced intermediate are canonical Goldilocks
	// elements. Each unreduced product is therefore less than p^3, so its
	// quotient by p is less than p^2 < 2^128. Keep the bound aligned to 16
	// bits for the commitment-based range checker as well.
	const quotientBits = 128
	x2 := c.gl.MulNoReduce(x, x)
	x3 := c.gl.MulNoReduce(x, x2)
	x3 = c.gl.ReduceWithMaxBits(x3, quotientBits)
	x6 := c.gl.MulNoReduce(x3, x3)
	x7 := c.gl.MulNoReduce(x, x6)
	return c.gl.ReduceWithMaxBits(x7, quotientBits)
}

func (c *GoldilocksChip) partialFirstConstantLayer(state GoldilocksState) GoldilocksState {
	for i := 0; i < 12; i++ {
		if i < SPONGE_WIDTH {
			state[i] = c.gl.AddNoReduce(state[i], gl.NewVariable(canonicalRoundConstant(FAST_PARTIAL_FIRST_ROUND_CONSTANT[i])))
		}
	}
	return state
}

func (c *GoldilocksChip) mdsPartialLayerInit(state GoldilocksState) GoldilocksState {
	var result GoldilocksState
	for i := 0; i < 12; i++ {
		result[i] = gl.Zero()
	}

	result[0] = state[0]

	for r := 1; r < 12; r++ {
		if r < SPONGE_WIDTH {
			for d := 1; d < 12; d++ {
				if d < SPONGE_WIDTH {
					t := FAST_PARTIAL_ROUND_INITIAL_MATRIX[r-1][d-1]
					result[d] = c.gl.MulAddNoReduce(state[r], gl.NewVariable(t), result[d])
				}
			}
		}
	}

	// result[0] is below 266p. Each other entry is a sum of 11 products of
	// elements below 266p and uint64 constants; its quotient is below 2^76.
	for i := 1; i < 12; i++ {
		result[i] = c.gl.ReduceWithBound(result[i], 76)
	}

	return result
}

func (c *GoldilocksChip) mdsPartialLayerFast(state GoldilocksState, r int) GoldilocksState {
	dSum := gl.Zero()
	for i := 1; i < 12; i++ {
		if i < SPONGE_WIDTH {
			t := FAST_PARTIAL_ROUND_W_HATS_VARS[r][i-1]
			if _, ok := t.(uint64); !ok {
				panic("lazy partial-round weight must be a uint64 constant")
			}
			dSum = c.gl.MulAddNoReduce(state[i], gl.NewVariable(t), dSum)
		}
	}

	if _, ok := MDS0TO0_VAR.(uint64); !ok {
		panic("lazy partial-round diagonal must be a uint64 constant")
	}
	d := c.gl.MulAddNoReduce(state[0], gl.NewVariable(MDS0TO0_VAR), dSum)
	// The 11 lazy lanes are each <2^134, and each coefficient is <2^64.
	// The sum is <2^202, so the quotient is <2^139 and no host-field
	// wraparound is possible (including quotient * Goldilocks modulus).
	d = c.gl.ReduceWithBound(d, 139)

	var result GoldilocksState
	for i := 0; i < SPONGE_WIDTH; i++ {
		result[i] = gl.NewVariable(0)
	}

	result[0] = d

	for i := 1; i < 12; i++ {
		if i < SPONGE_WIDTH {
			t := FAST_PARTIAL_ROUND_VS[r][i-1]
			if _, ok := t.(uint64); !ok {
				panic("lazy partial-round coefficient must be a uint64 constant")
			}
			result[i] = c.gl.MulAddNoReduce(state[0], gl.NewVariable(t), state[i])
		}
	}

	return result
}
