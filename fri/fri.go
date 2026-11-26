package fri

import (
	"fmt"
	"math"
	"math/big"
	"math/bits"

	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/cf/gnark-plonky2-verifier/poseidon"
	"github.com/cf/gnark-plonky2-verifier/types"
	"github.com/cf/gnark-plonky2-verifier/variables"
	"github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/zilong-dai/gnark/frontend"
)

type Chip struct {
	api               frontend.API             `gnark:"-"`
	gl                *gl.Chip                 `gnark:"-"`
	poseidonBN254Chip *poseidon.BN254Chip      `gnark:"-"`
	commonData        *types.CommonCircuitData `gnark:"-"`
	friParams         *types.FriParams         `gnark:"-"`
}

func NewChip(
	api frontend.API,
	commonData *types.CommonCircuitData,
	friParams *types.FriParams,
) *Chip {
	poseidonBN254Chip := poseidon.NewBN254Chip(api)
	return &Chip{
		api:               api,
		poseidonBN254Chip: poseidonBN254Chip,
		commonData:        commonData,
		friParams:         friParams,
		gl:                gl.New(api),
	}
}

func (f *Chip) GetInstance(zeta gl.QuadraticExtensionVariable) InstanceInfo {
	zetaBatch := BatchInfo{
		Point:       zeta,
		Polynomials: friAllPolys(f.commonData),
	}

	g := gl.PrimitiveRootOfUnity(f.commonData.DegreeBits)
	zetaNext := f.gl.MulExtension(
		gl.NewVariable(g.Uint64()).ToQuadraticExtension(),
		zeta,
	)

	zetaNextBatch := BatchInfo{
		Point:       zetaNext,
		Polynomials: friZSPolys(f.commonData),
	}

	return InstanceInfo{
		Oracles: friOracles(f.commonData),
		Batches: []BatchInfo{zetaBatch, zetaNextBatch},
	}
}

func (f *Chip) ToOpenings(c variables.OpeningSet) Openings {
	values := c.Constants                         // num_constants + 1
	values = append(values, c.PlonkSigmas...)     // num_routed_wires
	values = append(values, c.Wires...)           // num_wires
	values = append(values, c.PlonkZs...)         // num_challenges
	values = append(values, c.PartialProducts...) // num_challenges * num_partial_products
	values = append(values, c.QuotientPolys...)   // num_challenges * quotient_degree_factor
	zetaBatch := OpeningBatch{Values: values}
	zetaNextBatch := OpeningBatch{Values: c.PlonkZsNext}
	return Openings{Batches: []OpeningBatch{zetaBatch, zetaNextBatch}}
}

func (f *Chip) assertLeadingZeros(powWitness gl.Variable, friConfig types.FriConfig) {
	// Asserts that powWitness'es big-endian bit representation has at least friConfig.ProofOfWorkBits leading zeros.
	// Note that this is assuming that the Goldilocks field is being used.  Specfically that the
	// field is 64 bits long.
	f.gl.RangeCheckWithMaxBits(powWitness, 64-friConfig.ProofOfWorkBits)
}

func (f *Chip) fromOpeningsAndAlpha(
	openings *Openings,
	alpha gl.QuadraticExtensionVariable,
) []gl.QuadraticExtensionVariable {
	// One reduced opening for all openings evaluated at point Zeta.
	// Another one for all openings evaluated at point Zeta * Omega (which is only PlonkZsNext polynomial)

	reducedOpenings := make([]gl.QuadraticExtensionVariable, 0, 2)
	for _, batch := range openings.Batches {
		reducedOpenings = append(reducedOpenings, f.gl.ReduceWithPowers(batch.Values, alpha))
	}

	return reducedOpenings
}

func (f *Chip) verifyMerkleProofToCapWithCapIndex(
	leafData []gl.Variable,
	leafIndexBits []frontend.Variable,
	capIndexBits []frontend.Variable,
	merkleCap variables.FriMerkleCap,
	proof *variables.FriMerkleProof,
) {
	currentDigest := f.poseidonBN254Chip.HashOrNoop(leafData)
	for i, sibling := range proof.Siblings {
		bit := leafIndexBits[i]

		var inputs poseidon.BN254State
		inputs[0] = frontend.Variable(0)
		inputs[1] = frontend.Variable(0)
		inputs[2] = f.api.Select(bit, sibling, currentDigest)
		inputs[3] = f.api.Select(bit, currentDigest, sibling)
		state := f.poseidonBN254Chip.Poseidon(inputs)

		currentDigest = state[0]
	}

	// We assume that the cap_height is 4.  Create two levels of the Lookup2 circuit
	if len(capIndexBits) != 4 || len(merkleCap) != 16 {
		errorMsg, _ := fmt.Printf(
			"capIndexBits length should be 4 and the merkleCap length should be 16.  Actual values (capIndexBits: %d, merkleCap: %d)\n",
			len(capIndexBits),
			len(merkleCap),
		)
		panic(errorMsg)
	}

	const NUM_LEAF_LOOKUPS = 4
	// Each lookup gadget will connect to 4 merkleCap entries
	const STRIDE_LENGTH = 4
	var leafLookups [NUM_LEAF_LOOKUPS]poseidon.BN254HashOut
	// First create the "leaf" lookup2 circuits
	// This will use the least significant bits of the capIndexBits array
	for i := 0; i < NUM_LEAF_LOOKUPS; i++ {
		leafLookups[i] = f.api.Lookup2(
			capIndexBits[0], capIndexBits[1],
			merkleCap[i*STRIDE_LENGTH], merkleCap[i*STRIDE_LENGTH+1], merkleCap[i*STRIDE_LENGTH+2], merkleCap[i*STRIDE_LENGTH+3],
		)
	}

	// Use the most 2 significant bits of the capIndexBits array for the "root" lookup
	merkleCapEntry := f.api.Lookup2(capIndexBits[2], capIndexBits[3], leafLookups[0], leafLookups[1], leafLookups[2], leafLookups[3])
	f.api.AssertIsEqual(currentDigest, merkleCapEntry)
}

func (f *Chip) verifyInitialProof(xIndexBits []frontend.Variable, proof *variables.FriInitialTreeProof, initialMerkleCaps []variables.FriMerkleCap, capIndexBits []frontend.Variable) {
	if len(proof.EvalsProofs) != len(initialMerkleCaps) {
		panic("length of eval proofs in fri proof should equal length of initial merkle caps")
	}

	for i := 0; i < len(initialMerkleCaps); i++ {
		evals := proof.EvalsProofs[i].Elements
		merkleProof := proof.EvalsProofs[i].MerkleProof
		cap := initialMerkleCaps[i]
		f.verifyMerkleProofToCapWithCapIndex(evals, xIndexBits, capIndexBits, cap, &merkleProof)
	}
}

// scaledExpFromBits computes scale * base^exponent in Goldilocks. Both
// constants are known at compile time, and exponentBits is little-endian.
func (f *Chip) scaledExpFromBits(scale, base goldilocks.Element, exponentBits []frontend.Variable) gl.Variable {
	product := gl.NewVariable(scale.Uint64())
	for offset := 0; offset < len(exponentBits); offset += 4 {
		window := exponentBits[offset:min(offset+4, len(exponentBits))]
		// Table entry j is base^(j * 2^offset) for the original base.
		// Include the scale in the first table to avoid a field multiplication.
		power := goldilocks.One()
		if offset == 0 {
			power = scale
		}
		var table [16]frontend.Variable
		size := 1 << len(window)
		for j := 0; j < size; j++ {
			table[j] = power.Uint64()
			power.Mul(&power, &base)
		}
		for len(window) >= 2 {
			size /= 4
			for j := 0; j < size; j++ {
				i := 4 * j
				table[j] = f.api.Lookup2(window[0], window[1], table[i], table[i+1], table[i+2], table[i+3])
			}
			window = window[2:]
		}
		if len(window) == 1 {
			table[0] = f.api.Select(window[0], table[1], table[0])
		}
		factor := gl.NewVariable(table[0])
		if offset == 0 {
			product = factor
		} else {
			product = f.gl.Mul(product, factor)
		}
		for i := 0; i < 4; i++ {
			base.Square(&base)
		}
	}
	return product
}

func (f *Chip) calculateSubgroupX(xIndexBits []frontend.Variable, nLog uint64) gl.Variable {
	// The subgroup is enumerated in bit-reversed order on the generator coset.
	reversed := make([]frontend.Variable, len(xIndexBits))
	for i, bit := range xIndexBits {
		reversed[len(reversed)-1-i] = bit
	}
	return f.scaledExpFromBits(gl.MULTIPLICATIVE_GROUP_GENERATOR, gl.PrimitiveRootOfUnity(nLog), reversed)
}

// precomputeAlphaPowers returns 1, alpha, ..., alpha^maxExponent.
// The caller must supply a canonical Goldilocks extension element.
func (f *Chip) precomputeAlphaPowers(alpha gl.QuadraticExtensionVariable, maxExponent int) []gl.QuadraticExtensionVariable {
	powers := make([]gl.QuadraticExtensionVariable, maxExponent+1)
	powers[0] = gl.OneExtension()
	if maxExponent > 0 {
		// Challenge values are normally already canonical; enforce the
		// precondition here as well before they become shared powers.
		f.gl.RangeCheckQE(alpha)
		powers[1] = alpha
	}
	for i := 2; i <= maxExponent; i++ {
		powers[i] = f.gl.MulExtension(powers[i-1], alpha)
	}
	return powers
}

// reduceBaseWithPowers evaluates sum evals[i]*powers[i], reducing each
// block of at most 8192 products. Each scalar and power coefficient is
// canonical; each product is <p^2 and the partial sum is <2^13*p^2+p.
// Consequently the quotient is <2^77, and a bound of 80 bits suffices.
func (f *Chip) reduceBaseWithPowers(evals []gl.Variable, powers []gl.QuadraticExtensionVariable) gl.QuadraticExtensionVariable {
	return f.reduceBaseWithPowersChecked(evals, powers, false)
}

func (f *Chip) reduceBaseWithPowersChecked(evals []gl.Variable, powers []gl.QuadraticExtensionVariable, checked bool) gl.QuadraticExtensionVariable {
	if len(powers) < len(evals) {
		panic("not enough alpha powers")
	}
	const blockSize = 8192
	accum := gl.ZeroExtension()
	pending := 0
	for i, eval := range evals {
		if !checked {
			f.gl.RangeCheck(eval)
		}
		accum[0] = f.gl.MulAddNoReduce(eval, powers[i][0], accum[0])
		accum[1] = f.gl.MulAddNoReduce(eval, powers[i][1], accum[1])
		pending++
		if pending == blockSize {
			accum = gl.NewQuadraticExtensionVariable(f.gl.ReduceWithMaxBits(accum[0], 80), f.gl.ReduceWithMaxBits(accum[1], 80))
			pending = 0
		}
	}
	if pending != 0 {
		accum = gl.NewQuadraticExtensionVariable(f.gl.ReduceWithMaxBits(accum[0], 80), f.gl.ReduceWithMaxBits(accum[1], 80))
	}
	return accum
}

func (f *Chip) friCombineInitial(
	instance InstanceInfo,
	proof variables.FriInitialTreeProof,
	subgroupX_QE gl.QuadraticExtensionVariable,
	precomputedReducedEval []gl.QuadraticExtensionVariable,
	precomputedAlphaPowers []gl.QuadraticExtensionVariable,
) gl.QuadraticExtensionVariable {
	return f.friCombineInitialChecked(instance, proof, subgroupX_QE, precomputedReducedEval, precomputedAlphaPowers, false)
}

func (f *Chip) friCombineInitialChecked(
	instance InstanceInfo,
	proof variables.FriInitialTreeProof,
	subgroupX_QE gl.QuadraticExtensionVariable,
	precomputedReducedEval []gl.QuadraticExtensionVariable,
	precomputedAlphaPowers []gl.QuadraticExtensionVariable,
	checked bool,
) gl.QuadraticExtensionVariable {
	sum := gl.ZeroExtension()

	if len(instance.Batches) != len(precomputedReducedEval) {
		panic("len(openings) != len(precomputedReducedEval)")
	}

	for i := 0; i < len(instance.Batches); i++ {
		batch := instance.Batches[i]
		reducedOpenings := precomputedReducedEval[i]

		point := batch.Point
		evals := make([]gl.Variable, 0, len(batch.Polynomials))
		for _, polynomial := range batch.Polynomials {
			evals = append(evals, proof.EvalsProofs[polynomial.OracleIndex].Elements[polynomial.PolynomialInfo])
		}
		if len(precomputedAlphaPowers) <= len(evals) {
			panic("not enough alpha powers")
		}
		reducedEvals := f.reduceBaseWithPowersChecked(evals, precomputedAlphaPowers, checked)
		denominator := f.gl.SubExtension(subgroupX_QE, point)
		sum = f.gl.MulExtension(precomputedAlphaPowers[len(evals)], sum)
		sum = f.gl.AddDivExtensionCanonical(reducedEvals, reducedOpenings, denominator, sum)
	}

	return sum
}

func (f *Chip) finalPolyEval(finalPoly variables.PolynomialCoeffs, point gl.QuadraticExtensionVariable) gl.QuadraticExtensionVariable {
	ret := gl.ZeroExtension()
	for i := len(finalPoly.Coeffs) - 1; i >= 0; i-- {
		ret = f.gl.MulAddExtensionCanonical(ret, point, finalPoly.Coeffs[i])
	}
	return ret
}

// finalPolyEvalGrouped evaluates groups of four canonical coefficients at a
// base field point, reducing acc*x⁴ + c₃x³ + c₂x² + c₁x + c₀ only once per
// coefficient group.
func (f *Chip) finalPolyEvalGrouped(finalPoly variables.PolynomialCoeffs, point gl.Variable) gl.QuadraticExtensionVariable {
	if len(finalPoly.Coeffs) == 0 {
		return gl.ZeroExtension()
	}
	if f.api.Compiler().FieldBitLen() < 145 {
		panic("grouped Horner requires a host field larger than 2^144")
	}
	squared := f.gl.Mul(point, point)
	cubed := f.gl.Mul(squared, point)
	fourth := f.gl.Mul(squared, squared)
	ret := gl.ZeroExtension()
	for group := (len(finalPoly.Coeffs) - 1) / 4; group >= 0; group-- {
		base := 4 * group
		for j := range ret {
			value := f.gl.MulAddNoReduce(ret[j], fourth, finalPoly.Coeffs[base][j])
			if base+1 < len(finalPoly.Coeffs) {
				value = f.gl.MulAddNoReduce(finalPoly.Coeffs[base+1][j], point, value)
			}
			if base+2 < len(finalPoly.Coeffs) {
				value = f.gl.MulAddNoReduce(finalPoly.Coeffs[base+2][j], squared, value)
			}
			if base+3 < len(finalPoly.Coeffs) {
				value = f.gl.MulAddNoReduce(finalPoly.Coeffs[base+3][j], cubed, value)
			}
			// The sum is below 4p²+p, so its quotient fits in 66 bits.
			ret[j] = f.gl.ReduceWithBound(value, 66)
		}
	}
	return ret
}

func (f *Chip) interpolateChecked(
	x gl.QuadraticExtensionVariable,
	xPoints []gl.QuadraticExtensionVariable,
	yPoints []gl.QuadraticExtensionVariable,
	barycentricWeights []gl.QuadraticExtensionVariable,
	checked bool,
) gl.QuadraticExtensionVariable {
	if len(xPoints) != len(yPoints) || len(xPoints) != len(barycentricWeights) {
		panic("length of xPoints, yPoints, and barycentricWeights are inconsistent")
	}
	// Each y value comes from the proof. Constrain it even when the
	// verifier-wide rangeCheckProof call is disabled.
	if !checked {
		for _, y := range yPoints {
			f.gl.RangeCheckQE(y)
		}
	}
	// Each node carries the product of its (x-x_i) factors and the sum
	// of its weighted terms multiplied by all other factors in that node.
	// Combining nodes avoids constructing a separate product for each leaf.
	// Two extension products of canonical coefficients have c0 < 16p²
	// and c1 < 4p²; 80-bit quotients fit in a host field larger than 2^144.
	if gl.W != 7 || f.api.Compiler().FieldBitLen() < 145 {
		panic("FRI interpolation requires W=7 and a host field larger than 2^144")
	}
	// On larger host fields, keep leaf products unreduced until their parent.
	// A leaf has c0 < 8p² and c1 < 2p². Combining two such leaves with
	// canonical products gives c0 < 44p³ and c1 < 20p³. A 144-bit quotient
	// and a canonical remainder then fit without wraparound below 2^208.
	deferLeaves := f.api.Compiler().FieldBitLen() >= 209
	type node struct {
		product   gl.QuadraticExtensionVariable
		sum       gl.QuadraticExtensionVariable
		canonical bool
	}
	var build func(int, int) node
	build = func(lo, hi int) node {
		if lo == hi {
			return node{product: gl.OneExtension(), sum: gl.ZeroExtension(), canonical: true}
		}
		if hi-lo == 1 {
			product := f.gl.SubExtension(x, xPoints[lo])
			if deferLeaves {
				return node{product: product, sum: f.gl.MulExtensionNoReduce(yPoints[lo], barycentricWeights[lo])}
			}
			return node{product: product, sum: f.gl.MulExtension(yPoints[lo], barycentricWeights[lo]), canonical: true}
		}
		mid := lo + (hi-lo)/2
		left, right := build(lo, mid), build(mid, hi)
		product := f.gl.MulExtension(left.product, right.product)
		sum := f.gl.MulExtensionNoReduce(left.sum, right.product)
		sum = f.gl.MulAddExtensionNoReduce(right.sum, left.product, sum)
		quotientBits := uint64(80)
		if !left.canonical || !right.canonical {
			quotientBits = 144
		}
		return node{
			product:   product,
			canonical: true,
			sum: gl.NewQuadraticExtensionVariable(
				f.gl.ReduceWithMaxBits(sum[0], quotientBits),
				f.gl.ReduceWithMaxBits(sum[1], quotientBits),
			),
		}
	}
	root := build(0, len(xPoints))
	// Preserve the original rejection when x is an interpolation point.
	f.api.AssertIsEqual(f.gl.IsZero(root.product), 0)
	if !root.canonical {
		// A one-point tree has no parent to reduce its leaf product.
		return gl.NewQuadraticExtensionVariable(
			f.gl.ReduceWithMaxBits(root.sum[0], 80),
			f.gl.ReduceWithMaxBits(root.sum[1], 80),
		)
	}
	return root.sum
}

func (f *Chip) computeEvaluation(
	x gl.Variable,
	xIndexWithinCosetBits []frontend.Variable,
	arityBits uint64,
	evals []gl.QuadraticExtensionVariable,
	beta gl.QuadraticExtensionVariable,
) gl.QuadraticExtensionVariable {
	return f.computeEvaluationChecked(x, xIndexWithinCosetBits, arityBits, evals, beta, false)
}

func (f *Chip) computeEvaluationChecked(
	x gl.Variable,
	xIndexWithinCosetBits []frontend.Variable,
	arityBits uint64,
	evals []gl.QuadraticExtensionVariable,
	beta gl.QuadraticExtensionVariable,
	checked bool,
) gl.QuadraticExtensionVariable {
	// checked means both the evaluations and beta were constrained by
	// VerifyFriProof before entering its query loop.
	arity := 1 << arityBits
	if (len(evals)) != arity {
		panic("len(evals) != arity")
	}
	if arityBits > 8 {
		panic("currently assuming that arityBits is <= 8")
	}

	g := gl.PrimitiveRootOfUnity(arityBits)
	gInv := goldilocks.NewElement(0)
	gInv.Exp(g, big.NewInt(int64(arity-1)))

	// The evaluation vector needs to be reordered first.  Permute the evals array such that each
	// element's new index is the bit reverse of it's original index.
	// OPTIMIZE - Since the size of the evals array should be constant (e.g. 2^arityBits),
	//        we can just hard code the permutation.
	permutedEvals := make([]gl.QuadraticExtensionVariable, len(evals))
	for i := uint8(0); i <= uint8(len(evals)-1); i++ {
		newIndex := bits.Reverse8(i) >> (8 - arityBits)
		permutedEvals[newIndex] = evals[i]
	}

	// Want `g^(arity - rev_x_index_within_coset)` as in the out-of-circuit version. Compute it
	// as `(g^-1)^rev_x_index_within_coset`.
	revXIndexWithinCosetBits := make([]frontend.Variable, len(xIndexWithinCosetBits))
	for i := 0; i < len(xIndexWithinCosetBits); i++ {
		revXIndexWithinCosetBits[len(xIndexWithinCosetBits)-1-i] = xIndexWithinCosetBits[i]
	}
	start := f.scaledExpFromBits(goldilocks.One(), gInv, revXIndexWithinCosetBits)
	cosetStart := f.gl.Mul(start, x)

	if arity == 1 {
		return f.interpolateChecked(beta,
			[]gl.QuadraticExtensionVariable{cosetStart.ToQuadraticExtension()},
			permutedEvals, []gl.QuadraticExtensionVariable{gl.OneExtension()}, checked)
	}
	return f.foldRadix2(permutedEvals, beta, cosetStart, arityBits, checked)
}

// foldRadix2 evaluates on s*<g> by successively pairing opposite points.
// Each level omits division by two; divide by n once at the end.
func (f *Chip) foldRadix2(values []gl.QuadraticExtensionVariable, beta gl.QuadraticExtensionVariable, start gl.Variable, arityBits uint64, checked bool) gl.QuadraticExtensionVariable {
	if gl.W != 7 || f.api.Compiler().FieldBitLen() < 145 {
		panic("FRI radix-2 folding requires W=7 and a host field larger than 2^144")
	}
	if !checked {
		for _, value := range values {
			f.gl.RangeCheckQE(value)
		}
		f.gl.RangeCheckQE(beta)
	}
	inverse, hasInverse := f.gl.Inverse(start)
	f.api.AssertIsEqual(hasInverse, 1)
	z := f.gl.ScalarMulExtension(beta, inverse)
	for level := arityBits; level > 0; level-- {
		root := gl.PrimitiveRootOfUnity(level)
		inverseRoot := goldilocks.NewElement(0)
		inverseRoot.Inverse(&root)
		power := goldilocks.NewElement(1)
		half := len(values) / 2
		next := make([]gl.QuadraticExtensionVariable, half)
		for i := 0; i < half; i++ {
			firstBits, secondBits := uint64(67), uint64(65)
			var difference gl.QuadraticExtensionVariable
			if f.api.Compiler().FieldBitLen() >= 209 {
				// Use a+p-b in [1,2p), congruent to a-b, without
				// reducing either the difference or its constant multiple.
				for j := range difference {
					difference[j] = gl.NewVariable(f.api.Add(f.api.Sub(values[i][j].Limb, values[i+half][j].Limb), gl.MODULUS))
					if i != 0 {
						difference[j] = f.gl.MulNoReduce(difference[j], gl.NewVariable(power.Uint64()))
					}
				}
				// c0 < 16p^3+2p and c1 < 4p^3+2p. Quotients
				// fit 133/131 bits (144 after commitment alignment).
				firstBits, secondBits = 133, 131
				if i == 0 {
					firstBits, secondBits = 69, 67
				}
			} else {
				difference = f.gl.SubExtension(values[i], values[i+half])
				if i != 0 {
					difference = f.gl.ScalarMulExtension(difference, gl.NewVariable(power.Uint64()))
				}
			}
			sum := f.gl.AddExtensionNoReduce(values[i], values[i+half])
			combined := f.gl.MulAddExtensionNoReduce(difference, z, sum)
			next[i] = gl.NewQuadraticExtensionVariable(
				f.gl.ReduceWithBound(combined[0], firstBits),
				f.gl.ReduceWithBound(combined[1], secondBits))
			power.Mul(&power, &inverseRoot)
		}
		values = next
		if level > 1 {
			z = f.gl.MulExtension(z, z)
		}
	}
	// z=(beta/start)^(n/2). Reject z²=1 by comparing the canonical
	// coefficients with +1 and -1, avoiding another extension square.
	imaginaryZero := f.api.IsZero(z[1].Limb)
	realOne := f.api.IsZero(f.api.Sub(z[0].Limb, 1))
	realMinusOne := f.api.IsZero(f.api.Sub(z[0].Limb, gl.MODULUS.Uint64()-1))
	f.api.AssertIsEqual(f.api.Mul(imaginaryZero, f.api.Add(realOne, realMinusOne)), 0)
	n := goldilocks.NewElement(uint64(1) << arityBits)
	nInverse := goldilocks.NewElement(0)
	nInverse.Inverse(&n)
	return f.gl.ScalarMulExtension(values[0], gl.NewVariable(nInverse.Uint64()))
}

func (f *Chip) verifyQueryRound(
	instance InstanceInfo,
	challenges *variables.FriChallenges,
	precomputedReducedEval []gl.QuadraticExtensionVariable,
	precomputedAlphaPowers []gl.QuadraticExtensionVariable,
	initialMerkleCaps []variables.FriMerkleCap,
	proof *variables.FriProof,
	xIndex gl.Variable,
	n uint64,
	nLog uint64,
	roundProof *variables.FriQueryRound,
) {
	// Note assertNoncanonicalIndicesOK does not add any constraints, it's a sanity check on the config
	assertNoncanonicalIndicesOK(*f.friParams)

	xIndex = f.gl.Reduce(xIndex)
	xIndexBits := f.api.ToBinary(xIndex.Limb, 64)[0 : f.friParams.DegreeBits+f.friParams.Config.RateBits]
	capIndexBits := xIndexBits[len(xIndexBits)-int(f.friParams.Config.CapHeight):]
	f.verifyInitialProof(xIndexBits, &roundProof.InitialTreesProof, initialMerkleCaps, capIndexBits)

	subgroupX := f.calculateSubgroupX(
		xIndexBits,
		nLog,
	)
	subgroupX_QE := subgroupX.ToQuadraticExtension()

	oldEval := f.friCombineInitialChecked(
		instance,
		roundProof.InitialTreesProof,
		subgroupX_QE,
		precomputedReducedEval,
		precomputedAlphaPowers,
		true,
	)

	for i, arityBits := range f.friParams.ReductionArityBits {
		evals := roundProof.Steps[i].Evals

		cosetIndexBits := xIndexBits[arityBits:]
		xIndexWithinCosetBits := xIndexBits[:arityBits]

		// Assumes that the arity bits will be 4.  That means that the range of
		// xIndexWithCoset is [0,2^4-1].  This is based on plonky2's circuit recursive
		// config:  https://github.com/mir-protocol/plonky2/blob/main/plonky2/src/plonk/circuit_data.rs#L63
		// Will use a two levels tree of 4-selector gadgets.
		if arityBits != 4 {
			panic("assuming arity bits is 4")
		}

		const NUM_LEAF_LOOKUPS = 4
		var leafLookups [NUM_LEAF_LOOKUPS]gl.QuadraticExtensionVariable
		// First create the "leaf" lookup2 circuits
		// The will use the least significant bits of the xIndexWithCosetBits array
		for i := 0; i < NUM_LEAF_LOOKUPS; i++ {
			leafLookups[i] = f.gl.Lookup2(
				xIndexWithinCosetBits[0],
				xIndexWithinCosetBits[1],
				evals[i*NUM_LEAF_LOOKUPS],
				evals[i*NUM_LEAF_LOOKUPS+1],
				evals[i*NUM_LEAF_LOOKUPS+2],
				evals[i*NUM_LEAF_LOOKUPS+3],
			)
		}

		// Use the most 2 significant bits of the xIndexWithCosetBits array for the "root" lookup
		newEval := f.gl.Lookup2(
			xIndexWithinCosetBits[2],
			xIndexWithinCosetBits[3],
			leafLookups[0],
			leafLookups[1],
			leafLookups[2],
			leafLookups[3],
		)
		f.gl.AssertIsEqual(newEval[0], oldEval[0])
		f.gl.AssertIsEqual(newEval[1], oldEval[1])

		oldEval = f.computeEvaluationChecked(
			subgroupX,
			xIndexWithinCosetBits,
			arityBits,
			evals,
			challenges.FriBetas[i],
			true,
		)

		// Convert evals (array of QE) to fields by taking their 0th degree coefficients
		fieldEvals := make([]gl.Variable, 0, 2*len(evals))
		for j := 0; j < len(evals); j++ {
			fieldEvals = append(fieldEvals, evals[j][0])
			fieldEvals = append(fieldEvals, evals[j][1])
		}

		f.verifyMerkleProofToCapWithCapIndex(
			fieldEvals,
			cosetIndexBits,
			capIndexBits,
			proof.CommitPhaseMerkleCaps[i],
			&roundProof.Steps[i].MerkleProof,
		)

		// Update the point x to x^arity.
		for j := uint64(0); j < arityBits; j++ {
			subgroupX = f.gl.Mul(subgroupX, subgroupX)
		}

		xIndexBits = cosetIndexBits
	}

	finalPolyEval := f.finalPolyEvalGrouped(proof.FinalPoly, subgroupX)

	f.gl.AssertIsEqual(oldEval[0], finalPolyEval[0])
	f.gl.AssertIsEqual(oldEval[1], finalPolyEval[1])
}

func (f *Chip) VerifyFriProof(
	instance InstanceInfo,
	openings Openings,
	friChallenges *variables.FriChallenges,
	initialMerkleCaps []variables.FriMerkleCap,
	friProof *variables.FriProof,
) {
	// Not adding any constraints but a sanity check on the proof shape matching the friParams (constant).
	validateFriProofShape(friProof, instance, f.friParams)

	// All query evaluations are constrained once here, before the checked
	// helpers use them. This also covers unused oracle elements which are
	// still included in Merkle leaves.
	f.rangeCheckQueryEvaluations(friProof)

	// Check POW
	f.assertLeadingZeros(friChallenges.FriPowResponse, f.friParams.Config)

	// Check that parameters are coherent. Not adding any constraints but a sanity check
	// on the proof shape matching the friParams.
	if int(f.friParams.Config.NumQueryRounds) != len(friProof.QueryRoundProofs) {
		panic("Number of query rounds does not match config.")
	}

	precomputedReducedEvals := f.fromOpeningsAndAlpha(&openings, friChallenges.FriAlpha)

	// Size of the LDE domain.
	nLog := f.friParams.DegreeBits + f.friParams.Config.RateBits
	n := uint64(math.Pow(2, float64(nLog)))

	if len(friChallenges.FriQueryIndices) != len(friProof.QueryRoundProofs) {
		panic(fmt.Sprintf(
			"Number of query indices (%d) should equal number of query round proofs (%d)",
			len(friChallenges.FriQueryIndices),
			len(friProof.QueryRoundProofs),
		))
	}

	// The alpha and batch polynomial counts are shared by every query round.
	// Avoid introducing unused constraints when there are no query rounds.
	var alphaPowers []gl.QuadraticExtensionVariable
	if len(friChallenges.FriQueryIndices) != 0 {
		// The same beta is used by every query in its FRI layer.
		for _, beta := range friChallenges.FriBetas {
			f.gl.RangeCheckQE(beta)
		}
		maxExponent := 0
		for _, batch := range instance.Batches {
			if len(batch.Polynomials) > maxExponent {
				maxExponent = len(batch.Polynomials)
			}
		}
		alphaPowers = f.precomputeAlphaPowers(friChallenges.FriAlpha, maxExponent)
	}

	for idx, xIndex := range friChallenges.FriQueryIndices {

		roundProof := friProof.QueryRoundProofs[idx]

		f.verifyQueryRound(
			instance,
			friChallenges,
			precomputedReducedEvals,
			alphaPowers,
			initialMerkleCaps,
			friProof,
			xIndex,
			n,
			nLog,
			&roundProof,
		)
	}
}

func (f *Chip) rangeCheckQueryEvaluations(proof *variables.FriProof) {
	for _, round := range proof.QueryRoundProofs {
		for _, oracle := range round.InitialTreesProof.EvalsProofs {
			for _, eval := range oracle.Elements {
				f.gl.RangeCheck(eval)
			}
		}
		for _, step := range round.Steps {
			for _, eval := range step.Evals {
				f.gl.RangeCheckQE(eval)
			}
		}
	}
}
