package gates

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/frontend"
	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
)

var cosetInterpolationGateRegex = regexp.MustCompile(`^CosetInterpolationGate { subgroup_bits: (?P<subgroupBits>[0-9]+), degree: (?P<degree>[0-9]+), barycentric_weights: \[(?P<barycentricWeights>[0-9, ]+)\], _phantom: PhantomData<plonky2_field::goldilocks_field::GoldilocksField> }<D=2>$`)

func deserializeCosetInterpolationGate(parameters map[string]string) Gate {
	gate, err := parseCosetInterpolationGate(parameters)
	if err != nil {
		panic(err)
	}
	return gate
}

// ValidateCosetInterpolationGate reports invalid metadata before circuit construction.
func ValidateCosetInterpolationGate(id string) error {
	if !strings.Contains(id, "CosetInterpolationGate") {
		return nil
	}
	matches := cosetInterpolationGateRegex.FindStringSubmatch(id)
	if matches == nil {
		return fmt.Errorf("invalid CosetInterpolationGate ID")
	}
	parameters := make(map[string]string)
	for i, name := range cosetInterpolationGateRegex.SubexpNames() {
		parameters[name] = matches[i]
	}
	_, err := parseCosetInterpolationGate(parameters)
	return err
}

func parseCosetInterpolationGate(parameters map[string]string) (Gate, error) {
	subgroupBits, err := strconv.ParseUint(parameters["subgroupBits"], 10, 64)
	if err != nil || subgroupBits > gl.TWO_ADICITY {
		return nil, fmt.Errorf("invalid subgroup_bits in CosetInterpolationGate")
	}
	degree, err := strconv.ParseUint(parameters["degree"], 10, 64)
	if err != nil || degree < 2 {
		return nil, fmt.Errorf("invalid degree in CosetInterpolationGate")
	}

	weights := strings.Split(parameters["barycentricWeights"], ",")
	if uint64(len(weights)) != uint64(1)<<subgroupBits {
		return nil, fmt.Errorf("invalid barycentric_weights length in CosetInterpolationGate")
	}
	// At a root x of X^n - 1, the inverse derivative is x/n.
	expected := gl.TwoAdicSubgroup(subgroupBits)
	n := goldilocks.NewElement(uint64(len(expected)))
	n.Inverse(&n)
	for i, value := range weights {
		expected[i].Mul(&expected[i], &n)
		weight, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		// Rust Debug can emit an unreduced Goldilocks representative.
		actual := goldilocks.NewElement(weight)
		if err != nil || !actual.Equal(&expected[i]) {
			return nil, fmt.Errorf("invalid CosetInterpolationGate barycentric_weights[%d]", i)
		}
	}
	return NewCosetInterpolationGate(subgroupBits, degree, expected), nil
}

type CosetInterpolationGate struct {
	subgroupBits       uint64
	degree             uint64
	barycentricWeights []goldilocks.Element
}

func NewCosetInterpolationGate(subgroupBits uint64, degree uint64, barycentricWeights []goldilocks.Element) *CosetInterpolationGate {
	return &CosetInterpolationGate{
		subgroupBits:       subgroupBits,
		degree:             degree,
		barycentricWeights: barycentricWeights,
	}
}

func (g *CosetInterpolationGate) Id() string {

	return fmt.Sprintf(
		"CosetInterpolationGate { subgroup_bits: %d, degree: %d, barycentric_weights: %s }",
		g.subgroupBits,
		g.degree,
		fmt.Sprint(g.barycentricWeights),
	)
}

func (g *CosetInterpolationGate) numPoints() uint64 {
	return 1 << g.subgroupBits
}

// Wire index of the coset shift.
func (g *CosetInterpolationGate) wireShift() uint64 {
	return 0
}

func (g *CosetInterpolationGate) startValues() uint64 {
	return 1
}

// Wire indices of the `i`th interpolant value.
func (g *CosetInterpolationGate) wiresValue(i uint64) Range {
	if i >= g.numPoints() {
		panic("Invalid point index")
	}
	start := g.startValues() + i*gl.D
	return Range{start, start + gl.D}
}

func (g *CosetInterpolationGate) startEvaluationPoint() uint64 {
	return g.startValues() + g.numPoints()*gl.D
}

// Wire indices of the point to evaluate the interpolant at.
func (g *CosetInterpolationGate) wiresEvaluationPoint() Range {
	start := g.startEvaluationPoint()
	return Range{start, start + gl.D}
}

func (g *CosetInterpolationGate) startEvaluationValue() uint64 {
	return g.startEvaluationPoint() + gl.D
}

// Wire indices of the interpolated value.
func (g *CosetInterpolationGate) wiresEvaluationValue() Range {
	start := g.startEvaluationValue()
	return Range{start, start + gl.D}
}

func (g *CosetInterpolationGate) startIntermediates() uint64 {
	return g.startEvaluationValue() + gl.D
}

func (g *CosetInterpolationGate) numIntermediates() uint64 {
	return (g.numPoints() - 2) / (g.degree - 1)
}

// The wires corresponding to the i'th intermediate evaluation.
func (g *CosetInterpolationGate) wiresIntermediateEval(i uint64) Range {
	if i >= g.numIntermediates() {
		panic("Invalid intermediate index")
	}
	start := g.startIntermediates() + gl.D*i
	return Range{start, start + gl.D}
}

// The wires corresponding to the i'th intermediate product.
func (g *CosetInterpolationGate) wiresIntermediateProd(i uint64) Range {
	if i >= g.numIntermediates() {
		panic("Invalid intermediate index")
	}
	start := g.startIntermediates() + gl.D*(g.numIntermediates()+i)
	return Range{start, start + gl.D}
}

// Wire indices of the shifted point to evaluate the interpolant at.
func (g *CosetInterpolationGate) wiresShiftedEvaluationPoint() Range {
	start := g.startIntermediates() + gl.D*2*g.numIntermediates()
	return Range{start, start + gl.D}
}

func (g *CosetInterpolationGate) EvalUnfiltered(
	api frontend.API,
	glApi *gl.Chip,
	vars EvaluationVars,
) []gl.QuadraticExtensionVariable {
	constraints := []gl.QuadraticExtensionVariable{}

	shift := vars.localWires[g.wireShift()]
	evaluationPoint := vars.GetLocalExtAlgebra(g.wiresEvaluationPoint())
	shiftedEvaluationPoint := vars.GetLocalExtAlgebra(g.wiresShiftedEvaluationPoint())

	negShift := glApi.ScalarMulExtension(shift, gl.NegOne())

	tmp := glApi.ScalarMulExtensionAlgebra(negShift, shiftedEvaluationPoint)
	tmp = glApi.AddExtensionAlgebra(tmp, evaluationPoint)

	for i := 0; i < gl.D; i++ {
		constraints = append(constraints, tmp[i])
	}

	domain := gl.TwoAdicSubgroup(g.subgroupBits)
	values := []gl.QuadraticExtensionAlgebraVariable{}
	for i := uint64(0); i < g.numPoints(); i++ {
		values = append(values, vars.GetLocalExtAlgebra(g.wiresValue(i)))
	}
	weights := g.barycentricWeights

	initialEval := gl.ZeroExtensionAlgebra()
	initialProd := gl.OneExtensionAlgebra()
	computedEval, computedProd := glApi.PartialInterpolateExtAlgebra(
		domain[:g.degree],
		values[:g.degree],
		weights[:g.degree],
		shiftedEvaluationPoint,
		initialEval,
		initialProd,
	)

	for i := uint64(0); i < g.numIntermediates(); i++ {
		intermediateEval := vars.GetLocalExtAlgebra(g.wiresIntermediateEval(i))
		intermediateProd := vars.GetLocalExtAlgebra(g.wiresIntermediateProd(i))

		evalDiff := glApi.SubExtensionAlgebra(intermediateEval, computedEval)
		for j := 0; j < gl.D; j++ {
			constraints = append(constraints, evalDiff[j])
		}

		prodDiff := glApi.SubExtensionAlgebra(intermediateProd, computedProd)
		for j := 0; j < gl.D; j++ {
			constraints = append(constraints, prodDiff[j])
		}

		startIndex := 1 + (g.degree-1)*(i+1)
		endIndex := startIndex + g.degree - 1
		if endIndex > g.numPoints() {
			endIndex = g.numPoints()
		}

		computedEval, computedProd = glApi.PartialInterpolateExtAlgebra(
			domain[startIndex:endIndex],
			values[startIndex:endIndex],
			weights[startIndex:endIndex],
			shiftedEvaluationPoint,
			intermediateEval,
			intermediateProd,
		)
	}

	evaluationValue := vars.GetLocalExtAlgebra(g.wiresEvaluationValue())
	evalDiff := glApi.SubExtensionAlgebra(evaluationValue, computedEval)
	for j := 0; j < gl.D; j++ {
		constraints = append(constraints, evalDiff[j])
	}

	return constraints
}
