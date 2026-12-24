package types

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/consensys/gnark-crypto/field/goldilocks"
)

func TestReadCommonCircuitData(t *testing.T) {
	// These vectors predate plonky2-hwa's change of subgroup generator.
	oldRoot := gl.POWER_OF_TWO_GENERATOR
	gl.POWER_OF_TWO_GENERATOR = goldilocks.NewElement(1753635133440165772)
	t.Cleanup(func() { gl.POWER_OF_TWO_GENERATOR = oldRoot })
	ReadCommonCircuitData("../testdata/decode_block/common_circuit_data.json")
}

func friMetadata(a, b string) string {
	return fmt.Sprintf(`{"config":{"fri_config":{"reduction_strategy":%s}},"fri_params":{"config":{"reduction_strategy":%s}}}`, a, b)
}

func TestReductionStrategy(t *testing.T) {
	for _, tc := range []struct {
		raw string
		want FriReductionStrategy
	}{
		{`{"Fixed":[]}`, FriReductionStrategy{FixedArityBits: []uint64{}}},
		{`{"Fixed":[2,3]}`, FriReductionStrategy{FixedArityBits: []uint64{2, 3}}},
		{`{"ConstantArityBits":[4,5]}`, FriReductionStrategy{Variant: 1, ArityBits: 4, FinalPolyBits: 5}},
		{`{"MinSize":null}`, FriReductionStrategy{Variant: 2}},
		{`{"MinSize":6}`, FriReductionStrategy{Variant: 2, MaxArityBits: 6}},
	} {
		common, err := ParseCommonCircuitData(friMetadata(tc.raw, tc.raw))
		if err != nil || !reflect.DeepEqual(common.Config.FriConfig.ReductionStrategy, tc.want) ||
			!reflect.DeepEqual(common.FriParams.Config.ReductionStrategy, tc.want) {
			t.Fatalf("%s: %+v, %v", tc.raw, common, err)
		}
	}
	const valid = `{"MinSize":null}`
	for _, bad := range []string{
		`{}`, `null`, `{"Unknown":[]}`, `{"Fixed":null}`, `{"Fixed":[null]}`,
		`{"ConstantArityBits":[1]}`, `{"ConstantArityBits":[1,2,3]}`,
		`{"MinSize":-1}`, `{"MinSize":1,"MinSize":2}`, `{"Fixed":[],"MinSize":null}`,
	} {
		for _, data := range []string{friMetadata(bad, bad), friMetadata(bad, valid), friMetadata(valid, bad)} {
			if _, err := ParseCommonCircuitData(data); err == nil {
				t.Fatalf("accepted %s", data)
			}
		}
	}
	if _, err := ParseCommonCircuitData(friMetadata(valid, `{"Fixed":[]}`)); err == nil {
		t.Fatal("accepted inconsistent strategies")
	}
}

func TestCosetInterpolationWeights(t *testing.T) {
	const strategy = `{"MinSize":null}`
	const weights = "13835058052060938241, 70368744177664, 4611686017353646080, 18446673700670406657"
	data := strings.TrimSuffix(friMetadata(strategy, strategy), "}") +
		`,"gates":["CosetInterpolationGate { subgroup_bits: 2, degree: 3, barycentric_weights: [` + weights +
		`], _phantom: PhantomData<plonky2_field::goldilocks_field::GoldilocksField> }<D=2>"]}`
	if _, err := ParseCommonCircuitData(data); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"", "1", weights + ", 1", strings.Replace(weights, "70368744177664", "70368744177665", 1),
	} {
		if _, err := ParseCommonCircuitData(strings.Replace(data, weights, bad, 1)); err == nil {
			t.Fatalf("accepted weights %q", bad)
		}
	}
}

func TestFriDomain(t *testing.T) {
	const config = `{"cap_height":3,"rate_bits":2,"reduction_strategy":{"Fixed":[3,2]}}`
	const data = `{"config":{"fri_config":` + config + `},"fri_params":{"config":` + config +
		`,"degree_bits":6,"reduction_arity_bits":[3,2]}}`
	if _, err := ParseCommonCircuitData(data); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.ReplaceAll(data, `"cap_height":3`, `"cap_height":4`),
		strings.ReplaceAll(data, `"degree_bits":6`, `"degree_bits":31`),
		strings.ReplaceAll(data, `[3,2]`, `[3,4]`),
	} {
		if _, err := ParseCommonCircuitData(bad); err == nil {
			t.Fatalf("accepted invalid FRI domain %s", bad)
		}
	}
}
