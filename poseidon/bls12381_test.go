package poseidon

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type TestPoseidonBLS12381Circuit struct {
	In  [BLS12381_SPONGE_WIDTH]frontend.Variable
	Out [BLS12381_SPONGE_WIDTH]frontend.Variable
}

func (circuit *TestPoseidonBLS12381Circuit) Define(api frontend.API) error {
	poseidonChip := NewBLS12381Chip(api)
	output := poseidonChip.Poseidon(circuit.In)

	for i := 0; i < BLS12381_SPONGE_WIDTH; i++ {
		api.AssertIsEqual(
			output[i],
			circuit.Out[i],
		)
	}

	return nil
}

func TestPoseidonBLS12381(t *testing.T) {
	field := ecc.BLS12_381.ScalarField()
	cs, err := frontend.Compile(field, r1cs.NewBuilder, &TestPoseidonBLS12381Circuit{})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("neptune_u3_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors [][2][4]string
	if err = json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 5 {
		t.Fatal("expected five Neptune vectors")
	}
	for i, v := range vectors {
		var assignment TestPoseidonBLS12381Circuit
		for j := range assignment.In {
			assignment.In[j] = v[0][j]
			assignment.Out[j] = v[1][j]
		}
		w, err := frontend.NewWitness(&assignment, field)
		if err != nil {
			t.Fatal(err)
		}
		if err = cs.IsSolved(w); err != nil {
			t.Fatalf("Neptune U3 vector %d: %v", i, err)
		}
	}
}
