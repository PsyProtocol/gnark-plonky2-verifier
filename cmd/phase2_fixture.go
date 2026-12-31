//go:build phase2_fixture

package main

import "C"
import (
	"bytes"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// Compiled only for the phase2-test Cargo feature. Never use for network keys.
type phase2TestCircuit struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
	steps int
}

func (c *phase2TestCircuit) Define(api frontend.API) error {
	v := c.X
	for range c.steps {
		v = api.Mul(v, v)
	}
	api.AssertIsEqual(v, c.Y)
	return nil
}

//export CreateTestPhase2
func CreateTestPhase2(index C.uint, out *C.uchar, capacity C.size_t, written *C.size_t) *C.char {
	return phase2Result(func() error {
		if index > 3 {
			return fmt.Errorf("test circuit index must be 0 through 3")
		}
		compiled, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &phase2TestCircuit{steps: 16 + int(index)})
		if err != nil {
			return err
		}
		n := ecc.NextPowerOfTwo(uint64(compiled.GetNbConstraints()))
		var p1 mpcsetup.Phase1
		p1.Initialize(n)
		p1.Contribute()
		commons, err := mpcsetup.VerifyPhase1(n, []byte("local-test"), &p1)
		if err != nil {
			return err
		}
		var p2 mpcsetup.Phase2
		p2.Initialize(compiled.(*cs.R1CS), &commons)
		var buf bytes.Buffer
		if _, err = p2.WriteTo(&buf); err != nil {
			return err
		}
		return phase2Output(buf.Bytes(), out, capacity, written)
	})
}
