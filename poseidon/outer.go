package poseidon

import (
	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
)

// NativeState holds the four scalar field elements shared by both outer permutations.
type NativeState = [4]frontend.Variable
type NativeHashOut = frontend.Variable

// OuterHash runs the Merkle and transcript permutations in the native scalar field.
type OuterHash interface {
	Poseidon(NativeState) NativeState
	HashOrNoop([]gl.Variable) NativeHashOut
	ToVec(NativeHashOut) []gl.Variable
}

func NewOuterHash(api frontend.API) OuterHash {
	if api.Compiler().Field().Cmp(ecc.BLS12_381.ScalarField()) == 0 {
		return NewBLS12381Chip(api)
	}
	return NewBN254Chip(api)
}
