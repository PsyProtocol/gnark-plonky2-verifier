package worker

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	g16 "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/witness"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"golang.org/x/crypto/sha3"
)

// CompileBLS381 binds the inner verifier as circuit constants. Use a fresh
// circuit instance for the assignment because Compile replaces its variables.
func CompileBLS381(common, proof, verifierData string) (*cs.R1CS, error) {
	c, _, err := circuitFromJSON(ecc.BLS12_381, common, proof, verifierData)
	if err != nil {
		return nil, err
	}
	r, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, c)
	if err != nil {
		return nil, err
	}
	return r.(*cs.R1CS), nil
}

func blsPublic(digest [32]byte) []frontend.Variable {
	return []frontend.Variable{new(big.Int).SetBytes(digest[:16]), new(big.Int).SetBytes(digest[16:])}
}

// ProveBLS381 uses a caller-provisioned matching key pair, never implicit setup.
func ProveBLS381(r *cs.R1CS, pk *g16.ProvingKey, vk *g16.VerifyingKey, common, proof, verifierData string) (*g16.Proof, [32]byte, error) {
	var digest [32]byte
	c, data, err := circuitFromJSON(ecc.BLS12_381, common, proof, verifierData)
	if err != nil {
		return nil, digest, err
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(data)
	h.Sum(digest[:0])
	c.PublicInputs = blsPublic(digest)
	w, err := frontend.NewWitness(c, ecc.BLS12_381.ScalarField())
	if err != nil {
		return nil, digest, err
	}
	p, err := proveBLS(r, pk, vk, w, digest)
	return p, digest, err
}
func proveBLS(r *cs.R1CS, pk *g16.ProvingKey, vk *g16.VerifyingKey, w witness.Witness, digest [32]byte) (*g16.Proof, error) {
	p, err := g16.Prove(r, pk, w)
	if err != nil {
		return nil, err
	}
	if err = VerifyBLS381(p, vk, digest); err != nil {
		return nil, fmt.Errorf("BLS12-381 self verification: %w", err)
	}
	return p, nil
}

// VerifyBLS381 requires a trusted VK and an independently computed digest.
func VerifyBLS381(p *g16.Proof, vk *g16.VerifyingKey, expected [32]byte) error {
	w, err := frontend.NewWitness(&CRVerifierCircuit{PublicInputs: blsPublic(expected)}, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return err
	}
	return groth16.Verify(p, vk, w)
}
