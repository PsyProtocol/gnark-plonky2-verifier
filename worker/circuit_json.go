package worker

import (
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/cf/gnark-plonky2-verifier/types"
	"github.com/cf/gnark-plonky2-verifier/variables"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
)

// Return the preimage alongside the circuit so the digest and witness use the same inputs.
func circuitFromJSON(curve ecc.ID, common, proof, verifierData string) (*CRVerifierCircuit, []byte, error) {
	metadata, err := types.ParseCommonCircuitData(common)
	if err != nil {
		return nil, nil, fmt.Errorf("common: %w", err)
	}
	if err := checkTranscript(curve, metadata.TranscriptVersion); err != nil {
		return nil, nil, err
	}
	var raw types.ProofWithPublicInputsRaw
	if err := json.Unmarshal([]byte(proof), &raw); err != nil {
		return nil, nil, fmt.Errorf("proof: %w", err)
	}
	var verifier types.VerifierOnlyCircuitDataRaw
	if err := json.Unmarshal([]byte(verifierData), &verifier); err != nil {
		return nil, nil, fmt.Errorf("verifierData: %w", err)
	}
	data, err := publicInputBytes(metadata, raw.PublicInputs)
	if err != nil {
		return nil, nil, fmt.Errorf("proof public inputs: %w", err)
	}
	field := curve.ScalarField()
	if !validDigests(field, []string{verifier.CircuitDigest}, verifier.ConstantsSigmasCap) {
		return nil, nil, fmt.Errorf("verifierData: missing or invalid digest or cap")
	}
	if err := validateProofEncoding(&raw, field); err != nil {
		return nil, nil, fmt.Errorf("proof: %w", err)
	}
	decoded := variables.DeserializeProofWithPublicInputs(raw)
	return &CRVerifierCircuit{
		PublicInputs:            make([]frontend.Variable, 2),
		Proof:                   decoded.Proof,
		OriginalPublicInputs:    decoded.PublicInputs,
		VerifierOnlyCircuitData: variables.DeserializeVerifierOnlyCircuitData(verifier),
		CommonCircuitData:       metadata,
	}, data, nil
}

// The legacy variable converters assume decimal scalars and pairs of extension limbs.
func validDigests(field *big.Int, groups ...[]string) bool {
	var x big.Int
	for _, group := range groups {
		if len(group) == 0 {
			return false
		}
		for _, s := range group {
			if _, ok := x.SetString(s, 10); !ok || x.Sign() < 0 || x.Cmp(field) >= 0 {
				return false
			}
		}
	}
	return true
}

func validateProofEncoding(raw *types.ProofWithPublicInputsRaw, field *big.Int) error {
	p := &raw.Proof
	fri := &p.OpeningProof
	if !validDigests(field, p.WiresCap, p.PlonkZsPartialProductsCap, p.QuotientPolysCap) || !validDigests(field, fri.CommitPhaseMerkleCaps...) {
		return fmt.Errorf("missing or invalid Merkle cap")
	}
	o := &p.Openings
	extensions := [][][]uint64{o.Constants, o.PlonkSigmas, o.Wires, o.PlonkZs, o.PlonkZsNext, o.PartialProducts, o.QuotientPolys, fri.FinalPoly.Coeffs}
	for _, round := range fri.QueryRoundProofs {
		for _, eval := range round.InitialTreesProof.EvalsProofs {
			if len(eval.MerkleProof.Hash) > 0 && !validDigests(field, eval.MerkleProof.Hash) {
				return fmt.Errorf("invalid initial Merkle sibling")
			}
		}
		for _, step := range round.Steps {
			if len(step.MerkleProof.Siblings) > 0 && !validDigests(field, step.MerkleProof.Siblings) {
				return fmt.Errorf("invalid FRI Merkle sibling")
			}
			extensions = append(extensions, step.Evals)
		}
	}
	for _, group := range extensions {
		for _, pair := range group {
			if len(pair) != 2 {
				return fmt.Errorf("expected two quadratic extension limbs, got %d", len(pair))
			}
		}
	}
	return nil
}

// Only the explicit BN254 API accepts legacy fixtures without a transcript tag.
func checkTranscript(curve ecc.ID, version string) error {
	switch curve {
	case ecc.BLS12_381:
		if version == types.BLS381PoseidonV1 {
			return nil
		}
	case ecc.BN254:
		if version == types.BN254PoseidonV1 || version == "" {
			return nil
		}
	}
	return fmt.Errorf("transcript %q does not match %s", version, curve)
}
