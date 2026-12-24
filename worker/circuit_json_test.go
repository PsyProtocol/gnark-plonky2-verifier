package worker

import (
	"strings"
	"testing"
)

const testFriConfig = `{"reduction_strategy":{"ConstantArityBits":[4,5]}}`
const testFriFields = `"config":{"fri_config":` + testFriConfig + `},"fri_params":{"config":` + testFriConfig + `}`

func TestBLS381InvalidJSON(t *testing.T) {
	const common = `{"transcript_version":"bls12_381_poseidon_v1","public_input_encoding":"u32_le","num_public_inputs":2,` + testFriFields + `}`
	const prefix = `{"public_inputs":[1,2],"proof":{"wires_cap":["1"],"plonk_zs_partial_products_cap":["2"],"quotient_polys_cap":["3"],`
	const proof = prefix + `"openings":{"wires":[[1,2]]}}}`
	const verifier = `{"circuit_digest":"1","constants_sigmas_cap":["2"]}`
	for _, tc := range []struct{ name, common, proof, verifier, want string }{
		{"common", common[:len(common)-1], proof, verifier, "common:"},
		{"proof", common, proof[:len(proof)-1], verifier, "proof:"},
		{"verifier", common, proof, verifier[:len(verifier)-1], "verifierData:"},
		{"hiding", `{"fri_params":{"hiding":true}}`, proof, verifier, "hiding"},
		{"nested siblings", common, prefix + `"opening_proof":{"query_round_proofs":[{"initial_trees_proof":{"evals_proofs":[[[1],{"siblings":[42]}]]}}]}}}`, verifier, "cannot unmarshal"},
		{"short extension", common, strings.Replace(proof, "[[1,2]]", "[[1]]", 1), verifier, "extension limbs"},
		{"bad scalar", common, proof, strings.Replace(verifier, "1", "invalid", 1), "verifierData:"},
		{"empty cap", common, strings.Replace(proof, `["1"]`, "[]", 1), verifier, "Merkle cap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := CompileBLS381(tc.common, tc.proof, tc.verifier)
			if r != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("CompileBLS381: %v", err)
			}
			p, d, err := ProveBLS381(nil, nil, nil, tc.common, tc.proof, tc.verifier)
			if p != nil || d != [32]byte{} || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ProveBLS381: %v", err)
			}
		})
	}
}
