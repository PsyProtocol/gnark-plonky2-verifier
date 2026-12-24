package worker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	g16 "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func TestExplicitCurveAPI(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var bnProof, bnVK string
	for _, id := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		dir := t.TempDir()
		cc, err := frontend.Compile(id.ScalarField(), r1cs.NewBuilder, &blsExample{})
		check(err)
		pk, vk, err := groth16.Setup(cc)
		check(err)
		check(WriteCircuit(cc, filepath.Join(dir, CIRCUIT_PATH)))
		check(WriteProvingKey(pk, filepath.Join(dir, PK_PATH)))
		check(WriteVerifyingKey(vk, filepath.Join(dir, VK_PATH)))
		w, err := frontend.NewWitness(&blsExample{9, 4, 3}, id.ScalarField())
		check(err)
		p, err := groth16.Prove(cc, pk, w)
		check(err)
		if id == ecc.BN254 {
			check(InitializeBN254(dir))
			defer func() {
				prepCircuitsMu.Lock()
				delete(prepCircuits, dir)
				prepCircuitsMu.Unlock()
			}()
			if Initialize(dir) == nil {
				t.Fatal("default accepted BN254 keystore")
			}
			pub, err := w.Public()
			check(err)
			raw, err := json.Marshal(G16ProofWithPublicInputs{Proof: p, PublicInputs: pub})
			check(err)
			key, err := json.Marshal(G16VerifyingKey{VK: vk})
			check(err)
			bnProof, bnVK = string(raw), string(key)
			checkLegacyVK(t, bnProof, bnVK, false)
			if VerifyProofBN254(bnProof, bnVK) != "true" || VerifyProof(bnProof, bnVK) != "false" {
				t.Fatal("BN254 proof must require explicit BN254 verifier")
			}
			continue
		}
		check(Initialize(dir))
		defer blsStores.Delete(dir)
		check(InitializeBLS381(dir))
		if InitializeBN254(dir) == nil {
			t.Fatal("BN254 accepted BLS keystore")
		}
		raw, err := blsProofJSON(p.(*g16.Proof), [32]byte{15: 9, 31: 4})
		check(err)
		key, err := json.Marshal(vk)
		check(err)
		proof, k := string(raw), string(key)
		checkLegacyVK(t, proof, k, true)
		if VerifyProof(proof, k) != "true" || VerifyProofBLS381(proof, k) != "true" || VerifyProofBN254(proof, k) != "false" {
			t.Fatal("unexpected BLS verification result")
		}
		if VerifyProof(proof, bnVK) != "false" || VerifyProofBN254(bnProof, k) != "false" {
			t.Fatal("accepted mismatched VK")
		}
		for _, mutate := range []func(*proofJSON){
			func(p *proofJSON) { p.PublicInputs[0] = p.PublicInputs[1] },
			func(p *proofJSON) { p.PublicInputs[0] = "1" + p.PublicInputs[0][1:] },
			func(p *proofJSON) { p.PiB[0] = nil },
			func(p *proofJSON) { p.PiC[0] = p.PiA[0] },
			func(p *proofJSON) { p.Commitments = "01" },
		} {
			var data proofJSON
			check(json.Unmarshal(raw, &data))
			mutate(&data)
			bad, err := json.Marshal(data)
			check(err)
			if VerifyProof(string(bad), k) != "false" {
				t.Fatal("accepted modified proof")
			}
		}
	}
}

func TestCurveAPIMismatchBeforeIO(t *testing.T) {
	const legacy = `{` + testFriFields + `}`
	const bn = `{"transcript_version":"bn254_poseidon_v1",` + testFriFields + `}`
	const bls = `{"transcript_version":"bls12_381_poseidon_v1",` + testFriFields + `}`
	for _, tc := range []struct {
		name           string
		wrong          []string
		setup, compile func(string, string, string, string) error
		setupPhase1    func(string, string, string, string, string) error
		prove          func(string, string, string, string) (string, string)
		provePhase1    func(string, string, string, string, string) (string, string)
	}{
		{"default", []string{bn, legacy}, SetupJSON, CompileCircuitJSON, SetupFromPhase1JSON, GenerateProof, GenerateProofFromPhase1},
		{"BLS381", []string{bn, legacy}, SetupJSONBLS381, CompileCircuitJSONBLS381, SetupFromPhase1JSONBLS381, GenerateProofBLS381, GenerateProofFromPhase1BLS381},
		{"BN254", []string{bls}, SetupJSONBN254, CompileCircuitJSONBN254, SetupFromPhase1JSONBN254, GenerateProofBN254, GenerateProofFromPhase1BN254},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "uncreated")
			for _, common := range append(tc.wrong, `{"transcript_version":"unknown",` + testFriFields + `}`) {
				for _, err := range []error{tc.setup(common, "", "", out), tc.compile(common, "", "", out), tc.setupPhase1(common, "", "", out, "missing.ptau")} {
					if err == nil || !strings.Contains(err.Error(), "transcript") {
						t.Fatalf("%s: %v", common, err)
					}
				}
				check := func(msg, vk string) {
					t.Helper()
					if !strings.HasPrefix(msg, "error: transcript") || vk != "" {
						t.Fatalf("%s: %q %q", common, msg, vk)
					}
				}
				check(tc.prove(common, "", "", out))
				check(tc.provePhase1(common, "", "", out, "missing.ptau"))
				if _, err := os.Stat(out); !os.IsNotExist(err) {
					t.Fatalf("unexpected output: %v", err)
				}
			}
		})
	}
	for _, common := range []string{bn, legacy} {
		if err := CompileCircuitJSONBN254(common, "", "", ""); err == nil || !strings.Contains(err.Error(), "proof:") {
			t.Fatalf("BN254 metadata rejected: %v", err)
		}
	}
	if err := CompileCircuitJSON(bls, "", "", ""); err == nil || !strings.Contains(err.Error(), "proof:") {
		t.Fatalf("BLS metadata rejected: %v", err)
	}
}
