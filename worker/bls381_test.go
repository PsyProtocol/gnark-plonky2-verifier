package worker

import (
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type blsExample struct {
	Hi, Lo frontend.Variable `gnark:",public"`
	X      frontend.Variable
}

func (c *blsExample) Define(api frontend.API) error {
	api.AssertIsEqual(c.Hi, api.Mul(c.X, c.X))
	api.AssertIsEqual(c.Lo, api.Add(c.X, 1))
	return nil
}
func TestBLS381Proof(t *testing.T) {
	field := ecc.BLS12_381.ScalarField()
	r, err := frontend.Compile(field, r1cs.NewBuilder, &blsExample{})
	if err != nil {
		t.Fatal(err)
	}
	cc := r.(*cs.R1CS)
	dir := t.TempDir()
	if _, err := setupBLS(cc, dir, ""); err != nil {
		t.Fatal(err)
	}
	if err := InitializeBLS381(dir); err != nil {
		t.Fatal(err)
	}
	store, err := loadBLS(dir + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer blsStores.Delete(dir)
	w, err := frontend.NewWitness(&blsExample{9, 4, 3}, field)
	if err != nil {
		t.Fatal(err)
	}
	d := [32]byte{15: 9, 31: 4}
	p, err := proveBLS(store.cc, store.pk, store.vk, w, d)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := blsProofJSON(p, d)
	var proof struct {
		A      [2]string    `json:"pi_a"`
		B      [2][2]string `json:"pi_b"`
		C      [2]string    `json:"pi_c"`
		Inputs [2]string    `json:"public_inputs"`
	}
	if err != nil || json.Unmarshal(raw, &proof) != nil || len(proof.A[0]) != 96 || len(proof.Inputs[0]) != 64 {
		t.Fatalf("invalid proof: %s %v", raw, err)
	}
	sol, err := ExportBLS381SolidityVerifier(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(strings.Fields(sol), " "), "function verifyProof( bytes calldata proof, uint256[2] calldata input )") || !strings.Contains(sol, "proof.length == 384") {
		t.Fatal("unexpected BLS12-381 verifier ABI")
	}
	// The relayer reverses each Fp2 pair from JSON (c0,c1) to Solidity (c1,c0).
	wire := proof.A[0] + proof.A[1] + proof.B[0][1] + proof.B[0][0] + proof.B[1][1] + proof.B[1][0] + proof.C[0] + proof.C[1]
	if len(wire) != 384*2 || wire != hex.EncodeToString(p.MarshalSolidity()) {
		t.Fatal("relayer proof encoding differs from gnark MarshalSolidity")
	}
	for _, i := range []int{0, 16} {
		bad := d
		bad[i] = 1
		if VerifyBLS381(p, store.vk, bad) == nil {
			t.Fatal("accepted modified digest")
		}
	}
}

func TestBLS381RejectsBN254Keystore(t *testing.T) {
	dir := t.TempDir()
	r, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &blsExample{})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteCircuit(r, filepath.Join(dir, CIRCUIT_PATH)); err != nil {
		t.Fatal(err)
	}
	_, vk, err := groth16.Setup(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteVerifyingKey(vk, filepath.Join(dir, VK_PATH)); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportBLS381SolidityVerifier(dir); err == nil {
		t.Fatal("exported BN254 key as a BLS12-381 verifier")
	}
	if err := InitializeBLS381(dir); err == nil || !strings.Contains(err.Error(), "expected a BLS12-381 keystore") {
		t.Fatalf("expected curve mismatch, got %v", err)
	}
}
