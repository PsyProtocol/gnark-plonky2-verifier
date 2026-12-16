package worker

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	bn "github.com/consensys/gnark-crypto/ecc/bn254"
)

func TestHistoricalBLS381VK(t *testing.T) {
	// Original Rust VK fixture from 55bd914. Its proof lacks public inputs.
	key, err := os.ReadFile("fixtures/bls381_legacy_vk.json")
	if err != nil {
		t.Fatal(err)
	}
	vk, ok := decodeBLS381VK(key)
	if !ok || len(vk.CommitmentKeys) != 0 {
		t.Fatal("invalid historical BLS VK")
	}
	var fields map[string]any
	if err := json.Unmarshal(key, &fields); err != nil {
		t.Fatal(err)
	}
	k := fields["CommitmentKey"].(string)
	for _, bad := range []string{k[:512], k + k, k + "00", strings.Repeat("ff", 384)} {
		fields["CommitmentKey"] = bad
		b, _ := json.Marshal(fields)
		if _, ok := decodeBLS381VK(b); ok {
			t.Fatal("accepted malformed legacy key")
		}
	}
}

func checkLegacyVK(t *testing.T, proof, vk string, isBLS bool) {
	t.Helper()
	_, _, _, bnG := bn.Generators()
	_, _, _, blsG := bls.Generators()
	bnKey := strings.Repeat(hex.EncodeToString(bnG.Marshal()), 2)
	blsKey := strings.Repeat(hex.EncodeToString(blsG.Marshal()), 2)
	verify, unused, other := VerifyProofBN254, bnKey, blsKey
	if isBLS {
		verify, unused, other = VerifyProofBLS381, blsKey, bnKey
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(vk), &fields); err != nil {
		t.Fatal(err)
	}
	marshal := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	fields["CommitmentKey"] = marshal(unused)
	legacy := string(marshal(fields))
	if verify(proof, legacy) != "true" {
		t.Fatal("valid zero-commitment proof rejected")
	}
	var extra proofJSON
	if err := json.Unmarshal([]byte(proof), &extra); err != nil {
		t.Fatal(err)
	}
	_, _, g1, _ := bn.Generators()
	extra.Commitments = hex.EncodeToString(g1.Marshal())
	if verify(string(marshal(extra)), legacy) != "false" {
		t.Fatal("accepted extra proof commitment")
	}
	for _, bad := range []string{other, unused + "00", unused[:len(unused)-2], unused + unused, strings.Repeat("f", len(unused))} {
		fields["CommitmentKey"] = marshal(bad)
		if verify(proof, string(marshal(fields))) != "false" {
			t.Fatal("accepted malformed or wrong-curve commitment key")
		}
	}
	fields["CommitmentKey"] = marshal(unused)
	fields["PublicAndCommitmentCommitted"] = marshal([][]int{{}})
	if verify(proof, string(marshal(fields))) != "false" {
		t.Fatal("accepted missing proof commitment")
	}
}
