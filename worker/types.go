package worker

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/pedersen"
	"io"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/backend/groth16"
	bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/backend/witness"
)

var CIRCUIT_PATH string = "circuit_groth16.bin"
var VK_PATH string = "vk_groth16.bin"
var PK_PATH string = "pk_groth16.bin"
var PROOF_PATH string = "proof_groth16.bin"
var WITNESS_PATH string = "witness_groth16.bin"

type G16ProofWithPublicInputs struct {
	Proof        groth16.Proof
	PublicInputs witness.Witness
}

func Chunk(str string, chunk int) []string {
	if len(str) < chunk*64 {
		panic("proof field element string too short")
	}
	res := make([]string, chunk)

	// chunkSize := len(str) / chunk

	for i := 0; i < chunk; i++ {
		res[i] = str[i*64 : (i+1)*64]
	}

	return res
}

func (p G16ProofWithPublicInputs) MarshalJSON() ([]byte, error) {

	proof := p.Proof.(*bn254.Proof)

	var buf [32 * 2]byte
	var writer bytes.Buffer

	for i := 0; i < len(proof.Commitments); i++ {
		buf = proof.Commitments[i].RawBytes()
		_, err := writer.Write(buf[:])
		if err != nil {
			return nil, err
		}
	}

	pi_a_arr := Chunk(hex.EncodeToString((&proof.Ar).Marshal()), 2)
	pi_b_arr := Chunk(hex.EncodeToString((&proof.Bs).Marshal()), 4)
	pi_c_arr := Chunk(hex.EncodeToString((&proof.Krs).Marshal()), 2)

	var buffer bytes.Buffer
	_, err := p.PublicInputs.WriteTo(&buffer)
	if err != nil {
		panic(err)
	}
	public_inputs_arr := hex.EncodeToString(buffer.Bytes())[24:]

	proof_map := map[string]interface{}{
		"pi_a":          [2]string{pi_a_arr[0], pi_a_arr[1]},
		"pi_b":          [2][2]string{{pi_b_arr[1], pi_b_arr[0]}, {pi_b_arr[3], pi_b_arr[2]}},
		"pi_c":          [2]string{pi_c_arr[0], pi_c_arr[1]},
		"Commitments":   hex.EncodeToString(writer.Bytes()),
		"CommitmentPok": hex.EncodeToString((&proof.CommitmentPok).Marshal()),
		"public_inputs": [2]string{public_inputs_arr[0:64], public_inputs_arr[64:128]},
	}
	return json.Marshal(proof_map)

}

func NewG16ProofWithPublicInputs() *G16ProofWithPublicInputs {

	proof := groth16.NewProof(ecc.BN254)

	publicInputs, err := witness.New(ecc.BN254.ScalarField())
	if err != nil {
		panic(err)
	}

	return &G16ProofWithPublicInputs{
		Proof:        proof,
		PublicInputs: publicInputs,
	}

}

// Structural aliases keep City callers compatible without importing the legacy gnark fork.
type CityGroth16ProofData = struct {
	PiA          string `json:"pi_a"`
	PiBA0        string `json:"pi_b_a0"`
	PiBA1        string `json:"pi_b_a1"`
	PiC          string `json:"pi_c"`
	PublicInput0 string `json:"public_input_0"`
	PublicInput1 string `json:"public_input_1"`
}

type CityGroth16VerifierData = struct {
	AlphaG1 string   `json:"alpha_g1"`
	BetaG2  string   `json:"beta_g2"`
	GammaG2 string   `json:"gamma_g2"`
	DeltaG2 string   `json:"delta_g2"`
	G1K     []string `json:"k"`
}

func FromCityProof(cityProof CityGroth16ProofData) (*G16ProofWithPublicInputs, error) {
	g16ProofWithPublicInputs := NewG16ProofWithPublicInputs()
	proof := g16ProofWithPublicInputs.Proof.(*bn254.Proof)
	ar, err := DeSerializeG1MCL(cityProof.PiA)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize PiA: %w", err)
	}
	proof.Ar = *ar

	bs, err := DeSerializeG2MCL(cityProof.PiBA0, cityProof.PiBA1)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize PiB: %w", err)
	}
	proof.Bs = *bs

	krs, err := DeSerializeG1MCL(cityProof.PiC)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize Krs: %w", err)
	}
	proof.Krs = *krs

	publicinputs_bytes, err := hex.DecodeString("000000020000000000000002" + reverseHexString(cityProof.PublicInput0) + reverseHexString(cityProof.PublicInput1))

	if err != nil {
		return nil, fmt.Errorf("failed to decode public inputs: %w", err)
	}

	reader := bytes.NewReader(publicinputs_bytes)

	if _, err = g16ProofWithPublicInputs.PublicInputs.ReadFrom(reader); err != nil && err != io.EOF {
		return nil, fmt.Errorf("failed to read public inputs: %w", err)
	}

	return g16ProofWithPublicInputs, nil

}

func FromCityVk(cityVk CityGroth16VerifierData) (*G16VerifyingKey, error) {
	g16VerifyingKey := NewG16VerifyingKey()
	vk := g16VerifyingKey.VK.(*bn254.VerifyingKey)
	alphag1, err := DeSerializeG1MCL(cityVk.AlphaG1)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize alpha: %w", err)
	}
	vk.G1.Alpha = *alphag1

	betag2, err := DeSerializeG2MCL(cityVk.BetaG2[:64], cityVk.BetaG2[64:])
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize beta: %w", err)
	}
	vk.G2.Beta = *betag2

	gammag2, err := DeSerializeG2MCL(cityVk.GammaG2[:64], cityVk.GammaG2[64:])
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize gamma: %w", err)
	}
	vk.G2.Gamma = *gammag2

	deltag2, err := DeSerializeG2MCL(cityVk.DeltaG2[:64], cityVk.DeltaG2[64:])
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize delta: %w", err)
	}
	vk.G2.Delta = *deltag2

	for i, kstr := range cityVk.G1K {

		ki, err := DeSerializeG1MCL(kstr)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize k[%d]: %w", i, err)
		}

		vk.G1.K = append(vk.G1.K, *ki)
	}
	vk.PublicAndCommitmentCommitted = make([][]int, 0)

	err = vk.Precompute()
	if err != nil {
		return nil, fmt.Errorf("failed to precompute: %w", err)
	}

	return g16VerifyingKey, nil
}

type proofJSON struct {
	PiA           []string   `json:"pi_a"`
	PiB           [][]string `json:"pi_b"`
	PiC           []string   `json:"pi_c"`
	Commitments   string     `json:"Commitments"`
	CommitmentPok string     `json:"CommitmentPok"`
	PublicInputs  []string   `json:"public_inputs"`
}

func (p *proofJSON) validShape(coordinateBytes int) bool {
	if len(p.PiB) != 2 || len(p.PublicInputs) != 2 || len(p.PublicInputs[0]) != 64 || len(p.PublicInputs[1]) != 64 {
		return false
	}
	for _, pair := range [][]string{p.PiA, p.PiB[0], p.PiB[1], p.PiC} {
		if len(pair) != 2 || len(pair[0]) != 2*coordinateBytes || len(pair[1]) != 2*coordinateBytes {
			return false
		}
	}
	return true
}

func (p *G16ProofWithPublicInputs) UnmarshalJSON(data []byte) error {
	var raw proofJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if !raw.validShape(32) || len(raw.Commitments)%128 != 0 {
		return fmt.Errorf("invalid BN254 proof encoding")
	}
	proof := p.Proof.(*bn254.Proof)
	pia_bytes, err := hex.DecodeString(raw.PiA[0] + raw.PiA[1])
	if err != nil {
		return err
	}
	err = proof.Ar.Unmarshal(pia_bytes)
	if err != nil {
		return err
	}

	pib_bytes, err := hex.DecodeString(raw.PiB[0][1] + raw.PiB[0][0] + raw.PiB[1][1] + raw.PiB[1][0])
	if err != nil {
		return err
	}
	err = proof.Bs.Unmarshal(pib_bytes)
	if err != nil {
		return err
	}

	pic_bytes, err := hex.DecodeString(raw.PiC[0] + raw.PiC[1])
	if err != nil {
		return err
	}
	err = proof.Krs.Unmarshal(pic_bytes)
	if err != nil {
		return err
	}

	com_bytes, err := hex.DecodeString(raw.Commitments)
	if err != nil {
		return err
	}
	len := len(com_bytes) / 64
	proof.Commitments = make([]curve.G1Affine, len)
	for i := 0; i < len; i++ {
		err = proof.Commitments[i].Unmarshal(com_bytes[64*i : 64*(i+1)])
		if err != nil {
			return err
		}
	}

	compok_bytes, err := hex.DecodeString(raw.CommitmentPok)
	if err != nil {
		return err
	}
	err = proof.CommitmentPok.Unmarshal(compok_bytes)
	if err != nil {
		return err
	}

	// public inputs num 2, witness inputs num 0, vector length 2
	publicinputs_bytes, err := hex.DecodeString("000000020000000000000002" + raw.PublicInputs[0] + raw.PublicInputs[1])

	if err != nil {
		return err
	}

	reader := bytes.NewReader(publicinputs_bytes)

	if _, err = p.PublicInputs.ReadFrom(reader); err != nil {
		return err
	}

	return nil
}

type G16VerifyingKey struct {
	VK groth16.VerifyingKey
}

func NewG16VerifyingKey() *G16VerifyingKey {
	vk := groth16.NewVerifyingKey(ecc.BN254)
	return &G16VerifyingKey{
		VK: vk,
	}
}

// type VerifyingKey struct {
// 	// [α]₁, [Kvk]₁
// 	G1 struct {
// 		Alpha       curve.G1Affine
// 		Beta, Delta curve.G1Affine   // unused, here for compatibility purposes
// 		K           []curve.G1Affine // The indexes correspond to the public wires
// 	}

// 	// [β]₂, [δ]₂, [γ]₂,
// 	// -[δ]₂, -[γ]₂: see proof.Verify() for more details
// 	G2 struct {
// 		Beta, Delta, Gamma curve.G2Affine
// 		deltaNeg, gammaNeg curve.G2Affine // not serialized
// 	}

// 	// e(α, β)
// 	e curve.GT // not serialized

// 	CommitmentKey                pedersen.VerifyingKey
// 	PublicAndCommitmentCommitted [][]int // indexes of public/commitment committed variables
// }

// pub struct VerifyingKey<E: Pairing> {
//     pub alpha_g1: E::G1Affine,
//     pub beta_g2: E::G2Affine,
//     pub gamma_g2: E::G2Affine,
//     pub delta_g2: E::G2Affine,
//     pub gamma_abc_g1: Vec<E::G1Affine>,
// }

func (gvk G16VerifyingKey) MarshalJSON() ([]byte, error) {
	vk := gvk.VK.(*bn254.VerifyingKey)
	var buf [32 * 2]byte

	gamma_abc_g1_arr := make([][]string, len(vk.G1.K))
	for i := 0; i < len(vk.G1.K); i++ {
		gamma_abc_g1_arr[i] = make([]string, 2)
	}
	for i := 0; i < len(vk.G1.K); i++ {
		buf = vk.G1.K[i].RawBytes()
		gamma_abc_g1_arr[i][0] = hex.EncodeToString(buf[:])[0:64]
		gamma_abc_g1_arr[i][1] = hex.EncodeToString(buf[:])[64:128]
	}

	var comkey_writer bytes.Buffer

	for i := range vk.CommitmentKeys {
		if _, err := vk.CommitmentKeys[i].WriteRawTo(&comkey_writer); err != nil {
			return nil, err
		}
	}

	alpha_g1_arr := Chunk(hex.EncodeToString((&vk.G1.Alpha).Marshal()), 2)
	beta_g2_arr := Chunk(hex.EncodeToString((&vk.G2.Beta).Marshal()), 4)
	gamma_g2_arr := Chunk(hex.EncodeToString((&vk.G2.Gamma).Marshal()), 4)
	delta_g2_arr := Chunk(hex.EncodeToString((&vk.G2.Delta).Marshal()), 4)
	CommitmentKey := hex.EncodeToString(comkey_writer.Bytes())

	vk_map := map[string]interface{}{
		"alpha_g1":      [2]string{alpha_g1_arr[0], alpha_g1_arr[1]},
		"beta_g2":       [2][2]string{{beta_g2_arr[1], beta_g2_arr[0]}, {beta_g2_arr[3], beta_g2_arr[2]}},
		"gamma_g2":      [2][2]string{{gamma_g2_arr[1], gamma_g2_arr[0]}, {gamma_g2_arr[3], gamma_g2_arr[2]}},
		"delta_g2":      [2][2]string{{delta_g2_arr[1], delta_g2_arr[0]}, {delta_g2_arr[3], delta_g2_arr[2]}},
		"gamma_abc_g1":  gamma_abc_g1_arr,
		"CommitmentKey": CommitmentKey,
		// "CommitmentKeyG": hex.EncodeToString((&vk.CommitmentKey.g).Marshal()),
		// "CommitmentKeyGRoot": hex.EncodeToString((&vk.CommitmentKey.gRootSigmaNeg).Marshal()),
		"PublicAndCommitmentCommitted": vk.PublicAndCommitmentCommitted,
	}

	return json.Marshal(vk_map)
}

func (gvk *G16VerifyingKey) UnmarshalJSON(data []byte) error {
	vk := gvk.VK.(*bn254.VerifyingKey)
	var VerifyingKeyString struct {
		Alpha         [2]string    `json:"alpha_g1"`
		K             [][]string   `json:"gamma_abc_g1"`
		Beta          [2][2]string `json:"beta_g2"`
		Gamma         [2][2]string `json:"gamma_g2"`
		Delta         [2][2]string `json:"delta_g2"`
		CommitmentKey string       `json:"CommitmentKey"`
		// CommitmentKeyG string
		// CommitmentKeyGRoot string
		PublicAndCommitmentCommitted [][]int `json:"PublicAndCommitmentCommitted"`
	}

	err := json.Unmarshal(data, &VerifyingKeyString)
	if err != nil {
		return err
	}

	alpha_bytes, err := hex.DecodeString(VerifyingKeyString.Alpha[0] + VerifyingKeyString.Alpha[1])
	if err != nil {
		return err
	}
	err = vk.G1.Alpha.Unmarshal(alpha_bytes)
	if err != nil {
		return err
	}

	nKeys := len(VerifyingKeyString.K)
	vk.G1.K = make([]curve.G1Affine, nKeys)
	for i := 0; i < nKeys; i++ {
		if len(VerifyingKeyString.K[i]) != 2 {
			return fmt.Errorf("invalid verifying key point")
		}
		k_bytes, err := hex.DecodeString(VerifyingKeyString.K[i][0] + VerifyingKeyString.K[i][1])
		if err != nil {
			return err
		}
		err = vk.G1.K[i].Unmarshal(k_bytes)
		if err != nil {
			return err
		}
	}

	beta_bytes, err := hex.DecodeString(VerifyingKeyString.Beta[0][1] + VerifyingKeyString.Beta[0][0] + VerifyingKeyString.Beta[1][1] + VerifyingKeyString.Beta[1][0])
	if err != nil {
		return err
	}
	err = vk.G2.Beta.Unmarshal(beta_bytes)
	if err != nil {
		return err
	}

	gamma_bytes, err := hex.DecodeString(VerifyingKeyString.Gamma[0][1] + VerifyingKeyString.Gamma[0][0] + VerifyingKeyString.Gamma[1][1] + VerifyingKeyString.Gamma[1][0])
	if err != nil {
		return err
	}
	err = vk.G2.Gamma.Unmarshal(gamma_bytes)
	if err != nil {
		return err
	}

	delta_bytes, err := hex.DecodeString(VerifyingKeyString.Delta[0][1] + VerifyingKeyString.Delta[0][0] + VerifyingKeyString.Delta[1][1] + VerifyingKeyString.Delta[1][0])
	if err != nil {
		return err
	}
	err = vk.G2.Delta.Unmarshal(delta_bytes)
	if err != nil {
		return err
	}

	expected := len(VerifyingKeyString.PublicAndCommitmentCommitted)
	vk.CommitmentKeys = make([]pedersen.VerifyingKey, expected)
	if expected == 0 {
		var legacy pedersen.VerifyingKey
		if err := validateUnusedCommitmentKey(VerifyingKeyString.CommitmentKey, curve.SizeOfG2AffineUncompressed, &legacy); err != nil {
			return err
		}
	} else {
		raw, err := hex.DecodeString(VerifyingKeyString.CommitmentKey)
		if err != nil {
			return err
		}
		keys := bytes.NewReader(raw)
		for i := range vk.CommitmentKeys {
			if _, err := vk.CommitmentKeys[i].ReadFrom(keys); err != nil {
				return err
			}
		}
		if keys.Len() != 0 {
			return fmt.Errorf("unexpected commitment key data")
		}
	}

	vk.PublicAndCommitmentCommitted = VerifyingKeyString.PublicAndCommitmentCommitted

	err = vk.Precompute()
	if err != nil {
		return err
	}

	return nil
}

// Legacy zero-commitment VKs can contain one unused raw Pedersen key.
// Validate both G2 points on the selected curve without installing the key.
func validateUnusedCommitmentKey(encoded string, g2Bytes int, key io.ReaderFrom) error {
	if encoded == "" {
		return nil
	}
	if len(encoded) != hex.EncodedLen(2*g2Bytes) {
		return fmt.Errorf("unexpected commitment key length")
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		return err
	}
	r := bytes.NewReader(raw)
	if _, err := key.ReadFrom(r); err != nil {
		return fmt.Errorf("invalid legacy commitment key: %w", err)
	}
	if r.Len() != 0 {
		return fmt.Errorf("unexpected commitment key data")
	}
	return nil
}
