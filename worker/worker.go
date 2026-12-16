package worker

import (
	"bytes"
	"io"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/cf/gnark-plonky2-verifier/types"
	"github.com/cf/gnark-plonky2-verifier/variables"
	"github.com/cf/gnark-plonky2-verifier/verifier"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/rs/zerolog"
	"github.com/consensys/gnark/backend/groth16"
	groth16_bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	csbls12381 "github.com/consensys/gnark/constraint/bls12-381"
	csbn254 "github.com/consensys/gnark/constraint/bn254"
	csolver "github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/hash/sha3"
	"github.com/consensys/gnark/std/math/uints"
	gosha3 "golang.org/x/crypto/sha3"
)

func fpHex(x *fp.Element) string {
	return fmt.Sprintf("%064x", x.BigInt(new(big.Int)))
}

type PreparedCircuit struct {
	PKey *groth16_bn254.ProvingKey
	VKey *groth16_bn254.VerifyingKey
	CCS  *constraint.ConstraintSystem
}

var prepCircuits = map[string]*PreparedCircuit{}
var prepCircuitsMu sync.Mutex

func Initialize(keystore_path string) {
	fmt.Println("Initializing...", time.Now().Format("2006-01-02 15:04:05"))
	var pk groth16.ProvingKey
	var vk groth16.VerifyingKey
	var ccs constraint.ConstraintSystem
	var err error
	if !CheckKeysExist(keystore_path) {
		panic(fmt.Sprintf("keystore files are missing under %s; initialize expects an existing setup on disk", keystore_path))
	}

	ccs, err = ReadCircuit(ecc.BN254, filepath.Join(keystore_path, CIRCUIT_PATH))
	if err != nil {
		panic(err)
	}
	vk, err = ReadVerifyingKey(ecc.BN254, filepath.Join(keystore_path, VK_PATH))
	if err != nil {
		panic(err)
	}
	pk, err = ReadProvingKey(ecc.BN254, filepath.Join(keystore_path, PK_PATH))
	if err != nil {
		panic(err)
	}

	prepCircuitsMu.Lock()
	defer prepCircuitsMu.Unlock()
	prepCircuits[keystore_path] = &PreparedCircuit{
		CCS:  &ccs,
		PKey: pk.(*groth16_bn254.ProvingKey),
		VKey: vk.(*groth16_bn254.VerifyingKey),
	}
	fmt.Println("Initializing End...", time.Now().Format("2006-01-02 15:04:05"))
}

type CRVerifierCircuit struct {
	PublicInputs            []frontend.Variable               `gnark:",public"`
	Proof                   variables.Proof                   `gnark:",secret"`
	VerifierOnlyCircuitData variables.VerifierOnlyCircuitData `gnark:"-"`

	OriginalPublicInputs []gl.Variable `gnark:",secret"`

	// This is configuration for the circuit, it is a constant not a variable
	CommonCircuitData types.CommonCircuitData `gnark:",secret"`
}

func (c *CRVerifierCircuit) Define(api frontend.API) error {
	verifierChip := verifier.NewVerifierChip(api, c.CommonCircuitData)
	if len(c.PublicInputs) != 2 {
		panic("invalid public inputs, should contain 2 BN254 elements")
	}
	if err := validateInputShape(c.CommonCircuitData, len(c.OriginalPublicInputs)); err != nil {
		return err
	}
	keccak, err := sha3.NewLegacyKeccak256(api)
	if err != nil {
		return err
	}

	var allBytes []uints.U8
	if c.CommonCircuitData.PublicInputEncoding == packedUint32 {
		bits := verifierChip.VerifyUint32PublicInputs(c.Proof, c.OriginalPublicInputs, c.VerifierOnlyCircuitData)
		for i := 0; i < len(bits); i += 2 {
			// Each u64 is exposed as [low word, high word] and hashed big-endian.
			for _, word := range [][]frontend.Variable{bits[i+1], bits[i]} {
				for end := 32; end > 0; end -= 8 {
					allBytes = append(allBytes, uints.U8{Val: api.FromBinary(word[end-8 : end]...)})
				}
			}
		}
	} else {
		allBytes = legacyInputBytes(api, c.OriginalPublicInputs)
		verifierChip.VerifyBooleanPublicInputs(c.Proof, c.OriginalPublicInputs, c.VerifierOnlyCircuitData)
	}

	keccak.Write(allBytes)
	hash := keccak.Sum() // 32 U8 bytes

	// Accumulate hi (bytes 0..15) and lo (bytes 16..31) as BN254 field elements
	hi := frontend.Variable(0)
	for i := 0; i < 16; i++ {
		hi = api.Mul(hi, 256)
		hi = api.Add(hi, hash[i].Val)
	}
	lo := frontend.Variable(0)
	for i := 16; i < 32; i++ {
		lo = api.Mul(lo, 256)
		lo = api.Add(lo, hash[i].Val)
	}

	api.AssertIsEqual(c.PublicInputs[0], hi)
	api.AssertIsEqual(c.PublicInputs[1], lo)

	return nil
}

func legacyInputBytes(api frontend.API, inputs []gl.Variable) []uints.U8 {
	// Pack LE bits (grouped as Goldilocks 64-bit limbs) into big-endian bytes.
	limbCount := len(inputs) / 64
	allBytes := make([]uints.U8, 0, limbCount*8)
	for i := 0; i < limbCount; i++ {
		// 64 LE bits for field element i, pack into 8 big-endian bytes
		for b := 0; b < 8; b++ {
			// big-endian byte b corresponds to bits at offset (7-b)*8
			bitBase := i*64 + (7-b)*8
			byteVal := frontend.Variable(0)
			for k := 7; k >= 0; k-- {
				byteVal = api.Mul(byteVal, 2)
				api.AssertIsBoolean(inputs[bitBase+k].Limb)
				byteVal = api.Add(byteVal, inputs[bitBase+k].Limb)
			}
			allBytes = append(allBytes, uints.U8{Val: byteVal})
		}
	}

	return allBytes
}

const packedUint32 = "u32_le"

func validateInputShape(common types.CommonCircuitData, count int) error {
	if common.TranscriptVersion != "" && common.TranscriptVersion != types.BN254PoseidonV1 {
		return fmt.Errorf("unknown Plonky2 transcript version %q", common.TranscriptVersion)
	}
	if count == 0 {
		return fmt.Errorf("empty Plonky2 public inputs")
	}
	if uint64(count) != common.NumPublicInputs {
		return fmt.Errorf("expected %d public inputs, got %d", common.NumPublicInputs, count)
	}
	switch common.PublicInputEncoding {
	case packedUint32:
		if count%2 != 0 {
			return fmt.Errorf("expected pairs of packed uint32 words")
		}
	case "":
		if count%64 != 0 {
			return fmt.Errorf("expected groups of 64 public input bits")
		}
	default:
		return fmt.Errorf("unknown public input encoding %q", common.PublicInputEncoding)
	}
	return nil
}

// publicInputBytes builds the same big-endian u64 preimage as Define.
func publicInputBytes(common types.CommonCircuitData, inputs []uint64) ([]byte, error) {
	if err := validateInputShape(common, len(inputs)); err != nil {
		return nil, err
	}
	if common.PublicInputEncoding == packedUint32 {
		buf := make([]byte, len(inputs)*4)
		for i := 0; i < len(inputs); i += 2 {
			lo, hi := inputs[i], inputs[i+1]
			if lo>>32 != 0 || hi>>32 != 0 {
				return nil, fmt.Errorf("packed limb %d exceeds 32 bits", i/2)
			}
			binary.BigEndian.PutUint64(buf[i*4:], hi<<32|lo)
		}
		return buf, nil
	}
	buf := make([]byte, len(inputs)/8)
	for limb := 0; limb < len(inputs)/64; limb++ {
		var value uint64
		for i, bit := range inputs[limb*64 : (limb+1)*64] {
			if bit > 1 {
				return nil, fmt.Errorf("public input %d exceeds one bit", limb*64+i)
			}
			value |= bit << i
		}
		binary.BigEndian.PutUint64(buf[limb*8:], value)
	}
	return buf, nil
}

func initKeyStorePath(keystore_path string) {
	_, err := os.Stat(keystore_path)
	if err != nil {
		if os.IsNotExist(err) {
			os.MkdirAll(keystore_path, os.ModePerm)
		}
	}
}

func GenerateProof(common_circuit_data string, proof_with_public_inputs string, verifier_only_circuit_data string, keystore_path string) (string, string) {
	return generateProof(common_circuit_data, proof_with_public_inputs, verifier_only_circuit_data, keystore_path, "")
}

// SetupJSON uses the supplied proof only to construct the circuit shape.
func SetupJSON(common string, proof string, verifierData string, keystorePath string) error {
	return setupJSON(common, proof, verifierData, keystorePath, "")
}

// SetupFromPhase1JSON uses the supplied proof only to construct the circuit shape.
func SetupFromPhase1JSON(common string, proof string, verifierData string, keystorePath string, phase1Path string) error {
	if phase1Path == "" {
		return fmt.Errorf("Phase1 path is required")
	}
	return setupJSON(common, proof, verifierData, keystorePath, phase1Path)
}

func setupJSON(common string, proof string, verifierData string, keystorePath string, phase1Path string) error {
	circuit, err := circuitFromJSON(common, proof, verifierData)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(keystorePath, 0755); err != nil {
		return err
	}
	_, _, _, err = setup(circuit, keystorePath, phase1Path)
	return err
}

func GenerateProofFromPhase1(common_circuit_data string, proof_with_public_inputs string, verifier_only_circuit_data string, keystore_path string, phase1Path string) (string, string) {
	if phase1Path == "" {
		panic("Phase1 path is required")
	}
	return generateProof(common_circuit_data, proof_with_public_inputs, verifier_only_circuit_data, keystore_path, phase1Path)
}

func generateProof(common_circuit_data string, proof_with_public_inputs string, verifier_only_circuit_data string, keystore_path string, phase1Path string) (string, string) {
	initKeyStorePath(keystore_path)

	commonCircuitData := types.ReadCommonCircuitDataRaw(common_circuit_data)
	verifierOnlyCircuitDataRaw := types.ReadVerifierOnlyCircuitDataRaw(verifier_only_circuit_data)
	verifierOnlyCircuitData := variables.DeserializeVerifierOnlyCircuitData(verifierOnlyCircuitDataRaw)

	rawProofWithPis := types.ReadProofWithPublicInputsRaw(proof_with_public_inputs)
	proofWithPis := variables.DeserializeProofWithPublicInputs(rawProofWithPis)

	buf, err := publicInputBytes(commonCircuitData, rawProofWithPis.PublicInputs)
	if err != nil {
		panic(err)
	}
	// Compute keccak256
	h := gosha3.NewLegacyKeccak256()
	h.Write(buf)
	hashBytes := h.Sum(nil)

	// Split into hi (128 bits) and lo (128 bits)
	hi := new(big.Int).SetBytes(hashBytes[:16])
	lo := new(big.Int).SetBytes(hashBytes[16:])
	hiVar := frontend.Variable(hi)
	loVar := frontend.Variable(lo)
	fmt.Println("keccak256 hi", hiVar)
	fmt.Println("keccak256 lo", loVar)

	circuit := CRVerifierCircuit{
		PublicInputs:            make([]frontend.Variable, 2),
		Proof:                   proofWithPis.Proof,
		OriginalPublicInputs:    proofWithPis.PublicInputs,
		VerifierOnlyCircuitData: verifierOnlyCircuitData,
		CommonCircuitData:       commonCircuitData,
	}

	assignment := CRVerifierCircuit{
		PublicInputs:            []frontend.Variable{hiVar, loVar},
		Proof:                   circuit.Proof,
		OriginalPublicInputs:    circuit.OriginalPublicInputs,
		VerifierOnlyCircuitData: circuit.VerifierOnlyCircuitData,
		CommonCircuitData:       commonCircuitData,
	}

	// NewWitness() must be called before Compile() to avoid gnark panicking.
	// ref: https://github.com/Consensys/gnark/issues/1038
	t := time.Now()
	wit, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		panic(err)
	}
	fmt.Printf("[prove] NewWitness took %s\n", time.Since(t))

	t = time.Now()
	cs, pk, vk, err := setup(&circuit, keystore_path, phase1Path)
	if err != nil {
		panic(err)
	}
	fmt.Printf("[prove] Setup took %s\n", time.Since(t))

	t = time.Now()
	if err := debugUnsatisfiedConstraint(*cs, wit); err != nil {
		panic(err)
	}
	fmt.Printf("[prove] debugUnsatisfiedConstraint took %s\n", time.Since(t))

	var proof groth16.Proof
	var publicWitness witness.Witness
	var retries = 0

	for {
		t = time.Now()
		proof, err = groth16.Prove(*cs, pk, wit)
		if err != nil {
			panic(err)
		}
		fmt.Printf("[prove] groth16.Prove took %s\n", time.Since(t))

		publicWitness, err = wit.Public()
		if err != nil {
			panic(err)
		}

		t = time.Now()
		err = groth16.Verify(proof, vk, publicWitness)
		fmt.Printf("[prove] groth16.Verify took %s\n", time.Since(t))
		if err == nil {
			break
		}
		if retries > 5 {
			panic(err)
		}
		fmt.Println("generated bad proof, retrying...")
		retries += 1
	}

	bnProof := proof.(*groth16_bn254.Proof)
	bnWitness := publicWitness.Vector().(fr.Vector)

	original_proof_bytes, err := json.Marshal(&G16ProofWithPublicInputs{
		Proof:        bnProof,
		PublicInputs: publicWitness,
	})
	if err != nil {
		panic(err)
	}
	var g16VerifyingKey = G16VerifyingKey{
		VK: vk,
	}
	original_vk_bytes, err := json.Marshal(g16VerifyingKey)
	if err != nil {
		panic(err)
	}
	fmt.Println("proofString", string(original_proof_bytes))
	fmt.Println("vkString", string(original_vk_bytes))
	_ = bnWitness

	// Add Solidity-ready EIP-197 proof/input arrays directly from BN254 coordinates.
	var proofMap map[string]interface{}
	if err := json.Unmarshal(original_proof_bytes, &proofMap); err != nil {
		panic(err)
	}
	proofMap["solidity_proof"] = [8]string{
		"0x" + fpHex(&bnProof.Ar.X),
		"0x" + fpHex(&bnProof.Ar.Y),
		"0x" + fpHex(&bnProof.Bs.X.A1),
		"0x" + fpHex(&bnProof.Bs.X.A0),
		"0x" + fpHex(&bnProof.Bs.Y.A1),
		"0x" + fpHex(&bnProof.Bs.Y.A0),
		"0x" + fpHex(&bnProof.Krs.X),
		"0x" + fpHex(&bnProof.Krs.Y),
	}
	proofMap["solidity_public_inputs"] = [2]string{
		fmt.Sprintf("0x%064x", hi),
		fmt.Sprintf("0x%064x", lo),
	}
	augmentedProofBytes, err := json.Marshal(proofMap)
	if err != nil {
		panic(err)
	}
	return string(augmentedProofBytes), string(original_vk_bytes)

}

func debugUnsatisfiedConstraint(ccs constraint.ConstraintSystem, wit witness.Witness) error {
	logger := zerolog.New(os.Stdout).With().Timestamp().Logger().Level(zerolog.DebugLevel)
	if err := ccs.IsSolved(wit, csolver.WithLogger(logger)); err != nil {
		fmt.Printf("IsSolved failed: %v\n", err)
		cid := -1
		switch e := err.(type) {
		case *csbn254.UnsatisfiedConstraintError:
			cid = e.CID
		case *csbls12381.UnsatisfiedConstraintError:
			cid = e.CID
		}
		if cid >= 0 {
			if r1cs, ok := ccs.(constraint.R1CS[constraint.U64]); ok {
				it := r1cs.GetR1CIterator()
				idx := 0
				for {
					r1c := it.Next()
					if r1c == nil {
						break
					}
					if idx == cid {
						fmt.Printf("Unsatisfied constraint #%d: %s\n", cid, r1c.String(r1cs))
						break
					}
					idx++
				}
			}
		}
		return err
	}
	return nil
}

func VerifyProof(proofString string, vkString string) string {
	g16ProofWithPublicInputs := NewG16ProofWithPublicInputs()
	if err := json.Unmarshal([]byte(proofString), g16ProofWithPublicInputs); err != nil {
		fmt.Println(err)
		return "false"
	}

	g16VerifyingKey := NewG16VerifyingKey()
	if err := json.Unmarshal([]byte(vkString), g16VerifyingKey); err != nil {
		fmt.Println(err)
		return "false"
	}

	// The pinned gnark verifier never checks len(proof.Commitments): extra
	// commitments join the pairing check (proof rebinding), too few panic.
	// Reject any mismatch explicitly.
	bnProof := g16ProofWithPublicInputs.Proof.(*groth16_bn254.Proof)
	bnVK := g16VerifyingKey.VK.(*groth16_bn254.VerifyingKey)
	if len(bnProof.Commitments) != len(bnVK.PublicAndCommitmentCommitted) {
		fmt.Printf("invalid number of proof commitments, got %d, expected %d\n",
			len(bnProof.Commitments), len(bnVK.PublicAndCommitmentCommitted))
		return "false"
	}

	if err := groth16.Verify(g16ProofWithPublicInputs.Proof, g16VerifyingKey.VK, g16ProofWithPublicInputs.PublicInputs); err != nil {
		fmt.Println(err)
		return "false"
	}
	return "true"
}

func Setup(circuit *CRVerifierCircuit, keystore_path string) (*constraint.ConstraintSystem, *groth16_bn254.ProvingKey, *groth16_bn254.VerifyingKey, error) {
	return setup(circuit, keystore_path, "")
}

func setup(circuit *CRVerifierCircuit, keystore_path string, phase1Path string) (*constraint.ConstraintSystem, *groth16_bn254.ProvingKey, *groth16_bn254.VerifyingKey, error) {
	prepCircuitsMu.Lock()
	if phase1Path != "" {
		if _, ok := prepCircuits[keystore_path]; ok {
			prepCircuitsMu.Unlock()
			return nil, nil, nil, fmt.Errorf("Phase1 setup requires a fresh keystore path")
		}
		for _, name := range []string{CIRCUIT_PATH, PK_PATH, VK_PATH} {
			if _, err := os.Stat(filepath.Join(keystore_path, name)); err == nil {
				prepCircuitsMu.Unlock()
				return nil, nil, nil, fmt.Errorf("Phase1 setup requires a fresh keystore path: %s exists", name)
			} else if !os.IsNotExist(err) {
				prepCircuitsMu.Unlock()
				return nil, nil, nil, err
			}
		}
	}
	if c, ok := prepCircuits[keystore_path]; ok && c.CCS != nil && c.PKey != nil && c.VKey != nil {
		defer prepCircuitsMu.Unlock()
		return c.CCS, c.PKey, c.VKey, nil
	}
	prepCircuitsMu.Unlock()
	if CheckKeysExist(keystore_path) {
		fmt.Printf("[setup] loading existing groth16 setup from %s\n", keystore_path)
		t := time.Now()
		ccs, err := ReadCircuit(ecc.BN254, filepath.Join(keystore_path, CIRCUIT_PATH))
		if err != nil {
			return nil, nil, nil, err
		}
		fmt.Printf("[setup] ReadCircuit took %s\n", time.Since(t))

		t = time.Now()
		vk, err := ReadVerifyingKey(ecc.BN254, filepath.Join(keystore_path, VK_PATH))
		if err != nil {
			return nil, nil, nil, err
		}
		fmt.Printf("[setup] ReadVerifyingKey took %s\n", time.Since(t))

		t = time.Now()
		pk, err := ReadProvingKey(ecc.BN254, filepath.Join(keystore_path, PK_PATH))
		if err != nil {
			return nil, nil, nil, err
		}
		fmt.Printf("[setup] ReadProvingKey took %s\n", time.Since(t))

		prepCircuitsMu.Lock()
		defer prepCircuitsMu.Unlock()
		if c, ok := prepCircuits[keystore_path]; ok && c.CCS != nil && c.PKey != nil && c.VKey != nil {
			return c.CCS, c.PKey, c.VKey, nil
		}
		prepCircuits[keystore_path] = &PreparedCircuit{
			CCS:  &ccs,
			PKey: pk.(*groth16_bn254.ProvingKey),
			VKey: vk.(*groth16_bn254.VerifyingKey),
		}
	} else {
		fmt.Printf("[setup] no groth16 setup found under %s; compiling circuit and generating a new setup\n", keystore_path)
		t := time.Now()
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, circuit)
		if err != nil {
			return nil, nil, nil, err
		}
		fmt.Printf("[setup] constraints: %d, commitments: %d\n", ccs.GetNbConstraints(), len(ccs.GetCommitments().CommitmentIndexes()))
		fmt.Printf("[setup] Compile took %s, constraints: %d\n", time.Since(t), ccs.GetNbConstraints())

		t = time.Now()
		var pk groth16.ProvingKey
		var vk groth16.VerifyingKey
		if phase1Path != "" {
			pk, vk, err = SetupFromPtau(ccs.(*csbn254.R1CS), phase1Path)
		} else {
			pk, vk, err = groth16.Setup(ccs)
		}
		if err != nil {
			return nil, nil, nil, err
		}
		fmt.Printf("[setup] groth16.Setup took %s\n", time.Since(t))

		t = time.Now()
		if err := WriteCircuit(ccs, filepath.Join(keystore_path, CIRCUIT_PATH)); err != nil {
			return nil, nil, nil, err
		}
		fmt.Printf("[setup] WriteCircuit took %s\n", time.Since(t))

		t = time.Now()
		if err := WriteVerifyingKey(vk, filepath.Join(keystore_path, VK_PATH)); err != nil {
			return nil, nil, nil, err
		}
		fmt.Printf("[setup] WriteVerifyingKey took %s\n", time.Since(t))

		t = time.Now()
		if err := WriteProvingKey(pk, filepath.Join(keystore_path, PK_PATH)); err != nil {
			return nil, nil, nil, err
		}
		fmt.Printf("[setup] WriteProvingKey took %s\n", time.Since(t))

		prepCircuitsMu.Lock()
		defer prepCircuitsMu.Unlock()
		if c, ok := prepCircuits[keystore_path]; ok && c.CCS != nil && c.PKey != nil && c.VKey != nil {
			return c.CCS, c.PKey, c.VKey, nil
		}
		prepCircuits[keystore_path] = &PreparedCircuit{
			CCS:  &ccs,
			PKey: pk.(*groth16_bn254.ProvingKey),
			VKey: vk.(*groth16_bn254.VerifyingKey),
		}
	}

	c := prepCircuits[keystore_path]
	return c.CCS, c.PKey, c.VKey, nil
}

// circuitFromJSON constructs the same verifier circuit for setup and compilation.
func circuitFromJSON(common, proof, verifierData string) (*CRVerifierCircuit, error) {
	raw := types.ReadProofWithPublicInputsRaw(proof)
	commonData := types.ReadCommonCircuitDataRaw(common)
	if _, err := publicInputBytes(commonData, raw.PublicInputs); err != nil {
		return nil, err
	}
	proofWithInputs := variables.DeserializeProofWithPublicInputs(raw)
	circuit := CRVerifierCircuit{
		PublicInputs:            make([]frontend.Variable, 2),
		Proof:                   proofWithInputs.Proof,
		OriginalPublicInputs:    proofWithInputs.PublicInputs,
		VerifierOnlyCircuitData: variables.DeserializeVerifierOnlyCircuitData(types.ReadVerifierOnlyCircuitDataRaw(verifierData)),
		CommonCircuitData:       commonData,
	}
	return &circuit, nil
}

// CompileCircuitJSON exports a frozen R1CS and its matching Plonky2 fixture.
// The destination must be empty. Each output is created exclusively.
func CompileCircuitJSON(common, proof, verifierData, output string) error {
	circuit, err := circuitFromJSON(common, proof, verifierData)
	if err != nil {
		return err
	}
	raw := types.ReadProofWithPublicInputsRaw(proof)
	inputBytes, err := publicInputBytes(circuit.CommonCircuitData, raw.PublicInputs)
	if err != nil {
		return err
	}
	h := gosha3.NewLegacyKeccak256()
	h.Write(inputBytes)
	digest := h.Sum(nil)
	assignment := *circuit
	assignment.PublicInputs = []frontend.Variable{new(big.Int).SetBytes(digest[:16]), new(big.Int).SetBytes(digest[16:])}
	witness, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		return err
	}
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, circuit)
	if err != nil {
		return err
	}
	if len(ccs.GetCommitments().CommitmentIndexes()) != 0 {
		return fmt.Errorf("Phase 2 compilation does not support R1CS commitments")
	}
	if err := ccs.IsSolved(witness); err != nil {
		return fmt.Errorf("compiled R1CS does not accept the supplied fixture: %w", err)
	}
	if err := os.MkdirAll(output, 0755); err != nil {
		return err
	}
	entries, err := os.ReadDir(output)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("compile output directory must be empty: %s", output)
	}
	files := []struct { name string; contents io.WriterTo }{
		{CIRCUIT_PATH, ccs},
		{"common_circuit_data.json", bytes.NewReader([]byte(common))},
		{"proof_with_public_inputs.json", bytes.NewReader([]byte(proof))},
		{"verifier_only_circuit_data.json", bytes.NewReader([]byte(verifierData))},
	}
	created := []string{}
	complete := false
	defer func() {
		if !complete {
			for _, path := range created { os.Remove(path) }
		}
	}()
	sums := map[string]string{}
	for _, file := range files {
		path := filepath.Join(output, file.name)
		digest, _, err := writeCeremonyFileExclusive(file.contents, path)
		if err != nil { return err }
		created = append(created, path)
		sums[file.name] = digest
	}
	manifest, err := json.MarshalIndent(sums, "", "  ")
	if err != nil { return err }
	if _, _, err := writeCeremonyFileExclusive(bytes.NewReader(manifest), filepath.Join(output, "sha256sums.json")); err != nil { return err }
	complete = true
	fmt.Printf("[compile] constraints=%d output=%s\n", ccs.GetNbConstraints(), output)
	return nil
}
