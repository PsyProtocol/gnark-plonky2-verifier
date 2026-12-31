package main

/*
#include <stdlib.h> // Include C standard library, if necessary
#include <string.h>
typedef struct {
    char* proof;
    char* vk;
} Groth16ProofWithVK;
*/
import "C"
import (
	"fmt"
	"os"
	"unsafe"

	"github.com/cf/gnark-plonky2-verifier/worker"
)

type Groth16ProofWithVK struct {
	Proof string
	Vk    string
}

func newGroth16ProofWithVK(proof string, vk string) *C.Groth16ProofWithVK {
	cProofWithVk := (*C.Groth16ProofWithVK)(C.malloc(C.sizeof_Groth16ProofWithVK))
	cProofWithVk.proof = C.CString(proof)
	cProofWithVk.vk = C.CString(vk)
	return cProofWithVk
}

func proofResult(action func() (string, string)) (result *C.Groth16ProofWithVK) {
	defer func() {
		if r := recover(); r != nil {
			result = newGroth16ProofWithVK(fmt.Sprintf("error: %v", r), "")
		}
	}()
	return newGroth16ProofWithVK(action())
}

func setupResult(action func() error) (result *C.char) {
	defer func() {
		if r := recover(); r != nil {
			result = C.CString(fmt.Sprintf("error: %v", r))
		}
	}()
	if err := action(); err != nil {
		return C.CString("error: " + err.Error())
	}
	return C.CString("")
}

//export SetupGroth16
func SetupGroth16(common, proof, verifier, keystore *C.char) *C.char {
	return SetupGroth16BLS381(common, proof, verifier, keystore)
}

//export SetupGroth16BLS381
func SetupGroth16BLS381(common, proof, verifier, keystore *C.char) *C.char {
	return setupResult(func() error {
		return worker.SetupJSONBLS381(C.GoString(common), C.GoString(proof), C.GoString(verifier), C.GoString(keystore))
	})
}

//export SetupGroth16BN254
func SetupGroth16BN254(common, proof, verifier, keystore *C.char) *C.char {
	return setupResult(func() error {
		return worker.SetupJSONBN254(C.GoString(common), C.GoString(proof), C.GoString(verifier), C.GoString(keystore))
	})
}

//export SetupGroth16FromPhase1
func SetupGroth16FromPhase1(common, proof, verifier, keystore, phase1 *C.char) *C.char {
	return SetupGroth16FromPhase1BLS381(common, proof, verifier, keystore, phase1)
}

//export SetupGroth16FromPhase1BLS381
func SetupGroth16FromPhase1BLS381(common, proof, verifier, keystore, phase1 *C.char) *C.char {
	return setupResult(func() error {
		return worker.SetupFromPhase1JSONBLS381(C.GoString(common), C.GoString(proof), C.GoString(verifier), C.GoString(keystore), C.GoString(phase1))
	})
}

//export SetupGroth16FromPhase1BN254
func SetupGroth16FromPhase1BN254(common, proof, verifier, keystore, phase1 *C.char) *C.char {
	return setupResult(func() error {
		return worker.SetupFromPhase1JSONBN254(C.GoString(common), C.GoString(proof), C.GoString(verifier), C.GoString(keystore), C.GoString(phase1))
	})
}

//export GenerateGroth16Proof
func GenerateGroth16Proof(common, proof, verifier, keystore *C.char) *C.Groth16ProofWithVK {
	return GenerateGroth16ProofBLS381(common, proof, verifier, keystore)
}

//export GenerateGroth16ProofBLS381
func GenerateGroth16ProofBLS381(common, proof, verifier, keystore *C.char) *C.Groth16ProofWithVK {
	return proofResult(func() (string, string) {
		return worker.GenerateProofBLS381(C.GoString(common), C.GoString(proof), C.GoString(verifier), C.GoString(keystore))
	})
}

//export GenerateGroth16ProofBN254
func GenerateGroth16ProofBN254(common, proof, verifier, keystore *C.char) *C.Groth16ProofWithVK {
	return proofResult(func() (string, string) {
		return worker.GenerateProofBN254(C.GoString(common), C.GoString(proof), C.GoString(verifier), C.GoString(keystore))
	})
}

//export GenerateGroth16ProofFromPhase1
func GenerateGroth16ProofFromPhase1(common, proof, verifier, keystore, phase1 *C.char) *C.Groth16ProofWithVK {
	return GenerateGroth16ProofFromPhase1BLS381(common, proof, verifier, keystore, phase1)
}

//export GenerateGroth16ProofFromPhase1BLS381
func GenerateGroth16ProofFromPhase1BLS381(common, proof, verifier, keystore, phase1 *C.char) *C.Groth16ProofWithVK {
	return proofResult(func() (string, string) {
		return worker.GenerateProofFromPhase1BLS381(C.GoString(common), C.GoString(proof), C.GoString(verifier), C.GoString(keystore), C.GoString(phase1))
	})
}

//export GenerateGroth16ProofFromPhase1BN254
func GenerateGroth16ProofFromPhase1BN254(common, proof, verifier, keystore, phase1 *C.char) *C.Groth16ProofWithVK {
	return proofResult(func() (string, string) {
		return worker.GenerateProofFromPhase1BN254(C.GoString(common), C.GoString(proof), C.GoString(verifier), C.GoString(keystore), C.GoString(phase1))
	})
}

//export CompileGroth16Circuit
func CompileGroth16Circuit(common, proof, verifier, output *C.char) *C.char {
	return CompileGroth16CircuitBLS381(common, proof, verifier, output)
}

//export CompileGroth16CircuitBLS381
func CompileGroth16CircuitBLS381(common, proof, verifier, output *C.char) *C.char {
	return phase2Result(func() error {
		return worker.CompileCircuitJSONBLS381(C.GoString(common), C.GoString(proof), C.GoString(verifier), C.GoString(output))
	})
}

//export CompileGroth16CircuitBN254
func CompileGroth16CircuitBN254(common, proof, verifier, output *C.char) *C.char {
	return phase2Result(func() error {
		return worker.CompileCircuitJSONBN254(C.GoString(common), C.GoString(proof), C.GoString(verifier), C.GoString(output))
	})
}

//export GenerateGroth16ProofFromJson
func GenerateGroth16ProofFromJson(common, proof, verifier, keystore *C.char) *C.Groth16ProofWithVK {
	return GenerateGroth16Proof(common, proof, verifier, keystore)
}

//export GenerateGroth16ProofFromJsonBLS381
func GenerateGroth16ProofFromJsonBLS381(common, proof, verifier, keystore *C.char) *C.Groth16ProofWithVK {
	return GenerateGroth16ProofBLS381(common, proof, verifier, keystore)
}

//export GenerateGroth16ProofFromJsonBN254
func GenerateGroth16ProofFromJsonBN254(common, proof, verifier, keystore *C.char) *C.Groth16ProofWithVK {
	return GenerateGroth16ProofBN254(common, proof, verifier, keystore)
}

//export VerifyGroth16Proof
func VerifyGroth16Proof(proofString *C.char, vkString *C.char) *C.char {
	return C.CString(worker.VerifyProof(C.GoString(proofString), C.GoString(vkString)))
}

//export VerifyGroth16ProofBN254
func VerifyGroth16ProofBN254(proofString, vkString *C.char) *C.char {
	return C.CString(worker.VerifyProofBN254(C.GoString(proofString), C.GoString(vkString)))
}

//export VerifyGroth16ProofBLS381
func VerifyGroth16ProofBLS381(proofString, vkString *C.char) *C.char {
	return C.CString(worker.VerifyProofBLS381(C.GoString(proofString), C.GoString(vkString)))
}

func initializeKeys(keyPath *C.char, load func(string) error) (result *C.char) {
	defer func() {
		if r := recover(); r != nil {
			result = C.CString(fmt.Sprintf("error: %v", r))
		}
	}()
	if err := load(C.GoString(keyPath)); err != nil {
		return C.CString(fmt.Sprintf("error: %v", err))
	}
	return C.CString("")
}

//export InitializeBN254
func InitializeBN254(keyPath *C.char) *C.char {
	return initializeKeys(keyPath, worker.InitializeBN254)
}

//export InitializeBLS381
func InitializeBLS381(keyPath *C.char) *C.char {
	return initializeKeys(keyPath, worker.InitializeBLS381)
}

//export Initialize
func Initialize(keyPath *C.char) {
	// Preserve the legacy void ABI. Initialization errors are fatal to the caller.
	if err := worker.Initialize(C.GoString(keyPath)); err != nil {
		panic(err)
	}
}

//export ExportSolidityVerifier
func ExportSolidityVerifier(keystorePath *C.char) *C.char {
	sol, err := worker.ExportBLS381SolidityVerifier(C.GoString(keystorePath))
	if err != nil {
		return C.CString(fmt.Sprintf("error: %v", err))
	}
	return C.CString(sol)
}

func main() {
	path := "/tmp/proof"

	common_circuit_data, _ := os.ReadFile(path + "/common_circuit_data.json")
	proof_with_public_inputs, _ := os.ReadFile(path + "/proof_with_public_inputs.json")
	verifier_only_circuit_data, _ := os.ReadFile(path + "/verifier_only_circuit_data.json")

	proof_city, vk_city := worker.GenerateProof(string(common_circuit_data), string(proof_with_public_inputs), string(verifier_only_circuit_data), "/tmp/groth16-keystore/0/")
	fmt.Println("proof city", proof_city)
	fmt.Println("vk city", vk_city)
}

func phase2Result(action func() error) (result *C.char) {
    defer func() { if r := recover(); r != nil { result = C.CString(fmt.Sprintf("error: %v", r)) } }()
    if err := action(); err != nil { return C.CString(err.Error()) }
    return C.CString("")
}

//export InitGroth16Phase2
func InitGroth16Phase2(r1cs, ptau, output *C.char) *C.char {
    return phase2Result(func() error { return worker.CeremonyInit(C.GoString(r1cs), C.GoString(ptau), C.GoString(output)) })
}

//export ContributeGroth16Phase2
func ContributeGroth16Phase2(challenge, response *C.char) *C.char {
    return phase2Result(func() error { _, err := worker.CeremonyContribute(C.GoString(challenge), C.GoString(response)); return err })
}

//export VerifyGroth16Phase2
func VerifyGroth16Phase2(directory, ptau, r1cs *C.char) *C.char {
    return phase2Result(func() error {
        if C.GoString(ptau) == "" || C.GoString(r1cs) == "" { return fmt.Errorf("Phase 2 verification requires both frozen ptau and R1CS paths") }
        return worker.CeremonyVerify(C.GoString(directory), C.GoString(ptau), C.GoString(r1cs), true)
    })
}

//export ExportGroth16Phase2
func ExportGroth16Phase2(directory, ptau, r1cs, output *C.char) *C.char {
    return phase2Result(func() error { return worker.CeremonyExport(C.GoString(directory), C.GoString(ptau), C.GoString(r1cs), C.GoString(output)) })
}

// Phase 2 buffers are borrowed for this call only. The caller owns the
// output allocation as well as the input. No Go pointers cross the ABI.
func phase2Input(data *C.uchar, size C.size_t) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(data)), size)
}

func phase2Output(raw []byte, out *C.uchar, capacity C.size_t, written *C.size_t) error {
	if out == nil || written == nil || C.size_t(len(raw)) > capacity {
		return fmt.Errorf("insufficient Phase 2 output buffer")
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), len(raw)), raw)
	*written = C.size_t(len(raw))
	return nil
}

//export ValidatePhase2
func ValidatePhase2(data *C.uchar, size C.size_t, initial C.int) *C.char {
	return phase2Result(func() error {
		return worker.ValidatePhase2(phase2Input(data, size), initial != 0)
	})
}

//export ContributePhase2
func ContributePhase2(data *C.uchar, size C.size_t, out *C.uchar, capacity C.size_t, written *C.size_t) *C.char {
	return phase2Result(func() error {
		if out == nil || written == nil {
			return fmt.Errorf("missing Phase 2 output buffer")
		}
		raw, err := worker.ContributePhase2Into(phase2Input(data, size), phase2Input(out, capacity))
		if err != nil {
			return err
		}
		*written = C.size_t(len(raw))
		return nil
	})
}

//export VerifyPhase2
func VerifyPhase2(data *C.uchar, size C.size_t, response *C.uchar, length C.size_t) *C.char {
	return phase2Result(func() error {
		return worker.VerifyPhase2(phase2Input(data, size), phase2Input(response, length))
	})
}
